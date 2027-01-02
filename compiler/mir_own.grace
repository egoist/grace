// compiler/mir_own.grace — CFG/MIR-Level Ownership, Lifetime & Borrow Safety Verifier.
//
// Runs directly on freshly lowered MIR (right after `mir_lower_module`, before
// `mir_optimize`) with ZERO runtime overhead and linear O(N) per-module work:
//   1. `mir_stack_escape`: Rejects returning raw pointers derived from local
//      `MOP_ALLOCA` stack allocations across branches, loops, phis, and slots
//      (excluding caller-passed params and sret pair returns).
//   2. `mir_use_after_free` / `mir_double_free`: CFG-sensitive dataflow tracking
//      freed heap pointers and non-nulled slots across branches and loop backedges
//      (respecting compiler nulling `store [slot], 0`, re-initialization stores,
//      and container init calls).
//   3. `mir_borrow_invalidated`: CFG-sensitive container borrow invalidation
//      detecting element/buffer pointers derived from `load [vec + 0]` that remain
//      used or returned after `grace_vec_grow`, `grace_buf_grow`, `grace_vec_free`,
//      `grace_vec_drop_buf`, `grace_bytes_*` reallocation/free on the same container.

use std.str
use std.io
use std.sys
use std.time
use std.sync.{AtomicI64}
use std.collections.{HashMap}
use compiler.ast.{ast_init, g_ast_inited, diag_error}
use compiler.mir.*
use compiler.par.{par_worker_count, par_run, par_for}

// ===========================================================================
// 1. Runtime Function Classification
// ===========================================================================

const OFN_FREE_PTR: i64    = 1  // Frees the pointer passed as arg 0
const OFN_VEC_REALLOC: i64 = 2  // May reallocate or free data buffer at [arg0 + 0]
const OFN_INIT_BUF: i64    = 4  // Re-initializes stack-unboxed header at arg 0
const OFN_IS_RT: i64       = 8  // Internal std.rt_* runtime implementation
const OFN_ARENA_PUSH: i64  = 16 // Pushes scoped arena (`grace_arena_push`)
const OFN_ARENA_POP: i64   = 32 // Pops scoped arena (`grace_arena_pop`)
const OFN_ARENA_ALLOC: i64 = 64 // Allocates from active arena (`grace_alloc_struct_slow`, `grace_arena_alloc`)

const MAX_DATAFLOW_ITERS: i64 = 64
const MAX_TRACKED_CONTS: i64  = 62

fn own_name_is(name: str, base: str) -> bool {
    if str.eq(name, base) { return true }
    let nlen = str.len(name)
    let blen = str.len(base)
    if nlen <= blen + 2 { return false }
    if !str.ends_with(name, base) { return false }
    let p = nlen - blen
    str.byte_at(name, p - 1) == 95 && str.byte_at(name, p - 2) == 95
}

fn own_classify_fn(name: str) -> i64 {
    var fl: i64 = 0
    if str.starts_with(name, "gm_std_rt_") {
        fl = fl | OFN_IS_RT
    }
    // Heap pointer free routines (arg 0 freed)
    if own_name_is(name, "grace_free") ||
        own_name_is(name, "grace_str_free") ||
        own_name_is(name, "grace_vec_free") ||
        own_name_is(name, "grace_bytes_free") ||
        own_name_is(name, "grace_strvec_free") ||
        own_name_is(name, "grace_sb_free") ||
        own_name_is(name, "grace_map_free") ||
        own_name_is(name, "grace_set_free") ||
        own_name_is(name, "grace_strmap_free") ||
        own_name_is(name, "grace_dict_free") ||
        own_name_is(name, "grace_deque_free") ||
        own_name_is(name, "grace_heap_free")
    {
        fl = fl | OFN_FREE_PTR
    }
    // Container reallocation / buffer-free routines (buffer at [arg0 + 0] invalidated)
    if own_name_is(name, "grace_vec_grow") ||
        own_name_is(name, "grace_vec_push") ||
        own_name_is(name, "grace_buf_grow") ||
        own_name_is(name, "grace_buf_reserve") ||
        own_name_is(name, "grace_buf_resize_zeroed") ||
        own_name_is(name, "grace_vec_free") ||
        own_name_is(name, "grace_vec_drop_buf") ||
        own_name_is(name, "grace_bytes_free") ||
        own_name_is(name, "grace_bytes_drop_buf") ||
        own_name_is(name, "grace_bytes_push") ||
        own_name_is(name, "grace_bytes_push_str") ||
        own_name_is(name, "grace_bytes_push_bytes") ||
        own_name_is(name, "grace_bytes_push_bytes_slice") ||
        own_name_is(name, "grace_bytes_reserve") ||
        own_name_is(name, "grace_bytes_resize_zeroed")
    {
        fl = fl | OFN_VEC_REALLOC
    }
    // Buffer header re-initialization routines
    if own_name_is(name, "grace_vec_init") ||
        own_name_is(name, "grace_vec_init_cap") ||
        own_name_is(name, "grace_vec_init_zeroed") ||
        own_name_is(name, "grace_buf_init_cap") ||
        own_name_is(name, "grace_buf_init_zeroed") ||
        own_name_is(name, "grace_bytes_init") ||
        own_name_is(name, "grace_bytes_init_cap") ||
        own_name_is(name, "grace_bytes_init_zeroed")
    {
        fl = fl | OFN_INIT_BUF
    }
    if own_name_is(name, "grace_arena_push") { fl = fl | OFN_ARENA_PUSH }
    if own_name_is(name, "grace_arena_pop") { fl = fl | OFN_ARENA_POP }
    if own_name_is(name, "grace_alloc_struct_slow") || own_name_is(name, "grace_arena_alloc") {
        fl = fl | OFN_ARENA_ALLOC
    }
    fl
}

// ===========================================================================
// 2. Compact Multi-Word Bitset Helpers
// ===========================================================================

@inline
fn bs_get(words: Vec[i64], base: i64, bit: i64) -> i64 {
    (words[base + (bit >> 6)] >> (bit & 63)) & 1
}

@inline
fn bs_set(mut words: Vec[i64], base: i64, bit: i64) {
    let wi = base + (bit >> 6)
    words[wi] = words[wi] | (1 << (bit & 63))
}

@inline
fn bs_clear(mut words: Vec[i64], base: i64, bit: i64) {
    let wi = base + (bit >> 6)
    words[wi] = words[wi] & ~(1 << (bit & 63))
}

@inline
fn bs_assign(mut words: Vec[i64], base: i64, bit: i64, val: i64) {
    if val != 0 { bs_set(mut words, base, bit) }
    else { bs_clear(mut words, base, bit) }
}

fn bs_zero_range(mut words: Vec[i64], base: i64, nwords: i64) {
    var w: i64 = 0
    while w < nwords {
        words[base + w] = 0
        w += 1
    }
}

fn bs_or_into(mut dst: Vec[i64], dst_base: i64, src: Vec[i64], src_base: i64, nwords: i64) {
    var w: i64 = 0
    while w < nwords {
        dst[dst_base + w] = dst[dst_base + w] | src[src_base + w]
        w += 1
    }
}

fn bs_copy_check_changed(mut dst: Vec[i64], dst_base: i64, src: Vec[i64], src_base: i64, nwords: i64) -> bool {
    var changed = false
    var w: i64 = 0
    while w < nwords {
        let nv = src[src_base + w]
        if dst[dst_base + w] != nv {
            dst[dst_base + w] = nv
            changed = true
        }
        w += 1
    }
    changed
}

// ===========================================================================
// 3. Shared Per-Function Dense Vreg Indexing
// ===========================================================================

fn own_get_lv(v: i64, mut v2l: Vec[i64], mut l2v: Vec[i64]) -> i64 {
    if v < 0 || v >= v2l.len() { return -1 }
    let ex = v2l[v]
    if ex >= 0 { return ex }
    let lv = l2v.len()
    v2l[v] = lv
    l2v.push(v)
    lv
}

fn own_emit_diag(code: str, msg: str, help: str, mut out_msgs: StrVec, emit_diags: bool) {
    out_msgs.push(str.concat(code, str.concat(": ", msg)))
    if emit_diags {
        if g_ast_inited == 0 { ast_init() }
        diag_error(code, msg, 0, 0, help)
    }
}

// Helper: packs `(a, b)` into one 64-bit HashMap key.
@inline
fn own_pack2(a: i64, b: i64) -> i64 {
    (a << 32) | (b & 0xFFFFFFFF)
}

// ===========================================================================
// 3b. Interprocedural Parameter-Return Provenance Summary (`fn_ret_param_mask`)
// ===========================================================================
// Computes for each function `fid` a 62-bit mask where bit `k` is set iff
// `fid` may return a pointer/value derived from parameter `k` (transitively
// across `COPY`, `LEA`, `ADD`, `SUB`, `SELECT`, `PHI`, local slots, and `CALL`).

fn own_ret_param_one_fn(
    m: MirMod,
    fid: i64,
    nfns: i64,
    fn_kind: Vec[i64],
    op_tbl: Bytes,
    masks: Vec[i64],
    mod_iter: i64,
    prev_changed: Bytes,
    mut v2l: Vec[i64],
    mut l2v: Vec[i64],
    mut lv_pmask: Vec[i64],
    mut lv_ai: Vec[i64],
    mut lv_off: Vec[i64],
    mut slot_pmask: Vec[i64],
    mut has_ptr_call: Bytes
) -> i64 {
    // On rounds > 1, skip immediately unless at least one callee's mask changed in the previous round.
    if mod_iter > 1 {
        var any_cal_chg = false
        var cbb = m.fn_bb_first[fid]
        while cbb >= 0 && !any_cal_chg {
            if m.bb_dead[cbb] == 0 {
                var ci = m.bb_first[cbb]
                while ci >= 0 {
                    if m.in_op[ci] == MOP_CALL && m.in_dst[ci] >= 0 {
                        let cal = m.in_imm[ci]
                        if cal >= 0 && cal < nfns && prev_changed[cal] != 0 {
                            any_cal_chg = true
                            break
                        }
                    }
                    ci = m.in_next[ci]
                }
            }
            cbb = m.bb_fn_next[cbb]
        }
        if !any_cal_chg { return masks[fid] }
    }

    l2v.clear()
    var saw_call_to_ptr = false
    var bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 {
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                if dst >= 0 { let _ = own_get_lv(dst, mut v2l, mut l2v) }
                if op == MOP_CALL && dst >= 0 {
                    let cal = m.in_imm[iid]
                    if cal >= 0 && cal < nfns && m.fn_ret_ty[cal] == MT_PTR && (fn_kind[cal] & OFN_IS_RT) == 0 {
                        saw_call_to_ptr = true
                    }
                }
                let am = op_tbl[op] & 15
                if (am & 1) != 0 && m.in_a[iid] >= 0 { let _ = own_get_lv(m.in_a[iid], mut v2l, mut l2v) }
                if (am & 2) != 0 && m.in_b[iid] >= 0 { let _ = own_get_lv(m.in_b[iid], mut v2l, mut l2v) }
                if (am & 4) != 0 && m.in_c[iid] >= 0 { let _ = own_get_lv(m.in_c[iid], mut v2l, mut l2v) }
                if (am & 8) != 0 {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    if op == MOP_PHI {
                        while k < ln {
                            if m.aux_b[st + k] >= 0 { let _ = own_get_lv(m.aux_b[st + k], mut v2l, mut l2v) }
                            k += 1
                        }
                    } else {
                        while k < ln {
                            if m.aux_a[st + k] >= 0 { let _ = own_get_lv(m.aux_a[st + k], mut v2l, mut l2v) }
                            k += 1
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        bb = m.bb_fn_next[bb]
    }
    if mod_iter == 1 && saw_call_to_ptr { has_ptr_call[fid] = 1 }

    let n_lv = l2v.len()
    lv_pmask.clear()
    lv_ai.clear()
    lv_off.clear()
    var li: i64 = 0
    while li < n_lv {
        lv_pmask.push(0)
        lv_ai.push(-1)
        lv_off.push(0)
        li += 1
    }
    var n_ai: i64 = 0
    bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 {
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                if dst >= 0 {
                    let ldst = v2l[dst]
                    if op == MOP_ALLOCA {
                        lv_ai[ldst] = n_ai
                        lv_off[ldst] = 0
                        n_ai += 1
                    } else if op == MOP_ARG {
                        let pi = m.in_imm[iid]
                        if pi >= 0 && pi < 62 { lv_pmask[ldst] = 1 << pi }
                    } else if op == MOP_COPY {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && lv_ai[la] >= 0 {
                            lv_ai[ldst] = lv_ai[la]
                            lv_off[ldst] = lv_off[la]
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        bb = m.bb_fn_next[bb]
    }
    slot_pmask.clear()
    var si: i64 = 0
    while si < n_ai { slot_pmask.push(0); si += 1 }

    var fn_iter: i64 = 0
    var fn_changed = true
    while fn_changed && fn_iter < 8 {
        fn_changed = false
        fn_iter += 1
        bb = m.fn_bb_first[fid]
        while bb >= 0 {
            if m.bb_dead[bb] == 0 {
                var iid = m.bb_first[bb]
                while iid >= 0 {
                    let op = m.in_op[iid]
                    let dst = m.in_dst[iid]
                    let ldst = if dst >= 0 { v2l[dst] } else { -1 }
                    if (op == MOP_COPY || op == MOP_LEA) && ldst >= 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 {
                            let nm = lv_pmask[ldst] | lv_pmask[la]
                            if nm != lv_pmask[ldst] { lv_pmask[ldst] = nm; fn_changed = true }
                        }
                    } else if op == MOP_ADD && ldst >= 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        let nm = lv_pmask[ldst] | (if la >= 0 { lv_pmask[la] } else { 0 }) | (if lb >= 0 { lv_pmask[lb] } else { 0 })
                        if nm != lv_pmask[ldst] { lv_pmask[ldst] = nm; fn_changed = true }
                    } else if op == MOP_SUB && ldst >= 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        if la >= 0 && (lb < 0 || lv_pmask[lb] == 0) {
                            let nm = lv_pmask[ldst] | lv_pmask[la]
                            if nm != lv_pmask[ldst] { lv_pmask[ldst] = nm; fn_changed = true }
                        }
                    } else if op == MOP_SELECT && ldst >= 0 {
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                        let nm = lv_pmask[ldst] | (if lb >= 0 { lv_pmask[lb] } else { 0 }) | (if lc >= 0 { lv_pmask[lc] } else { 0 })
                        if nm != lv_pmask[ldst] { lv_pmask[ldst] = nm; fn_changed = true }
                    } else if op == MOP_PHI && ldst >= 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var nm = lv_pmask[ldst]
                        var pi: i64 = 0
                        while pi < ln {
                            let av = m.aux_b[st + pi]
                            if av >= 0 { nm = nm | lv_pmask[v2l[av]] }
                            pi += 1
                        }
                        if nm != lv_pmask[ldst] { lv_pmask[ldst] = nm; fn_changed = true }
                    } else if op == MOP_STORE && m.in_imm[iid] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        if la >= 0 && lb >= 0 && lv_ai[la] >= 0 && lv_off[la] == 0 {
                            let ai = lv_ai[la]
                            let nm = slot_pmask[ai] | lv_pmask[lb]
                            if nm != slot_pmask[ai] { slot_pmask[ai] = nm; fn_changed = true }
                        }
                    } else if op == MOP_LOAD && m.in_imm[iid] == 0 && ldst >= 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && lv_ai[la] >= 0 && lv_off[la] == 0 {
                            let nm = lv_pmask[ldst] | slot_pmask[lv_ai[la]]
                            if nm != lv_pmask[ldst] { lv_pmask[ldst] = nm; fn_changed = true }
                        }
                    } else if op == MOP_CALL && ldst >= 0 {
                        let callee = m.in_imm[iid]
                        if callee >= 0 && callee < nfns {
                            let cm = masks[callee]
                            if cm != 0 {
                                let st = m.in_aux_start[iid]
                                let ln = m.in_aux_len[iid]
                                var nm = lv_pmask[ldst]
                                var ak: i64 = 0
                                while ak < ln && ak < 62 {
                                    if ((cm >> ak) & 1) != 0 {
                                        let av = m.aux_a[st + ak]
                                        if av >= 0 { nm = nm | lv_pmask[v2l[av]] }
                                    }
                                    ak += 1
                                }
                                if nm != lv_pmask[ldst] { lv_pmask[ldst] = nm; fn_changed = true }
                            }
                        }
                    }
                    iid = m.in_next[iid]
                }
            }
            bb = m.bb_fn_next[bb]
        }
    }

    var rmask: i64 = masks[fid]
    bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 {
            let term = m.bb_last[bb]
            if term >= 0 && m.in_op[term] == MOP_RET && m.in_a[term] >= 0 {
                rmask = rmask | lv_pmask[v2l[m.in_a[term]]]
            }
        }
        bb = m.bb_fn_next[bb]
    }
    li = 0
    while li < n_lv { v2l[l2v[li]] = -1; li += 1 }
    rmask
}

fn own_compute_ret_param_masks(
    m: MirMod,
    fn_kind: Vec[i64],
    op_tbl: Bytes,
    nw: i64,
    mut v2l: Vec[i64],
    mut l2v: Vec[i64],
) -> Vec[i64] {
    let nfns = m.fn_names.len()
    var masks = Vec[i64].zeroed(nfns)
    var cands = Vec[i64].with_capacity(nfns / 4 + 8)
    var fid: i64 = 0
    while fid < nfns {
        if m.fn_entry_bb[fid] >= 0 && (fn_kind[fid] & OFN_IS_RT) == 0 &&
            m.fn_ret_ty[fid] == MT_PTR && m.fn_nparams[fid] > 0
        {
            cands.push(fid)
        }
        fid += 1
    }
    let nc = cands.len()
    if nc == 0 { return masks }

    var has_ptr_call = Bytes.zeroed(nfns)
    var prev_changed = Bytes.zeroed(nfns)
    var cur_changed = Bytes.zeroed(nfns)
    var next_masks = Vec[i64].zeroed(nfns)

    var mod_iter: i64 = 0
    var mod_changed = true
    while mod_changed && mod_iter < 16 {
        mod_changed = false
        mod_iter += 1
        var ci0: i64 = 0
        while ci0 < nc {
            cur_changed[cands[ci0]] = 0
            ci0 += 1
        }
        if nw > 1 && nc >= 32 {
            let cursor = AtomicI64.new(0)
            let any_chg = AtomicI64.new(0)
            let rw = if nc < nw * 4 { par_worker_count(nc, 4) } else { nw }
            par_run(rw, |wid: i64| {
                let _w = wid
                var wl2v = Vec[i64].with_capacity(256)
                var wpm = Vec[i64].with_capacity(256)
                var wai = Vec[i64].with_capacity(256)
                var woff = Vec[i64].with_capacity(256)
                var wspm = Vec[i64].with_capacity(64)
                while true {
                    let st = cursor.fetch_add(4)
                    if st >= nc { break }
                    var en = st + 4
                    if en > nc { en = nc }
                    var idx = st
                    while idx < en {
                        let f = cands[idx]
                        if mod_iter == 1 || has_ptr_call[f] != 0 {
                            let rm = own_ret_param_one_fn(
                                m, f, nfns, fn_kind, op_tbl, masks, mod_iter, prev_changed,
                                mut v2l, mut wl2v, mut wpm, mut wai, mut woff, mut wspm, mut has_ptr_call
                            )
                            next_masks[f] = rm
                            if rm != masks[f] {
                                cur_changed[f] = 1
                                any_chg.store(1)
                            }
                        } else {
                            next_masks[f] = masks[f]
                        }
                        idx += 1
                    }
                }
            })
            if any_chg.load() != 0 {
                mod_changed = true
                var idx: i64 = 0
                while idx < nc {
                    let f = cands[idx]
                    masks[f] = next_masks[f]
                    prev_changed[f] = cur_changed[f]
                    idx += 1
                }
            }
        } else {
            var lv_pmask = Vec[i64].with_capacity(256)
            var lv_ai = Vec[i64].with_capacity(256)
            var lv_off = Vec[i64].with_capacity(256)
            var slot_pmask = Vec[i64].with_capacity(64)
            var idx: i64 = 0
            while idx < nc {
                let f = cands[idx]
                if mod_iter == 1 || has_ptr_call[f] != 0 {
                    let rm = own_ret_param_one_fn(
                        m, f, nfns, fn_kind, op_tbl, masks, mod_iter, prev_changed,
                        mut v2l, mut l2v, mut lv_pmask, mut lv_ai, mut lv_off, mut slot_pmask, mut has_ptr_call
                    )
                    if rm != masks[f] {
                        masks[f] = rm
                        cur_changed[f] = 1
                        mod_changed = true
                    }
                }
                idx += 1
            }
            if mod_changed {
                idx = 0
                while idx < nc {
                    let f = cands[idx]
                    prev_changed[f] = cur_changed[f]
                    idx += 1
                }
            }
        }
    }
    masks
}

// ===========================================================================
// 4. Check (a): Returning Pointers to Local Stack Allocas (`mir_stack_escape`)
// ===========================================================================

fn own_check_stack_escape(
    m: MirMod,
    fid: i64,
    fname: str,
    cfg: MirFastCfg,
    fn_ret_param_mask: Vec[i64],
    v2l: Vec[i64],
    n_lv: i64,
    lv_alloca: Vec[i64],
    lv_alloca_off: Vec[i64],
    mut out_msgs: StrVec,
    emit_diags: bool,
) -> i64 {
    if m.fn_ret_ty[fid] == MT_VOID { return 0 }
    let n_rpo = cfg.n_rpo

    // Fast path: flow-insensitive over-approximation of `v_is_local` (including
    // slots that actually receive a local-derived store). Because flow-insensitive
    // reachability is a strict superset of CFG flow-sensitive reachability, if no
    // `MOP_RET` is tainted after convergence, no stack escape is possible on any path.
    var v_is_local = Vec[i64].zeroed(n_lv)
    var fi_slots = HashMap.with_capacity(8)
    var has_slot_taint = false
    var iter: i64 = 0
    var changed = true
    while changed && iter < MAX_DATAFLOW_ITERS {
        changed = false
        iter += 1
        var saw_phi = false
        var slot_added = false
        var r: i64 = 0
        while r < n_rpo {
            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                let ldst = if dst >= 0 { v2l[dst] } else { -1 }
                if op == MOP_ALLOCA {
                    if ldst >= 0 && v_is_local[ldst] == 0 {
                        v_is_local[ldst] = 1
                        changed = true
                    }
                } else if op == MOP_COPY || op == MOP_LEA {
                    if ldst >= 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && v_is_local[la] != 0 && v_is_local[ldst] == 0 {
                            v_is_local[ldst] = 1
                            changed = true
                        }
                    }
                } else if op == MOP_ADD {
                    if ldst >= 0 && v_is_local[ldst] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        if (la >= 0 && v_is_local[la] != 0) || (lb >= 0 && v_is_local[lb] != 0) {
                            v_is_local[ldst] = 1
                            changed = true
                        }
                    }
                } else if op == MOP_SUB {
                    if ldst >= 0 && v_is_local[ldst] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        if la >= 0 && v_is_local[la] != 0 && (lb < 0 || v_is_local[lb] == 0) {
                            v_is_local[ldst] = 1
                            changed = true
                        }
                    }
                } else if op == MOP_SELECT {
                    if ldst >= 0 && v_is_local[ldst] == 0 {
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                        if (lb >= 0 && v_is_local[lb] != 0) || (lc >= 0 && v_is_local[lc] != 0) {
                            v_is_local[ldst] = 1
                            changed = true
                        }
                    }
                } else if op == MOP_PHI {
                    saw_phi = true
                    if ldst >= 0 && v_is_local[ldst] == 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var pi: i64 = 0
                        while pi < ln {
                            let av = m.aux_b[st + pi]
                            if av >= 0 && v_is_local[v2l[av]] != 0 {
                                v_is_local[ldst] = 1
                                changed = true
                                break
                            }
                            pi += 1
                        }
                    }
                } else if op == MOP_LOAD {
                    if ldst >= 0 && has_slot_taint && v_is_local[ldst] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && lv_alloca[la] >= 0 {
                            if fi_slots.contains(own_pack2(lv_alloca[la], lv_alloca_off[la] + m.in_imm[iid])) {
                                v_is_local[ldst] = 1
                                changed = true
                            }
                        }
                    }
                } else if op == MOP_CALL && ldst >= 0 && v_is_local[ldst] == 0 {
                    let callee = m.in_imm[iid]
                    if callee >= 0 && callee < fn_ret_param_mask.len() {
                        let pm = fn_ret_param_mask[callee]
                        if pm != 0 {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var ak: i64 = 0
                            while ak < ln && ak < 62 {
                                if ((pm >> ak) & 1) != 0 {
                                    let av = m.aux_a[st + ak]
                                    if av >= 0 && v_is_local[v2l[av]] != 0 {
                                        v_is_local[ldst] = 1
                                        changed = true
                                        break
                                    }
                                }
                                ak += 1
                            }
                        }
                    }
                } else if op == MOP_STORE {
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if lb >= 0 && v_is_local[lb] != 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && lv_alloca[la] >= 0 {
                            let key = own_pack2(lv_alloca[la], lv_alloca_off[la] + m.in_imm[iid])
                            if !fi_slots.contains(key) {
                                fi_slots.insert(key, 1)
                                has_slot_taint = true
                                slot_added = true
                                changed = true
                            }
                        }
                    }
                }
                iid = m.in_next[iid]
            }
            r += 1
        }
        if !saw_phi && !slot_added { break }
    }

    // Check if any `MOP_RET` is even potentially tainted before running CFG slot flow.
    var may_escape = false
    var rr: i64 = 0
    while rr < n_rpo {
        let bb = cfg.rpo[rr]
        let term = m.bb_last[bb]
        if term >= 0 && m.in_op[term] == MOP_RET {
            let rv = m.in_a[term]
            if rv >= 0 && v_is_local[v2l[rv]] != 0 {
                may_escape = true
                break
            }
        }
        rr += 1
    }
    if !may_escape { return 0 }

    if has_slot_taint {
        // Collect only loaded `(alloca_id, offset)` slots that can actually hold a local ptr.
        var skey_map = HashMap.with_capacity(16)
        var n_skeys: i64 = 0
        var r: i64 = 0
        while r < n_rpo {
            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                if m.in_op[iid] == MOP_LOAD {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 {
                        let key = own_pack2(lv_alloca[la], lv_alloca_off[la] + m.in_imm[iid])
                        if fi_slots.contains(key) && !skey_map.contains(key) {
                            skey_map.insert(key, n_skeys)
                            n_skeys += 1
                        }
                    }
                }
                iid = m.in_next[iid]
            }
            r += 1
        }

        if n_skeys > 0 {
            let nwords = (n_skeys + 63) >> 6
            var out_slots = Vec[i64].zeroed(n_rpo * nwords)
            var cur_slots = Vec[i64].zeroed(nwords)
            var vi: i64 = 0
            while vi < n_lv { v_is_local[vi] = 0; vi += 1 }

            iter = 0
            changed = true
            while changed && iter < MAX_DATAFLOW_ITERS {
                changed = false
                iter += 1
                r = 0
                while r < n_rpo {
                    bs_zero_range(mut cur_slots, 0, nwords)
                    let ps = cfg.pred_start[r]
                    let pl = cfg.pred_len[r]
                    var k: i64 = 0
                    while k < pl {
                        let p = cfg.preds[ps + k]
                        bs_or_into(mut cur_slots, 0, out_slots, p * nwords, nwords)
                        k += 1
                    }

                    let bb = cfg.rpo[r]
                    var iid = m.bb_first[bb]
                    while iid >= 0 {
                        let op = m.in_op[iid]
                        let dst = m.in_dst[iid]
                        let ldst = if dst >= 0 { v2l[dst] } else { -1 }

                        if op == MOP_ALLOCA {
                            if ldst >= 0 && v_is_local[ldst] == 0 {
                                v_is_local[ldst] = 1
                                changed = true
                            }
                        } else if op == MOP_COPY || op == MOP_LEA {
                            if ldst >= 0 {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                let nv = if la >= 0 { v_is_local[la] } else { 0 }
                                if v_is_local[ldst] != nv {
                                    v_is_local[ldst] = nv
                                    changed = true
                                }
                            }
                        } else if op == MOP_ADD {
                            if ldst >= 0 {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                                let nv = (if la >= 0 { v_is_local[la] } else { 0 }) | (if lb >= 0 { v_is_local[lb] } else { 0 })
                                if v_is_local[ldst] != nv {
                                    v_is_local[ldst] = nv
                                    changed = true
                                }
                            }
                        } else if op == MOP_SUB {
                            if ldst >= 0 {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                                let va = if la >= 0 { v_is_local[la] } else { 0 }
                                let vb = if lb >= 0 { v_is_local[lb] } else { 0 }
                                let nv = if va != 0 && vb == 0 { 1 } else { 0 }
                                if v_is_local[ldst] != nv {
                                    v_is_local[ldst] = nv
                                    changed = true
                                }
                            }
                        } else if op == MOP_SELECT {
                            if ldst >= 0 {
                                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                                let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                                let nv = (if lb >= 0 { v_is_local[lb] } else { 0 }) | (if lc >= 0 { v_is_local[lc] } else { 0 })
                                if v_is_local[ldst] != nv {
                                    v_is_local[ldst] = nv
                                    changed = true
                                }
                            }
                        } else if op == MOP_PHI {
                            if ldst >= 0 {
                                let st = m.in_aux_start[iid]
                                let ln = m.in_aux_len[iid]
                                var nv: i64 = 0
                                var pi: i64 = 0
                                while pi < ln {
                                    let av = m.aux_b[st + pi]
                                    if av >= 0 && v_is_local[v2l[av]] != 0 {
                                        nv = 1
                                        break
                                    }
                                    pi += 1
                                }
                                if v_is_local[ldst] != nv {
                                    v_is_local[ldst] = nv
                                    changed = true
                                }
                            }
                        } else if op == MOP_LOAD {
                            if ldst >= 0 {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                var nv: i64 = 0
                                if la >= 0 && lv_alloca[la] >= 0 {
                                    let sk = skey_map.get_or(own_pack2(lv_alloca[la], lv_alloca_off[la] + m.in_imm[iid]), -1)
                                    if sk >= 0 {
                                        nv = bs_get(cur_slots, 0, sk)
                                    }
                                }
                                if v_is_local[ldst] != nv {
                                    v_is_local[ldst] = nv
                                    changed = true
                                }
                            }
                        } else if op == MOP_CALL && ldst >= 0 {
                            let callee = m.in_imm[iid]
                            var nv: i64 = 0
                            if callee >= 0 && callee < fn_ret_param_mask.len() {
                                let pm = fn_ret_param_mask[callee]
                                if pm != 0 {
                                    let st = m.in_aux_start[iid]
                                    let ln = m.in_aux_len[iid]
                                    var ak: i64 = 0
                                    while ak < ln && ak < 62 {
                                        if ((pm >> ak) & 1) != 0 {
                                            let av = m.aux_a[st + ak]
                                            if av >= 0 && v_is_local[v2l[av]] != 0 { nv = 1; break }
                                        }
                                        ak += 1
                                    }
                                }
                            }
                            if v_is_local[ldst] != nv {
                                v_is_local[ldst] = nv
                                changed = true
                            }
                        } else if op == MOP_STORE {
                            let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                            let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                            if la >= 0 && lv_alloca[la] >= 0 {
                                let sk = skey_map.get_or(own_pack2(lv_alloca[la], lv_alloca_off[la] + m.in_imm[iid]), -1)
                                if sk >= 0 {
                                    let bv = if lb >= 0 { v_is_local[lb] } else { 0 }
                                    bs_assign(mut cur_slots, 0, sk, bv)
                                }
                            }
                        }
                        iid = m.in_next[iid]
                    }

                    if bs_copy_check_changed(mut out_slots, r * nwords, cur_slots, 0, nwords) {
                        changed = true
                    }
                    r += 1
                }
            }
        }
    }

    // Converged check on every MOP_RET in `fid`.
    var errs: i64 = 0
    var r: i64 = 0
    while r < n_rpo {
        let bb = cfg.rpo[r]
        let term = m.bb_last[bb]
        if term >= 0 && m.in_op[term] == MOP_RET {
            let rv = m.in_a[term]
            if rv >= 0 && v_is_local[v2l[rv]] != 0 {
                errs += 1
                own_emit_diag(
                    "mir_stack_escape",
                    str.concat("function `", str.concat(fname, "` returns pointer derived from local stack allocation")),
                    "return an owned value or a reference borrowed from a caller parameter",
                    mut out_msgs,
                    emit_diags
                )
            }
        }
        r += 1
    }
    errs
}

// ===========================================================================
// 5. Check (b): Use-After-Free & Double-Free on MIR CFG
// ===========================================================================

fn own_is_mem_deref_op(op: i64) -> bool {
    op == MOP_LOAD || op == MOP_STORE || op == MOP_LOAD_IDX || op == MOP_STORE_IDX ||
        op == MOP_VLOAD || op == MOP_VSTORE ||
        (op >= MOP_ATOMIC_LOAD && op <= MOP_ATOMIC_XOR)
}

// Checks whether `free_iid` inside `bb` is followed in the same basic block
// by a nulling `store [slot_ai + 0], 0` before any conflicting load/deref.
fn own_bb_nulls_slot_after(
    m: MirMod,
    free_iid: i64,
    slot_ai: i64,
    v2l: Vec[i64],
    lv_alloca: Vec[i64],
    lv_alloca_off: Vec[i64],
    lv_is_zero: Vec[i64],
) -> bool {
    if slot_ai < 0 { return false }
    let bb = m.in_bb[free_iid]
    let term = if bb >= 0 { m.bb_last[bb] } else { -1 }
    let is_exit_bb = term >= 0 && (m.in_op[term] == MOP_RET || m.in_op[term] == MOP_UNREACHABLE)
    var cur = m.in_next[free_iid]
    while cur >= 0 {
        let op = m.in_op[cur]
        if op == MOP_STORE && m.in_imm[cur] == 0 {
            let la = if m.in_a[cur] >= 0 { v2l[m.in_a[cur]] } else { -1 }
            let lb = if m.in_b[cur] >= 0 { v2l[m.in_b[cur]] } else { -1 }
            if la >= 0 && lv_alloca[la] == slot_ai && lv_alloca_off[la] == 0 {
                return lb >= 0 && lv_is_zero[lb] != 0
            }
        } else if op == MOP_LOAD && m.in_imm[cur] == 0 {
            let la = if m.in_a[cur] >= 0 { v2l[m.in_a[cur]] } else { -1 }
            if la >= 0 && lv_alloca[la] == slot_ai && lv_alloca_off[la] == 0 {
                return false
            }
        } else if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
            let st = m.in_aux_start[cur]
            let ln = m.in_aux_len[cur]
            var k: i64 = 0
            while k < ln {
                let av = m.aux_a[st + k]
                if av >= 0 && lv_alloca[v2l[av]] == slot_ai { return false }
                k += 1
            }
        } else if is_exit_bb && op == MOP_RET && m.in_a[cur] >= 0 {
            if lv_alloca[v2l[m.in_a[cur]]] == slot_ai { return false }
        }
        cur = m.in_next[cur]
    }
    is_exit_bb
}

// Whether load `iid` takes the value out of its slot, which is cleared right after
fn own_moves_out(m: MirMod, iid: i64) -> bool {
    var zero: i64 = -2
    var cur = m.in_next[iid]
    while cur >= 0 {
        let op = m.in_op[cur]
        if op == MOP_CONST_I64 && m.in_imm[cur] == 0 { zero = m.in_dst[cur] }
        else if op == MOP_COPY && m.in_a[cur] == zero { zero = m.in_dst[cur] }
        else if op != MOP_CONST_I64 { return op == MOP_STORE && m.in_imm[cur] == 0 && m.in_a[cur] == m.in_a[iid] && m.in_b[cur] == zero }
        cur = m.in_next[cur]
    }
    false
}

fn own_check_uaf_double_free(
    m: MirMod,
    fname: str,
    cfg: MirFastCfg,
    bb_epoch: Vec[i64],
    bb_rpo: Vec[i64],
    fn_kind: Vec[i64],
    v2l: Vec[i64],
    n_lv: i64,
    n_allocas: i64,
    lv_alloca: Vec[i64],
    lv_alloca_off: Vec[i64],
    lv_is_zero: Vec[i64],
    lv_root: Vec[i64],
    lv_from_slot: Vec[i64],
    lv_derived: Vec[i64],
    mut out_msgs: StrVec,
    emit_diags: bool,
    force_cfg: bool,
) -> i64 {
    let n_rpo = cfg.n_rpo

    // Step 1: Collect tracked freed-vreg targets and non-nulled freed-slot targets.
    var lv_to_fv = Vec[i64].with_capacity(n_lv)
    var i: i64 = 0
    while i < n_lv { lv_to_fv.push(-1); i += 1 }
    var n_fv: i64 = 0

    var ai_to_fs = Vec[i64].with_capacity(n_allocas)
    i = 0
    while i < n_allocas { ai_to_fs.push(-1); i += 1 }
    var n_fs: i64 = 0

    // Map free call iid -> 1 if its source slot is nulled later in the same BB.
    var free_nulls_slot = HashMap.with_capacity(16)

    var r: i64 = 0
    while r < n_rpo {
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            if m.in_op[iid] == MOP_CALL && m.in_aux_len[iid] >= 1 {
                let callee = m.in_imm[iid]
                if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_FREE_PTR) != 0 {
                    let arg0_v = m.aux_a[m.in_aux_start[iid]]
                    if arg0_v >= 0 {
                        let l0 = v2l[arg0_v]
                        if lv_is_zero[l0] == 0 {
                            let root = lv_root[l0]
                            if lv_to_fv[root] < 0 {
                                lv_to_fv[root] = n_fv
                                n_fv += 1
                            }
                            let s_ai = lv_from_slot[l0]
                            if s_ai >= 0 {
                                if own_bb_nulls_slot_after(m, iid, s_ai, v2l, lv_alloca, lv_alloca_off, lv_is_zero) {
                                    free_nulls_slot.insert(iid, 1)
                                } else if ai_to_fs[s_ai] < 0 {
                                    ai_to_fs[s_ai] = n_fs
                                    n_fs += 1
                                }
                            } else if lv_alloca[l0] >= 0 && lv_alloca_off[l0] == 0 {
                                let dai = lv_alloca[l0]
                                if own_bb_nulls_slot_after(m, iid, dai, v2l, lv_alloca, lv_alloca_off, lv_is_zero) {
                                    free_nulls_slot.insert(iid, 1)
                                } else if ai_to_fs[dai] < 0 {
                                    ai_to_fs[dai] = n_fs
                                    n_fs += 1
                                }
                            }
                        }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    if n_fv == 0 && n_fs == 0 { return 0 }

    // Fast path when all frees are nulled-slot or temporary vregs (`n_fs == 0`):
    // Fall back on cycles when a freed value may persist across iterations, as
    // well as for repeated frees or uses outside its free block or after a free.
    if n_fs == 0 && !force_cfg {
        var fv_bb = Vec[i64].with_capacity(n_fv)
        var fv_seen_free = Vec[i64].zeroed(n_fv)
        i = 0
        while i < n_fv { fv_bb.push(-1); i += 1 }
        var has_backedge = false
        r = 0
        while r < n_rpo {
            var k: i64 = 0
            while k < cfg.pred_len[r] {
                if cfg.preds[cfg.pred_start[r] + k] >= r { has_backedge = true }
                k += 1
            }
            r += 1
        }
        var need_cfg = false
        r = 0
        while r < n_rpo && !need_cfg {
            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                if m.in_op[iid] == MOP_CALL && m.in_aux_len[iid] >= 1 {
                    let callee = m.in_imm[iid]
                    if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_FREE_PTR) != 0 {
                        let arg0_v = m.aux_a[m.in_aux_start[iid]]
                        if arg0_v >= 0 {
                            let l0 = v2l[arg0_v]
                            if lv_is_zero[l0] == 0 {
                                let fv = lv_to_fv[lv_root[l0]]
                                let def = if arg0_v < m.vreg_def.len() { m.vreg_def[arg0_v] } else { -1 }
                                if has_backedge && (lv_root[l0] != l0 || def < 0 || m.in_bb[def] != bb) {
                                    need_cfg = true; break
                                }
                                if fv >= 0 {
                                    if fv_bb[fv] >= 0 { need_cfg = true; break }
                                    fv_bb[fv] = bb
                                }
                            }
                        }
                    }
                }
                iid = m.in_next[iid]
            }
            r += 1
        }
        if !need_cfg {
            r = 0
            while r < n_rpo && !need_cfg {
                let bb = cfg.rpo[r]
                var saw_free_here = false
                var iid = m.bb_first[bb]
                while iid >= 0 {
                    let op = m.in_op[iid]
                    var is_this_free = false
                    var freed_fv: i64 = -1
                    if op == MOP_CALL && m.in_aux_len[iid] >= 1 {
                        let callee = m.in_imm[iid]
                        if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_FREE_PTR) != 0 {
                            let arg0_v = m.aux_a[m.in_aux_start[iid]]
                            if arg0_v >= 0 {
                                let l0 = v2l[arg0_v]
                                if lv_is_zero[l0] == 0 {
                                    freed_fv = lv_to_fv[lv_root[l0]]
                                    is_this_free = freed_fv >= 0
                                }
                            }
                        }
                    }
                    if !is_this_free {
                        if own_is_mem_deref_op(op) {
                            let va = m.in_a[iid]
                            if va >= 0 {
                                let la = v2l[va]
                                let fv1 = lv_to_fv[lv_root[la]]
                                let fv2 = lv_to_fv[lv_root[lv_derived[la]]]
                                if (fv1 >= 0 && (fv_bb[fv1] != bb || fv_seen_free[fv1] != 0)) ||
                                   (fv2 >= 0 && (fv_bb[fv2] != bb || fv_seen_free[fv2] != 0))
                                {
                                    need_cfg = true; break
                                }
                            }
                        } else if op == MOP_MEMCPY || op == MOP_MEMMOVE || op == MOP_MEMSET {
                            var k: i64 = 0
                            while k < 2 {
                                if k == 1 && op == MOP_MEMSET { break }
                                let av = if k == 0 { m.in_a[iid] } else { m.in_b[iid] }
                                if av >= 0 {
                                    let la = v2l[av]
                                    let fv1 = lv_to_fv[lv_root[la]]
                                    let fv2 = lv_to_fv[lv_root[lv_derived[la]]]
                                    if (fv1 >= 0 && (fv_bb[fv1] != bb || fv_seen_free[fv1] != 0)) ||
                                       (fv2 >= 0 && (fv_bb[fv2] != bb || fv_seen_free[fv2] != 0))
                                    { need_cfg = true; break }
                                }
                                k += 1
                            }
                            if need_cfg { break }
                        } else if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var k: i64 = 0
                            while k < ln {
                                let av = m.aux_a[st + k]
                                if av >= 0 {
                                    let la = v2l[av]
                                    let fv1 = lv_to_fv[lv_root[la]]
                                    let fv2 = lv_to_fv[lv_root[lv_derived[la]]]
                                    if (fv1 >= 0 && (fv_bb[fv1] != bb || fv_seen_free[fv1] != 0)) ||
                                       (fv2 >= 0 && (fv_bb[fv2] != bb || fv_seen_free[fv2] != 0))
                                    {
                                        need_cfg = true; break
                                    }
                                }
                                k += 1
                            }
                            if need_cfg { break }
                        } else if op == MOP_RET && m.in_a[iid] >= 0 {
                            let la = v2l[m.in_a[iid]]
                            let fv1 = lv_to_fv[lv_root[la]]
                            let fv2 = lv_to_fv[lv_root[lv_derived[la]]]
                            if (fv1 >= 0 && (fv_bb[fv1] != bb || fv_seen_free[fv1] != 0)) ||
                               (fv2 >= 0 && (fv_bb[fv2] != bb || fv_seen_free[fv2] != 0))
                            {
                                need_cfg = true; break
                            }
                        } else if op == MOP_PHI {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var k: i64 = 0
                            while k < ln {
                                let av = m.aux_b[st + k]
                                if av >= 0 {
                                    let la = v2l[av]
                                    if lv_to_fv[lv_root[la]] >= 0 || lv_to_fv[lv_root[lv_derived[la]]] >= 0 {
                                        need_cfg = true; break
                                    }
                                }
                                k += 1
                            }
                            if need_cfg { break }
                        }
                    } else {
                        fv_seen_free[freed_fv] = 1
                        saw_free_here = true
                    }
                    iid = m.in_next[iid]
                }
                r += 1
            }
        }
        if !need_cfg { return 0 }
    }

    // Step 2: If any non-nulled freed slots exist, collect vregs that can load
    // or derive from those slots so cross-block uses of loaded dangling pointers
    // are tracked in the bitset too.
    var lv_to_tv = Vec[i64].with_capacity(n_lv)
    i = 0
    while i < n_lv { lv_to_tv.push(-1); i += 1 }
    var n_tv: i64 = 0

    if n_fs > 0 {
        var grow = true
        while grow {
            grow = false
            r = 0
            while r < n_rpo {
                let bb = cfg.rpo[r]
                var iid = m.bb_first[bb]
                while iid >= 0 {
                    let dst = m.in_dst[iid]
                    if dst >= 0 {
                        let ldst = v2l[dst]
                        if lv_to_tv[ldst] < 0 {
                            let op = m.in_op[iid]
                            var hit = false
                            if op == MOP_LOAD && m.in_imm[iid] == 0 {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 && ai_to_fs[lv_alloca[la]] >= 0 {
                                    hit = true
                                }
                            } else if op == MOP_COPY || op == MOP_LEA {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                if la >= 0 && lv_to_tv[la] >= 0 { hit = true }
                            } else if op == MOP_ADD {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                                if (la >= 0 && lv_to_tv[la] >= 0) || (lb >= 0 && lv_to_tv[lb] >= 0) { hit = true }
                            } else if op == MOP_SUB {
                                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                                if la >= 0 && lv_to_tv[la] >= 0 && (lb < 0 || lv_to_tv[lb] < 0) { hit = true }
                            } else if op == MOP_SELECT {
                                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                                let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                                if (lb >= 0 && lv_to_tv[lb] >= 0) || (lc >= 0 && lv_to_tv[lc] >= 0) { hit = true }
                            } else if op == MOP_PHI {
                                let st = m.in_aux_start[iid]
                                let ln = m.in_aux_len[iid]
                                var pi: i64 = 0
                                while pi < ln {
                                    let av = m.aux_b[st + pi]
                                    if av >= 0 && lv_to_tv[v2l[av]] >= 0 { hit = true; break }
                                    pi += 1
                                }
                            }
                            if hit {
                                lv_to_tv[ldst] = n_tv
                                n_tv += 1
                                grow = true
                            }
                        }
                    }
                    iid = m.in_next[iid]
                }
                r += 1
            }
        }
    }

    let fs_base = n_fv
    let tv_base = n_fv + n_fs
    let nbits = n_fv + n_fs + n_tv
    let nwords = (nbits + 63) >> 6
    var out_bits = Vec[i64].zeroed(n_rpo * nwords)
    var cur = Vec[i64].zeroed(nwords)

    // Step 3: Forward CFG dataflow fixpoint.
    var iter: i64 = 0
    var changed = true
    while changed && iter < MAX_DATAFLOW_ITERS {
        changed = false
        iter += 1
        r = 0
        while r < n_rpo {
            bs_zero_range(mut cur, 0, nwords)
            let ps = cfg.pred_start[r]
            let pl = cfg.pred_len[r]
            var k: i64 = 0
            while k < pl {
                let p = cfg.preds[ps + k]
                bs_or_into(mut cur, 0, out_bits, p * nwords, nwords)
                k += 1
            }

            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                let ldst = if dst >= 0 { v2l[dst] } else { -1 }

                // Redefinition of a tracked SSA vreg clears its freed bit (vital for loops).
                if ldst >= 0 {
                    let fvi = lv_to_fv[ldst]
                    if fvi >= 0 { bs_clear(mut cur, 0, fvi) }
                }

                // Update tainted-from-freed-slot vreg bits.
                if ldst >= 0 && lv_to_tv[ldst] >= 0 {
                    let tvi = tv_base + lv_to_tv[ldst]
                    var tv_val: i64 = 0
                    if op == MOP_LOAD && m.in_imm[iid] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                            let fsi = ai_to_fs[lv_alloca[la]]
                            if fsi >= 0 { tv_val = bs_get(cur, 0, fs_base + fsi) }
                        }
                    } else if op == MOP_COPY || op == MOP_LEA {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && lv_to_tv[la] >= 0 { tv_val = bs_get(cur, 0, tv_base + lv_to_tv[la]) }
                    } else if op == MOP_ADD {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        if la >= 0 && lv_to_tv[la] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[la]) != 0 { tv_val = 1 }
                        if lb >= 0 && lv_to_tv[lb] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lb]) != 0 { tv_val = 1 }
                    } else if op == MOP_SUB {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        if la >= 0 && lv_to_tv[la] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[la]) != 0 &&
                            (lb < 0 || lv_to_tv[lb] < 0)
                        {
                            tv_val = 1
                        }
                    } else if op == MOP_SELECT {
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                        if lb >= 0 && lv_to_tv[lb] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lb]) != 0 { tv_val = 1 }
                        if lc >= 0 && lv_to_tv[lc] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lc]) != 0 { tv_val = 1 }
                    } else if op == MOP_PHI {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var pi: i64 = 0
                        while pi < ln {
                            let pbb = m.aux_a[st + pi]
                            let av = m.aux_b[st + pi]
                            let pr = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, pbb)
                            if pr >= 0 && av >= 0 {
                                let lav = v2l[av]
                                if lv_to_tv[lav] >= 0 && bs_get(out_bits, pr * nwords, tv_base + lv_to_tv[lav]) != 0 {
                                    tv_val = 1
                                    break
                                }
                                let fvi = lv_to_fv[lv_derived[lav]]
                                if fvi >= 0 && bs_get(out_bits, pr * nwords, fvi) != 0 {
                                    tv_val = 1
                                    break
                                }
                            }
                            pi += 1
                        }
                    }
                    bs_assign(mut cur, 0, tvi, tv_val)
                }

                // Store into a tracked freed slot re-initializes or nulls it (clears freed bit),
                // unless storing a value that is itself already freed.
                if op == MOP_STORE && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let fsi = ai_to_fs[lv_alloca[la]]
                        if fsi >= 0 {
                            var val_freed: i64 = 0
                            if lb >= 0 && lv_is_zero[lb] == 0 {
                                let rfv = lv_to_fv[lv_derived[lb]]
                                if rfv >= 0 && bs_get(cur, 0, rfv) != 0 { val_freed = 1 }
                                if lv_to_tv[lb] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lb]) != 0 { val_freed = 1 }
                            }
                            bs_assign(mut cur, 0, fs_base + fsi, val_freed)
                        }
                    }
                } else if op == MOP_CALL {
                    let callee = m.in_imm[iid]
                    let ck = if callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    if (ck & OFN_FREE_PTR) != 0 && ln >= 1 {
                        let arg0_v = m.aux_a[st]
                        if arg0_v >= 0 {
                            let l0 = v2l[arg0_v]
                            if lv_is_zero[l0] == 0 {
                                let fvi = lv_to_fv[lv_root[l0]]
                                if fvi >= 0 { bs_set(mut cur, 0, fvi) }
                                let s_ai = lv_from_slot[l0]
                                if s_ai >= 0 {
                                    if !free_nulls_slot.contains(iid) {
                                        let fsi = ai_to_fs[s_ai]
                                        if fsi >= 0 { bs_set(mut cur, 0, fs_base + fsi) }
                                    }
                                } else if lv_alloca[l0] >= 0 && lv_alloca_off[l0] == 0 {
                                    let fsi = ai_to_fs[lv_alloca[l0]]
                                    if fsi >= 0 { bs_set(mut cur, 0, fs_base + fsi) }
                                }
                            }
                        }
                    } else if (ck & OFN_INIT_BUF) != 0 && ln >= 1 {
                        let arg0_v = m.aux_a[st]
                        if arg0_v >= 0 {
                            let l0 = v2l[arg0_v]
                            let fvi = lv_to_fv[lv_root[l0]]
                            if fvi >= 0 { bs_clear(mut cur, 0, fvi) }
                            if lv_alloca[l0] >= 0 {
                                let fsi = ai_to_fs[lv_alloca[l0]]
                                if fsi >= 0 { bs_clear(mut cur, 0, fs_base + fsi) }
                            }
                        }
                    } else {
                        // Passing a local alloca by address to a non-free call may re-initialize it.
                        var ai_idx: i64 = 0
                        while ai_idx < ln {
                            let av = m.aux_a[st + ai_idx]
                            if av >= 0 {
                                let lav = v2l[av]
                                if lv_alloca[lav] >= 0 && lv_alloca_off[lav] == 0 {
                                    let fsi = ai_to_fs[lv_alloca[lav]]
                                    if fsi >= 0 { bs_clear(mut cur, 0, fs_base + fsi) }
                                }
                            }
                            ai_idx += 1
                        }
                    }
                }
                iid = m.in_next[iid]
            }

            if bs_copy_check_changed(mut out_bits, r * nwords, cur, 0, nwords) {
                changed = true
            }
            r += 1
        }
    }

    // Step 4: Final verification pass over converged CFG states.
    var errs: i64 = 0
    r = 0
    while r < n_rpo {
        bs_zero_range(mut cur, 0, nwords)
        let ps = cfg.pred_start[r]
        let pl = cfg.pred_len[r]
        var k: i64 = 0
        while k < pl {
            let p = cfg.preds[ps + k]
            bs_or_into(mut cur, 0, out_bits, p * nwords, nwords)
            k += 1
        }

        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            let op = m.in_op[iid]
            let dst = m.in_dst[iid]
            let ldst = if dst >= 0 { v2l[dst] } else { -1 }

            // Check uses BEFORE side effects of `iid`.
            if own_is_mem_deref_op(op) {
                let av = m.in_a[iid]
                if av >= 0 {
                    let la = v2l[av]
                    let is_direct_slot_rw = (op == MOP_LOAD || op == MOP_STORE) &&
                        m.in_imm[iid] == 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0
                    var uaf = false
                    let fvi = lv_to_fv[lv_derived[la]]
                    if fvi >= 0 && bs_get(cur, 0, fvi) != 0 { uaf = true }
                    if !is_direct_slot_rw && lv_to_tv[la] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[la]) != 0 { uaf = true }
                    if uaf {
                        errs += 1
                        own_emit_diag(
                            "mir_use_after_free",
                            str.concat("use of freed heap memory in function `", str.concat(fname, "`")),
                            "do not dereference a pointer after freeing it or re-initialize the slot before reuse",
                            mut out_msgs,
                            emit_diags
                        )
                    }
                }
            } else if op == MOP_MEMCPY || op == MOP_MEMMOVE || op == MOP_MEMSET {
                var check_v = m.in_a[iid]
                var pass_m: i64 = 0
                while pass_m < 2 {
                    if pass_m == 1 {
                        if op == MOP_MEMSET { break }
                        check_v = m.in_b[iid]
                    }
                    if check_v >= 0 {
                        let lv = v2l[check_v]
                        let fvi = lv_to_fv[lv_derived[lv]]
                        let bad = (fvi >= 0 && bs_get(cur, 0, fvi) != 0) ||
                            (lv_to_tv[lv] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lv]) != 0)
                        if bad {
                            errs += 1
                            own_emit_diag(
                                "mir_use_after_free",
                                str.concat("memory transfer on freed pointer in function `", str.concat(fname, "`")),
                                "ensure memory buffers remain live across copy/fill operations",
                                mut out_msgs,
                                emit_diags
                            )
                        }
                    }
                    pass_m += 1
                }
            } else if op == MOP_RET {
                let rv = m.in_a[iid]
                if rv >= 0 {
                    let lrv = v2l[rv]
                    let fvi = lv_to_fv[lv_derived[lrv]]
                    let bad = (fvi >= 0 && bs_get(cur, 0, fvi) != 0) ||
                        (lv_to_tv[lrv] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lrv]) != 0)
                    if bad {
                        errs += 1
                        own_emit_diag(
                            "mir_use_after_free",
                            str.concat("returning freed pointer from function `", str.concat(fname, "`")),
                            "do not free a value before returning it",
                            mut out_msgs,
                            emit_diags
                        )
                    }
                }
            } else if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
                let callee = m.in_imm[iid]
                let ck = if (op == MOP_CALL || op == MOP_TAILCALL) && callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                let st = m.in_aux_start[iid]
                let ln = m.in_aux_len[iid]
                if (ck & OFN_FREE_PTR) != 0 && ln >= 1 {
                    let arg0_v = m.aux_a[st]
                    if arg0_v >= 0 {
                        let l0 = v2l[arg0_v]
                        if lv_is_zero[l0] == 0 {
                            var dfree = false
                            let fvi = lv_to_fv[lv_root[l0]]
                            if fvi >= 0 && bs_get(cur, 0, fvi) != 0 { dfree = true }
                            if lv_to_tv[l0] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[l0]) != 0 { dfree = true }
                            if lv_alloca[l0] >= 0 && lv_alloca_off[l0] == 0 {
                                let fsi = ai_to_fs[lv_alloca[l0]]
                                if fsi >= 0 && bs_get(cur, 0, fs_base + fsi) != 0 { dfree = true }
                            }
                            if dfree {
                                errs += 1
                                own_emit_diag(
                                    "mir_double_free",
                                    str.concat("double free of heap pointer in function `", str.concat(fname, "`")),
                                    "free each allocation at most once along every control-flow path",
                                    mut out_msgs,
                                    emit_diags
                                )
                            }
                        }
                    }
                } else if (ck & OFN_INIT_BUF) == 0 {
                    var ai_idx: i64 = 0
                    while ai_idx < ln {
                        let av = m.aux_a[st + ai_idx]
                        if av >= 0 {
                            let lav = v2l[av]
                            let fvi = lv_to_fv[lv_derived[lav]]
                            let bad = (fvi >= 0 && bs_get(cur, 0, fvi) != 0) ||
                                (lv_to_tv[lav] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lav]) != 0)
                            if bad {
                                errs += 1
                                own_emit_diag(
                                    "mir_use_after_free",
                                    str.concat("passing freed pointer to call in function `", str.concat(fname, "`")),
                                    "do not pass a value after freeing it",
                                    mut out_msgs,
                                    emit_diags
                                )
                            }
                        }
                        ai_idx += 1
                    }
                }
            }

            // Apply identical transfer update as fixpoint loop.
            if ldst >= 0 {
                let fvi = lv_to_fv[ldst]
                if fvi >= 0 { bs_clear(mut cur, 0, fvi) }
            }
            if ldst >= 0 && lv_to_tv[ldst] >= 0 {
                let tvi = tv_base + lv_to_tv[ldst]
                var tv_val: i64 = 0
                if op == MOP_LOAD && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let fsi = ai_to_fs[lv_alloca[la]]
                        if fsi >= 0 { tv_val = bs_get(cur, 0, fs_base + fsi) }
                    }
                } else if op == MOP_COPY || op == MOP_LEA {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_to_tv[la] >= 0 { tv_val = bs_get(cur, 0, tv_base + lv_to_tv[la]) }
                } else if op == MOP_ADD {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lv_to_tv[la] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[la]) != 0 { tv_val = 1 }
                    if lb >= 0 && lv_to_tv[lb] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lb]) != 0 { tv_val = 1 }
                } else if op == MOP_SUB {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lv_to_tv[la] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[la]) != 0 &&
                        (lb < 0 || lv_to_tv[lb] < 0)
                    {
                        tv_val = 1
                    }
                } else if op == MOP_SELECT {
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                    if lb >= 0 && lv_to_tv[lb] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lb]) != 0 { tv_val = 1 }
                    if lc >= 0 && lv_to_tv[lc] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lc]) != 0 { tv_val = 1 }
                } else if op == MOP_PHI {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var pi: i64 = 0
                    while pi < ln {
                        let pbb = m.aux_a[st + pi]
                        let av = m.aux_b[st + pi]
                        let pr = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, pbb)
                        if pr >= 0 && av >= 0 {
                            let lav = v2l[av]
                            if lv_to_tv[lav] >= 0 && bs_get(out_bits, pr * nwords, tv_base + lv_to_tv[lav]) != 0 {
                                tv_val = 1
                                break
                            }
                            let fvi = lv_to_fv[lv_derived[lav]]
                            if fvi >= 0 && bs_get(out_bits, pr * nwords, fvi) != 0 {
                                tv_val = 1
                                break
                            }
                        }
                        pi += 1
                    }
                }
                bs_assign(mut cur, 0, tvi, tv_val)
            }
            if op == MOP_STORE && m.in_imm[iid] == 0 {
                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                    let fsi = ai_to_fs[lv_alloca[la]]
                    if fsi >= 0 {
                        var val_freed: i64 = 0
                        if lb >= 0 && lv_is_zero[lb] == 0 {
                            let rfv = lv_to_fv[lv_derived[lb]]
                            if rfv >= 0 && bs_get(cur, 0, rfv) != 0 { val_freed = 1 }
                            if lv_to_tv[lb] >= 0 && bs_get(cur, 0, tv_base + lv_to_tv[lb]) != 0 { val_freed = 1 }
                        }
                        bs_assign(mut cur, 0, fs_base + fsi, val_freed)
                    }
                }
            } else if op == MOP_CALL {
                let callee = m.in_imm[iid]
                let ck = if callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                let st = m.in_aux_start[iid]
                let ln = m.in_aux_len[iid]
                if (ck & OFN_FREE_PTR) != 0 && ln >= 1 {
                    let arg0_v = m.aux_a[st]
                    if arg0_v >= 0 {
                        let l0 = v2l[arg0_v]
                        if lv_is_zero[l0] == 0 {
                            let fvi = lv_to_fv[lv_root[l0]]
                            if fvi >= 0 { bs_set(mut cur, 0, fvi) }
                            let s_ai = lv_from_slot[l0]
                            if s_ai >= 0 {
                                if !free_nulls_slot.contains(iid) {
                                    let fsi = ai_to_fs[s_ai]
                                    if fsi >= 0 { bs_set(mut cur, 0, fs_base + fsi) }
                                }
                            } else if lv_alloca[l0] >= 0 && lv_alloca_off[l0] == 0 {
                                let fsi = ai_to_fs[lv_alloca[l0]]
                                if fsi >= 0 { bs_set(mut cur, 0, fs_base + fsi) }
                            }
                        }
                    }
                } else if (ck & OFN_INIT_BUF) != 0 && ln >= 1 {
                    let arg0_v = m.aux_a[st]
                    if arg0_v >= 0 {
                        let l0 = v2l[arg0_v]
                        let fvi = lv_to_fv[lv_root[l0]]
                        if fvi >= 0 { bs_clear(mut cur, 0, fvi) }
                        if lv_alloca[l0] >= 0 {
                            let fsi = ai_to_fs[lv_alloca[l0]]
                            if fsi >= 0 { bs_clear(mut cur, 0, fs_base + fsi) }
                        }
                    }
                } else {
                    var ai_idx: i64 = 0
                    while ai_idx < ln {
                        let av = m.aux_a[st + ai_idx]
                        if av >= 0 {
                            let lav = v2l[av]
                            if lv_alloca[lav] >= 0 && lv_alloca_off[lav] == 0 {
                                let fsi = ai_to_fs[lv_alloca[lav]]
                                if fsi >= 0 { bs_clear(mut cur, 0, fs_base + fsi) }
                            }
                        }
                        ai_idx += 1
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
    errs
}

// ===========================================================================
// 6. Check (c): Container Borrow Invalidation on MIR CFG
// ===========================================================================

const CK_ALLOCA: i64 = 1
const CK_ARG: i64    = 2
const CK_HEAP: i64   = 3
const CK_SLOT: i64   = 4
const CK_FIELD: i64  = 5

fn own_intern_ckey(mut tbl: HashMap, mut next_id: Vec[i64], kind: i64, a: i64, b: i64) -> i64 {
    let packed = (kind << 56) | ((a & 0xFFFFFFF) << 28) | (b & 0xFFFFFFF)
    let ex = tbl.get_or(packed, -1)
    if ex >= 0 { return ex }
    let id = next_id[0]
    next_id[0] = id + 1
    tbl.insert(packed, id)
    id
}

fn own_check_container_borrows(
    m: MirMod,
    fname: str,
    cfg: MirFastCfg,
    bb_epoch: Vec[i64],
    bb_rpo: Vec[i64],
    fn_kind: Vec[i64],
    fn_ret_param_mask: Vec[i64],
    v2l: Vec[i64],
    n_lv: i64,
    n_allocas: i64,
    lv_alloca: Vec[i64],
    lv_alloca_off: Vec[i64],
    lv_is_zero: Vec[i64],
    mut out_msgs: StrVec,
    emit_diags: bool,
    force_cfg: bool,
) -> i64 {
    let n_rpo = cfg.n_rpo

    // Step 1: Fast 1-pass resolution of direct container identities (`ALLOCA`,
    // `ARG`, `CALL`, `COPY`, single-def `LOAD [alloca + 0]`) without touching
    // `ckey_tbl`. Fall back to the full 3-pass `CK_FIELD` resolver only if any
    // `OFN_VEC_REALLOC` call passes a field-loaded or multi-stored container.
    var lv_ckey = Vec[i64].with_capacity(n_lv)
    var i: i64 = 0
    while i < n_lv { lv_ckey.push(-1); i += 1 }

    var slot_ckey = Vec[i64].with_capacity(n_allocas)
    var slot_ckey_multi = Vec[i64].zeroed(n_allocas)
    var slot_loaded = Vec[i64].zeroed(n_allocas)
    var slot_dirty = Vec[i64].zeroed(n_allocas)
    i = 0
    while i < n_allocas { slot_ckey.push(-1); i += 1 }

    var need_slow_ckey = false
    var r: i64 = 0
    while r < n_rpo {
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            let op = m.in_op[iid]
            let dst = m.in_dst[iid]
            let ldst = if dst >= 0 { v2l[dst] } else { -1 }

            if op == MOP_ALLOCA && ldst >= 0 {
                lv_ckey[ldst] = (1 << 52) | lv_alloca[ldst]
            } else if op == MOP_ARG && ldst >= 0 {
                lv_ckey[ldst] = (2 << 52) | (m.in_imm[iid] & 0xFFFFFFFF)
            } else if (op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT) && ldst >= 0 {
                let ty = m.in_ty[iid]
                if ty == MT_PTR || ty == MT_I64 {
                    lv_ckey[ldst] = (3 << 52) | iid
                }
            } else if op == MOP_COPY && ldst >= 0 {
                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                if la >= 0 && lv_ckey[la] >= 0 { lv_ckey[ldst] = lv_ckey[la] }
            } else if op == MOP_STORE && m.in_imm[iid] == 0 {
                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 && lb >= 0 && lv_is_zero[lb] == 0 {
                    let ai = lv_alloca[la]
                    let ck = lv_ckey[lb]
                    if ck >= 0 {
                        if slot_ckey[ai] < 0 {
                            slot_ckey[ai] = ck
                            if slot_loaded[ai] != 0 { slot_dirty[ai] = 1 }
                        } else if slot_ckey[ai] != ck && slot_ckey_multi[ai] == 0 {
                            slot_ckey_multi[ai] = 1
                            if slot_loaded[ai] != 0 { slot_dirty[ai] = 1 }
                        }
                    } else if slot_ckey_multi[ai] == 0 {
                        slot_ckey_multi[ai] = 1
                        if slot_loaded[ai] != 0 { slot_dirty[ai] = 1 }
                    }
                }
            } else if op == MOP_LOAD && ldst >= 0 && m.in_imm[iid] == 0 {
                let ty = m.in_ty[iid]
                if ty == MT_PTR || ty == MT_I64 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let ai = lv_alloca[la]
                        slot_loaded[ai] = 1
                        if slot_ckey_multi[ai] == 0 && slot_ckey[ai] >= 0 {
                            lv_ckey[ldst] = slot_ckey[ai]
                        } else {
                            lv_ckey[ldst] = (4 << 52) | ai
                        }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    // Check if any `OFN_VEC_REALLOC` call passes a `CK_FIELD` load (non-alloca MOP_LOAD)
    // or reads a slot whose identity changed after an earlier load in RPO.
    r = 0
    while r < n_rpo && !need_slow_ckey {
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            if m.in_op[iid] == MOP_CALL && m.in_aux_len[iid] >= 1 {
                let callee = m.in_imm[iid]
                if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_VEC_REALLOC) != 0 {
                    let arg0_v = m.aux_a[m.in_aux_start[iid]]
                    if arg0_v >= 0 {
                        let l0 = v2l[arg0_v]
                        let ck = lv_ckey[l0]
                        if ck < 0 {
                            var v = arg0_v
                            var hops: i64 = 0
                            while hops < 4 && v >= 0 && v < m.vreg_def.len() {
                                let d = m.vreg_def[v]
                                if d < 0 { break }
                                let dop = m.in_op[d]
                                if dop == MOP_COPY { v = m.in_a[d]; hops += 1 }
                                else {
                                    if dop == MOP_LOAD {
                                        let base_v = m.in_a[d]
                                        let bd = if base_v >= 0 && base_v < m.vreg_def.len() { m.vreg_def[base_v] } else { -1 }
                                        if bd < 0 || m.in_op[bd] != MOP_CONST_GLOBAL {
                                            need_slow_ckey = true
                                        }
                                    }
                                    break
                                }
                            }
                        } else if (ck >> 52) == 4 {
                            let ai = ck & 0xFFFFFFFFFFFFF
                            if ai >= 0 && ai < n_allocas && (slot_dirty[ai] != 0 || (slot_ckey_multi[ai] != 0 && slot_ckey[ai] < 0)) {
                                need_slow_ckey = true
                            }
                        } else {
                            // Also check if `arg0_v` was loaded from a slot that became dirty later.
                            let d0 = if arg0_v < m.vreg_def.len() { m.vreg_def[arg0_v] } else { -1 }
                            if d0 >= 0 && m.in_op[d0] == MOP_LOAD && m.in_imm[d0] == 0 {
                                let la0 = if m.in_a[d0] >= 0 { v2l[m.in_a[d0]] } else { -1 }
                                if la0 >= 0 && lv_alloca[la0] >= 0 && slot_dirty[lv_alloca[la0]] != 0 {
                                    need_slow_ckey = true
                                }
                            }
                        }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    if need_slow_ckey {
        var ckey_tbl = HashMap.with_capacity(8)
        var ckey_next = Vec[i64].with_capacity(1)
        ckey_next.push(0)
        i = 0
        while i < n_lv { lv_ckey[i] = -1; i += 1 }
        i = 0
        while i < n_allocas { slot_ckey[i] = -1; slot_ckey_multi[i] = 0; i += 1 }

        var pass_c: i64 = 0
        while pass_c < 3 {
            var pass_changed = false
            r = 0
            while r < n_rpo {
                let bb = cfg.rpo[r]
                var iid = m.bb_first[bb]
                while iid >= 0 {
                    let op = m.in_op[iid]
                    let dst = m.in_dst[iid]
                    let ldst = if dst >= 0 { v2l[dst] } else { -1 }

                    if pass_c == 0 && op == MOP_ALLOCA && ldst >= 0 {
                        lv_ckey[ldst] = (1 << 52) | lv_alloca[ldst]
                    } else if pass_c == 0 && op == MOP_ARG && ldst >= 0 {
                        lv_ckey[ldst] = (2 << 52) | (m.in_imm[iid] & 0xFFFFFFFF)
                    } else if pass_c == 0 && (op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT) && ldst >= 0 {
                        let ty = m.in_ty[iid]
                        if ty == MT_PTR || ty == MT_I64 {
                            lv_ckey[ldst] = (3 << 52) | iid
                        }
                    } else if op == MOP_COPY && ldst >= 0 && lv_ckey[ldst] < 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 && lv_ckey[la] >= 0 { lv_ckey[ldst] = lv_ckey[la]; pass_changed = true }
                    } else if op == MOP_STORE && m.in_imm[iid] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 && lb >= 0 && lv_is_zero[lb] == 0 {
                            let ai = lv_alloca[la]
                            let ck = lv_ckey[lb]
                            if ck >= 0 {
                                if slot_ckey[ai] < 0 {
                                    slot_ckey[ai] = ck
                                    pass_changed = true
                                } else if slot_ckey[ai] != ck && slot_ckey_multi[ai] == 0 {
                                    slot_ckey_multi[ai] = 1
                                    pass_changed = true
                                }
                            } else if slot_ckey_multi[ai] == 0 {
                                slot_ckey_multi[ai] = 1
                                pass_changed = true
                            }
                        }
                    } else if op == MOP_LOAD && ldst >= 0 && pass_c > 0 && lv_ckey[ldst] < 0 {
                        let ty = m.in_ty[iid]
                        if ty == MT_PTR || ty == MT_I64 {
                            let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                            if la >= 0 {
                                if lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 && m.in_imm[iid] == 0 {
                                    let ai = lv_alloca[la]
                                    if slot_ckey_multi[ai] == 0 && slot_ckey[ai] >= 0 {
                                        lv_ckey[ldst] = slot_ckey[ai]
                                    } else {
                                        lv_ckey[ldst] = (4 << 52) | ai
                                    }
                                    pass_changed = true
                                } else if lv_ckey[la] >= 0 && m.in_imm[iid] >= 0 {
                                    lv_ckey[ldst] = (5 << 52) | own_intern_ckey(mut ckey_tbl, mut ckey_next, CK_FIELD, lv_ckey[la], m.in_imm[iid])
                                    pass_changed = true
                                }
                            }
                        }
                    }
                    iid = m.in_next[iid]
                }
                r += 1
            }
            if pass_c > 0 && !pass_changed { break }
            pass_c += 1
        }
    }

    // Step 2: Register ONLY containers actually passed as arg 0 to a realloc/free routine.
    var ckey_to_cid = HashMap.with_capacity(16)
    var n_conts: i64 = 0
    r = 0
    while r < n_rpo {
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            if m.in_op[iid] == MOP_CALL && m.in_aux_len[iid] >= 1 {
                let callee = m.in_imm[iid]
                if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_VEC_REALLOC) != 0 {
                    let arg0_v = m.aux_a[m.in_aux_start[iid]]
                    if arg0_v >= 0 {
                        let ck = lv_ckey[v2l[arg0_v]]
                        if ck >= 0 && !ckey_to_cid.contains(ck) && n_conts < MAX_TRACKED_CONTS {
                            ckey_to_cid.insert(ck, n_conts)
                            n_conts += 1
                        }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    if n_conts == 0 { return 0 }

    // Step 3: Propagate buffer-borrow masks (`load [cid + 0]` -> COPY/LEA/ADD/SUB/PHI/SELECT/slot).
    var lv_bmask = Vec[i64].zeroed(n_lv)
    var lv_is_buf_load = Vec[i64].zeroed(n_lv)
    var slot_bmask = Vec[i64].zeroed(n_allocas)

    var grow = true
    var g_iter: i64 = 0
    var any_bv = false
    var any_bs = false
    while grow && g_iter < MAX_DATAFLOW_ITERS {
        grow = false
        g_iter += 1
        var saw_phi = false
        var slot_changed = false
        r = 0
        while r < n_rpo {
            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                let ldst = if dst >= 0 { v2l[dst] } else { -1 }

                if op == MOP_LOAD && ldst >= 0 && m.in_imm[iid] == 0 {
                    let ty = m.in_ty[iid]
                    if ty == MT_PTR || ty == MT_I64 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        if la >= 0 {
                            let ck = lv_ckey[la]
                            let cid = if ck >= 0 { ckey_to_cid.get_or(ck, -1) } else { -1 }
                            if cid >= 0 {
                                let nm = lv_bmask[ldst] | (1 << cid)
                                if nm != lv_bmask[ldst] || lv_is_buf_load[ldst] == 0 {
                                    lv_bmask[ldst] = nm
                                    lv_is_buf_load[ldst] = 1
                                    any_bv = true
                                    grow = true
                                }
                            } else if lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                                let sm = slot_bmask[lv_alloca[la]]
                                if sm != 0 {
                                    let nm = lv_bmask[ldst] | sm
                                    if nm != lv_bmask[ldst] {
                                        lv_bmask[ldst] = nm
                                        any_bv = true
                                        grow = true
                                    }
                                }
                            }
                        }
                    }
                } else if (op == MOP_COPY || op == MOP_LEA) && ldst >= 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_bmask[la] != 0 {
                        let nm = lv_bmask[ldst] | lv_bmask[la]
                        if nm != lv_bmask[ldst] { lv_bmask[ldst] = nm; any_bv = true; grow = true }
                    }
                } else if op == MOP_ADD && ldst >= 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let mm = (if la >= 0 { lv_bmask[la] } else { 0 }) | (if lb >= 0 { lv_bmask[lb] } else { 0 })
                    if mm != 0 {
                        let nm = lv_bmask[ldst] | mm
                        if nm != lv_bmask[ldst] { lv_bmask[ldst] = nm; any_bv = true; grow = true }
                    }
                } else if op == MOP_SUB && ldst >= 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let ma = if la >= 0 { lv_bmask[la] } else { 0 }
                    let mb = if lb >= 0 { lv_bmask[lb] } else { 0 }
                    if ma != 0 && mb == 0 {
                        let nm = lv_bmask[ldst] | ma
                        if nm != lv_bmask[ldst] { lv_bmask[ldst] = nm; any_bv = true; grow = true }
                    }
                } else if op == MOP_SELECT && ldst >= 0 {
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                    let mm = (if lb >= 0 { lv_bmask[lb] } else { 0 }) | (if lc >= 0 { lv_bmask[lc] } else { 0 })
                    if mm != 0 {
                        let nm = lv_bmask[ldst] | mm
                        if nm != lv_bmask[ldst] { lv_bmask[ldst] = nm; any_bv = true; grow = true }
                    }
                } else if op == MOP_PHI && ldst >= 0 {
                    saw_phi = true
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var mm: i64 = 0
                    var pi: i64 = 0
                    while pi < ln {
                        let av = m.aux_b[st + pi]
                        if av >= 0 { mm = mm | lv_bmask[v2l[av]] }
                        pi += 1
                    }
                    if mm != 0 {
                        let nm = lv_bmask[ldst] | mm
                        if nm != lv_bmask[ldst] { lv_bmask[ldst] = nm; any_bv = true; grow = true }
                    }
                } else if op == MOP_CALL && ldst >= 0 {
                    let callee = m.in_imm[iid]
                    if callee >= 0 && callee < fn_ret_param_mask.len() {
                        let pm = fn_ret_param_mask[callee]
                        if pm != 0 {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var mm: i64 = 0
                            var ak: i64 = 0
                            while ak < ln && ak < 62 {
                                if ((pm >> ak) & 1) != 0 {
                                    let av = m.aux_a[st + ak]
                                    if av >= 0 { mm = mm | lv_bmask[v2l[av]] }
                                }
                                ak += 1
                            }
                            if mm != 0 {
                                let nm = lv_bmask[ldst] | mm
                                if nm != lv_bmask[ldst] { lv_bmask[ldst] = nm; any_bv = true; grow = true }
                            }
                        }
                    }
                } else if op == MOP_STORE && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 && lb >= 0 && lv_bmask[lb] != 0 {
                        let ai = lv_alloca[la]
                        let nm = slot_bmask[ai] | lv_bmask[lb]
                        if nm != slot_bmask[ai] { slot_bmask[ai] = nm; any_bs = true; slot_changed = true; grow = true }
                    }
                }
                iid = m.in_next[iid]
            }
            r += 1
        }
        if !saw_phi && !slot_changed { break }
    }

    if !any_bv { return 0 }

    // Fast path BEFORE allocating `lv_to_bv`/`bv_mask`/`ai_to_bs`:
    // when no buffer borrow is stored in a stack slot (`!any_bs`), if every
    // buffer-derived vreg is only used within its own defining BB and never
    // after a realloc call in that BB, no borrow can ever be invalidated!
    if !any_bs && !force_cfg {
        var need_cfg = false
        r = 0
        while r < n_rpo && !need_cfg {
            let bb = cfg.rpo[r]
            var saw_realloc = false
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                if op == MOP_CALL {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    while k < ln {
                        let av = m.aux_a[st + k]
                        if av >= 0 && lv_bmask[v2l[av]] != 0 {
                            let d = if av < m.vreg_def.len() { m.vreg_def[av] } else { -1 }
                            if d < 0 || m.in_bb[d] != bb || saw_realloc { need_cfg = true; break }
                        }
                        k += 1
                    }
                    if need_cfg { break }
                    let callee = m.in_imm[iid]
                    if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_VEC_REALLOC) != 0 {
                        saw_realloc = true
                    }
                } else if own_is_mem_deref_op(op) {
                    let va = m.in_a[iid]
                    if va >= 0 && lv_bmask[v2l[va]] != 0 {
                        let d = if va < m.vreg_def.len() { m.vreg_def[va] } else { -1 }
                        if d < 0 || m.in_bb[d] != bb || saw_realloc { need_cfg = true; break }
                    }
                } else if op == MOP_COPY || op == MOP_LEA || op == MOP_ADD || op == MOP_SUB || op == MOP_SELECT {
                    var k: i64 = if op == MOP_SELECT { 1 } else { 0 }
                    let count = if op == MOP_COPY { 1 } else if op == MOP_SELECT { 3 } else { 2 }
                    while k < count {
                        let av = if k == 0 { m.in_a[iid] } else if k == 1 { m.in_b[iid] } else { m.in_c[iid] }
                        if av >= 0 && lv_bmask[v2l[av]] != 0 {
                            let d = if av < m.vreg_def.len() { m.vreg_def[av] } else { -1 }
                            if d < 0 || m.in_bb[d] != bb || saw_realloc { need_cfg = true; break }
                        }
                        k += 1
                    }
                    if need_cfg { break }
                } else if op == MOP_MEMCPY || op == MOP_MEMMOVE || op == MOP_MEMSET {
                    var k: i64 = 0
                    while k < 2 {
                        if k == 1 && op == MOP_MEMSET { break }
                        let av = if k == 0 { m.in_a[iid] } else { m.in_b[iid] }
                        if av >= 0 && lv_bmask[v2l[av]] != 0 {
                            let d = if av < m.vreg_def.len() { m.vreg_def[av] } else { -1 }
                            if d < 0 || m.in_bb[d] != bb || saw_realloc { need_cfg = true; break }
                        }
                        k += 1
                    }
                    if need_cfg { break }
                } else if op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    while k < ln {
                        let av = m.aux_a[st + k]
                        if av >= 0 && lv_bmask[v2l[av]] != 0 {
                            let d = if av < m.vreg_def.len() { m.vreg_def[av] } else { -1 }
                            if d < 0 || m.in_bb[d] != bb || saw_realloc { need_cfg = true; break }
                        }
                        k += 1
                    }
                    if need_cfg { break }
                } else if op == MOP_RET && m.in_a[iid] >= 0 {
                    let va = m.in_a[iid]
                    if lv_bmask[v2l[va]] != 0 {
                        let d = if va < m.vreg_def.len() { m.vreg_def[va] } else { -1 }
                        if d < 0 || m.in_bb[d] != bb || saw_realloc { need_cfg = true; break }
                    }
                } else if op == MOP_PHI {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    while k < ln {
                        let av = m.aux_b[st + k]
                        if av >= 0 && lv_bmask[v2l[av]] != 0 { need_cfg = true; break }
                        k += 1
                    }
                    if need_cfg { break }
                }
                iid = m.in_next[iid]
            }
            r += 1
        }
        if !need_cfg { return 0 }
    }

    // Step 4: Index only buffer-derived vregs and borrow-holding slots.
    var lv_to_bv = Vec[i64].with_capacity(n_lv)
    var bv_mask = Vec[i64].with_capacity(16)
    i = 0
    while i < n_lv {
        if lv_bmask[i] != 0 {
            lv_to_bv.push(bv_mask.len())
            bv_mask.push(lv_bmask[i])
        } else {
            lv_to_bv.push(-1)
        }
        i += 1
    }
    let n_bv = bv_mask.len()
    if n_bv == 0 { return 0 }

    var ai_to_bs = Vec[i64].with_capacity(n_allocas)
    var bs_mask = Vec[i64].with_capacity(8)
    i = 0
    while i < n_allocas {
        if slot_bmask[i] != 0 {
            ai_to_bs.push(bs_mask.len())
            bs_mask.push(slot_bmask[i])
        } else {
            ai_to_bs.push(-1)
        }
        i += 1
    }
    let n_bs = bs_mask.len()

    let bs_inv_base = n_bv
    let bs_act_base = n_bv + n_bs
    let nbits = n_bv + n_bs * 2
    let nwords = (nbits + 63) >> 6

    // Precompute per-container invalidation masks for `bv` bits (O(1) OR on grow/free).
    var cid_bv_inv = Vec[i64].zeroed(n_conts * nwords)
    var bvi: i64 = 0
    while bvi < n_bv {
        let bm = bv_mask[bvi]
        var cid: i64 = 0
        while cid < n_conts {
            if (bm & (1 << cid)) != 0 {
                bs_set(mut cid_bv_inv, cid * nwords, bvi)
            }
            cid += 1
        }
        bvi += 1
    }

    var out_bits = Vec[i64].zeroed(n_rpo * nwords)
    var cur = Vec[i64].zeroed(nwords)

    // Step 5: Forward CFG dataflow fixpoint.
    var iter: i64 = 0
    var changed = true
    while changed && iter < MAX_DATAFLOW_ITERS {
        changed = false
        iter += 1
        r = 0
        while r < n_rpo {
            bs_zero_range(mut cur, 0, nwords)
            let ps = cfg.pred_start[r]
            let pl = cfg.pred_len[r]
            var k: i64 = 0
            while k < pl {
                let p = cfg.preds[ps + k]
                bs_or_into(mut cur, 0, out_bits, p * nwords, nwords)
                k += 1
            }

            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                let ldst = if dst >= 0 { v2l[dst] } else { -1 }

                if ldst >= 0 && lv_to_bv[ldst] >= 0 {
                    let dbv = lv_to_bv[ldst]
                    if lv_is_buf_load[ldst] != 0 {
                        // Fresh load of current container data buffer -> VALID!
                        bs_clear(mut cur, 0, dbv)
                    } else if op == MOP_LOAD && m.in_imm[iid] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        var iv: i64 = 0
                        if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                            let bsi = ai_to_bs[lv_alloca[la]]
                            if bsi >= 0 { iv = bs_get(cur, 0, bs_inv_base + bsi) }
                        }
                        bs_assign(mut cur, 0, dbv, iv)
                    } else if op == MOP_COPY || op == MOP_LEA {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let iv = if la >= 0 && lv_to_bv[la] >= 0 { bs_get(cur, 0, lv_to_bv[la]) } else { 0 }
                        bs_assign(mut cur, 0, dbv, iv)
                    } else if op == MOP_ADD {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        let iv = (if la >= 0 && lv_to_bv[la] >= 0 { bs_get(cur, 0, lv_to_bv[la]) } else { 0 }) |
                            (if lb >= 0 && lv_to_bv[lb] >= 0 { bs_get(cur, 0, lv_to_bv[lb]) } else { 0 })
                        bs_assign(mut cur, 0, dbv, iv)
                    } else if op == MOP_SUB {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let iv = if la >= 0 && lv_to_bv[la] >= 0 { bs_get(cur, 0, lv_to_bv[la]) } else { 0 }
                        bs_assign(mut cur, 0, dbv, iv)
                    } else if op == MOP_SELECT {
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                        let iv = (if lb >= 0 && lv_to_bv[lb] >= 0 { bs_get(cur, 0, lv_to_bv[lb]) } else { 0 }) |
                            (if lc >= 0 && lv_to_bv[lc] >= 0 { bs_get(cur, 0, lv_to_bv[lc]) } else { 0 })
                        bs_assign(mut cur, 0, dbv, iv)
                    } else if op == MOP_PHI {
                        // Path-sensitive PHI merge: inspect each incoming value in its predecessor's out-state!
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var iv: i64 = 0
                        var pi: i64 = 0
                        while pi < ln {
                            let pbb = m.aux_a[st + pi]
                            let av = m.aux_b[st + pi]
                            let pr = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, pbb)
                            if pr >= 0 && av >= 0 {
                                let abv = lv_to_bv[v2l[av]]
                                if abv >= 0 && bs_get(out_bits, pr * nwords, abv) != 0 {
                                    iv = 1
                                    break
                                }
                            }
                            pi += 1
                        }
                        bs_assign(mut cur, 0, dbv, iv)
                    } else if op == MOP_CALL {
                        let callee = m.in_imm[iid]
                        var iv: i64 = 0
                        if callee >= 0 && callee < fn_ret_param_mask.len() {
                            let pm = fn_ret_param_mask[callee]
                            if pm != 0 {
                                let st = m.in_aux_start[iid]
                                let ln = m.in_aux_len[iid]
                                var ak: i64 = 0
                                while ak < ln && ak < 62 {
                                    if ((pm >> ak) & 1) != 0 {
                                        let av = m.aux_a[st + ak]
                                        if av >= 0 {
                                            let abv = lv_to_bv[v2l[av]]
                                            if abv >= 0 && bs_get(cur, 0, abv) != 0 { iv = 1; break }
                                        }
                                    }
                                    ak += 1
                                }
                            }
                        }
                        bs_assign(mut cur, 0, dbv, iv)
                    }
                }

                if op == MOP_STORE && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let bsi = ai_to_bs[lv_alloca[la]]
                        if bsi >= 0 {
                            if lb >= 0 && lv_to_bv[lb] >= 0 {
                                bs_set(mut cur, 0, bs_act_base + bsi)
                                bs_assign(mut cur, 0, bs_inv_base + bsi, bs_get(cur, 0, lv_to_bv[lb]))
                            } else {
                                bs_clear(mut cur, 0, bs_act_base + bsi)
                                bs_clear(mut cur, 0, bs_inv_base + bsi)
                            }
                        }
                    }
                } else if op == MOP_CALL && m.in_aux_len[iid] >= 1 {
                    let callee = m.in_imm[iid]
                    if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_VEC_REALLOC) != 0 {
                        let arg0_v = m.aux_a[m.in_aux_start[iid]]
                        if arg0_v >= 0 {
                            let ck = lv_ckey[v2l[arg0_v]]
                            let cid = if ck >= 0 { ckey_to_cid.get_or(ck, -1) } else { -1 }
                            if cid >= 0 {
                                bs_or_into(mut cur, 0, cid_bv_inv, cid * nwords, nwords)
                                var bsi: i64 = 0
                                while bsi < n_bs {
                                    if (bs_mask[bsi] & (1 << cid)) != 0 && bs_get(cur, 0, bs_act_base + bsi) != 0 {
                                        bs_set(mut cur, 0, bs_inv_base + bsi)
                                    }
                                    bsi += 1
                                }
                            }
                        }
                    }
                }
                iid = m.in_next[iid]
            }

            if bs_copy_check_changed(mut out_bits, r * nwords, cur, 0, nwords) {
                changed = true
            }
            r += 1
        }
    }

    // Step 6: Final converged verification pass — flag derefs/returns/calls using invalidated borrows.
    var errs: i64 = 0
    r = 0
    while r < n_rpo {
        bs_zero_range(mut cur, 0, nwords)
        let ps = cfg.pred_start[r]
        let pl = cfg.pred_len[r]
        var k: i64 = 0
        while k < pl {
            let p = cfg.preds[ps + k]
            bs_or_into(mut cur, 0, out_bits, p * nwords, nwords)
            k += 1
        }

        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            let op = m.in_op[iid]
            let dst = m.in_dst[iid]
            let ldst = if dst >= 0 { v2l[dst] } else { -1 }

            // Check uses BEFORE updating state.
            if own_is_mem_deref_op(op) {
                let av = m.in_a[iid]
                if av >= 0 {
                    let abv = lv_to_bv[v2l[av]]
                    if abv >= 0 && bs_get(cur, 0, abv) != 0 {
                        errs += 1
                        own_emit_diag(
                            "mir_borrow_invalidated",
                            str.concat("use of invalidated container element pointer after reallocation/free in function `", str.concat(fname, "`")),
                            "copy the element value out or re-index the container after mutating it",
                            mut out_msgs,
                            emit_diags
                        )
                    }
                }
            } else if op == MOP_MEMCPY || op == MOP_MEMMOVE || op == MOP_MEMSET {
                var check_v = m.in_a[iid]
                var pm: i64 = 0
                while pm < 2 {
                    if pm == 1 {
                        if op == MOP_MEMSET { break }
                        check_v = m.in_b[iid]
                    }
                    if check_v >= 0 {
                        let abv = lv_to_bv[v2l[check_v]]
                        if abv >= 0 && bs_get(cur, 0, abv) != 0 {
                            errs += 1
                            own_emit_diag(
                                "mir_borrow_invalidated",
                                str.concat("memory transfer using invalidated container buffer pointer in function `", str.concat(fname, "`")),
                                "reload the container buffer pointer after reallocation",
                                mut out_msgs,
                                emit_diags
                            )
                        }
                    }
                    pm += 1
                }
            } else if op == MOP_RET {
                let rv = m.in_a[iid]
                if rv >= 0 {
                    let abv = lv_to_bv[v2l[rv]]
                    if abv >= 0 && bs_get(cur, 0, abv) != 0 {
                        errs += 1
                        own_emit_diag(
                            "mir_borrow_invalidated",
                            str.concat("returning invalidated container element pointer from function `", str.concat(fname, "`")),
                            "return an owned value instead of a reference into a local or reallocated container",
                            mut out_msgs,
                            emit_diags
                        )
                    }
                }
            } else if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
                let st = m.in_aux_start[iid]
                let ln = m.in_aux_len[iid]
                var ai_idx: i64 = 0
                while ai_idx < ln {
                    let av = m.aux_a[st + ai_idx]
                    if av >= 0 {
                        let abv = lv_to_bv[v2l[av]]
                        if abv >= 0 && bs_get(cur, 0, abv) != 0 {
                            errs += 1
                            own_emit_diag(
                                "mir_borrow_invalidated",
                                str.concat("passing invalidated container element pointer to call in function `", str.concat(fname, "`")),
                                "finish using element references before mutating or freeing the container",
                                mut out_msgs,
                                emit_diags
                            )
                        }
                    }
                    ai_idx += 1
                }
            }

            // Apply identical transfer update as fixpoint loop.
            if ldst >= 0 && lv_to_bv[ldst] >= 0 {
                let dbv = lv_to_bv[ldst]
                if lv_is_buf_load[ldst] != 0 {
                    bs_clear(mut cur, 0, dbv)
                } else if op == MOP_LOAD && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    var iv: i64 = 0
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let bsi = ai_to_bs[lv_alloca[la]]
                        if bsi >= 0 { iv = bs_get(cur, 0, bs_inv_base + bsi) }
                    }
                    bs_assign(mut cur, 0, dbv, iv)
                } else if op == MOP_COPY || op == MOP_LEA {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let iv = if la >= 0 && lv_to_bv[la] >= 0 { bs_get(cur, 0, lv_to_bv[la]) } else { 0 }
                    bs_assign(mut cur, 0, dbv, iv)
                } else if op == MOP_ADD {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let iv = (if la >= 0 && lv_to_bv[la] >= 0 { bs_get(cur, 0, lv_to_bv[la]) } else { 0 }) |
                        (if lb >= 0 && lv_to_bv[lb] >= 0 { bs_get(cur, 0, lv_to_bv[lb]) } else { 0 })
                    bs_assign(mut cur, 0, dbv, iv)
                } else if op == MOP_SUB {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let iv = if la >= 0 && lv_to_bv[la] >= 0 { bs_get(cur, 0, lv_to_bv[la]) } else { 0 }
                    bs_assign(mut cur, 0, dbv, iv)
                } else if op == MOP_SELECT {
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                    let iv = (if lb >= 0 && lv_to_bv[lb] >= 0 { bs_get(cur, 0, lv_to_bv[lb]) } else { 0 }) |
                        (if lc >= 0 && lv_to_bv[lc] >= 0 { bs_get(cur, 0, lv_to_bv[lc]) } else { 0 })
                    bs_assign(mut cur, 0, dbv, iv)
                } else if op == MOP_PHI {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var iv: i64 = 0
                    var pi: i64 = 0
                    while pi < ln {
                        let pbb = m.aux_a[st + pi]
                        let av = m.aux_b[st + pi]
                        let pr = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, pbb)
                        if pr >= 0 && av >= 0 {
                            let abv = lv_to_bv[v2l[av]]
                            if abv >= 0 && bs_get(out_bits, pr * nwords, abv) != 0 {
                                iv = 1
                                break
                            }
                        }
                        pi += 1
                    }
                    bs_assign(mut cur, 0, dbv, iv)
                } else if op == MOP_CALL {
                    let callee = m.in_imm[iid]
                    var iv: i64 = 0
                    if callee >= 0 && callee < fn_ret_param_mask.len() {
                        let pm = fn_ret_param_mask[callee]
                        if pm != 0 {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var ak: i64 = 0
                            while ak < ln && ak < 62 {
                                if ((pm >> ak) & 1) != 0 {
                                    let av = m.aux_a[st + ak]
                                    if av >= 0 {
                                        let abv = lv_to_bv[v2l[av]]
                                        if abv >= 0 && bs_get(cur, 0, abv) != 0 { iv = 1; break }
                                    }
                                }
                                ak += 1
                            }
                        }
                    }
                    bs_assign(mut cur, 0, dbv, iv)
                }
            }
            if op == MOP_STORE && m.in_imm[iid] == 0 {
                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                    let bsi = ai_to_bs[lv_alloca[la]]
                    if bsi >= 0 {
                        if lb >= 0 && lv_to_bv[lb] >= 0 {
                            bs_set(mut cur, 0, bs_act_base + bsi)
                            bs_assign(mut cur, 0, bs_inv_base + bsi, bs_get(cur, 0, lv_to_bv[lb]))
                        } else {
                            bs_clear(mut cur, 0, bs_act_base + bsi)
                            bs_clear(mut cur, 0, bs_inv_base + bsi)
                        }
                    }
                }
            } else if op == MOP_CALL && m.in_aux_len[iid] >= 1 {
                let callee = m.in_imm[iid]
                if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_VEC_REALLOC) != 0 {
                    let arg0_v = m.aux_a[m.in_aux_start[iid]]
                    if arg0_v >= 0 {
                        let ck = lv_ckey[v2l[arg0_v]]
                        let cid = if ck >= 0 { ckey_to_cid.get_or(ck, -1) } else { -1 }
                        if cid >= 0 {
                            bs_or_into(mut cur, 0, cid_bv_inv, cid * nwords, nwords)
                            var bsi: i64 = 0
                            while bsi < n_bs {
                                if (bs_mask[bsi] & (1 << cid)) != 0 && bs_get(cur, 0, bs_act_base + bsi) != 0 {
                                    bs_set(mut cur, 0, bs_inv_base + bsi)
                                }
                                bsi += 1
                            }
                        }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
    errs
}

// ===========================================================================
// 6b. Check (d): Arena Escape Verification (`mir_arena_escape`)
// ===========================================================================

fn own_check_arena_escape(
    m: MirMod,
    fname: str,
    cfg: MirFastCfg,
    bb_epoch: Vec[i64],
    bb_rpo: Vec[i64],
    fn_kind: Vec[i64],
    fn_ret_param_mask: Vec[i64],
    v2l: Vec[i64],
    n_lv: i64,
    n_allocas: i64,
    lv_alloca: Vec[i64],
    lv_alloca_off: Vec[i64],
    mut out_msgs: StrVec,
    emit_diags: bool,
) -> i64 {
    let n_rpo = cfg.n_rpo
    var bb_in_d = Vec[i64].with_capacity(n_rpo)
    var r: i64 = 0
    while r < n_rpo { bb_in_d.push(-1); r += 1 }
    bb_in_d[0] = 0
    var d_changed = true
    var d_iter: i64 = 0
    while d_changed && d_iter < 16 {
        d_changed = false
        d_iter += 1
        r = 0
        while r < n_rpo {
            var d = bb_in_d[r]
            if d < 0 { d = 0 }
            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                if m.in_op[iid] == MOP_CALL {
                    let callee = m.in_imm[iid]
                    if callee >= 0 && callee < fn_kind.len() {
                        let ck = fn_kind[callee]
                        if (ck & OFN_ARENA_PUSH) != 0 { d += 1 }
                        else if (ck & OFN_ARENA_POP) != 0 && d > 0 { d -= 1 }
                    }
                }
                iid = m.in_next[iid]
            }
            let term = m.bb_last[bb]
            if term >= 0 {
                let top = m.in_op[term]
                if top == MOP_JMP {
                    let sr = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, m.in_imm[term])
                    if sr >= 0 && (bb_in_d[sr] < 0 || d > bb_in_d[sr]) { bb_in_d[sr] = d; d_changed = true }
                } else if top == MOP_BR {
                    let sr0 = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, m.in_b[term])
                    let sr1 = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, m.in_c[term])
                    if sr0 >= 0 && (bb_in_d[sr0] < 0 || d > bb_in_d[sr0]) { bb_in_d[sr0] = d; d_changed = true }
                    if sr1 >= 0 && (bb_in_d[sr1] < 0 || d > bb_in_d[sr1]) { bb_in_d[sr1] = d; d_changed = true }
                } else if top == MOP_BR_ICMP {
                    let imm = m.in_imm[term]
                    let sr0 = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, imm >> 32)
                    let sr1 = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, imm & 0xFFFFFFFF)
                    if sr0 >= 0 && (bb_in_d[sr0] < 0 || d > bb_in_d[sr0]) { bb_in_d[sr0] = d; d_changed = true }
                    if sr1 >= 0 && (bb_in_d[sr1] < 0 || d > bb_in_d[sr1]) { bb_in_d[sr1] = d; d_changed = true }
                }
            }
            r += 1
        }
    }

    var lv_adepth = Vec[i64].zeroed(n_lv)
    var slot_adepth = Vec[i64].zeroed(n_allocas)
    var any_aptr = false
    var grow = true
    var g_iter: i64 = 0
    while grow && g_iter < MAX_DATAFLOW_ITERS {
        grow = false
        g_iter += 1
        r = 0
        while r < n_rpo {
            var d = bb_in_d[r]
            if d < 0 { d = 0 }
            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                let ldst = if dst >= 0 { v2l[dst] } else { -1 }
                if op == MOP_CALL {
                    let callee = m.in_imm[iid]
                    let ck = if callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                    if (ck & OFN_ARENA_PUSH) != 0 {
                        d += 1
                    } else if (ck & OFN_ARENA_POP) != 0 {
                        if d > 0 { d -= 1 }
                    } else if (ck & OFN_ARENA_ALLOC) != 0 && ldst >= 0 && d > 0 {
                        if d > lv_adepth[ldst] { lv_adepth[ldst] = d; any_aptr = true; grow = true }
                    } else if ldst >= 0 && callee >= 0 && callee < fn_ret_param_mask.len() {
                        let pm = fn_ret_param_mask[callee]
                        if pm != 0 {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var md = lv_adepth[ldst]
                            var ak: i64 = 0
                            while ak < ln && ak < 62 {
                                if ((pm >> ak) & 1) != 0 {
                                    let av = m.aux_a[st + ak]
                                    if av >= 0 && lv_adepth[v2l[av]] > md { md = lv_adepth[v2l[av]] }
                                }
                                ak += 1
                            }
                            if md > lv_adepth[ldst] { lv_adepth[ldst] = md; any_aptr = true; grow = true }
                        }
                    }
                } else if (op == MOP_COPY || op == MOP_LEA) && ldst >= 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_adepth[la] > lv_adepth[ldst] { lv_adepth[ldst] = lv_adepth[la]; any_aptr = true; grow = true }
                } else if op == MOP_SELECT && ldst >= 0 {
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                    var md = lv_adepth[ldst]
                    if lb >= 0 && lv_adepth[lb] > md { md = lv_adepth[lb] }
                    if lc >= 0 && lv_adepth[lc] > md { md = lv_adepth[lc] }
                    if md > lv_adepth[ldst] { lv_adepth[ldst] = md; any_aptr = true; grow = true }
                } else if op == MOP_PHI && ldst >= 0 {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var md = lv_adepth[ldst]
                    var pi: i64 = 0
                    while pi < ln {
                        let av = m.aux_b[st + pi]
                        if av >= 0 && lv_adepth[v2l[av]] > md { md = lv_adepth[v2l[av]] }
                        pi += 1
                    }
                    if md > lv_adepth[ldst] { lv_adepth[ldst] = md; any_aptr = true; grow = true }
                } else if op == MOP_STORE && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lb >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let ai = lv_alloca[la]
                        if lv_adepth[lb] > slot_adepth[ai] { slot_adepth[ai] = lv_adepth[lb]; grow = true }
                    }
                } else if op == MOP_LOAD && m.in_imm[iid] == 0 && ldst >= 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let sd = slot_adepth[lv_alloca[la]]
                        if sd > lv_adepth[ldst] { lv_adepth[ldst] = sd; any_aptr = true; grow = true }
                    }
                }
                iid = m.in_next[iid]
            }
            r += 1
        }
    }
    if !any_aptr { return 0 }

    var lv_to_av = Vec[i64].with_capacity(n_lv)
    var av_depth = Vec[i64].with_capacity(16)
    var i: i64 = 0
    while i < n_lv {
        if lv_adepth[i] > 0 {
            lv_to_av.push(av_depth.len())
            av_depth.push(lv_adepth[i])
        } else {
            lv_to_av.push(-1)
        }
        i += 1
    }
    let n_av = av_depth.len()
    if n_av == 0 { return 0 }

    var ai_to_as = Vec[i64].with_capacity(n_allocas)
    var as_depth = Vec[i64].with_capacity(8)
    i = 0
    while i < n_allocas {
        if slot_adepth[i] > 0 {
            ai_to_as.push(as_depth.len())
            as_depth.push(slot_adepth[i])
        } else {
            ai_to_as.push(-1)
        }
        i += 1
    }
    let n_as = as_depth.len()

    let as_inv_base = n_av
    let as_act_base = n_av + n_as
    let nbits = n_av + n_as * 2
    let nwords = (nbits + 63) >> 6
    var out_bits = Vec[i64].zeroed(n_rpo * nwords)
    var cur = Vec[i64].zeroed(nwords)

    var iter: i64 = 0
    var changed = true
    while changed && iter < MAX_DATAFLOW_ITERS {
        changed = false
        iter += 1
        r = 0
        while r < n_rpo {
            bs_zero_range(mut cur, 0, nwords)
            let ps = cfg.pred_start[r]
            let pl = cfg.pred_len[r]
            var k: i64 = 0
            while k < pl {
                bs_or_into(mut cur, 0, out_bits, cfg.preds[ps + k] * nwords, nwords)
                k += 1
            }
            var d = bb_in_d[r]
            if d < 0 { d = 0 }
            let bb = cfg.rpo[r]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let dst = m.in_dst[iid]
                let ldst = if dst >= 0 { v2l[dst] } else { -1 }
                if ldst >= 0 && lv_to_av[ldst] >= 0 {
                    let dav = lv_to_av[ldst]
                    if op == MOP_CALL {
                        let callee = m.in_imm[iid]
                        let ck = if callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                        if (ck & OFN_ARENA_ALLOC) != 0 {
                            bs_clear(mut cur, 0, dav)
                        } else {
                            var iv: i64 = 0
                            let pm = if callee >= 0 && callee < fn_ret_param_mask.len() { fn_ret_param_mask[callee] } else { 0 }
                            if pm != 0 {
                                let st = m.in_aux_start[iid]
                                let ln = m.in_aux_len[iid]
                                var ak: i64 = 0
                                while ak < ln && ak < 62 {
                                    if ((pm >> ak) & 1) != 0 {
                                        let av = m.aux_a[st + ak]
                                        if av >= 0 && lv_to_av[v2l[av]] >= 0 && bs_get(cur, 0, lv_to_av[v2l[av]]) != 0 { iv = 1; break }
                                    }
                                    ak += 1
                                }
                            }
                            bs_assign(mut cur, 0, dav, iv)
                        }
                    } else if op == MOP_LOAD && m.in_imm[iid] == 0 {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        var iv: i64 = 0
                        if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                            let asi = ai_to_as[lv_alloca[la]]
                            if asi >= 0 { iv = bs_get(cur, 0, as_inv_base + asi) }
                        }
                        bs_assign(mut cur, 0, dav, iv)
                    } else if op == MOP_COPY || op == MOP_LEA {
                        let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                        let iv = if la >= 0 && lv_to_av[la] >= 0 { bs_get(cur, 0, lv_to_av[la]) } else { 0 }
                        bs_assign(mut cur, 0, dav, iv)
                    } else if op == MOP_SELECT {
                        let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                        let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                        let iv = (if lb >= 0 && lv_to_av[lb] >= 0 { bs_get(cur, 0, lv_to_av[lb]) } else { 0 }) |
                            (if lc >= 0 && lv_to_av[lc] >= 0 { bs_get(cur, 0, lv_to_av[lc]) } else { 0 })
                        bs_assign(mut cur, 0, dav, iv)
                    } else if op == MOP_PHI {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var iv: i64 = 0
                        var pi: i64 = 0
                        while pi < ln {
                            let pr = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, m.aux_a[st + pi])
                            let av = m.aux_b[st + pi]
                            if pr >= 0 && av >= 0 {
                                let aav = lv_to_av[v2l[av]]
                                if aav >= 0 && bs_get(out_bits, pr * nwords, aav) != 0 { iv = 1; break }
                            }
                            pi += 1
                        }
                        bs_assign(mut cur, 0, dav, iv)
                    }
                }
                if op == MOP_STORE && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let asi = ai_to_as[lv_alloca[la]]
                        if asi >= 0 {
                            if lb >= 0 && lv_to_av[lb] >= 0 {
                                bs_set(mut cur, 0, as_act_base + asi)
                                bs_assign(mut cur, 0, as_inv_base + asi, bs_get(cur, 0, lv_to_av[lb]))
                            } else {
                                bs_clear(mut cur, 0, as_act_base + asi)
                                bs_clear(mut cur, 0, as_inv_base + asi)
                            }
                        }
                    }
                } else if op == MOP_CALL {
                    let callee = m.in_imm[iid]
                    let ck = if callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                    if (ck & OFN_ARENA_PUSH) != 0 {
                        d += 1
                    } else if (ck & OFN_ARENA_POP) != 0 {
                        let pop_d = if d > 0 { d } else { 1 }
                        var avi: i64 = 0
                        while avi < n_av {
                            if av_depth[avi] >= pop_d { bs_set(mut cur, 0, avi) }
                            avi += 1
                        }
                        var asi: i64 = 0
                        while asi < n_as {
                            if as_depth[asi] >= pop_d && bs_get(cur, 0, as_act_base + asi) != 0 {
                                bs_set(mut cur, 0, as_inv_base + asi)
                            }
                            asi += 1
                        }
                        if d > 0 { d -= 1 }
                    }
                }
                iid = m.in_next[iid]
            }
            if bs_copy_check_changed(mut out_bits, r * nwords, cur, 0, nwords) { changed = true }
            r += 1
        }
    }

    var errs: i64 = 0
    r = 0
    while r < n_rpo {
        bs_zero_range(mut cur, 0, nwords)
        let ps = cfg.pred_start[r]
        let pl = cfg.pred_len[r]
        var k: i64 = 0
        while k < pl {
            bs_or_into(mut cur, 0, out_bits, cfg.preds[ps + k] * nwords, nwords)
            k += 1
        }
        var d = bb_in_d[r]
        if d < 0 { d = 0 }
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            let op = m.in_op[iid]
            let dst = m.in_dst[iid]
            let ldst = if dst >= 0 { v2l[dst] } else { -1 }

            if op == MOP_RET && m.in_a[iid] >= 0 {
                let aav = lv_to_av[v2l[m.in_a[iid]]]
                if aav >= 0 && bs_get(cur, 0, aav) != 0 {
                    errs += 1
                    own_emit_diag(
                        "mir_arena_escape",
                        str.concat("returning arena-allocated pointer after arena scope exited in function `", str.concat(fname, "`")),
                        "allocate outside `with Arena.new()` or return a scalar/heap-owned value",
                        mut out_msgs,
                        emit_diags
                    )
                }
            } else if own_is_mem_deref_op(op) && m.in_a[iid] >= 0 {
                let aav = lv_to_av[v2l[m.in_a[iid]]]
                if aav >= 0 && bs_get(cur, 0, aav) != 0 {
                    errs += 1
                    own_emit_diag(
                        "mir_arena_escape",
                        str.concat("dereferencing arena-allocated pointer after arena scope exited in function `", str.concat(fname, "`")),
                        "keep arena-allocated pointers within their `with Arena.new()` block",
                        mut out_msgs,
                        emit_diags
                    )
                }
            } else if op == MOP_MEMCPY || op == MOP_MEMMOVE || op == MOP_MEMSET {
                var k: i64 = 0
                while k < 2 {
                    if k == 1 && op == MOP_MEMSET { break }
                    let av = if k == 0 { m.in_a[iid] } else { m.in_b[iid] }
                    if av >= 0 {
                        let aav = lv_to_av[v2l[av]]
                        if aav >= 0 && bs_get(cur, 0, aav) != 0 {
                            errs += 1
                            own_emit_diag(
                                "mir_arena_escape",
                                str.concat("memory transfer using arena pointer after scope exited in function `", str.concat(fname, "`")),
                                "keep arena-allocated pointers within their `with Arena.new()` block",
                                mut out_msgs,
                                emit_diags
                            )
                        }
                    }
                    k += 1
                }
            } else if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
                let st = m.in_aux_start[iid]
                let ln = m.in_aux_len[iid]
                var ak: i64 = 0
                while ak < ln {
                    let av = m.aux_a[st + ak]
                    if av >= 0 {
                        let aav = lv_to_av[v2l[av]]
                        if aav >= 0 && bs_get(cur, 0, aav) != 0 {
                            errs += 1
                            own_emit_diag(
                                "mir_arena_escape",
                                str.concat("passing arena-allocated pointer to call after arena scope exited in function `", str.concat(fname, "`")),
                                "keep arena-allocated pointers within their `with Arena.new()` block",
                                mut out_msgs,
                                emit_diags
                            )
                        }
                    }
                    ak += 1
                }
            }

            if ldst >= 0 && lv_to_av[ldst] >= 0 {
                let dav = lv_to_av[ldst]
                if op == MOP_CALL {
                    let callee = m.in_imm[iid]
                    let ck = if callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                    if (ck & OFN_ARENA_ALLOC) != 0 {
                        bs_clear(mut cur, 0, dav)
                    } else {
                        var iv: i64 = 0
                        let pm = if callee >= 0 && callee < fn_ret_param_mask.len() { fn_ret_param_mask[callee] } else { 0 }
                        if pm != 0 {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var ak: i64 = 0
                            while ak < ln && ak < 62 {
                                if ((pm >> ak) & 1) != 0 {
                                    let av = m.aux_a[st + ak]
                                    if av >= 0 && lv_to_av[v2l[av]] >= 0 && bs_get(cur, 0, lv_to_av[v2l[av]]) != 0 { iv = 1; break }
                                }
                                ak += 1
                            }
                        }
                        bs_assign(mut cur, 0, dav, iv)
                    }
                } else if op == MOP_LOAD && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    var iv: i64 = 0
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        let asi = ai_to_as[lv_alloca[la]]
                        if asi >= 0 { iv = bs_get(cur, 0, as_inv_base + asi) }
                    }
                    bs_assign(mut cur, 0, dav, iv)
                } else if op == MOP_COPY || op == MOP_LEA {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let iv = if la >= 0 && lv_to_av[la] >= 0 { bs_get(cur, 0, lv_to_av[la]) } else { 0 }
                    bs_assign(mut cur, 0, dav, iv)
                } else if op == MOP_SELECT {
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    let lc = if m.in_c[iid] >= 0 { v2l[m.in_c[iid]] } else { -1 }
                    let iv = (if lb >= 0 && lv_to_av[lb] >= 0 { bs_get(cur, 0, lv_to_av[lb]) } else { 0 }) |
                        (if lc >= 0 && lv_to_av[lc] >= 0 { bs_get(cur, 0, lv_to_av[lc]) } else { 0 })
                    bs_assign(mut cur, 0, dav, iv)
                } else if op == MOP_PHI {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var iv: i64 = 0
                    var pi: i64 = 0
                    while pi < ln {
                        let pr = fcfg_bb_rpo_ext(cfg, bb_epoch, bb_rpo, m.aux_a[st + pi])
                        let av = m.aux_b[st + pi]
                        if pr >= 0 && av >= 0 {
                            let aav = lv_to_av[v2l[av]]
                            if aav >= 0 && bs_get(out_bits, pr * nwords, aav) != 0 { iv = 1; break }
                        }
                        pi += 1
                    }
                    bs_assign(mut cur, 0, dav, iv)
                }
            }
            if op == MOP_STORE && m.in_imm[iid] == 0 {
                let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                    let asi = ai_to_as[lv_alloca[la]]
                    if asi >= 0 {
                        if lb >= 0 && lv_to_av[lb] >= 0 {
                            bs_set(mut cur, 0, as_act_base + asi)
                            bs_assign(mut cur, 0, as_inv_base + asi, bs_get(cur, 0, lv_to_av[lb]))
                        } else {
                            bs_clear(mut cur, 0, as_act_base + asi)
                            bs_clear(mut cur, 0, as_inv_base + asi)
                        }
                    }
                }
            } else if op == MOP_CALL {
                let callee = m.in_imm[iid]
                let ck = if callee >= 0 && callee < fn_kind.len() { fn_kind[callee] } else { 0 }
                if (ck & OFN_ARENA_PUSH) != 0 {
                    d += 1
                } else if (ck & OFN_ARENA_POP) != 0 {
                    let pop_d = if d > 0 { d } else { 1 }
                    var avi: i64 = 0
                    while avi < n_av {
                        if av_depth[avi] >= pop_d { bs_set(mut cur, 0, avi) }
                        avi += 1
                    }
                    var asi: i64 = 0
                    while asi < n_as {
                        if as_depth[asi] >= pop_d && bs_get(cur, 0, as_act_base + asi) != 0 {
                            bs_set(mut cur, 0, as_inv_base + asi)
                        }
                        asi += 1
                    }
                    if d > 0 { d -= 1 }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
    errs
}

// ===========================================================================
// 7. Per-Function Driver & Public Module Entry Points
// ===========================================================================

fn own_check_fn(
    m: MirMod,
    fid: i64,
    fname: str,
    fn_kind: Vec[i64],
    fn_ret_param_mask: Vec[i64],
    op_tbl: Bytes,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    mut bb_epoch: Vec[i64],
    mut bb_rpo: Vec[i64],
    mut vis_epoch: Vec[i64],
    mut v2l: Vec[i64],
    mut l2v: Vec[i64],
    mut alloca_vregs: Vec[i64],
    mut lv_alloca: Vec[i64],
    mut lv_alloca_off: Vec[i64],
    mut lv_is_zero: Vec[i64],
    mut lv_root: Vec[i64],
    mut lv_from_slot: Vec[i64],
    mut lv_derived: Vec[i64],
    mut out_msgs: StrVec,
    emit_diags: bool,
    force_cfg: bool,
) -> i64 {
    if m.fn_entry_bb[fid] < 0 { return 0 }
    if (fn_kind[fid] & OFN_IS_RT) != 0 { return 0 }

    // Fast linear pre-scan across live blocks to check which passes apply.
    let can_ret_ptr = m.fn_ret_ty[fid] == MT_PTR || m.fn_ret_ty[fid] == MT_I64
    var has_ret_val = false
    var has_free = false
    var has_vec_realloc = false
    var has_arena_pop = false
    var has_alloca_val_use = false
    alloca_vregs.clear()

    var bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 {
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                if op == MOP_ALLOCA {
                    let dst = m.in_dst[iid]
                    if can_ret_ptr && dst >= 0 {
                        v2l[dst] = -2
                        alloca_vregs.push(dst)
                    }
                } else if op == MOP_RET && m.in_a[iid] >= 0 {
                    let rv = m.in_a[iid]
                    if can_ret_ptr {
                        if v2l[rv] == -2 {
                            has_ret_val = true
                            has_alloca_val_use = true
                        } else if !has_ret_val {
                            let rd = if rv < m.vreg_def.len() { m.vreg_def[rv] } else { -1 }
                            if rd < 0 {
                                has_ret_val = true
                            } else {
                                let rop = m.in_op[rd]
                                if rop == MOP_ALLOCA || rop == MOP_COPY || rop == MOP_LEA ||
                                    rop == MOP_ADD || rop == MOP_SUB || rop == MOP_SELECT ||
                                    rop == MOP_PHI || rop == MOP_LOAD || rop == MOP_CALL
                                {
                                    has_ret_val = true
                                }
                            }
                        }
                    }
                } else if op == MOP_CALL {
                    let callee = m.in_imm[iid]
                    if callee >= 0 && callee < fn_kind.len() {
                        let ck = fn_kind[callee]
                        if (ck & OFN_FREE_PTR) != 0 { has_free = true }
                        if (ck & OFN_ARENA_POP) != 0 { has_arena_pop = true }
                        if can_ret_ptr && !has_alloca_val_use && alloca_vregs.len() > 0 && fn_ret_param_mask[callee] != 0 {
                            let pm = fn_ret_param_mask[callee]
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var ak: i64 = 0
                            while ak < ln && ak < 62 {
                                if ((pm >> ak) & 1) != 0 {
                                    let av = m.aux_a[st + ak]
                                    if av >= 0 && v2l[av] == -2 { has_alloca_val_use = true; break }
                                }
                                ak += 1
                            }
                        }
                        if (ck & OFN_VEC_REALLOC) != 0 && !has_vec_realloc && m.in_aux_len[iid] >= 1 {
                            var a0 = m.aux_a[m.in_aux_start[iid]]
                            var skip_g = false
                            var hops: i64 = 0
                            while hops < 4 && a0 >= 0 && a0 < m.vreg_def.len() {
                                let d = m.vreg_def[a0]
                                if d < 0 { break }
                                let dop = m.in_op[d]
                                if dop == MOP_COPY { a0 = m.in_a[d]; hops += 1 }
                                else {
                                    if dop == MOP_CONST_GLOBAL || dop == MOP_CONST_I64 {
                                        skip_g = true
                                    } else if dop == MOP_LOAD {
                                        let base_v = m.in_a[d]
                                        let bd = if base_v >= 0 && base_v < m.vreg_def.len() { m.vreg_def[base_v] } else { -1 }
                                        if bd >= 0 && m.in_op[bd] == MOP_CONST_GLOBAL {
                                            skip_g = true
                                        }
                                    }
                                    break
                                }
                            }
                            if !skip_g { has_vec_realloc = true }
                        }
                    }
                } else if can_ret_ptr && !has_alloca_val_use && alloca_vregs.len() > 0 {
                    if op == MOP_STORE {
                        let vb = m.in_b[iid]
                        if vb >= 0 && v2l[vb] == -2 { has_alloca_val_use = true }
                    } else if op == MOP_COPY || op == MOP_LEA {
                        let va = m.in_a[iid]
                        if va >= 0 && v2l[va] == -2 { has_alloca_val_use = true }
                    } else if op == MOP_ADD || op == MOP_SUB {
                        let va = m.in_a[iid]
                        let vb = m.in_b[iid]
                        if (va >= 0 && v2l[va] == -2) || (vb >= 0 && v2l[vb] == -2) { has_alloca_val_use = true }
                    } else if op == MOP_SELECT {
                        let vb = m.in_b[iid]
                        let vc = m.in_c[iid]
                        if (vb >= 0 && v2l[vb] == -2) || (vc >= 0 && v2l[vc] == -2) { has_alloca_val_use = true }
                    } else if op == MOP_PHI {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var k: i64 = 0
                        while k < ln {
                            let av = m.aux_b[st + k]
                            if av >= 0 && v2l[av] == -2 { has_alloca_val_use = true; break }
                            k += 1
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        bb = m.bb_fn_next[bb]
    }

    // Handle synthetic MIR where an MOP_ALLOCA appears after a block that used it (e.g. PHI).
    if can_ret_ptr && has_ret_val && !has_alloca_val_use && alloca_vregs.len() > 0 {
        // Check if any alloca was outside the entry block (rare; synthetic tests).
        let entry = m.fn_entry_bb[fid]
        var ai: i64 = 0
        while ai < alloca_vregs.len() {
            let av = alloca_vregs[ai]
            if av < m.vreg_def.len() && m.vreg_def[av] >= 0 && m.in_bb[m.vreg_def[av]] != entry {
                has_alloca_val_use = true
                break
            }
            ai += 1
        }
    }

    // Clear alloca markers in v2l before proceeding or returning.
    var ai: i64 = 0
    while ai < alloca_vregs.len() {
        v2l[alloca_vregs[ai]] = -1
        ai += 1
    }

    let need_escape = has_alloca_val_use && has_ret_val && can_ret_ptr
    if !need_escape && !has_free && !has_vec_realloc && !has_arena_pop { return 0 }

    mir_fcfg_invalidate(mut fcfg)
    mir_fcfg_ensure_ext(m, fid, CFG_EDGES, mut fcfg, mut sc, mut bb_epoch, mut bb_rpo, mut vis_epoch)
    if fcfg.n_rpo == 0 { return 0 }

    // Assign compact local vreg IDs `0..n_lv-1` over reachable instructions.
    l2v.clear()
    var r: i64 = 0
    while r < fcfg.n_rpo {
        let rbb = fcfg.rpo[r]
        var iid = m.bb_first[rbb]
        while iid >= 0 {
            let op = m.in_op[iid]
            let dst = m.in_dst[iid]
            if dst >= 0 { let _ = own_get_lv(dst, mut v2l, mut l2v) }
            let mask = op_tbl[op] & 15
            if (mask & 1) != 0 && m.in_a[iid] >= 0 { let _ = own_get_lv(m.in_a[iid], mut v2l, mut l2v) }
            if (mask & 2) != 0 && m.in_b[iid] >= 0 { let _ = own_get_lv(m.in_b[iid], mut v2l, mut l2v) }
            if (mask & 4) != 0 && m.in_c[iid] >= 0 { let _ = own_get_lv(m.in_c[iid], mut v2l, mut l2v) }
            if (mask & 8) != 0 {
                let st = m.in_aux_start[iid]
                let ln = m.in_aux_len[iid]
                var k: i64 = 0
                if op == MOP_PHI {
                    while k < ln {
                        if m.aux_b[st + k] >= 0 { let _ = own_get_lv(m.aux_b[st + k], mut v2l, mut l2v) }
                        k += 1
                    }
                } else {
                    while k < ln {
                        if m.aux_a[st + k] >= 0 { let _ = own_get_lv(m.aux_a[st + k], mut v2l, mut l2v) }
                        k += 1
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    let n_lv = l2v.len()
    lv_alloca.clear()
    lv_alloca_off.clear()
    lv_is_zero.clear()

    var li: i64 = 0
    while li < n_lv {
        lv_alloca.push(-1)
        lv_alloca_off.push(0)
        lv_is_zero.push(0)
        li += 1
    }
    if has_free {
        lv_root.clear()
        lv_from_slot.clear()
        lv_derived.clear()
        li = 0
        while li < n_lv {
            lv_root.push(li)
            lv_from_slot.push(-1)
            lv_derived.push(li)
            li += 1
        }
    }

    // Build local alloca indices, zero constants, and (when `has_free`) copy roots / slot origins in RPO order.
    var n_allocas: i64 = 0
    r = 0
    while r < fcfg.n_rpo {
        let rbb = fcfg.rpo[r]
        var iid = m.bb_first[rbb]
        while iid >= 0 {
            let op = m.in_op[iid]
            let dst = m.in_dst[iid]
            if dst >= 0 {
                let ldst = v2l[dst]
                if op == MOP_ALLOCA {
                    lv_alloca[ldst] = n_allocas
                    lv_alloca_off[ldst] = 0
                    n_allocas += 1
                } else if op == MOP_CONST_I64 && m.in_imm[iid] == 0 {
                    lv_is_zero[ldst] = 1
                } else if op == MOP_COPY {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 {
                        lv_is_zero[ldst] = lv_is_zero[la]
                        lv_alloca[ldst] = lv_alloca[la]
                        lv_alloca_off[ldst] = lv_alloca_off[la]
                        if has_free {
                            lv_root[ldst] = lv_root[la]
                            lv_from_slot[ldst] = lv_from_slot[la]
                            lv_derived[ldst] = lv_derived[la]
                        }
                    }
                } else if op == MOP_LEA {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 {
                        if has_free { lv_derived[ldst] = lv_derived[la] }
                        if m.in_b[iid] < 0 {
                            if lv_alloca[la] >= 0 {
                                lv_alloca[ldst] = lv_alloca[la]
                                lv_alloca_off[ldst] = lv_alloca_off[la] + m.in_imm[iid]
                            }
                            if has_free && m.in_imm[iid] == 0 {
                                lv_root[ldst] = lv_root[la]
                                lv_from_slot[ldst] = lv_from_slot[la]
                            }
                        }
                    }
                } else if has_free && op == MOP_LOAD && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                        lv_from_slot[ldst] = if own_moves_out(m, iid) { -1 } else { lv_alloca[la] }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    if has_free {
        var slot_sval = Vec[i64].with_capacity(n_allocas)
        var si: i64 = 0
        while si < n_allocas { slot_sval.push(-1); si += 1 }
        r = 0
        while r < fcfg.n_rpo {
            let rbb = fcfg.rpo[r]
            var bb_freed_slot: i64 = -1
            var iid = m.bb_first[rbb]
            while iid >= 0 {
                let op = m.in_op[iid]
                if op == MOP_STORE && m.in_imm[iid] == 0 {
                    let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                    let lb = if m.in_b[iid] >= 0 { v2l[m.in_b[iid]] } else { -1 }
                    if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 && lb >= 0 {
                        let ai = lv_alloca[la]
                        if lv_is_zero[lb] == 0 {
                            if slot_sval[ai] == -1 { slot_sval[ai] = lb }
                            else if slot_sval[ai] != lb { slot_sval[ai] = -2 }
                        } else if bb_freed_slot != ai {
                            // A pre-drop null store (e.g. `take` move) makes this slot dynamically nullable
                            slot_sval[ai] = -2
                        }
                    }
                } else if op == MOP_CALL {
                    let callee = m.in_imm[iid]
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    if callee >= 0 && callee < fn_kind.len() && (fn_kind[callee] & OFN_FREE_PTR) != 0 && ln >= 1 {
                        let a0 = m.aux_a[st]
                        if a0 >= 0 && lv_from_slot[v2l[a0]] >= 0 {
                            bb_freed_slot = lv_from_slot[v2l[a0]]
                        }
                    }
                    var ak: i64 = 0
                    while ak < ln {
                        let av = m.aux_a[st + ak]
                        if av >= 0 {
                            let lav = v2l[av]
                            if lv_alloca[lav] >= 0 && lv_alloca_off[lav] == 0 {
                                slot_sval[lv_alloca[lav]] = -2
                            }
                        }
                        ak += 1
                    }
                }
                iid = m.in_next[iid]
            }
            r += 1
        }
        var apass: i64 = 0
        while apass < 3 {
            var achanged = false
            r = 0
            while r < fcfg.n_rpo {
                let rbb = fcfg.rpo[r]
                var iid = m.bb_first[rbb]
                while iid >= 0 {
                    let op = m.in_op[iid]
                    let dst = m.in_dst[iid]
                    if dst >= 0 {
                        let ldst = v2l[dst]
                        if op == MOP_LOAD && m.in_imm[iid] == 0 {
                            let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                            if la >= 0 && lv_alloca[la] >= 0 && lv_alloca_off[la] == 0 {
                                let sv = slot_sval[lv_alloca[la]]
                                if sv >= 0 {
                                    let nr = lv_root[sv]
                                    let nd = lv_derived[sv]
                                    if lv_root[ldst] != nr || lv_derived[ldst] != nd {
                                        lv_root[ldst] = nr
                                        lv_derived[ldst] = nd
                                        achanged = true
                                    }
                                }
                            }
                        } else if op == MOP_CALL {
                            let callee = m.in_imm[iid]
                            if callee >= 0 && callee < fn_ret_param_mask.len() {
                                let pm = fn_ret_param_mask[callee]
                                if pm != 0 && (pm & (pm - 1)) == 0 {
                                    let st = m.in_aux_start[iid]
                                    let ln = m.in_aux_len[iid]
                                    var ak: i64 = 0
                                    while ak < ln && ak < 62 {
                                        if ((pm >> ak) & 1) != 0 {
                                            let av = m.aux_a[st + ak]
                                            if av >= 0 {
                                                let lav = v2l[av]
                                                let nr = lv_root[lav]
                                                let nd = lv_derived[lav]
                                                if lv_root[ldst] != nr || lv_derived[ldst] != nd {
                                                    lv_root[ldst] = nr
                                                    lv_derived[ldst] = nd
                                                    achanged = true
                                                }
                                            }
                                            break
                                        }
                                        ak += 1
                                    }
                                }
                            }
                        } else if op == MOP_COPY {
                            let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                            if la >= 0 && (lv_root[ldst] != lv_root[la] || lv_derived[ldst] != lv_derived[la]) {
                                lv_root[ldst] = lv_root[la]
                                lv_derived[ldst] = lv_derived[la]
                                achanged = true
                            }
                        } else if op == MOP_LEA {
                            let la = if m.in_a[iid] >= 0 { v2l[m.in_a[iid]] } else { -1 }
                            if la >= 0 && lv_derived[ldst] != lv_derived[la] {
                                lv_derived[ldst] = lv_derived[la]
                                achanged = true
                            }
                        }
                    }
                    iid = m.in_next[iid]
                }
                r += 1
            }
            if !achanged { break }
            apass += 1
        }
    }

    var errs: i64 = 0

    if need_escape && n_allocas > 0 {
        errs += own_check_stack_escape(m, fid, fname, fcfg, fn_ret_param_mask, v2l, n_lv, lv_alloca, lv_alloca_off, mut out_msgs, emit_diags)
    }
    if has_free {
        errs += own_check_uaf_double_free(
            m, fname, fcfg, bb_epoch, bb_rpo, fn_kind, v2l, n_lv, n_allocas,
            lv_alloca, lv_alloca_off, lv_is_zero, lv_root, lv_from_slot, lv_derived,
            mut out_msgs, emit_diags, force_cfg
        )
    }
    if has_vec_realloc {
        errs += own_check_container_borrows(
            m, fname, fcfg, bb_epoch, bb_rpo, fn_kind, fn_ret_param_mask, v2l, n_lv, n_allocas,
            lv_alloca, lv_alloca_off, lv_is_zero,
            mut out_msgs, emit_diags, force_cfg
        )
    }
    if has_arena_pop {
        errs += own_check_arena_escape(
            m, fname, fcfg, bb_epoch, bb_rpo, fn_kind, fn_ret_param_mask, v2l, n_lv, n_allocas,
            lv_alloca, lv_alloca_off,
            mut out_msgs, emit_diags
        )
    }

    // Reset module-wide `v2l` entries touched by `fid` in O(n_lv).
    li = 0
    while li < n_lv {
        v2l[l2v[li]] = -1
        li += 1
    }
    errs
}

fn own_run_module(m: MirMod, mut out_msgs: StrVec, emit_diags: bool, force_cfg: bool) -> i64 {
    let nfns = m.fn_names.len()
    if nfns == 0 { return 0 }
    let prof = sys.has_env("GRACE_PROFILE")
    let t0 = if prof { time.now_ns() } else { 0 }

    var fn_kind = Vec[i64].with_capacity(nfns)
    var fid: i64 = 0
    while fid < nfns {
        fn_kind.push(own_classify_fn(m.fn_names.get(fid)))
        fid += 1
    }

    let op_tbl = mir_op_mask_table()
    let nv = m.vreg_ty.len()
    let n_bbs = m.bb_first.len()
    let nw = if nfns >= 64 { par_worker_count(m.in_op.len(), 12000) } else { 1 }

    var v2l = Vec[i64].zeroed(nv)
    if nw > 1 && nv >= 65536 {
        let slice_sz = (nv + nw - 1) / nw
        par_run(nw, |wid: i64| {
            let st = wid * slice_sz
            var en = st + slice_sz
            if en > nv { en = nv }
            var vi = st
            while vi < en {
                v2l[vi] = -1
                vi += 1
            }
        })
    } else {
        var vi: i64 = 0
        while vi < nv {
            v2l[vi] = -1
            vi += 1
        }
    }

    var l2v = Vec[i64].with_capacity(256)
    let t1 = if prof { time.now_ns() } else { 0 }
    let fn_ret_param_mask = own_compute_ret_param_masks(m, fn_kind, op_tbl, nw, mut v2l, mut l2v)
    let t2 = if prof { time.now_ns() } else { 0 }

    var shared_bb_epoch = Vec[i64].zeroed(n_bbs + 64)
    var shared_bb_rpo = Vec[i64].zeroed(n_bbs + 64)
    var shared_vis_epoch = Vec[i64].zeroed(n_bbs + 64)
    var total_errs: i64 = 0
    if nw <= 1 {
        var alloca_vregs = Vec[i64].with_capacity(64)
        var lv_alloca = Vec[i64].with_capacity(256)
        var lv_alloca_off = Vec[i64].with_capacity(256)
        var lv_is_zero = Vec[i64].with_capacity(256)
        var lv_root = Vec[i64].with_capacity(256)
        var lv_from_slot = Vec[i64].with_capacity(256)
        var lv_derived = Vec[i64].with_capacity(256)
        var fcfg = mir_fcfg_new()
        var sc = mir_scratch_new(0, 0)
        fid = 0
        while fid < nfns {
            total_errs += own_check_fn(
                m, fid, m.fn_names.get(fid), fn_kind, fn_ret_param_mask, op_tbl, mut fcfg, mut sc,
                mut shared_bb_epoch, mut shared_bb_rpo, mut shared_vis_epoch,
                mut v2l, mut l2v, mut alloca_vregs,
                mut lv_alloca, mut lv_alloca_off, mut lv_is_zero,
                mut lv_root, mut lv_from_slot, mut lv_derived,
                mut out_msgs, emit_diags, force_cfg
            )
            fid += 1
        }
    } else {
        // 2-bucket LPT order (large functions first) over shared disjoint BB/vreg scratch.
        var order = Vec[i64].with_capacity(nfns)
        var small = Vec[i64].with_capacity(nfns)
        fid = 0
        while fid < nfns {
            if m.fn_entry_bb[fid] >= 0 && (fn_kind[fid] & OFN_IS_RT) == 0 {
                if m.fn_bb_count[fid] >= 32 { order.push(fid) }
                else { small.push(fid) }
            }
            fid += 1
        }
        let n_big = order.len()
        var si: i64 = 0
        while si < small.len() {
            order.push(small[si])
            si += 1
        }
        let total_work = order.len()
        var fn_has_err = Bytes.zeroed(nfns)
        let any_err = AtomicI64.new(0)
        let cursor = AtomicI64.new(0)

        par_run(nw, |wid: i64| {
            var sc = mir_scratch_new(0, 0)
            let ep_base = (wid + 1) * 100000000
            sc.cur_bb_epoch = ep_base
            sc.cur_vis_epoch = ep_base
            var fcfg = mir_fcfg_new()
            var wl2v = Vec[i64].with_capacity(256)
            var walloca = Vec[i64].with_capacity(64)
            var wla = Vec[i64].with_capacity(256)
            var wlao = Vec[i64].with_capacity(256)
            var wlz = Vec[i64].with_capacity(256)
            var wlr = Vec[i64].with_capacity(256)
            var wlfs = Vec[i64].with_capacity(256)
            var wld = Vec[i64].with_capacity(256)
            var wmsgs = StrVec.new()
            while true {
                let cur = cursor.load()
                if cur >= total_work { break }
                let chunk = if cur < n_big { 1 } else { 8 }
                let start = cursor.fetch_add(chunk)
                if start >= total_work { break }
                var end = start + chunk
                if end > total_work { end = total_work }
                var idx = start
                while idx < end {
                    let f = order[idx]
                    let e = own_check_fn(
                        m, f, "", fn_kind, fn_ret_param_mask, op_tbl, mut fcfg, mut sc,
                        mut shared_bb_epoch, mut shared_bb_rpo, mut shared_vis_epoch,
                        mut v2l, mut wl2v, mut walloca,
                        mut wla, mut wlao, mut wlz,
                        mut wlr, mut wlfs, mut wld,
                        mut wmsgs, false, force_cfg
                    )
                    if e > 0 {
                        fn_has_err[f] = 1
                        any_err.store(1)
                    }
                    idx += 1
                }
            }
        })

        // Deterministic replay ONLY for functions that reported violations.
        if any_err.load() != 0 {
            var alloca_vregs = Vec[i64].with_capacity(64)
            var lv_alloca = Vec[i64].with_capacity(256)
            var lv_alloca_off = Vec[i64].with_capacity(256)
            var lv_is_zero = Vec[i64].with_capacity(256)
            var lv_root = Vec[i64].with_capacity(256)
            var lv_from_slot = Vec[i64].with_capacity(256)
            var lv_derived = Vec[i64].with_capacity(256)
            var fcfg = mir_fcfg_new()
            var sc = mir_scratch_new(0, 0)
            sc.cur_bb_epoch = 1800000000
            sc.cur_vis_epoch = 1800000000
            fid = 0
            while fid < nfns {
                if fn_has_err[fid] != 0 {
                    total_errs += own_check_fn(
                        m, fid, m.fn_names.get(fid), fn_kind, fn_ret_param_mask, op_tbl, mut fcfg, mut sc,
                        mut shared_bb_epoch, mut shared_bb_rpo, mut shared_vis_epoch,
                        mut v2l, mut l2v, mut alloca_vregs,
                        mut lv_alloca, mut lv_alloca_off, mut lv_is_zero,
                        mut lv_root, mut lv_from_slot, mut lv_derived,
                        mut out_msgs, emit_diags, force_cfg
                    )
                }
                fid += 1
            }
        }
    }

    if prof {
        let t3 = time.now_ns()
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [OWN] init=")
        sb.push_i64((t1 - t0) / 100000)
        sb.push_str(" ret_masks=")
        sb.push_i64((t2 - t1) / 100000)
        sb.push_str(" check_fns=")
        sb.push_i64((t3 - t2) / 100000)
        io.eprintln(sb.finish())
    }
    total_errs
}

/// Pure MIR ownership & borrow verifier returning all violation diagnostics as a `StrVec`
/// without mutating global compiler diagnostic state.
pub fn mir_own_verify(m: MirMod) -> StrVec {
    var msgs = StrVec.new()
    let _ = own_run_module(m, mut msgs, false, false)
    msgs
}

/// Runs ownership checks without their early-exit optimizations for verifier tests.
pub fn mir_own_verify_full_cfg(m: MirMod) -> StrVec {
    var msgs = StrVec.new()
    let _ = own_run_module(m, mut msgs, false, true)
    msgs
}

/// Runs the CFG/MIR ownership & borrow safety pass over `m`, emitting `diag_error(...)`
/// for every confirmed violation and returning the total error count.
pub fn mir_check_ownership(m: MirMod) -> i64 {
    var msgs = StrVec.new()
    own_run_module(m, mut msgs, true, false)
}

struct OwnV2lBox {
    v: Vec[i64],
}

/// Runs the CFG/MIR ownership & borrow safety pass directly on L2-resident `MirMod` shards
/// produced by parallel lowering, avoiding any global vreg/BB allocation.
pub fn mir_check_ownership_sharded(
    master_m: MirMod,
    shards: Vec[MirMod],
    sfids: Vec[i64],
    sstarts: Vec[i64],
    slens: Vec[i64],
    sowner: Vec[i64]
) -> i64 {
    mir_verify_and_check_ownership_sharded(master_m, shards, sfids, sstarts, slens, sowner, false)
}

/// Fused L2-hot post-lowering MIR verification + ownership/borrow checking across shards.
/// Reuses `nw` worker scratch buffers (instead of allocating per shard) and dispatches shards
/// in LPT descending order. Returns `-1` if MIR verification failed, else ownership error count.
pub fn mir_verify_and_check_ownership_sharded(
    master_m: MirMod,
    shards: Vec[MirMod],
    sfids: Vec[i64],
    sstarts: Vec[i64],
    slens: Vec[i64],
    sowner: Vec[i64],
    verify_first: bool
) -> i64 {
    let nfns = master_m.fn_names.len()
    let ns = shards.len()
    if nfns == 0 || ns == 0 { return 0 }
    let nw = par_worker_count(ns, 1)
    let prof = sys.has_env("GRACE_PROFILE")
    let t0 = if prof { time.now_ns() } else { 0 }

    var fn_kind = Vec[i64].zeroed(nfns)
    let op_tbl = mir_op_mask_table()
    let n_ro = master_m.ro_offs.len()
    let n_glob = master_m.glob_names.len()
    let n_ext = master_m.ext_syms.len()

    // Compute max shard sizes + LPT dispatch order so heaviest shards start at t=0!
    var max_nb: i64 = 64
    var max_nv: i64 = 256
    var sh_w = Vec[i64].with_capacity(ns)
    var sh_order = Vec[i64].with_capacity(ns)
    var si0: i64 = 0
    while si0 < ns {
        let nb = shards[si0].bb_first.len() + 64
        let nv = shards[si0].vreg_ty.len() + 64
        if nb > max_nb { max_nb = nb }
        if nv > max_nv { max_nv = nv }
        sh_w.push(shards[si0].in_op.len() + 4 * shards[si0].bb_first.len())
        sh_order.push(si0)
        si0 += 1
    }
    var oi0: i64 = 1
    while oi0 < ns {
        let key = sh_order[oi0]
        let kw = sh_w[key]
        var oj0 = oi0 - 1
        while oj0 >= 0 && sh_w[sh_order[oj0]] < kw {
            sh_order[oj0 + 1] = sh_order[oj0]
            oj0 -= 1
        }
        sh_order[oj0 + 1] = key
        oi0 += 1
    }

    // Allocate ONLY `nw` worker v2l/scratch buffers (NOT `ns`!) and classify fn names in parallel!
    var w_v2l = Vec[OwnV2lBox].with_capacity(nw)
    var w_sc = Vec[MirScratch].with_capacity(nw)
    var w_fcfg = Vec[MirFastCfg].with_capacity(nw)
    var wi0: i64 = 0
    while wi0 < nw {
        w_v2l.push(OwnV2lBox { v: Vec[i64].new() })
        w_sc.push(mir_scratch_new(0, 0))
        w_fcfg.push(mir_fcfg_new())
        wi0 += 1
    }
    let slice_fn = (nfns + nw - 1) / nw
    par_run(nw, |wid: i64| {
        let fst = wid * slice_fn
        var fen = fst + slice_fn
        if fen > nfns { fen = nfns }
        var f = fst
        while f < fen {
            fn_kind[f] = own_classify_fn(master_m.fn_names.get(f))
            f += 1
        }
        var v = Vec[i64].with_capacity(max_nv)
        var vi: i64 = 0
        while vi < max_nv { v.push(-1); vi += 1 }
        w_v2l[wid].v = take v
        if verify_first {
            w_sc[wid] = mir_scratch_new(max_nb, max_nv)
        }
    })
    var fid: i64 = 0
    let t1 = if prof { time.now_ns() } else { 0 }

    // 1. Interprocedural return-param masks across shards (reusing `nw` worker `w_v2l[wid]`!)
    var masks = Vec[i64].zeroed(nfns)
    var next_masks = Vec[i64].zeroed(nfns)
    var has_ptr_call = Bytes.zeroed(nfns)
    var prev_changed = Bytes.zeroed(nfns)
    var cur_changed = Bytes.zeroed(nfns)

    var mod_iter: i64 = 0
    var mod_changed = true
    while mod_changed && mod_iter < 16 {
        mod_changed = false
        mod_iter += 1
        let any_chg = AtomicI64.new(0)
        let cur_s1 = AtomicI64.new(0)
        par_run(nw, |wid: i64| {
            var wl2v = Vec[i64].with_capacity(256)
            var wpm = Vec[i64].with_capacity(256)
            var wai = Vec[i64].with_capacity(256)
            var woff = Vec[i64].with_capacity(256)
            var wspm = Vec[i64].with_capacity(64)
            while true {
                let idx = cur_s1.fetch_add(1)
                if idx >= ns { break }
                let sid = sh_order[idx]
                let st = sstarts[sid]
                let ln = slens[sid]
                var i: i64 = 0
                while i < ln {
                    let f = sfids[st + i]
                    if shards[sid].fn_entry_bb[f] >= 0 && (fn_kind[f] & OFN_IS_RT) == 0 &&
                        shards[sid].fn_ret_ty[f] == MT_PTR && shards[sid].fn_nparams[f] > 0
                    {
                        cur_changed[f] = 0
                        if mod_iter == 1 || has_ptr_call[f] != 0 {
                            let rm = own_ret_param_one_fn(
                                shards[sid], f, nfns, fn_kind, op_tbl, masks, mod_iter, prev_changed,
                                mut w_v2l[wid].v, mut wl2v, mut wpm, mut wai, mut woff, mut wspm, mut has_ptr_call
                            )
                            next_masks[f] = rm
                            if rm != masks[f] {
                                cur_changed[f] = 1
                                any_chg.store(1)
                            }
                        } else {
                            next_masks[f] = masks[f]
                        }
                    }
                    i += 1
                }
            }
        })
        cur_s1.free()
        if any_chg.load() != 0 {
            mod_changed = true
            fid = 0
            while fid < nfns {
                masks[fid] = next_masks[fid]
                prev_changed[fid] = cur_changed[fid]
                fid += 1
            }
        }
        any_chg.free()
    }
    let t2 = if prof { time.now_ns() } else { 0 }

    // 2. Fused L2-hot verification + ownership checking across shards in LPT order!
    var fn_has_err = Bytes.zeroed(nfns)
    let any_err = AtomicI64.new(0)
    let ver_bad = AtomicI64.new(0)
    let cur_s2 = AtomicI64.new(0)
    par_run(nw, |wid: i64| {
        var bb_epoch = Vec[i64].zeroed(max_nb)
        var bb_rpo = Vec[i64].zeroed(max_nb)
        var vis_epoch = Vec[i64].zeroed(max_nb)
        var wl2v = Vec[i64].with_capacity(256)
        var walloca = Vec[i64].with_capacity(64)
        var wla = Vec[i64].with_capacity(256)
        var wlao = Vec[i64].with_capacity(256)
        var wlz = Vec[i64].with_capacity(256)
        var wlr = Vec[i64].with_capacity(256)
        var wlfs = Vec[i64].with_capacity(256)
        var wld = Vec[i64].with_capacity(256)
        var wmsgs = StrVec.new()
        while true {
            let idx = cur_s2.fetch_add(1)
            if idx >= ns { break }
            let sid = sh_order[idx]
            let st = sstarts[sid]
            let ln = slens[sid]
            if verify_first {
                if !mir_verify_shard_reuse(
                    shards[sid], sfids, st, ln, op_tbl, nfns, n_ro, n_glob, n_ext,
                    mut w_sc[wid], mut w_fcfg[wid]
                ) {
                    ver_bad.store(1)
                    continue
                }
            }
            var i: i64 = 0
            while i < ln {
                let f = sfids[st + i]
                if (fn_kind[f] & OFN_IS_RT) == 0 {
                    let e = own_check_fn(
                        shards[sid], f, "", fn_kind, masks, op_tbl, mut w_fcfg[wid], mut w_sc[wid],
                        mut bb_epoch, mut bb_rpo, mut vis_epoch,
                        mut w_v2l[wid].v, mut wl2v, mut walloca,
                        mut wla, mut wlao, mut wlz,
                        mut wlr, mut wlfs, mut wld,
                        mut wmsgs, false, false
                    )
                    if e > 0 {
                        fn_has_err[f] = 1
                        any_err.store(1)
                    }
                }
                i += 1
            }
        }
    })
    cur_s2.free()

    let vbad = ver_bad.load()
    ver_bad.free()
    if vbad != 0 {
        any_err.free()
        return -1
    }

    var total_errs: i64 = 0
    if any_err.load() != 0 {
        var out_msgs = StrVec.new()
        var l2v = Vec[i64].with_capacity(256)
        var alloca_vregs = Vec[i64].with_capacity(64)
        var lv_alloca = Vec[i64].with_capacity(256)
        var lv_alloca_off = Vec[i64].with_capacity(256)
        var lv_is_zero = Vec[i64].with_capacity(256)
        var lv_root = Vec[i64].with_capacity(256)
        var lv_from_slot = Vec[i64].with_capacity(256)
        var lv_derived = Vec[i64].with_capacity(256)
        var fcfg = mir_fcfg_new()
        var sc = mir_scratch_new(0, 0)
        fid = 0
        while fid < nfns {
            if fn_has_err[fid] != 0 {
                let ow = sowner[fid]
                let nb = shards[ow].bb_first.len() + 64
                var bb_epoch = Vec[i64].zeroed(nb)
                var bb_rpo = Vec[i64].zeroed(nb)
                var vis_epoch = Vec[i64].zeroed(nb)
                total_errs += own_check_fn(
                    shards[ow], fid, master_m.fn_names.get(fid), fn_kind, masks, op_tbl, mut fcfg, mut sc,
                    mut bb_epoch, mut bb_rpo, mut vis_epoch,
                    mut w_v2l[0].v, mut l2v, mut alloca_vregs,
                    mut lv_alloca, mut lv_alloca_off, mut lv_is_zero,
                    mut lv_root, mut lv_from_slot, mut lv_derived,
                    mut out_msgs, true, false
                )
            }
            fid += 1
        }
    }
    any_err.free()

    if prof {
        let t3 = time.now_ns()
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [OWN-SHARD] init=")
        sb.push_i64((t1 - t0) / 100000)
        sb.push_str(" ret_masks=")
        sb.push_i64((t2 - t1) / 100000)
        sb.push_str(" check_fns=")
        sb.push_i64((t3 - t2) / 100000)
        io.eprintln(sb.finish())
    }
    total_errs
}
