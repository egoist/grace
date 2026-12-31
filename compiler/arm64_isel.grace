// AArch64 instruction selection from SSA MIR. The allocator keeps argument
// registers free, so calls and returns can be marshalled without spilling a
// permutation of live argument registers. A Grace V256 uses two adjacent Qs.
use std.str
use std.sync.{AtomicI64}
use compiler.par.{par_worker_count, par_run, par_for}
use compiler.mir.*
use compiler.arm64_enc.*
use compiler.arm64_regalloc.*
use compiler.arm64_simd.*

fn align16(n: i64) -> i64 { (n + 15) & -16 }

fn fp_reg(ty: i64) -> bool { ty == MT_F32 || ty == MT_F64 || ty == MT_V128 || ty == MT_V256 }

fn reg_width(ty: i64) -> i64 {
    if ty == MT_F32 { return MW_F32 }
    if ty == MT_F64 { return MW_F64 }
    if ty == MT_V128 { return MW_V128 }
    if ty == MT_V256 { return MW_V256 }
    MW_I64
}

fn slot_size(ty: i64) -> i64 {
    if ty == MT_V256 { return 32 }
    if ty == MT_V128 { return 16 }
    8
}

// Apple packs stack arguments at their natural alignment. Linux and Windows
// round the same scalar arguments to full eight-byte stack slots.
fn arg_width(darwin: bool, ty: i64) -> i64 {
    if darwin {
        if ty == MT_BOOL { return MW_U8 }
        if ty == MT_I8 { return MW_I8 }
        if ty == MT_I16 { return MW_I16 }
        if ty == MT_I32 { return MW_I32 }
    }
    reg_width(ty)
}

fn reg_move(mut a: Arm64Asm, ty: i64, dst: i64, src: i64) {
    if dst == src { return }
    if ty == MT_F32 { a64_rr(mut a, 0x1E204000, dst, src) }
    else if ty == MT_F64 { a64_rr(mut a, 0x1E604000, dst, src) }
    else if ty == MT_V128 || ty == MT_V256 {
        a64_vmov(mut a, dst, src)
        if ty == MT_V256 { a64_vmov(mut a, dst + 1, src + 1) }
    } else { a64_mov(mut a, dst, src) }
}

struct A64Frame {
    local_base: i64,
    save_base: i64,
    size: i64,
    incoming: i64,
    phi_base: i64,
    framed: bool,
    simd_mask: i64,
    long_br: bool,
    short_br: bool,
    epilogue_lbl: i64,
}

struct A64Args {
    ngp: i64,
    nfp: i64,
    stack: i64,
    darwin: bool,
    var_start: i64, // first variadic argument index, or -1 for non-variadic calls
}

fn arg_start(darwin: bool, var_start: i64) -> A64Args {
    A64Args { ngp: 0, nfp: 0, stack: 0, darwin: darwin, var_start: var_start }
}

fn call_var_start(m: MirMod, iid: i64, darwin: bool) -> i64 {
    let vsub = m.in_sub[iid] & 1023
    if darwin && m.in_op[iid] == MOP_CALL_EXT && vsub > 0 { vsub - 1 } else { -1 }
}

// A negative return value encodes a stack argument at offset -1-result.
fn arg_next(mut state: A64Args, ty: i64, idx: i64, pair_lo: bool) -> i64 {
    // Apple ARM64 variadic ABI: fixed args use x0..x7 / v0..v7 as usual,
    // every variadic arg is passed on the stack in an 8-byte-aligned slot.
    // Standard AAPCS64 (Linux/Windows) passes variadic args in registers like fixed args.
    if state.darwin && state.var_start >= 0 && idx >= state.var_start {
        let size = slot_size(ty)
        let alignment = if size > 16 { 16 } else { 8 }
        let off = (state.stack + alignment - 1) & -alignment
        state.stack = off + size
        return -1 - off
    }
    if fp_reg(ty) {
        let width = if ty == MT_V256 { 2 } else { 1 }
        if state.nfp + width <= 8 {
            let r = state.nfp
            state.nfp += width
            return r
        }
        state.nfp = 8
    } else {
        // AAPCS64 composite non-splitting rule: a 9..16-byte integer composite
        // cannot split across x7 and the stack; spill both halves onto the stack.
        if pair_lo && state.ngp == 7 { state.ngp = 8 }
        if state.ngp < 8 {
            let r = state.ngp
            state.ngp += 1
            return r
        }
    }
    let size = if state.darwin { mir_ty_size(ty) } else { slot_size(ty) }
    let alignment = if size > 16 { 16 } else { size }
    let off = (state.stack + alignment - 1) & -alignment
    state.stack = off + size
    -1 - off
}

fn call_arg(m: MirMod, iid: i64, i: i64) -> i64 {
    m.aux_a[m.in_aux_start[iid] + i]
}

fn arg_size(m: MirMod, iid: i64, darwin: bool) -> i64 {
    let var_start = call_var_start(m, iid, darwin)
    if m.in_aux_len[iid] <= 4 && var_start < 0 { return 0 }
    var args = arg_start(darwin, var_start)
    var i = 0
    while i < m.in_aux_len[iid] {
        let pair_lo = m.aux_b[m.in_aux_start[iid] + i] != 0
        let _ = arg_next(mut args, m.vreg_ty[call_arg(m, iid, i)], i, pair_lo)
        i += 1
    }
    align16(args.stack)
}

fn is_simd(op: i64) -> bool {
    (op >= MOP_VSPLAT && op <= MOP_VSHL) || (op >= MOP_AESENC && op <= MOP_SHA256MSG2)
}

// The SIMD selector uses v0..v7 for scratch. Only a spilled operand or
// result needs one of v8..v15, whose low halves must survive each call.
fn simd_spill_mask(m: MirMod, ra: Arm64Alloc, v: i64, idx: i64) -> i64 {
    if v < 0 || ra.reg[v] >= 0 || !fp_reg(m.vreg_ty[v]) { return 0 }
    let mask = if m.vreg_ty[v] == MT_V256 { 3 } else { 1 }
    mask << (8 + 2 * idx)
}

fn edge_has_phi_cycle(m: MirMod, ra: Arm64Alloc, bb: i64, target: i64) -> bool {
    if !has_phis(m, target) { return false }
    var srcs = Vec[i64].with_capacity(8)
    var dsts = Vec[i64].with_capacity(8)
    var iid = m.bb_first[target]
    while iid >= 0 && m.in_op[iid] == MOP_PHI {
        let src = phi_input(m, iid, bb)
        let dst = m.in_dst[iid]
        if src >= 0 && src != dst && (ra.reg[src] < 0 || ra.reg[src] != ra.reg[dst] || int_const(m, src)) {
            srcs.push(src)
            dsts.push(dst)
        }
        iid = m.in_next[iid]
    }
    var remaining = srcs.len()
    while remaining > 0 {
        let mark = remaining
        var i = 0
        while i < srcs.len() {
            if srcs[i] >= 0 {
                var blocked = false
                var j = 0
                while j < srcs.len() {
                    if i != j && srcs[j] >= 0 && location_overlap(m, ra, dsts[i], srcs[j]) {
                        blocked = true
                        break
                    }
                    j += 1
                }
                if !blocked {
                    srcs[i] = -1
                    remaining -= 1
                }
            }
            i += 1
        }
        if remaining == mark { return true }
    }
    false
}

fn block_needs_phi_scratch(m: MirMod, cfg: MirCfg, ra: Arm64Alloc, r: i64) -> bool {
    let target = cfg.rpo[r]
    var k = cfg.pred_start[r]
    let stop = k + cfg.pred_len[r]
    while k < stop {
        let pred_bb = cfg.rpo[cfg.preds[k]]
        if edge_has_phi_cycle(m, ra, pred_bb, target) { return true }
        k += 1
    }
    false
}

// Layout at increasing addresses: outgoing arguments, register saves, locals,
// parallel-copy scratch, previous FP + LR, incoming stack arguments.
fn plan_frame(m: MirMod, cfg: MirCfg, ra: Arm64Alloc, darwin: bool) -> A64Frame {
    var incoming = arg_start(darwin, -1)
    var i = 0
    while i < m.fn_nparams[cfg.fid] {
        let pv = m.fn_param_vregs[m.fn_param_vregs_start[cfg.fid] + i]
        let pair_lo = pv >= 0 && m.vreg_def[pv] >= 0 && m.in_sub[m.vreg_def[pv]] != 0
        let _ = arg_next(mut incoming, if pv >= 0 { m.vreg_ty[pv] } else { MT_I64 }, i, pair_lo)
        i += 1
    }
    let incoming_size = align16(incoming.stack)
    var outgoing = 0
    var max_phi = 0
    var have_call = false
    var simd_mask = 0
    var count = 0
    i = 0
    while i < cfg.n_rpo {
        var bytes = 0
        var phis = 0
        var iid = m.bb_first[cfg.rpo[i]]
        while iid >= 0 {
            count += 1
            let op = m.in_op[iid]
            if op == MOP_PHI { bytes += slot_size(m.in_ty[iid]); phis += 1 }
            if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT ||
                op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
                let n = arg_size(m, iid, darwin)
                if (op != MOP_TAILCALL && op != MOP_TAILCALL_IND) || n > incoming_size {
                    if n > outgoing { outgoing = n }
                    have_call = true
                }
            }
            if op == MOP_FIBER_SWAP || (op == MOP_CPUID && m.in_sub[iid] >= 16) { have_call = true }
            let idst = m.in_dst[iid]
            if idst >= 0 && fp_reg(m.in_ty[iid]) {
                let dr = ra.reg[idst]
                if dr >= 8 && dr <= 15 {
                    simd_mask |= if m.in_ty[iid] == MT_V256 { 3 << dr } else { 1 << dr }
                }
            }
            if is_simd(op) && op != MOP_VLOAD && op != MOP_VSTORE && op != MOP_VSPLAT {
                let dst = m.in_dst[iid]
                let mask = arm64_operand_mask(m, iid)
                if (mask & 1) != 0 { simd_mask |= simd_spill_mask(m, ra, m.in_a[iid], 0) }
                if (mask & 2) != 0 { simd_mask |= simd_spill_mask(m, ra, m.in_b[iid], 1) }
                if (mask & 4) != 0 { simd_mask |= simd_spill_mask(m, ra, m.in_c[iid], 2) }
                simd_mask |= simd_spill_mask(m, ra, dst, 3)
            }
            iid = m.in_next[iid]
        }
        if phis > 1 && bytes > max_phi && block_needs_phi_scratch(m, cfg, ra, i) { max_phi = bytes }
        i += 1
    }
    var save_bytes = 0
    var saved = ra.saved_mask | simd_mask
    while saved != 0 {
        save_bytes += 8
        saved &= saved - 1
    }
    let locals = outgoing + align16(save_bytes)
    let phi = locals + align16(ra.frame_size)
    let size = phi + align16(max_phi)
    A64Frame {
        local_base: locals, save_base: outgoing, size: size,
        incoming: incoming_size, phi_base: phi, simd_mask: simd_mask,
        framed: have_call || size != 0 || incoming_size != 0,
        long_br: count > 8192,
        short_br: count <= 256,
        epilogue_lbl: -1,
    }
}

fn save_bank(mut a: Arm64Asm, store: bool, base: i64, mask: i64, fp: bool) -> i64 {
    var off = base
    var r = if fp { 8 } else { 19 }
    let end = if fp { 15 } else { 27 }
    while r <= end {
        if (mask & (1 << r)) != 0 {
            if off < 512 && (mask & (2 << r)) != 0 {
                var pair = if fp { 0x6D000000 } else { 0xA9000000 }
                if !store { pair |= 0x400000 }
                a64_emit(mut a, pair | (off << 12) | ((r + 1) << 10) | (31 << 5) | r)
                off += 16
                r += 1
            } else {
                a64_mem(mut a, store, if fp { MW_F64 } else { MW_I64 }, r, 31, off)
                off += 8
            }
        }
        r += 1
    }
    off
}

fn save_regs(mut a: Arm64Asm, ra: Arm64Alloc, f: A64Frame, store: bool) {
    var off = f.save_base
    if ra.saved_mask != 0 { off = save_bank(mut a, store, off, ra.saved_mask, false) }
    if f.simd_mask != 0 { let _ = save_bank(mut a, store, off, f.simd_mask, true) }
}

fn enter_frame(mut a: Arm64Asm, ra: Arm64Alloc, f: A64Frame) {
    if !f.framed { return }
    a64_emit(mut a, 0xA9BF7BFD) // stp fp, lr, [sp, #-16]!
    a64_emit(mut a, 0x910003FD) // mov fp, sp
    // Touch each Windows stack guard page in order, including any outgoing
    // argument area. x16 is volatile and incoming x0..x7 are still live.
    if a.windows && f.size >= 4096 {
        let probe = a64_label(mut a)
        a64_mov_imm(mut a, 16, f.size >> 12)
        a64_bind(mut a, probe)
        a64_addr(mut a, 31, 31, -4096)
        a64_mem(mut a, false, MW_I64, 31, 31, 0)
        a64_addr(mut a, 16, 16, -1)
        a64_branch(mut a, 0xB5000010, probe) // cbnz x16, probe
        if (f.size & 4095) != 0 {
            a64_addr(mut a, 31, 31, -(f.size & 4095))
            a64_mem(mut a, false, MW_I64, 31, 31, 0)
        }
    } else { a64_addr(mut a, 31, 31, -f.size) }
    save_regs(mut a, ra, f, true)
}

fn leave_frame(mut a: Arm64Asm, ra: Arm64Alloc, f: A64Frame) {
    if !f.framed { return }
    save_regs(mut a, ra, f, false)
    if f.size != 0 { a64_emit(mut a, 0x910003BF) } // mov sp, fp
    a64_emit(mut a, 0xA8C17BFD)
}

fn int_const(m: MirMod, v: i64) -> bool {
    v >= 0 && m.vreg_def[v] >= 0 && m.in_dead[m.vreg_def[v]] == 0 && m.in_op[m.vreg_def[v]] == MOP_CONST_I64
}

fn remat(m: MirMod, ra: Arm64Alloc, v: i64) -> bool {
    if v < 0 { return false }
    if int_const(m, v) { return true }
    if ra.reg[v] >= 0 { return false }
    if ra.vreg_flags[v] == A64_VF_REMAT_VSPLAT { return true }
    let id = m.vreg_def[v]
    if id < 0 { return false }
    let op = m.in_op[id]
    (op >= MOP_CONST_I64 && op <= MOP_CONST_FN) || op == MOP_ALLOCA
}

fn simd_lane_size(sub: i64) -> i64 {
    if sub <= VSUB_U8X32 { return 0 }
    if sub <= VSUB_I32X8 || sub == VSUB_F32X4 || sub == VSUB_F32X8 { return 2 }
    3
}

// Load a value into its allocated register, rematerializing constants and
// stack addresses into the requested temporary when necessary.
fn source(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, v: i64, tmp: i64) -> i64 {
    if v < 0 { return -1 }
    if ra.reg[v] >= 0 { return ra.reg[v] }
    let id = m.vreg_def[v]
    let op = m.in_op[id]
    let imm = m.in_imm[id]
    if op == MOP_CONST_I64 {
        a64_mov_imm(mut a, tmp, imm)
    } else if op == MOP_CONST_F64 {
        a64_mov_imm(mut a, 8, imm)
        a64_rr(mut a, 0x9E670000, tmp, 8)
        if m.vreg_ty[v] == MT_F32 { a64_rr(mut a, 0x1E624000, tmp, tmp) }
    } else if op == MOP_CONST_STR || op == MOP_CONST_GLOBAL || op == MOP_CONST_FN {
        let kind = if op == MOP_CONST_STR { A64_REL_RO } else if op == MOP_CONST_GLOBAL { A64_REL_GLOB } else { A64_REL_FN }
        a64_symbol(mut a, tmp, kind, imm, 0)
    } else if op == MOP_ALLOCA {
        let align = m.in_sub[id]
        var off = f.local_base + ra.offset[v]
        if align > 16 { off += align - 1 }
        a64_addr(mut a, tmp, 31, off)
        if align > 16 {
            var shift = 0
            while (1 << shift) < align && shift < 62 { shift += 1 }
            if (1 << shift) != align { a.error = "invalid AArch64 alloca alignment"; return tmp }
            let mask = 0x92400000 | ((64 - shift) << 16) | ((63 - shift) << 10)
            a64_rr(mut a, mask, tmp, tmp)
        }
    } else if op == MOP_VSPLAT && ra.vreg_flags[v] == A64_VF_REMAT_VSPLAT {
        let sz = simd_lane_size(m.in_sub[id])
        let c = m.in_imm[m.vreg_def[m.in_a[id]]]
        let _ = a64_neon_movi(mut a, sz, tmp, c)
        if m.vreg_ty[v] == MT_V256 { let _ = a64_neon_movi(mut a, sz, tmp + 1, c) }
    } else {
        a64_mem(mut a, false, reg_width(m.vreg_ty[v]), tmp, 31, f.local_base + ra.offset[v])
    }
    tmp
}

fn source_const_direct(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, v: i64, tmp: i64) -> i64 {
    if int_const(m, v) {
        a64_mov_imm(mut a, tmp, m.in_imm[m.vreg_def[v]])
        return tmp
    }
    source(mut a, m, ra, f, v, tmp)
}

fn into_reg(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, v: i64, rd: i64) {
    let src = source(mut a, m, ra, f, v, rd)
    reg_move(mut a, m.vreg_ty[v], rd, src)
}

fn into_reg_const_direct(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, v: i64, rd: i64) {
    let src = source_const_direct(mut a, m, ra, f, v, rd)
    reg_move(mut a, m.vreg_ty[v], rd, src)
}

fn destination(ra: Arm64Alloc, v: i64, tmp: i64) -> i64 {
    if v >= 0 && ra.reg[v] >= 0 { return ra.reg[v] }
    tmp
}

fn commit_reg(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, v: i64, reg: i64) {
    if v < 0 { return }
    let ty = m.vreg_ty[v]
    if ra.reg[v] >= 0 { reg_move(mut a, ty, ra.reg[v], reg) }
    else { a64_mem(mut a, true, reg_width(ty), reg, 31, f.local_base + ra.offset[v]) }
}

fn emit_args(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, fid: i64) {
    var args = arg_start(a.darwin, -1)
    var i = 0
    while i < m.fn_nparams[fid] {
        let v = m.fn_param_vregs[m.fn_param_vregs_start[fid] + i]
        let ty = if v < 0 { MT_I64 } else { m.vreg_ty[v] }
        let pair_lo = v >= 0 && m.vreg_def[v] >= 0 && m.in_sub[m.vreg_def[v]] != 0
        let r = arg_next(mut args, ty, i, pair_lo)
        if v >= 0 && m.vreg_def[v] >= 0 && m.in_dead[m.vreg_def[v]] == 0 {
            if r >= 0 { commit_reg(mut a, m, ra, f, v, r) }
            else {
                let rd = destination(ra, v, if fp_reg(ty) { 0 } else { 8 })
                a64_mem(mut a, false, arg_width(a.darwin, ty), rd, 29, 16 + (-1 - r))
                commit_reg(mut a, m, ra, f, v, rd)
            }
        }
        i += 1
    }
}

fn emit_call(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let op = m.in_op[iid]
    let var_start = call_var_start(m, iid, a.darwin)
    let tail = op == MOP_TAILCALL || op == MOP_TAILCALL_IND
    let jump = tail && arg_size(m, iid, a.darwin) <= f.incoming
    let indirect = op == MOP_CALL_IND || op == MOP_TAILCALL_IND
    // Stack arguments first. This leaves x0..x7 and v0..v7 available for
    // assembling spilled pairs without disturbing already assigned arguments.
    let passes = if m.in_aux_len[iid] <= 4 && var_start < 0 { 1 } else { 2 }
    var pass = passes
    while pass > 0 {
        var args = arg_start(a.darwin, var_start)
        var i = 0
        while i < m.in_aux_len[iid] {
            let v = call_arg(m, iid, i)
            let ty = m.vreg_ty[v]
            let pair_lo = m.aux_b[m.in_aux_start[iid] + i] != 0
            let r = arg_next(mut args, ty, i, pair_lo)
            if r < 0 && pass == 2 {
                let src = source_const_direct(mut a, m, ra, f, v, 0)
                a64_mem(mut a, true, arg_width(a.darwin, ty), src, if jump { 29 } else { 31 }, (if jump { 16 } else { 0 }) - 1 - r)
            } else if r >= 0 && pass == 1 {
                into_reg_const_direct(mut a, m, ra, f, v, r)
            }
            i += 1
        }
        pass -= 1
    }
    if indirect { into_reg(mut a, m, ra, f, m.in_a[iid], 16) }
    if jump { leave_frame(mut a, ra, f) }
    if indirect { a64_emit(mut a, if jump { 0xD61F0200 } else { 0xD63F0200 }) }
    else { a64_call(mut a, m.in_imm[iid], op == MOP_CALL_EXT, jump) }
    if tail && !jump {
        leave_frame(mut a, ra, f)
        a64_emit(mut a, 0xD65F03C0)
    } else if !tail {
        if (m.in_sub[iid] & CALL_SUB_PAIR_RET) != 0 && m.in_b[iid] >= 0 {
            let rslot = m.in_b[iid]
            let rdef = m.vreg_def[rslot]
            if rdef >= 0 && m.in_op[rdef] == MOP_ALLOCA && m.in_sub[rdef] <= 16 {
                let roff = f.local_base + ra.offset[rslot]
                a64_mem(mut a, true, MW_I64, 0, 31, roff)
                a64_mem(mut a, true, MW_I64, 1, 31, roff + 8)
            } else {
                let base = source(mut a, m, ra, f, rslot, 16)
                a64_mem(mut a, true, MW_I64, 0, base, 0)
                a64_mem(mut a, true, MW_I64, 1, base, 8)
            }
        }
        commit_reg(mut a, m, ra, f, m.in_dst[iid], 0)
    }
}

// A64 condition encoding. FP LT and LE use MI and LS to exclude unordered.
fn condition(cc: i64, fp: bool) -> i64 {
    if cc == CC_EQ { return 0 }
    if cc == CC_NE { return 1 }
    if cc == CC_SLT || (fp && cc == CC_ULT) { return if fp { 4 } else { 11 } }
    if cc == CC_SLE || (fp && cc == CC_ULE) { return if fp { 9 } else { 13 } }
    if cc == CC_SGT || (fp && cc == CC_UGT) { return 12 }
    if cc == CC_SGE || (fp && cc == CC_UGE) { return 10 }
    if cc == CC_ULT { return 3 }
    if cc == CC_ULE { return 9 }
    if cc == CC_UGT { return 8 }
    2
}

fn cset(mut a: Arm64Asm, rd: i64, cond: i64) {
    a64_emit(mut a, 0x9A9F07E0 | ((cond ^ 1) << 12) | rd)
}

fn emit_cmp_imm(mut a: Arm64Asm, x: i64, imm: i64) {
    let mag = if imm < 0 { -imm } else { imm }
    let base = if imm < 0 { 0xB1000000 } else { 0xF1000000 }
    if mag < 4096 {
        a64_rr(mut a, base | (mag << 10), 31, x)
    } else {
        a64_rr(mut a, base | 0x400000 | ((mag >> 12) << 10), 31, x)
    }
}

fn cmp_values(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, v0: i64, v1: i64, cc: i64) -> i64 {
    if int_const(m, v1) && a64_cmp_imm_fits(m.in_imm[m.vreg_def[v1]]) {
        let x = source(mut a, m, ra, f, v0, 4)
        emit_cmp_imm(mut a, x, m.in_imm[m.vreg_def[v1]])
        return cc
    }
    if int_const(m, v0) && a64_cmp_imm_fits(m.in_imm[m.vreg_def[v0]]) {
        let y = source(mut a, m, ra, f, v1, 4)
        emit_cmp_imm(mut a, y, m.in_imm[m.vreg_def[v0]])
        return mir_cc_swap(cc)
    }
    let x = source(mut a, m, ra, f, v0, 4)
    let y = source(mut a, m, ra, f, v1, 5)
    a64_rrr(mut a, 0xEB000000, 31, x, y)
    cc
}

fn int_imm(mut a: Arm64Asm, op: i64, dst: i64, x: i64, imm: i64, allow_two_inst: bool) -> bool {
    if op == MOP_ADD || op == MOP_SUB {
        if a64_cmp_imm_fits(imm) || (allow_two_inst && imm > -16777216 && imm < 16777216) {
            a64_addr(mut a, dst, x, if op == MOP_SUB { -imm } else { imm })
            return true
        }
    } else if op == MOP_AND || op == MOP_OR || op == MOP_XOR {
        let enc = a64_logical_imm(imm)
        if enc < 0 { return false }
        let base = if op == MOP_AND { 0x92000000 } else if op == MOP_OR { 0xB2000000 } else { 0xD2000000 }
        a64_rr(mut a, base | enc, dst, x)
        return true
    } else if op == MOP_SHL || op == MOP_ASHR || op == MOP_LSHR || op == MOP_ROTR || op == MOP_ROTL {
        let k = imm & 63
        if k == 0 { a64_mov(mut a, dst, x) }
        else if op == MOP_SHL { a64_rr(mut a, 0xD3400000 | ((64 - k) << 16) | ((63 - k) << 10), dst, x) }
        else if op == MOP_LSHR { a64_rr(mut a, 0xD340FC00 | (k << 16), dst, x) }
        else if op == MOP_ASHR { a64_rr(mut a, 0x9340FC00 | (k << 16), dst, x) }
        else {
            let amount = if op == MOP_ROTL { 64 - k } else { k }
            a64_rrr(mut a, 0x93C00000 | (amount << 10), dst, x, x)
        }
        return true
    }
    false
}

fn emit_int(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    let d = destination(ra, dst, 7)
    var v0 = m.in_a[iid]
    var v1 = m.in_b[iid]
    if op == MOP_ICMP {
        let eff_cc = cmp_values(mut a, m, ra, f, v0, v1, m.in_sub[iid])
        cset(mut a, d, condition(eff_cc, false))
        commit_reg(mut a, m, ra, f, dst, d)
        return
    }
    if (op == MOP_ADD || op == MOP_AND || op == MOP_OR || op == MOP_XOR) &&
       (arm64_imm_operand(m, op, v0, v1) == 1 || (int_const(m, v0) && !int_const(m, v1) && ra.reg[v0] < 0))
    {
        let t = v0
        v0 = v1
        v1 = t
    }
    let x = source(mut a, m, ra, f, v0, 4)
    if int_const(m, v1) && int_imm(mut a, op, d, x, m.in_imm[m.vreg_def[v1]], ra.reg[v1] < 0) {
        commit_reg(mut a, m, ra, f, dst, d)
        return
    }
    let y = source(mut a, m, ra, f, v1, 5)
    if op == MOP_ADD { a64_rrr(mut a, 0x8B000000, d, x, y) }
    else if op == MOP_SUB { a64_rrr(mut a, 0xCB000000, d, x, y) }
    else if op == MOP_MUL { a64_rrr(mut a, 0x9B007C00, d, x, y) }
    else if op == MOP_MULHI_U { a64_rrr(mut a, if m.in_sub[iid] != 0 { 0x9B407C00 } else { 0x9BC07C00 }, d, x, y) }
    else if op == MOP_SDIV || op == MOP_UDIV || op == MOP_SREM || op == MOP_UREM {
        let div = if op == MOP_SDIV || op == MOP_SREM { 0x9AC00C00 } else { 0x9AC00800 }
        if op == MOP_SREM || op == MOP_UREM {
            a64_rrr(mut a, div, 8, x, y)
            a64_rrr(mut a, 0x9B008000 | (x << 10), d, 8, y)
        } else { a64_rrr(mut a, div, d, x, y) }
    } else if op == MOP_AND { a64_rrr(mut a, 0x8A000000, d, x, y) }
    else if op == MOP_OR { a64_rrr(mut a, 0xAA000000, d, x, y) }
    else if op == MOP_XOR { a64_rrr(mut a, 0xCA000000, d, x, y) }
    else if op == MOP_SHL { a64_rrr(mut a, 0x9AC02000, d, x, y) }
    else if op == MOP_LSHR { a64_rrr(mut a, 0x9AC02400, d, x, y) }
    else if op == MOP_ASHR { a64_rrr(mut a, 0x9AC02800, d, x, y) }
    else if op == MOP_ROTR { a64_rrr(mut a, 0x9AC02C00, d, x, y) }
    else if op == MOP_ROTL {
        a64_rrr(mut a, 0xCB000000, 8, 31, y)
        a64_rrr(mut a, 0x9AC02C00, d, x, 8)
    } else if op == MOP_NEG { a64_rrr(mut a, 0xCB000000, d, 31, x) }
    else if op == MOP_NOT { a64_rrr(mut a, 0xAA200000, d, 31, x) }
    else if op == MOP_CLZ { a64_rr(mut a, 0xDAC01000, d, x) }
    else if op == MOP_CTZ {
        a64_rr(mut a, 0xDAC00000, d, x)
        a64_rr(mut a, 0xDAC01000, d, d)
        let va = m.in_a[iid]
        if va >= 0 && ra.vreg_flags[va] == A64_VF_NIBBLE_MASK {
            a64_rr(mut a, 0xD342FC00, 8, d)
            a64_emit(mut a, 0xF100001F | (64 << 10) | (d << 5))
            a64_rrr(mut a, 0x9A800000, d, d, 8)
        }
    } else if op == MOP_POPCNT {
        a64_rr(mut a, 0x9E670000, 0, x)
        a64_emit(mut a, 0x0E205800)
        a64_emit(mut a, 0x0E31B800)
        a64_emit(mut a, 0x0E013C00 | d)
    } else if op == MOP_BSWAP {
        if m.in_sub[iid] == 2 || m.in_ty[iid] == MT_I16 {
            a64_rr(mut a, 0x5AC00400, d, x)
            a64_rr(mut a, 0x53003C00, d, d)
        } else if m.in_sub[iid] == 4 || m.in_ty[iid] == MT_I32 { a64_rr(mut a, 0x5AC00800, d, x) }
        else { a64_rr(mut a, 0xDAC00C00, d, x) }
    } else if op == MOP_SADD_OVF || op == MOP_SSUB_OVF {
        a64_rrr(mut a, if op == MOP_SADD_OVF { 0xAB000000 } else { 0xEB000000 }, 31, x, y)
        cset(mut a, d, 6)
    } else if op == MOP_SMUL_OVF {
        a64_rrr(mut a, 0x9B007C00, 8, x, y)
        a64_rrr(mut a, 0x9B407C00, 16, x, y)
        a64_rrr(mut a, 0xEB80FC00, 31, 16, 8)
        cset(mut a, d, 1)
    } else if op == MOP_SADD_SAT || op == MOP_SSUB_SAT {
        // Overflow clamps to MAX xor the sign mask of the first operand.
        a64_mov_imm(mut a, 8, 0x7FFFFFFFFFFFFFFF)
        a64_rrr(mut a, 0xCA80FC00, 8, 8, x)
        a64_rrr(mut a, if op == MOP_SADD_SAT { 0xAB000000 } else { 0xEB000000 }, d, x, y)
        a64_rrr(mut a, 0x9A806000, d, 8, d)
    } else { a.error = "unsupported AArch64 integer opcode"; return }
    commit_reg(mut a, m, ra, f, dst, d)
}

fn emit_float(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    let d = destination(ra, dst, 7)
    let x = source(mut a, m, ra, f, m.in_a[iid], 4)
    let y = source(mut a, m, ra, f, m.in_b[iid], 5)
    let precision = if m.vreg_ty[m.in_a[iid]] == MT_F32 { 0 } else { 1 << 22 }
    if op == MOP_FADD { a64_rrr(mut a, 0x1E202800 | precision, d, x, y) }
    else if op == MOP_FSUB { a64_rrr(mut a, 0x1E203800 | precision, d, x, y) }
    else if op == MOP_FMUL { a64_rrr(mut a, 0x1E200800 | precision, d, x, y) }
    else if op == MOP_FDIV { a64_rrr(mut a, 0x1E201800 | precision, d, x, y) }
    else if op == MOP_FNEG { a64_rr(mut a, 0x1E214000 | precision, d, x) }
    else if op == MOP_FSQRT { a64_rr(mut a, 0x1E21C000 | precision, d, x) }
    else if op == MOP_FABS { a64_rr(mut a, 0x1E20C000 | precision, d, x) }
    else if op == MOP_FMIN || op == MOP_FMAX {
        a64_rrr(mut a, 0x1E202000 | precision, 0, x, y)
        let cond = if op == MOP_FMIN { 4 } else { 12 }
        a64_rrr(mut a, 0x1E200C00 | precision | (cond << 12), d, x, y)
    } else if op == MOP_FFMA {
        let z = source(mut a, m, ra, f, m.in_c[iid], 6)
        a64_rrr(mut a, 0x1F000000 | precision | (z << 10), d, x, y)
    } else if op == MOP_FFLOOR { a64_rr(mut a, 0x1E254000 | precision, d, x) }
    else if op == MOP_FCEIL { a64_rr(mut a, 0x1E24C000 | precision, d, x) }
    else if op == MOP_FROUND { a64_rr(mut a, 0x1E264000 | precision, d, x) }
    else if op == MOP_FTRUNC { a64_rr(mut a, 0x1E25C000 | precision, d, x) }
    else if op == MOP_FCMP {
        a64_rrr(mut a, 0x1E202000 | precision, 0, x, y)
        cset(mut a, d, condition(m.in_sub[iid], true))
    } else if op == MOP_I64_TO_F64 { a64_rr(mut a, if m.in_ty[iid] == MT_F32 { 0x9E220000 } else { 0x9E620000 }, d, x) }
    else if op == MOP_F64_TO_I64 { a64_rr(mut a, 0x9E380000 | precision, d, x) }
    else if op == MOP_F64_TO_F32 { a64_rr(mut a, 0x1E624000, d, x) }
    else if op == MOP_F32_TO_F64 { a64_rr(mut a, 0x1E22C000, d, x) }
    else if op == MOP_F64_TO_BITS { a64_rr(mut a, 0x9E660000, d, x) }
    else if op == MOP_BITS_TO_F64 { a64_rr(mut a, 0x9E670000, d, x) }
    else if op == MOP_F32_TO_BITS { a64_rr(mut a, 0x1E260000, d, x) }
    else if op == MOP_BITS_TO_F32 { a64_rr(mut a, 0x1E270000, d, x) }
    else if op == MOP_F16_TO_F32 {
        a64_rr(mut a, 0x1E270000, d, x)
        a64_rr(mut a, 0x1EE24000, d, d)
    } else if op == MOP_F32_TO_F16 {
        a64_rr(mut a, 0x1E23C000, 0, x)
        a64_rr(mut a, 0x1E260000, d, 0)
        a64_rr(mut a, 0x53003C00, d, d)
    } else { a.error = "unsupported AArch64 floating-point opcode"; return }
    commit_reg(mut a, m, ra, f, dst, d)
}

fn mem_loop(mut a: Arm64Asm, reverse: bool, fill: bool, done: i64) {
    let chunk = a64_label(mut a)
    let tail = a64_label(mut a)
    let bytes = a64_label(mut a)
    let step = if fill { 16 } else { 32 }
    if reverse {
        a64_rrr(mut a, 0x8B000000, 0, 0, 2)
        a64_rrr(mut a, 0x8B000000, 1, 1, 2)
    }
    a64_rr(mut a, 0xF1000000 | (step << 10), 31, 2)
    a64_branch(mut a, 0x54000003, tail) // b.lo
    a64_bind(mut a, chunk)
    if fill { a64_emit(mut a, 0x3C810400) } // str q0,[x0],16
    else if reverse {
        a64_emit(mut a, 0xADFF0420) // ldp q0,q1,[x1,-32]!
        a64_emit(mut a, 0xADBF0400)
    } else {
        a64_emit(mut a, 0xACC10420)
        a64_emit(mut a, 0xAC810400)
    }
    a64_addr(mut a, 2, 2, -step)
    a64_rr(mut a, 0xF1000000 | (step << 10), 31, 2)
    a64_branch(mut a, 0x54000002, chunk)
    a64_bind(mut a, tail)
    a64_branch(mut a, 0xB4000002, done)
    a64_bind(mut a, bytes)
    if fill { a64_emit(mut a, 0x38001401) }
    else if reverse {
        a64_emit(mut a, 0x385FFC23)
        a64_emit(mut a, 0x381FFC03)
    } else {
        a64_emit(mut a, 0x38401423)
        a64_emit(mut a, 0x38001403)
    }
    a64_emit(mut a, 0xF1000442)
    a64_branch(mut a, 0x54000001, bytes)
}

fn memory_bulk(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let op = m.in_op[iid]
    let count = m.in_c[iid]
    let fill = op == MOP_MEMSET
    into_reg(mut a, m, ra, f, m.in_a[iid], 0)
    into_reg(mut a, m, ra, f, m.in_b[iid], 1)
    if fill { a64_emit(mut a, 0x4E010C20) } // dup v0.16b,w1
    if int_const(m, count) {
        let n = m.in_imm[m.vreg_def[count]]
        if n == 0 { return }
        if n == 1 || n == 2 || n == 4 || n == 8 {
            let w = if n == 1 { MW_U8 } else if n == 2 { MW_U16 } else if n == 4 { MW_U32 } else { MW_I64 }
            if fill { a64_rr(mut a, 0x9E660000, 3, 0) }
            else { a64_mem(mut a, false, w, 3, 1, 0) }
            a64_mem(mut a, true, w, 3, 0, 0)
            return
        }
        if n >= 16 && n <= 64 {
            // Read all fragments before any store for overlapping memmove.
            let blocks = (n + 15) >> 4
            var i = 0
            while !fill && i < blocks {
                let off = if i + 1 == blocks { n - 16 } else { i * 16 }
                a64_mem(mut a, false, MW_V128, i, 1, off)
                i += 1
            }
            i = 0
            while i < blocks {
                let off = if i + 1 == blocks { n - 16 } else { i * 16 }
                a64_mem(mut a, true, MW_V128, if fill { 0 } else { i }, 0, off)
                i += 1
            }
            return
        }
    }
    into_reg(mut a, m, ra, f, count, 2)
    let done = a64_label(mut a)
    if op == MOP_MEMMOVE {
        let forward = a64_label(mut a)
        a64_rrr(mut a, 0xEB000000, 31, 0, 1)
        a64_branch(mut a, 0x54000009, forward)
        mem_loop(mut a, true, false, done)
        a64_branch(mut a, 0x14000000, done)
        a64_bind(mut a, forward)
    }
    mem_loop(mut a, false, fill, done)
    a64_bind(mut a, done)
}

fn addr_scale(mut a: Arm64Asm, d: i64, base: i64, idx: i64, scale: i64) {
    if scale == 1 || scale == 2 || scale == 4 || scale == 8 || scale == 16 || scale == 32 {
        var shift = 0
        while (1 << shift) != scale { shift += 1 }
        a64_rrr(mut a, 0x8B000000 | (shift << 10), d, base, idx)
    } else {
        a64_mov_imm(mut a, 8, scale)
        a64_rrr(mut a, 0x9B000000 | (base << 10), d, idx, 8)
    }
}

fn emit_memory(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let op = m.in_op[iid]
    if op == MOP_MEMCPY || op == MOP_MEMSET || op == MOP_MEMMOVE {
        memory_bulk(mut a, m, ra, f, iid)
        return
    }
    let dst = m.in_dst[iid]
    let sub = m.in_sub[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    let vc = m.in_c[iid]
    let def = m.vreg_def[va]
    let indexed = op == MOP_LOAD_IDX || op == MOP_STORE_IDX || (op == MOP_LEA && vb >= 0)
    let store = op == MOP_STORE || op == MOP_STORE_IDX || op == MOP_VSTORE
    var w = if op == MOP_STORE_IDX { mir_unpack_store_idx_mw(sub) } else { sub }
    if op == MOP_VLOAD { w = reg_width(m.vreg_ty[dst]) }
    if op == MOP_VSTORE { w = reg_width(m.vreg_ty[vb]) }
    var base = 31
    var disp = m.in_imm[iid]
    var index = -1
    var scaled = false
    if !indexed && op != MOP_PREFETCH && m.in_op[def] == MOP_ALLOCA && m.in_sub[def] <= 16 {
        disp += f.local_base + ra.offset[va]
    } else { base = source(mut a, m, ra, f, va, 4) }
    if indexed {
        let idx = source(mut a, m, ra, f, vb, 5)
        let scale = if op == MOP_STORE_IDX { mir_unpack_store_idx_scale(sub) } else { vc }
        if op != MOP_LEA && disp == 0 && w != MW_V256 && (scale == 1 || scale == mir_mw_bytes(w)) {
            index = idx
            scaled = scale != 1
        } else {
            let addr = if op == MOP_LEA { destination(ra, dst, 7) } else { 16 }
            addr_scale(mut a, addr, base, idx, scale)
            base = addr
        }
    }
    if op == MOP_LEA {
        let d = destination(ra, dst, 7)
        a64_addr(mut a, d, base, disp)
        commit_reg(mut a, m, ra, f, dst, d)
        return
    }
    if op == MOP_PREFETCH {
        a64_rr(mut a, 0xF9800000, if sub == 0 { 0 } else { 16 }, base)
        return
    }
    var rt = destination(ra, dst, 6)
    if store {
        let v = if op == MOP_STORE_IDX { vc } else { vb }
        if int_const(m, v) && m.in_imm[m.vreg_def[v]] == 0 { rt = 31 }
        else { rt = source(mut a, m, ra, f, v, 6) }
    }
    if index >= 0 { a64_mem_index(mut a, store, w, rt, base, index, scaled) }
    else { a64_mem(mut a, store, w, rt, base, disp) }
    if !store { commit_reg(mut a, m, ra, f, dst, rt) }
}

// Acquire/release exclusive loops run on baseline ARMv8. No dependency on
// ARMv8.1 LSE or helper calls. CAS returns a boolean or the previous value.
fn emit_atomic(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let op = m.in_op[iid]
    let ord = m.in_sub[iid]
    if op == MOP_FENCE {
        if ord == 1 { return }
        if ord == 2 { a64_emit(mut a, 0xD50339BF); return } // dmb ishld (acquire)
        a64_emit(mut a, 0xD5033BBF) // dmb ish (release / acq_rel / seq_cst)
        return
    }
    if op == MOP_PAUSE { a64_emit(mut a, 0xD503203F); return }
    let dst = m.in_dst[iid]
    let d = destination(ra, dst, 7)
    let ptr = source(mut a, m, ra, f, m.in_a[iid], 4)
    let b = source(mut a, m, ra, f, m.in_b[iid], 5)
    if op == MOP_ATOMIC_STORE {
        if ord == 1 { a64_rr(mut a, 0xF9000000, b, ptr) } // relaxed: STR Xb, [Xptr]
        else { a64_rr(mut a, 0xC89FFC00, b, ptr) }        // release / seq_cst: STLR Xb, [Xptr]
        return
    }
    if op == MOP_ATOMIC_LOAD {
        if ord == 1 { a64_rr(mut a, 0xF9400000, d, ptr) } // relaxed: LDR Xd, [Xptr]
        else { a64_rr(mut a, 0xC8DFFC00, d, ptr) }        // acquire / seq_cst: LDAR Xd, [Xptr]
    }
    else {
        let c = source(mut a, m, ra, f, m.in_c[iid], 6)
        let again = a64_label(mut a)
        let fail = a64_label(mut a)
        let done = a64_label(mut a)
        a64_bind(mut a, again)
        a64_rr(mut a, 0xC85FFC00, d, ptr)
        var newval = 1
        if op == MOP_ATOMIC_CAS {
            a64_rrr(mut a, 0xEB000000, 31, d, b)
            a64_branch(mut a, 0x54000001, fail)
            newval = c
        } else if op == MOP_ATOMIC_XCHG { newval = b }
        else if op == MOP_ATOMIC_XADD { a64_rrr(mut a, 0x8B000000, 1, d, b) }
        else if op == MOP_ATOMIC_AND { a64_rrr(mut a, 0x8A000000, 1, d, b) }
        else if op == MOP_ATOMIC_OR { a64_rrr(mut a, 0xAA000000, 1, d, b) }
        else if op == MOP_ATOMIC_XOR { a64_rrr(mut a, 0xCA000000, 1, d, b) }
        a64_rr(mut a, 0xC803FC00, newval, ptr)
        a64_branch(mut a, 0x35000003, again)
        if op == MOP_ATOMIC_CAS {
            if m.in_ty[iid] == MT_BOOL { a64_mov_imm(mut a, d, 1) }
            a64_branch(mut a, 0x14000000, done)
            a64_bind(mut a, fail)
            a64_emit(mut a, 0xD5033F5F) // clrex
            if m.in_ty[iid] == MT_BOOL { a64_mov_imm(mut a, d, 0) }
            a64_bind(mut a, done)
        }
    }
    commit_reg(mut a, m, ra, f, dst, d)
}

fn emit_syscall(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let n = m.in_aux_len[iid]
    let clone = m.in_sub[iid] == 1
    if n > 8 || (clone && (a.darwin || n != 6)) { a.error = "unsupported AArch64 syscall ABI"; return }
    var i = 0
    while i < n {
        into_reg_const_direct(mut a, m, ra, f, call_arg(m, iid, i), i)
        i += 1
    }
    let nr = if a.darwin { 16 } else { 8 }
    if clone {
        // The portable intrinsic passes flags, sp, ptid, ctid, entry, arg.
        // Linux AArch64 clone wants flags, sp, ptid, tls, ctid. A child
        // cannot reference any of the parent's spills after switching SP.
        a64_emit(mut a, 0xA9BF1424) // stp x4,x5,[x1,#-16]!
        a64_mov(mut a, 4, 3)
        a64_mov(mut a, 3, 31)
        a64_mov_imm(mut a, nr, 220)
        a64_emit(mut a, 0xD4000001)
        let parent = a64_label(mut a)
        a64_branch(mut a, 0xB5000000, parent)
        a64_emit(mut a, 0xA8C103F0) // ldp x16,x0,[sp],16
        a64_mov(mut a, 29, 31)
        a64_emit(mut a, 0xD63F0200)
        a64_mov(mut a, 0, 31)
        a64_mov_imm(mut a, 8, 93) // SYS_exit
        a64_emit(mut a, 0xD4000001)
        a64_emit(mut a, 0xD4200000)
        a64_bind(mut a, parent)
    } else {
        if m.in_a[iid] >= 0 { into_reg_const_direct(mut a, m, ra, f, m.in_a[iid], nr) }
        else { a64_mov_imm(mut a, nr, m.in_imm[iid]) }
        a64_emit(mut a, if a.darwin { 0xD4001001 } else { 0xD4000001 })
        if a.darwin { a64_emit(mut a, 0xDA803400) } // cneg x0,x0,cs
    }
    commit_reg(mut a, m, ra, f, m.in_dst[iid], 0)
}

fn fiber_regs(mut a: Arm64Asm, store: bool) {
    var i = 0
    while i < 10 {
        let reg = if i < 6 { 19 + 2 * i } else { 8 + 2 * (i - 6) }
        var op = if i < 6 { 0xA9000000 } else { 0x6D000000 }
        if !store { op |= 0x400000 }
        a64_emit(mut a, op | (i << 16) | ((reg + 1) << 10) | (31 << 5) | reg)
        i += 1
    }
}

fn emit_fiber(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    into_reg(mut a, m, ra, f, m.in_a[iid], 0)
    into_reg(mut a, m, ra, f, m.in_b[iid], 1)
    let swap = a64_label(mut a)
    let resume = a64_label(mut a)
    a64_branch(mut a, 0x94000000, swap)
    a64_branch(mut a, 0x14000000, resume)
    a64_bind(mut a, swap)
    a64_addr(mut a, 31, 31, -160)
    fiber_regs(mut a, true)
    a64_addr(mut a, 2, 31, 0)
    a64_mem(mut a, true, MW_I64, 2, 0, 0)
    a64_addr(mut a, 31, 1, 0)
    fiber_regs(mut a, false)
    a64_addr(mut a, 31, 31, 160)
    a64_emit(mut a, 0xD65F03C0)
    a64_bind(mut a, resume)
}

fn location_overlap(m: MirMod, ra: Arm64Alloc, dst: i64, src: i64) -> bool {
    if remat(m, ra, src) { return false }
    let d = ra.reg[dst]
    let s = ra.reg[src]
    let dt = m.vreg_ty[dst]
    let st = m.vreg_ty[src]
    if d >= 0 || s >= 0 {
        if d < 0 || s < 0 || fp_reg(dt) != fp_reg(st) { return false }
        return d == s || (dt == MT_V256 && d + 1 == s) || (st == MT_V256 && s + 1 == d)
    }
    let a = ra.offset[dst]
    let b = ra.offset[src]
    a < b + slot_size(st) && b < a + slot_size(dt)
}

fn phi_input(m: MirMod, iid: i64, bb: i64) -> i64 {
    var j = m.in_aux_start[iid]
    let end = j + m.in_aux_len[iid]
    while j < end {
        if m.aux_a[j] == bb { return m.aux_b[j] }
        j += 1
    }
    -1
}

fn has_phis(m: MirMod, target: i64) -> bool {
    let id = m.bb_first[target]
    id >= 0 && m.in_op[id] == MOP_PHI
}

fn phi_edge_needs_copy(m: MirMod, ra: Arm64Alloc, bb: i64, target: i64) -> bool {
    if !has_phis(m, target) { return false }
    var iid = m.bb_first[target]
    while iid >= 0 && m.in_op[iid] == MOP_PHI {
        let src = phi_input(m, iid, bb)
        let dst = m.in_dst[iid]
        if src >= 0 && src != dst && (ra.reg[src] < 0 || ra.reg[src] != ra.reg[dst] || int_const(m, src)) {
            return true
        }
        iid = m.in_next[iid]
    }
    false
}

// Emit acyclic edge copies in dependency order. If the remaining graph has a
// cycle, stage the remaining sources before overwriting any destinations.
// This also handles partial overlaps between paired and single Q registers.
fn edge_copies(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, bb: i64, target: i64) {
    if !has_phis(m, target) { return }
    var srcs = Vec[i64].with_capacity(8)
    var dsts = Vec[i64].with_capacity(8)
    var iid = m.bb_first[target]
    while iid >= 0 && m.in_op[iid] == MOP_PHI {
        let src = phi_input(m, iid, bb)
        let dst = m.in_dst[iid]
        if src < 0 { a.error = "missing incoming value on AArch64 phi edge"; return }
        if src != dst && (ra.reg[src] < 0 || ra.reg[src] != ra.reg[dst] || int_const(m, src)) {
            srcs.push(src)
            dsts.push(dst)
        }
        iid = m.in_next[iid]
    }
    var remaining = srcs.len()
    while remaining > 0 {
        let mark = remaining
        var i = 0
        while i < srcs.len() {
            if srcs[i] >= 0 {
                var blocked = false
                var j = 0
                while j < srcs.len() {
                    if i != j && srcs[j] >= 0 && location_overlap(m, ra, dsts[i], srcs[j]) { blocked = true; break }
                    j += 1
                }
                if !blocked {
                    let d = destination(ra, dsts[i], 0)
                    let s = source_const_direct(mut a, m, ra, f, srcs[i], d)
                    commit_reg(mut a, m, ra, f, dsts[i], s)
                    srcs[i] = -1
                    remaining -= 1
                }
            }
            i += 1
        }
        if remaining == mark { break }
    }
    if remaining == 0 { return }
    // Fast path: pure register-to-register PHI cycles (no spills, no V256 partial
    // overlaps) break cleanly in-register using scratch x8 (GPR) or v0 (FP/V128),
    // eliminating stack store-to-load forwarding stalls on loop back-edges.
    var reg_cycle_ok = true
    var ci = 0
    while ci < srcs.len() {
        if srcs[ci] >= 0 {
            let sv = srcs[ci]
            let dv = dsts[ci]
            let st = m.vreg_ty[sv]
            let dt = m.vreg_ty[dv]
            if ra.reg[sv] < 0 || ra.reg[dv] < 0 || int_const(m, sv) ||
               st == MT_V256 || dt == MT_V256 || fp_reg(st) != fp_reg(dt)
            {
                reg_cycle_ok = false
                break
            }
            var cj = ci + 1
            while cj < srcs.len() {
                if srcs[cj] >= 0 && ra.reg[dsts[cj]] == ra.reg[dv] && fp_reg(m.vreg_ty[dsts[cj]]) == fp_reg(dt) {
                    reg_cycle_ok = false
                    break
                }
                cj += 1
            }
            if !reg_cycle_ok { break }
        }
        ci += 1
    }
    if reg_cycle_ok {
        while remaining > 0 {
            var start = -1
            var k = 0
            while k < srcs.len() {
                if srcs[k] >= 0 { start = k; break }
                k += 1
            }
            if start < 0 { break }
            let is_fp = fp_reg(m.vreg_ty[dsts[start]])
            let tmp = if is_fp { 0 } else { 8 }
            let saved_reg = ra.reg[srcs[start]]
            if is_fp { a64_vmov(mut a, tmp, saved_reg) } else { a64_mov(mut a, tmp, saved_reg) }
            var cur_free = saved_reg
            var guard = 0
            while guard <= srcs.len() {
                guard += 1
                var p = -1
                var j = 0
                while j < srcs.len() {
                    if srcs[j] >= 0 && fp_reg(m.vreg_ty[dsts[j]]) == is_fp && ra.reg[dsts[j]] == cur_free {
                        p = j
                        break
                    }
                    j += 1
                }
                if p < 0 || p == start { break }
                let sreg = ra.reg[srcs[p]]
                if is_fp { a64_vmov(mut a, cur_free, sreg) } else { a64_mov(mut a, cur_free, sreg) }
                srcs[p] = -1
                remaining -= 1
                cur_free = sreg
            }
            let d0 = ra.reg[dsts[start]]
            if is_fp { a64_vmov(mut a, d0, tmp) } else { a64_mov(mut a, d0, tmp) }
            srcs[start] = -1
            remaining -= 1
        }
        return
    }
    var pass = 0
    while pass < 2 {
        var off = f.phi_base
        var i = 0
        while i < srcs.len() {
            if srcs[i] >= 0 {
                let ty = m.vreg_ty[dsts[i]]
                if pass == 0 {
                    let s = source_const_direct(mut a, m, ra, f, srcs[i], 0)
                    a64_mem(mut a, true, reg_width(ty), s, 31, off)
                } else {
                    let d = destination(ra, dsts[i], 0)
                    a64_mem(mut a, false, reg_width(ty), d, 31, off)
                    commit_reg(mut a, m, ra, f, dsts[i], d)
                }
                off += slot_size(ty)
            }
            i += 1
        }
        pass += 1
    }
}

fn branch_at(mut a: Arm64Asm, word: i64, label: i64, long_br: bool) {
    if long_br {
        let invert = if (word & 0xFF000000) == 0x54000000 { 1 } else { 1 << 24 }
        a64_emit(mut a, (word ^ invert) | (2 << 5))
        a64_branch(mut a, 0x14000000, label)
    } else { a64_branch(mut a, word, label) }
}

const BR_KIND_COND: i64 = 0
const BR_KIND_CBZ: i64 = 1
const BR_KIND_TBZ: i64 = 2

fn emit_branch_edge(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, cfg: MirCfg,
                    bb: i64, next: i64, t_in: i64, b_in: i64, kind: i64, arg0: i64, arg1: i64) {
    var t = t_in
    var b = b_in
    if t == b {
        edge_copies(mut a, m, ra, f, bb, t)
        if t != next { a64_branch(mut a, 0x14000000, cfg.bb_to_rpo.get_or(t, -1)) }
        return
    }
    var needs_t = phi_edge_needs_copy(m, ra, bb, t)
    var needs_b = phi_edge_needs_copy(m, ra, bb, b)
    let flip = (needs_t && !needs_b) || (needs_t == needs_b && t == next)
    if flip {
        let x = b; b = t; t = x
        let nt = needs_b; needs_b = needs_t; needs_t = nt
    }
    let flip_bit = if flip { 1 } else { 0 }
    var word = 0
    if kind == BR_KIND_COND {
        word = 0x54000000 | (arg0 ^ flip_bit)
    } else if kind == BR_KIND_CBZ {
        word = (if (arg1 ^ flip_bit) != 0 { 0xB5000000 } else { 0xB4000000 }) | arg0
    } else {
        word = a64_tbz_word(((arg1 & 1) ^ flip_bit) != 0, arg0, arg1 >> 1)
    }
    let tl = cfg.bb_to_rpo.get_or(t, -1)
    let bl = cfg.bb_to_rpo.get_or(b, -1)
    if needs_t {
        let stub = a64_label(mut a)
        branch_at(mut a, word, stub, f.long_br)
        edge_copies(mut a, m, ra, f, bb, b)
        a64_branch(mut a, 0x14000000, bl)
        a64_bind(mut a, stub)
        edge_copies(mut a, m, ra, f, bb, t)
        if t != next { a64_branch(mut a, 0x14000000, tl) }
    } else {
        branch_at(mut a, word, tl, f.long_br)
        edge_copies(mut a, m, ra, f, bb, b)
        if b != next { a64_branch(mut a, 0x14000000, bl) }
    }
}

fn emit_terminator(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, cfg: MirCfg, iid: i64, next: i64) {
    let op = m.in_op[iid]
    let va = m.in_a[iid]
    let bb = m.in_bb[iid]
    if op == MOP_RET {
        let vb = m.in_b[iid]
        if vb >= 0 {
            if ra.reg[vb] == 0 {
                a64_mov(mut a, 16, 0)
                if va >= 0 { into_reg_const_direct(mut a, m, ra, f, va, 0) }
                a64_mov(mut a, 1, 16)
            } else {
                if va >= 0 { into_reg_const_direct(mut a, m, ra, f, va, 0) }
                into_reg_const_direct(mut a, m, ra, f, vb, 1)
            }
        } else if va >= 0 {
            into_reg_const_direct(mut a, m, ra, f, va, 0)
        }
        if f.epilogue_lbl >= 0 {
            if next >= 0 { a64_branch(mut a, 0x14000000, f.epilogue_lbl) }
        } else {
            leave_frame(mut a, ra, f)
            a64_emit(mut a, 0xD65F03C0)
        }
        return
    }
    if op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
        emit_call(mut a, m, ra, f, iid)
        return
    }
    if op == MOP_TRAP || op == MOP_UNREACHABLE {
        let ro = m.in_imm[iid]
        if !a.windows && op == MOP_TRAP && ro >= 0 && ro < m.ro_lens.len() {
            a64_mov_imm(mut a, 0, 2)
            a64_symbol(mut a, 1, A64_REL_RO, ro, 0)
            a64_mov_imm(mut a, 2, m.ro_lens[ro])
            if a.ios {
                a64_call(mut a, A64_IOS_WRITE, true, false)
            } else {
                a64_mov_imm(mut a, if a.darwin { 16 } else { 8 }, if a.darwin { 4 } else { 64 })
                a64_emit(mut a, if a.darwin { 0xD4001001 } else { 0xD4000001 })
            }
        }
        a64_exit(mut a, 101)
        return
    }
    if op == MOP_JMP {
        let target = m.in_imm[iid]
        edge_copies(mut a, m, ra, f, bb, target)
        if target != next { a64_branch(mut a, 0x14000000, cfg.bb_to_rpo.get_or(target, -1)) }
        return
    }
    let t = if op == MOP_BR { m.in_b[iid] } else { mir_unpack_true_bb(m.in_imm[iid]) }
    let b = if op == MOP_BR { m.in_c[iid] } else { mir_unpack_false_bb(m.in_imm[iid]) }
    if t == b {
        edge_copies(mut a, m, ra, f, bb, t)
        if t != next { a64_branch(mut a, 0x14000000, cfg.bb_to_rpo.get_or(t, -1)) }
        return
    }
    if op == MOP_BR {
        let r = source(mut a, m, ra, f, va, 4)
        emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_CBZ, r, 1)
        return
    }
    let cc = m.in_sub[iid]
    let vb = m.in_b[iid]
    if cc == CC_EQ || cc == CC_NE {
        if int_const(m, vb) && m.in_imm[m.vreg_def[vb]] == 0 {
            let r = source(mut a, m, ra, f, va, 4)
            emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_CBZ, r, if cc == CC_NE { 1 } else { 0 })
            return
        }
        if int_const(m, va) && m.in_imm[m.vreg_def[va]] == 0 {
            let r = source(mut a, m, ra, f, vb, 4)
            emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_CBZ, r, if cc == CC_NE { 1 } else { 0 })
            return
        }
    }
    let eff_cc = cmp_values(mut a, m, ra, f, va, vb, cc)
    emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_COND, condition(eff_cc, false), 0)
}

fn emit_select_with_cond(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64, cond: i64) {
    let ty = m.in_ty[iid]
    let dst = m.in_dst[iid]
    let vb = m.in_b[iid]
    let vc = m.in_c[iid]
    let d = destination(ra, dst, 6)
    if ty == MT_F64 || ty == MT_F32 {
        let x = source(mut a, m, ra, f, vb, 0)
        let y = source(mut a, m, ra, f, vc, 2)
        a64_rrr(mut a, (if ty == MT_F32 { 0x1E200C00 } else { 0x1E600C00 }) | (cond << 12), d, x, y)
    } else if ty == MT_V128 || ty == MT_V256 {
        let x = source(mut a, m, ra, f, vb, 0)
        let y = source(mut a, m, ra, f, vc, 2)
        let rhs = a64_label(mut a)
        let done = a64_label(mut a)
        a64_branch(mut a, 0x54000000 | (cond ^ 1), rhs)
        reg_move(mut a, ty, d, x)
        a64_branch(mut a, 0x14000000, done)
        a64_bind(mut a, rhs)
        reg_move(mut a, ty, d, y)
        a64_bind(mut a, done)
    } else {
        let x = if int_const(m, vb) && m.in_imm[m.vreg_def[vb]] == 0 { 31 } else { source(mut a, m, ra, f, vb, 0) }
        let y = if int_const(m, vc) && m.in_imm[m.vreg_def[vc]] == 0 { 31 } else { source(mut a, m, ra, f, vc, 2) }
        a64_rrr(mut a, 0x9A800000 | (cond << 12), d, x, y)
    }
    commit_reg(mut a, m, ra, f, dst, d)
}

fn emit_select(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let cond = source(mut a, m, ra, f, m.in_a[iid], 4)
    a64_rr(mut a, 0xF1000000, 31, cond)
    emit_select_with_cond(mut a, m, ra, f, iid, 1) // NE
}

fn simd_input(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, v: i64, idx: i64) -> i64 {
    if v < 0 { return -1 }
    let tmp = if fp_reg(m.vreg_ty[v]) { 8 + 2 * idx } else { 4 + idx }
    source(mut a, m, ra, f, v, tmp)
}

fn is_all_ones_or_zeros_mask(m: MirMod, v: i64, depth: i64) -> bool {
    if v < 0 || depth <= 0 { return false }
    let di = m.vreg_def[v]
    if di < 0 || m.in_dead[di] != 0 { return false }
    let op = m.in_op[di]
    if op == MOP_VCMP { return true }
    if op == MOP_VOR || op == MOP_VAND || op == MOP_VXOR {
        return is_all_ones_or_zeros_mask(m, m.in_a[di], depth - 1) &&
               is_all_ones_or_zeros_mask(m, m.in_b[di], depth - 1)
    }
    false
}

fn is_tbl_safe_shuf_index(m: MirMod, v: i64) -> bool {
    if v < 0 { return false }
    let di = m.vreg_def[v]
    if di < 0 || m.in_dead[di] != 0 || m.in_op[di] != MOP_VAND { return false }
    let dsa = arm64_vsplat_const_inst(m, m.in_a[di])
    if dsa >= 0 && (m.in_imm[dsa] & 0x70) == 0 { return true }
    let dsb = arm64_vsplat_const_inst(m, m.in_b[di])
    if dsb >= 0 && (m.in_imm[dsb] & 0x70) == 0 { return true }
    false
}

fn emit_movemask_nonzero_to_x4(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let sub = m.in_sub[iid]
    let halves = 1 + (sub & 1)
    let size = simd_lane_size(sub)
    let v = m.in_a[iid]
    let x = simd_input(mut a, m, ra, f, v, 0)
    if is_all_ones_or_zeros_mask(m, v, 4) {
        var src = x
        if halves == 2 {
            a64_rrr(mut a, 0x4EA01C00, 0, x, x + 1) // ORR v0.16b, vX, v(X+1)
            src = 0
        }
        a64_rr(mut a, 0x0F0C8400, 0, src) // SHRN v0.8b, vSrc.8h, #4
        a64_rr(mut a, 0x9E660000, 4, 0)   // FMOV x4, d0
    } else {
        a64_rr(mut a, 0x4E20A800 | (size << 22), 0, x) // CMLT v0.<T>, vX.<T>, #0
        if halves == 2 {
            a64_rr(mut a, 0x4E20A800 | (size << 22), 1, x + 1)
            a64_rrr(mut a, 0x4EA01C00, 0, 0, 1) // ORR v0.16b, v0.16b, v1.16b
        }
        a64_rr(mut a, 0x0F0C8400, 0, 0) // SHRN v0.8b, v0.8h, #4
        a64_rr(mut a, 0x9E660000, 4, 0) // FMOV x4, d0
    }
}

fn emit_simd_fast(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) -> bool {
    let op = m.in_op[iid]
    let sub = m.in_sub[iid]
    let dst = m.in_dst[iid]
    if op == MOP_VSPLAT {
        if dst >= 0 && ra.vreg_flags[dst] != A64_VF_NONE { return true }
        let rd = destination(ra, dst, 2)
        let size = simd_lane_size(sub)
        let halves = 1 + (sub & 1)
        if arm64_vsplat_movi_fits(m, iid) {
            let c = m.in_imm[m.vreg_def[m.in_a[iid]]]
            var i = 0
            while i < halves {
                let _ = a64_neon_movi(mut a, size, rd + i, c)
                i += 1
            }
            commit_reg(mut a, m, ra, f, dst, rd)
            return true
        }
        let va = m.in_a[iid]
        let is_fp = sub >= VSUB_F32X4
        let rn = source(mut a, m, ra, f, va, if is_fp { 0 } else { 4 })
        let base = if is_fp { 0x4E000400 } else { 0x4E000C00 }
        a64_rr(mut a, base | ((1 << size) << 16), rd, rn)
        if halves == 2 { a64_vmov(mut a, rd + 1, rd) }
        commit_reg(mut a, m, ra, f, dst, rd)
        return true
    }
    if arm64_vsplat_const_shift(m, iid) {
        let rd = destination(ra, dst, 14)
        let x = simd_input(mut a, m, ra, f, m.in_a[iid], 0)
        let size = simd_lane_size(sub)
        let halves = 1 + (sub & 1)
        let k = m.in_imm[arm64_vsplat_const_inst(m, m.in_b[iid])]
        var i = 0
        while i < halves {
            if op == MOP_VSHL { a64_neon_shl_imm(mut a, size, rd + i, x + i, k) }
            else { a64_neon_shr_imm(mut a, size, m.in_imm[iid] == 1, rd + i, x + i, k) }
            i += 1
        }
        commit_reg(mut a, m, ra, f, dst, rd)
        return true
    }
    if op == MOP_VBLEND {
        let zero_false = arm64_vsplat_is_zero(m, m.in_c[iid])
        let zero_true = !zero_false && arm64_vsplat_is_zero(m, m.in_b[iid])
        if zero_false || zero_true {
            let rd = destination(ra, dst, 14)
            let x = simd_input(mut a, m, ra, f, m.in_a[iid], 0)
            let halves = 1 + (sub & 1)
            if zero_false {
                let y = simd_input(mut a, m, ra, f, m.in_b[iid], 1)
                var i = 0
                while i < halves { a64_rrr(mut a, 0x4E201C00, rd + i, x + i, y + i); i += 1 }
            } else {
                let z = simd_input(mut a, m, ra, f, m.in_c[iid], 2)
                var i = 0
                while i < halves { a64_rrr(mut a, 0x4E601C00, rd + i, z + i, x + i); i += 1 }
            }
            commit_reg(mut a, m, ra, f, dst, rd)
            return true
        }
        return false
    }
    if op == MOP_VCMP && sub >= VSUB_U8X16 && sub <= VSUB_I64X4 &&
       (m.in_imm[iid] == CC_EQ || m.in_imm[iid] == CC_NE)
    {
        let zb = arm64_vsplat_is_zero(m, m.in_b[iid])
        let za = !zb && arm64_vsplat_is_zero(m, m.in_a[iid])
        if zb || za {
            let rd = destination(ra, dst, 14)
            let x = simd_input(mut a, m, ra, f, if zb { m.in_a[iid] } else { m.in_b[iid] }, 0)
            let size = simd_lane_size(sub)
            let halves = 1 + (sub & 1)
            var i = 0
            while i < halves {
                if m.in_imm[iid] == CC_EQ {
                    a64_rr(mut a, 0x4E209800 | (size << 22), rd + i, x + i) // CMEQ #0
                } else {
                    a64_rrr(mut a, 0x4E208C00 | (size << 22), rd + i, x + i, x + i) // CMTST
                }
                i += 1
            }
            commit_reg(mut a, m, ra, f, dst, rd)
            return true
        }
        return false
    }
    if op == MOP_VSHUF && (sub == VSUB_U8X16 || sub == VSUB_U8X32) &&
       m.in_b[iid] >= 0 && is_tbl_safe_shuf_index(m, m.in_b[iid])
    {
        let rd = destination(ra, dst, 14)
        let x = simd_input(mut a, m, ra, f, m.in_a[iid], 0)
        let y = simd_input(mut a, m, ra, f, m.in_b[iid], 1)
        let halves = 1 + (sub & 1)
        var i = 0
        while i < halves {
            a64_rrr(mut a, 0x4E000000, rd + i, x + i, y + i) // TBL
            i += 1
        }
        commit_reg(mut a, m, ra, f, dst, rd)
        return true
    }
    if op == MOP_VMOVEMASK && sub == VSUB_U8X16 {
        let d = destination(ra, dst, 7)
        let x = simd_input(mut a, m, ra, f, m.in_a[iid], 0)
        if dst >= 0 && ra.vreg_flags[dst] == A64_VF_NIBBLE_MASK {
            var src_v = x
            if !arm64_is_bool_mask_vec(m, m.in_a[iid], 4) {
                a64_rr(mut a, 0x4E20A800, 0, x) // CMLT v0.16b, vX.16b, #0
                src_v = 0
            }
            a64_rr(mut a, 0x0F0C8400, 0, src_v) // SHRN v0.8b, vSrc.8h, #4
            a64_rr(mut a, 0x9E660000, d, 0)     // FMOV xD, d0
            commit_reg(mut a, m, ra, f, dst, d)
            return true
        }
        a64_rr(mut a, 0x6F090400, 0, x)     // USHR v0.16b, vX.16b, #7
        a64_rr(mut a, 0x6F191400, 0, 0)     // USRA v0.8h, v0.8h, #7
        a64_rr(mut a, 0x6F321400, 0, 0)     // USRA v0.4s, v0.4s, #14
        a64_rr(mut a, 0x6F641400, 0, 0)     // USRA v0.2d, v0.2d, #28
        a64_rr(mut a, 0x6E034400, 0, 0)     // INS v0.b[1], v0.b[8]
        a64_rr(mut a, 0x0E023C00, d, 0)     // UMOV wD, v0.h[0]
        commit_reg(mut a, m, ra, f, dst, d)
        return true
    }
    false
}

fn arm64_is_bool_mask_vec(m: MirMod, v: i64, depth: i64) -> bool {
    if v < 0 || depth <= 0 { return false }
    let di = m.vreg_def[v]
    if di < 0 || m.in_dead[di] != 0 { return false }
    let op = m.in_op[di]
    if op == MOP_VCMP { return true }
    if op == MOP_VOR || op == MOP_VAND || op == MOP_VXOR {
        return arm64_is_bool_mask_vec(m, m.in_a[di], depth - 1) &&
               arm64_is_bool_mask_vec(m, m.in_b[di], depth - 1)
    }
    false
}

fn emit_instruction(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    if op == MOP_CONST_I64 {
        if dst >= 0 && ra.reg[dst] >= 0 { a64_mov_imm(mut a, ra.reg[dst], m.in_imm[iid]) }
        return
    }
    if op == MOP_NOP || op == MOP_PHI || op == MOP_ALLOCA || op == MOP_ARG ||
        (op >= MOP_CONST_F64 && op <= MOP_CONST_FN) { return }
    let d = destination(ra, dst, 7)
    if op == MOP_COPY || op == MOP_BLACK_BOX {
        let rd = destination(ra, dst, 6)
        let src = source(mut a, m, ra, f, m.in_a[iid], rd)
        commit_reg(mut a, m, ra, f, dst, src)
    } else if (op >= MOP_ADD && op <= MOP_SMUL_OVF) || op == MOP_ICMP {
        emit_int(mut a, m, ra, f, iid)
    } else if op == MOP_SELECT {
        emit_select(mut a, m, ra, f, iid)
    } else if op >= MOP_FADD && op <= MOP_F32_TO_F16 {
        emit_float(mut a, m, ra, f, iid)
    } else if (op >= MOP_LOAD && op <= MOP_PREFETCH) || op == MOP_VLOAD || op == MOP_VSTORE {
        emit_memory(mut a, m, ra, f, iid)
    } else if op >= MOP_CALL && op <= MOP_CALL_EXT {
        emit_call(mut a, m, ra, f, iid)
    } else if op == MOP_SYSCALL {
        if a.windows {
            a.error = "unsupported Windows ARM64 syscall in " + m.fn_names.get(m.bb_fn[m.in_bb[iid]])
            return
        }
        if a.ios {
            a.error = "unsupported iOS ARM64 raw syscall in " + m.fn_names.get(m.bb_fn[m.in_bb[iid]])
            return
        }
        emit_syscall(mut a, m, ra, f, iid)
    } else if op >= MOP_ATOMIC_LOAD && op <= MOP_PAUSE {
        emit_atomic(mut a, m, ra, f, iid)
    } else if op == MOP_FIBER_SWAP {
        emit_fiber(mut a, m, ra, f, iid)
    } else if op == MOP_THREAD_PTR {
        if a.windows || a.darwin || a.android { a64_mov(mut a, d, 28) }
        else {
            a64_emit(mut a, 0xD53BD040 | d) // mrs xD, tpidr_el0
            if a.dynamic_tls { a64_mem(mut a, false, MW_I64, d, d, 16) }
        }
        commit_reg(mut a, m, ra, f, dst, d)
    } else if op == MOP_SET_THREAD_PTR {
        let x = source(mut a, m, ra, f, m.in_a[iid], 4)
        if a.windows || a.darwin || a.android { a64_mov(mut a, 28, x) }
        else if a.dynamic_tls {
            a64_emit(mut a, 0xD53BD051) // mrs x17, tpidr_el0
            a64_mem(mut a, true, MW_I64, x, 17, 16)
        } else { a64_emit(mut a, 0xD51BD040 | x) }
    } else if op == MOP_RDTSC {
        a64_emit(mut a, 0xD53BE040 | d) // cntvct_el0
        commit_reg(mut a, m, ra, f, dst, d)
    } else if op == MOP_CRC32_U8 || op == MOP_CRC32_U64 {
        let x = source(mut a, m, ra, f, m.in_a[iid], 4)
        let y = source(mut a, m, ra, f, m.in_b[iid], 5)
        a64_rrr(mut a, if op == MOP_CRC32_U8 { 0x1AC05000 } else { 0x9AC05C00 }, d, x, y)
        commit_reg(mut a, m, ra, f, dst, d)
    } else if is_simd(op) {
        if emit_simd_fast(mut a, m, ra, f, iid) { return }
        let rd = if fp_reg(m.in_ty[iid]) { destination(ra, dst, 14) } else { d }
        let mask = mir_op_vreg_mask(op)
        let x = simd_input(mut a, m, ra, f, m.in_a[iid], 0)
        let y = if (mask & 2) != 0 { simd_input(mut a, m, ra, f, m.in_b[iid], 1) } else { -1 }
        let z = if (mask & 4) != 0 { simd_input(mut a, m, ra, f, m.in_c[iid], 2) } else { -1 }
        if !arm64_simd(mut a, m, iid, rd, x, y, z) {
            if str.len(a.error) == 0 { a.error = "unsupported AArch64 SIMD opcode" }
            return
        }
        commit_reg(mut a, m, ra, f, dst, rd)
    } else if op == MOP_CPUID {
        let sub = m.in_sub[iid]
        if sub == 20 {
            emit_arm64_b64_encode_neon(mut a, m, ra, f, iid)
        } else if sub == 21 {
            emit_arm64_b64_decode_neon(mut a, m, ra, f, iid)
        } else {
            // CPUID is x86-only. Report leaf 0 (no CPUID leaves) on AArch64 so
            // ARCH_X64-guarded software fallbacks stay selected, and clear the
            // optional 16-byte output buffer instead of leaving it uninitialized.
            let vc = m.in_c[iid]
            if vc >= 0 {
                let base = source(mut a, m, ra, f, vc, 8)
                a64_mem(mut a, true, MW_I32, 31, base, 0)
                a64_mem(mut a, true, MW_I32, 31, base, 4)
                a64_mem(mut a, true, MW_I32, 31, base, 8)
                a64_mem(mut a, true, MW_I32, 31, base, 12)
            }
            a64_mov_imm(mut a, d, 0)
            commit_reg(mut a, m, ra, f, dst, d)
        }
    } else { a.error = "unrecognized AArch64 MIR instruction" }
}

fn a64_store_sp_u64s_8(mut a: Arm64Asm, off: i64, w0: i64, w1: i64, w2: i64, w3: i64, w4: i64, w5: i64, w6: i64, w7: i64) {
    a64_mov_imm(mut a, 5, w0); a64_mem(mut a, true, MW_I64, 5, 31, off + 0)
    a64_mov_imm(mut a, 5, w1); a64_mem(mut a, true, MW_I64, 5, 31, off + 8)
    a64_mov_imm(mut a, 5, w2); a64_mem(mut a, true, MW_I64, 5, 31, off + 16)
    a64_mov_imm(mut a, 5, w3); a64_mem(mut a, true, MW_I64, 5, 31, off + 24)
    a64_mov_imm(mut a, 5, w4); a64_mem(mut a, true, MW_I64, 5, 31, off + 32)
    a64_mov_imm(mut a, 5, w5); a64_mem(mut a, true, MW_I64, 5, 31, off + 40)
    a64_mov_imm(mut a, 5, w6); a64_mem(mut a, true, MW_I64, 5, 31, off + 48)
    a64_mov_imm(mut a, 5, w7); a64_mem(mut a, true, MW_I64, 5, 31, off + 56)
}

// Kernel sub=20: ARM64 NEON Base64 encode (2x unrolled 96B -> 128B + 48B -> 64B via ld3 + 4x tbl4 + st4).
fn emit_arm64_b64_encode_neon(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let dst = m.in_dst[iid]
    let is_url = m.in_imm[iid] != 0
    into_reg(mut a, m, ra, f, m.in_a[iid], 0) // x0 = src
    into_reg(mut a, m, ra, f, m.in_b[iid], 1) // x1 = dst
    into_reg(mut a, m, ra, f, m.in_c[iid], 2) // x2 = n

    let lbl_loop2 = a64_label(mut a)
    let lbl_tail1 = a64_label(mut a)
    let lbl_loop1 = a64_label(mut a)
    let lbl_done = a64_label(mut a)

    a64_mov(mut a, 3, 0)                      // x3 = orig_src
    a64_emit(mut a, 0xF1000000 | (48 << 10) | (2 << 5) | 31) // cmp x2, #48
    a64_branch(mut a, 0x5400000B, lbl_done)   // b.lt lbl_done

    a64_addr(mut a, 31, 31, -64)
    let last_alp = if is_url { 0x5f2d393837363534 } else { 0x2f2b393837363534 }
    a64_store_sp_u64s_8(mut a, 0,
        0x4847464544434241, 0x504f4e4d4c4b4a49, 0x5857565554535251, 0x6665646362615a59,
        0x6e6d6c6b6a696867, 0x767574737271706f, 0x333231307a797877, last_alp)
    a64_emit(mut a, 0x4CDF2000 | (31 << 5) | 16) // ld1 {v16..v19}, [sp], #64
    let _ = a64_neon_movi(mut a, 0, 20, 63)      // movi v20.16b, #63

    a64_emit(mut a, 0xF1000000 | (96 << 10) | (2 << 5) | 31) // cmp x2, #96
    a64_branch(mut a, 0x5400000B, lbl_tail1)  // b.lt lbl_tail1
    a64_emit(mut a, 0xD1000000 | (96 << 10) | (2 << 5) | 4) // sub x4, x2, #96
    a64_rrr(mut a, 0x8B000000, 4, 0, 4)                      // add x4, x0, x4 (end_ptr2)

    a64_bind(mut a, lbl_loop2)
    a64_emit(mut a, 0x4CDF4000 | (0 << 5) | 0)               // ld3 {v0..v2}, [x0], #48
    a64_emit(mut a, 0x4CDF4000 | (0 << 5) | 21)              // ld3 {v21..v23}, [x0], #48
    a64_emit(mut a, 0x6F080400 | (6 << 16) | (0 << 5) | 4)   // ushr v4, v0, #2
    a64_emit(mut a, 0x6F080400 | (4 << 16) | (1 << 5) | 5)   // ushr v5, v1, #4
    a64_emit(mut a, 0x6F085400 | (4 << 16) | (0 << 5) | 5)   // sli  v5, v0, #4
    a64_rrr(mut a, 0x4E201C00, 5, 5, 20)                     // and  v5, v5, #63
    a64_emit(mut a, 0x6F080400 | (2 << 16) | (2 << 5) | 6)   // ushr v6, v2, #6
    a64_emit(mut a, 0x6F085400 | (2 << 16) | (1 << 5) | 6)   // sli  v6, v1, #2
    a64_rrr(mut a, 0x4E201C00, 6, 6, 20)                     // and  v6, v6, #63
    a64_rrr(mut a, 0x4E201C00, 7, 2, 20)                     // and  v7, v2, #63
    a64_emit(mut a, 0x6F080400 | (6 << 16) | (21 << 5) | 24) // ushr v24, v21, #2
    a64_emit(mut a, 0x6F080400 | (4 << 16) | (22 << 5) | 25) // ushr v25, v22, #4
    a64_emit(mut a, 0x6F085400 | (4 << 16) | (21 << 5) | 25) // sli  v25, v21, #4
    a64_rrr(mut a, 0x4E201C00, 25, 25, 20)                   // and  v25, v25, #63
    a64_emit(mut a, 0x6F080400 | (2 << 16) | (23 << 5) | 26) // ushr v26, v23, #6
    a64_emit(mut a, 0x6F085400 | (2 << 16) | (22 << 5) | 26) // sli  v26, v22, #2
    a64_rrr(mut a, 0x4E201C00, 26, 26, 20)                   // and  v26, v26, #63
    a64_rrr(mut a, 0x4E201C00, 27, 23, 20)                   // and  v27, v23, #63
    a64_rrr(mut a, 0x4E006000, 4, 16, 4)                     // tbl v4, {v16..v19}, v4
    a64_rrr(mut a, 0x4E006000, 5, 16, 5)                     // tbl v5, {v16..v19}, v5
    a64_rrr(mut a, 0x4E006000, 6, 16, 6)                     // tbl v6, {v16..v19}, v6
    a64_rrr(mut a, 0x4E006000, 7, 16, 7)                     // tbl v7, {v16..v19}, v7
    a64_rrr(mut a, 0x4E006000, 24, 16, 24)                   // tbl v24, {v16..v19}, v24
    a64_rrr(mut a, 0x4E006000, 25, 16, 25)                   // tbl v25, {v16..v19}, v25
    a64_rrr(mut a, 0x4E006000, 26, 16, 26)                   // tbl v26, {v16..v19}, v26
    a64_rrr(mut a, 0x4E006000, 27, 16, 27)                   // tbl v27, {v16..v19}, v27
    a64_emit(mut a, 0x4C9F0000 | (1 << 5) | 4)               // st4 {v4..v7}, [x1], #64
    a64_emit(mut a, 0x4C9F0000 | (1 << 5) | 24)              // st4 {v24..v27}, [x1], #64
    a64_rrr(mut a, 0xEB000000, 31, 0, 4)                     // cmp x0, x4
    a64_branch(mut a, 0x54000009, lbl_loop2)                 // b.ls lbl_loop2

    a64_bind(mut a, lbl_tail1)
    a64_emit(mut a, 0xD1000000 | (48 << 10) | (2 << 5) | 4) // sub x4, x2, #48
    a64_rrr(mut a, 0x8B000000, 4, 3, 4)                      // add x4, x3, x4 (end_ptr1)
    a64_rrr(mut a, 0xEB000000, 31, 0, 4)                     // cmp x0, x4
    a64_branch(mut a, 0x54000008, lbl_done)                  // b.hi lbl_done

    a64_bind(mut a, lbl_loop1)
    a64_emit(mut a, 0x4CDF4000 | (0 << 5) | 0)               // ld3 {v0..v2}, [x0], #48
    a64_emit(mut a, 0x6F080400 | (6 << 16) | (0 << 5) | 4)   // ushr v4, v0, #2
    a64_emit(mut a, 0x6F080400 | (4 << 16) | (1 << 5) | 5)   // ushr v5, v1, #4
    a64_emit(mut a, 0x6F085400 | (4 << 16) | (0 << 5) | 5)   // sli  v5, v0, #4
    a64_rrr(mut a, 0x4E201C00, 5, 5, 20)                     // and  v5, v5, #63
    a64_emit(mut a, 0x6F080400 | (2 << 16) | (2 << 5) | 6)   // ushr v6, v2, #6
    a64_emit(mut a, 0x6F085400 | (2 << 16) | (1 << 5) | 6)   // sli  v6, v1, #2
    a64_rrr(mut a, 0x4E201C00, 6, 6, 20)                     // and  v6, v6, #63
    a64_rrr(mut a, 0x4E201C00, 7, 2, 20)                     // and  v7, v2, #63
    a64_rrr(mut a, 0x4E006000, 4, 16, 4)                     // tbl v4, {v16..v19}, v4
    a64_rrr(mut a, 0x4E006000, 5, 16, 5)                     // tbl v5, {v16..v19}, v5
    a64_rrr(mut a, 0x4E006000, 6, 16, 6)                     // tbl v6, {v16..v19}, v6
    a64_rrr(mut a, 0x4E006000, 7, 16, 7)                     // tbl v7, {v16..v19}, v7
    a64_emit(mut a, 0x4C9F0000 | (1 << 5) | 4)               // st4 {v4..v7}, [x1], #64
    a64_rrr(mut a, 0xEB000000, 31, 0, 4)                     // cmp x0, x4
    a64_branch(mut a, 0x54000009, lbl_loop1)                 // b.ls lbl_loop1

    a64_bind(mut a, lbl_done)
    a64_rrr(mut a, 0xCB000000, 0, 0, 3)                      // sub x0, x0, x3
    commit_reg(mut a, m, ra, f, dst, 0)
}

// Kernel sub=21: ARM64 NEON Base64 decode (64B -> 48B via ld4 + tbl4/tbx1 + uminv + sli + st3).
fn emit_arm64_b64_decode_neon(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, iid: i64) {
    let dst = m.in_dst[iid]
    let is_url = m.in_imm[iid] != 0
    into_reg(mut a, m, ra, f, m.in_a[iid], 0) // x0 = src
    into_reg(mut a, m, ra, f, m.in_b[iid], 1) // x1 = dst
    into_reg(mut a, m, ra, f, m.in_c[iid], 2) // x2 = n

    let lbl_loop = a64_label(mut a)
    let lbl_bail = a64_label(mut a)
    let lbl_done = a64_label(mut a)

    a64_mov(mut a, 3, 0)                      // x3 = orig_src
    a64_emit(mut a, 0xF1000000 | (64 << 10) | (2 << 5) | 31) // cmp x2, #64
    a64_branch(mut a, 0x5400000B, lbl_done)   // b.lt lbl_done

    a64_addr(mut a, 31, 31, -80)
    let lut0_w0 = if is_url { 0xb6b5b40000be0000 } else { 0xb6b5b4bf000000be }
    let lut0_w6 = if is_url { 0x9b9a00bf00000000 } else { 0x9b9a000000000000 }
    a64_store_sp_u64s_8(mut a, 0,
        lut0_w0, 0x00bdbcbbbab9b8b7, 0x8180000000000000, 0x8988878685848382,
        0x91908f8e8d8c8b8a, 0x9998979695949392, lut0_w6, 0xa3a2a1a09f9e9d9c)
    a64_mov_imm(mut a, 5, 0xabaaa9a8a7a6a5a4); a64_mem(mut a, true, MW_I64, 5, 31, 64)
    a64_mov_imm(mut a, 5, 0xb3b2b1b0afaeadac); a64_mem(mut a, true, MW_I64, 5, 31, 72)
    a64_emit(mut a, 0x4CDF2000 | (31 << 5) | 16) // ld1 {v16..v19}, [sp], #64
    a64_emit(mut a, 0x4CDF7000 | (31 << 5) | 20) // ld1 {v20}, [sp], #16
    let _ = a64_neon_movi(mut a, 0, 24, 43)      // movi v24, #43
    let _ = a64_neon_movi(mut a, 0, 25, 107)     // movi v25, #107

    a64_emit(mut a, 0xD1000000 | (64 << 10) | (2 << 5) | 4) // sub x4, x2, #64
    a64_rrr(mut a, 0x8B000000, 4, 0, 4)                      // add x4, x0, x4 (end_ptr)

    a64_bind(mut a, lbl_loop)
    a64_emit(mut a, 0x4CDF0000 | (0 << 5) | 0)               // ld4 {v0..v3}, [x0], #64
    a64_rrr(mut a, 0x6E208400, 4, 0, 24)                     // sub v4, v0, #43
    a64_rrr(mut a, 0x6E208400, 5, 1, 24)                     // sub v5, v1, #43
    a64_rrr(mut a, 0x6E208400, 6, 2, 24)                     // sub v6, v2, #43
    a64_rrr(mut a, 0x6E208400, 7, 3, 24)                     // sub v7, v3, #43
    a64_rrr(mut a, 0x4E006000, 21, 16, 4)                    // tbl v21, {v16..v19}, v4
    a64_rrr(mut a, 0x4E006000, 22, 16, 5)                    // tbl v22, {v16..v19}, v5
    a64_rrr(mut a, 0x4E006000, 23, 16, 6)                    // tbl v23, {v16..v19}, v6
    a64_rrr(mut a, 0x4E006000, 26, 16, 7)                    // tbl v26, {v16..v19}, v7
    a64_rrr(mut a, 0x6E208400, 0, 0, 25)                     // sub v0, v0, #107
    a64_rrr(mut a, 0x6E208400, 1, 1, 25)                     // sub v1, v1, #107
    a64_rrr(mut a, 0x6E208400, 2, 2, 25)                     // sub v2, v2, #107
    a64_rrr(mut a, 0x6E208400, 3, 3, 25)                     // sub v3, v3, #107
    a64_rrr(mut a, 0x4E001000, 21, 20, 0)                    // tbx v21, {v20}, v0
    a64_rrr(mut a, 0x4E001000, 22, 20, 1)                    // tbx v22, {v20}, v1
    a64_rrr(mut a, 0x4E001000, 23, 20, 2)                    // tbx v23, {v20}, v2
    a64_rrr(mut a, 0x4E001000, 26, 20, 3)                    // tbx v26, {v20}, v3
    a64_rrr(mut a, 0x4E201C00, 5, 21, 22)                    // and v5, v21, v22
    a64_rrr(mut a, 0x4E201C00, 6, 23, 26)                    // and v6, v23, v26
    a64_rrr(mut a, 0x4E201C00, 5, 5, 6)                      // and v5, v5, v6
    a64_rr(mut a, 0x6E31A800, 5, 5)                          // uminv b5, v5.16b
    a64_rr(mut a, 0x1E260000, 5, 5)                          // fmov w5, s5
    a64_branch(mut a, 0x36380000 | 5, lbl_bail)              // tbz w5, #7, lbl_bail
    a64_emit(mut a, 0x6F080400 | (4 << 16) | (22 << 5) | 0)  // ushr v0, v22, #4
    a64_emit(mut a, 0x6F085400 | (2 << 16) | (21 << 5) | 0)  // sli  v0, v21, #2
    a64_emit(mut a, 0x6F080400 | (6 << 16) | (23 << 5) | 1)  // ushr v1, v23, #2
    a64_emit(mut a, 0x6F085400 | (4 << 16) | (22 << 5) | 1)  // sli  v1, v22, #4
    a64_vmov(mut a, 2, 26)                                   // mov  v2, v26
    a64_emit(mut a, 0x6F085400 | (6 << 16) | (23 << 5) | 2)  // sli  v2, v23, #6
    a64_emit(mut a, 0x4C9F4000 | (1 << 5) | 0)               // st3 {v0..v2}, [x1], #48
    a64_rrr(mut a, 0xEB000000, 31, 0, 4)                     // cmp x0, x4
    a64_branch(mut a, 0x54000009, lbl_loop)                  // b.ls lbl_loop
    a64_branch(mut a, 0x14000000, lbl_done)                  // b lbl_done

    a64_bind(mut a, lbl_bail)
    a64_emit(mut a, 0xD1000000 | (64 << 10) | (0 << 5) | 0)  // sub x0, x0, #64
    a64_bind(mut a, lbl_done)
    a64_rrr(mut a, 0xCB000000, 0, 0, 3)                      // sub x0, x0, x3
    commit_reg(mut a, m, ra, f, dst, 0)
}

fn find_incoming_gpr_arg(m: MirMod, fid: i64, darwin: bool, v: i64) -> i64 {
    if v < 0 { return -1 }
    var args = arg_start(darwin, -1)
    let base = m.fn_param_vregs_start[fid]
    var i = 0
    while i < m.fn_nparams[fid] {
        let pv = m.fn_param_vregs[base + i]
        let ty = if pv >= 0 { m.vreg_ty[pv] } else { MT_I64 }
        let pair_lo = pv >= 0 && m.vreg_def[pv] >= 0 && m.in_sub[m.vreg_def[pv]] != 0
        let r = arg_next(mut args, ty, i, pair_lo)
        if pv == v && r >= 0 && !fp_reg(ty) { return r }
        i += 1
    }
    -1
}

fn resolve_entry_const(m: MirMod, entry: i64, br_bb: i64, via_hdr: bool, v: i64, mut ok_out: Vec[i64]) -> i64 {
    if v < 0 || m.vreg_def[v] < 0 { return 0 }
    let d = m.vreg_def[v]
    if m.in_dead[d] == 0 && m.in_op[d] == MOP_CONST_I64 {
        ok_out[0] = 1
        return m.in_imm[d]
    }
    if via_hdr && m.in_bb[d] == br_bb && m.in_op[d] == MOP_PHI {
        let ev = phi_input(m, d, entry)
        if int_const(m, ev) {
            ok_out[0] = 1
            return m.in_imm[m.vreg_def[ev]]
        }
    }
    0
}

fn try_emit_shrinkwrap_fast_ret(mut a: Arm64Asm, m: MirMod, fid: i64, cfg: MirCfg, f: A64Frame) {
    if !f.framed || cfg.n_rpo < 2 || cfg.pred_len[0] != 0 { return }
    if fp_reg(m.fn_ret_ty[fid]) { return }
    let entry = cfg.rpo[0]
    var br_bb = entry
    var term = m.bb_last[entry]
    var via_hdr = false
    if term < 0 { return }
    var scan = m.bb_first[entry]
    while scan >= 0 && scan != term {
        let sop = m.in_op[scan]
        if sop != MOP_ARG && sop != MOP_CONST_I64 && sop != MOP_NOP { return }
        scan = m.in_next[scan]
    }
    // Peek through `entry -> jmp hdr` (e.g., post-TCO / post-accum-TCO loops like `check_tree`).
    if m.in_op[term] == MOP_JMP {
        let hdr = m.in_imm[term]
        let hterm = m.bb_last[hdr]
        if hterm < 0 || m.in_op[hterm] != MOP_BR_ICMP { return }
        var hscan = m.bb_first[hdr]
        while hscan >= 0 && hscan != hterm {
            let hop = m.in_op[hscan]
            if hop != MOP_PHI && hop != MOP_CONST_I64 && hop != MOP_NOP { return }
            hscan = m.in_next[hscan]
        }
        br_bb = hdr
        term = hterm
        via_hdr = true
    } else if m.in_op[term] != MOP_BR_ICMP {
        return
    }
    var va = m.in_a[term]
    var vb = m.in_b[term]
    var cc = m.in_sub[term]
    let tbb = mir_unpack_true_bb(m.in_imm[term])
    let fbb = mir_unpack_false_bb(m.in_imm[term])
    if tbb == fbb { return }
    var imm = 0
    if int_const(m, vb) && a64_cmp_imm_fits(m.in_imm[m.vreg_def[vb]]) {
        imm = m.in_imm[m.vreg_def[vb]]
    } else if int_const(m, va) && a64_cmp_imm_fits(m.in_imm[m.vreg_def[va]]) {
        imm = m.in_imm[m.vreg_def[va]]
        va = vb
        cc = mir_cc_swap(cc)
    } else {
        return
    }
    if via_hdr && va >= 0 && m.vreg_def[va] >= 0 {
        let da = m.vreg_def[va]
        if m.in_bb[da] == br_bb && m.in_op[da] == MOP_PHI {
            let ev = phi_input(m, da, entry)
            if ev < 0 { return }
            va = ev
        }
    }
    let arg_reg = find_incoming_gpr_arg(m, fid, a.darwin, va)
    if arg_reg < 0 { return }

    var fast_cond = condition(cc, false)
    var found = false
    var ret_mode = 0 // 0 = void, 1 = imm, 2 = incoming GPR arg
    var ret_val = 0
    var ok_box = Vec[i64].zeroed(1)
    var side = 0
    while side < 2 && !found {
        let cbb = if side == 0 { tbb } else { fbb }
        let cterm = m.bb_last[cbb]
        if cterm >= 0 && m.in_op[cterm] == MOP_RET && m.in_b[cterm] < 0 {
            let rv = m.in_a[cterm]
            var pure = true
            var add_iid = -1
            var ci = m.bb_first[cbb]
            while ci >= 0 && ci != cterm {
                let cop = m.in_op[ci]
                if cop == MOP_CONST_I64 || cop == MOP_NOP {
                } else if via_hdr && cop == MOP_ADD && m.in_dst[ci] == rv && add_iid < 0 {
                    add_iid = ci
                } else {
                    pure = false
                    break
                }
                ci = m.in_next[ci]
            }
            if pure {
                let cond_here = condition(cc, false) ^ (if side == 0 { 0 } else { 1 })
                if rv < 0 && add_iid < 0 {
                    found = true; ret_mode = 0; fast_cond = cond_here
                } else if add_iid < 0 && int_const(m, rv) {
                    found = true; ret_mode = 1; ret_val = m.in_imm[m.vreg_def[rv]]; fast_cond = cond_here
                } else if add_iid < 0 && rv >= 0 {
                    var rv_eff = rv
                    if via_hdr && m.vreg_def[rv] >= 0 && m.in_bb[m.vreg_def[rv]] == br_bb && m.in_op[m.vreg_def[rv]] == MOP_PHI {
                        rv_eff = phi_input(m, m.vreg_def[rv], entry)
                    }
                    let r_arg = find_incoming_gpr_arg(m, fid, a.darwin, rv_eff)
                    if r_arg >= 0 {
                        found = true; ret_mode = 2; ret_val = r_arg; fast_cond = cond_here
                    }
                } else if add_iid >= 0 {
                    ok_box[0] = 0
                    let va0 = resolve_entry_const(m, entry, br_bb, via_hdr, m.in_a[add_iid], mut ok_box)
                    let ok_a = ok_box[0] != 0
                    ok_box[0] = 0
                    let vb0 = resolve_entry_const(m, entry, br_bb, via_hdr, m.in_b[add_iid], mut ok_box)
                    if ok_a && ok_box[0] != 0 {
                        found = true; ret_mode = 1; ret_val = va0 + vb0; fast_cond = cond_here
                    }
                }
            }
        }
        side += 1
    }
    if !found { return }

    let slow = a64_label(mut a)
    if imm == 0 && (fast_cond == 0 || fast_cond == 1) {
        let word = (if fast_cond == 0 { 0xB5000000 } else { 0xB4000000 }) | arg_reg
        branch_at(mut a, word, slow, f.long_br)
    } else {
        emit_cmp_imm(mut a, arg_reg, imm)
        branch_at(mut a, 0x54000000 | (fast_cond ^ 1), slow, f.long_br)
    }
    if ret_mode == 1 { a64_mov_imm(mut a, 0, ret_val) }
    else if ret_mode == 2 { a64_mov(mut a, 0, ret_val) }
    a64_emit(mut a, 0xD65F03C0) // ret
    a64_bind(mut a, slow)
}

fn single_bit_index(imm: i64) -> i64 {
    if imm == 0 || (imm & (imm - 1)) != 0 { return -1 }
    var b = 0
    while b < 64 {
        if ((imm >> b) & 1) != 0 { return b }
        b += 1
    }
    -1
}

fn count_fn_uses(m: MirMod, cfg: MirCfg, mut use_cnt: Vec[i64], delta: i64) {
    var r = 0
    while r < cfg.n_rpo {
        var iid = m.bb_first[cfg.rpo[r]]
        while iid >= 0 {
            let op = m.in_op[iid]
            let mask = mir_op_vreg_mask(op)
            if (mask & 1) != 0 && m.in_a[iid] >= 0 { use_cnt[m.in_a[iid]] += delta }
            if (mask & 2) != 0 && m.in_b[iid] >= 0 { use_cnt[m.in_b[iid]] += delta }
            if (mask & 4) != 0 && m.in_c[iid] >= 0 { use_cnt[m.in_c[iid]] += delta }
            if (mask & 8) != 0 {
                var k = m.in_aux_start[iid]
                let stop = k + m.in_aux_len[iid]
                if op == MOP_PHI {
                    while k < stop {
                        if cfg.bb_to_rpo.get_or(m.aux_a[k], -1) >= 0 && m.aux_b[k] >= 0 {
                            use_cnt[m.aux_b[k]] += delta
                        }
                        k += 1
                    }
                } else {
                    while k < stop {
                        if m.aux_a[k] >= 0 { use_cnt[m.aux_a[k]] += delta }
                        k += 1
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
}

fn next_real_inst(m: MirMod, ra: Arm64Alloc, iid: i64) -> i64 {
    var cur = if iid >= 0 { m.in_next[iid] } else { -1 }
    while cur >= 0 {
        let op = m.in_op[cur]
        let dst = m.in_dst[cur]
        if op == MOP_NOP || (op == MOP_CONST_I64 && (dst < 0 || ra.reg[dst] < 0)) {
            cur = m.in_next[cur]
        } else {
            return cur
        }
    }
    -1
}

fn try_emit_select_chain_after_flags(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame,
                                     use_cnt: Vec[i64], cdst: i64, first_sel: i64,
                                     forbid_v: i64, cond: i64) -> i64 {
    var scan = first_sel
    var chain_len = 0
    while scan >= 0 && m.in_op[scan] == MOP_SELECT &&
          m.in_a[scan] == cdst && m.in_b[scan] != cdst && m.in_c[scan] != cdst &&
          (forbid_v < 0 || (m.in_b[scan] != forbid_v && m.in_c[scan] != forbid_v)) &&
          m.in_ty[scan] != MT_V128 && m.in_ty[scan] != MT_V256
    {
        chain_len += 1
        scan = next_real_inst(m, ra, scan)
    }
    if chain_len == 0 || use_cnt[cdst] != chain_len { return -2 }
    var si = first_sel
    while si != scan {
        emit_select_with_cond(mut a, m, ra, f, si, cond)
        si = next_real_inst(m, ra, si)
    }
    scan
}

fn is_cmp_zero_eq_ne(m: MirMod, iid: i64, v: i64) -> bool {
    let op = m.in_op[iid]
    if op != MOP_ICMP && op != MOP_BR_ICMP { return false }
    let cc = m.in_sub[iid]
    if cc != CC_EQ && cc != CC_NE { return false }
    (m.in_a[iid] == v && int_const(m, m.in_b[iid]) && m.in_imm[m.vreg_def[m.in_b[iid]]] == 0) ||
    (m.in_b[iid] == v && int_const(m, m.in_a[iid]) && m.in_imm[m.vreg_def[m.in_a[iid]]] == 0)
}

fn emit_tst_and(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, va: i64, vb: i64) {
    var v0 = va
    var v1 = vb
    if arm64_imm_operand(m, MOP_AND, v0, v1) == 1 {
        let t = v0; v0 = v1; v1 = t
    }
    let x = source(mut a, m, ra, f, v0, 4)
    if int_const(m, v1) {
        let enc = a64_logical_imm(m.in_imm[m.vreg_def[v1]])
        if enc >= 0 {
            a64_rr(mut a, 0xF2000000 | enc, 31, x) // TST x, #imm
            return
        }
    }
    let y = source(mut a, m, ra, f, v1, 5)
    a64_rrr(mut a, 0xEA000000, 31, x, y) // TST x, y
}

// Attempt multi-instruction AArch64 peephole fusions starting at `iid`.
// Returns the next instruction ID to process (possibly -1 at block end),
// or -2 if no fusion matched.
fn try_fuse_inst(mut a: Arm64Asm, m: MirMod, ra: Arm64Alloc, f: A64Frame, cfg: MirCfg,
                 use_cnt: Vec[i64], bb: i64, next: i64, iid: i64) -> i64 {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    let nxt = next_real_inst(m, ra, iid)
    if dst < 0 || nxt < 0 { return -2 }

    // 1. `MOP_AND` + `MOP_ICMP(0)` / `MOP_BR_ICMP(0)` -> `TST` / `TBZ` / `TBNZ` (+ `CSEL` chain!)
    if op == MOP_AND && use_cnt[dst] == 1 && is_cmp_zero_eq_ne(m, nxt, dst) {
        let nop = m.in_op[nxt]
        let cc = m.in_sub[nxt]
        let cond = if cc == CC_EQ { 0 } else { 1 }
        if nop == MOP_BR_ICMP {
            let t = mir_unpack_true_bb(m.in_imm[nxt])
            let b = mir_unpack_false_bb(m.in_imm[nxt])
            if f.short_br {
                var x_v = -1
                var bit = -1
                if int_const(m, m.in_b[iid]) {
                    bit = single_bit_index(m.in_imm[m.vreg_def[m.in_b[iid]]])
                    x_v = m.in_a[iid]
                } else if int_const(m, m.in_a[iid]) {
                    bit = single_bit_index(m.in_imm[m.vreg_def[m.in_a[iid]]])
                    x_v = m.in_b[iid]
                }
                if bit >= 0 {
                    let xr = source(mut a, m, ra, f, x_v, 4)
                    emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_TBZ, xr, (bit << 1) | cond)
                    return m.in_next[nxt]
                }
            }
            emit_tst_and(mut a, m, ra, f, m.in_a[iid], m.in_b[iid])
            emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_COND, cond, 0)
            return m.in_next[nxt]
        }
        // `nop == MOP_ICMP`
        let cdst = m.in_dst[nxt]
        let after_cmp = next_real_inst(m, ra, nxt)
        if cdst >= 0 && after_cmp >= 0 {
            if m.in_op[after_cmp] == MOP_BR && m.in_a[after_cmp] == cdst && use_cnt[cdst] == 1 {
                let t = m.in_b[after_cmp]
                let b = m.in_c[after_cmp]
                emit_tst_and(mut a, m, ra, f, m.in_a[iid], m.in_b[iid])
                emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_COND, cond, 0)
                return m.in_next[after_cmp]
            }
            if m.in_op[after_cmp] == MOP_SELECT && m.in_a[after_cmp] == cdst {
                var scan = after_cmp
                var clen = 0
                while scan >= 0 && m.in_op[scan] == MOP_SELECT &&
                      m.in_a[scan] == cdst && m.in_b[scan] != cdst && m.in_c[scan] != cdst &&
                      m.in_b[scan] != dst && m.in_c[scan] != dst &&
                      m.in_ty[scan] != MT_V128 && m.in_ty[scan] != MT_V256
                {
                    clen += 1
                    scan = next_real_inst(m, ra, scan)
                }
                if clen > 0 && use_cnt[cdst] == clen {
                    emit_tst_and(mut a, m, ra, f, m.in_a[iid], m.in_b[iid])
                    var si = after_cmp
                    while si != scan {
                        emit_select_with_cond(mut a, m, ra, f, si, cond)
                        si = next_real_inst(m, ra, si)
                    }
                    return scan
                }
            }
        }
        if cdst >= 0 {
            let d = destination(ra, cdst, 7)
            emit_tst_and(mut a, m, ra, f, m.in_a[iid], m.in_b[iid])
            cset(mut a, d, cond)
            commit_reg(mut a, m, ra, f, cdst, d)
            return after_cmp
        }
    }

    // 2. `MOP_ICMP` / `MOP_FCMP` + `MOP_SELECT` chain or `MOP_BR`
    if op == MOP_ICMP || op == MOP_FCMP {
        let is_fp = op == MOP_FCMP
        if m.in_op[nxt] == MOP_BR && m.in_a[nxt] == dst && use_cnt[dst] == 1 {
            var cond = 0
            if is_fp {
                let x = source(mut a, m, ra, f, m.in_a[iid], 4)
                let y = source(mut a, m, ra, f, m.in_b[iid], 5)
                let prec = if m.vreg_ty[m.in_a[iid]] == MT_F32 { 0 } else { 1 << 22 }
                a64_rrr(mut a, 0x1E202000 | prec, 0, x, y)
                cond = condition(m.in_sub[iid], true)
            } else {
                let eff_cc = cmp_values(mut a, m, ra, f, m.in_a[iid], m.in_b[iid], m.in_sub[iid])
                cond = condition(eff_cc, false)
            }
            emit_branch_edge(mut a, m, ra, f, cfg, bb, next, m.in_b[nxt], m.in_c[nxt], BR_KIND_COND, cond, 0)
            return m.in_next[nxt]
        }
        if m.in_op[nxt] == MOP_SELECT && m.in_a[nxt] == dst {
            var scan = nxt
            var clen = 0
            while scan >= 0 && m.in_op[scan] == MOP_SELECT &&
                  m.in_a[scan] == dst && m.in_b[scan] != dst && m.in_c[scan] != dst &&
                  m.in_ty[scan] != MT_V128 && m.in_ty[scan] != MT_V256
            {
                clen += 1
                scan = next_real_inst(m, ra, scan)
            }
            if clen > 0 && use_cnt[dst] == clen {
                var cond = 0
                if is_fp {
                    let x = source(mut a, m, ra, f, m.in_a[iid], 4)
                    let y = source(mut a, m, ra, f, m.in_b[iid], 5)
                    let prec = if m.vreg_ty[m.in_a[iid]] == MT_F32 { 0 } else { 1 << 22 }
                    a64_rrr(mut a, 0x1E202000 | prec, 0, x, y)
                    cond = condition(m.in_sub[iid], true)
                } else {
                    let eff_cc = cmp_values(mut a, m, ra, f, m.in_a[iid], m.in_b[iid], m.in_sub[iid])
                    cond = condition(eff_cc, false)
                }
                var si = nxt
                while si != scan {
                    emit_select_with_cond(mut a, m, ra, f, si, cond)
                    si = next_real_inst(m, ra, si)
                }
                return scan
            }
        }
    }

    // 3. `MOP_VMOVEMASK` + `MOP_BR_ICMP(0)` / `MOP_ICMP(0)` -> `SHRN + FMOV + CBZ/CBNZ` (`.any()`/`.none()`)
    if op == MOP_VMOVEMASK && use_cnt[dst] == 1 && is_cmp_zero_eq_ne(m, nxt, dst) {
        let nop = m.in_op[nxt]
        let is_ne = if m.in_sub[nxt] == CC_NE { 1 } else { 0 }
        if nop == MOP_BR_ICMP {
            emit_movemask_nonzero_to_x4(mut a, m, ra, f, iid)
            let t = mir_unpack_true_bb(m.in_imm[nxt])
            let b = mir_unpack_false_bb(m.in_imm[nxt])
            emit_branch_edge(mut a, m, ra, f, cfg, bb, next, t, b, BR_KIND_CBZ, 4, is_ne)
            return m.in_next[nxt]
        }
        let cdst = m.in_dst[nxt]
        let after_cmp = next_real_inst(m, ra, nxt)
        if cdst >= 0 && after_cmp >= 0 && m.in_op[after_cmp] == MOP_BR &&
           m.in_a[after_cmp] == cdst && use_cnt[cdst] == 1
        {
            emit_movemask_nonzero_to_x4(mut a, m, ra, f, iid)
            emit_branch_edge(mut a, m, ra, f, cfg, bb, next, m.in_b[after_cmp], m.in_c[after_cmp], BR_KIND_CBZ, 4, is_ne)
            return m.in_next[after_cmp]
        }
        if cdst >= 0 {
            emit_movemask_nonzero_to_x4(mut a, m, ra, f, iid)
            a64_rr(mut a, 0xF1000000, 31, 4) // cmp x4, #0
            let next_sel = try_emit_select_chain_after_flags(mut a, m, ra, f, use_cnt, cdst, after_cmp, dst, is_ne)
            if next_sel != -2 { return next_sel }
            let d = destination(ra, cdst, 7)
            cset(mut a, d, is_ne)
            commit_reg(mut a, m, ra, f, cdst, d)
            return after_cmp
        }
    }

    // 4. `MOP_MUL(a, b)` + `MOP_ADD(mul_v, c)` / `MOP_SUB(c, mul_v)` -> `MADD` / `MSUB`
    if op == MOP_MUL && use_cnt[dst] == 1 {
        let nop = m.in_op[nxt]
        let ndst = m.in_dst[nxt]
        if ndst >= 0 && (nop == MOP_ADD || nop == MOP_SUB) {
            var acc_v = -1
            if nop == MOP_ADD {
                if m.in_a[nxt] == dst && m.in_b[nxt] != dst { acc_v = m.in_b[nxt] }
                else if m.in_b[nxt] == dst && m.in_a[nxt] != dst { acc_v = m.in_a[nxt] }
            } else if m.in_b[nxt] == dst && m.in_a[nxt] != dst {
                acc_v = m.in_a[nxt]
            }
            if acc_v >= 0 && ra.reg[acc_v] >= 0 {
                let x = source(mut a, m, ra, f, m.in_a[iid], 4)
                let y = source(mut a, m, ra, f, m.in_b[iid], 5)
                let z = ra.reg[acc_v]
                let d = destination(ra, ndst, 7)
                let base = if nop == MOP_SUB { 0x9B008000 } else { 0x9B000000 }
                a64_rrr(mut a, base | (z << 10), d, x, y)
                commit_reg(mut a, m, ra, f, ndst, d)
                return m.in_next[nxt]
            }
        }
    }

    // 5. `MOP_SHL`/`MOP_LSHR`/`MOP_ASHR`(x, const k) + `ADD`/`SUB`/`AND`/`OR`/`XOR` -> shifted-register ALU
    if (op == MOP_SHL || op == MOP_LSHR || op == MOP_ASHR) && use_cnt[dst] == 1 && int_const(m, m.in_b[iid]) {
        let nop = m.in_op[nxt]
        let ndst = m.in_dst[nxt]
        if ndst >= 0 && (nop == MOP_ADD || nop == MOP_SUB || nop == MOP_AND || nop == MOP_OR || nop == MOP_XOR) {
            var other_v = -1
            if nop == MOP_SUB {
                if m.in_b[nxt] == dst && m.in_a[nxt] != dst { other_v = m.in_a[nxt] }
            } else {
                if m.in_a[nxt] == dst && m.in_b[nxt] != dst { other_v = m.in_b[nxt] }
                else if m.in_b[nxt] == dst && m.in_a[nxt] != dst { other_v = m.in_a[nxt] }
            }
            if other_v >= 0 && ra.reg[other_v] >= 0 && arm64_imm_operand(m, nop, m.in_a[nxt], m.in_b[nxt]) == 0 {
                let k = m.in_imm[m.vreg_def[m.in_b[iid]]] & 63
                let stype = if op == MOP_SHL { 0 } else if op == MOP_LSHR { 1 } else { 2 }
                let rn = ra.reg[other_v]
                let rm = source(mut a, m, ra, f, m.in_a[iid], 4)
                let d = destination(ra, ndst, 7)
                var base = 0x8B000000
                if nop == MOP_SUB { base = 0xCB000000 }
                else if nop == MOP_AND { base = 0x8A000000 }
                else if nop == MOP_OR { base = 0xAA000000 }
                else if nop == MOP_XOR { base = 0xCA000000 }
                a64_rrr(mut a, base | (stype << 22) | (k << 10), d, rn, rm)
                commit_reg(mut a, m, ra, f, ndst, d)
                return m.in_next[nxt]
            }
        }
    }

    // 5b. `MOP_SHL(idx, const k)` + `MOP_LOAD_IDX`/`MOP_STORE_IDX(base, shl_v, scale=1, disp=0)` -> scaled `[base, idx, lsl #k]`
    if op == MOP_SHL && use_cnt[dst] == 1 && int_const(m, m.in_b[iid]) {
        let nop = m.in_op[nxt]
        if (nop == MOP_LOAD_IDX || nop == MOP_STORE_IDX) &&
           m.in_b[nxt] == dst && m.in_a[nxt] != dst && m.in_imm[nxt] == 0
        {
            let store = nop == MOP_STORE_IDX
            let sub = m.in_sub[nxt]
            let w = if store { mir_unpack_store_idx_mw(sub) } else { sub }
            let scale = if store { mir_unpack_store_idx_scale(sub) } else { m.in_c[nxt] }
            let k = m.in_imm[m.vreg_def[m.in_b[iid]]] & 63
            if scale == 1 && w != MW_V256 && k >= 1 && k <= 4 && (1 << k) == mir_mw_bytes(w) &&
               (!store || m.in_c[nxt] != dst)
            {
                let base = source(mut a, m, ra, f, m.in_a[nxt], 4)
                let idx = source(mut a, m, ra, f, m.in_a[iid], 5)
                let ndst = m.in_dst[nxt]
                var rt = destination(ra, ndst, 6)
                if store {
                    let val_v = m.in_c[nxt]
                    if int_const(m, val_v) && m.in_imm[m.vreg_def[val_v]] == 0 { rt = 31 }
                    else { rt = source(mut a, m, ra, f, val_v, 6) }
                }
                a64_mem_index(mut a, store, w, rt, base, idx, true)
                if !store { commit_reg(mut a, m, ra, f, ndst, rt) }
                return m.in_next[nxt]
            }
        }
    }

    // 6. `MOP_NOT(y)` + `MOP_AND`/`MOP_OR`/`MOP_XOR` -> `BIC` / `ORN` / `EON`
    if op == MOP_NOT && use_cnt[dst] == 1 {
        let nop = m.in_op[nxt]
        let ndst = m.in_dst[nxt]
        if ndst >= 0 && (nop == MOP_AND || nop == MOP_OR || nop == MOP_XOR) {
            var other_v = -1
            if m.in_a[nxt] == dst && m.in_b[nxt] != dst { other_v = m.in_b[nxt] }
            else if m.in_b[nxt] == dst && m.in_a[nxt] != dst { other_v = m.in_a[nxt] }
            if other_v >= 0 {
                let rn = source(mut a, m, ra, f, other_v, 4)
                let rm = source(mut a, m, ra, f, m.in_a[iid], 5)
                let d = destination(ra, ndst, 7)
                let base = if nop == MOP_AND { 0x8A200000 } else if nop == MOP_OR { 0xAA200000 } else { 0xCA200000 }
                a64_rrr(mut a, base, d, rn, rm)
                commit_reg(mut a, m, ra, f, ndst, d)
                return m.in_next[nxt]
            }
        }
    }

    // 7. `MOP_ADD(base, idx)` + `MOP_LOAD`/`MOP_STORE`/`MOP_VLOAD`/`MOP_VSTORE` (disp=0, non-V256) -> `[base, idx]`
    if op == MOP_ADD && use_cnt[dst] == 1 && !int_const(m, m.in_a[iid]) && !int_const(m, m.in_b[iid]) {
        let nop = m.in_op[nxt]
        if (nop == MOP_LOAD || nop == MOP_STORE || nop == MOP_VLOAD || nop == MOP_VSTORE) &&
           m.in_a[nxt] == dst && m.in_imm[nxt] == 0
        {
            let store = nop == MOP_STORE || nop == MOP_VSTORE
            let ndst = m.in_dst[nxt]
            let val_v = m.in_b[nxt]
            var w = m.in_sub[nxt]
            if nop == MOP_VLOAD { w = reg_width(m.vreg_ty[ndst]) }
            if nop == MOP_VSTORE { w = reg_width(m.vreg_ty[val_v]) }
            if w != MW_V256 && (!store || val_v != dst) {
                let base = source(mut a, m, ra, f, m.in_a[iid], 4)
                let idx = source(mut a, m, ra, f, m.in_b[iid], 5)
                var rt = destination(ra, ndst, 6)
                if store {
                    if int_const(m, val_v) && m.in_imm[m.vreg_def[val_v]] == 0 { rt = 31 }
                    else { rt = source(mut a, m, ra, f, val_v, 6) }
                }
                a64_mem_index(mut a, store, w, rt, base, idx, false)
                if !store { commit_reg(mut a, m, ra, f, ndst, rt) }
                return m.in_next[nxt]
            }
        }
    }

    -2
}

fn codegen_function(mut a: Arm64Asm, m: MirMod, mut ra: Arm64Alloc, mut use_cnt: Vec[i64], fid: i64) -> bool {
    let cfg = mir_analyze_cfg(m, fid, CFG_LOOPS)
    if cfg.n_rpo == 0 { a.error = "empty AArch64 function"; return false }
    arm64_regalloc_into(m, cfg, mut ra)
    var frame = plan_frame(m, cfg, ra, a.darwin)
    count_fn_uses(m, cfg, mut use_cnt, 1)
    while (a.code.len() & 15) != 0 { a64_emit(mut a, 0xD503201F) }
    a.fn_offs[fid] = a.code.len()
    // Reserve RPO label numbers before the prologue uses local labels.
    var i = 0
    while i < cfg.n_rpo { let _ = a64_label(mut a); i += 1 }
    if frame.framed && cfg.n_rpo >= 2 {
        var ret_cnt = 0
        var ri = 0
        while ri < cfg.n_rpo {
            let term = m.bb_last[cfg.rpo[ri]]
            if term >= 0 && m.in_op[term] == MOP_RET { ret_cnt += 1 }
            ri += 1
        }
        if ret_cnt >= 2 {
            frame.epilogue_lbl = a64_label(mut a)
        }
    }
    try_emit_shrinkwrap_fast_ret(mut a, m, fid, cfg, frame)
    enter_frame(mut a, ra, frame)
    emit_args(mut a, m, ra, frame, fid)
    i = 0
    while i < cfg.n_rpo {
        let bb = cfg.rpo[i]
        let next = if i + 1 < cfg.n_rpo { cfg.rpo[i + 1] } else { -1 }
        a64_bind(mut a, i)
        var iid = m.bb_first[bb]
        while iid >= 0 {
            if mir_is_terminator(m.in_op[iid]) {
                emit_terminator(mut a, m, ra, frame, cfg, iid, next)
                iid = m.in_next[iid]
            } else {
                let fused = try_fuse_inst(mut a, m, ra, frame, cfg, use_cnt, bb, next, iid)
                if fused != -2 {
                    iid = fused
                } else {
                    emit_instruction(mut a, m, ra, frame, iid)
                    iid = m.in_next[iid]
                }
            }
            if str.len(a.error) > 0 {
                count_fn_uses(m, cfg, mut use_cnt, -1)
                return false
            }
        }
        i += 1
    }
    if frame.epilogue_lbl >= 0 {
        a64_bind(mut a, frame.epilogue_lbl)
        leave_frame(mut a, ra, frame)
        a64_emit(mut a, 0xD65F03C0)
    }
    count_fn_uses(m, cfg, mut use_cnt, -1)
    a64_fix_labels(mut a)
}

pub fn arm64_codegen(mut a: Arm64Asm, m: MirMod, darwin: bool) -> bool {
    if (a.code.len() & 3) != 0 || a.fn_offs.len() != 0 {
        a.error = "AArch64 code generation requires a fresh instruction buffer"
        return false
    }
    a.darwin = darwin
    var ra = arm64_regalloc_new(m)
    var use_cnt = Vec[i64].zeroed(m.vreg_ty.len())
    var fid = 0
    while fid < m.fn_names.len() { a.fn_offs.push(-1); fid += 1 }
    fid = 0
    while fid < m.fn_names.len() {
        if m.fn_entry_bb[fid] >= 0 && !codegen_function(mut a, m, mut ra, mut use_cnt, fid) { return false }
        fid += 1
    }
    true
}

/// Compiles L2-resident `MirMod` shards directly in parallel with LPT work-stealing
/// and stitches machine code in exact `fid = 0..n_fns-1` order for deterministic layout.
pub fn arm64_codegen_from_shards(
    mut a: Arm64Asm,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    n_fns: i64,
    darwin: bool,
    dynamic_tls: bool
) -> bool {
    if (a.code.len() & 3) != 0 || a.fn_offs.len() != 0 {
        a.error = "AArch64 code generation requires a fresh instruction buffer"
        return false
    }
    a.darwin = darwin
    a.dynamic_tls = dynamic_tls
    let ns = shards.len()
    let nw = par_worker_count(ns, 1)

    var max_vr: i64 = 64
    var si0: i64 = 0
    while si0 < ns {
        let vr = shards[si0].vreg_ty.len()
        if vr > max_vr { max_vr = vr }
        si0 += 1
    }

    var sh_w = Vec[i64].with_capacity(ns)
    var sh_order = Vec[i64].with_capacity(ns)
    si0 = 0
    while si0 < ns {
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

    let ios = a.ios
    let android = a.android
    let windows = a.windows
    var shard_asms = Vec[Arm64Asm].with_capacity(nw)
    var w: i64 = 0
    while w < nw {
        shard_asms.push(arm64_new())
        shard_asms[w].darwin = darwin
        shard_asms[w].dynamic_tls = dynamic_tls
        shard_asms[w].ios = ios
        shard_asms[w].android = android
        shard_asms[w].windows = windows
        w += 1
    }

    var fn_code_st = Vec[i64].zeroed(n_fns)
    var fn_code_ln = Vec[i64].zeroed(n_fns)
    var fn_rel_st = Vec[i64].zeroed(n_fns)
    var fn_rel_ln = Vec[i64].zeroed(n_fns)
    var fn_asm_w = Vec[i64].zeroed(n_fns)

    let cur_s = AtomicI64.new(0)
    par_run(nw, |wid: i64| {
        var f0: i64 = 0
        while f0 < n_fns { shard_asms[wid].fn_offs.push(-1); f0 += 1 }
        var ra = arm64_regalloc_new_sized(max_vr)
        var use_cnt = Vec[i64].zeroed(max_vr)
        while true {
            let idx = cur_s.fetch_add(1)
            if idx >= ns { break }
            let sid = sh_order[idx]
            let sh = shards[sid]
            let vr_lim = sh.vreg_ty.len()
            var vi: i64 = 0
            while vi < vr_lim { ra.reg[vi] = -1; vi += 1 }
            let st = starts[sid]
            let ln = lens[sid]
            var k: i64 = 0
            while k < ln {
                let fid = fids[st + k]
                if sh.fn_entry_bb[fid] >= 0 {
                    let rst = shard_asms[wid].rel_pos.len()
                    if !codegen_function(mut shard_asms[wid], sh, mut ra, mut use_cnt, fid) { break }
                    let cst = shard_asms[wid].fn_offs[fid]
                    fn_code_st[fid] = cst
                    fn_code_ln[fid] = shard_asms[wid].code.len() - cst
                    fn_rel_st[fid] = rst
                    fn_rel_ln[fid] = shard_asms[wid].rel_pos.len() - rst
                    fn_asm_w[fid] = wid
                }
                k += 1
            }
            if str.len(shard_asms[wid].error) != 0 { break }
        }
    })
    cur_s.free()

    w = 0
    while w < nw {
        if str.len(shard_asms[w].error) != 0 {
            a.error = str.concat(shard_asms[w].error, "")
            return false
        }
        w += 1
    }

    var out_off = Vec[i64].with_capacity(n_fns)
    var out_pad_prev = Vec[i64].with_capacity(n_fns)
    var out_rel_off = Vec[i64].with_capacity(n_fns)
    var total_code: i64 = 0
    var total_rels: i64 = 0
    var fid: i64 = 0
    while fid < n_fns {
        let ln = fn_code_ln[fid]
        if ln > 0 {
            out_pad_prev.push(total_code)
            let rem = total_code & 15
            if rem != 0 { total_code += 16 - rem }
            out_off.push(total_code)
            out_rel_off.push(total_rels)
            total_code += ln
            total_rels += fn_rel_ln[fid]
        } else {
            out_pad_prev.push(-1)
            out_off.push(-1)
            out_rel_off.push(0)
        }
        fid += 1
    }

    a.code = Bytes.zeroed(total_code)
    a.fn_offs.clear()
    a.fn_offs.reserve(n_fns)
    fid = 0
    while fid < n_fns { a.fn_offs.push(out_off[fid]); fid += 1 }
    a.rel_pos = Vec[i64].zeroed(total_rels)
    a.rel_kind = Vec[i64].zeroed(total_rels)
    a.rel_sym = Vec[i64].zeroed(total_rels)
    a.rel_addend = Vec[i64].zeroed(total_rels)

    par_for(ns, |_wid: i64, sid: i64| {
        let st = starts[sid]
        let ln = lens[sid]
        var i: i64 = 0
        while i < ln {
            let f = fids[st + i]
            let off = out_off[f]
            if off >= 0 {
                let aw = fn_asm_w[f]
                var p = out_pad_prev[f]
                while p + 4 <= off {
                    a.code.write_u32_le(p, 0xD503201F)
                    p += 4
                }
                let cst = fn_code_st[f]
                let cln = fn_code_ln[f]
                a.code.copy_from(off, shard_asms[aw].code, cst, cln)

                let rst = fn_rel_st[f]
                let rln = fn_rel_ln[f]
                let rdst = out_rel_off[f]
                let delta = off - cst
                var k: i64 = 0
                while k < rln {
                    let ri = rst + k
                    let di = rdst + k
                    a.rel_pos[di] = shard_asms[aw].rel_pos[ri] + delta
                    a.rel_kind[di] = shard_asms[aw].rel_kind[ri]
                    a.rel_sym[di] = shard_asms[aw].rel_sym[ri]
                    a.rel_addend[di] = shard_asms[aw].rel_addend[ri]
                    k += 1
                }
            }
            i += 1
        }
    })
    true
}
