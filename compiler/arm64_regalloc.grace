// AArch64 register allocation for the Linux and Darwin native selectors.
use compiler.mir.*
use compiler.arm64_enc.{a64_logical_imm, a64_cmp_imm_fits, a64_imm_cost, a64_neon_movi_fits}

pub const A64_VF_NONE: i64 = 0
pub const A64_VF_DEAD_VSPLAT: i64 = 1
pub const A64_VF_REMAT_VSPLAT: i64 = 2
pub const A64_VF_NIBBLE_MASK: i64 = 3

/// Locations are indexed by module-wide MIR vreg ID. A negative register
/// denotes a spill or a rematerializable definition. Offsets are relative to
/// the 16-byte aligned local frame area, excluding saves and outgoing args.
pub struct Arm64Alloc {
    pub reg: Vec[i64],
    pub offset: Vec[i64],
    pub vreg_flags: Vec[i64],
    pub frame_size: i64,
    pub saved_mask: i64,
}

impl Arm64Alloc {
    pub fn __drop(mut self) {
        let _reg = mir_take_vec(take self.reg)
        let _offset = mir_take_vec(take self.offset)
        let _flags = mir_take_vec(take self.vreg_flags)
    }
}

/// Reuse the module-sized location tables for every function in the module.
pub fn arm64_regalloc_new_sized(n: i64) -> Arm64Alloc {
    var ra = Arm64Alloc {
        reg: Vec[i64].zeroed(n),
        offset: Vec[i64].zeroed(n),
        vreg_flags: Vec[i64].zeroed(n),
        frame_size: 0,
        saved_mask: 0,
    }
    var i = 0
    while i < n {
        ra.reg[i] = -1
        i += 1
    }
    ra
}

pub fn arm64_regalloc_new(m: MirMod) -> Arm64Alloc {
    arm64_regalloc_new_sized(m.vreg_ty.len())
}

pub fn arm64_const_inst(m: MirMod, v: i64) -> i64 {
    if v < 0 { return -1 }
    let di = m.vreg_def[v]
    if di < 0 || m.in_dead[di] != 0 || m.in_op[di] != MOP_CONST_I64 { return -1 }
    di
}

fn vsplat_int_size(sub: i64) -> i64 {
    if sub <= VSUB_U8X32 { return 0 }
    if sub <= VSUB_I32X8 { return 2 }
    3
}

pub fn arm64_vsplat_const_inst(m: MirMod, v: i64) -> i64 {
    if v < 0 { return -1 }
    let dv = m.vreg_def[v]
    if dv < 0 || m.in_dead[dv] != 0 || m.in_op[dv] != MOP_VSPLAT { return -1 }
    let sub = m.in_sub[dv]
    if sub < VSUB_U8X16 || sub > VSUB_I64X4 { return -1 }
    arm64_const_inst(m, m.in_a[dv])
}

pub fn arm64_vsplat_is_zero(m: MirMod, v: i64) -> bool {
    let ds = arm64_vsplat_const_inst(m, v)
    ds >= 0 && m.in_imm[ds] == 0
}

pub fn arm64_vsplat_const_shift(m: MirMod, iid: i64) -> bool {
    let op = m.in_op[iid]
    if op != MOP_VSHL && op != MOP_VSHR { return false }
    let sub = m.in_sub[iid]
    if sub < VSUB_U8X16 || sub > VSUB_I64X4 { return false }
    arm64_vsplat_const_inst(m, m.in_b[iid]) >= 0
}

pub fn arm64_vsplat_movi_fits(m: MirMod, iid: i64) -> bool {
    if iid < 0 || m.in_dead[iid] != 0 || m.in_op[iid] != MOP_VSPLAT { return false }
    let sub = m.in_sub[iid]
    if sub >= VSUB_F32X4 && sub <= VSUB_F64X4 {
        let va = m.in_a[iid]
        if va < 0 { return false }
        let da = m.vreg_def[va]
        return da >= 0 && m.in_dead[da] == 0 && m.in_op[da] == MOP_CONST_F64 && m.in_imm[da] == 0
    }
    if sub < VSUB_U8X16 || sub > VSUB_I64X4 { return false }
    let ds = arm64_const_inst(m, m.in_a[iid])
    if ds < 0 { return false }
    a64_neon_movi_fits(vsplat_int_size(sub), m.in_imm[ds])
}

/// Return the operand bit (1 or 2) that folds directly as a 1-instruction
/// AArch64 immediate, or 0 if both operands need registers.
pub fn arm64_imm_operand(m: MirMod, op: i64, va: i64, vb: i64) -> i64 {
    if op == MOP_SHL || op == MOP_LSHR || op == MOP_ASHR || op == MOP_ROTR || op == MOP_ROTL {
        return if arm64_const_inst(m, vb) >= 0 { 2 } else { 0 }
    }
    if op == MOP_ADD || op == MOP_SUB {
        let db = arm64_const_inst(m, vb)
        if db >= 0 && a64_cmp_imm_fits(m.in_imm[db]) { return 2 }
        if op == MOP_ADD {
            let da = arm64_const_inst(m, va)
            if da >= 0 && a64_cmp_imm_fits(m.in_imm[da]) { return 1 }
        }
        return 0
    }
    if op == MOP_AND || op == MOP_OR || op == MOP_XOR {
        let db = arm64_const_inst(m, vb)
        if db >= 0 && a64_logical_imm(m.in_imm[db]) >= 0 { return 2 }
        let da = arm64_const_inst(m, va)
        if da >= 0 && a64_logical_imm(m.in_imm[da]) >= 0 { return 1 }
        return 0
    }
    if op == MOP_ICMP || op == MOP_BR_ICMP {
        let db = arm64_const_inst(m, vb)
        if db >= 0 && a64_cmp_imm_fits(m.in_imm[db]) { return 2 }
        let da = arm64_const_inst(m, va)
        if da >= 0 && a64_cmp_imm_fits(m.in_imm[da]) { return 1 }
        return 0
    }
    0
}

pub fn arm64_operand_mask(m: MirMod, iid: i64) -> i64 {
    let op = m.in_op[iid]
    let mask = mir_op_vreg_mask(op)
    if op == MOP_STORE {
        let db = arm64_const_inst(m, m.in_b[iid])
        if db >= 0 && m.in_imm[db] == 0 { return mask & ~2 }
        return mask
    }
    if op == MOP_STORE_IDX {
        let dc = arm64_const_inst(m, m.in_c[iid])
        if dc >= 0 && m.in_imm[dc] == 0 { return mask & ~4 }
        return mask
    }
    if op == MOP_SELECT {
        let ty = m.in_ty[iid]
        if !mir_ty_is_float(ty) && !mir_ty_is_vec(ty) {
            var res = mask
            let db = arm64_const_inst(m, m.in_b[iid])
            if db >= 0 && m.in_imm[db] == 0 { res = res & ~2 }
            let dc = arm64_const_inst(m, m.in_c[iid])
            if dc >= 0 && m.in_imm[dc] == 0 { res = res & ~4 }
            return res
        }
        return mask
    }
    if op == MOP_VSPLAT {
        if arm64_vsplat_movi_fits(m, iid) { return 0 }
        return mask
    }
    if arm64_vsplat_const_shift(m, iid) { return 1 }
    if op == MOP_VBLEND {
        if arm64_vsplat_is_zero(m, m.in_c[iid]) { return mask & ~4 }
        if arm64_vsplat_is_zero(m, m.in_b[iid]) { return mask & ~2 }
        return mask
    }
    if op == MOP_VCMP {
        let sub = m.in_sub[iid]
        let cc = m.in_imm[iid]
        if sub >= VSUB_U8X16 && sub <= VSUB_I64X4 && (cc == CC_EQ || cc == CC_NE) {
            if arm64_vsplat_is_zero(m, m.in_b[iid]) { return mask & ~2 }
            if arm64_vsplat_is_zero(m, m.in_a[iid]) { return mask & ~1 }
        }
        return mask
    }
    if mask == 3 {
        return mask ^ arm64_imm_operand(m, op, m.in_a[iid], m.in_b[iid])
    }
    mask
}

fn align_up(size: i64, alignment: i64) -> i64 {
    let rem = size % alignment
    if rem == 0 { return size }
    size + alignment - rem
}

fn place_alloca(mut ra: Arm64Alloc, m: MirMod, iid: i64) {
    let size = if m.in_imm[iid] > 0 { m.in_imm[iid] } else { 8 }
    let alignment = if m.in_sub[iid] > 0 { m.in_sub[iid] } else { 8 }
    // SP guarantees 16-byte alignment. For larger power-of-two alignments,
    // leave room for the selector to round the object's address upwards.
    let base_align = if alignment > 16 { 16 } else { alignment }
    let start = align_up(ra.frame_size, base_align)
    ra.offset[m.in_dst[iid]] = start
    ra.frame_size = start + size + (alignment - base_align)
}

fn spill_size(ty: i64) -> i64 {
    if ty == MT_V256 { return 32 }
    if ty == MT_V128 { return 16 }
    8
}

// Intervals are numbered in definition order. SSA dominance and reverse
// postorder mean this is also scan order, including for loop-carried values.
// During liveness construction ra.reg[v] maps a vreg to its interval index.
struct LiveRanges {
    vreg: Vec[i64],
    first: Vec[i64],
    last: Vec[i64],
    cost: Vec[i64],
    crosses_call: Vec[i64],
    phi_hint: Vec[i64],
    unfolded_uses: Vec[i64],
    loop_use: Vec[i64],
    skip: Vec[i64],
    reuse_phi: Vec[i64],
    // For each interval, link the blocks in which it is used before any
    // local definition. Only these uses seed backward propagation.
    head: Vec[i64],
    use_block: Vec[i64],
    use_next: Vec[i64],
    block_end: Vec[i64],
    last_call: Vec[i64],
}

impl LiveRanges {
    pub fn __drop(mut self) {
        let _vreg = mir_take_vec(take self.vreg)
        let _first = mir_take_vec(take self.first)
        let _last = mir_take_vec(take self.last)
        let _cost = mir_take_vec(take self.cost)
        let _cross = mir_take_vec(take self.crosses_call)
        let _hint = mir_take_vec(take self.phi_hint)
        let _uses = mir_take_vec(take self.unfolded_uses)
        let _loop = mir_take_vec(take self.loop_use)
        let _skip = mir_take_vec(take self.skip)
        let _reuse = mir_take_vec(take self.reuse_phi)
        let _head = mir_take_vec(take self.head)
        let _block = mir_take_vec(take self.use_block)
        let _next = mir_take_vec(take self.use_next)
        let _end = mir_take_vec(take self.block_end)
        let _call = mir_take_vec(take self.last_call)
    }
}

fn new_ranges(n: i64, blocks: i64) -> LiveRanges {
    LiveRanges {
        vreg: Vec[i64].with_capacity(n),
        first: Vec[i64].with_capacity(n),
        last: Vec[i64].with_capacity(n),
        cost: Vec[i64].with_capacity(n),
        crosses_call: Vec[i64].with_capacity(n),
        phi_hint: Vec[i64].with_capacity(n),
        unfolded_uses: Vec[i64].with_capacity(n),
        loop_use: Vec[i64].with_capacity(n),
        skip: Vec[i64].with_capacity(n),
        reuse_phi: Vec[i64].with_capacity(n),
        head: Vec[i64].with_capacity(n),
        use_block: Vec[i64].new(),
        use_next: Vec[i64].new(),
        block_end: Vec[i64].zeroed(blocks),
        last_call: Vec[i64].zeroed(blocks),
    }
}

fn add_interval(mut iv: LiveRanges, mut ra: Arm64Alloc, v: i64, pos: i64) {
    ra.reg[v] = iv.vreg.len()
    ra.vreg_flags[v] = A64_VF_NONE
    iv.vreg.push(v)
    iv.first.push(pos)
    iv.last.push(pos)
    iv.cost.push(1)
    iv.crosses_call.push(0)
    iv.phi_hint.push(-1)
    iv.unfolded_uses.push(0)
    iv.loop_use.push(0)
    iv.skip.push(0)
    iv.reuse_phi.push(-1)
    iv.head.push(-1)
}

fn clobbers_registers(m: MirMod, iid: i64) -> bool {
    let op = m.in_op[iid]
    op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_FIBER_SWAP ||
        (op == MOP_CPUID && m.in_sub[iid] >= 16)
}

fn number_defs(m: MirMod, cfg: MirCfg, mut ra: Arm64Alloc, mut iv: LiveRanges) {
    // All parameter copies happen in the prologue before instruction selection.
    let base = m.fn_param_vregs_start[cfg.fid]
    var i = 0
    while i < m.fn_nparams[cfg.fid] {
        let v = m.fn_param_vregs[base + i]
        if v >= 0 { add_interval(mut iv, mut ra, v, 0) }
        i += 1
    }

    var pos = 0
    var r = 0
    while r < cfg.n_rpo {
        pos += 1 // all PHI destinations have the same entry position
        var iid = m.bb_first[cfg.rpo[r]]
        while iid >= 0 {
            let op = m.in_op[iid]
            if op != MOP_PHI { pos += 1 }
            if clobbers_registers(m, iid) { iv.last_call[r] = pos }
            let v = m.in_dst[iid]
            if v >= 0 && op != MOP_ARG {
                ra.vreg_flags[v] = A64_VF_NONE
                if op == MOP_ALLOCA {
                    ra.reg[v] = -1
                    place_alloca(mut ra, m, iid)
                } else if op >= MOP_CONST_F64 && op <= MOP_CONST_FN {
                    ra.reg[v] = -1
                } else {
                    add_interval(mut iv, mut ra, v, pos)
                }
            }
            iid = m.in_next[iid]
        }
        iv.block_end[r] = pos
        r += 1
    }
}

fn live_to(mut iv: LiveRanges, idx: i64, pos: i64, preceding_call: i64) {
    if pos > iv.last[idx] { iv.last[idx] = pos }
    if preceding_call > iv.first[idx] { iv.crosses_call[idx] = 1 }
}

fn defined_before_block(iv: LiveRanges, idx: i64, r: i64) -> bool {
    let before = if r == 0 { 0 } else { iv.block_end[r - 1] }
    iv.first[idx] <= before
}

fn note_use(mut iv: LiveRanges, ra: Arm64Alloc, v: i64, r: i64,
            pos: i64, preceding_call: i64, weight: i64, depth: i64) {
    if v < 0 { return }
    let idx = ra.reg[v]
    if idx < 0 { return } // rematerialized
    live_to(mut iv, idx, pos, preceding_call)
    iv.cost[idx] += weight
    iv.unfolded_uses[idx] += 1
    if depth > 0 { iv.loop_use[idx] = 1 }
    if !defined_before_block(iv, idx, r) { return }
    let prev = iv.head[idx]
    if prev >= 0 && iv.use_block[prev] == r { return }
    iv.head[idx] = iv.use_block.len()
    iv.use_block.push(r)
    iv.use_next.push(prev)
}

fn collect_uses(m: MirMod, cfg: MirCfg, ra: Arm64Alloc, mut iv: LiveRanges) {
    var r = 0
    while r < cfg.n_rpo {
        let depth = cfg.loop_depth[r]
        let weight = 1 << (3 * (if depth > 5 { 5 } else { depth }))
        var pos = if r == 0 { 1 } else { iv.block_end[r - 1] + 1 }
        var call = 0
        var iid = m.bb_first[cfg.rpo[r]]
        while iid >= 0 {
            let op = m.in_op[iid]
            let start = m.in_aux_start[iid]
            let stop = start + m.in_aux_len[iid]
            var k = start
            if op == MOP_PHI {
                // Sources belong to predecessor exits, not the PHI block.
                // The selector resolves each edge as a single parallel copy.
                let dst = ra.reg[m.in_dst[iid]]
                while k < stop {
                    let pred = cfg.bb_to_rpo.get_or(m.aux_a[k], -1)
                    if pred >= 0 {
                        let v = m.aux_b[k]
                        if arm64_const_inst(m, v) < 0 {
                            let end = iv.block_end[pred]
                            let prev_call = iv.last_call[pred]
                            note_use(mut iv, ra, v, pred, end, prev_call, weight, cfg.loop_depth[pred])
                            if iv.phi_hint[dst] < 0 { iv.phi_hint[dst] = ra.reg[v] }
                        }
                    }
                    k += 1
                }
            } else {
                pos += 1
                let is_call_like =
                    op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT ||
                    op == MOP_TAILCALL || op == MOP_TAILCALL_IND || op == MOP_SYSCALL
                let mask = arm64_operand_mask(m, iid)
                if (mask & 1) != 0 {
                    let va = m.in_a[iid]
                    if !((op == MOP_RET || op == MOP_SYSCALL) && arm64_const_inst(m, va) >= 0) {
                        note_use(mut iv, ra, va, r, pos, call, weight, depth)
                    }
                }
                if (mask & 2) != 0 {
                    let vb = m.in_b[iid]
                    if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT {
                        // Pair-return destination pointer must survive across the call.
                        note_use(mut iv, ra, vb, r, pos + 1, pos, weight, depth)
                    } else if !(op == MOP_RET && arm64_const_inst(m, vb) >= 0) {
                        note_use(mut iv, ra, vb, r, pos, call, weight, depth)
                    }
                }
                if (mask & 4) != 0 { note_use(mut iv, ra, m.in_c[iid], r, pos, call, weight, depth) }
                if (mask & 8) != 0 {
                    while k < stop {
                        let av = m.aux_a[k]
                        if !(is_call_like && arm64_const_inst(m, av) >= 0) {
                            note_use(mut iv, ra, av, r, pos, call, weight, depth)
                        }
                        k += 1
                    }
                }
                // An argument dying here and the newly defined return value
                // both occupy this position. Neither is live through the call.
                if clobbers_registers(m, iid) { call = pos }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
}

fn is_fp_or_vec(ty: i64) -> bool {
    mir_ty_is_float(ty) || mir_ty_is_vec(ty)
}

fn arm64_op_allows_dst_eq_src(m: MirMod, iid: i64) -> bool {
    let op = m.in_op[iid]
    let ty = m.in_ty[iid]
    if op == MOP_COPY || op == MOP_BLACK_BOX || op == MOP_ICMP || op == MOP_LEA ||
       op == MOP_LOAD || op == MOP_LOAD_IDX || op == MOP_VLOAD { return true }
    if op >= MOP_ADD && op <= MOP_BSWAP { return true }
    if op == MOP_SELECT { return ty != MT_V128 && ty != MT_V256 }
    if op >= MOP_FADD && op <= MOP_F32_TO_F16 { return true }
    if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_SYSCALL { return true }
    if op == MOP_VADD || op == MOP_VSUB || op == MOP_VAND || op == MOP_VOR || op == MOP_VXOR ||
       op == MOP_VDIV || op == MOP_VSQRT || op == MOP_VABS { return true }
    if op == MOP_VMUL && (m.in_sub[iid] >= VSUB_F32X4 || m.in_sub[iid] <= VSUB_I32X8) { return true }
    if op == MOP_VFMA && m.in_sub[iid] >= VSUB_F32X4 { return true }
    false
}

fn inst_reads_vreg(m: MirMod, iid: i64, v: i64) -> bool {
    let op = m.in_op[iid]
    let mask = mir_op_vreg_mask(op)
    if (mask & 1) != 0 && m.in_a[iid] == v { return true }
    if (mask & 2) != 0 && m.in_b[iid] == v { return true }
    if (mask & 4) != 0 && m.in_c[iid] == v { return true }
    if (mask & 8) != 0 {
        var k = m.in_aux_start[iid]
        let stop = k + m.in_aux_len[iid]
        while k < stop {
            let av = if op == MOP_PHI { m.aux_b[k] } else { m.aux_a[k] }
            if av == v { return true }
            k += 1
        }
    }
    false
}

fn prepare_const_and_phi_reuse(m: MirMod, cfg: MirCfg, mut ra: Arm64Alloc, mut iv: LiveRanges) {
    // 1. Decide which rematerializable constants / dead vsplats skip allocation
    //    and adjust rematerializable priorities so they never evict real values.
    var idx = 0
    while idx < iv.vreg.len() {
        let v = iv.vreg[idx]
        let di = m.vreg_def[v]
        if di >= 0 && m.in_dead[di] == 0 {
            let op = m.in_op[di]
            if op == MOP_CONST_I64 {
                if iv.unfolded_uses[idx] == 0 || iv.loop_use[idx] == 0 {
                    iv.skip[idx] = 1
                } else if iv.crosses_call[idx] != 0 && a64_imm_cost(m.in_imm[di]) < 2 {
                    iv.skip[idx] = 1
                }
            } else if op == MOP_VSPLAT && arm64_const_inst(m, m.in_a[di]) >= 0 &&
                      m.in_sub[di] >= VSUB_U8X16 && m.in_sub[di] <= VSUB_I64X4
            {
                if iv.unfolded_uses[idx] == 0 {
                    iv.skip[idx] = 1
                    ra.vreg_flags[v] = A64_VF_DEAD_VSPLAT
                }
            }
        }
        idx += 1
    }

    // 2. Detect zero-copy PHI back-edge coalescing pairs on `MOP_JMP header`
    //    edges so tight loops write directly into the PHI's physical register,
    //    including loops with separate latch blocks (`body -> latch -> header`)
    //    and chained back-edge updates (`zr_new` used by `zr2_new = zr_new*zr_new`).
    var phi_claimed = Vec[i64].zeroed(iv.vreg.len())
    var r = 0
    while r < cfg.n_rpo {
        let bb = cfg.rpo[r]
        let term = m.bb_last[bb]
        if term >= 0 && m.in_op[term] == MOP_JMP {
            let succ_bb = m.in_imm[term]
            let sr = cfg.bb_to_rpo.get_or(succ_bb, -1)
            if sr >= 0 && sr <= r && m.bb_first[succ_bb] >= 0 && m.in_op[m.bb_first[succ_bb]] == MOP_PHI {
                var piid = m.bb_first[succ_bb]
                while piid >= 0 && m.in_op[piid] == MOP_PHI {
                    let pdst = m.in_dst[piid]
                    let plv = if pdst >= 0 { ra.reg[pdst] } else { -1 }
                    if plv >= 0 && iv.skip[plv] == 0 && phi_claimed[plv] == 0 {
                        var k = m.in_aux_start[piid]
                        let stop = k + m.in_aux_len[piid]
                        var val = -1
                        while k < stop {
                            if m.aux_a[k] == bb { val = m.aux_b[k]; break }
                            k += 1
                        }
                        if val >= 0 && val != pdst {
                            let clv = ra.reg[val]
                            let cdef = m.vreg_def[val]
                            if clv >= 0 && iv.skip[clv] == 0 && cdef >= 0 &&
                               m.in_op[cdef] != MOP_PHI && m.in_op[cdef] != MOP_CONST_I64 &&
                               m.in_op[cdef] != MOP_ALLOCA &&
                               is_fp_or_vec(m.vreg_ty[val]) == is_fp_or_vec(m.vreg_ty[pdst]) &&
                               (m.vreg_ty[val] == MT_V256) == (m.vreg_ty[pdst] == MT_V256) &&
                               iv.first[plv] < iv.first[clv] &&
                               iv.reuse_phi[clv] < 0
                            {
                                let same_blk = m.in_bb[cdef] == bb && iv.head[clv] < 0
                                let disjoint = iv.last[plv] < iv.first[clv] ||
                                    (iv.last[plv] == iv.first[clv] && arm64_op_allows_dst_eq_src(m, cdef))
                                var ok = same_blk || disjoint
                                if ok && same_blk && !disjoint {
                                    if inst_reads_vreg(m, cdef, pdst) && !arm64_op_allows_dst_eq_src(m, cdef) {
                                        ok = false
                                    }
                                    var scan = m.in_next[cdef]
                                    while ok && scan >= 0 {
                                        if inst_reads_vreg(m, scan, pdst) { ok = false }
                                        scan = m.in_next[scan]
                                    }
                                }
                                var opi = m.bb_first[succ_bb]
                                while ok && opi >= 0 && m.in_op[opi] == MOP_PHI {
                                    if opi != piid {
                                        var okk = m.in_aux_start[opi]
                                        let ostop = okk + m.in_aux_len[opi]
                                        while okk < ostop {
                                            if m.aux_a[okk] == bb &&
                                               (m.aux_b[okk] == val || m.aux_b[okk] == pdst)
                                            {
                                                ok = false
                                                break
                                            }
                                            okk += 1
                                        }
                                    }
                                    opi = m.in_next[opi]
                                }
                                if ok && (!is_fp_or_vec(m.vreg_ty[val]) || iv.crosses_call[clv] == 0) {
                                    if !is_fp_or_vec(m.vreg_ty[val]) && iv.crosses_call[clv] != 0 {
                                        iv.crosses_call[plv] = 1
                                    }
                                    phi_claimed[plv] = 1
                                    iv.reuse_phi[clv] = plv
                                    if iv.last[clv] > iv.last[plv] { iv.last[plv] = iv.last[clv] }
                                    iv.cost[plv] += iv.cost[clv]
                                }
                            }
                        }
                    }
                    piid = m.in_next[piid]
                }
            }
        }
        r += 1
    }
}

// Follow live-in values to their definitions over predecessor edges. The
// worklist handles arbitrary backedges without a dense blocks × vregs table.
// Only calls on live paths constrain allocation, even when a disjoint block
// happens to lie inside an interval's linear extent.
fn propagate(cfg: MirCfg, mut iv: LiveRanges) {
    var seen = Vec[i64].zeroed(cfg.n_rpo)
    var work = Vec[i64].with_capacity(cfg.n_rpo)
    // Note: normalize spill density AFTER PHI reuse merges live ranges,
    // so outer-loop PHIs never inherit inflated short-temp densities.
    var idx = 0
    while idx < iv.vreg.len() {
        let stamp = idx + 1
        var link = iv.head[idx]
        while link >= 0 {
            let block = iv.use_block[link]
            if seen[block] != stamp {
                seen[block] = stamp
                work.push(block)
            }
            link = iv.use_next[link]
        }
        while work.len() > 0 {
            let r = work.pop()
            var j = cfg.pred_start[r]
            let limit = j + cfg.pred_len[r]
            while j < limit {
                let pred = cfg.preds[j]
                let pos = iv.block_end[pred]
                let call = iv.last_call[pred]
                live_to(mut iv, idx, pos, call)
                if seen[pred] != stamp && defined_before_block(iv, idx, pred) {
                    seen[pred] = stamp
                    work.push(pred)
                }
                j += 1
            }
        }
        idx += 1
    }
}

fn normalize_costs(m: MirMod, mut iv: LiveRanges) {
    var idx = 0
    while idx < iv.vreg.len() {
        if iv.skip[idx] == 0 {
            if iv.cost[idx] > 1 {
                iv.cost[idx] = 1 + (iv.cost[idx] * 1024) / (iv.last[idx] - iv.first[idx] + 1)
            }
            let v = iv.vreg[idx]
            let di = m.vreg_def[v]
            if di >= 0 && m.in_dead[di] == 0 {
                let op = m.in_op[di]
                if op == MOP_CONST_I64 {
                    if a64_imm_cost(m.in_imm[di]) == 1 { iv.cost[idx] = 1 }
                    else { iv.cost[idx] = 1 + iv.cost[idx] / 8 }
                } else if op == MOP_VSPLAT && arm64_vsplat_movi_fits(m, di) {
                    iv.cost[idx] = 1
                }
            }
        }
        idx += 1
    }
}

// Ownership slots 0..31 describe X registers and 32..63 describe V registers.
// X0..8, X16..18 and X28..31 are reserved for the ABI, selector and Darwin TLS.
// V0..7 are scratch, and the selector uses V8..15 for spill operands. AAPCS64
// preserves only the low 64 bits of V8..15, so no allocated vector crosses a call.
fn occupant(owner: Vec[i64], iv: LiveRanges, slot: i64, pos: i64) -> i64 {
    let idx = owner[slot] - 1
    if idx >= 0 && iv.last[idx] >= pos { return idx }
    -1
}

fn evict(mut owner: Vec[i64], mut ra: Arm64Alloc, m: MirMod, iv: LiveRanges,
         bank: i64, idx: i64) {
    if idx < 0 { return }
    let v = iv.vreg[idx]
    let reg = ra.reg[v]
    owner[bank + reg] = 0
    if m.vreg_ty[v] == MT_V256 { owner[bank + reg + 1] = 0 }
    ra.reg[v] = -1
}

fn linear_scan(m: MirMod, iv: LiveRanges, mut ra: Arm64Alloc, fp_lo: i64) -> bool {
    var owner = Vec[i64].zeroed(64)
    var pin_until = Vec[i64].zeroed(iv.vreg.len())
    var pi = 0
    while pi < pin_until.len() {
        pin_until[pi] = -1
        pi += 1
    }
    var fp_spilled = false
    var i = 0
    while i < iv.vreg.len() {
        let v = iv.vreg[i]
        ra.reg[v] = -1
        if iv.skip[i] != 0 {
            i += 1
            continue
        }
        let ty = m.vreg_ty[v]
        let fp = mir_ty_is_float(ty) || mir_ty_is_vec(ty)
        let across = iv.crosses_call[i] != 0
        if !fp || !across {
            let bank = if fp { 32 } else { 0 }
            let lo = if fp { fp_lo } else if across { 19 } else { 9 }
            let hi = if fp { 31 } else { 27 }
            let step = if ty == MT_V256 { 2 } else { 1 }
            let pos = iv.first[i]

            // Zero-copy PHI back-edge coalescing: reuse the loop-header PHI's
            // physical register directly and pin it against eviction until dead.
            let rp = iv.reuse_phi[i]
            if rp >= 0 {
                let rpreg = ra.reg[iv.vreg[rp]]
                if rpreg >= lo && rpreg <= hi && rpreg % step == 0 &&
                   owner[bank + rpreg] == rp + 1 &&
                   (step == 1 || owner[bank + rpreg + 1] == rp + 1)
                {
                    ra.reg[v] = rpreg
                    if iv.last[i] > pin_until[rp] { pin_until[rp] = iv.last[i] }
                    i += 1
                    continue
                }
            }

            var best = -1
            var cost = iv.cost[i]
            let hint = iv.phi_hint[i]
            if hint >= 0 && hint < i && m.vreg_ty[iv.vreg[hint]] == ty {
                let reg = ra.reg[iv.vreg[hint]]
                if reg >= lo && reg <= hi && reg % step == 0 &&
                   occupant(owner, iv, bank + reg, pos) < 0 &&
                   (step == 1 || occupant(owner, iv, bank + reg + 1, pos) < 0) {
                    best = reg
                    cost = 0
                }
            }

            // Prefer caller-saved registers (v16..v31 before callee-saved v8..v15).
            // For a pair, price both occupants together and count an existing wide
            // interval only once.
            var pass = 0
            let npass = if fp && fp_lo < 16 { 2 } else { 1 }
            while pass < npass && cost > 0 {
                var reg = if fp && fp_lo < 16 { if pass == 0 { 16 } else { fp_lo } } else { lo }
                let stop = if fp && fp_lo < 16 { if pass == 0 { 31 } else { 15 } } else { hi }
                while reg <= stop && cost > 0 {
                    let a = occupant(owner, iv, bank + reg, pos)
                    var pinned = a >= 0 && pin_until[a] >= pos
                    var price = if a >= 0 { iv.cost[a] } else { 0 }
                    if step == 2 {
                        let b = occupant(owner, iv, bank + reg + 1, pos)
                        if b >= 0 && pin_until[b] >= pos { pinned = true }
                        if b >= 0 && b != a { price += iv.cost[b] }
                    }
                    if !pinned && price < cost {
                        best = reg
                        cost = price
                    }
                    reg += step
                    if !fp && reg == 16 { reg = 19 }
                }
                pass += 1
            }
            if best >= 0 {
                let slot = bank + best
                let a = occupant(owner, iv, slot, pos)
                if fp && a >= 0 { fp_spilled = true }
                evict(mut owner, mut ra, m, iv, bank, a)
                if step == 2 {
                    let b = occupant(owner, iv, slot + 1, pos)
                    if fp && b >= 0 { fp_spilled = true }
                    evict(mut owner, mut ra, m, iv, bank, b)
                    owner[slot + 1] = i + 1
                }
                owner[slot] = i + 1
                ra.reg[v] = best
            } else if fp {
                fp_spilled = true
            }
        }
        i += 1
    }
    fp_spilled
}

fn has_simd_fp_spill(m: MirMod, cfg: MirCfg, ra: Arm64Alloc) -> bool {
    var r = 0
    while r < cfg.n_rpo {
        var iid = m.bb_first[cfg.rpo[r]]
        while iid >= 0 {
            let op = m.in_op[iid]
            let is_simd_op = (op > MOP_VSPLAT && op <= MOP_VSHL) || (op >= MOP_AESENC && op <= MOP_SHA256MSG2)
            if is_simd_op {
                let dst = m.in_dst[iid]
                let mask = arm64_operand_mask(m, iid)
                if (mask & 1) != 0 {
                    let v = m.in_a[iid]
                    if v >= 0 && ra.reg[v] < 0 && (mir_ty_is_float(m.vreg_ty[v]) || mir_ty_is_vec(m.vreg_ty[v])) { return true }
                }
                if (mask & 2) != 0 {
                    let v = m.in_b[iid]
                    if v >= 0 && ra.reg[v] < 0 && (mir_ty_is_float(m.vreg_ty[v]) || mir_ty_is_vec(m.vreg_ty[v])) { return true }
                }
                if (mask & 4) != 0 {
                    let v = m.in_c[iid]
                    if v >= 0 && ra.reg[v] < 0 && (mir_ty_is_float(m.vreg_ty[v]) || mir_ty_is_vec(m.vreg_ty[v])) { return true }
                }
                if dst >= 0 && ra.reg[dst] < 0 && (mir_ty_is_float(m.vreg_ty[dst]) || mir_ty_is_vec(m.vreg_ty[dst])) { return true }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
    false
}

fn is_zero_spill_remat(m: MirMod, ra: Arm64Alloc, v: i64) -> bool {
    if arm64_const_inst(m, v) >= 0 { return true }
    ra.vreg_flags[v] == A64_VF_DEAD_VSPLAT || ra.vreg_flags[v] == A64_VF_REMAT_VSPLAT
}

// Intervals are closed at both ends, so release a slot only when the next
// definition is strictly later than its last use. Each spill moves once from
// its expiration bucket to a free list indexed by slot width in words.
fn place_spills(m: MirMod, iv: LiveRanges, mut ra: Arm64Alloc) {
    let end = iv.block_end[iv.block_end.len() - 1]
    var expires = Vec[i64].zeroed(end + 1)
    var next = Vec[i64].zeroed(iv.vreg.len())
    var free = Vec[i64].zeroed(5)
    var pos = 0
    var i = 0
    while i < iv.vreg.len() {
        let v = iv.vreg[i]
        if ra.reg[v] < 0 && !is_zero_spill_remat(m, ra, v) {
            while pos < iv.first[i] {
                var j = expires[pos] - 1
                while j >= 0 {
                    let old = next[j]
                    let cls = spill_size(m.vreg_ty[iv.vreg[j]]) >> 3
                    next[j] = free[cls]
                    free[cls] = j + 1
                    j = old - 1
                }
                pos += 1
            }
            let size = spill_size(m.vreg_ty[v])
            let cls = size >> 3
            let reuse = free[cls] - 1
            if reuse >= 0 {
                ra.offset[v] = ra.offset[iv.vreg[reuse]]
                free[cls] = next[reuse]
            } else {
                let alignment = if size > 16 { 16 } else { size }
                ra.offset[v] = align_up(ra.frame_size, alignment)
                ra.frame_size = ra.offset[v] + size
            }
            next[i] = expires[iv.last[i]]
            expires[iv.last[i]] = i + 1
        }
        i += 1
    }
}

fn finish_frame(m: MirMod, iv: LiveRanges, mut ra: Arm64Alloc) {
    // Determine saves after evictions so unused callee-saved registers never
    // contribute to the frame. Rematerializable constants and MOVI splats
    // never consume stack spill slots.
    var has_spills = false
    var i = 0
    while i < iv.vreg.len() {
        let v = iv.vreg[i]
        let reg = ra.reg[v]
        let ty = m.vreg_ty[v]
        if reg < 0 {
            if arm64_const_inst(m, v) >= 0 || ra.vreg_flags[v] == A64_VF_DEAD_VSPLAT {
                // Zero-spill rematerialization or folded-away vsplat
            } else if m.vreg_def[v] >= 0 && arm64_vsplat_movi_fits(m, m.vreg_def[v]) {
                ra.vreg_flags[v] = A64_VF_REMAT_VSPLAT
            } else {
                has_spills = true
            }
        } else if reg >= 19 && !mir_ty_is_float(ty) && !mir_ty_is_vec(ty) {
            ra.saved_mask = ra.saved_mask | (1 << reg)
        }
        i += 1
    }
    if has_spills { place_spills(m, iv, mut ra) }
    ra.frame_size = align_up(ra.frame_size, 16)
}

fn nibble_use_ok(m: MirMod, iid: i64, v: i64) -> bool {
    let op = m.in_op[iid]
    if op == MOP_CTZ && m.in_a[iid] == v { return true }
    if (op == MOP_ICMP || op == MOP_BR_ICMP) && (m.in_sub[iid] == CC_EQ || m.in_sub[iid] == CC_NE) {
        let a = m.in_a[iid]
        let b = m.in_b[iid]
        if a == v && b != v {
            let db = arm64_const_inst(m, b)
            return db >= 0 && m.in_imm[db] == 0
        }
        if b == v && a != v {
            let da = arm64_const_inst(m, a)
            return da >= 0 && m.in_imm[da] == 0
        }
    }
    false
}

fn mark_nibble_masks(m: MirMod, cfg: MirCfg, mut ra: Arm64Alloc) {
    var has_cand = false
    var r = 0
    while r < cfg.n_rpo {
        var iid = m.bb_first[cfg.rpo[r]]
        while iid >= 0 {
            if m.in_op[iid] == MOP_VMOVEMASK && m.in_sub[iid] == VSUB_U8X16 {
                let dst = m.in_dst[iid]
                if dst >= 0 && ra.vreg_flags[dst] == A64_VF_NONE {
                    ra.vreg_flags[dst] = A64_VF_NIBBLE_MASK
                    has_cand = true
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
    if !has_cand { return }
    r = 0
    while r < cfg.n_rpo {
        var iid = m.bb_first[cfg.rpo[r]]
        while iid >= 0 {
            let op = m.in_op[iid]
            let mask = mir_op_vreg_mask(op)
            if (mask & 1) != 0 {
                let v = m.in_a[iid]
                if v >= 0 && ra.vreg_flags[v] == A64_VF_NIBBLE_MASK && !nibble_use_ok(m, iid, v) {
                    ra.vreg_flags[v] = A64_VF_NONE
                }
            }
            if (mask & 2) != 0 {
                let v = m.in_b[iid]
                if v >= 0 && ra.vreg_flags[v] == A64_VF_NIBBLE_MASK && !nibble_use_ok(m, iid, v) {
                    ra.vreg_flags[v] = A64_VF_NONE
                }
            }
            if (mask & 4) != 0 {
                let v = m.in_c[iid]
                if v >= 0 && ra.vreg_flags[v] == A64_VF_NIBBLE_MASK {
                    ra.vreg_flags[v] = A64_VF_NONE
                }
            }
            if (mask & 8) != 0 {
                var k = m.in_aux_start[iid]
                let stop = k + m.in_aux_len[iid]
                while k < stop {
                    let v = if op == MOP_PHI { m.aux_b[k] } else { m.aux_a[k] }
                    if v >= 0 && ra.vreg_flags[v] == A64_VF_NIBBLE_MASK {
                        ra.vreg_flags[v] = A64_VF_NONE
                    }
                    k += 1
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }
}

pub fn arm64_regalloc_into(m: MirMod, cfg: MirCfg, mut ra: Arm64Alloc) {
    ra.frame_size = 0
    ra.saved_mask = 0
    if cfg.n_rpo == 0 { return }
    var iv = new_ranges(m.fn_vreg_count[cfg.fid], cfg.n_rpo)
    number_defs(m, cfg, mut ra, mut iv)
    collect_uses(m, cfg, ra, mut iv)
    propagate(cfg, mut iv)
    prepare_const_and_phi_reuse(m, cfg, mut ra, mut iv)
    mark_nibble_masks(m, cfg, mut ra)
    normalize_costs(m, mut iv)
    let fp_spilled = linear_scan(m, iv, mut ra, 16)
    if fp_spilled && cfg.n_rpo > 1 {
        let _ = linear_scan(m, iv, mut ra, 8)
        if has_simd_fp_spill(m, cfg, ra) {
            let _ = linear_scan(m, iv, mut ra, 16)
        }
    }
    finish_frame(m, iv, mut ra)
}
