// compiler/x64_regalloc.grace — Wimmer/Mössenböck SSA Linear-Scan Register
// Allocator, System V AMD64 ABI Frame Layout, and Parallel-Copy Resolver.
//
// Register Architecture:
//   - GPRs (13 allocatable + 2 reserved + RSP):
//       Caller-saved allocatable (8): RAX(0), RCX(1), RDX(2), RSI(6), RDI(7),
//                                     R8(8), R9(9), R10(10)
//       Callee-saved allocatable (5): RBX(3), R12(12), R13(13), R14(14), R15(15)
//       Darwin reserves R15 for the current Grace thread record.
//       Reserved:                     R11(11) = scratch GPR, RBP(5) = frame ptr,
//                                     RSP(4) = stack ptr
//   - XMM / YMM (13 allocatable + 3 scratch):
//       Allocatable (13):             XMM0..XMM12 (0..12)
//       Scratch (3):                  XMM13 (ternary operations), XMM14(14) = mem-to-mem temp,
//                                     XMM15(15) = cycle-breaker / op temp
//
// Key properties:
//   - Exact backward bitset dataflow liveness over `MirCfg` with true SSA
//     `MOP_PHI` edge semantics (`phi_use_out` at predecessor exit, simultaneous
//     PHI definitions at successor entry).
//   - Intervals strictly crossing `MOP_CALL*` / `MOP_FIBER_SWAP` are restricted
//     to callee-saved GPRs (or spilled if > 5 live; XMM/YMM spilled since SysV
//     has zero callee-saved vector regs). Intervals crossing `MOP_SYSCALL` are
//     restricted to callee-saved GPRs while XMM/YMM stay live in registers.
//   - ABI parameter, return, call-arg, `MOP_COPY`, `MOP_PHI`, and 2-address ALU
//     coalescing hints minimize register moves.
//   - Leaf functions with 0 spills, 0 allocas, 0 callee-saved GPRs, and no
//     frame-scratch requirement automatically set `omit_fp = true` (zero
//     prologue/epilogue overhead!).

use std.bits
use std.str
use std.time
use compiler.mir.*
use compiler.x64_enc.*

// ===========================================================================
// 1. Register Class & Parallel-Copy Constants
// ===========================================================================

pub const SCRATCH_GPR:  i64 = R11
pub const SCRATCH_XMM0: i64 = XMM14
pub const SCRATCH_XMM1: i64 = XMM15
pub const SCRATCH_XMM2: i64 = XMM13

static mut g_x64_preserve_fp: i64 = 0

/// When enabled (e.g. `backtrace: .OnTrap`), every x86-64 function keeps a
/// standard `RBP` frame (`push rbp; mov rbp, rsp`) and never allocates `RBP`
/// as a general-purpose register. Default (`0`) preserves frameless leaves and
/// push/pop frames with zero overhead.
pub fn x64_set_preserve_fp(on: i64) {
    g_x64_preserve_fp = on
}

// Parallel-copy operand location kinds
pub const PC_GPR:            i64 = 0   // physical GPR (0..15)
pub const PC_MEM_RBP_GPR:    i64 = 1   // 64-bit mem [rbp + disp]
pub const PC_XMM64:          i64 = 2   // XMM scalar f64/f32 (0..15)
pub const PC_MEM_RBP_XMM64:  i64 = 3   // 64-bit mem [rbp + disp] for XMM
pub const PC_XMM128:         i64 = 4   // 128-bit XMM reg (0..15)
pub const PC_MEM_RBP_XMM128: i64 = 5   // 128-bit mem [rbp + disp]
pub const PC_YMM256:         i64 = 6   // 256-bit YMM reg (0..15)
pub const PC_MEM_RBP_YMM256: i64 = 7   // 256-bit mem [rbp + disp]
pub const PC_MEM_RSP_GPR:    i64 = 8   // 64-bit mem [rsp + disp]
pub const PC_MEM_RSP_XMM64:  i64 = 9   // 64-bit mem [rsp + disp] for XMM
pub const PC_MEM_RSP_XMM128: i64 = 10  // 128-bit mem [rsp + disp]
pub const PC_MEM_RSP_YMM256: i64 = 11  // 256-bit mem [rsp + disp]
pub const PC_IMM64:          i64 = 12  // 64-bit integer immediate (source only)
pub const PC_LEA_RBP:        i64 = 13  // [rbp + disp] address via LEA (source only)
pub const PC_FZERO:          i64 = 14  // +0.0 f64/f32 via vxorpd (source only)

// Callee-saved GPR mask bits (RBX, R12, R13, R14, R15, RBP)
pub const CALLEE_SAVED_MASK: i64 = (1 << RBX) | (1 << R12) | (1 << R13) | (1 << R14) | (1 << R15) | (1 << RBP)

/// Returns the `idx`-th System V AMD64 integer/pointer argument register (`0..5`).
@inline
pub fn x64_sysv_int_reg(idx: i64) -> i64 {
    if idx == 0 { return RDI }
    if idx == 1 { return RSI }
    if idx == 2 { return RDX }
    if idx == 3 { return RCX }
    if idx == 4 { return R8 }
    if idx == 5 { return R9 }
    -1
}

/// Returns the `idx`-th System V AMD64 float/SIMD argument register (`0..7`).
@inline
pub fn x64_sysv_flt_reg(idx: i64) -> i64 {
    if idx >= 0 && idx < 8 { return idx }
    -1
}

/// Returns `true` if `reg` is one of the 6 allocatable callee-saved GPRs.
@inline
pub fn x64_is_callee_saved_gpr(reg: i64) -> bool {
    reg == RBX || reg == R12 || reg == R13 || reg == R14 || reg == R15 || reg == RBP
}

/// Returns `true` if MIR type `ty` lives in the XMM/YMM register file.
@inline
pub fn x64_ty_is_xmm(ty: i64) -> bool {
    ty == MT_F64 || ty == MT_F32 || ty == MT_V128 || ty == MT_V256
}

/// Returns the stack spill slot byte width for MIR type `ty` (8, 16, or 32).
@inline
pub fn x64_ty_spill_size(ty: i64) -> i64 {
    if ty == MT_V256 { return 32 }
    if ty == MT_V128 { return 16 }
    8
}

/// Returns the `idx`-th callee-saved GPR in canonical prologue/epilogue order (`0..5`).
@inline
pub fn x64_callee_saved_at(idx: i64) -> i64 {
    if idx == 0 { return RBX }
    if idx == 1 { return R12 }
    if idx == 2 { return R13 }
    if idx == 3 { return R14 }
    if idx == 4 { return R15 }
    if idx == 5 { return RBP }
    -1
}

/// Returns the `idx`-th GPR in non-call-crossing allocation preference order (`0..13`):
/// caller-saved first (minimizing callee-saved saves in leaf/short-lived code),
/// followed by callee-saved as fallback.
@inline
fn gpr_pref_non_call(idx: i64) -> i64 {
    if idx == 0 { return RAX }
    if idx == 1 { return RCX }
    if idx == 2 { return RDX }
    if idx == 3 { return RSI }
    if idx == 4 { return RDI }
    if idx == 5 { return R8 }
    if idx == 6 { return R9 }
    if idx == 7 { return R10 }
    if idx == 8 { return RBX }
    if idx == 9 { return R12 }
    if idx == 10 { return R13 }
    if idx == 11 { return R14 }
    if idx == 12 { return R15 }
    if idx == 13 { return RBP }
    -1
}

fn align_up(v: i64, align: i64) -> i64 {
    if align <= 1 { return v }
    let rem = v % align
    if rem == 0 { return v }
    v + (align - rem)
}

fn loop_spill_weight(depth: i64) -> i64 {
    if depth <= 0 { return 1 }
    if depth == 1 { return 10 }
    if depth == 2 { return 100 }
    if depth == 3 { return 1000 }
    if depth == 4 { return 10000 }
    if depth == 5 { return 100000 }
    1000000
}

@inline
fn x64_const_inst(m: MirMod, v: i64) -> i64 {
    if v < 0 { return -1 }
    let di = m.vreg_def[v]
    if di < 0 || m.in_op[di] != MOP_CONST_I64 || m.in_dead[di] != 0 { return -1 }
    di
}

@inline
fn x64_signed_imm32(m: MirMod, v: i64) -> bool {
    let di = x64_const_inst(m, v)
    if di < 0 { return false }
    let imm = m.in_imm[di]
    imm >= -2147483648 && imm <= 2147483647
}

/// Return the operand bit that can be encoded directly in the instruction.
/// Allocation and selection must agree, including when both sides are constants.
@inline
pub fn x64_imm_operand(m: MirMod, op: i64, va: i64, vb: i64) -> i64 {
    if (op >= MOP_SHL && op <= MOP_ASHR) || op == MOP_ROTL || op == MOP_ROTR {
        return if x64_const_inst(m, vb) >= 0 { 2 } else { 0 }
    }
    if (op >= MOP_ADD && op <= MOP_MUL) || (op >= MOP_AND && op <= MOP_XOR) ||
       (op >= MOP_SADD_SAT && op <= MOP_SMUL_OVF) ||
       op == MOP_ICMP || op == MOP_BR_ICMP {
        if x64_signed_imm32(m, vb) { return 2 }
        if op != MOP_SUB && op != MOP_SSUB_SAT && op != MOP_SSUB_OVF && x64_signed_imm32(m, va) { return 1 }
    }
    0
}

fn x64_vsplat_const_shift(m: MirMod, iid: i64) -> bool {
    let op = m.in_op[iid]
    if op != MOP_VSHL && op != MOP_VSHR { return false }
    let vb = m.in_b[iid]
    if vb < 0 { return false }
    let db = m.vreg_def[vb]
    if db < 0 || m.in_dead[db] != 0 || m.in_op[db] != MOP_VSPLAT { return false }
    x64_const_inst(m, m.in_a[db]) >= 0
}

fn is_x64_call_op(m: MirMod, iid: i64) -> bool {
    let op = m.in_op[iid]
    if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_FIBER_SWAP ||
       (op == MOP_CPUID && m.in_sub[iid] >= 16 && m.in_sub[iid] < 22)
    {
        return true
    }
    if op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
        let st = m.in_aux_start[iid]
        let ln = m.in_aux_len[iid]
        var ic: i64 = 0
        var fc: i64 = 0
        var k: i64 = 0
        while k < ln {
            let av = m.aux_a[st + k]
            if av >= 0 && x64_ty_is_xmm(m.vreg_ty[av]) { fc += 1 } else { ic += 1 }
            k += 1
        }
        return ic > 6 || fc > 8
    }
    false
}

fn x64_operand_mask(m: MirMod, iid: i64) -> i64 {
    let op = m.in_op[iid]
    let mask = mir_op_vreg_mask(op)
    if mask != 3 { return mask }
    if x64_vsplat_const_shift(m, iid) { return 1 }
    mask ^ x64_imm_operand(m, op, m.in_a[iid], m.in_b[iid])
}

// ===========================================================================
// 2. `RegAllocResult` Structure
// ===========================================================================

pub struct RegAllocResult {
    pub fid: i64,
    pub vreg_loc: Vec[i64],        // >= 0: phys reg 0..15; < 0: spill slot (-slot - 1)
    pub vreg_spill_off: Vec[i64],  // negative RBP offset for spilled vregs (0 if in reg)
    pub alloca_off: Vec[i64],      // negative RBP offset for every MOP_ALLOCA inst_id
    pub used_callee_mask: i64,     // bitmask of actually-used callee-saved GPRs
    pub frame_size: i64,           // 16-byte aligned frame allocation below RBP
    pub omit_fp: bool,             // true for frameless leaf functions
    pub push_pop_frame: bool,      // true for zero-spill/alloca functions using push/pop (RBP allocatable!)
    pub is_float_reg: Vec[i64],    // 0 = GPR, 1 = XMM/YMM (indexed by vreg_id)
    pub uses_ymm: bool,            // true if any vreg/op uses 256-bit YMM
    pub has_calls: bool,           // true if function has CALL*/FIBER_SWAP
    pub fast_o0: bool,             // true for -O0 fast dev codegen (skips O3 loop/coalesce/jtab work)
    pub prof_en: bool,
    pub prof_cfg_ns: i64,
    pub prof_p1_ns: i64,
    pub prof_p23_ns: i64,
    pub prof_p4_ns: i64,
    pub prof_p5_ns: i64,
    pub prof_p67_ns: i64,
    pub scratch_off: i64,          // negative RBP offset of 32-byte internal scratch slot
    pub num_spills: i64,           // number of spilled vregs
    pub live_out_words: i64,       // bitset words per block in `live_out`
    pub rpo: Vec[i64],             // RPO block ordering
    // Scratch arrays reused for all functions. IDs are module-wide, so allocating
    // these once per function made module code generation quadratic.
    pub vreg_to_lv: Vec[i64],
    pub inst_pos: Vec[i64],
    pub div_save_mask: Vec[i64],   // bit 0 = save RAX, bit 1 = save RDX across div/mulhi
    pub vreg_remat_kind: Vec[i64], // 0 = normal/spill, 1 = const_i64 imm, 2 = alloca rbp off
    pub vreg_remat_val: Vec[i64],  // immediate or negative RBP offset for remat
    // Reusable module-wide flat maps & CFG/regalloc/isel scratch (zero per-fn mallocs!)
    pub bb_rpo: Vec[i64],          // bb_id -> rpo_idx + 1 (0 if not in current fn, -1 visiting)
    pub vreg_uses: Vec[i64],       // exact operand use count (mir_op_vreg_mask) in current fn
    pub op_mask_tbl: Bytes,        // 256-byte lookup table caching mir_op_vreg_mask(op)
    inst_flags: Bytes,             // per-inst packed op_mask (bits 0..3) | call(16) | sys(32) | div(64)
    use_rec_r: Vec[i64],
    use_rec_glv: Vec[i64],
    phi_rec_r: Vec[i64],
    phi_rec_glv: Vec[i64],
    pub cfg_n_rpo: i64,
    pub cfg_has_back_edge: bool,
    pub cfg_pred_start: Vec[i64],
    pub cfg_pred_len: Vec[i64],
    pub cfg_preds: Vec[i64],
    pub cfg_succ_start: Vec[i64],
    pub cfg_succ_len: Vec[i64],
    pub cfg_succs: Vec[i64],
    pub cfg_is_loop_hdr: Vec[i64],
    pub cfg_loop_depth: Vec[i64],
    cfg_cond_depth: Vec[i64],
    cfg_dfs_bb: Vec[i64],
    cfg_dfs_si: Vec[i64],
    cfg_post: Vec[i64],
    cfg_pred_cur: Vec[i64],
    cfg_idom: Vec[i64],
    cfg_dom_cnt: Vec[i64],
    cfg_dom_start: Vec[i64],
    cfg_dom_cur: Vec[i64],
    cfg_dom_ch: Vec[i64],
    cfg_dom_pre: Vec[i64],
    cfg_dom_end: Vec[i64],
    cfg_dom_path: Vec[i64],
    cfg_loop_stamp: Vec[i64],
    cfg_loop_work: Vec[i64],
    n_lv: i64,
    lv_cap: i64,
    pub lv_to_vreg: Vec[i64],
    pub lv_is_flt: Vec[i64],
    lv_ty: Vec[i64],
    lv_def_rpo: Vec[i64],
    lv_glv: Vec[i64],
    glv_to_lv: Vec[i64],
    bb_start: Vec[i64],
    bb_end: Vec[i64],
    alloca_iids: Vec[i64],
    rpo_has_call: Vec[i64],
    rpo_has_sys: Vec[i64],
    rpo_has_div: Vec[i64],
    div_iids: Vec[i64],
    use_set: Vec[i64],
    def_set: Vec[i64],
    phi_use_out: Vec[i64],
    live_in: Vec[i64],
    live_out: Vec[i64],
    iv_start: Vec[i64],
    iv_end: Vec[i64],
    iv_weight: Vec[i64],
    iv_hint: Vec[i64],
    iv_partner: Vec[i64],
    iv_cross_call: Vec[i64],
    iv_cross_sys: Vec[i64],
    iv_cross_div: Vec[i64],
    iv_reuse_phi: Vec[i64],
    cur_live: Vec[i64],
    blk_iids: Vec[i64],
    blk_calls: Vec[i64],
    blk_syss: Vec[i64],
    blk_divs: Vec[i64],
    blk_local_lvs: Vec[i64],
    gpr_order: Vec[i64],
    xmm_order: Vec[i64],
    lv_reg: Vec[i64],
    sort_tmp: Vec[i64],
    ls_active: Vec[i64],
    ls_reg_owner: Vec[i64],
    ls_pin_until: Vec[i64],
    pub pc: ParallelCopy,
    pub stk_vregs: Vec[i64],
    pub stk_offs: Vec[i64],
    pub bb_lbls: Vec[i64],
    pub bb_has_call: Vec[i64],
    pub is_cold: Vec[i64],
    pub align_body: Vec[i64],
    pub emit_order: Vec[i64],
    pub bb_skipped: Vec[i64],
    pub bb_jtab_idx: Vec[i64],
    pub tramp_lbl: Vec[i64],
    pub tramp_pred: Vec[i64],
    pub tramp_succ: Vec[i64],
    pub jtab_lbl: Vec[i64],
    pub jtab_start: Vec[i64],
    pub jtab_len: Vec[i64],
    pub jtab_slots: Vec[i64],
    pub jtab_vreg: Vec[i64],
    pub jtab_min: Vec[i64],
    pub jtab_span: Vec[i64],
    pub jtab_def_lbl: Vec[i64],
    pub jtab_idx_reg: Vec[i64],
    pub jtab_no_bounds: Vec[i64],
    pub jtab_hoist_reg: i64,
    pub jtab_hoist_idx: i64,
    pub jtab_hoist_off: i64,
    pub jt_info: Vec[i64],
    pub jt_bbs: Vec[i64],
    pub jt_keys: Vec[i64],
    pub jt_tgts: Vec[i64],
    pub jt_seen: Vec[i64],
    pub bb_unroll_hdr: Vec[i64],
    pub bb_unroll_body: Vec[i64],
    pub unroll_iv_reg: Vec[i64],
    pub unroll_bound: Vec[i64],
    pub unroll_xcc: Vec[i64],
    pub unroll_exit_bb: Vec[i64],
    pub unroll_latch_bb: Vec[i64],
    pub sw_skip_entry_to: i64,
    pub sw_acc_vreg: i64,
    pub sw_other_bb: i64,
    pub sw_hdr_bb: i64,
    pub sw_ret_imm: i64,
    pub epilogue_lbl: i64,
    pub epilogue_fall_bb: i64,
}

fn ra_take_pc(take p: ParallelCopy) -> ParallelCopy { p }
fn ra_take_bytes(take b: Bytes) -> Bytes { b }

impl RegAllocResult {
    pub fn __drop(mut self) {
        let _vreg_loc = mir_take_vec(take self.vreg_loc)
        let _vreg_spill_off = mir_take_vec(take self.vreg_spill_off)
        let _alloca_off = mir_take_vec(take self.alloca_off)
        let _is_float_reg = mir_take_vec(take self.is_float_reg)
        let _rpo = mir_take_vec(take self.rpo)
        let _vreg_to_lv = mir_take_vec(take self.vreg_to_lv)
        let _inst_pos = mir_take_vec(take self.inst_pos)
        let _div_save_mask = mir_take_vec(take self.div_save_mask)
        let _vreg_remat_kind = mir_take_vec(take self.vreg_remat_kind)
        let _vreg_remat_val = mir_take_vec(take self.vreg_remat_val)
        let _bb_rpo = mir_take_vec(take self.bb_rpo)
        let _vreg_uses = mir_take_vec(take self.vreg_uses)
        let _op_mask_tbl = ra_take_bytes(take self.op_mask_tbl)
        let _inst_flags = ra_take_bytes(take self.inst_flags)
        let _use_rec_r = mir_take_vec(take self.use_rec_r)
        let _use_rec_glv = mir_take_vec(take self.use_rec_glv)
        let _phi_rec_r = mir_take_vec(take self.phi_rec_r)
        let _phi_rec_glv = mir_take_vec(take self.phi_rec_glv)
        let _cfg_pred_start = mir_take_vec(take self.cfg_pred_start)
        let _cfg_pred_len = mir_take_vec(take self.cfg_pred_len)
        let _cfg_preds = mir_take_vec(take self.cfg_preds)
        let _cfg_succ_start = mir_take_vec(take self.cfg_succ_start)
        let _cfg_succ_len = mir_take_vec(take self.cfg_succ_len)
        let _cfg_succs = mir_take_vec(take self.cfg_succs)
        let _cfg_is_loop_hdr = mir_take_vec(take self.cfg_is_loop_hdr)
        let _cfg_loop_depth = mir_take_vec(take self.cfg_loop_depth)
        let _cfg_dfs_bb = mir_take_vec(take self.cfg_dfs_bb)
        let _cfg_dfs_si = mir_take_vec(take self.cfg_dfs_si)
        let _cfg_post = mir_take_vec(take self.cfg_post)
        let _cfg_pred_cur = mir_take_vec(take self.cfg_pred_cur)
        let _cfg_idom = mir_take_vec(take self.cfg_idom)
        let _cfg_dom_cnt = mir_take_vec(take self.cfg_dom_cnt)
        let _cfg_dom_start = mir_take_vec(take self.cfg_dom_start)
        let _cfg_dom_cur = mir_take_vec(take self.cfg_dom_cur)
        let _cfg_dom_ch = mir_take_vec(take self.cfg_dom_ch)
        let _cfg_dom_pre = mir_take_vec(take self.cfg_dom_pre)
        let _cfg_dom_end = mir_take_vec(take self.cfg_dom_end)
        let _cfg_dom_path = mir_take_vec(take self.cfg_dom_path)
        let _cfg_loop_stamp = mir_take_vec(take self.cfg_loop_stamp)
        let _cfg_loop_work = mir_take_vec(take self.cfg_loop_work)
        let _lv_to_vreg = mir_take_vec(take self.lv_to_vreg)
        let _lv_is_flt = mir_take_vec(take self.lv_is_flt)
        let _lv_ty = mir_take_vec(take self.lv_ty)
        let _lv_def_rpo = mir_take_vec(take self.lv_def_rpo)
        let _lv_glv = mir_take_vec(take self.lv_glv)
        let _glv_to_lv = mir_take_vec(take self.glv_to_lv)
        let _bb_start = mir_take_vec(take self.bb_start)
        let _bb_end = mir_take_vec(take self.bb_end)
        let _alloca_iids = mir_take_vec(take self.alloca_iids)
        let _rpo_has_call = mir_take_vec(take self.rpo_has_call)
        let _rpo_has_sys = mir_take_vec(take self.rpo_has_sys)
        let _rpo_has_div = mir_take_vec(take self.rpo_has_div)
        let _div_iids = mir_take_vec(take self.div_iids)
        let _use_set = mir_take_vec(take self.use_set)
        let _def_set = mir_take_vec(take self.def_set)
        let _phi_use_out = mir_take_vec(take self.phi_use_out)
        let _live_in = mir_take_vec(take self.live_in)
        let _live_out = mir_take_vec(take self.live_out)
        let _iv_start = mir_take_vec(take self.iv_start)
        let _iv_end = mir_take_vec(take self.iv_end)
        let _iv_weight = mir_take_vec(take self.iv_weight)
        let _iv_hint = mir_take_vec(take self.iv_hint)
        let _iv_partner = mir_take_vec(take self.iv_partner)
        let _iv_cross_call = mir_take_vec(take self.iv_cross_call)
        let _iv_cross_sys = mir_take_vec(take self.iv_cross_sys)
        let _iv_cross_div = mir_take_vec(take self.iv_cross_div)
        let _iv_reuse_phi = mir_take_vec(take self.iv_reuse_phi)
        let _cur_live = mir_take_vec(take self.cur_live)
        let _blk_iids = mir_take_vec(take self.blk_iids)
        let _blk_calls = mir_take_vec(take self.blk_calls)
        let _blk_syss = mir_take_vec(take self.blk_syss)
        let _blk_divs = mir_take_vec(take self.blk_divs)
        let _blk_local_lvs = mir_take_vec(take self.blk_local_lvs)
        let _gpr_order = mir_take_vec(take self.gpr_order)
        let _xmm_order = mir_take_vec(take self.xmm_order)
        let _lv_reg = mir_take_vec(take self.lv_reg)
        let _sort_tmp = mir_take_vec(take self.sort_tmp)
        let _ls_active = mir_take_vec(take self.ls_active)
        let _ls_reg_owner = mir_take_vec(take self.ls_reg_owner)
        let _ls_pin_until = mir_take_vec(take self.ls_pin_until)
        let _pc = ra_take_pc(take self.pc)
        let _stk_vregs = mir_take_vec(take self.stk_vregs)
        let _stk_offs = mir_take_vec(take self.stk_offs)
        let _bb_lbls = mir_take_vec(take self.bb_lbls)
        let _bb_has_call = mir_take_vec(take self.bb_has_call)
        let _is_cold = mir_take_vec(take self.is_cold)
        let _align_body = mir_take_vec(take self.align_body)
        let _emit_order = mir_take_vec(take self.emit_order)
        let _bb_skipped = mir_take_vec(take self.bb_skipped)
        let _bb_jtab_idx = mir_take_vec(take self.bb_jtab_idx)
        let _tramp_lbl = mir_take_vec(take self.tramp_lbl)
        let _tramp_pred = mir_take_vec(take self.tramp_pred)
        let _tramp_succ = mir_take_vec(take self.tramp_succ)
        let _jtab_lbl = mir_take_vec(take self.jtab_lbl)
        let _jtab_start = mir_take_vec(take self.jtab_start)
        let _jtab_len = mir_take_vec(take self.jtab_len)
        let _jtab_slots = mir_take_vec(take self.jtab_slots)
        let _jtab_vreg = mir_take_vec(take self.jtab_vreg)
        let _jtab_min = mir_take_vec(take self.jtab_min)
        let _jtab_span = mir_take_vec(take self.jtab_span)
        let _jtab_def_lbl = mir_take_vec(take self.jtab_def_lbl)
        let _jtab_idx_reg = mir_take_vec(take self.jtab_idx_reg)
        let _jtab_no_bounds = mir_take_vec(take self.jtab_no_bounds)
        let _jt_info = mir_take_vec(take self.jt_info)
        let _jt_bbs = mir_take_vec(take self.jt_bbs)
        let _jt_keys = mir_take_vec(take self.jt_keys)
        let _jt_tgts = mir_take_vec(take self.jt_tgts)
        let _jt_seen = mir_take_vec(take self.jt_seen)
        let _bb_unroll_hdr = mir_take_vec(take self.bb_unroll_hdr)
        let _bb_unroll_body = mir_take_vec(take self.bb_unroll_body)
        let _unroll_iv_reg = mir_take_vec(take self.unroll_iv_reg)
        let _unroll_bound = mir_take_vec(take self.unroll_bound)
        let _unroll_xcc = mir_take_vec(take self.unroll_xcc)
        let _unroll_exit_bb = mir_take_vec(take self.unroll_exit_bb)
        let _unroll_latch_bb = mir_take_vec(take self.unroll_latch_bb)
    }
}

fn ensure_vec_len(mut v: Vec[i64], n: i64, fill: i64) {
    let cur = v.len()
    if cur < n {
        v.reserve(n - cur)
        var i = cur
        while i < n { v.push(fill); i += 1 }
    }
}

fn reset_vec_val(mut v: Vec[i64], n: i64, val: i64) {
    let cur = v.len()
    if cur < n { v.reserve(n - cur) }
    var i: i64 = 0
    let lim = if cur < n { cur } else { n }
    while i < lim { v[i] = val; i += 1 }
    while i < n { v.push(val); i += 1 }
}

// ===========================================================================
// 3. Bitset Helpers for Exact Backward Dataflow Liveness
// ===========================================================================

@inline
fn bs_set(mut bits: Vec[i64], row: i64, words: i64, lv: i64) {
    let wi = row * words + (lv >> 6)
    let mask = 1 << (lv & 63)
    bits[wi] = bits[wi] | mask
}

@inline
fn bs_get(bits: Vec[i64], row: i64, words: i64, lv: i64) -> bool {
    let wi = row * words + (lv >> 6)
    ((bits[wi] >> (lv & 63)) & 1) != 0
}

// Deterministic O(N log N) bottom-up merge sort (with insertion sort for small
// arrays and already-sorted O(N) early exit) using reusable scratch `sort_tmp`.
fn sort_intervals_res(mut res: RegAllocResult, is_xmm: bool) {
    let n = if is_xmm { res.xmm_order.len() } else { res.gpr_order.len() }
    if n <= 1 { return }

    // Fast path: check if already sorted (common since lvs are discovered in RPO order)
    var sorted = true
    var si: i64 = 1
    while si < n {
        let a = if is_xmm { res.xmm_order[si - 1] } else { res.gpr_order[si - 1] }
        let b = if is_xmm { res.xmm_order[si] } else { res.gpr_order[si] }
        let ok =
            res.iv_start[a] < res.iv_start[b] ||
            (res.iv_start[a] == res.iv_start[b] && res.iv_end[a] < res.iv_end[b]) ||
            (res.iv_start[a] == res.iv_start[b] && res.iv_end[a] == res.iv_end[b] && a <= b)
        if !ok { sorted = false; break }
        si += 1
    }
    if sorted { return }

    if n <= 24 {
        var i: i64 = 1
        while i < n {
            let key = if is_xmm { res.xmm_order[i] } else { res.gpr_order[i] }
            let ks = res.iv_start[key]
            let ke = res.iv_end[key]
            var j = i - 1
            while j >= 0 {
                let prev = if is_xmm { res.xmm_order[j] } else { res.gpr_order[j] }
                let ps = res.iv_start[prev]
                let pe = res.iv_end[prev]
                if ps > ks || (ps == ks && pe > ke) || (ps == ks && pe == ke && prev > key) {
                    if is_xmm { res.xmm_order[j + 1] = prev } else { res.gpr_order[j + 1] = prev }
                    j -= 1
                } else {
                    break
                }
            }
            if is_xmm { res.xmm_order[j + 1] = key } else { res.gpr_order[j + 1] = key }
            i += 1
        }
        return
    }

    ensure_vec_len(mut res.sort_tmp, n, 0)
    var width: i64 = 1
    while width < n {
        var left: i64 = 0
        while left < n {
            var mid = left + width
            if mid > n { mid = n }
            var right = left + width * 2
            if right > n { right = n }
            var i = left
            var j = mid
            var k = left
            while i < mid && j < right {
                let a = if is_xmm { res.xmm_order[i] } else { res.gpr_order[i] }
                let b = if is_xmm { res.xmm_order[j] } else { res.gpr_order[j] }
                let a_before_b =
                    res.iv_start[a] < res.iv_start[b] ||
                    (res.iv_start[a] == res.iv_start[b] && res.iv_end[a] < res.iv_end[b]) ||
                    (res.iv_start[a] == res.iv_start[b] && res.iv_end[a] == res.iv_end[b] && a <= b)
                if a_before_b {
                    res.sort_tmp[k] = a
                    i += 1
                } else {
                    res.sort_tmp[k] = b
                    j += 1
                }
                k += 1
            }
            while i < mid {
                res.sort_tmp[k] = if is_xmm { res.xmm_order[i] } else { res.gpr_order[i] }
                i += 1
                k += 1
            }
            while j < right {
                res.sort_tmp[k] = if is_xmm { res.xmm_order[j] } else { res.gpr_order[j] }
                j += 1
                k += 1
            }
            left += width * 2
        }
        var ci: i64 = 0
        while ci < n {
            if is_xmm { res.xmm_order[ci] = res.sort_tmp[ci] } else { res.gpr_order[ci] = res.sort_tmp[ci] }
            ci += 1
        }
        width = width * 2
    }
}

fn extend_iv(mut iv_start: Vec[i64], mut iv_end: Vec[i64], lv: i64, lo: i64, hi: i64) {
    if lo < iv_start[lv] { iv_start[lv] = lo }
    if hi > iv_end[lv] { iv_end[lv] = hi }
}

// Checks whether a sorted list of call/syscall positions contains any position `p`
// strictly crossed by interval `[st, en]` (`st <= p && en > p`).
fn interval_crosses_any(positions: Vec[i64], st: i64, en: i64) -> bool {
    let n = positions.len()
    if n == 0 || st > en { return false }
    // Binary search for first position >= st
    var lo: i64 = 0
    var hi: i64 = n
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1)
        if positions[mid] < st {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    if lo < n && positions[lo] < en {
        return true
    }
    false
}

fn ra_grow_lv(mut res: RegAllocResult, need: i64) {
    var cap = res.lv_cap
    if cap < 256 { cap = 256 }
    while cap < need { cap = cap * 2 }
    ensure_vec_len(mut res.lv_to_vreg, cap, 0)
    ensure_vec_len(mut res.lv_ty, cap, 0)
    ensure_vec_len(mut res.lv_is_flt, cap, 0)
    ensure_vec_len(mut res.lv_def_rpo, cap, -1)
    ensure_vec_len(mut res.lv_glv, cap, -1)
    ensure_vec_len(mut res.iv_start, cap, 1000000000)
    ensure_vec_len(mut res.iv_end, cap, -1)
    ensure_vec_len(mut res.iv_weight, cap, 1)
    ensure_vec_len(mut res.iv_hint, cap, -1)
    ensure_vec_len(mut res.iv_partner, cap, -1)
    ensure_vec_len(mut res.iv_cross_call, cap, 0)
    ensure_vec_len(mut res.iv_cross_sys, cap, 0)
    ensure_vec_len(mut res.iv_cross_div, cap, 0)
    res.lv_cap = cap
}

// Slow-path vreg interning (called only on first encounter of `v` in a function).
// Stores `lv + 1` in `vreg_to_lv` so fresh zeroed arrays need zero init loops,
// and writes directly into pre-sized flat `lv_*`/`iv_*` arrays (ZERO `Vec.push` calls!).
fn intern_lv_slow(mut res: RegAllocResult, m: MirMod, v: i64) -> i64 {
    let lv = res.n_lv
    res.n_lv = lv + 1
    if lv >= res.lv_cap { ra_grow_lv(mut res, lv + 256) }
    res.vreg_to_lv[v] = lv + 1
    res.vreg_uses[v] = 0
    res.lv_to_vreg[lv] = v
    let ty = m.vreg_ty[v]
    res.lv_ty[lv] = ty
    res.lv_is_flt[lv] = if x64_ty_is_xmm(ty) { 1 } else { 0 }
    res.lv_def_rpo[lv] = -1
    res.lv_glv[lv] = -1
    res.iv_start[lv] = 1000000000
    res.iv_end[lv] = -1
    res.iv_hint[lv] = -1
    res.iv_cross_call[lv] = 0
    res.iv_cross_sys[lv] = 0
    res.iv_cross_div[lv] = 0
    if !res.fast_o0 {
        res.iv_weight[lv] = 1
        res.iv_partner[lv] = -1
    }
    lv
}

@inline
fn mark_glv_res(mut res: RegAllocResult, lv: i64) -> i64 {
    let existing = res.lv_glv[lv]
    if existing >= 0 { return existing }
    let glv = res.glv_to_lv.len()
    res.lv_glv[lv] = glv
    res.glv_to_lv.push(lv)
    glv
}

fn x64_tailcall_spills_stack(m: MirMod, iid: i64) -> bool {
    let st = m.in_aux_start[iid]
    let ln = m.in_aux_len[iid]
    if ln <= 6 { return false }
    var ic: i64 = 0
    var fc: i64 = 0
    var spills = false
    var pair_spill = false
    var k: i64 = 0
    while k < ln {
        let av = m.aux_a[st + k]
        if av >= 0 && x64_ty_is_xmm(m.vreg_ty[av]) { fc += 1 }
        else if pair_spill {
            pair_spill = false
            spills = true
        } else if m.aux_b[st + k] != 0 && ic == 5 {
            pair_spill = true
            spills = true
        } else {
            ic += 1
        }
        k += 1
    }
    spills || ic > 6 || fc > 8
}

// Returns `true` if `reg` is permitted for GPR interval `lv`.
@inline
fn gpr_reg_allowed(reg: i64, must_callee: bool, allow_rbp: bool) -> bool {
    if reg < 0 || reg > 15 { return false }
    if reg == RSP || reg == SCRATCH_GPR { return false }
    if reg == RBP && !allow_rbp { return false }
    if must_callee { return x64_is_callee_saved_gpr(reg) }
    true
}

// Returns `true` if `reg` is permitted for XMM/YMM interval `lv`.
@inline
fn xmm_reg_allowed(reg: i64, must_spill: bool, xmm_limit: i64) -> bool {
    if must_spill { return false }
    reg >= 0 && reg < xmm_limit
}

// Spill priority score: higher means MORE costly to spill (keep in register).
// Combines loop-weighted use count with inverse length so tight hot intervals
// win registers over long cold intervals.
@inline
fn spill_score(weight: i64, st: i64, en: i64) -> i64 {
    var len = en - st
    if len < 1 { len = 1 }
    // Multiply weight by 256 before dividing by length so granularity is preserved
    (weight * 256) / len
}

// Runs Wimmer/Mössenböck linear scan for one register class (`is_flt_cls`: 0=GPR, 1=XMM/YMM)
// using reusable scratch vectors in `res`.
@hot
fn run_linear_scan_res(
    mut res: RegAllocResult,
    is_flt_cls: i64,
    reserve_r15: bool,
    allow_rbp: bool,
    avoid_xmm0: bool,
    xmm_limit: i64,
    n_lv: i64,
) {
    let n = if is_flt_cls != 0 { res.xmm_order.len() } else { res.gpr_order.len() }
    if n == 0 { return }
    let fast_o0 = res.fast_o0

    res.ls_active.clear()
    var r: i64 = 0
    while r < 16 {
        res.ls_reg_owner[r] = -1
        r += 1
    }
    if !fast_o0 { reset_vec_val(mut res.ls_pin_until, n_lv, -1) }
    // A permanent owner outside the active set blocks both hints and the
    // normal preference lists. It can never expire or be evicted for a spill.
    if reserve_r15 { res.ls_reg_owner[R15] = n }
    if is_flt_cls == 0 && !allow_rbp { res.ls_reg_owner[RBP] = n }
    let callee_lim = if allow_rbp { 6 } else { 5 }
    let pref_lim = if allow_rbp { 14 } else { 13 }

    var oi: i64 = 0
    while oi < n {
        let cur = if is_flt_cls != 0 { res.xmm_order[oi] } else { res.gpr_order[oi] }
        let cur_st = res.iv_start[cur]
        let cur_en = res.iv_end[cur]

        // 1. Expire active intervals that ended strictly before `cur_st`
        var ai: i64 = 0
        while ai < res.ls_active.len() {
            let act = res.ls_active[ai]
            if res.iv_end[act] < cur_st {
                let freed = res.lv_reg[act]
                if freed >= 0 && freed < 16 && res.ls_reg_owner[freed] == act {
                    res.ls_reg_owner[freed] = -1
                }
                let last = res.ls_active.len() - 1
                res.ls_active[ai] = res.ls_active[last]
                let _ = res.ls_active.pop()
            } else {
                ai += 1
            }
        }

        // 2. Check class-specific call/syscall constraints
        let must_callee_gpr = is_flt_cls == 0 && (res.iv_cross_call[cur] != 0 || res.iv_cross_sys[cur] != 0)
        let must_spill_xmm = is_flt_cls != 0 && res.iv_cross_call[cur] != 0

        if must_spill_xmm {
            res.lv_reg[cur] = -1
            oi += 1
            continue
        }

        // 2b. Zero-copy PHI back-edge coalescing
        if !fast_o0 {
            let rp = res.iv_reuse_phi[cur]
            if rp >= 0 {
                let rpreg = res.lv_reg[rp]
                if rpreg >= 0 && res.ls_reg_owner[rpreg] == rp {
                    let ok_rp = if is_flt_cls == 0 {
                        gpr_reg_allowed(rpreg, must_callee_gpr, allow_rbp)
                    } else {
                        xmm_reg_allowed(rpreg, false, xmm_limit)
                    }
                    if ok_rp {
                        res.lv_reg[cur] = rpreg
                        if cur_en > res.ls_pin_until[rp] {
                            res.ls_pin_until[rp] = cur_en
                        }
                        oi += 1
                        continue
                    }
                }
            }
        }

        // 3. Try preferred ABI / coalescing hint register first
        var chosen: i64 = -1
        var pref = res.iv_hint[cur]
        if pref < 0 && !fast_o0 {
            let partner = res.iv_partner[cur]
            if partner >= 0 && res.lv_reg[partner] >= 0 {
                pref = res.lv_reg[partner]
            }
        }
        if pref >= 0 {
            let ok = if is_flt_cls == 0 {
                gpr_reg_allowed(pref, must_callee_gpr, allow_rbp) &&
                !(res.iv_cross_div[cur] != 0 && (pref == RAX || pref == RDX))
            } else {
                xmm_reg_allowed(pref, false, xmm_limit) &&
                !(avoid_xmm0 && pref == XMM0 && res.iv_hint[cur] != XMM0)
            }
            if ok && res.ls_reg_owner[pref] < 0 {
                chosen = pref
            }
        }

        // 4. Otherwise pick the highest-priority free register in the allowed pool
        if chosen < 0 {
            if is_flt_cls == 0 {
                if must_callee_gpr {
                    var ci: i64 = 0
                    while ci < callee_lim {
                        let cand = x64_callee_saved_at(ci)
                        if res.ls_reg_owner[cand] < 0 {
                            chosen = cand
                            break
                        }
                        ci += 1
                    }
                } else {
                    if res.iv_cross_div[cur] != 0 {
                        var pi: i64 = 0
                        while pi < pref_lim {
                            let cand = gpr_pref_non_call(pi)
                            if cand != RAX && cand != RDX && res.ls_reg_owner[cand] < 0 {
                                chosen = cand
                                break
                            }
                            pi += 1
                        }
                    }
                    if chosen < 0 {
                        var pi: i64 = 0
                        while pi < pref_lim {
                            let cand = gpr_pref_non_call(pi)
                            if res.ls_reg_owner[cand] < 0 {
                                chosen = cand
                                break
                            }
                            pi += 1
                        }
                    }
                }
            } else {
                var xi: i64 = if avoid_xmm0 { 1 } else { 0 }
                while xi < xmm_limit {
                    if res.ls_reg_owner[xi] < 0 {
                        chosen = xi
                        break
                    }
                    xi += 1
                }
                if chosen < 0 && avoid_xmm0 && res.ls_reg_owner[0] < 0 {
                    chosen = 0
                }
            }
        }

        // 5. Assign if free register found
        if chosen >= 0 {
            res.lv_reg[cur] = chosen
            res.ls_reg_owner[chosen] = cur
            res.ls_active.push(cur)
            oi += 1
            continue
        }

        // 6. No free register -> evict lowest-spill-cost / furthest-end active interval
        var best_ai: i64 = -1
        if fast_o0 {
            var best_end: i64 = cur_en
            ai = 0
            while ai < res.ls_active.len() {
                let act = res.ls_active[ai]
                let act_reg = res.lv_reg[act]
                let in_pool = if is_flt_cls == 0 {
                    gpr_reg_allowed(act_reg, must_callee_gpr, allow_rbp)
                } else {
                    xmm_reg_allowed(act_reg, false, xmm_limit)
                }
                if in_pool {
                    let e = res.iv_end[act]
                    if e > best_end {
                        best_ai = ai
                        best_end = e
                    }
                }
                ai += 1
            }
        } else {
            let cur_score = spill_score(res.iv_weight[cur], cur_st, cur_en)
            var best_score: i64 = cur_score
            var best_end: i64 = cur_en

            ai = 0
            while ai < res.ls_active.len() {
                let act = res.ls_active[ai]
                let act_reg = res.lv_reg[act]
                let in_pool = res.ls_pin_until[act] < cur_st && (if is_flt_cls == 0 {
                    gpr_reg_allowed(act_reg, must_callee_gpr, allow_rbp)
                } else {
                    xmm_reg_allowed(act_reg, false, xmm_limit)
                })
                if in_pool {
                    let s = spill_score(res.iv_weight[act], res.iv_start[act], res.iv_end[act])
                    let e = res.iv_end[act]
                    if best_ai < 0 {
                        if s < cur_score || (s == cur_score && e > cur_en) {
                            best_ai = ai
                            best_score = s
                            best_end = e
                        }
                    } else {
                        if s < best_score || (s == best_score && e > best_end) {
                            best_ai = ai
                            best_score = s
                            best_end = e
                        }
                    }
                }
                ai += 1
            }
        }

        if best_ai >= 0 {
            let victim = res.ls_active[best_ai]
            let stolen = res.lv_reg[victim]
            res.lv_reg[victim] = -1
            res.lv_reg[cur] = stolen
            res.ls_reg_owner[stolen] = cur
            res.ls_active[best_ai] = cur
        } else {
            res.lv_reg[cur] = -1
        }

        oi += 1
    }
}

// ===========================================================================
// 4. Main Register Allocator Entrypoint (`x64_regalloc_fn`)
// ===========================================================================

fn x64_alloca_lookup_lv(res: RegAllocResult, v: i64, n_lv: i64, lv_alloca: Vec[i64]) -> i64 {
    if v < 0 || v >= res.vreg_to_lv.len() { return -1 }
    let lv = res.vreg_to_lv[v] - 1
    if lv < 0 || lv >= n_lv { return -1 }
    lv_alloca[lv]
}

// Sound 2D stack-slot coloring for strictly non-escaping `MOP_ALLOCA` instructions.
// Any alloca whose pointer (or derived pointer) is passed to a call/syscall, stored as a
// value into memory, returned, compared, or merged through a PHI is marked escaping and
// gets its own non-overlapping slot. Disjoint non-escaping allocas share frame space.
fn x64_color_allocas(m: MirMod, mut res: RegAllocResult, n_lv: i64, start_off: i64) -> i64 {
    let n_a = res.alloca_iids.len()
    var lv_alloca = Vec[i64].with_capacity(n_lv)
    var i: i64 = 0
    while i < n_lv { lv_alloca.push(-1); i += 1 }
    var a_esc = Vec[i64].zeroed(n_a)
    var a_lo = Vec[i64].with_capacity(n_a)
    var a_hi = Vec[i64].with_capacity(n_a)
    let inf_pos: i64 = 1 << 60
    i = 0
    while i < n_a {
        a_lo.push(inf_pos)
        a_hi.push(-1)
        let aiid = res.alloca_iids[i]
        let dst = m.in_dst[aiid]
        if m.in_sub[aiid] > 16 || dst < 0 || dst >= res.vreg_to_lv.len() {
            a_esc[i] = 1
        } else {
            let dlv = res.vreg_to_lv[dst] - 1
            if dlv < 0 || dlv >= n_lv { a_esc[i] = 1 }
            else { lv_alloca[dlv] = i }
        }
        i += 1
    }

    let n_rpo = res.cfg_n_rpo
    var r: i64 = 0
    while r < n_rpo {
        let bb = res.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            if m.in_dead[iid] == 0 {
                let op = m.in_op[iid]
                if op != MOP_ALLOCA {
                    let mask: i64 = res.op_mask_tbl[op]
                    let p = res.inst_pos[iid]
                    let aa = if (mask & 1) != 0 { x64_alloca_lookup_lv(res, m.in_a[iid], n_lv, lv_alloca) } else { -1 }
                    let ab = if (mask & 2) != 0 { x64_alloca_lookup_lv(res, m.in_b[iid], n_lv, lv_alloca) } else { -1 }
                    let ac = if (mask & 4) != 0 { x64_alloca_lookup_lv(res, m.in_c[iid], n_lv, lv_alloca) } else { -1 }
                    let dst = m.in_dst[iid]
                    let dlv = if dst >= 0 && dst < res.vreg_to_lv.len() { res.vreg_to_lv[dst] - 1 } else { -1 }
                    if op == MOP_COPY {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                            if dlv >= 0 && dlv < n_lv { lv_alloca[dlv] = aa }
                            else { a_esc[aa] = 1 }
                        }
                    } else if op == MOP_LEA {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                            if dlv >= 0 && dlv < n_lv { lv_alloca[dlv] = aa }
                            else { a_esc[aa] = 1 }
                        }
                        if ab >= 0 { a_esc[ab] = 1 }
                    } else if op == MOP_ADD || op == MOP_SUB {
                        if aa >= 0 && ab >= 0 {
                            a_esc[aa] = 1; a_esc[ab] = 1
                        } else if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                            if dlv >= 0 && dlv < n_lv { lv_alloca[dlv] = aa }
                            else { a_esc[aa] = 1 }
                        } else if op == MOP_ADD && ab >= 0 {
                            if p < a_lo[ab] { a_lo[ab] = p }
                            if p > a_hi[ab] { a_hi[ab] = p }
                            if dlv >= 0 && dlv < n_lv { lv_alloca[dlv] = ab }
                            else { a_esc[ab] = 1 }
                        } else if ab >= 0 {
                            a_esc[ab] = 1
                        }
                    } else if op == MOP_LOAD || op == MOP_VLOAD || op == MOP_PREFETCH {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                        }
                    } else if op == MOP_LOAD_IDX {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                        }
                        if ab >= 0 { a_esc[ab] = 1 }
                    } else if op == MOP_STORE || op == MOP_VSTORE {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                        }
                        if ab >= 0 { a_esc[ab] = 1 }
                    } else if op == MOP_STORE_IDX {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                        }
                        if ab >= 0 { a_esc[ab] = 1 }
                        if ac >= 0 { a_esc[ac] = 1 }
                    } else if op == MOP_MEMCPY || op == MOP_MEMMOVE {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                        }
                        if ab >= 0 {
                            if p < a_lo[ab] { a_lo[ab] = p }
                            if p > a_hi[ab] { a_hi[ab] = p }
                        }
                        if ac >= 0 { a_esc[ac] = 1 }
                    } else if op == MOP_MEMSET {
                        if aa >= 0 {
                            if p < a_lo[aa] { a_lo[aa] = p }
                            if p > a_hi[aa] { a_hi[aa] = p }
                        }
                        if ab >= 0 { a_esc[ab] = 1 }
                        if ac >= 0 { a_esc[ac] = 1 }
                    } else {
                        if aa >= 0 { a_esc[aa] = 1 }
                        if ab >= 0 { a_esc[ab] = 1 }
                        if ac >= 0 { a_esc[ac] = 1 }
                        if (mask & 8) != 0 {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var k: i64 = 0
                            while k < ln {
                                let v = if op == MOP_PHI { m.aux_b[st + k] } else { m.aux_a[st + k] }
                                let ax = x64_alloca_lookup_lv(res, v, n_lv, lv_alloca)
                                if ax >= 0 { a_esc[ax] = 1 }
                                k += 1
                            }
                        }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    // Backedge closure: catch loop-header PHIs taking late-derived pointers and extend
    // any non-escaping alloca live inside a loop to cover the entire loop RPO span.
    if res.cfg_has_back_edge {
        var l_lo = Vec[i64].with_capacity(8)
        var l_hi = Vec[i64].with_capacity(8)
        r = 0
        while r < n_rpo {
            if res.cfg_is_loop_hdr[r] != 0 {
                var piid = m.bb_first[res.rpo[r]]
                while piid >= 0 && m.in_op[piid] == MOP_PHI {
                    if m.in_dead[piid] == 0 {
                        let st = m.in_aux_start[piid]
                        let ln = m.in_aux_len[piid]
                        var k: i64 = 0
                        while k < ln {
                            let ax = x64_alloca_lookup_lv(res, m.aux_b[st + k], n_lv, lv_alloca)
                            if ax >= 0 { a_esc[ax] = 1 }
                            k += 1
                        }
                    }
                    piid = m.in_next[piid]
                }
            }
            let ss = res.cfg_succ_start[r]
            let sl = res.cfg_succ_len[r]
            var sk: i64 = 0
            while sk < sl {
                let sr = res.cfg_succs[ss + sk]
                if sr <= r {
                    l_lo.push(res.bb_start[sr])
                    l_hi.push(res.bb_end[r])
                }
                sk += 1
            }
            r += 1
        }
        let n_be = l_lo.len()
        if n_be > 0 {
            var changed = true
            while changed {
                changed = false
                i = 0
                while i < n_a {
                    if a_esc[i] == 0 && a_hi[i] >= a_lo[i] {
                        var bi: i64 = 0
                        while bi < n_be {
                            if a_lo[i] <= l_hi[bi] && a_hi[i] >= l_lo[bi] {
                                if l_lo[bi] < a_lo[i] { a_lo[i] = l_lo[bi]; changed = true }
                                if l_hi[bi] > a_hi[i] { a_hi[i] = l_hi[bi]; changed = true }
                            }
                            bi += 1
                        }
                    }
                    i += 1
                }
            }
        }
    }

    // 1. Place escaping or over-aligned allocas sequentially (never overlapped).
    var cur_off = start_off
    var ne_idx = Vec[i64].with_capacity(n_a)
    i = 0
    while i < n_a {
        if a_esc[i] != 0 {
            let aiid = res.alloca_iids[i]
            var sz = m.in_imm[aiid]
            if sz <= 0 { sz = 8 }
            var al = m.in_sub[aiid]
            if al < 8 { al = 8 }
            let base_align = if al > 16 { 16 } else { al }
            cur_off = align_up(cur_off + sz, base_align)
            res.alloca_off[aiid] = -cur_off
            if al > 16 { cur_off += al - 16 }
        } else {
            ne_idx.push(i)
        }
        i += 1
    }

    let n_ne = ne_idx.len()
    if n_ne == 0 { return cur_off }

    // 2. Pack non-escaping allocas via greedy 2D first-fit (size descending).
    var ii: i64 = 1
    while ii < n_ne {
        let key = ne_idx[ii]
        var ksz = m.in_imm[res.alloca_iids[key]]
        if ksz <= 0 { ksz = 8 }
        var jj = ii - 1
        while jj >= 0 {
            let prev = ne_idx[jj]
            var psz = m.in_imm[res.alloca_iids[prev]]
            if psz <= 0 { psz = 8 }
            if psz < ksz {
                ne_idx[jj + 1] = prev
                jj -= 1
            } else {
                break
            }
        }
        ne_idx[jj + 1] = key
        ii += 1
    }

    let pool_base = align_up(cur_off, 16)
    var pool_max: i64 = 0
    var p_off = Vec[i64].with_capacity(n_ne)
    var p_end = Vec[i64].with_capacity(n_ne)
    var p_lo = Vec[i64].with_capacity(n_ne)
    var p_hi = Vec[i64].with_capacity(n_ne)

    ii = 0
    while ii < n_ne {
        let idx = ne_idx[ii]
        let aiid = res.alloca_iids[idx]
        var sz = m.in_imm[aiid]
        if sz <= 0 { sz = 8 }
        var al = m.in_sub[aiid]
        if al < 8 { al = 8 }
        let base_align = if al > 16 { 16 } else { al }
        let alloc_sz = align_up(sz, base_align)
        var lo = a_lo[idx]
        var hi = a_hi[idx]
        if hi < lo {
            lo = res.inst_pos[aiid]
            hi = lo
        }

        var cand: i64 = 0
        var placed = false
        while !placed {
            placed = true
            var pi: i64 = 0
            while pi < p_off.len() {
                if p_lo[pi] <= hi && lo <= p_hi[pi] &&
                   cand < p_end[pi] && p_off[pi] < cand + alloc_sz
                {
                    cand = align_up(p_end[pi], base_align)
                    placed = false
                    break
                }
                pi += 1
            }
        }
        p_off.push(cand)
        p_end.push(cand + alloc_sz)
        p_lo.push(lo)
        p_hi.push(hi)
        res.alloca_off[aiid] = -(pool_base + cand + alloc_sz)
        if cand + alloc_sz > pool_max { pool_max = cand + alloc_sz }
        ii += 1
    }
    pool_base + pool_max
}

fn x64_assign_spill_slot(
    mut res: RegAllocResult,
    lv: i64,
    vreg: i64,
    mut slot_off: Vec[i64],
    mut slot_end: Vec[i64],
    mut slot_sz: Vec[i64],
    cur_off: i64,
) -> i64 {
    let ssz = x64_ty_spill_size(res.lv_ty[lv])
    let st = res.iv_start[lv]
    let en = res.iv_end[lv]
    var si: i64 = 0
    while si < slot_off.len() {
        if slot_sz[si] == ssz && slot_end[si] < st {
            slot_end[si] = en
            res.vreg_loc[vreg] = -si - 1
            res.vreg_spill_off[vreg] = slot_off[si]
            return cur_off
        }
        si += 1
    }
    let next_off = align_up(cur_off + ssz, ssz)
    let off = -next_off
    let idx = slot_off.len()
    slot_off.push(off)
    slot_end.push(en)
    slot_sz.push(ssz)
    res.vreg_loc[vreg] = -idx - 1
    res.vreg_spill_off[vreg] = off
    next_off
}

/// Runs exact SSA liveness analysis, Wimmer/Mössenböck linear-scan register
/// allocation, and 16-byte-aligned stack frame layout for function `fid` of `m`.
pub fn x64_regalloc_fn(m: MirMod, fid: i64) -> RegAllocResult {
    var res = x64_regalloc_new(m)
    x64_regalloc_fn_into(m, fid, false, mut res)
    x64_regalloc_finish_fn(mut res)
    res
}

/// Allocate a lazy zero-initialized allocator table for module codegen workers.
/// Zero loops over `total_vregs`/`total_bbs`: OS demand-paging faults only pages
/// actually touched by this worker's shard of functions!
pub fn x64_regalloc_new_worker(m: MirMod) -> RegAllocResult {
    x64_regalloc_new_sized(m.vreg_ty.len(), m.in_op.len(), m.bb_first.len())
}

pub fn x64_regalloc_new_sized(total_vregs: i64, total_insts: i64, total_bbs: i64) -> RegAllocResult {
    var res = RegAllocResult {
        fid: -1,
        vreg_loc: Vec[i64].zeroed(total_vregs),
        vreg_spill_off: Vec[i64].zeroed(total_vregs),
        alloca_off: Vec[i64].zeroed(total_insts),
        used_callee_mask: 0,
        frame_size: 0,
        omit_fp: true,
        push_pop_frame: false,
        is_float_reg: Vec[i64].new(),
        uses_ymm: false,
        has_calls: false,
        fast_o0: false,
        prof_en: false,
        prof_cfg_ns: 0,
        prof_p1_ns: 0,
        prof_p23_ns: 0,
        prof_p4_ns: 0,
        prof_p5_ns: 0,
        prof_p67_ns: 0,
        scratch_off: 0,
        num_spills: 0,
        live_out_words: 0,
        rpo: Vec[i64].with_capacity(64),
        vreg_to_lv: Vec[i64].zeroed(total_vregs),
        inst_pos: Vec[i64].zeroed(total_insts),
        div_save_mask: Vec[i64].zeroed(total_insts),
        vreg_remat_kind: Vec[i64].zeroed(total_vregs),
        vreg_remat_val: Vec[i64].zeroed(total_vregs),
        bb_rpo: Vec[i64].zeroed(total_bbs),
        vreg_uses: Vec[i64].zeroed(total_vregs),
        op_mask_tbl: Bytes.zeroed(256),
        inst_flags: Bytes.zeroed(total_insts),
        use_rec_r: Vec[i64].with_capacity(256),
        use_rec_glv: Vec[i64].with_capacity(256),
        phi_rec_r: Vec[i64].with_capacity(64),
        phi_rec_glv: Vec[i64].with_capacity(64),
        cfg_n_rpo: 0,
        cfg_has_back_edge: false,
        cfg_pred_start: Vec[i64].with_capacity(64),
        cfg_pred_len: Vec[i64].with_capacity(64),
        cfg_preds: Vec[i64].with_capacity(128),
        cfg_succ_start: Vec[i64].with_capacity(64),
        cfg_succ_len: Vec[i64].with_capacity(64),
        cfg_succs: Vec[i64].with_capacity(128),
        cfg_is_loop_hdr: Vec[i64].with_capacity(64),
        cfg_loop_depth: Vec[i64].with_capacity(64),
        cfg_cond_depth: Vec[i64].with_capacity(64),
        cfg_dfs_bb: Vec[i64].with_capacity(64),
        cfg_dfs_si: Vec[i64].with_capacity(64),
        cfg_post: Vec[i64].with_capacity(64),
        cfg_pred_cur: Vec[i64].with_capacity(64),
        cfg_idom: Vec[i64].with_capacity(64),
        cfg_dom_cnt: Vec[i64].with_capacity(64),
        cfg_dom_start: Vec[i64].with_capacity(64),
        cfg_dom_cur: Vec[i64].with_capacity(64),
        cfg_dom_ch: Vec[i64].with_capacity(64),
        cfg_dom_pre: Vec[i64].with_capacity(64),
        cfg_dom_end: Vec[i64].with_capacity(64),
        cfg_dom_path: Vec[i64].with_capacity(64),
        cfg_loop_stamp: Vec[i64].with_capacity(64),
        cfg_loop_work: Vec[i64].with_capacity(64),
        n_lv: 0,
        lv_cap: 256,
        lv_to_vreg: Vec[i64].zeroed(256),
        lv_is_flt: Vec[i64].zeroed(256),
        lv_ty: Vec[i64].zeroed(256),
        lv_def_rpo: Vec[i64].zeroed(256),
        lv_glv: Vec[i64].zeroed(256),
        glv_to_lv: Vec[i64].with_capacity(64),
        bb_start: Vec[i64].with_capacity(64),
        bb_end: Vec[i64].with_capacity(64),
        alloca_iids: Vec[i64].with_capacity(16),
        rpo_has_call: Vec[i64].with_capacity(64),
        rpo_has_sys: Vec[i64].with_capacity(64),
        rpo_has_div: Vec[i64].with_capacity(64),
        div_iids: Vec[i64].with_capacity(16),
        use_set: Vec[i64].with_capacity(256),
        def_set: Vec[i64].with_capacity(256),
        phi_use_out: Vec[i64].with_capacity(256),
        live_in: Vec[i64].with_capacity(256),
        live_out: Vec[i64].with_capacity(256),
        iv_start: Vec[i64].zeroed(256),
        iv_end: Vec[i64].zeroed(256),
        iv_weight: Vec[i64].zeroed(256),
        iv_hint: Vec[i64].zeroed(256),
        iv_partner: Vec[i64].zeroed(256),
        iv_cross_call: Vec[i64].zeroed(256),
        iv_cross_sys: Vec[i64].zeroed(256),
        iv_cross_div: Vec[i64].zeroed(256),
        iv_reuse_phi: Vec[i64].with_capacity(128),
        cur_live: Vec[i64].with_capacity(32),
        blk_iids: Vec[i64].with_capacity(64),
        blk_calls: Vec[i64].with_capacity(16),
        blk_syss: Vec[i64].with_capacity(8),
        blk_divs: Vec[i64].with_capacity(8),
        blk_local_lvs: Vec[i64].with_capacity(64),
        gpr_order: Vec[i64].with_capacity(128),
        xmm_order: Vec[i64].with_capacity(64),
        lv_reg: Vec[i64].with_capacity(128),
        sort_tmp: Vec[i64].with_capacity(128),
        ls_active: Vec[i64].with_capacity(16),
        ls_reg_owner: Vec[i64].zeroed(16),
        ls_pin_until: Vec[i64].with_capacity(128),
        pc: pc_new(),
        stk_vregs: Vec[i64].with_capacity(8),
        stk_offs: Vec[i64].with_capacity(8),
        bb_lbls: Vec[i64].with_capacity(64),
        bb_has_call: Vec[i64].with_capacity(64),
        is_cold: Vec[i64].with_capacity(64),
        align_body: Vec[i64].with_capacity(64),
        emit_order: Vec[i64].with_capacity(64),
        bb_skipped: Vec[i64].with_capacity(64),
        bb_jtab_idx: Vec[i64].with_capacity(64),
        tramp_lbl: Vec[i64].with_capacity(16),
        tramp_pred: Vec[i64].with_capacity(16),
        tramp_succ: Vec[i64].with_capacity(16),
        jtab_lbl: Vec[i64].with_capacity(4),
        jtab_start: Vec[i64].with_capacity(4),
        jtab_len: Vec[i64].with_capacity(4),
        jtab_slots: Vec[i64].with_capacity(64),
        jtab_vreg: Vec[i64].with_capacity(4),
        jtab_min: Vec[i64].with_capacity(4),
        jtab_span: Vec[i64].with_capacity(4),
        jtab_def_lbl: Vec[i64].with_capacity(4),
        jtab_idx_reg: Vec[i64].with_capacity(4),
        jtab_no_bounds: Vec[i64].with_capacity(4),
        jtab_hoist_reg: -1,
        jtab_hoist_idx: -1,
        jtab_hoist_off: 0,
        jt_info: Vec[i64].zeroed(4),
        jt_bbs: Vec[i64].with_capacity(32),
        jt_keys: Vec[i64].with_capacity(32),
        jt_tgts: Vec[i64].with_capacity(32),
        jt_seen: Vec[i64].with_capacity(64),
        bb_unroll_hdr: Vec[i64].with_capacity(64),
        bb_unroll_body: Vec[i64].with_capacity(64),
        unroll_iv_reg: Vec[i64].with_capacity(64),
        unroll_bound: Vec[i64].with_capacity(64),
        unroll_xcc: Vec[i64].with_capacity(64),
        unroll_exit_bb: Vec[i64].with_capacity(64),
        unroll_latch_bb: Vec[i64].with_capacity(64),
        sw_skip_entry_to: -1,
        sw_acc_vreg: -1,
        sw_other_bb: -1,
        sw_hdr_bb: -1,
        sw_ret_imm: 0,
        epilogue_lbl: -1,
        epilogue_fall_bb: -1,
    }
    var oi: i64 = 0
    while oi < 256 {
        res.op_mask_tbl[oi] = mir_op_vreg_mask(oi)
        oi += 1
    }
    res
}

/// Allocate a single register assignment table for a whole, immutable module.
pub fn x64_regalloc_new(m: MirMod) -> RegAllocResult {
    var res = x64_regalloc_new_worker(m)
    let total_vregs = m.vreg_ty.len()
    res.is_float_reg.reserve(total_vregs)
    var vi: i64 = 0
    while vi < total_vregs {
        res.vreg_loc[vi] = -1
        res.is_float_reg.push(if x64_ty_is_xmm(m.vreg_ty[vi]) { 1 } else { 0 })
        vi += 1
    }
    res
}

fn ra_chk_intersect(idom: Vec[i64], b1_0: i64, b2_0: i64) -> i64 {
    var f1 = b1_0
    var f2 = b2_0
    while f1 != f2 {
        while f1 > f2 { f1 = idom[f1] }
        while f2 > f1 { f2 = idom[f2] }
    }
    f1
}

fn ra_dom(res: RegAllocResult, a_rpo: i64, b_rpo: i64) -> bool {
    let pos = res.cfg_dom_pre[b_rpo]
    res.cfg_dom_pre[a_rpo] <= pos && pos < res.cfg_dom_end[a_rpo]
}

// Zero-allocation reusable CFG builder matching `mir_analyze_cfg(m, fid, CFG_LOOPS)`
// bit-for-bit, with inline terminator decoding and fast paths for 1-block & DAG fns.
fn x64_build_cfg_into(m: MirMod, fid: i64, mut res: RegAllocResult) {
    res.rpo.clear()
    res.cfg_n_rpo = 0
    res.cfg_has_back_edge = false
    if fid < 0 || fid >= m.fn_entry_bb.len() { return }
    let entry = m.fn_entry_bb[fid]
    let total_bbs = m.bb_first.len()
    if entry < 0 || entry >= total_bbs || m.bb_dead[entry] != 0 { return }

    // Fast path: straight-line single basic block with zero successors.
    let e_term = m.bb_last[entry]
    let e_op = if e_term >= 0 && m.in_dead[e_term] == 0 { m.in_op[e_term] } else { MOP_NOP }
    if e_op != MOP_JMP && e_op != MOP_BR && e_op != MOP_BR_ICMP {
        res.rpo.push(entry)
        res.bb_rpo[entry] = 1
        res.cfg_n_rpo = 1
        ensure_vec_len(mut res.cfg_pred_start, 1, 0)
        ensure_vec_len(mut res.cfg_pred_len, 1, 0)
        ensure_vec_len(mut res.cfg_succ_start, 1, 0)
        ensure_vec_len(mut res.cfg_succ_len, 1, 0)
        ensure_vec_len(mut res.cfg_is_loop_hdr, 1, 0)
        ensure_vec_len(mut res.cfg_loop_depth, 1, 0)
        res.cfg_pred_start[0] = 0
        res.cfg_pred_len[0] = 0
        res.cfg_succ_start[0] = 0
        res.cfg_succ_len[0] = 0
        res.cfg_is_loop_hdr[0] = 0
        res.cfg_loop_depth[0] = 0
        res.cfg_preds.clear()
        res.cfg_succs.clear()
        return
    }

    // 1. Iterative DFS postorder using `res.bb_rpo` as visited marker (0 unvisited, -1 visited).
    res.cfg_dfs_bb.clear()
    res.cfg_dfs_si.clear()
    res.cfg_post.clear()
    res.bb_rpo[entry] = -1
    res.cfg_dfs_bb.push(entry)
    res.cfg_dfs_si.push(0)
    while res.cfg_dfs_bb.len() > 0 {
        let top = res.cfg_dfs_bb.len() - 1
        let b = res.cfg_dfs_bb[top]
        let si = res.cfg_dfs_si[top]
        let term = m.bb_last[b]
        var scnt: i64 = 0
        var s0: i64 = -1
        var s1: i64 = -1
        var cold_true = false
        if term >= 0 && m.in_dead[term] == 0 {
            let op = m.in_op[term]
            if op == MOP_JMP {
                scnt = 1
                s0 = m.in_imm[term]
            } else if op == MOP_BR {
                s0 = m.in_b[term]
                let fb = m.in_c[term]
                if fb != s0 {
                    scnt = 2
                    s1 = fb
                    cold_true = m.in_sub[term] == MH_UNLIKELY
                } else {
                    scnt = 1
                }
            } else if op == MOP_BR_ICMP {
                let imm = m.in_imm[term]
                s0 = mir_unpack_true_bb(imm)
                let fb = mir_unpack_false_bb(imm)
                if fb != s0 {
                    scnt = 2
                    s1 = fb
                    cold_true = m.in_c[term] == MH_UNLIKELY
                } else {
                    scnt = 1
                }
            }
        }
        if si < scnt {
            res.cfg_dfs_si[top] = si + 1
            let s = if scnt == 1 { s0 } else if (if cold_true { si } else { 1 - si }) == 0 { s0 } else { s1 }
            if s >= 0 && s < total_bbs && m.bb_dead[s] == 0 && m.bb_fn[s] == fid && res.bb_rpo[s] == 0 {
                res.bb_rpo[s] = -1
                res.cfg_dfs_bb.push(s)
                res.cfg_dfs_si.push(0)
            }
        } else {
            let _ = res.cfg_dfs_bb.pop()
            let _ = res.cfg_dfs_si.pop()
            res.cfg_post.push(b)
        }
    }

    let n = res.cfg_post.len()
    res.cfg_n_rpo = n
    var r: i64 = 0
    while r < n {
        let bb = res.cfg_post[n - 1 - r]
        res.rpo.push(bb)
        res.bb_rpo[bb] = r + 1
        r += 1
    }

    // 2. Build CSR succs & preds, detecting whether any RPO back-edge exists.
    ensure_vec_len(mut res.cfg_pred_start, n, 0)
    reset_vec_val(mut res.cfg_pred_len, n, 0)
    ensure_vec_len(mut res.cfg_succ_start, n, 0)
    ensure_vec_len(mut res.cfg_succ_len, n, 0)
    reset_vec_val(mut res.cfg_is_loop_hdr, n, 0)
    reset_vec_val(mut res.cfg_loop_depth, n, 0)
    res.cfg_succs.clear()

    var has_back = false
    r = 0
    while r < n {
        let bb = res.rpo[r]
        let ss = res.cfg_succs.len()
        res.cfg_succ_start[r] = ss
        let term = m.bb_last[bb]
        if term >= 0 && m.in_dead[term] == 0 {
            let op = m.in_op[term]
            if op == MOP_JMP {
                let s0 = m.in_imm[term]
                if s0 >= 0 && s0 < total_bbs {
                    let sr = res.bb_rpo[s0] - 1
                    if sr >= 0 {
                        res.cfg_succs.push(sr)
                        res.cfg_pred_len[sr] = res.cfg_pred_len[sr] + 1
                        if sr <= r { has_back = true }
                    }
                }
            } else if op == MOP_BR || op == MOP_BR_ICMP {
                let s0 = if op == MOP_BR { m.in_b[term] } else { mir_unpack_true_bb(m.in_imm[term]) }
                let s1 = if op == MOP_BR { m.in_c[term] } else { mir_unpack_false_bb(m.in_imm[term]) }
                if s0 >= 0 && s0 < total_bbs {
                    let sr = res.bb_rpo[s0] - 1
                    if sr >= 0 {
                        res.cfg_succs.push(sr)
                        res.cfg_pred_len[sr] = res.cfg_pred_len[sr] + 1
                        if sr <= r { has_back = true }
                    }
                }
                if s1 != s0 && s1 >= 0 && s1 < total_bbs {
                    let sr = res.bb_rpo[s1] - 1
                    if sr >= 0 {
                        res.cfg_succs.push(sr)
                        res.cfg_pred_len[sr] = res.cfg_pred_len[sr] + 1
                        if sr <= r { has_back = true }
                    }
                }
            }
        }
        res.cfg_succ_len[r] = res.cfg_succs.len() - ss
        r += 1
    }
    res.cfg_has_back_edge = has_back

    var total_edges: i64 = 0
    r = 0
    while r < n {
        res.cfg_pred_start[r] = total_edges
        total_edges += res.cfg_pred_len[r]
        r += 1
    }
    reset_vec_val(mut res.cfg_pred_cur, n, 0)
    ensure_vec_len(mut res.cfg_preds, total_edges, 0)
    r = 0
    while r < n {
        let ss = res.cfg_succ_start[r]
        let sl = res.cfg_succ_len[r]
        var k: i64 = 0
        while k < sl {
            let sr = res.cfg_succs[ss + k]
            let pos = res.cfg_pred_start[sr] + res.cfg_pred_cur[sr]
            res.cfg_preds[pos] = r
            res.cfg_pred_cur[sr] = res.cfg_pred_cur[sr] + 1
            k += 1
        }
        r += 1
    }

    // Acyclic (DAG) functions and -O0 fast dev codegen have zero loop analysis!
    if !has_back || res.fast_o0 { return }

    // Reuse precomputed loop depths from `mir_opt` Stage 6 whenever populated (eliminates
    // redundant Cooper-Harvey-Kennedy dominator tree + natural loop DFS in codegen!).
    var any_pre_depth = false
    r = 0
    while r < n {
        let d = m.bb_loop_depth[res.rpo[r]]
        if d > 0 {
            res.cfg_loop_depth[r] = d
            any_pre_depth = true
        }
        r += 1
    }
    if any_pre_depth {
        r = 0
        while r < n {
            let ss = res.cfg_succ_start[r]
            let sl = res.cfg_succ_len[r]
            var k: i64 = 0
            while k < sl {
                let h = res.cfg_succs[ss + k]
                if h <= r && res.cfg_loop_depth[h] > 0 {
                    res.cfg_is_loop_hdr[h] = 1
                }
                k += 1
            }
            r += 1
        }
        return
    }

    // 3. Cooper-Harvey-Kennedy iterative dominator tree (fallback for unoptimized raw MIR)
    reset_vec_val(mut res.cfg_idom, n, -1)
    res.cfg_idom[0] = 0
    var changed = true
    while changed {
        changed = false
        r = 1
        while r < n {
            let ps = res.cfg_pred_start[r]
            let pl = res.cfg_pred_len[r]
            var new_idom: i64 = -1
            var k: i64 = 0
            while k < pl {
                let p = res.cfg_preds[ps + k]
                if res.cfg_idom[p] >= 0 {
                    if new_idom < 0 { new_idom = p }
                    else { new_idom = ra_chk_intersect(res.cfg_idom, p, new_idom) }
                }
                k += 1
            }
            if new_idom >= 0 && res.cfg_idom[r] != new_idom {
                res.cfg_idom[r] = new_idom
                changed = true
            }
            r += 1
        }
    }

    // 4. Dominator tree preorder interval [dom_pre, dom_end)
    reset_vec_val(mut res.cfg_dom_cnt, n, 0)
    r = 1
    while r < n {
        let d = res.cfg_idom[r]
        if d >= 0 { res.cfg_dom_cnt[d] = res.cfg_dom_cnt[d] + 1 }
        r += 1
    }
    ensure_vec_len(mut res.cfg_dom_start, n, 0)
    var total_dom_ch: i64 = 0
    r = 0
    while r < n {
        res.cfg_dom_start[r] = total_dom_ch
        total_dom_ch += res.cfg_dom_cnt[r]
        r += 1
    }
    reset_vec_val(mut res.cfg_dom_cur, n, 0)
    ensure_vec_len(mut res.cfg_dom_ch, total_dom_ch, 0)
    r = 1
    while r < n {
        let d = res.cfg_idom[r]
        if d >= 0 {
            let pos = res.cfg_dom_start[d] + res.cfg_dom_cur[d]
            res.cfg_dom_ch[pos] = r
            res.cfg_dom_cur[d] = res.cfg_dom_cur[d] + 1
        }
        r += 1
    }
    reset_vec_val(mut res.cfg_dom_pre, n, 0)
    reset_vec_val(mut res.cfg_dom_end, n, 0)
    res.cfg_dom_path.clear()
    res.cfg_dom_path.push(0)
    var order: i64 = 1
    while res.cfg_dom_path.len() > 0 {
        let node = res.cfg_dom_path[res.cfg_dom_path.len() - 1]
        if res.cfg_dom_cur[node] == 0 {
            res.cfg_dom_end[node] = order
            let _ = res.cfg_dom_path.pop()
        } else {
            res.cfg_dom_cur[node] = res.cfg_dom_cur[node] - 1
            let child = res.cfg_dom_ch[res.cfg_dom_start[node] + res.cfg_dom_cur[node]]
            res.cfg_dom_pre[child] = order
            order += 1
            res.cfg_dom_path.push(child)
        }
    }

    // 5. Natural Loops & Nesting Depth
    r = 0
    while r < n {
        let ss = res.cfg_succ_start[r]
        let sl = res.cfg_succ_len[r]
        var k: i64 = 0
        while k < sl {
            let h = res.cfg_succs[ss + k]
            if h <= r && ra_dom(res, h, r) {
                res.cfg_is_loop_hdr[h] = 1
            }
            k += 1
        }
        r += 1
    }

    reset_vec_val(mut res.cfg_loop_stamp, n, 0)
    var stamp: i64 = 0
    var h: i64 = 0
    while h < n {
        if res.cfg_is_loop_hdr[h] != 0 {
            stamp += 1
            res.cfg_loop_work.clear()
            res.cfg_loop_stamp[h] = stamp
            res.cfg_loop_depth[h] = res.cfg_loop_depth[h] + 1
            let ps = res.cfg_pred_start[h]
            let pl = res.cfg_pred_len[h]
            var k: i64 = 0
            while k < pl {
                let u = res.cfg_preds[ps + k]
                if ra_dom(res, h, u) && res.cfg_loop_stamp[u] != stamp {
                    res.cfg_loop_stamp[u] = stamp
                    res.cfg_loop_work.push(u)
                }
                k += 1
            }
            while res.cfg_loop_work.len() > 0 {
                let cur = res.cfg_loop_work.pop()
                res.cfg_loop_depth[cur] = res.cfg_loop_depth[cur] + 1
                let cps = res.cfg_pred_start[cur]
                let cpl = res.cfg_pred_len[cur]
                var pk: i64 = 0
                while pk < cpl {
                    let p = res.cfg_preds[cps + pk]
                    if res.cfg_loop_stamp[p] != stamp {
                        res.cfg_loop_stamp[p] = stamp
                        res.cfg_loop_work.push(p)
                    }
                    pk += 1
                }
            }
        }
        h += 1
    }
}

/// Resets per-function `bb_rpo` entries after instruction selection finishes `fid`.
pub fn x64_regalloc_finish_fn(mut res: RegAllocResult) {
    var r: i64 = 0
    let n = res.cfg_n_rpo
    while r < n {
        res.bb_rpo[res.rpo[r]] = 0
        r += 1
    }
}

/// Fast zero-allocation CFG + register allocation entrypoint for module codegen.
/// Caller must call `x64_regalloc_finish_fn(mut res)` once done emitting `fid`.
pub fn x64_regalloc_fn_into(m: MirMod, fid: i64, darwin: bool, mut res: RegAllocResult) {
    if res.prof_en {
        let t0 = time.now_ns()
        x64_build_cfg_into(m, fid, mut res)
        res.prof_cfg_ns += time.now_ns() - t0
    } else {
        x64_build_cfg_into(m, fid, mut res)
    }
    x64_regalloc_core(m, fid, darwin, mut res)
}

/// The result's frame layout and RPO refer to the current function. Its
/// location/offset tables are populated only at IDs belonging to that function.
pub fn x64_regalloc_into(m: MirMod, cfg: MirCfg, mut res: RegAllocResult) {
    x64_regalloc_target_into(m, cfg, false, mut res)
}

pub fn x64_regalloc_target_into(m: MirMod, cfg: MirCfg, darwin: bool, mut res: RegAllocResult) {
    let n_rpo = cfg.n_rpo
    res.rpo.clear()
    res.cfg_n_rpo = n_rpo
    res.cfg_has_back_edge = false
    if n_rpo > 0 {
        ensure_vec_len(mut res.cfg_pred_start, n_rpo, 0)
        ensure_vec_len(mut res.cfg_pred_len, n_rpo, 0)
        ensure_vec_len(mut res.cfg_succ_start, n_rpo, 0)
        ensure_vec_len(mut res.cfg_succ_len, n_rpo, 0)
        ensure_vec_len(mut res.cfg_is_loop_hdr, n_rpo, 0)
        ensure_vec_len(mut res.cfg_loop_depth, n_rpo, 0)
        res.cfg_preds.clear()
        res.cfg_succs.clear()
        var r: i64 = 0
        while r < n_rpo {
            let bb = cfg.rpo[r]
            res.rpo.push(bb)
            res.bb_rpo[bb] = r + 1
            res.cfg_pred_start[r] = cfg.pred_start[r]
            res.cfg_pred_len[r] = cfg.pred_len[r]
            res.cfg_succ_start[r] = cfg.succ_start[r]
            res.cfg_succ_len[r] = cfg.succ_len[r]
            res.cfg_is_loop_hdr[r] = cfg.is_loop_hdr[r]
            res.cfg_loop_depth[r] = cfg.loop_depth[r]
            r += 1
        }
        var pi: i64 = 0
        while pi < cfg.preds.len() { res.cfg_preds.push(cfg.preds[pi]); pi += 1 }
        var si: i64 = 0
        while si < cfg.succs.len() { res.cfg_succs.push(cfg.succs[si]); si += 1 }
        r = 0
        while r < n_rpo {
            let ss = res.cfg_succ_start[r]
            let sl = res.cfg_succ_len[r]
            var k: i64 = 0
            while k < sl {
                if res.cfg_succs[ss + k] <= r { res.cfg_has_back_edge = true; break }
                k += 1
            }
            if res.cfg_has_back_edge { break }
            r += 1
        }
    }
    x64_regalloc_core(m, cfg.fid, darwin, mut res)
    x64_regalloc_finish_fn(mut res)
}

@inline
fn glv_bs_get(bits: Vec[i64], row: i64, words: i64, glv: i64) -> bool {
    if glv < 0 { return false }
    let wi = row * words + (glv >> 6)
    ((bits[wi] >> (glv & 63)) & 1) != 0
}

fn x64_regalloc_core(m: MirMod, fid: i64, darwin: bool, mut res: RegAllocResult) {
    res.fid = fid
    res.omit_fp = true
    res.push_pop_frame = false
    res.used_callee_mask = 0
    res.frame_size = 0
    res.scratch_off = 0
    res.num_spills = 0
    res.live_out_words = 0
    res.uses_ymm = false
    res.has_calls = false
    let n_rpo = res.cfg_n_rpo
    if n_rpo == 0 { return }
    let prof_en = res.prof_en
    let tp_p1 = if prof_en { time.now_ns() } else { 0 }
    let fast_o0 = res.fast_o0

    // 1. SINGLE-PASS instruction scan: intern vregs, count exact `vreg_uses`,
    //    classify cross-block (global) vregs, record sparse `use_set`/`phi_use_out`
    //    entries, build initial live intervals/weights/ABI/coalescing hints, and
    //    cache packed per-instruction flags (eliminates 2 full instruction passes!).
    res.n_lv = 0
    res.glv_to_lv.clear()
    res.use_rec_r.clear()
    res.use_rec_glv.clear()
    res.phi_rec_r.clear()
    res.phi_rec_glv.clear()

    ensure_vec_len(mut res.bb_start, n_rpo, 0)
    ensure_vec_len(mut res.bb_end, n_rpo, 0)
    res.alloca_iids.clear()
    reset_vec_val(mut res.rpo_has_call, n_rpo, 0)
    reset_vec_val(mut res.rpo_has_sys, n_rpo, 0)
    reset_vec_val(mut res.rpo_has_div, n_rpo, 0)
    res.div_iids.clear()

    let single_block = n_rpo == 1 && !res.cfg_has_back_edge
    let total_vregs = res.vreg_to_lv.len()

    var needs_frame_scratch = false
    var has_any_call = false
    var uses_frame_ptr = false
    var has_fma = false
    var has_stack_ymm_call = false
    var has_sha256 = false
    var needs_xmm2_scratch = false
    var uses_ymm = false
    var pos: i64 = 0

    // Intern declared parameter vregs first and attach System V ABI hints.
    let nparams = m.fn_nparams[fid]
    let pbase = m.fn_param_vregs_start[fid]
    var p_int_idx: i64 = 0
    var p_flt_idx: i64 = 0
    var pi: i64 = 0
    while pi < nparams {
        let pv = m.fn_param_vregs[pbase + pi]
        if pv >= 0 && pv < total_vregs {
            var plv = res.vreg_to_lv[pv] - 1
            if plv < 0 { plv = intern_lv_slow(mut res, m, pv) }
            res.lv_def_rpo[plv] = -2
            if !single_block { let _ = mark_glv_res(mut res, plv) }
            if 0 < res.iv_start[plv] { res.iv_start[plv] = 0 }
            if 1 > res.iv_end[plv] { res.iv_end[plv] = 1 }
            res.iv_weight[plv] = res.iv_weight[plv] + 2
            if res.lv_is_flt[plv] != 0 {
                if p_flt_idx < 8 { res.iv_hint[plv] = x64_sysv_flt_reg(p_flt_idx) }
                p_flt_idx += 1
            } else {
                if p_int_idx < 6 { res.iv_hint[plv] = x64_sysv_int_reg(p_int_idx) }
                p_int_idx += 1
            }
            if m.vreg_ty[pv] == MT_V256 { uses_ymm = true }
        } else {
            p_int_idx += 1
        }
        pi += 1
    }

    ensure_vec_len(mut res.cfg_cond_depth, n_rpo, 0)
    res.cfg_cond_depth[0] = 0
    if !single_block && !res.fast_o0 {
        var cr: i64 = 1
        while cr < n_rpo {
            let ps = res.cfg_pred_start[cr]
            let pl = res.cfg_pred_len[cr]
            var best_cd: i64 = 99
            var pk: i64 = 0
            while pk < pl {
                let p = res.cfg_preds[ps + pk]
                if p < cr {
                    var cd = res.cfg_cond_depth[p]
                    if res.cfg_succ_len[p] >= 2 {
                        let pss = res.cfg_succ_start[p]
                        let s0 = res.cfg_succs[pss]
                        let s1 = res.cfg_succs[pss + 1]
                        if res.cfg_loop_depth[s0] >= res.cfg_loop_depth[p] &&
                           res.cfg_loop_depth[s1] >= res.cfg_loop_depth[p]
                        {
                            cd += 1
                        }
                    }
                    if cd < best_cd { best_cd = cd }
                }
                pk += 1
            }
            if best_cd == 99 { best_cd = 0 }
            if best_cd > 4 { best_cd = 4 }
            res.cfg_cond_depth[cr] = best_cd
            cr += 1
        }
    }

    var r: i64 = 0
    while r < n_rpo {
        let bb = res.rpo[r]
        let bs = pos
        res.bb_start[r] = bs
        var lw = if res.fast_o0 { 1 } else { loop_spill_weight(res.cfg_loop_depth[r]) }
        let cd = if res.fast_o0 { 0 } else { res.cfg_cond_depth[r] }
        if cd > 0 && lw > 1 {
            lw = lw >> cd
            if lw < 1 { lw = 1 }
        }
        var saw_phi = false

        var iid = m.bb_first[bb]
        while iid >= 0 {
            let op = m.in_op[iid]
            let ty = m.in_ty[iid]
            let dst = m.in_dst[iid]

            if ty == MT_V256 { uses_ymm = true }

            if op == MOP_PHI {
                if !saw_phi {
                    saw_phi = true
                    pos += 2
                }
                res.inst_pos[iid] = bs
                res.inst_flags[iid] = 8
                var dlv: i64 = -1
                if dst >= 0 && dst < total_vregs {
                    dlv = res.vreg_to_lv[dst] - 1
                    if dlv < 0 { dlv = intern_lv_slow(mut res, m, dst) }
                    if bs < res.iv_start[dlv] { res.iv_start[dlv] = bs }
                    if bs + 1 > res.iv_end[dlv] { res.iv_end[dlv] = bs + 1 }
                    res.iv_weight[dlv] = res.iv_weight[dlv] + lw
                }
                let st = m.in_aux_start[iid]
                let ln = m.in_aux_len[iid]
                var k: i64 = 0
                while k < ln {
                    let pbb = m.aux_a[st + k]
                    let iv = m.aux_b[st + k]
                    if iv >= 0 && iv < total_vregs {
                        var ilv = res.vreg_to_lv[iv] - 1
                        if ilv < 0 { ilv = intern_lv_slow(mut res, m, iv) }
                        res.vreg_uses[iv] = res.vreg_uses[iv] + 1
                        if dlv >= 0 && ilv != dlv {
                            res.iv_weight[ilv] = res.iv_weight[ilv] + lw
                            if res.iv_partner[dlv] < 0 { res.iv_partner[dlv] = ilv }
                            if res.iv_partner[ilv] < 0 { res.iv_partner[ilv] = dlv }
                        }
                        if !single_block && pbb >= 0 {
                            let idi = m.vreg_def[iv]
                            if idi < 0 || m.in_op[idi] != MOP_CONST_I64 || m.in_dead[idi] != 0 {
                                let pr = res.bb_rpo[pbb] - 1
                                if pr >= 0 {
                                    let iglv = mark_glv_res(mut res, ilv)
                                    if !fast_o0 {
                                        res.phi_rec_r.push(pr)
                                        res.phi_rec_glv.push(iglv)
                                    }
                                }
                            }
                        }
                    }
                    k += 1
                }
                if dlv >= 0 && res.lv_def_rpo[dlv] == -1 {
                    res.lv_def_rpo[dlv] = r
                }
                if res.fast_o0 && !single_block && dlv >= 0 {
                    let _ = mark_glv_res(mut res, dlv)
                }
                iid = m.in_next[iid]
                continue
            }

            let p = pos
            res.inst_pos[iid] = p
            pos += 2

            if op == MOP_ARG {
                res.inst_flags[iid] = 0
                if dst >= 0 && dst < total_vregs {
                    var dlv = res.vreg_to_lv[dst] - 1
                    if dlv < 0 { dlv = intern_lv_slow(mut res, m, dst) }
                    if 0 < res.iv_start[dlv] { res.iv_start[dlv] = 0 }
                    if 1 > res.iv_end[dlv] { res.iv_end[dlv] = 1 }
                    res.lv_def_rpo[dlv] = r
                    if !single_block { let _ = mark_glv_res(mut res, dlv) }
                }
                iid = m.in_next[iid]
                continue
            }

            if op == MOP_ALLOCA {
                res.alloca_iids.push(iid)
            } else if op == MOP_FFMA {
                has_fma = true
            } else if op >= MOP_VSPLAT && op <= MOP_VSHL {
                if op == MOP_VFMA { has_fma = true }
                let sub = m.in_sub[iid]
                if sub == VSUB_U8X32 || sub == VSUB_I32X8 || sub == VSUB_I64X4 ||
                   sub == VSUB_F32X8 || sub == VSUB_F64X4
                {
                    uses_ymm = true
                }
                if op == MOP_VSHL || op == MOP_VSHR || op == MOP_VCMP || op == MOP_VBLEND ||
                   op == MOP_VMADDUBSW || op == MOP_VMADDWD || op == MOP_VPACK ||
                   (op == MOP_VMUL && (sub == VSUB_U8X16 || sub == VSUB_U8X32)) ||
                   ((op == MOP_VMIN || op == MOP_VMAX) && (sub == VSUB_I64X2 || sub == VSUB_I64X4))
                {
                    needs_xmm2_scratch = true
                }
                if (op == MOP_VEXTRACT && m.in_imm[iid] != 0) || op == MOP_VINSERT ||
                   (op == MOP_VREDUCE && m.in_imm[iid] != 0) || (op == MOP_VDIV && sub < VSUB_F32X4) ||
                   (op == MOP_VMUL && (sub == VSUB_I64X2 || sub == VSUB_I64X4))
                {
                    needs_frame_scratch = true
                }
            } else if op == MOP_SHA256RNDS2 {
                needs_xmm2_scratch = true
                has_sha256 = true
            }

            var flags: i64 = 0
            if op == MOP_SDIV || op == MOP_SREM || op == MOP_UDIV || op == MOP_UREM || op == MOP_MULHI_U {
                res.div_iids.push(iid)
                res.rpo_has_div[r] = 1
                flags = flags | 64
            }
            if op == MOP_CPUID && m.in_sub[iid] == 22 {
                uses_frame_ptr = true
            }
            if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_FIBER_SWAP ||
               (op == MOP_CPUID && m.in_sub[iid] >= 16 && m.in_sub[iid] < 22) ||
               ((op == MOP_TAILCALL || op == MOP_TAILCALL_IND) && x64_tailcall_spills_stack(m, iid))
            {
                res.rpo_has_call[r] = 1
                has_any_call = true
                flags = flags | 16
            } else if op == MOP_SYSCALL {
                res.rpo_has_sys[r] = 1
                flags = flags | 32
            }

            // Intern `dst` first to preserve exact `lv` numbering for deterministic tie-breaking.
            var dlv_cur: i64 = -1
            if dst >= 0 && dst < total_vregs {
                dlv_cur = res.vreg_to_lv[dst] - 1
                if dlv_cur < 0 { dlv_cur = intern_lv_slow(mut res, m, dst) }
            }

            let full_mask = res.op_mask_tbl[op]
            var op_mask = full_mask
            if full_mask == 3 {
                if op == MOP_RET {
                    op_mask = 3
                } else if (op == MOP_VSHL || op == MOP_VSHR) && x64_vsplat_const_shift(m, iid) {
                    op_mask = 1
                } else if op == MOP_LEA {
                    let lscale = m.in_c[iid]
                    if m.in_b[iid] >= 0 && (lscale == 1 || lscale == 2 || lscale == 4 || lscale == 8) {
                        let di_base = x64_const_inst(m, m.in_a[iid])
                        if di_base >= 0 {
                            let sum = m.in_imm[di_base] + m.in_imm[iid]
                            if sum >= -2147483648 && sum <= 2147483647 {
                                op_mask = 2
                            }
                        }
                    }
                } else {
                    op_mask = 3 ^ x64_imm_operand(m, op, m.in_a[iid], m.in_b[iid])
                }
            }
            res.inst_flags[iid] = flags | op_mask

            if (full_mask & 1) != 0 {
                let va = m.in_a[iid]
                if va >= 0 && va < total_vregs {
                    var alv = res.vreg_to_lv[va] - 1
                    if alv < 0 { alv = intern_lv_slow(mut res, m, va) }
                    res.vreg_uses[va] = res.vreg_uses[va] + 1
                    if (op_mask & 1) != 0 {
                        if p < res.iv_start[alv] { res.iv_start[alv] = p }
                        if p > res.iv_end[alv] { res.iv_end[alv] = p }
                        res.iv_weight[alv] = res.iv_weight[alv] + lw
                        if !single_block && res.lv_def_rpo[alv] != r {
                            let aglv = mark_glv_res(mut res, alv)
                            if !fast_o0 {
                                res.use_rec_r.push(r)
                                res.use_rec_glv.push(aglv)
                            }
                        }
                    }
                }
            }
            if (full_mask & 2) != 0 {
                let vb = m.in_b[iid]
                if vb >= 0 && vb < total_vregs {
                    var blv = res.vreg_to_lv[vb] - 1
                    if blv < 0 { blv = intern_lv_slow(mut res, m, vb) }
                    res.vreg_uses[vb] = res.vreg_uses[vb] + 1
                    if (op_mask & 2) != 0 {
                        let is_pair_ret_slot = (flags & 16) != 0 && (op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT)
                        let use_end = if is_pair_ret_slot { p + 2 } else { p }
                        if is_pair_ret_slot { res.iv_cross_call[blv] = 1 }
                        if p < res.iv_start[blv] { res.iv_start[blv] = p }
                        if use_end > res.iv_end[blv] { res.iv_end[blv] = use_end }
                        res.iv_weight[blv] = res.iv_weight[blv] + lw
                        if !single_block && res.lv_def_rpo[blv] != r {
                            let bglv = mark_glv_res(mut res, blv)
                            if !fast_o0 {
                                res.use_rec_r.push(r)
                                res.use_rec_glv.push(bglv)
                            }
                        }
                    }
                }
            }
            if (full_mask & 4) != 0 {
                let vc = m.in_c[iid]
                if vc >= 0 && vc < total_vregs {
                    var clv = res.vreg_to_lv[vc] - 1
                    if clv < 0 { clv = intern_lv_slow(mut res, m, vc) }
                    res.vreg_uses[vc] = res.vreg_uses[vc] + 1
                    if (op_mask & 4) != 0 {
                        if p < res.iv_start[clv] { res.iv_start[clv] = p }
                        if p > res.iv_end[clv] { res.iv_end[clv] = p }
                        res.iv_weight[clv] = res.iv_weight[clv] + lw
                        if !single_block && res.lv_def_rpo[clv] != r {
                            let cglv = mark_glv_res(mut res, clv)
                            if !fast_o0 {
                                res.use_rec_r.push(r)
                                res.use_rec_glv.push(cglv)
                            }
                        }
                    }
                }
            }
            if (full_mask & 8) != 0 {
                let is_call_like =
                    op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT ||
                    op == MOP_TAILCALL || op == MOP_TAILCALL_IND
                let st = m.in_aux_start[iid]
                let ln = m.in_aux_len[iid]
                var c_int: i64 = 0
                var c_flt: i64 = 0
                var c_pair_spill = false
                var k: i64 = 0
                while k < ln {
                    let av = m.aux_a[st + k]
                    if av >= 0 && av < total_vregs {
                        var alv = res.vreg_to_lv[av] - 1
                        if alv < 0 { alv = intern_lv_slow(mut res, m, av) }
                        res.vreg_uses[av] = res.vreg_uses[av] + 1
                        if (op_mask & 8) != 0 {
                            var skip_const = false
                            if is_call_like {
                                let adi = m.vreg_def[av]
                                if adi >= 0 && m.in_op[adi] == MOP_CONST_I64 && m.in_dead[adi] == 0 {
                                    skip_const = true
                                }
                            }
                            if !skip_const {
                                if p < res.iv_start[alv] { res.iv_start[alv] = p }
                                if p > res.iv_end[alv] { res.iv_end[alv] = p }
                                res.iv_weight[alv] = res.iv_weight[alv] + lw
                                if !single_block && res.lv_def_rpo[alv] != r {
                                    let aglv = mark_glv_res(mut res, alv)
                                    if !fast_o0 {
                                        res.use_rec_r.push(r)
                                        res.use_rec_glv.push(aglv)
                                    }
                                }
                            }
                            if is_call_like && !fast_o0 {
                                if res.lv_is_flt[alv] != 0 {
                                    if c_flt < 8 && res.iv_hint[alv] < 0 {
                                        res.iv_hint[alv] = x64_sysv_flt_reg(c_flt)
                                    } else if c_flt >= 8 && m.vreg_ty[av] == MT_V256 {
                                        has_stack_ymm_call = true
                                    }
                                    c_flt += 1
                                } else {
                                    if c_pair_spill {
                                        c_pair_spill = false
                                    } else if m.aux_b[st + k] != 0 && c_int == 5 {
                                        c_pair_spill = true
                                    } else {
                                        if c_int < 6 && res.iv_hint[alv] < 0 && !skip_const {
                                            res.iv_hint[alv] = x64_sysv_int_reg(c_int)
                                        }
                                        c_int += 1
                                    }
                                }
                            } else if is_call_like {
                                if res.lv_is_flt[alv] != 0 {
                                    if c_flt >= 8 && m.vreg_ty[av] == MT_V256 {
                                        has_stack_ymm_call = true
                                    }
                                    c_flt += 1
                                }
                            }
                        }
                    }
                    k += 1
                }
            }

            if dlv_cur >= 0 {
                if res.lv_def_rpo[dlv_cur] == -1 {
                    res.lv_def_rpo[dlv_cur] = r
                }
                if p + 1 < res.iv_start[dlv_cur] { res.iv_start[dlv_cur] = p + 1 }
                if p + 1 > res.iv_end[dlv_cur] { res.iv_end[dlv_cur] = p + 1 }
                res.iv_weight[dlv_cur] = res.iv_weight[dlv_cur] + lw

                if !fast_o0 {
                if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT || op == MOP_SYSCALL ||
                   (op == MOP_CPUID && m.in_sub[iid] >= 16 && m.in_sub[iid] < 22)
                {
                    res.iv_hint[dlv_cur] = if res.lv_is_flt[dlv_cur] != 0 { XMM0 } else { RAX }
                } else if op == MOP_MULHI_U || op == MOP_SREM || op == MOP_UREM {
                    res.iv_hint[dlv_cur] = RDX
                } else if op == MOP_SDIV || op == MOP_UDIV {
                    res.iv_hint[dlv_cur] = RAX
                } else if op == MOP_COPY && m.in_a[iid] >= 0 {
                    let slv = res.vreg_to_lv[m.in_a[iid]] - 1
                    if slv >= 0 && res.lv_is_flt[slv] == res.lv_is_flt[dlv_cur] {
                        res.iv_partner[dlv_cur] = slv
                    }
                } else if (op == MOP_VFMA || op == MOP_FFMA) && m.in_c[iid] >= 0 {
                    let clv = res.vreg_to_lv[m.in_c[iid]] - 1
                    if clv >= 0 && res.lv_is_flt[clv] == res.lv_is_flt[dlv_cur] && res.iv_partner[dlv_cur] < 0 {
                        res.iv_partner[dlv_cur] = clv
                    }
                } else if op == MOP_SELECT && res.lv_is_flt[dlv_cur] == 0 {
                    let fv = m.in_c[iid]
                    let tv = m.in_b[iid]
                    if fv >= 0 && x64_const_inst(m, fv) < 0 {
                        let flv = res.vreg_to_lv[fv] - 1
                        if flv >= 0 && res.lv_is_flt[flv] == 0 && res.iv_partner[dlv_cur] < 0 {
                            res.iv_partner[dlv_cur] = flv
                        }
                    } else if tv >= 0 && x64_const_inst(m, tv) < 0 {
                        let tlv = res.vreg_to_lv[tv] - 1
                        if tlv >= 0 && res.lv_is_flt[tlv] == 0 && res.iv_partner[dlv_cur] < 0 {
                            res.iv_partner[dlv_cur] = tlv
                        }
                    }
                } else if (op == MOP_ADD || op == MOP_SUB || op == MOP_MUL ||
                           op == MOP_AND || op == MOP_OR || op == MOP_XOR ||
                           op == MOP_NEG || op == MOP_NOT || op == MOP_BSWAP ||
                           ((op >= MOP_SHL && op <= MOP_ROTR) && x64_imm_operand(m, op, m.in_a[iid], m.in_b[iid]) == 2) ||
                           op == MOP_SHA256RNDS2 || op == MOP_SHA256MSG1 || op == MOP_SHA256MSG2 ||
                           op == MOP_AESENC || op == MOP_AESENCLAST || op == MOP_PCLMUL ||
                           op == MOP_CRC32_U64 || op == MOP_CRC32_U8 ||
                           (op == MOP_VSHUF && (m.in_sub[iid] == VSUB_I32X4 || (m.in_sub[iid] == VSUB_I64X4 && m.in_imm[iid] == 0)))) &&
                          m.in_a[iid] >= 0
                {
                    let alv = res.vreg_to_lv[m.in_a[iid]] - 1
                    if alv >= 0 && res.lv_is_flt[alv] == res.lv_is_flt[dlv_cur] && res.iv_partner[dlv_cur] < 0 {
                        res.iv_partner[dlv_cur] = alv
                    }
                }
                }
            }

            if !fast_o0 {
                if op == MOP_SHA256RNDS2 && m.in_c[iid] >= 0 {
                    let clv = res.vreg_to_lv[m.in_c[iid]] - 1
                    if clv >= 0 && res.iv_hint[clv] < 0 {
                        res.iv_hint[clv] = XMM0
                    }
                } else if op == MOP_RET && m.in_a[iid] >= 0 {
                    let rlv = res.vreg_to_lv[m.in_a[iid]] - 1
                    if rlv >= 0 && res.iv_hint[rlv] < 0 {
                        res.iv_hint[rlv] = if res.lv_is_flt[rlv] != 0 { XMM0 } else { RAX }
                    }
                }
            }

            iid = m.in_next[iid]
        }

        if pos == bs {
            pos += 2
        }
        res.bb_end[r] = pos
        r += 1
    }

    let darwin_cb_tls = darwin && fid < m.fn_flags.len() &&
        (m.fn_flags[fid] & (MF_C_ABI | MF_EXPORT)) != 0 &&
        (fid >= m.fn_names.len() || (
            !str.eq(m.fn_names.get(fid), "main") &&
            !str.eq(m.fn_names.get(fid), "grace_darwin_tls_get") &&
            !str.ends_with(m.fn_names.get(fid), "__grace_darwin_tls_get")
        ))
    if darwin_cb_tls {
        has_any_call = true
    }

    res.uses_ymm = uses_ymm
    res.has_calls = has_any_call
    let tp_p23 = if prof_en { time.now_ns() } else { 0 }
    if prof_en { res.prof_p1_ns += tp_p23 - tp_p1 }

    let preserve_fp = g_x64_preserve_fp != 0 || uses_frame_ptr
    let n_lv = res.n_lv
    if n_lv == 0 {
        if !preserve_fp && res.alloca_iids.len() == 0 && !has_any_call && !needs_frame_scratch {
            res.omit_fp = true
            res.frame_size = 0
            return
        }
    }

    // 2. Exact Backward Bitset Liveness Analysis over cross-block (global) vregs ONLY!
    //    Uses ONLY 2 dense bitsets (`live_in`, `live_out`) + sparse `def_head`/`def_next`
    //    (reusing `use_set`/`def_set`) + dirty-block worklist + hoisted successor offsets!
    let n_glv = res.glv_to_lv.len()
    let g_words = if n_glv == 0 || res.fast_o0 { 0 } else { (n_glv + 63) / 64 }
    res.live_out_words = if single_block || res.fast_o0 { 0 } else { g_words }
    if !single_block && !res.fast_o0 && n_glv > 0 {
        let total_words = n_rpo * g_words
        reset_vec_val(mut res.live_in, total_words, 0)
        reset_vec_val(mut res.live_out, total_words, 0)
        // Reuse `use_set` as `def_head[0..n_rpo-1]`, `def_set` as `def_next[0..n_glv-1]`,
        // `phi_use_out` as `dirty[0..n_rpo-1]`, and `cur_live[0..g_words-1]` as L1 def mask.
        reset_vec_val(mut res.use_set, n_rpo, -1)
        ensure_vec_len(mut res.def_set, n_glv, -1)
        reset_vec_val(mut res.cur_live, g_words, 0)

        var gi: i64 = 0
        while gi < n_glv {
            let dr = res.lv_def_rpo[res.glv_to_lv[gi]]
            if dr >= 0 {
                res.def_set[gi] = res.use_set[dr]
                res.use_set[dr] = gi
            }
            gi += 1
        }
        var ui: i64 = 0
        let n_urec = res.use_rec_r.len()
        while ui < n_urec {
            bs_set(mut res.live_in, res.use_rec_r[ui], g_words, res.use_rec_glv[ui])
            ui += 1
        }
        var phi_i: i64 = 0
        let n_prec = res.phi_rec_r.len()
        while phi_i < n_prec {
            bs_set(mut res.live_out, res.phi_rec_r[phi_i], g_words, res.phi_rec_glv[phi_i])
            phi_i += 1
        }

        // Iteration 1: reverse-RPO pass over all blocks (converges immediately for DAGs!).
        let has_back = res.cfg_has_back_edge
        if has_back { reset_vec_val(mut res.phi_use_out, n_rpo, 0) }
        var any_dirty = false

        r = n_rpo - 1
        while r >= 0 {
            let ss = res.cfg_succ_start[r]
            let sl = res.cfg_succ_len[r]
            if sl > 0 {
                let base = r * g_words
                let dh = res.use_set[r]
                if dh >= 0 {
                    var g = dh
                    while g >= 0 {
                        let wi = g >> 6
                        res.cur_live[wi] = res.cur_live[wi] | (1 << (g & 63))
                        g = res.def_set[g]
                    }
                }
                var in_chg = false
                if sl == 1 {
                    let s0b = res.cfg_succs[ss] * g_words
                    if dh >= 0 {
                        var w: i64 = 0
                        while w < g_words {
                            let old_out = res.live_out[base + w]
                            let new_out = old_out | res.live_in[s0b + w]
                            if new_out != 0 {
                                if new_out != old_out { res.live_out[base + w] = new_out }
                                let old_in = res.live_in[base + w]
                                let new_in = old_in | (new_out & (res.cur_live[w] ^ -1))
                                if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                            }
                            w += 1
                        }
                    } else {
                        var w: i64 = 0
                        while w < g_words {
                            let old_out = res.live_out[base + w]
                            let new_out = old_out | res.live_in[s0b + w]
                            if new_out != 0 {
                                if new_out != old_out { res.live_out[base + w] = new_out }
                                let old_in = res.live_in[base + w]
                                let new_in = old_in | new_out
                                if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                            }
                            w += 1
                        }
                    }
                } else if sl == 2 {
                    let s0b = res.cfg_succs[ss] * g_words
                    let s1b = res.cfg_succs[ss + 1] * g_words
                    if dh >= 0 {
                        var w: i64 = 0
                        while w < g_words {
                            let old_out = res.live_out[base + w]
                            let new_out = old_out | res.live_in[s0b + w] | res.live_in[s1b + w]
                            if new_out != 0 {
                                if new_out != old_out { res.live_out[base + w] = new_out }
                                let old_in = res.live_in[base + w]
                                let new_in = old_in | (new_out & (res.cur_live[w] ^ -1))
                                if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                            }
                            w += 1
                        }
                    } else {
                        var w: i64 = 0
                        while w < g_words {
                            let old_out = res.live_out[base + w]
                            let new_out = old_out | res.live_in[s0b + w] | res.live_in[s1b + w]
                            if new_out != 0 {
                                if new_out != old_out { res.live_out[base + w] = new_out }
                                let old_in = res.live_in[base + w]
                                let new_in = old_in | new_out
                                if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                            }
                            w += 1
                        }
                    }
                } else {
                    var w: i64 = 0
                    while w < g_words {
                        var new_out = res.live_out[base + w]
                        var si: i64 = 0
                        while si < sl {
                            new_out = new_out | res.live_in[res.cfg_succs[ss + si] * g_words + w]
                            si += 1
                        }
                        if new_out != 0 {
                            if new_out != res.live_out[base + w] { res.live_out[base + w] = new_out }
                            let old_in = res.live_in[base + w]
                            let new_in = old_in | (new_out & (res.cur_live[w] ^ -1))
                            if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                        }
                        w += 1
                    }
                }
                if dh >= 0 {
                    var g = dh
                    while g >= 0 {
                        res.cur_live[g >> 6] = 0
                        g = res.def_set[g]
                    }
                }
                if has_back && in_chg {
                    let ps = res.cfg_pred_start[r]
                    let pl = res.cfg_pred_len[r]
                    var pk: i64 = 0
                    while pk < pl {
                        let p = res.cfg_preds[ps + pk]
                        if p >= r {
                            res.phi_use_out[p] = 1
                            any_dirty = true
                        }
                        pk += 1
                    }
                }
            }
            r -= 1
        }

        // Iterations 2+: visit ONLY dirty blocks in reverse-RPO order until fixed point!
        while any_dirty {
            any_dirty = false
            r = n_rpo - 1
            while r >= 0 {
                if res.phi_use_out[r] != 0 {
                    res.phi_use_out[r] = 0
                    let ss = res.cfg_succ_start[r]
                    let sl = res.cfg_succ_len[r]
                    if sl > 0 {
                        let base = r * g_words
                        let dh = res.use_set[r]
                        if dh >= 0 {
                            var g = dh
                            while g >= 0 {
                                let wi = g >> 6
                                res.cur_live[wi] = res.cur_live[wi] | (1 << (g & 63))
                                g = res.def_set[g]
                            }
                        }
                        var in_chg = false
                        if sl == 1 {
                            let s0b = res.cfg_succs[ss] * g_words
                            if dh >= 0 {
                                var w: i64 = 0
                                while w < g_words {
                                    let old_out = res.live_out[base + w]
                                    let new_out = old_out | res.live_in[s0b + w]
                                    if new_out != old_out {
                                        res.live_out[base + w] = new_out
                                        let old_in = res.live_in[base + w]
                                        let new_in = old_in | (new_out & (res.cur_live[w] ^ -1))
                                        if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                                    }
                                    w += 1
                                }
                            } else {
                                var w: i64 = 0
                                while w < g_words {
                                    let old_out = res.live_out[base + w]
                                    let new_out = old_out | res.live_in[s0b + w]
                                    if new_out != old_out {
                                        res.live_out[base + w] = new_out
                                        let old_in = res.live_in[base + w]
                                        let new_in = old_in | new_out
                                        if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                                    }
                                    w += 1
                                }
                            }
                        } else if sl == 2 {
                            let s0b = res.cfg_succs[ss] * g_words
                            let s1b = res.cfg_succs[ss + 1] * g_words
                            if dh >= 0 {
                                var w: i64 = 0
                                while w < g_words {
                                    let old_out = res.live_out[base + w]
                                    let new_out = old_out | res.live_in[s0b + w] | res.live_in[s1b + w]
                                    if new_out != old_out {
                                        res.live_out[base + w] = new_out
                                        let old_in = res.live_in[base + w]
                                        let new_in = old_in | (new_out & (res.cur_live[w] ^ -1))
                                        if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                                    }
                                    w += 1
                                }
                            } else {
                                var w: i64 = 0
                                while w < g_words {
                                    let old_out = res.live_out[base + w]
                                    let new_out = old_out | res.live_in[s0b + w] | res.live_in[s1b + w]
                                    if new_out != old_out {
                                        res.live_out[base + w] = new_out
                                        let old_in = res.live_in[base + w]
                                        let new_in = old_in | new_out
                                        if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                                    }
                                    w += 1
                                }
                            }
                        } else {
                            var w: i64 = 0
                            while w < g_words {
                                let old_out = res.live_out[base + w]
                                var new_out = old_out
                                var si: i64 = 0
                                while si < sl {
                                    new_out = new_out | res.live_in[res.cfg_succs[ss + si] * g_words + w]
                                    si += 1
                                }
                                if new_out != old_out {
                                    res.live_out[base + w] = new_out
                                    let old_in = res.live_in[base + w]
                                    let new_in = old_in | (new_out & (res.cur_live[w] ^ -1))
                                    if new_in != old_in { res.live_in[base + w] = new_in; in_chg = true }
                                }
                                w += 1
                            }
                        }
                        if dh >= 0 {
                            var g = dh
                            while g >= 0 {
                                res.cur_live[g >> 6] = 0
                                g = res.def_set[g]
                            }
                        }
                        if in_chg {
                            let ps = res.cfg_pred_start[r]
                            let pl = res.cfg_pred_len[r]
                            var pk: i64 = 0
                            while pk < pl {
                                let p = res.cfg_preds[ps + pk]
                                res.phi_use_out[p] = 1
                                if p >= r { any_dirty = true }
                                pk += 1
                            }
                        }
                    }
                }
                r -= 1
            }
        }

        // 3. Extend live intervals from `live_in` / `live_out` in O(n_glv) CTZ steps!
        //    Reuse `use_set[0..g_words-1]` as `seen_start` and `def_set[0..g_words-1]` as `seen_end`.
        reset_vec_val(mut res.use_set, g_words, 0)
        reset_vec_val(mut res.def_set, g_words, 0)
        r = 0
        while r < n_rpo {
            let bs = res.bb_start[r]
            let row_base = r * g_words
            var w: i64 = 0
            while w < g_words {
                let seen = res.use_set[w]
                var fresh = res.live_in[row_base + w] & (seen ^ -1)
                if fresh != 0 {
                    res.use_set[w] = seen | fresh
                    while fresh != 0 {
                        let bit = bits.ctz(fresh)
                        let glv = (w << 6) + bit
                        if glv < n_glv {
                            let cur_lv = res.glv_to_lv[glv]
                            if bs < res.iv_start[cur_lv] { res.iv_start[cur_lv] = bs }
                        }
                        fresh = fresh & (fresh - 1)
                    }
                }
                w += 1
            }
            r += 1
        }
        r = n_rpo - 1
        while r >= 0 {
            let bs = res.bb_start[r]
            let be_m1 = res.bb_end[r] - 1
            let row_base = r * g_words
            var w: i64 = 0
            while w < g_words {
                let seen = res.def_set[w]
                let in_b = res.live_in[row_base + w]
                let out_b = res.live_out[row_base + w]
                var fresh = (in_b | out_b) & (seen ^ -1)
                if fresh != 0 {
                    res.def_set[w] = seen | fresh
                    while fresh != 0 {
                        let bit = bits.ctz(fresh)
                        let glv = (w << 6) + bit
                        if glv < n_glv {
                            let cur_lv = res.glv_to_lv[glv]
                            let ep = if ((out_b >> bit) & 1) != 0 { be_m1 } else { bs }
                            if ep > res.iv_end[cur_lv] { res.iv_end[cur_lv] = ep }
                        }
                        fresh = fresh & (fresh - 1)
                    }
                }
                w += 1
            }
            r -= 1
        }
    }

    // 4a. Exact per-block call, syscall, and div crossing analysis using cached `inst_flags`.
    let tp_p4 = if prof_en { time.now_ns() } else { 0 }
    if prof_en { res.prof_p23_ns += tp_p4 - tp_p23 }
    if g_words > 0 { ensure_vec_len(mut res.cur_live, g_words, 0) }
    r = 0
    while r < n_rpo {
        if res.rpo_has_call[r] != 0 || res.rpo_has_sys[r] != 0 || res.rpo_has_div[r] != 0 {
            res.blk_iids.clear()
            res.blk_calls.clear()
            res.blk_syss.clear()
            res.blk_divs.clear()
            res.blk_local_lvs.clear()

            let bb = res.rpo[r]
            var biid = m.bb_first[bb]
            while biid >= 0 {
                let op = m.in_op[biid]
                let dst = m.in_dst[biid]
                if dst >= 0 {
                    let dlv = res.vreg_to_lv[dst] - 1
                    if dlv >= 0 && res.lv_glv[dlv] < 0 && (res.iv_end[dlv] & 1) == 0 {
                        res.blk_local_lvs.push(dlv)
                    }
                }
                if op != MOP_PHI {
                    res.blk_iids.push(biid)
                    let fl = res.inst_flags[biid]
                    if (fl & 112) != 0 {
                        let bp = res.inst_pos[biid]
                        if (fl & 16) != 0 { res.blk_calls.push(bp) }
                        else if (fl & 32) != 0 { res.blk_syss.push(bp) }
                        if (fl & 64) != 0 { res.blk_divs.push(bp) }
                    }
                }
                biid = m.in_next[biid]
            }

            if single_block {
                pi = 0
                while pi < nparams {
                    let pv = m.fn_param_vregs[pbase + pi]
                    if pv >= 0 {
                        let plv = res.vreg_to_lv[pv] - 1
                        if plv >= 0 && res.lv_glv[plv] < 0 && (res.iv_end[plv] & 1) == 0 {
                            res.blk_local_lvs.push(plv)
                        }
                    }
                    pi += 1
                }
            }

            // Check block-local vregs against this block's call/sys/div positions (fast path for len == 1).
            let nc = res.blk_calls.len()
            let ns = res.blk_syss.len()
            let nd = res.blk_divs.len()
            let c0 = if nc == 1 { res.blk_calls[0] } else { -1 }
            let s0 = if ns == 1 { res.blk_syss[0] } else { -1 }
            let d0 = if nd == 1 { res.blk_divs[0] } else { -1 }
            var li: i64 = 0
            let nloc = res.blk_local_lvs.len()
            while li < nloc {
                let dlv = res.blk_local_lvs[li]
                let st = res.iv_start[dlv]
                let en = res.iv_end[dlv]
                if nc == 1 {
                    if st <= c0 && c0 < en { res.iv_cross_call[dlv] = 1 }
                } else if nc > 1 && interval_crosses_any(res.blk_calls, st, en) {
                    res.iv_cross_call[dlv] = 1
                }
                if ns == 1 {
                    if st <= s0 && s0 < en { res.iv_cross_sys[dlv] = 1 }
                } else if ns > 1 && interval_crosses_any(res.blk_syss, st, en) {
                    res.iv_cross_sys[dlv] = 1
                }
                if nd == 1 {
                    if st <= d0 && d0 < en { res.iv_cross_div[dlv] = 1 }
                } else if nd > 1 && interval_crosses_any(res.blk_divs, st, en) {
                    res.iv_cross_div[dlv] = 1
                }
                li += 1
            }

            // Exact backward bitset walk for cross-block (global) vregs using cached `inst_flags`.
            if !single_block && g_words > 0 {
                let row_base = r * g_words
                var w: i64 = 0
                while w < g_words {
                    res.cur_live[w] = res.live_out[row_base + w]
                    w += 1
                }
                var bi = res.blk_iids.len() - 1
                while bi >= 0 {
                    let iid = res.blk_iids[bi]
                    let fl = res.inst_flags[iid]
                    let dst = m.in_dst[iid]
                    if dst >= 0 {
                        let dlv = res.vreg_to_lv[dst] - 1
                        if dlv >= 0 {
                            let dglv = res.lv_glv[dlv]
                            if dglv >= 0 {
                                let wi = dglv >> 6
                                res.cur_live[wi] = res.cur_live[wi] & ((1 << (dglv & 63)) ^ -1)
                            }
                        }
                    }
                    if (fl & 112) != 0 {
                        let is_call = (fl & 16) != 0
                        let is_sys = (fl & 32) != 0
                        let is_div = (fl & 64) != 0
                        w = 0
                        while w < g_words {
                            var bword = res.cur_live[w]
                            while bword != 0 {
                                let bit = bits.ctz(bword)
                                let cglv = (w << 6) + bit
                                if cglv < n_glv {
                                    let clv = res.glv_to_lv[cglv]
                                    if is_call { res.iv_cross_call[clv] = 1 }
                                    if is_sys { res.iv_cross_sys[clv] = 1 }
                                    if is_div { res.iv_cross_div[clv] = 1 }
                                }
                                bword = bword & (bword - 1)
                            }
                            w += 1
                        }
                    }
                    let mask = fl & 15
                    if (mask & 1) != 0 && m.in_a[iid] >= 0 {
                        let alv = res.vreg_to_lv[m.in_a[iid]] - 1
                        if alv >= 0 {
                            let aglv = res.lv_glv[alv]
                            if aglv >= 0 { res.cur_live[aglv >> 6] = res.cur_live[aglv >> 6] | (1 << (aglv & 63)) }
                        }
                    }
                    if (mask & 2) != 0 && m.in_b[iid] >= 0 {
                        let blv = res.vreg_to_lv[m.in_b[iid]] - 1
                        if blv >= 0 {
                            let bglv = res.lv_glv[blv]
                            if bglv >= 0 { res.cur_live[bglv >> 6] = res.cur_live[bglv >> 6] | (1 << (bglv & 63)) }
                        }
                    }
                    if (mask & 4) != 0 && m.in_c[iid] >= 0 {
                        let clv = res.vreg_to_lv[m.in_c[iid]] - 1
                        if clv >= 0 {
                            let cglv = res.lv_glv[clv]
                            if cglv >= 0 { res.cur_live[cglv >> 6] = res.cur_live[cglv >> 6] | (1 << (cglv & 63)) }
                        }
                    }
                    if (mask & 8) != 0 {
                        let op = m.in_op[iid]
                        let is_call_like =
                            op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT ||
                            op == MOP_TAILCALL || op == MOP_TAILCALL_IND
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var k: i64 = 0
                        while k < ln {
                            let av = m.aux_a[st + k]
                            if av >= 0 && !(is_call_like && x64_const_inst(m, av) >= 0) {
                                let alv = res.vreg_to_lv[av] - 1
                                if alv >= 0 {
                                    let aglv = res.lv_glv[alv]
                                    if aglv >= 0 { res.cur_live[aglv >> 6] = res.cur_live[aglv >> 6] | (1 << (aglv & 63)) }
                                }
                            }
                            k += 1
                        }
                    }
                    bi -= 1
                }
            }
        }
        r += 1
    }

    // 4b. Detect zero-copy PHI back-edge & transitive diamond-PHI reuse pairs
    reset_vec_val(mut res.iv_reuse_phi, n_lv, -1)
    if !single_block && !res.fast_o0 {
        r = n_rpo - 1
        while r >= 0 {
            let bb = res.rpo[r]
            let term = m.bb_last[bb]
            if term >= 0 && m.in_op[term] == MOP_JMP {
                let succ_bb = m.in_imm[term]
                let sr = res.bb_rpo[succ_bb] - 1
                if sr >= 0 && m.bb_first[succ_bb] >= 0 && m.in_op[m.bb_first[succ_bb]] == MOP_PHI {
                    var piid = m.bb_first[succ_bb]
                    while piid >= 0 && m.in_op[piid] == MOP_PHI {
                        let pdst = m.in_dst[piid]
                        if pdst >= 0 {
                            let plv = res.vreg_to_lv[pdst] - 1
                            if plv >= 0 {
                                var target_plv = plv
                                while res.iv_reuse_phi[target_plv] >= 0 {
                                    target_plv = res.iv_reuse_phi[target_plv]
                                }
                                let tp_vreg = res.lv_to_vreg[target_plv]
                                let tp_glv = res.lv_glv[target_plv]
                                let tp_def_r = res.lv_def_rpo[target_plv]
                                let st = m.in_aux_start[piid]
                                let ln = m.in_aux_len[piid]
                                var k: i64 = 0
                                while k < ln {
                                    if m.aux_a[st + k] == bb {
                                        let iv = m.aux_b[st + k]
                                        if iv >= 0 && iv != pdst && iv != tp_vreg {
                                            let clv = res.vreg_to_lv[iv] - 1
                                            let cdef = m.vreg_def[iv]
                                            if clv >= 0 && cdef >= 0 && m.in_bb[cdef] == bb &&
                                               m.in_op[cdef] != MOP_CONST_I64 &&
                                               res.lv_is_flt[clv] == res.lv_is_flt[target_plv] &&
                                               !(g_words > 0 && glv_bs_get(res.live_out, r, g_words, tp_glv)) &&
                                               !(m.in_op[cdef] == MOP_PHI && g_words > 0 && glv_bs_get(res.live_in, r, g_words, tp_glv)) &&
                                               !(g_words > 0 && glv_bs_get(res.live_in, sr, g_words, res.lv_glv[clv])) &&
                                               !(tp_def_r >= 0 && g_words > 0 && glv_bs_get(res.live_in, tp_def_r, g_words, res.lv_glv[clv])) &&
                                               res.iv_reuse_phi[clv] < 0
                                            {
                                                var ok_reuse = true
                                                var scan = if m.in_op[cdef] == MOP_PHI { m.bb_first[bb] } else { m.in_next[cdef] }
                                                while scan >= 0 {
                                                    if m.in_op[scan] != MOP_PHI {
                                                        let smask = res.inst_flags[scan] & 15
                                                        if ((smask & 1) != 0 && (m.in_a[scan] == pdst || m.in_a[scan] == tp_vreg)) ||
                                                           ((smask & 2) != 0 && (m.in_b[scan] == pdst || m.in_b[scan] == tp_vreg)) ||
                                                           ((smask & 4) != 0 && (m.in_c[scan] == pdst || m.in_c[scan] == tp_vreg))
                                                        {
                                                            ok_reuse = false
                                                            break
                                                        }
                                                        if (smask & 8) != 0 {
                                                            let ast = m.in_aux_start[scan]
                                                            let aln = m.in_aux_len[scan]
                                                            var ak: i64 = 0
                                                            while ak < aln {
                                                                let av = m.aux_a[ast + ak]
                                                                if av == pdst || av == tp_vreg {
                                                                    ok_reuse = false
                                                                    break
                                                                }
                                                                ak += 1
                                                            }
                                                            if !ok_reuse { break }
                                                        }
                                                    }
                                                    scan = m.in_next[scan]
                                                }
                                                if ok_reuse {
                                                    var opi = m.bb_first[succ_bb]
                                                    while opi >= 0 && m.in_op[opi] == MOP_PHI {
                                                        if opi != piid {
                                                            let ost = m.in_aux_start[opi]
                                                            let oln = m.in_aux_len[opi]
                                                            var okk: i64 = 0
                                                            while okk < oln {
                                                                if m.aux_a[ost + okk] == bb &&
                                                                   (m.aux_b[ost + okk] == iv || m.aux_b[ost + okk] == pdst || m.aux_b[ost + okk] == tp_vreg)
                                                                {
                                                                    ok_reuse = false
                                                                    break
                                                                }
                                                                okk += 1
                                                            }
                                                            if !ok_reuse { break }
                                                        }
                                                        opi = m.in_next[opi]
                                                    }
                                                }
                                                if ok_reuse && res.iv_start[target_plv] < res.iv_start[clv] {
                                                    var allow_stretch = true
                                                    if m.in_op[cdef] == MOP_PHI && res.iv_end[target_plv] < res.bb_start[r] {
                                                        allow_stretch = false
                                                    }
                                                    if allow_stretch && res.lv_is_flt[target_plv] != 0 && res.iv_cross_call[clv] != 0 {
                                                        allow_stretch = false
                                                    }
                                                    if allow_stretch && res.iv_end[target_plv] < res.iv_start[clv] {
                                                        let hdr_r = if tp_def_r >= 0 { tp_def_r } else { sr }
                                                        let hdr_depth = res.cfg_loop_depth[hdr_r]
                                                        var kk = hdr_r + 1
                                                        while kk < r {
                                                            if res.bb_end[kk] > res.iv_end[target_plv] && res.cfg_loop_depth[kk] > hdr_depth {
                                                                allow_stretch = false
                                                                break
                                                            }
                                                            kk += 1
                                                        }
                                                    }
                                                    if allow_stretch {
                                                        res.iv_reuse_phi[clv] = target_plv
                                                        if res.iv_end[clv] > res.iv_end[target_plv] {
                                                            res.iv_end[target_plv] = res.iv_end[clv]
                                                        }
                                                        if res.iv_cross_call[clv] != 0 { res.iv_cross_call[target_plv] = 1 }
                                                        if res.iv_cross_sys[clv] != 0 { res.iv_cross_sys[target_plv] = 1 }
                                                        if res.iv_cross_div[clv] != 0 { res.iv_cross_div[target_plv] = 1 }
                                                    }
                                                }
                                            }
                                        }
                                        break
                                    }
                                    k += 1
                                }
                            }
                        }
                        piid = m.in_next[piid]
                    }
                }
            }
            r -= 1
        }
    }

    // 4c. Backward ABI hint propagation across dead-source 2-address chains
    if !fast_o0 {
        var hlv: i64 = n_lv - 1
        while hlv >= 0 {
            let h = res.iv_hint[hlv]
            if h >= 0 {
                let p = res.iv_partner[hlv]
                if p >= 0 && res.iv_hint[p] < 0 &&
                   res.lv_is_flt[p] == res.lv_is_flt[hlv] &&
                   res.iv_cross_call[p] == res.iv_cross_call[hlv] &&
                   res.iv_cross_sys[p] == res.iv_cross_sys[hlv] &&
                   res.iv_cross_div[p] == res.iv_cross_div[hlv] &&
                   res.iv_end[p] <= res.iv_start[hlv] + 1
                {
                    res.iv_hint[p] = h
                }
            }
            hlv -= 1
        }
    }
    let tp_p5 = if prof_en { time.now_ns() } else { 0 }
    if prof_en { res.prof_p4_ns += tp_p5 - tp_p4 }

    res.gpr_order.clear()
    res.xmm_order.clear()
    var lv: i64 = 0
    while lv < n_lv {
        let vreg = res.lv_to_vreg[lv]
        let di = m.vreg_def[vreg]
        let is_const = di >= 0 && m.in_op[di] == MOP_CONST_I64
        let is_fzero = di >= 0 && m.in_op[di] == MOP_CONST_F64 && m.in_imm[di] == 0
        let is_alloca_remat = di >= 0 && m.in_op[di] == MOP_ALLOCA && m.in_sub[di] <= 16
        let is_vsplat = di >= 0 && m.in_op[di] == MOP_VSPLAT
        if (is_const || is_fzero || is_alloca_remat || (is_vsplat && !(res.fast_o0 && res.lv_glv[lv] >= 0))) && res.iv_end[lv] == res.inst_pos[di] + 1 {
            res.iv_end[lv] = -1
        }
        if res.iv_end[lv] >= res.iv_start[lv] {
            if res.fast_o0 && !single_block && res.lv_glv[lv] >= 0 {
                // Fast -O0 dev path: cross-block/PHI vregs stay in stack spill slots (zero global bitset liveness!).
                // Rematerializable consts/fzero/small allocas are still rematerialized in Step 7d.
            } else {
                let cheap_const = is_const && m.in_imm[di] >= -2147483648 && m.in_imm[di] <= 2147483647
                if (cheap_const || is_alloca_remat) && (res.iv_cross_call[lv] != 0 || res.iv_cross_sys[lv] != 0) {
                    res.iv_end[lv] = -1
                } else if is_fzero && res.iv_cross_call[lv] != 0 {
                    res.iv_end[lv] = -1
                } else {
                    if cheap_const || is_alloca_remat || is_fzero {
                        res.iv_weight[lv] = 1
                    } else if is_const {
                        res.iv_weight[lv] = 2
                    }
                    if res.lv_is_flt[lv] != 0 {
                        res.xmm_order.push(lv)
                    } else {
                        res.gpr_order.push(lv)
                    }
                }
            }
        }
        lv += 1
    }

    sort_intervals_res(mut res, false)
    sort_intervals_res(mut res, true)

    // 5. Run Linear-Scan Register Allocation per Register Class
    reset_vec_val(mut res.lv_reg, n_lv, -1)

    let xmm_limit = if needs_xmm2_scratch { SCRATCH_XMM2 } else { SCRATCH_XMM0 }
    // Darwin C-ABI callbacks always keep an RBP frame to reload Grace's thread
    // pointer, so RBP must stay reserved as the frame pointer.
    let can_try_rbp =
        !preserve_fp &&
        !darwin_cb_tls &&
        res.alloca_iids.len() == 0 &&
        !needs_frame_scratch &&
        p_int_idx <= 6 &&
        p_flt_idx <= 8 &&
        !has_stack_ymm_call

    run_linear_scan_res(mut res, 0, darwin, can_try_rbp, false, xmm_limit, n_lv)
    run_linear_scan_res(mut res, 1, false, false, has_sha256, xmm_limit, n_lv)

    // 6. Compute Callee-Saved Mask & Spill Count (excluding rematerializable consts/allocas/+0.0)
    let tp_p67 = if prof_en { time.now_ns() } else { 0 }
    if prof_en { res.prof_p5_ns += tp_p67 - tp_p5 }
    var used_callee: i64 = 0
    var num_spills: i64 = 0
    lv = 0
    while lv < n_lv {
        if res.iv_end[lv] >= res.iv_start[lv] {
            let preg = res.lv_reg[lv]
            if preg >= 0 {
                if res.lv_is_flt[lv] == 0 && x64_is_callee_saved_gpr(preg) {
                    used_callee = used_callee | (1 << preg)
                }
            } else {
                let di = m.vreg_def[res.lv_to_vreg[lv]]
                let remat = di >= 0 && m.in_dead[di] == 0 &&
                    (m.in_op[di] == MOP_CONST_I64 ||
                     (m.in_op[di] == MOP_CONST_F64 && m.in_imm[di] == 0) ||
                     (m.in_op[di] == MOP_ALLOCA && m.in_sub[di] <= 16))
                if !remat {
                    num_spills += 1
                }
            }
        }
        lv += 1
    }

    // If spills occurred after optimistically allowing RBP as a 6th callee-saved GPR,
    // fall back to reserving RBP as the frame pointer so spills use [rbp + off].
    if can_try_rbp && num_spills > 0 && ((used_callee >> RBP) & 1) != 0 {
        var gi: i64 = 0
        while gi < res.gpr_order.len() {
            res.lv_reg[res.gpr_order[gi]] = -1
            gi += 1
        }
        run_linear_scan_res(mut res, 0, darwin, false, false, xmm_limit, n_lv)
        used_callee = 0
        num_spills = 0
        lv = 0
        while lv < n_lv {
            if res.iv_end[lv] >= res.iv_start[lv] {
                let preg = res.lv_reg[lv]
                if preg >= 0 {
                    if res.lv_is_flt[lv] == 0 && x64_is_callee_saved_gpr(preg) {
                        used_callee = used_callee | (1 << preg)
                    }
                } else {
                    let di = m.vreg_def[res.lv_to_vreg[lv]]
                    let remat = di >= 0 && m.in_dead[di] == 0 &&
                        (m.in_op[di] == MOP_CONST_I64 ||
                         (m.in_op[di] == MOP_CONST_F64 && m.in_imm[di] == 0) ||
                         (m.in_op[di] == MOP_ALLOCA && m.in_sub[di] <= 16))
                    if !remat {
                        num_spills += 1
                    }
                }
            }
            lv += 1
        }
    }

    // 5b. Compute exact RAX/RDX liveness mask at every DIV/REM/MULHI instruction
    var di_idx: i64 = 0
    while di_idx < res.div_iids.len() {
        let diid = res.div_iids[di_idx]
        let dp = res.inst_pos[diid]
        let ddst = m.in_dst[diid]
        var smask: i64 = 0
        var gi: i64 = 0
        let n_gpr = res.gpr_order.len()
        while gi < n_gpr {
            let glv = res.gpr_order[gi]
            if res.iv_start[glv] > dp { break }
            let greg = res.lv_reg[glv]
            if (greg == RAX || greg == RDX) && res.lv_to_vreg[glv] != ddst {
                if res.iv_end[glv] > dp {
                    if greg == RAX { smask = smask | 1 }
                    else { smask = smask | 2 }
                }
            }
            gi += 1
        }
        res.div_save_mask[diid] = smask
        di_idx += 1
    }

    if darwin_cb_tls {
        used_callee = used_callee | (1 << R15)
    }

    res.used_callee_mask = used_callee
    res.num_spills = num_spills

    // 7. Lay Out 16-Byte-Aligned Stack Frame (Frameless Leaf, Push/Pop Frame, or RBP Frame)
    let omit_fp =
        !preserve_fp &&
        !has_any_call &&
        used_callee == 0 &&
        num_spills == 0 &&
        res.alloca_iids.len() == 0 &&
        !needs_frame_scratch

    let push_pop_frame =
        !omit_fp &&
        can_try_rbp &&
        num_spills == 0

    res.omit_fp = omit_fp
    res.push_pop_frame = push_pop_frame

    var cur_off: i64 = 0
    if !omit_fp && !push_pop_frame {
        var ci: i64 = 0
        while ci < 5 {
            let creg = x64_callee_saved_at(ci)
            if ((used_callee >> creg) & 1) != 0 {
                cur_off += 8
            }
            ci += 1
        }

        if needs_frame_scratch || (num_spills > 0 && has_fma) {
            cur_off = align_up(cur_off, 16)
            cur_off += 64
            res.scratch_off = -cur_off
        }

        if !res.fast_o0 && res.alloca_iids.len() >= 2 {
            cur_off = x64_color_allocas(m, mut res, n_lv, cur_off)
        } else {
            var ai: i64 = 0
            while ai < res.alloca_iids.len() {
                let aiid = res.alloca_iids[ai]
                var sz = m.in_imm[aiid]
                if sz <= 0 { sz = 8 }
                var al = m.in_sub[aiid]
                if al < 8 { al = 8 }
                let base_align = if al > 16 { 16 } else { al }
                cur_off = align_up(cur_off + sz, base_align)
                res.alloca_off[aiid] = -cur_off
                if al > 16 { cur_off += al - 16 }
                ai += 1
            }
        }
    }

    // 7d. Populate `vreg_loc` & assign negative `RBP` offsets to spilled vregs
    //     (reusing stack spill slots across disjoint live intervals at -O3!)
    let color_spills = !res.fast_o0 && num_spills > 1
    var spill_slot: i64 = 0
    lv = 0
    while lv < n_lv {
        let vreg = res.lv_to_vreg[lv]
        res.vreg_to_lv[vreg] = 0
        res.vreg_remat_kind[vreg] = 0
        res.vreg_remat_val[vreg] = 0
        let di0 = m.vreg_def[vreg]
        if di0 >= 0 && m.in_dead[di0] == 0 && m.in_op[di0] == MOP_CONST_I64 {
            res.vreg_remat_kind[vreg] = 1
            res.vreg_remat_val[vreg] = m.in_imm[di0]
        }
        if res.iv_end[lv] >= res.iv_start[lv] {
            let preg = res.lv_reg[lv]
            if preg >= 0 {
                res.vreg_loc[vreg] = preg
                res.vreg_spill_off[vreg] = 0
            } else {
                let di = m.vreg_def[vreg]
                if di >= 0 && m.in_dead[di] == 0 && m.in_op[di] == MOP_CONST_I64 {
                    res.vreg_loc[vreg] = -1
                    res.vreg_spill_off[vreg] = 0
                } else if di >= 0 && m.in_dead[di] == 0 && m.in_op[di] == MOP_CONST_F64 && m.in_imm[di] == 0 {
                    res.vreg_loc[vreg] = -1
                    res.vreg_spill_off[vreg] = 0
                    res.vreg_remat_kind[vreg] = 3
                } else if di >= 0 && m.in_dead[di] == 0 && m.in_op[di] == MOP_ALLOCA && m.in_sub[di] <= 16 {
                    res.vreg_loc[vreg] = -1
                    res.vreg_spill_off[vreg] = 0
                    res.vreg_remat_kind[vreg] = 2
                    res.vreg_remat_val[vreg] = res.alloca_off[di]
                } else if color_spills {
                    res.vreg_loc[vreg] = -1
                    res.vreg_spill_off[vreg] = 1 // sentinel: needs colored spill slot
                } else {
                    let ssz = x64_ty_spill_size(res.lv_ty[lv])
                    cur_off = align_up(cur_off + ssz, ssz)
                    res.vreg_loc[vreg] = -spill_slot - 1
                    res.vreg_spill_off[vreg] = -cur_off
                    spill_slot += 1
                }
            }
        } else {
            res.vreg_loc[vreg] = -1
            res.vreg_spill_off[vreg] = 0
            let di = m.vreg_def[vreg]
            if di >= 0 && m.in_dead[di] == 0 && m.in_op[di] == MOP_CONST_F64 && m.in_imm[di] == 0 {
                res.vreg_remat_kind[vreg] = 3
            } else if di >= 0 && m.in_dead[di] == 0 && m.in_op[di] == MOP_ALLOCA && m.in_sub[di] <= 16 {
                res.vreg_remat_kind[vreg] = 2
                res.vreg_remat_val[vreg] = res.alloca_off[di]
            }
        }
        lv += 1
    }

    if color_spills {
        var sp_off = Vec[i64].with_capacity(16)
        var sp_end = Vec[i64].with_capacity(16)
        var sp_sz = Vec[i64].with_capacity(16)
        var gi: i64 = 0
        while gi < res.gpr_order.len() {
            let glv = res.gpr_order[gi]
            let gv = res.lv_to_vreg[glv]
            if res.vreg_spill_off[gv] == 1 {
                cur_off = x64_assign_spill_slot(mut res, glv, gv, mut sp_off, mut sp_end, mut sp_sz, cur_off)
            }
            gi += 1
        }
        var xi: i64 = 0
        while xi < res.xmm_order.len() {
            let xlv = res.xmm_order[xi]
            let xv = res.lv_to_vreg[xlv]
            if res.vreg_spill_off[xv] == 1 {
                cur_off = x64_assign_spill_slot(mut res, xlv, xv, mut sp_off, mut sp_end, mut sp_sz, cur_off)
            }
            xi += 1
        }
        // Fallback safety pass in case any spilled vreg wasn't in gpr_order/xmm_order
        lv = 0
        while lv < n_lv {
            let vreg = res.lv_to_vreg[lv]
            if res.vreg_spill_off[vreg] == 1 {
                let ssz = x64_ty_spill_size(res.lv_ty[lv])
                cur_off = align_up(cur_off + ssz, ssz)
                let idx = sp_off.len()
                sp_off.push(-cur_off)
                sp_end.push(1 << 60)
                sp_sz.push(ssz)
                res.vreg_loc[vreg] = -idx - 1
                res.vreg_spill_off[vreg] = -cur_off
            }
            lv += 1
        }
    }

    if !omit_fp && !push_pop_frame {
        res.frame_size = align_up(cur_off, 16)
    } else {
        res.frame_size = 0
    }
    if prof_en { res.prof_p67_ns += time.now_ns() - tp_p67 }
}

/// Finds a dead physical GPR at the exit of block `rpo_idx` (excluding `RSP`,
/// `SCRATCH_GPR`, `RBP` when framed, `R15` on Darwin, `avoid_reg`, and any
/// unsaved callee-saved GPR). Returns `-1` if none is available.
pub fn x64_ra_find_free_gpr_at_out(ra: RegAllocResult, rpo_idx: i64, avoid_reg: i64, darwin: bool) -> i64 {
    var busy: i64 = (1 << RSP) | (1 << SCRATCH_GPR)
    if !ra.push_pop_frame { busy = busy | (1 << RBP) }
    if darwin { busy = busy | (1 << R15) }
    if avoid_reg >= 0 && avoid_reg < 16 { busy = busy | (1 << avoid_reg) }
    let gw = ra.live_out_words
    if gw > 0 && rpo_idx >= 0 && rpo_idx < ra.cfg_n_rpo {
        let base = rpo_idx * gw
        let n_glv = ra.glv_to_lv.len()
        var w: i64 = 0
        while w < gw {
            var bits_w = ra.live_out[base + w]
            while bits_w != 0 {
                let bit = bits.ctz(bits_w)
                let glv = (w << 6) + bit
                if glv < n_glv {
                    let lv = ra.glv_to_lv[glv]
                    if ra.lv_is_flt[lv] == 0 {
                        let reg = ra.lv_reg[lv]
                        if reg >= 0 && reg < 16 {
                            busy = busy | (1 << reg)
                        }
                    }
                }
                bits_w = bits_w & (bits_w - 1)
            }
            w += 1
        }
    }
    var pi: i64 = 0
    while pi < 8 {
        let cand = gpr_pref_non_call(pi)
        if ((busy >> cand) & 1) == 0 { return cand }
        pi += 1
    }
    var ci: i64 = 0
    let clim = if ra.push_pop_frame { 6 } else { 5 }
    while ci < clim {
        let cand = x64_callee_saved_at(ci)
        if ((ra.used_callee_mask >> cand) & 1) != 0 && ((busy >> cand) & 1) == 0 {
            return cand
        }
        ci += 1
    }
    -1
}

// ===========================================================================
// 5. Parallel-Copy Resolver (`x64_emit_parallel_copies`)
// ===========================================================================

pub struct ParallelCopy {
    pub dst_kind: Vec[i64],
    pub dst_val: Vec[i64],
    pub src_kind: Vec[i64],
    pub src_val: Vec[i64],
    done: Vec[i64],
}

impl ParallelCopy {
    pub fn __drop(mut self) {
        let _dst_kind = mir_take_vec(take self.dst_kind)
        let _dst_val = mir_take_vec(take self.dst_val)
        let _src_kind = mir_take_vec(take self.src_kind)
        let _src_val = mir_take_vec(take self.src_val)
        let _done = mir_take_vec(take self.done)
    }
}

pub fn pc_new() -> ParallelCopy {
    ParallelCopy {
        dst_kind: Vec[i64].with_capacity(16),
        dst_val: Vec[i64].with_capacity(16),
        src_kind: Vec[i64].with_capacity(16),
        src_val: Vec[i64].with_capacity(16),
        done: Vec[i64].with_capacity(16),
    }
}

pub fn pc_clear(mut pc: ParallelCopy) {
    pc.dst_kind.clear()
    pc.dst_val.clear()
    pc.src_kind.clear()
    pc.src_val.clear()
}

pub fn pc_len(pc: ParallelCopy) -> i64 {
    pc.dst_kind.len()
}

pub fn pc_add(mut pc: ParallelCopy, dk: i64, dv: i64, sk: i64, sv: i64) {
    pc.dst_kind.push(dk)
    pc.dst_val.push(dv)
    pc.src_kind.push(sk)
    pc.src_val.push(sv)
}

/// Returns the parallel-copy kind for vreg `v` given `ra` and `m`.
pub fn pc_vreg_kind(m: MirMod, ra: RegAllocResult, v: i64) -> i64 {
    let rk = ra.vreg_remat_kind[v]
    if rk == 1 { return PC_IMM64 }
    if rk == 3 { return PC_FZERO }
    let ty = m.vreg_ty[v]
    let loc = ra.vreg_loc[v]
    if loc >= 0 {
        if ty == MT_V256 { return PC_YMM256 }
        if ty == MT_V128 { return PC_XMM128 }
        if ty == MT_F64 || ty == MT_F32 { return PC_XMM64 }
        return PC_GPR
    }
    if ty == MT_V256 { return PC_MEM_RBP_YMM256 }
    if ty == MT_V128 { return PC_MEM_RBP_XMM128 }
    if ty == MT_F64 || ty == MT_F32 { return PC_MEM_RBP_XMM64 }
    if rk == 2 { return PC_LEA_RBP }
    PC_MEM_RBP_GPR
}

/// Returns the parallel-copy value (reg index, RBP offset, or remat immediate/alloca off) for vreg `v`.
pub fn pc_vreg_val(ra: RegAllocResult, v: i64) -> i64 {
    if ra.vreg_remat_kind[v] == 1 { return ra.vreg_remat_val[v] }
    let loc = ra.vreg_loc[v]
    if loc >= 0 { return loc }
    if ra.vreg_remat_kind[v] != 0 { return ra.vreg_remat_val[v] }
    ra.vreg_spill_off[v]
}

fn pc_is_xmm_reg(k: i64) -> bool {
    k == PC_XMM64 || k == PC_XMM128 || k == PC_YMM256
}

fn pc_is_rbp_mem(k: i64) -> bool {
    k == PC_MEM_RBP_GPR || k == PC_MEM_RBP_XMM64 || k == PC_MEM_RBP_XMM128 || k == PC_MEM_RBP_YMM256
}

fn pc_is_rsp_mem(k: i64) -> bool {
    k == PC_MEM_RSP_GPR || k == PC_MEM_RSP_XMM64 || k == PC_MEM_RSP_XMM128 || k == PC_MEM_RSP_YMM256
}

fn pc_is_gpr_class(k: i64) -> bool {
    k == PC_GPR || k == PC_MEM_RBP_GPR || k == PC_MEM_RSP_GPR || k == PC_IMM64 || k == PC_LEA_RBP
}

fn pc_same_loc(k1: i64, v1: i64, k2: i64, v2: i64) -> bool {
    if k1 == PC_IMM64 || k2 == PC_IMM64 || k1 == PC_LEA_RBP || k2 == PC_LEA_RBP || k1 == PC_FZERO || k2 == PC_FZERO { return false }
    if k1 == PC_GPR && k2 == PC_GPR { return v1 == v2 }
    if pc_is_xmm_reg(k1) && pc_is_xmm_reg(k2) { return v1 == v2 }
    if pc_is_rbp_mem(k1) && pc_is_rbp_mem(k2) { return v1 == v2 }
    if pc_is_rsp_mem(k1) && pc_is_rsp_mem(k2) { return v1 == v2 }
    false
}

// Emits a single atomic move `dk:dv <- sk:sv`.
// `r11_busy`: when true, `R11` holds a live cycle-breaker value, so 64-bit
// mem-to-mem GPR moves use `XMM14` (`movsd_xm`/`movsd_mx`) instead of `R11`!
// XMM/YMM mem-to-mem moves ALWAYS use `XMM14` (never `XMM15`, which is the
// XMM/YMM cycle-breaker register!).
fn emit_one_copy(mut a: X64Asm, dk: i64, dv: i64, sk: i64, sv: i64, r11_busy: bool) {
    if pc_same_loc(dk, dv, sk, sv) { return }

    // --- GPR destination ---
    if dk == PC_GPR {
        if sk == PC_GPR {
            mov_rr(mut a, dv, sv)
        } else if sk == PC_MEM_RBP_GPR {
            mov_rm(mut a, dv, RBP, sv)
        } else if sk == PC_MEM_RSP_GPR {
            mov_rm(mut a, dv, RSP, sv)
        } else if sk == PC_IMM64 {
            mov_ri64(mut a, dv, sv)
        } else if sk == PC_LEA_RBP {
            lea_rm(mut a, dv, RBP, sv)
        }
        return
    }

    // --- GPR 64-bit memory destination ([rbp + dv] or [rsp + dv]) ---
    if dk == PC_MEM_RBP_GPR || dk == PC_MEM_RSP_GPR {
        let dbase = if dk == PC_MEM_RBP_GPR { RBP } else { RSP }
        if sk == PC_GPR {
            mov_mr(mut a, dbase, dv, sv)
        } else if sk == PC_MEM_RBP_GPR || sk == PC_MEM_RSP_GPR {
            let sbase = if sk == PC_MEM_RBP_GPR { RBP } else { RSP }
            if !r11_busy {
                mov_rm(mut a, SCRATCH_GPR, sbase, sv)
                mov_mr(mut a, dbase, dv, SCRATCH_GPR)
            } else {
                // Bitwise-exact 64-bit copy via XMM14 without touching R11!
                vmovsd_xm(mut a, SCRATCH_XMM0, sbase, sv)
                vmovsd_mx(mut a, dbase, dv, SCRATCH_XMM0)
            }
        } else if sk == PC_IMM64 {
            mov_ri64(mut a, SCRATCH_GPR, sv)
            mov_mr(mut a, dbase, dv, SCRATCH_GPR)
        } else if sk == PC_LEA_RBP {
            lea_rm(mut a, SCRATCH_GPR, RBP, sv)
            mov_mr(mut a, dbase, dv, SCRATCH_GPR)
        }
        return
    }

    // --- XMM 64-bit scalar destination ---
    if dk == PC_XMM64 {
        if sk == PC_FZERO {
            vxorpd_128(mut a, dv, dv, dv)
        } else if sk == PC_XMM64 || sk == PC_XMM128 || sk == PC_YMM256 {
            vmovapd_xx(mut a, dv, sv)
        } else if sk == PC_MEM_RBP_XMM64 || sk == PC_MEM_RBP_GPR {
            vmovsd_xm(mut a, dv, RBP, sv)
        } else if sk == PC_MEM_RSP_XMM64 || sk == PC_MEM_RSP_GPR {
            vmovsd_xm(mut a, dv, RSP, sv)
        }
        return
    }

    // --- XMM 64-bit memory destination ---
    if dk == PC_MEM_RBP_XMM64 || dk == PC_MEM_RSP_XMM64 {
        let dbase = if dk == PC_MEM_RBP_XMM64 { RBP } else { RSP }
        if sk == PC_FZERO {
            vxorpd_128(mut a, SCRATCH_XMM0, SCRATCH_XMM0, SCRATCH_XMM0)
            vmovsd_mx(mut a, dbase, dv, SCRATCH_XMM0)
        } else if pc_is_xmm_reg(sk) {
            vmovsd_mx(mut a, dbase, dv, sv)
        } else if pc_is_rbp_mem(sk) || pc_is_rsp_mem(sk) {
            let sbase = if pc_is_rbp_mem(sk) { RBP } else { RSP }
            vmovsd_xm(mut a, SCRATCH_XMM0, sbase, sv)
            vmovsd_mx(mut a, dbase, dv, SCRATCH_XMM0)
        }
        return
    }

    // --- XMM 128-bit vector destination ---
    if dk == PC_XMM128 {
        if pc_is_xmm_reg(sk) {
            vmovdqu_xx(mut a, dv, sv)
        } else if pc_is_rbp_mem(sk) {
            vmovdqu_xm(mut a, dv, RBP, sv)
        } else if pc_is_rsp_mem(sk) {
            vmovdqu_xm(mut a, dv, RSP, sv)
        }
        return
    }

    // --- XMM 128-bit memory destination ---
    if dk == PC_MEM_RBP_XMM128 || dk == PC_MEM_RSP_XMM128 {
        let dbase = if dk == PC_MEM_RBP_XMM128 { RBP } else { RSP }
        if pc_is_xmm_reg(sk) {
            vmovdqu_mx(mut a, dbase, dv, sv)
        } else if pc_is_rbp_mem(sk) || pc_is_rsp_mem(sk) {
            let sbase = if pc_is_rbp_mem(sk) { RBP } else { RSP }
            vmovdqu_xm(mut a, SCRATCH_XMM0, sbase, sv)
            vmovdqu_mx(mut a, dbase, dv, SCRATCH_XMM0)
        }
        return
    }

    // --- YMM 256-bit vector destination ---
    if dk == PC_YMM256 {
        if pc_is_xmm_reg(sk) {
            vmovdqu_yy(mut a, dv, sv)
        } else if pc_is_rbp_mem(sk) {
            vmovdqu_ym(mut a, dv, RBP, sv)
        } else if pc_is_rsp_mem(sk) {
            vmovdqu_ym(mut a, dv, RSP, sv)
        }
        return
    }

    // --- YMM 256-bit memory destination ---
    if dk == PC_MEM_RBP_YMM256 || dk == PC_MEM_RSP_YMM256 {
        let dbase = if dk == PC_MEM_RBP_YMM256 { RBP } else { RSP }
        if pc_is_xmm_reg(sk) {
            vmovdqu_my(mut a, dbase, dv, sv)
        } else if pc_is_rbp_mem(sk) || pc_is_rsp_mem(sk) {
            let sbase = if pc_is_rbp_mem(sk) { RBP } else { RSP }
            vmovdqu_ym(mut a, SCRATCH_XMM0, sbase, sv)
            vmovdqu_my(mut a, dbase, dv, SCRATCH_XMM0)
        }
    }
}

/// Emits an optimal, zero-clobbering sequence of x86_64 moves implementing all
/// parallel assignments in `pc` simultaneously.
///
/// Properly resolves:
///   - Acyclic move chains in topological order (zero extra scratch moves)
///   - Arbitrary register-to-register permutations (e.g. `(rdi, rsi) = (rsi, rdi)`)
///     using `R11` (GPR) and `XMM15` (XMM/YMM) as cycle-breakers
///   - Memory-to-reg, reg-to-mem, and mem-to-mem copies AND memory-to-memory
///     swap cycles without clobbering any cycle-breaker register!
pub fn x64_emit_parallel_copies_mut(mut a: X64Asm, mut pc: ParallelCopy) {
    let n = pc.dst_kind.len()
    if n == 0 { return }
    if n == 1 {
        emit_one_copy(mut a, pc.dst_kind[0], pc.dst_val[0], pc.src_kind[0], pc.src_val[0], false)
        return
    }

    reset_vec_val(mut pc.done, n, 0)
    var remaining: i64 = 0
    var i: i64 = 0
    while i < n {
        if pc_same_loc(pc.dst_kind[i], pc.dst_val[i], pc.src_kind[i], pc.src_val[i]) {
            pc.done[i] = 1
        } else {
            remaining += 1
        }
        i += 1
    }

    while remaining > 0 {
        var ready: i64 = -1
        i = 0
        while i < n {
            if pc.done[i] == 0 {
                let dk = pc.dst_kind[i]
                let dv = pc.dst_val[i]
                var blocked = false
                var j: i64 = 0
                while j < n {
                    if pc.done[j] == 0 && pc_same_loc(dk, dv, pc.src_kind[j], pc.src_val[j]) {
                        blocked = true
                        break
                    }
                    j += 1
                }
                if !blocked {
                    ready = i
                    break
                }
            }
            i += 1
        }

        if ready >= 0 {
            emit_one_copy(
                mut a,
                pc.dst_kind[ready], pc.dst_val[ready],
                pc.src_kind[ready], pc.src_val[ready],
                false,
            )
            pc.done[ready] = 1
            remaining -= 1
            continue
        }

        var c: i64 = 0
        while c < n && pc.done[c] != 0 { c += 1 }
        if c >= n { break }

        let c_dk = pc.dst_kind[c]
        let c_dv = pc.dst_val[c]
        let c_sk = pc.src_kind[c]
        let c_sv = pc.src_val[c]

        var tmp_k: i64 = PC_GPR
        var tmp_v: i64 = SCRATCH_GPR
        var r11_busy = true
        if !pc_is_gpr_class(c_dk) {
            r11_busy = false
            tmp_v = SCRATCH_XMM1
            if c_dk == PC_YMM256 || c_dk == PC_MEM_RBP_YMM256 || c_dk == PC_MEM_RSP_YMM256 {
                tmp_k = PC_YMM256
            } else if c_dk == PC_XMM128 || c_dk == PC_MEM_RBP_XMM128 || c_dk == PC_MEM_RSP_XMM128 {
                tmp_k = PC_XMM128
            } else {
                tmp_k = PC_XMM64
            }
        }

        emit_one_copy(mut a, tmp_k, tmp_v, c_sk, c_sv, false)

        var hole_k = c_sk
        var hole_v = c_sv
        var steps: i64 = 0
        while !pc_same_loc(hole_k, hole_v, c_dk, c_dv) && steps < n {
            steps += 1
            var nxt: i64 = -1
            var k: i64 = 0
            while k < n {
                if pc.done[k] == 0 && k != c && pc_same_loc(pc.dst_kind[k], pc.dst_val[k], hole_k, hole_v) {
                    nxt = k
                    break
                }
                k += 1
            }
            if nxt < 0 { break }
            emit_one_copy(
                mut a,
                pc.dst_kind[nxt], pc.dst_val[nxt],
                pc.src_kind[nxt], pc.src_val[nxt],
                r11_busy,
            )
            pc.done[nxt] = 1
            remaining -= 1
            hole_k = pc.src_kind[nxt]
            hole_v = pc.src_val[nxt]
        }

        emit_one_copy(mut a, c_dk, c_dv, tmp_k, tmp_v, false)
        pc.done[c] = 1
        remaining -= 1
    }
}

pub fn x64_emit_parallel_copies(mut a: X64Asm, pc: ParallelCopy) {
    let n = pc.dst_kind.len()
    if n == 0 { return }
    if n == 1 {
        emit_one_copy(mut a, pc.dst_kind[0], pc.dst_val[0], pc.src_kind[0], pc.src_val[0], false)
        return
    }

    var done = Vec[i64].zeroed(n)
    var remaining: i64 = 0
    var i: i64 = 0
    while i < n {
        if pc_same_loc(pc.dst_kind[i], pc.dst_val[i], pc.src_kind[i], pc.src_val[i]) {
            done[i] = 1
        } else {
            remaining += 1
        }
        i += 1
    }

    while remaining > 0 {
        // Step A: Find any pending copy whose destination is NOT read by any other pending copy
        var ready: i64 = -1
        i = 0
        while i < n {
            if done[i] == 0 {
                let dk = pc.dst_kind[i]
                let dv = pc.dst_val[i]
                var blocked = false
                var j: i64 = 0
                while j < n {
                    if done[j] == 0 && pc_same_loc(dk, dv, pc.src_kind[j], pc.src_val[j]) {
                        blocked = true
                        break
                    }
                    j += 1
                }
                if !blocked {
                    ready = i
                    break
                }
            }
            i += 1
        }

        if ready >= 0 {
            emit_one_copy(
                mut a,
                pc.dst_kind[ready], pc.dst_val[ready],
                pc.src_kind[ready], pc.src_val[ready],
                false,
            )
            done[ready] = 1
            remaining -= 1
            continue
        }

        // Step B: All remaining copies form pure disjoint cycles!
        // Pick the first remaining copy `c`, save `src[c]` into its class's
        // cycle-breaker scratch register (`R11` or `XMM15`), and drain the
        // entire cycle immediately before moving on.
        var c: i64 = 0
        while c < n && done[c] != 0 { c += 1 }
        if c >= n { break }

        let c_dk = pc.dst_kind[c]
        let c_dv = pc.dst_val[c]
        let c_sk = pc.src_kind[c]
        let c_sv = pc.src_val[c]

        var tmp_k: i64 = PC_GPR
        var tmp_v: i64 = SCRATCH_GPR
        var r11_busy = true
        if !pc_is_gpr_class(c_dk) {
            r11_busy = false
            tmp_v = SCRATCH_XMM1
            if c_dk == PC_YMM256 || c_dk == PC_MEM_RBP_YMM256 || c_dk == PC_MEM_RSP_YMM256 {
                tmp_k = PC_YMM256
            } else if c_dk == PC_XMM128 || c_dk == PC_MEM_RBP_XMM128 || c_dk == PC_MEM_RSP_XMM128 {
                tmp_k = PC_XMM128
            } else {
                tmp_k = PC_XMM64
            }
        }

        // Save `src[c]` into `tmp`
        emit_one_copy(mut a, tmp_k, tmp_v, c_sk, c_sv, false)

        // Walk around the cycle filling each freed `hole` until we reach `dst[c]`
        var hole_k = c_sk
        var hole_v = c_sv
        var steps: i64 = 0
        while !pc_same_loc(hole_k, hole_v, c_dk, c_dv) && steps < n {
            steps += 1
            var nxt: i64 = -1
            var k: i64 = 0
            while k < n {
                if done[k] == 0 && k != c && pc_same_loc(pc.dst_kind[k], pc.dst_val[k], hole_k, hole_v) {
                    nxt = k
                    break
                }
                k += 1
            }
            if nxt < 0 { break }
            emit_one_copy(
                mut a,
                pc.dst_kind[nxt], pc.dst_val[nxt],
                pc.src_kind[nxt], pc.src_val[nxt],
                r11_busy,
            )
            done[nxt] = 1
            remaining -= 1
            hole_k = pc.src_kind[nxt]
            hole_v = pc.src_val[nxt]
        }

        // Complete the cycle: write saved `tmp` into `dst[c]`
        emit_one_copy(mut a, c_dk, c_dv, tmp_k, tmp_v, false)
        done[c] = 1
        remaining -= 1
    }
}
