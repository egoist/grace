// x86-64 instruction selection and native code generation for Linux, macOS and Windows.
//
// The selector lowers `MirMod` into `X64Asm` and handles
//   - System V AMD64 ABI prologue/epilogue (frameless leaf `omit_fp` optimization,
//     16-byte stack alignment at every call site, >6 int / >8 float stack args,
//     16-byte aligned loop headers)
//   - Constants, alloca address folding, 2-/3-address integer ALU with immediate
//     folding, signed/unsigned div/rem/mulhi, immediate & variable shifts/rotates,
//     bitops (lzcnt/tzcnt/popcnt/bswap), saturating & overflow-checked arithmetic
//   - Full scalar IEEE-754 `f64`/`f32` math (including FMA3, SSE4.1 rounding,
//     NaN-accurate `ucomisd`/`ucomiss`, F16C half-precision casts)
//   - All 11 memory widths (`MW_I64..MW_V256`), SIB indexed loads/stores/LEA,
//     `rep movsb`/`rep stosb` memcpy/memset & overlap-safe memmove, prefetch
//   - SSA `MOP_PHI` parallel-copy edge lowering with inline critical-edge
//     trampolines and fallthrough elision for `MOP_JMP`/`MOP_BR`/`MOP_BR_ICMP`
//   - Direct, indirect and external calls, including tail jumps when stack arguments fit
//   - Linux x86_64 `MOP_SYSCALL`, hardware atomics (`LOCK XADD/XCHG/CMPXCHG/AND/OR/XOR`),
//     `MOP_FIBER_SWAP`, CRC32C, AES-NI, PCLMULQDQ, SHA-NI, RDTSC, CPUID
//   - Full 128-bit XMM and 256-bit AVX2/FMA3/F16C SIMD (`MOP_VSPLAT..MOP_VSHL`)

use std.str
use std.io
use std.fs
use std.sys
use std.time
use std.sync.{AtomicI64}
use std.collections.{HashMap, StrMap}
use compiler.mir.*
use compiler.par.{par_worker_count, par_run, par_for}
use compiler.x64_enc.*
use compiler.x64_regalloc.*
use compiler.elf_linker.*

// ===========================================================================
// 1. Small Encoding, Type & Constant-Folding Helpers
// ===========================================================================

fn fits_i32(v: i64) -> bool {
    v >= -2147483648 && v <= 2147483647
}

fn align_up(v: i64, align: i64) -> i64 {
    if align <= 1 { return v }
    let rem = v % align
    if rem == 0 { return v }
    v + (align - rem)
}

fn const_i64_val(m: MirMod, v: i64) -> i64 {
    m.in_imm[m.vreg_def[v]]
}

// If `v` is defined by a live `MOP_ALLOCA` in a framed function, returns its
// negative RBP offset (< 0) for direct `[rbp + off + disp]` folding; else 0.
fn try_alloca_rbp_off(m: MirMod, ra: RegAllocResult, v: i64) -> i64 {
    if ra.omit_fp || ra.push_pop_frame || v < 0 || v >= m.vreg_def.len() { return 0 }
    let di = m.vreg_def[v]
    if di < 0 || di >= m.in_op.len() || m.in_dead[di] != 0 { return 0 }
    if m.in_op[di] != MOP_ALLOCA || m.in_sub[di] > 16 { return 0 }
    if di >= ra.alloca_off.len() { return 0 }
    ra.alloca_off[di]
}

fn mir_cc_to_xcc(cc: i64) -> i64 {
    if cc == CC_EQ { return XCC_E }
    if cc == CC_NE { return XCC_NE }
    if cc == CC_SLT { return XCC_L }
    if cc == CC_SLE { return XCC_LE }
    if cc == CC_SGT { return XCC_G }
    if cc == CC_SGE { return XCC_GE }
    if cc == CC_ULT { return XCC_B }
    if cc == CC_ULE { return XCC_BE }
    if cc == CC_UGT { return XCC_A }
    if cc == CC_UGE { return XCC_AE }
    XCC_E
}

fn xcc_invert(xcc: i64) -> i64 {
    xcc ^ 1
}

fn mir_cc_to_vcmp(cc: i64) -> i64 {
    if cc == CC_EQ { return VCMP_EQ_OQ }
    if cc == CC_NE { return VCMP_NEQ_UQ }
    if cc == CC_SLT || cc == CC_ULT { return VCMP_LT_OS }
    if cc == CC_SLE || cc == CC_ULE { return VCMP_LE_OS }
    if cc == CC_SGT || cc == CC_UGT { return VCMP_GT_OS }
    if cc == CC_SGE || cc == CC_UGE { return VCMP_GE_OS }
    VCMP_EQ_OQ
}

fn vsub_is_256(sub: i64) -> bool {
    sub == VSUB_U8X32 || sub == VSUB_I32X8 || sub == VSUB_I64X4 ||
    sub == VSUB_F32X8 || sub == VSUB_F64X4
}

fn vsub_lane_bytes(sub: i64) -> i64 {
    if sub == VSUB_U8X16 || sub == VSUB_U8X32 { return 1 }
    if sub == VSUB_I32X4 || sub == VSUB_I32X8 || sub == VSUB_F32X4 || sub == VSUB_F32X8 { return 4 }
    8
}

fn vsub_is_float(sub: i64) -> bool {
    sub == VSUB_F32X4 || sub == VSUB_F32X8 || sub == VSUB_F64X2 || sub == VSUB_F64X4
}

fn sysv_syscall_arg_reg(idx: i64) -> i64 {
    if idx == 0 { return RDI }
    if idx == 1 { return RSI }
    if idx == 2 { return RDX }
    if idx == 3 { return R10 }
    if idx == 4 { return R8 }
    if idx == 5 { return R9 }
    -1
}

// Intra-function `call rel32` to a local label (patched by `x64_patch_labels`).
fn call_lbl(mut a: X64Asm, lbl: i64) {
    a.code.push(0xE8)
    let pos = a.code.len()
    a.fix_pos.push(pos)
    a.fix_lbl.push(lbl)
    a.fix_is_rel8.push(0)
    a.code.push_u32_le(0)
}

// VEX-encoded VCMPPD (128-bit or 256-bit) using public `vex3` from `x64_enc`.
fn emit_vcmppd(mut a: X64Asm, is_256: bool, dst: i64, s1: i64, s2: i64, pred: i64) {
    let l = if is_256 { 1 } else { 0 }
    vex3(mut a, 1, 1, l, 0, (dst >> 3) & 1, 0, (s2 >> 3) & 1, s1)
    a.code.push(0xC2)
    a.code.push(0xC0 | ((dst & 7) << 3) | (s2 & 7))
    a.code.push(pred & 0x1F)
}

// ===========================================================================
// 2. Operand Load / Store Helpers (Register or Spill Slot)
// ===========================================================================

fn dst_gpr_or(ra: RegAllocResult, v: i64, fallback: i64) -> i64 {
    if v >= 0 && v < ra.vreg_loc.len() && ra.vreg_loc[v] >= 0 {
        return ra.vreg_loc[v]
    }
    fallback
}

fn dst_xmm_or(ra: RegAllocResult, v: i64, fallback: i64) -> i64 {
    if v >= 0 && v < ra.vreg_loc.len() && ra.vreg_loc[v] >= 0 {
        return ra.vreg_loc[v]
    }
    fallback
}

fn load_gpr(mut a: X64Asm, ra: RegAllocResult, v: i64, scratch: i64) -> i64 {
    let loc = ra.vreg_loc[v]
    if loc >= 0 { return loc }
    let rk = ra.vreg_remat_kind[v]
    if rk == 1 {
        mov_ri64(mut a, scratch, ra.vreg_remat_val[v])
        return scratch
    }
    if rk == 2 {
        lea_rm(mut a, scratch, RBP, ra.vreg_remat_val[v])
        return scratch
    }
    mov_rm(mut a, scratch, RBP, ra.vreg_spill_off[v])
    scratch
}

fn load_gpr_into(mut a: X64Asm, ra: RegAllocResult, v: i64, dst_reg: i64) {
    let loc = ra.vreg_loc[v]
    if loc >= 0 {
        if loc != dst_reg {
            mov_rr(mut a, dst_reg, loc)
        }
        return
    }
    let rk = ra.vreg_remat_kind[v]
    if rk == 1 {
        mov_ri64(mut a, dst_reg, ra.vreg_remat_val[v])
        return
    }
    if rk == 2 {
        lea_rm(mut a, dst_reg, RBP, ra.vreg_remat_val[v])
        return
    }
    mov_rm(mut a, dst_reg, RBP, ra.vreg_spill_off[v])
}

fn load_gpr_noflags(mut a: X64Asm, ra: RegAllocResult, v: i64, scratch: i64) -> i64 {
    let loc = ra.vreg_loc[v]
    if loc >= 0 { return loc }
    let rk = ra.vreg_remat_kind[v]
    if rk == 1 {
        mov_ri64_noflags(mut a, scratch, ra.vreg_remat_val[v])
        return scratch
    }
    if rk == 2 {
        lea_rm(mut a, scratch, RBP, ra.vreg_remat_val[v])
        return scratch
    }
    mov_rm(mut a, scratch, RBP, ra.vreg_spill_off[v])
    scratch
}

fn load_gpr_into_noflags(mut a: X64Asm, ra: RegAllocResult, v: i64, dst_reg: i64) {
    let loc = ra.vreg_loc[v]
    if loc >= 0 {
        if loc != dst_reg {
            mov_rr(mut a, dst_reg, loc)
        }
        return
    }
    let rk = ra.vreg_remat_kind[v]
    if rk == 1 {
        mov_ri64_noflags(mut a, dst_reg, ra.vreg_remat_val[v])
        return
    }
    if rk == 2 {
        lea_rm(mut a, dst_reg, RBP, ra.vreg_remat_val[v])
        return
    }
    mov_rm(mut a, dst_reg, RBP, ra.vreg_spill_off[v])
}

fn store_gpr(mut a: X64Asm, ra: RegAllocResult, v: i64, src_reg: i64) {
    if v < 0 { return }
    let loc = ra.vreg_loc[v]
    if loc >= 0 {
        if loc != src_reg {
            mov_rr(mut a, loc, src_reg)
        }
    } else {
        mov_mr(mut a, RBP, ra.vreg_spill_off[v], src_reg)
    }
}

fn load_xmm(mut a: X64Asm, m: MirMod, ra: RegAllocResult, v: i64, scratch: i64) -> i64 {
    let loc = ra.vreg_loc[v]
    if loc >= 0 { return loc }
    if ra.vreg_remat_kind[v] == 3 {
        vxorpd_128(mut a, scratch, scratch, scratch)
        return scratch
    }
    let ty = m.vreg_ty[v]
    let off = ra.vreg_spill_off[v]
    if ty == MT_V256 {
        vmovdqu_ym(mut a, scratch, RBP, off)
    } else if ty == MT_V128 {
        vmovdqu_xm(mut a, scratch, RBP, off)
    } else {
        vmovsd_xm(mut a, scratch, RBP, off)
    }
    scratch
}

fn load_xmm_into(mut a: X64Asm, m: MirMod, ra: RegAllocResult, v: i64, dst_x: i64) {
    let loc = ra.vreg_loc[v]
    let ty = m.vreg_ty[v]
    if loc >= 0 {
        if loc != dst_x {
            if ty == MT_V256 {
                vmovdqu_yy(mut a, dst_x, loc)
            } else if ty == MT_V128 {
                vmovdqu_xx(mut a, dst_x, loc)
            } else {
                vmovapd_xx(mut a, dst_x, loc)
            }
        }
    } else if ra.vreg_remat_kind[v] == 3 {
        vxorpd_128(mut a, dst_x, dst_x, dst_x)
    } else {
        let off = ra.vreg_spill_off[v]
        if ty == MT_V256 {
            vmovdqu_ym(mut a, dst_x, RBP, off)
        } else if ty == MT_V128 {
            vmovdqu_xm(mut a, dst_x, RBP, off)
        } else {
            vmovsd_xm(mut a, dst_x, RBP, off)
        }
    }
}

fn store_xmm(mut a: X64Asm, m: MirMod, ra: RegAllocResult, v: i64, src_x: i64) {
    if v < 0 { return }
    let loc = ra.vreg_loc[v]
    let ty = m.vreg_ty[v]
    if loc >= 0 {
        if loc != src_x {
            if ty == MT_V256 {
                vmovdqu_yy(mut a, loc, src_x)
            } else if ty == MT_V128 {
                vmovdqu_xx(mut a, loc, src_x)
            } else {
                vmovapd_xx(mut a, loc, src_x)
            }
        }
    } else {
        let off = ra.vreg_spill_off[v]
        if ty == MT_V256 {
            vmovdqu_my(mut a, RBP, off, src_x)
        } else if ty == MT_V128 {
            vmovdqu_mx(mut a, RBP, off, src_x)
        } else {
            vmovsd_mx(mut a, RBP, off, src_x)
        }
    }
}

// Picks a temporary GPR distinct from `SCRATCH_GPR`, `RBP`, `RSP`, `ex1`, `ex2`.
fn pick_aux_gpr(ex1: i64, ex2: i64) -> i64 {
    if RAX != ex1 && RAX != ex2 { return RAX }
    if RCX != ex1 && RCX != ex2 { return RCX }
    RDX
}

// ===========================================================================
// 3. Prologue, Epilogue & System V ABI Parameter Unpacking
// ===========================================================================

// Windows grows the committed stack one guard page at a time. Touch every
// page we cross before storing locals or outgoing arguments there. R11 is
// reserved by the allocator and is never an incoming or outgoing argument.
fn emit_stack_reserve(mut a: X64Asm, size: i64) {
    if size <= 0 { return }
    if !a.windows || size < 4096 {
        sub_ri(mut a, RSP, size)
        return
    }
    let pages = size / 4096
    let probe = x64_new_label(mut a)
    if pages > 1 { mov_ri64(mut a, SCRATCH_GPR, pages) }
    x64_bind_label(mut a, probe)
    sub_ri(mut a, RSP, 4096)
    // test dword ptr [rsp], eax reads memory without clobbering any value.
    a.code.push(0x85); a.code.push(0x04); a.code.push(0x24)
    if pages > 1 {
        sub_ri(mut a, SCRATCH_GPR, 1)
        jcc_lbl(mut a, XCC_NE, probe)
    }
    if size % 4096 != 0 {
        sub_ri(mut a, RSP, size % 4096)
        a.code.push(0x85); a.code.push(0x04); a.code.push(0x24)
    }
}

fn find_param_gpr(m: MirMod, fid: i64, v: i64) -> i64 {
    if v < 0 { return -1 }
    let nparams = m.fn_nparams[fid]
    let pbase = m.fn_param_vregs_start[fid]
    var int_idx: i64 = 0
    var pair_spill = false
    var pi: i64 = 0
    while pi < nparams {
        let pv = m.fn_param_vregs[pbase + pi]
        let pty = if pv >= 0 && pv < m.vreg_ty.len() { m.vreg_ty[pv] } else { MT_I64 }
        if !x64_ty_is_xmm(pty) {
            if pair_spill {
                pair_spill = false
            } else if pv >= 0 && m.vreg_def[pv] >= 0 && m.in_sub[m.vreg_def[pv]] != 0 && int_idx == 5 {
                pair_spill = true
            } else {
                if pv == v && int_idx < 6 {
                    return x64_sysv_int_reg(int_idx)
                }
                int_idx += 1
            }
        }
        pi += 1
    }
    -1
}

// If `bb` is a pure immediate/void return (or pure PHI from `from_bb` into
// `hdr_bb` returning a constant), returns 1 for void ret, 2 for const ret
// (writing value into `ra.sw_ret_imm`), or 0 if not pure.
fn sw_check_const_ret(m: MirMod, cbb: i64, from_bb: i64, hdr_bb: i64, mut ra: RegAllocResult) -> i64 {
    let cterm = m.bb_last[cbb]
    if cterm < 0 { return 0 }
    if m.in_op[cterm] == MOP_RET && m.in_b[cterm] < 0 {
        let rv = m.in_a[cterm]
        var ci = m.bb_first[cbb]
        while ci >= 0 && ci != cterm {
            let cop = m.in_op[ci]
            if cop != MOP_CONST_I64 && cop != MOP_NOP { return 0 }
            ci = m.in_next[ci]
        }
        if rv < 0 { return 1 }
        if m.vreg_def[rv] >= 0 && m.in_dead[m.vreg_def[rv]] == 0 {
            let rd = m.vreg_def[rv]
            if m.in_op[rd] == MOP_CONST_I64 {
                ra.sw_ret_imm = m.in_imm[rd]
                return 2
            }
            if hdr_bb >= 0 && m.in_bb[rd] == hdr_bb && m.in_op[rd] == MOP_PHI {
                let st = m.in_aux_start[rd]
                let ln = m.in_aux_len[rd]
                var k: i64 = 0
                while k < ln {
                    if m.aux_a[st + k] == from_bb {
                        let ev = m.aux_b[st + k]
                        if ev >= 0 && m.vreg_def[ev] >= 0 && m.in_dead[m.vreg_def[ev]] == 0 &&
                           m.in_op[m.vreg_def[ev]] == MOP_CONST_I64
                        {
                            ra.sw_ret_imm = m.in_imm[m.vreg_def[ev]]
                            return 2
                        }
                        return 0
                    }
                    k += 1
                }
            }
        }
    }
    0
}

// Attempts to emit a zero-frame tail-call fast path right after Guard 2
// (`RAX` holds non-zero `acc_v`, incoming params still live in RDI..R9) when
// `hdr_bb -> cont_bb` is a self-recursive additive accumulator loop iterating
// set bits (`blsi`/`blsr`) and `RAX` has only a single bit set (`blsr` -> ZF=1).
fn try_emit_single_bit_tailcall(
    mut a: X64Asm,
    m: MirMod,
    fid: i64,
    ra: RegAllocResult,
    other_bb: i64,
    hdr_bb: i64,
    cont_bb: i64,
    acc_v: i64,
    lbl_fn_entry: i64,
) {
    let nparams = m.fn_nparams[fid]
    if nparams <= 0 || nparams > 6 { return }
    let pbase = m.fn_param_vregs_start[fid]
    var pi: i64 = 0
    while pi < nparams {
        let pv = m.fn_param_vregs[pbase + pi]
        if pv < 0 || x64_ty_is_xmm(m.vreg_ty[pv]) { return }
        pi += 1
    }

    // 1. Verify `hdr_bb` has exactly 2 PHIs: `acc_phi` (init 0) and `state_phi` (init `acc_v`)
    let hterm = m.bb_last[hdr_bb]
    if hterm < 0 || m.in_op[hterm] != MOP_BR_ICMP { return }
    var acc_phi: i64 = -1
    var acc_next_v: i64 = -1
    var state_phi: i64 = -1
    var state_next_v: i64 = -1
    var n_phis: i64 = 0
    var hi = m.bb_first[hdr_bb]
    while hi >= 0 && hi != hterm {
        let hop = m.in_op[hi]
        if hop == MOP_PHI {
            n_phis += 1
            if n_phis > 2 { return }
            let pdst = m.in_dst[hi]
            let st = m.in_aux_start[hi]
            let ln = m.in_aux_len[hi]
            var from_other: i64 = -1
            var from_cont: i64 = -1
            var k: i64 = 0
            while k < ln {
                if m.aux_a[st + k] == other_bb { from_other = m.aux_b[st + k] }
                else if m.aux_a[st + k] == cont_bb { from_cont = m.aux_b[st + k] }
                k += 1
            }
            if from_other < 0 || from_cont < 0 { return }
            if from_other == acc_v && state_phi < 0 {
                state_phi = pdst
                state_next_v = from_cont
            } else if is_live_const_i64(m, from_other) && const_i64_val(m, from_other) == 0 && acc_phi < 0 {
                acc_phi = pdst
                acc_next_v = from_cont
            } else {
                return
            }
        } else if hop != MOP_CONST_I64 && hop != MOP_NOP {
            return
        }
        hi = m.in_next[hi]
    }
    if n_phis != 2 || acc_phi < 0 || state_phi < 0 { return }

    // 2. Verify `cont_bb` starts with `bit_v = state_phi & (-state_phi)` and
    //    `state_next_v = state_phi ^ bit_v` (or `state_phi - bit_v`), followed by
    //    pure ALU ops, a single self-call `@fid`, `acc_next_v = acc_phi + call_res`, `jmp hdr_bb`.
    let cterm = m.bb_last[cont_bb]
    if cterm < 0 || m.in_op[cterm] != MOP_JMP || m.in_imm[cterm] != hdr_bb { return }
    let i0 = m.bb_first[cont_bb]
    if i0 < 0 || m.in_op[i0] != MOP_NEG || m.in_a[i0] != state_phi { return }
    let neg_v = m.in_dst[i0]
    let i1 = m.in_next[i0]
    if i1 < 0 || m.in_op[i1] != MOP_AND ||
       !((m.in_a[i1] == state_phi && m.in_b[i1] == neg_v) ||
         (m.in_a[i1] == neg_v && m.in_b[i1] == state_phi))
    {
        return
    }
    let bit_v = m.in_dst[i1]
    let i2 = m.in_next[i1]
    if i2 < 0 || m.in_dst[i2] != state_next_v { return }
    let op2 = m.in_op[i2]
    let is_blsr =
        (op2 == MOP_XOR && ((m.in_a[i2] == state_phi && m.in_b[i2] == bit_v) ||
                            (m.in_a[i2] == bit_v && m.in_b[i2] == state_phi))) ||
        (op2 == MOP_SUB && m.in_a[i2] == state_phi && m.in_b[i2] == bit_v)
    if !is_blsr { return }

    // Find self-call and trailing `acc_next = add(acc_phi, call_res)`
    var call_iid: i64 = -1
    var n_alu: i64 = 0
    var scan = m.in_next[i2]
    while scan >= 0 && scan != cterm {
        let sop = m.in_op[scan]
        if sop == MOP_CALL && m.in_imm[scan] == fid && call_iid < 0 {
            call_iid = scan
            break
        }
        if sop == MOP_CONST_I64 || sop == MOP_NOP {
            scan = m.in_next[scan]
            continue
        }
        if sop != MOP_OR && sop != MOP_AND && sop != MOP_XOR && sop != MOP_ADD &&
           sop != MOP_SUB && sop != MOP_SHL && sop != MOP_LSHR && sop != MOP_ASHR
        {
            return
        }
        n_alu += 1
        if n_alu > 12 { return }
        scan = m.in_next[scan]
    }
    if call_iid < 0 || m.in_aux_len[call_iid] != nparams { return }
    let call_res = m.in_dst[call_iid]
    let add_iid = m.in_next[call_iid]
    if add_iid < 0 || m.in_next[add_iid] != cterm || m.in_op[add_iid] != MOP_ADD ||
       m.in_dst[add_iid] != acc_next_v ||
       !((m.in_a[add_iid] == acc_phi && m.in_b[add_iid] == call_res) ||
         (m.in_a[add_iid] == call_res && m.in_b[add_iid] == acc_phi))
    {
        return
    }

    // 3. Verify each call arg `j` is either unchanged `param[j]` or an independent
    //    linear ALU chain starting at `param[j]` reading only `bit_v` (RAX),
    //    immediates, or unmodified params!
    let ast = m.in_aux_start[call_iid]
    var mod_mask: i64 = 0
    var j: i64 = 0
    while j < nparams {
        let av = m.aux_a[ast + j]
        if av != m.fn_param_vregs[pbase + j] {
            mod_mask = mod_mask | (1 << j)
        }
        j += 1
    }

    // Validate each modified arg chain backwards from `av` to `param[j]`
    j = 0
    while j < nparams {
        let av = m.aux_a[ast + j]
        let pj = m.fn_param_vregs[pbase + j]
        if av != pj {
            var cur = av
            var depth: i64 = 0
            while cur != pj {
                depth += 1
                if depth > 6 { return }
                let di = m.vreg_def[cur]
                if di < 0 || m.in_bb[di] != cont_bb { return }
                let dop = m.in_op[di]
                if dop != MOP_OR && dop != MOP_AND && dop != MOP_XOR && dop != MOP_ADD &&
                   dop != MOP_SUB && dop != MOP_SHL && dop != MOP_LSHR && dop != MOP_ASHR
                {
                    return
                }
                let da = m.in_a[di]
                let db = m.in_b[di]
                var b_ok = false
                if db == bit_v { b_ok = true }
                else if (dop == MOP_SHL || dop == MOP_LSHR || dop == MOP_ASHR) && is_live_const_i64(m, db) { b_ok = true }
                else if dop != MOP_SHL && dop != MOP_LSHR && dop != MOP_ASHR && x64_imm_operand(m, dop, da, db) == 2 { b_ok = true }
                else {
                    let pr = find_param_gpr(m, fid, db)
                    if pr >= 0 {
                        var pk: i64 = 0
                        while pk < nparams {
                            if m.fn_param_vregs[pbase + pk] == db && ((mod_mask >> pk) & 1) == 0 {
                                b_ok = true
                                break
                            }
                            pk += 1
                        }
                    }
                }
                if !b_ok { return }
                cur = da
            }
        }
        j += 1
    }

    // 4. Emit `blsr r11, rax; jne .Lmulti` + direct register-in-place tail-call `jmp .Lentry`!
    let lbl_multi = x64_new_label(mut a)
    blsr_rr(mut a, SCRATCH_GPR, RAX)
    jcc_lbl_rel8(mut a, XCC_NE, lbl_multi)

    var chain_buf = Vec[i64].with_capacity(8)
    j = 0
    while j < nparams {
        let av = m.aux_a[ast + j]
        let pj = m.fn_param_vregs[pbase + j]
        if av != pj {
            let dst_r = x64_sysv_int_reg(j)
            chain_buf.clear()
            var cur = av
            while cur != pj {
                let di = m.vreg_def[cur]
                chain_buf.push(di)
                cur = m.in_a[di]
            }
            var ci = chain_buf.len() - 1
            while ci >= 0 {
                let di = chain_buf[ci]
                let dop = m.in_op[di]
                let db = m.in_b[di]
                if dop == MOP_SHL {
                    shl_ri(mut a, dst_r, const_i64_val(m, db) & 63)
                } else if dop == MOP_LSHR {
                    shr_ri(mut a, dst_r, const_i64_val(m, db) & 63)
                } else if dop == MOP_ASHR {
                    sar_ri(mut a, dst_r, const_i64_val(m, db) & 63)
                } else if db == bit_v {
                    emit_gpr_binop_rr(mut a, dop, dst_r, RAX)
                } else {
                    let pr = find_param_gpr(m, fid, db)
                    if pr >= 0 {
                        emit_gpr_binop_rr(mut a, dop, dst_r, pr)
                    } else {
                        emit_gpr_binop_ri(mut a, dop, dst_r, const_i64_val(m, db))
                    }
                }
                ci -= 1
            }
        }
        j += 1
    }
    jmp_lbl(mut a, lbl_fn_entry)
    x64_bind_label(mut a, lbl_multi)
}

// Second-stage shrink-wrap: checks whether `other_bb` evaluates a short pure
// integer ALU chain over incoming GPR params into `RAX` and branches (directly
// or via a pure `PHI + BR_ICMP` header) to a pure constant/void early return,
// WITHOUT modifying any incoming argument register (RDI..R9).
fn try_emit_shrinkwrap_second_guard(
    mut a: X64Asm,
    m: MirMod,
    fid: i64,
    other_bb: i64,
    lbl_fn_entry: i64,
    mut ra: RegAllocResult,
) {
    let oterm = m.bb_last[other_bb]
    if oterm < 0 { return }
    let oop = m.in_op[oterm]
    if oop != MOP_JMP && oop != MOP_BR_ICMP { return }

    var acc_v: i64 = -1
    var n_ops: i64 = 0
    var inter_single_use = true
    var other_no_reg_const = true
    var scan = m.bb_first[other_bb]
    while scan >= 0 && scan != oterm {
        let sop = m.in_op[scan]
        if sop == MOP_CONST_I64 || sop == MOP_NOP {
            if sop == MOP_CONST_I64 && m.in_dst[scan] >= 0 && ra.vreg_loc[m.in_dst[scan]] >= 0 {
                other_no_reg_const = false
            }
            scan = m.in_next[scan]
            continue
        }
        if n_ops >= 6 { return }
        if sop != MOP_OR && sop != MOP_AND && sop != MOP_XOR && sop != MOP_ADD && sop != MOP_SUB {
            return
        }
        let sdst = m.in_dst[scan]
        let sa = m.in_a[scan]
        let sb = m.in_b[scan]
        if sdst < 0 { return }
        if acc_v < 0 {
            if find_param_gpr(m, fid, sa) < 0 { return }
            if find_param_gpr(m, fid, sb) < 0 && x64_imm_operand(m, sop, sa, sb) != 2 { return }
        } else {
            if ra.vreg_uses[acc_v] != 1 { inter_single_use = false }
            let a_is_acc = sa == acc_v
            let b_is_acc = sb == acc_v
            if !a_is_acc && !b_is_acc { return }
            let other_op = if a_is_acc { sb } else { sa }
            let other_ok = find_param_gpr(m, fid, other_op) >= 0 ||
                (a_is_acc && x64_imm_operand(m, sop, sa, sb) == 2) ||
                (b_is_acc && sop != MOP_SUB && x64_imm_operand(m, sop, sa, sb) == 1)
            if !other_ok { return }
        }
        acc_v = sdst
        n_ops += 1
        scan = m.in_next[scan]
    }
    if acc_v < 0 { return }

    var br_bb = other_bb
    var bterm = oterm
    var via_hdr = false
    if oop == MOP_JMP {
        let hdr = m.in_imm[oterm]
        let hterm = m.bb_last[hdr]
        if hterm < 0 || m.in_op[hterm] != MOP_BR_ICMP { return }
        var hs = m.bb_first[hdr]
        while hs >= 0 && hs != hterm {
            let hop = m.in_op[hs]
            if hop != MOP_PHI && hop != MOP_CONST_I64 && hop != MOP_NOP { return }
            if hop == MOP_CONST_I64 && m.in_dst[hs] >= 0 && ra.vreg_loc[m.in_dst[hs]] >= 0 {
                other_no_reg_const = false
            }
            hs = m.in_next[hs]
        }
        br_bb = hdr
        bterm = hterm
        via_hdr = true
    }

    var va = m.in_a[bterm]
    var vb = m.in_b[bterm]
    var cc = m.in_sub[bterm]
    let tbb = mir_unpack_true_bb(m.in_imm[bterm])
    let fbb = mir_unpack_false_bb(m.in_imm[bterm])
    if tbb == fbb { return }

    var imm: i64 = 0
    if x64_imm_operand(m, MOP_ICMP, va, vb) == 2 {
        imm = const_i64_val(m, vb)
    } else if x64_imm_operand(m, MOP_ICMP, va, vb) == 1 {
        imm = const_i64_val(m, va)
        va = vb
        cc = mir_cc_swap(cc)
    } else {
        return
    }
    if via_hdr && va >= 0 && m.vreg_def[va] >= 0 {
        let da = m.vreg_def[va]
        if m.in_bb[da] == br_bb && m.in_op[da] == MOP_PHI {
            let st = m.in_aux_start[da]
            let ln = m.in_aux_len[da]
            var ev: i64 = -1
            var k: i64 = 0
            while k < ln {
                if m.aux_a[st + k] == other_bb { ev = m.aux_b[st + k]; break }
                k += 1
            }
            if ev < 0 { return }
            va = ev
        }
    }
    if va != acc_v { return }

    var fast_xcc = mir_cc_to_xcc(cc)
    var cont_bb = fbb
    var rkind = sw_check_const_ret(m, tbb, other_bb, if via_hdr { br_bb } else { -1 }, mut ra)
    if rkind == 0 {
        rkind = sw_check_const_ret(m, fbb, other_bb, if via_hdr { br_bb } else { -1 }, mut ra)
        fast_xcc = xcc_invert(fast_xcc)
        cont_bb = tbb
    }
    if rkind == 0 { return }

    // Emit pure evaluation strictly into RAX (preserving RDI..R9 untouched!)
    var cur_v: i64 = -1
    var last_op: i64 = MOP_NOP
    scan = m.bb_first[other_bb]
    while scan >= 0 && scan != oterm {
        let sop = m.in_op[scan]
        if sop == MOP_CONST_I64 || sop == MOP_NOP {
            scan = m.in_next[scan]
            continue
        }
        let sa = m.in_a[scan]
        let sb = m.in_b[scan]
        if cur_v < 0 {
            mov_rr(mut a, RAX, find_param_gpr(m, fid, sa))
            let br = find_param_gpr(m, fid, sb)
            if br >= 0 {
                emit_gpr_binop_rr(mut a, sop, RAX, br)
            } else {
                emit_gpr_binop_ri(mut a, sop, RAX, const_i64_val(m, sb))
            }
        } else if sa == cur_v {
            let br = find_param_gpr(m, fid, sb)
            if br >= 0 {
                emit_gpr_binop_rr(mut a, sop, RAX, br)
            } else {
                emit_gpr_binop_ri(mut a, sop, RAX, const_i64_val(m, sb))
            }
        } else {
            let ar = find_param_gpr(m, fid, sa)
            if sop == MOP_SUB {
                neg_r(mut a, RAX)
                add_rr(mut a, RAX, ar)
            } else if ar >= 0 {
                emit_gpr_binop_rr(mut a, sop, RAX, ar)
            } else {
                emit_gpr_binop_ri(mut a, sop, RAX, const_i64_val(m, sa))
            }
        }
        cur_v = m.in_dst[scan]
        last_op = sop
        scan = m.in_next[scan]
    }

    let lbl_slow2 = x64_new_label(mut a)
    if imm == 0 {
        let flags_ready = last_op == MOP_OR || last_op == MOP_AND || last_op == MOP_XOR ||
            fast_xcc == XCC_E || fast_xcc == XCC_NE
        if !flags_ready {
            test_rr(mut a, RAX, RAX)
        }
    } else {
        cmp_ri(mut a, RAX, imm)
    }
    jcc_lbl_rel8(mut a, xcc_invert(fast_xcc), lbl_slow2)
    if rkind == 2 {
        if !(imm == 0 && fast_xcc == XCC_E && ra.sw_ret_imm == 0) {
            mov_ri64(mut a, RAX, ra.sw_ret_imm)
        }
    }
    ret(mut a)
    x64_bind_label(mut a, lbl_slow2)

    // Record bypass straight into `cont_bb` when `other_bb`'s values are only used here
    // and neither `entry` nor `other_bb`/`hdr_bb` has register-allocated constants!
    if ra.sw_skip_entry_to == other_bb && other_no_reg_const &&
       inter_single_use && ra.vreg_uses[acc_v] == 1 &&
       !phi_edge_needs_copy(m, ra, ra.rpo[0], other_bb)
    {
        if via_hdr && imm == 0 && fast_xcc == XCC_E {
            try_emit_single_bit_tailcall(mut a, m, fid, ra, other_bb, br_bb, cont_bb, acc_v, lbl_fn_entry)
        }
        let cr = ra.bb_rpo[cont_bb] - 1
        if cr > 0 && ra.bb_skipped[cr] == 0 {
            ra.sw_skip_entry_to = cont_bb
            ra.sw_acc_vreg = acc_v
            ra.sw_other_bb = other_bb
            ra.sw_hdr_bb = if via_hdr { br_bb } else { -1 }
        }
    }
}

fn try_emit_shrinkwrap_fast_ret(mut a: X64Asm, m: MirMod, fid: i64, mut ra: RegAllocResult) {
    ra.sw_skip_entry_to = -1
    ra.sw_acc_vreg = -1
    ra.sw_other_bb = -1
    ra.sw_hdr_bb = -1
    if ra.omit_fp || ra.cfg_n_rpo < 2 || ra.cfg_pred_len[0] != 0 { return }
    let lbl_fn_entry = x64_new_label(mut a)
    x64_bind_label(mut a, lbl_fn_entry)
    let ret_ty = m.fn_ret_ty[fid]
    if x64_ty_is_xmm(ret_ty) { return }
    let entry = ra.rpo[0]
    var br_bb = entry
    var term = m.bb_last[entry]
    var via_hdr = false
    if term < 0 { return }
    // Ensure entry block has ONLY MOP_ARG / MOP_CONST_I64 before its terminator
    var entry_no_reg_const = true
    var scan = m.bb_first[entry]
    while scan >= 0 && scan != term {
        let sop = m.in_op[scan]
        if sop != MOP_ARG && sop != MOP_CONST_I64 && sop != MOP_NOP { return }
        if sop == MOP_CONST_I64 && m.in_dst[scan] >= 0 && ra.vreg_loc[m.in_dst[scan]] >= 0 {
            entry_no_reg_const = false
        }
        scan = m.in_next[scan]
    }
    // Also peek through `entry -> jmp hdr_bb` (e.g., post-TCO / post-accum-TCO loop header!)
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
    // Match `val <cc> const_imm32` OR `arg_a <cc> arg_b`!
    var cmp_reg2: i64 = -1
    var imm: i64 = 0
    if x64_imm_operand(m, MOP_ICMP, va, vb) == 2 {
        imm = const_i64_val(m, vb)
    } else if x64_imm_operand(m, MOP_ICMP, va, vb) == 1 {
        imm = const_i64_val(m, va)
        va = vb
        cc = mir_cc_swap(cc)
    } else {
        if via_hdr && vb >= 0 && m.vreg_def[vb] >= 0 {
            let db = m.vreg_def[vb]
            if m.in_bb[db] == br_bb && m.in_op[db] == MOP_PHI {
                let st = m.in_aux_start[db]
                let ln = m.in_aux_len[db]
                var ev: i64 = -1
                var k: i64 = 0
                while k < ln {
                    if m.aux_a[st + k] == entry { ev = m.aux_b[st + k]; break }
                    k += 1
                }
                if ev < 0 { return }
                vb = ev
            }
        }
        cmp_reg2 = find_param_gpr(m, fid, vb)
        if cmp_reg2 < 0 { return }
    }
    // If comparing a PHI in `hdr`, resolve its incoming value from `entry`
    if via_hdr && va >= 0 && m.vreg_def[va] >= 0 {
        let da = m.vreg_def[va]
        if m.in_bb[da] == br_bb && m.in_op[da] == MOP_PHI {
            let st = m.in_aux_start[da]
            let ln = m.in_aux_len[da]
            var ev: i64 = -1
            var k: i64 = 0
            while k < ln {
                if m.aux_a[st + k] == entry { ev = m.aux_b[st + k]; break }
                k += 1
            }
            if ev < 0 { return }
            va = ev
        }
    }
    let arg_reg = find_param_gpr(m, fid, va)
    if arg_reg < 0 { return }

    // Check if `tbb` (or `fbb`) is a pure immediate/void early return block
    // (including post-accum-TCO `ret (add acc_phi_0, const_c)`)
    var fast_xcc = mir_cc_to_xcc(cc)
    var found = false
    var ret_has_val = false
    var ret_imm: i64 = 0
    var other_bb: i64 = -1
    var side: i64 = 0
    while side < 2 && !found {
        let cbb = if side == 0 { tbb } else { fbb }
        let obb = if side == 0 { fbb } else { tbb }
        let cterm = m.bb_last[cbb]
        if cterm >= 0 && m.in_op[cterm] == MOP_RET && m.in_b[cterm] < 0 {
            let rv = m.in_a[cterm]
            var pure_ret = true
            var add_iid: i64 = -1
            var ci = m.bb_first[cbb]
            while ci >= 0 && ci != cterm {
                let cop = m.in_op[ci]
                if cop == MOP_CONST_I64 || cop == MOP_NOP {
                    // ok
                } else if via_hdr && cop == MOP_ADD && m.in_dst[ci] == rv && add_iid < 0 {
                    add_iid = ci
                } else {
                    pure_ret = false
                    break
                }
                ci = m.in_next[ci]
            }
            if pure_ret {
                if rv < 0 && add_iid < 0 {
                    found = true
                    ret_has_val = false
                    other_bb = obb
                    fast_xcc = if side == 0 { mir_cc_to_xcc(cc) } else { xcc_invert(mir_cc_to_xcc(cc)) }
                } else if add_iid < 0 && rv >= 0 && m.vreg_def[rv] >= 0 &&
                          m.in_dead[m.vreg_def[rv]] == 0 && m.in_op[m.vreg_def[rv]] == MOP_CONST_I64
                {
                    found = true
                    ret_has_val = true
                    ret_imm = m.in_imm[m.vreg_def[rv]]
                    other_bb = obb
                    fast_xcc = if side == 0 { mir_cc_to_xcc(cc) } else { xcc_invert(mir_cc_to_xcc(cc)) }
                } else if add_iid >= 0 {
                    let aa = m.in_a[add_iid]
                    let ab = m.in_b[add_iid]
                    var ok_a = false
                    var val_a: i64 = 0
                    var ok_b = false
                    var val_b: i64 = 0
                    if aa >= 0 && m.vreg_def[aa] >= 0 {
                        let d0 = m.vreg_def[aa]
                        if m.in_op[d0] == MOP_CONST_I64 { ok_a = true; val_a = m.in_imm[d0] }
                        else if m.in_bb[d0] == br_bb && m.in_op[d0] == MOP_PHI {
                            let st = m.in_aux_start[d0]
                            let ln = m.in_aux_len[d0]
                            var k: i64 = 0
                            while k < ln {
                                if m.aux_a[st + k] == entry {
                                    let ev = m.aux_b[st + k]
                                    if ev >= 0 && m.vreg_def[ev] >= 0 && m.in_op[m.vreg_def[ev]] == MOP_CONST_I64 {
                                        ok_a = true
                                        val_a = m.in_imm[m.vreg_def[ev]]
                                    }
                                    break
                                }
                                k += 1
                            }
                        }
                    }
                    if ab >= 0 && m.vreg_def[ab] >= 0 {
                        let d1 = m.vreg_def[ab]
                        if m.in_op[d1] == MOP_CONST_I64 { ok_b = true; val_b = m.in_imm[d1] }
                        else if m.in_bb[d1] == br_bb && m.in_op[d1] == MOP_PHI {
                            let st = m.in_aux_start[d1]
                            let ln = m.in_aux_len[d1]
                            var k: i64 = 0
                            while k < ln {
                                if m.aux_a[st + k] == entry {
                                    let ev = m.aux_b[st + k]
                                    if ev >= 0 && m.vreg_def[ev] >= 0 && m.in_op[m.vreg_def[ev]] == MOP_CONST_I64 {
                                        ok_b = true
                                        val_b = m.in_imm[m.vreg_def[ev]]
                                    }
                                    break
                                }
                                k += 1
                            }
                        }
                    }
                    if ok_a && ok_b {
                        found = true
                        ret_has_val = true
                        ret_imm = val_a + val_b
                        other_bb = obb
                        fast_xcc = if side == 0 { mir_cc_to_xcc(cc) } else { xcc_invert(mir_cc_to_xcc(cc)) }
                    }
                }
            }
        } else if cterm >= 0 && m.in_op[cterm] == MOP_JMP {
            var pure_jmp = true
            var ci = m.bb_first[cbb]
            while ci >= 0 && ci != cterm {
                let cop = m.in_op[ci]
                if cop != MOP_CONST_I64 && cop != MOP_NOP {
                    pure_jmp = false
                    break
                }
                ci = m.in_next[ci]
            }
            if pure_jmp {
                let jbb = m.in_imm[cterm]
                let jterm = m.bb_last[jbb]
                if jterm >= 0 && m.in_op[jterm] == MOP_RET && m.in_b[jterm] < 0 {
                    var pure_jret = true
                    var ji = m.bb_first[jbb]
                    while ji >= 0 && ji != jterm {
                        let jop = m.in_op[ji]
                        if jop != MOP_PHI && jop != MOP_CONST_I64 && jop != MOP_NOP {
                            pure_jret = false
                            break
                        }
                        ji = m.in_next[ji]
                    }
                    if pure_jret {
                        let jrv = m.in_a[jterm]
                        if jrv < 0 {
                            found = true
                            ret_has_val = false
                            other_bb = obb
                            fast_xcc = if side == 0 { mir_cc_to_xcc(cc) } else { xcc_invert(mir_cc_to_xcc(cc)) }
                        } else if m.vreg_def[jrv] >= 0 && m.in_dead[m.vreg_def[jrv]] == 0 {
                            let jd = m.vreg_def[jrv]
                            if m.in_op[jd] == MOP_CONST_I64 {
                                found = true
                                ret_has_val = true
                                ret_imm = m.in_imm[jd]
                                other_bb = obb
                                fast_xcc = if side == 0 { mir_cc_to_xcc(cc) } else { xcc_invert(mir_cc_to_xcc(cc)) }
                            } else if m.in_bb[jd] == jbb && m.in_op[jd] == MOP_PHI {
                                let st = m.in_aux_start[jd]
                                let ln = m.in_aux_len[jd]
                                var k: i64 = 0
                                while k < ln {
                                    if m.aux_a[st + k] == cbb {
                                        let ev = m.aux_b[st + k]
                                        if ev >= 0 && m.vreg_def[ev] >= 0 && m.in_dead[m.vreg_def[ev]] == 0 &&
                                           m.in_op[m.vreg_def[ev]] == MOP_CONST_I64
                                        {
                                            found = true
                                            ret_has_val = true
                                            ret_imm = m.in_imm[m.vreg_def[ev]]
                                            other_bb = obb
                                            fast_xcc = if side == 0 { mir_cc_to_xcc(cc) } else { xcc_invert(mir_cc_to_xcc(cc)) }
                                        }
                                        break
                                    }
                                    k += 1
                                }
                            }
                        }
                    }
                }
            }
        }
        side += 1
    }
    if !found { return }

    let lbl_slow = x64_new_label(mut a)
    if cmp_reg2 >= 0 {
        cmp_rr(mut a, arg_reg, cmp_reg2)
    } else if imm == 0 {
        test_rr(mut a, arg_reg, arg_reg)
    } else {
        cmp_ri(mut a, arg_reg, imm)
    }
    jcc_lbl_rel8(mut a, xcc_invert(fast_xcc), lbl_slow)
    if ret_has_val {
        mov_ri64(mut a, RAX, ret_imm)
    }
    ret(mut a)
    x64_bind_label(mut a, lbl_slow)
    if !via_hdr && other_bb >= 0 {
        let or_idx = ra.bb_rpo[other_bb] - 1
        if entry_no_reg_const && or_idx > 0 && ra.bb_skipped[or_idx] == 0 {
            ra.sw_skip_entry_to = other_bb
        }
        try_emit_shrinkwrap_second_guard(mut a, m, fid, other_bb, lbl_fn_entry, mut ra)
    }
}

fn x64_find_darwin_tls_fn(m: MirMod) -> i64 {
    var i: i64 = 0
    while i < m.fn_names.len() {
        let nm = m.fn_names.get(i)
        if str.eq(nm, "grace_darwin_tls_get") || str.ends_with(nm, "__grace_darwin_tls_get") {
            return i
        }
        i += 1
    }
    -1
}

fn x64_fn_needs_darwin_tls(a: X64Asm, m: MirMod, fid: i64) -> bool {
    a.darwin && a.darwin_tls_fn >= 0 && fid != a.darwin_tls_fn &&
        fid < m.fn_flags.len() && (m.fn_flags[fid] & (MF_C_ABI | MF_EXPORT)) != 0 &&
        (fid >= m.fn_names.len() || !str.eq(m.fn_names.get(fid), "main"))
}

fn x64_sse_movups_rsp(mut a: X64Asm, reg: i64, disp: i64, load: bool) {
    a.code.push(0x0f)
    a.code.push(if load { 0x10 } else { 0x11 })
    a.code.push(0x84 | ((reg & 7) << 3))
    a.code.push(0x24)
    a.code.push_u32_le(disp)
}

fn emit_prologue(mut a: X64Asm, m: MirMod, fid: i64, mut ra: RegAllocResult) {
    let restore_tls = x64_fn_needs_darwin_tls(a, m, fid)
    if !restore_tls {
        try_emit_shrinkwrap_fast_ret(mut a, m, fid, mut ra)
    }
    if ra.push_pop_frame {
        var n_pushed: i64 = 0
        var ci: i64 = 0
        while ci < 6 {
            let creg = x64_callee_saved_at(ci)
            if ((ra.used_callee_mask >> creg) & 1) != 0 {
                push_r(mut a, creg)
                n_pushed += 1
            }
            ci += 1
        }
        if ra.has_calls && (n_pushed & 1) == 0 {
            sub_ri(mut a, RSP, 8)
        }
    } else if !ra.omit_fp {
        push_r(mut a, RBP)
        mov_rr(mut a, RBP, RSP)
        // Save actually-used callee-saved GPRs via compact push (landing at [rbp-8], [rbp-16], ...)
        var saved_bytes: i64 = 0
        var ci: i64 = 0
        while ci < 5 {
            let creg = x64_callee_saved_at(ci)
            if ((ra.used_callee_mask >> creg) & 1) != 0 {
                push_r(mut a, creg)
                saved_bytes += 8
            }
            ci += 1
        }
        emit_stack_reserve(mut a, ra.frame_size - saved_bytes)
        if ra.jtab_hoist_reg >= 0 && ra.jtab_hoist_off != 0 {
            mov_mr(mut a, RBP, ra.jtab_hoist_off, ra.jtab_hoist_reg)
        }
    }

    // On Darwin x64, C code may reuse callee-saved R15 before invoking a Grace callback.
    // R15 was already pushed by the RBP prologue above; reload Grace's thread pointer via
    // pthread_getspecific without disturbing any incoming SysV argument registers.
    if restore_tls {
        sub_ri(mut a, RSP, 192)
        mov_mr(mut a, RSP, 0, RDI)
        mov_mr(mut a, RSP, 8, RSI)
        mov_mr(mut a, RSP, 16, RDX)
        mov_mr(mut a, RSP, 24, RCX)
        mov_mr(mut a, RSP, 32, R8)
        mov_mr(mut a, RSP, 40, R9)
        mov_mr(mut a, RSP, 48, RAX)
        var xi: i64 = 0
        while xi < 8 {
            x64_sse_movups_rsp(mut a, xi, 64 + xi * 16, false)
            xi += 1
        }
        call_fn(mut a, a.darwin_tls_fn)
        a.code.push(0x48); a.code.push(0x85); a.code.push(0xC0) // test rax, rax
        a.code.push(0x74); a.code.push(0x03)                   // jz +3
        a.code.push(0x49); a.code.push(0x89); a.code.push(0xC7) // mov r15, rax
        xi = 0
        while xi < 8 {
            x64_sse_movups_rsp(mut a, xi, 64 + xi * 16, true)
            xi += 1
        }
        mov_rm(mut a, RDI, RSP, 0)
        mov_rm(mut a, RSI, RSP, 8)
        mov_rm(mut a, RDX, RSP, 16)
        mov_rm(mut a, RCX, RSP, 24)
        mov_rm(mut a, R8, RSP, 32)
        mov_rm(mut a, R9, RSP, 40)
        mov_rm(mut a, RAX, RSP, 48)
        add_ri(mut a, RSP, 192)
    }

    // Move all incoming System V AMD64 parameters into their allocated locations
    // via a single zero-clobbering parallel copy!
    var pc_writes_rax = false
    let nparams = m.fn_nparams[fid]
    if nparams > 0 {
        let pbase = m.fn_param_vregs_start[fid]
        pc_clear(mut ra.pc)
        var int_idx: i64 = 0
        var flt_idx: i64 = 0
        var stk_off: i64 = 0
        var pair_spill = false
        var pi: i64 = 0
        while pi < nparams {
            let pv = m.fn_param_vregs[pbase + pi]
            var ty = MT_I64
            if pv >= 0 && pv < m.vreg_ty.len() {
                ty = m.vreg_ty[pv]
            }
            var sk: i64 = PC_GPR
            var sv: i64 = 0
            if x64_ty_is_xmm(ty) {
                if flt_idx < 8 {
                    if ty == MT_V256 {
                        sk = PC_YMM256
                    } else if ty == MT_V128 {
                        sk = PC_XMM128
                    } else {
                        sk = PC_XMM64
                    }
                    sv = x64_sysv_flt_reg(flt_idx)
                    flt_idx += 1
                } else {
                    let ssz = x64_ty_spill_size(ty)
                    stk_off = align_up(stk_off, ssz)
                    if !ra.omit_fp {
                        sk = if ty == MT_V256 { PC_MEM_RBP_YMM256 } else if ty == MT_V128 { PC_MEM_RBP_XMM128 } else { PC_MEM_RBP_XMM64 }
                        sv = 16 + stk_off
                    } else {
                        sk = if ty == MT_V256 { PC_MEM_RSP_YMM256 } else if ty == MT_V128 { PC_MEM_RSP_XMM128 } else { PC_MEM_RSP_XMM64 }
                        sv = 8 + stk_off
                    }
                    stk_off += ssz
                }
            } else {
                var on_stack = false
                if pair_spill {
                    pair_spill = false
                    on_stack = true
                } else if pv >= 0 && m.vreg_def[pv] >= 0 && m.in_sub[m.vreg_def[pv]] != 0 && int_idx == 5 {
                    pair_spill = true
                    on_stack = true
                }
                if !on_stack && int_idx < 6 {
                    sk = PC_GPR
                    sv = x64_sysv_int_reg(int_idx)
                    int_idx += 1
                } else {
                    if !ra.omit_fp {
                        sk = PC_MEM_RBP_GPR
                        sv = 16 + stk_off
                    } else {
                        sk = PC_MEM_RSP_GPR
                        sv = 8 + stk_off
                    }
                    stk_off += 8
                }
            }

            if pv >= 0 && (ra.vreg_loc[pv] >= 0 || ra.vreg_spill_off[pv] != 0) {
                let dk = pc_vreg_kind(m, ra, pv)
                let dv = pc_vreg_val(ra, pv)
                if dk == PC_GPR && dv == RAX { pc_writes_rax = true }
                pc_add(mut ra.pc, dk, dv, sk, sv)
            }
            pi += 1
        }
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)
    }

    if ra.jtab_hoist_reg >= 0 {
        lea_rip_lbl(mut a, ra.jtab_hoist_reg, ra.jtab_lbl[ra.jtab_hoist_idx])
    }

    // Complete shrink-wrap slow-path bypass PHI initialization so we jump/fall
    // straight past already-evaluated entry guard(s)!
    if ra.sw_skip_entry_to >= 0 {
        if ra.sw_acc_vreg >= 0 && pc_writes_rax {
            ra.sw_skip_entry_to = ra.sw_other_bb
            ra.sw_acc_vreg = -1
            ra.sw_hdr_bb = -1
        }
        if ra.sw_acc_vreg >= 0 {
            if ra.sw_hdr_bb >= 0 {
                let hdr_bb = ra.sw_hdr_bb
                let obb = ra.sw_other_bb
                let acc_v = ra.sw_acc_vreg
                var iid = m.bb_first[hdr_bb]
                if iid >= 0 && m.in_op[iid] == MOP_PHI {
                    pc_clear(mut ra.pc)
                    while iid >= 0 && m.in_op[iid] == MOP_PHI {
                        let dst = m.in_dst[iid]
                        if dst >= 0 && (ra.vreg_loc[dst] >= 0 || ra.vreg_spill_off[dst] != 0) {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var k: i64 = 0
                            while k < ln {
                                if m.aux_a[st + k] == obb {
                                    let val = m.aux_b[st + k]
                                    if val >= 0 {
                                        let dk = pc_vreg_kind(m, ra, dst)
                                        let dv = pc_vreg_val(ra, dst)
                                        if val == acc_v {
                                            pc_add(mut ra.pc, dk, dv, PC_GPR, RAX)
                                        } else {
                                            pc_add(mut ra.pc, dk, dv, pc_vreg_kind(m, ra, val), pc_vreg_val(ra, val))
                                        }
                                    }
                                    break
                                }
                                k += 1
                            }
                        }
                        iid = m.in_next[iid]
                    }
                    x64_emit_parallel_copies_mut(mut a, mut ra.pc)
                }
                emit_phi_edge_copies(mut a, m, mut ra, hdr_bb, ra.sw_skip_entry_to)
            } else {
                emit_phi_edge_copies(mut a, m, mut ra, ra.sw_other_bb, ra.sw_skip_entry_to)
            }
        } else {
            emit_phi_edge_copies(mut a, m, mut ra, ra.rpo[0], ra.sw_skip_entry_to)
        }
    }
}

fn emit_epilogue_teardown(mut a: X64Asm, ra: RegAllocResult) {
    if ra.omit_fp { return }
    if ra.push_pop_frame {
        var n_pushed: i64 = 0
        var ci: i64 = 0
        while ci < 6 {
            let creg = x64_callee_saved_at(ci)
            if ((ra.used_callee_mask >> creg) & 1) != 0 {
                n_pushed += 1
            }
            ci += 1
        }
        if ra.has_calls && (n_pushed & 1) == 0 {
            add_ri(mut a, RSP, 8)
        }
        ci = 5
        while ci >= 0 {
            let creg = x64_callee_saved_at(ci)
            if ((ra.used_callee_mask >> creg) & 1) != 0 {
                pop_r(mut a, creg)
            }
            ci -= 1
        }
        return
    }
    if ra.jtab_hoist_reg >= 0 && ra.jtab_hoist_off != 0 {
        mov_rm(mut a, ra.jtab_hoist_reg, RBP, ra.jtab_hoist_off)
    }
    var saved_bytes: i64 = 0
    var ci: i64 = 0
    while ci < 5 {
        let creg = x64_callee_saved_at(ci)
        if ((ra.used_callee_mask >> creg) & 1) != 0 {
            saved_bytes += 8
        }
        ci += 1
    }
    if saved_bytes == 0 {
        if ra.frame_size > 0 {
            a.code.push(0xC9) // 1-byte `leave` == `mov rsp, rbp; pop rbp`
        } else {
            pop_r(mut a, RBP)
        }
        return
    }
    if ra.frame_size > saved_bytes {
        lea_rm(mut a, RSP, RBP, -saved_bytes)
    }
    ci = 4
    while ci >= 0 {
        let creg = x64_callee_saved_at(ci)
        if ((ra.used_callee_mask >> creg) & 1) != 0 {
            pop_r(mut a, creg)
        }
        ci -= 1
    }
    pop_r(mut a, RBP)
}

// ===========================================================================
// 4. SSA PHI Edge Resolution
// ===========================================================================

fn phi_edge_needs_copy(m: MirMod, ra: RegAllocResult, pred_bb: i64, succ_bb: i64) -> bool {
    var iid = m.bb_first[succ_bb]
    while iid >= 0 && m.in_op[iid] == MOP_PHI {
        let dst = m.in_dst[iid]
        if dst >= 0 && (ra.vreg_loc[dst] >= 0 || ra.vreg_spill_off[dst] != 0) {
            let st = m.in_aux_start[iid]
            let ln = m.in_aux_len[iid]
            var k: i64 = 0
            while k < ln {
                if m.aux_a[st + k] == pred_bb {
                    let val = m.aux_b[st + k]
                    if val >= 0 && val != dst {
                        let dk = pc_vreg_kind(m, ra, dst)
                        let dv = pc_vreg_val(ra, dst)
                        let sk = pc_vreg_kind(m, ra, val)
                        let sv = pc_vreg_val(ra, val)
                        if dk != sk || dv != sv {
                            return true
                        }
                    }
                    break
                }
                k += 1
            }
        }
        iid = m.in_next[iid]
    }
    false
}

fn emit_phi_edge_copies(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, pred_bb: i64, succ_bb: i64) {
    var iid = m.bb_first[succ_bb]
    if iid < 0 || m.in_op[iid] != MOP_PHI { return }
    pc_clear(mut ra.pc)
    while iid >= 0 && m.in_op[iid] == MOP_PHI {
        let dst = m.in_dst[iid]
        if dst >= 0 && (ra.vreg_loc[dst] >= 0 || ra.vreg_spill_off[dst] != 0) {
            let st = m.in_aux_start[iid]
            let ln = m.in_aux_len[iid]
            var k: i64 = 0
            while k < ln {
                if m.aux_a[st + k] == pred_bb {
                    let val = m.aux_b[st + k]
                    if val >= 0 {
                        let dk = pc_vreg_kind(m, ra, dst)
                        let dv = pc_vreg_val(ra, dst)
                        let sk = pc_vreg_kind(m, ra, val)
                        let sv = pc_vreg_val(ra, val)
                        pc_add(mut ra.pc, dk, dv, sk, sv)
                    }
                    break
                }
                k += 1
            }
        }
        iid = m.in_next[iid]
    }
    x64_emit_parallel_copies_mut(mut a, mut ra.pc)
}

// ===========================================================================
// 5. Constants, Copy, Alloca
// ===========================================================================

fn isel_const_copy_alloca(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let ty = m.in_ty[iid]
    let dst = m.in_dst[iid]
    if dst < 0 { return }

    if op == MOP_CONST_I64 {
        if ra.vreg_loc[dst] < 0 && ra.vreg_spill_off[dst] == 0 { return }
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        mov_ri64(mut a, dr, m.in_imm[iid])
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_CONST_F64 {
        if ra.vreg_loc[dst] < 0 && ra.vreg_spill_off[dst] == 0 { return }
        let bits = m.in_imm[iid]
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if bits == 0 {
            vxorpd_128(mut a, dx, dx, dx)
        } else {
            mov_ri64(mut a, SCRATCH_GPR, bits)
            vmovq_xr(mut a, dx, SCRATCH_GPR)
            if ty == MT_F32 {
                vcvtsd2ss(mut a, dx, dx, dx)
            }
        }
        store_xmm(mut a, m, ra, dst, dx)
    } else if op == MOP_CONST_STR {
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        lea_rip_ro(mut a, dr, m.in_imm[iid], 0)
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_CONST_GLOBAL {
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        lea_rip_glob(mut a, dr, m.in_imm[iid], 0)
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_CONST_FN {
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        lea_rip_fn(mut a, dr, m.in_imm[iid])
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_ALLOCA {
        if ra.vreg_loc[dst] < 0 && ra.vreg_spill_off[dst] == 0 { return }
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        lea_rm(mut a, dr, RBP, ra.alloca_off[iid])
        if m.in_sub[iid] > 16 { and_ri(mut a, dr, -m.in_sub[iid]) }
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_COPY || op == MOP_BLACK_BOX {
        let src = m.in_a[iid]
        if x64_ty_is_xmm(ty) {
            let sx = load_xmm(mut a, m, ra, src, SCRATCH_XMM0)
            store_xmm(mut a, m, ra, dst, sx)
        } else {
            let sr = load_gpr(mut a, ra, src, SCRATCH_GPR)
            store_gpr(mut a, ra, dst, sr)
        }
    }
}

// ===========================================================================
// 6. Integer ALU, Div/Rem/MulHi, Shifts/Rotates, BitOps, Sat/Ovf, ICmp, Select
// ===========================================================================

fn emit_gpr_binop_rr(mut a: X64Asm, op: i64, dst: i64, src: i64) {
    if op == MOP_ADD {
        add_rr(mut a, dst, src)
    } else if op == MOP_SUB {
        sub_rr(mut a, dst, src)
    } else if op == MOP_MUL {
        imul_rr(mut a, dst, src)
    } else if op == MOP_AND {
        and_rr(mut a, dst, src)
    } else if op == MOP_OR {
        or_rr(mut a, dst, src)
    } else if op == MOP_XOR {
        xor_rr(mut a, dst, src)
    }
}

fn emit_gpr_binop_ri(mut a: X64Asm, op: i64, dst: i64, imm: i64) {
    if op == MOP_ADD {
        add_ri(mut a, dst, imm)
    } else if op == MOP_SUB {
        sub_ri(mut a, dst, imm)
    } else if op == MOP_MUL {
        imul_rri(mut a, dst, dst, imm)
    } else if op == MOP_AND {
        and_ri(mut a, dst, imm)
    } else if op == MOP_OR {
        or_ri(mut a, dst, imm)
    } else if op == MOP_XOR {
        xor_ri(mut a, dst, imm)
    }
}

fn isel_int_binop(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    var va = m.in_a[iid]
    var vb = m.in_b[iid]
    if dst < 0 { return }

    let is_comm = op == MOP_ADD || op == MOP_MUL || op == MOP_AND || op == MOP_OR || op == MOP_XOR

    // Immediate folding fast path (including 3-address LEA & IMUL-imm!)
    let folded = x64_imm_operand(m, op, va, vb)
    if folded == 1 {
        let tmp = va
        va = vb
        vb = tmp
    }
    if folded != 0 {
        let imm = const_i64_val(m, vb)
        let dloc = ra.vreg_loc[dst]
        let aloc = ra.vreg_loc[va]
        if op == MOP_ADD && dloc >= 0 && aloc >= 0 && dloc != aloc {
            lea_rm(mut a, dloc, aloc, imm)
            return
        }
        if op == MOP_SUB && dloc >= 0 && aloc >= 0 && dloc != aloc && imm > -2147483648 {
            lea_rm(mut a, dloc, aloc, -imm)
            return
        }
        if op == MOP_MUL && dloc >= 0 && aloc >= 0 {
            imul_rri(mut a, dloc, aloc, imm)
            return
        }
        if op == MOP_AND && dloc >= 0 && aloc >= 0 {
            if imm == 255 {
                movzx_r64_r8(mut a, dloc, aloc)
                return
            }
            if imm == 65535 {
                movzx_r64_r16(mut a, dloc, aloc)
                return
            }
        }
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        load_gpr_into(mut a, ra, va, dr)
        emit_gpr_binop_ri(mut a, op, dr, imm)
        store_gpr(mut a, ra, dst, dr)
        return
    }

    let dloc = ra.vreg_loc[dst]
    let aloc = ra.vreg_loc[va]
    let bloc = ra.vreg_loc[vb]

    // Case 1: Both operands in physical GPRs
    if aloc >= 0 && bloc >= 0 {
        if dloc >= 0 {
            if dloc == aloc {
                emit_gpr_binop_rr(mut a, op, dloc, bloc)
            } else if dloc == bloc {
                if is_comm {
                    emit_gpr_binop_rr(mut a, op, dloc, aloc)
                } else {
                    // Non-commutative SUB: `a - b = (-b) + a` in 2 instructions, 0 scratch!
                    neg_r(mut a, dloc)
                    add_rr(mut a, dloc, aloc)
                }
            } else if op == MOP_ADD {
                lea_sib(mut a, dloc, aloc, bloc, 1, 0)
            } else {
                mov_rr(mut a, dloc, aloc)
                emit_gpr_binop_rr(mut a, op, dloc, bloc)
            }
        } else {
            mov_rr(mut a, SCRATCH_GPR, aloc)
            emit_gpr_binop_rr(mut a, op, SCRATCH_GPR, bloc)
            mov_mr(mut a, RBP, ra.vreg_spill_off[dst], SCRATCH_GPR)
        }
        return
    }

    // Case 2: `a` in GPR, `b` spilled/remat
    if aloc >= 0 && bloc < 0 {
        load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
        if dloc >= 0 {
            if dloc != aloc { mov_rr(mut a, dloc, aloc) }
            emit_gpr_binop_rr(mut a, op, dloc, SCRATCH_GPR)
        } else if is_comm {
            emit_gpr_binop_rr(mut a, op, SCRATCH_GPR, aloc)
            mov_mr(mut a, RBP, ra.vreg_spill_off[dst], SCRATCH_GPR)
        } else {
            // Non-commutative SUB (`a - b = (-b) + a`) without extra temp reg!
            neg_r(mut a, SCRATCH_GPR)
            add_rr(mut a, SCRATCH_GPR, aloc)
            mov_mr(mut a, RBP, ra.vreg_spill_off[dst], SCRATCH_GPR)
        }
        return
    }

    // Case 3: `a` spilled/remat, `b` in GPR
    if aloc < 0 && bloc >= 0 {
        if dloc >= 0 && dloc != bloc {
            load_gpr_into(mut a, ra, va, dloc)
            emit_gpr_binop_rr(mut a, op, dloc, bloc)
        } else {
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            emit_gpr_binop_rr(mut a, op, SCRATCH_GPR, bloc)
            store_gpr(mut a, ra, dst, SCRATCH_GPR)
        }
        return
    }

    // Case 4: Both `a` and `b` spilled/remat
    if dloc >= 0 {
        load_gpr_into(mut a, ra, va, dloc)
        load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
        emit_gpr_binop_rr(mut a, op, dloc, SCRATCH_GPR)
    } else {
        push_r(mut a, RAX)
        load_gpr_into(mut a, ra, va, SCRATCH_GPR)
        load_gpr_into(mut a, ra, vb, RAX)
        emit_gpr_binop_rr(mut a, op, SCRATCH_GPR, RAX)
        mov_mr(mut a, RBP, ra.vreg_spill_off[dst], SCRATCH_GPR)
        pop_r(mut a, RAX)
    }
}

fn isel_int_div_mulhi(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    let dloc = if dst >= 0 { ra.vreg_loc[dst] } else { -1 }

    // Only preserve RAX/RDX when actually live across this instruction!
    let smask = ra.div_save_mask[iid]
    let save_rax = (smask & 1) != 0 && dloc != RAX
    let save_rdx = (smask & 2) != 0 && dloc != RDX
    if save_rax { push_r(mut a, RAX) }
    if save_rdx { push_r(mut a, RDX) }

    // Keep `b` in its own GPR when it is not RAX/RDX (avoids redundant `mov r11, b`).
    let bloc = ra.vreg_loc[vb]
    let br = if bloc >= 0 && bloc != RAX && bloc != RDX { bloc } else { SCRATCH_GPR }
    if br == SCRATCH_GPR {
        load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
    }
    load_gpr_into(mut a, ra, va, RAX)

    if op == MOP_SDIV || op == MOP_SREM {
        cqo(mut a)
        idiv_r(mut a, br)
    } else if op == MOP_UDIV || op == MOP_UREM {
        xor_rr(mut a, RDX, RDX)
        div_r(mut a, br)
    } else {
        // MOP_MULHI_U: sub=0 -> unsigned `mul`, sub=1 -> signed `imul` (128-bit RDX:RAX)
        if m.in_sub[iid] != 0 {
            imul_r(mut a, br)
        } else {
            mul_r(mut a, br)
        }
    }

    let res_reg = if op == MOP_SREM || op == MOP_UREM || op == MOP_MULHI_U { RDX } else { RAX }
    store_gpr(mut a, ra, dst, res_reg)

    if save_rdx { pop_r(mut a, RDX) }
    if save_rax { pop_r(mut a, RAX) }
}

fn isel_int_shift(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    if dst < 0 { return }

    // Immediate shift/rotate fast path (zero RCX pressure!)
    if x64_imm_operand(m, op, va, vb) == 2 {
        let amt = const_i64_val(m, vb) & 63
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        load_gpr_into(mut a, ra, va, dr)
        if amt != 0 {
            if op == MOP_SHL { shl_ri(mut a, dr, amt) }
            else if op == MOP_LSHR { shr_ri(mut a, dr, amt) }
            else if op == MOP_ASHR { sar_ri(mut a, dr, amt) }
            else if op == MOP_ROTL { rol_ri(mut a, dr, amt) }
            else if op == MOP_ROTR { ror_ri(mut a, dr, amt) }
        }
        store_gpr(mut a, ra, dst, dr)
        return
    }

    // BMI2 3-operand flagless variable shifts (zero RCX pressure & zero push/pop!)
    if op == MOP_SHL || op == MOP_LSHR || op == MOP_ASHR {
        let aloc = ra.vreg_loc[va]
        let bloc = ra.vreg_loc[vb]
        if aloc >= 0 && bloc >= 0 {
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            if op == MOP_SHL { shlx_rrr(mut a, dr, aloc, bloc) }
            else if op == MOP_LSHR { shrx_rrr(mut a, dr, aloc, bloc) }
            else { sarx_rrr(mut a, dr, aloc, bloc) }
            store_gpr(mut a, ra, dst, dr)
            return
        } else if aloc >= 0 {
            load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            if op == MOP_SHL { shlx_rrr(mut a, dr, aloc, SCRATCH_GPR) }
            else if op == MOP_LSHR { shrx_rrr(mut a, dr, aloc, SCRATCH_GPR) }
            else { sarx_rrr(mut a, dr, aloc, SCRATCH_GPR) }
            store_gpr(mut a, ra, dst, dr)
            return
        } else if bloc >= 0 {
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            if op == MOP_SHL { shlx_rrr(mut a, dr, SCRATCH_GPR, bloc) }
            else if op == MOP_LSHR { shrx_rrr(mut a, dr, SCRATCH_GPR, bloc) }
            else { sarx_rrr(mut a, dr, SCRATCH_GPR, bloc) }
            store_gpr(mut a, ra, dst, dr)
            return
        }
    }

    let dloc = ra.vreg_loc[dst]
    if dloc != RCX { push_r(mut a, RCX) }
    // Load `a` into R11 FIRST (in case `a` is in RCX), then `b` into RCX
    load_gpr_into(mut a, ra, va, SCRATCH_GPR)
    load_gpr_into(mut a, ra, vb, RCX)
    if op == MOP_SHL { shl_cl(mut a, SCRATCH_GPR) }
    else if op == MOP_LSHR { shr_cl(mut a, SCRATCH_GPR) }
    else if op == MOP_ASHR { sar_cl(mut a, SCRATCH_GPR) }
    else if op == MOP_ROTL { rol_cl(mut a, SCRATCH_GPR) }
    else if op == MOP_ROTR { ror_cl(mut a, SCRATCH_GPR) }
    store_gpr(mut a, ra, dst, SCRATCH_GPR)
    if dloc != RCX { pop_r(mut a, RCX) }
}

// Computes signed add/sub/mul into `SCRATCH_GPR` leaving OF and SF set.
fn emit_ovf_flags(mut a: X64Asm, m: MirMod, ra: RegAllocResult, op: i64, va: i64, vb: i64) {
    let folded = x64_imm_operand(m, op, va, vb)
    if folded == 2 {
        let imm = const_i64_val(m, vb)
        if op == MOP_SADD_SAT || op == MOP_SADD_OVF {
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            add_ri(mut a, SCRATCH_GPR, imm)
        } else if op == MOP_SSUB_SAT || op == MOP_SSUB_OVF {
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            sub_ri(mut a, SCRATCH_GPR, imm)
        } else {
            let ar = load_gpr(mut a, ra, va, SCRATCH_GPR)
            imul_rri(mut a, SCRATCH_GPR, ar, imm)
        }
        return
    }
    if folded == 1 {
        let imm = const_i64_val(m, va)
        if op == MOP_SADD_SAT || op == MOP_SADD_OVF {
            load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
            add_ri(mut a, SCRATCH_GPR, imm)
        } else {
            let br = load_gpr(mut a, ra, vb, SCRATCH_GPR)
            imul_rri(mut a, SCRATCH_GPR, br, imm)
        }
        return
    }
    let aloc = ra.vreg_loc[va]
    let bloc = ra.vreg_loc[vb]
    if bloc >= 0 {
        load_gpr_into(mut a, ra, va, SCRATCH_GPR)
        if op == MOP_SADD_SAT || op == MOP_SADD_OVF {
            add_rr(mut a, SCRATCH_GPR, bloc)
        } else if op == MOP_SSUB_SAT || op == MOP_SSUB_OVF {
            sub_rr(mut a, SCRATCH_GPR, bloc)
        } else {
            imul_rr(mut a, SCRATCH_GPR, bloc)
        }
    } else if aloc >= 0 && op != MOP_SSUB_SAT && op != MOP_SSUB_OVF {
        load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
        if op == MOP_SADD_SAT || op == MOP_SADD_OVF {
            add_rr(mut a, SCRATCH_GPR, aloc)
        } else {
            imul_rr(mut a, SCRATCH_GPR, aloc)
        }
    } else {
        push_r(mut a, RAX)
        load_gpr_into(mut a, ra, va, SCRATCH_GPR)
        load_gpr_into(mut a, ra, vb, RAX)
        if op == MOP_SADD_SAT || op == MOP_SADD_OVF {
            add_rr(mut a, SCRATCH_GPR, RAX)
        } else if op == MOP_SSUB_SAT || op == MOP_SSUB_OVF {
            sub_rr(mut a, SCRATCH_GPR, RAX)
        } else {
            imul_rr(mut a, SCRATCH_GPR, RAX)
        }
        pop_r(mut a, RAX)
    }
}

fn isel_int_unary_sat_ovf(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    if dst < 0 { return }

    if op == MOP_NEG || op == MOP_NOT || op == MOP_BSWAP {
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        load_gpr_into(mut a, ra, va, dr)
        if op == MOP_NEG {
            neg_r(mut a, dr)
        } else if op == MOP_NOT {
            not_r(mut a, dr)
        } else if m.in_sub[iid] == 2 || m.in_ty[iid] == MT_I16 {
            bswap_r32(mut a, dr)
            shr_ri(mut a, dr, 16)
        } else if m.in_sub[iid] == 4 || m.in_ty[iid] == MT_I32 {
            bswap_r32(mut a, dr)
        } else {
            bswap_r64(mut a, dr)
        }
        store_gpr(mut a, ra, dst, dr)
        return
    }

    if op == MOP_CLZ || op == MOP_CTZ || op == MOP_POPCNT {
        let sr = load_gpr(mut a, ra, va, SCRATCH_GPR)
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        if op == MOP_CLZ { lzcnt_rr(mut a, dr, sr) }
        else if op == MOP_CTZ { tzcnt_rr(mut a, dr, sr) }
        else { popcnt_rr(mut a, dr, sr) }
        store_gpr(mut a, ra, dst, dr)
        return
    }

    // The checked arithmetic instructions return the overflow predicate.
    // The frontend supplies the branch and the source-specific trap.
    emit_ovf_flags(mut a, m, ra, op, va, vb)

    if op == MOP_SADD_OVF || op == MOP_SSUB_OVF || op == MOP_SMUL_OVF {
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        setcc(mut a, XCC_O, dr)
        movzx_r64_r8(mut a, dr, dr)
        store_gpr(mut a, ra, dst, dr)
        return
    }

    let lbl_ok = x64_new_label(mut a)
    jcc_lbl(mut a, XCC_NO, lbl_ok)
    // Overflow wraps to the opposite sign, so SF=1 selects INT64_MAX.
    let lbl_pos = x64_new_label(mut a)
    jcc_lbl(mut a, XCC_S, lbl_pos)
    mov_ri64(mut a, SCRATCH_GPR, 1 << 63)
    jmp_lbl(mut a, lbl_ok)
    x64_bind_label(mut a, lbl_pos)
    mov_ri64(mut a, SCRATCH_GPR, 0x7FFFFFFFFFFFFFFF)
    x64_bind_label(mut a, lbl_ok)
    store_gpr(mut a, ra, dst, SCRATCH_GPR)
}

// Emits `cmp` for `(va, vb)` with possible immediate folding and returns the
// effective x86_64 condition code (swapped if operands were swapped).
fn emit_icmp_flags(mut a: X64Asm, m: MirMod, ra: RegAllocResult, va: i64, vb: i64, cc: i64) -> i64 {
    let folded = x64_imm_operand(m, MOP_ICMP, va, vb)
    if folded == 2 {
        let imm = const_i64_val(m, vb)
        let ar = load_gpr(mut a, ra, va, SCRATCH_GPR)
        if imm == 0 {
            test_rr(mut a, ar, ar)
        } else {
            cmp_ri(mut a, ar, imm)
        }
        return mir_cc_to_xcc(cc)
    }
    if folded == 1 {
        let imm = const_i64_val(m, va)
        let br = load_gpr(mut a, ra, vb, SCRATCH_GPR)
        if imm == 0 {
            test_rr(mut a, br, br)
        } else {
            cmp_ri(mut a, br, imm)
        }
        return mir_cc_to_xcc(mir_cc_swap(cc))
    }
    let aloc = ra.vreg_loc[va]
    let bloc = ra.vreg_loc[vb]
    if aloc >= 0 && bloc >= 0 {
        cmp_rr(mut a, aloc, bloc)
    } else if aloc >= 0 {
        load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
        cmp_rr(mut a, aloc, SCRATCH_GPR)
    } else if bloc >= 0 {
        load_gpr_into(mut a, ra, va, SCRATCH_GPR)
        cmp_rr(mut a, SCRATCH_GPR, bloc)
    } else {
        push_r(mut a, RAX)
        load_gpr_into(mut a, ra, va, SCRATCH_GPR)
        load_gpr_into(mut a, ra, vb, RAX)
        cmp_rr(mut a, SCRATCH_GPR, RAX)
        pop_r(mut a, RAX)
    }
    mir_cc_to_xcc(cc)
}

fn emit_gpr_select_with_flags(mut a: X64Asm, ra: RegAllocResult, xcc: i64, dst: i64, vt: i64, vf: i64) {
    let dloc = ra.vreg_loc[dst]
    let tloc = ra.vreg_loc[vt]
    if dloc >= 0 {
        if dloc == tloc {
            let fr = load_gpr_noflags(mut a, ra, vf, SCRATCH_GPR)
            cmovcc_rr(mut a, xcc_invert(xcc), dloc, fr)
        } else {
            load_gpr_into_noflags(mut a, ra, vf, dloc)
            let tr = load_gpr_noflags(mut a, ra, vt, SCRATCH_GPR)
            cmovcc_rr(mut a, xcc, dloc, tr)
        }
    } else {
        let lbl_f = x64_new_label(mut a)
        let lbl_done = x64_new_label(mut a)
        jcc_lbl(mut a, xcc_invert(xcc), lbl_f)
        load_gpr_into(mut a, ra, vt, SCRATCH_GPR)
        jmp_lbl(mut a, lbl_done)
        x64_bind_label(mut a, lbl_f)
        load_gpr_into(mut a, ra, vf, SCRATCH_GPR)
        x64_bind_label(mut a, lbl_done)
        mov_mr(mut a, RBP, ra.vreg_spill_off[dst], SCRATCH_GPR)
    }
}

fn isel_icmp_select(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    if dst < 0 { return }

    if op == MOP_ICMP {
        let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[iid], m.in_b[iid], m.in_sub[iid])
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        setcc(mut a, xcc, dr)
        movzx_r64_r8(mut a, dr, dr)
        store_gpr(mut a, ra, dst, dr)
        return
    }

    // MOP_SELECT: dst = cond ? tval : fval
    let ty = m.in_ty[iid]
    let vcond = m.in_a[iid]
    let vt = m.in_b[iid]
    let vf = m.in_c[iid]

    if x64_ty_is_xmm(ty) {
        let cr = load_gpr(mut a, ra, vcond, SCRATCH_GPR)
        test_rr(mut a, cr, cr)
        let lbl_f = x64_new_label(mut a)
        let lbl_done = x64_new_label(mut a)
        jcc_lbl(mut a, XCC_E, lbl_f)
        let tx = load_xmm(mut a, m, ra, vt, SCRATCH_XMM0)
        store_xmm(mut a, m, ra, dst, tx)
        jmp_lbl(mut a, lbl_done)
        x64_bind_label(mut a, lbl_f)
        let fx = load_xmm(mut a, m, ra, vf, SCRATCH_XMM0)
        store_xmm(mut a, m, ra, dst, fx)
        x64_bind_label(mut a, lbl_done)
        return
    }

    // GPR MOP_SELECT using branchless `test` + `cmovcc`!
    let cr = load_gpr(mut a, ra, vcond, SCRATCH_GPR)
    test_rr(mut a, cr, cr) // sets ZF=(cond==0); noflags loads preserve RFLAGS!
    emit_gpr_select_with_flags(mut a, ra, XCC_NE, dst, vt, vf)
}

// ===========================================================================
// 7. Scalar Floating-Point (`f64` / `f32`) & Casts
// ===========================================================================

fn emit_scalar_fp_binop3(mut a: X64Asm, op: i64, is_f32: bool, dst: i64, s1: i64, s2: i64) {
    if is_f32 {
        if op == MOP_FADD { vaddss(mut a, dst, s1, s2) }
        else if op == MOP_FSUB { vsubss(mut a, dst, s1, s2) }
        else if op == MOP_FMUL { vmulss(mut a, dst, s1, s2) }
        else if op == MOP_FDIV { vdivss(mut a, dst, s1, s2) }
        else if op == MOP_FMIN { vminss(mut a, dst, s1, s2) }
        else if op == MOP_FMAX { vmaxss(mut a, dst, s1, s2) }
    } else {
        if op == MOP_FADD { vaddsd(mut a, dst, s1, s2) }
        else if op == MOP_FSUB { vsubsd(mut a, dst, s1, s2) }
        else if op == MOP_FMUL { vmulsd(mut a, dst, s1, s2) }
        else if op == MOP_FDIV { vdivsd(mut a, dst, s1, s2) }
        else if op == MOP_FMIN { vminsd(mut a, dst, s1, s2) }
        else if op == MOP_FMAX { vmaxsd(mut a, dst, s1, s2) }
    }
}

fn emit_scalar_fp_binop3_m(mut a: X64Asm, op: i64, is_f32: bool, dst: i64, s1: i64, base: i64, disp: i64) {
    if is_f32 {
        if op == MOP_FADD { vaddss_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FSUB { vsubss_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FMUL { vmulss_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FDIV { vdivss_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FMIN { vminss_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FMAX { vmaxss_m(mut a, dst, s1, base, disp) }
    } else {
        if op == MOP_FADD { vaddsd_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FSUB { vsubsd_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FMUL { vmulsd_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FDIV { vdivsd_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FMIN { vminsd_m(mut a, dst, s1, base, disp) }
        else if op == MOP_FMAX { vmaxsd_m(mut a, dst, s1, base, disp) }
    }
}

fn isel_float_op(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let ty = m.in_ty[iid]
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    let vc = m.in_c[iid]
    if dst < 0 { return }

    let is_f32 = ty == MT_F32

    // 3-address AVX scalar float ALU with direct memory-operand folding for spilled operands!
    if op == MOP_FADD || op == MOP_FSUB || op == MOP_FMUL || op == MOP_FDIV ||
       op == MOP_FMIN || op == MOP_FMAX
    {
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if ra.vreg_loc[vb] < 0 && ra.vreg_remat_kind[vb] == 0 {
            let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
            emit_scalar_fp_binop3_m(mut a, op, is_f32, dx, ax, RBP, ra.vreg_spill_off[vb])
            store_xmm(mut a, m, ra, dst, dx)
            return
        }
        if (op == MOP_FADD || op == MOP_FMUL) && ra.vreg_loc[va] < 0 && ra.vreg_remat_kind[va] == 0 {
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM0)
            emit_scalar_fp_binop3_m(mut a, op, is_f32, dx, bx, RBP, ra.vreg_spill_off[va])
            store_xmm(mut a, m, ra, dst, dx)
            return
        }
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        emit_scalar_fp_binop3(mut a, op, is_f32, dx, ax, bx)
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_FNEG {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        vpcmpeqd_128(mut a, SCRATCH_XMM1, SCRATCH_XMM1, SCRATCH_XMM1)
        if is_f32 {
            vpshiftd_imm(mut a, false, true, false, SCRATCH_XMM1, SCRATCH_XMM1, 31)
        } else {
            vpshiftq_imm(mut a, false, true, SCRATCH_XMM1, SCRATCH_XMM1, 63)
        }
        vxorpd_128(mut a, dx, ax, SCRATCH_XMM1)
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_FABS {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        vpcmpeqd_128(mut a, SCRATCH_XMM1, SCRATCH_XMM1, SCRATCH_XMM1)
        if is_f32 {
            vpshiftd_imm(mut a, false, false, false, SCRATCH_XMM1, SCRATCH_XMM1, 1)
        } else {
            vpshiftq_imm(mut a, false, false, SCRATCH_XMM1, SCRATCH_XMM1, 1)
        }
        vandpd_128(mut a, dx, ax, SCRATCH_XMM1)
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_FSQRT {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if is_f32 { vsqrtss(mut a, dx, ax, ax) } else { vsqrtsd(mut a, dx, ax, ax) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_FFMA {
        // dst = a * b + c (exploits vfmadd231* & vfmadd213* + memory operands!)
        let dloc = ra.vreg_loc[dst]
        let aloc = ra.vreg_loc[va]
        let bloc = ra.vreg_loc[vb]
        let cloc = ra.vreg_loc[vc]
        if dloc >= 0 && dloc == aloc {
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM0)
            if cloc >= 0 {
                if is_f32 { vfmadd213ss(mut a, dloc, bx, cloc) } else { vfmadd213sd(mut a, dloc, bx, cloc) }
            } else if ra.vreg_remat_kind[vc] == 0 {
                if is_f32 { vfmadd213ss_m(mut a, dloc, bx, RBP, ra.vreg_spill_off[vc]) }
                else { vfmadd213sd_m(mut a, dloc, bx, RBP, ra.vreg_spill_off[vc]) }
            } else {
                let cx = load_xmm(mut a, m, ra, vc, SCRATCH_XMM1)
                if is_f32 { vfmadd213ss(mut a, dloc, bx, cx) } else { vfmadd213sd(mut a, dloc, bx, cx) }
            }
            return
        }
        if dloc >= 0 && dloc == bloc {
            let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
            if cloc >= 0 {
                if is_f32 { vfmadd213ss(mut a, dloc, ax, cloc) } else { vfmadd213sd(mut a, dloc, ax, cloc) }
            } else if ra.vreg_remat_kind[vc] == 0 {
                if is_f32 { vfmadd213ss_m(mut a, dloc, ax, RBP, ra.vreg_spill_off[vc]) }
                else { vfmadd213sd_m(mut a, dloc, ax, RBP, ra.vreg_spill_off[vc]) }
            } else {
                let cx = load_xmm(mut a, m, ra, vc, SCRATCH_XMM1)
                if is_f32 { vfmadd213ss(mut a, dloc, ax, cx) } else { vfmadd213sd(mut a, dloc, ax, cx) }
            }
            return
        }
        if dloc >= 0 && dloc != aloc && dloc != bloc {
            load_xmm_into(mut a, m, ra, vc, dloc)
            if aloc >= 0 && bloc < 0 && ra.vreg_remat_kind[vb] == 0 {
                if is_f32 { vfmadd231ss_m(mut a, dloc, aloc, RBP, ra.vreg_spill_off[vb]) }
                else { vfmadd231sd_m(mut a, dloc, aloc, RBP, ra.vreg_spill_off[vb]) }
            } else if bloc >= 0 && aloc < 0 && ra.vreg_remat_kind[va] == 0 {
                if is_f32 { vfmadd231ss_m(mut a, dloc, bloc, RBP, ra.vreg_spill_off[va]) }
                else { vfmadd231sd_m(mut a, dloc, bloc, RBP, ra.vreg_spill_off[va]) }
            } else {
                let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
                let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
                if is_f32 { vfmadd231ss(mut a, dloc, ax, bx) } else { vfmadd231sd(mut a, dloc, ax, bx) }
            }
        } else if dloc >= 0 {
            load_xmm_into(mut a, m, ra, va, SCRATCH_XMM0)
            load_xmm_into(mut a, m, ra, vb, SCRATCH_XMM1)
            load_xmm_into(mut a, m, ra, vc, dloc)
            if is_f32 { vfmadd231ss(mut a, dloc, SCRATCH_XMM0, SCRATCH_XMM1) }
            else { vfmadd231sd(mut a, dloc, SCRATCH_XMM0, SCRATCH_XMM1) }
        } else if aloc >= 0 {
            load_xmm_into(mut a, m, ra, vc, SCRATCH_XMM1)
            if bloc < 0 && ra.vreg_remat_kind[vb] == 0 {
                if is_f32 { vfmadd231ss_m(mut a, SCRATCH_XMM1, aloc, RBP, ra.vreg_spill_off[vb]) }
                else { vfmadd231sd_m(mut a, SCRATCH_XMM1, aloc, RBP, ra.vreg_spill_off[vb]) }
            } else {
                let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM0)
                if is_f32 { vfmadd231ss(mut a, SCRATCH_XMM1, aloc, bx) }
                else { vfmadd231sd(mut a, SCRATCH_XMM1, aloc, bx) }
            }
            store_xmm(mut a, m, ra, dst, SCRATCH_XMM1)
        } else if bloc >= 0 {
            load_xmm_into(mut a, m, ra, vc, SCRATCH_XMM1)
            if aloc < 0 && ra.vreg_remat_kind[va] == 0 {
                if is_f32 { vfmadd231ss_m(mut a, SCRATCH_XMM1, bloc, RBP, ra.vreg_spill_off[va]) }
                else { vfmadd231sd_m(mut a, SCRATCH_XMM1, bloc, RBP, ra.vreg_spill_off[va]) }
            } else {
                let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
                if is_f32 { vfmadd231ss(mut a, SCRATCH_XMM1, ax, bloc) }
                else { vfmadd231sd(mut a, SCRATCH_XMM1, ax, bloc) }
            }
            store_xmm(mut a, m, ra, dst, SCRATCH_XMM1)
        } else {
            // All three of dst, va, vb are spilled; temporarily borrow XMM0 via frame scratch
            if ra.uses_ymm { vmovdqu_my(mut a, RBP, ra.scratch_off, XMM0) }
            else { vmovdqu_mx(mut a, RBP, ra.scratch_off, XMM0) }
            load_xmm_into(mut a, m, ra, va, SCRATCH_XMM0)
            load_xmm_into(mut a, m, ra, vb, SCRATCH_XMM1)
            load_xmm_into(mut a, m, ra, vc, XMM0)
            if is_f32 { vfmadd231ss(mut a, XMM0, SCRATCH_XMM0, SCRATCH_XMM1) }
            else { vfmadd231sd(mut a, XMM0, SCRATCH_XMM0, SCRATCH_XMM1) }
            store_xmm(mut a, m, ra, dst, XMM0)
            if ra.uses_ymm { vmovdqu_ym(mut a, XMM0, RBP, ra.scratch_off) }
            else { vmovdqu_xm(mut a, XMM0, RBP, ra.scratch_off) }
        }
        return
    }

    if op == MOP_FFLOOR || op == MOP_FCEIL || op == MOP_FROUND || op == MOP_FTRUNC {
        let mode =
            if op == MOP_FFLOOR { ROUND_FLOOR }
            else if op == MOP_FCEIL { ROUND_CEIL }
            else if op == MOP_FROUND { ROUND_NEAREST }
            else { ROUND_TRUNC }
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if is_f32 {
            vcvtss2sd(mut a, dx, ax, ax)
            vroundsd(mut a, dx, dx, dx, mode)
            vcvtsd2ss(mut a, dx, dx, dx)
        } else {
            vroundsd(mut a, dx, ax, ax, mode)
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_FCMP {
        // Full IEEE-754 NaN-safe comparison via `vucomisd` / `vucomiss`
        let cc = m.in_sub[iid]
        let cmp_f32 = m.vreg_ty[va] == MT_F32
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)

        if cc == CC_EQ {
            // Ordered equal: ZF == 1 && PF == 0
            if cmp_f32 { vucomiss(mut a, ax, bx) } else { vucomisd(mut a, ax, bx) }
            if dr == SCRATCH_GPR {
                push_r(mut a, RAX)
                setcc(mut a, XCC_E, RAX)
                setcc(mut a, XCC_NP, SCRATCH_GPR)
                and_rr(mut a, SCRATCH_GPR, RAX)
                movzx_r64_r8(mut a, SCRATCH_GPR, SCRATCH_GPR)
                pop_r(mut a, RAX)
            } else {
                setcc(mut a, XCC_E, dr)
                setcc(mut a, XCC_NP, SCRATCH_GPR)
                and_rr(mut a, dr, SCRATCH_GPR)
                movzx_r64_r8(mut a, dr, dr)
            }
        } else if cc == CC_NE {
            // Unordered or not-equal: ZF == 0 || PF == 1
            if cmp_f32 { vucomiss(mut a, ax, bx) } else { vucomisd(mut a, ax, bx) }
            if dr == SCRATCH_GPR {
                push_r(mut a, RAX)
                setcc(mut a, XCC_NE, RAX)
                setcc(mut a, XCC_P, SCRATCH_GPR)
                or_rr(mut a, SCRATCH_GPR, RAX)
                movzx_r64_r8(mut a, SCRATCH_GPR, SCRATCH_GPR)
                pop_r(mut a, RAX)
            } else {
                setcc(mut a, XCC_NE, dr)
                setcc(mut a, XCC_P, SCRATCH_GPR)
                or_rr(mut a, dr, SCRATCH_GPR)
                movzx_r64_r8(mut a, dr, dr)
            }
        } else if cc == CC_SGT || cc == CC_UGT {
            if cmp_f32 { vucomiss(mut a, ax, bx) } else { vucomisd(mut a, ax, bx) }
            setcc(mut a, XCC_A, dr)
            movzx_r64_r8(mut a, dr, dr)
        } else if cc == CC_SGE || cc == CC_UGE {
            if cmp_f32 { vucomiss(mut a, ax, bx) } else { vucomisd(mut a, ax, bx) }
            setcc(mut a, XCC_AE, dr)
            movzx_r64_r8(mut a, dr, dr)
        } else if cc == CC_SLT || cc == CC_ULT {
            // Swap operands + `seta` guarantees NaN returns 0 (false)!
            if cmp_f32 { vucomiss(mut a, bx, ax) } else { vucomisd(mut a, bx, ax) }
            setcc(mut a, XCC_A, dr)
            movzx_r64_r8(mut a, dr, dr)
        } else {
            // CC_SLE / CC_ULE: swap operands + `setae` guarantees NaN returns 0!
            if cmp_f32 { vucomiss(mut a, bx, ax) } else { vucomisd(mut a, bx, ax) }
            setcc(mut a, XCC_AE, dr)
            movzx_r64_r8(mut a, dr, dr)
        }
        store_gpr(mut a, ra, dst, dr)
        return
    }

    // Float / Int / Bit / F16 Casts
    if op == MOP_I64_TO_F64 {
        let ar = load_gpr(mut a, ra, va, SCRATCH_GPR)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        // Break false dependency on previous upper lanes of `dx` (zero-cost idiom)
        vxorpd_128(mut a, dx, dx, dx)
        if is_f32 { vcvtsi2ss_xr(mut a, dx, dx, ar) } else { vcvtsi2sd_xr(mut a, dx, dx, ar) }
        store_xmm(mut a, m, ra, dst, dx)
    } else if op == MOP_F64_TO_I64 {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        if m.vreg_ty[va] == MT_F32 { vcvttss2si_rx(mut a, dr, ax) } else { vcvttsd2si_rx(mut a, dr, ax) }
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_F64_TO_F32 {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        vcvtsd2ss(mut a, dx, ax, ax)
        store_xmm(mut a, m, ra, dst, dx)
    } else if op == MOP_F32_TO_F64 {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        vcvtss2sd(mut a, dx, ax, ax)
        store_xmm(mut a, m, ra, dst, dx)
    } else if op == MOP_F64_TO_BITS {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        vmovq_rx(mut a, dr, ax)
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_BITS_TO_F64 {
        let ar = load_gpr(mut a, ra, va, SCRATCH_GPR)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        vmovq_xr(mut a, dx, ar)
        store_xmm(mut a, m, ra, dst, dx)
    } else if op == MOP_F32_TO_BITS {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        vmovd_rx(mut a, dr, ax)
        store_gpr(mut a, ra, dst, dr)
    } else if op == MOP_BITS_TO_F32 {
        let ar = load_gpr(mut a, ra, va, SCRATCH_GPR)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        vmovd_xr(mut a, dx, ar)
        store_xmm(mut a, m, ra, dst, dx)
    } else if op == MOP_F16_TO_F32 {
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if x64_ty_is_xmm(m.vreg_ty[va]) {
            let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
            vcvtph2ps_128(mut a, dx, ax)
        } else {
            let ar = load_gpr(mut a, ra, va, SCRATCH_GPR)
            vmovd_xr(mut a, SCRATCH_XMM0, ar)
            vcvtph2ps_128(mut a, dx, SCRATCH_XMM0)
        }
        store_xmm(mut a, m, ra, dst, dx)
    } else if op == MOP_F32_TO_F16 {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        vcvtps2ph_128(mut a, SCRATCH_XMM1, ax, ROUND_NEAREST)
        if x64_ty_is_xmm(ty) {
            store_xmm(mut a, m, ra, dst, SCRATCH_XMM1)
        } else {
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            movd_rx(mut a, dr, SCRATCH_XMM1)
            and_ri(mut a, dr, 0xFFFF)
            store_gpr(mut a, ra, dst, dr)
        }
    }
}

// ===========================================================================
// 8. Memory Operations (LOAD / STORE / SIB / LEA / MEMCPY / MEMSET / MEMMOVE)
// ===========================================================================

fn emit_load_mw(mut a: X64Asm, m: MirMod, ra: RegAllocResult, mw: i64, dst: i64, base: i64, disp: i64) {
    if mw == MW_F32 || mw == MW_F64 || mw == MW_V128 || mw == MW_V256 {
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if mw == MW_F32 { vmovss_xm(mut a, dx, base, disp) }
        else if mw == MW_F64 { vmovsd_xm(mut a, dx, base, disp) }
        else if mw == MW_V128 { vmovdqu_xm(mut a, dx, base, disp) }
        else { vmovdqu_ym(mut a, dx, base, disp) }
        store_xmm(mut a, m, ra, dst, dx)
    } else {
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        if mw == MW_I64 { mov_rm(mut a, dr, base, disp) }
        else if mw == MW_U8 { movzx_r64_m8(mut a, dr, base, disp) }
        else if mw == MW_I8 { movsx_r64_m8(mut a, dr, base, disp) }
        else if mw == MW_U16 { movzx_r64_m16(mut a, dr, base, disp) }
        else if mw == MW_I16 { movsx_r64_m16(mut a, dr, base, disp) }
        else if mw == MW_U32 { mov_r32_m32(mut a, dr, base, disp) }
        else { movsx_r64_m32(mut a, dr, base, disp) }
        store_gpr(mut a, ra, dst, dr)
    }
}

fn emit_store_mw_reg(mut a: X64Asm, mw: i64, base: i64, disp: i64, val_reg: i64) {
    if mw == MW_F32 { vmovss_mx(mut a, base, disp, val_reg) }
    else if mw == MW_F64 { vmovsd_mx(mut a, base, disp, val_reg) }
    else if mw == MW_V128 { vmovdqu_mx(mut a, base, disp, val_reg) }
    else if mw == MW_V256 { vmovdqu_my(mut a, base, disp, val_reg) }
    else if mw == MW_I64 { mov_mr(mut a, base, disp, val_reg) }
    else if mw == MW_U8 || mw == MW_I8 { mov_m8_r(mut a, base, disp, val_reg) }
    else if mw == MW_U16 || mw == MW_I16 { mov_m16_r(mut a, base, disp, val_reg) }
    else { mov_m32_r(mut a, base, disp, val_reg) }
}

// Materializes `base + idx * scale + disp` into `target_gpr` (may use `target_gpr`).
// For a `[base + idx*scale + disp]` access where exactly one of `vbase`/`vidx` lacks a
// register, loads that operand into `SCRATCH_GPR` (only when `sib_ok`) and returns the
// register to use for the requested side (`want_base`), or the plain location otherwise.
// Call once with `want_base = true` and then with `false`; only the spilled side emits code.
fn sib_spill_fixup(mut a: X64Asm, ra: RegAllocResult, vbase: i64, vidx: i64, sib_ok: bool, want_base: bool) -> i64 {
    let bloc = ra.vreg_loc[vbase]
    let iloc = ra.vreg_loc[vidx]
    if !sib_ok || (bloc < 0 && iloc < 0) || (bloc >= 0 && iloc >= 0) {
        return if want_base { bloc } else { iloc }
    }
    if want_base {
        if bloc < 0 {
            load_gpr_into(mut a, ra, vbase, SCRATCH_GPR)
            return SCRATCH_GPR
        }
        return bloc
    }
    if iloc < 0 {
        load_gpr_into(mut a, ra, vidx, SCRATCH_GPR)
        return SCRATCH_GPR
    }
    iloc
}

fn emit_compute_sib_addr(
    mut a: X64Asm,
    ra: RegAllocResult,
    vbase: i64,
    vidx: i64,
    scale: i64,
    disp: i64,
    target: i64,
) {
    let bloc = ra.vreg_loc[vbase]
    let iloc = if vidx >= 0 { ra.vreg_loc[vidx] } else { -1 }
    let valid_scale = scale == 1 || scale == 2 || scale == 4 || scale == 8

    if vidx < 0 {
        if bloc >= 0 && fits_i32(disp) {
            lea_rm(mut a, target, bloc, disp)
        } else {
            load_gpr_into(mut a, ra, vbase, target)
            if disp != 0 {
                if fits_i32(disp) {
                    add_ri(mut a, target, disp)
                } else {
                    let aux = pick_aux_gpr(target, -1)
                    push_r(mut a, aux)
                    mov_ri64(mut a, aux, disp)
                    add_rr(mut a, target, aux)
                    pop_r(mut a, aux)
                }
            }
        }
        return
    }

    if ra.vreg_remat_kind[vbase] == 1 && valid_scale {
        let total = ra.vreg_remat_val[vbase] + disp
        if fits_i32(total) {
            if iloc >= 0 {
                if scale == 1 && total == 0 {
                    if target != iloc { mov_rr(mut a, target, iloc) }
                } else {
                    lea_sib(mut a, target, -1, iloc, scale, total)
                }
            } else {
                load_gpr_into(mut a, ra, vidx, target)
                if scale == 2 { shl_ri(mut a, target, 1) }
                else if scale == 4 { shl_ri(mut a, target, 2) }
                else if scale == 8 { shl_ri(mut a, target, 3) }
                if total != 0 { add_ri(mut a, target, total) }
            }
            return
        }
    }

    if bloc >= 0 && iloc >= 0 && valid_scale && fits_i32(disp) {
        lea_sib(mut a, target, bloc, iloc, scale, disp)
        return
    }

    // General fallback handling spilled base/idx, non-SIB scale, or 64-bit disp
    let aux = pick_aux_gpr(target, bloc)
    push_r(mut a, aux)
    load_gpr_into(mut a, ra, vidx, aux)
    if scale == 2 { shl_ri(mut a, aux, 1) }
    else if scale == 4 { shl_ri(mut a, aux, 2) }
    else if scale == 8 { shl_ri(mut a, aux, 3) }
    else if scale != 1 { imul_rri(mut a, aux, aux, scale) }
    load_gpr_into(mut a, ra, vbase, target)
    add_rr(mut a, target, aux)
    if disp != 0 {
        if fits_i32(disp) {
            add_ri(mut a, target, disp)
        } else {
            mov_ri64(mut a, aux, disp)
            add_rr(mut a, target, aux)
        }
    }
    pop_r(mut a, aux)
}

fn isel_mem_op(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let sub = m.in_sub[iid]
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    let vc = m.in_c[iid]
    let disp = m.in_imm[iid]

    if op == MOP_LOAD {
        if dst < 0 { return }
        let aoff = try_alloca_rbp_off(m, ra, va)
        if aoff < 0 && fits_i32(aoff + disp) {
            emit_load_mw(mut a, m, ra, sub, dst, RBP, aoff + disp)
            return
        }
        if fits_i32(disp) {
            let br = load_gpr(mut a, ra, va, SCRATCH_GPR)
            emit_load_mw(mut a, m, ra, sub, dst, br, disp)
        } else {
            emit_compute_sib_addr(mut a, ra, va, -1, 1, disp, SCRATCH_GPR)
            emit_load_mw(mut a, m, ra, sub, dst, SCRATCH_GPR, 0)
        }
        return
    }

    if op == MOP_STORE {
        let is_x = sub == MW_F32 || sub == MW_F64 || sub == MW_V128 || sub == MW_V256
        let aoff = try_alloca_rbp_off(m, ra, va)
        if aoff < 0 && fits_i32(aoff + disp) {
            if is_x {
                let vx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM0)
                emit_store_mw_reg(mut a, sub, RBP, aoff + disp, vx)
            } else if ra.vreg_loc[vb] < 0 && ra.vreg_remat_kind[vb] == 1 &&
                      fits_i32(ra.vreg_remat_val[vb]) && (sub == MW_I64 || sub == MW_U8 || sub == MW_I8)
            {
                if sub == MW_I64 { mov_m64_i(mut a, RBP, aoff + disp, ra.vreg_remat_val[vb]) }
                else { mov_m8_i(mut a, RBP, aoff + disp, ra.vreg_remat_val[vb]) }
            } else {
                let vr = load_gpr(mut a, ra, vb, SCRATCH_GPR)
                emit_store_mw_reg(mut a, sub, RBP, aoff + disp, vr)
            }
            return
        }
        if is_x {
            let vx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM0)
            if fits_i32(disp) {
                let br = load_gpr(mut a, ra, va, SCRATCH_GPR)
                emit_store_mw_reg(mut a, sub, br, disp, vx)
            } else {
                emit_compute_sib_addr(mut a, ra, va, -1, 1, disp, SCRATCH_GPR)
                emit_store_mw_reg(mut a, sub, SCRATCH_GPR, 0, vx)
            }
            return
        }
        // GPR store: handle both-spilled cleanly
        let aloc = ra.vreg_loc[va]
        let bloc = ra.vreg_loc[vb]
        if aloc >= 0 && bloc >= 0 && fits_i32(disp) {
            emit_store_mw_reg(mut a, sub, aloc, disp, bloc)
        } else if aloc >= 0 && fits_i32(disp) {
            if ra.vreg_remat_kind[vb] == 1 && fits_i32(ra.vreg_remat_val[vb]) &&
               (sub == MW_I64 || sub == MW_U8 || sub == MW_I8)
            {
                if sub == MW_I64 { mov_m64_i(mut a, aloc, disp, ra.vreg_remat_val[vb]) }
                else { mov_m8_i(mut a, aloc, disp, ra.vreg_remat_val[vb]) }
            } else {
                load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
                emit_store_mw_reg(mut a, sub, aloc, disp, SCRATCH_GPR)
            }
        } else if bloc >= 0 && fits_i32(disp) {
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            emit_store_mw_reg(mut a, sub, SCRATCH_GPR, disp, bloc)
        } else {
            emit_compute_sib_addr(mut a, ra, va, -1, 1, disp, SCRATCH_GPR)
            let aux = pick_aux_gpr(-1, -1)
            push_r(mut a, aux)
            load_gpr_into(mut a, ra, vb, aux)
            emit_store_mw_reg(mut a, sub, SCRATCH_GPR, 0, aux)
            pop_r(mut a, aux)
        }
        return
    }

    if op == MOP_LOAD_IDX {
        if dst < 0 { return }
        let scale = vc
        let is_x = sub == MW_F32 || sub == MW_F64 || sub == MW_V128 || sub == MW_V256
        let sib_ok = (scale == 1 || scale == 2 || scale == 4 || scale == 8) && fits_i32(disp) &&
                     (!is_x || sub == MW_F64 || sub == MW_F32)
        // Exactly one spilled operand: reload it into the scratch GPR and keep the SIB form
        // (avoids the push/pop + shl/add address-materialization fallback in hot loops).
        let bloc = sib_spill_fixup(mut a, ra, va, vb, sib_ok, true)
        let iloc = sib_spill_fixup(mut a, ra, va, vb, sib_ok, false)
        let valid_sib = bloc >= 0 && iloc >= 0 && sib_ok
        if valid_sib && !is_x {
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            if sub == MW_I64 { mov_rm_sib(mut a, dr, bloc, iloc, scale, disp) }
            else if sub == MW_U8 { movzx_r64_m8_sib(mut a, dr, bloc, iloc, scale, disp) }
            else if sub == MW_I8 { movsx_r64_m8_sib(mut a, dr, bloc, iloc, scale, disp) }
            else if sub == MW_U16 { movzx_r64_m16_sib(mut a, dr, bloc, iloc, scale, disp) }
            else if sub == MW_I16 { movsx_r64_m16_sib(mut a, dr, bloc, iloc, scale, disp) }
            else if sub == MW_U32 { mov_r32_m32_sib(mut a, dr, bloc, iloc, scale, disp) }
            else { movsx_r64_m32_sib(mut a, dr, bloc, iloc, scale, disp) }
            store_gpr(mut a, ra, dst, dr)
        } else if valid_sib && (sub == MW_F64 || sub == MW_F32) {
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            if sub == MW_F64 { vmovsd_xm_sib(mut a, dx, bloc, iloc, scale, disp) }
            else { vmovss_xm_sib(mut a, dx, bloc, iloc, scale, disp) }
            store_xmm(mut a, m, ra, dst, dx)
        } else {
            emit_compute_sib_addr(mut a, ra, va, vb, scale, disp, SCRATCH_GPR)
            emit_load_mw(mut a, m, ra, sub, dst, SCRATCH_GPR, 0)
        }
        return
    }

    if op == MOP_STORE_IDX {
        let mw = mir_unpack_store_idx_mw(sub)
        let scale = mir_unpack_store_idx_scale(sub)
        let is_x = mw == MW_F32 || mw == MW_F64 || mw == MW_V128 || mw == MW_V256
        let vloc = ra.vreg_loc[vc]
        let val_ok = if is_x { mw == MW_F64 || mw == MW_F32 }
                     else { vloc >= 0 || (ra.vreg_remat_kind[vc] == 1 && fits_i32(ra.vreg_remat_val[vc])) }
        let sib_ok = (scale == 1 || scale == 2 || scale == 4 || scale == 8) && fits_i32(disp) && val_ok
        let bloc = sib_spill_fixup(mut a, ra, va, vb, sib_ok, true)
        let iloc = sib_spill_fixup(mut a, ra, va, vb, sib_ok, false)
        let valid_sib = bloc >= 0 && iloc >= 0 && sib_ok
        if valid_sib && !is_x && vloc >= 0 {
            if mw == MW_I64 { mov_mr_sib(mut a, bloc, iloc, scale, disp, vloc) }
            else if mw == MW_U8 || mw == MW_I8 { mov_m8_r_sib(mut a, bloc, iloc, scale, disp, vloc) }
            else if mw == MW_U16 || mw == MW_I16 { mov_m16_r_sib(mut a, bloc, iloc, scale, disp, vloc) }
            else { mov_m32_r_sib(mut a, bloc, iloc, scale, disp, vloc) }
        } else if valid_sib && !is_x && ra.vreg_remat_kind[vc] == 1 && fits_i32(ra.vreg_remat_val[vc]) {
            let imm = ra.vreg_remat_val[vc]
            if mw == MW_I64 { mov_m64_i_sib(mut a, bloc, iloc, scale, disp, imm) }
            else if mw == MW_U8 || mw == MW_I8 { mov_m8_i_sib(mut a, bloc, iloc, scale, disp, imm) }
            else if mw == MW_U16 || mw == MW_I16 { mov_m16_i_sib(mut a, bloc, iloc, scale, disp, imm) }
            else { mov_m32_i_sib(mut a, bloc, iloc, scale, disp, imm) }
        } else if valid_sib && (mw == MW_F64 || mw == MW_F32) {
            let vx = load_xmm(mut a, m, ra, vc, SCRATCH_XMM0)
            if mw == MW_F64 { vmovsd_mx_sib(mut a, bloc, iloc, scale, disp, vx) }
            else { vmovss_mx_sib(mut a, bloc, iloc, scale, disp, vx) }
        } else if is_x {
            emit_compute_sib_addr(mut a, ra, va, vb, scale, disp, SCRATCH_GPR)
            let vx = load_xmm(mut a, m, ra, vc, SCRATCH_XMM0)
            emit_store_mw_reg(mut a, mw, SCRATCH_GPR, 0, vx)
        } else {
            emit_compute_sib_addr(mut a, ra, va, vb, scale, disp, SCRATCH_GPR)
            if vloc >= 0 {
                emit_store_mw_reg(mut a, mw, SCRATCH_GPR, 0, vloc)
            } else {
                push_r(mut a, RAX)
                load_gpr_into(mut a, ra, vc, RAX)
                emit_store_mw_reg(mut a, mw, SCRATCH_GPR, 0, RAX)
                pop_r(mut a, RAX)
            }
        }
        return
    }

    if op == MOP_LEA {
        if dst < 0 { return }
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        emit_compute_sib_addr(mut a, ra, va, vb, vc, disp, dr)
        store_gpr(mut a, ra, dst, dr)
        return
    }

    if op == MOP_MEMCPY {
        push_r(mut a, RDI)
        push_r(mut a, RSI)
        push_r(mut a, RCX)
        pc_clear(mut ra.pc)
        let k0 = pc_vreg_kind(m, ra, va); let v0 = pc_vreg_val(ra, va)
        let k1 = pc_vreg_kind(m, ra, vb); let v1 = pc_vreg_val(ra, vb)
        let k2 = pc_vreg_kind(m, ra, vc); let v2 = pc_vreg_val(ra, vc)
        pc_add(mut ra.pc, PC_GPR, RDI, k0, v0)
        pc_add(mut ra.pc, PC_GPR, RSI, k1, v1)
        pc_add(mut ra.pc, PC_GPR, RCX, k2, v2)
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)
        rep_movsb(mut a)
        pop_r(mut a, RCX)
        pop_r(mut a, RSI)
        pop_r(mut a, RDI)
        return
    }

    if op == MOP_MEMSET {
        push_r(mut a, RDI)
        push_r(mut a, RAX)
        push_r(mut a, RCX)
        pc_clear(mut ra.pc)
        let k0 = pc_vreg_kind(m, ra, va); let v0 = pc_vreg_val(ra, va)
        let k1 = pc_vreg_kind(m, ra, vb); let v1 = pc_vreg_val(ra, vb)
        let k2 = pc_vreg_kind(m, ra, vc); let v2 = pc_vreg_val(ra, vc)
        pc_add(mut ra.pc, PC_GPR, RDI, k0, v0)
        pc_add(mut ra.pc, PC_GPR, RAX, k1, v1)
        pc_add(mut ra.pc, PC_GPR, RCX, k2, v2)
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)
        rep_stosb(mut a)
        pop_r(mut a, RCX)
        pop_r(mut a, RAX)
        pop_r(mut a, RDI)
        return
    }

    if op == MOP_MEMMOVE {
        push_r(mut a, RDI)
        push_r(mut a, RSI)
        push_r(mut a, RCX)
        pc_clear(mut ra.pc)
        let k0 = pc_vreg_kind(m, ra, va); let v0 = pc_vreg_val(ra, va)
        let k1 = pc_vreg_kind(m, ra, vb); let v1 = pc_vreg_val(ra, vb)
        let k2 = pc_vreg_kind(m, ra, vc); let v2 = pc_vreg_val(ra, vc)
        pc_add(mut ra.pc, PC_GPR, RDI, k0, v0)
        pc_add(mut ra.pc, PC_GPR, RSI, k1, v1)
        pc_add(mut ra.pc, PC_GPR, RCX, k2, v2)
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)

        let lbl_fwd = x64_new_label(mut a)
        let lbl_bwd = x64_new_label(mut a)
        let lbl_done = x64_new_label(mut a)

        test_rr(mut a, RCX, RCX)
        jcc_lbl(mut a, XCC_E, lbl_done)
        // If dst <= src or dst >= src + len, forward rep movsb is overlap-safe!
        cmp_rr(mut a, RDI, RSI)
        jcc_lbl(mut a, XCC_BE, lbl_fwd)
        lea_sib(mut a, SCRATCH_GPR, RSI, RCX, 1, 0)
        cmp_rr(mut a, RDI, SCRATCH_GPR)
        jcc_lbl(mut a, XCC_AE, lbl_fwd)

        // Backward byte copy loop (preserves DF=0 invariant!)
        x64_bind_label(mut a, lbl_bwd)
        sub_ri(mut a, RCX, 1)
        movzx_r64_m8_sib(mut a, SCRATCH_GPR, RSI, RCX, 1, 0)
        mov_m8_r_sib(mut a, RDI, RCX, 1, 0, SCRATCH_GPR)
        test_rr(mut a, RCX, RCX)
        jcc_lbl(mut a, XCC_NE, lbl_bwd)
        jmp_lbl(mut a, lbl_done)

        x64_bind_label(mut a, lbl_fwd)
        rep_movsb(mut a)
        x64_bind_label(mut a, lbl_done)

        pop_r(mut a, RCX)
        pop_r(mut a, RSI)
        pop_r(mut a, RDI)
        return
    }

    if op == MOP_PREFETCH {
        let br = load_gpr(mut a, ra, va, SCRATCH_GPR)
        prefetcht0_m(mut a, br, 0)
    }
}

// ===========================================================================
// 9. Calls & Tail Calls (System V AMD64 ABI)
// ===========================================================================

// A tail jump may reuse the caller-provided stack argument area only when
// both its size and alignment meet the callee's requirements.
fn tail_args_fit(m: MirMod, fid: i64, bytes: i64, needs_ymm: bool) -> bool {
    if bytes == 0 { return true }
    let start = m.fn_param_vregs_start[fid]
    var ints = 0
    var vectors = 0
    var size = 0
    var aligned_ymm = false
    var pair_spill = false
    var i = 0
    while i < m.fn_nparams[fid] {
        let v = m.fn_param_vregs[start + i]
        let ty = if v >= 0 { m.vreg_ty[v] } else { MT_I64 }
        if x64_ty_is_xmm(ty) {
            vectors += 1
            if vectors > 8 {
                let width = x64_ty_spill_size(ty)
                if width == 32 { aligned_ymm = true }
                size = align_up(size, width) + width
            }
        } else {
            if pair_spill {
                pair_spill = false
                size += 8
            } else if v >= 0 && m.vreg_def[v] >= 0 && m.in_sub[m.vreg_def[v]] != 0 && ints == 5 {
                pair_spill = true
                size += 8
            } else {
                ints += 1
                if ints > 6 { size += 8 }
            }
        }
        i += 1
    }
    size >= bytes && (!needs_ymm || aligned_ymm)
}

fn x64_win_int_reg(idx: i64) -> i64 {
    if idx == 0 { return RCX }
    if idx == 1 { return RDX }
    if idx == 2 { return R8 }
    R9
}

// Windows x64 indirect `extern "C" fn(...)` call (`MOP_CALL_IND` with `in_sub & 1 != 0`).
// On Windows x64, function pointers to `extern "C" fn` / `@export` (and foreign C pointers)
// use the Microsoft x64 ABI (RCX/RDX/R8/R9, 32-byte shadow space, pointer-passed 16B structs,
// and hidden RCX sret pointer for 9..16B struct returns).
fn isel_win64_cfn_call_ind(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64) {
    let dst = m.in_dst[iid]
    let st = m.in_aux_start[iid]
    let ln = m.in_aux_len[iid]
    let has_sret = (m.in_sub[iid] & CALL_SUB_PAIR_RET) != 0

    var c_kind = Vec[i64].with_capacity(ln)
    var c_av0 = Vec[i64].with_capacity(ln)
    var c_av1 = Vec[i64].with_capacity(ln)
    var c_pidx = Vec[i64].with_capacity(ln)
    var num_pairs: i64 = 0
    var k: i64 = 0
    while k < ln {
        if m.aux_b[st + k] != 0 && k + 1 < ln {
            c_kind.push(2)
            c_av0.push(m.aux_a[st + k])
            c_av1.push(m.aux_a[st + k + 1])
            c_pidx.push(num_pairs)
            num_pairs += 1
            k += 2
        } else {
            let av = m.aux_a[st + k]
            let ty = m.vreg_ty[av]
            c_kind.push(if x64_ty_is_xmm(ty) { 1 } else { 0 })
            c_av0.push(av)
            c_av1.push(-1)
            c_pidx.push(-1)
            k += 1
        }
    }

    let num_c = c_kind.len()
    let sret_slots = if has_sret { 1 } else { 0 }
    let win_n = sret_slots + num_c
    let out_bytes = align_up(if win_n > 4 { win_n * 8 } else { 32 }, 16)
    let sret_off = out_bytes
    let pairs_base = out_bytes + (if has_sret { 16 } else { 0 })
    let stk_alloc = align_up(pairs_base + num_pairs * 16, 16)

    emit_stack_reserve(mut a, stk_alloc)

    // 1. Copy 16-byte struct pair args into `[rsp + pairs_base + p*16]`
    var ci: i64 = 0
    while ci < num_c {
        if c_kind[ci] == 2 {
            let boff = pairs_base + c_pidx[ci] * 16
            let av0 = c_av0[ci]
            let av1 = c_av1[ci]
            if ra.vreg_remat_kind[av0] == 1 {
                mov_ri64(mut a, SCRATCH_GPR, ra.vreg_remat_val[av0])
                mov_mr(mut a, RSP, boff, SCRATCH_GPR)
            } else {
                let r0 = load_gpr(mut a, ra, av0, SCRATCH_GPR)
                mov_mr(mut a, RSP, boff, r0)
            }
            if ra.vreg_remat_kind[av1] == 1 {
                mov_ri64(mut a, SCRATCH_GPR, ra.vreg_remat_val[av1])
                mov_mr(mut a, RSP, boff + 8, SCRATCH_GPR)
            } else {
                let r1 = load_gpr(mut a, ra, av1, SCRATCH_GPR)
                mov_mr(mut a, RSP, boff + 8, r1)
            }
        }
        ci += 1
    }

    // 2. Store Win64 stack arguments (`wi >= 4`)
    ci = 0
    while ci < num_c {
        let wi = sret_slots + ci
        if wi >= 4 {
            let ck = c_kind[ci]
            if ck == 2 {
                lea_rm(mut a, SCRATCH_GPR, RSP, pairs_base + c_pidx[ci] * 16)
                mov_mr(mut a, RSP, wi * 8, SCRATCH_GPR)
            } else if ck == 1 {
                let ax = load_xmm(mut a, m, ra, c_av0[ci], SCRATCH_XMM0)
                vmovsd_mx(mut a, RSP, wi * 8, ax)
            } else if ra.vreg_remat_kind[c_av0[ci]] == 1 {
                mov_ri64(mut a, SCRATCH_GPR, ra.vreg_remat_val[c_av0[ci]])
                mov_mr(mut a, RSP, wi * 8, SCRATCH_GPR)
            } else {
                let ar = load_gpr(mut a, ra, c_av0[ci], SCRATCH_GPR)
                mov_mr(mut a, RSP, wi * 8, ar)
            }
        }
        ci += 1
    }

    // 3. Marshal register args (`wi < 4`, non-pair) and `fp` -> R10 in parallel
    pc_clear(mut ra.pc)
    ci = 0
    while ci < num_c {
        let wi = sret_slots + ci
        if wi < 4 {
            let ck = c_kind[ci]
            if ck == 0 {
                let av = c_av0[ci]
                pc_add(mut ra.pc, PC_GPR, x64_win_int_reg(wi), pc_vreg_kind(m, ra, av), pc_vreg_val(ra, av))
            } else if ck == 1 {
                let av = c_av0[ci]
                pc_add(mut ra.pc, PC_XMM64, wi, pc_vreg_kind(m, ra, av), pc_vreg_val(ra, av))
            }
        }
        ci += 1
    }
    let fp = m.in_a[iid]
    pc_add(mut ra.pc, PC_GPR, R10, pc_vreg_kind(m, ra, fp), pc_vreg_val(ra, fp))
    x64_emit_parallel_copies_mut(mut a, mut ra.pc)

    // 4. Materialize sret pointer and pair arg pointers into `wi < 4`
    if has_sret {
        lea_rm(mut a, RCX, RSP, sret_off)
    }
    ci = 0
    while ci < num_c {
        let wi = sret_slots + ci
        if wi < 4 && c_kind[ci] == 2 {
            lea_rm(mut a, x64_win_int_reg(wi), RSP, pairs_base + c_pidx[ci] * 16)
        }
        ci += 1
    }

    if ra.uses_ymm { vzeroupper(mut a) }
    call_r(mut a, R10)

    if has_sret {
        mov_rm(mut a, RAX, RSP, sret_off)
        mov_rm(mut a, RDX, RSP, sret_off + 8)
    }
    add_ri(mut a, RSP, stk_alloc)

    if has_sret && m.in_b[iid] >= 0 {
        let rslot = m.in_b[iid]
        let rdef = m.vreg_def[rslot]
        if rdef >= 0 && m.in_op[rdef] == MOP_ALLOCA && m.in_sub[rdef] <= 16 && ra.alloca_off[rdef] != 0 {
            let roff = ra.alloca_off[rdef]
            mov_mr(mut a, RBP, roff, RAX)
            mov_mr(mut a, RBP, roff + 8, RDX)
        } else {
            let sr = load_gpr(mut a, ra, rslot, SCRATCH_GPR)
            mov_mr(mut a, sr, 0, RAX)
            mov_mr(mut a, sr, 8, RDX)
        }
    }

    if dst >= 0 {
        if x64_ty_is_xmm(m.in_ty[iid]) {
            store_xmm(mut a, m, ra, dst, XMM0)
        } else {
            store_gpr(mut a, ra, dst, RAX)
        }
    }
}

fn isel_call(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64, is_tail: bool) {
    let op = m.in_op[iid]
    if a.windows && op == MOP_CALL_IND && !is_tail && (m.in_sub[iid] & 1) != 0 {
        isel_win64_cfn_call_ind(mut a, m, mut ra, iid)
        return
    }
    let dst = m.in_dst[iid]
    let st = m.in_aux_start[iid]
    let ln = m.in_aux_len[iid]

    // 1. Classify arguments into register args (int 0..5, flt 0..7) vs stack overflow args
    ra.stk_vregs.clear()
    ra.stk_offs.clear()
    pc_clear(mut ra.pc)

    var int_idx: i64 = 0
    var flt_idx: i64 = 0
    var stk_bytes: i64 = 0
    var stack_ymm = false
    var register_ymm = false
    var pair_spill = false

    var k: i64 = 0
    while k < ln {
        let av = m.aux_a[st + k]
        let ty = m.vreg_ty[av]
        let sk = pc_vreg_kind(m, ra, av)
        let sv = pc_vreg_val(ra, av)

        if x64_ty_is_xmm(ty) {
            if flt_idx < 8 {
                if ty == MT_V256 { register_ymm = true }
                let dk = if ty == MT_V256 { PC_YMM256 } else if ty == MT_V128 { PC_XMM128 } else { PC_XMM64 }
                pc_add(mut ra.pc, dk, x64_sysv_flt_reg(flt_idx), sk, sv)
                flt_idx += 1
            } else {
                let ssz = x64_ty_spill_size(ty)
                if ssz == 32 { stack_ymm = true }
                stk_bytes = align_up(stk_bytes, ssz)
                ra.stk_vregs.push(av)
                ra.stk_offs.push(stk_bytes)
                stk_bytes += ssz
            }
        } else {
            var on_stack = false
            if pair_spill {
                pair_spill = false
                on_stack = true
            } else if m.aux_b[st + k] != 0 && int_idx == 5 {
                pair_spill = true
                on_stack = true
            }
            if !on_stack && int_idx < 6 {
                pc_add(mut ra.pc, PC_GPR, x64_sysv_int_reg(int_idx), sk, sv)
                int_idx += 1
            } else {
                ra.stk_vregs.push(av)
                ra.stk_offs.push(stk_bytes)
                stk_bytes += 8
            }
        }
        k += 1
    }

    // For indirect call/tailcall, route fn_ptr into R10 simultaneously in parallel copy!
    let is_ind = op == MOP_CALL_IND || op == MOP_TAILCALL_IND
    if is_ind {
        let fp = m.in_a[iid]
        let fpk = pc_vreg_kind(m, ra, fp)
        let fpv = pc_vreg_val(ra, fp)
        pc_add(mut ra.pc, PC_GPR, R10, fpk, fpv)
    }

    // The allocator keeps a frame for calls with stack arguments. The return
    // address at [rbp + 8] remains in place across the tail jump.
    if is_tail && !x64_fn_needs_darwin_tls(a, m, ra.fid) && tail_args_fit(m, ra.fid, stk_bytes, stack_ymm) {
        var si = 0
        while si < ra.stk_vregs.len() {
            let av = ra.stk_vregs[si]
            let ty = m.vreg_ty[av]
            let dk = if ty == MT_V256 { PC_MEM_RBP_YMM256 }
                else if ty == MT_V128 { PC_MEM_RBP_XMM128 }
                else if x64_ty_is_xmm(ty) { PC_MEM_RBP_XMM64 }
                else { PC_MEM_RBP_GPR }
            let sk = pc_vreg_kind(m, ra, av)
            let sv = pc_vreg_val(ra, av)
            pc_add(mut ra.pc, dk, 16 + ra.stk_offs[si], sk, sv)
            si += 1
        }
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)
        emit_epilogue_teardown(mut a, ra)
        if op == MOP_TAILCALL {
            jmp_fn(mut a, m.in_imm[iid])
        } else {
            jmp_r(mut a, R10)
        }
        return
    }

    // 3. Regular call (or stack-overflowing tail call fallback):
    //    Allocate 16-byte aligned outgoing stack arg area first (uses RSP; locals use RBP!)
    let stk_alloc = align_up(stk_bytes, 16)
    if stk_alloc > 0 {
        emit_stack_reserve(mut a, stk_alloc)
        if stack_ymm { and_ri(mut a, RSP, -32) }
        var si: i64 = 0
        while si < ra.stk_vregs.len() {
            let av = ra.stk_vregs[si]
            let off = ra.stk_offs[si]
            let ty = m.vreg_ty[av]
            if x64_ty_is_xmm(ty) {
                let ax = load_xmm(mut a, m, ra, av, SCRATCH_XMM0)
                if ty == MT_V256 { vmovdqu_my(mut a, RSP, off, ax) }
                else if ty == MT_V128 { vmovdqu_mx(mut a, RSP, off, ax) }
                else { vmovsd_mx(mut a, RSP, off, ax) }
            } else if ra.vreg_remat_kind[av] == 1 {
                mov_ri64(mut a, SCRATCH_GPR, ra.vreg_remat_val[av])
                mov_mr(mut a, RSP, off, SCRATCH_GPR)
            } else {
                let ar = load_gpr(mut a, ra, av, SCRATCH_GPR)
                mov_mr(mut a, RSP, off, ar)
            }
            si += 1
        }
    }

    // Marshal all register arguments (and R10 fn_ptr if indirect) cleanly
    x64_emit_parallel_copies_mut(mut a, mut ra.pc)

    if op == MOP_CALL_EXT {
        if ra.uses_ymm && !register_ymm {
            vzeroupper(mut a)
        }
        // System V AMD64 variadic ABI: AL = number of XMM args passed in registers
        mov_ri64(mut a, RAX, flt_idx)
        call_ext(mut a, m.in_imm[iid])
    } else if op == MOP_CALL || op == MOP_TAILCALL {
        call_fn(mut a, m.in_imm[iid])
    } else {
        if op == MOP_CALL_IND && (m.in_sub[iid] & 1) != 0 {
            if ra.uses_ymm && !register_ymm { vzeroupper(mut a) }
            mov_ri64(mut a, RAX, flt_idx)
        }
        call_r(mut a, R10)
    }

    if stack_ymm {
        lea_rm(mut a, RSP, RBP, -ra.frame_size)
    } else if stk_alloc > 0 {
        add_ri(mut a, RSP, stk_alloc)
    }

    if is_tail {
        // Fallback tail call with stack args: return value is already in RAX/XMM0
        emit_epilogue_teardown(mut a, ra)
        ret(mut a)
        return
    }

    if (m.in_sub[iid] & CALL_SUB_PAIR_RET) != 0 && m.in_b[iid] >= 0 {
        let rslot = m.in_b[iid]
        let rdef = m.vreg_def[rslot]
        if rdef >= 0 && m.in_op[rdef] == MOP_ALLOCA && m.in_sub[rdef] <= 16 && ra.alloca_off[rdef] != 0 {
            let roff = ra.alloca_off[rdef]
            mov_mr(mut a, RBP, roff, RAX)
            mov_mr(mut a, RBP, roff + 8, RDX)
        } else {
            let sr = load_gpr(mut a, ra, rslot, SCRATCH_GPR)
            mov_mr(mut a, sr, 0, RAX)
            mov_mr(mut a, sr, 8, RDX)
        }
    }

    if dst >= 0 {
        if x64_ty_is_xmm(m.in_ty[iid]) {
            store_xmm(mut a, m, ra, dst, XMM0)
        } else {
            store_gpr(mut a, ra, dst, RAX)
        }
    }
}

// ===========================================================================
// 10. Syscalls, Atomics, Fiber Swap, Hardware Crypto, RDTSC & CPUID
// ===========================================================================

fn isel_sys_atomic_hw(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    let vc = m.in_c[iid]

    if op == MOP_THREAD_PTR {
        // Darwin owns GS. R15 is reserved throughout Grace code and preserved
        // by System V callees, including libSystem.
        if a.darwin {
            store_gpr(mut a, ra, dst, R15)
            return
        }
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        mov_gs_disp(mut a, dr, if a.windows { 0x28 } else { 0 })
        store_gpr(mut a, ra, dst, dr)
        return
    }

    if op == MOP_SET_THREAD_PTR {
        load_gpr_into(mut a, ra, va, R15)
        return
    }

    if op == MOP_SYSCALL {
        pc_clear(mut ra.pc)
        if va >= 0 {
            let sk = pc_vreg_kind(m, ra, va)
            let sv = pc_vreg_val(ra, va)
            pc_add(mut ra.pc, PC_GPR, RAX, sk, sv)
        } else {
            pc_add(mut ra.pc, PC_GPR, RAX, PC_IMM64, m.in_imm[iid])
        }
        let st = m.in_aux_start[iid]
        let ln = m.in_aux_len[iid]
        var k: i64 = 0
        while k < ln && k < 6 {
            let av = m.aux_a[st + k]
            let sreg = sysv_syscall_arg_reg(k)
            let sk = pc_vreg_kind(m, ra, av)
            let sv = pc_vreg_val(ra, av)
            pc_add(mut ra.pc, PC_GPR, sreg, sk, sv)
            k += 1
        }
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)
        if m.in_sub[iid] == 1 {
            // __sys.clone passes the trampoline and its argument in R8/R9.
            // Save them on the child stack before SYS_clone switches RSP.
            // The child must not access any of the parent's spills or frame.
            sub_ri(mut a, RSI, 16)
            mov_mr(mut a, RSI, 0, R8)
            mov_mr(mut a, RSI, 8, R9)
            xor_rr(mut a, R8, R8)
            syscall(mut a)
            let parent = x64_new_label(mut a)
            test_rr(mut a, RAX, RAX)
            jcc_lbl(mut a, XCC_NE, parent)
            pop_r(mut a, SCRATCH_GPR)
            pop_r(mut a, RDI)
            xor_rr(mut a, RBP, RBP)
            call_r(mut a, SCRATCH_GPR)
            // If the trampoline returns, exit the calling thread only.
            xor_rr(mut a, RDI, RDI)
            mov_ri64(mut a, RAX, 60)
            syscall(mut a)
            ud2(mut a)
            x64_bind_label(mut a, parent)
        } else {
            syscall(mut a)
        }
        if dst >= 0 {
            store_gpr(mut a, ra, dst, RAX)
        }
        return
    }

    if op == MOP_ATOMIC_LOAD {
        let pr = load_gpr(mut a, ra, va, SCRATCH_GPR)
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        mov_rm(mut a, dr, pr, 0)
        store_gpr(mut a, ra, dst, dr)
        return
    }

    if op == MOP_ATOMIC_STORE {
        let ord = m.in_sub[iid]
        let aloc = ra.vreg_loc[va]
        let bloc = ra.vreg_loc[vb]
        if aloc >= 0 && bloc >= 0 {
            mov_mr(mut a, aloc, 0, bloc)
        } else if aloc >= 0 {
            load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
            mov_mr(mut a, aloc, 0, SCRATCH_GPR)
        } else if bloc >= 0 {
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            mov_mr(mut a, SCRATCH_GPR, 0, bloc)
        } else {
            push_r(mut a, RAX)
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            load_gpr_into(mut a, ra, vb, RAX)
            mov_mr(mut a, SCRATCH_GPR, 0, RAX)
            pop_r(mut a, RAX)
        }
        // Under x86-64 TSO, aligned stores already have release semantics.
        // Only seq_cst (ord == 0) requires a full store-load fence.
        if ord == 0 { mfence(mut a) }
        return
    }

    if op == MOP_ATOMIC_XADD || op == MOP_ATOMIC_XCHG {
        let aloc = ra.vreg_loc[va]
        if aloc >= 0 {
            load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
            if op == MOP_ATOMIC_XADD {
                lock_xadd_mr(mut a, aloc, 0, SCRATCH_GPR)
            } else {
                xchg_mr(mut a, aloc, 0, SCRATCH_GPR)
            }
            store_gpr(mut a, ra, dst, SCRATCH_GPR)
        } else {
            let dloc = if dst >= 0 { ra.vreg_loc[dst] } else { -1 }
            if dloc != RAX { push_r(mut a, RAX) }
            load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
            load_gpr_into(mut a, ra, va, RAX)
            if op == MOP_ATOMIC_XADD {
                lock_xadd_mr(mut a, RAX, 0, SCRATCH_GPR)
            } else {
                xchg_mr(mut a, RAX, 0, SCRATCH_GPR)
            }
            store_gpr(mut a, ra, dst, SCRATCH_GPR)
            if dloc != RAX { pop_r(mut a, RAX) }
        }
        return
    }

    if op == MOP_ATOMIC_CAS {
        let dloc = if dst >= 0 { ra.vreg_loc[dst] } else { -1 }
        if dloc != RAX { push_r(mut a, RAX) }
        if dloc != RCX { push_r(mut a, RCX) }
        if dloc != RDX { push_r(mut a, RDX) }
        pc_clear(mut ra.pc)
        let k0 = pc_vreg_kind(m, ra, va); let v0 = pc_vreg_val(ra, va)
        let k1 = pc_vreg_kind(m, ra, vb); let v1 = pc_vreg_val(ra, vb)
        let k2 = pc_vreg_kind(m, ra, vc); let v2 = pc_vreg_val(ra, vc)
        pc_add(mut ra.pc, PC_GPR, RDX, k0, v0)
        pc_add(mut ra.pc, PC_GPR, RAX, k1, v1)
        pc_add(mut ra.pc, PC_GPR, RCX, k2, v2)
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)

        lock_cmpxchg_mr(mut a, RDX, 0, RCX)
        if dst >= 0 {
            if m.in_ty[iid] == MT_BOOL {
                setcc(mut a, XCC_E, SCRATCH_GPR)
                movzx_r64_r8(mut a, SCRATCH_GPR, SCRATCH_GPR)
                store_gpr(mut a, ra, dst, SCRATCH_GPR)
            } else {
                store_gpr(mut a, ra, dst, RAX)
            }
        }
        if dloc != RDX { pop_r(mut a, RDX) }
        if dloc != RCX { pop_r(mut a, RCX) }
        if dloc != RAX { pop_r(mut a, RAX) }
        return
    }

    if op == MOP_ATOMIC_AND || op == MOP_ATOMIC_OR || op == MOP_ATOMIC_XOR {
        if dst < 0 {
            // Void atomic bitop: single `LOCK AND/OR/XOR [ptr], val`
            let aloc = ra.vreg_loc[va]
            if aloc >= 0 {
                load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
                if op == MOP_ATOMIC_AND { lock_and_mr(mut a, aloc, 0, SCRATCH_GPR) }
                else if op == MOP_ATOMIC_OR { lock_or_mr(mut a, aloc, 0, SCRATCH_GPR) }
                else { lock_xor_mr(mut a, aloc, 0, SCRATCH_GPR) }
            } else {
                push_r(mut a, RAX)
                load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
                load_gpr_into(mut a, ra, va, RAX)
                if op == MOP_ATOMIC_AND { lock_and_mr(mut a, RAX, 0, SCRATCH_GPR) }
                else if op == MOP_ATOMIC_OR { lock_or_mr(mut a, RAX, 0, SCRATCH_GPR) }
                else { lock_xor_mr(mut a, RAX, 0, SCRATCH_GPR) }
                pop_r(mut a, RAX)
            }
        } else {
            // Fetch-and-op returning previous value via lock-free CAS loop
            let dloc = ra.vreg_loc[dst]
            if dloc != RAX { push_r(mut a, RAX) }
            if dloc != RCX { push_r(mut a, RCX) }
            if dloc != RDX { push_r(mut a, RDX) }
            pc_clear(mut ra.pc)
            let k0 = pc_vreg_kind(m, ra, va); let v0 = pc_vreg_val(ra, va)
            let k1 = pc_vreg_kind(m, ra, vb); let v1 = pc_vreg_val(ra, vb)
            pc_add(mut ra.pc, PC_GPR, RDX, k0, v0)
            pc_add(mut ra.pc, PC_GPR, RCX, k1, v1)
            x64_emit_parallel_copies_mut(mut a, mut ra.pc)

            mov_rm(mut a, RAX, RDX, 0)
            let lbl_retry = x64_new_label(mut a)
            x64_bind_label(mut a, lbl_retry)
            mov_rr(mut a, SCRATCH_GPR, RAX)
            if op == MOP_ATOMIC_AND { and_rr(mut a, SCRATCH_GPR, RCX) }
            else if op == MOP_ATOMIC_OR { or_rr(mut a, SCRATCH_GPR, RCX) }
            else { xor_rr(mut a, SCRATCH_GPR, RCX) }
            lock_cmpxchg_mr(mut a, RDX, 0, SCRATCH_GPR)
            jcc_lbl(mut a, XCC_NE, lbl_retry)
            store_gpr(mut a, ra, dst, RAX)

            if dloc != RDX { pop_r(mut a, RDX) }
            if dloc != RCX { pop_r(mut a, RCX) }
            if dloc != RAX { pop_r(mut a, RAX) }
        }
        return
    }

    if op == MOP_FENCE {
        if m.in_sub[iid] == 0 { mfence(mut a) }
        return
    }

    if op == MOP_PAUSE {
        pause(mut a)
        return
    }

    if op == MOP_FIBER_SWAP {
        // Inline context switch: pushes resume RIP + callee-saved regs (rbx..r15),
        // stores RSP into [old_sp_ptr], loads RSP = new_sp, pops r15..rbx, returns!
        pc_clear(mut ra.pc)
        let k0 = pc_vreg_kind(m, ra, va); let v0 = pc_vreg_val(ra, va)
        let k1 = pc_vreg_kind(m, ra, vb); let v1 = pc_vreg_val(ra, vb)
        pc_add(mut ra.pc, PC_GPR, RDI, k0, v0)
        pc_add(mut ra.pc, PC_GPR, RSI, k1, v1)
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)

        let lbl_swap = x64_new_label(mut a)
        let lbl_resumed = x64_new_label(mut a)
        call_lbl(mut a, lbl_swap)
        jmp_lbl(mut a, lbl_resumed)
        x64_bind_label(mut a, lbl_swap)
        push_r(mut a, RBX)
        push_r(mut a, RBP)
        push_r(mut a, R12)
        push_r(mut a, R13)
        push_r(mut a, R14)
        push_r(mut a, R15)
        mov_mr(mut a, RDI, 0, RSP)
        mov_rr(mut a, RSP, RSI)
        pop_r(mut a, R15)
        pop_r(mut a, R14)
        pop_r(mut a, R13)
        pop_r(mut a, R12)
        pop_r(mut a, RBP)
        pop_r(mut a, RBX)
        ret(mut a)
        x64_bind_label(mut a, lbl_resumed)
        return
    }

    if op == MOP_CRC32_U64 || op == MOP_CRC32_U8 {
        if dst < 0 { return }
        let dloc = ra.vreg_loc[dst]
        let bloc = ra.vreg_loc[vb]
        if dloc >= 0 && bloc >= 0 && dloc != bloc {
            load_gpr_into(mut a, ra, va, dloc)
            if op == MOP_CRC32_U64 { crc32_r64_r64(mut a, dloc, bloc) }
            else { crc32_r64_r8(mut a, dloc, bloc) }
        } else if bloc >= 0 {
            load_gpr_into(mut a, ra, va, SCRATCH_GPR)
            if op == MOP_CRC32_U64 { crc32_r64_r64(mut a, SCRATCH_GPR, bloc) }
            else { crc32_r64_r8(mut a, SCRATCH_GPR, bloc) }
            store_gpr(mut a, ra, dst, SCRATCH_GPR)
        } else {
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            if dr != SCRATCH_GPR {
                load_gpr_into(mut a, ra, va, dr)
                load_gpr_into(mut a, ra, vb, SCRATCH_GPR)
                if op == MOP_CRC32_U64 { crc32_r64_r64(mut a, dr, SCRATCH_GPR) }
                else { crc32_r64_r8(mut a, dr, SCRATCH_GPR) }
            } else {
                push_r(mut a, RAX)
                load_gpr_into(mut a, ra, va, SCRATCH_GPR)
                load_gpr_into(mut a, ra, vb, RAX)
                if op == MOP_CRC32_U64 { crc32_r64_r64(mut a, SCRATCH_GPR, RAX) }
                else { crc32_r64_r8(mut a, SCRATCH_GPR, RAX) }
                mov_mr(mut a, RBP, ra.vreg_spill_off[dst], SCRATCH_GPR)
                pop_r(mut a, RAX)
            }
        }
        return
    }

    if op == MOP_AESENC || op == MOP_AESENCLAST || op == MOP_PCLMUL ||
       op == MOP_SHA256MSG1 || op == MOP_SHA256MSG2
    {
        if dst < 0 { return }
        let dloc = ra.vreg_loc[dst]
        let bloc = ra.vreg_loc[vb]
        let dx = if dloc >= 0 && dloc != bloc { dloc } else { SCRATCH_XMM0 }
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        load_xmm_into(mut a, m, ra, va, dx)
        if op == MOP_AESENC { aesenc(mut a, dx, bx) }
        else if op == MOP_AESENCLAST { aesenclast(mut a, dx, bx) }
        else if op == MOP_PCLMUL { pclmulqdq(mut a, dx, bx, m.in_imm[iid]) }
        else if op == MOP_SHA256MSG1 { sha256msg1(mut a, dx, bx) }
        else { sha256msg2(mut a, dx, bx) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_AESKEYGEN {
        if dst < 0 { return }
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        aeskeygenassist(mut a, dx, ax, m.in_imm[iid])
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_SHA256RNDS2 {
        if dst < 0 { return }
        let dloc = ra.vreg_loc[dst]
        let bloc = ra.vreg_loc[vb]
        let cloc = if vc >= 0 { ra.vreg_loc[vc] } else { -1 }
        let need_load_x0 = vc >= 0 && cloc != XMM0
        let need_save_x0 = need_load_x0 && dloc != XMM0
        let in_place = dloc >= 0 && dloc != bloc && !(vc >= 0 && dloc == XMM0) && !(need_load_x0 && dloc == cloc)
        let dx = if in_place { dloc } else { SCRATCH_XMM0 }
        if need_save_x0 {
            // SCRATCH_XMM1 may be needed for a spilled second operand.
            if ra.uses_ymm { vmovdqu_yy(mut a, SCRATCH_XMM2, YMM0) }
            else { vmovdqu_xx(mut a, SCRATCH_XMM2, XMM0) }
        }
        load_xmm_into(mut a, m, ra, va, dx)
        var bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        if need_load_x0 {
            // If `b` was in XMM0, move `b` aside before setting XMM0 = wk
            if bx == XMM0 && !need_save_x0 {
                vmovdqu_xx(mut a, SCRATCH_XMM1, XMM0)
                bx = SCRATCH_XMM1
            } else if bx == XMM0 && need_save_x0 {
                bx = SCRATCH_XMM2
            }
            load_xmm_into(mut a, m, ra, vc, XMM0)
        }
        sha256rnds2(mut a, dx, bx)
        if need_save_x0 {
            if ra.uses_ymm { vmovdqu_yy(mut a, YMM0, SCRATCH_XMM2) }
            else { vmovdqu_xx(mut a, XMM0, SCRATCH_XMM2) }
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_RDTSC {
        if dst < 0 { return }
        let dloc = ra.vreg_loc[dst]
        if dloc != RAX { push_r(mut a, RAX) }
        if dloc != RDX { push_r(mut a, RDX) }
        rdtsc(mut a)
        shl_ri(mut a, RDX, 32)
        or_rr(mut a, RAX, RDX)
        store_gpr(mut a, ra, dst, RAX)
        if dloc != RDX { pop_r(mut a, RDX) }
        if dloc != RAX { pop_r(mut a, RAX) }
        return
    }

    if op == MOP_CPUID {
        if m.in_sub[iid] >= 16 {
            isel_cpuid_kernel(mut a, m, mut ra, iid)
            return
        }
        let dloc = if dst >= 0 { ra.vreg_loc[dst] } else { -1 }
        if dloc != RAX { push_r(mut a, RAX) }
        if dloc != RBX { push_r(mut a, RBX) }
        if dloc != RCX { push_r(mut a, RCX) }
        if dloc != RDX { push_r(mut a, RDX) }
        if vc >= 0 && dloc != R10 { push_r(mut a, R10) }
        pc_clear(mut ra.pc)
        if vc >= 0 {
            let kc = pc_vreg_kind(m, ra, vc); let vc_v = pc_vreg_val(ra, vc)
            pc_add(mut ra.pc, PC_GPR, R10, kc, vc_v)
        }
        let ka = pc_vreg_kind(m, ra, va); let va_v = pc_vreg_val(ra, va)
        pc_add(mut ra.pc, PC_GPR, RAX, ka, va_v)
        if vb >= 0 {
            let kb = pc_vreg_kind(m, ra, vb); let vb_v = pc_vreg_val(ra, vb)
            pc_add(mut ra.pc, PC_GPR, RCX, kb, vb_v)
        } else {
            pc_add(mut ra.pc, PC_GPR, RCX, PC_IMM64, 0)
        }
        x64_emit_parallel_copies_mut(mut a, mut ra.pc)
        cpuid(mut a)
        if vc >= 0 {
            mov_m32_r(mut a, R10, 0, RAX)
            mov_m32_r(mut a, R10, 4, RBX)
            mov_m32_r(mut a, R10, 8, RCX)
            mov_m32_r(mut a, R10, 12, RDX)
            if dloc != R10 { pop_r(mut a, R10) }
        }
        let which = m.in_sub[iid]
        let out_r =
            if which == 1 { RBX }
            else if which == 2 { RCX }
            else if which == 3 { RDX }
            else { RAX }
        store_gpr(mut a, ra, dst, out_r)
        if dloc != RDX { pop_r(mut a, RDX) }
        if dloc != RCX { pop_r(mut a, RCX) }
        if dloc != RBX { pop_r(mut a, RBX) }
        if dloc != RAX { pop_r(mut a, RAX) }
    }
}

fn x64_store_stack_u64s_8(mut a: X64Asm, w0: i64, w1: i64, w2: i64, w3: i64, w4: i64, w5: i64, w6: i64, w7: i64) {
    mov_ri64(mut a, R11, w0); mov_mr(mut a, RSP, 0, R11)
    mov_ri64(mut a, R11, w1); mov_mr(mut a, RSP, 8, R11)
    mov_ri64(mut a, R11, w2); mov_mr(mut a, RSP, 16, R11)
    mov_ri64(mut a, R11, w3); mov_mr(mut a, RSP, 24, R11)
    mov_ri64(mut a, R11, w4); mov_mr(mut a, RSP, 32, R11)
    mov_ri64(mut a, R11, w5); mov_mr(mut a, RSP, 40, R11)
    mov_ri64(mut a, R11, w6); mov_mr(mut a, RSP, 48, R11)
    mov_ri64(mut a, R11, w7); mov_mr(mut a, RSP, 56, R11)
}

// Kernel sub=17: 256B AVX-512 VPCLMULQDQ Castagnoli CRC-32C fold (caller-saved regs only).
fn emit_x64_crc32c_vpclmul(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64) {
    let dst = m.in_dst[iid]
    pc_clear(mut ra.pc)
    let ka = pc_vreg_kind(m, ra, m.in_a[iid]); let va_v = pc_vreg_val(ra, m.in_a[iid])
    let kb = pc_vreg_kind(m, ra, m.in_b[iid]); let vb_v = pc_vreg_val(ra, m.in_b[iid])
    let kc = pc_vreg_kind(m, ra, m.in_c[iid]); let vc_v = pc_vreg_val(ra, m.in_c[iid])
    pc_add(mut ra.pc, PC_GPR, RAX, ka, va_v)
    pc_add(mut ra.pc, PC_GPR, R8, kb, vb_v)
    pc_add(mut ra.pc, PC_GPR, R9, kc, vc_v)
    x64_emit_parallel_copies_mut(mut a, mut ra.pc)

    let lbl_loop = x64_new_label(mut a)
    let lbl_final = x64_new_label(mut a)
    let lbl_fin_loop = x64_new_label(mut a)
    let lbl_done = x64_new_label(mut a)

    mov_rr32(mut a, RAX, RAX)
    and_ri(mut a, R9, -256)
    test_rr(mut a, R9, R9)
    jcc_lbl(mut a, XCC_E, lbl_done)
    add_rr(mut a, R9, R8)

    z_vmovdqu64_rm(mut a, 0, R8, 0)
    z_vmovdqu64_rm(mut a, 1, R8, 64)
    z_vmovdqu64_rm(mut a, 2, R8, 128)
    z_vmovdqu64_rm(mut a, 3, R8, 192)
    vmovq_xr(mut a, 4, RAX)
    z_vpxorq(mut a, 0, 0, 4)
    add_ri(mut a, R8, 256)
    cmp_rr(mut a, R8, R9)
    jcc_lbl(mut a, XCC_AE, lbl_final)

    sub_ri(mut a, RSP, 16)
    mov_ri64(mut a, R11, 0x00000000dcb17aa4)
    mov_mr(mut a, RSP, 0, R11)
    mov_ri64(mut a, R11, 0x00000000b9e02b86)
    mov_mr(mut a, RSP, 8, R11)
    z_vbroadcasti32x4_m(mut a, 20, RSP, 0)
    add_ri(mut a, RSP, 16)

    x64_align(mut a, 16)
    x64_bind_label(mut a, lbl_loop)
    z_vpclmulqdq(mut a, 4, 0, 20, 0x00)
    z_vpclmulqdq(mut a, 0, 0, 20, 0x11)
    z_vpternlogq_m(mut a, 0, 4, R8, 0, 0x96)
    z_vpclmulqdq(mut a, 5, 1, 20, 0x00)
    z_vpclmulqdq(mut a, 1, 1, 20, 0x11)
    z_vpternlogq_m(mut a, 1, 5, R8, 64, 0x96)
    z_vpclmulqdq(mut a, 16, 2, 20, 0x00)
    z_vpclmulqdq(mut a, 2, 2, 20, 0x11)
    z_vpternlogq_m(mut a, 2, 16, R8, 128, 0x96)
    z_vpclmulqdq(mut a, 17, 3, 20, 0x00)
    z_vpclmulqdq(mut a, 3, 3, 20, 0x11)
    z_vpternlogq_m(mut a, 3, 17, R8, 192, 0x96)
    add_ri(mut a, R8, 256)
    cmp_rr(mut a, R8, R9)
    jcc_lbl(mut a, XCC_B, lbl_loop)

    x64_bind_label(mut a, lbl_final)
    sub_ri(mut a, RSP, 256)
    z_vmovdqu64_mr(mut a, RSP, 0, 0)
    z_vmovdqu64_mr(mut a, RSP, 64, 1)
    z_vmovdqu64_mr(mut a, RSP, 128, 2)
    z_vmovdqu64_mr(mut a, RSP, 192, 3)
    xor_rr(mut a, RAX, RAX)
    mov_rr(mut a, R8, RSP)
    mov_rr(mut a, R9, RSP)
    add_ri(mut a, R9, 256)
    x64_bind_label(mut a, lbl_fin_loop)
    crc32_r64_m64(mut a, RAX, R8, 0)
    crc32_r64_m64(mut a, RAX, R8, 8)
    crc32_r64_m64(mut a, RAX, R8, 16)
    crc32_r64_m64(mut a, RAX, R8, 24)
    add_ri(mut a, R8, 32)
    cmp_rr(mut a, R8, R9)
    jcc_lbl(mut a, XCC_B, lbl_fin_loop)
    add_ri(mut a, RSP, 256)
    vzeroupper(mut a)

    x64_bind_label(mut a, lbl_done)
    store_gpr(mut a, ra, dst, RAX)
}

// Kernel sub=18: 2x-unrolled AVX-512 VBMI Base64 encode (96B->128B / 48B->64B).
fn emit_x64_b64_encode_vbmi(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64) {
    let dst = m.in_dst[iid]
    let is_url = m.in_imm[iid] != 0
    pc_clear(mut ra.pc)
    let ka = pc_vreg_kind(m, ra, m.in_a[iid]); let va_v = pc_vreg_val(ra, m.in_a[iid])
    let kb = pc_vreg_kind(m, ra, m.in_b[iid]); let vb_v = pc_vreg_val(ra, m.in_b[iid])
    let kc = pc_vreg_kind(m, ra, m.in_c[iid]); let vc_v = pc_vreg_val(ra, m.in_c[iid])
    pc_add(mut ra.pc, PC_GPR, R8, ka, va_v)
    pc_add(mut ra.pc, PC_GPR, R9, kb, vb_v)
    pc_add(mut ra.pc, PC_GPR, R10, kc, vc_v)
    x64_emit_parallel_copies_mut(mut a, mut ra.pc)

    let lbl_loop2 = x64_new_label(mut a)
    let lbl_loop1_prep = x64_new_label(mut a)
    let lbl_loop1 = x64_new_label(mut a)
    let lbl_fin = x64_new_label(mut a)
    let lbl_done = x64_new_label(mut a)

    xor_rr(mut a, RAX, RAX)
    cmp_ri(mut a, R10, 64)
    jcc_lbl(mut a, XCC_L, lbl_done)
    mov_rr(mut a, RDX, R8)

    sub_ri(mut a, RSP, 64)
    x64_store_stack_u64s_8(mut a,
        0x0405030401020001, 0x0a0b090a07080607, 0x10110f100d0e0c0d, 0x1617151613141213,
        0x1c1d1b1c191a1819, 0x222321221f201e1f, 0x2829272825262425, 0x2e2f2d2e2b2c2a2b)
    z_vmovdqu64_rm(mut a, 16, RSP, 0)
    let last_alp = if is_url { 0x5f2d393837363534 } else { 0x2f2b393837363534 }
    x64_store_stack_u64s_8(mut a,
        0x4847464544434241, 0x504f4e4d4c4b4a49, 0x5857565554535251, 0x6665646362615a59,
        0x6e6d6c6b6a696867, 0x767574737271706f, 0x333231307a797877, last_alp)
    z_vmovdqu64_rm(mut a, 21, RSP, 0)
    add_ri(mut a, RSP, 64)

    mov_ri64(mut a, R11, 0x0fc0fc00); z_vpbroadcastd_r32(mut a, 17, R11)
    mov_ri64(mut a, R11, 0x04000040); z_vpbroadcastd_r32(mut a, 18, R11)
    mov_ri64(mut a, R11, 0x003f03f0); z_vpbroadcastd_r32(mut a, 19, R11)
    mov_ri64(mut a, R11, 0x01000010); z_vpbroadcastd_r32(mut a, 20, R11)

    mov_rr(mut a, RCX, R10)
    sub_ri(mut a, RCX, 112)
    jcc_lbl(mut a, XCC_L, lbl_loop1_prep)
    add_rr(mut a, RCX, R8)
    x64_align(mut a, 16)
    x64_bind_label(mut a, lbl_loop2)
    z_vmovdqu64_rm(mut a, 0, R8, 0)
    z_vmovdqu64_rm(mut a, 2, R8, 48)
    z_vpermb(mut a, 0, 16, 0)
    z_vpermb(mut a, 2, 16, 2)
    z_vpandq(mut a, 1, 0, 17)
    z_vpandq(mut a, 3, 2, 17)
    z_vpmulhuw(mut a, 1, 1, 18)
    z_vpmulhuw(mut a, 3, 3, 18)
    z_vpandq(mut a, 0, 0, 19)
    z_vpandq(mut a, 2, 2, 19)
    z_vpmullw(mut a, 0, 0, 20)
    z_vpmullw(mut a, 2, 2, 20)
    z_vporq(mut a, 0, 0, 1)
    z_vporq(mut a, 2, 2, 3)
    z_vpermb(mut a, 0, 0, 21)
    z_vpermb(mut a, 2, 2, 21)
    z_vmovdqu64_mr(mut a, R9, 0, 0)
    z_vmovdqu64_mr(mut a, R9, 64, 2)
    add_ri(mut a, R8, 96)
    add_ri(mut a, R9, 128)
    cmp_rr(mut a, R8, RCX)
    jcc_lbl(mut a, XCC_BE, lbl_loop2)

    x64_bind_label(mut a, lbl_loop1_prep)
    sub_ri(mut a, R10, 64)
    add_rr(mut a, R10, RDX)
    x64_bind_label(mut a, lbl_loop1)
    cmp_rr(mut a, R8, R10)
    jcc_lbl(mut a, XCC_A, lbl_fin)
    z_vmovdqu64_rm(mut a, 0, R8, 0)
    z_vpermb(mut a, 0, 16, 0)
    z_vpandq(mut a, 1, 0, 17)
    z_vpmulhuw(mut a, 1, 1, 18)
    z_vpandq(mut a, 0, 0, 19)
    z_vpmullw(mut a, 0, 0, 20)
    z_vporq(mut a, 0, 0, 1)
    z_vpermb(mut a, 0, 0, 21)
    z_vmovdqu64_mr(mut a, R9, 0, 0)
    add_ri(mut a, R8, 48)
    add_ri(mut a, R9, 64)
    jmp_lbl(mut a, lbl_loop1)

    x64_bind_label(mut a, lbl_fin)
    mov_rr(mut a, RAX, R8)
    sub_rr(mut a, RAX, RDX)
    vzeroupper(mut a)

    x64_bind_label(mut a, lbl_done)
    store_gpr(mut a, ra, dst, RAX)
}

// Kernel sub=19: 2x-unrolled AVX-512 VBMI Base64 decode (128B->96B / 64B->48B, exact 0..255 check).
fn emit_x64_b64_decode_vbmi(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64) {
    let dst = m.in_dst[iid]
    let is_url = m.in_imm[iid] != 0
    pc_clear(mut ra.pc)
    let ka = pc_vreg_kind(m, ra, m.in_a[iid]); let va_v = pc_vreg_val(ra, m.in_a[iid])
    let kb = pc_vreg_kind(m, ra, m.in_b[iid]); let vb_v = pc_vreg_val(ra, m.in_b[iid])
    let kc = pc_vreg_kind(m, ra, m.in_c[iid]); let vc_v = pc_vreg_val(ra, m.in_c[iid])
    pc_add(mut ra.pc, PC_GPR, R8, ka, va_v)
    pc_add(mut ra.pc, PC_GPR, R9, kb, vb_v)
    pc_add(mut ra.pc, PC_GPR, R10, kc, vc_v)
    x64_emit_parallel_copies_mut(mut a, mut ra.pc)

    let lbl_loop2 = x64_new_label(mut a)
    let lbl_loop1_prep = x64_new_label(mut a)
    let lbl_loop1 = x64_new_label(mut a)
    let lbl_fin = x64_new_label(mut a)
    let lbl_done = x64_new_label(mut a)

    xor_rr(mut a, RAX, RAX)
    cmp_ri(mut a, R10, 64)
    jcc_lbl(mut a, XCC_L, lbl_done)
    mov_rr(mut a, RDX, R8)

    sub_ri(mut a, RSP, 64)
    let lut0_w5 = if is_url { 0x80803e8080808080 } else { 0x3f803e803e808080 }
    x64_store_stack_u64s_8(mut a,
        0x8080808080808080, 0x8080808080808080, 0x8080808080808080, 0x8080808080808080,
        0x8080808080808080, lut0_w5, 0x3b3a393837363534, 0x8080808080803d3c)
    z_vmovdqu64_rm(mut a, 16, RSP, 0)
    x64_store_stack_u64s_8(mut a,
        0x0605040302010080, 0x0e0d0c0b0a090807, 0x161514131211100f, 0x3f80808080191817,
        0x201f1e1d1c1b1a80, 0x2827262524232221, 0x302f2e2d2c2b2a29, 0x8080808080333231)
    z_vmovdqu64_rm(mut a, 17, RSP, 0)
    x64_store_stack_u64s_8(mut a,
        0x090a040506000102, 0x161011120c0d0e08, 0x1c1d1e18191a1415, 0x292a242526202122,
        0x363031322c2d2e28, 0x3c3d3e38393a3435, 0, 0)
    z_vmovdqu64_rm(mut a, 20, RSP, 0)
    add_ri(mut a, RSP, 64)

    mov_ri64(mut a, R11, 0x01400140); z_vpbroadcastd_r32(mut a, 18, R11)
    mov_ri64(mut a, R11, 0x00011000); z_vpbroadcastd_r32(mut a, 19, R11)

    mov_rr(mut a, RCX, R10)
    sub_ri(mut a, RCX, 128)
    jcc_lbl(mut a, XCC_L, lbl_loop1_prep)
    add_rr(mut a, RCX, R8)
    x64_align(mut a, 16)
    x64_bind_label(mut a, lbl_loop2)
    z_vmovdqu64_rm(mut a, 0, R8, 0)
    z_vmovdqu64_rm(mut a, 3, R8, 64)
    z_vmovdqu64_rr(mut a, 1, 0)
    z_vmovdqu64_rr(mut a, 4, 3)
    z_vpermi2b(mut a, 1, 16, 17)
    z_vpermi2b(mut a, 4, 16, 17)
    z_vporq(mut a, 2, 1, 0)
    z_vporq(mut a, 5, 4, 3)
    z_vporq(mut a, 2, 2, 5)
    z_vpmovb2m(mut a, 1, 2)
    kmovq_rk(mut a, R11, 1)
    test_rr(mut a, R11, R11)
    jcc_lbl(mut a, XCC_NE, lbl_loop1_prep)
    z_vpmaddubsw(mut a, 1, 1, 18)
    z_vpmaddubsw(mut a, 4, 4, 18)
    z_vpmaddwd(mut a, 1, 1, 19)
    z_vpmaddwd(mut a, 4, 4, 19)
    z_vpermb(mut a, 1, 20, 1)
    z_vpermb(mut a, 4, 20, 4)
    z_vmovdqu64_mr(mut a, R9, 0, 1)
    z_vmovdqu64_mr(mut a, R9, 48, 4)
    add_ri(mut a, R8, 128)
    add_ri(mut a, R9, 96)
    cmp_rr(mut a, R8, RCX)
    jcc_lbl(mut a, XCC_BE, lbl_loop2)

    x64_bind_label(mut a, lbl_loop1_prep)
    sub_ri(mut a, R10, 64)
    add_rr(mut a, R10, RDX)
    x64_bind_label(mut a, lbl_loop1)
    cmp_rr(mut a, R8, R10)
    jcc_lbl(mut a, XCC_A, lbl_fin)
    z_vmovdqu64_rm(mut a, 0, R8, 0)
    z_vmovdqu64_rr(mut a, 1, 0)
    z_vpermi2b(mut a, 1, 16, 17)
    z_vporq(mut a, 2, 1, 0)
    z_vpmovb2m(mut a, 1, 2)
    kmovq_rk(mut a, R11, 1)
    test_rr(mut a, R11, R11)
    jcc_lbl(mut a, XCC_NE, lbl_fin)
    z_vpmaddubsw(mut a, 1, 1, 18)
    z_vpmaddwd(mut a, 1, 1, 19)
    z_vpermb(mut a, 1, 20, 1)
    z_vmovdqu64_mr(mut a, R9, 0, 1)
    add_ri(mut a, R8, 64)
    add_ri(mut a, R9, 48)
    jmp_lbl(mut a, lbl_loop1)

    x64_bind_label(mut a, lbl_fin)
    mov_rr(mut a, RAX, R8)
    sub_rr(mut a, RAX, RDX)
    vzeroupper(mut a)

    x64_bind_label(mut a, lbl_done)
    store_gpr(mut a, ra, dst, RAX)
}

fn isel_cpuid_kernel(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult, iid: i64) {
    let sub = m.in_sub[iid]
    if sub == 16 {
        let dst = m.in_dst[iid]
        load_gpr_into(mut a, ra, m.in_a[iid], RCX)
        xgetbv(mut a)
        shl_ri(mut a, RDX, 32)
        or_rr(mut a, RAX, RDX)
        store_gpr(mut a, ra, dst, RAX)
    } else if sub == 17 {
        emit_x64_crc32c_vpclmul(mut a, m, mut ra, iid)
    } else if sub == 18 {
        emit_x64_b64_encode_vbmi(mut a, m, mut ra, iid)
    } else if sub == 19 {
        emit_x64_b64_decode_vbmi(mut a, m, mut ra, iid)
    } else if sub == 22 {
        // Read SysV/Win64 frame pointer (RBP) when the function keeps one.
        store_gpr(mut a, ra, m.in_dst[iid], RBP)
    } else if sub == 23 {
        // Read current stack pointer for stack-bounds validation.
        store_gpr(mut a, ra, m.in_dst[iid], RSP)
    }
}

// ===========================================================================
// 11. Full 128-bit XMM & 256-bit AVX2/FMA3/F16C SIMD Lowering
// ===========================================================================

// AVX2 has word shifts but no byte shift. Mask the bits that would
// otherwise leak between neighbors in the same 16-bit word.
fn emit_byte_shift(mut a: X64Asm, wide: bool, left: bool, dst: i64, src: i64, count: i64) {
    let mask = if left { (255 << count) & 255 } else { 255 >> count }
    vpshiftw(mut a, wide, left, dst, src, count)
    mov_ri64(mut a, SCRATCH_GPR, mask)
    movd_xr(mut a, SCRATCH_XMM2, SCRATCH_GPR)
    if wide {
        vpbroadcastb(mut a, SCRATCH_XMM2, SCRATCH_XMM2)
        vpand(mut a, dst, dst, SCRATCH_XMM2)
    } else {
        vpbroadcastb_128(mut a, SCRATCH_XMM2, SCRATCH_XMM2)
        vpand_128(mut a, dst, dst, SCRATCH_XMM2)
    }
}

fn isel_vector_shift(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let sub = m.in_sub[iid]
    let wide = vsub_is_256(sub)
    let bytes = vsub_lane_bytes(sub)
    let left = m.in_op[iid] == MOP_VSHL
    let arith = !left && m.in_imm[iid] == 1
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
    let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
    if bytes == 1 {
        // A constant count splat (e.g. extracting high nibbles) only needs
        // one masked word shift regardless of the number of lanes.
        let db = m.vreg_def[vb]
        if db >= 0 && m.in_dead[db] == 0 && m.in_op[db] == MOP_VSPLAT {
            let scalar = m.in_a[db]
            let ds = m.vreg_def[scalar]
            if ds >= 0 && m.in_dead[ds] == 0 && m.in_op[ds] == MOP_CONST_I64 {
                emit_byte_shift(mut a, wide, left, dx, ax, m.in_imm[ds] & 7)
                store_xmm(mut a, m, ra, dst, dx)
                return
            }
        }
        // A variable count is a three-stage barrel shifter. Move the relevant
        // count bit to each byte's MSB for VPBLENDVB, preserving lane order.
        var input = ax
        var i = 0
        while i < 3 {
            emit_byte_shift(mut a, wide, left, SCRATCH_XMM1, input, 1 << i)
            let counts = load_xmm(mut a, m, ra, vb, SCRATCH_XMM2)
            vpshiftw(mut a, wide, true, SCRATCH_XMM2, counts, 7 - i)
            let output = if i == 2 { dx } else { SCRATCH_XMM0 }
            if wide { vpblendvb(mut a, output, input, SCRATCH_XMM1, SCRATCH_XMM2) }
            else { vpblendvb_128(mut a, output, input, SCRATCH_XMM1, SCRATCH_XMM2) }
            input = output
            i += 1
        }
    } else {
        // Fast path: uniform constant shift count -> single immediate shift instruction!
        let db = m.vreg_def[vb]
        if db >= 0 && m.in_dead[db] == 0 && m.in_op[db] == MOP_VSPLAT {
            let scalar = m.in_a[db]
            let ds = m.vreg_def[scalar]
            if ds >= 0 && m.in_dead[ds] == 0 && m.in_op[ds] == MOP_CONST_I64 {
                let cnt = m.in_imm[ds] & (bytes * 8 - 1)
                if bytes == 4 {
                    vpshiftd_imm(mut a, wide, left, arith, dx, ax, cnt)
                } else if arith {
                    if wide { vpxor(mut a, SCRATCH_XMM2, SCRATCH_XMM2, SCRATCH_XMM2) }
                    else { vpxor_128(mut a, SCRATCH_XMM2, SCRATCH_XMM2, SCRATCH_XMM2) }
                    vpcmpq(mut a, wide, true, SCRATCH_XMM2, SCRATCH_XMM2, ax)
                    if wide { vpxor(mut a, SCRATCH_XMM0, ax, SCRATCH_XMM2) }
                    else { vpxor_128(mut a, SCRATCH_XMM0, ax, SCRATCH_XMM2) }
                    vpshiftq_imm(mut a, wide, false, SCRATCH_XMM0, SCRATCH_XMM0, cnt)
                    if wide { vpxor(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM2) }
                    else { vpxor_128(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM2) }
                } else {
                    vpshiftq_imm(mut a, wide, left, dx, ax, cnt)
                }
                store_xmm(mut a, m, ra, dst, dx)
                return
            }
        }
        // Mask counts to Grace's lane width; x86 saturates unmasked counts.
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        mov_ri64(mut a, SCRATCH_GPR, bytes * 8 - 1)
        movd_xr(mut a, SCRATCH_XMM2, SCRATCH_GPR)
        if wide {
            if bytes == 4 { vpbroadcastd(mut a, SCRATCH_XMM2, SCRATCH_XMM2) }
            else { vpbroadcastq(mut a, SCRATCH_XMM2, SCRATCH_XMM2) }
            vpand(mut a, SCRATCH_XMM1, bx, SCRATCH_XMM2)
        } else {
            if bytes == 4 { vpbroadcastd_128(mut a, SCRATCH_XMM2, SCRATCH_XMM2) }
            else { vpbroadcastq_128(mut a, SCRATCH_XMM2, SCRATCH_XMM2) }
            vpand_128(mut a, SCRATCH_XMM1, bx, SCRATCH_XMM2)
        }
        if arith && bytes == 8 {
            // AVX2 lacks VPSRAVQ. Complement negative inputs around a
            // logical shift to fill the vacated high bits with ones.
            if wide { vpxor(mut a, SCRATCH_XMM2, SCRATCH_XMM2, SCRATCH_XMM2) }
            else { vpxor_128(mut a, SCRATCH_XMM2, SCRATCH_XMM2, SCRATCH_XMM2) }
            vpcmpq(mut a, wide, true, SCRATCH_XMM2, SCRATCH_XMM2, ax)
            if wide { vpxor(mut a, SCRATCH_XMM0, ax, SCRATCH_XMM2) }
            else { vpxor_128(mut a, SCRATCH_XMM0, ax, SCRATCH_XMM2) }
            vpshiftv(mut a, wide, true, false, false, SCRATCH_XMM0, SCRATCH_XMM0, SCRATCH_XMM1)
            if wide { vpxor(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM2) }
            else { vpxor_128(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM2) }
        } else {
            vpshiftv(mut a, wide, bytes == 8, left, arith, dx, ax, SCRATCH_XMM1)
        }
    }
    store_xmm(mut a, m, ra, dst, dx)
}

// AVX2 does not provide packed integer division. Keep all precision by
// performing one exact hardware division per lane. Extending narrow signed
// lanes to i64 makes INT32_MIN / -1 safe before narrowing the result.
fn isel_vector_int_div(mut a: X64Asm, ra: RegAllocResult, sub: i64, dx: i64, ax: i64, bx: i64) {
    let wide = vsub_is_256(sub)
    let bytes = vsub_lane_bytes(sub)
    if wide {
        vmovdqu_my(mut a, RBP, ra.scratch_off, ax)
        vmovdqu_my(mut a, RBP, ra.scratch_off + 32, bx)
    } else {
        vmovdqu_mx(mut a, RBP, ra.scratch_off, ax)
        vmovdqu_mx(mut a, RBP, ra.scratch_off + 32, bx)
    }
    push_r(mut a, RAX)
    push_r(mut a, RDX)
    let zero = x64_new_label(mut a)
    let done = x64_new_label(mut a)
    var lane = 0
    while lane < mir_vsub_lane_count(sub) {
        let off = ra.scratch_off + lane * bytes
        if bytes == 1 {
            movzx_r64_m8(mut a, RAX, RBP, off)
            movzx_r64_m8(mut a, SCRATCH_GPR, RBP, off + 32)
        } else if bytes == 4 {
            movsx_r64_m32(mut a, RAX, RBP, off)
            movsx_r64_m32(mut a, SCRATCH_GPR, RBP, off + 32)
        } else {
            mov_rm(mut a, RAX, RBP, off)
            mov_rm(mut a, SCRATCH_GPR, RBP, off + 32)
        }
        test_rr(mut a, SCRATCH_GPR, SCRATCH_GPR)
        jcc_lbl(mut a, XCC_E, zero)
        if bytes == 8 {
            // NEG wraps INT64_MIN, whereas IDIV would raise #DE for this case.
            let divide = x64_new_label(mut a)
            let store = x64_new_label(mut a)
            cmp_ri(mut a, SCRATCH_GPR, -1)
            jcc_lbl(mut a, XCC_NE, divide)
            neg_r(mut a, RAX)
            jmp_lbl(mut a, store)
            x64_bind_label(mut a, divide)
            cqo(mut a)
            idiv_r(mut a, SCRATCH_GPR)
            x64_bind_label(mut a, store)
            mov_mr(mut a, RBP, off, RAX)
        } else {
            cqo(mut a)
            idiv_r(mut a, SCRATCH_GPR)
            if bytes == 1 { mov_m8_r(mut a, RBP, off, RAX) }
            else { mov_m32_r(mut a, RBP, off, RAX) }
        }
        lane += 1
    }
    pop_r(mut a, RDX)
    pop_r(mut a, RAX)
    if wide { vmovdqu_ym(mut a, dx, RBP, ra.scratch_off) }
    else { vmovdqu_xm(mut a, dx, RBP, ra.scratch_off) }
    jmp_lbl(mut a, done)
    x64_bind_label(mut a, zero)
    if !a.windows && !a.darwin {
        mov_ri64(mut a, RDI, 101)
        mov_ri64(mut a, RAX, 231)
        syscall(mut a)
    }
    ud2(mut a)
    x64_bind_label(mut a, done)
}

fn isel_simd_op(mut a: X64Asm, m: MirMod, ra: RegAllocResult, iid: i64) {
    let op = m.in_op[iid]
    let sub = m.in_sub[iid]
    let ty = m.in_ty[iid]
    let dst = m.in_dst[iid]
    let va = m.in_a[iid]
    let vb = m.in_b[iid]
    let vc = m.in_c[iid]
    let imm = m.in_imm[iid]
    let is_256 = vsub_is_256(sub) || ty == MT_V256

    if op == MOP_VSHR || op == MOP_VSHL {
        isel_vector_shift(mut a, m, ra, iid)
        return
    }

    if op == MOP_VLOAD {
        if dst < 0 { return }
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        let aoff = try_alloca_rbp_off(m, ra, va)
        if aoff < 0 && fits_i32(aoff + imm) {
            if sub == VSUB_F64X4 { vmovupd_ym(mut a, dx, RBP, aoff + imm) }
            else if sub == VSUB_F64X2 { vmovupd_xm(mut a, dx, RBP, aoff + imm) }
            else if sub == VSUB_F32X8 { vmovups_ym(mut a, dx, RBP, aoff + imm) }
            else if is_256 { vmovdqu_ym(mut a, dx, RBP, aoff + imm) }
            else { vmovdqu_xm(mut a, dx, RBP, aoff + imm) }
        } else if fits_i32(imm) {
            let br = load_gpr(mut a, ra, va, SCRATCH_GPR)
            if sub == VSUB_F64X4 { vmovupd_ym(mut a, dx, br, imm) }
            else if sub == VSUB_F64X2 { vmovupd_xm(mut a, dx, br, imm) }
            else if sub == VSUB_F32X8 { vmovups_ym(mut a, dx, br, imm) }
            else if is_256 { vmovdqu_ym(mut a, dx, br, imm) }
            else { vmovdqu_xm(mut a, dx, br, imm) }
        } else {
            emit_compute_sib_addr(mut a, ra, va, -1, 1, imm, SCRATCH_GPR)
            if sub == VSUB_F64X4 { vmovupd_ym(mut a, dx, SCRATCH_GPR, 0) }
            else if sub == VSUB_F64X2 { vmovupd_xm(mut a, dx, SCRATCH_GPR, 0) }
            else if sub == VSUB_F32X8 { vmovups_ym(mut a, dx, SCRATCH_GPR, 0) }
            else if is_256 { vmovdqu_ym(mut a, dx, SCRATCH_GPR, 0) }
            else { vmovdqu_xm(mut a, dx, SCRATCH_GPR, 0) }
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VSTORE {
        let vec_256 = vsub_is_256(sub) || m.vreg_ty[vb] == MT_V256
        let vx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM0)
        let aoff = try_alloca_rbp_off(m, ra, va)
        if aoff < 0 && fits_i32(aoff + imm) {
            if sub == VSUB_F64X4 { vmovupd_my(mut a, RBP, aoff + imm, vx) }
            else if sub == VSUB_F64X2 { vmovupd_mx(mut a, RBP, aoff + imm, vx) }
            else if sub == VSUB_F32X8 { vmovups_my(mut a, RBP, aoff + imm, vx) }
            else if vec_256 { vmovdqu_my(mut a, RBP, aoff + imm, vx) }
            else { vmovdqu_mx(mut a, RBP, aoff + imm, vx) }
        } else if fits_i32(imm) {
            let br = load_gpr(mut a, ra, va, SCRATCH_GPR)
            if sub == VSUB_F64X4 { vmovupd_my(mut a, br, imm, vx) }
            else if sub == VSUB_F64X2 { vmovupd_mx(mut a, br, imm, vx) }
            else if sub == VSUB_F32X8 { vmovups_my(mut a, br, imm, vx) }
            else if vec_256 { vmovdqu_my(mut a, br, imm, vx) }
            else { vmovdqu_mx(mut a, br, imm, vx) }
        } else {
            emit_compute_sib_addr(mut a, ra, va, -1, 1, imm, SCRATCH_GPR)
            if sub == VSUB_F64X4 { vmovupd_my(mut a, SCRATCH_GPR, 0, vx) }
            else if sub == VSUB_F64X2 { vmovupd_mx(mut a, SCRATCH_GPR, 0, vx) }
            else if sub == VSUB_F32X8 { vmovups_my(mut a, SCRATCH_GPR, 0, vx) }
            else if vec_256 { vmovdqu_my(mut a, SCRATCH_GPR, 0, vx) }
            else { vmovdqu_mx(mut a, SCRATCH_GPR, 0, vx) }
        }
        return
    }

    if dst < 0 { return }

    if op == MOP_VSPLAT {
        if ra.vreg_loc[dst] < 0 && ra.vreg_spill_off[dst] == 0 { return }
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        var sx = SCRATCH_XMM0
        if x64_ty_is_xmm(m.vreg_ty[va]) {
            sx = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        } else {
            let ar = load_gpr(mut a, ra, va, SCRATCH_GPR)
            vmovq_xr(mut a, SCRATCH_XMM0, ar)
        }
        if sub == VSUB_U8X16 { vpbroadcastb_128(mut a, dx, sx) }
        else if sub == VSUB_U8X32 { vpbroadcastb(mut a, dx, sx) }
        else if sub == VSUB_I32X4 { vpbroadcastd_128(mut a, dx, sx) }
        else if sub == VSUB_I32X8 { vpbroadcastd(mut a, dx, sx) }
        else if sub == VSUB_I64X2 { vpbroadcastq_128(mut a, dx, sx) }
        else if sub == VSUB_I64X4 { vpbroadcastq(mut a, dx, sx) }
        else if sub == VSUB_F64X2 { vmovddup_128(mut a, dx, sx) }
        else if sub == VSUB_F64X4 { vbroadcastsd(mut a, dx, sx) }
        else if sub == VSUB_F32X4 { vbroadcastss_128(mut a, dx, sx) }
        else { vbroadcastss(mut a, dx, sx) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if (op == MOP_VADD || op == MOP_VSUB) && imm == 1 && vsub_lane_bytes(sub) == 1 {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if op == MOP_VADD { vpaddusb(mut a, is_256, dx, ax, bx) }
        else { vpsubusb(mut a, is_256, dx, ax, bx) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VADD {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if sub == VSUB_U8X16 { vpaddb_128(mut a, dx, ax, bx) }
        else if sub == VSUB_U8X32 { vpaddb(mut a, dx, ax, bx) }
        else if sub == VSUB_I32X4 { vpaddd_128(mut a, dx, ax, bx) }
        else if sub == VSUB_I32X8 { vpaddd(mut a, dx, ax, bx) }
        else if sub == VSUB_I64X2 { vpaddq_128(mut a, dx, ax, bx) }
        else if sub == VSUB_I64X4 { vpaddq(mut a, dx, ax, bx) }
        else if sub == VSUB_F32X4 { vaddps_128(mut a, dx, ax, bx) }
        else if sub == VSUB_F32X8 { vaddps(mut a, dx, ax, bx) }
        else if sub == VSUB_F64X2 { vaddpd_128(mut a, dx, ax, bx) }
        else { vaddpd(mut a, dx, ax, bx) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VSUB {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if sub == VSUB_U8X16 { vpsubb_128(mut a, dx, ax, bx) }
        else if sub == VSUB_U8X32 { vpsubb(mut a, dx, ax, bx) }
        else if sub == VSUB_I32X4 { vpsubd_128(mut a, dx, ax, bx) }
        else if sub == VSUB_I32X8 { vpsubd(mut a, dx, ax, bx) }
        else if sub == VSUB_I64X2 { vpsubq_128(mut a, dx, ax, bx) }
        else if sub == VSUB_I64X4 { vpsubq(mut a, dx, ax, bx) }
        else if sub == VSUB_F32X4 { vsubps_128(mut a, dx, ax, bx) }
        else if sub == VSUB_F32X8 { vsubps(mut a, dx, ax, bx) }
        else if sub == VSUB_F64X2 { vsubpd_128(mut a, dx, ax, bx) }
        else { vsubpd(mut a, dx, ax, bx) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VMUL {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if imm == 1 {
            vpmullw(mut a, is_256, dx, ax, bx)
        } else if imm == 2 {
            vpmulhuw(mut a, is_256, dx, ax, bx)
        } else if vsub_lane_bytes(sub) == 1 {
            // Multiply even bytes in place and odd bytes after a word shift.
            vpmullw(mut a, is_256, SCRATCH_XMM2, ax, bx)
            vpshiftw(mut a, is_256, true, SCRATCH_XMM2, SCRATCH_XMM2, 8)
            vpshiftw(mut a, is_256, false, SCRATCH_XMM2, SCRATCH_XMM2, 8)
            vpshiftw(mut a, is_256, false, SCRATCH_XMM0, ax, 8)
            vpshiftw(mut a, is_256, false, SCRATCH_XMM1, bx, 8)
            vpmullw(mut a, is_256, SCRATCH_XMM0, SCRATCH_XMM0, SCRATCH_XMM1)
            vpshiftw(mut a, is_256, true, SCRATCH_XMM0, SCRATCH_XMM0, 8)
            if is_256 { vpor(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM2) }
            else { vpor_128(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM2) }
        }
        else if sub == VSUB_I32X4 { vpmulld_128(mut a, dx, ax, bx) }
        else if sub == VSUB_I32X8 { vpmulld(mut a, dx, ax, bx) }
        else if sub == VSUB_F32X4 { vmulps_128(mut a, dx, ax, bx) }
        else if sub == VSUB_F32X8 { vmulps(mut a, dx, ax, bx) }
        else if sub == VSUB_F64X2 { vmulpd_128(mut a, dx, ax, bx) }
        else if sub == VSUB_F64X4 { vmulpd(mut a, dx, ax, bx) }
        else {
            // Lane-wise 64-bit integer multiply for I64X2 / I64X4 via 64B scratch slot
            let lanes = if sub == VSUB_I64X4 { 4 } else { 2 }
            if lanes == 4 {
                vmovdqu_my(mut a, RBP, ra.scratch_off, ax)
                vmovdqu_my(mut a, RBP, ra.scratch_off + 32, bx)
            } else {
                vmovdqu_mx(mut a, RBP, ra.scratch_off, ax)
                vmovdqu_mx(mut a, RBP, ra.scratch_off + 32, bx)
            }
            push_r(mut a, RAX)
            var li: i64 = 0
            while li < lanes {
                mov_rm(mut a, RAX, RBP, ra.scratch_off + li * 8)
                mov_rm(mut a, SCRATCH_GPR, RBP, ra.scratch_off + 32 + li * 8)
                imul_rr(mut a, RAX, SCRATCH_GPR)
                mov_mr(mut a, RBP, ra.scratch_off + li * 8, RAX)
                li += 1
            }
            pop_r(mut a, RAX)
            if lanes == 4 { vmovdqu_ym(mut a, dx, RBP, ra.scratch_off) }
            else { vmovdqu_xm(mut a, dx, RBP, ra.scratch_off) }
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VDIV {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if !vsub_is_float(sub) { isel_vector_int_div(mut a, ra, sub, dx, ax, bx) }
        else if sub == VSUB_F32X4 { vdivps_128(mut a, dx, ax, bx) }
        else if sub == VSUB_F32X8 { vdivps(mut a, dx, ax, bx) }
        else if sub == VSUB_F64X2 { vdivpd_128(mut a, dx, ax, bx) }
        else { vdivpd(mut a, dx, ax, bx) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VFMA {
        // dst = a * b + c using `vfmadd231* dst, a, b`
        let dloc = ra.vreg_loc[dst]
        let aloc = ra.vreg_loc[va]
        let bloc = ra.vreg_loc[vb]
        if dloc >= 0 && dloc != aloc && dloc != bloc {
            load_xmm_into(mut a, m, ra, vc, dloc)
            let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
            if sub == VSUB_F32X4 { vfmadd231ps_128(mut a, dloc, ax, bx) }
            else if sub == VSUB_F32X8 { vfmadd231ps(mut a, dloc, ax, bx) }
            else if sub == VSUB_F64X2 { vfmadd231pd_128(mut a, dloc, ax, bx) }
            else { vfmadd231pd(mut a, dloc, ax, bx) }
        } else if dloc >= 0 {
            load_xmm_into(mut a, m, ra, va, SCRATCH_XMM0)
            load_xmm_into(mut a, m, ra, vb, SCRATCH_XMM1)
            load_xmm_into(mut a, m, ra, vc, dloc)
            if sub == VSUB_F32X4 { vfmadd231ps_128(mut a, dloc, SCRATCH_XMM0, SCRATCH_XMM1) }
            else if sub == VSUB_F32X8 { vfmadd231ps(mut a, dloc, SCRATCH_XMM0, SCRATCH_XMM1) }
            else if sub == VSUB_F64X2 { vfmadd231pd_128(mut a, dloc, SCRATCH_XMM0, SCRATCH_XMM1) }
            else { vfmadd231pd(mut a, dloc, SCRATCH_XMM0, SCRATCH_XMM1) }
        } else if aloc >= 0 {
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM0)
            load_xmm_into(mut a, m, ra, vc, SCRATCH_XMM1)
            if sub == VSUB_F32X4 { vfmadd231ps_128(mut a, SCRATCH_XMM1, aloc, bx) }
            else if sub == VSUB_F32X8 { vfmadd231ps(mut a, SCRATCH_XMM1, aloc, bx) }
            else if sub == VSUB_F64X2 { vfmadd231pd_128(mut a, SCRATCH_XMM1, aloc, bx) }
            else { vfmadd231pd(mut a, SCRATCH_XMM1, aloc, bx) }
            store_xmm(mut a, m, ra, dst, SCRATCH_XMM1)
        } else if bloc >= 0 {
            let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
            load_xmm_into(mut a, m, ra, vc, SCRATCH_XMM1)
            if sub == VSUB_F32X4 { vfmadd231ps_128(mut a, SCRATCH_XMM1, ax, bloc) }
            else if sub == VSUB_F32X8 { vfmadd231ps(mut a, SCRATCH_XMM1, ax, bloc) }
            else if sub == VSUB_F64X2 { vfmadd231pd_128(mut a, SCRATCH_XMM1, ax, bloc) }
            else { vfmadd231pd(mut a, SCRATCH_XMM1, ax, bloc) }
            store_xmm(mut a, m, ra, dst, SCRATCH_XMM1)
        } else {
            // All three of dst, va, vb are spilled; temporarily borrow XMM0 via frame scratch
            if ra.uses_ymm { vmovdqu_my(mut a, RBP, ra.scratch_off, XMM0) }
            else { vmovdqu_mx(mut a, RBP, ra.scratch_off, XMM0) }
            load_xmm_into(mut a, m, ra, va, SCRATCH_XMM0)
            load_xmm_into(mut a, m, ra, vb, SCRATCH_XMM1)
            load_xmm_into(mut a, m, ra, vc, XMM0)
            if sub == VSUB_F32X4 { vfmadd231ps_128(mut a, XMM0, SCRATCH_XMM0, SCRATCH_XMM1) }
            else if sub == VSUB_F32X8 { vfmadd231ps(mut a, XMM0, SCRATCH_XMM0, SCRATCH_XMM1) }
            else if sub == VSUB_F64X2 { vfmadd231pd_128(mut a, XMM0, SCRATCH_XMM0, SCRATCH_XMM1) }
            else { vfmadd231pd(mut a, XMM0, SCRATCH_XMM0, SCRATCH_XMM1) }
            store_xmm(mut a, m, ra, dst, XMM0)
            if ra.uses_ymm { vmovdqu_ym(mut a, XMM0, RBP, ra.scratch_off) }
            else { vmovdqu_xm(mut a, XMM0, RBP, ra.scratch_off) }
        }
        return
    }

    if op == MOP_VMIN || op == MOP_VMAX {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if sub == VSUB_I64X2 || sub == VSUB_I64X4 {
            let lhs = if op == MOP_VMIN { bx } else { ax }
            let rhs = if op == MOP_VMIN { ax } else { bx }
            vpcmpq(mut a, is_256, true, SCRATCH_XMM2, lhs, rhs)
            if is_256 { vpblendvb(mut a, dx, bx, ax, SCRATCH_XMM2) }
            else { vpblendvb_128(mut a, dx, bx, ax, SCRATCH_XMM2) }
        } else if op == MOP_VMIN {
            if sub == VSUB_U8X16 { vpminub_128(mut a, dx, ax, bx) }
            else if sub == VSUB_U8X32 { vpminub(mut a, dx, ax, bx) }
            else if sub == VSUB_I32X4 { vpminsd_128(mut a, dx, ax, bx) }
            else if sub == VSUB_I32X8 { vpminsd(mut a, dx, ax, bx) }
            else if sub == VSUB_F32X4 { vminps_128(mut a, dx, ax, bx) }
            else if sub == VSUB_F32X8 { vminps(mut a, dx, ax, bx) }
            else if sub == VSUB_F64X2 { vminpd_128(mut a, dx, ax, bx) }
            else { vminpd(mut a, dx, ax, bx) }
        } else {
            if sub == VSUB_U8X16 { vpmaxub_128(mut a, dx, ax, bx) }
            else if sub == VSUB_U8X32 { vpmaxub(mut a, dx, ax, bx) }
            else if sub == VSUB_I32X4 { vpmaxsd_128(mut a, dx, ax, bx) }
            else if sub == VSUB_I32X8 { vpmaxsd(mut a, dx, ax, bx) }
            else if sub == VSUB_F32X4 { vmaxps_128(mut a, dx, ax, bx) }
            else if sub == VSUB_F32X8 { vmaxps(mut a, dx, ax, bx) }
            else if sub == VSUB_F64X2 { vmaxpd_128(mut a, dx, ax, bx) }
            else { vmaxpd(mut a, dx, ax, bx) }
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VSQRT {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if sub == VSUB_F32X4 { vsqrtps_128(mut a, dx, ax) }
        else if sub == VSUB_F32X8 { vsqrtps(mut a, dx, ax) }
        else if sub == VSUB_F64X2 { vsqrtpd_128(mut a, dx, ax) }
        else { vsqrtpd(mut a, dx, ax) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VABS {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if sub == VSUB_F32X4 || sub == VSUB_F32X8 {
            mov_ri64(mut a, SCRATCH_GPR, 0x7FFFFFFF)
            movd_xr(mut a, SCRATCH_XMM1, SCRATCH_GPR)
            if is_256 {
                vpbroadcastd(mut a, SCRATCH_XMM1, SCRATCH_XMM1)
                vpand(mut a, dx, ax, SCRATCH_XMM1)
            } else {
                vpbroadcastd_128(mut a, SCRATCH_XMM1, SCRATCH_XMM1)
                vpand_128(mut a, dx, ax, SCRATCH_XMM1)
            }
        } else if sub == VSUB_F64X2 || sub == VSUB_F64X4 {
            mov_ri64(mut a, SCRATCH_GPR, 0x7FFFFFFFFFFFFFFF)
            movq_xr(mut a, SCRATCH_XMM1, SCRATCH_GPR)
            if is_256 {
                vpbroadcastq(mut a, SCRATCH_XMM1, SCRATCH_XMM1)
                vpand(mut a, dx, ax, SCRATCH_XMM1)
            } else {
                vpbroadcastq_128(mut a, SCRATCH_XMM1, SCRATCH_XMM1)
                vpand_128(mut a, dx, ax, SCRATCH_XMM1)
            }
        } else if sub == VSUB_I32X4 {
            vpxor_128(mut a, SCRATCH_XMM1, SCRATCH_XMM1, SCRATCH_XMM1)
            vpsubd_128(mut a, SCRATCH_XMM1, SCRATCH_XMM1, ax)
            vpmaxsd_128(mut a, dx, ax, SCRATCH_XMM1)
        } else {
            vpxor(mut a, SCRATCH_XMM1, SCRATCH_XMM1, SCRATCH_XMM1)
            vpsubd(mut a, SCRATCH_XMM1, SCRATCH_XMM1, ax)
            vpmaxsd(mut a, dx, ax, SCRATCH_XMM1)
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VAND || op == MOP_VOR || op == MOP_VXOR {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if op == MOP_VAND {
            if is_256 { vpand(mut a, dx, ax, bx) } else { vpand_128(mut a, dx, ax, bx) }
        } else if op == MOP_VOR {
            if is_256 { vpor(mut a, dx, ax, bx) } else { vpor_128(mut a, dx, ax, bx) }
        } else {
            if is_256 { vpxor(mut a, dx, ax, bx) } else { vpxor_128(mut a, dx, ax, bx) }
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VCMP {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        let pred = mir_cc_to_vcmp(imm)
        if sub == VSUB_F32X4 {
            vcmpps_128(mut a, dx, ax, bx, pred)
        } else if sub == VSUB_F32X8 {
            vcmpps(mut a, dx, ax, bx, pred)
        } else if sub == VSUB_F64X2 || sub == VSUB_F64X4 {
            emit_vcmppd(mut a, is_256, dx, ax, bx, pred)
        } else {
            let nbytes = vsub_lane_bytes(sub)
            let equal = imm == CC_EQ || imm == CC_NE
            var invert = imm == CC_NE || imm == CC_SGE || imm == CC_SLE || imm == CC_UGE || imm == CC_ULE
            let swap = imm == CC_SLT || imm == CC_SGE || imm == CC_ULT || imm == CC_UGE
            let lhs = if swap { bx } else { ax }
            let rhs = if swap { ax } else { bx }
            if nbytes == 1 && imm >= CC_ULT {
                // max(lhs,rhs) == rhs iff lhs <= rhs, for unsigned lanes.
                if is_256 {
                    vpmaxub(mut a, SCRATCH_XMM2, lhs, rhs)
                    vpcmpeqb(mut a, dx, SCRATCH_XMM2, rhs)
                } else {
                    vpmaxub_128(mut a, SCRATCH_XMM2, lhs, rhs)
                    vpcmpeqb_128(mut a, dx, SCRATCH_XMM2, rhs)
                }
                invert = !invert
            } else if nbytes == 1 {
                if !equal { vpcmpgtb(mut a, is_256, dx, lhs, rhs) }
                else if is_256 { vpcmpeqb(mut a, dx, lhs, rhs) }
                else { vpcmpeqb_128(mut a, dx, lhs, rhs) }
            } else if nbytes == 4 {
                if equal && is_256 { vpcmpeqd(mut a, dx, lhs, rhs) }
                else if equal { vpcmpeqd_128(mut a, dx, lhs, rhs) }
                else if is_256 { vpcmpgtd(mut a, dx, lhs, rhs) }
                else { vpcmpgtd_128(mut a, dx, lhs, rhs) }
            } else {
                vpcmpq(mut a, is_256, !equal, dx, lhs, rhs)
            }
            if invert {
                if is_256 {
                    vpcmpeqd(mut a, SCRATCH_XMM2, dx, dx)
                    vpxor(mut a, dx, dx, SCRATCH_XMM2)
                } else {
                    vpcmpeqd_128(mut a, SCRATCH_XMM2, dx, dx)
                    vpxor_128(mut a, dx, dx, SCRATCH_XMM2)
                }
            }
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VBLEND {
        // MIR operands are (mask, if_true, if_false). Hardware selects its
        // second source whenever the corresponding mask bit is set.
        let mask = load_xmm(mut a, m, ra, va, SCRATCH_XMM2)
        let t = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let f = load_xmm(mut a, m, ra, vc, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if is_256 { vpblendvb(mut a, dx, f, t, mask) }
        else { vpblendvb_128(mut a, dx, f, t, mask) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VMOVEMASK {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
        if vsub_lane_bytes(sub) == 8 { vmovmskpd(mut a, is_256, dr, ax) }
        else if sub == VSUB_F32X4 || sub == VSUB_I32X4 { vmovmskps_128(mut a, dr, ax) }
        else if sub == VSUB_F32X8 || sub == VSUB_I32X8 { vmovmskps(mut a, dr, ax) }
        else if is_256 { vpmovmskb(mut a, dr, ax) }
        else { vpmovmskb_128(mut a, dr, ax) }
        store_gpr(mut a, ra, dst, dr)
        return
    }

    if op == MOP_VSHUF {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = if vb >= 0 { load_xmm(mut a, m, ra, vb, SCRATCH_XMM1) } else { ax }
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if sub == VSUB_F32X4 {
            vshufps_128(mut a, dx, ax, bx, imm)
        } else if sub == VSUB_F32X8 {
            vshufps(mut a, dx, ax, bx, imm)
        } else if sub == VSUB_I32X4 {
            vpshufd_128(mut a, dx, ax, imm)
        } else if sub == VSUB_I64X2 {
            vpalignr_128(mut a, dx, ax, bx, imm)
        } else if sub == VSUB_I64X4 {
            if imm == 0 {
                if dx != ax { vmovdqu_xx(mut a, dx, ax) }
            } else {
                vextracti128(mut a, dx, ax, 1)
            }
        } else if is_256 {
            vpshufb(mut a, dx, ax, bx)
        } else {
            vpshufb_128(mut a, dx, ax, bx)
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VMADDUBSW || op == MOP_VMADDWD {
        if imm == 1 {
            let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            if op == MOP_VMADDUBSW { vpmaddubsw(mut a, dx, ax, bx) }
            else { vpmaddwd(mut a, dx, ax, bx) }
            store_xmm(mut a, m, ra, dst, dx)
            return
        }
        // Widen before multiplication. Direct VPMADDUBSW would saturate sums
        // outside [-32768, 32767] even though the API returns i32 lanes.
        let signed = op == MOP_VMADDWD
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        let both_halves = m.vreg_ty[va] == MT_V256
        vpmovbw(mut a, signed, SCRATCH_XMM0, ax)
        vpmovbw(mut a, true, SCRATCH_XMM1, bx)
        vpmaddwd(mut a, SCRATCH_XMM2, SCRATCH_XMM0, SCRATCH_XMM1)
        if both_halves {
            // The allocated inputs are still live until the destination is
            // written. For a spill, read just its upper half from its slot.
            if ra.vreg_loc[va] < 0 { vmovdqu_xm(mut a, SCRATCH_XMM0, RBP, ra.vreg_spill_off[va] + 16) }
            else { vextracti128(mut a, SCRATCH_XMM0, ax, 1) }
            if ra.vreg_loc[vb] < 0 { vmovdqu_xm(mut a, SCRATCH_XMM1, RBP, ra.vreg_spill_off[vb] + 16) }
            else { vextracti128(mut a, SCRATCH_XMM1, bx, 1) }
            vpmovbw(mut a, signed, SCRATCH_XMM0, SCRATCH_XMM0)
            vpmovbw(mut a, true, SCRATCH_XMM1, SCRATCH_XMM1)
            vpmaddwd(mut a, SCRATCH_XMM0, SCRATCH_XMM0, SCRATCH_XMM1)
            vpaddd(mut a, dx, SCRATCH_XMM2, SCRATCH_XMM0)
            store_xmm(mut a, m, ra, dst, dx)
        } else {
            store_xmm(mut a, m, ra, dst, SCRATCH_XMM2)
        }
        return
    }

    if op == MOP_VPACK {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if vb >= 0 && sub == VSUB_U8X16 {
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
            vinserti128(mut a, dx, ax, bx, 1)
        } else if vb >= 0 {
            // Truncate to a byte first. Each AVX2 pack works within 128-bit
            // halves, so reorder 64-bit chunks after each packing step.
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
            if sub == VSUB_I32X8 {
                mov_ri64(mut a, SCRATCH_GPR, 255)
                movd_xr(mut a, SCRATCH_XMM2, SCRATCH_GPR)
                vpbroadcastd(mut a, SCRATCH_XMM2, SCRATCH_XMM2)
                vpand(mut a, SCRATCH_XMM0, ax, SCRATCH_XMM2)
                vpand(mut a, SCRATCH_XMM1, bx, SCRATCH_XMM2)
                vpackusdw(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM1)
            } else {
                vpackuswb(mut a, dx, ax, bx)
            }
            vpermq(mut a, dx, dx, 0xD8)
        } else if m.vreg_ty[va] == MT_V256 {
            vcvtps2ph(mut a, dx, ax, ROUND_NEAREST)
        } else {
            vcvtps2ph_128(mut a, dx, ax, ROUND_NEAREST)
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VWIDEN {
        var ax = SCRATCH_XMM0
        if x64_ty_is_xmm(m.vreg_ty[va]) {
            ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        } else {
            let bits = load_gpr(mut a, ra, va, SCRATCH_GPR)
            movq_xr(mut a, ax, bits)
        }
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        let signed = (imm & 1) != 0
        if imm == 4 {
            if vsub_is_float(sub) { vcvtdq2ps(mut a, is_256, dx, ax) }
            else { vcvttps2dq(mut a, is_256, dx, ax) }
        } else if sub == VSUB_F32X8 {
            vcvtph2ps(mut a, dx, ax)
        } else if sub == VSUB_F32X4 {
            vcvtph2ps_128(mut a, dx, ax)
        } else if (imm & 2) != 0 {
            vpmovwd(mut a, is_256, signed, dx, ax)
        } else if is_256 {
            if signed { vpmovsxbd(mut a, dx, ax) } else { vpmovzxbd(mut a, dx, ax) }
        } else {
            if signed { vpmovsxbd_128(mut a, dx, ax) } else { vpmovzxbd_128(mut a, dx, ax) }
        }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VEXTRACT {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let lane = imm
        let lbytes = vsub_lane_bytes(sub)
        let is_flt = vsub_is_float(sub)
        // Register-only fast paths for f64x2 / f64x4 extraction (zero memory traffic!)
        if is_flt && (sub == VSUB_F64X2 || sub == VSUB_F64X4) {
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            if lane == 0 {
                if dx != ax { vmovapd_xx(mut a, dx, ax) }
            } else if lane == 1 {
                vunpckhpd_128(mut a, dx, ax, ax)
            } else if lane == 2 {
                vextractf128(mut a, dx, ax, 1)
            } else {
                vextractf128(mut a, SCRATCH_XMM0, ax, 1)
                vunpckhpd_128(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM0)
            }
            store_xmm(mut a, m, ra, dst, dx)
            return
        }
        // Lane 0 register fast path (zero memory traffic!)
        if lane == 0 {
            if is_flt {
                let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
                if dx != ax { vmovapd_xx(mut a, dx, ax) }
                if lbytes == 4 && ty == MT_F64 { vcvtss2sd(mut a, dx, dx, dx) }
                store_xmm(mut a, m, ra, dst, dx)
            } else {
                let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
                if lbytes == 8 { vmovq_rx(mut a, dr, ax) }
                else if lbytes == 4 { vmovd_rx(mut a, dr, ax); movsx_r64_r32(mut a, dr, dr) }
                else { vmovd_rx(mut a, dr, ax); and_ri(mut a, dr, 0xFF) }
                store_gpr(mut a, ra, dst, dr)
            }
            return
        }
        // Arbitrary lane via frame scratch area
        if is_256 { vmovdqu_my(mut a, RBP, ra.scratch_off, ax) }
        else { vmovdqu_mx(mut a, RBP, ra.scratch_off, ax) }
        let loff = ra.scratch_off + lane * lbytes
        if is_flt {
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            if lbytes == 4 { vmovss_xm(mut a, dx, RBP, loff) }
            else { vmovsd_xm(mut a, dx, RBP, loff) }
            if lbytes == 4 && ty == MT_F64 { vcvtss2sd(mut a, dx, dx, dx) }
            store_xmm(mut a, m, ra, dst, dx)
        } else {
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            if lbytes == 8 { mov_rm(mut a, dr, RBP, loff) }
            else if lbytes == 4 { movsx_r64_m32(mut a, dr, RBP, loff) }
            else { movzx_r64_m8(mut a, dr, RBP, loff) }
            store_gpr(mut a, ra, dst, dr)
        }
        return
    }

    if op == MOP_VINSERT {
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let lbytes = vsub_lane_bytes(sub)
        let loff = ra.scratch_off + imm * lbytes
        if is_256 { vmovdqu_my(mut a, RBP, ra.scratch_off, ax) }
        else { vmovdqu_mx(mut a, RBP, ra.scratch_off, ax) }
        if vsub_is_float(sub) {
            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
            if lbytes == 4 { vmovss_mx(mut a, RBP, loff, bx) }
            else { vmovsd_mx(mut a, RBP, loff, bx) }
        } else {
            let br = load_gpr(mut a, ra, vb, SCRATCH_GPR)
            if lbytes == 8 { mov_mr(mut a, RBP, loff, br) }
            else if lbytes == 4 { mov_m32_r(mut a, RBP, loff, br) }
            else { mov_m8_r(mut a, RBP, loff, br) }
        }
        let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
        if is_256 { vmovdqu_ym(mut a, dx, RBP, ra.scratch_off) }
        else { vmovdqu_xm(mut a, dx, RBP, ra.scratch_off) }
        store_xmm(mut a, m, ra, dst, dx)
        return
    }

    if op == MOP_VREDUCE {
        // Horizontal lane reduction (`imm`: 0=sum, 1=min, 2=max)
        let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
        let vec_256 = vsub_is_256(sub) || m.vreg_ty[va] == MT_V256

        if imm == 0 && !vsub_is_float(sub) {
            // VPSADBW widens groups of eight unsigned bytes. For signed i32
            // lanes, widen to i64 before the first add so large sums are exact.
            var sums = ax
            var four = vec_256
            if vsub_lane_bytes(sub) == 1 {
                vpxor(mut a, SCRATCH_XMM1, SCRATCH_XMM1, SCRATCH_XMM1)
                vpsadbw(mut a, vec_256, SCRATCH_XMM0, ax, SCRATCH_XMM1)
                sums = SCRATCH_XMM0
            } else if vsub_lane_bytes(sub) == 4 {
                if vec_256 {
                    vextracti128(mut a, SCRATCH_XMM1, ax, 1)
                    vpmovsxdq(mut a, SCRATCH_XMM1, SCRATCH_XMM1)
                }
                vpmovsxdq(mut a, SCRATCH_XMM0, ax)
                if vec_256 { vpaddq(mut a, SCRATCH_XMM0, SCRATCH_XMM0, SCRATCH_XMM1) }
                sums = SCRATCH_XMM0
                four = true
            }
            if four {
                vextracti128(mut a, SCRATCH_XMM1, sums, 1)
                vpaddq_128(mut a, SCRATCH_XMM0, sums, SCRATCH_XMM1)
                sums = SCRATCH_XMM0
            }
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            vshufps_128(mut a, SCRATCH_XMM1, sums, sums, 0x4E)
            vpaddq_128(mut a, SCRATCH_XMM0, sums, SCRATCH_XMM1)
            movq_rx(mut a, dr, SCRATCH_XMM0)
            store_gpr(mut a, ra, dst, dr)
            return
        }

        // Hardware AVX fast paths for float horizontal sum (`imm == 0`)
        if imm == 0 && sub == VSUB_F32X8 {
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            vextractf128(mut a, SCRATCH_XMM1, ax, 1)
            vaddps_128(mut a, SCRATCH_XMM0, ax, SCRATCH_XMM1)
            vhaddps_128(mut a, SCRATCH_XMM0, SCRATCH_XMM0, SCRATCH_XMM0)
            vhaddps_128(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM0)
            if ty == MT_F64 { cvtss2sd(mut a, dx, dx) }
            store_xmm(mut a, m, ra, dst, dx)
            return
        }
        if imm == 0 && sub == VSUB_F32X4 {
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            vhaddps_128(mut a, SCRATCH_XMM0, ax, ax)
            vhaddps_128(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM0)
            if ty == MT_F64 { cvtss2sd(mut a, dx, dx) }
            store_xmm(mut a, m, ra, dst, dx)
            return
        }
        if imm == 0 && (sub == VSUB_F64X4 || sub == VSUB_F64X2) {
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            if vec_256 {
                vextractf128(mut a, SCRATCH_XMM1, ax, 1)
                vaddpd_128(mut a, dx, ax, SCRATCH_XMM1)
            } else if dx != ax {
                vmovapd_xx(mut a, dx, ax)
            }
            let pair = if vec_256 { dx } else { ax }
            vunpckhpd_128(mut a, SCRATCH_XMM1, pair, pair)
            vaddsd(mut a, dx, dx, SCRATCH_XMM1)
            store_xmm(mut a, m, ra, dst, dx)
            return
        }

        // General unrolled reduction via frame scratch area (covers ALL VSUB_* & sum/min/max)
        if vec_256 { vmovdqu_my(mut a, RBP, ra.scratch_off, ax) }
        else { vmovdqu_mx(mut a, RBP, ra.scratch_off, ax) }
        let lanes = mir_vsub_lane_count(sub)
        let lbytes = vsub_lane_bytes(sub)

        if vsub_is_float(sub) {
            let dx = dst_xmm_or(ra, dst, SCRATCH_XMM0)
            if lbytes == 4 { movss_xm(mut a, dx, RBP, ra.scratch_off) }
            else { movsd_xm(mut a, dx, RBP, ra.scratch_off) }
            var li: i64 = 1
            while li < lanes {
                let loff = ra.scratch_off + li * lbytes
                if lbytes == 4 {
                    movss_xm(mut a, SCRATCH_XMM1, RBP, loff)
                    if imm == 1 { vminps_128(mut a, dx, dx, SCRATCH_XMM1) }
                    else if imm == 2 { vmaxps_128(mut a, dx, dx, SCRATCH_XMM1) }
                    else { addss(mut a, dx, SCRATCH_XMM1) }
                } else {
                    movsd_xm(mut a, SCRATCH_XMM1, RBP, loff)
                    if imm == 1 { minsd(mut a, dx, SCRATCH_XMM1) }
                    else if imm == 2 { maxsd(mut a, dx, SCRATCH_XMM1) }
                    else { addsd(mut a, dx, SCRATCH_XMM1) }
                }
                li += 1
            }
            if lbytes == 4 && ty == MT_F64 { cvtss2sd(mut a, dx, dx) }
            store_xmm(mut a, m, ra, dst, dx)
        } else {
            let dr = dst_gpr_or(ra, dst, SCRATCH_GPR)
            let need_aux = dr == SCRATCH_GPR
            if need_aux { push_r(mut a, RAX) }
            let acc = if need_aux { RAX } else { dr }
            if lbytes == 8 { mov_rm(mut a, acc, RBP, ra.scratch_off) }
            else if lbytes == 4 { movsx_r64_m32(mut a, acc, RBP, ra.scratch_off) }
            else { movzx_r64_m8(mut a, acc, RBP, ra.scratch_off) }
            var li: i64 = 1
            while li < lanes {
                let loff = ra.scratch_off + li * lbytes
                if lbytes == 8 { mov_rm(mut a, SCRATCH_GPR, RBP, loff) }
                else if lbytes == 4 { movsx_r64_m32(mut a, SCRATCH_GPR, RBP, loff) }
                else { movzx_r64_m8(mut a, SCRATCH_GPR, RBP, loff) }
                if imm == 1 {
                    cmp_rr(mut a, SCRATCH_GPR, acc)
                    cmovcc_rr(mut a, XCC_L, acc, SCRATCH_GPR)
                } else if imm == 2 {
                    cmp_rr(mut a, SCRATCH_GPR, acc)
                    cmovcc_rr(mut a, XCC_G, acc, SCRATCH_GPR)
                } else {
                    add_rr(mut a, acc, SCRATCH_GPR)
                }
                li += 1
            }
            if need_aux {
                mov_mr(mut a, RBP, ra.vreg_spill_off[dst], RAX)
                pop_r(mut a, RAX)
            }
        }
    }
}

// ===========================================================================
// 12. Terminators (JMP, BR, BR_ICMP, RET, TAILCALL*, TRAP, UNREACHABLE)
// ===========================================================================

fn add_deferred_tramp(mut a: X64Asm, mut ra: RegAllocResult, pred_bb: i64, succ_bb: i64) -> i64 {
    let tl = x64_new_label(mut a)
    ra.tramp_lbl.push(tl)
    ra.tramp_pred.push(pred_bb)
    ra.tramp_succ.push(succ_bb)
    tl
}

fn resolve_empty_jmp_bb(m: MirMod, ra: RegAllocResult, pred0: i64, tgt0: i64) -> i64 {
    var pred = pred0
    var tgt = tgt0
    var hops: i64 = 0
    while hops < 4 {
        if !is_pure_phi_jmp_block(m, tgt) { break }
        let nxt = m.in_imm[m.bb_last[tgt]]
        if nxt < 0 || nxt == tgt || ra.bb_rpo[nxt] <= 0 { break }
        if phi_edge_needs_copy(m, ra, pred, tgt) || phi_edge_needs_copy(m, ra, tgt, nxt) { break }
        pred = tgt
        tgt = nxt
        hops += 1
    }
    tgt
}

fn resolve_empty_jmp_after_entry(m: MirMod, ra: RegAllocResult, bb0: i64) -> i64 {
    var cur = bb0
    var hops: i64 = 0
    while hops < 4 {
        if !is_pure_phi_jmp_block(m, cur) { break }
        let nxt = m.in_imm[m.bb_last[cur]]
        if nxt < 0 || nxt == cur || ra.bb_rpo[nxt] <= 0 { break }
        if phi_edge_needs_copy(m, ra, cur, nxt) { break }
        cur = nxt
        hops += 1
    }
    cur
}

fn emit_cond_branch_with_phis(
    mut a: X64Asm,
    m: MirMod,
    mut ra: RegAllocResult,
    bb: i64,
    next_bb: i64,
    xcc: i64,
    tbb: i64,
    fbb: i64,
) {
    let need_t = phi_edge_needs_copy(m, ra, bb, tbb)
    let need_f = phi_edge_needs_copy(m, ra, bb, fbb)
    let eff_tbb = if need_t { tbb } else { resolve_empty_jmp_bb(m, ra, bb, tbb) }
    let eff_fbb = if need_f { fbb } else { resolve_empty_jmp_bb(m, ra, bb, fbb) }
    let t_lbl = ra.bb_lbls[ra.bb_rpo[eff_tbb] - 1]
    let f_lbl = ra.bb_lbls[ra.bb_rpo[eff_fbb] - 1]

    // Case 1: Neither edge needs PHI copies (optimal fallthrough!)
    if !need_t && !need_f {
        if eff_tbb == next_bb || tbb == next_bb {
            jcc_lbl(mut a, xcc_invert(xcc), f_lbl)
        } else if eff_fbb == next_bb || fbb == next_bb {
            jcc_lbl(mut a, xcc, t_lbl)
        } else {
            jcc_lbl(mut a, xcc, t_lbl)
            jmp_lbl(mut a, f_lbl)
        }
        return
    }

    // Case 2: Only false edge needs PHI copies
    if !need_t && need_f {
        let f_final = resolve_empty_jmp_after_entry(m, ra, fbb)
        if (eff_tbb == next_bb || tbb == next_bb) && fbb != next_bb && f_final != eff_tbb {
            let tl = add_deferred_tramp(mut a, mut ra, bb, fbb)
            jcc_lbl(mut a, xcc_invert(xcc), tl)
            return
        }
        jcc_lbl(mut a, xcc, t_lbl)
        emit_phi_edge_copies(mut a, m, mut ra, bb, fbb)
        if fbb != next_bb && f_final != next_bb {
            jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[f_final] - 1])
        }
        return
    }

    // Case 3: Only true edge needs PHI copies
    if need_t && !need_f {
        let t_final = resolve_empty_jmp_after_entry(m, ra, tbb)
        if (eff_fbb == next_bb || fbb == next_bb) && tbb != next_bb && t_final != eff_fbb {
            let tl = add_deferred_tramp(mut a, mut ra, bb, tbb)
            jcc_lbl(mut a, xcc, tl)
            return
        }
        jcc_lbl(mut a, xcc_invert(xcc), f_lbl)
        emit_phi_edge_copies(mut a, m, mut ra, bb, tbb)
        if tbb != next_bb && t_final != next_bb {
            jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[t_final] - 1])
        }
        return
    }

    // Case 4: Both edges need PHI copies (split both critical edges inline!)
    let lbl_true_edge = x64_new_label(mut a)
    jcc_lbl(mut a, xcc, lbl_true_edge)
    emit_phi_edge_copies(mut a, m, mut ra, bb, fbb)
    let f_final = resolve_empty_jmp_after_entry(m, ra, fbb)
    jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[f_final] - 1])
    x64_bind_label(mut a, lbl_true_edge)
    emit_phi_edge_copies(mut a, m, mut ra, bb, tbb)
    let t_final = resolve_empty_jmp_after_entry(m, ra, tbb)
    if tbb != next_bb && t_final != next_bb {
        jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[t_final] - 1])
    }
}

fn is_pure_phi_jmp_block(m: MirMod, bb: i64) -> bool {
    let term = m.bb_last[bb]
    if term < 0 || m.in_op[term] != MOP_JMP { return false }
    var hi = m.bb_first[bb]
    while hi >= 0 && hi != term {
        let hop = m.in_op[hi]
        if hop != MOP_PHI && hop != MOP_NOP { return false }
        hi = m.in_next[hi]
    }
    true
}

fn is_pure_br_icmp_hdr(m: MirMod, bb: i64) -> bool {
    let hterm = m.bb_last[bb]
    if hterm < 0 || m.in_op[hterm] != MOP_BR_ICMP { return false }
    let tbb = mir_unpack_true_bb(m.in_imm[hterm])
    let fbb = mir_unpack_false_bb(m.in_imm[hterm])
    if tbb == fbb { return false }
    var hi = m.bb_first[bb]
    while hi >= 0 && hi != hterm {
        let hop = m.in_op[hi]
        if hop != MOP_PHI && hop != MOP_NOP { return false }
        hi = m.in_next[hi]
    }
    true
}

// Checks whether a jump-table dispatch block `body_bb` is small and pure enough
// to tail-duplicate at loop back-edges (threaded dispatch: gives each switch
// handler its own indirect jump site for BTB/ITTAGE prediction!).
fn can_tail_dup_jtab_body(m: MirMod, ra: RegAllocResult, body_bb: i64, body_r: i64, cur_bb: i64, hdr_bb: i64) -> bool {
    if body_r <= 0 || body_bb == cur_bb || body_bb == hdr_bb { return false }
    let jt = ra.bb_jtab_idx[body_r]
    if jt < 0 || (ra.jtab_len[jt] > 32 && ra.jtab_no_bounds[jt] != 1) { return false }
    let first = m.bb_first[body_bb]
    let term = m.bb_last[body_bb]
    if first < 0 || term < 0 || m.in_op[first] == MOP_PHI { return false }
    var cnt: i64 = 0
    var ci = first
    while ci >= 0 && ci != term {
        let op = m.in_op[ci]
        if op != MOP_NOP {
            let pure_ok =
                op == MOP_CONST_I64 || op == MOP_COPY ||
                (op >= MOP_ADD && op <= MOP_MUL) || (op >= MOP_AND && op <= MOP_XOR) ||
                (op >= MOP_SHL && op <= MOP_ROTR) || (op >= MOP_NEG && op <= MOP_BSWAP) ||
                op == MOP_LOAD || op == MOP_LOAD_IDX || op == MOP_LEA
            if !pure_ok { return false }
            cnt += 1
            if cnt > 14 { return false }
        }
        ci = m.in_next[ci]
    }
    true
}

fn emit_phi_edge_copies_subst(
    mut a: X64Asm,
    m: MirMod,
    mut ra: RegAllocResult,
    pred_bb: i64,
    succ_bb: i64,
    old_v: i64,
    new_v: i64,
) {
    var iid = m.bb_first[succ_bb]
    if iid < 0 || m.in_op[iid] != MOP_PHI { return }
    pc_clear(mut ra.pc)
    while iid >= 0 && m.in_op[iid] == MOP_PHI {
        let dst = m.in_dst[iid]
        if dst >= 0 && (ra.vreg_loc[dst] >= 0 || ra.vreg_spill_off[dst] != 0) {
            let st = m.in_aux_start[iid]
            let ln = m.in_aux_len[iid]
            var k: i64 = 0
            while k < ln {
                if m.aux_a[st + k] == pred_bb {
                    var val = m.aux_b[st + k]
                    if val == old_v { val = new_v }
                    if val >= 0 {
                        let dk = pc_vreg_kind(m, ra, dst)
                        let dv = pc_vreg_val(ra, dst)
                        let sk = pc_vreg_kind(m, ra, val)
                        let sv = pc_vreg_val(ra, val)
                        pc_add(mut ra.pc, dk, dv, sk, sv)
                    }
                    break
                }
                k += 1
            }
        }
        iid = m.in_next[iid]
    }
    x64_emit_parallel_copies_mut(mut a, mut ra.pc)
}

fn can_threaded_jtab_hdr(m: MirMod, ra: RegAllocResult, bb: i64, hdr: i64, hr: i64) -> bool {
    let hterm = m.bb_last[hdr]
    let tbb = mir_unpack_true_bb(m.in_imm[hterm])
    let fbb = mir_unpack_false_bb(m.in_imm[hterm])
    let tr = ra.bb_rpo[tbb] - 1
    let fr = ra.bb_rpo[fbb] - 1
    if tr < 0 || fr < 0 { return false }
    let hd = ra.cfg_loop_depth[hr]
    if ra.cfg_loop_depth[tr] >= hd && ra.cfg_loop_depth[fr] < hd &&
       can_tail_dup_jtab_body(m, ra, tbb, tr, bb, hdr) &&
       !phi_edge_needs_copy(m, ra, hdr, tbb)
    {
        return true
    }
    if ra.cfg_loop_depth[fr] >= hd && ra.cfg_loop_depth[tr] < hd &&
       can_tail_dup_jtab_body(m, ra, fbb, fr, bb, hdr) &&
       !phi_edge_needs_copy(m, ra, hdr, fbb)
    {
        return true
    }
    false
}

fn try_emit_threaded_jtab_backedge(
    mut a: X64Asm,
    m: MirMod,
    mut ra: RegAllocResult,
    bb: i64,
    hdr: i64,
    hr: i64,
) -> bool {
    let hterm = m.bb_last[hdr]
    let tbb = mir_unpack_true_bb(m.in_imm[hterm])
    let fbb = mir_unpack_false_bb(m.in_imm[hterm])
    let tr = ra.bb_rpo[tbb] - 1
    let fr = ra.bb_rpo[fbb] - 1
    if tr < 0 || fr < 0 { return false }
    let hd = ra.cfg_loop_depth[hr]
    var body_bb: i64 = -1
    var body_r: i64 = -1
    var exit_bb: i64 = -1
    var exit_on_true = false
    if ra.cfg_loop_depth[tr] >= hd && ra.cfg_loop_depth[fr] < hd &&
       can_tail_dup_jtab_body(m, ra, tbb, tr, bb, hdr) &&
       !phi_edge_needs_copy(m, ra, hdr, tbb)
    {
        body_bb = tbb
        body_r = tr
        exit_bb = fbb
        exit_on_true = false
    } else if ra.cfg_loop_depth[fr] >= hd && ra.cfg_loop_depth[tr] < hd &&
              can_tail_dup_jtab_body(m, ra, fbb, fr, bb, hdr) &&
              !phi_edge_needs_copy(m, ra, hdr, fbb)
    {
        body_bb = fbb
        body_r = fr
        exit_bb = tbb
        exit_on_true = true
    } else {
        return false
    }

    let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[hterm], m.in_b[hterm], m.in_sub[hterm])
    let exit_xcc = if exit_on_true { xcc } else { xcc_invert(xcc) }
    let exit_lbl = if phi_edge_needs_copy(m, ra, hdr, exit_bb) {
        add_deferred_tramp(mut a, mut ra, hdr, exit_bb)
    } else {
        let eff_exit = resolve_empty_jmp_bb(m, ra, hdr, exit_bb)
        ra.bb_lbls[ra.bb_rpo[eff_exit] - 1]
    }
    jcc_lbl(mut a, exit_xcc, exit_lbl)
    isel_block_insts(mut a, m, mut ra, body_bb, body_r, -1, true, -1, -1)
    emit_jtab_dispatch(mut a, ra, ra.bb_jtab_idx[body_r])
    true
}

fn isel_terminator(
    mut a: X64Asm,
    m: MirMod,
    mut ra: RegAllocResult,
    bb: i64,
    cur_rpo: i64,
    next_bb: i64,
    iid: i64,
) {
    let op = m.in_op[iid]

    if op == MOP_JMP {
        let tgt = m.in_imm[iid]
        emit_phi_edge_copies(mut a, m, mut ra, bb, tgt)
        // Bottom-test folding on loop back-edges: if `tgt` is a pure `PHI + BR_ICMP`
        // loop header (or a pure `PHI + JMP hdr` merge forwarding to one), duplicate
        // the compare+branch (and small jump-table dispatch body!) directly at the latch.
        if tgt != next_bb && tgt != bb && ra.cfg_loop_depth[cur_rpo] > 0 {
            let tr = ra.bb_rpo[tgt] - 1
            if tr >= 0 && ra.cfg_is_loop_hdr[tr] != 0 && ra.bb_unroll_hdr[tr] == 0 && is_pure_br_icmp_hdr(m, tgt) {
                if try_emit_threaded_jtab_backedge(mut a, m, mut ra, bb, tgt, tr) {
                    return
                }
                let hterm = m.bb_last[tgt]
                let tbb = mir_unpack_true_bb(m.in_imm[hterm])
                let fbb = mir_unpack_false_bb(m.in_imm[hterm])
                let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[hterm], m.in_b[hterm], m.in_sub[hterm])
                emit_cond_branch_with_phis(mut a, m, mut ra, tgt, next_bb, xcc, tbb, fbb)
                return
            }
            if tr >= 0 && ra.cfg_pred_len[tr] <= 24 && is_pure_phi_jmp_block(m, tgt) {
                let hdr = m.in_imm[m.bb_last[tgt]]
                let hr = if hdr >= 0 && hdr < ra.bb_rpo.len() { ra.bb_rpo[hdr] - 1 } else { -1 }
                if hr >= 0 && hdr != tgt && hdr != bb && ra.cfg_is_loop_hdr[hr] != 0 &&
                   ra.bb_unroll_hdr[hr] == 0 && is_pure_br_icmp_hdr(m, hdr)
                {
                    emit_phi_edge_copies(mut a, m, mut ra, tgt, hdr)
                    if try_emit_threaded_jtab_backedge(mut a, m, mut ra, bb, hdr, hr) {
                        return
                    }
                    let hterm = m.bb_last[hdr]
                    let tbb = mir_unpack_true_bb(m.in_imm[hterm])
                    let fbb = mir_unpack_false_bb(m.in_imm[hterm])
                    let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[hterm], m.in_b[hterm], m.in_sub[hterm])
                    emit_cond_branch_with_phis(mut a, m, mut ra, hdr, next_bb, xcc, tbb, fbb)
                    return
                }
            }
        }
        let eff_tgt = resolve_empty_jmp_after_entry(m, ra, tgt)
        if tgt != next_bb && eff_tgt != next_bb {
            jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[eff_tgt] - 1])
        }
        return
    }

    if op == MOP_BR {
        let tbb = m.in_b[iid]
        let fbb = m.in_c[iid]
        if tbb == fbb {
            emit_phi_edge_copies(mut a, m, mut ra, bb, tbb)
            if tbb != next_bb { jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[tbb] - 1]) }
            return
        }
        let cr = load_gpr(mut a, ra, m.in_a[iid], SCRATCH_GPR)
        test_rr(mut a, cr, cr)
        emit_cond_branch_with_phis(mut a, m, mut ra, bb, next_bb, XCC_NE, tbb, fbb)
        return
    }

    if op == MOP_BR_ICMP {
        let imm = m.in_imm[iid]
        let tbb = mir_unpack_true_bb(imm)
        let fbb = mir_unpack_false_bb(imm)
        if tbb == fbb {
            emit_phi_edge_copies(mut a, m, mut ra, bb, tbb)
            if tbb != next_bb { jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[tbb] - 1]) }
            return
        }
        let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[iid], m.in_b[iid], m.in_sub[iid])
        emit_cond_branch_with_phis(mut a, m, mut ra, bb, next_bb, xcc, tbb, fbb)
        return
    }

    if op == MOP_RET {
        let rv = m.in_a[iid]
        let rv2 = m.in_b[iid]
        if rv2 >= 0 {
            pc_clear(mut ra.pc)
            if rv >= 0 {
                pc_add(mut ra.pc, PC_GPR, RAX, pc_vreg_kind(m, ra, rv), pc_vreg_val(ra, rv))
            }
            pc_add(mut ra.pc, PC_GPR, RDX, pc_vreg_kind(m, ra, rv2), pc_vreg_val(ra, rv2))
            x64_emit_parallel_copies_mut(mut a, mut ra.pc)
        } else if rv >= 0 {
            if x64_ty_is_xmm(m.vreg_ty[rv]) {
                load_xmm_into(mut a, m, ra, rv, XMM0)
            } else {
                load_gpr_into(mut a, ra, rv, RAX)
            }
        }
        if ra.epilogue_lbl >= 0 {
            if bb != ra.epilogue_fall_bb {
                jmp_lbl(mut a, ra.epilogue_lbl)
            }
        } else {
            emit_epilogue_teardown(mut a, ra)
            ret(mut a)
        }
        return
    }

    if op == MOP_TAILCALL || op == MOP_TAILCALL_IND {
        isel_call(mut a, m, mut ra, iid, true)
        return
    }

    if op == MOP_TRAP {
        if a.windows || a.darwin { ud2(mut a); return }
        let ro_id = m.in_imm[iid]
        if ro_id >= 0 && ro_id < m.ro_lens.len() {
            mov_ri64(mut a, RAX, 1) // SYS_write
            mov_ri64(mut a, RDI, 2) // stderr
            lea_rip_ro(mut a, RSI, ro_id, 0)
            mov_ri64(mut a, RDX, m.ro_lens[ro_id])
            syscall(mut a)
        }
        mov_ri64(mut a, RDI, 101)
        mov_ri64(mut a, RAX, 231) // SYS_exit_group
        syscall(mut a)
        ud2(mut a)
        return
    }

    if op == MOP_UNREACHABLE {
        ud2(mut a)
    }
}

// ===========================================================================
// 13. Function & Module Codegen Entrypoints
// ===========================================================================

/// Compiles function `fid` of `m` into `a` (runs `x64_regalloc_fn`, emits
/// prologue/blocks/instructions/epilogue, and patches intra-function labels).
pub fn x64_codegen_fn(mut a: X64Asm, m: MirMod, fid: i64) {
    if fid < 0 || fid >= m.fn_entry_bb.len() { return }
    if m.fn_entry_bb[fid] < 0 { return }

    var ra = x64_regalloc_new(m)
    x64_codegen_fn_into(mut a, m, fid, mut ra)
}

// O(1) exact check using `ra.vreg_uses[v]` counted during register allocation.
fn vreg_used_outside_sel_chain(m: MirMod, ra: RegAllocResult, v: i64, first_sel: i64, after_sel: i64) -> bool {
    var inside: i64 = 0
    var cur = first_sel
    while cur >= 0 && cur != after_sel {
        let op = m.in_op[cur]
        let mask = ra.op_mask_tbl[op]
        if (mask & 1) != 0 && m.in_a[cur] == v { inside += 1 }
        if (mask & 2) != 0 && m.in_b[cur] == v { inside += 1 }
        if (mask & 4) != 0 && m.in_c[cur] == v { inside += 1 }
        if (mask & 8) != 0 {
            let st = m.in_aux_start[cur]
            let ln = m.in_aux_len[cur]
            var k: i64 = 0
            while k < ln {
                let av = if op == MOP_PHI { m.aux_b[st + k] } else { m.aux_a[st + k] }
                if av == v { inside += 1 }
                k += 1
            }
        }
        cur = m.in_next[cur]
    }
    ra.vreg_uses[v] > inside
}

fn is_live_const_i64(m: MirMod, v: i64) -> bool {
    if v < 0 || v >= m.vreg_def.len() { return false }
    let di = m.vreg_def[v]
    di >= 0 && m.in_dead[di] == 0 && m.in_op[di] == MOP_CONST_I64
}

// Matches `br_icmp eq/ne v, const_k, tbb, fbb` into `out` = `[v, k, case_bb, fall_bb]`.
fn match_eq_const_br(m: MirMod, ra: RegAllocResult, tiid: i64, mut out: Vec[i64]) -> bool {
    if tiid < 0 || m.in_op[tiid] != MOP_BR_ICMP { return false }
    let cc = m.in_sub[tiid]
    if cc != CC_EQ && cc != CC_NE { return false }
    let va = m.in_a[tiid]
    let vb = m.in_b[tiid]
    let a_const = is_live_const_i64(m, va)
    let b_const = is_live_const_i64(m, vb)
    if a_const == b_const { return false }
    let v = if b_const { va } else { vb }
    if v < 0 || ra.vreg_loc[v] < 0 { return false }
    let key = const_i64_val(m, if b_const { vb } else { va })
    let tbb = mir_unpack_true_bb(m.in_imm[tiid])
    let fbb = mir_unpack_false_bb(m.in_imm[tiid])
    if tbb == fbb || tbb < 0 || fbb < 0 { return false }
    if ra.bb_rpo[tbb] <= 0 || ra.bb_rpo[fbb] <= 0 { return false }
    out[0] = v
    out[1] = key
    if cc == CC_EQ {
        out[2] = tbb
        out[3] = fbb
    } else {
        out[2] = fbb
        out[3] = tbb
    }
    true
}

fn is_pure_jtab_test_bb(m: MirMod, ra: RegAllocResult, bb: i64, term: i64) -> bool {
    var ci = m.bb_first[bb]
    while ci >= 0 && ci != term {
        let cop = m.in_op[ci]
        if cop == MOP_NOP {
            // ok
        } else if cop == MOP_CONST_I64 {
            let cd = m.in_dst[ci]
            if cd >= 0 && (ra.vreg_loc[cd] >= 0 || ra.vreg_spill_off[cd] != 0) {
                return false
            }
        } else {
            return false
        }
        ci = m.in_next[ci]
    }
    true
}

// Detects dense integer equality dispatch chains (`>= 5` distinct cases,
// `span <= 256`, `span <= 2 * distinct`) and prepares compact PC-relative
// 32-bit jump tables emitted at the end of the function.
// Zero per-function heap allocations (reuses scratch vectors on `ra`).
fn detect_jump_tables(mut a: X64Asm, m: MirMod, mut ra: RegAllocResult) {
    let n_rpo = ra.cfg_n_rpo
    if n_rpo < 7 { return }

    var best_hoist_jt: i64 = -1
    var best_hoist_depth: i64 = 0
    var r0: i64 = 0
    while r0 < n_rpo {
        if ra.bb_skipped[r0] != 0 { r0 += 1; continue }
        let b0 = ra.rpo[r0]
        let t0 = m.bb_last[b0]
        if !match_eq_const_br(m, ra, t0, mut ra.jt_info) { r0 += 1; continue }

        let v = ra.jt_info[0]
        ra.jt_bbs.clear()
        ra.jt_keys.clear()
        ra.jt_tgts.clear()
        ra.jt_bbs.push(b0)
        ra.jt_keys.push(ra.jt_info[1])
        ra.jt_tgts.push(ra.jt_info[2])

        var cur_bb = ra.jt_info[3]
        var default_bb = cur_bb
        var last_test_bb = b0

        while ra.jt_bbs.len() < 257 {
            let cr = ra.bb_rpo[cur_bb] - 1
            if cr <= 0 || ra.bb_skipped[cr] != 0 || ra.cfg_pred_len[cr] != 1 { break }
            let ct = m.bb_last[cur_bb]
            if !is_pure_jtab_test_bb(m, ra, cur_bb, ct) { break }
            if !match_eq_const_br(m, ra, ct, mut ra.jt_info) { break }
            if ra.jt_info[0] != v { break }
            ra.jt_bbs.push(cur_bb)
            ra.jt_keys.push(ra.jt_info[1])
            ra.jt_tgts.push(ra.jt_info[2])
            last_test_bb = cur_bb
            default_bb = ra.jt_info[3]
            cur_bb = default_bb
        }

        let clen = ra.jt_bbs.len()
        if clen < 5 { r0 += 1; continue }

        var min_k = ra.jt_keys[0]
        var max_k = ra.jt_keys[0]
        var ki: i64 = 1
        while ki < clen {
            let k = ra.jt_keys[ki]
            if k < min_k { min_k = k }
            if k > max_k { max_k = k }
            ki += 1
        }
        if min_k < -2147483000 || max_k > 2147483000 { r0 += 1; continue }
        var span = max_k - min_k
        if span < 4 || span > 256 { r0 += 1; continue }

        // Count distinct keys & check density using reusable `ra.jt_seen`
        var n_slots = span + 1
        while ra.jt_seen.len() < n_slots { ra.jt_seen.push(0) }
        var si: i64 = 0
        while si < n_slots { ra.jt_seen[si] = 0; si += 1 }
        var distinct: i64 = 0
        ki = 0
        while ki < clen {
            let s = ra.jt_keys[ki] - min_k
            if ra.jt_seen[s] == 0 {
                ra.jt_seen[s] = 1
                distinct += 1
            }
            ki += 1
        }
        if distinct < 5 || span > 2 * distinct { r0 += 1; continue }

        // If `v` is provably masked (`v = x & mask`, mask = 2^k - 1 <= 255) and covers all cases
        // [0..max_k], expand table to `mask + 1` entries so dispatch skips `cmp + ja` completely!
        var no_bounds: i64 = 0
        if min_k >= 0 {
            let vdef = m.vreg_def[v]
            if vdef >= 0 && m.in_dead[vdef] == 0 && m.in_op[vdef] == MOP_AND {
                var mask: i64 = -1
                if is_live_const_i64(m, m.in_b[vdef]) {
                    mask = const_i64_val(m, m.in_b[vdef])
                } else if is_live_const_i64(m, m.in_a[vdef]) {
                    mask = const_i64_val(m, m.in_a[vdef])
                }
                if mask >= max_k && mask >= 3 && mask <= 255 && (mask & (mask + 1)) == 0 {
                    if ra.cfg_loop_depth[r0] > 0 || mask <= 31 {
                        no_bounds = if distinct <= 32 { 1 } else { 2 }
                        min_k = 0
                        span = mask
                        n_slots = mask + 1
                    }
                }
            }
        }

        // Pick index register: reuse `v`'s own GPR only if `v` is dead after the switch
        // (and not live across an enclosing loop back-edge!).
        let rv = ra.vreg_loc[v]
        var idx_reg: i64 = -1
        let v_same_bb = v >= 0 && v < m.vreg_def.len() && m.vreg_def[v] >= 0 && m.in_bb[m.vreg_def[v]] == b0
        if ra.vreg_uses[v] == clen && (ra.cfg_loop_depth[r0] == 0 || v_same_bb) {
            idx_reg = rv
        } else {
            idx_reg = x64_ra_find_free_gpr_at_out(ra, r0, rv, a.darwin)
        }
        if idx_reg < 0 { r0 += 1; continue }

        // Mark folded intermediate test blocks as skipped
        ki = 1
        while ki < clen {
            let sr = ra.bb_rpo[ra.jt_bbs[ki]] - 1
            ra.bb_skipped[sr] = 1
            ki += 1
        }

        // Resolve default label (deferred trampoline if default edge has PHI copies)
        let def_lbl = if phi_edge_needs_copy(m, ra, last_test_bb, default_bb) {
            add_deferred_tramp(mut a, mut ra, last_test_bb, default_bb)
        } else {
            ra.bb_lbls[ra.bb_rpo[default_bb] - 1]
        }

        let jt_idx = ra.jtab_lbl.len()
        let tbl_lbl = x64_new_label(mut a)
        let slot_start = ra.jtab_slots.len()
        si = 0
        while si < n_slots {
            ra.jtab_slots.push(-1)
            si += 1
        }

        // First match wins for each case key
        ki = 0
        while ki < clen {
            let s = ra.jt_keys[ki] - min_k
            if ra.jtab_slots[slot_start + s] < 0 {
                let cpred = ra.jt_bbs[ki]
                let ctgt = ra.jt_tgts[ki]
                let clbl = if phi_edge_needs_copy(m, ra, cpred, ctgt) {
                    add_deferred_tramp(mut a, mut ra, cpred, ctgt)
                } else {
                    ra.bb_lbls[ra.bb_rpo[ctgt] - 1]
                }
                ra.jtab_slots[slot_start + s] = clbl
            }
            ki += 1
        }
        si = 0
        while si < n_slots {
            if ra.jtab_slots[slot_start + si] < 0 {
                ra.jtab_slots[slot_start + si] = def_lbl
            }
            si += 1
        }

        ra.jtab_lbl.push(tbl_lbl)
        ra.jtab_start.push(slot_start)
        ra.jtab_len.push(n_slots)
        ra.jtab_vreg.push(v)
        ra.jtab_min.push(min_k)
        ra.jtab_span.push(span)
        ra.jtab_def_lbl.push(def_lbl)
        ra.jtab_idx_reg.push(idx_reg)
        ra.jtab_no_bounds.push(no_bounds)
        ra.bb_jtab_idx[r0] = jt_idx

        let ld = ra.cfg_loop_depth[r0]
        if ld > best_hoist_depth {
            best_hoist_depth = ld
            best_hoist_jt = jt_idx
        }

        r0 += 1
    }

    // Hoist the base pointer of the hottest in-loop jump table into an unused callee-saved GPR!
    if best_hoist_jt >= 0 && !ra.omit_fp {
        var used_mask = ra.used_callee_mask
        let n_lv = ra.lv_to_vreg.len()
        var lv: i64 = 0
        while lv < n_lv {
            if ra.lv_is_flt[lv] == 0 {
                let loc = ra.vreg_loc[ra.lv_to_vreg[lv]]
                if loc >= 0 && loc < 16 {
                    used_mask = used_mask | (1 << loc)
                }
            }
            lv += 1
        }
        var ji: i64 = 0
        while ji < ra.jtab_idx_reg.len() {
            let ir = ra.jtab_idx_reg[ji]
            if ir >= 0 && ir < 16 {
                used_mask = used_mask | (1 << ir)
            }
            ji += 1
        }
        var hr: i64 = -1
        var ci: i64 = 4
        while ci >= 0 {
            let creg = x64_callee_saved_at(ci)
            if !(a.darwin && creg == R15) && ((used_mask >> creg) & 1) == 0 {
                hr = creg
                break
            }
            ci -= 1
        }
        if hr >= 0 {
            ra.jtab_hoist_reg = hr
            ra.jtab_hoist_idx = best_hoist_jt
            if ra.push_pop_frame {
                ra.used_callee_mask = ra.used_callee_mask | (1 << hr)
                ra.jtab_hoist_off = 0
            } else {
                ra.jtab_hoist_off = -(ra.frame_size + 8)
                ra.frame_size = ra.frame_size + 16
            }
        }
    }
}

// Detects small, pure, zero-backedge-copy counted inner loops with an even
// constant trip count and unused IV inside the body (e.g., Mandelbrot escape
// loop) for exact 2x unrolling with inline escape and dead-header elimination.
fn detect_unroll_loops(m: MirMod, mut ra: RegAllocResult) {
    if !ra.cfg_has_back_edge { return }
    let n_rpo = ra.cfg_n_rpo
    var hr: i64 = 1
    while hr < n_rpo {
        if ra.cfg_is_loop_hdr[hr] == 0 || ra.cfg_pred_len[hr] != 2 || ra.bb_skipped[hr] != 0 {
            hr += 1
            continue
        }
        let hdr = ra.rpo[hr]
        if !is_pure_br_icmp_hdr(m, hdr) { hr += 1; continue }
        let ps = ra.cfg_pred_start[hr]
        let p0 = ra.cfg_preds[ps]
        let p1 = ra.cfg_preds[ps + 1]
        var pre_r: i64 = -1
        var latch_r: i64 = -1
        if p0 < hr && p1 > hr { pre_r = p0; latch_r = p1 }
        else if p1 < hr && p0 > hr { pre_r = p1; latch_r = p0 }
        else { hr += 1; continue }

        let pre = ra.rpo[pre_r]
        let pre_term = m.bb_last[pre]
        if pre_term < 0 || m.in_op[pre_term] != MOP_JMP || m.in_imm[pre_term] != hdr {
            hr += 1
            continue
        }

        let hterm = m.bb_last[hdr]
        let iv = m.in_a[hterm]
        let vb = m.in_b[hterm]
        let cc = m.in_sub[hterm]
        if (cc != CC_SLT && cc != CC_ULT) || x64_imm_operand(m, MOP_ICMP, iv, vb) != 2 {
            hr += 1
            continue
        }
        let bound = const_i64_val(m, vb)
        if bound < 2 || bound > 2147483645 { hr += 1; continue }
        if iv < 0 || ra.vreg_loc[iv] < 0 || ra.vreg_uses[iv] != 2 { hr += 1; continue }

        let body = mir_unpack_true_bb(m.in_imm[hterm])
        let exit_bb = mir_unpack_false_bb(m.in_imm[hterm])
        let body_r = ra.bb_rpo[body] - 1
        let exit_r = ra.bb_rpo[exit_bb] - 1
        if body_r <= hr || body_r >= latch_r || exit_r < 0 { hr += 1; continue }
        if ra.bb_skipped[body_r] != 0 || ra.bb_jtab_idx[body_r] >= 0 || ra.bb_unroll_body[body_r] >= 0 {
            hr += 1
            continue
        }
        if ra.cfg_pred_len[body_r] != 1 || ra.cfg_preds[ra.cfg_pred_start[body_r]] != hr {
            hr += 1
            continue
        }
        if ra.cfg_pred_len[latch_r] != 1 || ra.cfg_preds[ra.cfg_pred_start[latch_r]] != body_r {
            hr += 1
            continue
        }

        // Verify `iv` is a header PHI `[pre: init_const, latch: iv_next]` with even trip count
        let iv_def = m.vreg_def[iv]
        if iv_def < 0 || m.in_bb[iv_def] != hdr || m.in_op[iv_def] != MOP_PHI {
            hr += 1
            continue
        }
        let latch = ra.rpo[latch_r]
        let st = m.in_aux_start[iv_def]
        let ln = m.in_aux_len[iv_def]
        var init_v: i64 = -1
        var next_v: i64 = -1
        var k: i64 = 0
        while k < ln {
            if m.aux_a[st + k] == pre { init_v = m.aux_b[st + k] }
            else if m.aux_a[st + k] == latch { next_v = m.aux_b[st + k] }
            k += 1
        }
        if !is_live_const_i64(m, init_v) || next_v < 0 { hr += 1; continue }
        let init_val = const_i64_val(m, init_v)
        let trip = bound - init_val
        if init_val < 0 || trip < 2 || (trip & 1) != 0 { hr += 1; continue }

        // Verify `latch` is purely `next_v = ADD(iv, 1); JMP hdr` with same register as `iv`
        let lterm = m.bb_last[latch]
        if lterm < 0 || m.in_op[lterm] != MOP_JMP || m.in_imm[lterm] != hdr {
            hr += 1
            continue
        }
        if ra.vreg_loc[next_v] != ra.vreg_loc[iv] { hr += 1; continue }
        var latch_ok = true
        var saw_inc = false
        var li = m.bb_first[latch]
        while li >= 0 && li != lterm {
            let lop = m.in_op[li]
            if lop == MOP_NOP || lop == MOP_CONST_I64 {
                // ok
            } else if lop == MOP_ADD && !saw_inc && m.in_dst[li] == next_v &&
                      ((m.in_a[li] == iv && is_live_const_i64(m, m.in_b[li]) && const_i64_val(m, m.in_b[li]) == 1) ||
                       (m.in_b[li] == iv && is_live_const_i64(m, m.in_a[li]) && const_i64_val(m, m.in_a[li]) == 1))
            {
                saw_inc = true
            } else {
                latch_ok = false
                break
            }
            li = m.in_next[li]
        }
        if !latch_ok || !saw_inc { hr += 1; continue }

        // Every header PHI must already be zero-copy coalesced across `latch -> hdr`!
        if phi_edge_needs_copy(m, ra, latch, hdr) { hr += 1; continue }

        // Verify `body` has no PHIs, is small & pure, and branches to `(exit_bb, latch)`
        let bfirst = m.bb_first[body]
        let bterm = m.bb_last[body]
        if bfirst < 0 || bterm < 0 || m.in_op[bfirst] == MOP_PHI { hr += 1; continue }
        let btop = m.in_op[bterm]
        var bt: i64 = -1
        var bf: i64 = -1
        if btop == MOP_BR {
            bt = m.in_b[bterm]
            bf = m.in_c[bterm]
        } else if btop == MOP_BR_ICMP {
            bt = mir_unpack_true_bb(m.in_imm[bterm])
            bf = mir_unpack_false_bb(m.in_imm[bterm])
        } else {
            hr += 1
            continue
        }
        if !((bt == exit_bb && bf == latch) || (bt == latch && bf == exit_bb)) {
            hr += 1
            continue
        }

        var body_ok = true
        var bcnt: i64 = 0
        var bi = bfirst
        while bi >= 0 && bi != bterm {
            let bop = m.in_op[bi]
            if bop != MOP_NOP {
                let safe =
                    (bop >= MOP_CONST_I64 && bop <= MOP_COPY) ||
                    (bop >= MOP_ADD && bop <= MOP_MUL) || (bop >= MOP_AND && bop <= MOP_XOR) ||
                    (bop >= MOP_SHL && bop <= MOP_ROTR) || (bop >= MOP_NEG && bop <= MOP_BSWAP) ||
                    bop == MOP_ICMP || bop == MOP_SELECT ||
                    (bop >= MOP_FADD && bop <= MOP_F32_TO_F16) ||
                    bop == MOP_LOAD || bop == MOP_LOAD_IDX || bop == MOP_LEA
                if !safe { body_ok = false; break }
                bcnt += 1
                if bcnt > 16 { body_ok = false; break }
            }
            bi = m.in_next[bi]
        }
        if !body_ok { hr += 1; continue }

        ra.bb_unroll_hdr[hr] = 1
        ra.bb_unroll_body[body_r] = hr
        ra.unroll_iv_reg[body_r] = ra.vreg_loc[iv]
        ra.unroll_bound[body_r] = bound
        ra.unroll_xcc[body_r] = mir_cc_to_xcc(cc)
        ra.unroll_exit_bb[body_r] = exit_bb
        ra.unroll_latch_bb[body_r] = latch
        ra.bb_skipped[latch_r] = 1
        hr += 1
    }
}

fn emit_jtab_dispatch(mut a: X64Asm, ra: RegAllocResult, jt_idx: i64) {
    let v = ra.jtab_vreg[jt_idx]
    let min_k = ra.jtab_min[jt_idx]
    let span = ra.jtab_span[jt_idx]
    let def_lbl = ra.jtab_def_lbl[jt_idx]
    let r_idx = ra.jtab_idx_reg[jt_idx]
    let tbl_lbl = ra.jtab_lbl[jt_idx]
    let no_bounds = ra.jtab_no_bounds[jt_idx]
    let rv = ra.vreg_loc[v]

    if ra.jtab_hoist_reg >= 0 && ra.jtab_hoist_idx == jt_idx {
        let r_base = ra.jtab_hoist_reg
        var use_idx = rv
        if min_k != 0 {
            if r_idx == rv {
                sub_ri(mut a, r_idx, min_k)
            } else {
                lea_rm(mut a, r_idx, rv, -min_k)
            }
            use_idx = r_idx
        }
        if no_bounds == 0 {
            cmp_ri(mut a, use_idx, span)
            jcc_lbl(mut a, XCC_A, def_lbl)
        }
        movsx_r64_m32_sib(mut a, SCRATCH_GPR, r_base, use_idx, 4, 0)
        add_rr(mut a, SCRATCH_GPR, r_base)
        jmp_r(mut a, SCRATCH_GPR)
        return
    }

    if min_k != 0 {
        if r_idx == rv {
            sub_ri(mut a, r_idx, min_k)
        } else {
            lea_rm(mut a, r_idx, rv, -min_k)
        }
    } else if r_idx != rv {
        mov_rr(mut a, r_idx, rv)
    }
    if no_bounds == 0 {
        cmp_ri(mut a, r_idx, span)
        jcc_lbl(mut a, XCC_A, def_lbl)
    }
    lea_rip_lbl(mut a, SCRATCH_GPR, tbl_lbl)
    movsx_r64_m32_sib(mut a, r_idx, SCRATCH_GPR, r_idx, 4, 0)
    add_rr(mut a, SCRATCH_GPR, r_idx)
    jmp_r(mut a, SCRATCH_GPR)
}

fn isel_block_insts(
    mut a: X64Asm,
    m: MirMod,
    mut ra: RegAllocResult,
    bb: i64,
    r: i64,
    next_bb: i64,
    stop_at_term: bool,
    unroll_exit_bb: i64,
    unroll_esc_lbl: i64,
) {
    let term_iid = m.bb_last[bb]
    var iid = m.bb_first[bb]
    while iid >= 0 {
        if stop_at_term && iid == term_iid { break }
        let op = m.in_op[iid]
        if ((a.windows || a.darwin) && op == MOP_SYSCALL) || (!a.darwin && op == MOP_SET_THREAD_PTR) {
            let os = if a.windows { "Windows" } else if a.darwin { "Darwin" } else { "Linux" }
            let fnm = if ra.fid >= 0 && ra.fid < m.fn_names.len() { m.fn_names.get(ra.fid) } else { str.from_i64(ra.fid) }
            a.error = os + " x64 cannot emit " + mir_op_name(op) + " in " + fnm
            return
        }
        if op == MOP_NOP || op == MOP_PHI || op == MOP_ARG {
            // Handled at prologue or predecessor edges
        } else if (op >= MOP_CONST_I64 && op <= MOP_ALLOCA) || op == MOP_BLACK_BOX {
            isel_const_copy_alloca(mut a, m, ra, iid)
        } else if op == MOP_ADD || op == MOP_SUB || op == MOP_MUL ||
                  op == MOP_AND || op == MOP_OR || op == MOP_XOR
        {
            // Fuse BMI1 `MOP_SUB(x, 1)` + `MOP_AND(x, xm1)` -> `blsr dst, x`!
            if op == MOP_SUB && m.in_dst[iid] >= 0 &&
               x64_imm_operand(m, MOP_SUB, m.in_a[iid], m.in_b[iid]) == 2 &&
               const_i64_val(m, m.in_b[iid]) == 1
            {
                let sdst = m.in_dst[iid]
                let x_v = m.in_a[iid]
                let nxt_i = m.in_next[iid]
                if nxt_i >= 0 && !(stop_at_term && nxt_i == term_iid) &&
                   m.in_op[nxt_i] == MOP_AND && m.in_dst[nxt_i] >= 0 &&
                   ((m.in_a[nxt_i] == x_v && m.in_b[nxt_i] == sdst) ||
                    (m.in_a[nxt_i] == sdst && m.in_b[nxt_i] == x_v)) &&
                   ra.vreg_uses[sdst] == 1
                {
                    let xr = load_gpr(mut a, ra, x_v, SCRATCH_GPR)
                    let dr = dst_gpr_or(ra, m.in_dst[nxt_i], SCRATCH_GPR)
                    blsr_rr(mut a, dr, xr)
                    store_gpr(mut a, ra, m.in_dst[nxt_i], dr)
                    iid = m.in_next[nxt_i]
                    continue
                }
            }
            // Fuse adjacent `MOP_AND(x, imm32)` + `MOP_ICMP(and_v, 0)` + GPR `MOP_SELECT` chain
            // (or `MOP_BR_ICMP(and_v, 0)` without PHI copies) directly into `test r, imm32`!
            if op == MOP_AND && m.in_dst[iid] >= 0 && unroll_exit_bb < 0 {
                let adst = m.in_dst[iid]
                let folded = x64_imm_operand(m, MOP_AND, m.in_a[iid], m.in_b[iid])
                let nxt_i = m.in_next[iid]
                if folded != 0 && nxt_i >= 0 && !(stop_at_term && nxt_i == term_iid) {
                    let x_v = if folded == 1 { m.in_b[iid] } else { m.in_a[iid] }
                    let imm_v = if folded == 1 { m.in_a[iid] } else { m.in_b[iid] }
                    let mask_imm = const_i64_val(m, imm_v)
                    let nop = m.in_op[nxt_i]
                    if (nop == MOP_ICMP || nop == MOP_BR_ICMP) &&
                       (m.in_sub[nxt_i] == CC_EQ || m.in_sub[nxt_i] == CC_NE) &&
                       m.in_a[nxt_i] == adst &&
                       x64_imm_operand(m, MOP_ICMP, m.in_a[nxt_i], m.in_b[nxt_i]) == 2 &&
                       const_i64_val(m, m.in_b[nxt_i]) == 0
                    {
                        let xcc = if m.in_sub[nxt_i] == CC_EQ { XCC_E } else { XCC_NE }
                        if nop == MOP_ICMP && m.in_dst[nxt_i] >= 0 {
                            let cdst = m.in_dst[nxt_i]
                            let first_sel = m.in_next[nxt_i]
                            var scan = first_sel
                            var chain_len: i64 = 0
                            while scan >= 0 && m.in_op[scan] == MOP_SELECT &&
                                  m.in_a[scan] == cdst && m.in_b[scan] != cdst && m.in_c[scan] != cdst &&
                                  m.in_b[scan] != adst && m.in_c[scan] != adst &&
                                  m.in_dst[scan] >= 0 && !x64_ty_is_xmm(m.in_ty[scan]) &&
                                  ra.vreg_loc[m.in_dst[scan]] >= 0
                            {
                                chain_len += 1
                                scan = m.in_next[scan]
                            }
                            if chain_len > 0 &&
                               !vreg_used_outside_sel_chain(m, ra, adst, nxt_i, first_sel) &&
                               !vreg_used_outside_sel_chain(m, ra, cdst, first_sel, scan)
                            {
                                let xr = load_gpr(mut a, ra, x_v, SCRATCH_GPR)
                                test_ri(mut a, xr, mask_imm)
                                var si = first_sel
                                while si != scan {
                                    emit_gpr_select_with_flags(mut a, ra, xcc, m.in_dst[si], m.in_b[si], m.in_c[si])
                                    si = m.in_next[si]
                                }
                                iid = scan
                                continue
                            }
                        } else if nop == MOP_BR_ICMP && ra.bb_jtab_idx[r] < 0 {
                            let tbb = mir_unpack_true_bb(m.in_imm[nxt_i])
                            let fbb = mir_unpack_false_bb(m.in_imm[nxt_i])
                            if !phi_edge_needs_copy(m, ra, bb, tbb) &&
                               !phi_edge_needs_copy(m, ra, bb, fbb) &&
                               !vreg_used_outside_sel_chain(m, ra, adst, nxt_i, m.in_next[nxt_i])
                            {
                                let xr = load_gpr(mut a, ra, x_v, SCRATCH_GPR)
                                test_ri(mut a, xr, mask_imm)
                                let eff_t = resolve_empty_jmp_bb(m, ra, bb, tbb)
                                let eff_f = resolve_empty_jmp_bb(m, ra, bb, fbb)
                                let tr_idx = ra.bb_rpo[eff_t] - 1
                                let fr_idx = ra.bb_rpo[eff_f] - 1
                                let t_lbl = ra.bb_lbls[if tr_idx >= 0 { tr_idx } else { 0 }]
                                let f_lbl = ra.bb_lbls[if fr_idx >= 0 { fr_idx } else { 0 }]
                                if eff_f == next_bb || fbb == next_bb {
                                    jcc_lbl(mut a, xcc, t_lbl)
                                } else if eff_t == next_bb || tbb == next_bb {
                                    jcc_lbl(mut a, xcc_invert(xcc), f_lbl)
                                } else {
                                    jcc_lbl(mut a, xcc, t_lbl)
                                    jmp_lbl(mut a, f_lbl)
                                }
                                iid = m.in_next[nxt_i]
                                continue
                            }
                        }
                    }
                }
            }
            isel_int_binop(mut a, m, ra, iid)
        } else if op == MOP_SDIV || op == MOP_SREM || op == MOP_UDIV ||
                  op == MOP_UREM || op == MOP_MULHI_U
        {
            isel_int_div_mulhi(mut a, m, ra, iid)
        } else if op == MOP_SHL || op == MOP_LSHR || op == MOP_ASHR ||
                  op == MOP_ROTL || op == MOP_ROTR
        {
            // Fuse BMI2 `(x >> k) & mask` -> `rorx dst, x, k; and dst, mask` (non-destructive 3-op!)
            // Exact whenever `1 <= k <= 63`, `0 <= mask <= 0x7FFFFFFF`, and `(mask >> (64 - k)) == 0`.
            if (op == MOP_ASHR || op == MOP_LSHR) && m.in_dst[iid] >= 0 &&
               x64_imm_operand(m, op, m.in_a[iid], m.in_b[iid]) == 2
            {
                let sh_dst = m.in_dst[iid]
                let nxt_i = m.in_next[iid]
                let k = const_i64_val(m, m.in_b[iid]) & 63
                if k >= 1 && nxt_i >= 0 && !(stop_at_term && nxt_i == term_iid) &&
                   m.in_op[nxt_i] == MOP_AND && m.in_dst[nxt_i] >= 0 &&
                   ra.vreg_uses[sh_dst] == 1
                {
                    let afold = x64_imm_operand(m, MOP_AND, m.in_a[nxt_i], m.in_b[nxt_i])
                    var mask_v: i64 = -1
                    if afold == 2 && m.in_a[nxt_i] == sh_dst { mask_v = m.in_b[nxt_i] }
                    else if afold == 1 && m.in_b[nxt_i] == sh_dst { mask_v = m.in_a[nxt_i] }
                    if mask_v >= 0 {
                        let mask = const_i64_val(m, mask_v)
                        if mask >= 0 && mask <= 2147483647 && (mask >> (64 - k)) == 0 {
                            let xr = load_gpr(mut a, ra, m.in_a[iid], SCRATCH_GPR)
                            let dr = dst_gpr_or(ra, m.in_dst[nxt_i], SCRATCH_GPR)
                            rorx_rri(mut a, dr, xr, k)
                            if mask == 255 { movzx_r64_r8(mut a, dr, dr) }
                            else if mask == 65535 { movzx_r64_r16(mut a, dr, dr) }
                            else { and_ri(mut a, dr, mask) }
                            store_gpr(mut a, ra, m.in_dst[nxt_i], dr)
                            iid = m.in_next[nxt_i]
                            continue
                        }
                    }
                }
            }
            isel_int_shift(mut a, m, ra, iid)
        } else if (op >= MOP_NEG && op <= MOP_BSWAP) || (op >= MOP_SADD_SAT && op <= MOP_SMUL_OVF) {
            // Fuse BMI1 `MOP_NEG(x)` + `MOP_AND(x, -x)` -> `blsi`
            // (+ optional adjacent `MOP_XOR(x, bit)` / `MOP_SUB(x, bit)` -> parallel `blsr`!)
            if op == MOP_NEG && m.in_dst[iid] >= 0 {
                let ndst = m.in_dst[iid]
                let x_v = m.in_a[iid]
                let i1 = m.in_next[iid]
                if i1 >= 0 && !(stop_at_term && i1 == term_iid) &&
                   m.in_op[i1] == MOP_AND && m.in_dst[i1] >= 0 &&
                   ((m.in_a[i1] == x_v && m.in_b[i1] == ndst) ||
                    (m.in_a[i1] == ndst && m.in_b[i1] == x_v)) &&
                   ra.vreg_uses[ndst] == 1
                {
                    let bit_v = m.in_dst[i1]
                    let i2 = m.in_next[i1]
                    if i2 >= 0 && !(stop_at_term && i2 == term_iid) && m.in_dst[i2] >= 0 &&
                       ((m.in_op[i2] == MOP_XOR &&
                         ((m.in_a[i2] == x_v && m.in_b[i2] == bit_v) ||
                          (m.in_a[i2] == bit_v && m.in_b[i2] == x_v))) ||
                        (m.in_op[i2] == MOP_SUB && m.in_a[i2] == x_v && m.in_b[i2] == bit_v)) &&
                       ra.vreg_loc[x_v] >= 0
                    {
                        let xr = ra.vreg_loc[x_v]
                        let next_v = m.in_dst[i2]
                        let b_loc = ra.vreg_loc[bit_v]
                        let n_loc = ra.vreg_loc[next_v]
                        if b_loc != xr {
                            let b_dr = dst_gpr_or(ra, bit_v, SCRATCH_GPR)
                            blsi_rr(mut a, b_dr, xr)
                            store_gpr(mut a, ra, bit_v, b_dr)
                            let n_dr = dst_gpr_or(ra, next_v, SCRATCH_GPR)
                            blsr_rr(mut a, n_dr, xr)
                            store_gpr(mut a, ra, next_v, n_dr)
                            iid = m.in_next[i2]
                            continue
                        } else if n_loc != xr {
                            let n_dr = dst_gpr_or(ra, next_v, SCRATCH_GPR)
                            blsr_rr(mut a, n_dr, xr)
                            store_gpr(mut a, ra, next_v, n_dr)
                            let b_dr = dst_gpr_or(ra, bit_v, SCRATCH_GPR)
                            blsi_rr(mut a, b_dr, xr)
                            store_gpr(mut a, ra, bit_v, b_dr)
                            iid = m.in_next[i2]
                            continue
                        }
                    }
                    let xr = load_gpr(mut a, ra, x_v, SCRATCH_GPR)
                    let b_dr = dst_gpr_or(ra, bit_v, SCRATCH_GPR)
                    blsi_rr(mut a, b_dr, xr)
                    store_gpr(mut a, ra, bit_v, b_dr)
                    iid = m.in_next[i1]
                    continue
                }
            }
            if (op == MOP_SADD_OVF || op == MOP_SSUB_OVF || op == MOP_SMUL_OVF) && m.in_dst[iid] >= 0 &&
               !stop_at_term && unroll_exit_bb < 0
            {
                let odst = m.in_dst[iid]
                let nxt_i = m.in_next[iid]
                if nxt_i >= 0 && m.in_op[nxt_i] == MOP_BR && m.in_a[nxt_i] == odst &&
                   !vreg_used_outside_sel_chain(m, ra, odst, nxt_i, m.in_next[nxt_i])
                {
                    let tbb = m.in_b[nxt_i]
                    let fbb = m.in_c[nxt_i]
                    if tbb == fbb {
                        emit_phi_edge_copies(mut a, m, mut ra, bb, tbb)
                        if tbb != next_bb {
                            jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[tbb] - 1])
                        }
                    } else {
                        emit_ovf_flags(mut a, m, ra, op, m.in_a[iid], m.in_b[iid])
                        emit_cond_branch_with_phis(mut a, m, mut ra, bb, next_bb, XCC_O, tbb, fbb)
                    }
                    iid = m.in_next[nxt_i]
                    continue
                }
            }
            isel_int_unary_sat_ovf(mut a, m, ra, iid)
        } else if op == MOP_ICMP || op == MOP_SELECT {
            // Fuse `MOP_ICMP` + consecutive GPR `MOP_SELECT` chain into direct `cmp/test` + `cmovcc`/`setcc`!
            if op == MOP_ICMP && m.in_dst[iid] >= 0 {
                let cdst = m.in_dst[iid]
                let first_sel = m.in_next[iid]
                var scan = first_sel
                var chain_len: i64 = 0
                while scan >= 0 && !(stop_at_term && scan == term_iid) &&
                      m.in_op[scan] == MOP_SELECT &&
                      m.in_a[scan] == cdst && m.in_b[scan] != cdst && m.in_c[scan] != cdst &&
                      m.in_dst[scan] >= 0 && !x64_ty_is_xmm(m.in_ty[scan]) &&
                      ra.vreg_loc[m.in_dst[scan]] >= 0
                {
                    chain_len += 1
                    scan = m.in_next[scan]
                }
                if chain_len > 0 && !vreg_used_outside_sel_chain(m, ra, cdst, first_sel, scan) {
                    // Branch-split `ICMP + SELECT + threaded jump-table backedge`:
                    // keeps conditional VM jumps (`jz`/`jnz`) as real branches with
                    // separate threaded dispatch sites so the CPU's GHR & ITTAGE
                    // predict subsequent indirect jumps and speculate across iterations!
                    if chain_len == 1 && !stop_at_term && unroll_exit_bb < 0 &&
                       scan == term_iid && term_iid >= 0 && m.in_op[term_iid] == MOP_JMP &&
                       ra.cfg_loop_depth[r] > 0
                    {
                        let sel_dst = m.in_dst[first_sel]
                        let vt = m.in_b[first_sel]
                        let vf = m.in_c[first_sel]
                        let tgt = m.in_imm[term_iid]
                        if sel_dst >= 0 && vt >= 0 && vf >= 0 && ra.vreg_uses[sel_dst] == 1 &&
                           tgt != bb && tgt != next_bb
                        {
                            let tr = ra.bb_rpo[tgt] - 1
                            var hdr: i64 = -1
                            var hr: i64 = -1
                            var via_fwd = false
                            if tr >= 0 && ra.cfg_is_loop_hdr[tr] != 0 &&
                               ra.bb_unroll_hdr[tr] == 0 && is_pure_br_icmp_hdr(m, tgt)
                            {
                                hdr = tgt
                                hr = tr
                            } else if tr >= 0 && ra.cfg_pred_len[tr] <= 24 && is_pure_phi_jmp_block(m, tgt) {
                                let hcand = m.in_imm[m.bb_last[tgt]]
                                let hcr = if hcand >= 0 && hcand < ra.bb_rpo.len() { ra.bb_rpo[hcand] - 1 } else { -1 }
                                if hcr >= 0 && hcand != tgt && hcand != bb &&
                                   ra.cfg_is_loop_hdr[hcr] != 0 && ra.bb_unroll_hdr[hcr] == 0 &&
                                   is_pure_br_icmp_hdr(m, hcand)
                                {
                                    hdr = hcand
                                    hr = hcr
                                    via_fwd = true
                                }
                            }
                            if hdr >= 0 && can_threaded_jtab_hdr(m, ra, bb, hdr, hr) {
                                let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[iid], m.in_b[iid], m.in_sub[iid])
                                let lbl_f = x64_new_label(mut a)
                                jcc_lbl(mut a, xcc_invert(xcc), lbl_f)
                                emit_phi_edge_copies_subst(mut a, m, mut ra, bb, tgt, sel_dst, vt)
                                if via_fwd { emit_phi_edge_copies(mut a, m, mut ra, tgt, hdr) }
                                let _ = try_emit_threaded_jtab_backedge(mut a, m, mut ra, bb, hdr, hr)
                                x64_bind_label(mut a, lbl_f)
                                emit_phi_edge_copies_subst(mut a, m, mut ra, bb, tgt, sel_dst, vf)
                                if via_fwd { emit_phi_edge_copies(mut a, m, mut ra, tgt, hdr) }
                                let _ = try_emit_threaded_jtab_backedge(mut a, m, mut ra, bb, hdr, hr)
                                iid = m.in_next[term_iid]
                                continue
                            }
                        }
                    }
                    let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[iid], m.in_b[iid], m.in_sub[iid])
                    if chain_len == 1 {
                        let vt = m.in_b[first_sel]
                        let vf = m.in_c[first_sel]
                        let dloc = ra.vreg_loc[m.in_dst[first_sel]]
                        if is_live_const_i64(m, vt) && is_live_const_i64(m, vf) {
                            let tv = const_i64_val(m, vt)
                            let fv = const_i64_val(m, vf)
                            if tv == 1 && fv == 0 {
                                setcc(mut a, xcc, dloc)
                                movzx_r64_r8(mut a, dloc, dloc)
                                iid = scan
                                continue
                            } else if tv == 0 && fv == 1 {
                                setcc(mut a, xcc_invert(xcc), dloc)
                                movzx_r64_r8(mut a, dloc, dloc)
                                iid = scan
                                continue
                            }
                        }
                    }
                    var si = first_sel
                    while si != scan {
                        emit_gpr_select_with_flags(mut a, ra, xcc, m.in_dst[si], m.in_b[si], m.in_c[si])
                        si = m.in_next[si]
                    }
                    iid = scan
                    continue
                }
            }
            isel_icmp_select(mut a, m, ra, iid)
        } else if op >= MOP_FADD && op <= MOP_F32_TO_F16 {
            // Fuse single-use `MOP_FCMP` + `MOP_BR` into direct `vucomisd/ss` + `jcc`!
            // (Exact IEEE-754 NaN semantics via `ja`/`jae` and operand swap for `<`/`<=`.)
            if op == MOP_FCMP && m.in_dst[iid] >= 0 && !stop_at_term {
                let cdst = m.in_dst[iid]
                let nxt_i = m.in_next[iid]
                let cc = m.in_sub[iid]
                if nxt_i >= 0 && m.in_op[nxt_i] == MOP_BR && m.in_a[nxt_i] == cdst &&
                   cc != CC_EQ && cc != CC_NE && ra.vreg_uses[cdst] == 1
                {
                    let tbb = m.in_b[nxt_i]
                    let fbb = m.in_c[nxt_i]
                    if unroll_exit_bb < 0 && tbb == fbb {
                        emit_phi_edge_copies(mut a, m, mut ra, bb, tbb)
                        if tbb != next_bb { jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[tbb] - 1]) }
                    } else {
                        let swap = cc == CC_SLT || cc == CC_ULT || cc == CC_SLE || cc == CC_ULE
                        let lhs_v = if swap { m.in_b[iid] } else { m.in_a[iid] }
                        let rhs_v = if swap { m.in_a[iid] } else { m.in_b[iid] }
                        let xcc = if cc == CC_SGT || cc == CC_UGT || cc == CC_SLT || cc == CC_ULT { XCC_A } else { XCC_AE }
                        let cmp_f32 = m.vreg_ty[lhs_v] == MT_F32
                        let lx = load_xmm(mut a, m, ra, lhs_v, SCRATCH_XMM0)
                        if ra.vreg_loc[rhs_v] < 0 && ra.vreg_remat_kind[rhs_v] == 0 {
                            if cmp_f32 { vucomiss_m(mut a, lx, RBP, ra.vreg_spill_off[rhs_v]) }
                            else { vucomisd_m(mut a, lx, RBP, ra.vreg_spill_off[rhs_v]) }
                        } else {
                            let rx = load_xmm(mut a, m, ra, rhs_v, SCRATCH_XMM1)
                            if cmp_f32 { vucomiss(mut a, lx, rx) } else { vucomisd(mut a, lx, rx) }
                        }
                        if unroll_exit_bb >= 0 {
                            let esc_xcc = if tbb == unroll_exit_bb { xcc } else { xcc_invert(xcc) }
                            jcc_lbl(mut a, esc_xcc, unroll_esc_lbl)
                        } else {
                            emit_cond_branch_with_phis(mut a, m, mut ra, bb, next_bb, xcc, tbb, fbb)
                        }
                    }
                    iid = m.in_next[nxt_i]
                    continue
                }
            }
            // Fuse single-use `MOP_FMUL` + `MOP_FSUB` into `vfnmadd231sd` (`c - a*b`)
            // or `vfmsub231sd` (`a*b - c`) with memory-operand support!
            if op == MOP_FMUL && m.in_ty[iid] == MT_F64 && m.in_dst[iid] >= 0 {
                let nxt_i = m.in_next[iid]
                let mv = m.in_dst[iid]
                if nxt_i >= 0 && !(stop_at_term && nxt_i == term_iid) &&
                   m.in_op[nxt_i] == MOP_FSUB && m.in_ty[nxt_i] == MT_F64 &&
                   m.in_dst[nxt_i] >= 0 &&
                   ((m.in_b[nxt_i] == mv && m.in_a[nxt_i] != mv) ||
                    (m.in_a[nxt_i] == mv && m.in_b[nxt_i] != mv)) &&
                   !vreg_used_outside_sel_chain(m, ra, mv, nxt_i, m.in_next[nxt_i])
                {
                    let is_fmsub = m.in_a[nxt_i] == mv
                    let va = m.in_a[iid]
                    let vb = m.in_b[iid]
                    let vc = if is_fmsub { m.in_b[nxt_i] } else { m.in_a[nxt_i] }
                    let fdst = m.in_dst[nxt_i]
                    let dloc = ra.vreg_loc[fdst]
                    let aloc = ra.vreg_loc[va]
                    let bloc = ra.vreg_loc[vb]
                    if dloc >= 0 && dloc != aloc && dloc != bloc {
                        load_xmm_into(mut a, m, ra, vc, dloc)
                        if aloc >= 0 && bloc < 0 && ra.vreg_remat_kind[vb] == 0 {
                            if is_fmsub { vfmsub231sd_m(mut a, dloc, aloc, RBP, ra.vreg_spill_off[vb]) }
                            else { vfnmadd231sd_m(mut a, dloc, aloc, RBP, ra.vreg_spill_off[vb]) }
                        } else if bloc >= 0 && aloc < 0 && ra.vreg_remat_kind[va] == 0 {
                            if is_fmsub { vfmsub231sd_m(mut a, dloc, bloc, RBP, ra.vreg_spill_off[va]) }
                            else { vfnmadd231sd_m(mut a, dloc, bloc, RBP, ra.vreg_spill_off[va]) }
                        } else {
                            let ax = load_xmm(mut a, m, ra, va, SCRATCH_XMM0)
                            let bx = load_xmm(mut a, m, ra, vb, SCRATCH_XMM1)
                            if is_fmsub { vfmsub231sd(mut a, dloc, ax, bx) }
                            else { vfnmadd231sd(mut a, dloc, ax, bx) }
                        }
                        iid = m.in_next[nxt_i]
                        continue
                    }
                }
            }
            isel_float_op(mut a, m, ra, iid)
        } else if op >= MOP_LOAD && op <= MOP_PREFETCH {
            // Fuse single-use `MOP_LOAD.i64` + `MOP_CRC32_U64(acc, ld_v)` into `crc32q disp(base), dst`!
            if op == MOP_LOAD && m.in_sub[iid] == MW_I64 && m.in_dst[iid] >= 0 {
                let ld_v = m.in_dst[iid]
                let nxt_i = m.in_next[iid]
                let disp = m.in_imm[iid]
                let base_v = m.in_a[iid]
                if nxt_i >= 0 && !(stop_at_term && nxt_i == term_iid) &&
                   m.in_op[nxt_i] == MOP_CRC32_U64 && m.in_b[nxt_i] == ld_v &&
                   m.in_a[nxt_i] != ld_v && m.in_dst[nxt_i] >= 0 &&
                   ra.vreg_uses[ld_v] == 1 && fits_i32(disp) &&
                   try_alloca_rbp_off(m, ra, base_v) == 0
                {
                    let acc_v = m.in_a[nxt_i]
                    let cdst = m.in_dst[nxt_i]
                    let dloc = ra.vreg_loc[cdst]
                    let bloc = ra.vreg_loc[base_v]
                    if dloc >= 0 && bloc >= 0 && dloc != bloc {
                        load_gpr_into(mut a, ra, acc_v, dloc)
                        crc32_r64_m64(mut a, dloc, bloc, disp)
                        iid = m.in_next[nxt_i]
                        continue
                    }
                }
            }
            // Fuse single-use `MOP_LOAD_IDX.i64` + `ADD/SUB/AND/OR/XOR/MUL/ICMP` into SIB mem-op!
            if op == MOP_LOAD_IDX && m.in_sub[iid] == MW_I64 && m.in_dst[iid] >= 0 {
                let ld_v = m.in_dst[iid]
                let nxt_i = m.in_next[iid]
                let scale = m.in_c[iid]
                let disp = m.in_imm[iid]
                if nxt_i >= 0 && !(stop_at_term && nxt_i == term_iid) &&
                   ra.vreg_uses[ld_v] == 1 &&
                   (scale == 1 || scale == 2 || scale == 4 || scale == 8) && fits_i32(disp) &&
                   (ra.vreg_loc[m.in_a[iid]] >= 0 || ra.vreg_loc[m.in_b[iid]] >= 0)
                {
                    let nop = m.in_op[nxt_i]
                    if (nop == MOP_ADD || nop == MOP_SUB || nop == MOP_AND ||
                        nop == MOP_OR || nop == MOP_XOR || nop == MOP_MUL) && m.in_dst[nxt_i] >= 0
                    {
                        let na = m.in_a[nxt_i]
                        let nb = m.in_b[nxt_i]
                        var other_v: i64 = -1
                        if nb == ld_v && na != ld_v {
                            other_v = na
                        } else if nop != MOP_SUB && na == ld_v && nb != ld_v {
                            other_v = nb
                        }
                        if other_v >= 0 && ra.vreg_loc[other_v] >= 0 && x64_imm_operand(m, nop, na, nb) == 0 {
                            let fdst = m.in_dst[nxt_i]
                            let dloc = ra.vreg_loc[fdst]
                            let oloc = ra.vreg_loc[other_v]
                            let bloc0 = ra.vreg_loc[m.in_a[iid]]
                            let iloc0 = ra.vreg_loc[m.in_b[iid]]
                            if dloc >= 0 && (dloc == oloc || (dloc != bloc0 && dloc != iloc0)) {
                                if dloc != oloc { mov_rr(mut a, dloc, oloc) }
                                let bloc = sib_spill_fixup(mut a, ra, m.in_a[iid], m.in_b[iid], true, true)
                                let iloc = sib_spill_fixup(mut a, ra, m.in_a[iid], m.in_b[iid], true, false)
                                if nop == MOP_ADD { add_rm_sib(mut a, dloc, bloc, iloc, scale, disp) }
                                else if nop == MOP_SUB { sub_rm_sib(mut a, dloc, bloc, iloc, scale, disp) }
                                else if nop == MOP_AND { and_rm_sib(mut a, dloc, bloc, iloc, scale, disp) }
                                else if nop == MOP_OR { or_rm_sib(mut a, dloc, bloc, iloc, scale, disp) }
                                else if nop == MOP_XOR { xor_rm_sib(mut a, dloc, bloc, iloc, scale, disp) }
                                else { imul_rm_sib(mut a, dloc, bloc, iloc, scale, disp) }
                                iid = m.in_next[nxt_i]
                                continue
                            }
                        }
                    } else if nop == MOP_ICMP && m.in_dst[nxt_i] >= 0 {
                        let na = m.in_a[nxt_i]
                        let nb = m.in_b[nxt_i]
                        var other_v: i64 = -1
                        var cc = m.in_sub[nxt_i]
                        if nb == ld_v && na != ld_v {
                            other_v = na
                        } else if na == ld_v && nb != ld_v {
                            other_v = nb
                            cc = mir_cc_swap(cc)
                        }
                        if other_v >= 0 && ra.vreg_loc[other_v] >= 0 && x64_imm_operand(m, MOP_ICMP, na, nb) == 0 {
                            let cdst = m.in_dst[nxt_i]
                            let sel_i = m.in_next[nxt_i]
                            if sel_i >= 0 && !(stop_at_term && sel_i == term_iid) &&
                               m.in_op[sel_i] == MOP_SELECT && m.in_a[sel_i] == cdst &&
                               m.in_dst[sel_i] >= 0 && !x64_ty_is_xmm(m.in_ty[sel_i]) &&
                               ra.vreg_loc[m.in_dst[sel_i]] >= 0 &&
                               ra.vreg_uses[cdst] == 1 &&
                               is_live_const_i64(m, m.in_b[sel_i]) && is_live_const_i64(m, m.in_c[sel_i])
                            {
                                let tv = const_i64_val(m, m.in_b[sel_i])
                                let fv = const_i64_val(m, m.in_c[sel_i])
                                if (tv == 1 && fv == 0) || (tv == 0 && fv == 1) {
                                    let bloc = sib_spill_fixup(mut a, ra, m.in_a[iid], m.in_b[iid], true, true)
                                    let iloc = sib_spill_fixup(mut a, ra, m.in_a[iid], m.in_b[iid], true, false)
                                    let xcc0 = mir_cc_to_xcc(cc)
                                    let xcc = if tv == 1 { xcc0 } else { xcc_invert(xcc0) }
                                    let dloc = ra.vreg_loc[m.in_dst[sel_i]]
                                    cmp_rm_sib(mut a, ra.vreg_loc[other_v], bloc, iloc, scale, disp)
                                    setcc(mut a, xcc, dloc)
                                    movzx_r64_r8(mut a, dloc, dloc)
                                    iid = m.in_next[sel_i]
                                    continue
                                }
                            }
                        }
                    }
                }
            }
            // Fuse single-use `MOP_LOAD_IDX.f64/f32` + `FADD/FSUB/FMUL/FDIV` into SIB memory-operand AVX op!
            if op == MOP_LOAD_IDX && (m.in_sub[iid] == MW_F64 || m.in_sub[iid] == MW_F32) && m.in_dst[iid] >= 0 {
                let ld_v = m.in_dst[iid]
                let nxt_i = m.in_next[iid]
                let is_f32 = m.in_sub[iid] == MW_F32
                let scale = m.in_c[iid]
                let disp = m.in_imm[iid]
                if nxt_i >= 0 && !(stop_at_term && nxt_i == term_iid) &&
                   m.in_dst[nxt_i] >= 0 && ra.vreg_uses[ld_v] == 1 &&
                   (scale == 1 || scale == 2 || scale == 4 || scale == 8) && fits_i32(disp) &&
                   (ra.vreg_loc[m.in_a[iid]] >= 0 || ra.vreg_loc[m.in_b[iid]] >= 0)
                {
                    let nop = m.in_op[nxt_i]
                    let nty = m.in_ty[nxt_i]
                    let ty_ok = if is_f32 { nty == MT_F32 } else { nty == MT_F64 }
                    if ty_ok && (nop == MOP_FADD || nop == MOP_FSUB || nop == MOP_FMUL || nop == MOP_FDIV) {
                        let na = m.in_a[nxt_i]
                        let nb = m.in_b[nxt_i]
                        var other_v: i64 = -1
                        if nb == ld_v && na != ld_v {
                            other_v = na
                        } else if (nop == MOP_FADD || nop == MOP_FMUL) && na == ld_v && nb != ld_v {
                            other_v = nb
                        }
                        if other_v >= 0 {
                            let bloc = sib_spill_fixup(mut a, ra, m.in_a[iid], m.in_b[iid], true, true)
                            let iloc = sib_spill_fixup(mut a, ra, m.in_a[iid], m.in_b[iid], true, false)
                            let ox = load_xmm(mut a, m, ra, other_v, SCRATCH_XMM0)
                            let dx = dst_xmm_or(ra, m.in_dst[nxt_i], SCRATCH_XMM0)
                            if is_f32 {
                                if nop == MOP_FADD { vaddss_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                                else if nop == MOP_FSUB { vsubss_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                                else if nop == MOP_FMUL { vmulss_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                                else { vdivss_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                            } else {
                                if nop == MOP_FADD { vaddsd_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                                else if nop == MOP_FSUB { vsubsd_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                                else if nop == MOP_FMUL { vmulsd_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                                else { vdivsd_sib(mut a, dx, ox, bloc, iloc, scale, disp) }
                            }
                            store_xmm(mut a, m, ra, m.in_dst[nxt_i], dx)
                            iid = m.in_next[nxt_i]
                            continue
                        }
                    }
                }
            }
            // Fuse single-use `MOP_LOAD.f64 [base+disp]` + `MOP_VSPLAT.f64x4` into `vbroadcastsd ymm, [base+disp]`!
            if op == MOP_LOAD && m.in_sub[iid] == MW_F64 && m.in_dst[iid] >= 0 {
                let nxt_i = m.in_next[iid]
                let ld_v = m.in_dst[iid]
                let disp = m.in_imm[iid]
                let base_v = m.in_a[iid]
                if nxt_i >= 0 && m.in_op[nxt_i] == MOP_VSPLAT && m.in_sub[nxt_i] == VSUB_F64X4 &&
                   m.in_a[nxt_i] == ld_v && m.in_dst[nxt_i] >= 0 &&
                   fits_i32(disp) && try_alloca_rbp_off(m, ra, base_v) == 0 &&
                   !vreg_used_outside_sel_chain(m, ra, ld_v, nxt_i, m.in_next[nxt_i])
                {
                    let br = load_gpr(mut a, ra, base_v, SCRATCH_GPR)
                    let dx = dst_xmm_or(ra, m.in_dst[nxt_i], SCRATCH_XMM0)
                    vbroadcastsd_ym(mut a, dx, br, disp)
                    store_xmm(mut a, m, ra, m.in_dst[nxt_i], dx)
                    iid = m.in_next[nxt_i]
                    continue
                }
            }
            isel_mem_op(mut a, m, mut ra, iid)
        } else if op >= MOP_JMP && op <= MOP_UNREACHABLE {
            if unroll_exit_bb >= 0 {
                if op == MOP_BR {
                    let cr = load_gpr(mut a, ra, m.in_a[iid], SCRATCH_GPR)
                    test_rr(mut a, cr, cr)
                    let esc_xcc = if m.in_b[iid] == unroll_exit_bb { XCC_NE } else { XCC_E }
                    jcc_lbl(mut a, esc_xcc, unroll_esc_lbl)
                } else if op == MOP_BR_ICMP {
                    let xcc = emit_icmp_flags(mut a, m, ra, m.in_a[iid], m.in_b[iid], m.in_sub[iid])
                    let tbb = mir_unpack_true_bb(m.in_imm[iid])
                    let esc_xcc = if tbb == unroll_exit_bb { xcc } else { xcc_invert(xcc) }
                    jcc_lbl(mut a, esc_xcc, unroll_esc_lbl)
                }
            } else if op == MOP_BR_ICMP && ra.bb_jtab_idx[r] >= 0 {
                emit_jtab_dispatch(mut a, ra, ra.bb_jtab_idx[r])
            } else {
                isel_terminator(mut a, m, mut ra, bb, r, next_bb, iid)
            }
        } else if op == MOP_CALL || op == MOP_CALL_IND || op == MOP_CALL_EXT {
            isel_call(mut a, m, mut ra, iid, false)
        } else if op >= MOP_SYSCALL && op <= MOP_SET_THREAD_PTR {
            isel_sys_atomic_hw(mut a, m, mut ra, iid)
        } else if op >= MOP_VSPLAT && op <= MOP_VSHL {
            // Fuse `vextract.f64x4/f64x2 (lane 0)` + `fadd`/`fsub` (eliminates redundant lane-0 `vmovapd`!)
            if op == MOP_VEXTRACT && (m.in_sub[iid] == VSUB_F64X2 || m.in_sub[iid] == VSUB_F64X4) &&
               m.in_imm[iid] == 0 && m.in_dst[iid] >= 0
            {
                let ev0 = m.in_dst[iid]
                let i1 = m.in_next[iid]
                if i1 >= 0 && (m.in_op[i1] == MOP_FADD || m.in_op[i1] == MOP_FSUB) &&
                   m.in_ty[i1] == MT_F64 && m.in_dst[i1] >= 0 &&
                   ((m.in_b[i1] == ev0 && m.in_a[i1] != ev0) ||
                    (m.in_op[i1] == MOP_FADD && m.in_a[i1] == ev0 && m.in_b[i1] != ev0)) &&
                   !vreg_used_outside_sel_chain(m, ra, ev0, i1, m.in_next[i1])
                {
                    let other_v = if m.in_b[i1] == ev0 { m.in_a[i1] } else { m.in_b[i1] }
                    let vx = load_xmm(mut a, m, ra, m.in_a[iid], SCRATCH_XMM0)
                    let ox = load_xmm(mut a, m, ra, other_v, SCRATCH_XMM1)
                    let dx = dst_xmm_or(ra, m.in_dst[i1], SCRATCH_XMM0)
                    if m.in_op[i1] == MOP_FADD { vaddsd(mut a, dx, ox, vx) }
                    else { vsubsd(mut a, dx, ox, vx) }
                    store_xmm(mut a, m, ra, m.in_dst[i1], dx)
                    iid = m.in_next[i1]
                    continue
                }
            }
            // Fuse `vextract.f64x4 (lane 2) + fadd/fsub + vextract.f64x4 (lane 3) + fadd/fsub`
            // into a single `vextractf128` + `vaddsd/vsubsd` + `vunpckhpd` + `vaddsd/vsubsd`!
            if op == MOP_VEXTRACT && m.in_sub[iid] == VSUB_F64X4 && m.in_imm[iid] == 2 && m.in_dst[iid] >= 0 {
                let vec_v = m.in_a[iid]
                let ev2 = m.in_dst[iid]
                let i1 = m.in_next[iid]
                if i1 >= 0 && (m.in_op[i1] == MOP_FADD || m.in_op[i1] == MOP_FSUB) &&
                   m.in_ty[i1] == MT_F64 && m.in_dst[i1] >= 0 &&
                   ((m.in_b[i1] == ev2 && m.in_a[i1] != ev2) ||
                    (m.in_op[i1] == MOP_FADD && m.in_a[i1] == ev2 && m.in_b[i1] != ev2))
                {
                    let acc1 = if m.in_b[i1] == ev2 { m.in_a[i1] } else { m.in_b[i1] }
                    let acc2 = m.in_dst[i1]
                    let i2 = m.in_next[i1]
                    if i2 >= 0 && m.in_op[i2] == MOP_VEXTRACT && m.in_sub[i2] == VSUB_F64X4 &&
                       m.in_imm[i2] == 3 && m.in_a[i2] == vec_v && m.in_dst[i2] >= 0
                    {
                        let ev3 = m.in_dst[i2]
                        let i3 = m.in_next[i2]
                        if i3 >= 0 && (m.in_op[i3] == MOP_FADD || m.in_op[i3] == MOP_FSUB) &&
                           m.in_ty[i3] == MT_F64 && m.in_dst[i3] >= 0 &&
                           ((m.in_a[i3] == acc2 && m.in_b[i3] == ev3) ||
                            (m.in_op[i3] == MOP_FADD && m.in_a[i3] == ev3 && m.in_b[i3] == acc2)) &&
                           !vreg_used_outside_sel_chain(m, ra, ev2, i1, m.in_next[i1]) &&
                           !vreg_used_outside_sel_chain(m, ra, acc2, i3, m.in_next[i3]) &&
                           !vreg_used_outside_sel_chain(m, ra, ev3, i3, m.in_next[i3])
                        {
                            let vx = load_xmm(mut a, m, ra, vec_v, SCRATCH_XMM0)
                            vextractf128(mut a, SCRATCH_XMM1, vx, 1)
                            let ax = load_xmm(mut a, m, ra, acc1, SCRATCH_XMM0)
                            let dx = dst_xmm_or(ra, m.in_dst[i3], SCRATCH_XMM0)
                            if m.in_op[i1] == MOP_FADD { vaddsd(mut a, dx, ax, SCRATCH_XMM1) }
                            else { vsubsd(mut a, dx, ax, SCRATCH_XMM1) }
                            vunpckhpd_128(mut a, SCRATCH_XMM1, SCRATCH_XMM1, SCRATCH_XMM1)
                            if m.in_op[i3] == MOP_FADD { vaddsd(mut a, dx, dx, SCRATCH_XMM1) }
                            else { vsubsd(mut a, dx, dx, SCRATCH_XMM1) }
                            store_xmm(mut a, m, ra, m.in_dst[i3], dx)
                            iid = m.in_next[i3]
                            continue
                        }
                    }
                }
            }
            // Fuse register-only `VSPLAT + VINSERT*` packing of f64x4 / f64x2 (zero memory!)
            if op == MOP_VSPLAT && m.in_dst[iid] >= 0 &&
               (m.in_sub[iid] == VSUB_F64X4 || m.in_sub[iid] == VSUB_F64X2)
            {
                let psub = m.in_sub[iid]
                let v0 = m.in_dst[iid]
                let i1 = m.in_next[iid]
                if i1 >= 0 && m.in_op[i1] == MOP_VINSERT && m.in_sub[i1] == psub &&
                   m.in_a[i1] == v0 && m.in_imm[i1] == 1 && m.in_dst[i1] >= 0 &&
                   !vreg_used_outside_sel_chain(m, ra, v0, i1, m.in_next[i1])
                {
                    if psub == VSUB_F64X2 {
                        let ax = load_xmm(mut a, m, ra, m.in_a[iid], SCRATCH_XMM0)
                        let bx = load_xmm(mut a, m, ra, m.in_b[i1], SCRATCH_XMM1)
                        let dx = dst_xmm_or(ra, m.in_dst[i1], SCRATCH_XMM0)
                        vunpcklpd_128(mut a, dx, ax, bx)
                        store_xmm(mut a, m, ra, m.in_dst[i1], dx)
                        iid = m.in_next[i1]
                        continue
                    }
                    let v1 = m.in_dst[i1]
                    let i2 = m.in_next[i1]
                    if i2 >= 0 && m.in_op[i2] == MOP_VINSERT && m.in_sub[i2] == VSUB_F64X4 &&
                       m.in_a[i2] == v1 && m.in_imm[i2] == 2 && m.in_dst[i2] >= 0 &&
                       !vreg_used_outside_sel_chain(m, ra, v1, i2, m.in_next[i2])
                    {
                        let v2 = m.in_dst[i2]
                        let i3 = m.in_next[i2]
                        if i3 >= 0 && m.in_op[i3] == MOP_VINSERT && m.in_sub[i3] == VSUB_F64X4 &&
                           m.in_a[i3] == v2 && m.in_imm[i3] == 3 && m.in_dst[i3] >= 0 &&
                           !vreg_used_outside_sel_chain(m, ra, v2, i3, m.in_next[i3])
                        {
                            let dloc = ra.vreg_loc[m.in_dst[i3]]
                            let cloc = ra.vreg_loc[m.in_b[i2]]
                            let eloc = ra.vreg_loc[m.in_b[i3]]
                            let ax = load_xmm(mut a, m, ra, m.in_a[iid], SCRATCH_XMM0)
                            let bx = load_xmm(mut a, m, ra, m.in_b[i1], SCRATCH_XMM1)
                            if dloc >= 0 && dloc != cloc && dloc != eloc {
                                vunpcklpd_128(mut a, dloc, ax, bx)
                                let cx = load_xmm(mut a, m, ra, m.in_b[i2], SCRATCH_XMM0)
                                let ex = load_xmm(mut a, m, ra, m.in_b[i3], SCRATCH_XMM1)
                                vunpcklpd_128(mut a, SCRATCH_XMM0, cx, ex)
                                vinsertf128(mut a, dloc, dloc, SCRATCH_XMM0, 1)
                            } else {
                                vunpcklpd_128(mut a, SCRATCH_XMM0, ax, bx)
                                vmovdqu_mx(mut a, RBP, ra.scratch_off, SCRATCH_XMM0)
                                let cx = load_xmm(mut a, m, ra, m.in_b[i2], SCRATCH_XMM0)
                                let ex = load_xmm(mut a, m, ra, m.in_b[i3], SCRATCH_XMM1)
                                vunpcklpd_128(mut a, SCRATCH_XMM1, cx, ex)
                                vmovdqu_xm(mut a, SCRATCH_XMM0, RBP, ra.scratch_off)
                                let dx = dst_xmm_or(ra, m.in_dst[i3], SCRATCH_XMM0)
                                vinsertf128(mut a, dx, SCRATCH_XMM0, SCRATCH_XMM1, 1)
                                store_xmm(mut a, m, ra, m.in_dst[i3], dx)
                            }
                            iid = m.in_next[i3]
                            continue
                        }
                    }
                }
            }
            // Fuse single-use `MOP_VLOAD.i32x4` + `MOP_VADD.i32x4` into memory-operand `vpaddd`!
            if op == MOP_VLOAD && m.in_sub[iid] == VSUB_I32X4 && m.in_dst[iid] >= 0 {
                let nxt_i = m.in_next[iid]
                let ld_v = m.in_dst[iid]
                let disp = m.in_imm[iid]
                let base_v = m.in_a[iid]
                if nxt_i >= 0 && m.in_op[nxt_i] == MOP_VADD && m.in_sub[nxt_i] == VSUB_I32X4 &&
                   m.in_imm[nxt_i] == 0 && m.in_dst[nxt_i] >= 0 &&
                   fits_i32(disp) && try_alloca_rbp_off(m, ra, base_v) == 0 &&
                   ((m.in_a[nxt_i] == ld_v && m.in_b[nxt_i] != ld_v) ||
                    (m.in_b[nxt_i] == ld_v && m.in_a[nxt_i] != ld_v)) &&
                   !vreg_used_outside_sel_chain(m, ra, ld_v, nxt_i, m.in_next[nxt_i])
                {
                    let other_v = if m.in_a[nxt_i] == ld_v { m.in_b[nxt_i] } else { m.in_a[nxt_i] }
                    let adst = m.in_dst[nxt_i]
                    let ox = load_xmm(mut a, m, ra, other_v, SCRATCH_XMM0)
                    let dx = dst_xmm_or(ra, adst, SCRATCH_XMM0)
                    let br = load_gpr(mut a, ra, base_v, SCRATCH_GPR)
                    vpaddd_128_m(mut a, dx, ox, br, disp)
                    store_xmm(mut a, m, ra, adst, dx)
                    iid = m.in_next[nxt_i]
                    continue
                }
            }
            // Fuse single-use `MOP_VLOAD.i64x4` + `MOP_VADD.i64x4` into memory-operand `vpaddq`!
            if op == MOP_VLOAD && m.in_sub[iid] == VSUB_I64X4 && m.in_dst[iid] >= 0 {
                let nxt_i = m.in_next[iid]
                let ld_v = m.in_dst[iid]
                let disp = m.in_imm[iid]
                let base_v = m.in_a[iid]
                if nxt_i >= 0 && m.in_op[nxt_i] == MOP_VADD && m.in_sub[nxt_i] == VSUB_I64X4 &&
                   m.in_imm[nxt_i] == 0 && m.in_dst[nxt_i] >= 0 &&
                   fits_i32(disp) && try_alloca_rbp_off(m, ra, base_v) == 0 &&
                   ((m.in_a[nxt_i] == ld_v && m.in_b[nxt_i] != ld_v) ||
                    (m.in_b[nxt_i] == ld_v && m.in_a[nxt_i] != ld_v)) &&
                   !vreg_used_outside_sel_chain(m, ra, ld_v, nxt_i, m.in_next[nxt_i])
                {
                    let other_v = if m.in_a[nxt_i] == ld_v { m.in_b[nxt_i] } else { m.in_a[nxt_i] }
                    let adst = m.in_dst[nxt_i]
                    let ox = load_xmm(mut a, m, ra, other_v, SCRATCH_XMM0)
                    let dx = dst_xmm_or(ra, adst, SCRATCH_XMM0)
                    let br = load_gpr(mut a, ra, base_v, SCRATCH_GPR)
                    vpaddq_m(mut a, dx, ox, br, disp)
                    store_xmm(mut a, m, ra, adst, dx)
                    iid = m.in_next[nxt_i]
                    continue
                }
            }
            // Fuse single-use `MOP_VLOAD.f64x4` + `MOP_VFMA.f64x4` or `MOP_VMUL.f64x4`!
            if op == MOP_VLOAD && m.in_sub[iid] == VSUB_F64X4 && m.in_dst[iid] >= 0 {
                let nxt_i = m.in_next[iid]
                let ld_v = m.in_dst[iid]
                let disp = m.in_imm[iid]
                let base_v = m.in_a[iid]
                if nxt_i >= 0 && m.in_op[nxt_i] == MOP_VMUL && m.in_sub[nxt_i] == VSUB_F64X4 &&
                   m.in_dst[nxt_i] >= 0 && fits_i32(disp) && try_alloca_rbp_off(m, ra, base_v) == 0 &&
                   ((m.in_a[nxt_i] == ld_v && m.in_b[nxt_i] != ld_v) ||
                    (m.in_b[nxt_i] == ld_v && m.in_a[nxt_i] != ld_v)) &&
                   !vreg_used_outside_sel_chain(m, ra, ld_v, nxt_i, m.in_next[nxt_i])
                {
                    let other_v = if m.in_a[nxt_i] == ld_v { m.in_b[nxt_i] } else { m.in_a[nxt_i] }
                    let mdst = m.in_dst[nxt_i]
                    let ox = load_xmm(mut a, m, ra, other_v, SCRATCH_XMM0)
                    let dx = dst_xmm_or(ra, mdst, SCRATCH_XMM0)
                    let br = load_gpr(mut a, ra, base_v, SCRATCH_GPR)
                    vmulpd_m(mut a, dx, ox, br, disp)
                    store_xmm(mut a, m, ra, mdst, dx)
                    iid = m.in_next[nxt_i]
                    continue
                }
                if nxt_i >= 0 && m.in_op[nxt_i] == MOP_VFMA && m.in_sub[nxt_i] == VSUB_F64X4 &&
                   m.in_dst[nxt_i] >= 0 && fits_i32(disp) && try_alloca_rbp_off(m, ra, base_v) == 0 &&
                   m.in_c[nxt_i] != ld_v &&
                   ((m.in_a[nxt_i] == ld_v && m.in_b[nxt_i] != ld_v) ||
                    (m.in_b[nxt_i] == ld_v && m.in_a[nxt_i] != ld_v))
                {
                    let other_v = if m.in_a[nxt_i] == ld_v { m.in_b[nxt_i] } else { m.in_a[nxt_i] }
                    let acc_v = m.in_c[nxt_i]
                    let fma_dst = m.in_dst[nxt_i]
                    let dloc = ra.vreg_loc[fma_dst]
                    let oloc = ra.vreg_loc[other_v]
                    if dloc >= 0 && dloc != oloc &&
                       !vreg_used_outside_sel_chain(m, ra, ld_v, nxt_i, m.in_next[nxt_i])
                    {
                        load_xmm_into(mut a, m, ra, acc_v, dloc)
                        let ox = load_xmm(mut a, m, ra, other_v, SCRATCH_XMM0)
                        let br = load_gpr(mut a, ra, base_v, SCRATCH_GPR)
                        vfmadd231pd_m(mut a, dloc, ox, br, disp)
                        iid = m.in_next[nxt_i]
                        continue
                    }
                }
            }
            isel_simd_op(mut a, m, ra, iid)
        }
        iid = m.in_next[iid]
    }
}

fn x64_codegen_fn_into(mut a: X64Asm, m: MirMod, fid: i64, mut ra: RegAllocResult) {
    x64_regalloc_fn_into(m, fid, a.darwin, mut ra)
    x64_codegen_fn_after_ra(mut a, m, fid, mut ra)
}

fn x64_codegen_fn_after_ra(mut a: X64Asm, m: MirMod, fid: i64, mut ra: RegAllocResult) {
    let n_rpo = ra.cfg_n_rpo
    if n_rpo == 0 { return }

    x64_align(mut a, 16)
    x64_mark_fn(mut a, fid)

    // Pre-allocate an assembly label for every reachable RPO basic block
    ra.bb_lbls.clear()
    ra.tramp_lbl.clear()
    ra.tramp_pred.clear()
    ra.tramp_succ.clear()
    ra.jtab_lbl.clear()
    ra.jtab_start.clear()
    ra.jtab_len.clear()
    ra.jtab_slots.clear()
    ra.jtab_vreg.clear()
    ra.jtab_min.clear()
    ra.jtab_span.clear()
    ra.jtab_def_lbl.clear()
    ra.jtab_idx_reg.clear()
    ra.jtab_no_bounds.clear()
    ra.jtab_hoist_reg = -1
    ra.jtab_hoist_idx = -1
    ra.jtab_hoist_off = 0
    ra.epilogue_lbl = -1
    ra.epilogue_fall_bb = -1
    while ra.bb_skipped.len() < n_rpo { ra.bb_skipped.push(0) }
    while ra.bb_jtab_idx.len() < n_rpo { ra.bb_jtab_idx.push(-1) }
    while ra.bb_unroll_hdr.len() < n_rpo { ra.bb_unroll_hdr.push(0) }
    while ra.bb_unroll_body.len() < n_rpo { ra.bb_unroll_body.push(-1) }
    while ra.unroll_iv_reg.len() < n_rpo { ra.unroll_iv_reg.push(-1) }
    while ra.unroll_bound.len() < n_rpo { ra.unroll_bound.push(0) }
    while ra.unroll_xcc.len() < n_rpo { ra.unroll_xcc.push(0) }
    while ra.unroll_exit_bb.len() < n_rpo { ra.unroll_exit_bb.push(-1) }
    while ra.unroll_latch_bb.len() < n_rpo { ra.unroll_latch_bb.push(-1) }
    var r: i64 = 0
    while r < n_rpo {
        ra.bb_lbls.push(x64_new_label(mut a))
        ra.bb_skipped[r] = 0
        ra.bb_jtab_idx[r] = -1
        ra.bb_unroll_hdr[r] = 0
        ra.bb_unroll_body[r] = -1
        r += 1
    }

    // Detect dense integer switch chains & 2x-unrollable inner loops before prologue
    if !ra.fast_o0 {
        detect_jump_tables(mut a, m, mut ra)
        detect_unroll_loops(m, mut ra)
    }

    // Emit function prologue & ABI parameter unpacking (with shrink-wrapped early return)
    emit_prologue(mut a, m, fid, mut ra)

    // Build block emission order: sink cold trap blocks (`MOP_UNREACHABLE`) and
    // cold slow-path call blocks inside loops (e.g. `grace_vec_grow`) to the end
    // so hot fast paths fall straight through in dense L1i cache lines.
    ra.emit_order.clear()
    if n_rpo == 1 {
        ra.emit_order.push(0)
        if ra.is_cold.len() == 0 { ra.is_cold.push(0) } else { ra.is_cold[0] = 0 }
        if ra.align_body.len() == 0 { ra.align_body.push(0) } else { ra.align_body[0] = 0 }
    } else if ra.fast_o0 {
        while ra.is_cold.len() < n_rpo { ra.is_cold.push(0) }
        while ra.align_body.len() < n_rpo { ra.align_body.push(0) }
        r = 0
        while r < n_rpo {
            ra.is_cold[r] = 0
            ra.align_body[r] = 0
            ra.emit_order.push(r)
            r += 1
        }
    } else {
        while ra.bb_has_call.len() < n_rpo { ra.bb_has_call.push(0) }
        while ra.is_cold.len() < n_rpo { ra.is_cold.push(0) }
        while ra.align_body.len() < n_rpo { ra.align_body.push(0) }
        r = 0
        while r < n_rpo {
            ra.bb_has_call[r] = 0
            ra.is_cold[r] = 0
            ra.align_body[r] = 0
            r += 1
        }
        r = 0
        while r < n_rpo {
            let bb = ra.rpo[r]
            if ra.cfg_has_back_edge {
                var ci = m.bb_first[bb]
                while ci >= 0 {
                    let cop = m.in_op[ci]
                    if cop == MOP_CALL || cop == MOP_CALL_IND || cop == MOP_CALL_EXT {
                        ra.bb_has_call[r] = 1
                        break
                    }
                    ci = m.in_next[ci]
                }
            }
            if r > 0 {
                let term = m.bb_last[bb]
                if term >= 0 && m.in_op[term] == MOP_UNREACHABLE {
                    ra.is_cold[r] = 1
                }
            }
            if ra.cfg_is_loop_hdr[r] != 0 && is_pure_br_icmp_hdr(m, bb) {
                let hterm = m.bb_last[bb]
                let tbb = mir_unpack_true_bb(m.in_imm[hterm])
                let fbb = mir_unpack_false_bb(m.in_imm[hterm])
                let tr = ra.bb_rpo[tbb] - 1
                let fr = ra.bb_rpo[fbb] - 1
                if tr > 0 && ra.cfg_loop_depth[tr] >= ra.cfg_loop_depth[r] { ra.align_body[tr] = 1 }
                if fr > 0 && ra.cfg_loop_depth[fr] >= ra.cfg_loop_depth[r] { ra.align_body[fr] = 1 }
            }
            r += 1
        }
        if ra.cfg_has_back_edge {
            r = 1
            while r < n_rpo {
                if ra.is_cold[r] == 0 && ra.bb_has_call[r] != 0 && ra.cfg_loop_depth[r] > 0 &&
                   ra.cfg_is_loop_hdr[r] == 0 && ra.cfg_pred_len[r] == 1
                {
                    let pr = ra.cfg_preds[ra.cfg_pred_start[r]]
                    if ra.cfg_loop_depth[pr] == ra.cfg_loop_depth[r] && ra.cfg_succ_len[pr] == 2 {
                        let s0 = ra.cfg_succs[ra.cfg_succ_start[pr]]
                        let s1 = ra.cfg_succs[ra.cfg_succ_start[pr] + 1]
                        let sib = if s0 == r { s1 } else { s0 }
                        if sib != r && ra.cfg_loop_depth[sib] == ra.cfg_loop_depth[r] && ra.bb_has_call[sib] == 0 {
                            ra.is_cold[r] = 1
                        }
                    }
                }
                r += 1
            }
        }

        // If shrink-wrap bypassed the entry guard(s) directly to `sw_skip_entry_to`,
        // place `sw_r .. n_rpo-1` FIRST so prologue falls straight into `sw_r` with 0 jmp!
        var sw_r: i64 = -1
        if ra.sw_skip_entry_to >= 0 {
            let sr = ra.bb_rpo[ra.sw_skip_entry_to] - 1
            if sr > 0 && ra.bb_skipped[sr] == 0 && ra.is_cold[sr] == 0 {
                sw_r = sr
            } else if sr >= 0 {
                jmp_lbl(mut a, ra.bb_lbls[sr])
            }
        }
        if sw_r > 0 {
            r = sw_r
            while r < n_rpo {
                if ra.bb_skipped[r] == 0 && ra.is_cold[r] == 0 { ra.emit_order.push(r) }
                r += 1
            }
            r = 0
            while r < sw_r {
                if ra.bb_skipped[r] == 0 && ra.is_cold[r] == 0 { ra.emit_order.push(r) }
                r += 1
            }
        } else {
            r = 0
            while r < n_rpo {
                if ra.bb_skipped[r] == 0 && ra.is_cold[r] == 0 { ra.emit_order.push(r) }
                r += 1
            }
        }
        r = 0
        while r < n_rpo {
            if ra.bb_skipped[r] == 0 && ra.is_cold[r] != 0 { ra.emit_order.push(r) }
            r += 1
        }
    }

    // Share a single epilogue block when multiple MOP_RET sites exist with non-trivial teardown
    let n_emit = ra.emit_order.len()
    if !ra.omit_fp && n_emit >= 2 {
        var ret_cnt: i64 = 0
        var ri: i64 = 0
        while ri < n_emit {
            let rbb = ra.rpo[ra.emit_order[ri]]
            let term = m.bb_last[rbb]
            if term >= 0 && m.in_op[term] == MOP_RET { ret_cnt += 1 }
            ri += 1
        }
        if ret_cnt >= 2 {
            var share_ep = false
            if ra.push_pop_frame {
                var np: i64 = 0
                var ci: i64 = 0
                while ci < 6 {
                    if ((ra.used_callee_mask >> x64_callee_saved_at(ci)) & 1) != 0 { np += 1 }
                    ci += 1
                }
                share_ep = np >= 2 || (ra.has_calls && (np & 1) == 0)
            } else {
                var ns: i64 = 0
                var ci: i64 = 0
                while ci < 5 {
                    if ((ra.used_callee_mask >> x64_callee_saved_at(ci)) & 1) != 0 { ns += 1 }
                    ci += 1
                }
                share_ep = ns > 0 || ra.jtab_hoist_reg >= 0
            }
            if share_ep {
                ra.epilogue_lbl = x64_new_label(mut a)
                ra.epilogue_fall_bb = ra.rpo[ra.emit_order[n_emit - 1]]
            }
        }
    }

    // Emit every reachable, non-skipped block in hot-first order
    var ei: i64 = 0
    while ei < n_emit {
        r = ra.emit_order[ei]
        let bb = ra.rpo[r]
        // Compute effective fallthrough block skipping any zero-byte empty forwarding blocks
        var next_bb = if ei + 1 < n_emit { ra.rpo[ra.emit_order[ei + 1]] } else { -1 }
        if next_bb >= 0 {
            var ni = ei + 1
            while ni + 1 < n_emit {
                let nr = ra.emit_order[ni]
                let nbb = ra.rpo[nr]
                if ra.is_cold[nr] != 0 || ra.cfg_is_loop_hdr[nr] != 0 || ra.align_body[nr] != 0 ||
                   ra.bb_unroll_hdr[nr] != 0 || ra.bb_unroll_body[nr] >= 0 || !is_pure_phi_jmp_block(m, nbb)
                {
                    break
                }
                let ntgt = m.in_imm[m.bb_last[nbb]]
                let next_after = ra.rpo[ra.emit_order[ni + 1]]
                if ntgt != next_after || phi_edge_needs_copy(m, ra, nbb, ntgt) { break }
                next_bb = next_after
                ni += 1
            }
        }

        // Unrolled loop header: trip count >= 2 is statically known, so elide header test!
        if ra.bb_unroll_hdr[r] != 0 {
            x64_bind_label(mut a, ra.bb_lbls[r])
            let hterm = m.bb_last[bb]
            let body_bb = mir_unpack_true_bb(m.in_imm[hterm])
            if body_bb != next_bb {
                jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[body_bb] - 1])
            }
            ei += 1
            continue
        }

        // 2x unrolled inner loop body with inline escape trampoline!
        if ra.bb_unroll_body[r] >= 0 {
            let hdr_r = ra.bb_unroll_body[r]
            let hdr_bb = ra.rpo[hdr_r]
            let exit_bb = ra.unroll_exit_bb[r]
            let iv_reg = ra.unroll_iv_reg[r]
            let bound = ra.unroll_bound[r]
            let xcc = ra.unroll_xcc[r]
            let exit_lbl = ra.bb_lbls[ra.bb_rpo[exit_bb] - 1]

            x64_align(mut a, 16)
            x64_bind_label(mut a, ra.bb_lbls[r])

            let lbl_esc = x64_new_label(mut a)
            isel_block_insts(mut a, m, mut ra, bb, r, -1, false, exit_bb, lbl_esc)
            if str.len(a.error) != 0 { x64_regalloc_finish_fn(mut ra); return }
            isel_block_insts(mut a, m, mut ra, bb, r, -1, false, exit_bb, lbl_esc)
            if str.len(a.error) != 0 { x64_regalloc_finish_fn(mut ra); return }

            add_ri(mut a, iv_reg, 2)
            cmp_ri(mut a, iv_reg, bound)
            jcc_lbl(mut a, xcc, ra.bb_lbls[r])

            // Normal loop exit (`hdr -> exit_bb`) inline, followed by local escape (`body -> exit_bb`)
            emit_phi_edge_copies(mut a, m, mut ra, hdr_bb, exit_bb)
            if phi_edge_needs_copy(m, ra, bb, exit_bb) {
                jmp_lbl(mut a, exit_lbl)
                x64_bind_label(mut a, lbl_esc)
                emit_phi_edge_copies(mut a, m, mut ra, bb, exit_bb)
                if exit_bb != next_bb {
                    jmp_lbl(mut a, exit_lbl)
                }
            } else {
                x64_bind_label(mut a, lbl_esc)
                if exit_bb != next_bb {
                    jmp_lbl(mut a, exit_lbl)
                }
            }
            ei += 1
            continue
        }

        // Align natural loop headers and bottom-tested loop bodies to 16 bytes
        if r > 0 && ra.is_cold[r] == 0 && (ra.cfg_is_loop_hdr[r] != 0 || ra.align_body[r] != 0) {
            x64_align(mut a, 16)
        }
        x64_bind_label(mut a, ra.bb_lbls[r])

        isel_block_insts(mut a, m, mut ra, bb, r, next_bb, false, -1, -1)
        if str.len(a.error) != 0 {
            x64_regalloc_finish_fn(mut ra)
            return
        }
        ei += 1
    }

    // Emit shared epilogue block right after the last emitted block (zero jump for fallthrough)
    if ra.epilogue_lbl >= 0 {
        x64_bind_label(mut a, ra.epilogue_lbl)
        emit_epilogue_teardown(mut a, ra)
        ret(mut a)
    }

    // Emit deferred out-of-line PHI-copy trampolines at end of function
    var ti: i64 = 0
    while ti < ra.tramp_lbl.len() {
        let tlbl = ra.tramp_lbl[ti]
        let tpred = ra.tramp_pred[ti]
        let tsucc = ra.tramp_succ[ti]
        x64_bind_label(mut a, tlbl)
        emit_phi_edge_copies(mut a, m, mut ra, tpred, tsucc)
        jmp_lbl(mut a, ra.bb_lbls[ra.bb_rpo[tsucc] - 1])
        ti += 1
    }

    // Emit PC-relative 32-bit jump tables at end of function (64-byte aligned for small tables so they fit in 1 L1 cache line)
    var ji: i64 = 0
    while ji < ra.jtab_lbl.len() {
        let ln = ra.jtab_len[ji]
        x64_align(mut a, if ln <= 16 || ra.jtab_no_bounds[ji] != 0 { 64 } else { 16 })
        let tbl_lbl = ra.jtab_lbl[ji]
        x64_bind_label(mut a, tbl_lbl)
        let st = ra.jtab_start[ji]
        var si: i64 = 0
        while si < ln {
            emit_jtab_rel32(mut a, ra.jtab_slots[st + si], tbl_lbl)
            si += 1
        }
        ji += 1
    }

    x64_patch_labels(mut a)
    x64_regalloc_finish_fn(mut ra)
}

fn x64_codegen_shard(m: MirMod, fid_lo: i64, fid_hi: i64, mut a: X64Asm) {
    if fid_lo >= fid_hi { return }
    var ra = x64_regalloc_new_worker(m)
    var fid: i64 = fid_lo
    while fid < fid_hi {
        if m.fn_entry_bb[fid] >= 0 {
            x64_codegen_fn_into(mut a, m, fid, mut ra)
            if str.len(a.error) != 0 { return }
        }
        fid += 1
    }
}

fn x64_merge_shard(mut dst: X64Asm, src: X64Asm, fid_lo: i64, fid_hi: i64) {
    if str.len(dst.error) != 0 { return }
    if str.len(src.error) != 0 {
        dst.error = str.concat(src.error, "")
        return
    }
    if src.code.len() == 0 { return }
    x64_align(mut dst, 16)
    let base_off = dst.code.len()
    dst.code.push_bytes(src.code)
    let n_offs = src.fn_offs.len()
    while dst.fn_offs.len() < fid_hi && dst.fn_offs.len() < n_offs {
        dst.fn_offs.push(-1)
    }
    var fid: i64 = fid_lo
    let lim = if fid_hi < n_offs { fid_hi } else { n_offs }
    while fid < lim {
        let off = src.fn_offs[fid]
        if off >= 0 {
            dst.fn_offs[fid] = base_off + off
        }
        fid += 1
    }
    let n_rel = src.rel_pos.len()
    var k: i64 = 0
    while k < n_rel {
        dst.rel_pos.push(base_off + src.rel_pos[k])
        dst.rel_kind.push(src.rel_kind[k])
        dst.rel_sym.push(src.rel_sym[k])
        dst.rel_addend.push(src.rel_addend[k])
        k += 1
    }
}

fn x64_new_shard(windows: bool, darwin: bool, darwin_tls_fn: i64, est_code: i64, est_rel: i64) -> X64Asm {
    var s = x64_new()
    s.windows = windows
    s.darwin = darwin
    s.darwin_tls_fn = darwin_tls_fn
    if est_code > 4096 { s.code.reserve(est_code) }
    if est_rel > 64 {
        s.rel_pos.reserve(est_rel)
        s.rel_kind.reserve(est_rel)
        s.rel_sym.reserve(est_rel)
        s.rel_addend.reserve(est_rel)
    }
    s
}

/// Compiles all defined functions in `m` directly into assembler `a`.
/// Uses deterministic balanced multi-threaded sharding on large modules via the
/// persistent compiler worker pool, producing bit-for-bit identical machine code.
pub fn x64_codegen_module_into(m: MirMod, mut a: X64Asm) {
    if a.darwin && a.darwin_tls_fn < 0 {
        a.darwin_tls_fn = x64_find_darwin_tls_fn(m)
    }
    let nfns = m.fn_entry_bb.len()
    let ninsts = m.in_op.len()
    if ninsts > 512 {
        a.code.reserve(ninsts * 4)
        let est_rel = ninsts / 8
        a.rel_pos.reserve(est_rel)
        a.rel_kind.reserve(est_rel)
        a.rel_sym.reserve(est_rel)
        a.rel_addend.reserve(est_rel)
    }
    if nfns > 32 { a.fn_offs.reserve(nfns) }

    var n_shards: i64 = 1
    if a.code.len() == 0 && ninsts >= 3000 && nfns >= 24 {
        n_shards = par_worker_count(ninsts, 1000)
    }

    if n_shards <= 1 {
        x64_codegen_shard(m, 0, nfns, mut a)
        while a.fn_offs.len() < m.fn_names.len() { a.fn_offs.push(-1) }
        return
    }

    // Partition [0..nfns) into `n_shards` contiguous ranges balanced by basic-block count.
    var total_w: i64 = 0
    var fi: i64 = 0
    while fi < nfns {
        if m.fn_entry_bb[fi] >= 0 {
            let w = m.fn_bb_count[fi]
            total_w += if w > 0 { w } else { 1 }
        }
        fi += 1
    }
    var cuts = Vec[i64].zeroed(n_shards + 1)
    cuts[0] = 0
    var acc: i64 = 0
    var si: i64 = 1
    fi = 0
    while fi < nfns && si < n_shards {
        if m.fn_entry_bb[fi] >= 0 {
            let w = m.fn_bb_count[fi]
            acc += if w > 0 { w } else { 1 }
            if acc * n_shards >= total_w * si {
                cuts[si] = fi + 1
                si += 1
            }
        }
        fi += 1
    }
    while si <= n_shards {
        cuts[si] = nfns
        si += 1
    }

    let est_c = (ninsts * 4) / n_shards
    let est_r = (ninsts / 8) / n_shards
    let win = a.windows
    let dar = a.darwin
    let dtls = a.darwin_tls_fn
    var shards_asm = Vec[X64Asm].with_capacity(n_shards)
    var w: i64 = 0
    while w < n_shards {
        shards_asm.push(x64_new_shard(win, dar, dtls, est_c, est_r))
        w += 1
    }
    par_run(n_shards, |wid: i64| {
        let lo = cuts[wid]
        let hi = cuts[wid + 1]
        if lo < hi {
            x64_codegen_shard(m, lo, hi, mut shards_asm[wid])
        }
    })
    w = 0
    while w < n_shards {
        x64_merge_shard(mut a, shards_asm[w], cuts[w], cuts[w + 1])
        w += 1
    }
    while a.fn_offs.len() < m.fn_names.len() { a.fn_offs.push(-1) }
}

fn x64_codegen_fids_shard(
    sh: MirMod,
    fids: Vec[i64],
    st: i64,
    ln: i64,
    wid: i64,
    mut ra: RegAllocResult,
    mut a: X64Asm,
    mut fn_code_st: Vec[i64],
    mut fn_code_ln: Vec[i64],
    mut fn_rel_st: Vec[i64],
    mut fn_rel_ln: Vec[i64],
    mut fn_asm_w: Vec[i64],
    prof: bool
) -> i64 {
    if ln <= 0 { return 0 }
    var ra_sum: i64 = 0
    var i: i64 = 0
    while i < ln {
        let fid = fids[st + i]
        if sh.fn_entry_bb[fid] >= 0 {
            x64_align(mut a, 64)
            let cst = a.code.len()
            let rst = a.rel_pos.len()
            if prof {
                let tr0 = time.now_ns()
                x64_regalloc_fn_into(sh, fid, a.darwin, mut ra)
                ra_sum += time.now_ns() - tr0
                x64_codegen_fn_after_ra(mut a, sh, fid, mut ra)
            } else {
                x64_codegen_fn_into(mut a, sh, fid, mut ra)
            }
            if str.len(a.error) != 0 { return ra_sum }
            fn_code_st[fid] = cst
            fn_code_ln[fid] = a.code.len() - cst
            fn_rel_st[fid] = rst
            fn_rel_ln[fid] = a.rel_pos.len() - rst
            fn_asm_w[fid] = wid
        }
        i += 1
    }
    ra_sum
}

/// Compiles L2-resident `MirMod` shards directly in parallel with dynamic work-stealing
/// and stitches machine code in exact `fid = 0..n_fns-1` order for deterministic layout.
fn x64_is_trap_fn_name(nm: str) -> bool {
    str.eq(nm, "grace_trap") || str.eq(nm, "grace_trap_at") || str.eq(nm, "grace_assert_fail") ||
    str.ends_with(nm, "__grace_trap") || str.ends_with(nm, "__grace_trap_at") || str.ends_with(nm, "__grace_assert_fail")
}

fn x64_is_rt_entry_name(nm: str) -> bool {
    str.ends_with(nm, "__grace_rt_init") || str.ends_with(nm, "__grace_rt_set_args") ||
    str.ends_with(nm, "__rt_tls_init") || str.ends_with(nm, "__grace_thread_trampoline") ||
    str.ends_with(nm, "__rt_alloc_thread_exit") || str.ends_with(nm, "__grace_fiber_trampoline")
}

fn x64_mod_prefix(nm: str) -> str {
    if str.starts_with(nm, "gm_") {
        let p = str.find(nm, "__")
        if p > 0 { return str.slice(nm, 0, p) }
    }
    if str.starts_with(nm, "grace_thunk_") { return "__thunks" }
    if str.ends_with(nm, "___drop") { return "__drops" }
    ""
}

fn x64_is_core_crypto_name(nm: str) -> bool {
    str.contains(nm, "sha256") || str.contains(nm, "random_bytes") ||
    str.contains(nm, "fill_random") || str.contains(nm, "cp_hex_encode")
}

fn x64_is_heavy_std_prefix(nm: str) -> bool {
    if x64_is_core_crypto_name(nm) { return false }
    str.starts_with(nm, "gm_std_crypto") || str.starts_with(nm, "gm_std_tls__") ||
    str.starts_with(nm, "gm_std_h2__") || str.starts_with(nm, "gm_std_http__") ||
    str.starts_with(nm, "gm_std_compress__") || str.starts_with(nm, "gm_std_regex") ||
    str.starts_with(nm, "gm_std_sse__") || str.starts_with(nm, "gm_std_ws__") ||
    str.starts_with(nm, "gm_std_net__") || str.starts_with(nm, "gm_std_url__") ||
    str.starts_with(nm, "gm_std_rt_unet_")
}

fn x64_warm_fn_tier(nm: str, fl: i64, fid: i64, entry_fn: i64, init_fn: i64) -> i64 {
    if fid == init_fn || fid == entry_fn { return 0 }
    if str.starts_with(nm, "gm_std_") {
        if x64_is_core_crypto_name(nm) { return 0 }
        if x64_is_heavy_std_prefix(nm) { return 4 }
        if str.starts_with(nm, "gm_std_rt_usqlite_") { return 1 }
        if str.starts_with(nm, "gm_std_sqlite__") {
            return if (fl & MF_HOT) != 0 { 1 } else { 2 }
        }
        if str.starts_with(nm, "gm_std_sync__") || str.starts_with(nm, "gm_std_thread__") { return 2 }
        if str.starts_with(nm, "gm_std_rt_") ||
           str.starts_with(nm, "gm_std_str__") || str.starts_with(nm, "gm_std_sys__") ||
           str.starts_with(nm, "gm_std_fs__") || str.starts_with(nm, "gm_std_time__") ||
           str.starts_with(nm, "gm_std_bits__") || str.starts_with(nm, "gm_std_math__") ||
           str.starts_with(nm, "gm_std_hash__") || str.starts_with(nm, "gm_std_collections__") ||
           str.starts_with(nm, "gm_std_term__") || str.starts_with(nm, "gm_std_json") ||
           str.starts_with(nm, "gm_std_enc__") {
            return 0
        }
        return 4
    }
    if (fl & MF_HOT) != 0 { return 0 }
    if !str.starts_with(nm, "gm_") {
        if str.starts_with(nm, "grace_thunk_") || str.ends_with(nm, "___drop") { return 3 }
        return 0
    }
    3
}

/// Computes a locality-optimized function emission order using static call-graph
/// cold-cone propagation (from `@cold` and trap boundaries) and per-tier module clustering.
fn x64_order_fids(
    m: MirMod,
    shards: Vec[MirMod],
    owner: Vec[i64],
    fn_code_ln: Vec[i64],
    fn_rel_st: Vec[i64],
    fn_rel_ln: Vec[i64],
    fn_asm_w: Vec[i64],
    shard_asms: Vec[X64Asm],
    n_fns: i64,
    entry_fn: i64,
    init_fn: i64,
) -> Vec[i64] {
    var order = Vec[i64].with_capacity(n_fns)
    if n_fns < 64 || entry_fn < 0 || m.fn_names.len() < n_fns {
        var i: i64 = 0
        while i < n_fns { order.push(i); i += 1 }
        return order
    }

    var flags = Vec[i64].zeroed(n_fns)
    var is_cold = Bytes.zeroed(n_fns)
    var fid: i64 = 0
    while fid < n_fns {
        if fn_code_ln[fid] > 0 {
            let ow = if fid < owner.len() { owner[fid] } else { -1 }
            let fl = if ow >= 0 && ow < shards.len() && fid < shards[ow].fn_flags.len() {
                m.fn_flags[fid] | shards[ow].fn_flags[fid]
            } else { m.fn_flags[fid] }
            flags[fid] = fl
            if fid != entry_fn && fid != init_fn && ((fl & MF_COLD) != 0 || x64_is_trap_fn_name(m.fn_names.get(fid))) {
                is_cold[fid] = 1
            }
        }
        fid += 1
    }

    // BFS reachability from non-cold roots without crossing `@cold`/trap boundaries.
    var warm = Bytes.zeroed(n_fns)
    var q = Vec[i64].with_capacity(n_fns)
    if init_fn >= 0 && init_fn < n_fns && fn_code_ln[init_fn] > 0 {
        warm[init_fn] = 1; q.push(init_fn)
    }
    if entry_fn >= 0 && entry_fn < n_fns && fn_code_ln[entry_fn] > 0 && warm[entry_fn] == 0 {
        warm[entry_fn] = 1; q.push(entry_fn)
    }
    fid = 0
    while fid < n_fns {
        if fn_code_ln[fid] > 0 && is_cold[fid] == 0 && warm[fid] == 0 {
            let nm = m.fn_names.get(fid)
            if (flags[fid] & MF_EXPORT) != 0 || x64_is_rt_entry_name(nm) {
                warm[fid] = 1; q.push(fid)
            }
        }
        fid += 1
    }
    var qh: i64 = 0
    while qh < q.len() {
        let u = q[qh]
        qh += 1
        let aw = fn_asm_w[u]
        let rst = fn_rel_st[u]
        let rend = rst + fn_rel_ln[u]
        var ri = rst
        while ri < rend {
            let rk = shard_asms[aw].rel_kind[ri]
            if rk == REL_PC32_FN || rk == REL_ABS64_FN {
                let v = shard_asms[aw].rel_sym[ri]
                if v >= 0 && v < n_fns && fn_code_ln[v] > 0 && is_cold[v] == 0 && warm[v] == 0 {
                    warm[v] = 1
                    q.push(v)
                }
            }
            ri += 1
        }
    }

    // Assign tiers: 0=startup/core, 1=hot sqlite, 2=warm app (DFS-clustered), 3=warm sqlite/sync, 4=heavy std, 5=cold cone
    var fn_tier = Vec[i64].zeroed(n_fns)
    fid = 0
    while fid < n_fns {
        if fn_code_ln[fid] > 0 {
            if warm[fid] == 0 {
                fn_tier[fid] = 5
            } else {
                fn_tier[fid] = x64_warm_fn_tier(m.fn_names.get(fid), flags[fid], fid, entry_fn, init_fn)
            }
        } else {
            fn_tier[fid] = -1
        }
        fid += 1
    }

    // Compute iterative DFS call-discovery order from entry_fn so callers & their
    // subsystem modules (e.g. cli_tui -> cli_screen -> cli_keys) cluster together.
    var dfs_seen = Bytes.zeroed(n_fns)
    var dfs_order = Vec[i64].with_capacity(n_fns)
    var stk = Vec[i64].with_capacity(256)
    if entry_fn >= 0 && entry_fn < n_fns && fn_code_ln[entry_fn] > 0 {
        stk.push(entry_fn)
    }
    while stk.len() > 0 {
        let u = stk.pop()
        if dfs_seen[u] != 0 { continue }
        dfs_seen[u] = 1
        dfs_order.push(u)
        let aw = fn_asm_w[u]
        let rst = fn_rel_st[u]
        let rend = rst + fn_rel_ln[u]
        var ri = rend - 1
        while ri >= rst {
            let rk = shard_asms[aw].rel_kind[ri]
            if rk == REL_PC32_FN || rk == REL_ABS64_FN {
                let v = shard_asms[aw].rel_sym[ri]
                if v >= 0 && v < n_fns && fn_code_ln[v] > 0 && warm[v] != 0 && dfs_seen[v] == 0 {
                    stk.push(v)
                }
            }
            ri -= 1
        }
    }
    fid = 0
    while fid < n_fns {
        if fn_code_ln[fid] > 0 && dfs_seen[fid] == 0 {
            dfs_order.push(fid)
        }
        fid += 1
    }

    // Emit init_fn and entry_fn at the very front of Tier 0, then cluster each tier by module prefix.
    var emitted = Bytes.zeroed(n_fns)
    if init_fn >= 0 && init_fn < n_fns && fn_code_ln[init_fn] > 0 {
        order.push(init_fn); emitted[init_fn] = 1
    }
    if entry_fn >= 0 && entry_fn < n_fns && fn_code_ln[entry_fn] > 0 && emitted[entry_fn] == 0 {
        order.push(entry_fn); emitted[entry_fn] = 1
    }

    var tier: i64 = 0
    while tier < 6 {
        var mod_map = StrMap.with_capacity(64)
        var mod_heads = Vec[i64].with_capacity(64)
        var mod_tails = Vec[i64].with_capacity(64)
        var next_in_mod = Vec[i64].with_capacity(n_fns)
        var ni: i64 = 0
        while ni < n_fns { next_in_mod.push(-1); ni += 1 }
        var di: i64 = 0
        while di < dfs_order.len() {
            let cf = dfs_order[di]
            if fn_tier[cf] == tier && emitted[cf] == 0 {
                let mp = x64_mod_prefix(m.fn_names.get(cf))
                var mid = mod_map.get_or(mp, -1)
                if mid < 0 {
                    mid = mod_heads.len()
                    mod_map.insert(mp, mid)
                    mod_heads.push(cf)
                    mod_tails.push(cf)
                } else {
                    next_in_mod[mod_tails[mid]] = cf
                    mod_tails[mid] = cf
                }
            }
            di += 1
        }
        var mi: i64 = 0
        while mi < mod_heads.len() {
            var cur = mod_heads[mi]
            while cur >= 0 {
                order.push(cur)
                emitted[cur] = 1
                cur = next_in_mod[cur]
            }
            mi += 1
        }
        tier += 1
    }
    order
}

pub fn x64_codegen_from_shards_into(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    owner: Vec[i64],
    n_fns: i64,
    entry_fn: i64,
    init_fn: i64,
    fast_o0: bool,
    mut a: X64Asm
) {
    let ns = shards.len()
    let nw = par_worker_count(ns, 1)
    let win = a.windows
    let dar = a.darwin
    if dar && a.darwin_tls_fn < 0 && ns > 0 {
        a.darwin_tls_fn = x64_find_darwin_tls_fn(shards[0])
    }
    let dtls = a.darwin_tls_fn
    var max_vr: i64 = 64
    var max_in: i64 = 64
    var max_bb: i64 = 64
    var tot_in: i64 = 0
    var si0: i64 = 0
    while si0 < ns {
        let vr = shards[si0].vreg_ty.len()
        let ni = shards[si0].in_op.len()
        let nb = shards[si0].bb_first.len()
        if vr > max_vr { max_vr = vr }
        if ni > max_in { max_in = ni }
        if nb > max_bb { max_bb = nb }
        tot_in += ni
        si0 += 1
    }

    var shard_asms = Vec[X64Asm].with_capacity(nw)
    var w: i64 = 0
    while w < nw {
        shard_asms.push(x64_new_shard(win, dar, dtls, 0, 0))
        w += 1
    }

    var fn_code_st = Vec[i64].zeroed(n_fns)
    var fn_code_ln = Vec[i64].zeroed(n_fns)
    var fn_rel_st = Vec[i64].zeroed(n_fns)
    var fn_rel_ln = Vec[i64].zeroed(n_fns)
    var fn_asm_w = Vec[i64].zeroed(n_fns)

    // Sort shard dispatch order descending by work weight (LPT) so heaviest shards start at t=0!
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

    let prof = sys.has_env("GRACE_PROFILE")
    var w_dt = Vec[i64].zeroed(nw)
    var w_ra = Vec[i64].zeroed(nw)
    var ra0_sub = Vec[i64].zeroed(6)
    let est_c = (tot_in * 4) / nw + 4096
    let est_r = (tot_in / 8) / nw + 256
    let cur_s = AtomicI64.new(0)
    par_run(nw, |wid: i64| {
        let tw0 = if prof { time.now_ns() } else { 0 }
        shard_asms[wid] = x64_new_shard(win, dar, dtls, est_c, est_r)
        var ra = x64_regalloc_new_sized(max_vr, max_in, max_bb)
        ra.fast_o0 = fast_o0
        ra.prof_en = prof && wid == 0
        var ra_sum: i64 = 0
        while true {
            let idx = cur_s.fetch_add(1)
            if idx >= ns { break }
            let sid = sh_order[idx]
            ra_sum += x64_codegen_fids_shard(
                shards[sid], fids, starts[sid], lens[sid], wid, mut ra, mut shard_asms[wid],
                mut fn_code_st, mut fn_code_ln, mut fn_rel_st, mut fn_rel_ln, mut fn_asm_w, prof
            )
            if str.len(shard_asms[wid].error) != 0 { break }
        }
        if prof {
            w_dt[wid] = (time.now_ns() - tw0) / 100000
            w_ra[wid] = ra_sum / 100000
            if wid == 0 {
                ra0_sub[0] = ra.prof_cfg_ns / 100000
                ra0_sub[1] = ra.prof_p1_ns / 100000
                ra0_sub[2] = ra.prof_p23_ns / 100000
                ra0_sub[3] = ra.prof_p4_ns / 100000
                ra0_sub[4] = ra.prof_p5_ns / 100000
                ra0_sub[5] = ra.prof_p67_ns / 100000
            }
        }
    })
    cur_s.free()
    let t_stitch0 = if prof { time.now_ns() } else { 0 }

    w = 0
    while w < nw {
        if str.len(shard_asms[w].error) != 0 {
            a.error = str.concat(shard_asms[w].error, "")
            return
        }
        w += 1
    }

    // Compute exact deterministic 16-byte-aligned output layout in hot/cold clustered order.
    let layout_order = if fast_o0 {
        var id_ord = Vec[i64].with_capacity(n_fns)
        var ii: i64 = 0
        while ii < n_fns { id_ord.push(ii); ii += 1 }
        id_ord
    } else {
        x64_order_fids(m, shards, owner, fn_code_ln, fn_rel_st, fn_rel_ln, fn_asm_w, shard_asms, n_fns, entry_fn, init_fn)
    }
    var out_off = Vec[i64].with_capacity(n_fns)
    var out_pad_prev = Vec[i64].with_capacity(n_fns)
    var out_rel_off = Vec[i64].with_capacity(n_fns)
    var fid: i64 = 0
    while fid < n_fns {
        out_off.push(-1)
        out_pad_prev.push(-1)
        out_rel_off.push(0)
        fid += 1
    }
    var total_code: i64 = 0
    var total_rels: i64 = 0
    var li: i64 = 0
    while li < layout_order.len() {
        let f = layout_order[li]
        let ln = fn_code_ln[f]
        if ln > 0 {
            out_pad_prev[f] = total_code
            let rem = total_code & 15
            if rem != 0 { total_code += 16 - rem }
            out_off[f] = total_code
            out_rel_off[f] = total_rels
            total_code += ln
            total_rels += fn_rel_ln[f]
        }
        li += 1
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

    // Copy code bytes, 0x90 alignment pads, and relocated fixups IN PARALLEL across shards!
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
                while p < off {
                    a.code[p] = 0x90
                    p += 1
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
    if prof {
        let t_stitch1 = time.now_ns()
        var mn = w_dt[0]; var mx = w_dt[0]; var sm: i64 = 0; var rasm: i64 = 0
        var wi: i64 = 0
        while wi < nw {
            let v = w_dt[wi]
            if v < mn { mn = v }
            if v > mx { mx = v }
            sm += v
            rasm += w_ra[wi]
            wi += 1
        }
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [X64-W] min/avg/max=")
        sb.push_i64(mn); sb.push_str("/"); sb.push_i64(sm / nw); sb.push_str("/"); sb.push_i64(mx)
        sb.push_str(" ra_avg="); sb.push_i64(rasm / nw)
        sb.push_str(" ra0[cfg/p1/p23/p4/p5/p67]=")
        sb.push_i64(ra0_sub[0]); sb.push_str("/"); sb.push_i64(ra0_sub[1]); sb.push_str("/")
        sb.push_i64(ra0_sub[2]); sb.push_str("/"); sb.push_i64(ra0_sub[3]); sb.push_str("/")
        sb.push_i64(ra0_sub[4]); sb.push_str("/"); sb.push_i64(ra0_sub[5])
        sb.push_str(" stitch="); sb.push_i64((t_stitch1 - t_stitch0) / 100000)
        io.eprintln(sb.finish())
    }
}

/// End-to-end native Linux x86-64 codegen directly from optimized `MirMod` shards
/// without merging them back into a module-wide MIR.
pub fn x64_codegen_shards_module_ex(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    owner: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    use_ret_as_exit: bool,
    musl: bool,
    fast_o0: bool
) -> i64 with fs.Write {
    x64_codegen_shards_module_link(
        m, shards, fids, starts, lens, owner, entry_fn, init_fn, out_path,
        use_ret_as_exit, musl, fast_o0, false, "", Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn x64_codegen_shards_module_link(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    owner: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    use_ret_as_exit: bool,
    musl: bool,
    fast_o0: bool,
    shared: bool,
    soname: str,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var inp = elf_input_new(entry_fn, init_fn)
    inp.musl = musl
    inp.shared = shared
    inp.soname = soname
    inp.pthread_create_global = m.glob_name_map.get_or("gm_std_rt_ulinux__g_linux_pthread_create", -1)
    inp.pthread_join_global = m.glob_name_map.get_or("gm_std_rt_ulinux__g_linux_pthread_join", -1)
    let t0 = if sys.has_env("GRACE_PROFILE") { time.now_ns() } else { 0 }
    x64_codegen_from_shards_into(m, shards, fids, starts, lens, owner, m.fn_entry_bb.len(), entry_fn, init_fn, fast_o0, mut inp.asm)
    if str.len(inp.asm.error) != 0 { return 0 }
    let t1 = if t0 != 0 { time.now_ns() } else { 0 }

    if shared || static_offs.len() > 0 {
        var efid: i64 = 0
        let nfns = m.fn_names.len()
        while efid < nfns {
            let ow = if efid < owner.len() { owner[efid] } else { -1 }
            let ff = if ow >= 0 && ow < shards.len() { m.fn_flags[efid] | shards[ow].fn_flags[efid] } else { m.fn_flags[efid] }
            if (ff & MF_EXPORT) != 0 && efid < inp.asm.fn_offs.len() && inp.asm.fn_offs[efid] >= 0 {
                inp.export_names.push(m.fn_names.get(efid))
                inp.export_fids.push(efid)
            }
            efid += 1
        }
    }
    if static_offs.len() > 0 {
        inp.static_data.push_bytes(static_data)
        var si: i64 = 0
        while si < static_offs.len() {
            inp.static_offs.push(static_offs[si])
            inp.static_lens.push(static_lens[si])
            si += 1
        }
    }

    inp.rodata.reserve(m.rodata.len())
    inp.rodata.push_bytes(m.rodata)
    inp.ro_cold_split = m.ro_cold_split
    inp.bt_anchor_ro_id = m.bt_anchor_ro_id
    if m.bt_anchor_ro_id >= 0 {
        var bni: i64 = 0
        while bni < m.fn_names.len() {
            inp.bt_fn_names.push(m.fn_names.get(bni))
            bni += 1
        }
    }
    inp.ro_offs.reserve(m.ro_offs.len())
    var i: i64 = 0
    while i < m.ro_offs.len() {
        inp.ro_offs.push(m.ro_offs[i])
        i += 1
    }
    inp.glob_sizes.reserve(m.glob_sizes.len())
    inp.glob_init_i64.reserve(m.glob_sizes.len())
    inp.glob_ro_id.reserve(m.glob_sizes.len())
    i = 0
    while i < m.glob_sizes.len() {
        inp.glob_sizes.push(m.glob_sizes[i])
        inp.glob_init_i64.push(m.glob_init_i64[i])
        inp.glob_ro_id.push(m.glob_ro_id[i])
        i += 1
    }
    i = 0
    while i < m.ext_syms.len() {
        inp.ext_syms.push(m.ext_syms.get(i))
        i += 1
    }
    i = 0
    while i < m.link_libs.len() {
        inp.link_libs.push(m.link_libs.get(i))
        i += 1
    }

    let t2 = if t0 != 0 { time.now_ns() } else { 0 }
    let sz = elf_link_ex(inp, out_path, use_ret_as_exit)
    if t0 != 0 {
        let t3 = time.now_ns()
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [X64-SHARD] isel_ra=")
        sb.push_i64((t1 - t0) / 100000)
        sb.push_str(" prep=")
        sb.push_i64((t2 - t1) / 100000)
        sb.push_str(" elf_link=")
        sb.push_i64((t3 - t2) / 100000)
        io.eprintln(sb.finish())
    }
    sz
}

/// Compiles all defined functions in `m` and returns the assembled `X64Asm`.
pub fn x64_codegen_to_asm(m: MirMod) -> X64Asm {
    var a = x64_new()
    x64_codegen_module_into(m, mut a)
    a
}

/// Darwin uses the System V calling convention and reserves R15 for TLS.
pub fn x64_codegen_to_asm_darwin(m: MirMod) -> X64Asm {
    var a = x64_new()
    a.darwin = true
    x64_codegen_module_into(m, mut a)
    a
}

/// Emit Windows x64 machine code. Grace functions use the same internal
/// calling convention on both platforms. The PE linker bridges imports.
/// The caller must check `error` before linking.
pub fn x64_codegen_to_asm_windows(m: MirMod) -> X64Asm {
    var a = x64_new()
    a.windows = true
    x64_codegen_module_into(m, mut a)
    a
}

/// End-to-end native codegen pipeline: compiles `MirMod` -> x86_64 machine code ->
/// standalone Linux ELF-64 executable written to `out_path`.
/// Returns total ELF file size in bytes on success, or `0` on failure.
pub fn x64_codegen_module(
    m: MirMod,
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    use_ret_as_exit: bool,
) -> i64 with fs.Write {
    x64_codegen_module_ex(m, entry_fn, init_fn, out_path, use_ret_as_exit, false)
}

/// Select the Linux loader ABI for programs with live external imports.
// Computes the live call graph from `entry_fn` and checks whether `init_fn` (`grace_rt_init`)
// has any observable effect on `entry_fn` (TLS, external/indirect calls, entry params, or
// shared globals). Returns `init_fn` if needed, or `-1` if `init_fn` can be safely omitted.
fn x64_compute_live_and_init(m: MirMod, entry_fn: i64, init_fn: i64, mut fn_live: Bytes) -> i64 {
    let nfns = m.fn_entry_bb.len()
    let nglobs = m.glob_sizes.len()
    var glob_used = Bytes.zeroed(if nglobs > 0 { nglobs } else { 1 })
    var queue = Vec[i64].with_capacity(64)
    var needs_init = entry_fn >= 0 && entry_fn < m.fn_nparams.len() && m.fn_nparams[entry_fn] > 0
    if entry_fn >= 0 && entry_fn < nfns && m.fn_entry_bb[entry_fn] >= 0 {
        fn_live[entry_fn] = 1
        queue.push(entry_fn)
    }
    var qi: i64 = 0
    while qi < queue.len() {
        let fid = queue[qi]
        qi += 1
        var bb = m.fn_bb_first[fid]
        while bb >= 0 {
            if m.bb_dead[bb] == 0 {
                var iid = m.bb_first[bb]
                while iid >= 0 {
                    let op = m.in_op[iid]
                    if op == MOP_CALL || op == MOP_TAILCALL || op == MOP_CONST_FN {
                        let t = m.in_imm[iid]
                        if t >= 0 && t < nfns && m.fn_entry_bb[t] >= 0 && fn_live[t] == 0 {
                            fn_live[t] = 1
                            queue.push(t)
                        }
                    } else if op == MOP_CONST_GLOBAL {
                        let g = m.in_imm[iid]
                        if g >= 0 && g < nglobs { glob_used[g] = 1 }
                    } else if op == MOP_THREAD_PTR || op == MOP_SET_THREAD_PTR ||
                              op == MOP_CALL_EXT || op == MOP_CALL_IND || op == MOP_FIBER_SWAP
                    {
                        needs_init = true
                    }
                    iid = m.in_next[iid]
                }
            }
            bb = m.bb_fn_next[bb]
        }
    }
    if init_fn < 0 || init_fn >= nfns || m.fn_entry_bb[init_fn] < 0 { return -1 }
    if !needs_init {
        var ivis = Bytes.zeroed(nfns)
        var iq = Vec[i64].with_capacity(16)
        ivis[init_fn] = 1
        iq.push(init_fn)
        var ii: i64 = 0
        while ii < iq.len() && !needs_init {
            let fid = iq[ii]
            ii += 1
            var bb = m.fn_bb_first[fid]
            while bb >= 0 && !needs_init {
                if m.bb_dead[bb] == 0 {
                    var iid = m.bb_first[bb]
                    while iid >= 0 {
                        let op = m.in_op[iid]
                        if op == MOP_CALL || op == MOP_TAILCALL || op == MOP_CONST_FN {
                            let t = m.in_imm[iid]
                            if t >= 0 && t < nfns && m.fn_entry_bb[t] >= 0 && ivis[t] == 0 {
                                ivis[t] = 1
                                iq.push(t)
                            }
                        } else if op == MOP_CONST_GLOBAL {
                            let g = m.in_imm[iid]
                            if g >= 0 && g < nglobs && glob_used[g] != 0 { needs_init = true; break }
                        } else if op == MOP_CALL_EXT || op == MOP_CALL_IND {
                            needs_init = true; break
                        }
                        iid = m.in_next[iid]
                    }
                }
                bb = m.bb_fn_next[bb]
            }
        }
    }
    if !needs_init { return -1 }
    if fn_live[init_fn] == 0 {
        fn_live[init_fn] = 1
        queue.push(init_fn)
        while qi < queue.len() {
            let fid = queue[qi]
            qi += 1
            var bb = m.fn_bb_first[fid]
            while bb >= 0 {
                if m.bb_dead[bb] == 0 {
                    var iid = m.bb_first[bb]
                    while iid >= 0 {
                        let op = m.in_op[iid]
                        if op == MOP_CALL || op == MOP_TAILCALL || op == MOP_CONST_FN {
                            let t = m.in_imm[iid]
                            if t >= 0 && t < nfns && m.fn_entry_bb[t] >= 0 && fn_live[t] == 0 {
                                fn_live[t] = 1
                                queue.push(t)
                            }
                        }
                        iid = m.in_next[iid]
                    }
                }
                bb = m.bb_fn_next[bb]
            }
        }
    }
    init_fn
}

pub fn x64_codegen_module_ex(
    m: MirMod, entry_fn: i64, init_fn: i64, out_path: str,
    use_ret_as_exit: bool, musl: bool,
) -> i64 with fs.Write {
    x64_codegen_module_link(
        m, entry_fn, init_fn, out_path, use_ret_as_exit, musl,
        false, "", Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn x64_codegen_module_link(
    m: MirMod, entry_fn: i64, init_fn: i64, out_path: str,
    use_ret_as_exit: bool, musl: bool,
    shared: bool, soname: str,
    static_data: Bytes, static_offs: Vec[i64], static_lens: Vec[i64],
) -> i64 with fs.Write {
    let nfns = m.fn_entry_bb.len()
    var fn_live = Bytes.zeroed(if nfns > 0 { nfns } else { 1 })
    let eff_init = if shared || static_offs.len() > 0 { init_fn }
        else { x64_compute_live_and_init(m, entry_fn, init_fn, mut fn_live) }
    var inp = elf_input_new(entry_fn, eff_init)
    inp.musl = musl
    inp.shared = shared
    inp.soname = soname
    inp.pthread_create_global = m.glob_name_map.get_or("gm_std_rt_ulinux__g_linux_pthread_create", -1)
    inp.pthread_join_global = m.glob_name_map.get_or("gm_std_rt_ulinux__g_linux_pthread_join", -1)
    let t0 = if sys.has_env("GRACE_PROFILE") { time.now_ns() } else { 0 }
    if !shared && static_offs.len() == 0 && eff_init < 0 {
        var ra = x64_regalloc_new_worker(m)
        var fid: i64 = 0
        while fid < nfns {
            if fn_live[fid] != 0 && m.fn_entry_bb[fid] >= 0 {
                x64_codegen_fn_into(mut inp.asm, m, fid, mut ra)
                if str.len(inp.asm.error) != 0 { return 0 }
            }
            fid += 1
        }
        while inp.asm.fn_offs.len() < m.fn_names.len() { inp.asm.fn_offs.push(-1) }
    } else {
        x64_codegen_module_into(m, mut inp.asm)
        if str.len(inp.asm.error) != 0 { return 0 }
    }
    let t1 = if t0 != 0 { time.now_ns() } else { 0 }

    if shared || static_offs.len() > 0 {
        var efid: i64 = 0
        while efid < m.fn_names.len() {
            if (m.fn_flags[efid] & MF_EXPORT) != 0 && efid < inp.asm.fn_offs.len() && inp.asm.fn_offs[efid] >= 0 {
                inp.export_names.push(m.fn_names.get(efid))
                inp.export_fids.push(efid)
            }
            efid += 1
        }
    }
    if static_offs.len() > 0 {
        inp.static_data.push_bytes(static_data)
        var si: i64 = 0
        while si < static_offs.len() {
            inp.static_offs.push(static_offs[si])
            inp.static_lens.push(static_lens[si])
            si += 1
        }
    }

    inp.rodata.reserve(m.rodata.len())
    inp.rodata.push_bytes(m.rodata)
    inp.ro_cold_split = m.ro_cold_split
    inp.bt_anchor_ro_id = m.bt_anchor_ro_id
    if m.bt_anchor_ro_id >= 0 {
        var bni: i64 = 0
        while bni < m.fn_names.len() {
            inp.bt_fn_names.push(m.fn_names.get(bni))
            bni += 1
        }
    }
    inp.ro_offs.reserve(m.ro_offs.len())
    var i: i64 = 0
    while i < m.ro_offs.len() {
        inp.ro_offs.push(m.ro_offs[i])
        i += 1
    }
    inp.glob_sizes.reserve(m.glob_sizes.len())
    inp.glob_init_i64.reserve(m.glob_sizes.len())
    inp.glob_ro_id.reserve(m.glob_sizes.len())
    i = 0
    while i < m.glob_sizes.len() {
        inp.glob_sizes.push(m.glob_sizes[i])
        inp.glob_init_i64.push(m.glob_init_i64[i])
        inp.glob_ro_id.push(m.glob_ro_id[i])
        i += 1
    }
    i = 0
    while i < m.ext_syms.len() {
        inp.ext_syms.push(m.ext_syms.get(i))
        i += 1
    }
    i = 0
    while i < m.link_libs.len() {
        inp.link_libs.push(m.link_libs.get(i))
        i += 1
    }

    let t2 = if t0 != 0 { time.now_ns() } else { 0 }
    let sz = elf_link_ex(inp, out_path, use_ret_as_exit)
    if t0 != 0 {
        let t3 = time.now_ns()
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [X64] isel_ra=")
        sb.push_i64((t1 - t0) / 100000)
        sb.push_str(" prep=")
        sb.push_i64((t2 - t1) / 100000)
        sb.push_str(" elf_link=")
        sb.push_i64((t3 - t2) / 100000)
        io.eprintln(sb.finish())
    }
    sz
}
