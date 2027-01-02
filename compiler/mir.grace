// compiler/mir.grace — Flat-SoA SSA Machine-Independent IR (MIR) for Grace's
// Pure-Grace Native Optimizing Compiler Backend.
//
// Design:
//   - Flat Struct-of-Arrays (`MirMod`) with module-wide unique vreg IDs (`0..V-1`),
//     intrusive doubly-linked instruction lists per basic block (O(1) splice/unlink),
//     intrusive doubly-linked basic block lists per function, and flat auxiliary
//     pools for variable-arity `MOP_CALL*` / `MOP_TAILCALL*` / `MOP_SYSCALL` args
//     and `MOP_PHI` incoming `(bb, val)` pairs.
//   - Iterative RPO CFG construction, Cooper-Harvey-Kennedy dominator tree,
//     dominance frontiers, and natural loop detection (`MirCfg`).
//   - Pruned SSA construction (`mir_mem2reg`) promoting non-escaping scalar,
//     float, pointer, and SIMD `MOP_ALLOCA` slots via Iterated Dominance Frontiers
//     and iterative Cytron et al. dominator-tree renaming.
//   - Full structural & SSA dominance verifier (`mir_verify`) and deterministic
//     textual IR dumper (`mir_dump`).

use std.str
use std.math
use std.sync.{AtomicI64}
use std.collections.{StrMap, HashMap, HashSet}
use compiler.par.{par_worker_count, par_run}

// ===========================================================================
// 1. MIR Types, SIMD Sub-Kinds, Predicates, Memory Widths & Function Flags
// ===========================================================================

// Scalar, Pointer, Float & SIMD Vector Types
pub const MT_VOID: i64 = 0
pub const MT_I64: i64  = 1
pub const MT_I32: i64  = 2
pub const MT_I16: i64  = 3
pub const MT_I8: i64   = 4
pub const MT_BOOL: i64 = 5
pub const MT_F64: i64  = 6
pub const MT_F32: i64  = 7
pub const MT_PTR: i64  = 8
pub const MT_V128: i64 = 9
pub const MT_V256: i64 = 10

// Target architecture tags for arch-tuned MIR optimizations
pub const MIR_ARCH_X64: i64   = 0
pub const MIR_ARCH_ARM64: i64 = 1
pub const MIR_ARCH_WASM: i64  = 2

// SIMD Element/Lane Sub-Kinds
pub const VSUB_U8X16: i64 = 0
pub const VSUB_U8X32: i64 = 1
pub const VSUB_I32X4: i64 = 2
pub const VSUB_I32X8: i64 = 3
pub const VSUB_I64X2: i64 = 4
pub const VSUB_I64X4: i64 = 5
pub const VSUB_F32X4: i64 = 6
pub const VSUB_F32X8: i64 = 7
pub const VSUB_F64X2: i64 = 8
pub const VSUB_F64X4: i64 = 9

// Comparison Predicates (Integer & Float)
pub const CC_EQ: i64  = 0
pub const CC_NE: i64  = 1
pub const CC_SLT: i64 = 2
pub const CC_SLE: i64 = 3
pub const CC_SGT: i64 = 4
pub const CC_SGE: i64 = 5
pub const CC_ULT: i64 = 6
pub const CC_ULE: i64 = 7
pub const CC_UGT: i64 = 8
pub const CC_UGE: i64 = 9

// Memory Access Widths / Sign-Extension Modes
pub const MW_I64: i64  = 0
pub const MW_U8: i64   = 1
pub const MW_I8: i64   = 2
pub const MW_U16: i64  = 3
pub const MW_I16: i64  = 4
pub const MW_U32: i64  = 5
pub const MW_I32: i64  = 6
pub const MW_F32: i64  = 7
pub const MW_F64: i64  = 8
pub const MW_V128: i64 = 9
pub const MW_V256: i64 = 10

// Function Flags (bitmask)
pub const MF_INLINE: i64      = 1
pub const MF_NOINLINE: i64    = 2
pub const MF_HOT: i64         = 4
pub const MF_COLD: i64        = 8
pub const MF_EXPORT: i64      = 16
pub const MF_LEAF: i64        = 32
pub const MF_TAIL_CALLER: i64 = 64
pub const MF_HAS_HINTS: i64   = 128 // pending expectation or assumption before SSA optimization
pub const MF_SELF_REC: i64    = 256 // function contains at least one direct self-call/self-tailcall
pub const MF_C_ABI: i64       = 512 // extern "C" fn definition (needs Win64 callback wrapper on windows-x64)
pub const MF_C_PAIR_RET: i64  = 1024 // extern "C" fn returning 9..16-byte struct by value (SysV RAX:RDX / Win64 sret)

// Prediction on a boolean COPY or BR uses sub. A fused BR_ICMP needs sub
// for its comparison, so it keeps the prediction in the unused c operand.
pub const MH_LIKELY: i64 = 1
pub const MH_UNLIKELY: i64 = 2
pub const MH_ASSUME: i64 = 3 // checked BR with a trap as its false successor

// ===========================================================================
// 2. MIR Opcodes (`MOP_*`)
// ===========================================================================

// Constants / SSA / Stack (0..9)
pub const MOP_NOP: i64          = 0
pub const MOP_CONST_I64: i64    = 1   // imm=int64 value
pub const MOP_CONST_F64: i64    = 2   // imm=IEEE-754 f64 bits
pub const MOP_CONST_STR: i64    = 3   // imm=ro_id
pub const MOP_CONST_GLOBAL: i64 = 4   // imm=glob_id
pub const MOP_CONST_FN: i64     = 5   // imm=fn_id
pub const MOP_COPY: i64         = 6   // a=src
pub const MOP_PHI: i64          = 7   // aux_a=pred_bb, aux_b=val_vreg
pub const MOP_ARG: i64          = 8   // imm=param_idx
pub const MOP_ALLOCA: i64       = 9   // imm=size, sub=align

// Integer ALU (10..36)
pub const MOP_ADD: i64          = 10
pub const MOP_SUB: i64          = 11
pub const MOP_MUL: i64          = 12
pub const MOP_SDIV: i64         = 13
pub const MOP_SREM: i64         = 14
pub const MOP_UDIV: i64         = 15
pub const MOP_UREM: i64         = 16
pub const MOP_MULHI_U: i64      = 17
pub const MOP_AND: i64          = 18
pub const MOP_OR: i64           = 19
pub const MOP_XOR: i64          = 20
pub const MOP_SHL: i64          = 21
pub const MOP_LSHR: i64         = 22
pub const MOP_ASHR: i64         = 23
pub const MOP_NEG: i64          = 24
pub const MOP_NOT: i64          = 25
pub const MOP_CLZ: i64          = 26
pub const MOP_CTZ: i64          = 27
pub const MOP_POPCNT: i64       = 28
pub const MOP_BSWAP: i64        = 29
pub const MOP_ROTL: i64         = 30
pub const MOP_ROTR: i64         = 31
pub const MOP_SADD_SAT: i64     = 32
pub const MOP_SSUB_SAT: i64     = 33
// These return an MT_BOOL overflow predicate. Lowering emits the trap branch.
pub const MOP_SADD_OVF: i64     = 34
pub const MOP_SSUB_OVF: i64     = 35
pub const MOP_SMUL_OVF: i64     = 36

// Integer Compare / Select (40..41)
pub const MOP_ICMP: i64         = 40  // a=lhs, b=rhs, sub=CC_*
pub const MOP_SELECT: i64       = 41  // a=cond, b=tval, c=fval

// Float ALU / Casts (50..74)
pub const MOP_FADD: i64         = 50
pub const MOP_FSUB: i64         = 51
pub const MOP_FMUL: i64         = 52
pub const MOP_FDIV: i64         = 53
pub const MOP_FNEG: i64         = 54
pub const MOP_FSQRT: i64        = 55
pub const MOP_FABS: i64         = 56
pub const MOP_FMIN: i64         = 57
pub const MOP_FMAX: i64         = 58
pub const MOP_FFMA: i64         = 59  // a*b + c
pub const MOP_FFLOOR: i64       = 60
pub const MOP_FCEIL: i64        = 61
pub const MOP_FROUND: i64       = 62
pub const MOP_FTRUNC: i64       = 63
pub const MOP_FCMP: i64         = 64  // a=lhs, b=rhs, sub=CC_*
pub const MOP_I64_TO_F64: i64   = 65
pub const MOP_F64_TO_I64: i64   = 66
pub const MOP_F64_TO_F32: i64   = 67
pub const MOP_F32_TO_F64: i64   = 68
pub const MOP_F64_TO_BITS: i64  = 69
pub const MOP_BITS_TO_F64: i64  = 70
pub const MOP_F32_TO_BITS: i64  = 71
pub const MOP_BITS_TO_F32: i64  = 72
pub const MOP_F16_TO_F32: i64   = 73
pub const MOP_F32_TO_F16: i64   = 74

// Memory Operations (80..88)
pub const MOP_LOAD: i64         = 80  // a=addr, sub=MW_*, imm=disp
pub const MOP_STORE: i64        = 81  // a=addr, b=val, sub=MW_*, imm=disp
pub const MOP_LOAD_IDX: i64     = 82  // a=base, b=idx, c=scale, sub=MW_*, imm=disp
pub const MOP_STORE_IDX: i64    = 83  // a=base, b=idx, c=val, sub=MW_*|(scale<<8), imm=disp
pub const MOP_LEA: i64          = 84  // a=base, b=idx, c=scale, imm=disp
pub const MOP_MEMCPY: i64       = 85  // a=dst, b=src, c=len
pub const MOP_MEMSET: i64       = 86  // a=dst, b=byte, c=len
pub const MOP_MEMMOVE: i64      = 87  // a=dst, b=src, c=len
pub const MOP_PREFETCH: i64     = 88  // a=addr, sub=rw

// Terminators (90..97)
pub const MOP_JMP: i64          = 90  // imm=target_bb
pub const MOP_BR: i64           = 91  // a=cond, b=true_bb, c=false_bb
pub const MOP_BR_ICMP: i64      = 92  // a=lhs, b=rhs, sub=CC_*, imm=(true_bb<<32)|false_bb
pub const MOP_RET: i64          = 93  // a=val or -1
pub const MOP_TAILCALL: i64     = 94  // imm=fn_id, args in aux_a
pub const MOP_TAILCALL_IND: i64 = 95  // a=fn_ptr, args in aux_a
pub const MOP_TRAP: i64         = 96  // imm=ro_id (or -1)
pub const MOP_UNREACHABLE: i64  = 97

// Calls (100..102)
pub const MOP_CALL: i64         = 100 // imm=fn_id, args in aux_a (aux_b[k]=1 marks pair-lo), b=pair_ret_slot or -1
pub const MOP_CALL_IND: i64     = 101 // a=fn_ptr, args in aux_a, b=pair_ret_slot or -1
pub const MOP_CALL_EXT: i64     = 102 // imm=ext_sym_id, args in aux_a, b=pair_ret_slot or -1
pub const CALL_SUB_PAIR_RET: i64 = 1024 // in_sub flag: 2-reg (9..16B) C struct return written into [in_b+0..16]

// Syscalls / Atomics / Hardware Intrinsics (110..134)
pub const MOP_SYSCALL: i64      = 110 // a=nr, args in aux_a (0..6), sub=1 for clone trampoline
pub const MOP_ATOMIC_LOAD: i64  = 111
pub const MOP_ATOMIC_STORE: i64 = 112
pub const MOP_ATOMIC_XADD: i64  = 113
pub const MOP_ATOMIC_XCHG: i64  = 114
pub const MOP_ATOMIC_CAS: i64   = 115 // a=ptr, b=expected, c=desired
pub const MOP_ATOMIC_AND: i64   = 116
pub const MOP_ATOMIC_OR: i64    = 117
pub const MOP_ATOMIC_XOR: i64   = 118
pub const MOP_FENCE: i64        = 119
pub const MOP_PAUSE: i64        = 120
pub const MOP_FIBER_SWAP: i64   = 121 // a=old_sp_ptr, b=new_sp
pub const MOP_CRC32_U64: i64    = 122
pub const MOP_CRC32_U8: i64     = 123
pub const MOP_AESENC: i64       = 124
pub const MOP_AESENCLAST: i64   = 125
pub const MOP_AESKEYGEN: i64    = 126
pub const MOP_PCLMUL: i64       = 127
pub const MOP_SHA256RNDS2: i64  = 128
pub const MOP_SHA256MSG1: i64   = 129
pub const MOP_SHA256MSG2: i64   = 130
pub const MOP_CPUID: i64        = 131 // a=leaf, b=optional subleaf, c=optional output pointer
pub const MOP_RDTSC: i64        = 132
pub const MOP_THREAD_PTR: i64   = 133 // address of the current Grace thread record
pub const MOP_SET_THREAD_PTR: i64 = 134 // a=record address, for native AArch64 startup
pub const MOP_BLACK_BOX: i64 = 135 // opaque identity, a=i64, must execute even if unused

// SIMD Vector Operations (140..167)
pub const MOP_VSPLAT: i64       = 140
pub const MOP_VLOAD: i64        = 141
pub const MOP_VSTORE: i64       = 142
pub const MOP_VADD: i64         = 143 // imm=1 for saturating arithmetic
pub const MOP_VSUB: i64         = 144 // imm=1 for saturating arithmetic
pub const MOP_VMUL: i64         = 145
pub const MOP_VDIV: i64         = 146
pub const MOP_VFMA: i64         = 147
pub const MOP_VMIN: i64         = 148
pub const MOP_VMAX: i64         = 149
pub const MOP_VSQRT: i64        = 150
pub const MOP_VABS: i64         = 151
pub const MOP_VAND: i64         = 152
pub const MOP_VOR: i64          = 153
pub const MOP_VXOR: i64         = 154
pub const MOP_VCMP: i64         = 155
pub const MOP_VBLEND: i64       = 156
pub const MOP_VMOVEMASK: i64    = 157
pub const MOP_VSHUF: i64        = 158
pub const MOP_VMADDUBSW: i64    = 159
pub const MOP_VMADDWD: i64      = 160
pub const MOP_VPACK: i64        = 161
pub const MOP_VWIDEN: i64       = 162 // imm encodes source width and signedness
pub const MOP_VEXTRACT: i64     = 163
pub const MOP_VINSERT: i64      = 164
pub const MOP_VREDUCE: i64      = 165
pub const MOP_VSHR: i64         = 166 // b=lane-wise counts, imm=1 for arithmetic shift
pub const MOP_VSHL: i64         = 167 // b=lane-wise counts

// ===========================================================================
// 3. Encoding / Query / Name Helpers
// ===========================================================================

pub fn mir_pack_bb_pair(true_bb: i64, false_bb: i64) -> i64 {
    (true_bb << 32) | (false_bb & 0xFFFFFFFF)
}

@inline
pub fn mir_unpack_true_bb(imm: i64) -> i64 {
    (imm >> 32) & 0xFFFFFFFF
}

@inline
pub fn mir_unpack_false_bb(imm: i64) -> i64 {
    imm & 0xFFFFFFFF
}

pub fn mir_pack_store_idx_sub(mw: i64, scale: i64) -> i64 {
    (mw & 0xFF) | (scale << 8)
}

pub fn mir_unpack_store_idx_mw(sub: i64) -> i64 {
    sub & 0xFF
}

pub fn mir_unpack_store_idx_scale(sub: i64) -> i64 {
    (sub >> 8) & 0xFF
}

pub fn mir_ty_size(ty: i64) -> i64 {
    if ty == MT_VOID { return 0 }
    if ty == MT_I8 || ty == MT_BOOL { return 1 }
    if ty == MT_I16 { return 2 }
    if ty == MT_I32 || ty == MT_F32 { return 4 }
    if ty == MT_I64 || ty == MT_F64 || ty == MT_PTR { return 8 }
    if ty == MT_V128 { return 16 }
    if ty == MT_V256 { return 32 }
    8
}

pub fn mir_ty_is_float(ty: i64) -> bool {
    ty == MT_F64 || ty == MT_F32
}

pub fn mir_ty_is_vec(ty: i64) -> bool {
    ty == MT_V128 || ty == MT_V256
}

pub fn mir_ty_is_int(ty: i64) -> bool {
    ty == MT_I64 || ty == MT_I32 || ty == MT_I16 || ty == MT_I8 || ty == MT_BOOL || ty == MT_PTR
}

pub fn mir_mw_bytes(mw: i64) -> i64 {
    if mw == MW_U8 || mw == MW_I8 { return 1 }
    if mw == MW_U16 || mw == MW_I16 { return 2 }
    if mw == MW_U32 || mw == MW_I32 || mw == MW_F32 { return 4 }
    if mw == MW_I64 || mw == MW_F64 { return 8 }
    if mw == MW_V128 { return 16 }
    if mw == MW_V256 { return 32 }
    8
}

pub fn mir_cc_invert(cc: i64) -> i64 {
    if cc == CC_EQ { return CC_NE }
    if cc == CC_NE { return CC_EQ }
    if cc == CC_SLT { return CC_SGE }
    if cc == CC_SLE { return CC_SGT }
    if cc == CC_SGT { return CC_SLE }
    if cc == CC_SGE { return CC_SLT }
    if cc == CC_ULT { return CC_UGE }
    if cc == CC_ULE { return CC_UGT }
    if cc == CC_UGT { return CC_ULE }
    if cc == CC_UGE { return CC_ULT }
    cc
}

pub fn mir_cc_swap(cc: i64) -> i64 {
    if cc == CC_EQ || cc == CC_NE { return cc }
    if cc == CC_SLT { return CC_SGT }
    if cc == CC_SLE { return CC_SGE }
    if cc == CC_SGT { return CC_SLT }
    if cc == CC_SGE { return CC_SLE }
    if cc == CC_ULT { return CC_UGT }
    if cc == CC_ULE { return CC_UGE }
    if cc == CC_UGT { return CC_ULT }
    if cc == CC_UGE { return CC_ULE }
    cc
}

pub fn mir_ty_name(ty: i64) -> str {
    if ty == MT_VOID { return "void" }
    if ty == MT_I64 { return "i64" }
    if ty == MT_I32 { return "i32" }
    if ty == MT_I16 { return "i16" }
    if ty == MT_I8 { return "i8" }
    if ty == MT_BOOL { return "bool" }
    if ty == MT_F64 { return "f64" }
    if ty == MT_F32 { return "f32" }
    if ty == MT_PTR { return "ptr" }
    if ty == MT_V128 { return "v128" }
    if ty == MT_V256 { return "v256" }
    "?"
}

pub fn mir_vsub_lane_count(sub: i64) -> i64 {
    if sub == VSUB_U8X16 { return 16 }
    if sub == VSUB_U8X32 { return 32 }
    if sub == VSUB_I32X4 || sub == VSUB_F32X4 { return 4 }
    if sub == VSUB_I32X8 || sub == VSUB_F32X8 { return 8 }
    if sub == VSUB_I64X2 || sub == VSUB_F64X2 { return 2 }
    if sub == VSUB_I64X4 || sub == VSUB_F64X4 { return 4 }
    0
}

pub fn mir_vsub_name(vsub: i64) -> str {
    if vsub == VSUB_U8X16 { return "u8x16" }
    if vsub == VSUB_U8X32 { return "u8x32" }
    if vsub == VSUB_I32X4 { return "i32x4" }
    if vsub == VSUB_I32X8 { return "i32x8" }
    if vsub == VSUB_I64X2 { return "i64x2" }
    if vsub == VSUB_I64X4 { return "i64x4" }
    if vsub == VSUB_F32X4 { return "f32x4" }
    if vsub == VSUB_F32X8 { return "f32x8" }
    if vsub == VSUB_F64X2 { return "f64x2" }
    if vsub == VSUB_F64X4 { return "f64x4" }
    "v?"
}

pub fn mir_cc_name(cc: i64) -> str {
    if cc == CC_EQ { return "eq" }
    if cc == CC_NE { return "ne" }
    if cc == CC_SLT { return "slt" }
    if cc == CC_SLE { return "sle" }
    if cc == CC_SGT { return "sgt" }
    if cc == CC_SGE { return "sge" }
    if cc == CC_ULT { return "ult" }
    if cc == CC_ULE { return "ule" }
    if cc == CC_UGT { return "ugt" }
    if cc == CC_UGE { return "uge" }
    "cc?"
}

pub fn mir_mw_name(mw: i64) -> str {
    if mw == MW_I64 { return "i64" }
    if mw == MW_U8 { return "u8" }
    if mw == MW_I8 { return "i8" }
    if mw == MW_U16 { return "u16" }
    if mw == MW_I16 { return "i16" }
    if mw == MW_U32 { return "u32" }
    if mw == MW_I32 { return "i32" }
    if mw == MW_F32 { return "f32" }
    if mw == MW_F64 { return "f64" }
    if mw == MW_V128 { return "v128" }
    if mw == MW_V256 { return "v256" }
    "mw?"
}

pub fn mir_op_name(op: i64) -> str {
    if op == MOP_NOP { return "nop" }
    if op == MOP_CONST_I64 { return "const_i64" }
    if op == MOP_CONST_F64 { return "const_f64" }
    if op == MOP_CONST_STR { return "const_str" }
    if op == MOP_CONST_GLOBAL { return "const_global" }
    if op == MOP_CONST_FN { return "const_fn" }
    if op == MOP_COPY { return "copy" }
    if op == MOP_PHI { return "phi" }
    if op == MOP_ARG { return "arg" }
    if op == MOP_ALLOCA { return "alloca" }
    if op == MOP_ADD { return "add" }
    if op == MOP_SUB { return "sub" }
    if op == MOP_MUL { return "mul" }
    if op == MOP_SDIV { return "sdiv" }
    if op == MOP_SREM { return "srem" }
    if op == MOP_UDIV { return "udiv" }
    if op == MOP_UREM { return "urem" }
    if op == MOP_MULHI_U { return "mulhi_u" }
    if op == MOP_AND { return "and" }
    if op == MOP_OR { return "or" }
    if op == MOP_XOR { return "xor" }
    if op == MOP_SHL { return "shl" }
    if op == MOP_LSHR { return "lshr" }
    if op == MOP_ASHR { return "ashr" }
    if op == MOP_NEG { return "neg" }
    if op == MOP_NOT { return "not" }
    if op == MOP_CLZ { return "clz" }
    if op == MOP_CTZ { return "ctz" }
    if op == MOP_POPCNT { return "popcnt" }
    if op == MOP_BSWAP { return "bswap" }
    if op == MOP_ROTL { return "rotl" }
    if op == MOP_ROTR { return "rotr" }
    if op == MOP_SADD_SAT { return "sadd_sat" }
    if op == MOP_SSUB_SAT { return "ssub_sat" }
    if op == MOP_SADD_OVF { return "sadd_ovf" }
    if op == MOP_SSUB_OVF { return "ssub_ovf" }
    if op == MOP_SMUL_OVF { return "smul_ovf" }
    if op == MOP_ICMP { return "icmp" }
    if op == MOP_SELECT { return "select" }
    if op == MOP_FADD { return "fadd" }
    if op == MOP_FSUB { return "fsub" }
    if op == MOP_FMUL { return "fmul" }
    if op == MOP_FDIV { return "fdiv" }
    if op == MOP_FNEG { return "fneg" }
    if op == MOP_FSQRT { return "fsqrt" }
    if op == MOP_FABS { return "fabs" }
    if op == MOP_FMIN { return "fmin" }
    if op == MOP_FMAX { return "fmax" }
    if op == MOP_FFMA { return "ffma" }
    if op == MOP_FFLOOR { return "ffloor" }
    if op == MOP_FCEIL { return "fceil" }
    if op == MOP_FROUND { return "fround" }
    if op == MOP_FTRUNC { return "ftrunc" }
    if op == MOP_FCMP { return "fcmp" }
    if op == MOP_I64_TO_F64 { return "i64_to_f64" }
    if op == MOP_F64_TO_I64 { return "f64_to_i64" }
    if op == MOP_F64_TO_F32 { return "f64_to_f32" }
    if op == MOP_F32_TO_F64 { return "f32_to_f64" }
    if op == MOP_F64_TO_BITS { return "f64_to_bits" }
    if op == MOP_BITS_TO_F64 { return "bits_to_f64" }
    if op == MOP_F32_TO_BITS { return "f32_to_bits" }
    if op == MOP_BITS_TO_F32 { return "bits_to_f32" }
    if op == MOP_F16_TO_F32 { return "f16_to_f32" }
    if op == MOP_F32_TO_F16 { return "f32_to_f16" }
    if op == MOP_LOAD { return "load" }
    if op == MOP_STORE { return "store" }
    if op == MOP_LOAD_IDX { return "load_idx" }
    if op == MOP_STORE_IDX { return "store_idx" }
    if op == MOP_LEA { return "lea" }
    if op == MOP_MEMCPY { return "memcpy" }
    if op == MOP_MEMSET { return "memset" }
    if op == MOP_MEMMOVE { return "memmove" }
    if op == MOP_PREFETCH { return "prefetch" }
    if op == MOP_JMP { return "jmp" }
    if op == MOP_BR { return "br" }
    if op == MOP_BR_ICMP { return "br_icmp" }
    if op == MOP_RET { return "ret" }
    if op == MOP_TAILCALL { return "tailcall" }
    if op == MOP_TAILCALL_IND { return "tailcall_ind" }
    if op == MOP_TRAP { return "trap" }
    if op == MOP_UNREACHABLE { return "unreachable" }
    if op == MOP_CALL { return "call" }
    if op == MOP_CALL_IND { return "call_ind" }
    if op == MOP_CALL_EXT { return "call_ext" }
    if op == MOP_SYSCALL { return "syscall" }
    if op == MOP_ATOMIC_LOAD { return "atomic_load" }
    if op == MOP_ATOMIC_STORE { return "atomic_store" }
    if op == MOP_ATOMIC_XADD { return "atomic_xadd" }
    if op == MOP_ATOMIC_XCHG { return "atomic_xchg" }
    if op == MOP_ATOMIC_CAS { return "atomic_cas" }
    if op == MOP_ATOMIC_AND { return "atomic_and" }
    if op == MOP_ATOMIC_OR { return "atomic_or" }
    if op == MOP_ATOMIC_XOR { return "atomic_xor" }
    if op == MOP_FENCE { return "fence" }
    if op == MOP_PAUSE { return "pause" }
    if op == MOP_FIBER_SWAP { return "fiber_swap" }
    if op == MOP_CRC32_U64 { return "crc32_u64" }
    if op == MOP_CRC32_U8 { return "crc32_u8" }
    if op == MOP_AESENC { return "aesenc" }
    if op == MOP_AESENCLAST { return "aesenclast" }
    if op == MOP_AESKEYGEN { return "aeskeygen" }
    if op == MOP_PCLMUL { return "pclmul" }
    if op == MOP_SHA256RNDS2 { return "sha256rnds2" }
    if op == MOP_SHA256MSG1 { return "sha256msg1" }
    if op == MOP_SHA256MSG2 { return "sha256msg2" }
    if op == MOP_CPUID { return "cpuid" }
    if op == MOP_RDTSC { return "rdtsc" }
    if op == MOP_THREAD_PTR { return "thread_ptr" }
    if op == MOP_SET_THREAD_PTR { return "set_thread_ptr" }
    if op == MOP_BLACK_BOX { return "black_box" }
    if op == MOP_VSPLAT { return "vsplat" }
    if op == MOP_VLOAD { return "vload" }
    if op == MOP_VSTORE { return "vstore" }
    if op == MOP_VADD { return "vadd" }
    if op == MOP_VSUB { return "vsub" }
    if op == MOP_VMUL { return "vmul" }
    if op == MOP_VDIV { return "vdiv" }
    if op == MOP_VFMA { return "vfma" }
    if op == MOP_VMIN { return "vmin" }
    if op == MOP_VMAX { return "vmax" }
    if op == MOP_VSQRT { return "vsqrt" }
    if op == MOP_VABS { return "vabs" }
    if op == MOP_VAND { return "vand" }
    if op == MOP_VOR { return "vor" }
    if op == MOP_VXOR { return "vxor" }
    if op == MOP_VCMP { return "vcmp" }
    if op == MOP_VBLEND { return "vblend" }
    if op == MOP_VMOVEMASK { return "vmovemask" }
    if op == MOP_VSHUF { return "vshuf" }
    if op == MOP_VMADDUBSW { return "vmaddubsw" }
    if op == MOP_VMADDWD { return "vmaddwd" }
    if op == MOP_VPACK { return "vpack" }
    if op == MOP_VWIDEN { return "vwiden" }
    if op == MOP_VEXTRACT { return "vextract" }
    if op == MOP_VINSERT { return "vinsert" }
    if op == MOP_VREDUCE { return "vreduce" }
    if op == MOP_VSHR { return "vshr" }
    if op == MOP_VSHL { return "vshl" }
    "op?"
}

/// Returns `true` if `op` terminates a basic block.
@inline
pub fn mir_is_terminator(op: i64) -> bool {
    op >= MOP_JMP && op <= MOP_UNREACHABLE
}

/// Returns `true` if `op` has observable side effects or may trap/synchronize
/// (must not be silently dropped by DCE or hoisted speculatively).
pub fn mir_has_side_effects(op: i64) -> bool {
    if op < 80 { return op >= MOP_SDIV && op <= MOP_UREM }
    if op < 90 { return op == MOP_STORE || op == MOP_STORE_IDX || (op >= MOP_MEMCPY && op <= MOP_PREFETCH) }
    if op < 110 { return (op >= MOP_JMP && op <= MOP_UNREACHABLE) || (op >= MOP_CALL && op <= MOP_CALL_EXT) }
    if op < 140 { return op <= MOP_FIBER_SWAP || (op >= MOP_CPUID && op <= MOP_BLACK_BOX) }
    op == MOP_VSTORE || op == MOP_VDIV
}

/// Returns a 4-bit mask describing which operand fields of `op` hold vreg IDs
/// (when non-negative):
///   bit 0 (1): `in_a` is a vreg
///   bit 1 (2): `in_b` is a vreg
///   bit 2 (4): `in_c` is a vreg
///   bit 3 (8): `aux` holds vregs (`aux_b` for `MOP_PHI`, `aux_a` for calls/syscalls)
@inline
pub fn mir_op_vreg_mask(op: i64) -> i64 {
    if op < 10 {
        if op == MOP_COPY { return 1 }
        if op == MOP_PHI { return 8 }
        return 0
    }
    if op < 50 {
        if op <= MOP_ASHR { return 3 }
        if op <= MOP_BSWAP { return 1 }
        if op == MOP_SELECT { return 7 }
        return 3
    }
    if op < 80 {
        if op <= MOP_FDIV { return 3 }
        if op <= MOP_FABS { return 1 }
        if op <= MOP_FMAX { return 3 }
        if op == MOP_FFMA { return 7 }
        if op == MOP_FCMP { return 3 }
        return 1
    }
    if op < 90 {
        if op == MOP_LOAD || op == MOP_PREFETCH { return 1 }
        if op == MOP_STORE || op == MOP_LOAD_IDX || op == MOP_LEA { return 3 }
        return 7
    }
    if op < 110 {
        if op == MOP_BR_ICMP || op == MOP_RET { return 3 }
        if op == MOP_BR { return 1 }
        if op == MOP_CALL || op == MOP_CALL_EXT { return 10 }
        if op == MOP_CALL_IND { return 11 }
        if op == MOP_TAILCALL { return 8 }
        if op == MOP_TAILCALL_IND { return 9 }
        return 0
    }
    if op < 140 {
        if op == MOP_SYSCALL { return 9 }
        if op == MOP_ATOMIC_LOAD || op == MOP_AESKEYGEN || op == MOP_SET_THREAD_PTR || op == MOP_BLACK_BOX { return 1 }
        if op == MOP_ATOMIC_CAS || op == MOP_SHA256RNDS2 || op == MOP_CPUID { return 7 }
        if op == MOP_FENCE || op == MOP_PAUSE || op == MOP_RDTSC || op == MOP_THREAD_PTR { return 0 }
        return 3
    }
    if op == MOP_VFMA || op == MOP_VBLEND { return 7 }
    if op == MOP_VSPLAT || op == MOP_VLOAD || op == MOP_VSQRT || op == MOP_VABS ||
       op == MOP_VMOVEMASK || op == MOP_VWIDEN || op == MOP_VEXTRACT || op == MOP_VREDUCE
    {
        return 1
    }
    3
}

/// Builds a 256-byte opcode info table for O(1) branchless lookup in hot loops:
///   bits 0..3 (& 15): `mir_op_vreg_mask(op)`
///   bit  4    (& 16): `mir_has_side_effects(op)`
///   bit  5    (& 32): `mir_is_terminator(op)`
pub fn mir_op_mask_table() -> Bytes {
    var tbl = Bytes.zeroed(256)
    var op: i64 = 0
    while op < 256 {
        var b = mir_op_vreg_mask(op)
        if mir_has_side_effects(op) { b = b | 16 }
        if mir_is_terminator(op) { b = b | 32 }
        tbl[op] = b
        op += 1
    }
    tbl
}

// ===========================================================================
// 4. Flat-SoA `MirMod` Representation
// ===========================================================================

pub struct MirMod {
    // Functions
    pub fn_names: StrVec,
    pub fn_name_map: StrMap,
    pub fn_flags: Vec[i64],
    pub fn_nparams: Vec[i64],
    pub fn_ret_ty: Vec[i64],
    pub fn_entry_bb: Vec[i64],
    pub fn_bb_first: Vec[i64],
    pub fn_bb_last: Vec[i64],
    pub fn_bb_count: Vec[i64],
    pub fn_vreg_count: Vec[i64],
    pub fn_frame_size: Vec[i64],
    pub fn_param_vregs_start: Vec[i64],
    pub fn_param_vregs: Vec[i64],

    // Basic Blocks (module-wide IDs, doubly-linked per function)
    pub bb_first: Vec[i64],
    pub bb_last: Vec[i64],
    pub bb_fn: Vec[i64],
    pub bb_fn_prev: Vec[i64],
    pub bb_fn_next: Vec[i64],
    pub bb_dead: Vec[i64],
    pub bb_loop_depth: Vec[i64],

    // Instructions (module-wide IDs, intrusive doubly-linked list per BB)
    pub in_op: Vec[i64],
    pub in_ty: Vec[i64],
    pub in_sub: Vec[i64],
    pub in_dst: Vec[i64],
    pub in_a: Vec[i64],
    pub in_b: Vec[i64],
    pub in_c: Vec[i64],
    pub in_imm: Vec[i64],
    pub in_bb: Vec[i64],
    pub in_prev: Vec[i64],
    pub in_next: Vec[i64],
    pub in_dead: Vec[i64],
    pub in_aux_start: Vec[i64],
    pub in_aux_len: Vec[i64],

    // Aux pools (calls/syscalls: aux_a=arg vregs; phis: aux_a=pred_bb, aux_b=val_vreg)
    pub aux_a: Vec[i64],
    pub aux_b: Vec[i64],

    // Virtual Registers (module-wide unique IDs 0..V-1)
    pub vreg_ty: Vec[i64],
    pub vreg_def: Vec[i64],

    // Read-only data pool with deduplicated string interning
    pub rodata: Bytes,
    pub ro_offs: Vec[i64],
    pub ro_lens: Vec[i64],
    pub ro_str_map: StrMap,
    pub ro_cold_split: i64,
    pub bt_anchor_ro_id: i64,

    // Globals
    pub glob_names: StrVec,
    pub glob_name_map: StrMap,
    pub glob_sizes: Vec[i64],
    pub glob_init_i64: Vec[i64],
    pub glob_ro_id: Vec[i64],

    // External symbols & native libraries
    pub ext_syms: StrVec,
    pub ext_sym_map: StrMap,
    pub link_libs: StrVec,
    pub target_arch: i64,
}

impl MirMod {
    pub fn __drop(mut self) {
        let _fn_names = mir_take_strings(take self.fn_names)
        let _fn_name_map = mir_take_strmap(take self.fn_name_map)
        let _fn_flags = mir_take_vec(take self.fn_flags)
        let _fn_nparams = mir_take_vec(take self.fn_nparams)
        let _fn_ret_ty = mir_take_vec(take self.fn_ret_ty)
        let _fn_entry_bb = mir_take_vec(take self.fn_entry_bb)
        let _fn_bb_first = mir_take_vec(take self.fn_bb_first)
        let _fn_bb_last = mir_take_vec(take self.fn_bb_last)
        let _fn_bb_count = mir_take_vec(take self.fn_bb_count)
        let _fn_vreg_count = mir_take_vec(take self.fn_vreg_count)
        let _fn_frame_size = mir_take_vec(take self.fn_frame_size)
        let _fn_param_vregs_start = mir_take_vec(take self.fn_param_vregs_start)
        let _fn_param_vregs = mir_take_vec(take self.fn_param_vregs)
        let _bb_first = mir_take_vec(take self.bb_first)
        let _bb_last = mir_take_vec(take self.bb_last)
        let _bb_fn = mir_take_vec(take self.bb_fn)
        let _bb_fn_prev = mir_take_vec(take self.bb_fn_prev)
        let _bb_fn_next = mir_take_vec(take self.bb_fn_next)
        let _bb_dead = mir_take_vec(take self.bb_dead)
        let _bb_loop_depth = mir_take_vec(take self.bb_loop_depth)
        let _in_op = mir_take_vec(take self.in_op)
        let _in_ty = mir_take_vec(take self.in_ty)
        let _in_sub = mir_take_vec(take self.in_sub)
        let _in_dst = mir_take_vec(take self.in_dst)
        let _in_a = mir_take_vec(take self.in_a)
        let _in_b = mir_take_vec(take self.in_b)
        let _in_c = mir_take_vec(take self.in_c)
        let _in_imm = mir_take_vec(take self.in_imm)
        let _in_bb = mir_take_vec(take self.in_bb)
        let _in_prev = mir_take_vec(take self.in_prev)
        let _in_next = mir_take_vec(take self.in_next)
        let _in_dead = mir_take_vec(take self.in_dead)
        let _in_aux_start = mir_take_vec(take self.in_aux_start)
        let _in_aux_len = mir_take_vec(take self.in_aux_len)
        let _aux_a = mir_take_vec(take self.aux_a)
        let _aux_b = mir_take_vec(take self.aux_b)
        let _vreg_ty = mir_take_vec(take self.vreg_ty)
        let _vreg_def = mir_take_vec(take self.vreg_def)
        let _rodata = mir_take_bytes(take self.rodata)
        let _ro_offs = mir_take_vec(take self.ro_offs)
        let _ro_lens = mir_take_vec(take self.ro_lens)
        let _ro_str_map = mir_take_strmap(take self.ro_str_map)
        let _glob_names = mir_take_strings(take self.glob_names)
        let _glob_name_map = mir_take_strmap(take self.glob_name_map)
        let _glob_sizes = mir_take_vec(take self.glob_sizes)
        let _glob_init_i64 = mir_take_vec(take self.glob_init_i64)
        let _glob_ro_id = mir_take_vec(take self.glob_ro_id)
        let _ext_syms = mir_take_strings(take self.ext_syms)
        let _ext_sym_map = mir_take_strmap(take self.ext_sym_map)
        let _link_libs = mir_take_strings(take self.link_libs)
    }
}

// Collection fields do not get implicit destructors in the bootstrap compiler.
// Move them into named owned locals so normal scope exit releases their storage.
// The collection must come from a dying owner, never from a borrowed field.
@inline
pub fn mir_take_vec(take v: Vec[i64]) -> Vec[i64] { v }
pub fn mir_take_map(take m: HashMap) -> HashMap { m }
fn mir_take_strings(take v: StrVec) -> StrVec { v }
fn mir_take_strmap(take m: StrMap) -> StrMap { m }
fn mir_take_bytes(take b: Bytes) -> Bytes { b }

/// Creates a new empty MIR module.
pub fn mir_new() -> MirMod {
    MirMod {
        fn_names: StrVec.with_capacity(32),
        fn_name_map: StrMap.with_capacity(32),
        fn_flags: Vec[i64].with_capacity(32),
        fn_nparams: Vec[i64].with_capacity(32),
        fn_ret_ty: Vec[i64].with_capacity(32),
        fn_entry_bb: Vec[i64].with_capacity(32),
        fn_bb_first: Vec[i64].with_capacity(32),
        fn_bb_last: Vec[i64].with_capacity(32),
        fn_bb_count: Vec[i64].with_capacity(32),
        fn_vreg_count: Vec[i64].with_capacity(32),
        fn_frame_size: Vec[i64].with_capacity(32),
        fn_param_vregs_start: Vec[i64].with_capacity(32),
        fn_param_vregs: Vec[i64].with_capacity(64),

        bb_first: Vec[i64].with_capacity(128),
        bb_last: Vec[i64].with_capacity(128),
        bb_fn: Vec[i64].with_capacity(128),
        bb_fn_prev: Vec[i64].with_capacity(128),
        bb_fn_next: Vec[i64].with_capacity(128),
        bb_dead: Vec[i64].with_capacity(128),
        bb_loop_depth: Vec[i64].with_capacity(128),

        in_op: Vec[i64].with_capacity(512),
        in_ty: Vec[i64].with_capacity(512),
        in_sub: Vec[i64].with_capacity(512),
        in_dst: Vec[i64].with_capacity(512),
        in_a: Vec[i64].with_capacity(512),
        in_b: Vec[i64].with_capacity(512),
        in_c: Vec[i64].with_capacity(512),
        in_imm: Vec[i64].with_capacity(512),
        in_bb: Vec[i64].with_capacity(512),
        in_prev: Vec[i64].with_capacity(512),
        in_next: Vec[i64].with_capacity(512),
        in_dead: Vec[i64].with_capacity(512),
        in_aux_start: Vec[i64].with_capacity(512),
        in_aux_len: Vec[i64].with_capacity(512),

        aux_a: Vec[i64].with_capacity(256),
        aux_b: Vec[i64].with_capacity(256),

        vreg_ty: Vec[i64].with_capacity(512),
        vreg_def: Vec[i64].with_capacity(512),

        rodata: Bytes.with_capacity(1024),
        ro_offs: Vec[i64].with_capacity(64),
        ro_lens: Vec[i64].with_capacity(64),
        ro_str_map: StrMap.with_capacity(64),
        ro_cold_split: -1,
        bt_anchor_ro_id: -1,

        glob_names: StrVec.with_capacity(32),
        glob_name_map: StrMap.with_capacity(32),
        glob_sizes: Vec[i64].with_capacity(32),
        glob_init_i64: Vec[i64].with_capacity(32),
        glob_ro_id: Vec[i64].with_capacity(32),

        ext_syms: StrVec.with_capacity(32),
        ext_sym_map: StrMap.with_capacity(32),
        link_libs: StrVec.new(),
        target_arch: MIR_ARCH_X64,
    }
}

/// Zero-allocation placeholder `MirMod` (all pools empty) for parallel shard slots.
pub fn mir_empty_stub() -> MirMod {
    MirMod {
        fn_names: StrVec.new(),
        fn_name_map: StrMap.new(),
        fn_flags: Vec[i64].new(),
        fn_nparams: Vec[i64].new(),
        fn_ret_ty: Vec[i64].new(),
        fn_entry_bb: Vec[i64].new(),
        fn_bb_first: Vec[i64].new(),
        fn_bb_last: Vec[i64].new(),
        fn_bb_count: Vec[i64].new(),
        fn_vreg_count: Vec[i64].new(),
        fn_frame_size: Vec[i64].new(),
        fn_param_vregs_start: Vec[i64].new(),
        fn_param_vregs: Vec[i64].new(),

        bb_first: Vec[i64].new(),
        bb_last: Vec[i64].new(),
        bb_fn: Vec[i64].new(),
        bb_fn_prev: Vec[i64].new(),
        bb_fn_next: Vec[i64].new(),
        bb_dead: Vec[i64].new(),
        bb_loop_depth: Vec[i64].new(),

        in_op: Vec[i64].new(),
        in_ty: Vec[i64].new(),
        in_sub: Vec[i64].new(),
        in_dst: Vec[i64].new(),
        in_a: Vec[i64].new(),
        in_b: Vec[i64].new(),
        in_c: Vec[i64].new(),
        in_imm: Vec[i64].new(),
        in_bb: Vec[i64].new(),
        in_prev: Vec[i64].new(),
        in_next: Vec[i64].new(),
        in_dead: Vec[i64].new(),
        in_aux_start: Vec[i64].new(),
        in_aux_len: Vec[i64].new(),

        aux_a: Vec[i64].new(),
        aux_b: Vec[i64].new(),

        vreg_ty: Vec[i64].new(),
        vreg_def: Vec[i64].new(),

        rodata: Bytes.new(),
        ro_offs: Vec[i64].new(),
        ro_lens: Vec[i64].new(),
        ro_str_map: StrMap.new(),
        ro_cold_split: -1,
        bt_anchor_ro_id: -1,

        glob_names: StrVec.new(),
        glob_name_map: StrMap.new(),
        glob_sizes: Vec[i64].new(),
        glob_init_i64: Vec[i64].new(),
        glob_ro_id: Vec[i64].new(),

        ext_syms: StrVec.new(),
        ext_sym_map: StrMap.new(),
        link_libs: StrVec.new(),
        target_arch: MIR_ARCH_X64,
    }
}

// ===========================================================================
// 5. Module Builder & Mutator API
// ===========================================================================

/// Interns a NUL-terminated UTF-8 string into `m.rodata` (deduplicated).
/// Returns its `ro_id`. `m.ro_lens[ro_id]` stores the byte length excluding NUL.
pub fn mir_intern_str(mut m: MirMod, s: str) -> i64 {
    if m.ro_str_map.contains(s) {
        return m.ro_str_map.get_or(s, -1)
    }
    let ro_id = m.ro_offs.len()
    let off = m.rodata.len()
    let slen = str.len(s)
    m.rodata.push_str(s)
    m.rodata.push(0)
    m.ro_offs.push(off)
    m.ro_lens.push(slen)
    m.ro_str_map.insert(s, ro_id)
    ro_id
}

/// Appends a dedicated NUL-terminated UTF-8 string into `m.rodata` without
/// inserting it into `m.ro_str_map`, so user literals can never alias it.
pub fn mir_intern_str_unique(mut m: MirMod, s: str) -> i64 {
    let ro_id = m.ro_offs.len()
    let off = m.rodata.len()
    let slen = str.len(s)
    m.rodata.push_str(s)
    m.rodata.push(0)
    m.ro_offs.push(off)
    m.ro_lens.push(slen)
    ro_id
}

/// Zero-allocation NUL-terminated rodata interning from a `Bytes` slice using a
/// caller-owned open-addressed hash table (`ht` holds `ro_id + 1`, `ht_hash[ro_id]`
/// holds `slice_hash`). Used by `mir_lower_module_sharded` finalize to avoid
/// allocating thousands of temporary heap strings during shard rodata merging.
pub fn mir_intern_ro_slice_fast(
    mut m: MirMod,
    buf: Bytes,
    off: i64,
    len: i64,
    mut ht: Vec[i64],
    mut ro_hashes: Vec[i64]
) -> i64 {
    let h = buf.slice_hash(off, len)
    var mask = ht.len() - 1
    var slot = h & mask
    while true {
        let ent = ht[slot]
        if ent == 0 { break }
        let rid = ent - 1
        if ro_hashes[rid] == h && m.ro_lens[rid] == len && m.rodata.slice_eq(m.ro_offs[rid], len, buf, off) {
            return rid
        }
        slot = (slot + 1) & mask
    }
    let ro_id = m.ro_offs.len()
    let dst_off = m.rodata.len()
    m.rodata.push_bytes_slice(buf, off, len)
    m.rodata.push(0)
    m.ro_offs.push(dst_off)
    m.ro_lens.push(len)
    ro_hashes.push(h)
    ht[slot] = ro_id + 1
    if (ro_id + 1) * 2 >= ht.len() {
        let new_cap = ht.len() * 2
        let new_mask = new_cap - 1
        var nht = Vec[i64].zeroed(new_cap)
        var i: i64 = 0
        let n = ro_hashes.len()
        while i < n {
            if i == m.bt_anchor_ro_id {
                i += 1
                continue
            }
            var ns = ro_hashes[i] & new_mask
            while nht[ns] != 0 { ns = (ns + 1) & new_mask }
            nht[ns] = i + 1
            i += 1
        }
        ht.clear()
        ht.reserve(new_cap)
        i = 0
        while i < new_cap { ht.push(nht[i]); i += 1 }
    }
    ro_id
}

/// Appends raw immutable bytes into `m.rodata` and returns its `ro_id`.
pub fn mir_intern_bytes(mut m: MirMod, b: Bytes) -> i64 {
    let ro_id = m.ro_offs.len()
    let off = m.rodata.len()
    let blen = b.len()
    m.rodata.push_bytes(b)
    m.ro_offs.push(off)
    m.ro_lens.push(blen)
    ro_id
}

fn mir_ro_is_trap_loc(buf: Bytes, off: i64, len: i64) -> bool {
    if len < 14 || len > 512 { return false }
    let view = str.slice_from_bytes(buf).slice(off, off + len)
    view.find(".grace:") >= 0 && view.find(" | ") >= 0
}

/// Packs hot `.rodata` (normal strings & small literals) at the start of `m.rodata`,
/// followed by page-aligned cold trap location strings, followed by large blobs (>= 4 KiB)
/// at the very end so cold assets & panic lines are never faulted into RSS at startup.
pub fn mir_pack_cold_rodata(mut m: MirMod) {
    let n = m.ro_offs.len()
    if n == 0 || m.rodata.len() < 16384 { return }
    var tiers = Vec[i64].with_capacity(n)
    var has_cold = false
    var i: i64 = 0
    while i < n {
        let len = m.ro_lens[i]
        let off = m.ro_offs[i]
        let tier = if len >= 4096 { 2 }
                   else if mir_ro_is_trap_loc(m.rodata, off, len) { 1 }
                   else { 0 }
        if tier != 0 { has_cold = true }
        tiers.push(tier)
        i += 1
    }
    if !has_cold { return }

    let old_ro = m.rodata
    let old_len = old_ro.len()
    var new_ro = Bytes.with_capacity(old_len + 8192)
    var new_offs = Vec[i64].zeroed(n)
    var tier: i64 = 0
    var cold_split: i64 = -1
    while tier < 3 {
        if tier == 1 {
            while (new_ro.len() & 31) != 0 { new_ro.push(0) }
            cold_split = new_ro.len()
        }
        if tier > 0 && new_ro.len() > 0 {
            let rem = new_ro.len() & 4095
            if rem != 0 {
                var p: i64 = 0
                let pad = 4096 - rem
                while p < pad { new_ro.push(0); p += 1 }
            }
        }
        i = 0
        while i < n {
            if tiers[i] == tier {
                let off = m.ro_offs[i]
                let len = m.ro_lens[i]
                // Preserve alignment for multi-byte entries (>= 8B) that were aligned
                if len >= 16 && (off & 15) == 0 {
                    while (new_ro.len() & 15) != 0 { new_ro.push(0) }
                } else if len >= 8 && (off & 7) == 0 {
                    while (new_ro.len() & 7) != 0 { new_ro.push(0) }
                }
                let dst = new_ro.len()
                new_offs[i] = dst
                // Copy payload + trailing NUL (all mir_intern_* append 1 NUL byte)
                var copy_n = len
                if off + len < old_len && old_ro[off + len] == 0 {
                    copy_n = len + 1
                }
                if copy_n > 0 {
                    new_ro.push_bytes_slice(old_ro, off, copy_n)
                }
                if copy_n == len {
                    new_ro.push(0)
                }
            }
            i += 1
        }
        tier += 1
    }
    m.rodata = take new_ro
    m.ro_cold_split = cold_split
    i = 0
    while i < n {
        m.ro_offs[i] = new_offs[i]
        i += 1
    }
}

/// Adds a global variable (zero or integer initialized); deduplicates by name.
pub fn mir_add_global(mut m: MirMod, name: str, size: i64, init_i64: i64) -> i64 {
    if m.glob_name_map.contains(name) {
        return m.glob_name_map.get_or(name, -1)
    }
    let gid = m.glob_names.len()
    m.glob_names.push(name)
    m.glob_name_map.insert(name, gid)
    m.glob_sizes.push(size)
    m.glob_init_i64.push(init_i64)
    m.glob_ro_id.push(-1)
    gid
}

/// Adds a global variable initialized from a `rodata` entry (`ro_id`).
pub fn mir_add_global_ro(mut m: MirMod, name: str, size: i64, ro_id: i64) -> i64 {
    if m.glob_name_map.contains(name) {
        return m.glob_name_map.get_or(name, -1)
    }
    let gid = m.glob_names.len()
    m.glob_names.push(name)
    m.glob_name_map.insert(name, gid)
    m.glob_sizes.push(size)
    m.glob_init_i64.push(0)
    m.glob_ro_id.push(ro_id)
    gid
}

/// Interns an external symbol name (e.g., `extern "C"` / `dlopen`) and returns its ID.
pub fn mir_add_link_lib(mut m: MirMod, lib: str) {
    if str.len(lib) == 0 { return }
    var i: i64 = 0
    while i < m.link_libs.len() {
        if str.eq(m.link_libs.get(i), lib) { return }
        i += 1
    }
    m.link_libs.push(lib)
}

pub fn mir_add_ext_sym(mut m: MirMod, name: str) -> i64 {
    if m.ext_sym_map.contains(name) {
        return m.ext_sym_map.get_or(name, -1)
    }
    let eid = m.ext_syms.len()
    m.ext_syms.push(name)
    m.ext_sym_map.insert(name, eid)
    eid
}

/// Declares a function in the MIR module and returns its `fn_id`.
pub fn mir_add_fn(mut m: MirMod, name: str, nparams: i64, ret_ty: i64, flags: i64) -> i64 {
    let fid = m.fn_names.len()
    m.fn_names.push(name)
    m.fn_name_map.insert(name, fid)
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

/// Looks up a function ID by name, or returns `-1` if not found.
pub fn mir_find_fn(m: MirMod, name: str) -> i64 {
    m.fn_name_map.get_or(name, -1)
}

/// Records the SSA vreg for parameter `idx` of function `fid`.
pub fn mir_set_param_vreg(mut m: MirMod, fid: i64, idx: i64, vreg: i64) {
    if fid < 0 || fid >= m.fn_nparams.len() { return }
    if idx < 0 || idx >= m.fn_nparams[fid] { return }
    let base = m.fn_param_vregs_start[fid]
    m.fn_param_vregs[base + idx] = vreg
}

/// Appends a new basic block to function `fid` and returns its `bb_id`.
/// The first block added to `fid` automatically becomes `fn_entry_bb[fid]`.
pub fn mir_add_bb(mut m: MirMod, fid: i64) -> i64 {
    let bbid = m.bb_first.len()
    let prev_last = m.fn_bb_last[fid]
    m.bb_first.push(-1)
    m.bb_last.push(-1)
    m.bb_fn.push(fid)
    m.bb_fn_prev.push(prev_last)
    m.bb_fn_next.push(-1)
    m.bb_dead.push(0)
    m.bb_loop_depth.push(0)
    if prev_last >= 0 {
        m.bb_fn_next[prev_last] = bbid
    } else {
        m.fn_bb_first[fid] = bbid
    }
    m.fn_bb_last[fid] = bbid
    m.fn_bb_count[fid] = m.fn_bb_count[fid] + 1
    if m.fn_entry_bb[fid] < 0 {
        m.fn_entry_bb[fid] = bbid
    }
    bbid
}

/// Marks a basic block dead and removes all its instructions.
pub fn mir_mark_bb_dead(mut m: MirMod, bb: i64) {
    if bb < 0 || bb >= m.bb_dead.len() || m.bb_dead[bb] != 0 { return }
    var cur = m.bb_first[bb]
    while cur >= 0 {
        let nxt = m.in_next[cur]
        mir_remove_inst(mut m, cur)
        cur = nxt
    }
    m.bb_dead[bb] = 1
}

/// Allocates a new module-wide unique virtual register of type `ty`.
pub fn mir_new_vreg(mut m: MirMod, ty: i64) -> i64 {
    let v = m.vreg_ty.len()
    m.vreg_ty.push(ty)
    m.vreg_def.push(-1)
    v
}

// Internal: allocate an unlinked instruction record.
fn mir_alloc_inst(mut m: MirMod, op: i64, ty: i64, sub: i64, dst: i64, a: i64, b: i64, c: i64, imm: i64) -> i64 {
    let iid = m.in_op.len()
    m.in_op.push(op)
    m.in_ty.push(ty)
    m.in_sub.push(sub)
    m.in_dst.push(dst)
    m.in_a.push(a)
    m.in_b.push(b)
    m.in_c.push(c)
    m.in_imm.push(imm)
    m.in_bb.push(-1)
    m.in_prev.push(-1)
    m.in_next.push(-1)
    m.in_dead.push(0)
    m.in_aux_start.push(0)
    m.in_aux_len.push(0)
    if dst >= 0 && dst < m.vreg_def.len() {
        m.vreg_def[dst] = iid
    }
    iid
}

// Internal: record MOP_ARG destination in fn_param_vregs and track fn_vreg_count.
fn mir_note_inst_in_bb(mut m: MirMod, bb: i64, iid: i64) {
    let fid = m.bb_fn[bb]
    if fid < 0 || fid >= m.fn_nparams.len() { return }
    let dst = m.in_dst[iid]
    if dst >= 0 {
        m.fn_vreg_count[fid] = m.fn_vreg_count[fid] + 1
    }
    let op = m.in_op[iid]
    if op == MOP_ARG && dst >= 0 {
        let idx = m.in_imm[iid]
        if idx >= 0 && idx < m.fn_nparams[fid] {
            m.fn_param_vregs[m.fn_param_vregs_start[fid] + idx] = dst
        }
    } else if (op == MOP_COPY && m.in_sub[iid] != 0) || (op == MOP_BR && m.in_sub[iid] == MH_ASSUME) {
        m.fn_flags[fid] |= MF_HAS_HINTS
    }
}

// Internal: append instruction at the end of `bb`.
fn mir_link_end(mut m: MirMod, bb: i64, iid: i64) {
    let last = m.bb_last[bb]
    m.in_bb[iid] = bb
    m.in_prev[iid] = last
    m.in_next[iid] = -1
    if last >= 0 {
        m.in_next[last] = iid
    } else {
        m.bb_first[bb] = iid
    }
    m.bb_last[bb] = iid
    mir_note_inst_in_bb(mut m, bb, iid)
}

// Internal: prepend instruction at the very front of `bb`.
fn mir_link_front(mut m: MirMod, bb: i64, iid: i64) {
    let first = m.bb_first[bb]
    m.in_bb[iid] = bb
    m.in_prev[iid] = -1
    m.in_next[iid] = first
    if first >= 0 {
        m.in_prev[first] = iid
    } else {
        m.bb_last[bb] = iid
    }
    m.bb_first[bb] = iid
    mir_note_inst_in_bb(mut m, bb, iid)
}

// Internal: link instruction immediately before `before_inst`.
fn mir_link_before(mut m: MirMod, before_inst: i64, iid: i64) {
    let bb = m.in_bb[before_inst]
    let prev = m.in_prev[before_inst]
    m.in_bb[iid] = bb
    m.in_prev[iid] = prev
    m.in_next[iid] = before_inst
    m.in_prev[before_inst] = iid
    if prev >= 0 {
        m.in_next[prev] = iid
    } else {
        m.bb_first[bb] = iid
    }
    mir_note_inst_in_bb(mut m, bb, iid)
}

// Internal: link instruction immediately after `after_inst`.
fn mir_link_after(mut m: MirMod, after_inst: i64, iid: i64) {
    let bb = m.in_bb[after_inst]
    let next = m.in_next[after_inst]
    m.in_bb[iid] = bb
    m.in_prev[iid] = after_inst
    m.in_next[iid] = next
    m.in_next[after_inst] = iid
    if next >= 0 {
        m.in_prev[next] = iid
    } else {
        m.bb_last[bb] = iid
    }
    mir_note_inst_in_bb(mut m, bb, iid)
}

/// Appends an instruction to the end of basic block `bb` and returns its `iid`.
pub fn mir_emit(mut m: MirMod, bb: i64, op: i64, ty: i64, sub: i64, dst: i64, a: i64, b: i64, c: i64, imm: i64) -> i64 {
    let iid = mir_alloc_inst(mut m, op, ty, sub, dst, a, b, c, imm)
    mir_link_end(mut m, bb, iid)
    iid
}

/// Emits an instruction immediately before `before_inst` in the same basic block.
pub fn mir_emit_before(mut m: MirMod, before_inst: i64, op: i64, ty: i64, sub: i64, dst: i64, a: i64, b: i64, c: i64, imm: i64) -> i64 {
    let iid = mir_alloc_inst(mut m, op, ty, sub, dst, a, b, c, imm)
    mir_link_before(mut m, before_inst, iid)
    iid
}

/// Emits an instruction immediately after `after_inst` in the same basic block.
pub fn mir_emit_after(mut m: MirMod, after_inst: i64, op: i64, ty: i64, sub: i64, dst: i64, a: i64, b: i64, c: i64, imm: i64) -> i64 {
    let iid = mir_alloc_inst(mut m, op, ty, sub, dst, a, b, c, imm)
    mir_link_after(mut m, after_inst, iid)
    iid
}

/// Emits a call, tailcall, or syscall instruction (`MOP_CALL*`, `MOP_TAILCALL*`, `MOP_SYSCALL`)
/// with variable-length argument vregs copied into `m.aux_a`.
pub fn mir_emit_call(mut m: MirMod, bb: i64, op: i64, ty: i64, dst: i64, a: i64, imm: i64, args: Vec[i64]) -> i64 {
    let iid = mir_alloc_inst(mut m, op, ty, 0, dst, a, -1, -1, imm)
    let start = m.aux_a.len()
    let n = args.len()
    var i: i64 = 0
    while i < n {
        m.aux_a.push(args[i])
        m.aux_b.push(0)
        i += 1
    }
    m.in_aux_start[iid] = start
    m.in_aux_len[iid] = n
    mir_link_end(mut m, bb, iid)
    if (op == MOP_CALL || op == MOP_TAILCALL) && imm >= 0 && imm == m.bb_fn[bb] {
        m.fn_flags[imm] = m.fn_flags[imm] | MF_SELF_REC
    }
    iid
}

// Internal: link a `MOP_PHI` right after any existing leading `MOP_PHI`s in `bb`.
fn mir_link_phi(mut m: MirMod, bb: i64, iid: i64) {
    let first = m.bb_first[bb]
    if first < 0 || m.in_op[first] != MOP_PHI {
        mir_link_front(mut m, bb, iid)
        return
    }
    var last_phi = first
    var nxt = m.in_next[last_phi]
    while nxt >= 0 && m.in_op[nxt] == MOP_PHI {
        last_phi = nxt
        nxt = m.in_next[last_phi]
    }
    mir_link_after(mut m, last_phi, iid)
}

/// Emits a `MOP_PHI` instruction at the start of `bb` (preserving leading-PHI order).
/// `bbs` and `vals` hold parallel `(pred_bb, incoming_vreg)` pairs.
pub fn mir_emit_phi(mut m: MirMod, bb: i64, ty: i64, dst: i64, bbs: Vec[i64], vals: Vec[i64]) -> i64 {
    let iid = mir_alloc_inst(mut m, MOP_PHI, ty, 0, dst, -1, -1, -1, 0)
    let n = if bbs.len() < vals.len() { bbs.len() } else { vals.len() }
    let start = m.aux_a.len()
    var i: i64 = 0
    while i < n {
        m.aux_a.push(bbs[i])
        m.aux_b.push(vals[i])
        i += 1
    }
    m.in_aux_start[iid] = start
    m.in_aux_len[iid] = n
    mir_link_phi(mut m, bb, iid)
    iid
}

/// Unlinks instruction `iid` cleanly from its basic block and marks `in_dead[iid] = 1`.
pub fn mir_remove_inst(mut m: MirMod, iid: i64) {
    if iid < 0 || iid >= m.in_op.len() || m.in_dead[iid] != 0 { return }
    let bb = m.in_bb[iid]
    let prev = m.in_prev[iid]
    let next = m.in_next[iid]
    if prev >= 0 {
        m.in_next[prev] = next
    } else if bb >= 0 {
        m.bb_first[bb] = next
    }
    if next >= 0 {
        m.in_prev[next] = prev
    } else if bb >= 0 {
        m.bb_last[bb] = prev
    }
    m.in_prev[iid] = -1
    m.in_next[iid] = -1
    m.in_dead[iid] = 1
    let dst = m.in_dst[iid]
    if dst >= 0 && dst < m.vreg_def.len() && m.vreg_def[dst] == iid {
        m.vreg_def[dst] = -1
    }
}

/// Replaces every use of virtual register `old_v` with `new_v` across all live
/// instructions of function `fid`.
pub fn mir_replace_all_uses(mut m: MirMod, fid: i64, old_v: i64, new_v: i64) {
    if old_v == new_v || old_v < 0 { return }
    var bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 {
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let mask = mir_op_vreg_mask(op)
                if (mask & 1) != 0 && m.in_a[iid] == old_v { m.in_a[iid] = new_v }
                if (mask & 2) != 0 && m.in_b[iid] == old_v { m.in_b[iid] = new_v }
                if (mask & 4) != 0 && m.in_c[iid] == old_v { m.in_c[iid] = new_v }
                if (mask & 8) != 0 {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    if op == MOP_PHI {
                        while k < ln {
                            if m.aux_b[st + k] == old_v { m.aux_b[st + k] = new_v }
                            k += 1
                        }
                    } else {
                        while k < ln {
                            if m.aux_a[st + k] == old_v { m.aux_a[st + k] = new_v }
                            k += 1
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        bb = m.bb_fn_next[bb]
    }
}

// ===========================================================================
// 6. Basic Block Successors & RPO Block Enumeration
// ===========================================================================

/// Returns the number of unique CFG successors of basic block `bb` (0, 1, or 2).
pub fn mir_bb_succ_count(m: MirMod, bb: i64) -> i64 {
    if bb < 0 || bb >= m.bb_last.len() || m.bb_dead[bb] != 0 { return 0 }
    let term = m.bb_last[bb]
    if term < 0 || m.in_dead[term] != 0 { return 0 }
    let op = m.in_op[term]
    if op == MOP_JMP { return 1 }
    if op == MOP_BR {
        let tbb = m.in_b[term]
        let fbb = m.in_c[term]
        if tbb == fbb { return 1 }
        return 2
    }
    if op == MOP_BR_ICMP {
        let imm = m.in_imm[term]
        let tbb = mir_unpack_true_bb(imm)
        let fbb = mir_unpack_false_bb(imm)
        if tbb == fbb { return 1 }
        return 2
    }
    0
}

/// Returns the `idx`-th successor basic block ID of `bb` (or `-1` if out of bounds).
pub fn mir_bb_succ_at(m: MirMod, bb: i64, idx: i64) -> i64 {
    if bb < 0 || bb >= m.bb_last.len() || m.bb_dead[bb] != 0 { return -1 }
    let term = m.bb_last[bb]
    if term < 0 || m.in_dead[term] != 0 { return -1 }
    let op = m.in_op[term]
    if op == MOP_JMP {
        if idx == 0 { return m.in_imm[term] }
        return -1
    }
    if op == MOP_BR {
        if idx == 0 { return m.in_b[term] }
        if idx == 1 && m.in_c[term] != m.in_b[term] { return m.in_c[term] }
        return -1
    }
    if op == MOP_BR_ICMP {
        let imm = m.in_imm[term]
        let tbb = mir_unpack_true_bb(imm)
        let fbb = mir_unpack_false_bb(imm)
        if idx == 0 { return tbb }
        if idx == 1 && fbb != tbb { return fbb }
        return -1
    }
    -1
}

/// Returns the list of unique successor basic block IDs of `bb`.
pub fn mir_bb_succs(m: MirMod, bb: i64) -> Vec[i64] {
    let cnt = mir_bb_succ_count(m, bb)
    var out = Vec[i64].with_capacity(cnt)
    var i: i64 = 0
    while i < cnt {
        out.push(mir_bb_succ_at(m, bb, i))
        i += 1
    }
    out
}

/// Returns all non-dead basic blocks attached to function `fid` in creation order.
pub fn mir_fn_all_bbs(m: MirMod, fid: i64) -> Vec[i64] {
    var out = Vec[i64].with_capacity(m.fn_bb_count[fid])
    var bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 {
            out.push(bb)
        }
        bb = m.bb_fn_next[bb]
    }
    out
}

pub fn mir_branch_hint(m: MirMod, iid: i64) -> i64 {
    if m.in_op[iid] == MOP_BR { return m.in_sub[iid] }
    if m.in_op[iid] == MOP_BR_ICMP && m.in_c[iid] >= 0 { return m.in_c[iid] }
    0
}

/// Returns all live reachable basic blocks of function `fid` in Reverse Postorder (RPO).
/// Visit the cold successor first so that the expected one comes first after
/// reversal. Unannotated branches favor the true successor and loop body.
pub fn mir_fn_bbs(m: MirMod, fid: i64) -> Vec[i64] {
    if fid < 0 || fid >= m.fn_entry_bb.len() {
        return Vec[i64].new()
    }
    let entry = m.fn_entry_bb[fid]
    let total_bbs = m.bb_first.len()
    if entry < 0 || entry >= total_bbs || m.bb_dead[entry] != 0 {
        return Vec[i64].new()
    }

    var visited = HashSet.with_capacity(m.fn_bb_count[fid])
    var stk_bb = Vec[i64].with_capacity(m.fn_bb_count[fid] + 4)
    var stk_si = Vec[i64].with_capacity(m.fn_bb_count[fid] + 4)
    var postorder = Vec[i64].with_capacity(m.fn_bb_count[fid] + 4)

    let _ = visited.insert(entry)
    stk_bb.push(entry)
    stk_si.push(0)

    while stk_bb.len() > 0 {
        let top = stk_bb.len() - 1
        let b = stk_bb[top]
        let si = stk_si[top]
        let scnt = mir_bb_succ_count(m, b)
        if si < scnt {
            stk_si[top] = si + 1
            let cold_true = scnt == 2 && mir_branch_hint(m, m.bb_last[b]) == MH_UNLIKELY
            let s = mir_bb_succ_at(m, b, if cold_true { si } else { scnt - 1 - si })
            if s >= 0 && s < total_bbs && m.bb_dead[s] == 0 && m.bb_fn[s] == fid && visited.insert(s) {
                stk_bb.push(s)
                stk_si.push(0)
            }
        } else {
            let _ = stk_bb.pop()
            let _ = stk_si.pop()
            postorder.push(b)
        }
    }

    let n = postorder.len()
    var rpo = Vec[i64].with_capacity(n)
    var i: i64 = n - 1
    while i >= 0 {
        rpo.push(postorder[i])
        i -= 1
    }
    rpo
}

// ===========================================================================
// 7. CFG, Dominator Tree, Dominance Frontiers & Natural Loops (`MirCfg`)
// ===========================================================================

pub struct MirCfg {
    pub fid: i64,
    pub n_rpo: i64,
    pub rpo: Vec[i64],          // rpo_idx -> bb_id
    pub bb_to_rpo: HashMap,     // bb_id -> rpo_idx, reachable blocks only
    pub rpo_idx: Vec[i64],      // dense compatibility index populated by mir_build_cfg only
    pub pred_start: Vec[i64],   // indexed by rpo_idx
    pub pred_len: Vec[i64],     // indexed by rpo_idx
    pub preds: Vec[i64],        // predecessor rpo_idx values
    pub succ_start: Vec[i64],   // indexed by rpo_idx
    pub succ_len: Vec[i64],     // indexed by rpo_idx
    pub succs: Vec[i64],        // successor rpo_idx values
    pub idom: Vec[i64],         // indexed by rpo_idx -> immediate dominator rpo_idx (idom[0] == 0)
    pub dom_start: Vec[i64],    // indexed by rpo_idx
    pub dom_len: Vec[i64],      // indexed by rpo_idx
    pub dom_ch: Vec[i64],       // dominator tree children (rpo_idx)
    pub dom_pre: Vec[i64],      // dominator subtree interval [dom_pre, dom_end)
    pub dom_end: Vec[i64],
    pub df_start: Vec[i64],     // indexed by rpo_idx
    pub df_len: Vec[i64],       // indexed by rpo_idx
    pub df_nodes: Vec[i64],     // dominance frontier nodes (rpo_idx)
    pub is_loop_hdr: Vec[i64],  // indexed by rpo_idx -> 1 if natural loop header else 0
    pub loop_depth: Vec[i64],   // indexed by rpo_idx -> natural loop nesting depth
    pub loop_hdr: Vec[i64],     // indexed by rpo_idx -> innermost natural loop header rpo_idx (-1 if none)
}

impl MirCfg {
    pub fn __drop(mut self) {
        let _rpo = mir_take_vec(take self.rpo)
        let _bb_to_rpo = mir_take_map(take self.bb_to_rpo)
        let _rpo_idx = mir_take_vec(take self.rpo_idx)
        let _pred_start = mir_take_vec(take self.pred_start)
        let _pred_len = mir_take_vec(take self.pred_len)
        let _preds = mir_take_vec(take self.preds)
        let _succ_start = mir_take_vec(take self.succ_start)
        let _succ_len = mir_take_vec(take self.succ_len)
        let _succs = mir_take_vec(take self.succs)
        let _idom = mir_take_vec(take self.idom)
        let _dom_start = mir_take_vec(take self.dom_start)
        let _dom_len = mir_take_vec(take self.dom_len)
        let _dom_ch = mir_take_vec(take self.dom_ch)
        let _dom_pre = mir_take_vec(take self.dom_pre)
        let _dom_end = mir_take_vec(take self.dom_end)
        let _df_start = mir_take_vec(take self.df_start)
        let _df_len = mir_take_vec(take self.df_len)
        let _df_nodes = mir_take_vec(take self.df_nodes)
        let _is_loop_hdr = mir_take_vec(take self.is_loop_hdr)
        let _loop_depth = mir_take_vec(take self.loop_depth)
        let _loop_hdr = mir_take_vec(take self.loop_hdr)
    }
}

// Cooper-Harvey-Kennedy dominator tree finger intersection in RPO space.
fn chk_intersect(idom: Vec[i64], b1_0: i64, b2_0: i64) -> i64 {
    var f1 = b1_0
    var f2 = b2_0
    while f1 != f2 {
        while f1 > f2 {
            f1 = idom[f1]
        }
        while f2 > f1 {
            f2 = idom[f2]
        }
    }
    f1
}

/// Returns `true` iff block `a_rpo` dominates block `b_rpo` in `cfg`.
@inline
pub fn mir_dominates(cfg: MirCfg, a_rpo: i64, b_rpo: i64) -> bool {
    if a_rpo < 0 || b_rpo < 0 || a_rpo >= cfg.n_rpo || b_rpo >= cfg.n_rpo {
        return false
    }
    let pos = cfg.dom_pre[b_rpo]
    cfg.dom_pre[a_rpo] <= pos && pos < cfg.dom_end[a_rpo]
}

/// Convenience wrapper: returns `true` iff basic block `a_bb` dominates `b_bb` in `cfg`.
pub fn mir_dominates_bb(cfg: MirCfg, a_bb: i64, b_bb: i64) -> bool {
    mir_dominates(cfg, cfg.bb_to_rpo.get_or(a_bb, -1), cfg.bb_to_rpo.get_or(b_bb, -1))
}

/// Includes a dense module-wide inverse index for callers that use `cfg.rpo_idx[bb]`.
/// Passes iterating over a module should use `mir_build_local_cfg` instead.
pub fn mir_build_cfg(m: MirMod, fid: i64) -> MirCfg {
    var cfg = mir_build_local_cfg(m, fid)
    var bi: i64 = 0
    while bi < m.bb_first.len() {
        cfg.rpo_idx.push(-1)
        bi += 1
    }
    var r: i64 = 0
    while r < cfg.n_rpo {
        cfg.rpo_idx[cfg.rpo[r]] = r
        r += 1
    }
    cfg
}

/// Builds the CFG, dominator tree, dominance frontiers and natural loop nesting
/// with function-local storage. Look up block IDs with `cfg.bb_to_rpo.get_or(bb, -1)`.
pub fn mir_build_local_cfg(m: MirMod, fid: i64) -> MirCfg {
    mir_analyze_cfg(m, fid, CFG_FULL)
}

// Later levels include the earlier analyses. Only SSA construction needs
// dominance frontiers, and pruning branches needs just the reachable edges.
pub const CFG_EDGES: i64 = 0
pub const CFG_DOMINATORS: i64 = 1
pub const CFG_LOOPS: i64 = 2
pub const CFG_FULL: i64 = 3

pub fn mir_analyze_cfg(m: MirMod, fid: i64, level: i64) -> MirCfg {
    let total_bbs = m.bb_first.len()
    let rpo_list = mir_fn_bbs(m, fid)
    let n = rpo_list.len()
    let nd = if level >= CFG_DOMINATORS { n } else { 0 }
    let nl = if level >= CFG_LOOPS { n } else { 0 }
    let nf = if level >= CFG_FULL { n } else { 0 }
    var cfg = MirCfg {
        fid: fid,
        n_rpo: n,
        rpo: Vec[i64].with_capacity(n),
        bb_to_rpo: HashMap.with_capacity(n),
        rpo_idx: Vec[i64].new(),
        pred_start: Vec[i64].zeroed(n),
        pred_len: Vec[i64].zeroed(n),
        preds: Vec[i64].with_capacity(n * 2),
        succ_start: Vec[i64].zeroed(n),
        succ_len: Vec[i64].zeroed(n),
        succs: Vec[i64].with_capacity(n * 2),
        idom: Vec[i64].with_capacity(nd),
        dom_start: Vec[i64].zeroed(nd),
        dom_len: Vec[i64].zeroed(nd),
        dom_ch: Vec[i64].with_capacity(nd),
        dom_pre: Vec[i64].zeroed(nd),
        dom_end: Vec[i64].zeroed(nd),
        df_start: Vec[i64].zeroed(nf),
        df_len: Vec[i64].zeroed(nf),
        df_nodes: Vec[i64].with_capacity(nf),
        is_loop_hdr: Vec[i64].zeroed(nl),
        loop_depth: Vec[i64].zeroed(nl),
        loop_hdr: Vec[i64].with_capacity(nl),
    }

    if n == 0 {
        return cfg
    }

    // 1. Copy RPO list and build inverse rpo_idx map
    var r: i64 = 0
    while r < n {
        let bb = rpo_list[r]
        cfg.rpo.push(bb)
        cfg.bb_to_rpo.insert(bb, r)
        if r < nd { cfg.idom.push(-1) }
        if r < nl { cfg.loop_hdr.push(-1) }
        r += 1
    }

    // 2. Build CSR succs & count predecessors in RPO space
    var pred_cnt = Vec[i64].zeroed(n)
    r = 0
    while r < n {
        let bb = cfg.rpo[r]
        cfg.succ_start[r] = cfg.succs.len()
        let scnt = mir_bb_succ_count(m, bb)
        var si: i64 = 0
        while si < scnt {
            let sbb = mir_bb_succ_at(m, bb, si)
            if sbb >= 0 && sbb < total_bbs {
                let sr = cfg.bb_to_rpo.get_or(sbb, -1)
                if sr >= 0 {
                    cfg.succs.push(sr)
                    pred_cnt[sr] = pred_cnt[sr] + 1
                }
            }
            si += 1
        }
        cfg.succ_len[r] = cfg.succs.len() - cfg.succ_start[r]
        r += 1
    }

    // Prefix-sum predecessor offsets and scatter edges
    var total_edges: i64 = 0
    r = 0
    while r < n {
        cfg.pred_start[r] = total_edges
        cfg.pred_len[r] = pred_cnt[r]
        total_edges += pred_cnt[r]
        r += 1
    }
    var pred_cur = Vec[i64].zeroed(n)
    var ei: i64 = 0
    while ei < total_edges {
        cfg.preds.push(0)
        ei += 1
    }
    r = 0
    while r < n {
        let ss = cfg.succ_start[r]
        let sl = cfg.succ_len[r]
        var k: i64 = 0
        while k < sl {
            let sr = cfg.succs[ss + k]
            let pos = cfg.pred_start[sr] + pred_cur[sr]
            cfg.preds[pos] = r
            pred_cur[sr] = pred_cur[sr] + 1
            k += 1
        }
        r += 1
    }

    if level == CFG_EDGES { return cfg }

    // 3. Cooper-Harvey-Kennedy iterative dominator algorithm
    cfg.idom[0] = 0
    var changed = true
    while changed {
        changed = false
        r = 1
        while r < n {
            let ps = cfg.pred_start[r]
            let pl = cfg.pred_len[r]
            var new_idom: i64 = -1
            var k: i64 = 0
            while k < pl {
                let p = cfg.preds[ps + k]
                if cfg.idom[p] >= 0 {
                    if new_idom < 0 {
                        new_idom = p
                    } else {
                        new_idom = chk_intersect(cfg.idom, p, new_idom)
                    }
                }
                k += 1
            }
            if new_idom >= 0 && cfg.idom[r] != new_idom {
                cfg.idom[r] = new_idom
                changed = true
            }
            r += 1
        }
    }

    // 4. Build dominator tree children CSR (`dom_start`, `dom_len`, `dom_ch`)
    var dom_cnt = Vec[i64].zeroed(n)
    r = 1
    while r < n {
        let d = cfg.idom[r]
        if d >= 0 {
            dom_cnt[d] = dom_cnt[d] + 1
        }
        r += 1
    }
    var total_dom_ch: i64 = 0
    r = 0
    while r < n {
        cfg.dom_start[r] = total_dom_ch
        cfg.dom_len[r] = dom_cnt[r]
        total_dom_ch += dom_cnt[r]
        r += 1
    }
    var dom_cur = Vec[i64].zeroed(n)
    ei = 0
    while ei < total_dom_ch {
        cfg.dom_ch.push(0)
        ei += 1
    }
    r = 1
    while r < n {
        let d = cfg.idom[r]
        if d >= 0 {
            let pos = cfg.dom_start[d] + dom_cur[d]
            cfg.dom_ch[pos] = r
            dom_cur[d] = dom_cur[d] + 1
        }
        r += 1
    }

    // An iterative preorder gives constant-time dominance queries even when
    // the dominator tree is a long chain. Reuse the child counts as cursors.
    var path = Vec[i64].with_capacity(n)
    path.push(0)
    var order: i64 = 1
    while path.len() > 0 {
        let node = path[path.len() - 1]
        if dom_cur[node] == 0 {
            cfg.dom_end[node] = order
            let _ = path.pop()
        } else {
            dom_cur[node] = dom_cur[node] - 1
            let child = cfg.dom_ch[cfg.dom_start[node] + dom_cur[node]]
            cfg.dom_pre[child] = order
            order += 1
            path.push(child)
        }
    }

    if level == CFG_DOMINATORS { return cfg }

    if level == CFG_FULL {
        // 5. Compute Dominance Frontiers (Cooper-Harvey-Kennedy)
        var df_last = Vec[i64].zeroed(n)
        var df_cnt = Vec[i64].zeroed(n)
        r = 0
        while r < n {
            df_last[r] = -1
            r += 1
        }
        var df_from = Vec[i64].with_capacity(n * 2)
        var df_to = Vec[i64].with_capacity(n * 2)

        r = 0
        while r < n {
            let pl = cfg.pred_len[r]
            if pl >= 2 {
                let ps = cfg.pred_start[r]
                let idom_r = cfg.idom[r]
                var k: i64 = 0
                while k < pl {
                    var runner = cfg.preds[ps + k]
                    while runner >= 0 && runner != idom_r {
                        if df_last[runner] != r {
                            df_last[runner] = r
                            df_from.push(runner)
                            df_to.push(r)
                            df_cnt[runner] = df_cnt[runner] + 1
                        }
                        if runner == 0 { break }
                        runner = cfg.idom[runner]
                    }
                    k += 1
                }
            }
            r += 1
        }

        var total_df: i64 = 0
        r = 0
        while r < n {
            cfg.df_start[r] = total_df
            cfg.df_len[r] = df_cnt[r]
            total_df += df_cnt[r]
            r += 1
        }
        var df_cur = Vec[i64].zeroed(n)
        ei = 0
        while ei < total_df {
            cfg.df_nodes.push(0)
            ei += 1
        }
        var di: i64 = 0
        let ndf = df_from.len()
        while di < ndf {
            let u = df_from[di]
            let v = df_to[di]
            let pos = cfg.df_start[u] + df_cur[u]
            cfg.df_nodes[pos] = v
            df_cur[u] = df_cur[u] + 1
            di += 1
        }
    }

    // 6. Natural Loops & Nesting Depth
    // Back-edge u -> h iff h dominates u. All back-edges sharing header h form
    // one natural loop (prevents double-counting loops with multiple `continue`s).
    var any_loop = false
    r = 0
    while r < n {
        let ss = cfg.succ_start[r]
        let sl = cfg.succ_len[r]
        var k: i64 = 0
        while k < sl {
            let h = cfg.succs[ss + k]
            if h <= r && mir_dominates(cfg, h, r) {
                cfg.is_loop_hdr[h] = 1
                any_loop = true
            }
            k += 1
        }
        r += 1
    }

    if !any_loop {
        return cfg
    }

    var in_loop_stamp = Vec[i64].zeroed(n)
    var work = Vec[i64].with_capacity(n)
    var stamp: i64 = 0
    var h: i64 = 0
    while h < n {
        if cfg.is_loop_hdr[h] != 0 {
            stamp += 1
            work.clear()
            in_loop_stamp[h] = stamp
            cfg.loop_depth[h] = cfg.loop_depth[h] + 1
            if cfg.loop_hdr[h] < 0 || h > cfg.loop_hdr[h] {
                cfg.loop_hdr[h] = h
            }

            // Seed reverse-DFS worklist with every back-edge tail u -> h
            let ps = cfg.pred_start[h]
            let pl = cfg.pred_len[h]
            var k: i64 = 0
            while k < pl {
                let u = cfg.preds[ps + k]
                if mir_dominates(cfg, h, u) && in_loop_stamp[u] != stamp {
                    in_loop_stamp[u] = stamp
                    work.push(u)
                }
                k += 1
            }

            while work.len() > 0 {
                let cur = work.pop()
                cfg.loop_depth[cur] = cfg.loop_depth[cur] + 1
                if cfg.loop_hdr[cur] < 0 || h > cfg.loop_hdr[cur] {
                    cfg.loop_hdr[cur] = h
                }
                let cps = cfg.pred_start[cur]
                let cpl = cfg.pred_len[cur]
                var pk: i64 = 0
                while pk < cpl {
                    let p = cfg.preds[cps + pk]
                    if in_loop_stamp[p] != stamp {
                        in_loop_stamp[p] = stamp
                        work.push(p)
                    }
                    pk += 1
                }
            }
        }
        h += 1
    }

    cfg
}

/// Copies computed natural loop depths from `cfg` into `m.bb_loop_depth`.
pub fn mir_apply_loop_depths(mut m: MirMod, cfg: MirCfg) {
    var r: i64 = 0
    while r < cfg.n_rpo {
        let bb = cfg.rpo[r]
        m.bb_loop_depth[bb] = cfg.loop_depth[r]
        r += 1
    }
}

// ===========================================================================
// 7b. Reusable Zero-Allocation CFG & Epoch-Stamped Scratch (`MirScratch` / `MirFastCfg`)
// ===========================================================================

pub const CFG_DOM_DF: i64 = 4 // dominators + dominance frontiers (skips loops, for mem2reg)

pub struct MirScratch {
    pub bb_epoch: Vec[i64],
    pub bb_rpo: Vec[i64],
    pub cur_bb_epoch: i64,

    pub vis_epoch: Vec[i64],
    pub cur_vis_epoch: i64,

    pub stk_bb: Vec[i64],
    pub stk_si: Vec[i64],
    pub postorder: Vec[i64],
    pub tmp1: Vec[i64],
    pub tmp2: Vec[i64],
    pub tmp3: Vec[i64],
    pub tmp4: Vec[i64],

    pub vr_epoch: Vec[i64],
    pub vr_val: Vec[i64],
    pub cur_vr_epoch: i64,

    pub vr2_epoch: Vec[i64],
    pub vr2_val: Vec[i64],
    pub cur_vr2_epoch: i64,
}

impl MirScratch {
    pub fn __drop(mut self) {
        let _bb_epoch = mir_take_vec(take self.bb_epoch)
        let _bb_rpo = mir_take_vec(take self.bb_rpo)
        let _vis_epoch = mir_take_vec(take self.vis_epoch)
        let _stk_bb = mir_take_vec(take self.stk_bb)
        let _stk_si = mir_take_vec(take self.stk_si)
        let _postorder = mir_take_vec(take self.postorder)
        let _tmp1 = mir_take_vec(take self.tmp1)
        let _tmp2 = mir_take_vec(take self.tmp2)
        let _tmp3 = mir_take_vec(take self.tmp3)
        let _tmp4 = mir_take_vec(take self.tmp4)
        let _vr_epoch = mir_take_vec(take self.vr_epoch)
        let _vr_val = mir_take_vec(take self.vr_val)
        let _vr2_epoch = mir_take_vec(take self.vr2_epoch)
        let _vr2_val = mir_take_vec(take self.vr2_val)
    }
}

pub fn mir_scratch_new(n_bbs: i64, n_vregs: i64) -> MirScratch {
    let bb_sz = if n_bbs > 0 { n_bbs + 64 } else { 0 }
    let vr_sz = if n_vregs > 0 { n_vregs + 256 } else { 0 }
    MirScratch {
        bb_epoch: Vec[i64].zeroed(bb_sz),
        bb_rpo: Vec[i64].zeroed(bb_sz),
        cur_bb_epoch: 0,
        vis_epoch: Vec[i64].zeroed(bb_sz),
        cur_vis_epoch: 0,
        stk_bb: Vec[i64].with_capacity(64),
        stk_si: Vec[i64].with_capacity(64),
        postorder: Vec[i64].with_capacity(64),
        tmp1: Vec[i64].with_capacity(64),
        tmp2: Vec[i64].with_capacity(64),
        tmp3: Vec[i64].with_capacity(64),
        tmp4: Vec[i64].with_capacity(64),
        vr_epoch: Vec[i64].zeroed(vr_sz),
        vr_val: Vec[i64].zeroed(vr_sz),
        cur_vr_epoch: 0,
        vr2_epoch: Vec[i64].zeroed(vr_sz),
        vr2_val: Vec[i64].zeroed(vr_sz),
        cur_vr2_epoch: 0,
    }
}

@inline
pub fn fcfg_bb_rpo_ext(fcfg: MirFastCfg, bb_epoch: Vec[i64], bb_rpo: Vec[i64], bb: i64) -> i64 {
    if bb >= 0 && bb < bb_epoch.len() && bb_epoch[bb] == fcfg.rpo_epoch {
        return bb_rpo[bb]
    }
    -1
}

pub fn mir_scratch_ensure_bbs(mut sc: MirScratch, n_bbs: i64) {
    while sc.bb_epoch.len() < n_bbs {
        sc.bb_epoch.push(0)
        sc.bb_rpo.push(0)
        sc.vis_epoch.push(0)
    }
}

pub fn mir_scratch_ensure_vregs(mut sc: MirScratch, n_vregs: i64) {
    while sc.vr_epoch.len() < n_vregs {
        sc.vr_epoch.push(0)
        sc.vr_val.push(0)
    }
}

pub fn mir_scratch_ensure_vregs2(mut sc: MirScratch, n_vregs: i64) {
    while sc.vr2_epoch.len() < n_vregs {
        sc.vr2_epoch.push(0)
        sc.vr2_val.push(0)
    }
}

pub fn mir_scratch_next_vr(mut sc: MirScratch, n_vregs: i64) -> i64 {
    mir_scratch_ensure_vregs(mut sc, n_vregs)
    sc.cur_vr_epoch += 1
    sc.cur_vr_epoch
}

pub fn mir_scratch_next_vr2(mut sc: MirScratch, n_vregs: i64) -> i64 {
    mir_scratch_ensure_vregs2(mut sc, n_vregs)
    sc.cur_vr2_epoch += 1
    sc.cur_vr2_epoch
}

pub struct MirFastCfg {
    pub fid: i64,
    pub level: i64,
    pub rpo_epoch: i64,
    pub n_rpo: i64,
    pub n_edges: i64,
    pub has_retreating: bool,
    pub has_loops: bool,
    pub has_df: bool,
    pub rpo: Vec[i64],
    pub pred_start: Vec[i64],
    pub pred_len: Vec[i64],
    pub preds: Vec[i64],
    pub succ_start: Vec[i64],
    pub succ_len: Vec[i64],
    pub succs: Vec[i64],
    pub idom: Vec[i64],
    pub dom_start: Vec[i64],
    pub dom_len: Vec[i64],
    pub dom_ch: Vec[i64],
    pub dom_pre: Vec[i64],
    pub dom_end: Vec[i64],
    pub df_start: Vec[i64],
    pub df_len: Vec[i64],
    pub df_nodes: Vec[i64],
    pub is_loop_hdr: Vec[i64],
    pub loop_depth: Vec[i64],
    pub loop_hdr: Vec[i64],
}

impl MirFastCfg {
    pub fn __drop(mut self) {
        let _rpo = mir_take_vec(take self.rpo)
        let _pred_start = mir_take_vec(take self.pred_start)
        let _pred_len = mir_take_vec(take self.pred_len)
        let _preds = mir_take_vec(take self.preds)
        let _succ_start = mir_take_vec(take self.succ_start)
        let _succ_len = mir_take_vec(take self.succ_len)
        let _succs = mir_take_vec(take self.succs)
        let _idom = mir_take_vec(take self.idom)
        let _dom_start = mir_take_vec(take self.dom_start)
        let _dom_len = mir_take_vec(take self.dom_len)
        let _dom_ch = mir_take_vec(take self.dom_ch)
        let _dom_pre = mir_take_vec(take self.dom_pre)
        let _dom_end = mir_take_vec(take self.dom_end)
        let _df_start = mir_take_vec(take self.df_start)
        let _df_len = mir_take_vec(take self.df_len)
        let _df_nodes = mir_take_vec(take self.df_nodes)
        let _is_loop_hdr = mir_take_vec(take self.is_loop_hdr)
        let _loop_depth = mir_take_vec(take self.loop_depth)
        let _loop_hdr = mir_take_vec(take self.loop_hdr)
    }
}

pub fn mir_fcfg_new() -> MirFastCfg {
    MirFastCfg {
        fid: -1,
        level: -1,
        rpo_epoch: 0,
        n_rpo: 0,
        n_edges: 0,
        has_retreating: false,
        has_loops: false,
        has_df: false,
        rpo: Vec[i64].with_capacity(64),
        pred_start: Vec[i64].with_capacity(64),
        pred_len: Vec[i64].with_capacity(64),
        preds: Vec[i64].with_capacity(128),
        succ_start: Vec[i64].with_capacity(64),
        succ_len: Vec[i64].with_capacity(64),
        succs: Vec[i64].with_capacity(128),
        idom: Vec[i64].with_capacity(64),
        dom_start: Vec[i64].with_capacity(64),
        dom_len: Vec[i64].with_capacity(64),
        dom_ch: Vec[i64].with_capacity(64),
        dom_pre: Vec[i64].with_capacity(64),
        dom_end: Vec[i64].with_capacity(64),
        df_start: Vec[i64].with_capacity(64),
        df_len: Vec[i64].with_capacity(64),
        df_nodes: Vec[i64].with_capacity(64),
        is_loop_hdr: Vec[i64].with_capacity(64),
        loop_depth: Vec[i64].with_capacity(64),
        loop_hdr: Vec[i64].with_capacity(64),
    }
}

@inline
pub fn mir_fcfg_invalidate(mut fcfg: MirFastCfg) {
    fcfg.level = -1
    fcfg.has_df = false
}

@inline
pub fn fcfg_bb_rpo(fcfg: MirFastCfg, sc: MirScratch, bb: i64) -> i64 {
    if bb >= 0 && bb < sc.bb_epoch.len() && sc.bb_epoch[bb] == fcfg.rpo_epoch {
        return sc.bb_rpo[bb]
    }
    -1
}

@inline
pub fn fcfg_dominates(fcfg: MirFastCfg, a_rpo: i64, b_rpo: i64) -> bool {
    if a_rpo < 0 || b_rpo < 0 || a_rpo >= fcfg.n_rpo || b_rpo >= fcfg.n_rpo {
        return false
    }
    let pos = fcfg.dom_pre[b_rpo]
    fcfg.dom_pre[a_rpo] <= pos && pos < fcfg.dom_end[a_rpo]
}

@inline
fn vec_ensure_n(mut v: Vec[i64], n: i64) {
    while v.len() < n {
        v.push(0)
    }
}

@inline
fn vec_fill_n(mut v: Vec[i64], n: i64, val: i64) {
    while v.len() < n {
        v.push(val)
    }
    var i: i64 = 0
    while i < n {
        v[i] = val
        i += 1
    }
}

@hot
fn mir_fcfg_dfs_fast(
    bb_last: Vec[i64],
    bb_dead: Vec[i64],
    bb_fn: Vec[i64],
    in_dead: Vec[i64],
    in_op: Vec[i64],
    in_b: Vec[i64],
    in_c: Vec[i64],
    in_imm: Vec[i64],
    in_sub: Vec[i64],
    fid: i64,
    entry: i64,
    vep: i64,
    cap: i64,
    mut vis_epoch: Vec[i64],
    mut stk_bb: Vec[i64],
    mut stk_si: Vec[i64],
    mut stk_s0: Vec[i64],
    mut stk_s1: Vec[i64],
    mut postorder: Vec[i64],
    mut po_s0: Vec[i64],
    mut po_s1: Vec[i64]
) -> i64 {
    let total_bbs = bb_last.len()
    let n_insts = in_op.len()
    if (bb_dead.len() | bb_fn.len() | in_dead.len() | in_b.len() | in_c.len() | in_imm.len() | in_sub.len() |
        vis_epoch.len() | stk_bb.len() | stk_si.len() | stk_s0.len() | stk_s1.len() |
        postorder.len() | po_s0.len() | po_s1.len()) < 0
    {
        return -1
    }

    vis_epoch[entry] = vep
    stk_bb[0] = entry
    stk_si[0] = 0
    var sp: i64 = 1
    var n_po: i64 = 0

    while sp > 0 {
        let top = sp - 1
        let b = stk_bb[top]
        let si = stk_si[top]
        if si == 0 {
            let term = bb_last[b]
            var r0: i64 = -1
            var r1: i64 = -1
            var cold_true = false
            if term >= 0 && term < n_insts && in_dead[term] == 0 {
                let top_op = in_op[term]
                if top_op == MOP_JMP {
                    let s0 = in_imm[term]
                    if s0 >= 0 && s0 < total_bbs && bb_dead[s0] == 0 && bb_fn[s0] == fid { r0 = s0 }
                } else if top_op == MOP_BR {
                    let s0 = in_b[term]
                    let s1 = in_c[term]
                    if s0 >= 0 && s0 < total_bbs && bb_dead[s0] == 0 && bb_fn[s0] == fid { r0 = s0 }
                    if s1 != s0 && s1 >= 0 && s1 < total_bbs && bb_dead[s1] == 0 && bb_fn[s1] == fid { r1 = s1 }
                    cold_true = r0 >= 0 && r1 >= 0 && in_sub[term] == MH_UNLIKELY
                } else if top_op == MOP_BR_ICMP {
                    let imm = in_imm[term]
                    let s0 = (imm >> 32) & 0xFFFFFFFF
                    let s1 = imm & 0xFFFFFFFF
                    if s0 >= 0 && s0 < total_bbs && bb_dead[s0] == 0 && bb_fn[s0] == fid { r0 = s0 }
                    if s1 != s0 && s1 >= 0 && s1 < total_bbs && bb_dead[s1] == 0 && bb_fn[s1] == fid { r1 = s1 }
                    cold_true = r0 >= 0 && r1 >= 0 && in_c[term] == MH_UNLIKELY
                }
            }
            if r0 < 0 && r1 < 0 {
                sp = top
                if n_po >= cap { return -1 }
                postorder[n_po] = b
                po_s0[n_po] = -1
                po_s1[n_po] = -1
                n_po += 1
            } else if r0 >= 0 && r1 >= 0 {
                stk_s0[top] = r0
                stk_s1[top] = r1
                let first = if cold_true { r0 } else { r1 }
                let second = if cold_true { r1 } else { r0 }
                if vis_epoch[first] != vep {
                    if sp >= cap { return -1 }
                    stk_si[top] = if cold_true { 3 } else { 1 }
                    vis_epoch[first] = vep
                    stk_bb[sp] = first
                    stk_si[sp] = 0
                    sp += 1
                } else if vis_epoch[second] != vep {
                    if sp >= cap { return -1 }
                    stk_si[top] = 2
                    vis_epoch[second] = vep
                    stk_bb[sp] = second
                    stk_si[sp] = 0
                    sp += 1
                } else {
                    sp = top
                    if n_po >= cap { return -1 }
                    postorder[n_po] = b
                    po_s0[n_po] = r0
                    po_s1[n_po] = r1
                    n_po += 1
                }
            } else {
                let c = if r0 >= 0 { r0 } else { r1 }
                if vis_epoch[c] != vep {
                    if sp >= cap { return -1 }
                    stk_s0[top] = r0
                    stk_s1[top] = r1
                    stk_si[top] = 2
                    vis_epoch[c] = vep
                    stk_bb[sp] = c
                    stk_si[sp] = 0
                    sp += 1
                } else {
                    sp = top
                    if n_po >= cap { return -1 }
                    postorder[n_po] = b
                    po_s0[n_po] = r0
                    po_s1[n_po] = r1
                    n_po += 1
                }
            }
        } else if si == 1 {
            let c = stk_s0[top]
            if vis_epoch[c] != vep {
                if sp >= cap { return -1 }
                stk_si[top] = 2
                vis_epoch[c] = vep
                stk_bb[sp] = c
                stk_si[sp] = 0
                sp += 1
            } else {
                sp = top
                if n_po >= cap { return -1 }
                postorder[n_po] = b
                po_s0[n_po] = c
                po_s1[n_po] = stk_s1[top]
                n_po += 1
            }
        } else if si == 3 {
            let c = stk_s1[top]
            if vis_epoch[c] != vep {
                if sp >= cap { return -1 }
                stk_si[top] = 2
                vis_epoch[c] = vep
                stk_bb[sp] = c
                stk_si[sp] = 0
                sp += 1
            } else {
                sp = top
                if n_po >= cap { return -1 }
                postorder[n_po] = b
                po_s0[n_po] = stk_s0[top]
                po_s1[n_po] = c
                n_po += 1
            }
        } else {
            sp = top
            if n_po >= cap { return -1 }
            postorder[n_po] = b
            po_s0[n_po] = stk_s0[top]
            po_s1[n_po] = stk_s1[top]
            n_po += 1
        }
    }
    n_po
}

@hot
fn mir_fcfg_edges_finish(
    postorder: Vec[i64],
    po_s0: Vec[i64],
    po_s1: Vec[i64],
    n: i64,
    rep: i64,
    mut rpo: Vec[i64],
    mut bb_epoch: Vec[i64],
    mut bb_rpo: Vec[i64],
    mut succ_start: Vec[i64],
    mut succ_len: Vec[i64],
    mut succs: Vec[i64],
    mut pred_start: Vec[i64],
    mut pred_len: Vec[i64],
    mut preds: Vec[i64],
    mut tmp1: Vec[i64]
) -> i64 {
    if (postorder.len() | po_s0.len() | po_s1.len() | rpo.len() | bb_epoch.len() | bb_rpo.len() |
        succ_start.len() | succ_len.len() | succs.len() | pred_start.len() | pred_len.len() |
        preds.len() | tmp1.len()) < 0
    {
        return 0
    }

    var r: i64 = 0
    while r < n {
        let bb = postorder[n - 1 - r]
        rpo[r] = bb
        bb_epoch[bb] = rep
        bb_rpo[bb] = r
        pred_len[r] = 0
        tmp1[r] = 0
        r += 1
    }

    var ns: i64 = 0
    var has_ret: i64 = 0
    r = 0
    while r < n {
        let pi = n - 1 - r
        let r0 = po_s0[pi]
        let r1 = po_s1[pi]
        let s0_off = ns
        succ_start[r] = s0_off
        if r0 >= 0 {
            let sr = bb_rpo[r0]
            succs[ns] = sr
            ns += 1
            pred_len[sr] = pred_len[sr] + 1
            if sr <= r { has_ret = 1 }
        }
        if r1 >= 0 {
            let sr = bb_rpo[r1]
            succs[ns] = sr
            ns += 1
            pred_len[sr] = pred_len[sr] + 1
            if sr <= r { has_ret = 1 }
        }
        succ_len[r] = ns - s0_off
        r += 1
    }

    var total_edges: i64 = 0
    r = 0
    while r < n {
        pred_start[r] = total_edges
        total_edges += pred_len[r]
        r += 1
    }

    r = 0
    while r < n {
        let ss = succ_start[r]
        let sl = succ_len[r]
        var k: i64 = 0
        while k < sl {
            let sr = succs[ss + k]
            let pos = pred_start[sr] + tmp1[sr]
            preds[pos] = r
            tmp1[sr] = tmp1[sr] + 1
            k += 1
        }
        r += 1
    }

    (ns << 1) | has_ret
}

@hot
fn mir_fcfg_build_edges_ext(
    bb_last: Vec[i64],
    bb_dead: Vec[i64],
    bb_fn: Vec[i64],
    in_dead: Vec[i64],
    in_op: Vec[i64],
    in_b: Vec[i64],
    in_c: Vec[i64],
    in_imm: Vec[i64],
    in_sub: Vec[i64],
    fid: i64,
    entry: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    mut bb_epoch: Vec[i64],
    mut bb_rpo: Vec[i64],
    mut vis_epoch: Vec[i64]
) {
    var cap = sc.stk_bb.len()
    if cap < 2048 { cap = 2048 }
    var n: i64 = -1
    while n < 0 {
        vec_ensure_n(mut sc.stk_bb, cap)
        vec_ensure_n(mut sc.stk_si, cap)
        vec_ensure_n(mut sc.tmp1, cap)
        vec_ensure_n(mut sc.tmp2, cap)
        vec_ensure_n(mut sc.postorder, cap)
        vec_ensure_n(mut sc.tmp3, cap)
        vec_ensure_n(mut sc.tmp4, cap)
        sc.cur_vis_epoch += 1
        n = mir_fcfg_dfs_fast(
            bb_last, bb_dead, bb_fn, in_dead, in_op, in_b, in_c, in_imm, in_sub,
            fid, entry, sc.cur_vis_epoch, cap,
            mut vis_epoch, mut sc.stk_bb, mut sc.stk_si, mut sc.tmp1, mut sc.tmp2,
            mut sc.postorder, mut sc.tmp3, mut sc.tmp4
        )
        if n < 0 { cap = cap * 2 }
    }

    fcfg.n_rpo = n
    sc.cur_bb_epoch += 1
    let rep = sc.cur_bb_epoch
    fcfg.rpo_epoch = rep

    vec_ensure_n(mut fcfg.rpo, n)
    vec_ensure_n(mut fcfg.pred_start, n)
    vec_ensure_n(mut fcfg.pred_len, n)
    vec_ensure_n(mut fcfg.succ_start, n)
    vec_ensure_n(mut fcfg.succ_len, n)
    vec_ensure_n(mut fcfg.succs, n * 2)
    vec_ensure_n(mut fcfg.preds, n * 2)
    vec_ensure_n(mut sc.tmp1, n)

    let packed = mir_fcfg_edges_finish(
        sc.postorder, sc.tmp3, sc.tmp4, n, rep,
        mut fcfg.rpo, mut bb_epoch, mut bb_rpo,
        mut fcfg.succ_start, mut fcfg.succ_len, mut fcfg.succs,
        mut fcfg.pred_start, mut fcfg.pred_len, mut fcfg.preds, mut sc.tmp1
    )
    fcfg.n_edges = packed >> 1
    fcfg.has_retreating = (packed & 1) != 0
    fcfg.level = CFG_EDGES
}

@hot
fn mir_fcfg_build_edges(
    bb_last: Vec[i64],
    bb_dead: Vec[i64],
    bb_fn: Vec[i64],
    in_dead: Vec[i64],
    in_op: Vec[i64],
    in_b: Vec[i64],
    in_c: Vec[i64],
    in_imm: Vec[i64],
    in_sub: Vec[i64],
    fid: i64,
    entry: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch
) {
    mir_scratch_ensure_bbs(mut sc, bb_last.len())
    var cap = sc.stk_bb.len()
    if cap < 2048 { cap = 2048 }
    var n: i64 = -1
    while n < 0 {
        vec_ensure_n(mut sc.stk_bb, cap)
        vec_ensure_n(mut sc.stk_si, cap)
        vec_ensure_n(mut sc.tmp1, cap)
        vec_ensure_n(mut sc.tmp2, cap)
        vec_ensure_n(mut sc.postorder, cap)
        vec_ensure_n(mut sc.tmp3, cap)
        vec_ensure_n(mut sc.tmp4, cap)
        sc.cur_vis_epoch += 1
        n = mir_fcfg_dfs_fast(
            bb_last, bb_dead, bb_fn, in_dead, in_op, in_b, in_c, in_imm, in_sub,
            fid, entry, sc.cur_vis_epoch, cap,
            mut sc.vis_epoch, mut sc.stk_bb, mut sc.stk_si, mut sc.tmp1, mut sc.tmp2,
            mut sc.postorder, mut sc.tmp3, mut sc.tmp4
        )
        if n < 0 { cap = cap * 2 }
    }

    fcfg.n_rpo = n
    sc.cur_bb_epoch += 1
    let rep = sc.cur_bb_epoch
    fcfg.rpo_epoch = rep

    vec_ensure_n(mut fcfg.rpo, n)
    vec_ensure_n(mut fcfg.pred_start, n)
    vec_ensure_n(mut fcfg.pred_len, n)
    vec_ensure_n(mut fcfg.succ_start, n)
    vec_ensure_n(mut fcfg.succ_len, n)
    vec_ensure_n(mut fcfg.succs, n * 2)
    vec_ensure_n(mut fcfg.preds, n * 2)
    vec_ensure_n(mut sc.tmp1, n)

    let packed = mir_fcfg_edges_finish(
        sc.postorder, sc.tmp3, sc.tmp4, n, rep,
        mut fcfg.rpo, mut sc.bb_epoch, mut sc.bb_rpo,
        mut fcfg.succ_start, mut fcfg.succ_len, mut fcfg.succs,
        mut fcfg.pred_start, mut fcfg.pred_len, mut fcfg.preds, mut sc.tmp1
    )
    fcfg.n_edges = packed >> 1
    fcfg.has_retreating = (packed & 1) != 0
    fcfg.level = CFG_EDGES
}

@hot
fn mir_fcfg_build_doms_fast(
    n: i64,
    has_retreating: bool,
    pred_start: Vec[i64],
    pred_len: Vec[i64],
    preds: Vec[i64],
    mut idom: Vec[i64],
    mut dom_start: Vec[i64],
    mut dom_len: Vec[i64],
    mut dom_ch: Vec[i64],
    mut dom_pre: Vec[i64],
    mut dom_end: Vec[i64],
    mut tmp1: Vec[i64],
    mut tmp2: Vec[i64]
) {
    if (pred_start.len() | pred_len.len() | preds.len() | idom.len() |
        dom_start.len() | dom_len.len() | dom_ch.len() | dom_pre.len() |
        dom_end.len() | tmp1.len() | tmp2.len()) < 0
    {
        return
    }

    idom[0] = 0
    dom_len[0] = 0
    tmp1[0] = 0
    var i: i64 = 1
    while i < n {
        idom[i] = -1
        dom_len[i] = 0
        tmp1[i] = 0
        i += 1
    }

    if n == 1 {
        dom_pre[0] = 0
        dom_end[0] = 1
        return
    }
    if n == 2 {
        idom[1] = 0
        dom_start[0] = 0
        dom_len[0] = 1
        dom_start[1] = 1
        dom_len[1] = 0
        dom_ch[0] = 1
        dom_pre[0] = 0
        dom_end[0] = 2
        dom_pre[1] = 1
        dom_end[1] = 2
        return
    }

    var changed = true
    while changed {
        changed = false
        var r: i64 = 1
        while r < n {
            let ps = pred_start[r]
            let pl = pred_len[r]
            var new_idom: i64 = -1
            if pl == 1 {
                let p = preds[ps]
                if idom[p] >= 0 { new_idom = p }
            } else {
                var k: i64 = 0
                while k < pl {
                    let p = preds[ps + k]
                    if idom[p] >= 0 {
                        if new_idom < 0 {
                            new_idom = p
                        } else {
                            var f1 = p
                            var f2 = new_idom
                            while f1 != f2 {
                                while f1 > f2 { f1 = idom[f1] }
                                while f2 > f1 { f2 = idom[f2] }
                            }
                            new_idom = f1
                        }
                    }
                    k += 1
                }
            }
            if new_idom >= 0 && idom[r] != new_idom {
                idom[r] = new_idom
                changed = true
            }
            r += 1
        }
        if !has_retreating { break }
    }

    var r: i64 = 1
    while r < n {
        let d = idom[r]
        if d >= 0 {
            dom_len[d] = dom_len[d] + 1
        }
        r += 1
    }
    var total_ch: i64 = 0
    r = 0
    while r < n {
        dom_start[r] = total_ch
        total_ch += dom_len[r]
        r += 1
    }
    r = 1
    while r < n {
        let d = idom[r]
        if d >= 0 {
            let pos = dom_start[d] + tmp1[d]
            dom_ch[pos] = r
            tmp1[d] = tmp1[d] + 1
        }
        r += 1
    }

    dom_pre[0] = 0
    tmp2[0] = 0
    var sp: i64 = 1
    var order: i64 = 1
    while sp > 0 {
        let node = tmp2[sp - 1]
        let rem = tmp1[node]
        if rem == 0 {
            dom_end[node] = order
            sp -= 1
        } else {
            let nrem = rem - 1
            tmp1[node] = nrem
            let child = dom_ch[dom_start[node] + nrem]
            dom_pre[child] = order
            order += 1
            tmp2[sp] = child
            sp += 1
        }
    }
}

@hot
fn mir_fcfg_build_doms(mut fcfg: MirFastCfg, mut sc: MirScratch) {
    let n = fcfg.n_rpo
    vec_ensure_n(mut fcfg.idom, n)
    vec_ensure_n(mut fcfg.dom_start, n)
    vec_ensure_n(mut fcfg.dom_len, n)
    vec_ensure_n(mut fcfg.dom_ch, n)
    vec_ensure_n(mut fcfg.dom_pre, n)
    vec_ensure_n(mut fcfg.dom_end, n)
    vec_ensure_n(mut sc.tmp1, n)
    vec_ensure_n(mut sc.tmp2, n)
    mir_fcfg_build_doms_fast(
        n, fcfg.has_retreating,
        fcfg.pred_start, fcfg.pred_len, fcfg.preds,
        mut fcfg.idom, mut fcfg.dom_start, mut fcfg.dom_len, mut fcfg.dom_ch,
        mut fcfg.dom_pre, mut fcfg.dom_end, mut sc.tmp1, mut sc.tmp2
    )
    fcfg.level = CFG_DOMINATORS
}

@hot
fn mir_fcfg_build_df(mut fcfg: MirFastCfg, mut sc: MirScratch) {
    let n = fcfg.n_rpo
    vec_ensure_n(mut fcfg.df_start, n)
    vec_fill_n(mut fcfg.df_len, n, 0)

    if n > 1 {
        vec_fill_n(mut sc.tmp1, n, -1)
        sc.tmp2.clear()
        sc.tmp3.clear()

        var r: i64 = 0
        while r < n {
            let pl = fcfg.pred_len[r]
            if pl >= 2 {
                let ps = fcfg.pred_start[r]
                let idom_r = fcfg.idom[r]
                var k: i64 = 0
                while k < pl {
                    var runner = fcfg.preds[ps + k]
                    while runner >= 0 && runner != idom_r {
                        if sc.tmp1[runner] != r {
                            sc.tmp1[runner] = r
                            sc.tmp2.push(runner)
                            sc.tmp3.push(r)
                            fcfg.df_len[runner] = fcfg.df_len[runner] + 1
                        }
                        if runner == 0 { break }
                        runner = fcfg.idom[runner]
                    }
                    k += 1
                }
            }
            r += 1
        }

        var total_df: i64 = 0
        r = 0
        while r < n {
            fcfg.df_start[r] = total_df
            total_df += fcfg.df_len[r]
            r += 1
        }
        vec_ensure_n(mut fcfg.df_nodes, total_df)
        vec_fill_n(mut sc.tmp4, n, 0)
        var di: i64 = 0
        let ndf = sc.tmp2.len()
        while di < ndf {
            let u = sc.tmp2[di]
            let v = sc.tmp3[di]
            let pos = fcfg.df_start[u] + sc.tmp4[u]
            fcfg.df_nodes[pos] = v
            sc.tmp4[u] = sc.tmp4[u] + 1
            di += 1
        }
    }
    fcfg.has_df = true
}

@hot
fn mir_fcfg_build_loops(mut fcfg: MirFastCfg, mut sc: MirScratch) {
    let n = fcfg.n_rpo
    vec_fill_n(mut fcfg.is_loop_hdr, n, 0)
    vec_fill_n(mut fcfg.loop_depth, n, 0)
    vec_fill_n(mut fcfg.loop_hdr, n, -1)
    fcfg.has_loops = false

    if fcfg.has_retreating {
        var any_loop = false
        var r: i64 = 0
        while r < n {
            let ss = fcfg.succ_start[r]
            let sl = fcfg.succ_len[r]
            let r_pre = fcfg.dom_pre[r]
            var k: i64 = 0
            while k < sl {
                let h = fcfg.succs[ss + k]
                if h <= r && fcfg.dom_pre[h] <= r_pre && r_pre < fcfg.dom_end[h] {
                    fcfg.is_loop_hdr[h] = 1
                    any_loop = true
                }
                k += 1
            }
            r += 1
        }

        if any_loop {
            fcfg.has_loops = true
            vec_fill_n(mut sc.tmp1, n, 0)
            sc.tmp2.clear()
            var stamp: i64 = 0
            var h: i64 = 0
            while h < n {
                if fcfg.is_loop_hdr[h] != 0 {
                    stamp += 1
                    sc.tmp2.clear()
                    sc.tmp1[h] = stamp
                    fcfg.loop_depth[h] = fcfg.loop_depth[h] + 1
                    if fcfg.loop_hdr[h] < 0 || h > fcfg.loop_hdr[h] {
                        fcfg.loop_hdr[h] = h
                    }

                    let h_pre = fcfg.dom_pre[h]
                    let h_end = fcfg.dom_end[h]
                    let ps = fcfg.pred_start[h]
                    let pl = fcfg.pred_len[h]
                    var k: i64 = 0
                    while k < pl {
                        let u = fcfg.preds[ps + k]
                        let u_pre = fcfg.dom_pre[u]
                        if h_pre <= u_pre && u_pre < h_end && sc.tmp1[u] != stamp {
                            sc.tmp1[u] = stamp
                            sc.tmp2.push(u)
                        }
                        k += 1
                    }

                    while sc.tmp2.len() > 0 {
                        let cur = sc.tmp2.pop()
                        fcfg.loop_depth[cur] = fcfg.loop_depth[cur] + 1
                        if fcfg.loop_hdr[cur] < 0 || h > fcfg.loop_hdr[cur] {
                            fcfg.loop_hdr[cur] = h
                        }
                        let cps = fcfg.pred_start[cur]
                        let cpl = fcfg.pred_len[cur]
                        var pk: i64 = 0
                        while pk < cpl {
                            let p = fcfg.preds[cps + pk]
                            if sc.tmp1[p] != stamp {
                                sc.tmp1[p] = stamp
                                sc.tmp2.push(p)
                            }
                            pk += 1
                        }
                    }
                }
                h += 1
            }
        }
    }
    fcfg.level = CFG_LOOPS
}

/// Same as `mir_fcfg_ensure`, using caller-provided BB-indexed epoch/rpo arrays
/// (must already have length >= `m.bb_first.len()`). Enables lock-free parallel CFG
/// construction across disjoint functions without per-worker `O(n_bbs)` allocations.
@hot
pub fn mir_fcfg_ensure_ext(
    m: MirMod,
    fid: i64,
    need_level: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    mut bb_epoch: Vec[i64],
    mut bb_rpo: Vec[i64],
    mut vis_epoch: Vec[i64]
) {
    let base_need = if need_level == CFG_DOM_DF { CFG_DOMINATORS } else if need_level == CFG_FULL { CFG_LOOPS } else { need_level }
    let need_df = need_level == CFG_FULL || need_level == CFG_DOM_DF

    if fcfg.fid != fid || fcfg.level < 0 {
        fcfg.fid = fid
        fcfg.level = -1
        fcfg.n_rpo = 0
        fcfg.n_edges = 0
        fcfg.has_retreating = false
        fcfg.has_loops = false
        fcfg.has_df = false

        if fid < 0 || fid >= m.fn_entry_bb.len() {
            fcfg.level = CFG_LOOPS
            fcfg.has_df = true
            return
        }
        let entry = m.fn_entry_bb[fid]
        let total_bbs = m.bb_first.len()
        if entry < 0 || entry >= total_bbs || m.bb_dead[entry] != 0 {
            fcfg.level = CFG_LOOPS
            fcfg.has_df = true
            return
        }
        mir_fcfg_build_edges_ext(
            m.bb_last, m.bb_dead, m.bb_fn,
            m.in_dead, m.in_op, m.in_b, m.in_c, m.in_imm, m.in_sub,
            fid, entry, mut fcfg, mut sc,
            mut bb_epoch, mut bb_rpo, mut vis_epoch
        )
    }

    if fcfg.n_rpo == 0 {
        fcfg.level = CFG_LOOPS
        fcfg.has_df = true
        return
    }
    if base_need >= CFG_DOMINATORS && fcfg.level < CFG_DOMINATORS {
        mir_fcfg_build_doms(mut fcfg, mut sc)
    }
    if need_df && !fcfg.has_df {
        mir_fcfg_build_df(mut fcfg, mut sc)
    }
    if base_need >= CFG_LOOPS && fcfg.level < CFG_LOOPS {
        mir_fcfg_build_loops(mut fcfg, mut sc)
    }
}

/// Ensures `fcfg` is built for `fid` at least to `need_level` (`CFG_EDGES`,
/// `CFG_DOMINATORS`, `CFG_LOOPS`, `CFG_FULL`, or `CFG_DOM_DF`).
/// Upgrades an existing valid `fcfg` for the same `fid` in-place with zero
/// heap reallocations once capacity is warmed up.
@hot
pub fn mir_fcfg_ensure(m: MirMod, fid: i64, need_level: i64, mut fcfg: MirFastCfg, mut sc: MirScratch) {
    let base_need = if need_level == CFG_DOM_DF { CFG_DOMINATORS } else if need_level == CFG_FULL { CFG_LOOPS } else { need_level }
    let need_df = need_level == CFG_FULL || need_level == CFG_DOM_DF

    if fcfg.fid != fid || fcfg.level < 0 {
        fcfg.fid = fid
        fcfg.level = -1
        fcfg.n_rpo = 0
        fcfg.n_edges = 0
        fcfg.has_retreating = false
        fcfg.has_loops = false
        fcfg.has_df = false

        if fid < 0 || fid >= m.fn_entry_bb.len() {
            fcfg.level = CFG_LOOPS
            fcfg.has_df = true
            return
        }
        let entry = m.fn_entry_bb[fid]
        let total_bbs = m.bb_first.len()
        if entry < 0 || entry >= total_bbs || m.bb_dead[entry] != 0 {
            fcfg.level = CFG_LOOPS
            fcfg.has_df = true
            return
        }
        mir_fcfg_build_edges(
            m.bb_last, m.bb_dead, m.bb_fn,
            m.in_dead, m.in_op, m.in_b, m.in_c, m.in_imm, m.in_sub,
            fid, entry, mut fcfg, mut sc
        )
    }

    if fcfg.n_rpo == 0 {
        fcfg.level = CFG_LOOPS
        fcfg.has_df = true
        return
    }
    if base_need >= CFG_DOMINATORS && fcfg.level < CFG_DOMINATORS {
        mir_fcfg_build_doms(mut fcfg, mut sc)
    }
    if need_df && !fcfg.has_df {
        mir_fcfg_build_df(mut fcfg, mut sc)
    }
    if base_need >= CFG_LOOPS && fcfg.level < CFG_LOOPS {
        mir_fcfg_build_loops(mut fcfg, mut sc)
    }
}

/// Copies computed natural loop depths from `fcfg` into `m.bb_loop_depth`.
pub fn mir_fcfg_apply_loop_depths(mut m: MirMod, fcfg: MirFastCfg) {
    var r: i64 = 0
    while r < fcfg.n_rpo {
        m.bb_loop_depth[fcfg.rpo[r]] = fcfg.loop_depth[r]
        r += 1
    }
}

// ===========================================================================
// 8. Pruned SSA Construction (`mir_mem2reg`)
// ===========================================================================

// Materializes a canonical zero/undef constant for `ty` at the start of `entry_bb`
// (immediately after any leading `MOP_PHI`s so PHI-at-start invariants always hold).
fn mir_emit_undef_const(mut m: MirMod, entry_bb: i64, ty: i64) -> i64 {
    if ty == MT_F64 || ty == MT_F32 {
        let v = mir_new_vreg(mut m, ty)
        let iid = mir_alloc_inst(mut m, MOP_CONST_F64, ty, 0, v, -1, -1, -1, 0)
        mir_link_phi(mut m, entry_bb, iid)
        return v
    }
    if ty == MT_V128 || ty == MT_V256 {
        let sc = mir_new_vreg(mut m, MT_I64)
        let sc_iid = mir_alloc_inst(mut m, MOP_CONST_I64, MT_I64, 0, sc, -1, -1, -1, 0)
        mir_link_phi(mut m, entry_bb, sc_iid)
        let vv = mir_new_vreg(mut m, ty)
        let vsub = if ty == MT_V128 { VSUB_I64X2 } else { VSUB_I64X4 }
        let _ = mir_emit_after(mut m, sc_iid, MOP_VSPLAT, ty, vsub, vv, sc, -1, -1, 0)
        return vv
    }
    let v = mir_new_vreg(mut m, ty)
    let iid = mir_alloc_inst(mut m, MOP_CONST_I64, ty, 0, v, -1, -1, -1, 0)
    mir_link_phi(mut m, entry_bb, iid)
    v
}

// Helper: mark an alloca slot non-promotable if `v` refers to a candidate slot.
fn mem2reg_mark_escaped(vreg_to_cand: HashMap, mut cand_ok: Vec[i64], v: i64) {
    let c = vreg_to_cand.get_or(v, -1)
    if c >= 0 { cand_ok[c] = 0 }
}

// A promoted load forwards the exact stored vreg. A narrow integer memory
// access truncates on store and extends on load, even for matching width tags.
fn mem2reg_can_forward(mw: i64, ty: i64, size: i64) -> bool {
    if mw < 0 { return true } // unused slot
    if mw >= 1000 { return mir_ty_is_vec(ty) && size >= mir_ty_size(ty) }
    if size < mir_mw_bytes(mw) { return false }
    if mw == MW_I64 { return mir_ty_is_int(ty) }
    if mw == MW_F64 { return ty == MT_F64 }
    if mw == MW_F32 { return ty == MT_F32 }
    if mw == MW_V128 { return ty == MT_V128 }
    if mw == MW_V256 { return ty == MT_V256 }
    false
}

/// Promotes all non-escaping scalar, float, pointer, and SIMD `MOP_ALLOCA` slots
/// in function `fid` into minimal pruned SSA virtual registers with `MOP_PHI` nodes
/// at Iterated Dominance Frontiers and iterative Cytron et al. dominator-tree renaming.
///
/// An alloca is promotable iff every use across all live blocks of `fid` is:
///   - `MOP_LOAD` / `MOP_VLOAD` with `a == alloca_vreg` and `imm == 0`, or
///   - `MOP_STORE` / `MOP_VSTORE` with `a == alloca_vreg`, `b != alloca_vreg`, and `imm == 0`,
/// with consistent memory width/type, dominated by the alloca's block, and unused in
/// unreachable live blocks.
///
/// Returns the number of promoted allocas.
pub fn mir_mem2reg(mut m: MirMod, fid: i64) -> i64 {
    let cfg = mir_build_local_cfg(m, fid)
    let n_rpo = cfg.n_rpo
    if n_rpo == 0 { return 0 }
    mir_apply_loop_depths(mut m, cfg)

    // An entry back-edge has no explicit initial edge for a loop-carried PHI.
    if cfg.pred_len[0] != 0 { return 0 }

    let nvregs0 = m.vreg_ty.len()
    var vreg_to_cand = HashMap.new()

    // 1. Discover candidate `MOP_ALLOCA` instructions in reachable blocks
    var cand_iid = Vec[i64].with_capacity(32)
    var cand_rpo = Vec[i64].with_capacity(32)
    var cand_ok = Vec[i64].with_capacity(32)
    var cand_mw = Vec[i64].with_capacity(32)
    var cand_ty = Vec[i64].with_capacity(32)

    var r: i64 = 0
    while r < n_rpo {
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            if m.in_op[iid] == MOP_ALLOCA {
                let dst = m.in_dst[iid]
                if dst >= 0 && dst < nvregs0 {
                    let cid = cand_iid.len()
                    vreg_to_cand.insert(dst, cid)
                    cand_iid.push(iid)
                    cand_rpo.push(r)
                    cand_ok.push(1)
                    cand_mw.push(-1)
                    cand_ty.push(-1)
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    let n_cand = cand_iid.len()
    if n_cand == 0 { return 0 }

    // 2. Escape, dominance, and width/type consistency analysis across ALL live blocks of `fid`
    var cur_bb = m.fn_bb_first[fid]
    while cur_bb >= 0 {
        if m.bb_dead[cur_bb] == 0 {
            let use_rpo = cfg.bb_to_rpo.get_or(cur_bb, -1)
            var iid = m.bb_first[cur_bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let mask = mir_op_vreg_mask(op)
                let a = m.in_a[iid]
                let b = m.in_b[iid]
                let c = m.in_c[iid]

                let is_scalar_ld = op == MOP_LOAD && m.in_imm[iid] == 0
                let is_vec_ld = op == MOP_VLOAD && m.in_imm[iid] == 0
                let is_scalar_st = op == MOP_STORE && m.in_imm[iid] == 0
                let is_vec_st = op == MOP_VSTORE && m.in_imm[iid] == 0

                if is_scalar_ld || is_vec_ld {
                    if a >= 0 && a < nvregs0 {
                        let cid = vreg_to_cand.get_or(a, -1)
                        if cid >= 0 && cand_ok[cid] != 0 {
                            if use_rpo < 0 || !mir_dominates(cfg, cand_rpo[cid], use_rpo) {
                                cand_ok[cid] = 0
                            } else {
                                let mw_tag = if is_vec_ld { 1000 + m.in_sub[iid] } else { m.in_sub[iid] }
                                let ty = m.in_ty[iid]
                                if cand_mw[cid] < 0 {
                                    cand_mw[cid] = mw_tag
                                    cand_ty[cid] = ty
                                } else if cand_mw[cid] != mw_tag {
                                    cand_ok[cid] = 0
                                } else if cand_ty[cid] != ty {
                                    if !mir_ty_is_int(cand_ty[cid]) || !mir_ty_is_int(ty) {
                                        cand_ok[cid] = 0
                                    }
                                }
                            }
                        }
                    }
                } else if is_scalar_st || is_vec_st {
                    // Storing the alloca's own address into memory escapes it!
                    mem2reg_mark_escaped(vreg_to_cand, mut cand_ok, b)
                    if a >= 0 && a < nvregs0 {
                        let cid = vreg_to_cand.get_or(a, -1)
                        if cid >= 0 && cand_ok[cid] != 0 {
                            if use_rpo < 0 || !mir_dominates(cfg, cand_rpo[cid], use_rpo) || b < 0 || b >= nvregs0 {
                                cand_ok[cid] = 0
                            } else {
                                let mw_tag = if is_vec_st { 1000 + m.in_sub[iid] } else { m.in_sub[iid] }
                                let val_ty = m.vreg_ty[b]
                                if cand_mw[cid] < 0 {
                                    cand_mw[cid] = mw_tag
                                    cand_ty[cid] = val_ty
                                } else if cand_mw[cid] != mw_tag {
                                    cand_ok[cid] = 0
                                } else if cand_ty[cid] != val_ty {
                                    if !mir_ty_is_int(cand_ty[cid]) || !mir_ty_is_int(val_ty) {
                                        cand_ok[cid] = 0
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // Any other instruction referencing a candidate alloca vreg escapes it
                    if (mask & 1) != 0 { mem2reg_mark_escaped(vreg_to_cand, mut cand_ok, a) }
                    if (mask & 2) != 0 { mem2reg_mark_escaped(vreg_to_cand, mut cand_ok, b) }
                    if (mask & 4) != 0 { mem2reg_mark_escaped(vreg_to_cand, mut cand_ok, c) }
                    if (mask & 8) != 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var k: i64 = 0
                        if op == MOP_PHI {
                            while k < ln {
                                mem2reg_mark_escaped(vreg_to_cand, mut cand_ok, m.aux_b[st + k])
                                k += 1
                            }
                        } else {
                            while k < ln {
                                mem2reg_mark_escaped(vreg_to_cand, mut cand_ok, m.aux_a[st + k])
                                k += 1
                            }
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        cur_bb = m.bb_fn_next[cur_bb]
    }

    // 3. Compact promotable slots (0..n_slots-1)
    var slot_alloca = Vec[i64].with_capacity(n_cand)
    var slot_rpo = Vec[i64].with_capacity(n_cand)
    var slot_ty = Vec[i64].with_capacity(n_cand)
    var vreg_to_slot = HashMap.with_capacity(n_cand)

    var ci: i64 = 0
    while ci < n_cand {
        if cand_ok[ci] != 0 && mem2reg_can_forward(cand_mw[ci], cand_ty[ci], m.in_imm[cand_iid[ci]]) {
            let sid = slot_alloca.len()
            let aiid = cand_iid[ci]
            let avreg = m.in_dst[aiid]
            let sty = if cand_ty[ci] > MT_VOID { cand_ty[ci] } else { MT_I64 }
            slot_alloca.push(aiid)
            slot_rpo.push(cand_rpo[ci])
            slot_ty.push(sty)
            vreg_to_slot.insert(avreg, sid)
        }
        ci += 1
    }

    let n_slots = slot_alloca.len()
    if n_slots == 0 { return 0 }

    // 4. Per-slot def blocks, upward-exposed uses & def-kills for pruned SSA PHI insertion
    // Group accesses by slot using CSR storage, avoiding a slots × blocks matrix.
    var acc_cnt = Vec[i64].zeroed(n_slots)
    r = 0
    while r < n_rpo {
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            let op = m.in_op[iid]
            if op == MOP_LOAD || op == MOP_VLOAD || op == MOP_STORE || op == MOP_VSTORE {
                let a = m.in_a[iid]
                if a >= 0 && a < nvregs0 {
                    let sid = vreg_to_slot.get_or(a, -1)
                    if sid >= 0 {
                        acc_cnt[sid] = acc_cnt[sid] + 1
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    var acc_start = Vec[i64].zeroed(n_slots)
    var total_acc: i64 = 0
    var s: i64 = 0
    while s < n_slots {
        acc_start[s] = total_acc
        total_acc += acc_cnt[s]
        s += 1
    }
    var acc_cur = Vec[i64].zeroed(n_slots)
    var acc_rpo = Vec[i64].zeroed(total_acc)
    var acc_is_store = Vec[i64].zeroed(total_acc)

    r = 0
    while r < n_rpo {
        let bb = cfg.rpo[r]
        var iid = m.bb_first[bb]
        while iid >= 0 {
            let op = m.in_op[iid]
            if op == MOP_LOAD || op == MOP_VLOAD || op == MOP_STORE || op == MOP_VSTORE {
                let a = m.in_a[iid]
                if a >= 0 && a < nvregs0 {
                    let sid = vreg_to_slot.get_or(a, -1)
                    if sid >= 0 {
                        let pos = acc_start[sid] + acc_cur[sid]
                        acc_rpo[pos] = r
                        acc_is_store[pos] = if op == MOP_STORE || op == MOP_VSTORE { 1 } else { 0 }
                        acc_cur[sid] = acc_cur[sid] + 1
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    // 5. Insert minimal pruned MOP_PHI nodes at Iterated Dominance Frontiers
    var ue_stamp = Vec[i64].zeroed(n_rpo)
    var kill_stamp = Vec[i64].zeroed(n_rpo)
    var live_in_stamp = Vec[i64].zeroed(n_rpo)
    var phi_stamp = Vec[i64].zeroed(n_rpo)
    var work_stamp = Vec[i64].zeroed(n_rpo)
    var work = Vec[i64].with_capacity(n_rpo)

    // Only PHIs are allocated during placement, so their instruction IDs
    // are contiguous even when the original function's IDs are interleaved.
    let first_new_phi = m.in_op.len()
    var new_phi_slots = Vec[i64].with_capacity(n_slots * 2)

    // Also track which slots can safely be promoted (reject if live_in escapes alloca dom region)
    var slot_active = Vec[i64].zeroed(n_slots)
    s = 0
    while s < n_slots {
        slot_active[s] = 1
        s += 1
    }

    var stamp: i64 = 0
    s = 0
    while s < n_slots {
        stamp += 1
        let a_st = acc_start[s]
        let a_ln = acc_cnt[s]
        if a_ln > 0 {
            // Compute upward-exposed uses and def-kills per block (accesses are in block-instruction order)
            var k: i64 = 0
            while k < a_ln {
                let br = acc_rpo[a_st + k]
                if acc_is_store[a_st + k] != 0 {
                    kill_stamp[br] = stamp
                } else {
                    if kill_stamp[br] != stamp {
                        ue_stamp[br] = stamp
                    }
                }
                k += 1
            }

            // Backward liveness propagation to find all blocks where slot `s` is live-in
            work.clear()
            k = 0
            while k < a_ln {
                let br = acc_rpo[a_st + k]
                if ue_stamp[br] == stamp && live_in_stamp[br] != stamp {
                    live_in_stamp[br] = stamp
                    work.push(br)
                }
                k += 1
            }
            while work.len() > 0 {
                let cur = work.pop()
                let ps = cfg.pred_start[cur]
                let pl = cfg.pred_len[cur]
                var pi: i64 = 0
                while pi < pl {
                    let p = cfg.preds[ps + pi]
                    if kill_stamp[p] != stamp && live_in_stamp[p] != stamp {
                        live_in_stamp[p] = stamp
                        work.push(p)
                    }
                    pi += 1
                }
            }

            // Seed IDF worklist with all def blocks (blocks that store to slot `s`)
            work.clear()
            k = 0
            while k < a_ln {
                if acc_is_store[a_st + k] != 0 {
                    let br = acc_rpo[a_st + k]
                    if work_stamp[br] != stamp {
                        work_stamp[br] = stamp
                        work.push(br)
                    }
                }
                k += 1
            }

            // Iterated Dominance Frontier + Pruned PHI placement
            let a_rpo = slot_rpo[s]
            var idf_blocks = Vec[i64].with_capacity(8)
            var ok_slot = true
            while work.len() > 0 {
                let b = work.pop()
                let dfs = cfg.df_start[b]
                let dfl = cfg.df_len[b]
                var di: i64 = 0
                while di < dfl {
                    let d = cfg.df_nodes[dfs + di]
                    if phi_stamp[d] != stamp {
                        phi_stamp[d] = stamp
                        if live_in_stamp[d] == stamp {
                            if d == 0 || !mir_dominates(cfg, a_rpo, d) {
                                ok_slot = false
                            } else {
                                idf_blocks.push(d)
                                if work_stamp[d] != stamp {
                                    work_stamp[d] = stamp
                                    work.push(d)
                                }
                            }
                        }
                    }
                    di += 1
                }
            }

            if !ok_slot {
                slot_active[s] = 0
                let av = m.in_dst[slot_alloca[s]]
                let _ = vreg_to_slot.remove(av)
            } else {
                var pi: i64 = 0
                let np = idf_blocks.len()
                while pi < np {
                    let d = idf_blocks[pi]
                    let d_bb = cfg.rpo[d]
                    let dst = mir_new_vreg(mut m, slot_ty[s])
                    let phi_iid = mir_alloc_inst(mut m, MOP_PHI, slot_ty[s], 0, dst, -1, -1, -1, 0)
                    let ps = cfg.pred_start[d]
                    let pl = cfg.pred_len[d]
                    let aux_st = m.aux_a.len()
                    var pk: i64 = 0
                    while pk < pl {
                        m.aux_a.push(cfg.rpo[cfg.preds[ps + pk]])
                        m.aux_b.push(-1)
                        pk += 1
                    }
                    m.in_aux_start[phi_iid] = aux_st
                    m.in_aux_len[phi_iid] = pl
                    mir_link_phi(mut m, d_bb, phi_iid)
                    new_phi_slots.push(s)
                    pi += 1
                }
            }
        }
        s += 1
    }

    let end_new_phi = m.in_op.len()

    // 6. Iterative Cytron et al. Dominator-Tree SSA Renaming
    let entry_bb = cfg.rpo[0]
    var cur_def = Vec[i64].zeroed(n_slots)
    var undef_vreg = Vec[i64].zeroed(n_slots)
    s = 0
    while s < n_slots {
        cur_def[s] = -1
        undef_vreg[s] = -1
        s += 1
    }

    // Each store resolves prior loads in dominator order. PHIs have fresh
    // destinations, so every remap points directly at a surviving definition.
    var vreg_remap = HashMap.with_capacity(total_acc)

    var undo_slot = Vec[i64].with_capacity(n_slots * 4)
    var undo_prev = Vec[i64].with_capacity(n_slots * 4)

    // Explicit dominator-tree DFS stack: (node_rpo, next_child_idx, undo_mark)
    var dfs_node = Vec[i64].with_capacity(n_rpo)
    var dfs_ch = Vec[i64].with_capacity(n_rpo)
    var dfs_mark = Vec[i64].with_capacity(n_rpo)
    var dfs_entered = Vec[i64].with_capacity(n_rpo)

    dfs_node.push(0)
    dfs_ch.push(0)
    dfs_mark.push(0)
    dfs_entered.push(0)

    while dfs_node.len() > 0 {
        let top = dfs_node.len() - 1
        let r_node = dfs_node[top]

        if dfs_entered[top] == 0 {
            dfs_entered[top] = 1
            dfs_mark[top] = undo_slot.len()
            let bb = cfg.rpo[r_node]

            // 6a. Process all instructions in `bb`
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let nxt = m.in_next[iid]
                let op = m.in_op[iid]

                if op == MOP_PHI && iid >= first_new_phi && iid < end_new_phi {
                    let sid = new_phi_slots[iid - first_new_phi]
                    undo_slot.push(sid)
                    undo_prev.push(cur_def[sid])
                    cur_def[sid] = m.in_dst[iid]
                } else if (op == MOP_LOAD || op == MOP_VLOAD) && m.in_imm[iid] == 0 {
                    let a = m.in_a[iid]
                    let sid = vreg_to_slot.get_or(a, -1)
                    if sid >= 0 {
                        var val = cur_def[sid]
                        if val < 0 {
                            if undef_vreg[sid] < 0 {
                                undef_vreg[sid] = mir_emit_undef_const(mut m, entry_bb, slot_ty[sid])
                            }
                            val = undef_vreg[sid]
                        }
                        let dst = m.in_dst[iid]
                        if dst >= 0 { vreg_remap.insert(dst, val) }
                        mir_remove_inst(mut m, iid)
                    }
                } else if (op == MOP_STORE || op == MOP_VSTORE) && m.in_imm[iid] == 0 {
                    let a = m.in_a[iid]
                    let sid = vreg_to_slot.get_or(a, -1)
                    if sid >= 0 {
                        let stored = vreg_remap.get_or(m.in_b[iid], m.in_b[iid])
                        undo_slot.push(sid)
                        undo_prev.push(cur_def[sid])
                        cur_def[sid] = stored
                        mir_remove_inst(mut m, iid)
                    }
                }
                iid = nxt
            }

            // 6b. Fill newly-inserted PHI incoming operands in all CFG successors of `r_node`
            let ss = cfg.succ_start[r_node]
            let sl = cfg.succ_len[r_node]
            var sk: i64 = 0
            while sk < sl {
                let succ_r = cfg.succs[ss + sk]
                let succ_bb = cfg.rpo[succ_r]
                var piid = m.bb_first[succ_bb]
                while piid >= 0 && m.in_op[piid] == MOP_PHI {
                    if piid >= first_new_phi && piid < end_new_phi {
                        let sid = new_phi_slots[piid - first_new_phi]
                        var val = cur_def[sid]
                        if val < 0 {
                            if undef_vreg[sid] < 0 {
                                undef_vreg[sid] = mir_emit_undef_const(mut m, entry_bb, slot_ty[sid])
                            }
                            val = undef_vreg[sid]
                        }
                        let ast = m.in_aux_start[piid]
                        let aln = m.in_aux_len[piid]
                        var ak: i64 = 0
                        while ak < aln {
                            if m.aux_a[ast + ak] == bb {
                                m.aux_b[ast + ak] = val
                            }
                            ak += 1
                        }
                    }
                    piid = m.in_next[piid]
                }
                sk += 1
            }
        }

        // 6c. Descend to next dominator-tree child, or pop and unwind undo stack
        let ci_idx = dfs_ch[top]
        let dlen = cfg.dom_len[r_node]
        if ci_idx < dlen {
            dfs_ch[top] = ci_idx + 1
            let child_r = cfg.dom_ch[cfg.dom_start[r_node] + ci_idx]
            dfs_node.push(child_r)
            dfs_ch.push(0)
            dfs_mark.push(0)
            dfs_entered.push(0)
        } else {
            let mark = dfs_mark[top]
            while undo_slot.len() > mark {
                let sk = undo_slot.pop()
                let pv = undo_prev.pop()
                cur_def[sk] = pv
            }
            let _ = dfs_node.pop()
            let _ = dfs_ch.pop()
            let _ = dfs_mark.pop()
            let _ = dfs_entered.pop()
        }
    }

    // 7. Remove promoted `MOP_ALLOCA` instructions & count promoted slots
    var promoted: i64 = 0
    s = 0
    while s < n_slots {
        if slot_active[s] != 0 {
            mir_remove_inst(mut m, slot_alloca[s])
            promoted += 1
        }
        s += 1
    }

    // 8. Rewrite all remapped load vregs across all live instructions of `fid`
    if vreg_remap.is_empty() { return promoted }
    cur_bb = m.fn_bb_first[fid]
    while cur_bb >= 0 {
        if m.bb_dead[cur_bb] == 0 {
            var iid = m.bb_first[cur_bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let mask = mir_op_vreg_mask(op)
                if (mask & 1) != 0 && m.in_a[iid] >= 0 {
                    m.in_a[iid] = vreg_remap.get_or(m.in_a[iid], m.in_a[iid])
                }
                if (mask & 2) != 0 && m.in_b[iid] >= 0 {
                    m.in_b[iid] = vreg_remap.get_or(m.in_b[iid], m.in_b[iid])
                }
                if (mask & 4) != 0 && m.in_c[iid] >= 0 {
                    m.in_c[iid] = vreg_remap.get_or(m.in_c[iid], m.in_c[iid])
                }
                if (mask & 8) != 0 {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    if op == MOP_PHI {
                        while k < ln {
                            if m.aux_b[st + k] >= 0 {
                                m.aux_b[st + k] = vreg_remap.get_or(m.aux_b[st + k], m.aux_b[st + k])
                            }
                            k += 1
                        }
                    } else {
                        while k < ln {
                            if m.aux_a[st + k] >= 0 {
                                m.aux_a[st + k] = vreg_remap.get_or(m.aux_a[st + k], m.aux_a[st + k])
                            }
                            k += 1
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        cur_bb = m.bb_fn_next[cur_bb]
    }

    promoted
}

@inline
fn sc_vr_get(sc: MirScratch, ep: i64, v: i64) -> i64 {
    if v >= 0 && v < sc.vr_epoch.len() && sc.vr_epoch[v] == ep {
        return sc.vr_val[v]
    }
    -1
}

@inline
fn sc_vr2_remap(sc: MirScratch, ep: i64, v: i64) -> i64 {
    if v >= 0 && v < sc.vr2_epoch.len() && sc.vr2_epoch[v] == ep {
        return sc.vr2_val[v]
    }
    v
}

pub struct MirMem2RegBuf {
    pub op_mask: Bytes,
    pub cand_iid: Vec[i64],
    pub cand_rpo: Vec[i64],
    pub cand_ok: Vec[i64],
    pub cand_mw: Vec[i64],
    pub cand_ty: Vec[i64],
    pub slot_alloca: Vec[i64],
    pub slot_rpo: Vec[i64],
    pub slot_ty: Vec[i64],
    pub slot_loads: Vec[i64],
    pub slot_stores: Vec[i64],
    pub slot_st_r: Vec[i64],
    pub slot_all_r: Vec[i64],
    pub slot_ue_single: Vec[i64],
    pub slot_acc_head: Vec[i64],
    pub slot_acc_tail: Vec[i64],
    pub slot_needs_phi: Vec[i64],
    pub slot_active: Vec[i64],
    pub acc_rpo: Vec[i64],
    pub acc_is_store: Vec[i64],
    pub acc_next: Vec[i64],
    pub new_phi_slots: Vec[i64],
    pub ue_stamp: Vec[i64],
    pub kill_stamp: Vec[i64],
    pub live_in_stamp: Vec[i64],
    pub phi_stamp: Vec[i64],
    pub work_stamp: Vec[i64],
    pub work: Vec[i64],
    pub idf_blocks: Vec[i64],
    pub cur_def: Vec[i64],
    pub undef_vreg: Vec[i64],
    pub undo_slot: Vec[i64],
    pub undo_prev: Vec[i64],
    pub dfs_node: Vec[i64],
    pub dfs_ch: Vec[i64],
    pub dfs_mark: Vec[i64],
    pub dfs_entered: Vec[i64],
    pub cur_stamp: i64,
}

impl MirMem2RegBuf {
    pub fn __drop(mut self) {
        let _op_mask = mir_take_bytes(take self.op_mask)
        let _0 = mir_take_vec(take self.cand_iid)
        let _1 = mir_take_vec(take self.cand_rpo)
        let _2 = mir_take_vec(take self.cand_ok)
        let _3 = mir_take_vec(take self.cand_mw)
        let _4 = mir_take_vec(take self.cand_ty)
        let _5 = mir_take_vec(take self.slot_alloca)
        let _6 = mir_take_vec(take self.slot_rpo)
        let _7 = mir_take_vec(take self.slot_ty)
        let _8 = mir_take_vec(take self.slot_loads)
        let _9 = mir_take_vec(take self.slot_stores)
        let _10 = mir_take_vec(take self.slot_st_r)
        let _11 = mir_take_vec(take self.slot_all_r)
        let _12 = mir_take_vec(take self.slot_ue_single)
        let _13 = mir_take_vec(take self.slot_acc_head)
        let _14 = mir_take_vec(take self.slot_acc_tail)
        let _15 = mir_take_vec(take self.slot_needs_phi)
        let _16 = mir_take_vec(take self.slot_active)
        let _17 = mir_take_vec(take self.acc_rpo)
        let _18 = mir_take_vec(take self.acc_is_store)
        let _19 = mir_take_vec(take self.acc_next)
        let _20 = mir_take_vec(take self.new_phi_slots)
        let _21 = mir_take_vec(take self.ue_stamp)
        let _22 = mir_take_vec(take self.kill_stamp)
        let _23 = mir_take_vec(take self.live_in_stamp)
        let _24 = mir_take_vec(take self.phi_stamp)
        let _25 = mir_take_vec(take self.work_stamp)
        let _26 = mir_take_vec(take self.work)
        let _27 = mir_take_vec(take self.idf_blocks)
        let _28 = mir_take_vec(take self.cur_def)
        let _29 = mir_take_vec(take self.undef_vreg)
        let _30 = mir_take_vec(take self.undo_slot)
        let _31 = mir_take_vec(take self.undo_prev)
        let _32 = mir_take_vec(take self.dfs_node)
        let _33 = mir_take_vec(take self.dfs_ch)
        let _34 = mir_take_vec(take self.dfs_mark)
        let _35 = mir_take_vec(take self.dfs_entered)
    }
}

pub fn mir_m2r_buf_new() -> MirMem2RegBuf {
    MirMem2RegBuf {
        op_mask: mir_op_mask_table(),
        cand_iid: Vec[i64].with_capacity(32),
        cand_rpo: Vec[i64].with_capacity(32),
        cand_ok: Vec[i64].with_capacity(32),
        cand_mw: Vec[i64].with_capacity(32),
        cand_ty: Vec[i64].with_capacity(32),
        slot_alloca: Vec[i64].with_capacity(32),
        slot_rpo: Vec[i64].with_capacity(32),
        slot_ty: Vec[i64].with_capacity(32),
        slot_loads: Vec[i64].with_capacity(32),
        slot_stores: Vec[i64].with_capacity(32),
        slot_st_r: Vec[i64].with_capacity(32),
        slot_all_r: Vec[i64].with_capacity(32),
        slot_ue_single: Vec[i64].with_capacity(32),
        slot_acc_head: Vec[i64].with_capacity(32),
        slot_acc_tail: Vec[i64].with_capacity(32),
        slot_needs_phi: Vec[i64].with_capacity(32),
        slot_active: Vec[i64].with_capacity(32),
        acc_rpo: Vec[i64].with_capacity(64),
        acc_is_store: Vec[i64].with_capacity(64),
        acc_next: Vec[i64].with_capacity(64),
        new_phi_slots: Vec[i64].with_capacity(32),
        ue_stamp: Vec[i64].with_capacity(64),
        kill_stamp: Vec[i64].with_capacity(64),
        live_in_stamp: Vec[i64].with_capacity(64),
        phi_stamp: Vec[i64].with_capacity(64),
        work_stamp: Vec[i64].with_capacity(64),
        work: Vec[i64].with_capacity(64),
        idf_blocks: Vec[i64].with_capacity(16),
        cur_def: Vec[i64].with_capacity(32),
        undef_vreg: Vec[i64].with_capacity(32),
        undo_slot: Vec[i64].with_capacity(64),
        undo_prev: Vec[i64].with_capacity(64),
        dfs_node: Vec[i64].with_capacity(64),
        dfs_ch: Vec[i64].with_capacity(64),
        dfs_mark: Vec[i64].with_capacity(64),
        dfs_entered: Vec[i64].with_capacity(64),
        cur_stamp: 0,
    }
}

@hot
fn mir_mem2reg_remap_uses(
    mut m: MirMod,
    fid: i64,
    vr2_epoch: Vec[i64],
    vr2_val: Vec[i64],
    op_mask: Bytes,
    remap_ep: i64,
    nvregs0: i64
) {
    let _l0 = vr2_epoch.len()
    if op_mask.len() < 256 || _l0 < nvregs0 || vr2_val.len() < nvregs0 { return }
    var cur_bb = m.fn_bb_first[fid]
    while cur_bb >= 0 {
        if m.bb_dead[cur_bb] == 0 {
            var iid = m.bb_first[cur_bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                let mask = op_mask[op]
                if (mask & 1) != 0 {
                    let va = m.in_a[iid]
                    if va >= 0 && va < nvregs0 && vr2_epoch[va] == remap_ep {
                        m.in_a[iid] = vr2_val[va]
                    }
                }
                if (mask & 2) != 0 {
                    let vb = m.in_b[iid]
                    if vb >= 0 && vb < nvregs0 && vr2_epoch[vb] == remap_ep {
                        m.in_b[iid] = vr2_val[vb]
                    }
                }
                if (mask & 4) != 0 {
                    let vc = m.in_c[iid]
                    if vc >= 0 && vc < nvregs0 && vr2_epoch[vc] == remap_ep {
                        m.in_c[iid] = vr2_val[vc]
                    }
                }
                if (mask & 8) != 0 {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    if op == MOP_PHI {
                        while k < ln {
                            let vv = m.aux_b[st + k]
                            if vv >= 0 && vv < nvregs0 && vr2_epoch[vv] == remap_ep {
                                m.aux_b[st + k] = vr2_val[vv]
                            }
                            k += 1
                        }
                    } else {
                        while k < ln {
                            let vv = m.aux_a[st + k]
                            if vv >= 0 && vv < nvregs0 && vr2_epoch[vv] == remap_ep {
                                m.aux_a[st + k] = vr2_val[vv]
                            }
                            k += 1
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        cur_bb = m.bb_fn_next[cur_bb]
    }
}

@hot
fn mir_mem2reg_1bb(
    mut m: MirMod,
    fid: i64,
    entry: i64,
    cand_ep: i64,
    nvregs0: i64,
    mut sc: MirScratch,
    mut buf: MirMem2RegBuf
) -> i64 {
    let n_cand = buf.cand_iid.len()
    // Disqualify any candidate not in `entry`
    var ci: i64 = 0
    while ci < n_cand {
        if m.in_bb[buf.cand_iid[ci]] != entry { buf.cand_ok[ci] = 0 }
        ci += 1
    }

    var cur_bb = m.fn_bb_first[fid]
    while cur_bb >= 0 {
        if m.bb_dead[cur_bb] == 0 {
            let in_entry = cur_bb == entry
            var iid = m.bb_first[cur_bb]
            while iid >= 0 {
                let op = m.in_op[iid]
                if (op == MOP_LOAD || op == MOP_VLOAD) && m.in_imm[iid] == 0 {
                    let a = m.in_a[iid]
                    if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == cand_ep {
                        let cid = sc.vr_val[a]
                        if buf.cand_ok[cid] != 0 {
                            if !in_entry {
                                buf.cand_ok[cid] = 0
                            } else {
                                let mw_tag = if op == MOP_VLOAD { 1000 + m.in_sub[iid] } else { m.in_sub[iid] }
                                let ty = m.in_ty[iid]
                                if buf.cand_mw[cid] < 0 {
                                    buf.cand_mw[cid] = mw_tag
                                    buf.cand_ty[cid] = ty
                                } else if buf.cand_mw[cid] != mw_tag {
                                    buf.cand_ok[cid] = 0
                                } else if buf.cand_ty[cid] != ty {
                                    if !mir_ty_is_int(buf.cand_ty[cid]) || !mir_ty_is_int(ty) {
                                        buf.cand_ok[cid] = 0
                                    }
                                }
                            }
                        }
                    }
                } else if (op == MOP_STORE || op == MOP_VSTORE) && m.in_imm[iid] == 0 {
                    let b = m.in_b[iid]
                    if b >= 0 && b < nvregs0 && sc.vr_epoch[b] == cand_ep {
                        buf.cand_ok[sc.vr_val[b]] = 0
                    }
                    let a = m.in_a[iid]
                    if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == cand_ep {
                        let cid = sc.vr_val[a]
                        if buf.cand_ok[cid] != 0 {
                            if !in_entry || b < 0 || b >= nvregs0 {
                                buf.cand_ok[cid] = 0
                            } else {
                                let mw_tag = if op == MOP_VSTORE { 1000 + m.in_sub[iid] } else { m.in_sub[iid] }
                                let val_ty = m.vreg_ty[b]
                                if buf.cand_mw[cid] < 0 {
                                    buf.cand_mw[cid] = mw_tag
                                    buf.cand_ty[cid] = val_ty
                                } else if buf.cand_mw[cid] != mw_tag {
                                    buf.cand_ok[cid] = 0
                                } else if buf.cand_ty[cid] != val_ty {
                                    if !mir_ty_is_int(buf.cand_ty[cid]) || !mir_ty_is_int(val_ty) {
                                        buf.cand_ok[cid] = 0
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let mask = buf.op_mask[op]
                    if (mask & 1) != 0 {
                        let a = m.in_a[iid]
                        if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == cand_ep { buf.cand_ok[sc.vr_val[a]] = 0 }
                    }
                    if (mask & 2) != 0 {
                        let b = m.in_b[iid]
                        if b >= 0 && b < nvregs0 && sc.vr_epoch[b] == cand_ep { buf.cand_ok[sc.vr_val[b]] = 0 }
                    }
                    if (mask & 4) != 0 {
                        let c = m.in_c[iid]
                        if c >= 0 && c < nvregs0 && sc.vr_epoch[c] == cand_ep { buf.cand_ok[sc.vr_val[c]] = 0 }
                    }
                    if (mask & 8) != 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var k: i64 = 0
                        if op == MOP_PHI {
                            while k < ln {
                                let v = m.aux_b[st + k]
                                if v >= 0 && v < nvregs0 && sc.vr_epoch[v] == cand_ep { buf.cand_ok[sc.vr_val[v]] = 0 }
                                k += 1
                            }
                        } else {
                            while k < ln {
                                let v = m.aux_a[st + k]
                                if v >= 0 && v < nvregs0 && sc.vr_epoch[v] == cand_ep { buf.cand_ok[sc.vr_val[v]] = 0 }
                                k += 1
                            }
                        }
                    }
                }
                iid = m.in_next[iid]
            }
        }
        cur_bb = m.bb_fn_next[cur_bb]
    }

    let slot_ep = mir_scratch_next_vr(mut sc, nvregs0)
    buf.slot_alloca.clear()
    buf.slot_ty.clear()
    ci = 0
    while ci < n_cand {
        if buf.cand_ok[ci] != 0 && mem2reg_can_forward(buf.cand_mw[ci], buf.cand_ty[ci], m.in_imm[buf.cand_iid[ci]]) {
            let sid = buf.slot_alloca.len()
            let aiid = buf.cand_iid[ci]
            let avreg = m.in_dst[aiid]
            let sty = if buf.cand_ty[ci] > MT_VOID { buf.cand_ty[ci] } else { MT_I64 }
            buf.slot_alloca.push(aiid)
            buf.slot_ty.push(sty)
            sc.vr_epoch[avreg] = slot_ep
            sc.vr_val[avreg] = sid
        }
        ci += 1
    }
    let n_slots = buf.slot_alloca.len()
    if n_slots == 0 { return 0 }

    vec_fill_n(mut buf.cur_def, n_slots, -1)
    vec_fill_n(mut buf.undef_vreg, n_slots, -1)

    let remap_ep = mir_scratch_next_vr2(mut sc, nvregs0)
    var has_remap = false

    var iid = m.bb_first[entry]
    while iid >= 0 {
        let nxt = m.in_next[iid]
        let op = m.in_op[iid]
        if (op == MOP_LOAD || op == MOP_VLOAD) && m.in_imm[iid] == 0 {
            let a = m.in_a[iid]
            if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == slot_ep {
                let sid = sc.vr_val[a]
                var val = buf.cur_def[sid]
                if val < 0 {
                    if buf.undef_vreg[sid] < 0 {
                        buf.undef_vreg[sid] = mir_emit_undef_const(mut m, entry, buf.slot_ty[sid])
                    }
                    val = buf.undef_vreg[sid]
                }
                let dst = m.in_dst[iid]
                if dst >= 0 && dst < nvregs0 {
                    sc.vr2_epoch[dst] = remap_ep
                    sc.vr2_val[dst] = val
                    has_remap = true
                }
                mir_remove_inst(mut m, iid)
            }
        } else if (op == MOP_STORE || op == MOP_VSTORE) && m.in_imm[iid] == 0 {
            let a = m.in_a[iid]
            if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == slot_ep {
                let sid = sc.vr_val[a]
                var vb = m.in_b[iid]
                if vb >= 0 && vb < nvregs0 && sc.vr2_epoch[vb] == remap_ep {
                    vb = sc.vr2_val[vb]
                }
                buf.cur_def[sid] = vb
                mir_remove_inst(mut m, iid)
            }
        }
        iid = nxt
    }

    var s: i64 = 0
    while s < n_slots {
        mir_remove_inst(mut m, buf.slot_alloca[s])
        s += 1
    }

    if has_remap {
        mir_mem2reg_remap_uses(mut m, fid, sc.vr2_epoch, sc.vr2_val, buf.op_mask, remap_ep, nvregs0)
    }
    n_slots
}

@hot
fn mir_mem2reg_multi(
    mut m: MirMod,
    fid: i64,
    cand_ep: i64,
    nvregs0: i64,
    n_live_bbs: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    mut buf: MirMem2RegBuf,
    apply_loops: bool,
    all_entry_hint: bool
) -> i64 {
    let init_need = if apply_loops { CFG_LOOPS } else { CFG_EDGES }
    mir_fcfg_ensure(m, fid, init_need, mut fcfg, mut sc)
    let n_rpo = fcfg.n_rpo
    if n_rpo == 0 { return 0 }
    if apply_loops {
        mir_fcfg_apply_loop_depths(mut m, fcfg)
    }
    if fcfg.pred_len[0] != 0 { return 0 }

    let rpo_ep = fcfg.rpo_epoch
    let n_cand = buf.cand_iid.len()
    buf.cand_rpo.clear()
    var any_reach_cand = false
    var all_entry_cand = true
    var remaining_ok: i64 = 0
    var ci: i64 = 0
    if all_entry_hint {
        while ci < n_cand {
            buf.cand_rpo.push(0)
            ci += 1
        }
        any_reach_cand = n_cand > 0
        remaining_ok = n_cand
    } else {
        while ci < n_cand {
            let abb = m.in_bb[buf.cand_iid[ci]]
            let ar = if abb >= 0 && abb < sc.bb_epoch.len() && sc.bb_epoch[abb] == rpo_ep { sc.bb_rpo[abb] } else { -1 }
            buf.cand_rpo.push(ar)
            if ar < 0 {
                buf.cand_ok[ci] = 0
            } else {
                any_reach_cand = true
                remaining_ok += 1
                if ar > 0 { all_entry_cand = false }
            }
            ci += 1
        }
    }
    if !any_reach_cand { return 0 }
    if !all_entry_cand {
        mir_fcfg_ensure(m, fid, CFG_DOMINATORS, mut fcfg, mut sc)
    }

    // 2. Fused escape, dominance, width/type consistency, AND per-candidate access queue in ONE scan!
    vec_fill_n(mut buf.slot_loads, n_cand, 0)
    vec_fill_n(mut buf.slot_stores, n_cand, 0)
    vec_fill_n(mut buf.slot_st_r, n_cand, -2)
    vec_fill_n(mut buf.slot_all_r, n_cand, -2)
    vec_fill_n(mut buf.slot_ue_single, n_cand, 0)
    vec_fill_n(mut buf.slot_acc_head, n_cand, -1)
    vec_fill_n(mut buf.slot_acc_tail, n_cand, -1)
    buf.acc_rpo.clear()
    buf.acc_is_store.clear()
    buf.acc_next.clear()

    var has_pre_phi = false
    var r: i64 = 0
    while r < n_rpo {
        let cur_bb = fcfg.rpo[r]
        let use_pre = if all_entry_cand { 0 } else { fcfg.dom_pre[r] }
        var iid = m.bb_first[cur_bb]
        if iid >= 0 && m.in_op[iid] == MOP_PHI { has_pre_phi = true }
        while iid >= 0 {
            let op = m.in_op[iid]
            if (op == MOP_LOAD || op == MOP_VLOAD) && m.in_imm[iid] == 0 {
                let a = m.in_a[iid]
                if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == cand_ep {
                    let cid = sc.vr_val[a]
                    if buf.cand_ok[cid] != 0 {
                        let cr = buf.cand_rpo[cid]
                        if !all_entry_cand && (fcfg.dom_pre[cr] > use_pre || use_pre >= fcfg.dom_end[cr]) {
                            buf.cand_ok[cid] = 0
                            remaining_ok -= 1
                            if remaining_ok == 0 { return 0 }
                        } else {
                            let mw_tag = if op == MOP_VLOAD { 1000 + m.in_sub[iid] } else { m.in_sub[iid] }
                            let ty = m.in_ty[iid]
                            if buf.cand_mw[cid] < 0 {
                                buf.cand_mw[cid] = mw_tag
                                buf.cand_ty[cid] = ty
                            } else if buf.cand_mw[cid] != mw_tag {
                                buf.cand_ok[cid] = 0
                                remaining_ok -= 1
                                if remaining_ok == 0 { return 0 }
                            } else if buf.cand_ty[cid] != ty {
                                if !mir_ty_is_int(buf.cand_ty[cid]) || !mir_ty_is_int(ty) {
                                    buf.cand_ok[cid] = 0
                                    remaining_ok -= 1
                                    if remaining_ok == 0 { return 0 }
                                }
                            }
                            if buf.cand_ok[cid] != 0 {
                                let idx = buf.acc_rpo.len()
                                buf.acc_rpo.push(r)
                                buf.acc_is_store.push(0)
                                buf.acc_next.push(-1)
                                let tl = buf.slot_acc_tail[cid]
                                if tl < 0 { buf.slot_acc_head[cid] = idx } else { buf.acc_next[tl] = idx }
                                buf.slot_acc_tail[cid] = idx
                                let prev_all = buf.slot_all_r[cid]
                                if prev_all == -2 { buf.slot_all_r[cid] = r }
                                else if prev_all != r { buf.slot_all_r[cid] = -1 }
                                if buf.slot_stores[cid] == 0 { buf.slot_ue_single[cid] = 1 }
                                buf.slot_loads[cid] = buf.slot_loads[cid] + 1
                            }
                        }
                    }
                }
            } else if (op == MOP_STORE || op == MOP_VSTORE) && m.in_imm[iid] == 0 {
                let b = m.in_b[iid]
                if b >= 0 && b < nvregs0 && sc.vr_epoch[b] == cand_ep {
                    let bcid = sc.vr_val[b]
                    if buf.cand_ok[bcid] != 0 {
                        buf.cand_ok[bcid] = 0
                        remaining_ok -= 1
                        if remaining_ok == 0 { return 0 }
                    }
                }
                let a = m.in_a[iid]
                if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == cand_ep {
                    let cid = sc.vr_val[a]
                    if buf.cand_ok[cid] != 0 {
                        let cr = buf.cand_rpo[cid]
                        if b < 0 || b >= nvregs0 ||
                           (!all_entry_cand && (fcfg.dom_pre[cr] > use_pre || use_pre >= fcfg.dom_end[cr]))
                        {
                            buf.cand_ok[cid] = 0
                            remaining_ok -= 1
                            if remaining_ok == 0 { return 0 }
                        } else {
                            let mw_tag = if op == MOP_VSTORE { 1000 + m.in_sub[iid] } else { m.in_sub[iid] }
                            let val_ty = m.vreg_ty[b]
                            if buf.cand_mw[cid] < 0 {
                                buf.cand_mw[cid] = mw_tag
                                buf.cand_ty[cid] = val_ty
                            } else if buf.cand_mw[cid] != mw_tag {
                                buf.cand_ok[cid] = 0
                                remaining_ok -= 1
                                if remaining_ok == 0 { return 0 }
                            } else if buf.cand_ty[cid] != val_ty {
                                if !mir_ty_is_int(buf.cand_ty[cid]) || !mir_ty_is_int(val_ty) {
                                    buf.cand_ok[cid] = 0
                                    remaining_ok -= 1
                                    if remaining_ok == 0 { return 0 }
                                }
                            }
                            if buf.cand_ok[cid] != 0 {
                                let idx = buf.acc_rpo.len()
                                buf.acc_rpo.push(r)
                                buf.acc_is_store.push(1)
                                buf.acc_next.push(-1)
                                let tl = buf.slot_acc_tail[cid]
                                if tl < 0 { buf.slot_acc_head[cid] = idx } else { buf.acc_next[tl] = idx }
                                buf.slot_acc_tail[cid] = idx
                                let prev_all = buf.slot_all_r[cid]
                                if prev_all == -2 { buf.slot_all_r[cid] = r }
                                else if prev_all != r { buf.slot_all_r[cid] = -1 }
                                buf.slot_stores[cid] = buf.slot_stores[cid] + 1
                                let prev_st = buf.slot_st_r[cid]
                                if prev_st == -2 { buf.slot_st_r[cid] = r }
                                else if prev_st != r { buf.slot_st_r[cid] = -1 }
                            }
                        }
                    }
                }
            } else {
                let mask = buf.op_mask[op]
                if (mask & 1) != 0 {
                    let a = m.in_a[iid]
                    if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == cand_ep {
                        let cid = sc.vr_val[a]
                        if buf.cand_ok[cid] != 0 {
                            buf.cand_ok[cid] = 0
                            remaining_ok -= 1
                            if remaining_ok == 0 { return 0 }
                        }
                    }
                }
                if (mask & 2) != 0 {
                    let b = m.in_b[iid]
                    if b >= 0 && b < nvregs0 && sc.vr_epoch[b] == cand_ep {
                        let cid = sc.vr_val[b]
                        if buf.cand_ok[cid] != 0 {
                            buf.cand_ok[cid] = 0
                            remaining_ok -= 1
                            if remaining_ok == 0 { return 0 }
                        }
                    }
                }
                if (mask & 4) != 0 {
                    let c = m.in_c[iid]
                    if c >= 0 && c < nvregs0 && sc.vr_epoch[c] == cand_ep {
                        let cid = sc.vr_val[c]
                        if buf.cand_ok[cid] != 0 {
                            buf.cand_ok[cid] = 0
                            remaining_ok -= 1
                            if remaining_ok == 0 { return 0 }
                        }
                    }
                }
                if (mask & 8) != 0 {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    var k: i64 = 0
                    if op == MOP_PHI {
                        while k < ln {
                            let v = m.aux_b[st + k]
                            if v >= 0 && v < nvregs0 && sc.vr_epoch[v] == cand_ep {
                                let cid = sc.vr_val[v]
                                if buf.cand_ok[cid] != 0 {
                                    buf.cand_ok[cid] = 0
                                    remaining_ok -= 1
                                    if remaining_ok == 0 { return 0 }
                                }
                            }
                            k += 1
                        }
                    } else {
                        while k < ln {
                            let v = m.aux_a[st + k]
                            if v >= 0 && v < nvregs0 && sc.vr_epoch[v] == cand_ep {
                                let cid = sc.vr_val[v]
                                if buf.cand_ok[cid] != 0 {
                                    buf.cand_ok[cid] = 0
                                    remaining_ok -= 1
                                    if remaining_ok == 0 { return 0 }
                                }
                            }
                            k += 1
                        }
                    }
                }
            }
            iid = m.in_next[iid]
        }
        r += 1
    }

    // Only scan unreachable live blocks if any exist (almost never!)
    if n_live_bbs < 0 || n_live_bbs > n_rpo {
        var cur_bb = m.fn_bb_first[fid]
        while cur_bb >= 0 {
            if m.bb_dead[cur_bb] == 0 && (cur_bb >= sc.bb_epoch.len() || sc.bb_epoch[cur_bb] != rpo_ep) {
                var iid = m.bb_first[cur_bb]
                while iid >= 0 {
                    let op = m.in_op[iid]
                    let mask = buf.op_mask[op]
                    if (mask & 1) != 0 {
                        let a = m.in_a[iid]
                        if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == cand_ep { buf.cand_ok[sc.vr_val[a]] = 0 }
                    }
                    if (mask & 2) != 0 {
                        let b = m.in_b[iid]
                        if b >= 0 && b < nvregs0 && sc.vr_epoch[b] == cand_ep { buf.cand_ok[sc.vr_val[b]] = 0 }
                    }
                    if (mask & 4) != 0 {
                        let c = m.in_c[iid]
                        if c >= 0 && c < nvregs0 && sc.vr_epoch[c] == cand_ep { buf.cand_ok[sc.vr_val[c]] = 0 }
                    }
                    if (mask & 8) != 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var k: i64 = 0
                        if op == MOP_PHI {
                            while k < ln {
                                let v = m.aux_b[st + k]
                                if v >= 0 && v < nvregs0 && sc.vr_epoch[v] == cand_ep { buf.cand_ok[sc.vr_val[v]] = 0 }
                                k += 1
                            }
                        } else {
                            while k < ln {
                                let v = m.aux_a[st + k]
                                if v >= 0 && v < nvregs0 && sc.vr_epoch[v] == cand_ep { buf.cand_ok[sc.vr_val[v]] = 0 }
                                k += 1
                            }
                        }
                    }
                    iid = m.in_next[iid]
                }
            }
            cur_bb = m.bb_fn_next[cur_bb]
        }
    }

    // 3. Compact promotable slots in-place (0..n_slots-1) with pre-collected access queues!
    let slot_ep = mir_scratch_next_vr(mut sc, nvregs0)
    buf.slot_alloca.clear()
    buf.slot_rpo.clear()
    buf.slot_ty.clear()
    buf.slot_needs_phi.clear()
    buf.slot_active.clear()
    var any_needs_phi = false
    ci = 0
    while ci < n_cand {
        if buf.cand_ok[ci] != 0 && mem2reg_can_forward(buf.cand_mw[ci], buf.cand_ty[ci], m.in_imm[buf.cand_iid[ci]]) {
            let sid = buf.slot_alloca.len()
            let aiid = buf.cand_iid[ci]
            let avreg = m.in_dst[aiid]
            let sty = if buf.cand_ty[ci] > MT_VOID { buf.cand_ty[ci] } else { MT_I64 }
            buf.slot_alloca.push(aiid)
            buf.slot_rpo.push(buf.cand_rpo[ci])
            buf.slot_ty.push(sty)
            let ld = buf.slot_loads[ci]
            let st_c = buf.slot_stores[ci]
            let st_r = buf.slot_st_r[ci]
            let all_r = buf.slot_all_r[ci]
            let ue_s = buf.slot_ue_single[ci]
            buf.slot_acc_head[sid] = buf.slot_acc_head[ci]
            let single_bb_killed = all_r >= 0 && ue_s == 0
            if ld > 0 && st_c > 0 && st_r != 0 && !single_bb_killed {
                buf.slot_needs_phi.push(1)
                any_needs_phi = true
            } else {
                buf.slot_needs_phi.push(0)
            }
            buf.slot_active.push(1)
            sc.vr_epoch[avreg] = slot_ep
            sc.vr_val[avreg] = sid
        }
        ci += 1
    }

    let n_slots = buf.slot_alloca.len()
    if n_slots == 0 { return 0 }
    var s: i64 = 0

    let first_new_phi = m.in_op.len()
    buf.new_phi_slots.clear()

    if any_needs_phi {
        mir_fcfg_ensure(m, fid, CFG_DOM_DF, mut fcfg, mut sc)

        // 5. Insert minimal pruned MOP_PHI nodes at Iterated Dominance Frontiers
        // Monotonic `buf.cur_stamp` avoids zeroing all 5 `n_rpo` stamp arrays per function!
        while buf.ue_stamp.len() < n_rpo { buf.ue_stamp.push(0) }
        while buf.kill_stamp.len() < n_rpo { buf.kill_stamp.push(0) }
        while buf.live_in_stamp.len() < n_rpo { buf.live_in_stamp.push(0) }
        while buf.phi_stamp.len() < n_rpo { buf.phi_stamp.push(0) }
        while buf.work_stamp.len() < n_rpo { buf.work_stamp.push(0) }

        var stamp: i64 = buf.cur_stamp
        s = 0
        while s < n_slots {
            if buf.slot_needs_phi[s] != 0 {
                stamp += 1
                var k = buf.slot_acc_head[s]
                while k >= 0 {
                    let br = buf.acc_rpo[k]
                    if buf.acc_is_store[k] != 0 {
                        buf.kill_stamp[br] = stamp
                    } else if buf.kill_stamp[br] != stamp {
                        buf.ue_stamp[br] = stamp
                    }
                    k = buf.acc_next[k]
                }

                buf.work.clear()
                k = buf.slot_acc_head[s]
                while k >= 0 {
                    let br = buf.acc_rpo[k]
                    if buf.ue_stamp[br] == stamp && buf.live_in_stamp[br] != stamp {
                        buf.live_in_stamp[br] = stamp
                        buf.work.push(br)
                    }
                    k = buf.acc_next[k]
                }
                while buf.work.len() > 0 {
                    let cur = buf.work.pop()
                    let ps = fcfg.pred_start[cur]
                    let pl = fcfg.pred_len[cur]
                    var pi: i64 = 0
                    while pi < pl {
                        let p = fcfg.preds[ps + pi]
                        if buf.kill_stamp[p] != stamp && buf.live_in_stamp[p] != stamp {
                            buf.live_in_stamp[p] = stamp
                            buf.work.push(p)
                        }
                        pi += 1
                    }
                }

                buf.work.clear()
                k = buf.slot_acc_head[s]
                while k >= 0 {
                    if buf.acc_is_store[k] != 0 {
                        let br = buf.acc_rpo[k]
                        if buf.work_stamp[br] != stamp {
                            buf.work_stamp[br] = stamp
                            buf.work.push(br)
                        }
                    }
                    k = buf.acc_next[k]
                }

                let a_rpo = buf.slot_rpo[s]
                let a_pre = fcfg.dom_pre[a_rpo]
                let a_end = fcfg.dom_end[a_rpo]
                buf.idf_blocks.clear()
                var ok_slot = true
                while buf.work.len() > 0 {
                    let b = buf.work.pop()
                    let dfs = fcfg.df_start[b]
                    let dfl = fcfg.df_len[b]
                    var di: i64 = 0
                    while di < dfl {
                        let d = fcfg.df_nodes[dfs + di]
                        if buf.phi_stamp[d] != stamp {
                            buf.phi_stamp[d] = stamp
                            if buf.live_in_stamp[d] == stamp {
                                let d_pre = fcfg.dom_pre[d]
                                if d == 0 || a_pre > d_pre || d_pre >= a_end {
                                    ok_slot = false
                                } else {
                                    buf.idf_blocks.push(d)
                                    if buf.work_stamp[d] != stamp {
                                        buf.work_stamp[d] = stamp
                                        buf.work.push(d)
                                    }
                                }
                            }
                        }
                        di += 1
                    }
                }

                if !ok_slot {
                    buf.slot_active[s] = 0
                    let av = m.in_dst[buf.slot_alloca[s]]
                    sc.vr_epoch[av] = 0
                } else {
                    var pi: i64 = 0
                    let np = buf.idf_blocks.len()
                    while pi < np {
                        let d = buf.idf_blocks[pi]
                        let d_bb = fcfg.rpo[d]
                        let dst = mir_new_vreg(mut m, buf.slot_ty[s])
                        let phi_iid = mir_alloc_inst(mut m, MOP_PHI, buf.slot_ty[s], 0, dst, -1, -1, -1, 0)
                        let ps = fcfg.pred_start[d]
                        let pl = fcfg.pred_len[d]
                        let aux_st = m.aux_a.len()
                        var pk: i64 = 0
                        while pk < pl {
                            m.aux_a.push(fcfg.rpo[fcfg.preds[ps + pk]])
                            m.aux_b.push(-1)
                            pk += 1
                        }
                        m.in_aux_start[phi_iid] = aux_st
                        m.in_aux_len[phi_iid] = pl
                        mir_link_phi(mut m, d_bb, phi_iid)
                        buf.new_phi_slots.push(s)
                        pi += 1
                    }
                }
            }
            s += 1
        }
        buf.cur_stamp = stamp
    }

    let end_new_phi = m.in_op.len()
    let has_new_phis = end_new_phi > first_new_phi

    // 6. Iterative Cytron et al. Dominator-Tree SSA Renaming
    let entry_bb = fcfg.rpo[0]
    vec_fill_n(mut buf.cur_def, n_slots, -1)
    vec_fill_n(mut buf.undef_vreg, n_slots, -1)

    let remap_ep = mir_scratch_next_vr2(mut sc, nvregs0)
    var has_remap = false

    if !any_needs_phi {
        // Fast linear RPO rename with inline operand remapping (strict dominance order!).
        var rr: i64 = 0
        while rr < n_rpo {
            let bb = fcfg.rpo[rr]
            var iid = m.bb_first[bb]
            while iid >= 0 {
                let nxt = m.in_next[iid]
                let op = m.in_op[iid]
                var handled = false
                if (op == MOP_LOAD || op == MOP_VLOAD) && m.in_imm[iid] == 0 {
                    let a = m.in_a[iid]
                    if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == slot_ep {
                        let sid = sc.vr_val[a]
                        var val = buf.cur_def[sid]
                        if val < 0 {
                            if buf.undef_vreg[sid] < 0 {
                                buf.undef_vreg[sid] = mir_emit_undef_const(mut m, entry_bb, buf.slot_ty[sid])
                            }
                            val = buf.undef_vreg[sid]
                        }
                        let dst = m.in_dst[iid]
                        if dst >= 0 && dst < nvregs0 {
                            sc.vr2_epoch[dst] = remap_ep
                            sc.vr2_val[dst] = val
                            has_remap = true
                        }
                        mir_remove_inst(mut m, iid)
                        handled = true
                    }
                } else if (op == MOP_STORE || op == MOP_VSTORE) && m.in_imm[iid] == 0 {
                    let a = m.in_a[iid]
                    if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == slot_ep {
                        let sid = sc.vr_val[a]
                        var stored = m.in_b[iid]
                        if stored >= 0 && stored < nvregs0 && sc.vr2_epoch[stored] == remap_ep {
                            stored = sc.vr2_val[stored]
                        }
                        buf.cur_def[sid] = stored
                        mir_remove_inst(mut m, iid)
                        handled = true
                    }
                }
                if !handled && has_remap && op != MOP_PHI {
                    let mask = buf.op_mask[op]
                    if (mask & 1) != 0 {
                        let v = m.in_a[iid]
                        if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.in_a[iid] = sc.vr2_val[v] }
                    }
                    if (mask & 2) != 0 {
                        let v = m.in_b[iid]
                        if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.in_b[iid] = sc.vr2_val[v] }
                    }
                    if (mask & 4) != 0 {
                        let v = m.in_c[iid]
                        if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.in_c[iid] = sc.vr2_val[v] }
                    }
                    if (mask & 8) != 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var k: i64 = 0
                        while k < ln {
                            let v = m.aux_a[st + k]
                            if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.aux_a[st + k] = sc.vr2_val[v] }
                            k += 1
                        }
                    }
                }
                iid = nxt
            }
            rr += 1
        }
    } else {
        buf.undo_slot.clear()
        buf.undo_prev.clear()
        buf.dfs_node.clear()
        buf.dfs_ch.clear()
        buf.dfs_mark.clear()
        buf.dfs_entered.clear()

        buf.dfs_node.push(0)
        buf.dfs_ch.push(0)
        buf.dfs_mark.push(0)
        buf.dfs_entered.push(0)

        while buf.dfs_node.len() > 0 {
            let top = buf.dfs_node.len() - 1
            let r_node = buf.dfs_node[top]

            if buf.dfs_entered[top] == 0 {
                buf.dfs_entered[top] = 1
                buf.dfs_mark[top] = buf.undo_slot.len()
                let bb = fcfg.rpo[r_node]

                var iid = m.bb_first[bb]
                while iid >= 0 {
                    let nxt = m.in_next[iid]
                    let op = m.in_op[iid]
                    var handled = false

                    if has_new_phis && op == MOP_PHI && iid >= first_new_phi && iid < end_new_phi {
                        let sid = buf.new_phi_slots[iid - first_new_phi]
                        buf.undo_slot.push(sid)
                        buf.undo_prev.push(buf.cur_def[sid])
                        buf.cur_def[sid] = m.in_dst[iid]
                        handled = true
                    } else if (op == MOP_LOAD || op == MOP_VLOAD) && m.in_imm[iid] == 0 {
                        let a = m.in_a[iid]
                        if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == slot_ep {
                            let sid = sc.vr_val[a]
                            var val = buf.cur_def[sid]
                            if val < 0 {
                                if buf.undef_vreg[sid] < 0 {
                                    buf.undef_vreg[sid] = mir_emit_undef_const(mut m, entry_bb, buf.slot_ty[sid])
                                }
                                val = buf.undef_vreg[sid]
                            }
                            let dst = m.in_dst[iid]
                            if dst >= 0 && dst < nvregs0 {
                                sc.vr2_epoch[dst] = remap_ep
                                sc.vr2_val[dst] = val
                                has_remap = true
                            }
                            mir_remove_inst(mut m, iid)
                            handled = true
                        }
                    } else if (op == MOP_STORE || op == MOP_VSTORE) && m.in_imm[iid] == 0 {
                        let a = m.in_a[iid]
                        if a >= 0 && a < nvregs0 && sc.vr_epoch[a] == slot_ep {
                            let sid = sc.vr_val[a]
                            var stored = m.in_b[iid]
                            if stored >= 0 && stored < nvregs0 && sc.vr2_epoch[stored] == remap_ep {
                                stored = sc.vr2_val[stored]
                            }
                            buf.undo_slot.push(sid)
                            buf.undo_prev.push(buf.cur_def[sid])
                            buf.cur_def[sid] = stored
                            mir_remove_inst(mut m, iid)
                            handled = true
                        }
                    }
                    if !handled && has_remap && op != MOP_PHI {
                        let mask = buf.op_mask[op]
                        if (mask & 1) != 0 {
                            let v = m.in_a[iid]
                            if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.in_a[iid] = sc.vr2_val[v] }
                        }
                        if (mask & 2) != 0 {
                            let v = m.in_b[iid]
                            if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.in_b[iid] = sc.vr2_val[v] }
                        }
                        if (mask & 4) != 0 {
                            let v = m.in_c[iid]
                            if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.in_c[iid] = sc.vr2_val[v] }
                        }
                        if (mask & 8) != 0 {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            var k: i64 = 0
                            while k < ln {
                                let v = m.aux_a[st + k]
                                if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep { m.aux_a[st + k] = sc.vr2_val[v] }
                                k += 1
                            }
                        }
                    }
                    iid = nxt
                }

                if has_new_phis {
                    let ss = fcfg.succ_start[r_node]
                    let sl = fcfg.succ_len[r_node]
                    var sk: i64 = 0
                    while sk < sl {
                        let succ_r = fcfg.succs[ss + sk]
                        let succ_bb = fcfg.rpo[succ_r]
                        var piid = m.bb_first[succ_bb]
                        while piid >= 0 && m.in_op[piid] == MOP_PHI {
                            if piid >= first_new_phi && piid < end_new_phi {
                                let sid = buf.new_phi_slots[piid - first_new_phi]
                                var val = buf.cur_def[sid]
                                if val < 0 {
                                    if buf.undef_vreg[sid] < 0 {
                                        buf.undef_vreg[sid] = mir_emit_undef_const(mut m, entry_bb, buf.slot_ty[sid])
                                    }
                                    val = buf.undef_vreg[sid]
                                }
                                let ast = m.in_aux_start[piid]
                                let aln = m.in_aux_len[piid]
                                var ak: i64 = 0
                                while ak < aln {
                                    if m.aux_a[ast + ak] == bb {
                                        m.aux_b[ast + ak] = val
                                    }
                                    ak += 1
                                }
                            }
                            piid = m.in_next[piid]
                        }
                        sk += 1
                    }
                }
            }

            let ci_idx = buf.dfs_ch[top]
            let dlen = fcfg.dom_len[r_node]
            if ci_idx < dlen {
                buf.dfs_ch[top] = ci_idx + 1
                let child_r = fcfg.dom_ch[fcfg.dom_start[r_node] + ci_idx]
                buf.dfs_node.push(child_r)
                buf.dfs_ch.push(0)
                buf.dfs_mark.push(0)
                buf.dfs_entered.push(0)
            } else {
                let mark = buf.dfs_mark[top]
                while buf.undo_slot.len() > mark {
                    let sk = buf.undo_slot.pop()
                    let pv = buf.undo_prev.pop()
                    buf.cur_def[sk] = pv
                }
                let _ = buf.dfs_node.pop()
                let _ = buf.dfs_ch.pop()
                let _ = buf.dfs_mark.pop()
                let _ = buf.dfs_entered.pop()
            }
        }
    }

    // 7. Remove promoted `MOP_ALLOCA` instructions & count promoted slots
    var promoted: i64 = 0
    s = 0
    while s < n_slots {
        if buf.slot_active[s] != 0 {
            mir_remove_inst(mut m, buf.slot_alloca[s])
            promoted += 1
        }
        s += 1
    }

    // 8. Non-PHI reachable uses were already remapped inline in Step 6!
    //    Only patch pre-existing MOP_PHIs (or full scan if unreachable live blocks exist).
    if has_remap {
        if n_live_bbs < 0 || n_live_bbs > n_rpo {
            mir_mem2reg_remap_uses(mut m, fid, sc.vr2_epoch, sc.vr2_val, buf.op_mask, remap_ep, nvregs0)
        } else if has_pre_phi {
            var pr: i64 = 0
            while pr < n_rpo {
                var piid = m.bb_first[fcfg.rpo[pr]]
                while piid >= 0 && m.in_op[piid] == MOP_PHI {
                    if !has_new_phis || piid < first_new_phi || piid >= end_new_phi {
                        let st = m.in_aux_start[piid]
                        let ln = m.in_aux_len[piid]
                        var k: i64 = 0
                        while k < ln {
                            let v = m.aux_b[st + k]
                            if v >= 0 && v < nvregs0 && sc.vr2_epoch[v] == remap_ep {
                                m.aux_b[st + k] = sc.vr2_val[v]
                            }
                            k += 1
                        }
                    }
                    piid = m.in_next[piid]
                }
                pr += 1
            }
        }
    }
    promoted
}

/// Zero-allocation pruned SSA construction (`mem2reg`) backed by reusable
/// `MirFastCfg`, `MirScratch`, and `MirMem2RegBuf`.
@hot
pub fn mir_mem2reg_fast(
    mut m: MirMod,
    fid: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    mut buf: MirMem2RegBuf,
    apply_loops: bool
) -> i64 {
    if fid < 0 || fid >= m.fn_entry_bb.len() { return 0 }
    let entry = m.fn_entry_bb[fid]
    if entry < 0 || entry >= m.bb_first.len() || m.bb_dead[entry] != 0 { return 0 }

    let nvregs0 = m.vreg_ty.len()
    let cand_ep = mir_scratch_next_vr(mut sc, nvregs0)
    buf.cand_iid.clear()
    buf.cand_ok.clear()
    buf.cand_mw.clear()
    buf.cand_ty.clear()

    // Fused pre-check + candidate collection + live BB count in ONE scan!
    var n_live_bbs: i64 = 0
    var scan_bb = m.fn_bb_first[fid]
    while scan_bb >= 0 {
        if m.bb_dead[scan_bb] == 0 {
            n_live_bbs += 1
            var si = m.bb_first[scan_bb]
            while si >= 0 {
                if m.in_op[si] == MOP_ALLOCA {
                    let dst = m.in_dst[si]
                    if dst >= 0 && dst < nvregs0 {
                        let cid = buf.cand_iid.len()
                        sc.vr_epoch[dst] = cand_ep
                        sc.vr_val[dst] = cid
                        buf.cand_iid.push(si)
                        buf.cand_ok.push(1)
                        buf.cand_mw.push(-1)
                        buf.cand_ty.push(-1)
                    }
                }
                si = m.in_next[si]
            }
        }
        scan_bb = m.bb_fn_next[scan_bb]
    }

    if buf.cand_iid.len() == 0 {
        if apply_loops {
            mir_fcfg_ensure(m, fid, CFG_LOOPS, mut fcfg, mut sc)
            mir_fcfg_apply_loop_depths(mut m, fcfg)
        }
        return 0
    }

    if mir_bb_succ_count(m, entry) == 0 {
        if apply_loops {
            m.bb_loop_depth[entry] = 0
        }
        return mir_mem2reg_1bb(mut m, fid, entry, cand_ep, nvregs0, mut sc, mut buf)
    }

    mir_mem2reg_multi(mut m, fid, cand_ep, nvregs0, n_live_bbs, mut fcfg, mut sc, mut buf, apply_loops, false)
}

/// Fast path for compiler-lowered & inlined MIR where every `MOP_ALLOCA` lives in `entry_bb`.
/// Scans ONLY `entry_bb` to discover allocas (avoiding full-function scans on alloca-free fns!).
@hot
pub fn mir_mem2reg_entry_fast(
    mut m: MirMod,
    fid: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    mut buf: MirMem2RegBuf,
    apply_loops: bool
) -> i64 {
    if fid < 0 || fid >= m.fn_entry_bb.len() { return 0 }
    let entry = m.fn_entry_bb[fid]
    if entry < 0 || entry >= m.bb_first.len() || m.bb_dead[entry] != 0 { return 0 }

    let nvregs0 = m.vreg_ty.len()
    let cand_ep = mir_scratch_next_vr(mut sc, nvregs0)
    buf.cand_iid.clear()
    buf.cand_ok.clear()
    buf.cand_mw.clear()
    buf.cand_ty.clear()

    var si = m.bb_first[entry]
    while si >= 0 {
        if m.in_op[si] == MOP_ALLOCA {
            let dst = m.in_dst[si]
            if dst >= 0 && dst < nvregs0 {
                let cid = buf.cand_iid.len()
                sc.vr_epoch[dst] = cand_ep
                sc.vr_val[dst] = cid
                buf.cand_iid.push(si)
                buf.cand_ok.push(1)
                buf.cand_mw.push(-1)
                buf.cand_ty.push(-1)
            }
        }
        si = m.in_next[si]
    }

    if buf.cand_iid.len() == 0 {
        if apply_loops {
            mir_fcfg_ensure(m, fid, CFG_LOOPS, mut fcfg, mut sc)
            mir_fcfg_apply_loop_depths(mut m, fcfg)
        }
        return 0
    }

    if mir_bb_succ_count(m, entry) == 0 {
        if apply_loops {
            m.bb_loop_depth[entry] = 0
        }
        return mir_mem2reg_1bb(mut m, fid, entry, cand_ep, nvregs0, mut sc, mut buf)
    }

    mir_mem2reg_multi(mut m, fid, cand_ep, nvregs0, m.fn_bb_count[fid], mut fcfg, mut sc, mut buf, apply_loops, true)
}

pub fn mir_mem2reg_scratch(
    mut m: MirMod,
    fid: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    apply_loops: bool
) -> i64 {
    var buf = mir_m2r_buf_new()
    mir_mem2reg_fast(mut m, fid, mut fcfg, mut sc, mut buf, apply_loops)
}

// ===========================================================================
// 9. SSA & Structural Verifier (`mir_verify`)
// ===========================================================================

fn mir_verr(fname: str, bb: i64, iid: i64, msg: str) -> str {
    var sb = StringBuilder.with_capacity(96)
    sb.push_str("fn @")
    sb.push_str(fname)
    if bb >= 0 {
        sb.push_str(" bb")
        sb.push_i64(bb)
    }
    if iid >= 0 {
        sb.push_str(" inst#")
        sb.push_i64(iid)
    }
    sb.push_str(": ")
    sb.push_str(msg)
    sb.finish()
}

@inline
fn mir_verify_use_fast(
    m: MirMod,
    fcfg: MirFastCfg,
    sc: MirScratch,
    inst_ord: Vec[i64],
    rbb: i64,
    use_pre: i64,
    use_ord: i64,
    v: i64
) -> bool {
    if v < 0 || v >= m.vreg_ty.len() { return false }
    let d = m.vreg_def[v]
    if d < 0 || d >= m.in_op.len() || m.in_dead[d] != 0 || m.in_dst[d] != v { return false }
    let dbb = m.in_bb[d]
    if dbb == rbb { return inst_ord[d] < use_ord }
    if dbb < 0 || dbb >= sc.bb_epoch.len() || sc.bb_epoch[dbb] != fcfg.rpo_epoch { return false }
    let dr = sc.bb_rpo[dbb]
    fcfg.dom_pre[dr] <= use_pre && use_pre < fcfg.dom_end[dr]
}

fn mir_verify_use_err(
    m: MirMod,
    fcfg: MirFastCfg,
    sc: MirScratch,
    inst_ord: Vec[i64],
    fid: i64,
    use_bb: i64,
    use_rpo: i64,
    use_iid: i64,
    v: i64
) -> str {
    let fname = m.fn_names.get(fid)
    if v < 0 || v >= m.vreg_ty.len() {
        return mir_verr(fname, use_bb, use_iid, str.concat("out-of-range vreg %", str.from_i64(v)))
    }
    let def_iid = m.vreg_def[v]
    if def_iid < 0 || def_iid >= m.in_op.len() || m.in_dead[def_iid] != 0 || m.in_dst[def_iid] != v {
        return mir_verr(fname, use_bb, use_iid, str.concat("use of undefined vreg %", str.from_i64(v)))
    }
    let def_bb = m.in_bb[def_iid]
    if def_bb < 0 || def_bb >= m.bb_fn.len() || m.bb_dead[def_bb] != 0 || m.bb_fn[def_bb] != fid {
        return mir_verr(fname, use_bb, use_iid, str.concat("vreg %", str.concat(str.from_i64(v), " defined outside function")))
    }
    let def_rpo = fcfg_bb_rpo(fcfg, sc, def_bb)
    if def_rpo < 0 {
        return mir_verr(fname, use_bb, use_iid, str.concat("vreg %", str.concat(str.from_i64(v), " defined in unreachable block")))
    }
    if def_bb == use_bb {
        if inst_ord[def_iid] >= inst_ord[use_iid] {
            return mir_verr(fname, use_bb, use_iid, str.concat("vreg %", str.concat(str.from_i64(v), " used before definition in same block")))
        }
    } else if !fcfg_dominates(fcfg, def_rpo, use_rpo) {
        return mir_verr(fname, use_bb, use_iid, str.concat("vreg %", str.concat(str.from_i64(v), " def does not dominate use")))
    }
    ""
}

@inline
fn mir_verify_use_1bb_fast(m: MirMod, inst_ord: Vec[i64], entry: i64, use_ord: i64, v: i64) -> bool {
    if v < 0 || v >= m.vreg_ty.len() { return false }
    let d = m.vreg_def[v]
    if d < 0 || d >= m.in_op.len() || m.in_dead[d] != 0 || m.in_dst[d] != v { return false }
    m.in_bb[d] == entry && inst_ord[d] < use_ord
}

fn mir_verify_use_1bb_err(m: MirMod, inst_ord: Vec[i64], fid: i64, entry: i64, use_iid: i64, v: i64) -> str {
    let fname = m.fn_names.get(fid)
    if v < 0 || v >= m.vreg_ty.len() {
        return mir_verr(fname, entry, use_iid, str.concat("out-of-range vreg %", str.from_i64(v)))
    }
    let def_iid = m.vreg_def[v]
    if def_iid < 0 || def_iid >= m.in_op.len() || m.in_dead[def_iid] != 0 || m.in_dst[def_iid] != v {
        return mir_verr(fname, entry, use_iid, str.concat("use of undefined vreg %", str.from_i64(v)))
    }
    let def_bb = m.in_bb[def_iid]
    if def_bb < 0 || def_bb >= m.bb_fn.len() || m.bb_dead[def_bb] != 0 || m.bb_fn[def_bb] != fid {
        return mir_verr(fname, entry, use_iid, str.concat("vreg %", str.concat(str.from_i64(v), " defined outside function")))
    }
    if def_bb != entry {
        return mir_verr(fname, entry, use_iid, str.concat("vreg %", str.concat(str.from_i64(v), " defined in unreachable block")))
    }
    if inst_ord[def_iid] >= inst_ord[use_iid] {
        return mir_verr(fname, entry, use_iid, str.concat("vreg %", str.concat(str.from_i64(v), " used before definition in same block")))
    }
    ""
}

/// Cold descriptive fallback called ONLY when fast validation detects a violation,
/// ensuring exact diagnostic messages while keeping hot verification loops string-free.
fn mir_verify_slow(m: MirMod) -> str {
    let n_fns = m.fn_names.len()
    let n_bbs = m.bb_first.len()
    let n_insts = m.in_op.len()
    let n_vregs = m.vreg_ty.len()
    let n_aux_a = m.aux_a.len()
    let n_aux_b = m.aux_b.len()
    let n_ro = m.ro_offs.len()
    let n_glob = m.glob_names.len()
    let n_ext = m.ext_syms.len()

    var inst_ord = Vec[i64].zeroed(n_insts)
    var phi_seen = Vec[i64].zeroed(n_bbs)
    var seen_def = Bytes.zeroed(n_vregs)
    var sc = mir_scratch_new(n_bbs, 0)
    var fcfg = mir_fcfg_new()

    var fid: i64 = 0
    while fid < n_fns {
        var bb = m.fn_bb_first[fid]
        var prev_bb: i64 = -1
        var bb_steps: i64 = 0
        while bb >= 0 {
            bb_steps += 1
            if bb_steps > n_bbs {
                return mir_verr(m.fn_names.get(fid), bb, -1, "cycle detected in function basic block list")
            }
            if bb >= n_bbs {
                return mir_verr(m.fn_names.get(fid), bb, -1, "basic block ID out of range")
            }
            if m.bb_fn[bb] != fid {
                return mir_verr(m.fn_names.get(fid), bb, -1, "basic block belongs to wrong function")
            }
            if m.bb_fn_prev[bb] != prev_bb {
                return mir_verr(m.fn_names.get(fid), bb, -1, "broken bb_fn_prev back-link")
            }
            prev_bb = bb
            bb = m.bb_fn_next[bb]
        }
        if prev_bb != m.fn_bb_last[fid] {
            return mir_verr(m.fn_names.get(fid), prev_bb, -1, "fn_bb_last mismatch")
        }

        let entry = m.fn_entry_bb[fid]
        if entry >= 0 {
            if entry >= n_bbs || m.bb_fn[entry] != fid || m.bb_dead[entry] != 0 {
                return mir_verr(m.fn_names.get(fid), entry, -1, "invalid or dead entry block")
            }
        }

        bb = m.fn_bb_first[fid]
        while bb >= 0 {
            if m.bb_dead[bb] == 0 {
                var iid = m.bb_first[bb]
                if iid < 0 {
                    if m.bb_last[bb] != -1 {
                        return mir_verr(m.fn_names.get(fid), bb, -1, "empty block has non-empty bb_last")
                    }
                    return mir_verr(m.fn_names.get(fid), bb, -1, "live block is empty (missing terminator)")
                }

                var prev_iid: i64 = -1
                var steps: i64 = 0
                var saw_non_phi = false
                var saw_term = false

                while iid >= 0 {
                    steps += 1
                    if steps > n_insts {
                        return mir_verr(m.fn_names.get(fid), bb, iid, "cycle detected in block instruction list")
                    }
                    if iid >= n_insts {
                        return mir_verr(m.fn_names.get(fid), bb, iid, "instruction ID out of range")
                    }
                    if m.in_dead[iid] != 0 {
                        return mir_verr(m.fn_names.get(fid), bb, iid, "dead instruction still linked in block")
                    }
                    if m.in_bb[iid] != bb {
                        return mir_verr(m.fn_names.get(fid), bb, iid, "instruction in_bb mismatch")
                    }
                    if m.in_prev[iid] != prev_iid {
                        return mir_verr(m.fn_names.get(fid), bb, iid, "broken in_prev back-link")
                    }
                    if saw_term {
                        return mir_verr(m.fn_names.get(fid), bb, iid, "instruction appears after block terminator")
                    }

                    inst_ord[iid] = steps
                    let op = m.in_op[iid]
                    if op == MOP_PHI {
                        if saw_non_phi {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "phi instruction not at start of block")
                        }
                    } else {
                        saw_non_phi = true
                    }

                    if op >= MOP_JMP {
                        if op <= MOP_UNREACHABLE {
                            saw_term = true
                            if op == MOP_JMP {
                                let tgt = m.in_imm[iid]
                                if tgt < 0 || tgt >= n_bbs || m.bb_dead[tgt] != 0 || m.bb_fn[tgt] != fid {
                                    return mir_verr(m.fn_names.get(fid), bb, iid, "jmp target block invalid")
                                }
                            } else if op == MOP_BR {
                                let tbb = m.in_b[iid]
                                let fbb = m.in_c[iid]
                                if tbb < 0 || tbb >= n_bbs || m.bb_dead[tbb] != 0 || m.bb_fn[tbb] != fid {
                                    return mir_verr(m.fn_names.get(fid), bb, iid, "br true target block invalid")
                                }
                                if fbb < 0 || fbb >= n_bbs || m.bb_dead[fbb] != 0 || m.bb_fn[fbb] != fid {
                                    return mir_verr(m.fn_names.get(fid), bb, iid, "br false target block invalid")
                                }
                            } else if op == MOP_BR_ICMP {
                                let tbb = mir_unpack_true_bb(m.in_imm[iid])
                                let fbb = mir_unpack_false_bb(m.in_imm[iid])
                                if tbb < 0 || tbb >= n_bbs || m.bb_dead[tbb] != 0 || m.bb_fn[tbb] != fid {
                                    return mir_verr(m.fn_names.get(fid), bb, iid, "br_icmp true target block invalid")
                                }
                                if fbb < 0 || fbb >= n_bbs || m.bb_dead[fbb] != 0 || m.bb_fn[fbb] != fid {
                                    return mir_verr(m.fn_names.get(fid), bb, iid, "br_icmp false target block invalid")
                                }
                            } else if op == MOP_TRAP {
                                if m.in_imm[iid] < -1 || m.in_imm[iid] >= n_ro {
                                    return mir_verr(m.fn_names.get(fid), bb, iid, "trap ro_id out of range")
                                }
                            } else if op == MOP_TAILCALL {
                                if m.in_imm[iid] < 0 || m.in_imm[iid] >= n_fns {
                                    return mir_verr(m.fn_names.get(fid), bb, iid, "function ID out of range")
                                }
                            }
                        } else if op == MOP_CALL {
                            if m.in_imm[iid] < 0 || m.in_imm[iid] >= n_fns {
                                return mir_verr(m.fn_names.get(fid), bb, iid, "function ID out of range")
                            }
                        } else if op == MOP_CALL_EXT {
                            if m.in_imm[iid] < 0 || m.in_imm[iid] >= n_ext {
                                return mir_verr(m.fn_names.get(fid), bb, iid, "ext_sym_id out of range")
                            }
                        } else if op == MOP_BLACK_BOX {
                            if m.in_ty[iid] != MT_I64 || m.in_dst[iid] < 0 ||
                               m.in_a[iid] < 0 || m.in_a[iid] >= n_vregs || !mir_ty_is_int(m.vreg_ty[m.in_a[iid]]) ||
                               m.in_b[iid] >= 0 || m.in_c[iid] >= 0
                            {
                                return mir_verr(m.fn_names.get(fid), bb, iid, "black_box requires one integer operand and an i64 result")
                            }
                        } else if op == MOP_VINSERT || op == MOP_VEXTRACT {
                            let lane = m.in_imm[iid]
                            if lane < 0 || lane >= mir_vsub_lane_count(m.in_sub[iid]) {
                                return mir_verr(m.fn_names.get(fid), bb, iid, "SIMD lane index out of bounds")
                            }
                        } else if op == MOP_SET_THREAD_PTR {
                            if m.in_ty[iid] != MT_VOID || m.in_dst[iid] >= 0 ||
                               m.in_a[iid] < 0 || m.in_b[iid] >= 0 || m.in_c[iid] >= 0
                            {
                                return mir_verr(m.fn_names.get(fid), bb, iid, "set_thread_ptr requires one address and no result")
                            }
                        } else if op == MOP_THREAD_PTR {
                            if m.in_ty[iid] != MT_PTR || m.in_dst[iid] < 0 ||
                               m.in_a[iid] >= 0 || m.in_b[iid] >= 0 || m.in_c[iid] >= 0
                            {
                                return mir_verr(m.fn_names.get(fid), bb, iid, "thread_ptr requires a pointer result and no input operands")
                            }
                        }
                    } else if op <= MOP_CONST_FN {
                        if op == MOP_CONST_STR && (m.in_imm[iid] < 0 || m.in_imm[iid] >= n_ro) {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "const_str ro_id out of range")
                        } else if op == MOP_CONST_GLOBAL && (m.in_imm[iid] < 0 || m.in_imm[iid] >= n_glob) {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "const_global glob_id out of range")
                        } else if op == MOP_CONST_FN && (m.in_imm[iid] < 0 || m.in_imm[iid] >= n_fns) {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "function ID out of range")
                        }
                    }

                    if (mir_op_vreg_mask(op) & 8) != 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        if st < 0 || ln < 0 || st > n_aux_a || ln > n_aux_a - st ||
                           (op == MOP_PHI && (st > n_aux_b || ln > n_aux_b - st))
                        {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "auxiliary operand range out of bounds")
                        }
                        if op == MOP_SYSCALL && (ln > 6 || (m.in_sub[iid] == 1 && ln != 6)) {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "invalid syscall argument count")
                        }
                    }

                    let dst = m.in_dst[iid]
                    if dst >= 0 {
                        if dst >= n_vregs {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "dst vreg out of range")
                        }
                        if op == MOP_THREAD_PTR && m.vreg_ty[dst] != MT_PTR {
                            return mir_verr(m.fn_names.get(fid), bb, iid, "thread_ptr destination must be a pointer")
                        }
                        if seen_def[dst] != 0 {
                            return mir_verr(m.fn_names.get(fid), bb, iid, str.concat("vreg %", str.concat(str.from_i64(dst), " defined more than once")))
                        }
                        if m.vreg_def[dst] != iid {
                            return mir_verr(m.fn_names.get(fid), bb, iid, str.concat("vreg_def mismatch for %", str.from_i64(dst)))
                        }
                        seen_def[dst] = 1
                    }

                    prev_iid = iid
                    iid = m.in_next[iid]
                }

                if prev_iid != m.bb_last[bb] {
                    return mir_verr(m.fn_names.get(fid), bb, prev_iid, "bb_last mismatch")
                }
                if !saw_term {
                    return mir_verr(m.fn_names.get(fid), bb, prev_iid, "block does not end in a terminator")
                }
            }
            bb = m.bb_fn_next[bb]
        }

        if entry >= 0 {
            if mir_bb_succ_count(m, entry) == 0 {
                var iid = m.bb_first[entry]
                while iid >= 0 {
                    let op = m.in_op[iid]
                    if op == MOP_PHI {
                        return mir_verr(m.fn_names.get(fid), entry, iid, "phi has no reachable predecessor")
                    }
                    let mask = mir_op_vreg_mask(op)
                    let use_ord = inst_ord[iid]
                    if (mask & 1) != 0 {
                        let a = m.in_a[iid]
                        if a >= 0 {
                            if !mir_verify_use_1bb_fast(m, inst_ord, entry, use_ord, a) {
                                return mir_verify_use_1bb_err(m, inst_ord, fid, entry, iid, a)
                            }
                        } else if op != MOP_RET && op != MOP_SYSCALL {
                            return mir_verr(m.fn_names.get(fid), entry, iid, "missing required operand a")
                        }
                    }
                    if (mask & 2) != 0 {
                        let b = m.in_b[iid]
                        if b >= 0 {
                            if !mir_verify_use_1bb_fast(m, inst_ord, entry, use_ord, b) {
                                return mir_verify_use_1bb_err(m, inst_ord, fid, entry, iid, b)
                            }
                        } else if op != MOP_LEA && op != MOP_VSHUF && op != MOP_CPUID &&
                                  op != MOP_RET && op != MOP_CALL && op != MOP_CALL_IND && op != MOP_CALL_EXT {
                            return mir_verr(m.fn_names.get(fid), entry, iid, "missing required operand b")
                        }
                    }
                    if (mask & 4) != 0 {
                        let c = m.in_c[iid]
                        if c >= 0 {
                            if !mir_verify_use_1bb_fast(m, inst_ord, entry, use_ord, c) {
                                return mir_verify_use_1bb_err(m, inst_ord, fid, entry, iid, c)
                            }
                        } else if op != MOP_SHA256RNDS2 && op != MOP_CPUID {
                            return mir_verr(m.fn_names.get(fid), entry, iid, "missing required operand c")
                        }
                    }
                    if (mask & 8) != 0 {
                        let st = m.in_aux_start[iid]
                        let ln = m.in_aux_len[iid]
                        var k: i64 = 0
                        while k < ln {
                            let arg_v = m.aux_a[st + k]
                            if !mir_verify_use_1bb_fast(m, inst_ord, entry, use_ord, arg_v) {
                                return mir_verify_use_1bb_err(m, inst_ord, fid, entry, iid, arg_v)
                            }
                            k += 1
                        }
                    }
                    iid = m.in_next[iid]
                }
            } else {
                mir_fcfg_ensure(m, fid, CFG_DOMINATORS, mut fcfg, mut sc)
                var r: i64 = 0
                while r < fcfg.n_rpo {
                    let rbb = fcfg.rpo[r]
                    let use_pre = fcfg.dom_pre[r]
                    var iid = m.bb_first[rbb]
                    while iid >= 0 {
                        let op = m.in_op[iid]
                        if op == MOP_PHI {
                            let st = m.in_aux_start[iid]
                            let ln = m.in_aux_len[iid]
                            let ps = fcfg.pred_start[r]
                            let pl = fcfg.pred_len[r]

                            if pl == 0 {
                                return mir_verr(m.fn_names.get(fid), rbb, iid, "phi has no reachable predecessor")
                            }
                            let stamp = iid + 1
                            var k: i64 = 0
                            while k < ln {
                                let pred_bb = m.aux_a[st + k]
                                let val = m.aux_b[st + k]
                                if pred_bb < 0 || pred_bb >= n_bbs || m.bb_fn[pred_bb] != fid {
                                    return mir_verr(m.fn_names.get(fid), rbb, iid, "phi incoming block invalid")
                                }
                                if phi_seen[pred_bb] == stamp {
                                    return mir_verr(m.fn_names.get(fid), rbb, iid, str.concat("phi has duplicate incoming bb", str.from_i64(pred_bb)))
                                }
                                phi_seen[pred_bb] = stamp
                                let pred_r = fcfg_bb_rpo(fcfg, sc, pred_bb)
                                if pred_r >= 0 {
                                    if mir_bb_succ_at(m, pred_bb, 0) != rbb && mir_bb_succ_at(m, pred_bb, 1) != rbb {
                                        return mir_verr(m.fn_names.get(fid), rbb, iid, str.concat("phi incoming bb", str.concat(str.from_i64(pred_bb), " is not a predecessor")))
                                    }
                                    if val < 0 || val >= n_vregs {
                                        return mir_verr(m.fn_names.get(fid), rbb, iid, "phi incoming vreg out of range")
                                    }
                                    let def_iid = m.vreg_def[val]
                                    if def_iid < 0 || def_iid >= n_insts || m.in_dead[def_iid] != 0 || m.in_dst[def_iid] != val {
                                        return mir_verr(m.fn_names.get(fid), rbb, iid, str.concat("phi uses undefined vreg %", str.from_i64(val)))
                                    }
                                    let def_bb = m.in_bb[def_iid]
                                    let def_r = fcfg_bb_rpo(fcfg, sc, def_bb)
                                    if def_r < 0 || !fcfg_dominates(fcfg, def_r, pred_r) {
                                        return mir_verr(m.fn_names.get(fid), rbb, iid, str.concat("phi incoming vreg %", str.concat(str.from_i64(val), " does not dominate predecessor")))
                                    }
                                }
                                k += 1
                            }
                            var pi: i64 = 0
                            while pi < pl {
                                let pred_bb = fcfg.rpo[fcfg.preds[ps + pi]]
                                if phi_seen[pred_bb] != stamp {
                                    return mir_verr(m.fn_names.get(fid), rbb, iid, str.concat("phi missing incoming edge from bb", str.from_i64(pred_bb)))
                                }
                                pi += 1
                            }
                        } else {
                            let mask = mir_op_vreg_mask(op)
                            let use_ord = inst_ord[iid]
                            if (mask & 1) != 0 {
                                let a = m.in_a[iid]
                                if a >= 0 {
                                    if !mir_verify_use_fast(m, fcfg, sc, inst_ord, rbb, use_pre, use_ord, a) {
                                        return mir_verify_use_err(m, fcfg, sc, inst_ord, fid, rbb, r, iid, a)
                                    }
                                } else if op != MOP_RET && op != MOP_SYSCALL {
                                    return mir_verr(m.fn_names.get(fid), rbb, iid, "missing required operand a")
                                }
                            }
                            if (mask & 2) != 0 {
                                let b = m.in_b[iid]
                                if b >= 0 {
                                    if !mir_verify_use_fast(m, fcfg, sc, inst_ord, rbb, use_pre, use_ord, b) {
                                        return mir_verify_use_err(m, fcfg, sc, inst_ord, fid, rbb, r, iid, b)
                                    }
                                } else if op != MOP_LEA && op != MOP_VSHUF && op != MOP_CPUID &&
                                          op != MOP_RET && op != MOP_CALL && op != MOP_CALL_IND && op != MOP_CALL_EXT {
                                    return mir_verr(m.fn_names.get(fid), rbb, iid, "missing required operand b")
                                }
                            }
                            if (mask & 4) != 0 {
                                let c = m.in_c[iid]
                                if c >= 0 {
                                    if !mir_verify_use_fast(m, fcfg, sc, inst_ord, rbb, use_pre, use_ord, c) {
                                        return mir_verify_use_err(m, fcfg, sc, inst_ord, fid, rbb, r, iid, c)
                                    }
                                } else if op != MOP_SHA256RNDS2 && op != MOP_CPUID {
                                    return mir_verr(m.fn_names.get(fid), rbb, iid, "missing required operand c")
                                }
                            }
                            if (mask & 8) != 0 {
                                let st = m.in_aux_start[iid]
                                let ln = m.in_aux_len[iid]
                                var k: i64 = 0
                                while k < ln {
                                    let arg_v = m.aux_a[st + k]
                                    if !mir_verify_use_fast(m, fcfg, sc, inst_ord, rbb, use_pre, use_ord, arg_v) {
                                        return mir_verify_use_err(m, fcfg, sc, inst_ord, fid, rbb, r, iid, arg_v)
                                    }
                                    k += 1
                                }
                            }
                        }
                        iid = m.in_next[iid]
                    }
                    r += 1
                }
            }
        }

        fid += 1
    }

    ""
}

// Single-pass fused verifier for clean 1-block functions (0 successors, only 1 BB in fn).
// Uses direct Vec borrows + 256-byte `op_mask` table + `def_rpo` tag array so LICM hoists every buffer ptr!
@hot
fn mir_verify_fn_1bb(
    m: MirMod,
    op_mask: Bytes,
    in_op: Vec[i64],
    in_dead: Vec[i64],
    in_bb: Vec[i64],
    in_prev: Vec[i64],
    in_next: Vec[i64],
    in_dst: Vec[i64],
    in_a: Vec[i64],
    in_b: Vec[i64],
    in_c: Vec[i64],
    in_imm: Vec[i64],
    vreg_def: Vec[i64],
    entry: i64,
    fn_base: i64,
    n_fns: i64,
    n_ro: i64,
    n_glob: i64,
    n_ext: i64,
    mut def_rpo: Vec[i64]
) -> bool {
    let n_insts = in_op.len()
    let n_vregs = vreg_def.len()
    let n_aux_a = m.aux_a.len()
    if op_mask.len() < 256 { return false }
    if (in_dead.len() | in_bb.len() | in_prev.len() | in_next.len() |
        in_dst.len() | in_a.len() | in_b.len() | in_c.len() | in_imm.len() | def_rpo.len()) < 0
    {
        return false
    }

    var iid = m.bb_first[entry]
    if iid < 0 { return false }
    var prev_iid: i64 = -1
    var steps: i64 = 0
    var saw_term = false

    while iid >= 0 {
        steps += 1
        if steps > n_insts || iid >= n_insts || in_dead[iid] != 0 ||
           in_bb[iid] != entry || in_prev[iid] != prev_iid || saw_term
        {
            return false
        }
        let op = in_op[iid]
        if op < 0 || op > 167 || op == MOP_PHI { return false }

        if op >= MOP_JMP {
            if op <= MOP_UNREACHABLE {
                saw_term = true
                if op == MOP_JMP || op == MOP_BR || op == MOP_BR_ICMP { return false }
                if op == MOP_TRAP {
                    if in_imm[iid] < -1 || in_imm[iid] >= n_ro { return false }
                } else if op == MOP_TAILCALL {
                    if in_imm[iid] < 0 || in_imm[iid] >= n_fns { return false }
                }
            } else if op == MOP_CALL {
                if in_imm[iid] < 0 || in_imm[iid] >= n_fns { return false }
            } else if op == MOP_CALL_EXT {
                if in_imm[iid] < 0 || in_imm[iid] >= n_ext { return false }
            } else if op == MOP_BLACK_BOX {
                let a = in_a[iid]
                if m.in_ty[iid] != MT_I64 || in_dst[iid] < 0 ||
                   a < 0 || a >= n_vregs || !mir_ty_is_int(m.vreg_ty[a]) ||
                   in_b[iid] >= 0 || in_c[iid] >= 0
                {
                    return false
                }
            } else if op == MOP_VINSERT || op == MOP_VEXTRACT {
                let lane = in_imm[iid]
                let sub = m.in_sub[iid]
                let lcnt = if sub == VSUB_U8X16 { 16 } else if sub == VSUB_U8X32 { 32 }
                           else if sub == VSUB_I32X4 || sub == VSUB_F32X4 || sub == VSUB_I64X4 || sub == VSUB_F64X4 { 4 }
                           else if sub == VSUB_I32X8 || sub == VSUB_F32X8 { 8 }
                           else if sub == VSUB_I64X2 || sub == VSUB_F64X2 { 2 } else { 0 }
                if lane < 0 || lane >= lcnt { return false }
            } else if op == MOP_SET_THREAD_PTR {
                if m.in_ty[iid] != MT_VOID || in_dst[iid] >= 0 ||
                   in_a[iid] < 0 || in_b[iid] >= 0 || in_c[iid] >= 0
                {
                    return false
                }
            } else if op == MOP_THREAD_PTR {
                let td = in_dst[iid]
                if m.in_ty[iid] != MT_PTR || td < 0 || td >= n_vregs || m.vreg_ty[td] != MT_PTR ||
                   in_a[iid] >= 0 || in_b[iid] >= 0 || in_c[iid] >= 0
                {
                    return false
                }
            }
        } else if op <= MOP_CONST_FN {
            if op == MOP_CONST_STR && (in_imm[iid] < 0 || in_imm[iid] >= n_ro) { return false }
            if op == MOP_CONST_GLOBAL && (in_imm[iid] < 0 || in_imm[iid] >= n_glob) { return false }
            if op == MOP_CONST_FN && (in_imm[iid] < 0 || in_imm[iid] >= n_fns) { return false }
        }

        let mask = op_mask[op]
        if (mask & 1) != 0 {
            let a = in_a[iid]
            if a >= 0 {
                if a >= n_vregs || def_rpo[a] != fn_base { return false }
            } else if op != MOP_RET && op != MOP_SYSCALL {
                return false
            }
        }
        if (mask & 2) != 0 {
            let b = in_b[iid]
            if b >= 0 {
                if b >= n_vregs || def_rpo[b] != fn_base { return false }
            } else if op != MOP_LEA && op != MOP_VSHUF && op != MOP_CPUID &&
                      op != MOP_RET && op != MOP_CALL && op != MOP_CALL_IND && op != MOP_CALL_EXT {
                return false
            }
        }
        if (mask & 4) != 0 {
            let c = in_c[iid]
            if c >= 0 {
                if c >= n_vregs || def_rpo[c] != fn_base { return false }
            } else if op != MOP_SHA256RNDS2 && op != MOP_CPUID {
                return false
            }
        }
        if (mask & 8) != 0 {
            let st = m.in_aux_start[iid]
            let ln = m.in_aux_len[iid]
            if st < 0 || ln < 0 || st > n_aux_a || ln > n_aux_a - st { return false }
            if op == MOP_SYSCALL && (ln > 6 || (m.in_sub[iid] == 1 && ln != 6)) { return false }
            var k: i64 = 0
            while k < ln {
                let v = m.aux_a[st + k]
                if v < 0 || v >= n_vregs || def_rpo[v] != fn_base {
                    return false
                }
                k += 1
            }
        }

        let dst = in_dst[iid]
        if dst >= 0 {
            if dst >= n_vregs || def_rpo[dst] >= fn_base || def_rpo[dst] < 0 || vreg_def[dst] != iid { return false }
            def_rpo[dst] = fn_base
        }

        prev_iid = iid
        iid = in_next[iid]
    }
    prev_iid == m.bb_last[entry] && saw_term
}

// Single-pass fused structural + SSA verifier for multi-block functions!
// Walks every reachable block ONCE in RPO order (which is topological on the dominator tree),
// stamping `def_rpo[dst] = fn_base + r`. Every operand check is a SINGLE lookup `def_rpo[v]`
// (zero `vreg_def` / `in_bb` / `bb_epoch` / `bb_rpo` chases on uses!).
// Returns `n_phis` (>= 0) on success, -1 on violation, or -2 if `n_phis` exceeds `phi_r` capacity.
@hot
fn mir_verify_fn_fused_loop(
    m: MirMod,
    op_mask: Bytes,
    bb_first: Vec[i64],
    bb_last: Vec[i64],
    bb_dead: Vec[i64],
    bb_fn: Vec[i64],
    in_op: Vec[i64],
    in_dead: Vec[i64],
    in_bb: Vec[i64],
    in_prev: Vec[i64],
    in_next: Vec[i64],
    in_dst: Vec[i64],
    in_a: Vec[i64],
    in_b: Vec[i64],
    in_c: Vec[i64],
    in_imm: Vec[i64],
    in_aux_start: Vec[i64],
    in_aux_len: Vec[i64],
    aux_a: Vec[i64],
    vreg_def: Vec[i64],
    rpo: Vec[i64],
    dom_pre: Vec[i64],
    dom_end: Vec[i64],
    fid: i64,
    n_rpo: i64,
    fn_base: i64,
    has_dom: i64,
    n_fns: i64,
    n_ro: i64,
    n_glob: i64,
    n_ext: i64,
    n_aux_b: i64,
    mut phi_r: Vec[i64],
    mut phi_iid: Vec[i64],
    mut def_rpo: Vec[i64]
) -> i64 {
    let n_bbs = bb_first.len()
    let n_insts = in_op.len()
    let n_vregs = vreg_def.len()
    let n_aux_a = aux_a.len()
    let phi_cap = phi_r.len()
    if op_mask.len() < 256 { return -1 }
    if phi_iid.len() < phi_cap { return -1 }
    if (bb_last.len() | bb_dead.len() | bb_fn.len() | in_dead.len() | in_bb.len() |
        in_prev.len() | in_next.len() | in_dst.len() | in_a.len() | in_b.len() | in_c.len() |
        in_imm.len() | in_aux_start.len() | in_aux_len.len() | rpo.len() |
        dom_pre.len() | dom_end.len() | def_rpo.len()) < 0
    {
        return -1
    }

    var n_phis: i64 = 0

    var r: i64 = 0
    while r < n_rpo {
        let rbb = rpo[r]
        let use_pre = if has_dom != 0 { dom_pre[r] } else { 0 }
        let cur_tag = fn_base + r
        var iid = bb_first[rbb]
        if iid < 0 { return -1 }
        var prev_iid: i64 = -1
        var steps: i64 = 0
        var saw_non_phi = false
        var saw_term = false

        while iid >= 0 {
            steps += 1
            if steps > n_insts || iid >= n_insts || in_dead[iid] != 0 ||
               in_bb[iid] != rbb || in_prev[iid] != prev_iid || saw_term
            {
                return -1
            }
            let op = in_op[iid]
            if op < 0 || op > 167 { return -1 }

            if op == MOP_PHI {
                if has_dom == 0 { return -3 }
                if saw_non_phi { return -1 }
                let st = in_aux_start[iid]
                let ln = in_aux_len[iid]
                if st < 0 || ln < 0 || st > n_aux_a || ln > n_aux_a - st ||
                   st > n_aux_b || ln > n_aux_b - st
                {
                    return -1
                }
                if n_phis >= phi_cap { return -2 }
                phi_r[n_phis] = r
                phi_iid[n_phis] = iid
                n_phis += 1
            } else {
                saw_non_phi = true
                if op >= MOP_JMP {
                    if op <= MOP_UNREACHABLE {
                        saw_term = true
                        if op == MOP_JMP {
                            let tgt = in_imm[iid]
                            if tgt < 0 || tgt >= n_bbs || bb_dead[tgt] != 0 || bb_fn[tgt] != fid { return -1 }
                        } else if op == MOP_BR {
                            let tbb = in_b[iid]
                            let fbb = in_c[iid]
                            if tbb < 0 || tbb >= n_bbs || bb_dead[tbb] != 0 || bb_fn[tbb] != fid { return -1 }
                            if fbb < 0 || fbb >= n_bbs || bb_dead[fbb] != 0 || bb_fn[fbb] != fid { return -1 }
                        } else if op == MOP_BR_ICMP {
                            let imm = in_imm[iid]
                            let tbb = (imm >> 32) & 0xFFFFFFFF
                            let fbb = imm & 0xFFFFFFFF
                            if tbb < 0 || tbb >= n_bbs || bb_dead[tbb] != 0 || bb_fn[tbb] != fid { return -1 }
                            if fbb < 0 || fbb >= n_bbs || bb_dead[fbb] != 0 || bb_fn[fbb] != fid { return -1 }
                        } else if op == MOP_TRAP {
                            if in_imm[iid] < -1 || in_imm[iid] >= n_ro { return -1 }
                        } else if op == MOP_TAILCALL {
                            if in_imm[iid] < 0 || in_imm[iid] >= n_fns { return -1 }
                        }
                    } else if op == MOP_CALL {
                        if in_imm[iid] < 0 || in_imm[iid] >= n_fns { return -1 }
                    } else if op == MOP_CALL_EXT {
                        if in_imm[iid] < 0 || in_imm[iid] >= n_ext { return -1 }
                    } else if op == MOP_BLACK_BOX {
                        let a = in_a[iid]
                        if m.in_ty[iid] != MT_I64 || in_dst[iid] < 0 ||
                           a < 0 || a >= n_vregs || !mir_ty_is_int(m.vreg_ty[a]) ||
                           in_b[iid] >= 0 || in_c[iid] >= 0
                        {
                            return -1
                        }
                    } else if op == MOP_VINSERT || op == MOP_VEXTRACT {
                        let lane = in_imm[iid]
                        let sub = m.in_sub[iid]
                        let lcnt = if sub == VSUB_U8X16 { 16 } else if sub == VSUB_U8X32 { 32 }
                                   else if sub == VSUB_I32X4 || sub == VSUB_F32X4 || sub == VSUB_I64X4 || sub == VSUB_F64X4 { 4 }
                                   else if sub == VSUB_I32X8 || sub == VSUB_F32X8 { 8 }
                                   else if sub == VSUB_I64X2 || sub == VSUB_F64X2 { 2 } else { 0 }
                        if lane < 0 || lane >= lcnt { return -1 }
                    } else if op == MOP_SET_THREAD_PTR {
                        if m.in_ty[iid] != MT_VOID || in_dst[iid] >= 0 ||
                           in_a[iid] < 0 || in_b[iid] >= 0 || in_c[iid] >= 0
                        {
                            return -1
                        }
                    } else if op == MOP_THREAD_PTR {
                        let td = in_dst[iid]
                        if m.in_ty[iid] != MT_PTR || td < 0 || td >= n_vregs || m.vreg_ty[td] != MT_PTR ||
                           in_a[iid] >= 0 || in_b[iid] >= 0 || in_c[iid] >= 0
                        {
                            return -1
                        }
                    }
                } else if op <= MOP_CONST_FN {
                    if op == MOP_CONST_STR && (in_imm[iid] < 0 || in_imm[iid] >= n_ro) { return -1 }
                    if op == MOP_CONST_GLOBAL && (in_imm[iid] < 0 || in_imm[iid] >= n_glob) { return -1 }
                    if op == MOP_CONST_FN && (in_imm[iid] < 0 || in_imm[iid] >= n_fns) { return -1 }
                }

                let mask = op_mask[op]
                if (mask & 1) != 0 {
                    let a = in_a[iid]
                    if a >= 0 {
                        if a >= n_vregs { return -1 }
                        let tag = def_rpo[a]
                        if tag != cur_tag {
                            let dr = tag - fn_base
                            if dr < 0 || dr >= n_rpo { return -1 }
                            if dr != 0 {
                                if has_dom == 0 { return -3 }
                                if dom_pre[dr] > use_pre || use_pre >= dom_end[dr] { return -1 }
                            }
                        }
                    } else if op != MOP_RET && op != MOP_SYSCALL { return -1 }
                }
                if (mask & 2) != 0 {
                    let b = in_b[iid]
                    if b >= 0 {
                        if b >= n_vregs { return -1 }
                        let tag = def_rpo[b]
                        if tag != cur_tag {
                            let dr = tag - fn_base
                            if dr < 0 || dr >= n_rpo { return -1 }
                            if dr != 0 {
                                if has_dom == 0 { return -3 }
                                if dom_pre[dr] > use_pre || use_pre >= dom_end[dr] { return -1 }
                            }
                        }
                    } else if op != MOP_LEA && op != MOP_VSHUF && op != MOP_CPUID &&
                              op != MOP_RET && op != MOP_CALL && op != MOP_CALL_IND && op != MOP_CALL_EXT { return -1 }
                }
                if (mask & 4) != 0 {
                    let c = in_c[iid]
                    if c >= 0 {
                        if c >= n_vregs { return -1 }
                        let tag = def_rpo[c]
                        if tag != cur_tag {
                            let dr = tag - fn_base
                            if dr < 0 || dr >= n_rpo { return -1 }
                            if dr != 0 {
                                if has_dom == 0 { return -3 }
                                if dom_pre[dr] > use_pre || use_pre >= dom_end[dr] { return -1 }
                            }
                        }
                    } else if op != MOP_SHA256RNDS2 && op != MOP_CPUID { return -1 }
                }
                if (mask & 8) != 0 {
                    let st = in_aux_start[iid]
                    let ln = in_aux_len[iid]
                    if st < 0 || ln < 0 || st > n_aux_a || ln > n_aux_a - st { return -1 }
                    if op == MOP_SYSCALL && (ln > 6 || (m.in_sub[iid] == 1 && ln != 6)) { return -1 }
                    var k: i64 = 0
                    while k < ln {
                        let v = aux_a[st + k]
                        if v < 0 || v >= n_vregs { return -1 }
                        let tag = def_rpo[v]
                        if tag != cur_tag {
                            let dr = tag - fn_base
                            if dr < 0 || dr >= n_rpo { return -1 }
                            if dr != 0 {
                                if has_dom == 0 { return -3 }
                                if dom_pre[dr] > use_pre || use_pre >= dom_end[dr] { return -1 }
                            }
                        }
                        k += 1
                    }
                }
            }

            let dst = in_dst[iid]
            if dst >= 0 {
                if dst >= n_vregs || def_rpo[dst] >= fn_base || def_rpo[dst] < 0 || vreg_def[dst] != iid { return -1 }
                def_rpo[dst] = cur_tag
            }

            prev_iid = iid
            iid = in_next[iid]
        }
        if prev_iid != bb_last[rbb] || !saw_term { return -1 }
        r += 1
    }

    n_phis
}

// Deferred MOP_PHI verifier (only called when a function has >= 1 PHI).
@hot
fn mir_verify_fn_phis(
    bb_fn: Vec[i64],
    in_aux_start: Vec[i64],
    in_aux_len: Vec[i64],
    aux_a: Vec[i64],
    aux_b: Vec[i64],
    rpo: Vec[i64],
    dom_pre: Vec[i64],
    dom_end: Vec[i64],
    pred_start: Vec[i64],
    pred_len: Vec[i64],
    preds: Vec[i64],
    bb_epoch: Vec[i64],
    bb_rpo: Vec[i64],
    def_rpo: Vec[i64],
    phi_r: Vec[i64],
    phi_iid: Vec[i64],
    n_phis: i64,
    n_rpo: i64,
    fid: i64,
    rpo_ep: i64,
    fn_base: i64,
    init_vis_ep: i64,
    mut vis_epoch: Vec[i64]
) -> i64 {
    let n_bbs = bb_fn.len()
    let n_vregs = def_rpo.len()
    if (in_aux_start.len() | in_aux_len.len() | aux_a.len() | aux_b.len() | rpo.len() |
        dom_pre.len() | dom_end.len() | pred_start.len() | pred_len.len() | preds.len() |
        bb_epoch.len() | bb_rpo.len() | phi_r.len() | phi_iid.len() | vis_epoch.len()) < 0
    {
        return -1
    }

    var cur_vis_ep = init_vis_ep
    var p_idx: i64 = 0
    while p_idx < n_phis {
        let pr = phi_r[p_idx]
        let iid = phi_iid[p_idx]
        let st = in_aux_start[iid]
        let ln = in_aux_len[iid]
        let ps = pred_start[pr]
        let pl = pred_len[pr]
        if pl == 0 { return -1 }

        cur_vis_ep += 2
        let pred_ep = cur_vis_ep - 1
        let dup_ep = cur_vis_ep
        var pi: i64 = 0
        while pi < pl {
            vis_epoch[rpo[preds[ps + pi]]] = pred_ep
            pi += 1
        }

        var matched: i64 = 0
        var k: i64 = 0
        while k < ln {
            let pred_bb = aux_a[st + k]
            if pred_bb < 0 || pred_bb >= n_bbs || bb_fn[pred_bb] != fid { return -1 }
            let ve = vis_epoch[pred_bb]
            if ve == dup_ep { return -1 }
            vis_epoch[pred_bb] = dup_ep
            if ve == pred_ep {
                matched += 1
                let val = aux_b[st + k]
                if val < 0 || val >= n_vregs { return -1 }
                let dr = def_rpo[val] - fn_base
                if dr < 0 || dr >= n_rpo { return -1 }
                if dr != 0 {
                    let pred_pre = dom_pre[bb_rpo[pred_bb]]
                    if dom_pre[dr] > pred_pre || pred_pre >= dom_end[dr] { return -1 }
                }
            } else if bb_epoch[pred_bb] == rpo_ep {
                return -1
            }
            k += 1
        }
        if matched != pl { return -1 }
        p_idx += 1
    }
    cur_vis_ep
}

// Structural + single-def verifier for unreachable live blocks (only called if `n_live_bbs > n_rpo`).
fn mir_verify_fn_unreach(
    m: MirMod,
    op_mask: Bytes,
    bb_epoch: Vec[i64],
    fid: i64,
    rpo_ep: i64,
    fn_base: i64,
    n_fns: i64,
    n_ro: i64,
    n_glob: i64,
    n_ext: i64,
    mut def_rpo: Vec[i64]
) -> bool {
    let n_bbs = m.bb_first.len()
    let n_insts = m.in_op.len()
    let n_vregs = m.vreg_ty.len()
    let n_aux_a = m.aux_a.len()
    let n_aux_b = m.aux_b.len()

    var bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 && (bb >= bb_epoch.len() || bb_epoch[bb] != rpo_ep) {
            var iid = m.bb_first[bb]
            if iid < 0 { return false }
            var prev_iid: i64 = -1
            var steps: i64 = 0
            var saw_non_phi = false
            var saw_term = false
            while iid >= 0 {
                steps += 1
                if steps > n_insts || iid >= n_insts || m.in_dead[iid] != 0 ||
                   m.in_bb[iid] != bb || m.in_prev[iid] != prev_iid || saw_term
                {
                    return false
                }
                let op = m.in_op[iid]
                if op < 0 || op > 167 { return false }
                if op == MOP_PHI {
                    if saw_non_phi { return false }
                } else {
                    saw_non_phi = true
                }
                if op >= MOP_JMP {
                    if op <= MOP_UNREACHABLE {
                        saw_term = true
                        if op == MOP_JMP {
                            let tgt = m.in_imm[iid]
                            if tgt < 0 || tgt >= n_bbs || m.bb_dead[tgt] != 0 || m.bb_fn[tgt] != fid { return false }
                        } else if op == MOP_BR {
                            let tbb = m.in_b[iid]
                            let fbb = m.in_c[iid]
                            if tbb < 0 || tbb >= n_bbs || m.bb_dead[tbb] != 0 || m.bb_fn[tbb] != fid { return false }
                            if fbb < 0 || fbb >= n_bbs || m.bb_dead[fbb] != 0 || m.bb_fn[fbb] != fid { return false }
                        } else if op == MOP_BR_ICMP {
                            let imm = m.in_imm[iid]
                            let tbb = (imm >> 32) & 0xFFFFFFFF
                            let fbb = imm & 0xFFFFFFFF
                            if tbb < 0 || tbb >= n_bbs || m.bb_dead[tbb] != 0 || m.bb_fn[tbb] != fid { return false }
                            if fbb < 0 || fbb >= n_bbs || m.bb_dead[fbb] != 0 || m.bb_fn[fbb] != fid { return false }
                        } else if op == MOP_TRAP {
                            if m.in_imm[iid] < -1 || m.in_imm[iid] >= n_ro { return false }
                        } else if op == MOP_TAILCALL {
                            if m.in_imm[iid] < 0 || m.in_imm[iid] >= n_fns { return false }
                        }
                    } else if op == MOP_CALL {
                        if m.in_imm[iid] < 0 || m.in_imm[iid] >= n_fns { return false }
                    } else if op == MOP_CALL_EXT {
                        if m.in_imm[iid] < 0 || m.in_imm[iid] >= n_ext { return false }
                    } else if op == MOP_BLACK_BOX {
                        let a = m.in_a[iid]
                        if m.in_ty[iid] != MT_I64 || m.in_dst[iid] < 0 ||
                           a < 0 || a >= n_vregs || !mir_ty_is_int(m.vreg_ty[a]) ||
                           m.in_b[iid] >= 0 || m.in_c[iid] >= 0 { return false }
                    } else if op == MOP_VINSERT || op == MOP_VEXTRACT {
                        let lane = m.in_imm[iid]
                        if lane < 0 || lane >= mir_vsub_lane_count(m.in_sub[iid]) { return false }
                    } else if op == MOP_SET_THREAD_PTR {
                        if m.in_ty[iid] != MT_VOID || m.in_dst[iid] >= 0 ||
                           m.in_a[iid] < 0 || m.in_b[iid] >= 0 || m.in_c[iid] >= 0 { return false }
                    } else if op == MOP_THREAD_PTR {
                        let td = m.in_dst[iid]
                        if m.in_ty[iid] != MT_PTR || td < 0 || td >= n_vregs || m.vreg_ty[td] != MT_PTR ||
                           m.in_a[iid] >= 0 || m.in_b[iid] >= 0 || m.in_c[iid] >= 0 { return false }
                    }
                } else if op <= MOP_CONST_FN {
                    if op == MOP_CONST_STR && (m.in_imm[iid] < 0 || m.in_imm[iid] >= n_ro) { return false }
                    if op == MOP_CONST_GLOBAL && (m.in_imm[iid] < 0 || m.in_imm[iid] >= n_glob) { return false }
                    if op == MOP_CONST_FN && (m.in_imm[iid] < 0 || m.in_imm[iid] >= n_fns) { return false }
                }
                if (op_mask[op] & 8) != 0 {
                    let st = m.in_aux_start[iid]
                    let ln = m.in_aux_len[iid]
                    if st < 0 || ln < 0 || st > n_aux_a || ln > n_aux_a - st ||
                       (op == MOP_PHI && (st > n_aux_b || ln > n_aux_b - st)) { return false }
                    if op == MOP_SYSCALL && (ln > 6 || (m.in_sub[iid] == 1 && ln != 6)) { return false }
                }
                let dst = m.in_dst[iid]
                if dst >= 0 {
                    if dst >= n_vregs || def_rpo[dst] >= fn_base || def_rpo[dst] < 0 || m.vreg_def[dst] != iid { return false }
                    def_rpo[dst] = fn_base
                }
                prev_iid = iid
                iid = m.in_next[iid]
            }
            if prev_iid != m.bb_last[bb] || !saw_term { return false }
        }
        bb = m.bb_fn_next[bb]
    }
    true
}

/// Verifies structural and SSA invariants of the entire MIR module:
///   - Acyclic, consistent doubly-linked BB lists per function and instruction lists per BB
///   - Every live block is non-empty and ends in a single terminator with valid targets
///   - Every `MOP_PHI` is grouped at the very beginning of its block and matches reachable predecessors
///   - Every vreg has a single live definition that strictly dominates every use
///   - All call/extern/rodata/global references are in bounds
///
/// Returns `""` on success, or a descriptive error message on the first violation.
fn mir_verify_one_fn(
    m: MirMod,
    op_mask: Bytes,
    fid: i64,
    fn_base: i64,
    n_fns: i64,
    n_bbs: i64,
    n_ro: i64,
    n_glob: i64,
    n_ext: i64,
    n_aux_b: i64,
    mut fcfg: MirFastCfg,
    mut sc: MirScratch,
    mut bb_epoch: Vec[i64],
    mut bb_rpo: Vec[i64],
    mut vis_epoch: Vec[i64],
    mut phi_r: Vec[i64],
    mut phi_iid: Vec[i64],
    mut def_rpo: Vec[i64]
) -> bool {
    let entry = m.fn_entry_bb[fid]
    let first_bb = m.fn_bb_first[fid]
    if entry < 0 && first_bb < 0 && m.fn_bb_last[fid] < 0 { return true }
    if entry >= 0 && entry < n_bbs && first_bb == entry && m.fn_bb_last[fid] == entry &&
       m.bb_fn_prev[entry] == -1 && m.bb_fn_next[entry] < 0 &&
       m.bb_fn[entry] == fid && m.bb_dead[entry] == 0
    {
        let term = m.bb_last[entry]
        let top = if term >= 0 && term < m.in_op.len() { m.in_op[term] } else { -1 }
        if top != MOP_JMP && top != MOP_BR && top != MOP_BR_ICMP {
            return mir_verify_fn_1bb(
                m, op_mask,
                m.in_op, m.in_dead, m.in_bb, m.in_prev, m.in_next,
                m.in_dst, m.in_a, m.in_b, m.in_c, m.in_imm, m.vreg_def,
                entry, fn_base, n_fns, n_ro, n_glob, n_ext, mut def_rpo
            )
        }
    }

    // Step 1: Verify function BB doubly-linked list & count live BBs
    var bb = first_bb
    var prev_bb: i64 = -1
    var bb_steps: i64 = 0
    var n_live_bbs: i64 = 0
    while bb >= 0 {
        bb_steps += 1
        if bb_steps > n_bbs || bb >= n_bbs || m.bb_fn[bb] != fid || m.bb_fn_prev[bb] != prev_bb {
            return false
        }
        if m.bb_dead[bb] == 0 { n_live_bbs += 1 }
        prev_bb = bb
        bb = m.bb_fn_next[bb]
    }
    if prev_bb != m.fn_bb_last[fid] { return false }

    if entry < 0 {
        if n_live_bbs > 0 {
            return mir_verify_fn_unreach(m, op_mask, bb_epoch, fid, -1, fn_base, n_fns, n_ro, n_glob, n_ext, mut def_rpo)
        }
        return true
    }
    if entry >= n_bbs || m.bb_fn[entry] != fid || m.bb_dead[entry] != 0 {
        return false
    }

    // Step 2+3 Fused: Build CFG_EDGES first; only compute dominators if a PHI or non-entry cross-BB def exists!
    mir_fcfg_invalidate(mut fcfg)
    mir_fcfg_ensure_ext(m, fid, CFG_EDGES, mut fcfg, mut sc, mut bb_epoch, mut bb_rpo, mut vis_epoch)
    var active_base = fn_base
    var n_phis = mir_verify_fn_fused_loop(
        m, op_mask,
        m.bb_first, m.bb_last, m.bb_dead, m.bb_fn,
        m.in_op, m.in_dead, m.in_bb, m.in_prev, m.in_next,
        m.in_dst, m.in_a, m.in_b, m.in_c, m.in_imm, m.in_aux_start, m.in_aux_len,
        m.aux_a, m.vreg_def,
        fcfg.rpo, fcfg.dom_pre, fcfg.dom_end,
        fid, fcfg.n_rpo, active_base, 0,
        n_fns, n_ro, n_glob, n_ext, n_aux_b,
        mut phi_r, mut phi_iid, mut def_rpo
    )
    if n_phis == -3 {
        mir_fcfg_ensure_ext(m, fid, CFG_DOMINATORS, mut fcfg, mut sc, mut bb_epoch, mut bb_rpo, mut vis_epoch)
        active_base = fn_base + fcfg.n_rpo + 1
        n_phis = mir_verify_fn_fused_loop(
            m, op_mask,
            m.bb_first, m.bb_last, m.bb_dead, m.bb_fn,
            m.in_op, m.in_dead, m.in_bb, m.in_prev, m.in_next,
            m.in_dst, m.in_a, m.in_b, m.in_c, m.in_imm, m.in_aux_start, m.in_aux_len,
            m.aux_a, m.vreg_def,
            fcfg.rpo, fcfg.dom_pre, fcfg.dom_end,
            fid, fcfg.n_rpo, active_base, 1,
            n_fns, n_ro, n_glob, n_ext, n_aux_b,
            mut phi_r, mut phi_iid, mut def_rpo
        )
    }
    if n_phis < 0 { return false }
    if n_phis > 0 {
        let new_ep = mir_verify_fn_phis(
            m.bb_fn, m.in_aux_start, m.in_aux_len, m.aux_a, m.aux_b,
            fcfg.rpo, fcfg.dom_pre, fcfg.dom_end,
            fcfg.pred_start, fcfg.pred_len, fcfg.preds,
            bb_epoch, bb_rpo, def_rpo, phi_r, phi_iid,
            n_phis, fcfg.n_rpo, fid, fcfg.rpo_epoch, active_base, sc.cur_vis_epoch, mut vis_epoch
        )
        if new_ep < 0 { return false }
        sc.cur_vis_epoch = new_ep
    }

    // Only if unreachable live blocks exist, verify their structural + single-def invariants too
    if n_live_bbs > fcfg.n_rpo {
        if !mir_verify_fn_unreach(m, op_mask, bb_epoch, fid, fcfg.rpo_epoch, active_base, n_fns, n_ro, n_glob, n_ext, mut def_rpo) {
            return false
        }
    }
    true
}

pub fn mir_verify(m: MirMod) -> str {
    let n_fns = m.fn_names.len()
    let n_bbs = m.bb_first.len()
    let n_vregs = m.vreg_ty.len()
    let n_ro = m.ro_offs.len()
    let n_glob = m.glob_names.len()
    let n_ext = m.ext_syms.len()
    let n_aux_b = m.aux_b.len()

    let op_mask = mir_op_mask_table()
    var def_rpo = Vec[i64].zeroed(n_vregs)
    var shared_bb_epoch = Vec[i64].zeroed(n_bbs + 64)
    var shared_bb_rpo = Vec[i64].zeroed(n_bbs + 64)
    var shared_vis_epoch = Vec[i64].zeroed(n_bbs + 64)
    let nw = if n_fns >= 64 { par_worker_count(m.in_op.len(), 12000) } else { 1 }

    if nw <= 1 {
        var sc = mir_scratch_new(0, 0)
        var fcfg = mir_fcfg_new()
        var phi_r = Vec[i64].zeroed(4096)
        var phi_iid = Vec[i64].zeroed(4096)
        var fn_base: i64 = 1
        var fid: i64 = 0
        while fid < n_fns {
            if !mir_verify_one_fn(
                m, op_mask, fid, fn_base, n_fns, n_bbs, n_ro, n_glob, n_ext, n_aux_b,
                mut fcfg, mut sc, mut shared_bb_epoch, mut shared_bb_rpo, mut shared_vis_epoch,
                mut phi_r, mut phi_iid, mut def_rpo
            ) {
                return mir_verify_slow(m)
            }
            let bbc = m.fn_bb_count[fid]
            fn_base += if bbc > 0 { bbc * 2 + 4 } else { 4 }
            fid += 1
        }
        return ""
    }

    // Build disjoint per-function tag bases & 2-bucket LPT schedule (large functions first).
    var fn_bases = Vec[i64].with_capacity(n_fns)
    var order = Vec[i64].with_capacity(n_fns)
    var small = Vec[i64].with_capacity(n_fns)
    var base: i64 = 1
    var fid: i64 = 0
    while fid < n_fns {
        fn_bases.push(base)
        let bbc = m.fn_bb_count[fid]
        base += if bbc > 0 { bbc * 2 + 4 } else { 4 }
        if m.fn_entry_bb[fid] >= 0 || m.fn_bb_first[fid] >= 0 || m.fn_bb_last[fid] >= 0 {
            if bbc >= 32 { order.push(fid) }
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
    if total_work == 0 { return "" }

    let cursor = AtomicI64.new(0)
    let failed = AtomicI64.new(0)

    par_run(nw, |wid: i64| {
        var sc = mir_scratch_new(0, 0)
        let ep_base = (wid + 1) * 100000000
        sc.cur_bb_epoch = ep_base
        sc.cur_vis_epoch = ep_base
        var fcfg = mir_fcfg_new()
        var phi_r = Vec[i64].zeroed(4096)
        var phi_iid = Vec[i64].zeroed(4096)
        while failed.load() == 0 {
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
                if !mir_verify_one_fn(
                    m, op_mask, f, fn_bases[f], n_fns, n_bbs, n_ro, n_glob, n_ext, n_aux_b,
                    mut fcfg, mut sc, mut shared_bb_epoch, mut shared_bb_rpo, mut shared_vis_epoch,
                    mut phi_r, mut phi_iid, mut def_rpo
                ) {
                    failed.store(1)
                    break
                }
                idx += 1
            }
        }
    })

    if failed.load() != 0 {
        return mir_verify_slow(m)
    }
    ""
}

// ===========================================================================
// 10. Deterministic Textual Pretty-Printer (`mir_dump` / `mir_dump_fn`)
// ===========================================================================

fn sb_push_hex_nibble(mut sb: StringBuilder, n: i64) {
    let d = n & 15
    if d < 10 {
        sb.push_byte(48 + d)
    } else {
        sb.push_byte(87 + d)
    }
}

fn sb_push_escaped_ro(mut sb: StringBuilder, rodata: Bytes, off: i64, len: i64) {
    sb.push_byte(34) // '"'
    var i: i64 = 0
    while i < len {
        let ch = rodata[off + i]
        if ch == 10 {
            sb.push_str("\\n")
        } else if ch == 13 {
            sb.push_str("\\r")
        } else if ch == 9 {
            sb.push_str("\\t")
        } else if ch == 34 {
            sb.push_str("\\\"")
        } else if ch == 92 {
            sb.push_str("\\\\")
        } else if ch >= 32 && ch <= 126 {
            sb.push_byte(ch)
        } else {
            sb.push_str("\\x")
            sb_push_hex_nibble(mut sb, ch >> 4)
            sb_push_hex_nibble(mut sb, ch)
        }
        i += 1
    }
    sb.push_byte(34) // '"'
}

fn sb_push_vreg(mut sb: StringBuilder, v: i64) {
    sb.push_byte(37) // '%'
    sb.push_i64(v)
}

fn sb_push_bb(mut sb: StringBuilder, bb: i64) {
    sb.push_str("bb")
    sb.push_i64(bb)
}

fn sb_push_call_args(mut sb: StringBuilder, m: MirMod, iid: i64) {
    sb.push_byte(40) // '('
    let st = m.in_aux_start[iid]
    let ln = m.in_aux_len[iid]
    var k: i64 = 0
    while k < ln {
        if k > 0 { sb.push_str(", ") }
        sb_push_vreg(mut sb, m.aux_a[st + k])
        k += 1
    }
    sb.push_byte(41) // ')'
}

fn mir_dump_inst_into(mut sb: StringBuilder, m: MirMod, iid: i64) {
    let op = m.in_op[iid]
    let ty = m.in_ty[iid]
    let sub = m.in_sub[iid]
    let dst = m.in_dst[iid]
    let a = m.in_a[iid]
    let b = m.in_b[iid]
    let c = m.in_c[iid]
    let imm = m.in_imm[iid]

    sb.push_str("  ")
    if dst >= 0 {
        sb_push_vreg(mut sb, dst)
        sb.push_byte(58) // ':'
        sb.push_str(mir_ty_name(ty))
        sb.push_str(" = ")
    }
    sb.push_str(mir_op_name(op))

    if op == MOP_CONST_I64 || op == MOP_ARG {
        sb.push_byte(32)
        sb.push_i64(imm)
    } else if op == MOP_CONST_F64 {
        sb.push_byte(32)
        sb.push_f64(math.f64_from_bits(imm))
    } else if op == MOP_CONST_STR {
        sb.push_str(" ro")
        sb.push_i64(imm)
    } else if op == MOP_CONST_GLOBAL {
        sb.push_str(" @")
        if imm >= 0 && imm < m.glob_names.len() {
            sb.push_str(m.glob_names.get(imm))
        } else {
            sb.push_i64(imm)
        }
    } else if op == MOP_CONST_FN {
        sb.push_str(" @")
        if imm >= 0 && imm < m.fn_names.len() {
            sb.push_str(m.fn_names.get(imm))
        } else {
            sb.push_i64(imm)
        }
    } else if op == MOP_ALLOCA {
        sb.push_str(" size=")
        sb.push_i64(imm)
        sb.push_str(", align=")
        sb.push_i64(sub)
    } else if op == MOP_PHI {
        sb.push_str(" [")
        let st = m.in_aux_start[iid]
        let ln = m.in_aux_len[iid]
        var k: i64 = 0
        while k < ln {
            if k > 0 { sb.push_str(", ") }
            sb_push_bb(mut sb, m.aux_a[st + k])
            sb.push_str(": ")
            sb_push_vreg(mut sb, m.aux_b[st + k])
            k += 1
        }
        sb.push_byte(93) // ']'
    } else if op == MOP_ICMP || op == MOP_FCMP {
        sb.push_byte(32)
        sb.push_str(mir_cc_name(sub))
        sb.push_byte(32)
        sb_push_vreg(mut sb, a)
        sb.push_str(", ")
        sb_push_vreg(mut sb, b)
    } else if op == MOP_LOAD {
        sb.push_byte(46) // '.'
        sb.push_str(mir_mw_name(sub))
        sb.push_str(" [")
        sb_push_vreg(mut sb, a)
        if imm != 0 {
            if imm > 0 { sb.push_byte(43) }
            sb.push_i64(imm)
        }
        sb.push_byte(93)
    } else if op == MOP_STORE {
        sb.push_byte(46)
        sb.push_str(mir_mw_name(sub))
        sb.push_str(" [")
        sb_push_vreg(mut sb, a)
        if imm != 0 {
            if imm > 0 { sb.push_byte(43) }
            sb.push_i64(imm)
        }
        sb.push_str("], ")
        sb_push_vreg(mut sb, b)
    } else if op == MOP_LOAD_IDX {
        sb.push_byte(46)
        sb.push_str(mir_mw_name(sub))
        sb.push_str(" [")
        sb_push_vreg(mut sb, a)
        sb.push_str(" + ")
        sb_push_vreg(mut sb, b)
        sb.push_byte(42) // '*'
        sb.push_i64(c)
        if imm != 0 {
            if imm > 0 { sb.push_byte(43) }
            sb.push_i64(imm)
        }
        sb.push_byte(93)
    } else if op == MOP_STORE_IDX {
        let mw = mir_unpack_store_idx_mw(sub)
        let sc = mir_unpack_store_idx_scale(sub)
        sb.push_byte(46)
        sb.push_str(mir_mw_name(mw))
        sb.push_str(" [")
        sb_push_vreg(mut sb, a)
        sb.push_str(" + ")
        sb_push_vreg(mut sb, b)
        sb.push_byte(42)
        sb.push_i64(sc)
        if imm != 0 {
            if imm > 0 { sb.push_byte(43) }
            sb.push_i64(imm)
        }
        sb.push_str("], ")
        sb_push_vreg(mut sb, c)
    } else if op == MOP_LEA {
        sb.push_str(" [")
        sb_push_vreg(mut sb, a)
        if b >= 0 {
            sb.push_str(" + ")
            sb_push_vreg(mut sb, b)
            sb.push_byte(42)
            sb.push_i64(c)
        }
        if imm != 0 {
            if imm > 0 { sb.push_byte(43) }
            sb.push_i64(imm)
        }
        sb.push_byte(93)
    } else if op == MOP_JMP {
        sb.push_byte(32)
        sb_push_bb(mut sb, imm)
    } else if op == MOP_BR {
        if sub == MH_LIKELY { sb.push_str(".likely") }
        if sub == MH_UNLIKELY { sb.push_str(".unlikely") }
        if sub == MH_ASSUME { sb.push_str(".assume") }
        sb.push_byte(32)
        sb_push_vreg(mut sb, a)
        sb.push_str(", ")
        sb_push_bb(mut sb, b)
        sb.push_str(", ")
        sb_push_bb(mut sb, c)
    } else if op == MOP_BR_ICMP {
        if c == MH_LIKELY { sb.push_str(".likely") }
        if c == MH_UNLIKELY { sb.push_str(".unlikely") }
        sb.push_byte(32)
        sb.push_str(mir_cc_name(sub))
        sb.push_byte(32)
        sb_push_vreg(mut sb, a)
        sb.push_str(", ")
        sb_push_vreg(mut sb, b)
        sb.push_str(", ")
        sb_push_bb(mut sb, mir_unpack_true_bb(imm))
        sb.push_str(", ")
        sb_push_bb(mut sb, mir_unpack_false_bb(imm))
    } else if op == MOP_RET {
        if a >= 0 {
            sb.push_byte(32)
            sb_push_vreg(mut sb, a)
            if b >= 0 {
                sb.push_str(", ")
                sb_push_vreg(mut sb, b)
            }
        }
    } else if op == MOP_CALL || op == MOP_TAILCALL {
        sb.push_str(" @")
        if imm >= 0 && imm < m.fn_names.len() {
            sb.push_str(m.fn_names.get(imm))
        } else {
            sb.push_i64(imm)
        }
        sb_push_call_args(mut sb, m, iid)
        if b >= 0 {
            sb.push_str(" -> [")
            sb_push_vreg(mut sb, b)
            sb.push_byte(93)
        }
    } else if op == MOP_CALL_EXT {
        sb.push_str(" @")
        if imm >= 0 && imm < m.ext_syms.len() {
            sb.push_str(m.ext_syms.get(imm))
        } else {
            sb.push_i64(imm)
        }
        sb_push_call_args(mut sb, m, iid)
        if b >= 0 {
            sb.push_str(" -> [")
            sb_push_vreg(mut sb, b)
            sb.push_byte(93)
        }
    } else if op == MOP_CALL_IND || op == MOP_TAILCALL_IND {
        sb.push_byte(32)
        sb_push_vreg(mut sb, a)
        sb_push_call_args(mut sb, m, iid)
        if b >= 0 {
            sb.push_str(" -> [")
            sb_push_vreg(mut sb, b)
            sb.push_byte(93)
        }
    } else if op == MOP_SYSCALL {
        if sub == 1 { sb.push_str(".clone") }
        sb.push_byte(32)
        if a >= 0 {
            sb_push_vreg(mut sb, a)
        } else {
            sb.push_i64(imm)
        }
        sb_push_call_args(mut sb, m, iid)
    } else if op == MOP_TRAP {
        if imm >= 0 {
            sb.push_str(" ro")
            sb.push_i64(imm)
        }
    } else if op >= MOP_VSPLAT && op <= MOP_VSHL {
        sb.push_byte(46)
        sb.push_str(mir_vsub_name(sub))
        if op == MOP_VLOAD {
            sb.push_str(" [")
            sb_push_vreg(mut sb, a)
            if imm != 0 {
                if imm > 0 { sb.push_byte(43) }
                sb.push_i64(imm)
            }
            sb.push_byte(93)
        } else if op == MOP_VSTORE {
            sb.push_str(" [")
            sb_push_vreg(mut sb, a)
            if imm != 0 {
                if imm > 0 { sb.push_byte(43) }
                sb.push_i64(imm)
            }
            sb.push_str("], ")
            sb_push_vreg(mut sb, b)
        } else {
            let mask = mir_op_vreg_mask(op)
            if (mask & 1) != 0 && a >= 0 {
                sb.push_byte(32)
                sb_push_vreg(mut sb, a)
            }
            if (mask & 2) != 0 && b >= 0 {
                sb.push_str(", ")
                sb_push_vreg(mut sb, b)
            }
            if (mask & 4) != 0 && c >= 0 {
                sb.push_str(", ")
                sb_push_vreg(mut sb, c)
            }
            if imm != 0 || op == MOP_VWIDEN || op == MOP_VEXTRACT || op == MOP_VINSERT ||
               op == MOP_VSHUF || op == MOP_VREDUCE || op == MOP_VCMP {
                sb.push_str(", imm=")
                sb.push_i64(imm)
            }
        }
    } else {
        let mask = mir_op_vreg_mask(op)
        var first_op = true
        if (mask & 1) != 0 && a >= 0 {
            sb.push_byte(32)
            sb_push_vreg(mut sb, a)
            first_op = false
        }
        if (mask & 2) != 0 && b >= 0 {
            if first_op { sb.push_byte(32) } else { sb.push_str(", ") }
            sb_push_vreg(mut sb, b)
            first_op = false
        }
        if (mask & 4) != 0 && c >= 0 {
            if first_op { sb.push_byte(32) } else { sb.push_str(", ") }
            sb_push_vreg(mut sb, c)
            first_op = false
        }
        if (op == MOP_PREFETCH || op == MOP_FENCE || op == MOP_ATOMIC_LOAD || op == MOP_ATOMIC_STORE) && sub != 0 {
            sb.push_str(" sub=")
            sb.push_i64(sub)
        }
        if (op == MOP_AESKEYGEN || op == MOP_PCLMUL) && imm != 0 {
            sb.push_str(", imm=")
            sb.push_i64(imm)
        }
    }
    sb.push_byte(10) // '\n'
}

fn sb_push_fn_flags(mut sb: StringBuilder, flags: i64) {
    if flags == 0 { return }
    sb.push_str(" [")
    var any = false
    if (flags & MF_INLINE) != 0 { sb.push_str("inline"); any = true }
    if (flags & MF_NOINLINE) != 0 { if any { sb.push_str(", ") }; sb.push_str("noinline"); any = true }
    if (flags & MF_HOT) != 0 { if any { sb.push_str(", ") }; sb.push_str("hot"); any = true }
    if (flags & MF_COLD) != 0 { if any { sb.push_str(", ") }; sb.push_str("cold"); any = true }
    if (flags & MF_EXPORT) != 0 { if any { sb.push_str(", ") }; sb.push_str("export"); any = true }
    if (flags & MF_LEAF) != 0 { if any { sb.push_str(", ") }; sb.push_str("leaf"); any = true }
    if (flags & MF_TAIL_CALLER) != 0 { if any { sb.push_str(", ") }; sb.push_str("tail_caller"); any = true }
    sb.push_byte(93)
}

fn mir_dump_fn_into(mut sb: StringBuilder, m: MirMod, fid: i64) {
    sb.push_str("fn @")
    sb.push_str(m.fn_names.get(fid))
    sb.push_str("(nparams=")
    sb.push_i64(m.fn_nparams[fid])
    sb.push_str(") -> ")
    sb.push_str(mir_ty_name(m.fn_ret_ty[fid]))
    sb_push_fn_flags(mut sb, m.fn_flags[fid])

    if m.fn_entry_bb[fid] < 0 {
        sb.push_str(" ; decl\n")
        return
    }
    sb.push_str(" {\n")

    let rpo = mir_fn_bbs(m, fid)
    var dumped = HashSet.with_capacity(rpo.len())

    var ri: i64 = 0
    while ri < rpo.len() {
        let bb = rpo[ri]
        let _ = dumped.insert(bb)
        sb_push_bb(mut sb, bb)
        sb.push_str(": ; loop_depth=")
        sb.push_i64(m.bb_loop_depth[bb])
        sb.push_byte(10)
        var iid = m.bb_first[bb]
        while iid >= 0 {
            mir_dump_inst_into(mut sb, m, iid)
            iid = m.in_next[iid]
        }
        ri += 1
    }

    // Also print any unreachable live blocks so debugging never hides IR
    var bb = m.fn_bb_first[fid]
    while bb >= 0 {
        if m.bb_dead[bb] == 0 && !dumped.contains(bb) {
            sb_push_bb(mut sb, bb)
            sb.push_str(": ; unreachable\n")
            var iid = m.bb_first[bb]
            while iid >= 0 {
                mir_dump_inst_into(mut sb, m, iid)
                iid = m.in_next[iid]
            }
        }
        bb = m.bb_fn_next[bb]
    }
    sb.push_str("}\n")
}

/// Returns a deterministic textual dump of a single function `fid`.
pub fn mir_dump_fn(m: MirMod, fid: i64) -> str {
    var sb = StringBuilder.with_capacity(512)
    mir_dump_fn_into(mut sb, m, fid)
    sb.finish()
}

/// Returns a clean, deterministic, human-readable textual dump of the entire MIR module.
pub fn mir_dump(m: MirMod) -> str {
    var sb = StringBuilder.with_capacity(2048)

    if m.ro_offs.len() > 0 {
        sb.push_str("; rodata\n")
        var i: i64 = 0
        while i < m.ro_offs.len() {
            sb.push_str("ro")
            sb.push_i64(i)
            sb.push_str(" = ")
            sb_push_escaped_ro(mut sb, m.rodata, m.ro_offs[i], m.ro_lens[i])
            sb.push_str(" (len=")
            sb.push_i64(m.ro_lens[i])
            sb.push_str(")\n")
            i += 1
        }
        sb.push_byte(10)
    }

    if m.glob_names.len() > 0 {
        sb.push_str("; globals\n")
        var i: i64 = 0
        while i < m.glob_names.len() {
            sb.push_str("global @")
            sb.push_str(m.glob_names.get(i))
            sb.push_str(" size=")
            sb.push_i64(m.glob_sizes[i])
            if m.glob_ro_id[i] >= 0 {
                sb.push_str(" init=ro")
                sb.push_i64(m.glob_ro_id[i])
            } else {
                sb.push_str(" init=")
                sb.push_i64(m.glob_init_i64[i])
            }
            sb.push_byte(10)
            i += 1
        }
        sb.push_byte(10)
    }

    if m.ext_syms.len() > 0 {
        sb.push_str("; externs\n")
        var i: i64 = 0
        while i < m.ext_syms.len() {
            sb.push_str("extern @")
            sb.push_str(m.ext_syms.get(i))
            sb.push_byte(10)
            i += 1
        }
        sb.push_byte(10)
    }

    var fid: i64 = 0
    while fid < m.fn_names.len() {
        if fid > 0 { sb.push_byte(10) }
        mir_dump_fn_into(mut sb, m, fid)
        fid += 1
    }

    sb.finish()
}

// ===========================================================================
// 11. Parallel Sharding (`mir_shard_extract_range` / `mir_verify_shard` / `mir_shards_merge_into`)
// ===========================================================================

/// Allocates a compact `MirMod` shard sharing global function/global IDs without
/// duplicating `fn_names`, `rodata`, `glob_names`, or `ext_syms` strings.
pub fn mir_shard_new(
    m: MirMod,
    est_bbs: i64,
    est_ins: i64,
    est_vregs: i64,
    est_aux: i64,
    est_pvs: i64
) -> MirMod {
    let n_fns = m.fn_entry_bb.len()
    let fn_cap = n_fns + 128
    let n_globs = m.glob_sizes.len()
    var fn_flags = Vec[i64].with_capacity(fn_cap)
    var fn_nparams = Vec[i64].with_capacity(fn_cap)
    var fn_ret_ty = Vec[i64].with_capacity(fn_cap)
    var fn_entry_bb = Vec[i64].with_capacity(fn_cap)
    var fn_bb_first = Vec[i64].with_capacity(fn_cap)
    var fn_bb_last = Vec[i64].with_capacity(fn_cap)
    fn_flags.set_len(n_fns)
    fn_nparams.set_len(n_fns)
    fn_ret_ty.set_len(n_fns)
    fn_entry_bb.set_len(n_fns)
    fn_bb_first.set_len(n_fns)
    fn_bb_last.set_len(n_fns)
    var i: i64 = 0
    while i < n_fns {
        fn_flags[i] = m.fn_flags[i]
        fn_nparams[i] = m.fn_nparams[i]
        fn_ret_ty[i] = m.fn_ret_ty[i]
        fn_entry_bb[i] = -1
        fn_bb_first[i] = -1
        fn_bb_last[i] = -1
        i += 1
    }
    var glob_sizes = Vec[i64].with_capacity(n_globs)
    glob_sizes.set_len(n_globs)
    i = 0
    while i < n_globs {
        glob_sizes[i] = m.glob_sizes[i]
        i += 1
    }
    MirMod {
        fn_names: StrVec.new(),
        fn_name_map: StrMap.new(),
        fn_flags: fn_flags,
        fn_nparams: fn_nparams,
        fn_ret_ty: fn_ret_ty,
        fn_entry_bb: fn_entry_bb,
        fn_bb_first: fn_bb_first,
        fn_bb_last: fn_bb_last,
        fn_bb_count: Vec[i64].zeroed(n_fns),
        fn_vreg_count: Vec[i64].zeroed(n_fns),
        fn_frame_size: Vec[i64].zeroed(n_fns),
        fn_param_vregs_start: Vec[i64].zeroed(n_fns),
        fn_param_vregs: Vec[i64].with_capacity(if est_pvs > 16 { est_pvs } else { 16 }),

        bb_first: Vec[i64].with_capacity(est_bbs + 32),
        bb_last: Vec[i64].with_capacity(est_bbs + 32),
        bb_fn: Vec[i64].with_capacity(est_bbs + 32),
        bb_fn_prev: Vec[i64].with_capacity(est_bbs + 32),
        bb_fn_next: Vec[i64].with_capacity(est_bbs + 32),
        bb_dead: Vec[i64].with_capacity(est_bbs + 32),
        bb_loop_depth: Vec[i64].with_capacity(est_bbs + 32),

        in_op: Vec[i64].with_capacity(est_ins + 64),
        in_ty: Vec[i64].with_capacity(est_ins + 64),
        in_sub: Vec[i64].with_capacity(est_ins + 64),
        in_dst: Vec[i64].with_capacity(est_ins + 64),
        in_a: Vec[i64].with_capacity(est_ins + 64),
        in_b: Vec[i64].with_capacity(est_ins + 64),
        in_c: Vec[i64].with_capacity(est_ins + 64),
        in_imm: Vec[i64].with_capacity(est_ins + 64),
        in_bb: Vec[i64].with_capacity(est_ins + 64),
        in_prev: Vec[i64].with_capacity(est_ins + 64),
        in_next: Vec[i64].with_capacity(est_ins + 64),
        in_dead: Vec[i64].with_capacity(est_ins + 64),
        in_aux_start: Vec[i64].with_capacity(est_ins + 64),
        in_aux_len: Vec[i64].with_capacity(est_ins + 64),

        aux_a: Vec[i64].with_capacity(est_aux + 64),
        aux_b: Vec[i64].with_capacity(est_aux + 64),

        vreg_ty: Vec[i64].with_capacity(est_vregs + 64),
        vreg_def: Vec[i64].with_capacity(est_vregs + 64),

        rodata: Bytes.new(),
        ro_offs: Vec[i64].new(),
        ro_lens: Vec[i64].new(),
        ro_str_map: StrMap.new(),
        ro_cold_split: -1,
        bt_anchor_ro_id: -1,

        glob_names: StrVec.new(),
        glob_name_map: StrMap.new(),
        glob_sizes: glob_sizes,
        glob_init_i64: Vec[i64].new(),
        glob_ro_id: Vec[i64].new(),

        ext_syms: StrVec.new(),
        ext_sym_map: StrMap.new(),
        link_libs: StrVec.new(),
        target_arch: m.target_arch,
    }
}

/// Extracts `fids[st .. st + ln)` from read-only `m` into a compact, L2-friendly `MirMod`
/// shard with local dense BB/instruction/vreg IDs (`0..s_bbs-1`, `0..s_ins-1`, `0..s_vregs-1`).
/// `bb_map` (len >= `m.bb_first.len()`) and `vr_map` (len >= `m.vreg_ty.len()`) may be
/// shared lock-free across workers because every BB and vreg belongs strictly to one `fid`.
/// Stores `local_id + 1` in `bb_map`/`vr_map` (`0` = unmapped) so zeroed arrays need no init.
pub fn mir_shard_extract_range(
    m: MirMod,
    fids: Vec[i64],
    st: i64,
    ln: i64,
    op_mask: Bytes,
    mut bb_map: Vec[i64],
    mut vr_map: Vec[i64]
) -> MirMod {
    var s_bbs: i64 = 0
    var s_ins: i64 = 0
    var s_vregs: i64 = 0
    var s_aux: i64 = 0
    var s_pvs: i64 = 0

    // Pass 1: Assign dense local BB and vreg IDs for every live function in this shard.
    var fi: i64 = 0
    while fi < ln {
        let fid = fids[st + fi]
        if m.fn_entry_bb[fid] >= 0 {
            var bb = m.fn_bb_first[fid]
            while bb >= 0 {
                if m.bb_dead[bb] == 0 {
                    s_bbs += 1
                    bb_map[bb] = s_bbs
                    var iid = m.bb_first[bb]
                    while iid >= 0 {
                        s_ins += 1
                        let dst = m.in_dst[iid]
                        if dst >= 0 {
                            s_vregs += 1
                            vr_map[dst] = s_vregs
                        }
                        s_aux += m.in_aux_len[iid]
                        iid = m.in_next[iid]
                    }
                }
                bb = m.bb_fn_next[bb]
            }
            let np = m.fn_nparams[fid]
            if np > 0 {
                let ps = m.fn_param_vregs_start[fid]
                var pk: i64 = 0
                while pk < np {
                    let pv = m.fn_param_vregs[ps + pk]
                    if pv >= 0 && vr_map[pv] == 0 {
                        s_vregs += 1
                        vr_map[pv] = s_vregs
                    }
                    pk += 1
                }
                s_pvs += np
            }
        }
        fi += 1
    }

    var sh = mir_shard_new(m, s_bbs, s_ins, s_vregs, s_aux, s_pvs)
    var vi: i64 = 0
    while vi < s_vregs {
        sh.vreg_ty.push(MT_I64)
        sh.vreg_def.push(-1)
        vi += 1
    }

    // Pass 2: Copy live blocks, instructions, aux, vregs, and parameter vregs with remapped IDs.
    fi = 0
    while fi < ln {
        let fid = fids[st + fi]
        let old_entry = m.fn_entry_bb[fid]
        if old_entry >= 0 {
            sh.fn_entry_bb[fid] = bb_map[old_entry] - 1
            sh.fn_frame_size[fid] = m.fn_frame_size[fid]
            sh.fn_vreg_count[fid] = m.fn_vreg_count[fid]
            let np = m.fn_nparams[fid]
            sh.fn_param_vregs_start[fid] = sh.fn_param_vregs.len()
            if np > 0 {
                let ps = m.fn_param_vregs_start[fid]
                var pk: i64 = 0
                while pk < np {
                    let pv = m.fn_param_vregs[ps + pk]
                    if pv >= 0 {
                        let lpv = vr_map[pv] - 1
                        sh.vreg_ty[lpv] = m.vreg_ty[pv]
                        sh.fn_param_vregs.push(lpv)
                    } else {
                        sh.fn_param_vregs.push(-1)
                    }
                    pk += 1
                }
            }

            var prev_lbb: i64 = -1
            var first_lbb: i64 = -1
            var f_bb_cnt: i64 = 0
            var bb = m.fn_bb_first[fid]
            while bb >= 0 {
                if m.bb_dead[bb] == 0 {
                    let lbb = sh.bb_first.len()
                    if first_lbb < 0 { first_lbb = lbb }
                    if prev_lbb >= 0 { sh.bb_fn_next[prev_lbb] = lbb }
                    sh.bb_first.push(-1)
                    sh.bb_last.push(-1)
                    sh.bb_fn.push(fid)
                    sh.bb_fn_prev.push(prev_lbb)
                    sh.bb_fn_next.push(-1)
                    sh.bb_dead.push(0)
                    sh.bb_loop_depth.push(m.bb_loop_depth[bb])
                    prev_lbb = lbb
                    f_bb_cnt += 1

                    var prev_liid: i64 = -1
                    var first_liid: i64 = -1
                    var iid = m.bb_first[bb]
                    while iid >= 0 {
                        let liid = sh.in_op.len()
                        if first_liid < 0 { first_liid = liid }
                        if prev_liid >= 0 { sh.in_next[prev_liid] = liid }

                        let op = m.in_op[iid]
                        let mask = op_mask[op] & 15
                        let old_dst = m.in_dst[iid]
                        var ldst: i64 = -1
                        if old_dst >= 0 {
                            ldst = vr_map[old_dst] - 1
                            sh.vreg_ty[ldst] = m.vreg_ty[old_dst]
                            sh.vreg_def[ldst] = liid
                        }

                        var na = m.in_a[iid]
                        var nb = m.in_b[iid]
                        var nc = m.in_c[iid]
                        var nimm = m.in_imm[iid]

                        if (mask & 1) != 0 && na >= 0 { na = vr_map[na] - 1 }
                        if (mask & 2) != 0 && nb >= 0 { nb = vr_map[nb] - 1 }
                        if (mask & 4) != 0 && nc >= 0 { nc = vr_map[nc] - 1 }

                        if op == MOP_JMP {
                            nimm = bb_map[nimm] - 1
                        } else if op == MOP_BR {
                            nb = bb_map[nb] - 1
                            nc = bb_map[nc] - 1
                        } else if op == MOP_BR_ICMP {
                            let ot = (nimm >> 32) & 0xFFFFFFFF
                            let of = nimm & 0xFFFFFFFF
                            nimm = ((bb_map[ot] - 1) << 32) | ((bb_map[of] - 1) & 0xFFFFFFFF)
                        }

                        var aux_st: i64 = 0
                        var aux_ln: i64 = 0
                        let old_aln = m.in_aux_len[iid]
                        if old_aln > 0 {
                            let old_ast = m.in_aux_start[iid]
                            aux_st = sh.aux_a.len()
                            if op == MOP_PHI {
                                var k: i64 = 0
                                while k < old_aln {
                                    let opbb = m.aux_a[old_ast + k]
                                    let mpbb = if opbb >= 0 { bb_map[opbb] } else { 0 }
                                    if mpbb > 0 {
                                        let ov = m.aux_b[old_ast + k]
                                        sh.aux_a.push(mpbb - 1)
                                        sh.aux_b.push(if ov >= 0 { vr_map[ov] - 1 } else { -1 })
                                        aux_ln += 1
                                    }
                                    k += 1
                                }
                            } else {
                                aux_ln = old_aln
                                var k: i64 = 0
                                while k < old_aln {
                                    let ov = m.aux_a[old_ast + k]
                                    sh.aux_a.push(if ov >= 0 { vr_map[ov] - 1 } else { -1 })
                                    sh.aux_b.push(m.aux_b[old_ast + k])
                                    k += 1
                                }
                            }
                        }

                        sh.in_op.push(op)
                        sh.in_ty.push(m.in_ty[iid])
                        sh.in_sub.push(m.in_sub[iid])
                        sh.in_dst.push(ldst)
                        sh.in_a.push(na)
                        sh.in_b.push(nb)
                        sh.in_c.push(nc)
                        sh.in_imm.push(nimm)
                        sh.in_bb.push(lbb)
                        sh.in_prev.push(prev_liid)
                        sh.in_next.push(-1)
                        sh.in_dead.push(0)
                        sh.in_aux_start.push(aux_st)
                        sh.in_aux_len.push(aux_ln)
                        prev_liid = liid
                        iid = m.in_next[iid]
                    }
                    sh.bb_first[lbb] = first_liid
                    sh.bb_last[lbb] = prev_liid
                }
                bb = m.bb_fn_next[bb]
            }
            sh.fn_bb_first[fid] = first_lbb
            sh.fn_bb_last[fid] = prev_lbb
            sh.fn_bb_count[fid] = f_bb_cnt
        }
        fi += 1
    }
    sh
}

/// Copies a single function `fid` from `src` into `dst` (used for on-demand cross-shard inlining).
pub fn mir_copy_fn_into(src: MirMod, fid: i64, mut dst: MirMod, op_mask: Bytes) {
    let old_entry = src.fn_entry_bb[fid]
    if old_entry < 0 { return }

    var bb_map = HashMap.with_capacity(32)
    var vr_map = HashMap.with_capacity(128)
    var live_bbs = Vec[i64].with_capacity(16)

    var bb = src.fn_bb_first[fid]
    while bb >= 0 {
        if src.bb_dead[bb] == 0 {
            live_bbs.push(bb)
            let nbb = dst.bb_first.len()
            bb_map.insert(bb, nbb)
            dst.bb_first.push(-1)
            dst.bb_last.push(-1)
            dst.bb_fn.push(fid)
            dst.bb_fn_prev.push(-1)
            dst.bb_fn_next.push(-1)
            dst.bb_dead.push(0)
            dst.bb_loop_depth.push(src.bb_loop_depth[bb])
            var iid = src.bb_first[bb]
            while iid >= 0 {
                let d = src.in_dst[iid]
                if d >= 0 {
                    let nv = dst.vreg_ty.len()
                    dst.vreg_ty.push(src.vreg_ty[d])
                    dst.vreg_def.push(-1)
                    vr_map.insert(d, nv)
                }
                iid = src.in_next[iid]
            }
        }
        bb = src.bb_fn_next[bb]
    }
    if live_bbs.len() == 0 { return }

    var bi: i64 = 0
    var prev_nbb: i64 = -1
    var first_nbb: i64 = -1
    while bi < live_bbs.len() {
        let obb = live_bbs[bi]
        let nbb = bb_map.get_or(obb, -1)
        if first_nbb < 0 { first_nbb = nbb }
        dst.bb_fn_prev[nbb] = prev_nbb
        if prev_nbb >= 0 { dst.bb_fn_next[prev_nbb] = nbb }
        prev_nbb = nbb

        var prev_niid: i64 = -1
        var first_niid: i64 = -1
        var iid = src.bb_first[obb]
        while iid >= 0 {
            let niid = dst.in_op.len()
            if first_niid < 0 { first_niid = niid }
            if prev_niid >= 0 { dst.in_next[prev_niid] = niid }

            let op = src.in_op[iid]
            let mask = op_mask[op] & 15
            let old_dst = src.in_dst[iid]
            var ndst: i64 = -1
            if old_dst >= 0 {
                ndst = vr_map.get_or(old_dst, -1)
                if ndst >= 0 { dst.vreg_def[ndst] = niid }
            }
            var na = src.in_a[iid]
            var nb = src.in_b[iid]
            var nc = src.in_c[iid]
            var nimm = src.in_imm[iid]
            if (mask & 1) != 0 && na >= 0 { na = vr_map.get_or(na, na) }
            if (mask & 2) != 0 && nb >= 0 { nb = vr_map.get_or(nb, nb) }
            if (mask & 4) != 0 && nc >= 0 { nc = vr_map.get_or(nc, nc) }
            if op == MOP_JMP {
                nimm = bb_map.get_or(nimm, nimm)
            } else if op == MOP_BR {
                nb = bb_map.get_or(nb, nb)
                nc = bb_map.get_or(nc, nc)
            } else if op == MOP_BR_ICMP {
                let ot = (nimm >> 32) & 0xFFFFFFFF
                let of = nimm & 0xFFFFFFFF
                let nt = bb_map.get_or(ot, ot)
                let nf = bb_map.get_or(of, of)
                nimm = (nt << 32) | (nf & 0xFFFFFFFF)
            }

            var aux_st: i64 = 0
            var aux_ln: i64 = 0
            let old_aln = src.in_aux_len[iid]
            if old_aln > 0 {
                let old_ast = src.in_aux_start[iid]
                aux_st = dst.aux_a.len()
                if op == MOP_PHI {
                    var k: i64 = 0
                    while k < old_aln {
                        let opbb = src.aux_a[old_ast + k]
                        if bb_map.contains(opbb) {
                            let ov = src.aux_b[old_ast + k]
                            dst.aux_a.push(bb_map.get_or(opbb, -1))
                            dst.aux_b.push(if ov >= 0 { vr_map.get_or(ov, ov) } else { -1 })
                            aux_ln += 1
                        }
                        k += 1
                    }
                } else {
                    aux_ln = old_aln
                    var k: i64 = 0
                    while k < old_aln {
                        let ov = src.aux_a[old_ast + k]
                        dst.aux_a.push(if ov >= 0 { vr_map.get_or(ov, ov) } else { -1 })
                        dst.aux_b.push(src.aux_b[old_ast + k])
                        k += 1
                    }
                }
            }

            dst.in_op.push(op)
            dst.in_ty.push(src.in_ty[iid])
            dst.in_sub.push(src.in_sub[iid])
            dst.in_dst.push(ndst)
            dst.in_a.push(na)
            dst.in_b.push(nb)
            dst.in_c.push(nc)
            dst.in_imm.push(nimm)
            dst.in_bb.push(nbb)
            dst.in_prev.push(prev_niid)
            dst.in_next.push(-1)
            dst.in_dead.push(0)
            dst.in_aux_start.push(aux_st)
            dst.in_aux_len.push(aux_ln)
            prev_niid = niid
            iid = src.in_next[iid]
        }
        dst.bb_first[nbb] = first_niid
        dst.bb_last[nbb] = prev_niid
        bi += 1
    }

    dst.fn_entry_bb[fid] = bb_map.get_or(old_entry, -1)
    dst.fn_bb_first[fid] = first_nbb
    dst.fn_bb_last[fid] = prev_nbb
    dst.fn_bb_count[fid] = live_bbs.len()
    dst.fn_flags[fid] = src.fn_flags[fid]
    dst.fn_nparams[fid] = src.fn_nparams[fid]
    dst.fn_ret_ty[fid] = src.fn_ret_ty[fid]
}

/// Zero-allocation shard verifier reusing an existing `MirScratch` and `MirFastCfg` (used in `ver2`).
pub fn mir_verify_shard_reuse(
    sh: MirMod,
    fids: Vec[i64],
    st: i64,
    ln: i64,
    op_mask: Bytes,
    n_fns: i64,
    n_ro: i64,
    n_glob: i64,
    n_ext: i64,
    mut sc: MirScratch,
    mut fcfg: MirFastCfg
) -> bool {
    let n_bbs = sh.bb_first.len()
    let n_vregs = sh.vreg_ty.len()
    let n_aux_b = sh.aux_b.len()
    mir_scratch_ensure_bbs(mut sc, n_bbs + 16)
    mir_scratch_ensure_vregs(mut sc, n_vregs)
    var phi_r = Vec[i64].zeroed(512)
    var phi_iid = Vec[i64].zeroed(512)
    var fn_base = sc.cur_vr_epoch + 1
    var i: i64 = 0
    while i < ln {
        let fid = fids[st + i]
        let entry = sh.fn_entry_bb[fid]
        let first_bb = sh.fn_bb_first[fid]
        if entry >= 0 || first_bb >= 0 || sh.fn_bb_last[fid] >= 0 {
            if entry >= 0 && entry < n_bbs && first_bb == entry && sh.fn_bb_last[fid] == entry &&
               sh.bb_fn_prev[entry] == -1 && sh.bb_fn_next[entry] < 0 &&
               sh.bb_fn[entry] == fid && sh.bb_dead[entry] == 0
            {
                let term = sh.bb_last[entry]
                let top = if term >= 0 && term < sh.in_op.len() { sh.in_op[term] } else { -1 }
                if top != MOP_JMP && top != MOP_BR && top != MOP_BR_ICMP {
                    if !mir_verify_fn_1bb(
                        sh, op_mask,
                        sh.in_op, sh.in_dead, sh.in_bb, sh.in_prev, sh.in_next,
                        sh.in_dst, sh.in_a, sh.in_b, sh.in_c, sh.in_imm, sh.vreg_def,
                        entry, fn_base, n_fns, n_ro, n_glob, n_ext, mut sc.vr_epoch
                    ) {
                        sc.cur_vr_epoch = fn_base + 4
                        return false
                    }
                    fn_base += 4
                    i += 1
                    continue
                }
            }
            var bb = first_bb
            var prev_bb: i64 = -1
            var bb_steps: i64 = 0
            var n_live_bbs: i64 = 0
            while bb >= 0 {
                bb_steps += 1
                if bb_steps > n_bbs || bb >= n_bbs || sh.bb_fn[bb] != fid || sh.bb_fn_prev[bb] != prev_bb {
                    sc.cur_vr_epoch = fn_base + 4
                    return false
                }
                if sh.bb_dead[bb] == 0 { n_live_bbs += 1 }
                prev_bb = bb
                bb = sh.bb_fn_next[bb]
            }
            if prev_bb != sh.fn_bb_last[fid] {
                sc.cur_vr_epoch = fn_base + 4
                return false
            }
            if entry < 0 {
                if n_live_bbs > 0 {
                    if !mir_verify_fn_unreach(sh, op_mask, sc.bb_epoch, fid, -1, fn_base, n_fns, n_ro, n_glob, n_ext, mut sc.vr_epoch) {
                        sc.cur_vr_epoch = fn_base + 4
                        return false
                    }
                }
                fn_base += 4
                i += 1
                continue
            }
            if entry >= n_bbs || sh.bb_fn[entry] != fid || sh.bb_dead[entry] != 0 {
                sc.cur_vr_epoch = fn_base + 4
                return false
            }
            mir_fcfg_invalidate(mut fcfg)
            mir_fcfg_ensure(sh, fid, CFG_EDGES, mut fcfg, mut sc)
            var active_base = fn_base
            var has_dom: i64 = 0
            if fcfg.n_rpo >= 3 {
                mir_fcfg_ensure(sh, fid, CFG_DOMINATORS, mut fcfg, mut sc)
                has_dom = 1
            }
            var n_phis = mir_verify_fn_fused_loop(
                sh, op_mask,
                sh.bb_first, sh.bb_last, sh.bb_dead, sh.bb_fn,
                sh.in_op, sh.in_dead, sh.in_bb, sh.in_prev, sh.in_next,
                sh.in_dst, sh.in_a, sh.in_b, sh.in_c, sh.in_imm, sh.in_aux_start, sh.in_aux_len,
                sh.aux_a, sh.vreg_def,
                fcfg.rpo, fcfg.dom_pre, fcfg.dom_end,
                fid, fcfg.n_rpo, active_base, has_dom,
                n_fns, n_ro, n_glob, n_ext, n_aux_b,
                mut phi_r, mut phi_iid, mut sc.vr_epoch
            )
            while n_phis == -3 || n_phis == -2 {
                if n_phis == -3 {
                    mir_fcfg_ensure(sh, fid, CFG_DOMINATORS, mut fcfg, mut sc)
                    has_dom = 1
                } else {
                    let ncap = phi_r.len() * 4
                    phi_r = Vec[i64].zeroed(ncap)
                    phi_iid = Vec[i64].zeroed(ncap)
                }
                active_base = active_base + fcfg.n_rpo + 1
                n_phis = mir_verify_fn_fused_loop(
                    sh, op_mask,
                    sh.bb_first, sh.bb_last, sh.bb_dead, sh.bb_fn,
                    sh.in_op, sh.in_dead, sh.in_bb, sh.in_prev, sh.in_next,
                    sh.in_dst, sh.in_a, sh.in_b, sh.in_c, sh.in_imm, sh.in_aux_start, sh.in_aux_len,
                    sh.aux_a, sh.vreg_def,
                    fcfg.rpo, fcfg.dom_pre, fcfg.dom_end,
                    fid, fcfg.n_rpo, active_base, has_dom,
                    n_fns, n_ro, n_glob, n_ext, n_aux_b,
                    mut phi_r, mut phi_iid, mut sc.vr_epoch
                )
            }
            if n_phis < 0 {
                sc.cur_vr_epoch = active_base + fcfg.n_rpo + 4
                return false
            }
            if n_phis > 0 {
                let new_ep = mir_verify_fn_phis(
                    sh.bb_fn, sh.in_aux_start, sh.in_aux_len, sh.aux_a, sh.aux_b,
                    fcfg.rpo, fcfg.dom_pre, fcfg.dom_end,
                    fcfg.pred_start, fcfg.pred_len, fcfg.preds,
                    sc.bb_epoch, sc.bb_rpo, sc.vr_epoch, phi_r, phi_iid,
                    n_phis, fcfg.n_rpo, fid, fcfg.rpo_epoch, active_base, sc.cur_vis_epoch, mut sc.vis_epoch
                )
                if new_ep < 0 {
                    sc.cur_vr_epoch = active_base + fcfg.n_rpo + 4
                    return false
                }
                sc.cur_vis_epoch = new_ep
            }
            if n_live_bbs > fcfg.n_rpo {
                if !mir_verify_fn_unreach(sh, op_mask, sc.bb_epoch, fid, fcfg.rpo_epoch, active_base, n_fns, n_ro, n_glob, n_ext, mut sc.vr_epoch) {
                    sc.cur_vr_epoch = active_base + fcfg.n_rpo + 4
                    return false
                }
            }
            fn_base = active_base + fcfg.n_rpo + 2
        }
        i += 1
    }
    sc.cur_vr_epoch = fn_base + 2
    true
}

/// Verifies every function in `fids[st .. st + ln)` inside a compact shard `sh`.
/// Uses shard-local `def_rpo` and `bb_epoch` (12x smaller than module-wide, L2-resident!).
pub fn mir_verify_shard(
    sh: MirMod,
    fids: Vec[i64],
    st: i64,
    ln: i64,
    op_mask: Bytes,
    n_fns: i64,
    n_ro: i64,
    n_glob: i64,
    n_ext: i64
) -> bool {
    let n_bbs = sh.bb_first.len()
    let n_vregs = sh.vreg_ty.len()
    let n_aux_b = sh.aux_b.len()
    var def_rpo = Vec[i64].zeroed(n_vregs)
    var bb_epoch = Vec[i64].zeroed(n_bbs + 16)
    var bb_rpo = Vec[i64].zeroed(n_bbs + 16)
    var vis_epoch = Vec[i64].zeroed(n_bbs + 16)
    var sc = mir_scratch_new(0, 0)
    var fcfg = mir_fcfg_new()
    var phi_r = Vec[i64].zeroed(4096)
    var phi_iid = Vec[i64].zeroed(4096)
    var fn_base: i64 = 1
    var i: i64 = 0
    while i < ln {
        let fid = fids[st + i]
        if !mir_verify_one_fn(
            sh, op_mask, fid, fn_base, n_fns, n_bbs, n_ro, n_glob, n_ext, n_aux_b,
            mut fcfg, mut sc, mut bb_epoch, mut bb_rpo, mut vis_epoch,
            mut phi_r, mut phi_iid, mut def_rpo
        ) {
            return false
        }
        let bbc = sh.fn_bb_count[fid]
        fn_base += if bbc > 0 { bbc * 2 + 4 } else { 4 }
        i += 1
    }
    true
}

fn mir_merge_one_shard_worker(
    sh: MirMod,
    fids: Vec[i64],
    st: i64,
    ln: i64,
    bb_off: i64,
    in_off: i64,
    vr_off: i64,
    aux_off: i64,
    pv_off: i64,
    op_mask: Bytes,
    mut m: MirMod
) {
    // 1. Copy basic blocks with constant offsets
    let nb = sh.bb_first.len()
    var b: i64 = 0
    while b < nb {
        let db = bb_off + b
        let f = sh.bb_first[b]
        let l = sh.bb_last[b]
        let p = sh.bb_fn_prev[b]
        let nx = sh.bb_fn_next[b]
        m.bb_first[db] = if f >= 0 { in_off + f } else { -1 }
        m.bb_last[db] = if l >= 0 { in_off + l } else { -1 }
        m.bb_fn[db] = sh.bb_fn[b]
        m.bb_fn_prev[db] = if p >= 0 { bb_off + p } else { -1 }
        m.bb_fn_next[db] = if nx >= 0 { bb_off + nx } else { -1 }
        m.bb_dead[db] = sh.bb_dead[b]
        m.bb_loop_depth[db] = sh.bb_loop_depth[b]
        b += 1
    }

    // 2. Copy instructions with constant offsets
    let ni = sh.in_op.len()
    var ii: i64 = 0
    while ii < ni {
        let di = in_off + ii
        let op = sh.in_op[ii]
        let dead = sh.in_dead[ii]
        m.in_op[di] = op
        m.in_ty[di] = sh.in_ty[ii]
        m.in_sub[di] = sh.in_sub[ii]
        let dst = sh.in_dst[ii]
        m.in_dst[di] = if dst >= 0 { vr_off + dst } else { -1 }
        var a = sh.in_a[ii]
        var vb = sh.in_b[ii]
        var c = sh.in_c[ii]
        var imm = sh.in_imm[ii]
        if dead == 0 {
            let mask = op_mask[op] & 15
            if (mask & 1) != 0 && a >= 0 { a = vr_off + a }
            if (mask & 2) != 0 && vb >= 0 { vb = vr_off + vb }
            if (mask & 4) != 0 && c >= 0 { c = vr_off + c }
            if op == MOP_JMP && imm >= 0 {
                imm = bb_off + imm
            } else if op == MOP_BR {
                if vb >= 0 { vb = bb_off + vb }
                if c >= 0 { c = bb_off + c }
            } else if op == MOP_BR_ICMP {
                let ot = (imm >> 32) & 0xFFFFFFFF
                let of = imm & 0xFFFFFFFF
                imm = ((bb_off + ot) << 32) | ((bb_off + of) & 0xFFFFFFFF)
            }
        }
        m.in_a[di] = a
        m.in_b[di] = vb
        m.in_c[di] = c
        m.in_imm[di] = imm
        let ib = sh.in_bb[ii]
        let ip = sh.in_prev[ii]
        let inx = sh.in_next[ii]
        m.in_bb[di] = if ib >= 0 { bb_off + ib } else { -1 }
        m.in_prev[di] = if ip >= 0 { in_off + ip } else { -1 }
        m.in_next[di] = if inx >= 0 { in_off + inx } else { -1 }
        m.in_dead[di] = dead
        let aln = sh.in_aux_len[ii]
        if aln > 0 {
            let old_ast = sh.in_aux_start[ii]
            let new_ast = aux_off + old_ast
            m.in_aux_start[di] = new_ast
            m.in_aux_len[di] = aln
            if dead == 0 {
                if op == MOP_PHI {
                    var k: i64 = 0
                    while k < aln {
                        let opbb = sh.aux_a[old_ast + k]
                        let ov = sh.aux_b[old_ast + k]
                        m.aux_a[new_ast + k] = if opbb >= 0 { bb_off + opbb } else { -1 }
                        m.aux_b[new_ast + k] = if ov >= 0 { vr_off + ov } else { -1 }
                        k += 1
                    }
                } else {
                    var k: i64 = 0
                    while k < aln {
                        let ov = sh.aux_a[old_ast + k]
                        m.aux_a[new_ast + k] = if ov >= 0 { vr_off + ov } else { -1 }
                        m.aux_b[new_ast + k] = sh.aux_b[old_ast + k]
                        k += 1
                    }
                }
            }
        } else {
            m.in_aux_start[di] = 0
            m.in_aux_len[di] = 0
        }
        ii += 1
    }

    // 3. Copy vregs
    let nv = sh.vreg_ty.len()
    var v: i64 = 0
    while v < nv {
        let dv = vr_off + v
        m.vreg_ty[dv] = sh.vreg_ty[v]
        let vd = sh.vreg_def[v]
        m.vreg_def[dv] = if vd >= 0 { in_off + vd } else { -1 }
        v += 1
    }

    // 4. Copy parameter vregs
    let npv = sh.fn_param_vregs.len()
    var p: i64 = 0
    while p < npv {
        let pv = sh.fn_param_vregs[p]
        m.fn_param_vregs[pv_off + p] = if pv >= 0 { vr_off + pv } else { -1 }
        p += 1
    }

    // 5. Update function descriptors owned by this shard
    var i: i64 = 0
    while i < ln {
        let fid = fids[st + i]
        m.fn_flags[fid] = sh.fn_flags[fid] & 0xFFFF
        let eb = sh.fn_entry_bb[fid]
        let fb = sh.fn_bb_first[fid]
        let lb = sh.fn_bb_last[fid]
        m.fn_entry_bb[fid] = if eb >= 0 { bb_off + eb } else { -1 }
        m.fn_bb_first[fid] = if fb >= 0 { bb_off + fb } else { -1 }
        m.fn_bb_last[fid] = if lb >= 0 { bb_off + lb } else { -1 }
        m.fn_bb_count[fid] = sh.fn_bb_count[fid]
        m.fn_vreg_count[fid] = sh.fn_vreg_count[fid]
        m.fn_frame_size[fid] = sh.fn_frame_size[fid]
        m.fn_param_vregs_start[fid] = pv_off + sh.fn_param_vregs_start[fid]
        i += 1
    }
}

/// Merges optimized `shards[0..nw-1]` back into `m` in parallel using constant prefix offsets.
/// Preserves `m.fn_names`, `m.rodata`, `m.glob_*`, and `m.ext_syms` intact.
pub fn mir_shards_merge_into(
    mut m: MirMod,
    shards: Vec[MirMod],
    shard_fids: Vec[i64],
    shard_starts: Vec[i64],
    shard_lens: Vec[i64],
    op_mask: Bytes
) {
    let nw = shards.len()
    var bb_offs = Vec[i64].with_capacity(nw + 1)
    var in_offs = Vec[i64].with_capacity(nw + 1)
    var vr_offs = Vec[i64].with_capacity(nw + 1)
    var aux_offs = Vec[i64].with_capacity(nw + 1)
    var pv_offs = Vec[i64].with_capacity(nw + 1)
    var tb: i64 = 0
    var ti: i64 = 0
    var tv: i64 = 0
    var ta: i64 = 0
    var tp: i64 = 0
    var w: i64 = 0
    while w < nw {
        bb_offs.push(tb); tb += shards[w].bb_first.len()
        in_offs.push(ti); ti += shards[w].in_op.len()
        vr_offs.push(tv); tv += shards[w].vreg_ty.len()
        aux_offs.push(ta); ta += shards[w].aux_a.len()
        pv_offs.push(tp); tp += shards[w].fn_param_vregs.len()
        w += 1
    }

    let n_fns = m.fn_entry_bb.len()
    var fid: i64 = 0
    while fid < n_fns {
        m.fn_entry_bb[fid] = -1
        m.fn_bb_first[fid] = -1
        m.fn_bb_last[fid] = -1
        m.fn_bb_count[fid] = 0
        fid += 1
    }

    m.bb_first = Vec[i64].zeroed(tb)
    m.bb_last = Vec[i64].zeroed(tb)
    m.bb_fn = Vec[i64].zeroed(tb)
    m.bb_fn_prev = Vec[i64].zeroed(tb)
    m.bb_fn_next = Vec[i64].zeroed(tb)
    m.bb_dead = Vec[i64].zeroed(tb)
    m.bb_loop_depth = Vec[i64].zeroed(tb)

    m.in_op = Vec[i64].zeroed(ti)
    m.in_ty = Vec[i64].zeroed(ti)
    m.in_sub = Vec[i64].zeroed(ti)
    m.in_dst = Vec[i64].zeroed(ti)
    m.in_a = Vec[i64].zeroed(ti)
    m.in_b = Vec[i64].zeroed(ti)
    m.in_c = Vec[i64].zeroed(ti)
    m.in_imm = Vec[i64].zeroed(ti)
    m.in_bb = Vec[i64].zeroed(ti)
    m.in_prev = Vec[i64].zeroed(ti)
    m.in_next = Vec[i64].zeroed(ti)
    m.in_dead = Vec[i64].zeroed(ti)
    m.in_aux_start = Vec[i64].zeroed(ti)
    m.in_aux_len = Vec[i64].zeroed(ti)

    m.aux_a = Vec[i64].zeroed(ta)
    m.aux_b = Vec[i64].zeroed(ta)
    m.vreg_ty = Vec[i64].zeroed(tv)
    m.vreg_def = Vec[i64].zeroed(tv)
    m.fn_param_vregs = Vec[i64].zeroed(tp)

    par_run(nw, |wid: i64| {
        mir_merge_one_shard_worker(
            shards[wid], shard_fids, shard_starts[wid], shard_lens[wid],
            bb_offs[wid], in_offs[wid], vr_offs[wid], aux_offs[wid], pv_offs[wid],
            op_mask, mut m
        )
    })
}
