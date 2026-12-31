// @platform(linux-x64)
// Exercise the instruction selector, allocator and linker together. Each fixture
// runs the emitted ELF directly, independent of a system assembler or linker.
use std.str
use std.sys
use std.time
use std.fs
use std.math
use compiler.mir.*
use compiler.x64_isel.*
use compiler.elf_linker.*
use compiler.x64_regalloc.*

fn val(mut m: MirMod, bb: i64, op: i64, ty: i64, sub: i64,
       a: i64, b: i64, c: i64, imm: i64) -> i64 {
    let v = mir_new_vreg(mut m, ty)
    let _ = mir_emit(mut m, bb, op, ty, sub, v, a, b, c, imm)
    v
}

fn iconst(mut m: MirMod, bb: i64, n: i64) -> i64 {
    val(mut m, bb, MOP_CONST_I64, MT_I64, 0, -1, -1, -1, n)
}

fn binop(mut m: MirMod, bb: i64, op: i64, a: i64, b: i64) -> i64 {
    val(mut m, bb, op, MT_I64, 0, a, b, -1, 0)
}

fn finish(mut m: MirMod, bb: i64, v: i64) {
    let _ = mir_emit(mut m, bb, MOP_RET, MT_VOID, 0, -1, v, -1, -1, 0)
}

fn run_module(m: MirMod, entry: i64, init: i64, status: i64, stdout: str) with fs.Write {
    let err = mir_verify(m)
    assert(str.len(err) == 0, err)
    let path = sys.temp_dir() + "/grace_x64_isel_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns())
    assert x64_codegen_module(m, entry, init, path, true) > 0
    var args = StrVec.new()
    args.push(path)
    args.push("hello")
    args.push("world")
    let code = sys.exec_capture(args)
    let _ = fs.remove(path)
    if code != status { println("unexpected ELF status " + str.from_i64(code)) }
    assert code == status
    assert(str.eq(sys.last_stdout(), stdout), "unexpected ELF output")
}

test "x64 selector passes initial argc/argv to init, writes via syscall and returns main status" {
    var m = mir_new()
    let g = mir_add_global(mut m, "argc", 8, 0)
    let init_fn = mir_add_fn(mut m, "init", 3, MT_VOID, 0)
    let init = mir_add_bb(mut m, init_fn)
    let argc = val(mut m, init, MOP_ARG, MT_I64, 0, -1, -1, -1, 0)
    let argv = val(mut m, init, MOP_ARG, MT_PTR, 0, -1, -1, -1, 1)
    let _ = val(mut m, init, MOP_ARG, MT_PTR, 0, -1, -1, -1, 2)
    let addr = val(mut m, init, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, -1, g)
    let _ = mir_emit(mut m, init, MOP_STORE, MT_VOID, MW_I64, -1, addr, argc, -1, 0)
    let arg = val(mut m, init, MOP_LOAD, MT_PTR, MW_I64, argv, -1, -1, 8)
    let one = iconst(mut m, init, 1)
    var args = Vec[i64].new()
    args.push(one)
    args.push(arg)
    args.push(iconst(mut m, init, 5))
    let written = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, init, MOP_SYSCALL, MT_I64, written, one, 0, args)
    finish(mut m, init, -1)

    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let data = val(mut m, bb, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, -1, g)
    let n = val(mut m, bb, MOP_LOAD, MT_I64, MW_I64, data, -1, -1, 0)
    finish(mut m, bb, n)
    run_module(m, entry, init_fn, 3, "hello")
}

test "x64 selector reports checked arithmetic overflow as a flag and saturates in both directions" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let max = iconst(mut m, bb, 0x7fffffffffffffff)
    let min = iconst(mut m, bb, 1 << 63)
    let one = iconst(mut m, bb, 1)
    let two = iconst(mut m, bb, 2)
    let pos = binop(mut m, bb, MOP_SADD_SAT, max, one)
    let neg = binop(mut m, bb, MOP_SSUB_SAT, min, one)
    let a = val(mut m, bb, MOP_SADD_OVF, MT_BOOL, 0, pos, one, -1, 0)
    let b = val(mut m, bb, MOP_SSUB_OVF, MT_BOOL, 0, neg, one, -1, 0)
    let c = val(mut m, bb, MOP_SMUL_OVF, MT_BOOL, 0, max, two, -1, 0)
    let d = val(mut m, bb, MOP_SADD_OVF, MT_BOOL, 0, one, two, -1, 0)
    let ab = binop(mut m, bb, MOP_ADD, a, b)
    let cd = binop(mut m, bb, MOP_ADD, c, d)
    let sum = binop(mut m, bb, MOP_ADD, ab, cd)
    finish(mut m, bb, sum)
    run_module(m, entry, -1, 3, "")
}

test "x64 selector keeps mixed register and stack args intact across indirect calls and spills" {
    var m = mir_new()
    // 10 pairs exercise both SysV register banks, the shared overflow area,
    // and a caller whose live values cannot all fit in callee-saved registers.
    let helper = mir_add_fn(mut m, "sum_pairs", 20, MT_I64, 0)
    let h = mir_add_bb(mut m, helper)
    var params = Vec[i64].new()
    var i: i64 = 0
    while i < 20 {
        let ty = if i % 2 == 0 { MT_I64 } else { MT_F64 }
        params.push(val(mut m, h, MOP_ARG, ty, 0, -1, -1, -1, i))
        i += 1
    }
    var total = iconst(mut m, h, 0)
    i = 0
    while i < 20 {
        let x = val(mut m, h, MOP_F64_TO_I64, MT_I64, 0, params[i+1], -1, -1, 0)
        let pair = binop(mut m, h, MOP_ADD, params[i], x)
        total = binop(mut m, h, MOP_ADD, total, pair)
        i += 2
    }
    finish(mut m, h, total)

    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let callback = val(mut m, bb, MOP_CONST_FN, MT_PTR, 0, -1, -1, -1, helper)
    var args = Vec[i64].new()
    i = 0
    while i < 10 {
        args.push(iconst(mut m, bb, i + 1))
        args.push(val(mut m, bb, MOP_CONST_F64, MT_F64, 0, -1, -1, -1, math.f64_to_bits(2.5)))
        i += 1
    }
    var result = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, bb, MOP_CALL_IND, MT_I64, result, callback, 0, args)
    i = 0
    while i < 20 {
        result = binop(mut m, bb, MOP_ADD, result, args[i])
        let x = val(mut m, bb, MOP_F64_TO_I64, MT_I64, 0, args[i + 1], -1, -1, 0)
        result = binop(mut m, bb, MOP_ADD, result, x)
        i += 2
    }
    finish(mut m, bb, result)
    let alloc = x64_regalloc_fn(m, entry)
    assert alloc.num_spills >= 5
    assert alloc.frame_size % 16 == 0
    run_module(m, entry, -1, 150, "")
}

fn phi2(mut m: MirMod, bb: i64, dst: i64, first: i64, x: i64, back: i64, y: i64) {
    var preds = Vec[i64].new()
    preds.push(first)
    preds.push(back)
    var values = Vec[i64].new()
    values.push(x)
    values.push(y)
    let _ = mir_emit_phi(mut m, bb, MT_I64, dst, preds, values)
}

test "x64 selector resolves simultaneous PHI swaps on a conditional backedge" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let body = mir_add_bb(mut m, entry)
    let done = mir_add_bb(mut m, entry)
    let zero = iconst(mut m, bb, 0)
    let one = iconst(mut m, bb, 1)
    let two = iconst(mut m, bb, 2)
    let limit = iconst(mut m, bb, 10)
    let _ = mir_emit(mut m, bb, MOP_JMP, MT_VOID, 0, -1, -1, -1, -1, body)

    let x = mir_new_vreg(mut m, MT_I64)
    let y = mir_new_vreg(mut m, MT_I64)
    let i = mir_new_vreg(mut m, MT_I64)
    let next = mir_new_vreg(mut m, MT_I64)
    phi2(mut m, body, x, bb, one, body, y)
    phi2(mut m, body, y, bb, two, body, x)
    phi2(mut m, body, i, bb, zero, body, next)
    let _ = mir_emit(mut m, body, MOP_ADD, MT_I64, 0, next, i, one, -1, 0)
    let _ = mir_emit(mut m, body, MOP_BR_ICMP, MT_VOID, CC_SLT, -1, next, limit, -1, mir_pack_bb_pair(body, done))

    let tens = binop(mut m, done, MOP_MUL, x, limit)
    let value = binop(mut m, done, MOP_ADD, tens, y)
    finish(mut m, done, value)
    run_module(m, entry, -1, 21, "")
}

test "x64 selector handles unaligned loads, overlapping memmove and atomic operations" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let buf = val(mut m, bb, MOP_ALLOCA, MT_PTR, 16, -1, -1, -1, 32)
    let target = val(mut m, bb, MOP_LEA, MT_PTR, 0, buf, -1, 1, 1)
    let data = iconst(mut m, bb, 0x0807060504030201)
    let eight = iconst(mut m, bb, 8)
    let _ = mir_emit(mut m, bb, MOP_STORE, MT_VOID, MW_I64, -1, buf, data, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_MEMMOVE, MT_VOID, 0, -1, target, buf, eight, 0)
    let t = val(mut m, bb, MOP_LOAD, MT_I64, MW_U8, target, -1, -1, 7)
    let _ = mir_emit(mut m, bb, MOP_ATOMIC_STORE, MT_VOID, 0, -1, buf, t, -1, 0)
    let n = iconst(mut m, bb, 23)
    let success = val(mut m, bb, MOP_ATOMIC_CAS, MT_BOOL, 0, buf, eight, n, 0)
    let old = binop(mut m, bb, MOP_ATOMIC_XADD, buf, eight)
    let x = val(mut m, bb, MOP_ATOMIC_LOAD, MT_I64, 0, buf, -1, -1, 0)
    let sum = binop(mut m, bb, MOP_ADD, x, old)
    let res = binop(mut m, bb, MOP_ADD, sum, success)
    finish(mut m, bb, res)
    run_module(m, entry, -1, 55, "")
}

test "x64 clone trampoline passes the argument on a fresh stack and exits just the child" {
    var m = mir_new()
    let global = mir_add_global(mut m, "result", 8, 0)
    let child = mir_add_fn(mut m, "child", 1, MT_VOID, 0)
    let h = mir_add_bb(mut m, child)
    let incoming = val(mut m, h, MOP_ARG, MT_I64, 0, -1, -1, -1, 0)
    let shared = val(mut m, h, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, -1, global)
    let _ = mir_emit(mut m, h, MOP_ATOMIC_STORE, MT_VOID, 0, -1, shared, incoming, -1, 0)
    finish(mut m, h, -1)

    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let stack = val(mut m, bb, MOP_ALLOCA, MT_PTR, 16, -1, -1, -1, 65536)
    let top = val(mut m, bb, MOP_LEA, MT_PTR, 0, stack, -1, 1, 65536)
    let trampoline = val(mut m, bb, MOP_CONST_FN, MT_PTR, 0, -1, -1, -1, child)
    let zero = iconst(mut m, bb, 0)
    let clone_nr = iconst(mut m, bb, 56)
    var args = Vec[i64].new()
    // CLONE_VM | SIGCHLD shares the result and makes the child waitable.
    args.push(iconst(mut m, bb, 0x111))
    args.push(top)
    args.push(zero)
    args.push(zero)
    args.push(trampoline)
    args.push(iconst(mut m, bb, 73))
    let pid = mir_new_vreg(mut m, MT_I64)
    let clone = mir_emit_call(mut m, bb, MOP_SYSCALL, MT_I64, pid, clone_nr, 0, args)
    m.in_sub[clone] = 1
    let wait_nr = iconst(mut m, bb, 61)
    var wait_args = Vec[i64].new()
    wait_args.push(pid)
    wait_args.push(zero)
    wait_args.push(zero)
    wait_args.push(zero)
    let waited = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, bb, MOP_SYSCALL, MT_I64, waited, wait_nr, 0, wait_args)
    let addr = val(mut m, bb, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, -1, global)
    let result = val(mut m, bb, MOP_ATOMIC_LOAD, MT_I64, 0, addr, -1, -1, 0)
    finish(mut m, bb, result)
    run_module(m, entry, -1, 73, "")
}

fn expect(mut m: MirMod, bb: i64, value: i64, expected: i64) -> i64 {
    let constant = iconst(mut m, bb, expected)
    expect_register(mut m, bb, value, constant)
}

fn expect_register(mut m: MirMod, bb: i64, value: i64, constant: i64) -> i64 {
    // Keep intermediate values full-width. Exit with the failing block's
    // one-based index instead of truncating actual results to an exit code.
    let fail = mir_add_bb(mut m, m.bb_fn[bb])
    let next = mir_add_bb(mut m, m.bb_fn[bb])
    let _ = mir_emit(mut m, bb, MOP_BR_ICMP, MT_VOID, CC_EQ, -1, value, constant, -1, mir_pack_bb_pair(next, fail))
    let status = iconst(mut m, fail, bb + 1)
    finish(mut m, fail, status)
    next
}

fn splat(mut m: MirMod, bb: i64, sub: i64, x: i64) -> i64 {
    let scalar = iconst(mut m, bb, x)
    val(mut m, bb, MOP_VSPLAT, MT_V256, sub, scalar, -1, -1, 0)
}

fn cpu_has_avx2() -> bool with fs.Write {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let leaf = iconst(mut m, bb, 7)
    let subleaf = iconst(mut m, bb, 0)
    let out = val(mut m, bb, MOP_ALLOCA, MT_PTR, 16, -1, -1, -1, 16)
    let ebx = val(mut m, bb, MOP_CPUID, MT_I64, 1, leaf, subleaf, out, 0)
    let stored = val(mut m, bb, MOP_LOAD, MT_I64, MW_U32, out, -1, -1, 4)
    let next = expect_register(mut m, bb, ebx, stored)
    let flag = iconst(mut m, next, 32)
    let support = binop(mut m, next, MOP_AND, ebx, flag)
    finish(mut m, next, support)
    assert str.len(mir_verify(m)) == 0
    let path = sys.temp_dir() + "/grace_x64_cpuid_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns())
    assert x64_codegen_module(m, entry, -1, path, true) > 0
    var args = StrVec.new()
    args.push(path)
    let code = sys.exec_capture(args)
    let _ = fs.remove(path)
    assert code == 0 || code == 32
    code == 32
}

test "x64 selector implements full-width SIMD masks, unsigned byte comparisons, saturation and blends" {
    if cpu_has_avx2() {
        var m = mir_new()
        let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
        var bb = mir_add_bb(mut m, entry)
        let x = splat(mut m, bb, VSUB_U8X32, 250)
        let y = splat(mut m, bb, VSUB_U8X32, 10)
        let hi = val(mut m, bb, MOP_VADD, MT_V256, VSUB_U8X32, x, y, -1, 1)
        let lo = val(mut m, bb, MOP_VSUB, MT_V256, VSUB_U8X32, y, x, -1, 1)
        let factor = val(mut m, bb, MOP_VMUL, MT_V256, VSUB_U8X32, x, y, -1, 0)
        let product = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_U8X32, factor, -1, -1, 0)
        bb = expect(mut m, bb, product, 32 * 196)
        let cmp = val(mut m, bb, MOP_VCMP, MT_V256, VSUB_U8X32, y, x, -1, CC_ULT)
        let mask = val(mut m, bb, MOP_VMOVEMASK, MT_I64, VSUB_U8X32, cmp, -1, -1, 0)
        bb = expect(mut m, bb, mask, 0xffffffff)
        let blend = val(mut m, bb, MOP_VBLEND, MT_V256, VSUB_U8X32, cmp, hi, lo, 0)
        let sum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_U8X32, blend, -1, -1, 0)
        bb = expect(mut m, bb, sum, 32 * 255)
        let a = splat(mut m, bb, VSUB_I64X4, -2)
        let b = splat(mut m, bb, VSUB_I64X4, 1)
        let cmp64 = val(mut m, bb, MOP_VCMP, MT_V256, VSUB_I64X4, a, b, -1, CC_SLE)
        let mask64 = val(mut m, bb, MOP_VMOVEMASK, MT_I64, VSUB_I64X4, cmp64, -1, -1, 0)
        bb = expect(mut m, bb, mask64, 15)
        let low64 = val(mut m, bb, MOP_VMIN, MT_V256, VSUB_I64X4, a, b, -1, 0)
        let min64 = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I64X4, low64, -1, -1, 0)
        bb = expect(mut m, bb, min64, -8)
        let low32 = splat(mut m, bb, VSUB_I32X8, -2)
        let cmp32 = val(mut m, bb, MOP_VCMP, MT_V256, VSUB_I32X8, low32, low32, -1, CC_EQ)
        let mask32 = val(mut m, bb, MOP_VMOVEMASK, MT_I64, VSUB_I32X8, cmp32, -1, -1, 0)
        bb = expect(mut m, bb, mask32, 255)
        let lane = val(mut m, bb, MOP_VEXTRACT, MT_I64, VSUB_I32X8, low32, -1, -1, 0)
        bb = expect(mut m, bb, lane, -2)
        let success = iconst(mut m, bb, 0)
        finish(mut m, bb, success)
        run_module(m, entry, -1, 0, "")
    }
}

test "x64 selector keeps packed lane order, exact dot products and f32 reduction values" {
    if cpu_has_avx2() {
        var m = mir_new()
        let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
        var bb = mir_add_bb(mut m, entry)
        let a = splat(mut m, bb, VSUB_I32X8, -1)
        let b = splat(mut m, bb, VSUB_I32X8, 257)
        let c = splat(mut m, bb, VSUB_I32X8, 2)
        let d = splat(mut m, bb, VSUB_I32X8, 3)
        let ab = val(mut m, bb, MOP_VPACK, MT_V256, VSUB_I32X8, a, b, -1, 0)
        let cd = val(mut m, bb, MOP_VPACK, MT_V256, VSUB_I32X8, c, d, -1, 0)
        let packed = val(mut m, bb, MOP_VPACK, MT_V256, VSUB_U8X32, ab, cd, -1, 0)
        let lane7 = val(mut m, bb, MOP_VEXTRACT, MT_I64, VSUB_U8X32, packed, -1, -1, 7)
        bb = expect(mut m, bb, lane7, 255)
        let lane8 = val(mut m, bb, MOP_VEXTRACT, MT_I64, VSUB_U8X32, packed, -1, -1, 8)
        bb = expect(mut m, bb, lane8, 1)
        let lane21 = val(mut m, bb, MOP_VEXTRACT, MT_I64, VSUB_U8X32, packed, -1, -1, 21)
        bb = expect(mut m, bb, lane21, 2)
        let lane31 = val(mut m, bb, MOP_VEXTRACT, MT_I64, VSUB_U8X32, packed, -1, -1, 31)
        bb = expect(mut m, bb, lane31, 3)
        let u = splat(mut m, bb, VSUB_U8X32, 255)
        let v = splat(mut m, bb, VSUB_U8X32, 128)
        let dots = val(mut m, bb, MOP_VMADDUBSW, MT_V256, VSUB_I32X8, u, v, -1, 0)
        let total = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I32X8, dots, -1, -1, 0)
        bb = expect(mut m, bb, total, -128 * 255 * 32)
        let dots2 = val(mut m, bb, MOP_VMADDWD, MT_V256, VSUB_I32X8, u, v, -1, 0)
        let total2 = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I32X8, dots2, -1, -1, 0)
        bb = expect(mut m, bb, total2, 128 * 32)
        let raw = iconst(mut m, bb, 0xffff0001ffff0001)
        let wide = val(mut m, bb, MOP_VWIDEN, MT_V128, VSUB_I32X4, raw, -1, -1, 3)
        let wsum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I32X4, wide, -1, -1, 0)
        bb = expect(mut m, bb, wsum, 0)
        let f = val(mut m, bb, MOP_CONST_F64, MT_F32, 0, -1, -1, -1, math.f64_to_bits(2.25))
        let floats = val(mut m, bb, MOP_VSPLAT, MT_V256, VSUB_F32X8, f, -1, -1, 0)
        let sum = val(mut m, bb, MOP_VREDUCE, MT_F64, VSUB_F32X8, floats, -1, -1, 0)
        let num = val(mut m, bb, MOP_F64_TO_I64, MT_I64, 0, sum, -1, -1, 0)
        bb = expect(mut m, bb, num, 18)
        let success = iconst(mut m, bb, 0)
        finish(mut m, bb, success)
        run_module(m, entry, -1, 0, "")
    }
}

test "x64 startup reserves aligned main-thread storage and thread_ptr reads the GS self pointer" {
    var m = mir_new()
    let root = mir_add_global(mut m, "tls", 8, 0)
    let init = mir_add_fn(mut m, "init", 4, MT_VOID, 0)
    let h = mir_add_bb(mut m, init)
    let _ = val(mut m, h, MOP_ARG, MT_I64, 0, -1, -1, -1, 0)
    let _ = val(mut m, h, MOP_ARG, MT_PTR, 0, -1, -1, -1, 1)
    let _ = val(mut m, h, MOP_ARG, MT_PTR, 0, -1, -1, -1, 2)
    let tls = val(mut m, h, MOP_ARG, MT_PTR, 0, -1, -1, -1, 3)
    let addr = val(mut m, h, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, -1, root)
    let _ = mir_emit(mut m, h, MOP_STORE, MT_VOID, MW_I64, -1, addr, tls, -1, 0)
    let _ = mir_emit(mut m, h, MOP_STORE, MT_VOID, MW_I64, -1, tls, tls, -1, 0)
    let marker = iconst(mut m, h, 93)
    let _ = mir_emit(mut m, h, MOP_STORE, MT_VOID, MW_I64, -1, tls, marker, -1, 56)
    // SYS_arch_prctl(ARCH_SET_GS, tls)
    let nr = iconst(mut m, h, 158)
    var args = Vec[i64].new()
    args.push(iconst(mut m, h, 0x1001))
    args.push(tls)
    let rc = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, h, MOP_SYSCALL, MT_I64, rc, nr, 0, args)
    finish(mut m, h, -1)

    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    var bb = mir_add_bb(mut m, entry)
    let expected_addr = val(mut m, bb, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, -1, root)
    let expected = val(mut m, bb, MOP_LOAD, MT_PTR, MW_I64, expected_addr, -1, -1, 0)
    let current = val(mut m, bb, MOP_THREAD_PTR, MT_PTR, 0, -1, -1, -1, 0)
    bb = expect_register(mut m, bb, current, expected)
    let mask = iconst(mut m, bb, 15)
    let alignment = binop(mut m, bb, MOP_AND, current, mask)
    bb = expect(mut m, bb, alignment, 0)
    let result = val(mut m, bb, MOP_LOAD, MT_I64, MW_I64, current, -1, -1, 56)
    finish(mut m, bb, result)
    assert mir_op_vreg_mask(MOP_THREAD_PTR) == 0
    assert mir_has_side_effects(MOP_THREAD_PTR)
    assert str.contains(mir_dump(m), "thread_ptr")
    run_module(m, entry, init, 93, "")
}

test "x64 selector folds immediates without dead materializations and honors over-aligned slots" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    var bb = mir_add_bb(mut m, entry)
    let arg = val(mut m, bb, MOP_ALLOCA, MT_PTR, 64, -1, -1, -1, 64)
    let mask = iconst(mut m, bb, 63)
    let alignment = binop(mut m, bb, MOP_AND, arg, mask)
    bb = expect(mut m, bb, alignment, 0)
    let word = iconst(mut m, bb, 0x1122334455667788)
    let _ = mir_emit(mut m, bb, MOP_STORE, MT_VOID, MW_I64, -1, arg, word, -1, 16)
    let read = val(mut m, bb, MOP_LOAD, MT_I64, MW_I64, arg, -1, -1, 16)
    let swap16 = val(mut m, bb, MOP_BSWAP, MT_I64, 2, read, -1, -1, 0)
    bb = expect(mut m, bb, swap16, 0x8877)
    let swap32 = val(mut m, bb, MOP_BSWAP, MT_I64, 4, read, -1, -1, 0)
    bb = expect(mut m, bb, swap32, 0x88776655)
    let small = iconst(mut m, bb, 1)
    let sum = binop(mut m, bb, MOP_ADD, small, read)
    let shifted = binop(mut m, bb, MOP_LSHR, sum, small)
    finish(mut m, bb, shifted)
    let ra = x64_regalloc_fn(m, entry)
    assert ra.vreg_loc[mask] < 0 && ra.vreg_spill_off[mask] == 0
    assert ra.vreg_loc[small] < 0 && ra.vreg_spill_off[small] == 0
    run_module(m, entry, -1, 0xc4, "")
}

test "x64 SIMD shifts isolate adjacent nibbles and honor per-lane signed and masked counts" {
    if cpu_has_avx2() {
        var m = mir_new()
        let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
        var bb = mir_add_bb(mut m, entry)
        let data = splat(mut m, bb, VSUB_U8X32, 0xab)
        let four = splat(mut m, bb, VSUB_U8X32, 4)
        let nibbles = val(mut m, bb, MOP_VSHR, MT_V256, VSUB_U8X32, data, four, -1, 0)
        let sum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_U8X32, nibbles, -1, -1, 0)
        bb = expect(mut m, bb, sum, 32 * 10)
        let count = iconst(mut m, bb, 15)
        let counts = val(mut m, bb, MOP_VINSERT, MT_V256, VSUB_U8X32, four, count, -1, 7)
        let right = val(mut m, bb, MOP_VSHR, MT_V256, VSUB_U8X32, data, counts, -1, 0)
        let rsum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_U8X32, right, -1, -1, 0)
        bb = expect(mut m, bb, rsum, 31 * 10 + 1)
        let left = val(mut m, bb, MOP_VSHL, MT_V256, VSUB_U8X32, data, counts, -1, 0)
        let lsum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_U8X32, left, -1, -1, 0)
        bb = expect(mut m, bb, lsum, 31 * 0xb0 + 128)
        let signed = splat(mut m, bb, VSUB_I64X4, -128)
        let dist = splat(mut m, bb, VSUB_I64X4, 67)
        let shr = val(mut m, bb, MOP_VSHR, MT_V256, VSUB_I64X4, signed, dist, -1, 1)
        let ssum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I64X4, shr, -1, -1, 0)
        bb = expect(mut m, bb, ssum, -64)
        let one = splat(mut m, bb, VSUB_I32X8, 1)
        let amount = splat(mut m, bb, VSUB_I32X8, 23)
        let shifted = val(mut m, bb, MOP_VSHL, MT_V256, VSUB_I32X8, one, amount, -1, 0)
        let total = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I32X8, shifted, -1, -1, 0)
        bb = expect(mut m, bb, total, 8 << 23)
        let success = iconst(mut m, bb, 0)
        finish(mut m, bb, success)
        run_module(m, entry, -1, 0, "")
    }
}

test "x64 integer vector division truncates by lane and traps on zero" {
    if cpu_has_avx2() {
        var m = mir_new()
        let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
        var bb = mir_add_bb(mut m, entry)
        let x = splat(mut m, bb, VSUB_U8X32, 255)
        let y = splat(mut m, bb, VSUB_U8X32, 2)
        let bytes = val(mut m, bb, MOP_VDIV, MT_V256, VSUB_U8X32, x, y, -1, 0)
        let bsum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_U8X32, bytes, -1, -1, 0)
        bb = expect(mut m, bb, bsum, 32 * 127)
        let first = splat(mut m, bb, VSUB_I32X8, -2147483647)
        let second = splat(mut m, bb, VSUB_I32X8, 2)
        let words = val(mut m, bb, MOP_VDIV, MT_V256, VSUB_I32X8, first, second, -1, 0)
        let wsum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I32X8, words, -1, -1, 0)
        bb = expect(mut m, bb, wsum, -1073741823 * 8)
        let big = splat(mut m, bb, VSUB_I64X4, 9007199254740993)
        let neg = splat(mut m, bb, VSUB_I64X4, -1)
        let div = val(mut m, bb, MOP_VDIV, MT_V256, VSUB_I64X4, big, neg, -1, 0)
        let isum = val(mut m, bb, MOP_VREDUCE, MT_I64, VSUB_I64X4, div, -1, -1, 0)
        bb = expect(mut m, bb, isum, -9007199254740993 * 4)
        let zero = splat(mut m, bb, VSUB_I64X4, 0)
        let _ = val(mut m, bb, MOP_VDIV, MT_V256, VSUB_I64X4, big, zero, -1, 0)
        let unreachable = iconst(mut m, bb, 0)
        finish(mut m, bb, unreachable)
        run_module(m, entry, -1, 101, "")
    }
}

test "MIR rejects out-of-range vector lane addresses and malformed thread pointers" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let vector = splat(mut m, bb, VSUB_I64X4, 10)
    let lane = val(mut m, bb, MOP_VEXTRACT, MT_I64, VSUB_I64X4, vector, -1, -1, 4)
    let ptr = val(mut m, bb, MOP_THREAD_PTR, MT_PTR, 0, -1, -1, -1, 0)
    finish(mut m, bb, lane)
    assert str.contains(mir_verify(m), "lane index")
    m.in_imm[m.vreg_def[lane]] = -1
    assert str.contains(mir_verify(m), "lane index")
    m.in_imm[m.vreg_def[lane]] = 3
    m.in_a[m.vreg_def[ptr]] = vector
    assert str.contains(mir_verify(m), "thread_ptr")
    m.in_a[m.vreg_def[ptr]] = -1
    assert str.len(mir_verify(m)) == 0
}

test "x64 tail calls reuse compatible stack argument slots across deep recursion" {
    var m = mir_new()
    let helper = mir_add_fn(mut m, "recur", 8, MT_I64, 0)
    let start = mir_add_bb(mut m, helper)
    let loop_bb = mir_add_bb(mut m, helper)
    let end = mir_add_bb(mut m, helper)
    var args = Vec[i64].new()
    var i = 0
    while i < 8 {
        args.push(val(mut m, start, MOP_ARG, MT_I64, 0, -1, -1, -1, i))
        i += 1
    }
    let zero = iconst(mut m, start, 0)
    let _ = mir_emit(mut m, start, MOP_BR_ICMP, MT_VOID, CC_EQ, -1, args[0], zero, -1, mir_pack_bb_pair(end, loop_bb))
    let ten = iconst(mut m, end, 10)
    let tens = binop(mut m, end, MOP_MUL, args[6], ten)
    let result = binop(mut m, end, MOP_ADD, tens, args[7])
    finish(mut m, end, result)
    let one = iconst(mut m, loop_bb, 1)
    args[0] = binop(mut m, loop_bb, MOP_SUB, args[0], one)
    let tmp = args[6]
    args[6] = args[7]
    args[7] = tmp
    let _ = mir_emit_call(mut m, loop_bb, MOP_TAILCALL, MT_VOID, -1, -1, helper, args)

    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    var initial = Vec[i64].new()
    initial.push(iconst(mut m, bb, 500001))
    i = 1
    while i < 6 { initial.push(iconst(mut m, bb, i)); i += 1 }
    initial.push(iconst(mut m, bb, 9))
    initial.push(iconst(mut m, bb, 3))
    let answer = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_I64, answer, -1, helper, initial)
    finish(mut m, bb, answer)
    run_module(m, entry, -1, 39, "")
}

test "x64 page probes preserve live arguments through a large frame and outgoing call" {
    // Exercise the OS-independent machine instructions in the Windows stack
    // prologue on this Linux host. Only the ELF entry stub accesses the OS.
    var m = mir_new()
    let callee = mir_add_fn(mut m, "read_last", 518, MT_I64, 0)
    let body = mir_add_bb(mut m, callee)
    let first = val(mut m, body, MOP_ARG, MT_I64, 0, -1, -1, -1, 0)
    let last = val(mut m, body, MOP_ARG, MT_PTR, 0, -1, -1, -1, 517)
    let n = val(mut m, body, MOP_LOAD, MT_I64, MW_I64, last, -1, -1, 8192)
    let sum = binop(mut m, body, MOP_ADD, first, n)
    finish(mut m, body, sum)
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let slot = val(mut m, bb, MOP_ALLOCA, MT_PTR, 16, -1, -1, -1, 8208)
    let n0 = iconst(mut m, bb, 39)
    let _ = mir_emit(mut m, bb, MOP_STORE, MT_VOID, MW_I64, -1, slot, n0, -1, 8192)
    var args = Vec[i64].with_capacity(518)
    args.push(iconst(mut m, bb, 3))
    for i in 1..518 { args.push(slot) }
    let answer = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, bb, MOP_CALL, MT_I64, answer, -1, callee, args)
    finish(mut m, bb, answer)
    assert str.len(mir_verify(m)) == 0

    var input = elf_input_new(entry, -1)
    input.asm.windows = true
    x64_codegen_module_into(m, mut input.asm)
    let path = sys.temp_dir() + "/grace_x64_probe_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns())
    assert elf_link_with_exit(input, path) > 0
    var argv = StrVec.new()
    argv.push(path)
    let code = sys.exec_capture(argv)
    let _ = fs.remove(path)
    assert code == 42
}

fn thread_hook_present(mut m: MirMod, bb: i64, global: i64) -> i64 {
    let addr = val(mut m, bb, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, -1, global)
    let fnptr = val(mut m, bb, MOP_LOAD, MT_I64, MW_I64, addr, -1, -1, 0)
    let zero = iconst(mut m, bb, 0)
    val(mut m, bb, MOP_ICMP, MT_BOOL, CC_NE, fnptr, zero, -1, 0)
}

fn linked_image(dynamic: bool, musl: bool, path: str) -> Bytes with fs.Read + fs.Write {
    var m = mir_new()
    // A stale MIR import with no live call cannot require a loader. On musl
    // all symbols are resolved eagerly, so retaining this name also fails exec.
    let _ = mir_add_ext_sym(mut m, "unused_import")
    let create = mir_add_global(mut m, "gm_std_rt_ulinux__g_linux_pthread_create", 8, 0)
    let join = mir_add_global(mut m, "gm_std_rt_ulinux__g_linux_pthread_join", 8, 0)
    let main = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, main)
    let first = thread_hook_present(mut m, bb, create)
    let second = thread_hook_present(mut m, bb, join)
    var total = binop(mut m, bb, MOP_ADD, first, second)
    if dynamic {
        let sym = mir_add_ext_sym(mut m, "strlen")
        let text = mir_intern_str(mut m, "Grace")
        var args = Vec[i64].new()
        args.push(val(mut m, bb, MOP_CONST_STR, MT_PTR, 0, -1, -1, -1, text))
        for i in 0..2 {
            let len = mir_new_vreg(mut m, MT_I64)
            let _ = mir_emit_call(mut m, bb, MOP_CALL_EXT, MT_I64, len, -1, sym, args)
            total = binop(mut m, bb, MOP_ADD, total, len)
        }
    }
    finish(mut m, bb, total)
    let err = mir_verify(m)
    assert(str.len(err) == 0, err)
    assert x64_codegen_module_ex(m, main, -1, path, true, musl) > 0
    fs.read_bytes(path)
}

test "x64 unused imports keep a static ELF and zero-valued pthread hooks" {
    let path = fs.path_join(sys.temp_dir(), "grace_static_x64_" + str.from_i64(time.now_ns()))
    defer { let _ = fs.remove(path) }
    let elf = linked_image(false, true, path)
    assert elf.read_u32_le(64) == 1 // PT_LOAD
    assert elf.read_u16_le(56) == 3 // RX, RW, GNU_STACK
    var args = StrVec.new()
    args.push(path)
    assert sys.exec_capture(args) == 0
}

fn elf_vaddr_to_off(elf: Bytes, vaddr: i64) -> i64 {
    let phnum = elf.read_u16_le(56)
    var i = 0
    while i < phnum {
        let ph = 64 + i * 56
        if elf.read_u32_le(ph) == 1 {
            let pv = elf.read_u64_le(ph + 16)
            let pfs = elf.read_u64_le(ph + 32)
            if vaddr >= pv && vaddr < pv + pfs {
                return elf.read_u64_le(ph + 8) + (vaddr - pv)
            }
        }
        i += 1
    }
    -1
}

fn check_dynamic_loader(musl: bool) with fs.Read + fs.Write {
    let path = fs.path_join(sys.temp_dir(), "grace_dynamic_x64_" + str.from_i64(time.now_ns()))
    defer { let _ = fs.remove(path) }
    let elf = linked_image(true, musl, path)
    assert elf.read_u16_le(56) == 7
    assert elf.len() < 4096
    // Every PT_LOAD must satisfy p_offset ≡ p_vaddr (mod 4096) with distinct virtual pages
    var prev_last_vpage = -1
    var pi = 0
    while pi < 7 {
        let ph = 64 + pi * 56
        if elf.read_u32_le(ph) == 1 {
            let po = elf.read_u64_le(ph + 8)
            let pv = elf.read_u64_le(ph + 16)
            let pms = elf.read_u64_le(ph + 40)
            assert((po & 4095) == (pv & 4095))
            let first_vpage = pv >> 12
            let last_vpage = (pv + pms - 1) >> 12
            assert first_vpage > prev_last_vpage
            prev_last_vpage = last_vpage
        }
        pi += 1
    }
    assert elf.read_u32_le(120) == 3 // PT_INTERP
    let interp = if musl { "/lib/ld-musl-x86_64.so.1" } else { "/lib64/ld-linux-x86-64.so.2" }
    let off = elf.read_u64_le(128)
    assert elf.read_u64_le(152) == interp.len() + 1
    assert elf.slice_copy(off, interp.len()).to_str() == interp
    assert elf[off + interp.len()] == 0
    let dyn_ph = 64 + 5 * 56
    assert elf.read_u32_le(dyn_ph) == 2 // PT_DYNAMIC
    let start = elf.read_u64_le(dyn_ph + 8)
    var p = start
    var needed = Vec[i64].new()
    var strtab = 0
    var relsize = 0
    while elf.read_u64_le(p) != 0 {
        let tag = elf.read_u64_le(p)
        let value = elf.read_u64_le(p + 8)
        if tag == 1 { needed.push(value) }
        if tag == 2 { relsize = value }
        if tag == 5 { strtab = elf_vaddr_to_off(elf, value) }
        p += 16
    }
    assert p + 16 == start + elf.read_u64_le(dyn_ph + 32)
    assert relsize == 3 * 24 // one strlen slot, pthread_create, pthread_join
    assert needed.len() == (if musl { 1 } else { 3 })
    let libc = if musl { "libc.so" } else { "libc.so.6" }
    assert elf.slice_copy(strtab + needed[0], libc.len()).to_str() == libc
    assert elf[strtab + needed[0] + libc.len()] == 0
    if !musl {
        assert elf.slice_copy(strtab + needed[1], 10).to_str() == "libdl.so.2"
        assert elf.slice_copy(strtab + needed[2], 15).to_str() == "libpthread.so.0"
    }

    var args = StrVec.new()
    if musl && sys.has_env("GRACE_TEST_MUSL_LOADER") {
        args.push(sys.env("GRACE_TEST_MUSL_LOADER"))
    } else if !fs.is_file(interp) {
        println("  skipped execution (missing " + interp + ")")
        return
    }
    args.push(path)
    // Two nonzero runtime hooks plus two calls returning strlen("Grace").
    assert sys.exec_capture(args) == 12
}

test "x64 ELF uses the GNU interpreter and links pthread hooks" {
    check_dynamic_loader(false)
}

test "x64 ELF uses musl's single libc for pthread and loader functions" {
    check_dynamic_loader(true)
}
