// Inspect ARM64 PEs on every host and exercise Windows' loader, startup
// and CreateThread ABI when running natively on Windows ARM64.
use std.fs
use std.str
use std.sys
use std.time
use compiler.mir.*
use compiler.arm64_enc.*
use compiler.arm64_isel.{arm64_codegen}
use compiler.arm64_pe.*

fn select_windows(m: MirMod) -> Arm64Asm {
    var a = arm64_new()
    a.windows = true
    let _ = arm64_codegen(mut a, m, false)
    a
}

fn value(mut m: MirMod, bb: i64, op: i64, ty: i64, width: i64, src: i64, imm: i64) -> i64 {
    let dst = mir_new_vreg(mut m, ty)
    let _ = mir_emit(mut m, bb, op, ty, width, dst, src, -1, -1, imm)
    dst
}

fn binary(mut m: MirMod, bb: i64, op: i64, x: i64, y: i64) -> i64 {
    let dst = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, bb, op, MT_I64, 0, dst, x, y, -1, 0)
    dst
}

fn external(mut m: MirMod, bb: i64, name: str, args: Vec[i64]) -> i64 {
    let id = mir_add_ext_sym(mut m, name)
    let v = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, bb, MOP_CALL_EXT, MT_I64, v, -1, id, args)
    v
}

fn finish(mut m: MirMod, bb: i64, v: i64) {
    let _ = mir_emit(mut m, bb, MOP_RET, MT_VOID, 0, -1, v, -1, -1, 0)
}

fn thread_module() -> MirMod {
    var m = mir_new()
    let join = mir_add_global(mut m, "join", 104, 0)
    let ro = mir_intern_str(mut m, "A")
    let ptr = mir_add_global_ro(mut m, "letter", 8, ro)
    let _ = mir_add_global(mut m, "bss", 1048576, 0)
    let init = mir_add_fn(mut m, "init", 4, MT_VOID, 0)
    let ib = mir_add_bb(mut m, init)
    for i in 0..3 { let _ = value(mut m, ib, MOP_ARG, MT_I64, 0, -1, i) }
    let tls = value(mut m, ib, MOP_ARG, MT_PTR, 0, -1, 3)
    let addr = value(mut m, ib, MOP_CONST_GLOBAL, MT_PTR, 0, -1, ptr)
    let data = value(mut m, ib, MOP_LOAD, MT_PTR, MW_I64, addr, 0)
    let letter = value(mut m, ib, MOP_LOAD, MT_I64, MW_U8, data, 0)
    let _ = mir_emit(mut m, ib, MOP_STORE, MT_VOID, MW_I64, -1, tls, letter, -1, 56)
    finish(mut m, ib, -1)

    let worker = mir_add_fn(mut m, "worker", 1, MT_I64, 0)
    let wb = mir_add_bb(mut m, worker)
    let param = value(mut m, wb, MOP_ARG, MT_PTR, 0, -1, 0)
    let child = value(mut m, wb, MOP_THREAD_PTR, MT_PTR, 0, -1, 0)
    let offset = binary(mut m, wb, MOP_SUB, child, param)
    finish(mut m, wb, offset)

    let main = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, main)
    let h = value(mut m, bb, MOP_CONST_GLOBAL, MT_PTR, 0, -1, join)
    let fnptr = value(mut m, bb, MOP_CONST_FN, MT_PTR, 0, -1, worker)
    let _ = mir_emit(mut m, bb, MOP_STORE, MT_VOID, MW_I64, -1, h, fnptr, -1, 32)
    var args = Vec[i64].new()
    let start = external(mut m, bb, "grace_win_thread_start", args)
    let zero = value(mut m, bb, MOP_CONST_I64, MT_I64, 0, -1, 0)
    args.push(zero); args.push(zero); args.push(start); args.push(h); args.push(zero); args.push(zero)
    let thread = external(mut m, bb, "CreateThread", args)
    args.clear()
    args.push(thread); args.push(value(mut m, bb, MOP_CONST_I64, MT_I64, 0, -1, 5000))
    let _ = external(mut m, bb, "WaitForSingleObject", args)
    args.clear()
    args.push(thread); args.push(h)
    let _ = external(mut m, bb, "GetExitCodeThread", args)
    args.clear()
    args.push(thread)
    let _ = external(mut m, bb, "CloseHandle", args)
    let result = value(mut m, bb, MOP_LOAD, MT_I64, MW_U32, h, 0)
    let current = value(mut m, bb, MOP_THREAD_PTR, MT_PTR, 0, -1, 0)
    let initial = value(mut m, bb, MOP_LOAD, MT_I64, MW_I64, current, 56)
    let sum = binary(mut m, bb, MOP_ADD, result, initial)
    finish(mut m, bb, sum)
    m
}

fn find_word(code: Bytes, begin: i64, end: i64, word: i64) -> i64 {
    var pos = begin
    while pos < end {
        if code.read_u32_le(pos) == word { return pos }
        pos += 4
    }
    -1
}

test "Windows ARM64 startup, DIR64 globals, zero-fill and CreateThread preserve TLS" {
    let m = thread_module()
    let problem = mir_verify(m)
    assert(str.len(problem) == 0, problem)
    let path = fs.path_join(sys.temp_dir(), "grace_arm64_pe_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()) + ".exe")
    let size = arm64_pe_codegen_module(m, mir_find_fn(m, "main"), mir_find_fn(m, "init"), path)
    assert size > 0 && size < 8192 && (size & 511) == 0
    let b = fs.read_bytes(path)
    if str.eq(sys.os(), "windows") && str.eq(sys.arch(), "aarch64") {
        var args = StrVec.new()
        args.push(path)
        assert sys.exec_capture(args) == 105 // 'A' + worker's TLS offset (40)
    }
    let _ = fs.remove(path)
    let pe = b.read_u32_le(60)
    assert b.read_u32_le(pe) == 0x4550 && b.read_u16_le(pe + 4) == 0xaa64
    let opt = pe + 24
    assert b.read_u16_le(pe + 6) == 4 && b.read_u16_le(opt) == 0x20b
    let text = opt + b.read_u16_le(pe + 20)
    let ro = text + 40
    let data = ro + 40
    let rel = data + 40
    assert b.read_u32_le(data + 8) > 1048576 && b.read_u32_le(data + 16) == 512
    let global = b.read_u32_le(data + 20)
    assert b.read_u64_le(global) == b.read_u64_le(opt + 24) + b.read_u32_le(ro + 12)
    let block = b.read_u32_le(rel + 20)
    assert b.read_u32_le(block) == b.read_u32_le(data + 12)
    assert b.read_u32_le(block + 4) == 12 && b.read_u16_le(block + 8) == 0xa000

    let first = b.read_u32_le(text + 20)
    let start = first + b.read_u32_le(opt + 16) - b.read_u32_le(text + 12)
    let end = first + b.read_u32_le(text + 8)
    assert b.read_u32_le(start + 8) == 0xd10203e3  // sub x3, sp, #128 (covers 80B TLS)
    assert b.read_u32_le(start + 12) == 0x927ae463 // align TLS down to 64
    assert b.read_u32_le(start + 64) == 0x910003e3 // mov x3, sp
    assert b.read_u32_le(start + 68) == 0xf9001643 // str x3, [x18,#40]
    let getter = find_word(b, start, end, 0x10000040) // adr x0, .+8
    assert getter > start && b.read_u32_le(getter + 4) == 0xd65f03c0
    assert b.read_u32_le(getter + 16) == 0xf9401651 // ldr x17, [x18,#40]
    assert b.read_u32_le(getter + 20) == 0xf9000bf1 // str x17, [sp,#16]
    assert b.read_u32_le(getter + 24) == 0x9100a011 // add x17, x0, #40
    assert b.read_u32_le(getter + 28) == 0xf9001651 // str x17, [x18,#40]
    assert b.read_u32_le(getter + 32) == 0xf9401010 // ldr x16, [x0,#32]
    assert b.read_u32_le(getter + 36) == 0xd63f0200 // blr x16
    assert b.read_u32_le(getter + 40) == 0xf9400bf1 // ldr x17, [sp,#16]
    assert b.read_u32_le(getter + 44) == 0xf9001651 // str x17, [x18,#40]
    // Four imported kernel calls, ExitProcess and the null terminator.
    assert b.read_u32_le(opt + 112 + 12 * 8 + 4) == 6 * 8
}

test "Windows ARM64 probes large frames, preserves eight-byte stack slots and tail-branches through the IAT" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let slot = value(mut m, bb, MOP_ALLOCA, MT_PTR, 16, -1, 8208)
    var args = Vec[i64].new()
    for i in 0..8 { args.push(slot) }
    for i in 0..3 { args.push(value(mut m, bb, MOP_CONST_I64, MT_I32, 0, -1, i + 1)) }
    let v = external(mut m, bb, "NtCreateFile", args)
    finish(mut m, bb, v)
    var a = select_windows(m)
    let b = arm64_pe_link_bytes(m, mut a, entry, -1)
    assert(b.len() != 0, a.error)
    let call = a.rel_pos[0]
    let probe = find_word(a.code, 0, call, 0xd14007ff) // sub sp, sp, #4096
    assert probe >= 0 && a.code.read_u32_le(probe + 4) == 0xf94003ff // ldr xzr,[sp]
    assert a.code.read_u32_le(probe + 12) == 0xb5ffffb0 // cbnz x16, probe
    var i = 0
    while i < 3 {
        // STR xN,[sp,#8*i] even for narrow arguments, without home space.
        var pos = probe
        while pos < call && (a.code.read_u32_le(pos) & 0xffffffe0) != 0xf90003e0 + (i << 10) { pos += 4 }
        assert pos < call
        i += 1
    }
    let thunk = call + ((a.code.read_u32_le(call) & 0x3ffffff) << 2)
    let adr = a.code.read_u32_le(thunk)
    assert((adr & 0x9f00001f) == 0x90000010)
    let page_delta = (((adr >> 5) & 0x7ffff) << 2) | ((adr >> 29) & 3)
    let off = (a.code.read_u32_le(thunk + 4) >> 10) & 4095
    let target = ((4096 + thunk) & -4096) + (page_delta << 12) + off
    let opt = b.read_u32_le(60) + 24
    let iat = b.read_u32_le(opt + 112 + 12 * 8)
    assert target >= iat && target < iat + b.read_u32_le(opt + 112 + 12 * 8 + 4)
    let ro = opt + b.read_u16_le(opt - 4) + 40
    let bias = b.read_u32_le(ro + 20) - b.read_u32_le(ro + 12)
    let hint = b.read_u64_le(target + bias)
    assert b.slice_eq_str(hint + bias + 2, 12, "NtCreateFile")
    assert a.code.read_u32_le(thunk + 8) == 0xf9400210 // ldr x16, [x16]
    assert a.code.read_u32_le(thunk + 12) == 0xd61f0200 // br x16
}

test "Windows ARM64 traps use ExitProcess and raw syscalls are rejected" {
    var m = mir_new()
    let f = mir_add_fn(mut m, "syscall_test", 0, MT_VOID, 0)
    let bb = mir_add_bb(mut m, f)
    let ro = mir_intern_str(mut m, "trap message")
    let term = mir_emit(mut m, bb, MOP_TRAP, MT_VOID, 0, -1, -1, -1, -1, ro)
    let other = mir_add_bb(mut m, f)
    let _ = mir_emit_call(mut m, other, MOP_SYSCALL, MT_VOID, -1, -1, 93, Vec[i64].new())
    finish(mut m, other, -1)
    var a = select_windows(m)
    assert a.code.len() == 12 && a.code.read_u32_le(0) == 0xd2800ca0 // mov x0, #101
    assert a.rel_sym[0] == A64_PE_EXIT
    let b = arm64_pe_link_bytes(m, mut a, f, -1)
    assert(b.len() > 0, a.error)
    m.in_op[term] = MOP_JMP
    m.in_imm[term] = other
    let rejected = select_windows(m)
    assert str.contains(rejected.error, "Windows ARM64 syscall")
}

test "Windows ARM64 PE rejects a missing entry, malformed relocations and bad thread getter signatures" {
    var m = mir_new()
    let f = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, f)
    let zero = value(mut m, bb, MOP_CONST_I64, MT_I64, 0, -1, 0)
    var args = Vec[i64].new()
    args.push(zero)
    let v = external(mut m, bb, "grace_win_thread_start", args)
    finish(mut m, bb, v)
    var a = select_windows(m)
    assert arm64_pe_link_bytes(m, mut a, f, -1).len() == 0
    assert str.contains(a.error, "thread getter")
    var bad = arm64_new()
    bad.fn_offs.push(0)
    a64_call(mut bad, f, false, false)
    assert arm64_pe_link_bytes(m, mut bad, -1, -1).len() == 0
    bad.error = ""
    bad.rel_addend[0] = 134217728
    assert arm64_pe_link_bytes(m, mut bad, f, -1).len() == 0
    assert str.contains(bad.error, "relocation")
}
