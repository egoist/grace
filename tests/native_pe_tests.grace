// Exercise the Windows linker on any host. On Windows also execute the
// generated image, including its main-thread and CreateThread TLS paths.
use std.fs
use std.str
use std.sys
use std.time
use compiler.mir.*
use compiler.pe_linker.*
use compiler.x64_enc.*
use compiler.x64_isel.{x64_codegen_to_asm_windows}

fn optional(b: Bytes) -> i64 { b.read_u32_le(60) + 24 }

fn section(b: Bytes, i: i64) -> i64 {
    let h = optional(b)
    h + b.read_u16_le(h - 4) + i * 40
}

fn file_pos(b: Bytes, rva: i64) -> i64 {
    var i = 0
    while i < b.read_u16_le(optional(b) - 18) {
        let s = section(b, i)
        let delta = rva - b.read_u32_le(s + 12)
        if delta >= 0 && delta < b.read_u32_le(s + 16) {
            return b.read_u32_le(s + 20) + delta
        }
        i += 1
    }
    assert(false, "RVA outside file-backed sections")
    0
}

fn named(b: Bytes, at: i64, name: str) -> bool {
    var i = 0
    while i < str.len(name) {
        if b[at + i] != str.byte_at(name, i) { return false }
        i += 1
    }
    b[at + i] == 0
}

// Read the actual descriptor and lookup arrays, checking that the IAT
// initially mirrors them and that each DLL has a terminating null slot.
fn import_count(b: Bytes, dll: str, name: str) -> i64 {
    let dirs = optional(b) + 112
    let start = file_pos(b, b.read_u32_le(dirs + 8))
    let end = start + b.read_u32_le(dirs + 12)
    let iat = b.read_u32_le(dirs + 96)
    let iat_end = iat + b.read_u32_le(dirs + 100)
    var d = start
    var count = 0
    while d + 20 < end {
        let matches = named(b, file_pos(b, b.read_u32_le(d + 12)), dll)
        var ilt = file_pos(b, b.read_u32_le(d))
        var slot = b.read_u32_le(d + 16)
        while true {
            assert slot >= iat && slot + 8 <= iat_end
            let hint = b.read_u64_le(ilt)
            assert b.read_u64_le(file_pos(b, slot)) == hint
            if hint == 0 { break }
            if matches && named(b, file_pos(b, hint) + 2, name) { count += 1 }
            ilt += 8
            slot += 8
        }
        d += 20
    }
    assert d + 20 == end
    while d < end { assert b[d] == 0; d += 1 }
    count
}

fn value(mut m: MirMod, bb: i64, op: i64, ty: i64, sub: i64, a: i64, b: i64, imm: i64) -> i64 {
    let v = mir_new_vreg(mut m, ty)
    let _ = mir_emit(mut m, bb, op, ty, sub, v, a, b, -1, imm)
    v
}

fn num(mut m: MirMod, bb: i64, n: i64) -> i64 {
    value(mut m, bb, MOP_CONST_I64, MT_I64, 0, -1, -1, n)
}

fn global_addr(mut m: MirMod, bb: i64, g: i64) -> i64 {
    value(mut m, bb, MOP_CONST_GLOBAL, MT_PTR, 0, -1, -1, g)
}

fn binary(mut m: MirMod, bb: i64, op: i64, a: i64, b: i64) -> i64 {
    value(mut m, bb, op, MT_I64, 0, a, b, 0)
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

fn live_module() -> MirMod {
    var m = mir_new()
    let init_status = mir_add_global(mut m, "startup", 8, 1)
    let join = mir_add_global(mut m, "join", 120, 0)
    let buf = mir_add_global(mut m, "output", 16, 0)
    var wide = Bytes.new()
    wide.push_u16_le(80)
    wide.push_u16_le(69)
    let ro = mir_intern_bytes(mut m, wide)
    let text = mir_add_global_ro(mut m, "wide", 8, ro)

    let init_fn = mir_add_fn(mut m, "grace_rt_init", 4, MT_VOID, 0)
    let init = mir_add_bb(mut m, init_fn)
    let argc = value(mut m, init, MOP_ARG, MT_I64, 0, -1, -1, 0)
    let argv = value(mut m, init, MOP_ARG, MT_PTR, 0, -1, -1, 1)
    let envp = value(mut m, init, MOP_ARG, MT_PTR, 0, -1, -1, 2)
    let tls = value(mut m, init, MOP_ARG, MT_PTR, 0, -1, -1, 3)
    let gs = value(mut m, init, MOP_THREAD_PTR, MT_PTR, 0, -1, -1, 0)
    let mask = num(mut m, init, 63)
    var init_error = binary(mut m, init, MOP_OR, argc, argv)
    init_error = binary(mut m, init, MOP_OR, init_error, envp)
    let alignment = binary(mut m, init, MOP_AND, tls, mask)
    init_error = binary(mut m, init, MOP_OR, init_error, alignment)
    let mismatch = binary(mut m, init, MOP_XOR, tls, gs)
    init_error = binary(mut m, init, MOP_OR, init_error, mismatch)
    let last = value(mut m, init, MOP_LOAD, MT_I64, MW_I64, gs, -1, 72)
    init_error = binary(mut m, init, MOP_OR, init_error, last)
    let status = global_addr(mut m, init, init_status)
    let _ = mir_emit(mut m, init, MOP_STORE, MT_VOID, MW_I64, -1, status, init_error, -1, 0)
    finish(mut m, init, -1)

    let worker_fn = mir_add_fn(mut m, "worker", 1, MT_I64, 0)
    let worker = mir_add_bb(mut m, worker_fn)
    let param = value(mut m, worker, MOP_ARG, MT_PTR, 0, -1, -1, 0)
    let child_tls = value(mut m, worker, MOP_THREAD_PTR, MT_PTR, 0, -1, -1, 0)
    let offset = binary(mut m, worker, MOP_SUB, child_tls, param)
    finish(mut m, worker, offset)

    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let zero = num(mut m, bb, 0)
    let two = num(mut m, bb, 2)
    let output = global_addr(mut m, bb, buf)
    let data = global_addr(mut m, bb, text)
    let source = value(mut m, bb, MOP_LOAD, MT_PTR, MW_I64, data, -1, 0)
    var args = Vec[i64].new()
    args.push(num(mut m, bb, 65001))
    args.push(zero); args.push(source); args.push(two)
    args.push(output); args.push(two); args.push(zero); args.push(zero)
    let length = external(mut m, bb, "WideCharToMultiByte", args)
    args.clear()
    args.push(num(mut m, bb, -11))
    let stdout = external(mut m, bb, "GetStdHandle", args)
    let written = value(mut m, bb, MOP_ALLOCA, MT_PTR, 8, -1, -1, 8)
    args.clear()
    args.push(stdout); args.push(output); args.push(length); args.push(written); args.push(zero)
    let _ = external(mut m, bb, "WriteFile", args)
    args.clear()
    let callback = external(mut m, bb, "grace_win_thread_start", args)
    let h = global_addr(mut m, bb, join)
    let worker_ptr = value(mut m, bb, MOP_CONST_FN, MT_PTR, 0, -1, -1, worker_fn)
    let _ = mir_emit(mut m, bb, MOP_STORE, MT_VOID, MW_I64, -1, h, worker_ptr, -1, 32)
    args.push(zero); args.push(zero); args.push(callback); args.push(h); args.push(zero); args.push(zero)
    let thread = external(mut m, bb, "CreateThread", args)
    args.clear()
    args.push(thread); args.push(num(mut m, bb, 5000))
    let _ = external(mut m, bb, "WaitForSingleObject", args)
    args.clear()
    args.push(thread); args.push(output)
    let _ = external(mut m, bb, "GetExitCodeThread", args)
    args.clear()
    args.push(thread)
    let _ = external(mut m, bb, "CloseHandle", args)
    let child = value(mut m, bb, MOP_LOAD, MT_I64, MW_U32, output, -1, 0)
    let count = value(mut m, bb, MOP_LOAD, MT_I64, MW_U32, written, -1, 0)
    let addr = global_addr(mut m, bb, init_status)
    let startup = value(mut m, bb, MOP_LOAD, MT_I64, MW_I64, addr, -1, 0)
    let sum = binary(mut m, bb, MOP_ADD, child, count)
    let result = binary(mut m, bb, MOP_ADD, sum, startup)
    finish(mut m, bb, result)
    m
}

test "PE startup, Win64 calls, relocated globals and CreateThread callback" {
    let m = live_module()
    let err = mir_verify(m)
    assert(str.len(err) == 0, err)
    let path = fs.path_join(sys.temp_dir(), "grace_pe_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()) + ".exe")
    let size = pe_codegen_module(m, mir_find_fn(m, "main"), mir_find_fn(m, "grace_rt_init"), path)
    assert size > 0
    let b = fs.read_bytes(path)
    if str.eq(sys.os(), "windows") && str.eq(sys.arch(), "x86_64") {
        var args = StrVec.new()
        args.push(path)
        let status = sys.exec_capture(args)
        assert status == 42
        assert str.eq(sys.last_stdout(), "PE")
    }
    let _ = fs.remove(path)
    assert b.len() == size && size % 512 == 0
    let h = optional(b)
    let start = file_pos(b, b.read_u32_le(h + 16))
    assert b.read_u32_le(start + 3) == 0xc0e48348 // and rsp, -64
    assert b.read_u32_le(start + 7) == 0x80ec8148 // sub rsp, 128 (preserves 64-byte alignment for 80B TLS)
    assert b.read_u32_le(start + 10) == 128
    assert b.read_u32_le(start + 99) == 0x65e18948 // mov rcx, rsp ; gs: prefix
    assert b.read_u32_le(start + 103) == 0x250c8948 && b.read_u32_le(start + 107) == 0x28
    assert b.read_u16_le(0) == 0x5a4d && b.read_u32_le(h - 24) == 0x4550
    assert b.read_u16_le(h - 20) == 0x8664 && b.read_u16_le(h) == 0x20b
    assert b.read_u32_le(h - 16) == 0 && b.read_u16_le(h - 18) == 4
    assert b.read_u16_le(h + 68) == 3 && (b.read_u16_le(h + 70) & 0x160) == 0x160
    assert b.read_u32_le(h + 32) == 4096 && b.read_u32_le(h + 36) == 512
    assert named(b, section(b, 0), ".text") && named(b, section(b, 1), ".rdata")
    assert named(b, section(b, 2), ".data") && named(b, section(b, 3), ".reloc")
    var i = 0
    while i < 4 {
        let s = section(b, i)
        assert b.read_u32_le(s + 12) % 4096 == 0 && b.read_u32_le(s + 20) % 512 == 0
        let flags = b.read_u32_le(s + 36)
        assert (((flags & 0x20000000) != 0) == (i == 0))
        assert (((flags & 0x80000000) != 0) == (i == 2))
        i += 1
    }
    assert import_count(b, "kernel32.dll", "ExitProcess") == 1
    assert import_count(b, "kernel32.dll", "WideCharToMultiByte") == 1
    assert import_count(b, "kernel32.dll", "CreateThread") == 1
    assert import_count(b, "kernel32.dll", "grace_win_thread_start") == 0
}

// Inspect the imports only. These dummy parameter values must never be
// passed to Windows APIs.
fn import_call(mut m: MirMod, bb: i64, name: str, n: i64) -> i64 {
    var args = Vec[i64].new()
    var i = 0
    while i < n {
        args.push(num(mut m, bb, i + 1))
        i += 1
    }
    external(mut m, bb, name, args)
}

test "PE groups DLLs, deduplicates symbols and copies exactly 14 SysV arguments" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let _ = mir_add_ext_sym(mut m, "UnusedSymbol")
    let _ = import_call(mut m, bb, "NtCreateNamedPipeFile", 14)
    let _ = import_call(mut m, bb, "WSAStartup", 2)
    let _ = import_call(mut m, bb, "BCryptGenRandom", 4)
    let _ = import_call(mut m, bb, "recvfrom", 6)
    let _ = import_call(mut m, bb, "WaitOnAddress", 4)
    let _ = import_call(mut m, bb, "WakeByAddressSingle", 1)
    let _ = import_call(mut m, bb, "WakeByAddressAll", 1)
    let _ = import_call(mut m, bb, "CommandLineToArgvW", 2)
    let _ = import_call(mut m, bb, "GetNetworkParams", 2)
    let _ = import_call(mut m, bb, "CertOpenSystemStoreA", 2)
    let _ = import_call(mut m, bb, "WSAStartup", 2)
    let _ = import_call(mut m, bb, "ExitProcess", 1)
    let v = import_call(mut m, bb, "GetLastError", 0)
    finish(mut m, bb, v)
    var a = x64_codegen_to_asm_windows(m)
    let b = pe_link_bytes(m, mut a, entry, -1)
    assert b.len() > 0
    let dirs = optional(b) + 112
    assert b.read_u32_le(dirs + 12) == 9 * 20
    assert b.read_u32_le(dirs + 100) == (12 + 8) * 8
    assert import_count(b, "kernel32.dll", "UnusedSymbol") == 0
    assert import_count(b, "kernel32.dll", "ExitProcess") == 1
    assert import_count(b, "ntdll.dll", "NtCreateNamedPipeFile") == 1
    assert import_count(b, "ws2_32.dll", "WSAStartup") == 1
    assert import_count(b, "ws2_32.dll", "recvfrom") == 1
    assert import_count(b, "bcrypt.dll", "BCryptGenRandom") == 1
    assert import_count(b, "shell32.dll", "CommandLineToArgvW") == 1
    assert import_count(b, "iphlpapi.dll", "GetNetworkParams") == 1
    assert import_count(b, "crypt32.dll", "CertOpenSystemStoreA") == 1
    assert import_count(b, "api-ms-win-core-synch-l1-2-0.dll", "WaitOnAddress") == 1
    assert import_count(b, "api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressSingle") == 1
    assert import_count(b, "api-ms-win-core-synch-l1-2-0.dll", "WakeByAddressAll") == 1

    // Follow the first CALL rel32. 14 * 8 + 8 alignment = 120 bytes.
    let call = a.rel_pos[0]
    let thunk = call + 4 + a.code.read_u32_le(call)
    assert a.code.read_u32_le(thunk) == 0x78ec8348
    // R8/R9 go to slots 5/6, then read SysV stack slots 7..14
    // at [rsp+128]..[rsp+184] and store at [rsp+48]..[rsp+104].
    var pos = thunk + 14
    var i = 0
    while i < 8 {
        assert a.code.read_u32_le(pos) == 0x249c8b4c
        assert a.code.read_u32_le(pos + 4) == 128 + 8 * i
        assert a.code.read_u32_le(pos + 8) == 0x245c894c
        assert a.code[pos + 12] == 48 + 8 * i
        pos += 13
        i += 1
    }
    let last = a.rel_pos[12]
    let no_args = last + 4 + a.code.read_u32_le(last)
    assert a.code.read_u32_le(no_args) == 0x28ec8348 // 32 home bytes + 8 alignment
    assert a.code.read_u16_le(no_args + 4) == 0x15ff // direct IAT call
}

test "PE DIR64 page blocks cover absolute code and data while large BSS stays virtual" {
    var m = mir_new()
    let ro = mir_intern_str(mut m, "pointer")
    let bss = mir_add_global(mut m, "bss", 1048576, 0)
    let _ = mir_add_global_ro(mut m, "first", 4096, ro)
    let _ = mir_add_global_ro(mut m, "second", 8, ro)
    var a = x64_new()
    x64_mark_fn(mut a, 0)
    mov_ri64_fn(mut a, RAX, 0, 3)
    mov_ri64_ro(mut a, RDX, ro, 1)
    lea_rip_glob(mut a, RAX, bss, 8)
    ret(mut a)
    let b = pe_link_bytes(m, mut a, 0, -1)
    assert b.len() > 0 && b.len() < 8192
    let h = optional(b)
    let base = b.read_u64_le(h + 24)
    let code = b.read_u32_le(section(b, 0) + 12)
    let rdata = b.read_u32_le(section(b, 1) + 12)
    let data = b.read_u32_le(section(b, 2) + 12)
    assert b.read_u32_le(section(b, 2) + 8) == 4112 + 1048576
    let p0 = code + a.rel_pos[0]
    let p1 = code + a.rel_pos[1]
    let p2 = code + a.rel_pos[2]
    assert b.read_u64_le(file_pos(b, p0)) == base + code + 3
    assert b.read_u64_le(file_pos(b, p1)) == base + rdata + 1
    assert b.read_u32_le(file_pos(b, p2)) + p2 + 4 == data + 4112 + 8
    assert b.read_u64_le(file_pos(b, data)) == base + rdata
    assert b.read_u64_le(file_pos(b, data + 4096)) == base + rdata
    let d = h + 112 + 5 * 8
    let blocks = file_pos(b, b.read_u32_le(d))
    assert b.read_u32_le(d + 4) == 36
    assert b.read_u32_le(blocks) == code
    assert b.read_u32_le(blocks + 4) == 12
    assert b.read_u16_le(blocks + 8) == 0xa000 + a.rel_pos[0]
    assert b.read_u16_le(blocks + 10) == 0xa000 + a.rel_pos[1]
    var i = 0
    while i < 2 {
        let at = blocks + 12 + 12 * i
        assert b.read_u32_le(at) == data + i * 4096
        assert b.read_u32_le(at + 4) == 12
        assert b.read_u16_le(at + 8) == 0xa000
        assert b.read_u16_le(at + 10) == 0
        i += 1
    }
}

test "PE rejects invalid entries, signatures, references and selector errors" {
    var m = mir_new()
    var a = x64_new()
    x64_mark_fn(mut a, 0)
    ret(mut a)
    assert pe_link_bytes(m, mut a, 1, -1).len() == 0
    assert pe_link_bytes(m, mut a, 0, 1).len() == 0
    a.error = "unsupported instruction"
    assert pe_link_bytes(m, mut a, 0, -1).len() == 0
    a.error = ""
    let bad = mir_add_global_ro(mut m, "missing", 8, 2)
    assert pe_link_bytes(m, mut a, 0, -1).len() == 0
    var invalid = x64_new()
    x64_mark_fn(mut invalid, 0)
    lea_rip_glob(mut invalid, RAX, bad, 0x7fffffffffffffff)
    ret(mut invalid)
    m.glob_ro_id[bad] = -1
    assert pe_link_bytes(m, mut invalid, 0, -1).len() == 0
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let _ = import_call(mut m, bb, "Sleep", 1)
    let result = import_call(mut m, bb, "Sleep", 2)
    finish(mut m, bb, result)
    var conflict = x64_codegen_to_asm_windows(m)
    assert pe_link_bytes(m, mut conflict, entry, -1).len() == 0
}

test "PE position-independent images are deterministic, with optional virtual-only data" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let status = num(mut m, bb, 42)
    finish(mut m, bb, status)
    var first = x64_codegen_to_asm_windows(m)
    var second = x64_codegen_to_asm_windows(m)
    let b = pe_link_bytes(m, mut first, entry, -1)
    let other = pe_link_bytes(m, mut second, entry, -1)
    assert b.len() > 0 && b.len() == other.len()
    var i = 0
    while i < b.len() {
        assert b[i] == other[i]
        i += 1
    }
    let h = optional(b)
    assert b.read_u16_le(h - 18) == 3
    assert import_count(b, "kernel32.dll", "ExitProcess") == 1
    let dir = h + 112 + 5 * 8
    let r = file_pos(b, b.read_u32_le(dir))
    assert b.read_u32_le(dir + 4) == 12
    assert b.read_u32_le(r + 4) == 12 && b.read_u32_le(r + 8) == 0

    let _ = mir_add_global(mut m, "zero", 65536, 0)
    var third = x64_codegen_to_asm_windows(m)
    let zero = pe_link_bytes(m, mut third, entry, -1)
    assert zero.len() == b.len()
    let s = section(zero, 2)
    assert named(zero, s, ".data") && zero.read_u32_le(s + 8) == 65536
    assert zero.read_u32_le(s + 16) == 0 && zero.read_u32_le(s + 20) == 0
    assert ((zero.read_u32_le(s + 36) & 0x80) != 0)
}
