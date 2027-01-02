// Check both file formats on any compiler host and run the host ISA on macOS.
use std.crypto
use std.fs
use std.str
use std.sys
use std.time
use compiler.mir.*
use compiler.arm64_enc.*
use compiler.x64_enc.*
use compiler.x64_isel.{x64_codegen_to_asm_darwin}
use compiler.x64_regalloc.*
use compiler.macho_linker.*

fn temp_path() -> str {
    fs.path_join(sys.temp_dir(), "grace_macho_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()))
}

fn on_mac(arch: str) -> bool {
    str.eq(sys.os(), "macos") && str.eq(sys.arch(), arch)
}

fn run_image(path: str, status: i64, output: str, arch: str) with fs.Write {
    if !on_mac(arch) {
        let _ = fs.remove(path)
        return
    }
    var args = StrVec.new()
    args.push(path)
    args.push("apple")
    let rc = sys.exec_capture(args)
    let _ = fs.remove(path)
    assert(rc == status, "Mach-O exit " + str.from_i64(rc) + " " + sys.last_stderr())
    assert str.eq(sys.last_stdout(), output)
}

fn command(b: Bytes, kind: i64, segment: str) -> i64 {
    var pos = 32
    let end = pos + b.read_u32_le(20)
    while pos < end {
        if b.read_u32_le(pos) == kind && (kind != 0x19 ||
           (b.slice_eq_str(pos + 8, str.len(segment), segment) && b[pos + 8 + str.len(segment)] == 0)) {
            return pos
        }
        let size = b.read_u32_le(pos + 4)
        assert size >= 8 && (size & 7) == 0 && pos + size <= end
        pos += size
    }
    -1
}

fn section(b: Bytes, segment: str, name: str) -> i64 {
    let cmd = command(b, 0x19, segment)
    assert cmd >= 0
    var i = 0
    while i < b.read_u32_le(cmd + 64) {
        let at = cmd + 72 + i * 80
        if b.slice_eq_str(at, str.len(name), name) && b[at + str.len(name)] == 0 { return at }
        i += 1
    }
    -1
}

fn check_signature(b: Bytes) {
    let shift = if b.read_u32_le(4) == 0x01000007 { 12 } else { 14 }
    let page_size = 1 << shift
    let cmd = command(b, 0x1d, "")
    assert cmd >= 0
    let off = b.read_u32_le(cmd + 8)
    let size = b.read_u32_le(cmd + 12)
    assert((off & 15) == 0 && off + size == b.len())
    assert b.read_u32_be(off) == 0xfade0cc0 && b.read_u32_be(off + 4) == size
    assert b.read_u32_be(off + 8) == 1 && b.read_u32_be(off + 12) == 0
    let cd = off + b.read_u32_be(off + 16)
    assert b.read_u32_be(cd) == 0xfade0c02 && cd + b.read_u32_be(cd + 4) == b.len()
    assert b.read_u32_be(cd + 8) == 0x20400 && b.read_u32_be(cd + 12) == 0x20002
    let hashes = cd + b.read_u32_be(cd + 16)
    let count = b.read_u32_be(cd + 28)
    assert b.read_u32_be(cd + 32) == off && b.read_u32_be(cd + 36) == (0x20020000 | shift)
    assert b.read_u64_be(cd + 64) == 0 && b.read_u64_be(cd + 80) == 1
    assert b.read_u64_be(cd + 72) == b.read_u64_le(command(b, 0x19, "__TEXT") + 48)
    assert count == (off + page_size - 1) / page_size && hashes + count * 32 == b.len()
    var i = 0
    while i < count {
        let start = i * page_size
        let n = if off - start < page_size { off - start } else { page_size }
        let page = b.slice_copy(start, n)
        let digest = crypto.sha256_raw(page)
        assert b.slice_eq(hashes + i * 32, 32, digest, 0)
        i += 1
    }
}

test "Mach-O is a reproducible signed ARM64 PIE with a protected page zero and a zero-fill TLS block" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    var a = arm64_new()
    a.fn_offs.push(0)
    a64_mov_imm(mut a, 0, 42)
    a64_emit(mut a, 0xd65f03c0)
    let b = macho_link_bytes(m, mut a, entry, -1)
    assert(b.len() > 0, a.error)
    assert b.read_u32_le(0) == 0xfeedfacf && b.read_u32_le(4) == 0x0100000c
    assert b.read_u32_le(12) == 2 && b.read_u32_le(24) == 0x200085
    var pos = 32
    var i = 0
    while i < b.read_u32_le(16) {
        if b.read_u32_le(pos) == 0x19 {
            assert((b.read_u64_le(pos + 24) & 16383) == 0)
            assert((b.read_u64_le(pos + 40) & 16383) == 0)
            assert b.read_u64_le(pos + 32) >= b.read_u64_le(pos + 48)
            let prot = b.read_u32_le(pos + 56)
            assert((prot & 6) != 6 && prot == b.read_u32_le(pos + 60))
        }
        pos += b.read_u32_le(pos + 4)
        i += 1
    }
    assert pos == 32 + b.read_u32_le(20)
    let zero = command(b, 0x19, "__PAGEZERO")
    assert b.read_u64_le(zero + 32) == 0x100000000 && b.read_u64_le(zero + 56) == 0
    assert b.read_u32_le(command(b, 0x19, "__TEXT") + 60) == 5
    assert b.read_u32_le(command(b, 0x19, "__DATA") + 60) == 3
    assert b.read_u32_le(command(b, 0x19, "__LINKEDIT") + 60) == 1
    let tls = section(b, "__DATA", "__bss")
    assert((b.read_u64_le(tls + 32) & 63) == 0 && b.read_u64_le(tls + 40) == 80)
    assert b.read_u32_le(tls + 64) == 1 && b.read_u32_le(tls + 48) == 0
    let start = b.read_u64_le(command(b, 0x80000028, "") + 8)
    assert start >= pos && start == b.read_u32_le(section(b, "__TEXT", "__text") + 48)
    assert b.slice_eq_str(command(b, 0x0e, "") + 12, 13, "/usr/lib/dyld")
    assert b.slice_eq_str(command(b, 0x0c, "") + 24, 26, "/usr/lib/libSystem.B.dylib")
    assert section(b, "__TEXT", "__stubs") == -1
    check_signature(b)
    let again = macho_link_bytes(m, mut a, entry, -1)
    assert again.eq(b)
    if on_mac("aarch64") {
        let path = temp_path()
        assert fs.write_bytes(path, b) && fs.chmod_exec(path)
        run_image(path, 42, "", "aarch64")
    }
}

fn adrp_target(b: Bytes, pos: i64) -> i64 {
    let word = b.read_u32_le(pos)
    assert((word & 0x9f000000) == 0x90000000)
    let pages = (((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3)
    0x100000000 + (pos & -4096) + (((pages << 43) >> 43) << 12)
}

fn address(b: Bytes, pos: i64) -> i64 {
    adrp_target(b, pos) + ((b.read_u32_le(pos + 4) >> 10) & 4095)
}

test "Mach-O binds exact C names once, rebases only pointers and patches calls and ADRP addends" {
    var m = mir_new()
    let fn0 = mir_add_fn(mut m, "helper", 0, MT_VOID, 0)
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let _ = mir_add_ext_sym(mut m, "unused")
    let err = mir_add_ext_sym(mut m, "__error")
    let write = mir_add_ext_sym(mut m, "write")
    let _ = mir_intern_str(mut m, "padding")
    let ro = mir_intern_str(mut m, "hello")
    let buf = mir_add_global(mut m, "buf", 1048576, 0)
    let _ = mir_add_global(mut m, "integer", 200, 12345)
    let ptr = mir_add_global_ro(mut m, "ptr", 8, ro)
    var a = arm64_new()
    a.fn_offs.push(0)
    a64_emit(mut a, 0xd65f03c0)
    a.fn_offs.push(4)
    a64_symbol(mut a, 4, A64_REL_FN, fn0, 0)
    a64_symbol(mut a, 5, A64_REL_RO, ro, 2)
    a64_symbol(mut a, 6, A64_REL_GLOB, ptr, 0)
    a64_symbol(mut a, 7, A64_REL_GLOB, buf, 1048568)
    a64_call(mut a, fn0, false, false)
    a64_call(mut a, write, true, false)
    a64_call(mut a, err, true, false)
    a64_call(mut a, err, true, true)
    let b = macho_link_bytes(m, mut a, entry, -1)
    assert(b.len() > 0 && b.len() < 65536, a.error)
    let stubs = section(b, "__TEXT", "__stubs")
    let got = section(b, "__DATA_CONST", "__got")
    let got_va = b.read_u64_le(got + 32)
    assert b.read_u32_le(command(b, 0x19, "__DATA_CONST") + 68) == 0x10
    assert b.read_u64_le(stubs + 40) == 24 && b.read_u32_le(stubs + 72) == 12
    assert b.read_u64_le(got + 40) == 16 && b.read_u32_le(got + 68) == 2
    let stub = b.read_u32_le(stubs + 48)
    assert adrp_target(b, stub) == got_va && b.read_u32_le(stub + 4) == 0xf9400210
    assert b.read_u32_le(stub + 16) == 0xf9400610 && b.read_u32_le(stub + 20) == 0xd61f0200
    let body = stub - a.code.len()
    let ro_va = b.read_u64_le(section(b, "__DATA_CONST", "__const") + 32) + m.ro_offs[ro]
    let data = b.read_u32_le(section(b, "__DATA", "__data") + 48)
    let bss = b.read_u64_le(section(b, "__DATA", "__bss") + 32)
    assert address(b, body + 4) == 0x100000000 + body
    assert address(b, body + 12) == ro_va + 2
    assert address(b, body + 20) == 0x100000000 + data + 200
    assert address(b, body + 28) == bss + 80 + 1048568
    assert b.read_u32_le(body + 36) == 0x97fffff7 // bl helper
    assert b.read_u32_le(body + 40) == 0x94000003 // bl _write
    assert b.read_u32_le(body + 44) == 0x94000005 // bl ___error
    assert b.read_u32_le(body + 48) == 0x14000004 // b ___error
    assert b.read_u64_le(data) == 12345 && b.read_u64_le(data + 200) == ro_va
    let info = command(b, 0x80000022, "")
    let rebase = b.read_u32_le(info + 8)
    assert b.read_u32_be(rebase) == 0x1123c801 // pointer, __DATA, ULEB128(200)
    assert b.read_u16_be(rebase + 4) == 0x5100
    let bind = b.read_u32_le(info + 16)
    assert b.read_u32_be(bind) == 0x11517200
    assert b.slice_eq_str(bind + 5, 6, "_write") && b[bind + 12] == 0x90
    assert b.slice_eq_str(bind + 14, 8, "___error") && b[bind + 23] == 0x90
    assert b[bind + 24] == 0 && b.read_u32_le(command(b, 0x0b, "") + 28) == 2
    check_signature(b)
}

test "Mach-O resolves backwards function addresses and stubs crossing 4 KiB ADRP pages" {
    var m = mir_new()
    let helper = mir_add_fn(mut m, "helper", 0, MT_VOID, 0)
    let entry = mir_add_fn(mut m, "main", 0, MT_VOID, 0)
    var a = arm64_new()
    a.fn_offs.push(0)
    a64_emit(mut a, 0xd65f03c0)
    while a.code.len() < 16384 { a64_emit(mut a, 0xd503201f) }
    a.fn_offs.push(a.code.len())
    a64_symbol(mut a, 4, A64_REL_FN, helper, 0)
    var i = 0
    while i < 514 {
        let id = mir_add_ext_sym(mut m, "symbol" + str.from_i64(i))
        a64_call(mut a, id, true, false)
        i += 1
    }
    let b = macho_link_bytes(m, mut a, entry, -1)
    assert(b.len() > 0, a.error)
    let stub = b.read_u32_le(section(b, "__TEXT", "__stubs") + 48)
    let got = b.read_u64_le(section(b, "__DATA_CONST", "__got") + 32)
    let body = stub - a.code.len()
    assert address(b, body + 16384) == 0x100000000 + body
    i = 0
    while i < 514 {
        let pos = stub + 12 * i
        let load = b.read_u32_le(pos + 4)
        assert adrp_target(b, pos) + (((load >> 10) & 4095) * 8) == got + 8 * i
        i += 1
    }
    check_signature(b)
}

test "Mach-O rejects bad function IDs, malformed relocations and invalid initializers" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    var a = arm64_new()
    a.fn_offs.push(0)
    a64_call(mut a, 0, true, false)
    assert macho_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "external")
    a.error = ""
    a.rel_kind[0] = A64_REL_CALL
    a.rel_addend[0] = 134217728
    assert macho_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "out-of-range")
    a.error = ""
    assert macho_link_bytes(m, mut a, entry, 1).len() == 0
    assert str.contains(a.error, "initializer")
    a.error = ""
    a.rel_kind[0] = A64_REL_FN
    assert macho_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "site")
    a.error = ""
    let _ = mir_add_global_ro(mut m, "bad", 8, 99)
    assert macho_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "global")
}

fn val(mut m: MirMod, bb: i64, op: i64, ty: i64, sub: i64, src: i64, imm: i64) -> i64 {
    let dst = mir_new_vreg(mut m, ty)
    let _ = mir_emit(mut m, bb, op, ty, sub, dst, src, -1, -1, imm)
    dst
}

fn binary(mut m: MirMod, bb: i64, op: i64, x: i64, y: i64) -> i64 {
    let dst = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit(mut m, bb, op, MT_I64, 0, dst, x, y, -1, 0)
    dst
}

fn write_five(mut m: MirMod, bb: i64, ptr: i64) -> i64 {
    let write = mir_add_ext_sym(mut m, "write")
    var args = Vec[i64].new()
    args.push(val(mut m, bb, MOP_CONST_I64, MT_I64, 0, -1, 1))
    args.push(ptr)
    args.push(val(mut m, bb, MOP_CONST_I64, MT_I64, 0, -1, 5))
    let n = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, bb, MOP_CALL_EXT, MT_I64, n, -1, write, args)
    n
}

test "Mach-O module codegen passes process arguments and TLS through init and returns main status to dyld" {
    var m = mir_new()
    let ro = mir_intern_str(mut m, "Grace")
    let label = mir_add_global_ro(mut m, "label", 8, ro)
    let init = mir_add_fn(mut m, "init", 4, MT_VOID, 0)
    let first = mir_add_bb(mut m, init)
    let argc = val(mut m, first, MOP_ARG, MT_I64, 0, -1, 0)
    let argv = val(mut m, first, MOP_ARG, MT_PTR, 0, -1, 1)
    let envp = val(mut m, first, MOP_ARG, MT_PTR, 0, -1, 2)
    let tls = val(mut m, first, MOP_ARG, MT_PTR, 0, -1, 3)
    let mask = val(mut m, first, MOP_CONST_I64, MT_I64, 0, -1, 63)
    let alignment = binary(mut m, first, MOP_AND, tls, mask)
    let initial = val(mut m, first, MOP_LOAD, MT_I64, MW_I64, tls, 56)
    let tls_error = binary(mut m, first, MOP_OR, alignment, initial)
    let arg = val(mut m, first, MOP_LOAD, MT_PTR, MW_I64, argv, 8)
    let written = write_five(mut m, first, arg)
    let sum = binary(mut m, first, MOP_ADD, argc, written)
    let value = binary(mut m, first, MOP_ADD, sum, tls_error)
    let _ = mir_emit(mut m, first, MOP_STORE, MT_VOID, MW_I64, -1, tls, value, -1, 56)
    // envp is a valid pointer to a NULL-terminated array even for an empty environment.
    let _ = val(mut m, first, MOP_LOAD, MT_PTR, MW_I64, envp, 0)
    let _ = mir_emit(mut m, first, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)

    let entry = mir_add_fn(mut m, "main", 0, MT_I64, 0)
    let bb = mir_add_bb(mut m, entry)
    let addr = val(mut m, bb, MOP_CONST_GLOBAL, MT_PTR, 0, -1, label)
    let ptr = val(mut m, bb, MOP_LOAD, MT_PTR, MW_I64, addr, 0)
    let n = write_five(mut m, bb, ptr)
    let tp = val(mut m, bb, MOP_THREAD_PTR, MT_PTR, 0, -1, 0)
    let saved = val(mut m, bb, MOP_LOAD, MT_I64, MW_I64, tp, 56)
    let result = binary(mut m, bb, MOP_ADD, n, saved)
    let _ = mir_emit(mut m, bb, MOP_RET, MT_VOID, 0, -1, result, -1, -1, 0)
    let err = mir_verify(m)
    assert(str.len(err) == 0, err)
    let path = temp_path()
    let size = macho_codegen_module(m, entry, init, path)
    assert size > 0 && size == fs.file_size(path)
    let b = fs.read_bytes(path)
    check_signature(b)
    assert b.read_u64_le(section(b, "__TEXT", "__stubs") + 40) == 12
    assert b.read_u32_le(command(b, 0x80000022, "") + 12) > 0
    run_image(path, 12, "appleGrace", "aarch64")

    let intel = temp_path()
    let xsize = macho_x64_codegen_module(m, entry, init, intel)
    assert xsize > 0 && xsize == fs.file_size(intel)
    let x = fs.read_bytes(intel)
    check_signature(x)
    assert x.read_u64_le(section(x, "__TEXT", "__stubs") + 40) == 6
    assert x.read_u32_le(command(x, 0x80000022, "") + 12) > 0
    run_image(intel, 12, "appleGrace", "x86_64")
}

fn rip_target(b: Bytes, disp: i64) -> i64 {
    0x100000000 + disp + 4 + ((b.read_u32_le(disp) << 32) >> 32)
}

test "Intel Mach-O without imports returns zero for void main and restores dyld's R15" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_VOID, 0)
    var a = x64_new()
    x64_mark_fn(mut a, entry)
    mov_ri64(mut a, RAX, 42)
    ret(mut a)
    let b = macho_x64_link_bytes(m, mut a, entry, -1)
    assert(b.len() > 0, a.error)
    assert section(b, "__TEXT", "__stubs") == -1
    assert command(b, 0x19, "__DATA_CONST") == -1
    let start = b.read_u64_le(command(b, 0x80000028, "") + 8)
    assert b[start + 14] == 0xe8 && rip_target(b, start + 15) == 0x100000000 + start + 32
    assert b.read_u32_be(start + 19) == 0x31c0415f && b[start + 23] == 0xc3 // xor eax,eax; pop r15; ret
    check_signature(b)
    if on_mac("x86_64") {
        let path = temp_path()
        assert fs.write_bytes(path, b) && fs.chmod_exec(path)
        run_image(path, 0, "", "x86_64")
    }
}

test "Intel Mach-O emits a signed PIE with RIP-relative calls, data and non-lazy inode64 imports" {
    var m = mir_new()
    let helper = mir_add_fn(mut m, "helper", 0, MT_VOID, 0)
    let entry = mir_add_fn(mut m, "main", 0, MT_VOID, 0)
    let _ = mir_add_ext_sym(mut m, "unused")
    let ro = mir_intern_str(mut m, "bytes")
    let str_ptr = mir_add_global_ro(mut m, "str_ptr", 8, ro)
    let buf = mir_add_global(mut m, "buf", 1048576, 0)
    var a = x64_new()
    x64_mark_fn(mut a, helper)
    ret(mut a)
    x64_mark_fn(mut a, entry) // valid unaligned x64 function
    lea_rip_fn(mut a, RAX, helper)
    lea_rip_ro(mut a, RDX, ro, 2)
    lea_rip_glob(mut a, RSI, str_ptr, 0)
    lea_rip_glob(mut a, RDI, buf, 1048568)
    call_fn(mut a, helper)
    call_ext(mut a, mir_add_ext_sym(mut m, "fstat"))
    call_ext(mut a, mir_add_ext_sym(mut m, "fdopendir"))
    call_ext(mut a, mir_add_ext_sym(mut m, "readdir"))
    call_ext(mut a, mir_add_ext_sym(mut m, "fstatat"))
    call_ext(mut a, mir_add_ext_sym(mut m, "fstat"))
    ret(mut a)
    let b = macho_x64_link_bytes(m, mut a, entry, -1)
    assert(b.len() > 0 && b.len() < 16384, a.error)
    assert b.read_u32_le(0) == 0xfeedfacf && b.read_u32_le(4) == 0x01000007
    assert b.read_u32_le(8) == 3 && b.read_u32_le(12) == 2 && b.read_u32_le(24) == 0x200085
    assert b.read_u64_le(command(b, 0x19, "__TEXT") + 32) == 4096
    let stubs = section(b, "__TEXT", "__stubs")
    let got = section(b, "__DATA_CONST", "__got")
    let got_va = b.read_u64_le(got + 32)
    assert b.read_u64_le(stubs + 40) == 24 && b.read_u32_le(stubs + 72) == 6
    assert b.read_u64_le(got + 40) == 32 && b.read_u32_le(got + 68) == 4
    let stub = b.read_u32_le(stubs + 48)
    let body = stub - a.code.len()
    let ro_va = b.read_u64_le(section(b, "__DATA_CONST", "__const") + 32) + m.ro_offs[ro]
    let data = b.read_u32_le(section(b, "__DATA", "__data") + 48)
    let tls = b.read_u64_le(section(b, "__DATA", "__bss") + 32)
    let start = b.read_u64_le(command(b, 0x80000028, "") + 8)
    assert b.read_u16_be(start) == 0x4157 // push r15
    assert rip_target(b, start + 7) == tls && (tls & 63) == 0
    assert rip_target(b, body + a.rel_pos[0]) == 0x100000000 + body
    assert rip_target(b, body + a.rel_pos[1]) == ro_va + 2
    assert rip_target(b, body + a.rel_pos[2]) == 0x100000000 + data
    assert rip_target(b, body + a.rel_pos[3]) == tls + 80 + 1048568
    assert rip_target(b, body + a.rel_pos[4]) == 0x100000000 + body
    assert b.read_u64_le(data) == ro_va
    for i in 0..4 {
        let p = stub + 6 * i
        assert b.read_u16_be(p) == 0xff25 && rip_target(b, p + 2) == got_va + 8 * i
        assert rip_target(b, body + a.rel_pos[5 + i]) == 0x100000000 + p
    }
    assert rip_target(b, body + a.rel_pos[9]) == 0x100000000 + stub
    let dyld = command(b, 0x80000022, "")
    let bind = b.read_u32_le(dyld + 16)
    assert b.slice_eq_str(bind + 5, 14, "_fstat$$INODE64")
    assert b.slice_eq_str(bind + 22, 18, "_fdopendir$$INODE64")
    assert b.slice_eq_str(bind + 43, 16, "_readdir$$INODE64")
    assert b.slice_eq_str(bind + 62, 16, "_fstatat$$INODE64")
    check_signature(b)
    assert macho_x64_link_bytes(m, mut a, entry, -1).eq(b)
}

test "Intel Mach-O rejects absolute text fixups, invalid sites, far displacements and unbound branches" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "main", 0, MT_VOID, 0)
    var a = x64_new()
    x64_mark_fn(mut a, entry)
    mov_ri64_fn(mut a, RAX, entry, 0)
    assert macho_x64_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "relocation kind")
    a.error = ""
    a.rel_kind[0] = REL_PC32_FN
    assert macho_x64_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "site")
    a.error = ""
    a.code[1] = 0xe8
    a.rel_addend[0] = 0x7fffffffffffffff
    assert macho_x64_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "out-of-range")
    a.error = ""
    a.rel_pos[0] = a.code.len() - 3
    assert macho_x64_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "site")
    a.error = ""
    jmp_lbl(mut a, 0)
    assert macho_x64_link_bytes(m, mut a, entry, -1).len() == 0
    assert str.contains(a.error, "branch")
}

test "Darwin x64 reserves R15 across calls and spills while leaving GS untouched" {
    var m = mir_new()
    let entry = mir_add_fn(mut m, "swap", 1, MT_PTR, 0)
    let bb = mir_add_bb(mut m, entry)
    let ptr = val(mut m, bb, MOP_ARG, MT_PTR, 0, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_SET_THREAD_PTR, MT_VOID, 0, -1, ptr, -1, -1, 0)
    let tp = val(mut m, bb, MOP_THREAD_PTR, MT_PTR, 0, -1, 0)
    let _ = mir_emit(mut m, bb, MOP_RET, MT_VOID, 0, -1, tp, -1, -1, 0)
    let a = x64_codegen_to_asm_darwin(m)
    assert str.len(a.error) == 0 && a.code.len() == 7
    assert a.code.read_u32_be(0) == 0x4989ff4c // mov rdi,r15
    assert a.code.read_u32_be(3) == 0x4c89f8c3 // mov r15,rax; ret

    let f = mir_add_fn(mut m, "pressure", 1, MT_I64, 0)
    let block = mir_add_bb(mut m, f)
    let array = val(mut m, block, MOP_ARG, MT_PTR, 0, -1, 0)
    var values = Vec[i64].new()
    for i in 0..16 { values.push(val(mut m, block, MOP_LOAD, MT_I64, MW_I64, array, 8 * i)) }
    let getpid = mir_add_ext_sym(mut m, "getpid")
    let args = Vec[i64].new()
    var sum = mir_new_vreg(mut m, MT_I64)
    let _ = mir_emit_call(mut m, block, MOP_CALL_EXT, MT_I64, sum, -1, getpid, args)
    for i in 0..16 { sum = binary(mut m, block, MOP_ADD, sum, values[i]) }
    let _ = mir_emit(mut m, block, MOP_RET, MT_VOID, 0, -1, sum, -1, -1, 0)
    assert str.len(mir_verify(m)) == 0
    let cfg = mir_build_local_cfg(m, f)
    var ra = x64_regalloc_new(m)
    x64_regalloc_target_into(m, cfg, true, mut ra)
    assert ra.num_spills >= 12 && (ra.used_callee_mask & (1 << R15)) == 0
    for i in 0..16 { assert ra.vreg_loc[values[i]] != R15 }
    let elf = x64_regalloc_fn(m, f)
    assert((elf.used_callee_mask & (1 << R15)) != 0)
}

test "Darwin x64 C-ABI callbacks keep RBP as their frame pointer" {
    // Five values live across a call fill every Darwin callee-saved GPR, RBP included.
    var m = mir_new()
    var fns = Vec[i64].new()
    for flags in [0, MF_C_ABI, MF_EXPORT] {
        let f = mir_add_fn(mut m, "callback" + str.from_i64(flags), 1, MT_I64, flags)
        let block = mir_add_bb(mut m, f)
        let array = val(mut m, block, MOP_ARG, MT_PTR, 0, -1, 0)
        var values = Vec[i64].new()
        for i in 0..5 { values.push(val(mut m, block, MOP_LOAD, MT_I64, MW_I64, array, 8 * i)) }
        let args = Vec[i64].new()
        var sum = mir_new_vreg(mut m, MT_I64)
        let _ = mir_emit_call(mut m, block, MOP_CALL_EXT, MT_I64, sum, -1, mir_add_ext_sym(mut m, "getpid"), args)
        for i in 0..5 { sum = binary(mut m, block, MOP_ADD, sum, values[i]) }
        let _ = mir_emit(mut m, block, MOP_RET, MT_VOID, 0, -1, sum, -1, -1, 0)
        fns.push(f)
    }
    assert str.len(mir_verify(m)) == 0
    var ra = x64_regalloc_new(m)
    x64_regalloc_target_into(m, mir_build_local_cfg(m, fns[0]), true, mut ra)
    assert ra.push_pop_frame && (ra.used_callee_mask & (1 << RBP)) != 0
    for i in 1..3 {
        x64_regalloc_target_into(m, mir_build_local_cfg(m, fns[i]), true, mut ra)
        assert !ra.omit_fp && !ra.push_pop_frame
        assert (ra.used_callee_mask & (1 << RBP)) == 0 && (ra.used_callee_mask & (1 << R15)) != 0
    }
}

test "Darwin x64 traps locally and refuses raw Linux system calls" {
    var m = mir_new()
    let f = mir_add_fn(mut m, "trap", 0, MT_VOID, 0)
    let bb = mir_add_bb(mut m, f)
    let _ = mir_emit(mut m, bb, MOP_TRAP, MT_VOID, 0, -1, -1, -1, -1, -1)
    let a = x64_codegen_to_asm_darwin(m)
    assert str.len(a.error) == 0 && a.code.len() == 2 && a.code.read_u16_be(0) == 0x0f0b
    let g = mir_add_fn(mut m, "raw_syscall", 0, MT_VOID, 0)
    let block = mir_add_bb(mut m, g)
    let args = Vec[i64].new()
    let _ = mir_emit_call(mut m, block, MOP_SYSCALL, MT_VOID, -1, -1, 39, args)
    let _ = mir_emit(mut m, block, MOP_RET, MT_VOID, 0, -1, -1, -1, -1, 0)
    var rejected = x64_codegen_to_asm_darwin(m)
    assert str.contains(rejected.error, "Darwin") && str.contains(rejected.error, "raw_syscall")
    assert macho_x64_link_bytes(m, mut rejected, f, -1).len() == 0
}
