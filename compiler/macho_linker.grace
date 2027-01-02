// Direct ARM64 and x86-64 Mach-O executable writer. The only default dynamic
// dependency is libSystem. Supports direct Mach-O `.o` object and GNU/BSD `ar`
// `.a` archive linking. All code references are PC-relative. dyld binds the GOT
// eagerly and slides initialized pointers before calling LC_MAIN.

use std.collections.{StrMap, HashMap}
use std.crypto_pure
use std.fs
use std.io
use std.str
use compiler.mir.*
use compiler.par.{par_worker_count, par_run}
use compiler.arm64_enc.*
use compiler.arm64_isel.*
use compiler.x64_enc.*
use compiler.x64_isel.{x64_codegen_to_asm_darwin}
use compiler.elf_obj.{OBJ_SEG_NONE, OBJ_SEG_RX, OBJ_SEG_RO, OBJ_SEG_RW, OBJ_SEG_BSS, elf_is_static_path,
    bt_build_rodata}
use compiler.macho_obj.*

const MACH_BASE: i64 = 0x100000000
const MACH_START: i64 = 2048 // room for mach_header_64 and load commands
const MACH_IOS_START: i64 = 16384 // page-aligned __text start for LC_ENCRYPTION_INFO_64

pub const MACH_PLATFORM_MACOS: i64 = 1
pub const MACH_PLATFORM_IOS: i64 = 2
pub const MACH_PLATFORM_IOSSIMULATOR: i64 = 7

fn mach_text_start(platform: i64) -> i64 {
    if platform == MACH_PLATFORM_IOS { return MACH_IOS_START }
    MACH_START
}

// Both assemblers own their code and relocation tables. Borrow them for the
// duration of the link so a module can be linked again without copying it.
struct MachCode {
    x64: bool,
    code: ref Bytes,
    fn_offs: ref Vec[i64],
    rel_pos: ref Vec[i64],
    rel_kind: ref Vec[i64],
    rel_sym: ref Vec[i64],
    rel_addend: ref Vec[i64],
    error: str,
}

fn mach_arm64(a: Arm64Asm) -> MachCode of(a) {
    MachCode {
        x64: false, code: a.code, fn_offs: a.fn_offs, rel_pos: a.rel_pos,
        rel_kind: a.rel_kind, rel_sym: a.rel_sym, rel_addend: a.rel_addend, error: "",
    }
}

fn mach_x64(a: X64Asm) -> MachCode of(a) {
    MachCode {
        x64: true, code: a.code, fn_offs: a.fn_offs, rel_pos: a.rel_pos,
        rel_kind: a.rel_kind, rel_sym: a.rel_sym, rel_addend: a.rel_addend, error: "",
    }
}

fn mach_stub_size(x64: bool) -> i64 { if x64 { 6 } else { 12 } }

// Match Darwin's 64-bit inode ABI. Intel libSystem also exports the older
// unsuffixed stat and directory routines with incompatible structure layouts.
fn mach_import(name: str, x64: bool) -> str {
    if x64 && (str.eq(name, "fstat") || str.eq(name, "fstatat") ||
               str.eq(name, "fdopendir") || str.eq(name, "readdir")) {
        return "_" + name + "$$INODE64"
    }
    "_" + name
}

fn mach_align(n: i64, alignment: i64) -> i64 {
    if alignment <= 1 { return n }
    (n + alignment - 1) & -alignment
}

fn mach_pad(mut buf: Bytes, end: i64) {
    while buf.len() + 8 <= end { buf.push_u64_le(0) }
    while buf.len() < end { buf.push(0) }
}

fn mach_name(mut buf: Bytes, name: str) {
    let end = buf.len() + 16
    buf.push_str(name)
    mach_pad(mut buf, end)
}

fn mach_cmd(mut hdr: Bytes, cmd: i64, size: i64) {
    let count = hdr.read_u32_le(16)
    hdr.write_u32_le(16, count + 1)
    hdr.push_u32_le(cmd)
    hdr.push_u32_le(size)
}

fn mach_segment(
    mut hdr: Bytes, name: str, va: i64, mem_size: i64, off: i64, file_size: i64,
    prot: i64, sections: i64, flags: i64,
) {
    mach_cmd(mut hdr, 0x19, 72 + 80 * sections) // LC_SEGMENT_64
    mach_name(mut hdr, name)
    hdr.push_u64_le(va)
    hdr.push_u64_le(mem_size)
    hdr.push_u64_le(off)
    hdr.push_u64_le(file_size)
    hdr.push_u32_le(prot) // maxprot
    hdr.push_u32_le(prot) // initprot
    hdr.push_u32_le(sections)
    hdr.push_u32_le(flags)
}

fn mach_section(
    mut hdr: Bytes, segment: str, name: str, off: i64, size: i64,
    log_align: i64, flags: i64, indirect: i64, stub_size: i64,
) {
    mach_name(mut hdr, name)
    mach_name(mut hdr, segment)
    hdr.push_u64_le(MACH_BASE + off)
    hdr.push_u64_le(size)
    hdr.push_u32_le(if flags == 1 { 0 } else { off }) // S_ZEROFILL has no file offset
    hdr.push_u32_le(log_align)
    hdr.push_u64_le(0) // no object-file relocations
    hdr.push_u32_le(flags)
    hdr.push_u32_le(indirect)
    hdr.push_u32_le(stub_size)
    hdr.push_u32_le(0)
}

fn mach_uleb(mut buf: Bytes, value: i64) {
    var n = value
    while n >= 128 {
        buf.push((n & 127) | 128)
        n = n >> 7
    }
    buf.push(n)
}

fn mach_sleb(mut buf: Bytes, value: i64) {
    var n = value
    var more = true
    while more {
        let byte = n & 127
        n = n >> 7
        if (n == 0 && (byte & 64) == 0) || (n == -1 && (byte & 64) != 0) {
            more = false
            buf.push(byte)
        } else {
            buf.push(byte | 128)
        }
    }
}

fn mach_add_rebase(mut rebases: Bytes, seg_idx: i64, seg_off: i64) {
    if rebases.len() == 0 { rebases.push(0x11) } // REBASE_TYPE_POINTER
    rebases.push(0x20 | seg_idx)                 // SET_SEGMENT_AND_OFFSET_ULEB
    mach_uleb(mut rebases, seg_off)
    rebases.push(0x51)                           // DO_REBASE_IMM_TIMES (1)
}

fn mach_valid_fn(a: MachCode, id: i64) -> bool {
    id >= 0 && id < a.fn_offs.len() && a.fn_offs[id] >= 0 &&
        a.fn_offs[id] < a.code.len() && (a.x64 || (a.fn_offs[id] & 3) == 0)
}

fn mach_valid_ro(m: MirMod, id: i64) -> bool {
    id >= 0 && id < m.ro_offs.len() && m.ro_offs[id] >= 0 && m.ro_offs[id] < m.rodata.len()
}

// LC_MAIN supplies argc, argv, envp in x0..x2 and expects an int result.
// Save dyld's x28 and return address. The main thread's TLS lives in __bss
// so it is zeroed, 64-byte aligned and valid even during process teardown.
fn mach_arm64_start(entry: i64, init: i64, returns_void: bool) -> Arm64Asm {
    var s = arm64_new()
    a64_emit(mut s, 0xa9bd7bfd) // stp x29, x30, [sp, #-48]!
    a64_addr(mut s, 29, 31, 0)
    a64_mem(mut s, true, MW_I64, 28, 31, 16)
    a64_emit(mut s, 0x2a0003e0) // mov w0, w0 (zero-extend argc)
    a64_symbol(mut s, 28, A64_REL_GLOB, 0, 0) // startup's only global is TLS
    if init >= 0 {
        a64_emit(mut s, 0xa90187e0) // stp x0, x1, [sp, #24]
        a64_mem(mut s, true, MW_I64, 2, 31, 40)
        a64_mov(mut s, 3, 28)
        a64_call(mut s, init, false, false)
        a64_mem(mut s, false, MW_I64, 2, 31, 40)
        a64_emit(mut s, 0xa94187e0) // ldp x0, x1, [sp, #24]
    }
    a64_mov(mut s, 3, 28)
    a64_call(mut s, entry, false, false)
    if returns_void { a64_mov_imm(mut s, 0, 0) }
    a64_mem(mut s, false, MW_I64, 28, 31, 16)
    a64_emit(mut s, 0xa8c37bfd) // ldp x29, x30, [sp], #48
    a64_emit(mut s, 0xd65f03c0) // ret
    while (s.code.len() & 15) != 0 { a64_emit(mut s, 0xd503201f) } // nop
    s
}

// LC_MAIN is a System V call. Saving dyld's R15 also aligns RSP for calls.
// Forward argc, argv, envp and the aligned zero-fill TLS record in RCX.
fn mach_x64_start(entry: i64, init: i64, returns_void: bool) -> X64Asm {
    var s = x64_new()
    push_r(mut s, R15)
    mov_rr32(mut s, RDI, RDI) // zero-extend argc
    lea_rip_glob(mut s, R15, 0, 0)
    if init >= 0 {
        sub_ri(mut s, RSP, 32)
        mov_mr(mut s, RSP, 0, RDI)
        mov_mr(mut s, RSP, 8, RSI)
        mov_mr(mut s, RSP, 16, RDX)
        mov_rr(mut s, RCX, R15)
        call_fn(mut s, init)
        mov_rm(mut s, RDI, RSP, 0)
        mov_rm(mut s, RSI, RSP, 8)
        mov_rm(mut s, RDX, RSP, 16)
        add_ri(mut s, RSP, 32)
    }
    mov_rr(mut s, RCX, R15)
    call_fn(mut s, entry)
    if returns_void { mov_ri64(mut s, RAX, 0) }
    pop_r(mut s, R15)
    ret(mut s)
    x64_align(mut s, 16)
    s
}

// Each stub tail-calls through an eight-byte non-lazy pointer.
fn mach_stubs(mut image: Bytes, got: i64, count: i64, x64: bool) -> bool {
    var i = 0
    while i < count {
        let slot = got + i * 8
        if x64 {
            let disp = slot - (image.len() + 6)
            if disp < -2147483648 || disp > 2147483647 { return false }
            image.push(0xff) // jmpq *disp32(%rip)
            image.push(0x25)
            image.push_u32_le(disp)
            i += 1
            continue
        }
        // ADRP's page unit is 4 KiB even with 16 KiB kernel pages.
        let pages = (slot >> 12) - (image.len() >> 12)
        if pages < 0 || pages >= 1048576 { return false }
        image.push_u32_le(0x90000010 | ((pages & 3) << 29) | ((pages >> 2) << 5)) // adrp x16
        image.push_u32_le(0xf9400210 | (((slot & 4095) >> 3) << 10)) // ldr x16, [x16, #off]
        image.push_u32_le(0xd61f0200) // br x16
        i += 1
    }
    true
}

// Use the ARM64 relocation classes for common symbol lookup. x64 has a
// single kind for calls, jumps and address loads of a local function.
fn mach_kind(part: MachCode, i: i64) -> i64 {
    let kind = part.rel_kind[i]
    if !part.x64 { return kind }
    if kind == REL_PC32_FN { return A64_REL_FN }
    if kind == REL_PC32_RO { return A64_REL_RO }
    if kind == REL_PC32_GLOB { return A64_REL_GLOB }
    if kind == REL_PC32_EXT { return A64_REL_EXT }
    -1 // absolute addresses in __TEXT cannot be slid by dyld
}

// The selector emits disp32 immediately after CALL/JMP or the ModRM byte
// of a RIP-relative LEA. Refuse to overwrite unrelated instructions.
fn mach_x64_site(code: Bytes, p: i64, kind: i64) -> bool {
    if p >= 1 && (code[p - 1] == 0xe8 || code[p - 1] == 0xe9) {
        return kind == A64_REL_FN || kind == A64_REL_EXT
    }
    kind != A64_REL_EXT && p >= 2 && code[p - 2] == 0x8d && (code[p - 1] & 0xc7) == 5
}

fn mach_add_dyn_import(
    mut names: StrVec,
    mut imp_map: StrMap,
    mut need_stub: Vec[i64],
    mut need_got: Vec[i64],
    name: str,
    want_stub: bool,
    want_got: bool,
) -> i64 {
    let cur = imp_map.get_or(name, -1)
    if cur >= 0 {
        if want_stub { need_stub[cur] = 1; need_got[cur] = 1 }
        if want_got { need_got[cur] = 1 }
        return cur
    }
    let id = names.len()
    names.push(name)
    imp_map.insert(name, id)
    need_stub.push(if want_stub { 1 } else { 0 })
    need_got.push(if want_stub || want_got { 1 } else { 0 })
    id
}

fn mach_obj_sym_defined(st: MachoStaticSet, fsym: i64, gexp_map: StrMap) -> bool {
    let kind = st.sym_kind[fsym]
    if st.sym_ext[fsym] == 0 {
        return kind == MO_SYM_SECT || kind == MO_SYM_ABS
    }
    let nm = st.sym_names.get(fsym)
    st.def_map.contains(nm) || gexp_map.contains(nm) || st.common_map.contains(nm)
}

fn mach_obj_sym_local_got_key(st: MachoStaticSet, fsym: i64, gexp_map: StrMap) -> i64 {
    if st.sym_ext[fsym] == 0 { return fsym }
    let nm = st.sym_names.get(fsym)
    let dsym = st.def_map.get_or(nm, -1)
    if dsym >= 0 { return dsym }
    let gfid = gexp_map.get_or(nm, -1)
    if gfid >= 0 { return -(1 + gfid) }
    let cid = st.common_map.get_or(nm, -1)
    -(1000000000 + cid)
}

// Resolves a defined Mach-O static object symbol to its image offset (relative to MACH_BASE).
fn mach_resolve_obj_sym_off(
    st: MachoStaticSet,
    obj_id: i64,
    fsym: i64,
    gexp_map: StrMap,
    a: MachCode,
    body: i64,
) -> (bool, i64) {
    if st.sym_ext[fsym] == 0 {
        let kind = st.sym_kind[fsym]
        if kind == MO_SYM_ABS { return (true, st.sym_val[fsym]) }
        if kind != MO_SYM_SECT { return (false, 0) }
        let fsec = st.obj_sec_start[obj_id] + st.sym_sect[fsym]
        if fsec < 0 || fsec >= st.sec_out_off.len() || st.sec_seg[fsec] == OBJ_SEG_NONE {
            return (false, 0)
        }
        return (true, st.sec_out_off[fsec] + st.sym_val[fsym])
    }
    let nm = st.sym_names.get(fsym)
    let dsym = st.def_map.get_or(nm, -1)
    if dsym >= 0 {
        let kind = st.sym_kind[dsym]
        if kind == MO_SYM_ABS { return (true, st.sym_val[dsym]) }
        if kind != MO_SYM_SECT { return (false, 0) }
        let dobj = st.sym_obj[dsym]
        let fsec = st.obj_sec_start[dobj] + st.sym_sect[dsym]
        if fsec < 0 || fsec >= st.sec_out_off.len() || st.sec_seg[fsec] == OBJ_SEG_NONE {
            return (false, 0)
        }
        return (true, st.sec_out_off[fsec] + st.sym_val[dsym])
    }
    let gfid = gexp_map.get_or(nm, -1)
    if gfid >= 0 {
        if !mach_valid_fn(a, gfid) { return (false, 0) }
        return (true, body + a.fn_offs[gfid])
    }
    let cid = st.common_map.get_or(nm, -1)
    if cid >= 0 { return (true, st.common_offs[cid]) }
    (false, 0)
}

fn mach_code(
    mut image: Bytes,
    part: MachCode,
    m: MirMod,
    a: MachCode,
    body: i64,
    ro: i64,
    globals: Vec[i64],
    stubs: i64,
    grace_ext_res: Vec[i64],
    dyn_stub_idx: Vec[i64],
    st: MachoStaticSet,
    gexp_map: StrMap,
    ios_exit_slot: i64,
    ios_write_slot: i64,
) -> str {
    let off = image.len()
    image.push_bytes(part.code)
    var i = 0
    while i < part.rel_pos.len() {
        let kind = mach_kind(part, i)
        let id = part.rel_sym[i]
        let p = part.rel_pos[i]
        let width = if a.x64 || kind == A64_REL_CALL || kind == A64_REL_EXT { 4 } else { 8 }
        if p < 0 || (!a.x64 && (p & 3) != 0) || p > part.code.len() - width { return "invalid relocation site" }
        var target = 0
        if kind == A64_REL_FN || kind == A64_REL_CALL {
            if id < 0 || id >= m.fn_names.len() { return "invalid function ID " + str.from_i64(id) }
            if !mach_valid_fn(a, id) { return "undefined function " + m.fn_names.get(id) }
            target = body + a.fn_offs[id]
        } else if kind == A64_REL_RO {
            if !mach_valid_ro(m, id) { return "invalid read-only data relocation" }
            target = ro + m.ro_offs[id]
        } else if kind == A64_REL_GLOB {
            if id < 0 || id >= globals.len() { return "invalid global relocation" }
            target = globals[id]
        } else if kind == A64_REL_EXT {
            if id == A64_IOS_EXIT {
                target = stubs + mach_stub_size(a.x64) * ios_exit_slot
            } else if id == A64_IOS_WRITE {
                target = stubs + mach_stub_size(a.x64) * ios_write_slot
            } else {
                let res = grace_ext_res[id]
                if res >= 0 {
                    target = stubs + mach_stub_size(a.x64) * dyn_stub_idx[res]
                } else if res == -2 {
                    let sym_nm = mach_import(m.ext_syms.get(id), a.x64)
                    let dsym = st.def_map.get_or(sym_nm, -1)
                    if dsym < 0 { return "unresolved static Mach-O symbol " + sym_nm }
                    let (ok_o, soff) = mach_resolve_obj_sym_off(st, st.sym_obj[dsym], dsym, gexp_map, a, body)
                    if !ok_o { return "unresolved static Mach-O symbol address " + sym_nm }
                    target = soff
                } else if res == -3 {
                    let sym_nm = mach_import(m.ext_syms.get(id), a.x64)
                    let gfid = gexp_map.get_or(sym_nm, -1)
                    if !mach_valid_fn(a, gfid) { return "unresolved Grace export " + sym_nm }
                    target = body + a.fn_offs[gfid]
                } else {
                    return "unresolved external symbol " + m.ext_syms.get(id)
                }
            }
        } else {
            return "unsupported Mach-O relocation kind " + str.from_i64(part.rel_kind[i])
        }
        let pos = off + p
        let addend = part.rel_addend[i]
        if a.x64 {
            if !mach_x64_site(part.code, p, kind) { return "invalid x64 relocation site" }
            let delta = target - (pos + 4)
            if addend < -2147483648 - delta || addend > 2147483647 - delta {
                return "out-of-range x64 relocation at code offset " + str.from_i64(p)
            }
            image.write_u32_le(pos, delta + addend)
        } else if addend < -0xffffffff || addend > 0xffffffff ||
                  !a64_patch_reloc(mut image, pos, kind, MACH_BASE + pos, MACH_BASE + target + addend) {
            return "invalid or out-of-range ARM64 relocation at code offset " + str.from_i64(p)
        }
        i += 1
    }
    ""
}

// The dyld bytecode uses segment ordinals including __PAGEZERO. The GOT is
// first in __DATA_CONST (segment 2). Extra data binds cover external pointers
// inside static `.o` `__const` or `__data` sections.
fn mach_bind(
    mut image: Bytes,
    got_imports: StrVec,
    extra_bind_seg: Vec[i64],
    extra_bind_off: Vec[i64],
    extra_bind_sym: StrVec,
    extra_bind_add: Vec[i64],
    flat_lookup: bool,
) {
    if got_imports.len() == 0 && extra_bind_seg.len() == 0 { return }
    // Ordinal 1 (libSystem) for default builds; BIND_SPECIAL_DYLIB_FLAT_LOOKUP (-2) when extra dylibs are linked.
    image.push(if flat_lookup { 0x3e } else { 0x11 })
    image.push(0x51) // BIND_TYPE_POINTER
    if got_imports.len() > 0 {
        image.push(0x72) // SET_SEGMENT_AND_OFFSET_ULEB, segment 2 (__DATA_CONST)
        image.push(0)
        var i = 0
        while i < got_imports.len() {
            image.push(0x40) // SET_SYMBOL_TRAILING_FLAGS_IMM
            image.push_str(got_imports.get(i))
            image.push(0)
            image.push(0x90) // DO_BIND
            i += 1
        }
    }
    var ei = 0
    while ei < extra_bind_seg.len() {
        image.push(0x70 | extra_bind_seg[ei])
        mach_uleb(mut image, extra_bind_off[ei])
        let add = extra_bind_add[ei]
        if add != 0 {
            image.push(0x60) // BIND_OPCODE_SET_ADDEND_SLEB
            mach_sleb(mut image, add)
        }
        image.push(0x40)
        image.push_str(extra_bind_sym.get(ei))
        image.push(0)
        image.push(0x90)
        if add != 0 {
            image.push(0x60)
            image.push(0)
        }
        ei += 1
    }
    image.push(0) // DONE
    mach_pad(mut image, mach_align(image.len(), 8))
}

// Include the local entry symbol plus undefined imports. Both __stubs and
// __got refer to these nlist_64 records through the indirect symbol table.
fn mach_symbols(
    mut hdr: Bytes,
    mut image: Bytes,
    all_undefs: StrVec,
    num_stubs: i64,
    num_dyn_got: i64,
    num_local_got: i64,
    flat_lookup: bool,
    text_start: i64,
) {
    let n = all_undefs.len()
    let symoff = image.len()
    var strings = Bytes.new()
    strings.push(0)
    strings.push_str("_main")
    strings.push(0)
    image.push_u32_le(1)
    image.push_u32_le(0x010e) // N_SECT, section 1
    image.push_u64_le(MACH_BASE + text_start)
    let undef_desc = if flat_lookup { 0x00000001 } else { 0x01000001 }
    var i = 0
    while i < n {
        image.push_u32_le(strings.len())
        image.push_u32_le(undef_desc) // N_UNDF | N_EXT
        image.push_u64_le(0)
        strings.push_str(all_undefs.get(i))
        strings.push(0)
        i += 1
    }
    let indirect = image.len()
    // First `num_stubs` entries for __TEXT,__stubs; next `num_dyn_got` for dynamic __got;
    // then `num_local_got` INDIRECT_SYMBOL_LOCAL entries for local __got slots.
    i = 0
    while i < num_stubs {
        image.push_u32_le(1 + i)
        i += 1
    }
    i = 0
    while i < num_dyn_got {
        image.push_u32_le(1 + i)
        i += 1
    }
    i = 0
    while i < num_local_got {
        image.push_u32_le(0x80000000) // INDIRECT_SYMBOL_LOCAL
        i += 1
    }
    let nindirect = num_stubs + num_dyn_got + num_local_got
    let stroff = image.len()
    image.push_bytes(strings)
    mach_pad(mut image, mach_align(image.len(), 16))

    mach_cmd(mut hdr, 0x02, 24) // LC_SYMTAB
    hdr.push_u32_le(symoff)
    hdr.push_u32_le(1 + n)
    hdr.push_u32_le(stroff)
    hdr.push_u32_le(image.len() - stroff)

    mach_cmd(mut hdr, 0x0b, 80) // LC_DYSYMTAB
    hdr.push_u32_le(0)
    hdr.push_u32_le(1) // one local symbol
    hdr.push_u32_le(1)
    hdr.push_u32_le(0) // no exported symbols
    hdr.push_u32_le(1)
    hdr.push_u32_le(n) // undefined
    mach_pad(mut hdr, hdr.len() + 24) // no TOC, module or external reference tables
    hdr.push_u32_le(if nindirect == 0 { 0 } else { indirect })
    hdr.push_u32_le(nindirect)
    mach_pad(mut hdr, hdr.len() + 16) // no external or local relocation tables
}

fn mach_normalize_lib(name: str) -> str {
    if str.eq(name, "m") || str.eq(name, "libm") || str.eq(name, "libm.so.6") || str.eq(name, "libm.dylib") ||
       str.eq(name, "c") || str.eq(name, "libc") || str.eq(name, "libc.so.6") || str.eq(name, "libc.dylib") ||
       str.eq(name, "dl") || str.eq(name, "libdl") || str.eq(name, "libdl.so.2") ||
       str.eq(name, "pthread") || str.eq(name, "libpthread") || str.eq(name, "libpthread.so.0") ||
       str.eq(name, "/usr/lib/libSystem.B.dylib")
    {
        return "/usr/lib/libSystem.B.dylib"
    }
    if str.contains(name, "/") || str.contains(name, ".dylib") || str.contains(name, ".framework") { return str.concat(name, "") }
    let dot_so = str.find(name, ".so.")
    if dot_so > 0 {
        let stem = str.slice(name, 0, dot_so)
        if str.starts_with(stem, "lib") { return str.concat(stem, ".dylib") }
        return str.concat("lib", str.concat(stem, ".dylib"))
    }
    if str.starts_with(name, "lib") { return str.concat(name, ".dylib") }
    str.concat("lib", str.concat(name, ".dylib"))
}

fn mach_collect_extra_dylibs(link_libs: StrVec) -> StrVec {
    var out = StrVec.new()
    var li = 0
    while li < link_libs.len() {
        let raw = link_libs.get(li)
        if !elf_is_static_path(raw) {
            let dl = mach_normalize_lib(raw)
            if !str.eq(dl, "/usr/lib/libSystem.B.dylib") {
                var dup = false
                var j = 0
                while j < out.len() {
                    if str.eq(out.get(j), dl) { dup = true; break }
                    j += 1
                }
                if !dup { out.push(dl) }
            }
        }
        li += 1
    }
    out
}

fn mach_emit_dylib(mut hdr: Bytes, dylib: str) {
    let cmd_sz = mach_align(24 + str.len(dylib) + 1, 8)
    mach_cmd(mut hdr, 0x0c, cmd_sz) // LC_LOAD_DYLIB
    hdr.push_u32_le(24)
    hdr.push_u32_le(2)
    hdr.push_u32_le(0x10000)
    hdr.push_u32_le(0x10000)
    hdr.push_str(dylib)
    mach_pad(mut hdr, mach_align(hdr.len() + 1, 8))
}

fn mach_loader(mut hdr: Bytes, extra_dylibs: StrVec, platform: i64, text_start: i64, text_size: i64) -> i64 {
    mach_cmd(mut hdr, 0x0e, 32) // LC_LOAD_DYLINKER
    hdr.push_u32_le(12)
    hdr.push_str("/usr/lib/dyld")
    mach_pad(mut hdr, mach_align(hdr.len() + 1, 8))

    mach_cmd(mut hdr, 0x80000028, 24) // LC_MAIN
    hdr.push_u64_le(text_start)
    hdr.push_u64_le(if platform == MACH_PLATFORM_MACOS { 16777216 } else { 0 })

    let minos = if platform == MACH_PLATFORM_MACOS { 0x000b0000 } else { 0x000f0000 }
    mach_cmd(mut hdr, 0x32, 24) // LC_BUILD_VERSION
    hdr.push_u32_le(platform)
    hdr.push_u32_le(minos) // macOS 11.0 or iOS / iOS Simulator 15.0
    hdr.push_u32_le(minos)
    hdr.push_u32_le(0)

    if platform == MACH_PLATFORM_IOS {
        mach_cmd(mut hdr, 0x2c, 24) // LC_ENCRYPTION_INFO_64
        hdr.push_u32_le(text_start)
        hdr.push_u32_le(text_size - text_start)
        hdr.push_u32_le(0) // cryptid = 0 (unencrypted)
        hdr.push_u32_le(0) // pad
    }

    mach_cmd(mut hdr, 0x1b, 24) // LC_UUID
    let uuid = hdr.len()
    mach_pad(mut hdr, uuid + 16)

    mach_emit_dylib(mut hdr, "/usr/lib/libSystem.B.dylib")
    var li = 0
    while li < extra_dylibs.len() {
        mach_emit_dylib(mut hdr, extra_dylibs.get(li))
        li += 1
    }
    uuid
}

// The signature is a big-endian SuperBlob containing one ad hoc SHA-256
// CodeDirectory. Hash only valid bytes on the final (partial) page.
fn mach_sign(mut image: Bytes, uuid: i64, text_size: i64, page_shift: i64) {
    let page_size = 1 << page_shift
    let limit = image.len()
    let count = mach_align(limit, page_size) / page_size
    var hashes = Bytes.zeroed(32 * count)
    let npages = (limit + page_size - 1) / page_size
    // The first SHA-256 call builds shared tables without a lock, so hash page
    // zero once before any worker starts and keep its digest.
    if npages > 0 {
        let first_len = if limit < page_size { limit } else { page_size }
        hashes.copy_from(0, crypto_pure.sha256_raw(image.slice_copy(0, first_len)), 0, 32)
    }
    let rest = npages - 1
    let nw = par_worker_count(rest, 64)
    let chunk = (rest + nw - 1) / nw
    par_run(nw, |wid: i64| {
        var pg = 1 + wid * chunk
        var pg_end = pg + chunk
        if pg_end > npages { pg_end = npages }
        while pg < pg_end {
            let o = pg * page_size
            let len = if limit - o < page_size { limit - o } else { page_size }
            let digest = crypto_pure.sha256_raw(image.slice_copy(o, len))
            hashes.copy_from(pg * 32, digest, 0, 32)
            pg += 1
        }
    })

    // Derive a reproducible UUID from the page hashes with a blank UUID.
    // Only page zero changes when the UUID is installed.
    var id = crypto_pure.sha256_raw(hashes)
    id[6] = (id[6] & 15) | 0x80
    id[8] = (id[8] & 63) | 0x80
    image.copy_from(uuid, id, 0, 16)
    let first = image.slice_copy(0, page_size)
    let first_hash = crypto_pure.sha256_raw(first)
    hashes.copy_from(0, first_hash, 0, 32)

    image.push_u32_be(0xfade0cc0) // CSMAGIC_EMBEDDED_SIGNATURE
    image.push_u32_be(128 + hashes.len())
    image.push_u32_be(1)
    image.push_u32_be(0) // CSSLOT_CODEDIRECTORY
    image.push_u32_be(20)
    image.push_u32_be(0xfade0c02) // CSMAGIC_CODEDIRECTORY
    image.push_u32_be(108 + hashes.len())
    image.push_u32_be(0x20400)
    image.push_u32_be(0x20002) // CS_LINKER_SIGNED | CS_ADHOC
    image.push_u32_be(108) // hashOffset
    image.push_u32_be(88)  // identOffset
    image.push_u32_be(0)   // nSpecialSlots
    image.push_u32_be(count)
    image.push_u32_be(limit)
    image.push_u32_be(0x20020000 | page_shift) // 32-byte SHA-256 hashes
    mach_pad(mut image, limit + 20 + 64) // spare fields, scatter, team, codeLimit64
    image.push_u64_be(0)
    image.push_u64_be(text_size)
    image.push_u64_be(1) // CS_EXECSEG_MAIN_BINARY
    image.push_str("grace")
    mach_pad(mut image, limit + 128)
    image.push_bytes(hashes)
}

fn mach_linkedit(
    mut hdr: Bytes,
    mut image: Bytes,
    got_imports: StrVec,
    all_undefs: StrVec,
    num_stubs: i64,
    num_local_got: i64,
    extra_bind_seg: Vec[i64],
    extra_bind_off: Vec[i64],
    extra_bind_sym: StrVec,
    extra_bind_add: Vec[i64],
    extra_dylibs: StrVec,
    rebases: Bytes,
    vmaddr: i64,
    text_size: i64,
    page_shift: i64,
    platform: i64,
    text_start: i64,
) -> str {
    let flat_lookup = extra_dylibs.len() > 0
    let page_size = 1 << page_shift
    let off = image.len()
    let segment = hdr.len()
    mach_segment(mut hdr, "__LINKEDIT", vmaddr, 0, off, 0, 1, 0, 0)
    image.push_bytes(rebases)
    let bind = image.len()
    mach_bind(mut image, got_imports, extra_bind_seg, extra_bind_off, extra_bind_sym, extra_bind_add, flat_lookup)
    let bind_sz = image.len() - bind
    mach_cmd(mut hdr, 0x80000022, 48) // LC_DYLD_INFO_ONLY
    hdr.push_u32_le(if rebases.len() == 0 { 0 } else { off })
    hdr.push_u32_le(rebases.len())
    hdr.push_u32_le(if bind_sz == 0 { 0 } else { bind })
    hdr.push_u32_le(bind_sz)
    mach_pad(mut hdr, hdr.len() + 24) // no weak binds, lazy binds or exports
    mach_symbols(mut hdr, mut image, all_undefs, num_stubs, got_imports.len(), num_local_got, flat_lookup, text_start)
    let uuid = mach_loader(mut hdr, extra_dylibs, platform, text_start, text_size)
    let limit = image.len()
    let sig_size = 128 + 32 * (mach_align(limit, page_size) / page_size)
    if limit + sig_size > 0xffffffff { return "Mach-O image exceeds 32-bit file offsets" }
    mach_cmd(mut hdr, 0x1d, 16) // LC_CODE_SIGNATURE must cover the end of the file
    hdr.push_u32_le(limit)
    hdr.push_u32_le(sig_size)

    let size = limit + sig_size - off
    hdr.write_u64_le(segment + 32, mach_align(size, page_size))
    hdr.write_u64_le(segment + 48, size)
    hdr.write_u32_le(20, hdr.len() - 32)
    if hdr.len() > text_start { return "load commands overlap entry point" }
    image.copy_from(0, hdr, 0, hdr.len())
    mach_sign(mut image, uuid, text_size, page_shift)
    if image.len() != limit + sig_size { return "incorrect code signature size" }
    ""
}

fn mach_error(mut a: MachCode, msg: str) -> Bytes {
    a.error = msg
    Bytes.new()
}

fn mach_collect_exports_mod(m: MirMod, a: MachCode, mut names: StrVec, mut fids: Vec[i64]) {
    var efid = 0
    while efid < m.fn_names.len() {
        if (m.fn_flags[efid] & MF_EXPORT) != 0 && mach_valid_fn(a, efid) {
            names.push("_" + m.fn_names.get(efid))
            fids.push(efid)
        }
        efid += 1
    }
}

fn mach_collect_exports_shards(
    m: MirMod,
    shards: Vec[MirMod],
    owner: Vec[i64],
    a: MachCode,
    mut names: StrVec,
    mut fids: Vec[i64],
) {
    var efid = 0
    while efid < m.fn_names.len() {
        let ow = if efid < owner.len() { owner[efid] } else { -1 }
        let ff = if ow >= 0 && ow < shards.len() { m.fn_flags[efid] | shards[ow].fn_flags[efid] } else { m.fn_flags[efid] }
        if (ff & MF_EXPORT) != 0 && mach_valid_fn(a, efid) {
            names.push("_" + m.fn_names.get(efid))
            fids.push(efid)
        }
        efid += 1
    }
}

fn mach_sext32(v: i64) -> i64 {
    let u = v & 0xFFFFFFFF
    if (u & 0x80000000) != 0 { u - 0x100000000 } else { u }
}

fn mach_arm64_pageoff_shift(word: i64) -> i64 {
    // ADD immediate (32-bit 0x11... or 64-bit 0x91...)
    if (word & 0x7FC00000) == 0x11000000 { return 0 }
    // Unsigned-offset LDR/STR (GP or SIMD/FP)
    if (word & 0x3B000000) == 0x39000000 {
        let size = (word >> 30) & 3
        let is_fp = ((word >> 26) & 1) != 0
        let opc_hi = (word >> 23) & 1
        if is_fp && size == 0 && opc_hi != 0 { return 4 } // 128-bit Q register
        return size
    }
    0
}

fn mach_link(
    m: MirMod,
    mut a: MachCode,
    start: MachCode,
    entry_fn: i64,
    init_fn: i64,
    platform: i64,
    export_names: StrVec,
    export_fids: Vec[i64],
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> Bytes {
    let page_shift = if a.x64 { 12 } else { 14 }
    let page_size = 1 << page_shift
    let stub_size = mach_stub_size(a.x64)
    let text_start = mach_text_start(platform)
    if a.code.len() == 0 || (!a.x64 && (a.code.len() & 3) != 0) { return mach_error(mut a, "empty or unaligned code") }
    if !mach_valid_fn(a, entry_fn) || entry_fn >= m.fn_ret_ty.len() {
        return mach_error(mut a, "missing or invalid entry function")
    }
    if init_fn < -1 || (init_fn >= 0 && (!mach_valid_fn(a, init_fn) || init_fn >= m.fn_names.len())) {
        return mach_error(mut a, "missing or invalid runtime initializer")
    }
    let nrel = a.rel_pos.len()
    if a.rel_kind.len() != nrel || a.rel_sym.len() != nrel || a.rel_addend.len() != nrel {
        return mach_error(mut a, "inconsistent relocation table")
    }

    var gexp_map = StrMap.with_capacity(export_names.len() + 8)
    var gi0 = 0
    while gi0 < export_names.len() && gi0 < export_fids.len() {
        gexp_map.insert(export_names.get(gi0), export_fids[gi0])
        gi0 += 1
    }

    // 1. Collect live Grace external calls (DCE can leave dead names in ext_syms).
    var grace_ext_used = Bytes.zeroed(if m.ext_syms.len() > 0 { m.ext_syms.len() } else { 1 })
    var grace_ext_order = Vec[i64].new()
    var seed_undefs = StrVec.new()
    var need_ios_exit = false
    var need_ios_write = false
    var bt_anchor_live = false
    var i = 0
    while i < nrel {
        let mk = mach_kind(a, i)
        if mk == A64_REL_RO {
            if m.bt_anchor_ro_id >= 0 && a.rel_sym[i] == m.bt_anchor_ro_id {
                bt_anchor_live = true
            }
        } else if mk == A64_REL_EXT {
            let id = a.rel_sym[i]
            if id == A64_IOS_EXIT {
                need_ios_exit = true
            } else if id == A64_IOS_WRITE {
                need_ios_write = true
            } else {
                if id < 0 || id >= m.ext_syms.len() { return mach_error(mut a, "invalid external symbol ID") }
                if grace_ext_used[id] == 0 {
                    let name = m.ext_syms.get(id)
                    if str.len(name) == 0 { return mach_error(mut a, "empty external symbol name") }
                    grace_ext_used[id] = 1
                    grace_ext_order.push(id)
                    seed_undefs.push(mach_import(name, a.x64))
                }
            }
        }
        i += 1
    }

    // 2. Resolve static Mach-O `.o` objects and GNU/BSD `ar` `.a` archives.
    let cpu_type = if a.x64 { MACH_CPU_X86_64 } else { MACH_CPU_ARM64 }
    var st = macho_resolve_static_blobs(
        static_data, static_offs, static_lens, seed_undefs, export_names, cpu_type,
    )
    if !st.ok { return mach_error(mut a, "invalid or incompatible Mach-O static object/archive") }

    // 3. Classify external symbols & static relocations into static vs dynamic stubs/GOT/data-binds.
    var dyn_names = StrVec.new()
    var dyn_map = StrMap.with_capacity(32)
    var dyn_need_stub = Vec[i64].new()
    var dyn_need_got = Vec[i64].new()

    var grace_ext_res = Vec[i64].with_capacity(m.ext_syms.len())
    i = 0
    while i < m.ext_syms.len() { grace_ext_res.push(-1); i += 1 }
    var goi = 0
    while goi < grace_ext_order.len() {
        let id = grace_ext_order[goi]
        let sym_nm = mach_import(m.ext_syms.get(id), a.x64)
        if st.def_map.contains(sym_nm) {
            grace_ext_res[id] = -2
        } else if gexp_map.contains(sym_nm) {
            grace_ext_res[id] = -3
        } else {
            let did = mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, sym_nm, true, true)
            grace_ext_res[id] = did
        }
        goi += 1
    }
    let ios_write_did = if need_ios_write {
        mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, "_write", true, true)
    } else { -1 }
    let ios_exit_did = if need_ios_exit {
        mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, "__exit", true, true)
    } else { -1 }

    var local_got_obj = Vec[i64].new()
    var local_got_sym = Vec[i64].new()
    var local_got_map = HashMap.with_capacity(16)
    var rel_local_got = Vec[i64].with_capacity(st.rel_type.len())

    var ori = 0
    while ori < st.rel_type.len() {
        let rtype = st.rel_type[ori]
        let rext = st.rel_extern[ori]
        let fsym = st.rel_sym[ori]
        let rsec = st.rel_sec[ori]
        let defined = if rext == 0 { true } else { mach_obj_sym_defined(st, fsym, gexp_map) }
        var lgot = -1

        if !a.x64 {
            if rtype == ARM64_RELOC_BRANCH26 {
                if !defined {
                    let nm = st.sym_names.get(fsym)
                    if str.len(nm) == 0 { return mach_error(mut a, "empty symbol in ARM64_RELOC_BRANCH26") }
                    let _ = mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, nm, true, true)
                }
            } else if rtype == ARM64_RELOC_GOT_LOAD_PAGE21 || rtype == ARM64_RELOC_GOT_LOAD_PAGEOFF12 ||
                      rtype == ARM64_RELOC_POINTER_TO_GOT
            {
                if !defined {
                    let nm = st.sym_names.get(fsym)
                    if str.len(nm) == 0 { return mach_error(mut a, "empty symbol in ARM64 GOT relocation") }
                    let _ = mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, nm, false, true)
                } else {
                    let key = mach_obj_sym_local_got_key(st, fsym, gexp_map)
                    lgot = local_got_map.get_or(key, -1)
                    if lgot < 0 {
                        lgot = local_got_sym.len()
                        local_got_map.insert(key, lgot)
                        local_got_obj.push(st.rel_obj[ori])
                        local_got_sym.push(fsym)
                    }
                }
            } else if rtype == ARM64_RELOC_UNSIGNED {
                if !defined {
                    let sg = st.sec_seg[rsec]
                    if sg != OBJ_SEG_RO && sg != OBJ_SEG_RW {
                        return mach_error(mut a, "external ARM64_RELOC_UNSIGNED in executable section")
                    }
                    let nm = st.sym_names.get(fsym)
                    if str.len(nm) == 0 { return mach_error(mut a, "empty external symbol in ARM64_RELOC_UNSIGNED") }
                    let _ = mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, nm, false, false)
                }
            } else if rtype == ARM64_RELOC_PAGE21 || rtype == ARM64_RELOC_PAGEOFF12 {
                if !defined {
                    return mach_error(mut a, "undefined non-GOT ARM64 symbol " + st.sym_names.get(fsym))
                }
            } else {
                return mach_error(mut a, "unsupported ARM64 Mach-O relocation type " + str.from_i64(rtype))
            }
        } else {
            if rtype == X86_64_RELOC_BRANCH {
                if !defined {
                    let nm = st.sym_names.get(fsym)
                    if str.len(nm) == 0 { return mach_error(mut a, "empty symbol in X86_64_RELOC_BRANCH") }
                    let _ = mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, nm, true, true)
                }
            } else if rtype == X86_64_RELOC_GOT_LOAD || rtype == X86_64_RELOC_GOT {
                if !defined {
                    let nm = st.sym_names.get(fsym)
                    if str.len(nm) == 0 { return mach_error(mut a, "empty symbol in X86_64 GOT relocation") }
                    let _ = mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, nm, false, true)
                } else {
                    let key = mach_obj_sym_local_got_key(st, fsym, gexp_map)
                    lgot = local_got_map.get_or(key, -1)
                    if lgot < 0 {
                        lgot = local_got_sym.len()
                        local_got_map.insert(key, lgot)
                        local_got_obj.push(st.rel_obj[ori])
                        local_got_sym.push(fsym)
                    }
                }
            } else if rtype == X86_64_RELOC_UNSIGNED {
                if !defined {
                    let sg = st.sec_seg[rsec]
                    if sg != OBJ_SEG_RO && sg != OBJ_SEG_RW {
                        return mach_error(mut a, "external X86_64_RELOC_UNSIGNED in executable section")
                    }
                    let nm = st.sym_names.get(fsym)
                    if str.len(nm) == 0 { return mach_error(mut a, "empty external symbol in X86_64_RELOC_UNSIGNED") }
                    let _ = mach_add_dyn_import(mut dyn_names, mut dyn_map, mut dyn_need_stub, mut dyn_need_got, nm, false, false)
                }
            } else if rtype == X86_64_RELOC_SIGNED || rtype == X86_64_RELOC_SIGNED_1 ||
                      rtype == X86_64_RELOC_SIGNED_2 || rtype == X86_64_RELOC_SIGNED_4
            {
                if !defined {
                    return mach_error(mut a, "undefined non-GOT x86-64 symbol " + st.sym_names.get(fsym))
                }
            } else {
                return mach_error(mut a, "unsupported x86-64 Mach-O relocation type " + str.from_i64(rtype))
            }
        }
        rel_local_got.push(lgot)
        ori += 1
    }

    // Order dynamic imports so:
    //   [0 .. num_stubs)          : stubbed function imports (both __stubs and __got)
    //   [num_stubs .. num_dyn_got): GOT-only dynamic imports (in __got, no stub)
    //   [num_dyn_got .. total_undef): data-bind-only dynamic imports (in symtab only)
    var ordered_undefs = StrVec.new()
    var got_imports = StrVec.new()
    var dyn_stub_idx = Vec[i64].with_capacity(dyn_names.len())
    var dyn_got_idx = Vec[i64].with_capacity(dyn_names.len())
    var di = 0
    while di < dyn_names.len() { dyn_stub_idx.push(-1); dyn_got_idx.push(-1); di += 1 }
    di = 0
    while di < dyn_names.len() {
        if dyn_need_stub[di] != 0 {
            let idx = ordered_undefs.len()
            ordered_undefs.push(dyn_names.get(di))
            got_imports.push(dyn_names.get(di))
            dyn_stub_idx[di] = idx
            dyn_got_idx[di] = idx
        }
        di += 1
    }
    let num_stubs = ordered_undefs.len()
    di = 0
    while di < dyn_names.len() {
        if dyn_need_stub[di] == 0 && dyn_need_got[di] != 0 {
            let idx = ordered_undefs.len()
            ordered_undefs.push(dyn_names.get(di))
            got_imports.push(dyn_names.get(di))
            dyn_got_idx[di] = idx
        }
        di += 1
    }
    let num_dyn_got = got_imports.len()
    di = 0
    while di < dyn_names.len() {
        if dyn_need_stub[di] == 0 && dyn_need_got[di] == 0 {
            ordered_undefs.push(dyn_names.get(di))
        }
        di += 1
    }
    let num_local_got = local_got_sym.len()
    let total_got = num_dyn_got + num_local_got

    let ios_write_slot = if ios_write_did >= 0 { dyn_stub_idx[ios_write_did] } else { 0 }
    let ios_exit_slot = if ios_exit_did >= 0 { dyn_stub_idx[ios_exit_did] } else { 0 }

    // 4. Layout __TEXT (__text + static RX + __stubs), __DATA_CONST (__got + __const + static RO),
    //    and __DATA (__data + static RW + __bss + static BSS/COMMON).
    let body = text_start + start.code.len()
    var text_cur = body + a.code.len()
    var ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            text_cur = mach_align(text_cur, st.sec_align[ssi])
            st.sec_out_off[ssi] = text_cur
            text_cur += st.sec_size[ssi]
        }
        ssi += 1
    }
    let stubs = if a.x64 { text_cur } else { mach_align(text_cur, 4) }
    let got = mach_align(stubs + stub_size * num_stubs, page_size)
    let ro = mach_align(got + total_got * 8, 32)
    // Compact read-only trap symbol table: only when `backtrace: .OnTrap`
    // emitted the dedicated anchor slot and it is live in this image.
    let bt_anchor_off = if bt_anchor_live && m.bt_anchor_ro_id >= 0 && m.bt_anchor_ro_id < m.ro_offs.len() {
        m.ro_offs[m.bt_anchor_ro_id]
    } else { -1 }
    let bt_rodata = if bt_anchor_off >= 0 {
        bt_build_rodata(
            m.rodata, bt_anchor_off, a.fn_offs, m.fn_names,
            MACH_BASE + body, MACH_BASE + body + a.code.len(), MACH_BASE + ro + bt_anchor_off,
        )
    } else { m.rodata }
    var ro_cur = ro + bt_rodata.len()
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RO {
            ro_cur = mach_align(ro_cur, st.sec_align[ssi])
            st.sec_out_off[ssi] = ro_cur
            ro_cur += st.sec_size[ssi]
        }
        ssi += 1
    }
    let const_size = ro_cur - ro
    let has_data_const = total_got > 0 || const_size > 0
    let data = if has_data_const { mach_align(ro_cur, page_size) } else { got }
    if data > 0xffffffff { return mach_error(mut a, "code and constants exceed 4 GiB") }
    let data_seg_idx = if has_data_const { 3 } else { 2 }

    let ng = m.glob_sizes.len()
    if m.glob_init_i64.len() != ng || m.glob_ro_id.len() != ng {
        return mach_error(mut a, "inconsistent global table")
    }
    var globals = Vec[i64].zeroed(ng)
    var end = data
    var data_size = 0
    var tls = 0
    var pass = 0
    while pass < 2 {
        var g = 0
        while g < ng {
            let rid = m.glob_ro_id[g]
            let initialized = rid >= 0 || m.glob_init_i64[g] != 0
            if initialized == (pass == 0) {
                if rid < -1 || (rid >= 0 && !mach_valid_ro(m, rid)) {
                    return mach_error(mut a, "invalid initializer for global " + str.from_i64(g))
                }
                let size = m.glob_sizes[g]
                end = mach_align(end, if size > 8 { 16 } else { 8 })
                if size < 0 || size > 0xffffffff - end { return mach_error(mut a, "invalid global size") }
                globals[g] = end
                end += if size < 8 { 8 } else { size }
            }
            g += 1
        }
        if pass == 0 {
            // Static `.o` RW sections inside __DATA,__data
            ssi = 0
            while ssi < st.sec_seg.len() {
                if st.sec_seg[ssi] == OBJ_SEG_RW {
                    end = mach_align(end, st.sec_align[ssi])
                    st.sec_out_off[ssi] = end
                    end += st.sec_size[ssi]
                }
                ssi += 1
            }
            data_size = end - data
            tls = mach_align(end, 64)
            end = tls + 64
        } else {
            // Static `.o` BSS & COMMON inside __DATA,__bss
            ssi = 0
            while ssi < st.sec_seg.len() {
                if st.sec_seg[ssi] == OBJ_SEG_BSS {
                    end = mach_align(end, st.sec_align[ssi])
                    st.sec_out_off[ssi] = end
                    end += st.sec_size[ssi]
                }
                ssi += 1
            }
            var cmi = 0
            while cmi < st.common_sizes.len() {
                end = mach_align(end, st.common_aligns[cmi])
                st.common_offs[cmi] = end
                end += st.common_sizes[cmi]
                cmi += 1
            }
        }
        pass += 1
    }
    if end > 0xffffffff { return mach_error(mut a, "global addresses exceed 4 GiB") }
    let file_end = mach_align(data + data_size, page_size)
    let vm_end = mach_align(end, page_size)

    // 5. Emit image contents
    var image = Bytes.with_capacity(file_end + page_size)
    mach_pad(mut image, text_start)
    var startup_globals = Vec[i64].new()
    startup_globals.push(tls)
    let start_err = mach_code(
        mut image, start, m, a, body, ro, startup_globals, stubs,
        grace_ext_res, dyn_stub_idx, st, gexp_map, ios_exit_slot, ios_write_slot,
    )
    if str.len(start_err) > 0 { return mach_error(mut a, start_err) }
    let code_err = mach_code(
        mut image, a, m, a, body, ro, globals, stubs,
        grace_ext_res, dyn_stub_idx, st, gexp_map, ios_exit_slot, ios_write_slot,
    )
    if str.len(code_err) > 0 { return mach_error(mut a, code_err) }
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            mach_pad(mut image, st.sec_out_off[ssi])
            image.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
        }
        ssi += 1
    }
    mach_pad(mut image, stubs)
    if !mach_stubs(mut image, got, num_stubs, a.x64) { return mach_error(mut a, "GOT out of range") }
    if has_data_const {
        mach_pad(mut image, ro)
        image.push_bytes(bt_rodata)
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RO {
                mach_pad(mut image, st.sec_out_off[ssi])
                image.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
            }
            ssi += 1
        }
    }
    mach_pad(mut image, file_end)
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RW {
            image.copy_from(st.sec_out_off[ssi], st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
        }
        ssi += 1
    }

    // 6. Populate local GOT slots, Grace initialized globals, and patch static `.o`/`.a` relocations.
    var rebases = Bytes.new()
    var extra_bind_seg = Vec[i64].new()
    var extra_bind_off = Vec[i64].new()
    var extra_bind_sym = StrVec.new()
    var extra_bind_add = Vec[i64].new()

    var lgi = 0
    while lgi < num_local_got {
        let (ok_o, soff) = mach_resolve_obj_sym_off(st, local_got_obj[lgi], local_got_sym[lgi], gexp_map, a, body)
        if !ok_o { return mach_error(mut a, "unresolved local GOT symbol in Mach-O object") }
        let slot_off = got + (num_dyn_got + lgi) * 8
        image.write_u64_le(slot_off, MACH_BASE + soff)
        mach_add_rebase(mut rebases, 2, slot_off - got)
        lgi += 1
    }

    i = 0
    while i < ng {
        let rid = m.glob_ro_id[i]
        if rid >= 0 {
            image.write_u64_le(globals[i], MACH_BASE + ro + m.ro_offs[rid])
            mach_add_rebase(mut rebases, data_seg_idx, globals[i] - data)
        } else if m.glob_init_i64[i] != 0 {
            image.write_u64_le(globals[i], m.glob_init_i64[i])
        }
        i += 1
    }

    ori = 0
    while ori < st.rel_type.len() {
        let obj_id = st.rel_obj[ori]
        let fsec = st.rel_sec[ori]
        let roff = st.rel_off[ori]
        let rext = st.rel_extern[ori]
        let fsym = st.rel_sym[ori]
        let rlen = st.rel_len[ori]
        let rpcrel = st.rel_pcrel[ori]
        let rtype = st.rel_type[ori]
        let addend = st.rel_addend[ori]
        let sub_sym = st.rel_sub_sym[ori]
        let width = 1 << rlen
        if roff < 0 || roff > st.sec_size[fsec] - width {
            return mach_error(mut a, "out-of-bounds Mach-O object relocation offset")
        }
        let patch_off = st.sec_out_off[fsec] + roff
        let sec_seg = st.sec_seg[fsec]

        var is_def = true
        var sym_off: i64 = 0
        if rext != 0 {
            let (ok_o, soff) = mach_resolve_obj_sym_off(st, obj_id, fsym, gexp_map, a, body)
            is_def = ok_o
            sym_off = soff
        } else {
            let tsec = st.obj_sec_start[obj_id] + fsym
            if tsec < 0 || tsec >= st.sec_out_off.len() || st.sec_seg[tsec] == OBJ_SEG_NONE {
                return mach_error(mut a, "invalid section-relative Mach-O relocation")
            }
            sym_off = st.sec_out_off[tsec]
        }

        if !a.x64 {
            if rtype == ARM64_RELOC_BRANCH26 {
                var target_off = sym_off + addend
                if !is_def {
                    let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                    if did < 0 || dyn_stub_idx[did] < 0 { return mach_error(mut a, "missing stub for ARM64_RELOC_BRANCH26") }
                    target_off = stubs + stub_size * dyn_stub_idx[did]
                }
                let delta = target_off - patch_off
                if (delta & 3) != 0 || delta < -134217728 || delta >= 134217728 {
                    return mach_error(mut a, "out-of-range ARM64_RELOC_BRANCH26")
                }
                let word = image.read_u32_le(patch_off)
                image.write_u32_le(patch_off, (word & 0xFC000000) | ((delta >> 2) & 0x3FFFFFF))
            } else if rtype == ARM64_RELOC_PAGE21 {
                let target_off = sym_off + addend
                let pages = ((MACH_BASE + target_off) >> 12) - ((MACH_BASE + patch_off) >> 12)
                if pages < -1048576 || pages >= 1048576 { return mach_error(mut a, "out-of-range ARM64_RELOC_PAGE21") }
                let word = image.read_u32_le(patch_off)
                image.write_u32_le(patch_off, (word & 0x9F00001F) | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5))
            } else if rtype == ARM64_RELOC_PAGEOFF12 {
                let target_off = sym_off + addend
                let word = image.read_u32_le(patch_off)
                let shift = mach_arm64_pageoff_shift(word)
                let imm = ((MACH_BASE + target_off) & 4095) >> shift
                image.write_u32_le(patch_off, (word & 0xFFC003FF) | (imm << 10))
            } else if rtype == ARM64_RELOC_GOT_LOAD_PAGE21 || rtype == ARM64_RELOC_GOT_LOAD_PAGEOFF12 ||
                      rtype == ARM64_RELOC_POINTER_TO_GOT
            {
                var slot_off = 0
                if !is_def {
                    let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                    if did < 0 || dyn_got_idx[did] < 0 { return mach_error(mut a, "missing GOT slot for Mach-O object") }
                    slot_off = got + dyn_got_idx[did] * 8
                } else {
                    let lgot = rel_local_got[ori]
                    if lgot < 0 { return mach_error(mut a, "missing local GOT slot for Mach-O object") }
                    slot_off = got + (num_dyn_got + lgot) * 8
                }
                if rtype == ARM64_RELOC_GOT_LOAD_PAGE21 {
                    let pages = ((MACH_BASE + slot_off) >> 12) - ((MACH_BASE + patch_off) >> 12)
                    if pages < -1048576 || pages >= 1048576 { return mach_error(mut a, "out-of-range ARM64_RELOC_GOT_LOAD_PAGE21") }
                    let word = image.read_u32_le(patch_off)
                    image.write_u32_le(patch_off, (word & 0x9F00001F) | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5))
                } else if rtype == ARM64_RELOC_GOT_LOAD_PAGEOFF12 {
                    let word = image.read_u32_le(patch_off)
                    let imm = ((MACH_BASE + slot_off) & 4095) >> 3
                    image.write_u32_le(patch_off, (word & 0xFFC003FF) | (imm << 10))
                } else {
                    if rpcrel != 0 && rlen == 2 {
                        let d = slot_off - patch_off
                        if d < -2147483648 || d > 2147483647 { return mach_error(mut a, "out-of-range ARM64_RELOC_POINTER_TO_GOT") }
                        image.write_u32_le(patch_off, d)
                    } else if rpcrel == 0 && rlen == 3 {
                        image.write_u64_le(patch_off, MACH_BASE + slot_off)
                        let rseg = if sec_seg == OBJ_SEG_RO { 2 } else { data_seg_idx }
                        let rbase = if sec_seg == OBJ_SEG_RO { got } else { data }
                        mach_add_rebase(mut rebases, rseg, patch_off - rbase)
                    } else {
                        return mach_error(mut a, "unsupported ARM64_RELOC_POINTER_TO_GOT form")
                    }
                }
            } else if rtype == ARM64_RELOC_UNSIGNED {
                let imp = if rlen == 3 { image.read_u64_le(patch_off) } else { mach_sext32(image.read_u32_le(patch_off)) }
                if sub_sym >= 0 {
                    let (ok_sub, sub_off) = mach_resolve_obj_sym_off(st, obj_id, sub_sym, gexp_map, a, body)
                    if !is_def || !ok_sub { return mach_error(mut a, "unresolved ARM64_RELOC_SUBTRACTOR pair") }
                    let val = sym_off - sub_off + imp + addend
                    if rlen == 3 { image.write_u64_le(patch_off, val) }
                    else { image.write_u32_le(patch_off, val) }
                } else if !is_def {
                    if rlen != 3 { return mach_error(mut a, "non-64-bit external ARM64_RELOC_UNSIGNED") }
                    image.write_u64_le(patch_off, 0)
                    let bseg = if sec_seg == OBJ_SEG_RO { 2 } else { data_seg_idx }
                    let bbase = if sec_seg == OBJ_SEG_RO { got } else { data }
                    extra_bind_seg.push(bseg)
                    extra_bind_off.push(patch_off - bbase)
                    extra_bind_sym.push(st.sym_names.get(fsym))
                    extra_bind_add.push(imp + addend)
                } else {
                    if rlen != 3 { return mach_error(mut a, "non-64-bit ARM64_RELOC_UNSIGNED without SUBTRACTOR") }
                    var target_off = sym_off + imp + addend
                    if rext == 0 {
                        let tsec = st.obj_sec_start[obj_id] + fsym
                        target_off = st.sec_out_off[tsec] + (imp - st.sec_orig_addr[tsec]) + addend
                    }
                    image.write_u64_le(patch_off, MACH_BASE + target_off)
                    let rseg = if sec_seg == OBJ_SEG_RO { 2 } else { data_seg_idx }
                    let rbase = if sec_seg == OBJ_SEG_RO { got } else { data }
                    mach_add_rebase(mut rebases, rseg, patch_off - rbase)
                }
            }
        } else {
            // x86-64 Mach-O relocations
            if rtype == X86_64_RELOC_BRANCH {
                let imp = mach_sext32(image.read_u32_le(patch_off))
                var target_off = sym_off + imp
                if !is_def {
                    let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                    if did < 0 || dyn_stub_idx[did] < 0 { return mach_error(mut a, "missing stub for X86_64_RELOC_BRANCH") }
                    target_off = stubs + stub_size * dyn_stub_idx[did]
                }
                let d = target_off - (patch_off + 4)
                if d < -2147483648 || d > 2147483647 { return mach_error(mut a, "out-of-range X86_64_RELOC_BRANCH") }
                image.write_u32_le(patch_off, d)
            } else if rtype == X86_64_RELOC_GOT_LOAD || rtype == X86_64_RELOC_GOT {
                let imp = mach_sext32(image.read_u32_le(patch_off))
                var slot_off = 0
                if !is_def {
                    let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                    if did < 0 || dyn_got_idx[did] < 0 { return mach_error(mut a, "missing GOT slot for x86-64 Mach-O") }
                    slot_off = got + dyn_got_idx[did] * 8
                } else {
                    let lgot = rel_local_got[ori]
                    if lgot < 0 { return mach_error(mut a, "missing local GOT slot for x86-64 Mach-O") }
                    slot_off = got + (num_dyn_got + lgot) * 8
                }
                let d = (slot_off + imp) - (patch_off + 4)
                if d < -2147483648 || d > 2147483647 { return mach_error(mut a, "out-of-range X86_64_RELOC_GOT") }
                image.write_u32_le(patch_off, d)
            } else if rtype == X86_64_RELOC_SIGNED || rtype == X86_64_RELOC_SIGNED_1 ||
                      rtype == X86_64_RELOC_SIGNED_2 || rtype == X86_64_RELOC_SIGNED_4
            {
                let imp = mach_sext32(image.read_u32_le(patch_off))
                let adj = if rtype == X86_64_RELOC_SIGNED_1 { 1 }
                    else if rtype == X86_64_RELOC_SIGNED_2 { 2 }
                    else if rtype == X86_64_RELOC_SIGNED_4 { 4 }
                    else { 0 }
                var target_off = sym_off + imp
                if rext == 0 {
                    let tsec = st.obj_sec_start[obj_id] + fsym
                    // For non-extern PC-relative reloc, section bytes hold target_orig_va - (patch_orig_va + 4 + adj)
                    let orig_target = st.sec_orig_addr[fsec] + roff + 4 + adj + imp
                    target_off = st.sec_out_off[tsec] + (orig_target - st.sec_orig_addr[tsec])
                }
                let d = target_off - (patch_off + 4 + adj)
                if d < -2147483648 || d > 2147483647 { return mach_error(mut a, "out-of-range X86_64_RELOC_SIGNED") }
                image.write_u32_le(patch_off, d)
            } else if rtype == X86_64_RELOC_UNSIGNED {
                let imp = if rlen == 3 { image.read_u64_le(patch_off) } else { mach_sext32(image.read_u32_le(patch_off)) }
                if sub_sym >= 0 {
                    let (ok_sub, sub_off) = mach_resolve_obj_sym_off(st, obj_id, sub_sym, gexp_map, a, body)
                    if !is_def || !ok_sub { return mach_error(mut a, "unresolved X86_64_RELOC_SUBTRACTOR pair") }
                    let val = sym_off - sub_off + imp
                    if rlen == 3 { image.write_u64_le(patch_off, val) }
                    else { image.write_u32_le(patch_off, val) }
                } else if !is_def {
                    if rlen != 3 { return mach_error(mut a, "non-64-bit external X86_64_RELOC_UNSIGNED") }
                    image.write_u64_le(patch_off, 0)
                    let bseg = if sec_seg == OBJ_SEG_RO { 2 } else { data_seg_idx }
                    let bbase = if sec_seg == OBJ_SEG_RO { got } else { data }
                    extra_bind_seg.push(bseg)
                    extra_bind_off.push(patch_off - bbase)
                    extra_bind_sym.push(st.sym_names.get(fsym))
                    extra_bind_add.push(imp)
                } else {
                    if rlen != 3 { return mach_error(mut a, "non-64-bit X86_64_RELOC_UNSIGNED") }
                    var target_off = sym_off + imp
                    if rext == 0 {
                        let tsec = st.obj_sec_start[obj_id] + fsym
                        target_off = st.sec_out_off[tsec] + (imp - st.sec_orig_addr[tsec])
                    }
                    image.write_u64_le(patch_off, MACH_BASE + target_off)
                    let rseg = if sec_seg == OBJ_SEG_RO { 2 } else { data_seg_idx }
                    let rbase = if sec_seg == OBJ_SEG_RO { got } else { data }
                    mach_add_rebase(mut rebases, rseg, patch_off - rbase)
                }
            }
        }
        ori += 1
    }

    if rebases.len() != 0 {
        rebases.push(0)
        mach_pad(mut rebases, mach_align(rebases.len(), 8))
    }

    let extra_dylibs = mach_collect_extra_dylibs(m.link_libs)

    var hdr = Bytes.with_capacity(MACH_START)
    hdr.push_u32_le(0xfeedfacf)
    hdr.push_u32_le(cpu_type)
    hdr.push_u32_le(if a.x64 { 3 } else { 0 }) // CPU_SUBTYPE_X86_64_ALL / ARM64_ALL
    hdr.push_u32_le(2) // MH_EXECUTE
    hdr.push_u64_le(0) // ncmds and sizeofcmds
    hdr.push_u32_le(if extra_dylibs.len() > 0 { 0x200005 } else { 0x200085 }) // MH_PIE | [MH_TWOLEVEL |] MH_DYLDLINK | MH_NOUNDEFS
    hdr.push_u32_le(0)
    mach_segment(mut hdr, "__PAGEZERO", 0, MACH_BASE, 0, 0, 0, 0, 0)
    mach_segment(mut hdr, "__TEXT", MACH_BASE, got, 0, got, 5, if num_stubs > 0 { 2 } else { 1 }, 0)
    mach_section(mut hdr, "__TEXT", "__text", text_start, stubs - text_start, 4, 0x80000400, 0, 0)
    if num_stubs > 0 {
        mach_section(mut hdr, "__TEXT", "__stubs", stubs, num_stubs * stub_size, if a.x64 { 0 } else { 2 }, 0x80000408, 0, stub_size)
    }
    if has_data_const {
        // SG_READ_ONLY tells dyld to protect this segment after binding.
        let count = (if total_got > 0 { 1 } else { 0 }) + (if const_size > 0 { 1 } else { 0 })
        mach_segment(mut hdr, "__DATA_CONST", MACH_BASE + got, data - got, got, data - got, 3, count, 0x10)
        if total_got > 0 { mach_section(mut hdr, "__DATA_CONST", "__got", got, total_got * 8, 3, 6, num_stubs, 0) }
        if const_size > 0 { mach_section(mut hdr, "__DATA_CONST", "__const", ro, const_size, 5, 0, 0, 0) }
    }
    let sections = if data_size > 0 { 2 } else { 1 }
    mach_segment(mut hdr, "__DATA", MACH_BASE + data, vm_end - data, data, file_end - data, 3, sections, 0)
    if data_size > 0 { mach_section(mut hdr, "__DATA", "__data", data, data_size, 4, 0, 0, 0) }
    mach_section(mut hdr, "__DATA", "__bss", tls, end - tls, 6, 1, 0, 0)
    let err = mach_linkedit(
        mut hdr, mut image, got_imports, ordered_undefs, num_stubs, num_local_got,
        extra_bind_seg, extra_bind_off, extra_bind_sym, extra_bind_add,
        extra_dylibs, rebases, MACH_BASE + vm_end, got, page_shift, platform, text_start,
    )
    if str.len(err) > 0 { return mach_error(mut a, err) }
    image
}

/// Resolve local labels and link a copy of the selected code for `platform`.
/// Returns an empty buffer with a diagnostic in a.error on failure.
pub fn macho_link_bytes_for(m: MirMod, mut a: Arm64Asm, entry_fn: i64, init_fn: i64, platform: i64) -> Bytes {
    macho_link_bytes_for_link(
        m, mut a, entry_fn, init_fn, platform,
        StrVec.new(), Vec.new(), Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn macho_link_bytes_for_link(
    m: MirMod,
    mut a: Arm64Asm,
    entry_fn: i64,
    init_fn: i64,
    platform: i64,
    export_names: StrVec,
    export_fids: Vec[i64],
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> Bytes {
    if !a64_fix_labels(mut a) { return Bytes.new() }
    let returns_void = entry_fn >= 0 && entry_fn < m.fn_ret_ty.len() && m.fn_ret_ty[entry_fn] == MT_VOID
    let start = mach_arm64_start(entry_fn, init_fn, returns_void)
    var code = mach_arm64(a)
    let image = mach_link(
        m, mut code, mach_arm64(start), entry_fn, init_fn, platform,
        export_names, export_fids, static_data, static_offs, static_lens,
    )
    a.error = code.error
    image
}

/// Resolve local labels and link a copy of the selected code for macOS. Returns an empty
/// buffer with a diagnostic in a.error on failure. An init_fn of -1 omits
/// the runtime initialization call.
pub fn macho_link_bytes(m: MirMod, mut a: Arm64Asm, entry_fn: i64, init_fn: i64) -> Bytes {
    macho_link_bytes_for(m, mut a, entry_fn, init_fn, MACH_PLATFORM_MACOS)
}

/// Link x64 code with the same PIE, dyld and signing machinery as ARM64.
pub fn macho_x64_link_bytes(m: MirMod, mut a: X64Asm, entry_fn: i64, init_fn: i64) -> Bytes {
    macho_x64_link_bytes_link(
        m, mut a, entry_fn, init_fn,
        StrVec.new(), Vec.new(), Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn macho_x64_link_bytes_link(
    m: MirMod,
    mut a: X64Asm,
    entry_fn: i64,
    init_fn: i64,
    export_names: StrVec,
    export_fids: Vec[i64],
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> Bytes {
    if str.len(a.error) != 0 { return Bytes.new() }
    x64_patch_labels(mut a)
    if a.fix_pos.len() != 0 || a.fix_lbl.len() != 0 || a.fix_is_rel8.len() != 0 {
        a.error = "unbound or out-of-range x64 branch"
        return Bytes.new()
    }
    let returns_void = entry_fn >= 0 && entry_fn < m.fn_ret_ty.len() && m.fn_ret_ty[entry_fn] == MT_VOID
    let start = mach_x64_start(entry_fn, init_fn, returns_void)
    var code = mach_x64(a)
    let image = mach_link(
        m, mut code, mach_x64(start), entry_fn, init_fn, MACH_PLATFORM_MACOS,
        export_names, export_fids, static_data, static_offs, static_lens,
    )
    a.error = code.error
    image
}

/// Select Darwin ARM64 instructions from sharded MIR in parallel for `platform`, link, sign, and write an executable.
pub fn macho_codegen_shards_module_for(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    platform: i64,
) -> i64 with fs.Write {
    macho_codegen_shards_module_for_link(
        m, shards, fids, starts, lens, Vec.new(), entry_fn, init_fn, out_path, platform,
        Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn macho_codegen_shards_module_for_link(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    owner: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    platform: i64,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = arm64_new()
    a.ios = platform != MACH_PLATFORM_MACOS
    a.darwin_tls_fn = a64_find_darwin_tls_fn(m)
    a.entry_fn = entry_fn
    if !arm64_codegen_from_shards(mut a, shards, fids, starts, lens, m.fn_entry_bb.len(), true, false) {
        io.eprintln("error: Darwin ARM64 code generation failed: " + a.error)
        return 0
    }
    var exp_names = StrVec.new()
    var exp_fids = Vec[i64].new()
    if static_offs.len() > 0 {
        let mc = mach_arm64(a)
        mach_collect_exports_shards(m, shards, owner, mc, mut exp_names, mut exp_fids)
    }
    let image = macho_link_bytes_for_link(
        m, mut a, entry_fn, init_fn, platform,
        exp_names, exp_fids, static_data, static_offs, static_lens,
    )
    if image.len() == 0 {
        io.eprintln("error: ARM64 Mach-O: " + a.error)
        return 0
    }
    mach_write(image, out_path)
}

/// Select Darwin ARM64 instructions from sharded MIR in parallel, link, sign, and write a macOS executable.
pub fn macho_codegen_shards_module(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str
) -> i64 with fs.Write {
    macho_codegen_shards_module_for(m, shards, fids, starts, lens, entry_fn, init_fn, out_path, MACH_PLATFORM_MACOS)
}

/// Select Darwin ARM64 instructions for `platform`, link, sign, and write an executable.
/// Returns the file size in bytes on success, or zero after a diagnostic.
pub fn macho_codegen_module_for(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str, platform: i64) -> i64 with fs.Write {
    macho_codegen_module_for_link(m, entry_fn, init_fn, out_path, platform, Bytes.new(), Vec.new(), Vec.new())
}

pub fn macho_codegen_module_for_link(
    m: MirMod,
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    platform: i64,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = arm64_new()
    a.ios = platform != MACH_PLATFORM_MACOS
    a.darwin_tls_fn = a64_find_darwin_tls_fn(m)
    a.entry_fn = entry_fn
    if !arm64_codegen(mut a, m, true) {
        io.eprintln("error: Darwin ARM64 code generation failed: " + a.error)
        return 0
    }
    var exp_names = StrVec.new()
    var exp_fids = Vec[i64].new()
    if static_offs.len() > 0 {
        let mc = mach_arm64(a)
        mach_collect_exports_mod(m, mc, mut exp_names, mut exp_fids)
    }
    let image = macho_link_bytes_for_link(
        m, mut a, entry_fn, init_fn, platform,
        exp_names, exp_fids, static_data, static_offs, static_lens,
    )
    if image.len() == 0 {
        io.eprintln("error: ARM64 Mach-O: " + a.error)
        return 0
    }
    mach_write(image, out_path)
}

/// Select Darwin ARM64 instructions, link, sign, and write a macOS executable.
/// Returns the file size in bytes on success, or zero after a diagnostic.
pub fn macho_codegen_module(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str) -> i64 with fs.Write {
    macho_codegen_module_for(m, entry_fn, init_fn, out_path, MACH_PLATFORM_MACOS)
}

/// Select Darwin x64 instructions, link, sign, and write an executable.
pub fn macho_x64_codegen_module(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str) -> i64 with fs.Write {
    macho_x64_codegen_module_link(m, entry_fn, init_fn, out_path, Bytes.new(), Vec.new(), Vec.new())
}

pub fn macho_x64_codegen_module_link(
    m: MirMod,
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = x64_codegen_to_asm_darwin(m)
    var exp_names = StrVec.new()
    var exp_fids = Vec[i64].new()
    if static_offs.len() > 0 {
        let mc = mach_x64(a)
        mach_collect_exports_mod(m, mc, mut exp_names, mut exp_fids)
    }
    let image = macho_x64_link_bytes_link(
        m, mut a, entry_fn, init_fn,
        exp_names, exp_fids, static_data, static_offs, static_lens,
    )
    if image.len() == 0 {
        io.eprintln("error: x64 Mach-O: " + a.error)
        return 0
    }
    mach_write(image, out_path)
}

fn mach_write(image: Bytes, out_path: str) -> i64 with fs.Write {
    let dir = fs.path_parent(out_path)
    if str.len(dir) > 0 && !fs.mkdir_all(dir) {
        io.eprintln("error: cannot create output directory " + dir)
        return 0
    }
    if !fs.write_bytes(out_path, image) {
        io.eprintln("error: cannot write Mach-O image " + out_path)
        return 0
    }
    if !fs.chmod_exec(out_path) {
        io.eprintln("error: cannot mark Mach-O image executable " + out_path)
        return 0
    }
    image.len()
}
