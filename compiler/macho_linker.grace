// Direct ARM64 and x86-64 Mach-O executable writer. The only dynamic dependency is
// libSystem. All code references are PC-relative. dyld binds the GOT eagerly
// and slides initialized pointers in __DATA before calling LC_MAIN.

use std.crypto_pure
use std.fs
use std.io
use std.str
use compiler.mir.*
use compiler.arm64_enc.*
use compiler.arm64_isel.*
use compiler.x64_enc.*
use compiler.x64_isel.{x64_codegen_to_asm_darwin}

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

fn mach_code(
    mut image: Bytes, part: MachCode, m: MirMod, a: MachCode, body: i64,
    ro: i64, globals: Vec[i64], stubs: i64, slots: Vec[i64],
    ios_exit_slot: i64, ios_write_slot: i64,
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
            // External IDs were checked when collecting imports.
            let slot = if id == A64_IOS_EXIT { ios_exit_slot }
                else if id == A64_IOS_WRITE { ios_write_slot }
                else { slots[id] }
            target = stubs + mach_stub_size(a.x64) * (slot - 1)
        } else {
            return "unsupported Mach-O relocation kind " + str.from_i64(part.rel_kind[i])
        }
        let pos = off + p
        let addend = part.rel_addend[i]
        if a.x64 {
            if !mach_x64_site(part.code, p, kind) { return "invalid x64 relocation site" }
            // rel_pos identifies the displacement itself. RIP points just
            // past it. Validate before adding so extreme addends cannot wrap.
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
// first in __DATA_CONST (segment 2). DO_BIND advances by one pointer.
fn mach_bind(mut image: Bytes, imports: StrVec, flat_lookup: bool) {
    if imports.len() == 0 { return }
    // Ordinal 1 (libSystem) for default builds; BIND_SPECIAL_DYLIB_FLAT_LOOKUP (-2) when extra dylibs are linked.
    image.push(if flat_lookup { 0x3e } else { 0x11 })
    image.push(0x51) // BIND_TYPE_POINTER
    image.push(0x72) // SET_SEGMENT_AND_OFFSET_ULEB
    image.push(0)
    var i = 0
    while i < imports.len() {
        image.push(0x40) // SET_SYMBOL_TRAILING_FLAGS_IMM
        image.push_str(imports.get(i))
        image.push(0)
        image.push(0x90) // DO_BIND
        i += 1
    }
    image.push(0) // DONE
    mach_pad(mut image, mach_align(image.len(), 8))
}

// Include the local entry symbol plus undefined imports. Both __stubs and
// __got refer to these nlist_64 records through the indirect symbol table.
fn mach_symbols(mut hdr: Bytes, mut image: Bytes, imports: StrVec, flat_lookup: bool, text_start: i64) {
    let n = imports.len()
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
        strings.push_str(imports.get(i))
        strings.push(0)
        i += 1
    }
    let indirect = image.len()
    i = 0
    while i < 2 * n {
        image.push_u32_le(1 + (i % n))
        i += 1
    }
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
    hdr.push_u32_le(if n == 0 { 0 } else { indirect })
    hdr.push_u32_le(2 * n)
    mach_pad(mut hdr, hdr.len() + 16) // no external or local relocation tables
}

fn mach_normalize_lib(name: str) -> str {
    if str.contains(name, "/") || str.contains(name, ".dylib") || str.contains(name, ".framework") { return str.concat(name, "") }
    // Linux versioned shared objects (e.g. `libm.so.6`) have no versioned
    // `.dylib` on Darwin; map the stem to the system dylib (`libm.dylib`).
    let dot_so = str.find(name, ".so.")
    if dot_so > 0 {
        let stem = str.slice(name, 0, dot_so)
        if str.starts_with(stem, "lib") { return str.concat(stem, ".dylib") }
        return str.concat("lib", str.concat(stem, ".dylib"))
    }
    if str.starts_with(name, "lib") { return str.concat(name, ".dylib") }
    str.concat("lib", str.concat(name, ".dylib"))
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

fn mach_loader(mut hdr: Bytes, link_libs: StrVec, platform: i64, text_start: i64, text_size: i64) -> i64 {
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
    while li < link_libs.len() {
        let dl = mach_normalize_lib(link_libs.get(li))
        if !str.eq(dl, "/usr/lib/libSystem.B.dylib") {
            mach_emit_dylib(mut hdr, dl)
        }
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
    var hashes = Bytes.with_capacity(32 * count)
    var off = 0
    while off < limit {
        let len = if limit - off < page_size { limit - off } else { page_size }
        let page = image.slice_copy(off, len)
        let digest = crypto_pure.sha256_raw(page)
        hashes.push_bytes(digest)
        off += page_size
    }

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
    mut hdr: Bytes, mut image: Bytes, imports: StrVec, link_libs: StrVec, rebases: Bytes,
    vmaddr: i64, text_size: i64, page_shift: i64, platform: i64, text_start: i64,
) -> str {
    let flat_lookup = link_libs.len() > 0
    let page_size = 1 << page_shift
    let off = image.len()
    let segment = hdr.len()
    mach_segment(mut hdr, "__LINKEDIT", vmaddr, 0, off, 0, 1, 0, 0)
    image.push_bytes(rebases)
    let bind = image.len()
    mach_bind(mut image, imports, flat_lookup)
    mach_cmd(mut hdr, 0x80000022, 48) // LC_DYLD_INFO_ONLY
    hdr.push_u32_le(if rebases.len() == 0 { 0 } else { off })
    hdr.push_u32_le(rebases.len())
    hdr.push_u32_le(if imports.len() == 0 { 0 } else { bind })
    hdr.push_u32_le(image.len() - bind)
    mach_pad(mut hdr, hdr.len() + 24) // no weak binds, lazy binds or exports
    mach_symbols(mut hdr, mut image, imports, flat_lookup, text_start)
    let uuid = mach_loader(mut hdr, link_libs, platform, text_start, text_size)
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

fn mach_intern_import(mut imports: StrVec, sym: str) -> i64 {
    var i = 0
    while i < imports.len() {
        if str.eq(imports.get(i), sym) { return i + 1 }
        i += 1
    }
    imports.push(sym)
    imports.len()
}

fn mach_link(m: MirMod, mut a: MachCode, start: MachCode, entry_fn: i64, init_fn: i64, platform: i64) -> Bytes {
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
    // A declaration eliminated by optimization must not force a dyld bind.
    // Each live symbol gets exactly one stub and one pointer, in use order.
    var slots = Vec[i64].zeroed(m.ext_syms.len())
    var imports = StrVec.new()
    var need_ios_exit = false
    var need_ios_write = false
    var i = 0
    while i < nrel {
        if mach_kind(a, i) == A64_REL_EXT {
            let id = a.rel_sym[i]
            if id == A64_IOS_EXIT {
                need_ios_exit = true
            } else if id == A64_IOS_WRITE {
                need_ios_write = true
            } else {
                if id < 0 || id >= slots.len() { return mach_error(mut a, "invalid external symbol ID") }
                if slots[id] == 0 {
                    let name = m.ext_syms.get(id)
                    if str.len(name) == 0 { return mach_error(mut a, "empty external symbol name") }
                    imports.push(mach_import(name, a.x64))
                    slots[id] = imports.len()
                }
            }
        }
        i += 1
    }
    let ios_write_slot = if need_ios_write { mach_intern_import(mut imports, "_write") } else { 0 }
    let ios_exit_slot = if need_ios_exit { mach_intern_import(mut imports, "__exit") } else { 0 }
    let n = imports.len()
    let body = text_start + start.code.len()
    let stubs = body + a.code.len()
    let got = mach_align(stubs + stub_size * n, page_size)
    let ro = mach_align(got + n * 8, 32)
    let data = mach_align(ro + m.rodata.len(), page_size)
    if data > 0xffffffff { return mach_error(mut a, "code and constants exceed 4 GiB") }

    // File offsets equal VM offsets from MACH_BASE until the zero-fill tail
    // of __DATA. Keep large zero-initialized objects out of the file entirely.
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
            data_size = end - data
            tls = mach_align(end, 64)
            end = tls + 64
        }
        pass += 1
    }
    if end > 0xffffffff { return mach_error(mut a, "global addresses exceed 4 GiB") }
    let file_end = mach_align(data + data_size, page_size)
    let vm_end = mach_align(end, page_size)
    var image = Bytes.with_capacity(file_end + page_size)
    mach_pad(mut image, text_start)
    var startup_globals = Vec[i64].new()
    startup_globals.push(tls)
    let start_err = mach_code(mut image, start, m, a, body, ro, startup_globals, stubs, slots, ios_exit_slot, ios_write_slot)
    if str.len(start_err) > 0 { return mach_error(mut a, start_err) }
    let code_err = mach_code(mut image, a, m, a, body, ro, globals, stubs, slots, ios_exit_slot, ios_write_slot)
    if str.len(code_err) > 0 { return mach_error(mut a, code_err) }
    if !mach_stubs(mut image, got, n, a.x64) { return mach_error(mut a, "GOT out of range") }
    mach_pad(mut image, ro)
    image.push_bytes(m.rodata)
    mach_pad(mut image, file_end)
    var rebases = Bytes.new()
    i = 0
    while i < ng {
        let rid = m.glob_ro_id[i]
        if rid >= 0 {
            image.write_u64_le(globals[i], MACH_BASE + ro + m.ro_offs[rid])
            if rebases.len() == 0 { rebases.push(0x11) } // REBASE_TYPE_POINTER
            // A rodata initializer always implies __DATA_CONST is present.
            rebases.push(0x23) // SET_SEGMENT_AND_OFFSET_ULEB, segment 3 (__DATA)
            mach_uleb(mut rebases, globals[i] - data)
            rebases.push(0x51) // DO_REBASE_IMM_TIMES, once
        } else if m.glob_init_i64[i] != 0 {
            image.write_u64_le(globals[i], m.glob_init_i64[i])
        }
        i += 1
    }
    if rebases.len() != 0 {
        rebases.push(0)
        mach_pad(mut rebases, mach_align(rebases.len(), 8))
    }

    var hdr = Bytes.with_capacity(MACH_START)
    hdr.push_u32_le(0xfeedfacf)
    hdr.push_u32_le(if a.x64 { 0x01000007 } else { 0x0100000c }) // CPU_TYPE_X86_64 / ARM64
    hdr.push_u32_le(if a.x64 { 3 } else { 0 }) // CPU_SUBTYPE_X86_64_ALL / ARM64_ALL
    hdr.push_u32_le(2) // MH_EXECUTE
    hdr.push_u64_le(0) // ncmds and sizeofcmds
    hdr.push_u32_le(if m.link_libs.len() > 0 { 0x200005 } else { 0x200085 }) // MH_PIE | [MH_TWOLEVEL |] MH_DYLDLINK | MH_NOUNDEFS
    hdr.push_u32_le(0)
    mach_segment(mut hdr, "__PAGEZERO", 0, MACH_BASE, 0, 0, 0, 0, 0)
    mach_segment(mut hdr, "__TEXT", MACH_BASE, got, 0, got, 5, if n > 0 { 2 } else { 1 }, 0)
    mach_section(mut hdr, "__TEXT", "__text", text_start, stubs - text_start, 4, 0x80000400, 0, 0)
    if n > 0 {
        mach_section(mut hdr, "__TEXT", "__stubs", stubs, n * stub_size, if a.x64 { 0 } else { 2 }, 0x80000408, 0, stub_size)
    }
    if data > got {
        // SG_READ_ONLY tells dyld to protect this segment after binding.
        let count = if n > 0 && m.rodata.len() > 0 { 2 } else { 1 }
        mach_segment(mut hdr, "__DATA_CONST", MACH_BASE + got, data - got, got, data - got, 3, count, 0x10)
        if n > 0 { mach_section(mut hdr, "__DATA_CONST", "__got", got, n * 8, 3, 6, n, 0) }
        if m.rodata.len() > 0 { mach_section(mut hdr, "__DATA_CONST", "__const", ro, m.rodata.len(), 5, 0, 0, 0) }
    }
    let sections = if data_size > 0 { 2 } else { 1 }
    mach_segment(mut hdr, "__DATA", MACH_BASE + data, vm_end - data, data, file_end - data, 3, sections, 0)
    if data_size > 0 { mach_section(mut hdr, "__DATA", "__data", data, data_size, 4, 0, 0, 0) }
    mach_section(mut hdr, "__DATA", "__bss", tls, end - tls, 6, 1, 0, 0)
    let err = mach_linkedit(mut hdr, mut image, imports, m.link_libs, rebases, MACH_BASE + vm_end, got, page_shift, platform, text_start)
    if str.len(err) > 0 { return mach_error(mut a, err) }
    image
}

/// Resolve local labels and link a copy of the selected code for `platform`.
/// Returns an empty buffer with a diagnostic in a.error on failure.
pub fn macho_link_bytes_for(m: MirMod, mut a: Arm64Asm, entry_fn: i64, init_fn: i64, platform: i64) -> Bytes {
    if !a64_fix_labels(mut a) { return Bytes.new() }
    let returns_void = entry_fn >= 0 && entry_fn < m.fn_ret_ty.len() && m.fn_ret_ty[entry_fn] == MT_VOID
    let start = mach_arm64_start(entry_fn, init_fn, returns_void)
    var code = mach_arm64(a)
    let image = mach_link(m, mut code, mach_arm64(start), entry_fn, init_fn, platform)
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
    if str.len(a.error) != 0 { return Bytes.new() }
    x64_patch_labels(mut a)
    if a.fix_pos.len() != 0 || a.fix_lbl.len() != 0 || a.fix_is_rel8.len() != 0 {
        a.error = "unbound or out-of-range x64 branch"
        return Bytes.new()
    }
    let returns_void = entry_fn >= 0 && entry_fn < m.fn_ret_ty.len() && m.fn_ret_ty[entry_fn] == MT_VOID
    let start = mach_x64_start(entry_fn, init_fn, returns_void)
    var code = mach_x64(a)
    let image = mach_link(m, mut code, mach_x64(start), entry_fn, init_fn, MACH_PLATFORM_MACOS)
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
    var a = arm64_new()
    a.ios = platform != MACH_PLATFORM_MACOS
    if !arm64_codegen_from_shards(mut a, shards, fids, starts, lens, m.fn_entry_bb.len(), true, false) {
        io.eprintln("error: Darwin ARM64 code generation failed: " + a.error)
        return 0
    }
    let image = macho_link_bytes_for(m, mut a, entry_fn, init_fn, platform)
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
    var a = arm64_new()
    a.ios = platform != MACH_PLATFORM_MACOS
    if !arm64_codegen(mut a, m, true) {
        io.eprintln("error: Darwin ARM64 code generation failed: " + a.error)
        return 0
    }
    let image = macho_link_bytes_for(m, mut a, entry_fn, init_fn, platform)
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
    var a = x64_codegen_to_asm_darwin(m)
    let image = macho_x64_link_bytes(m, mut a, entry_fn, init_fn)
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
