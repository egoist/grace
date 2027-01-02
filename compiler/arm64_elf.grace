// Linux AArch64 ELF64. Only live external calls require a dynamic loader.
// All local addresses are resolved here, including the two calls in _start.
// Supports direct ELF-64 AArch64 `.o` object and GNU `ar` `.a` archive linking.
use std.collections.{StrMap, HashMap}
use std.fs
use std.io
use std.str
use compiler.mir.*
use compiler.arm64_enc.*
use compiler.arm64_isel.*
use compiler.elf_obj.*

const BASE: i64 = 0x400000
// Separate permissions even on Linux kernels with 16 KiB or 64 KiB pages.
const PAGE: i64 = 65536
const PLT_HEADER: i64 = 32
const PLT_ENTRY: i64 = 16
const PLT_ENTRY_ANDROID: i64 = 12

fn align_up(n: i64, alignment: i64) -> i64 {
    if alignment <= 1 { return n }
    (n + alignment - 1) & -alignment
}

fn pad_to(mut elf: Bytes, end: i64) {
    if end > elf.len() { elf.push_bytes(Bytes.zeroed(end - elf.len())) }
}

fn next_vdelta(base: i64, prev_last_vpage: i64, prev_vdelta: i64, seg_off: i64) -> i64 {
    let cand_vpage = (base + seg_off + prev_vdelta) & -PAGE
    if cand_vpage <= prev_last_vpage { return prev_vdelta + PAGE }
    prev_vdelta
}

fn segment(mut elf: Bytes, kind: i64, flags: i64, off: i64, vaddr: i64, filesz: i64, memsz: i64, alignment: i64) {
    elf.push_u32_le(kind)
    elf.push_u32_le(flags)
    elf.push_u64_le(off)
    elf.push_u64_le(vaddr)
    elf.push_u64_le(vaddr)
    elf.push_u64_le(filesz)
    elf.push_u64_le(memsz)
    elf.push_u64_le(alignment)
}

fn header(mut elf: Bytes, e_type: i64, entry: i64, phnum: i64) {
    elf.push_u32_le(0x464C457F) // ELF magic
    elf.push_u32_le(0x00010102) // ELFCLASS64, little endian, version 1, SysV
    elf.push_u64_le(0)
    elf.push_u16_le(e_type)     // ET_EXEC (2) or ET_DYN (3)
    elf.push_u16_le(183)        // EM_AARCH64
    elf.push_u32_le(1)
    elf.push_u64_le(entry)
    elf.push_u64_le(64)         // e_phoff
    elf.push_u64_le(0)          // e_shoff
    elf.push_u32_le(0)          // e_flags
    elf.push_u16_le(64)         // e_ehsize
    elf.push_u16_le(56)         // e_phentsize
    elf.push_u16_le(phnum)
    pad_to(mut elf, 64)
}

// x19 holds the kernel's initial SP across init, which can clobber x0..x3.
fn startup_args(mut s: Arm64Asm, dynamic: bool) {
    a64_mem(mut s, false, MW_I64, 0, 19, 0) // argc
    a64_addr(mut s, 1, 19, 8)              // argv
    a64_addr(mut s, 2, 19, 16)
    a64_emit(mut s, 0x8B000C42)            // envp = x2 + (argc << 3)
    a64_addr(mut s, 3, 31, 0)              // TLS at SP
    if dynamic {
        // The loader owns TPIDR_EL0. The executable's first TLS word follows
        // the 16-byte AArch64 thread control block on both glibc and musl.
        a64_emit(mut s, 0xD53BD051)        // mrs x17, tpidr_el0
        a64_mem(mut s, true, MW_I64, 3, 17, 16)
    } else {
        a64_emit(mut s, 0xD51BD043)        // msr tpidr_el0, x3
    }
}

fn startup(entry_fn: i64, init_fn: i64, returns_void: bool, dynamic: bool) -> Arm64Asm {
    var s = arm64_new()
    a64_mov(mut s, 29, 31)                 // terminate the frame chain
    a64_addr(mut s, 19, 31, 0)
    a64_addr(mut s, 3, 31, -128)
    a64_emit(mut s, 0x927AE463)            // and x3, x3, #-64
    a64_addr(mut s, 31, 3, 0)              // reserve TLS above all call frames
    // A module without a runtime initializer also gets clean TLS.
    var i = 0
    while i < 8 {
        a64_emit(mut s, 0xA9007FFF | (i << 16)) // stp xzr, xzr, [sp, #16*i]
        i += 1
    }
    if init_fn >= 0 {
        startup_args(mut s, dynamic)
        a64_call(mut s, init_fn, false, false)
    }
    startup_args(mut s, dynamic)
    a64_call(mut s, entry_fn, false, false)
    if returns_void { a64_mov_imm(mut s, 0, 0) }
    a64_mov_imm(mut s, 8, 94)              // SYS_exit_group(x0)
    a64_emit(mut s, 0xD4000001)            // svc #0
    a64_emit(mut s, 0xD4200000)            // brk #0
    s
}

// Android PIE startup keeps Grace TLS in x28 so Bionic's tpidr_el0 is untouched.
// Static PIEs with initialized rodata pointers self-relocate .data before init.
fn startup_android(
    entry_fn: i64, init_fn: i64, returns_void: bool, static_rel_count: i64,
    mut bias_pos: i64, mut reltab_pos: i64,
) -> Arm64Asm {
    var s = arm64_new()
    a64_mov(mut s, 29, 31)                 // terminate the frame chain
    a64_addr(mut s, 19, 31, 0)             // save kernel initial SP
    a64_addr(mut s, 3, 31, -128)
    a64_emit(mut s, 0x927AE463)            // and x3, x3, #-64
    a64_addr(mut s, 31, 3, 0)              // reserve aligned TLS above all call frames
    var i = 0
    while i < 8 {
        a64_emit(mut s, 0xA9007FFF | (i << 16)) // stp xzr, xzr, [sp, #16*i]
        i += 1
    }
    a64_mov(mut s, 28, 3)                  // x28 = main thread TLS
    if static_rel_count > 0 {
        bias_pos = s.code.len()
        a64_emit(mut s, 0x90000009)        // adrp x9, #0 (patched to load_bias)
        reltab_pos = s.code.len()
        a64_emit(mut s, 0x9000000A)        // adrp x10, reltab
        a64_emit(mut s, 0x9100014A)        // add  x10, x10, #lo12
        a64_mov_imm(mut s, 11, static_rel_count)
        a64_emit(mut s, 0xA8C1354C)        // ldp  x12, x13, [x10], #16
        a64_emit(mut s, 0x8B0D012E)        // add  x14, x9, x13
        a64_emit(mut s, 0xF82C692E)        // str  x14, [x9, x12]
        a64_emit(mut s, 0xD100056B)        // sub  x11, x11, #1
        a64_emit(mut s, 0xB5FFFF8B)        // cbnz x11, #-16
    }
    if init_fn >= 0 {
        a64_mem(mut s, false, MW_I64, 0, 19, 0) // argc
        a64_addr(mut s, 1, 19, 8)               // argv
        a64_addr(mut s, 2, 19, 16)
        a64_emit(mut s, 0x8B000C42)             // envp = x2 + (argc << 3)
        a64_mov(mut s, 3, 28)                   // tls
        a64_call(mut s, init_fn, false, false)
    }
    a64_mem(mut s, false, MW_I64, 0, 19, 0)
    a64_addr(mut s, 1, 19, 8)
    a64_addr(mut s, 2, 19, 16)
    a64_emit(mut s, 0x8B000C42)
    a64_mov(mut s, 3, 28)
    a64_call(mut s, entry_fn, false, false)
    if returns_void { a64_mov_imm(mut s, 0, 0) }
    a64_mov_imm(mut s, 8, 94)              // SYS_exit_group(x0)
    a64_emit(mut s, 0xD4000001)            // svc #0
    a64_emit(mut s, 0xD4200000)            // brk #0
    s
}

// AAPCS64 uses IP0 (x16) for the slot address and IP1 (x17) for the
// destination. ADRP always counts 4 KiB pages, independent of PAGE.
fn plt_jump(mut elf: Bytes, base: i64, slot_vaddr: i64) -> bool {
    let pc_vaddr = base + elf.len()
    let pages = (slot_vaddr >> 12) - (pc_vaddr >> 12)
    if pages < 0 || pages >= 1048576 { return false }
    let lo = slot_vaddr & 4095
    elf.push_u32_le(0x90000010 | ((pages & 3) << 29) | ((pages >> 2) << 5)) // adrp x16
    elf.push_u32_le(0xF9400211 | ((lo >> 3) << 10)) // ldr x17, [x16, #lo]
    elf.push_u32_le(0x91000210 | (lo << 10))        // add x16, x16, #lo
    elf.push_u32_le(0xD61F0220)                     // br x17
    true
}

fn emit_plt(mut elf: Bytes, base: i64, got_vaddr: i64, count: i64) -> bool {
    // PLT0 saves the unresolved slot address and LR for ld.so's resolver.
    elf.push_u32_le(0xA9BF7BF0) // stp x16, x30, [sp, #-16]!
    if !plt_jump(mut elf, base, got_vaddr + 16) { return false }
    var i = 0
    while i < 3 { elf.push_u32_le(0xD503201F); i += 1 } // nop
    i = 0
    while i < count {
        if !plt_jump(mut elf, base, got_vaddr + 24 + i * 8) { return false }
        i += 1
    }
    true
}

// Android Bionic always binds eagerly (DF_BIND_NOW), so omit dead PLT0 and
// emit direct 3-instruction 12-byte GOT stubs matching Mach-O __stubs.
fn emit_plt_android(mut elf: Bytes, base: i64, got_vaddr: i64, count: i64) -> bool {
    var i = 0
    while i < count {
        let slot_vaddr = got_vaddr + 24 + i * 8
        let pc_vaddr = base + elf.len()
        let pages = (slot_vaddr >> 12) - (pc_vaddr >> 12)
        if pages < 0 || pages >= 1048576 { return false }
        let lo = slot_vaddr & 4095
        elf.push_u32_le(0x90000010 | ((pages & 3) << 29) | ((pages >> 2) << 5)) // adrp x16
        elf.push_u32_le(0xF9400210 | ((lo >> 3) << 10)) // ldr x16, [x16, #lo]
        elf.push_u32_le(0xD61F0200)                     // br x16
        i += 1
    }
    true
}

fn dyn_entry(mut buf: Bytes, tag: i64, value: i64) {
    buf.push_u64_le(tag)
    buf.push_u64_le(value)
}

fn dyn_string(mut buf: Bytes, name: str) -> i64 {
    let off = buf.len()
    buf.push_str(name)
    buf.push(0)
    off
}

// Raw clone would share the caller's libc thread pointer. Supply the Linux
// runtime with callable PLT addresses only if it uses threads and the image
// already needs a loader. Static images keep the zero-valued hooks.
fn a64_add_dyn_import(
    mut names: StrVec,
    mut imp_map: StrMap,
    mut binds: Vec[i64],
    mut need_plt: Vec[i64],
    mut need_got: Vec[i64],
    name: str,
    bind: i64,
    want_plt: bool,
    want_got: bool,
) -> i64 {
    let cur = imp_map.get_or(name, -1)
    if cur >= 0 {
        if bind != ELF_STB_WEAK { binds[cur] = ELF_STB_GLOBAL }
        if want_plt { need_plt[cur] = 1 }
        if want_got { need_got[cur] = 1 }
        return cur
    }
    let id = names.len()
    names.push(name)
    imp_map.insert(name, id)
    binds.push(if bind == ELF_STB_WEAK { ELF_STB_WEAK } else { ELF_STB_GLOBAL })
    need_plt.push(if want_plt { 1 } else { 0 })
    need_got.push(if want_got { 1 } else { 0 })
    id
}

fn a64_obj_sym_defined(st: ElfStaticSet, fsym: i64, gexp_map: StrMap) -> bool {
    let bind = st.sym_bind[fsym]
    if bind == ELF_STB_LOCAL { return st.sym_shndx[fsym] != ELF_SHN_UNDEF }
    let nm = st.sym_names.get(fsym)
    st.def_map.contains(nm) || gexp_map.contains(nm) || st.common_map.contains(nm)
}

fn a64_obj_sym_local_got_key(st: ElfStaticSet, fsym: i64, gexp_map: StrMap) -> i64 {
    let bind = st.sym_bind[fsym]
    if bind == ELF_STB_LOCAL { return fsym }
    let nm = st.sym_names.get(fsym)
    let dsym = st.def_map.get_or(nm, -1)
    if dsym >= 0 { return dsym }
    let gfid = gexp_map.get_or(nm, -1)
    if gfid >= 0 { return -(1 + gfid) }
    let cid = st.common_map.get_or(nm, -1)
    -(1000000000 + cid)
}

fn a64_resolve_obj_sym_vaddr(
    st: ElfStaticSet,
    obj_id: i64,
    fsym: i64,
    gexp_map: StrMap,
    a: Arm64Asm,
    text_vaddr: i64,
) -> (bool, i64) {
    let bind = st.sym_bind[fsym]
    if bind == ELF_STB_LOCAL {
        let shndx = st.sym_shndx[fsym]
        if shndx == ELF_SHN_ABS { return (true, st.sym_val[fsym]) }
        if shndx == ELF_SHN_UNDEF { return (false, 0) }
        let fsec = st.obj_sec_start[obj_id] + shndx
        if fsec < 0 || fsec >= st.sec_out_vaddr.len() || st.sec_seg[fsec] == OBJ_SEG_NONE {
            return (false, 0)
        }
        return (true, st.sec_out_vaddr[fsec] + st.sym_val[fsym])
    }
    let nm = st.sym_names.get(fsym)
    let dsym = st.def_map.get_or(nm, -1)
    if dsym >= 0 {
        let shndx = st.sym_shndx[dsym]
        if shndx == ELF_SHN_ABS { return (true, st.sym_val[dsym]) }
        let dobj = st.sym_obj[dsym]
        let fsec = st.obj_sec_start[dobj] + shndx
        if fsec < 0 || fsec >= st.sec_out_vaddr.len() || st.sec_seg[fsec] == OBJ_SEG_NONE {
            return (false, 0)
        }
        return (true, st.sec_out_vaddr[fsec] + st.sym_val[dsym])
    }
    let gfid = gexp_map.get_or(nm, -1)
    if gfid >= 0 {
        if gfid >= a.fn_offs.len() || a.fn_offs[gfid] < 0 { return (false, 0) }
        return (true, text_vaddr + a.fn_offs[gfid])
    }
    let cid = st.common_map.get_or(nm, -1)
    if cid >= 0 { return (true, st.common_vaddrs[cid]) }
    (false, 0)
}

fn a64_normalize_lib(name: str, musl: bool) -> str {
    if str.contains(name, "/") || str.contains(name, ".so") { return str.concat(name, "") }
    if !musl {
        if str.eq(name, "m") || str.eq(name, "libm") { return "libm.so.6" }
        if str.eq(name, "c") || str.eq(name, "libc") { return "libc.so.6" }
        if str.eq(name, "pthread") || str.eq(name, "libpthread") { return "libpthread.so.0" }
        if str.eq(name, "dl") || str.eq(name, "libdl") { return "libdl.so.2" }
        if str.eq(name, "rt") || str.eq(name, "librt") { return "librt.so.1" }
    } else {
        if str.eq(name, "c") || str.eq(name, "libc") || str.eq(name, "m") ||
           str.eq(name, "pthread") || str.eq(name, "dl") || str.eq(name, "rt")
        {
            return "libc.so"
        }
    }
    if str.starts_with(name, "lib") { return str.concat(name, ".so") }
    str.concat("lib", str.concat(name, ".so"))
}

fn dyn_needed_uniq(mut rw: Bytes, mut strings: Bytes, mut seen: StrVec, name: str) {
    if str.len(name) == 0 { return }
    var i = 0
    while i < seen.len() {
        if str.eq(seen.get(i), name) { return }
        i += 1
    }
    seen.push(name)
    dyn_entry(mut rw, 1, dyn_string(mut strings, name))
}

// Append read-only loader metadata after the program's constants and put
// .dynamic, .got.plt, and .got before its writable globals. Returns .got.plt vaddr.
fn dynamic_tables(
    mut ro: Bytes,
    mut rw: Bytes,
    dyn_names: StrVec,
    dyn_binds: Vec[i64],
    dyn_need_plt: Vec[i64],
    dyn_need_got: Vec[i64],
    plt_dyn_ids: Vec[i64],
    num_rela_dyn: i64,
    total_got: i64,
    link_libs: StrVec,
    musl: bool,
    interp: str,
    off: i64,
    ro_vdelta: i64,
    plt: i64,
    mut rela_dyn_off: i64,
    mut dyn_size: i64,
    mut got_vaddr_out: i64,
    mut got_rw_off_out: i64,
) -> i64 {
    let n = dyn_names.len()
    let num_plt = plt_dyn_ids.len()
    let _ = dyn_string(mut ro, interp)
    pad_to(mut ro, align_up(off + ro.len(), 4) - off)
    let hash = off + ro.len()
    // All symbols are undefined imports. A single SysV hash bucket chains
    // the entire table without any exported definitions to look up.
    ro.push_u32_le(1)
    ro.push_u32_le(n + 1)
    ro.push_u32_le(if n > 0 { 1 } else { 0 })
    ro.push_u32_le(0) // STN_UNDEF
    var i = 1
    while i < n { ro.push_u32_le(i + 1); i += 1 }
    if n > 0 { ro.push_u32_le(0) }

    var strings = Bytes.new()
    strings.push(0)
    var seen_libs = StrVec.with_capacity(8)
    // DT_NEEDED. musl implements the loader and pthread APIs in libc.
    if musl {
        dyn_needed_uniq(mut rw, mut strings, mut seen_libs, "libc.so")
    } else {
        dyn_needed_uniq(mut rw, mut strings, mut seen_libs, "libc.so.6")
        dyn_needed_uniq(mut rw, mut strings, mut seen_libs, "libdl.so.2")
        for name in dyn_names {
            if str.starts_with(name, "pthread_") {
                dyn_needed_uniq(mut rw, mut strings, mut seen_libs, "libpthread.so.0")
                break
            }
        }
    }
    var li = 0
    while li < link_libs.len() {
        let raw_lib = link_libs.get(li)
        if !elf_is_static_path(raw_lib) {
            dyn_needed_uniq(mut rw, mut strings, mut seen_libs, a64_normalize_lib(raw_lib, musl))
        }
        li += 1
    }
    pad_to(mut ro, align_up(off + ro.len(), 8) - off)
    let symtab = off + ro.len()
    pad_to(mut ro, ro.len() + 24) // null Elf64_Sym
    i = 0
    while i < n {
        let stype = if dyn_need_plt[i] != 0 && dyn_need_got[i] == 0 { ELF_STT_FUNC } else { ELF_STT_NOTYPE }
        let sinfo = (dyn_binds[i] << 4) | stype
        ro.push_u32_le(dyn_string(mut strings, dyn_names.get(i)))
        ro.push_u32_le(sinfo) // bind | type, STV_DEFAULT, SHN_UNDEF
        ro.push_u64_le(0)
        ro.push_u64_le(0)
        i += 1
    }
    let strtab = off + ro.len()
    ro.push_bytes(strings)
    pad_to(mut ro, align_up(off + ro.len(), 8) - off)
    rela_dyn_off = off + ro.len()
    if num_rela_dyn > 0 {
        pad_to(mut ro, ro.len() + num_rela_dyn * 24)
    }
    let rela_plt = off + ro.len()
    let ro_end = rela_plt + num_plt * 24 + 8 // .rela.plt then one TLS word
    let ro_last_vpage = (BASE + ro_end - 1 + ro_vdelta) & -PAGE
    let rw_off = align_up(ro_end, 16)
    let rw_vdelta = next_vdelta(BASE, ro_last_vpage, ro_vdelta, rw_off)
    let rw_vaddr = BASE + rw_off + rw_vdelta

    dyn_entry(mut rw, 4, BASE + hash + ro_vdelta)    // DT_HASH
    dyn_entry(mut rw, 5, BASE + strtab + ro_vdelta)  // DT_STRTAB
    dyn_entry(mut rw, 6, BASE + symtab + ro_vdelta)  // DT_SYMTAB
    dyn_entry(mut rw, 10, strings.len())             // DT_STRSZ
    dyn_entry(mut rw, 11, 24)                        // DT_SYMENT
    if num_rela_dyn > 0 || num_plt > 0 {
        dyn_entry(mut rw, 9, 24)                     // DT_RELAENT
    }
    if num_rela_dyn > 0 {
        dyn_entry(mut rw, 7, BASE + rela_dyn_off + ro_vdelta) // DT_RELA
        dyn_entry(mut rw, 8, num_rela_dyn * 24)               // DT_RELASZ
    }
    var pltgot_patch = -1
    if num_plt > 0 {
        dyn_entry(mut rw, 2, num_plt * 24)                    // DT_PLTRELSZ
        dyn_entry(mut rw, 20, 7)                              // DT_PLTREL = DT_RELA
        dyn_entry(mut rw, 23, BASE + rela_plt + ro_vdelta)    // DT_JMPREL
        pltgot_patch = rw.len() + 8
        dyn_entry(mut rw, 3, 0)                               // DT_PLTGOT (patched below)
    }
    dyn_entry(mut rw, 0, 0)                                   // DT_NULL
    dyn_size = rw.len()
    let got_plt_vaddr = rw_vaddr + dyn_size
    if pltgot_patch >= 0 {
        rw.write_u64_le(pltgot_patch, got_plt_vaddr)
    }
    if num_plt > 0 {
        rw.push_u64_le(rw_vaddr)                              // _DYNAMIC
        rw.push_u64_le(0)                                     // link_map
        rw.push_u64_le(0)                                     // resolver
        i = 0
        while i < num_plt {
            let sym_idx = plt_dyn_ids[i] + 1
            ro.push_u64_le(got_plt_vaddr + 24 + i * 8)
            ro.push_u64_le((sym_idx << 32) | R_AARCH64_JUMP_SLOT)
            ro.push_u64_le(0)
            rw.push_u64_le(BASE + plt) // unresolved slots all enter PLT0
            i += 1
        }
    }
    got_rw_off_out = rw.len()
    got_vaddr_out = rw_vaddr + got_rw_off_out
    if total_got > 0 {
        pad_to(mut rw, rw.len() + total_got * 8)
    }
    ro.push_u64_le(0) // PT_TLS initialization image
    got_plt_vaddr
}

// Android Bionic PIE dynamic tables (base = 0, BIND_NOW, DF_1_NOW, R_AARCH64_RELATIVE).
// Reserves `num_rela_dyn * 24` bytes at `rela_dyn_off`.
fn dynamic_tables_android(
    mut ro: Bytes,
    mut rw: Bytes,
    dyn_names: StrVec,
    dyn_binds: Vec[i64],
    dyn_need_plt: Vec[i64],
    dyn_need_got: Vec[i64],
    plt_dyn_ids: Vec[i64],
    num_rela_dyn: i64,
    num_relatives: i64,
    total_got: i64,
    link_libs: StrVec,
    interp: str,
    off: i64,
    ro_vdelta: i64,
    mut rela_dyn_off: i64,
    mut dyn_size: i64,
    mut got_vaddr_out: i64,
    mut got_rw_off_out: i64,
) -> i64 {
    let n = dyn_names.len()
    let num_plt = plt_dyn_ids.len()
    let _ = dyn_string(mut ro, interp)
    pad_to(mut ro, align_up(off + ro.len(), 4) - off)
    let hash = off + ro.len()
    ro.push_u32_le(1)
    ro.push_u32_le(n + 1)
    ro.push_u32_le(if n > 0 { 1 } else { 0 })
    ro.push_u32_le(0) // STN_UNDEF
    var i = 1
    while i < n { ro.push_u32_le(i + 1); i += 1 }
    if n > 0 { ro.push_u32_le(0) }

    var strings = Bytes.new()
    strings.push(0)
    var seen_libs = StrVec.with_capacity(8)
    // Android Bionic includes pthreads in libc.so and dynamic loading in libdl.so.
    dyn_needed_uniq(mut rw, mut strings, mut seen_libs, "libc.so")
    dyn_needed_uniq(mut rw, mut strings, mut seen_libs, "libdl.so")
    var li = 0
    while li < link_libs.len() {
        let raw_lib = link_libs.get(li)
        if !elf_is_static_path(raw_lib) {
            dyn_needed_uniq(mut rw, mut strings, mut seen_libs, a64_normalize_lib(raw_lib, false))
        }
        li += 1
    }
    pad_to(mut ro, align_up(off + ro.len(), 8) - off)
    let symtab = off + ro.len()
    pad_to(mut ro, ro.len() + 24) // null Elf64_Sym
    i = 0
    while i < n {
        let stype = if dyn_need_plt[i] != 0 && dyn_need_got[i] == 0 { ELF_STT_FUNC } else { ELF_STT_NOTYPE }
        let sinfo = (dyn_binds[i] << 4) | stype
        ro.push_u32_le(dyn_string(mut strings, dyn_names.get(i)))
        ro.push_u32_le(sinfo)
        ro.push_u64_le(0)
        ro.push_u64_le(0)
        i += 1
    }
    let strtab = off + ro.len()
    ro.push_bytes(strings)
    pad_to(mut ro, align_up(off + ro.len(), 8) - off)
    let rela_dyn = off + ro.len()
    rela_dyn_off = rela_dyn
    if num_rela_dyn > 0 {
        pad_to(mut ro, ro.len() + num_rela_dyn * 24)
    }
    let rela_plt = off + ro.len()
    let ro_end = rela_plt + num_plt * 24
    let ro_last_vpage = (ro_end - 1 + ro_vdelta) & -PAGE
    let rw_off = align_up(ro_end, 16)
    let rw_vdelta = next_vdelta(0, ro_last_vpage, ro_vdelta, rw_off)
    let rw_vaddr = rw_off + rw_vdelta

    dyn_entry(mut rw, 30, 8)                              // DT_FLAGS = DF_BIND_NOW
    dyn_entry(mut rw, 0x6FFFFFFB, 1)                      // DT_FLAGS_1 = DF_1_NOW (API 21+ warning-free)
    dyn_entry(mut rw, 4, hash + ro_vdelta)                // DT_HASH
    dyn_entry(mut rw, 5, strtab + ro_vdelta)              // DT_STRTAB
    dyn_entry(mut rw, 6, symtab + ro_vdelta)              // DT_SYMTAB
    dyn_entry(mut rw, 10, strings.len())                  // DT_STRSZ
    dyn_entry(mut rw, 11, 24)                             // DT_SYMENT
    if num_rela_dyn > 0 || num_plt > 0 {
        dyn_entry(mut rw, 9, 24)                          // DT_RELAENT
    }
    if num_rela_dyn > 0 {
        dyn_entry(mut rw, 7, rela_dyn + ro_vdelta)        // DT_RELA
        dyn_entry(mut rw, 8, num_rela_dyn * 24)           // DT_RELASZ
        if num_relatives > 0 {
            dyn_entry(mut rw, 0x6FFFFFF9, num_relatives)  // DT_RELACOUNT
        }
    }
    var pltgot_patch = -1
    if num_plt > 0 {
        dyn_entry(mut rw, 2, num_plt * 24)                // DT_PLTRELSZ
        dyn_entry(mut rw, 20, 7)                          // DT_PLTREL = DT_RELA
        dyn_entry(mut rw, 23, rela_plt + ro_vdelta)       // DT_JMPREL
        pltgot_patch = rw.len() + 8
        dyn_entry(mut rw, 3, 0)                           // DT_PLTGOT (patched below)
    }
    dyn_entry(mut rw, 0, 0)                               // DT_NULL
    dyn_size = rw.len()
    let got_plt_vaddr = rw_vaddr + dyn_size
    if pltgot_patch >= 0 {
        rw.write_u64_le(pltgot_patch, got_plt_vaddr)
    }
    if num_plt > 0 {
        rw.push_u64_le(rw_vaddr)                          // _DYNAMIC
        rw.push_u64_le(0)                                 // link_map
        rw.push_u64_le(0)                                 // resolver
        i = 0
        while i < num_plt {
            let sym_idx = plt_dyn_ids[i] + 1
            ro.push_u64_le(got_plt_vaddr + 24 + i * 8)
            ro.push_u64_le((sym_idx << 32) | R_AARCH64_JUMP_SLOT)
            ro.push_u64_le(0)
            rw.push_u64_le(0)                             // eagerly bound by linker64
            i += 1
        }
    }
    got_rw_off_out = rw.len()
    got_vaddr_out = rw_vaddr + got_rw_off_out
    if total_got > 0 {
        pad_to(mut rw, rw.len() + total_got * 8)
    }
    got_plt_vaddr
}

fn valid_ro(m: MirMod, id: i64) -> bool {
    id >= 0 && id < m.ro_offs.len() && m.ro_offs[id] >= 0 && m.ro_offs[id] < m.rodata.len()
}

// Append one code buffer and patch its copy in the ELF. The input buffers
// remain reusable. Both _start and the selected functions use MIR symbol IDs.
fn append_code(
    mut elf: Bytes,
    part: Arm64Asm,
    m: MirMod,
    a: Arm64Asm,
    base: i64,
    text: i64,
    ro: i64,
    globals: Vec[i64],
    plt: i64,
    plt_hdr: i64,
    plt_ent: i64,
    grace_ext_dyn: Vec[i64],
    dyn_plt_idx: Vec[i64],
    st: ElfStaticSet,
    gexp_map: StrMap,
) -> str {
    let count = part.rel_pos.len()
    let off = elf.len()
    elf.push_bytes(part.code)
    var i = 0
    while i < count {
        let pos = part.rel_pos[i]
        let kind = part.rel_kind[i]
        let sym = part.rel_sym[i]
        if pos < 0 || pos > part.code.len() - 4 { return "invalid relocation offset" }
        var target = 0
        if kind == A64_REL_CALL || kind == A64_REL_FN {
            if sym < 0 || sym >= m.fn_names.len() || sym >= a.fn_offs.len() || a.fn_offs[sym] < 0 ||
               a.fn_offs[sym] >= a.code.len() || (a.fn_offs[sym] & 3) != 0 {
                if sym >= 0 && sym < m.fn_names.len() { return "undefined function " + m.fn_names.get(sym) }
                return "invalid function ID " + str.from_i64(sym)
            }
            target = text + a.fn_offs[sym]
        } else if kind == A64_REL_RO {
            if !valid_ro(m, sym) { return "invalid rodata ID " + str.from_i64(sym) }
            target = ro + m.ro_offs[sym]
        } else if kind == A64_REL_GLOB {
            if sym < 0 || sym >= globals.len() { return "invalid global ID " + str.from_i64(sym) }
            target = globals[sym]
        } else if kind == A64_REL_EXT {
            let ext_res = grace_ext_dyn[sym]
            if ext_res >= 0 {
                target = plt + plt_hdr + dyn_plt_idx[ext_res] * plt_ent
            } else if ext_res == -2 {
                let dsym = st.def_map.get_or(m.ext_syms.get(sym), -1)
                if dsym < 0 { return "unresolved static symbol " + m.ext_syms.get(sym) }
                let (ok_v, sv) = a64_resolve_obj_sym_vaddr(st, st.sym_obj[dsym], dsym, gexp_map, a, text)
                if !ok_v { return "unresolved static symbol address " + m.ext_syms.get(sym) }
                target = sv
            } else if ext_res == -3 {
                let efid = gexp_map.get_or(m.ext_syms.get(sym), -1)
                if efid < 0 || efid >= a.fn_offs.len() || a.fn_offs[efid] < 0 {
                    return "unresolved Grace export " + m.ext_syms.get(sym)
                }
                target = text + a.fn_offs[efid]
            } else {
                return "unresolved external symbol " + m.ext_syms.get(sym)
            }
        } else {
            return "unknown relocation kind " + str.from_i64(kind)
        }
        target += part.rel_addend[i]
        let site = off + pos
        if target < 0 || !a64_patch_reloc(mut elf, site, kind, base + site, target) {
            return "invalid or out-of-range relocation at file offset " + str.from_i64(site)
        }
        i += 1
    }
    ""
}

fn link_error(mut a: Arm64Asm, msg: str) -> Bytes {
    a.error = msg
    Bytes.new()
}

fn a64_collect_exports_mod(m: MirMod, a: Arm64Asm, mut names: StrVec, mut fids: Vec[i64]) {
    var efid = 0
    while efid < m.fn_names.len() {
        if (m.fn_flags[efid] & MF_EXPORT) != 0 && efid < a.fn_offs.len() && a.fn_offs[efid] >= 0 {
            names.push(m.fn_names.get(efid))
            fids.push(efid)
        }
        efid += 1
    }
}

fn a64_collect_exports_shards(
    m: MirMod,
    shards: Vec[MirMod],
    owner: Vec[i64],
    a: Arm64Asm,
    mut names: StrVec,
    mut fids: Vec[i64],
) {
    var efid = 0
    while efid < m.fn_names.len() {
        let ow = if efid < owner.len() { owner[efid] } else { -1 }
        let ff = if ow >= 0 && ow < shards.len() { m.fn_flags[efid] | shards[ow].fn_flags[efid] } else { m.fn_flags[efid] }
        if (ff & MF_EXPORT) != 0 && efid < a.fn_offs.len() && a.fn_offs[efid] >= 0 {
            names.push(m.fn_names.get(efid))
            fids.push(efid)
        }
        efid += 1
    }
}

/// Link selected code, using the GNU interpreter only for live imports.
/// An empty result means linking failed with a diagnostic in a.error.
/// Pass -1 for init_fn in modules without a runtime.
pub fn arm64_elf_link_bytes(m: MirMod, mut a: Arm64Asm, entry_fn: i64, init_fn: i64) -> Bytes {
    arm64_elf_link_bytes_link(
        m, mut a, entry_fn, init_fn, false, false,
        StrVec.new(), Vec.new(), Bytes.new(), Vec.new(), Vec.new(),
    )
}

/// For dynamic programs set a.dynamic_tls before instruction selection.
pub fn arm64_elf_link_bytes_ex(m: MirMod, mut a: Arm64Asm, entry_fn: i64, init_fn: i64, musl: bool) -> Bytes {
    arm64_elf_link_bytes_link(
        m, mut a, entry_fn, init_fn, musl, false,
        StrVec.new(), Vec.new(), Bytes.new(), Vec.new(), Vec.new(),
    )
}

/// Link an Android AArch64 PIE executable (ET_DYN, 64 KiB page-aligned segments).
/// Static PIEs self-relocate .data; dynamic PIEs bind eagerly via /system/bin/linker64.
pub fn arm64_elf_link_bytes_android(m: MirMod, mut a: Arm64Asm, entry_fn: i64, init_fn: i64) -> Bytes {
    arm64_elf_link_bytes_link(
        m, mut a, entry_fn, init_fn, false, true,
        StrVec.new(), Vec.new(), Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn arm64_elf_link_bytes_link(
    m: MirMod,
    mut a: Arm64Asm,
    entry_fn: i64,
    init_fn: i64,
    musl: bool,
    android: bool,
    export_names: StrVec,
    export_fids: Vec[i64],
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> Bytes {
    if !a64_fix_labels(mut a) { return Bytes.new() }
    if a.code.len() == 0 || (a.code.len() & 3) != 0 { return link_error(mut a, "empty or unaligned code") }
    if entry_fn < 0 || entry_fn >= m.fn_ret_ty.len() { return link_error(mut a, "invalid entry function") }
    if init_fn < -1 || init_fn >= m.fn_names.len() { return link_error(mut a, "invalid init function") }
    let n = m.glob_sizes.len()
    if m.glob_init_i64.len() != n || m.glob_ro_id.len() != n {
        return link_error(mut a, "inconsistent global table")
    }
    let count = a.rel_pos.len()
    if a.rel_kind.len() != count || a.rel_sym.len() != count || a.rel_addend.len() != count {
        return link_error(mut a, "inconsistent relocation table")
    }

    var gexp_map = StrMap.with_capacity(export_names.len() + 8)
    var ei0 = 0
    while ei0 < export_names.len() && ei0 < export_fids.len() {
        gexp_map.insert(export_names.get(ei0), export_fids[ei0])
        ei0 += 1
    }

    // 1. Collect live Grace external calls (DCE can leave dead names in ext_syms).
    var grace_ext_used = Bytes.zeroed(if m.ext_syms.len() > 0 { m.ext_syms.len() } else { 1 })
    var grace_ext_order = Vec[i64].new()
    var seed_undefs = StrVec.new()
    var i = 0
    while i < count {
        if a.rel_kind[i] == A64_REL_EXT {
            let id = a.rel_sym[i]
            if id < 0 || id >= m.ext_syms.len() { return link_error(mut a, "invalid external symbol ID") }
            if a.rel_addend[i] != 0 { return link_error(mut a, "invalid external call addend") }
            if grace_ext_used[id] == 0 {
                let name = m.ext_syms.get(id)
                if str.len(name) == 0 { return link_error(mut a, "empty external symbol name") }
                grace_ext_used[id] = 1
                grace_ext_order.push(id)
                seed_undefs.push(name)
            }
        }
        i += 1
    }

    // 2. Resolve static AArch64 ELF `.o` objects & GNU `ar` `.a` archives.
    var st = elf_resolve_static_blobs_for(
        static_data, static_offs, static_lens, seed_undefs, export_names, ELF_EM_AARCH64,
    )
    if !st.ok { return link_error(mut a, "invalid or incompatible AArch64 static object/archive") }

    // 3. Classify Grace externals & static object relocations into static vs dynamic PLT/GOT.
    var dyn_names = StrVec.new()
    var dyn_map = StrMap.with_capacity(32)
    var dyn_binds = Vec[i64].new()
    var dyn_need_plt = Vec[i64].new()
    var dyn_need_got = Vec[i64].new()

    var grace_ext_dyn = Vec[i64].with_capacity(m.ext_syms.len())
    i = 0
    while i < m.ext_syms.len() { grace_ext_dyn.push(-1); i += 1 }
    var goi = 0
    while goi < grace_ext_order.len() {
        let id = grace_ext_order[goi]
        let name = m.ext_syms.get(id)
        if st.def_map.contains(name) {
            grace_ext_dyn[id] = -2
        } else if gexp_map.contains(name) {
            grace_ext_dyn[id] = -3
        } else {
            let did = a64_add_dyn_import(
                mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                name, ELF_STB_GLOBAL, true, false,
            )
            grace_ext_dyn[id] = did
        }
        goi += 1
    }

    var local_got_obj = Vec[i64].new()
    var local_got_sym = Vec[i64].new()
    var local_got_map = HashMap.with_capacity(16)
    var rel_local_got = Vec[i64].with_capacity(st.rel_type.len())
    var num_obj_abs64_ext = 0
    var num_obj_abs64_def = 0
    var ori = 0
    while ori < st.rel_type.len() {
        let rtype = st.rel_type[ori]
        let fsym = st.rel_sym[ori]
        let rsec = st.rel_sec[ori]
        let defined = a64_obj_sym_defined(st, fsym, gexp_map)
        var lgot = -1

        if rtype == R_AARCH64_CALL26 || rtype == R_AARCH64_JUMP26 {
            if !defined {
                let nm = st.sym_names.get(fsym)
                if str.len(nm) == 0 { return link_error(mut a, "empty external symbol in AArch64 object") }
                let _ = a64_add_dyn_import(
                    mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                    nm, st.sym_bind[fsym], true, false,
                )
            }
        } else if rtype == R_AARCH64_ADR_GOT_PAGE || rtype == R_AARCH64_LD64_GOT_LO12_NC {
            if !defined {
                let nm = st.sym_names.get(fsym)
                if str.len(nm) == 0 { return link_error(mut a, "empty GOT symbol in AArch64 object") }
                let _ = a64_add_dyn_import(
                    mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                    nm, st.sym_bind[fsym], false, true,
                )
            } else {
                let key = a64_obj_sym_local_got_key(st, fsym, gexp_map)
                lgot = local_got_map.get_or(key, -1)
                if lgot < 0 {
                    lgot = local_got_sym.len()
                    local_got_map.insert(key, lgot)
                    local_got_obj.push(st.rel_obj[ori])
                    local_got_sym.push(fsym)
                }
            }
        } else if rtype == R_AARCH64_ABS64 {
            if !defined {
                if st.sec_seg[rsec] != OBJ_SEG_RW {
                    return link_error(mut a, "external R_AARCH64_ABS64 in non-writable section")
                }
                let nm = st.sym_names.get(fsym)
                if str.len(nm) == 0 { return link_error(mut a, "empty ABS64 symbol in AArch64 object") }
                let _ = a64_add_dyn_import(
                    mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                    nm, st.sym_bind[fsym], false, false,
                )
                num_obj_abs64_ext += 1
            } else if android {
                if st.sec_seg[rsec] != OBJ_SEG_RW {
                    return link_error(mut a, "R_AARCH64_ABS64 in non-writable section for Android PIE")
                }
                num_obj_abs64_def += 1
            }
        } else if rtype == R_AARCH64_ADR_PREL_PG_HI21 || rtype == R_AARCH64_ADR_PREL_PG_HI21_NC ||
                  rtype == R_AARCH64_ADD_ABS_LO12_NC || rtype == R_AARCH64_LDST8_ABS_LO12_NC ||
                  rtype == R_AARCH64_LDST16_ABS_LO12_NC || rtype == R_AARCH64_LDST32_ABS_LO12_NC ||
                  rtype == R_AARCH64_LDST64_ABS_LO12_NC || rtype == R_AARCH64_LDST128_ABS_LO12_NC ||
                  rtype == R_AARCH64_ADR_PREL_LO21 || rtype == R_AARCH64_PREL32 ||
                  rtype == R_AARCH64_PREL64 || rtype == R_AARCH64_PREL16
        {
            if !defined {
                return link_error(mut a, "undefined non-GOT/non-call symbol `" + st.sym_names.get(fsym) + "` in AArch64 object")
            }
        } else {
            return link_error(mut a, "unsupported AArch64 ELF relocation type " + str.from_i64(rtype))
        }
        rel_local_got.push(lgot)
        ori += 1
    }

    var has_dyn_libs = false
    var lli_chk = 0
    while lli_chk < m.link_libs.len() {
        if !elf_is_static_path(m.link_libs.get(lli_chk)) { has_dyn_libs = true; break }
        lli_chk += 1
    }
    let base = if android { 0 } else { BASE }
    let e_type = if android { 3 } else { 2 }
    // If Grace codegen selected dynamic TLS (`tpidr_el0 + 16`), keep the binary dynamic
    // so startup and PT_TLS match the generated TLS accesses even if all symbols resolved statically.
    let dynamic = dyn_names.len() > 0 || num_obj_abs64_ext > 0 || (android && has_dyn_libs) || (!android && a.dynamic_tls)

    var gid_pc = -1
    var gid_pj = -1
    var pc_dyn_id = -1
    var pj_dyn_id = -1
    if dynamic {
        gid_pc = m.glob_name_map.get_or("gm_std_rt_ulinux__g_linux_pthread_create", -1)
        if gid_pc >= 0 {
            pc_dyn_id = a64_add_dyn_import(
                mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                "pthread_create", ELF_STB_GLOBAL, true, false,
            )
        }
        gid_pj = m.glob_name_map.get_or("gm_std_rt_ulinux__g_linux_pthread_join", -1)
        if gid_pj >= 0 {
            pj_dyn_id = a64_add_dyn_import(
                mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                "pthread_join", ELF_STB_GLOBAL, true, false,
            )
        }
    }

    // Assign contiguous PLT and GOT indices
    let num_dyn_imp = dyn_names.len()
    var dyn_plt_idx = Vec[i64].with_capacity(num_dyn_imp)
    var plt_dyn_ids = Vec[i64].new()
    var dyn_got_idx = Vec[i64].with_capacity(num_dyn_imp)
    var got_dyn_ids = Vec[i64].new()
    var di = 0
    while di < num_dyn_imp {
        if dyn_need_plt[di] != 0 {
            dyn_plt_idx.push(plt_dyn_ids.len())
            plt_dyn_ids.push(di)
        } else {
            dyn_plt_idx.push(-1)
        }
        if dyn_need_got[di] != 0 {
            dyn_got_idx.push(got_dyn_ids.len())
            got_dyn_ids.push(di)
        } else {
            dyn_got_idx.push(-1)
        }
        di += 1
    }
    let num_plt = plt_dyn_ids.len()
    let num_dyn_got = got_dyn_ids.len()
    let num_local_got = local_got_sym.len()
    let total_got = num_dyn_got + num_local_got

    var obj_has_ro = false
    var obj_has_rw = st.common_sizes.len() > 0
    var ssi = 0
    while ssi < st.sec_seg.len() {
        let sg = st.sec_seg[ssi]
        if sg == OBJ_SEG_RO { obj_has_ro = true }
        else if sg == OBJ_SEG_RW || sg == OBJ_SEG_BSS { obj_has_rw = true }
        ssi += 1
    }

    var ro_rel_count = 0
    if android {
        var g0 = 0
        while g0 < n {
            if m.glob_ro_id[g0] >= 0 { ro_rel_count += 1 }
            g0 += 1
        }
    }
    let static_rel_count = if android && !dynamic { ro_rel_count + num_obj_abs64_def + num_local_got } else { 0 }
    let has_ro = m.rodata.len() > 0 || obj_has_ro || dynamic || static_rel_count > 0
    let has_rw = n > 0 || obj_has_rw || dynamic || total_got > 0

    var phnum = 2 // RX plus non-executable PT_GNU_STACK
    if has_ro { phnum += 1 }
    if has_rw { phnum += 1 }
    if dynamic { phnum += if android { 3 } else { 4 } } // PT_PHDR, PT_INTERP, PT_DYNAMIC[, PT_TLS]

    var bias_pos = -1
    var reltab_pos = -1
    let start = if android {
        startup_android(entry_fn, init_fn, m.fn_ret_ty[entry_fn] == MT_VOID, static_rel_count, mut bias_pos, mut reltab_pos)
    } else {
        startup(entry_fn, init_fn, m.fn_ret_ty[entry_fn] == MT_VOID, dynamic)
    }
    let start_off = align_up(64 + phnum * 56, 16)
    let text_off = align_up(start_off + start.code.len(), 16)
    var rx_cur = text_off + a.code.len()

    // Lay out static `.o` RX sections right after Grace `.text`
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            rx_cur = align_up(rx_cur, st.sec_align[ssi])
            st.sec_out_off[ssi] = rx_cur
            st.sec_out_vaddr[ssi] = base + rx_cur
            rx_cur += st.sec_size[ssi]
        }
        ssi += 1
    }

    let plt_hdr = if android { 0 } else { PLT_HEADER }
    let plt_ent = if android { PLT_ENTRY_ANDROID } else { PLT_ENTRY }
    let plt = align_up(rx_cur, 16)
    let has_plt = dynamic && num_plt > 0
    let rx_end = if has_plt { plt + plt_hdr + plt_ent * num_plt } else { rx_cur }

    var values = Vec[i64].with_capacity(n)
    i = 0
    while i < n { values.push(m.glob_init_i64[i]); i += 1 }
    if pc_dyn_id >= 0 { values[gid_pc] = base + plt + plt_hdr + dyn_plt_idx[pc_dyn_id] * plt_ent }
    if pj_dyn_id >= 0 { values[gid_pj] = base + plt + plt_hdr + dyn_plt_idx[pj_dyn_id] * plt_ent }

    // RO segment: Grace rodata + static `.o` RO sections + dynamic RO metadata / Android reltab
    let rx_last_vpage = (base + rx_end - 1) & -PAGE
    let ro_off = if has_ro { align_up(rx_end, 16) } else { rx_end }
    let ro_vdelta = if has_ro { next_vdelta(base, rx_last_vpage, 0, ro_off) } else { 0 }
    let ro_vaddr = base + ro_off + ro_vdelta

    var ro_cur = ro_off + m.rodata.len()
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RO {
            ro_cur = align_up(ro_cur, st.sec_align[ssi])
            st.sec_out_off[ssi] = ro_cur
            st.sec_out_vaddr[ssi] = base + ro_cur + ro_vdelta
            ro_cur += st.sec_size[ssi]
        }
        ssi += 1
    }

    let interp = if android { "/system/bin/linker64" } else if musl { "/lib/ld-musl-aarch64.so.1" } else { "/lib/ld-linux-aarch64.so.1" }
    let interp_off = ro_cur
    let interp_vaddr = base + interp_off + ro_vdelta

    var ro = Bytes.new()
    var rw = Bytes.new()
    var got_plt_vaddr = 0
    var got_vaddr = 0
    var got_rw_off = 0
    var rela_dyn_off = 0
    var dyn_size = 0
    let android_relatives = if android && dynamic {
        ro_rel_count + (if gid_pc >= 0 { 1 } else { 0 }) + (if gid_pj >= 0 { 1 } else { 0 }) + num_local_got + num_obj_abs64_def
    } else { 0 }
    let num_rela_dyn = if dynamic {
        android_relatives + num_dyn_got + num_obj_abs64_ext
    } else { 0 }
    var reltab_off = 0

    if dynamic {
        if android {
            got_plt_vaddr = dynamic_tables_android(
                mut ro, mut rw, dyn_names, dyn_binds, dyn_need_plt, dyn_need_got,
                plt_dyn_ids, num_rela_dyn, android_relatives, total_got,
                m.link_libs, interp, interp_off, ro_vdelta,
                mut rela_dyn_off, mut dyn_size, mut got_vaddr, mut got_rw_off,
            )
        } else {
            got_plt_vaddr = dynamic_tables(
                mut ro, mut rw, dyn_names, dyn_binds, dyn_need_plt, dyn_need_got,
                plt_dyn_ids, num_rela_dyn, total_got,
                m.link_libs, musl, interp, interp_off, ro_vdelta, plt,
                mut rela_dyn_off, mut dyn_size, mut got_vaddr, mut got_rw_off,
            )
        }
    } else if static_rel_count > 0 {
        pad_to(mut ro, align_up(interp_off, 8) - interp_off)
        reltab_off = interp_off + ro.len()
        pad_to(mut ro, ro.len() + static_rel_count * 16)
    }

    let ro_end = interp_off + ro.len()
    let prev_end = if has_ro { ro_end } else { rx_end }
    let prev_vdelta = if has_ro { ro_vdelta } else { 0 }
    let prev_last_vpage = (base + prev_end - 1 + prev_vdelta) & -PAGE
    let rw_off = align_up(prev_end, 16)
    let rw_vdelta = next_vdelta(base, prev_last_vpage, prev_vdelta, rw_off)
    let rw_vaddr = base + rw_off + rw_vdelta
    if !dynamic && total_got > 0 {
        got_rw_off = align_up(rw.len(), 8)
        pad_to(mut rw, got_rw_off + total_got * 8)
        got_vaddr = rw_vaddr + got_rw_off
    }

    // Lay out initialized globals + static `.o` RW sections first, then zero-initialized globals + static `.o` BSS/COMMON.
    var globals = Vec[i64].zeroed(n)
    var glob_foffs = Vec[i64].zeroed(n)
    var filesz = rw.len()
    var memsz = rw.len()
    var pass = 0
    while pass < 2 {
        var g = 0
        while g < n {
            let rid = m.glob_ro_id[g]
            let initialized = rid >= 0 || values[g] != 0
            if initialized == (pass == 0) {
                if rid < -1 || (rid >= 0 && !valid_ro(m, rid)) {
                    return link_error(mut a, "invalid rodata initializer for global " + str.from_i64(g))
                }
                let size = m.glob_sizes[g]
                memsz = align_up(memsz, if size > 8 { 16 } else { 8 })
                if size < 0 || size > 0xFFFFFFFF - memsz {
                    return link_error(mut a, "invalid size or global data exceeds the 4 GiB ADRP range")
                }
                globals[g] = rw_vaddr + memsz
                glob_foffs[g] = rw_off + memsz
                if initialized { filesz = memsz + 8 }
                memsz += if size < 8 { 8 } else { size }
            }
            g += 1
        }
        if pass == 0 {
            // Static `.o` RW sections (file-backed)
            ssi = 0
            while ssi < st.sec_seg.len() {
                if st.sec_seg[ssi] == OBJ_SEG_RW {
                    memsz = align_up(memsz, st.sec_align[ssi])
                    st.sec_out_off[ssi] = rw_off + memsz
                    st.sec_out_vaddr[ssi] = rw_vaddr + memsz
                    memsz += st.sec_size[ssi]
                    filesz = memsz
                }
                ssi += 1
            }
        } else {
            // Static `.o` BSS sections (virtual only)
            ssi = 0
            while ssi < st.sec_seg.len() {
                if st.sec_seg[ssi] == OBJ_SEG_BSS {
                    memsz = align_up(memsz, st.sec_align[ssi])
                    st.sec_out_off[ssi] = rw_off + filesz
                    st.sec_out_vaddr[ssi] = rw_vaddr + memsz
                    memsz += st.sec_size[ssi]
                }
                ssi += 1
            }
            var cmi = 0
            while cmi < st.common_sizes.len() {
                memsz = align_up(memsz, st.common_aligns[cmi])
                st.common_vaddrs[cmi] = rw_vaddr + memsz
                memsz += st.common_sizes[cmi]
                cmi += 1
            }
        }
        pass += 1
    }
    if has_rw && filesz == 0 { filesz = 8 } // file-backed first page for pure BSS
    if filesz > memsz { memsz = filesz }

    var end = rx_end
    if ro_end > ro_off { end = ro_end }
    if has_rw { end = rw_off + filesz }
    var elf = Bytes.with_capacity(end)
    header(mut elf, e_type, base + start_off, phnum)
    if dynamic {
        let len = str.len(interp) + 1
        segment(mut elf, 6, 4, 64, base + 64, phnum * 56, phnum * 56, 8) // PT_PHDR
        segment(mut elf, 3, 4, interp_off, interp_vaddr, len, len, 1)    // PT_INTERP
    }
    segment(mut elf, 1, 5, 0, base, rx_end, rx_end, PAGE)
    if ro_end > ro_off { segment(mut elf, 1, 4, ro_off, ro_vaddr, ro_end - ro_off, ro_end - ro_off, PAGE) }
    if has_rw { segment(mut elf, 1, 6, rw_off, rw_vaddr, filesz, memsz, PAGE) }
    if dynamic {
        segment(mut elf, 2, 6, rw_off, rw_vaddr, dyn_size, dyn_size, 8) // PT_DYNAMIC
        if !android {
            segment(mut elf, 7, 4, ro_end - 8, base + ro_end - 8 + ro_vdelta, 8, 8, 8) // PT_TLS
        }
    }
    elf.push_u32_le(0x6474E551) // PT_GNU_STACK
    elf.push_u32_le(6)          // PF_R | PF_W
    pad_to(mut elf, 64 + phnum * 56 - 8)
    elf.push_u64_le(16)

    // Emit RX: _start + Grace .text + static .o RX + .plt
    pad_to(mut elf, start_off)
    let start_err = append_code(
        mut elf, start, m, a, base, base + text_off, ro_vaddr, globals,
        base + plt, plt_hdr, plt_ent, grace_ext_dyn, dyn_plt_idx, st, gexp_map,
    )
    if str.len(start_err) != 0 { return link_error(mut a, start_err) }
    if static_rel_count > 0 {
        let bsite = start_off + bias_pos
        let bpages = 0 - (bsite >> 12)
        elf.write_u32_le(bsite, 0x90000009 | ((bpages & 3) << 29) | (((bpages >> 2) & 0x7FFFF) << 5))
        let rsite = start_off + reltab_pos
        let reltab_vaddr = base + reltab_off + ro_vdelta
        if !a64_patch_reloc(mut elf, rsite, A64_REL_RO, base + rsite, reltab_vaddr) {
            return link_error(mut a, "static PIE reltab out of ADRP range")
        }
    }
    pad_to(mut elf, text_off)
    let text_err = append_code(
        mut elf, a, m, a, base, base + text_off, ro_vaddr, globals,
        base + plt, plt_hdr, plt_ent, grace_ext_dyn, dyn_plt_idx, st, gexp_map,
    )
    if str.len(text_err) != 0 { return link_error(mut a, text_err) }
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            pad_to(mut elf, st.sec_out_off[ssi])
            elf.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
        }
        ssi += 1
    }
    if has_plt {
        pad_to(mut elf, plt)
        let plt_ok = if android {
            emit_plt_android(mut elf, base, got_plt_vaddr, num_plt)
        } else {
            emit_plt(mut elf, base, got_plt_vaddr, num_plt)
        }
        if !plt_ok { return link_error(mut a, "GOT exceeds ADRP range") }
    }

    // Emit RO: Grace rodata + static .o RO + dynamic metadata
    if ro_end > ro_off {
        pad_to(mut elf, ro_off)
        elf.push_bytes(m.rodata)
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RO {
                pad_to(mut elf, st.sec_out_off[ssi])
                elf.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
            }
            ssi += 1
        }
        pad_to(mut elf, interp_off)
        elf.push_bytes(ro)
    }

    // Emit RW: .dynamic + .got.plt + .got + Grace .data + static .o RW
    if has_rw {
        pad_to(mut elf, rw_off)
        if dynamic || rw.len() > 0 { elf.push_bytes(rw) }
        pad_to(mut elf, end)
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RW {
                elf.copy_from(st.sec_out_off[ssi], st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
            }
            ssi += 1
        }
    }

    // Collect `.rela.dyn` entries (putting R_AARCH64_RELATIVE first for Android DT_RELACOUNT!)
    var rel_rel_offs = Vec[i64].new()
    var rel_rel_adds = Vec[i64].new()
    var rel_sym_offs = Vec[i64].new()
    var rel_sym_infos = Vec[i64].new()
    var rel_sym_adds = Vec[i64].new()
    var spos = reltab_off

    // Populate dynamic GOT slots (`R_AARCH64_GLOB_DAT`) and local GOT slots
    var gdi = 0
    while gdi < num_dyn_got {
        let did = got_dyn_ids[gdi]
        rel_sym_offs.push(got_vaddr + gdi * 8)
        rel_sym_infos.push(((did + 1) << 32) | R_AARCH64_GLOB_DAT)
        rel_sym_adds.push(0)
        gdi += 1
    }
    var lgi = 0
    while lgi < num_local_got {
        let (ok_v, sv) = a64_resolve_obj_sym_vaddr(
            st, local_got_obj[lgi], local_got_sym[lgi], gexp_map, a, base + text_off,
        )
        if !ok_v { return link_error(mut a, "unresolved local GOT symbol in AArch64 object") }
        let slot_foff = rw_off + got_rw_off + (num_dyn_got + lgi) * 8
        elf.write_u64_le(slot_foff, sv)
        if android {
            if dynamic {
                rel_rel_offs.push(got_vaddr + (num_dyn_got + lgi) * 8)
                rel_rel_adds.push(sv)
            } else {
                elf.write_u64_le(spos, got_vaddr + (num_dyn_got + lgi) * 8)
                elf.write_u64_le(spos + 8, sv)
                spos += 16
            }
        }
        lgi += 1
    }

    // Populate Grace initialized globals
    if n > 0 {
        var g = 0
        while g < n {
            let rid = m.glob_ro_id[g]
            if rid >= 0 {
                let target_va = ro_vaddr + m.ro_offs[rid]
                elf.write_u64_le(glob_foffs[g], target_va)
                if android {
                    if dynamic {
                        rel_rel_offs.push(globals[g])
                        rel_rel_adds.push(target_va)
                    } else {
                        elf.write_u64_le(spos, globals[g])
                        elf.write_u64_le(spos + 8, target_va)
                        spos += 16
                    }
                }
            } else if values[g] != 0 {
                elf.write_u64_le(glob_foffs[g], values[g])
                if android && dynamic && (g == gid_pc || g == gid_pj) {
                    rel_rel_offs.push(globals[g])
                    rel_rel_adds.push(values[g])
                }
            }
            g += 1
        }
    }

    // Patch ALL static `.o`/`.a` AArch64 relocations
    ori = 0
    while ori < st.rel_type.len() {
        let obj_id = st.rel_obj[ori]
        let fsec = st.rel_sec[ori]
        let roff = st.rel_off[ori]
        let fsym = st.rel_sym[ori]
        let rtype = st.rel_type[ori]
        let addend = st.rel_addend[ori]
        let width = if rtype == R_AARCH64_ABS64 || rtype == R_AARCH64_PREL64 { 8 }
            else if rtype == R_AARCH64_PREL16 { 2 }
            else { 4 }
        if roff < 0 || roff > st.sec_size[fsec] - width {
            return link_error(mut a, "out-of-bounds AArch64 object relocation offset")
        }
        let file_pos = st.sec_out_off[fsec] + roff
        let patch_va = st.sec_out_vaddr[fsec] + roff
        let (is_def, sym_va) = a64_resolve_obj_sym_vaddr(st, obj_id, fsym, gexp_map, a, base + text_off)

        if rtype == R_AARCH64_CALL26 || rtype == R_AARCH64_JUMP26 {
            var target_va = sym_va + addend
            if !is_def {
                let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                if did < 0 || dyn_plt_idx[did] < 0 { return link_error(mut a, "missing PLT slot for AArch64 call") }
                target_va = base + plt + plt_hdr + dyn_plt_idx[did] * plt_ent
            }
            let delta = target_va - patch_va
            if (delta & 3) != 0 || delta < -134217728 || delta >= 134217728 {
                return link_error(mut a, "out-of-range R_AARCH64_CALL26/JUMP26")
            }
            let word = elf.read_u32_le(file_pos)
            elf.write_u32_le(file_pos, (word & 0xFC000000) | ((delta >> 2) & 0x3FFFFFF))
        } else if rtype == R_AARCH64_ADR_PREL_PG_HI21 || rtype == R_AARCH64_ADR_PREL_PG_HI21_NC {
            let target_va = sym_va + addend
            let pages = (target_va >> 12) - (patch_va >> 12)
            if rtype == R_AARCH64_ADR_PREL_PG_HI21 && (pages < -1048576 || pages >= 1048576) {
                return link_error(mut a, "out-of-range R_AARCH64_ADR_PREL_PG_HI21")
            }
            let word = elf.read_u32_le(file_pos)
            elf.write_u32_le(file_pos, (word & 0x9F00001F) | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5))
        } else if rtype == R_AARCH64_ADR_PREL_LO21 {
            let delta = (sym_va + addend) - patch_va
            if delta < -1048576 || delta >= 1048576 {
                return link_error(mut a, "out-of-range R_AARCH64_ADR_PREL_LO21")
            }
            let word = elf.read_u32_le(file_pos)
            elf.write_u32_le(file_pos, (word & 0x9F00001F) | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5))
        } else if rtype == R_AARCH64_ADD_ABS_LO12_NC || rtype == R_AARCH64_LDST8_ABS_LO12_NC ||
                  rtype == R_AARCH64_LDST16_ABS_LO12_NC || rtype == R_AARCH64_LDST32_ABS_LO12_NC ||
                  rtype == R_AARCH64_LDST64_ABS_LO12_NC || rtype == R_AARCH64_LDST128_ABS_LO12_NC
        {
            let shift = if rtype == R_AARCH64_LDST16_ABS_LO12_NC { 1 }
                else if rtype == R_AARCH64_LDST32_ABS_LO12_NC { 2 }
                else if rtype == R_AARCH64_LDST64_ABS_LO12_NC { 3 }
                else if rtype == R_AARCH64_LDST128_ABS_LO12_NC { 4 }
                else { 0 }
            let imm = ((sym_va + addend) & 4095) >> shift
            let word = elf.read_u32_le(file_pos)
            elf.write_u32_le(file_pos, (word & 0xFFC003FF) | (imm << 10))
        } else if rtype == R_AARCH64_ADR_GOT_PAGE || rtype == R_AARCH64_LD64_GOT_LO12_NC {
            var slot_va = 0
            if !is_def {
                let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                if did < 0 || dyn_got_idx[did] < 0 { return link_error(mut a, "missing GOT slot for AArch64 object") }
                slot_va = got_vaddr + dyn_got_idx[did] * 8
            } else {
                let lgot = rel_local_got[ori]
                if lgot < 0 { return link_error(mut a, "missing local GOT slot for AArch64 object") }
                slot_va = got_vaddr + (num_dyn_got + lgot) * 8
            }
            let word = elf.read_u32_le(file_pos)
            if rtype == R_AARCH64_ADR_GOT_PAGE {
                let pages = (slot_va >> 12) - (patch_va >> 12)
                if pages < -1048576 || pages >= 1048576 { return link_error(mut a, "out-of-range R_AARCH64_ADR_GOT_PAGE") }
                elf.write_u32_le(file_pos, (word & 0x9F00001F) | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5))
            } else {
                let imm = (slot_va & 4095) >> 3
                elf.write_u32_le(file_pos, (word & 0xFFC003FF) | (imm << 10))
            }
        } else if rtype == R_AARCH64_ABS64 {
            if !is_def {
                let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                if did < 0 { return link_error(mut a, "missing dynamic symbol for R_AARCH64_ABS64") }
                elf.write_u64_le(file_pos, 0)
                rel_sym_offs.push(patch_va)
                rel_sym_infos.push(((did + 1) << 32) | R_AARCH64_ABS64)
                rel_sym_adds.push(addend)
            } else {
                let val = sym_va + addend
                elf.write_u64_le(file_pos, val)
                if android {
                    if dynamic {
                        rel_rel_offs.push(patch_va)
                        rel_rel_adds.push(val)
                    } else {
                        elf.write_u64_le(spos, patch_va)
                        elf.write_u64_le(spos + 8, val)
                        spos += 16
                    }
                }
            }
        } else if rtype == R_AARCH64_PREL32 {
            let d = (sym_va + addend) - patch_va
            if d < -2147483648 || d > 2147483647 { return link_error(mut a, "out-of-range R_AARCH64_PREL32") }
            elf.write_u32_le(file_pos, d)
        } else if rtype == R_AARCH64_PREL64 {
            elf.write_u64_le(file_pos, (sym_va + addend) - patch_va)
        } else if rtype == R_AARCH64_PREL16 {
            let d = (sym_va + addend) - patch_va
            if d < -32768 || d > 32767 { return link_error(mut a, "out-of-range R_AARCH64_PREL16") }
            elf[file_pos] = d & 0xFF
            elf[file_pos + 1] = (d >> 8) & 0xFF
        } else {
            return link_error(mut a, "unsupported AArch64 ELF relocation type " + str.from_i64(rtype))
        }
        ori += 1
    }

    // Write `.rela.dyn` table (all R_AARCH64_RELATIVE first, then GLOB_DAT / ABS64)
    if num_rela_dyn > 0 {
        if rel_rel_offs.len() + rel_sym_offs.len() != num_rela_dyn {
            return link_error(mut a, "mismatched .rela.dyn entry count")
        }
        var rpos = rela_dyn_off
        var ri = 0
        while ri < rel_rel_offs.len() {
            elf.write_u64_le(rpos, rel_rel_offs[ri])
            elf.write_u64_le(rpos + 8, R_AARCH64_RELATIVE)
            elf.write_u64_le(rpos + 16, rel_rel_adds[ri])
            rpos += 24
            ri += 1
        }
        ri = 0
        while ri < rel_sym_offs.len() {
            elf.write_u64_le(rpos, rel_sym_offs[ri])
            elf.write_u64_le(rpos + 8, rel_sym_infos[ri])
            elf.write_u64_le(rpos + 16, rel_sym_adds[ri])
            rpos += 24
            ri += 1
        }
    }
    elf
}

fn arm64_elf_write(elf: Bytes, out_path: str) -> i64 with fs.Write {
    let parent = fs.path_parent(out_path)
    if str.len(parent) > 0 && !fs.mkdir_all(parent) {
        io.eprintln("error: cannot create output directory " + parent)
        return 0
    }
    if !fs.write_bytes(out_path, elf) {
        io.eprintln("error: cannot write AArch64 ELF " + out_path)
        return 0
    }
    if !fs.chmod_exec(out_path) {
        io.eprintln("error: cannot mark AArch64 ELF executable " + out_path)
        return 0
    }
    elf.len()
}

/// Parallel sharded Android AArch64 PIE ELF codegen & link.
pub fn arm64_elf_codegen_shards_module_android(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
) -> i64 with fs.Write {
    arm64_elf_codegen_shards_module_android_link(
        m, shards, fids, starts, lens, Vec.new(), entry_fn, init_fn, out_path,
        Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn arm64_elf_codegen_shards_module_android_link(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    owner: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = arm64_new()
    a.android = true
    if !arm64_codegen_from_shards(mut a, shards, fids, starts, lens, m.fn_entry_bb.len(), false, false) {
        io.eprintln("error: Android AArch64 code generation failed: " + a.error)
        return 0
    }
    var exp_names = StrVec.new()
    var exp_fids = Vec[i64].new()
    if static_offs.len() > 0 { a64_collect_exports_shards(m, shards, owner, a, mut exp_names, mut exp_fids) }
    let elf = arm64_elf_link_bytes_link(
        m, mut a, entry_fn, init_fn, false, true,
        exp_names, exp_fids, static_data, static_offs, static_lens,
    )
    if elf.len() == 0 {
        io.eprintln("error: Android AArch64 ELF: " + a.error)
        return 0
    }
    arm64_elf_write(elf, out_path)
}

/// Generate a runnable Android AArch64 PIE executable. Returns its file size or 0.
pub fn arm64_elf_codegen_module_android(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str) -> i64 with fs.Write {
    arm64_elf_codegen_module_android_link(m, entry_fn, init_fn, out_path, Bytes.new(), Vec.new(), Vec.new())
}

pub fn arm64_elf_codegen_module_android_link(
    m: MirMod,
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = arm64_new()
    a.android = true
    if !arm64_codegen(mut a, m, false) {
        io.eprintln("error: Android AArch64 code generation failed: " + a.error)
        return 0
    }
    var exp_names = StrVec.new()
    var exp_fids = Vec[i64].new()
    if static_offs.len() > 0 { a64_collect_exports_mod(m, a, mut exp_names, mut exp_fids) }
    let elf = arm64_elf_link_bytes_link(
        m, mut a, entry_fn, init_fn, false, true,
        exp_names, exp_fids, static_data, static_offs, static_lens,
    )
    if elf.len() == 0 {
        io.eprintln("error: Android AArch64 ELF: " + a.error)
        return 0
    }
    arm64_elf_write(elf, out_path)
}

/// Generate a runnable Linux AArch64 executable. Returns its file size or 0.
pub fn arm64_elf_codegen_module(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str) -> i64 with fs.Write {
    arm64_elf_codegen_module_ex(m, entry_fn, init_fn, out_path, false)
}

/// Parallel sharded Linux AArch64 ELF codegen & link.
pub fn arm64_elf_codegen_shards_module_ex(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    musl: bool
) -> i64 with fs.Write {
    arm64_elf_codegen_shards_module_link(
        m, shards, fids, starts, lens, Vec.new(), entry_fn, init_fn, out_path, musl,
        Bytes.new(), Vec.new(), Vec.new(),
    )
}

pub fn arm64_elf_codegen_shards_module_link(
    m: MirMod,
    shards: Vec[MirMod],
    fids: Vec[i64],
    starts: Vec[i64],
    lens: Vec[i64],
    owner: Vec[i64],
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    musl: bool,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = arm64_new()
    let dyn_tls = m.ext_syms.len() > 0
    if !arm64_codegen_from_shards(mut a, shards, fids, starts, lens, m.fn_entry_bb.len(), false, dyn_tls) {
        io.eprintln("error: AArch64 code generation failed: " + a.error)
        return 0
    }
    if dyn_tls {
        var i = 0
        while i < a.rel_kind.len() && a.rel_kind[i] != A64_REL_EXT { i += 1 }
        if i == a.rel_kind.len() {
            a = arm64_new()
            if !arm64_codegen_from_shards(mut a, shards, fids, starts, lens, m.fn_entry_bb.len(), false, false) {
                io.eprintln("error: AArch64 code generation failed: " + a.error)
                return 0
            }
        }
    }
    var exp_names = StrVec.new()
    var exp_fids = Vec[i64].new()
    if static_offs.len() > 0 { a64_collect_exports_shards(m, shards, owner, a, mut exp_names, mut exp_fids) }
    let elf = arm64_elf_link_bytes_link(
        m, mut a, entry_fn, init_fn, musl, false,
        exp_names, exp_fids, static_data, static_offs, static_lens,
    )
    if elf.len() == 0 {
        io.eprintln("error: AArch64 ELF: " + a.error)
        return 0
    }
    arm64_elf_write(elf, out_path)
}

/// Select the target's loader and libc for external calls. Programs without
/// imports always use the same static, syscall-only executable format.
pub fn arm64_elf_codegen_module_ex(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str, musl: bool) -> i64 with fs.Write {
    arm64_elf_codegen_module_link(m, entry_fn, init_fn, out_path, musl, Bytes.new(), Vec.new(), Vec.new())
}

pub fn arm64_elf_codegen_module_link(
    m: MirMod,
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    musl: bool,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = arm64_new()
    a.dynamic_tls = m.ext_syms.len() > 0
    if !arm64_codegen(mut a, m, false) {
        io.eprintln("error: AArch64 code generation failed: " + a.error)
        return 0
    }
    // If optimization removed the last call, re-select static TLS accesses.
    if a.dynamic_tls {
        var i = 0
        while i < a.rel_kind.len() && a.rel_kind[i] != A64_REL_EXT { i += 1 }
        if i == a.rel_kind.len() {
            a = arm64_new()
            if !arm64_codegen(mut a, m, false) {
                io.eprintln("error: AArch64 code generation failed: " + a.error)
                return 0
            }
        }
    }
    var exp_names = StrVec.new()
    var exp_fids = Vec[i64].new()
    if static_offs.len() > 0 { a64_collect_exports_mod(m, a, mut exp_names, mut exp_fids) }
    let elf = arm64_elf_link_bytes_link(
        m, mut a, entry_fn, init_fn, musl, false,
        exp_names, exp_fids, static_data, static_offs, static_lens,
    )
    if elf.len() == 0 {
        io.eprintln("error: AArch64 ELF: " + a.error)
        return 0
    }
    arm64_elf_write(elf, out_path)
}
