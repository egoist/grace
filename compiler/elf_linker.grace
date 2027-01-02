// compiler/elf_linker.grace — Direct Linux x86_64 ELF-64 Static, Dynamic, Object & Shared Linker.
//
// Zero external tools (`clang`, `as`, `ld`, `libc` not required):
//   - No live external calls & no shared mode -> standalone static Linux x86_64 ELF-64 executable.
//   - Live imports -> dynamic Linux x86_64 ELF-64 executable (`ET_EXEC`) with the selected glibc
//     or musl interpreter and libraries, `.interp`, `.hash`, `.dynsym`, `.dynstr`, `.rela.dyn`,
//     `.rela.plt`, `.dynamic`, `.got.plt`, `.got`, and `.plt`.
//   - Static `.o` / GNU `ar` `.a` inputs -> direct ELF-64 ET_REL & archive member linking with
//     cross-resolution between Grace and C symbols, GOT (`R_X86_64_GLOB_DAT`), and PLT imports.
//   - Shared library mode (`shared: true`) -> PIC `ET_DYN` `.so` exporting `export_names`,
//     emitting `DT_INIT` (`grace_rt_init` with libc `environ` + static TLS), `DT_SONAME`,
//     `R_X86_64_RELATIVE` relocations, and full Section Headers for GNU `ld`/`lld`/`dlopen`.

use std.str
use std.fs
use std.collections.{StrMap}
use compiler.x64_enc.*
use compiler.elf_obj.*

pub const ELF_BASE_VADDR: i64 = 0x400000
pub const ELF_PAGE_SIZE:  i64 = 0x1000

// ELF-64 Program Header Types
const PT_LOAD:      i64 = 1
const PT_DYNAMIC:   i64 = 2
const PT_INTERP:    i64 = 3
const PT_PHDR:      i64 = 6
const PT_GNU_STACK: i64 = 0x6474E551

// ELF-64 Program Header Flags
const PF_X: i64 = 1
const PF_W: i64 = 2
const PF_R: i64 = 4

// ELF-64 Dynamic Section Tags
const DT_NULL:     i64 = 0
const DT_NEEDED:   i64 = 1
const DT_PLTRELSZ: i64 = 2
const DT_PLTGOT:   i64 = 3
const DT_HASH:     i64 = 4
const DT_STRTAB:   i64 = 5
const DT_SYMTAB:   i64 = 6
const DT_RELA_TAG: i64 = 7
const DT_RELASZ:   i64 = 8
const DT_RELAENT:  i64 = 9
const DT_STRSZ:    i64 = 10
const DT_SYMENT:   i64 = 11
const DT_INIT:     i64 = 12
const DT_SONAME:   i64 = 14
const DT_PLTREL:   i64 = 20
const DT_JMPREL:   i64 = 23

// ELF-64 Section Header Types & Flags (emitted for ET_DYN shared libraries)
const SHT_NULL_SEC:     i64 = 0
const SHT_PROGBITS_SEC: i64 = 1
const SHT_STRTAB_SEC:   i64 = 3
const SHT_RELA_SEC:     i64 = 4
const SHT_HASH_SEC:     i64 = 5
const SHT_DYNAMIC_SEC:  i64 = 6
const SHT_NOBITS_SEC:   i64 = 8
const SHT_DYNSYM_SEC:   i64 = 11
const SHF_WRITE_SEC:    i64 = 1
const SHF_ALLOC_SEC:    i64 = 2
const SHF_EXEC_SEC:     i64 = 4

pub struct ElfLinkInput {
    pub asm: X64Asm,
    pub entry_fn: i64,
    pub init_fn: i64,
    pub rodata: Bytes,
    pub ro_offs: Vec[i64],
    pub ro_cold_split: i64,
    pub glob_sizes: Vec[i64],
    pub glob_init_i64: Vec[i64],
    pub glob_ro_id: Vec[i64],
    pub ext_syms: StrVec,
    pub link_libs: StrVec,
    pub musl: bool,
    pub pthread_create_global: i64,
    pub pthread_join_global: i64,
    pub shared: bool,
    pub soname: str,
    pub export_names: StrVec,
    pub export_fids: Vec[i64],
    pub static_data: Bytes,
    pub static_offs: Vec[i64],
    pub static_lens: Vec[i64],
    pub bt_anchor_ro_id: i64,
    pub bt_fn_names: StrVec,
}

fn elf_take_asm(take a: X64Asm) -> X64Asm { a }
fn elf_take_bytes(take b: Bytes) -> Bytes { b }
fn elf_take_strings(take v: StrVec) -> StrVec { v }

impl ElfLinkInput {
    pub fn __drop(mut self) {
        let _asm = elf_take_asm(take self.asm)
        let _rodata = elf_take_bytes(take self.rodata)
        let _ro_offs = x64_take_vec(take self.ro_offs)
        let _glob_sizes = x64_take_vec(take self.glob_sizes)
        let _glob_init_i64 = x64_take_vec(take self.glob_init_i64)
        let _glob_ro_id = x64_take_vec(take self.glob_ro_id)
        let _ext_syms = elf_take_strings(take self.ext_syms)
        let _link_libs = elf_take_strings(take self.link_libs)
        let _exp_names = elf_take_strings(take self.export_names)
        let _exp_fids = x64_take_vec(take self.export_fids)
        let _st_data = elf_take_bytes(take self.static_data)
        let _st_offs = x64_take_vec(take self.static_offs)
        let _st_lens = x64_take_vec(take self.static_lens)
        let _bt_fn_names = elf_take_strings(take self.bt_fn_names)
    }
}

/// Allocates a fresh `ElfLinkInput` with all internal containers owned directly
/// by the struct (safe under Grace's non-lexical RAII drops).
pub fn elf_input_new(entry_fn: i64, init_fn: i64) -> ElfLinkInput {
    ElfLinkInput {
        asm: x64_new(),
        entry_fn: entry_fn,
        init_fn: init_fn,
        rodata: Bytes.with_capacity(256),
        ro_offs: Vec.with_capacity(16),
        ro_cold_split: -1,
        glob_sizes: Vec.with_capacity(16),
        glob_init_i64: Vec.with_capacity(16),
        glob_ro_id: Vec.with_capacity(16),
        ext_syms: StrVec.with_capacity(16),
        link_libs: StrVec.new(),
        musl: false,
        pthread_create_global: -1,
        pthread_join_global: -1,
        shared: false,
        soname: "",
        export_names: StrVec.new(),
        export_fids: Vec.new(),
        static_data: Bytes.new(),
        static_offs: Vec.new(),
        static_lens: Vec.new(),
        bt_anchor_ro_id: -1,
        bt_fn_names: StrVec.new(),
    }
}

/// Appends a raw ELF-64 x86-64 `.o` object or GNU `ar` `.a` static archive blob
/// to `inp` for direct static linking.
pub fn elf_input_add_static(mut inp: ElfLinkInput, blob: Bytes) {
    if blob.len() == 0 { return }
    inp.static_offs.push(inp.static_data.len())
    inp.static_lens.push(blob.len())
    inp.static_data.push_bytes(blob)
}

fn align_up(v: i64, align: i64) -> i64 {
    if align <= 1 { return v }
    let rem = v % align
    if rem == 0 { return v }
    v + (align - rem)
}

fn pad_to(mut buf: Bytes, target_len: i64) {
    while buf.len() < target_len {
        buf.push(0)
    }
}

fn put_u32_le(mut buf: Bytes, pos: i64, val: i64) {
    buf[pos]     = val & 0xFF
    buf[pos + 1] = (val >> 8) & 0xFF
    buf[pos + 2] = (val >> 16) & 0xFF
    buf[pos + 3] = (val >> 24) & 0xFF
}

fn put_u64_le(mut buf: Bytes, pos: i64, val: i64) {
    buf[pos]     = val & 0xFF
    buf[pos + 1] = (val >> 8) & 0xFF
    buf[pos + 2] = (val >> 16) & 0xFF
    buf[pos + 3] = (val >> 24) & 0xFF
    buf[pos + 4] = (val >> 32) & 0xFF
    buf[pos + 5] = (val >> 40) & 0xFF
    buf[pos + 6] = (val >> 48) & 0xFF
    buf[pos + 7] = (val >> 56) & 0xFF
}

fn emit_phdr(
    mut elf: Bytes,
    p_type: i64,
    p_flags: i64,
    p_offset: i64,
    p_vaddr: i64,
    p_filesz: i64,
    p_memsz: i64,
    p_align: i64,
) {
    elf.push_u32_le(p_type)
    elf.push_u32_le(p_flags)
    elf.push_u64_le(p_offset)
    elf.push_u64_le(p_vaddr)
    elf.push_u64_le(p_vaddr)
    elf.push_u64_le(p_filesz)
    elf.push_u64_le(p_memsz)
    elf.push_u64_le(p_align)
}

fn emit_shdr(
    mut elf: Bytes,
    sh_name: i64,
    sh_type: i64,
    sh_flags: i64,
    sh_addr: i64,
    sh_offset: i64,
    sh_size: i64,
    sh_link: i64,
    sh_info: i64,
    sh_addralign: i64,
    sh_entsize: i64,
) {
    elf.push_u32_le(sh_name)
    elf.push_u32_le(sh_type)
    elf.push_u64_le(sh_flags)
    elf.push_u64_le(sh_addr)
    elf.push_u64_le(sh_offset)
    elf.push_u64_le(sh_size)
    elf.push_u32_le(sh_link)
    elf.push_u32_le(sh_info)
    elf.push_u64_le(sh_addralign)
    elf.push_u64_le(sh_entsize)
}

fn emit_dyn_entry(mut elf: Bytes, tag: i64, val: i64) {
    elf.push_u64_le(tag)
    elf.push_u64_le(val)
}

// Standard ELF-64 SysV symbol hash function (`DT_HASH`).
pub fn elf_sysv_hash(name: str) -> i64 {
    var h: i64 = 0
    let n = str.len(name)
    var i: i64 = 0
    while i < n {
        h = ((h << 4) + str.byte_at(name, i)) & 0xFFFFFFFF
        let g = h & 0xF0000000
        if g != 0 {
            h = (h ^ (g >> 24)) & 0xFFFFFFFF
        }
        h = (h & (g ^ 0xFFFFFFFF)) & 0xFFFFFFFF
        i += 1
    }
    h
}

// Builds the Linux `_start` trampoline machine code using `X64Asm`.
// Returns an `X64Asm` whose `rel_pos`/`rel_sym` record the 1 or 2 `REL_PC32_FN` calls.
fn build_start_stub(entry_fn: i64, init_fn: i64, use_ret_as_exit: bool) -> X64Asm {
    var s = x64_new()
    // Mark deepest frame (SysV ABI convention)
    xor_rr(mut s, RBP, RBP)
    if init_fn < 0 {
        // Linux enters `_start` with 16-byte aligned RSP; `call` establishes SysV entry alignment.
        call_fn(mut s, entry_fn)
        if use_ret_as_exit {
            mov_rr(mut s, RDI, RAX)
        } else {
            xor_rr(mut s, RDI, RDI)
        }
        // SYS_exit_group = 231
        mov_ri64(mut s, RAX, 231)
        syscall(mut s)
        return s
    }
    // Extract Linux initial stack frame:
    //   rdi = argc = [rsp]
    //   rsi = argv = rsp + 8
    //   rdx = envp = argv + (argc + 1) * 8 = [rsi + rdi*8 + 8]
    mov_rm(mut s, RDI, RSP, 0)
    lea_rm(mut s, RSI, RSP, 8)
    lea_sib(mut s, RDX, RSI, RDI, 8, 8)
    // Align RSP down to 16-byte boundary before calling into compiled code
    and_ri(mut s, RSP, -16)

    // The main thread's reserved TLS record stays live until exit_group.
    // The runtime initializes it before publishing its address in GS.
    sub_ri(mut s, RSP, 64)
    mov_rr(mut s, RCX, RSP)
    call_fn(mut s, init_fn)
    call_fn(mut s, entry_fn)

    if use_ret_as_exit {
        mov_rr(mut s, RDI, RAX)
    } else {
        mov_ri64(mut s, RDI, 0)
    }
    // SYS_exit_group = 231
    mov_ri64(mut s, RAX, 231)
    syscall(mut s)
    ud2(mut s)
    s
}

// Emits the 33-byte `DT_INIT` stub for ET_DYN shared libraries:
//   xor rdi, rdi ; xor rsi, rsi ; mov rdx, [rip + environ@GOTPCREL] ;
//   test rdx, rdx ; jz +3 ; mov rdx, [rdx] ; lea rcx, [rip + so_main_tls] ;
//   jmp grace_rt_init
const SO_INIT_STUB_SIZE: i64 = 33

fn emit_so_init_stub(
    mut elf: Bytes,
    stub_vaddr: i64,
    environ_got_vaddr: i64,
    tls_vaddr: i64,
    init_fn_vaddr: i64,
) {
    // xor rdi, rdi (3B)
    elf.push(0x48); elf.push(0x31); elf.push(0xFF)
    // xor rsi, rsi (3B)
    elf.push(0x48); elf.push(0x31); elf.push(0xF6)
    // mov rdx, [rip + disp32] (7B; next_rip = stub_vaddr + 13)
    elf.push(0x48); elf.push(0x8B); elf.push(0x15)
    elf.push_u32_le(environ_got_vaddr - (stub_vaddr + 13))
    // test rdx, rdx (3B)
    elf.push(0x48); elf.push(0x85); elf.push(0xD2)
    // jz +3 (2B)
    elf.push(0x74); elf.push(0x03)
    // mov rdx, [rdx] (3B)
    elf.push(0x48); elf.push(0x8B); elf.push(0x12)
    // lea rcx, [rip + disp32] (7B; next_rip = stub_vaddr + 28)
    elf.push(0x48); elf.push(0x8D); elf.push(0x0D)
    elf.push_u32_le(tls_vaddr - (stub_vaddr + 28))
    // jmp rel32 (5B; next_rip = stub_vaddr + 33)
    elf.push(0xE9)
    elf.push_u32_le(init_fn_vaddr - (stub_vaddr + 33))
}

fn add_library(mut names: Bytes, mut needed: Vec[i64], name: str) {
    needed.push(names.len())
    names.push_str(name)
    names.push(0)
}

fn elf_normalize_lib(name: str, musl: bool) -> str {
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

fn add_library_uniq(mut names: Bytes, mut needed: Vec[i64], mut seen: StrVec, name: str) {
    if str.len(name) == 0 { return }
    var i: i64 = 0
    while i < seen.len() {
        if str.eq(seen.get(i), name) { return }
        i += 1
    }
    seen.push(name)
    add_library(mut names, mut needed, name)
}

fn elf_next_vdelta(base_vaddr: i64, prev_last_vpage: i64, prev_vdelta: i64, seg_off: i64) -> i64 {
    let cand_vpage = (base_vaddr + seg_off + prev_vdelta) & -ELF_PAGE_SIZE
    if cand_vpage <= prev_last_vpage { return prev_vdelta + ELF_PAGE_SIZE }
    prev_vdelta
}

fn add_dyn_import(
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
        // Strong reference upgrades an earlier weak undefined reference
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

fn add_shstr(mut tab: Bytes, name: str) -> i64 {
    let off = tab.len()
    tab.push_str(name)
    tab.push(0)
    off
}

fn resolve_obj_sym_defined_vaddr(
    st: ElfStaticSet,
    obj_id: i64,
    fsym: i64,
    gexp_map: StrMap,
    inp: ElfLinkInput,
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
        return (true, text_vaddr + inp.asm.fn_offs[gfid])
    }
    let cid = st.common_map.get_or(nm, -1)
    if cid >= 0 {
        return (true, st.common_vaddrs[cid])
    }
    (false, 0)
}

fn is_obj_sym_defined(st: ElfStaticSet, fsym: i64, gexp_map: StrMap) -> bool {
    let bind = st.sym_bind[fsym]
    if bind == ELF_STB_LOCAL {
        return st.sym_shndx[fsym] != ELF_SHN_UNDEF
    }
    let nm = st.sym_names.get(fsym)
    if st.def_map.contains(nm) { return true }
    if gexp_map.contains(nm) { return true }
    if st.common_map.contains(nm) { return true }
    false
}

/// Links `inp` into a complete Linux x86_64 ELF-64 executable (`ET_EXEC`) or
/// shared library (`ET_DYN` when `inp.shared == true`) byte buffer.
/// Returns empty `Bytes` on invalid function indices, corrupt static objects,
/// or out-of-range relocations.
pub fn elf_link_bytes(inp: ElfLinkInput, use_ret_as_exit: bool) -> Bytes {
    // 1. Validate function indices and export table
    let num_fns = inp.asm.fn_offs.len()
    let text_len = inp.asm.code.len()
    if text_len == 0 || inp.asm.fix_pos.len() != 0 { return Bytes.new() }
    if !inp.shared {
        if inp.entry_fn < 0 || inp.entry_fn >= num_fns || inp.asm.fn_offs[inp.entry_fn] < 0 ||
           inp.asm.fn_offs[inp.entry_fn] >= text_len
        {
            return Bytes.new()
        }
    }
    if inp.init_fn >= 0 {
        if inp.init_fn >= num_fns || inp.asm.fn_offs[inp.init_fn] < 0 ||
           inp.asm.fn_offs[inp.init_fn] >= text_len
        {
            return Bytes.new()
        }
    }
    if inp.export_names.len() != inp.export_fids.len() { return Bytes.new() }
    var gexp_map = StrMap.with_capacity(inp.export_names.len() + 8)
    var exp_i: i64 = 0
    while exp_i < inp.export_names.len() {
        let efid = inp.export_fids[exp_i]
        let enam = inp.export_names.get(exp_i)
        if str.len(enam) == 0 || efid < 0 || efid >= num_fns || inp.asm.fn_offs[efid] < 0 ||
           inp.asm.fn_offs[efid] >= text_len
        {
            return Bytes.new()
        }
        gexp_map.insert(enam, efid)
        exp_i += 1
    }

    let num_rels = inp.asm.rel_pos.len()
    if inp.asm.rel_kind.len() != num_rels || inp.asm.rel_sym.len() != num_rels ||
       inp.asm.rel_addend.len() != num_rels
    {
        return Bytes.new()
    }

    // 2. Collect live Grace external calls (DCE can leave dead names in ext_syms)
    var grace_ext_used = Bytes.zeroed(if inp.ext_syms.len() > 0 { inp.ext_syms.len() } else { 1 })
    var grace_ext_order = Vec[i64].new()
    var seed_undefs = StrVec.new()
    var r: i64 = 0
    while r < num_rels {
        if inp.asm.rel_kind[r] == REL_PC32_EXT {
            let id = inp.asm.rel_sym[r]
            if id < 0 || id >= inp.ext_syms.len() || inp.asm.rel_addend[r] != 0 { return Bytes.new() }
            if grace_ext_used[id] == 0 {
                let name = inp.ext_syms.get(id)
                if str.len(name) == 0 { return Bytes.new() }
                grace_ext_used[id] = 1
                grace_ext_order.push(id)
                seed_undefs.push(name)
            }
        }
        r += 1
    }

    // 3. Resolve static `.o` objects & `.a` archives (selective fixpoint extraction)
    var st = elf_resolve_static_blobs(
        inp.static_data, inp.static_offs, inp.static_lens, seed_undefs, inp.export_names,
    )
    if !st.ok { return Bytes.new() }

    // 4. Classify Grace externals & static object relocations into static-resolved vs dynamic PLT/GOT
    var dyn_names = StrVec.new()
    var dyn_map = StrMap.with_capacity(32)
    var dyn_binds = Vec[i64].new()
    var dyn_need_plt = Vec[i64].new()
    var dyn_need_got = Vec[i64].new()

    // For each Grace `ext_syms` id:
    //   >= 0 : index into `dyn_names` (dynamic PLT import)
    //   -1   : unused
    //   -2   : resolved to static `.o`/`.a` definition (`st.def_map`)
    //   -3   : resolved to Grace export (`gexp_map`)
    var grace_ext_dyn = Vec[i64].with_capacity(inp.ext_syms.len())
    var gei: i64 = 0
    while gei < inp.ext_syms.len() {
        grace_ext_dyn.push(-1)
        gei += 1
    }
    var goi: i64 = 0
    while goi < grace_ext_order.len() {
        let id = grace_ext_order[goi]
        let name = inp.ext_syms.get(id)
        if st.def_map.contains(name) {
            grace_ext_dyn[id] = -2
        } else if gexp_map.contains(name) {
            grace_ext_dyn[id] = -3
        } else {
            let did = add_dyn_import(
                mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                name, ELF_STB_GLOBAL, true, false,
            )
            grace_ext_dyn[id] = did
        }
        goi += 1
    }

    // Track local (defined-symbol) GOT entries needed by static `.o` GOTPCREL* relocations
    var local_got_obj = Vec[i64].new()
    var local_got_sym = Vec[i64].new()
    var rel_local_got = Vec[i64].with_capacity(st.rel_type.len())
    var num_obj_abs64_ext: i64 = 0
    var num_obj_abs64_def: i64 = 0
    var ori: i64 = 0
    while ori < st.rel_type.len() {
        let rtype = st.rel_type[ori]
        let fsym = st.rel_sym[ori]
        let rsec = st.rel_sec[ori]
        let defined = is_obj_sym_defined(st, fsym, gexp_map)
        var lgot: i64 = -1

        if rtype == R_X86_64_PLT32 || rtype == R_X86_64_PC32 {
            if !defined {
                let nm = st.sym_names.get(fsym)
                if str.len(nm) == 0 { return Bytes.new() }
                let _ = add_dyn_import(
                    mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                    nm, st.sym_bind[fsym], true, false,
                )
            }
        } else if rtype == R_X86_64_GOTPCREL || rtype == R_X86_64_GOTPCRELX || rtype == R_X86_64_REX_GOTPCRELX {
            if !defined {
                let nm = st.sym_names.get(fsym)
                if str.len(nm) == 0 { return Bytes.new() }
                let _ = add_dyn_import(
                    mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                    nm, st.sym_bind[fsym], false, true,
                )
            } else {
                lgot = local_got_sym.len()
                local_got_obj.push(st.rel_obj[ori])
                local_got_sym.push(fsym)
            }
        } else if rtype == R_X86_64_64 {
            if !defined {
                if st.sec_seg[rsec] != OBJ_SEG_RW { return Bytes.new() }
                let nm = st.sym_names.get(fsym)
                if str.len(nm) == 0 { return Bytes.new() }
                let _ = add_dyn_import(
                    mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
                    nm, st.sym_bind[fsym], false, false,
                )
                num_obj_abs64_ext += 1
            } else if inp.shared {
                if st.sec_seg[rsec] != OBJ_SEG_RW { return Bytes.new() }
                num_obj_abs64_def += 1
            }
        } else if rtype == R_X86_64_32 || rtype == R_X86_64_32S || rtype == R_X86_64_PC64 {
            if !defined || (inp.shared && rtype != R_X86_64_PC64) { return Bytes.new() }
        } else {
            return Bytes.new()
        }
        rel_local_got.push(lgot)
        ori += 1
    }

    let has_so_init = inp.shared && inp.init_fn >= 0
    var environ_dyn_id: i64 = -1
    if has_so_init {
        environ_dyn_id = add_dyn_import(
            mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
            "environ", ELF_STB_GLOBAL, false, true,
        )
    }

    let is_dyn = inp.shared || dyn_names.len() > 0 || num_obj_abs64_ext > 0
    var create_dyn_id: i64 = -1
    var join_dyn_id: i64 = -1
    if is_dyn && inp.pthread_create_global >= 0 {
        create_dyn_id = add_dyn_import(
            mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
            "pthread_create", ELF_STB_GLOBAL, true, false,
        )
    }
    if is_dyn && inp.pthread_join_global >= 0 {
        join_dyn_id = add_dyn_import(
            mut dyn_names, mut dyn_map, mut dyn_binds, mut dyn_need_plt, mut dyn_need_got,
            "pthread_join", ELF_STB_GLOBAL, true, false,
        )
    }

    // Assign contiguous PLT slots (0..num_plt-1) and GOT slots (0..total_got-1)
    let num_dyn_imp = dyn_names.len()
    var dyn_plt_idx = Vec[i64].with_capacity(num_dyn_imp)
    var plt_dyn_ids = Vec[i64].new()
    var dyn_got_idx = Vec[i64].with_capacity(num_dyn_imp)
    var got_dyn_ids = Vec[i64].new()
    var di: i64 = 0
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

    let start_asm = if inp.shared { x64_new() } else { build_start_stub(inp.entry_fn, inp.init_fn, use_ret_as_exit) }

    // 5. Partition live mutable Grace globals into `.data` (initialized) and `.bss` (zero-init)
    let num_globs = inp.glob_sizes.len()
    var glob_live = Vec[i64].zeroed(num_globs)
    var ro_used = is_dyn
    var bt_anchor_live = false
    if is_dyn || st.num_objs > 0 {
        var gi0: i64 = 0
        while gi0 < num_globs { glob_live[gi0] = 1; gi0 += 1 }
    }
    var rl: i64 = 0
    while rl < num_rels {
        let rk = inp.asm.rel_kind[rl]
        let rs = inp.asm.rel_sym[rl]
        if rk == REL_PC32_GLOB && rs >= 0 && rs < num_globs {
            glob_live[rs] = 1
        } else if rk == REL_PC32_RO || rk == REL_ABS64_RO {
            ro_used = true
            if inp.bt_anchor_ro_id >= 0 && rs == inp.bt_anchor_ro_id {
                bt_anchor_live = true
            }
        }
        rl += 1
    }
    var glob_is_data = Vec.with_capacity(num_globs)
    var glob_local_off = Vec.with_capacity(num_globs)
    var glob_eff_size = Vec.with_capacity(num_globs)
    var glob_init_val = Vec.with_capacity(num_globs)
    var glob_init_ro = Vec.with_capacity(num_globs)

    var data_sz: i64 = 0
    var bss_sz: i64 = 0
    var num_glob_relatives: i64 = 0
    var gid: i64 = 0
    while gid < num_globs {
        if glob_live[gid] == 0 {
            glob_is_data.push(0)
            glob_local_off.push(0)
            glob_eff_size.push(0)
            glob_init_val.push(0)
            glob_init_ro.push(-1)
            gid += 1
            continue
        }
        var sz = inp.glob_sizes[gid]
        if sz < 8 { sz = 8 }
        sz = align_up(sz, 8)
        let ga = if sz >= 16 { 16 } else { 8 }

        var ro_id: i64 = -1
        if gid < inp.glob_ro_id.len() { ro_id = inp.glob_ro_id[gid] }
        if ro_id >= 0 {
            ro_used = true
            if inp.bt_anchor_ro_id >= 0 && ro_id == inp.bt_anchor_ro_id {
                bt_anchor_live = true
            }
        }
        var ival: i64 = 0
        if gid < inp.glob_init_i64.len() { ival = inp.glob_init_i64[gid] }

        let hook = is_dyn && (gid == inp.pthread_create_global || gid == inp.pthread_join_global)
        if ro_id >= 0 || ival != 0 || hook {
            data_sz = align_up(data_sz, ga)
            glob_is_data.push(1)
            glob_local_off.push(data_sz)
            data_sz += sz
            if inp.shared && (ro_id >= 0 || hook) {
                num_glob_relatives += 1
            }
        } else {
            bss_sz = align_up(bss_sz, ga)
            glob_is_data.push(0)
            glob_local_off.push(bss_sz)
            bss_sz += sz
        }
        glob_eff_size.push(sz)
        glob_init_val.push(ival)
        glob_init_ro.push(ro_id)
        gid += 1
    }

    // Count exact `.rela.dyn` entries
    var num_rela_dyn = num_dyn_got + num_obj_abs64_ext
    if inp.shared {
        num_rela_dyn += num_local_got + num_glob_relatives + num_obj_abs64_def
    }

    // Measure static object merged section sizes
    var obj_has_ro = false
    var obj_has_rw = st.common_sizes.len() > 0
    var ssi: i64 = 0
    while ssi < st.sec_seg.len() {
        let sg = st.sec_seg[ssi]
        if sg == OBJ_SEG_RO { obj_has_ro = true }
        else if sg == OBJ_SEG_RW || sg == OBJ_SEG_BSS { obj_has_rw = true }
        ssi += 1
    }
    if obj_has_ro { ro_used = true }

    // 6. Build `.dynstr`, `DT_NEEDED`, `DT_SONAME`, and SysV `.hash` if dynamic
    let num_exp = if inp.shared { inp.export_names.len() } else { 0 }
    let total_dynsym = num_dyn_imp + num_exp
    var dynstr = Bytes.with_capacity(256)
    var needed = Vec[i64].new()
    var soname_off: i64 = 0
    var sym_str_offs = Vec.with_capacity(total_dynsym)
    var hash_nbucket: i64 = 0
    var hash_nchain: i64 = 0
    var hash_buckets = Vec.new()
    var hash_chains = Vec.new()

    if is_dyn {
        dynstr.push(0) // Index 0 = ""
        if inp.shared && str.len(inp.soname) > 0 {
            soname_off = dynstr.len()
            dynstr.push_str(inp.soname)
            dynstr.push(0)
        }
        var seen_libs = StrVec.with_capacity(8)
        if inp.musl {
            add_library_uniq(mut dynstr, mut needed, mut seen_libs, "libc.so")
        } else {
            add_library_uniq(mut dynstr, mut needed, mut seen_libs, "libc.so.6")
            if !inp.shared {
                add_library_uniq(mut dynstr, mut needed, mut seen_libs, "libdl.so.2")
            }
            var pi_chk: i64 = 0
            while pi_chk < num_dyn_imp {
                if str.starts_with(dyn_names.get(pi_chk), "pthread_") {
                    add_library_uniq(mut dynstr, mut needed, mut seen_libs, "libpthread.so.0")
                    break
                }
                pi_chk += 1
            }
        }
        var lli: i64 = 0
        while lli < inp.link_libs.len() {
            let raw_lib = inp.link_libs.get(lli)
            if !elf_is_static_path(raw_lib) {
                add_library_uniq(mut dynstr, mut needed, mut seen_libs, elf_normalize_lib(raw_lib, inp.musl))
            }
            lli += 1
        }

        var ei: i64 = 0
        while ei < num_dyn_imp {
            sym_str_offs.push(dynstr.len())
            dynstr.push_str(dyn_names.get(ei))
            dynstr.push(0)
            ei += 1
        }
        ei = 0
        while ei < num_exp {
            sym_str_offs.push(dynstr.len())
            dynstr.push_str(inp.export_names.get(ei))
            dynstr.push(0)
            ei += 1
        }

        hash_nbucket = total_dynsym + 1
        hash_nchain = total_dynsym + 1
        var bi: i64 = 0
        while bi < hash_nbucket { hash_buckets.push(0); bi += 1 }
        var ci: i64 = 0
        while ci < hash_nchain { hash_chains.push(0); ci += 1 }

        ei = 0
        while ei < total_dynsym {
            let sym_idx = ei + 1
            let nm = if ei < num_dyn_imp { dyn_names.get(ei) } else { inp.export_names.get(ei - num_dyn_imp) }
            let h = elf_sysv_hash(nm)
            let b = h % hash_nbucket
            hash_chains[sym_idx] = hash_buckets[b]
            hash_buckets[b] = sym_idx
            ei += 1
        }
    }

    // Compact read-only trap symbol table: only emitted when `backtrace: .OnTrap`
    // produced the dedicated `bt_anchor_ro_id` slot and it is live in this image.
    let orig_ro_len = inp.rodata.len()
    var bt_anchor_off: i64 = -1
    var bt_sym_off: i64 = -1
    var rodata = inp.rodata
    if !inp.shared && bt_anchor_live &&
       inp.bt_anchor_ro_id >= 0 && inp.bt_anchor_ro_id < inp.ro_offs.len()
    {
        let cand_off = inp.ro_offs[inp.bt_anchor_ro_id]
        if cand_off >= 0 && cand_off < orig_ro_len {
            rodata = bt_build_rodata(
                inp.rodata, cand_off, inp.asm.fn_offs, inp.bt_fn_names, 0, 0, 0,
            )
            if rodata.len() > orig_ro_len {
                bt_anchor_off = cand_off
                bt_sym_off = bt_align8(orig_ro_len)
            }
        }
    }

    // 7. Determine active segments and program header count
    let base_vaddr = if inp.shared { 0 } else { ELF_BASE_VADDR }
    let pack_ro_in_rx = !is_dyn && ro_used && (rodata.len() > 0 || obj_has_ro)
    let has_ro = is_dyn
    let has_rw = is_dyn || total_got > 0 || data_sz > 0 || bss_sz > 0 || obj_has_rw || has_so_init
    var phnum: i64 = 2 // PT_LOAD(RX) + PT_GNU_STACK
    if inp.shared {
        phnum = 5 // PT_LOAD(RX), PT_LOAD(RO), PT_LOAD(RW), PT_DYNAMIC, PT_GNU_STACK
    } else if is_dyn {
        phnum = 7 // PT_PHDR, PT_INTERP, PT_LOAD(RX), PT_LOAD(RO), PT_LOAD(RW), PT_DYNAMIC, PT_GNU_STACK
    } else {
        if has_rw { phnum += 1 }
    }

    // 8. Compute exact page-aligned segment layout (p_offset % 0x1000 == p_vaddr % 0x1000)
    // Segment 1 (RX): Ehdr + Phdrs + [_start | _grace_so_init] + Grace .text + static .o RX + [.plt] + [packed RO]
    let ehdr_sz: i64 = 64
    let phdrs_sz: i64 = phnum * 56
    let start_off = align_up(ehdr_sz + phdrs_sz, 16)
    let start_vaddr = base_vaddr + start_off

    let compact_tiny = !is_dyn && !pack_ro_in_rx && !has_rw && st.num_objs == 0 && text_len <= 64
    let stub_len = if inp.shared {
        if has_so_init { SO_INIT_STUB_SIZE } else { 0 }
    } else {
        start_asm.code.len()
    }
    // In pure static executables with hot/cold split `.rodata`, place hot `.rodata`
    // immediately before `.text` (same startup folio as `_start` + `main`) and cold
    // `.rodata` (trap strings + large embedded blobs) immediately after `.text`,
    // followed by static `.o` RX/RO (e.g. cold C archives like libquickjs.a).
    // Compute `split_ro` from the original `rodata` length so appending the
    // optional `.OnTrap` symbol table never flips the split decision.
    let split_ro = pack_ro_in_rx && inp.ro_cold_split > 0 && inp.ro_cold_split < orig_ro_len
    var rodata_off: i64 = 0
    var rodata_vaddr: i64 = 0
    var rodata_cold_off: i64 = 0
    var rodata_cold_vaddr: i64 = 0
    var rodata_end: i64 = 0
    var text_off: i64 = 0
    if split_ro {
        rodata_off = align_up(start_off + stub_len, 32)
        rodata_vaddr = base_vaddr + rodata_off
        text_off = align_up(rodata_off + inp.ro_cold_split, 16)
    } else {
        text_off = if compact_tiny { start_off + stub_len } else { align_up(start_off + stub_len, 16) }
    }
    let text_vaddr = base_vaddr + text_off
    var rx_cur = text_off + inp.asm.code.len()
    if split_ro {
        rodata_cold_off = align_up(rx_cur, 32)
        rodata_cold_vaddr = base_vaddr + rodata_cold_off
        rx_cur = rodata_cold_off + (rodata.len() - inp.ro_cold_split)
    } else if pack_ro_in_rx {
        rodata_off = align_up(rx_cur, 32)
        rodata_vaddr = base_vaddr + rodata_off
        rx_cur = rodata_off + rodata.len()
    }

    // Assign static `.o` RX section offsets & vaddrs
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            rx_cur = align_up(rx_cur, st.sec_align[ssi])
            st.sec_out_off[ssi] = rx_cur
            st.sec_out_vaddr[ssi] = base_vaddr + rx_cur
            rx_cur += st.sec_size[ssi]
        }
        ssi += 1
    }

    var plt_off: i64 = rx_cur
    var plt_vaddr: i64 = base_vaddr + plt_off
    var plt_sz: i64 = 0
    if num_plt > 0 {
        plt_off = align_up(rx_cur, 16)
        plt_vaddr = base_vaddr + plt_off
        plt_sz = 16 + num_plt * 16
        rx_cur = plt_off + plt_sz
    }
    var rx_end: i64 = rx_cur

    // Segment 2 (RO): [.interp + .hash + .dynsym + .dynstr + .rela.dyn + .rela.plt] + Grace .rodata + static .o RO
    let interp_str = if inp.musl { "/lib/ld-musl-x86_64.so.1" } else { "/lib64/ld-linux-x86-64.so.2" }
    let interp_sz = str.len(interp_str) + 1

    var seg2_off: i64 = 0
    var seg2_vdelta: i64 = 0
    var seg2_vaddr: i64 = 0
    var seg2_sz: i64 = 0
    var interp_off: i64 = 0
    var interp_vaddr: i64 = 0
    var hash_off: i64 = 0
    var hash_vaddr: i64 = 0
    var hash_sz: i64 = 0
    var dynsym_off: i64 = 0
    var dynsym_vaddr: i64 = 0
    var dynsym_sz: i64 = 0
    var dynstr_off: i64 = 0
    var dynstr_vaddr: i64 = 0
    var rela_dyn_off: i64 = 0
    var rela_dyn_vaddr: i64 = 0
    var rela_dyn_sz: i64 = 0
    var rela_plt_off: i64 = 0
    var rela_plt_vaddr: i64 = 0
    var rela_plt_sz: i64 = 0

    if pack_ro_in_rx {
        var pcur = rx_end
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RO {
                pcur = align_up(pcur, st.sec_align[ssi])
                st.sec_out_off[ssi] = pcur
                st.sec_out_vaddr[ssi] = base_vaddr + pcur
                pcur += st.sec_size[ssi]
            }
            ssi += 1
        }
        rodata_end = pcur
        rx_end = pcur
    }

    if has_ro {
        let rx_last_vpage = (base_vaddr + rx_end - 1) & -ELF_PAGE_SIZE
        seg2_off = rx_end
        seg2_vdelta = elf_next_vdelta(base_vaddr, rx_last_vpage, 0, seg2_off)
        seg2_vaddr = base_vaddr + seg2_off + seg2_vdelta
        var cur = seg2_off
        if is_dyn {
            if !inp.shared {
                interp_off = cur
                interp_vaddr = base_vaddr + interp_off + seg2_vdelta
                cur += interp_sz
            }

            cur = align_up(cur, 4)
            hash_off = cur
            hash_vaddr = base_vaddr + hash_off + seg2_vdelta
            hash_sz = (2 + hash_nbucket + hash_nchain) * 4
            cur += hash_sz

            cur = align_up(cur, 8)
            dynsym_off = cur
            dynsym_vaddr = base_vaddr + dynsym_off + seg2_vdelta
            dynsym_sz = (1 + total_dynsym) * 24
            cur += dynsym_sz

            dynstr_off = cur
            dynstr_vaddr = base_vaddr + dynstr_off + seg2_vdelta
            cur += dynstr.len()

            if num_rela_dyn > 0 {
                cur = align_up(cur, 8)
                rela_dyn_off = cur
                rela_dyn_vaddr = base_vaddr + rela_dyn_off + seg2_vdelta
                rela_dyn_sz = num_rela_dyn * 24
                cur += rela_dyn_sz
            }

            if num_plt > 0 {
                cur = align_up(cur, 8)
                rela_plt_off = cur
                rela_plt_vaddr = base_vaddr + rela_plt_off + seg2_vdelta
                rela_plt_sz = num_plt * 24
                cur += rela_plt_sz
            }
        }
        if rodata.len() > 0 || obj_has_ro {
            // 32-byte alignment guarantees AVX2 aligned loads from `.rodata`
            cur = align_up(cur, 32)
        }
        rodata_off = cur
        rodata_vaddr = base_vaddr + rodata_off + seg2_vdelta
        cur += rodata.len()
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RO {
                cur = align_up(cur, st.sec_align[ssi])
                st.sec_out_off[ssi] = cur
                st.sec_out_vaddr[ssi] = base_vaddr + cur + seg2_vdelta
                cur += st.sec_size[ssi]
            }
            ssi += 1
        }
        rodata_end = cur
        seg2_sz = cur - seg2_off
    }

    if bt_anchor_off >= 0 && bt_sym_off > 0 && !inp.shared {
        let anchor_vaddr = if split_ro && bt_anchor_off >= inp.ro_cold_split {
            rodata_cold_vaddr + (bt_anchor_off - inp.ro_cold_split)
        } else {
            rodata_vaddr + bt_anchor_off
        }
        let symtab_vaddr = if split_ro {
            rodata_cold_vaddr + (bt_sym_off - inp.ro_cold_split)
        } else {
            rodata_vaddr + bt_sym_off
        }
        let text_end_vaddr = text_vaddr + inp.asm.code.len()
        bt_patch_symtab(
            mut rodata, bt_anchor_off, bt_sym_off,
            text_vaddr, text_end_vaddr, anchor_vaddr, symtab_vaddr,
        )
    }

    // Count exact `.dynamic` tag count
    var dyn_tag_cnt: i64 = 0
    if is_dyn {
        dyn_tag_cnt = needed.len() + 6 // HASH, STRTAB, SYMTAB, STRSZ, SYMENT, DT_NULL
        if soname_off > 0 { dyn_tag_cnt += 1 }
        if has_so_init { dyn_tag_cnt += 1 }
        if num_rela_dyn > 0 || num_plt > 0 { dyn_tag_cnt += 1 } // DT_RELAENT
        if num_rela_dyn > 0 { dyn_tag_cnt += 2 }                // DT_RELA, DT_RELASZ
        if num_plt > 0 { dyn_tag_cnt += 4 }                     // DT_PLTGOT, DT_PLTRELSZ, DT_PLTREL, DT_JMPREL
    }

    // Segment 3 (RW): [.dynamic + .got.plt + .got] + Grace .data + static .o RW + .bss
    var seg3_off: i64 = 0
    var seg3_vdelta: i64 = 0
    var seg3_vaddr: i64 = 0
    var seg3_filesz: i64 = 0
    var seg3_memsz: i64 = 0
    var dyn_off: i64 = 0
    var dyn_vaddr: i64 = 0
    var dyn_sz: i64 = 0
    var got_plt_off: i64 = 0
    var got_plt_vaddr: i64 = 0
    var got_plt_sz: i64 = 0
    var got_off: i64 = 0
    var got_vaddr: i64 = 0
    var got_sz: i64 = 0
    var data_off: i64 = 0
    var data_vaddr: i64 = 0
    var data_end: i64 = 0
    var so_tls_vaddr: i64 = 0
    var bss_vaddr: i64 = 0
    var bss_end_vaddr: i64 = 0

    if has_rw {
        let prev_end = if has_ro { seg2_off + seg2_sz } else { rx_end }
        let prev_vdelta = if has_ro { seg2_vdelta } else { 0 }
        let prev_last_vpage = (base_vaddr + prev_end - 1 + prev_vdelta) & -ELF_PAGE_SIZE
        seg3_off = align_up(prev_end, if is_dyn { 8 } else { 16 })
        seg3_vdelta = elf_next_vdelta(base_vaddr, prev_last_vpage, prev_vdelta, seg3_off)
        seg3_vaddr = base_vaddr + seg3_off + seg3_vdelta
        var cur = seg3_off
        if is_dyn {
            dyn_off = cur
            dyn_vaddr = base_vaddr + dyn_off + seg3_vdelta
            dyn_sz = dyn_tag_cnt * 16
            cur += dyn_sz

            if num_plt > 0 {
                cur = align_up(cur, 8)
                got_plt_off = cur
                got_plt_vaddr = base_vaddr + got_plt_off + seg3_vdelta
                got_plt_sz = (3 + num_plt) * 8
                cur += got_plt_sz
            }
        }
        if total_got > 0 {
            cur = align_up(cur, 8)
            got_off = cur
            got_vaddr = base_vaddr + got_off + seg3_vdelta
            got_sz = total_got * 8
            cur += got_sz
        }
        cur = align_up(cur, 16)
        data_off = cur
        data_vaddr = base_vaddr + data_off + seg3_vdelta
        cur += data_sz

        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RW {
                cur = align_up(cur, st.sec_align[ssi])
                st.sec_out_off[ssi] = cur
                st.sec_out_vaddr[ssi] = base_vaddr + cur + seg3_vdelta
                cur += st.sec_size[ssi]
            }
            ssi += 1
        }
        data_end = cur

        // Ensure at least 16 file-backed zero bytes in RW PT_LOAD when pure `.bss`
        // so Linux `load_elf_binary` always creates a clean VMA before `vm_brk`.
        if cur == seg3_off { cur += 16 }
        seg3_filesz = cur - seg3_off

        var bcur = base_vaddr + align_up(cur, 16) + seg3_vdelta
        if has_so_init {
            so_tls_vaddr = bcur
            bcur += 64
        }
        bss_vaddr = bcur
        bcur += bss_sz

        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_BSS {
                bcur = align_up(bcur, st.sec_align[ssi])
                st.sec_out_vaddr[ssi] = bcur
                bcur += st.sec_size[ssi]
            }
            ssi += 1
        }
        var ci_com: i64 = 0
        while ci_com < st.common_sizes.len() {
            bcur = align_up(bcur, st.common_aligns[ci_com])
            st.common_vaddrs[ci_com] = bcur
            bcur += st.common_sizes[ci_com]
            ci_com += 1
        }
        bss_end_vaddr = bcur
        seg3_memsz = bss_end_vaddr - seg3_vaddr
    }

    // 9. Resolve Grace global virtual addresses
    var glob_vaddrs = Vec.with_capacity(num_globs)
    gid = 0
    while gid < num_globs {
        if glob_is_data[gid] != 0 {
            glob_vaddrs.push(data_vaddr + glob_local_off[gid])
        } else {
            glob_vaddrs.push(bss_vaddr + glob_local_off[gid])
        }
        gid += 1
    }

    // 10. Prepare Section Header Table metadata (only for ET_DYN shared libraries)
    var shstrtab = Bytes.new()
    var shstr_off: i64 = 0
    var shdr_off: i64 = 0
    var shnum: i64 = 0
    var shstrndx: i64 = 0
    var sh_name_text: i64 = 0
    var sh_name_dynsym: i64 = 0
    var sh_name_dynstr: i64 = 0
    var sh_name_hash: i64 = 0
    var sh_name_rela_dyn: i64 = 0
    var sh_name_rela_plt: i64 = 0
    var sh_name_rodata: i64 = 0
    var sh_name_dynamic: i64 = 0
    var sh_name_got: i64 = 0
    var sh_name_data: i64 = 0
    var sh_name_bss: i64 = 0
    var sh_name_shstr: i64 = 0

    var payload_end = rx_end
    if has_rw {
        payload_end = seg3_off + seg3_filesz
    } else if has_ro {
        payload_end = seg2_off + seg2_sz
    }
    var total_file_sz = payload_end

    if inp.shared {
        shstrtab.push(0)
        sh_name_text     = add_shstr(mut shstrtab, ".text")
        sh_name_dynsym   = add_shstr(mut shstrtab, ".dynsym")
        sh_name_dynstr   = add_shstr(mut shstrtab, ".dynstr")
        sh_name_hash     = add_shstr(mut shstrtab, ".hash")
        sh_name_rela_dyn = add_shstr(mut shstrtab, ".rela.dyn")
        sh_name_rela_plt = add_shstr(mut shstrtab, ".rela.plt")
        sh_name_rodata   = add_shstr(mut shstrtab, ".rodata")
        sh_name_dynamic  = add_shstr(mut shstrtab, ".dynamic")
        sh_name_got      = add_shstr(mut shstrtab, ".got")
        sh_name_data     = add_shstr(mut shstrtab, ".data")
        sh_name_bss      = add_shstr(mut shstrtab, ".bss")
        sh_name_shstr    = add_shstr(mut shstrtab, ".shstrtab")
        // Fixed section index layout:
        //  0: NULL, 1: .text, 2: .dynsym, 3: .dynstr, 4: .hash,
        //  5: .rela.dyn, 6: .rela.plt, 7: .rodata, 8: .dynamic,
        //  9: .got, 10: .data, 11: .bss, 12: .shstrtab
        shnum = 13
        shstrndx = 12
        shstr_off = payload_end
        shdr_off = align_up(shstr_off + shstrtab.len(), 8)
        total_file_sz = shdr_off + shnum * 64
    }

    var elf = Bytes.with_capacity(total_file_sz)

    // 11. Emit Elf64_Ehdr (64 bytes)
    elf.push(0x7F); elf.push(0x45); elf.push(0x4C); elf.push(0x46) // \x7fELF
    elf.push(2)   // ELFCLASS64
    elf.push(1)   // ELFDATA2LSB
    elf.push(1)   // EV_CURRENT
    elf.push(0)   // ELFOSABI_NONE
    var z: i64 = 0
    while z < 8 { elf.push(0); z += 1 }
    elf.push_u16_le(if inp.shared { 3 } else { 2 })        // ET_DYN (3) or ET_EXEC (2)
    elf.push_u16_le(62)                                    // EM_X86_64
    elf.push_u32_le(1)                                     // EV_CURRENT
    elf.push_u64_le(if inp.shared { 0 } else { start_vaddr }) // e_entry
    elf.push_u64_le(64)                                    // e_phoff = 64
    elf.push_u64_le(shdr_off)                              // e_shoff
    elf.push_u32_le(0)                                     // e_flags
    elf.push_u16_le(64)                                    // e_ehsize
    elf.push_u16_le(56)                                    // e_phentsize
    elf.push_u16_le(phnum)                                 // e_phnum
    elf.push_u16_le(if inp.shared { 64 } else { 0 })       // e_shentsize
    elf.push_u16_le(shnum)                                 // e_shnum
    elf.push_u16_le(shstrndx)                              // e_shstrndx

    // 12. Emit Elf64_Phdr table
    if is_dyn && !inp.shared {
        emit_phdr(mut elf, PT_PHDR, PF_R, 64, base_vaddr + 64, phdrs_sz, phdrs_sz, 8)
        emit_phdr(mut elf, PT_INTERP, PF_R, interp_off, interp_vaddr, interp_sz, interp_sz, 1)
    }
    emit_phdr(mut elf, PT_LOAD, PF_R | PF_X, 0, base_vaddr, rx_end, rx_end, ELF_PAGE_SIZE)
    if has_ro {
        emit_phdr(mut elf, PT_LOAD, PF_R, seg2_off, seg2_vaddr, seg2_sz, seg2_sz, ELF_PAGE_SIZE)
    }
    if has_rw {
        emit_phdr(mut elf, PT_LOAD, PF_R | PF_W, seg3_off, seg3_vaddr, seg3_filesz, seg3_memsz, ELF_PAGE_SIZE)
    }
    if is_dyn {
        emit_phdr(mut elf, PT_DYNAMIC, PF_R | PF_W, dyn_off, dyn_vaddr, dyn_sz, dyn_sz, 8)
    }
    emit_phdr(mut elf, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 16)

    // 13. Emit `_start` trampoline (ET_EXEC) or `_grace_so_init` stub (ET_DYN)
    pad_to(mut elf, start_off)
    if inp.shared {
        if has_so_init {
            let env_got_vaddr = got_vaddr + dyn_got_idx[environ_dyn_id] * 8
            emit_so_init_stub(mut elf, start_vaddr, env_got_vaddr, so_tls_vaddr, text_vaddr + inp.asm.fn_offs[inp.init_fn])
        }
    } else {
        elf.push_bytes(start_asm.code)
        var sr: i64 = 0
        while sr < start_asm.rel_pos.len() {
            let rpos = start_asm.rel_pos[sr]
            let rsym = start_asm.rel_sym[sr]
            let target = text_vaddr + inp.asm.fn_offs[rsym]
            let patch_vaddr = start_vaddr + rpos
            put_u32_le(mut elf, start_off + rpos, target - (patch_vaddr + 4))
            sr += 1
        }
    }

    // 14. Emit [hot Grace `.rodata`], Grace `.text`, [cold Grace `.rodata`], static `.o` RX, `.plt`, and packed `.o` RO
    if split_ro {
        pad_to(mut elf, rodata_off)
        elf.push_bytes_slice(rodata, 0, inp.ro_cold_split)
        pad_to(mut elf, text_off)
        elf.push_bytes(inp.asm.code)
        pad_to(mut elf, rodata_cold_off)
        elf.push_bytes_slice(rodata, inp.ro_cold_split, rodata.len() - inp.ro_cold_split)
    } else {
        pad_to(mut elf, text_off)
        elf.push_bytes(inp.asm.code)
        if pack_ro_in_rx {
            pad_to(mut elf, rodata_off)
            elf.push_bytes(rodata)
        }
    }
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            pad_to(mut elf, st.sec_out_off[ssi])
            elf.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
        }
        ssi += 1
    }

    if num_plt > 0 {
        pad_to(mut elf, plt_off)
        let push_disp = (got_plt_vaddr + 8) - (plt_vaddr + 6)
        let jmp_disp  = (got_plt_vaddr + 16) - (plt_vaddr + 12)
        elf.push(0xFF); elf.push(0x35); elf.push_u32_le(push_disp)
        elf.push(0xFF); elf.push(0x25); elf.push_u32_le(jmp_disp)
        elf.push(0x0F); elf.push(0x1F); elf.push(0x40); elf.push(0x00)

        var pi: i64 = 0
        while pi < num_plt {
            let entry_vaddr = plt_vaddr + 16 + pi * 16
            let slot_vaddr  = got_plt_vaddr + (3 + pi) * 8
            let d_got = slot_vaddr - (entry_vaddr + 6)
            let d_plt0 = plt_vaddr - (entry_vaddr + 16)
            elf.push(0xFF); elf.push(0x25); elf.push_u32_le(d_got)
            elf.push(0x68); elf.push_u32_le(pi)
            elf.push(0xE9); elf.push_u32_le(d_plt0)
            pi += 1
        }
    }

    if pack_ro_in_rx {
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RO {
                pad_to(mut elf, st.sec_out_off[ssi])
                elf.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
            }
            ssi += 1
        }
    }

    // 15. Collect `.rela.dyn` entries and emit Segment 2 (RO)
    var rela_dyn_offs = Vec[i64].with_capacity(num_rela_dyn)
    var rela_dyn_infos = Vec[i64].with_capacity(num_rela_dyn)
    var rela_dyn_adds = Vec[i64].with_capacity(num_rela_dyn)

    // Populate dynamic GOT relocations (`R_X86_64_GLOB_DAT`)
    var gdi: i64 = 0
    while gdi < num_dyn_got {
        let did = got_dyn_ids[gdi]
        let sym_idx = did + 1
        rela_dyn_offs.push(got_vaddr + gdi * 8)
        rela_dyn_infos.push((sym_idx << 32) | R_X86_64_GLOB_DAT)
        rela_dyn_adds.push(0)
        gdi += 1
    }

    if has_ro {
        pad_to(mut elf, seg2_off)
        if is_dyn {
            if !inp.shared {
                pad_to(mut elf, interp_off)
                elf.push_str(interp_str)
                elf.push(0)
            }

            pad_to(mut elf, hash_off)
            elf.push_u32_le(hash_nbucket)
            elf.push_u32_le(hash_nchain)
            var hi: i64 = 0
            while hi < hash_nbucket { elf.push_u32_le(hash_buckets[hi]); hi += 1 }
            hi = 0
            while hi < hash_nchain { elf.push_u32_le(hash_chains[hi]); hi += 1 }

            pad_to(mut elf, dynsym_off)
            var z0: i64 = 0
            while z0 < 24 { elf.push(0); z0 += 1 }
            var si: i64 = 0
            while si < num_dyn_imp {
                let stype = if dyn_need_plt[si] != 0 && dyn_need_got[si] == 0 { ELF_STT_FUNC } else { ELF_STT_NOTYPE }
                let sinfo = (dyn_binds[si] << 4) | stype
                elf.push_u32_le(sym_str_offs[si])
                elf.push(sinfo)
                elf.push(0)
                elf.push_u16_le(0) // SHN_UNDEF
                elf.push_u64_le(0)
                elf.push_u64_le(0)
                si += 1
            }
            si = 0
            while si < num_exp {
                let efid = inp.export_fids[si]
                let fvaddr = text_vaddr + inp.asm.fn_offs[efid]
                elf.push_u32_le(sym_str_offs[num_dyn_imp + si])
                elf.push(0x12)     // (STB_GLOBAL << 4) | STT_FUNC
                elf.push(0)        // STV_DEFAULT
                elf.push_u16_le(1) // section 1 = .text
                elf.push_u64_le(fvaddr)
                elf.push_u64_le(0)
                si += 1
            }

            pad_to(mut elf, dynstr_off)
            elf.push_bytes(dynstr)

            // Reserve `.rela.dyn` bytes (filled right after relocation pass)
            if num_rela_dyn > 0 {
                pad_to(mut elf, rela_dyn_off + rela_dyn_sz)
            }

            // Emit `.rela.plt` (`R_X86_64_JUMP_SLOT`)
            if num_plt > 0 {
                pad_to(mut elf, rela_plt_off)
                var rpi: i64 = 0
                while rpi < num_plt {
                    let slot_vaddr = got_plt_vaddr + (3 + rpi) * 8
                    let sym_idx = plt_dyn_ids[rpi] + 1
                    let r_info = (sym_idx << 32) | R_X86_64_JUMP_SLOT
                    elf.push_u64_le(slot_vaddr)
                    elf.push_u64_le(r_info)
                    elf.push_u64_le(0)
                    rpi += 1
                }
            }
        }

        // Grace `.rodata` + static `.o` RO sections
        pad_to(mut elf, rodata_off)
        elf.push_bytes(rodata)
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RO {
                pad_to(mut elf, st.sec_out_off[ssi])
                elf.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
            }
            ssi += 1
        }
    }

    // 16. Emit Segment 3 (RW): [.dynamic + .got.plt + .got] + Grace `.data` + static `.o` RW
    if has_rw {
        pad_to(mut elf, seg3_off)
        if is_dyn {
            pad_to(mut elf, dyn_off)
            for library in needed { emit_dyn_entry(mut elf, DT_NEEDED, library) }
            if soname_off > 0 { emit_dyn_entry(mut elf, DT_SONAME, soname_off) }
            if has_so_init { emit_dyn_entry(mut elf, DT_INIT, start_vaddr) }
            emit_dyn_entry(mut elf, DT_HASH,    hash_vaddr)
            emit_dyn_entry(mut elf, DT_STRTAB,  dynstr_vaddr)
            emit_dyn_entry(mut elf, DT_SYMTAB,  dynsym_vaddr)
            emit_dyn_entry(mut elf, DT_STRSZ,   dynstr.len())
            emit_dyn_entry(mut elf, DT_SYMENT,  24)
            if num_rela_dyn > 0 || num_plt > 0 {
                emit_dyn_entry(mut elf, DT_RELAENT, 24)
            }
            if num_rela_dyn > 0 {
                emit_dyn_entry(mut elf, DT_RELA_TAG, rela_dyn_vaddr)
                emit_dyn_entry(mut elf, DT_RELASZ,   rela_dyn_sz)
            }
            if num_plt > 0 {
                emit_dyn_entry(mut elf, DT_PLTGOT,   got_plt_vaddr)
                emit_dyn_entry(mut elf, DT_PLTRELSZ, rela_plt_sz)
                emit_dyn_entry(mut elf, DT_PLTREL,   DT_RELA_TAG)
                emit_dyn_entry(mut elf, DT_JMPREL,   rela_plt_vaddr)
            }
            emit_dyn_entry(mut elf, DT_NULL, 0)

            if num_plt > 0 {
                pad_to(mut elf, got_plt_off)
                elf.push_u64_le(dyn_vaddr)
                elf.push_u64_le(0)
                elf.push_u64_le(0)
                var gi_plt: i64 = 0
                while gi_plt < num_plt {
                    elf.push_u64_le(plt_vaddr + 16 + gi_plt * 16 + 6)
                    gi_plt += 1
                }
            }
        }
        if total_got > 0 {
            pad_to(mut elf, got_off)
            // Dynamic GOT slots (filled at runtime via R_X86_64_GLOB_DAT)
            var zi: i64 = 0
            while zi < num_dyn_got {
                elf.push_u64_le(0)
                zi += 1
            }
            // Local (defined-symbol) GOT slots
            var lgi: i64 = 0
            while lgi < num_local_got {
                let (ok_v, sv) = resolve_obj_sym_defined_vaddr(
                    st, local_got_obj[lgi], local_got_sym[lgi], gexp_map, inp, text_vaddr,
                )
                if !ok_v { return Bytes.new() }
                if inp.shared {
                    elf.push_u64_le(sv)
                    rela_dyn_offs.push(got_vaddr + (num_dyn_got + lgi) * 8)
                    rela_dyn_infos.push(R_X86_64_RELATIVE)
                    rela_dyn_adds.push(sv)
                } else {
                    elf.push_u64_le(sv)
                }
                lgi += 1
            }
        }

        // Grace `.data`
        pad_to(mut elf, data_off)
        gid = 0
        while gid < num_globs {
            if glob_live[gid] != 0 && glob_is_data[gid] != 0 {
                let target_off = data_off + glob_local_off[gid]
                let target_vaddr = data_vaddr + glob_local_off[gid]
                pad_to(mut elf, target_off)
                let ro_id = glob_init_ro[gid]
                if create_dyn_id >= 0 && gid == inp.pthread_create_global {
                    let pv = plt_vaddr + (dyn_plt_idx[create_dyn_id] + 1) * 16
                    elf.push_u64_le(pv)
                    if inp.shared {
                        rela_dyn_offs.push(target_vaddr)
                        rela_dyn_infos.push(R_X86_64_RELATIVE)
                        rela_dyn_adds.push(pv)
                    }
                } else if join_dyn_id >= 0 && gid == inp.pthread_join_global {
                    let pv = plt_vaddr + (dyn_plt_idx[join_dyn_id] + 1) * 16
                    elf.push_u64_le(pv)
                    if inp.shared {
                        rela_dyn_offs.push(target_vaddr)
                        rela_dyn_infos.push(R_X86_64_RELATIVE)
                        rela_dyn_adds.push(pv)
                    }
                } else if ro_id >= 0 {
                    if ro_id >= inp.ro_offs.len() { return Bytes.new() }
                    let roff = inp.ro_offs[ro_id]
                    let rv = if split_ro && roff >= inp.ro_cold_split {
                        rodata_cold_vaddr + (roff - inp.ro_cold_split)
                    } else {
                        rodata_vaddr + roff
                    }
                    elf.push_u64_le(rv)
                    if inp.shared {
                        rela_dyn_offs.push(target_vaddr)
                        rela_dyn_infos.push(R_X86_64_RELATIVE)
                        rela_dyn_adds.push(rv)
                    }
                } else {
                    elf.push_u64_le(glob_init_val[gid])
                }
                pad_to(mut elf, target_off + glob_eff_size[gid])
            }
            gid += 1
        }

        // Static `.o` RW sections
        ssi = 0
        while ssi < st.sec_seg.len() {
            if st.sec_seg[ssi] == OBJ_SEG_RW {
                pad_to(mut elf, st.sec_out_off[ssi])
                elf.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
            }
            ssi += 1
        }
        pad_to(mut elf, seg3_off + seg3_filesz)
    }

    // 17. Patch ALL Grace `.text` relocations
    var ri: i64 = 0
    while ri < num_rels {
        let pos    = inp.asm.rel_pos[ri]
        let kind   = inp.asm.rel_kind[ri]
        let sym    = inp.asm.rel_sym[ri]
        let addend = inp.asm.rel_addend[ri]
        let abs64 = kind == REL_ABS64_FN || kind == REL_ABS64_RO
        let width = if abs64 { 8 } else { 4 }
        if pos < 0 || pos > text_len - width { return Bytes.new() }
        var base: i64 = 0
        if kind == REL_PC32_FN || kind == REL_ABS64_FN {
            if sym < 0 || sym >= num_fns || inp.asm.fn_offs[sym] < 0 ||
               inp.asm.fn_offs[sym] >= text_len
            {
                return Bytes.new()
            }
            base = text_vaddr + inp.asm.fn_offs[sym]
        } else if kind == REL_PC32_RO || kind == REL_ABS64_RO {
            if sym < 0 || sym >= inp.ro_offs.len() || inp.ro_offs[sym] < 0 ||
               inp.ro_offs[sym] >= rodata.len()
            {
                return Bytes.new()
            }
            let roff = inp.ro_offs[sym]
            base = if split_ro && roff >= inp.ro_cold_split {
                rodata_cold_vaddr + (roff - inp.ro_cold_split)
            } else {
                rodata_vaddr + roff
            }
        } else if kind == REL_PC32_GLOB {
            if sym < 0 || sym >= num_globs { return Bytes.new() }
            base = glob_vaddrs[sym]
        } else if kind == REL_PC32_EXT {
            let ext_res = grace_ext_dyn[sym]
            if ext_res >= 0 {
                base = plt_vaddr + (dyn_plt_idx[ext_res] + 1) * 16
            } else if ext_res == -2 {
                let dsym = st.def_map.get_or(inp.ext_syms.get(sym), -1)
                if dsym < 0 { return Bytes.new() }
                let (ok_v, sv) = resolve_obj_sym_defined_vaddr(st, st.sym_obj[dsym], dsym, gexp_map, inp, text_vaddr)
                if !ok_v { return Bytes.new() }
                base = sv
            } else if ext_res == -3 {
                let efid = gexp_map.get_or(inp.ext_syms.get(sym), -1)
                if efid < 0 { return Bytes.new() }
                base = text_vaddr + inp.asm.fn_offs[efid]
            } else {
                return Bytes.new()
            }
        } else {
            return Bytes.new()
        }

        if abs64 {
            if inp.shared { return Bytes.new() }
            put_u64_le(mut elf, text_off + pos, base + addend)
        } else {
            let delta = base - (text_vaddr + pos + 4)
            if addend < -2147483648 - delta || addend > 2147483647 - delta {
                return Bytes.new()
            }
            put_u32_le(mut elf, text_off + pos, delta + addend)
        }
        ri += 1
    }

    // 18. Patch ALL static `.o` / `.a` relocations
    ori = 0
    while ori < st.rel_type.len() {
        let obj_id = st.rel_obj[ori]
        let fsec = st.rel_sec[ori]
        let roff = st.rel_off[ori]
        let fsym = st.rel_sym[ori]
        let rtype = st.rel_type[ori]
        let addend = st.rel_addend[ori]
        let width = if rtype == R_X86_64_64 || rtype == R_X86_64_PC64 { 8 } else { 4 }
        if roff < 0 || roff > st.sec_size[fsec] - width { return Bytes.new() }

        let file_pos = st.sec_out_off[fsec] + roff
        let patch_vaddr = st.sec_out_vaddr[fsec] + roff
        let (is_def, sym_vaddr) = resolve_obj_sym_defined_vaddr(st, obj_id, fsym, gexp_map, inp, text_vaddr)

        if rtype == R_X86_64_PC32 || rtype == R_X86_64_PLT32 {
            var target_v = sym_vaddr
            if !is_def {
                let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                if did < 0 || dyn_plt_idx[did] < 0 { return Bytes.new() }
                target_v = plt_vaddr + (dyn_plt_idx[did] + 1) * 16
            }
            let delta = target_v - patch_vaddr
            if addend < -2147483648 - delta || addend > 2147483647 - delta { return Bytes.new() }
            put_u32_le(mut elf, file_pos, delta + addend)
        } else if rtype == R_X86_64_GOTPCREL || rtype == R_X86_64_GOTPCRELX || rtype == R_X86_64_REX_GOTPCRELX {
            var slot_vaddr: i64 = 0
            if !is_def {
                let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                if did < 0 || dyn_got_idx[did] < 0 { return Bytes.new() }
                slot_vaddr = got_vaddr + dyn_got_idx[did] * 8
            } else {
                let lgot = rel_local_got[ori]
                if lgot < 0 { return Bytes.new() }
                slot_vaddr = got_vaddr + (num_dyn_got + lgot) * 8
            }
            let delta = slot_vaddr - patch_vaddr
            if addend < -2147483648 - delta || addend > 2147483647 - delta { return Bytes.new() }
            put_u32_le(mut elf, file_pos, delta + addend)
        } else if rtype == R_X86_64_64 {
            if !is_def {
                let did = dyn_map.get_or(st.sym_names.get(fsym), -1)
                if did < 0 { return Bytes.new() }
                put_u64_le(mut elf, file_pos, 0)
                rela_dyn_offs.push(patch_vaddr)
                rela_dyn_infos.push(((did + 1) << 32) | R_X86_64_64)
                rela_dyn_adds.push(addend)
            } else if inp.shared {
                put_u64_le(mut elf, file_pos, sym_vaddr + addend)
                rela_dyn_offs.push(patch_vaddr)
                rela_dyn_infos.push(R_X86_64_RELATIVE)
                rela_dyn_adds.push(sym_vaddr + addend)
            } else {
                put_u64_le(mut elf, file_pos, sym_vaddr + addend)
            }
        } else if rtype == R_X86_64_32 {
            let v = sym_vaddr + addend
            if v < 0 || v > 0xFFFFFFFF { return Bytes.new() }
            put_u32_le(mut elf, file_pos, v)
        } else if rtype == R_X86_64_32S {
            let v = sym_vaddr + addend
            if v < -2147483648 || v > 2147483647 { return Bytes.new() }
            put_u32_le(mut elf, file_pos, v)
        } else if rtype == R_X86_64_PC64 {
            put_u64_le(mut elf, file_pos, (sym_vaddr - patch_vaddr) + addend)
        } else {
            return Bytes.new()
        }
        ori += 1
    }

    // 19. Write collected `.rela.dyn` table into its reserved RO slot
    if num_rela_dyn > 0 {
        if rela_dyn_offs.len() != num_rela_dyn { return Bytes.new() }
        var rdi: i64 = 0
        while rdi < num_rela_dyn {
            let rpos = rela_dyn_off + rdi * 24
            put_u64_le(mut elf, rpos,      rela_dyn_offs[rdi])
            put_u64_le(mut elf, rpos + 8,  rela_dyn_infos[rdi])
            put_u64_le(mut elf, rpos + 16, rela_dyn_adds[rdi])
            rdi += 1
        }
    }

    // 20. Emit `.shstrtab` and Section Headers (for ET_DYN shared libraries)
    if inp.shared {
        pad_to(mut elf, shstr_off)
        elf.push_bytes(shstrtab)
        pad_to(mut elf, shdr_off)

        let text_sec_off = if has_so_init { start_off } else { text_off }
        let text_sec_vaddr = base_vaddr + text_sec_off
        let text_sec_sz = rx_end - text_sec_off
        let got_sec_off = if num_plt > 0 { got_plt_off } else { got_off }
        let got_sec_vaddr = if num_plt > 0 { got_plt_vaddr } else { got_vaddr }
        let got_sec_sz = got_plt_sz + got_sz
        let bss_sec_vaddr = if has_so_init { so_tls_vaddr } else { bss_vaddr }
        let bss_sec_sz = if bss_end_vaddr > bss_sec_vaddr { bss_end_vaddr - bss_sec_vaddr } else { 0 }

        // [0] NULL
        emit_shdr(mut elf, 0, SHT_NULL_SEC, 0, 0, 0, 0, 0, 0, 0, 0)
        // [1] .text
        emit_shdr(mut elf, sh_name_text, SHT_PROGBITS_SEC, SHF_ALLOC_SEC | SHF_EXEC_SEC,
            text_sec_vaddr, text_sec_off, text_sec_sz, 0, 0, 16, 0)
        // [2] .dynsym (sh_link = 3 .dynstr, sh_info = 1 first non-local symbol)
        emit_shdr(mut elf, sh_name_dynsym, SHT_DYNSYM_SEC, SHF_ALLOC_SEC,
            dynsym_vaddr, dynsym_off, dynsym_sz, 3, 1, 8, 24)
        // [3] .dynstr
        emit_shdr(mut elf, sh_name_dynstr, SHT_STRTAB_SEC, SHF_ALLOC_SEC,
            dynstr_vaddr, dynstr_off, dynstr.len(), 0, 0, 1, 0)
        // [4] .hash (sh_link = 2 .dynsym)
        emit_shdr(mut elf, sh_name_hash, SHT_HASH_SEC, SHF_ALLOC_SEC,
            hash_vaddr, hash_off, hash_sz, 2, 0, 4, 4)
        // [5] .rela.dyn
        emit_shdr(mut elf, sh_name_rela_dyn, SHT_RELA_SEC, SHF_ALLOC_SEC,
            rela_dyn_vaddr, rela_dyn_off, rela_dyn_sz, 2, 0, 8, 24)
        // [6] .rela.plt
        emit_shdr(mut elf, sh_name_rela_plt, SHT_RELA_SEC, SHF_ALLOC_SEC,
            rela_plt_vaddr, rela_plt_off, rela_plt_sz, 2, 0, 8, 24)
        // [7] .rodata
        emit_shdr(mut elf, sh_name_rodata, SHT_PROGBITS_SEC, SHF_ALLOC_SEC,
            rodata_vaddr, rodata_off, rodata_end - rodata_off, 0, 0, 32, 0)
        // [8] .dynamic (sh_link = 3 .dynstr)
        emit_shdr(mut elf, sh_name_dynamic, SHT_DYNAMIC_SEC, SHF_ALLOC_SEC | SHF_WRITE_SEC,
            dyn_vaddr, dyn_off, dyn_sz, 3, 0, 8, 16)
        // [9] .got
        emit_shdr(mut elf, sh_name_got, SHT_PROGBITS_SEC, SHF_ALLOC_SEC | SHF_WRITE_SEC,
            got_sec_vaddr, got_sec_off, got_sec_sz, 0, 0, 8, 8)
        // [10] .data
        emit_shdr(mut elf, sh_name_data, SHT_PROGBITS_SEC, SHF_ALLOC_SEC | SHF_WRITE_SEC,
            data_vaddr, data_off, data_end - data_off, 0, 0, 16, 0)
        // [11] .bss
        emit_shdr(mut elf, sh_name_bss, SHT_NOBITS_SEC, SHF_ALLOC_SEC | SHF_WRITE_SEC,
            bss_sec_vaddr, seg3_off + seg3_filesz, bss_sec_sz, 0, 0, 16, 0)
        // [12] .shstrtab
        emit_shdr(mut elf, sh_name_shstr, SHT_STRTAB_SEC, 0,
            0, shstr_off, shstrtab.len(), 0, 0, 1, 0)
    }

    elf
}

/// Links `inp` and writes a runnable Linux x86_64 ELF-64 executable (or `.so`
/// shared library when `inp.shared == true`) to `out_path`.
/// Returns total ELF file size in bytes on success, or `0` on failure.
pub fn elf_link_ex(inp: ElfLinkInput, out_path: str, use_ret_as_exit: bool) -> i64 with fs.Write {
    let elf = elf_link_bytes(inp, use_ret_as_exit)
    if elf.len() == 0 { return 0 }
    let parent = fs.path_parent(out_path)
    if str.len(parent) > 0 { let _ = fs.mkdir_all(parent) }
    if !fs.write_bytes(out_path, elf) { return 0 }
    if !fs.chmod_exec(out_path) { return 0 }
    elf.len()
}

/// Links `inp` to `out_path` with exit code `0` after `entry_fn()` returns.
/// Returns total ELF file size in bytes on success, or `0` on failure.
pub fn elf_link(inp: ElfLinkInput, out_path: str) -> i64 with fs.Write {
    elf_link_ex(inp, out_path, false)
}

/// Links `inp` to `out_path`, passing `entry_fn()`'s return value as the process exit code.
/// Returns total ELF file size in bytes on success, or `0` on failure.
pub fn elf_link_with_exit(inp: ElfLinkInput, out_path: str) -> i64 with fs.Write {
    elf_link_ex(inp, out_path, true)
}
