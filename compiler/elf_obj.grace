// compiler/elf_obj.grace — ELF-64 x86-64 Relocatable Object (.o) & GNU ar (.a) Reader.
//
// Parses ELF-64 ET_REL objects and GNU `!<arch>\n` static archives directly in
// pure Grace with zero external linker or archiver tools. Supports selective
// archive member extraction via fixpoint symbol resolution.

use std.str
use std.collections.{StrMap}

// Merged output segment classification for input object sections.
pub const OBJ_SEG_NONE: i64 = 0
pub const OBJ_SEG_RX:   i64 = 1
pub const OBJ_SEG_RO:   i64 = 2
pub const OBJ_SEG_RW:   i64 = 3
pub const OBJ_SEG_BSS:  i64 = 4

// ELF-64 object constants
const ELF_ET_REL:         i64 = 1
const ELF_EM_X86_64:      i64 = 62
const ELF_SHT_PROGBITS:   i64 = 1
const ELF_SHT_SYMTAB:     i64 = 2
const ELF_SHT_STRTAB:     i64 = 3
const ELF_SHT_RELA:       i64 = 4
const ELF_SHT_NOTE:       i64 = 7
const ELF_SHT_NOBITS:     i64 = 8
const ELF_SHT_INIT_ARRAY: i64 = 14
const ELF_SHT_FINI_ARRAY: i64 = 15
const ELF_SHF_WRITE:      i64 = 1
const ELF_SHF_ALLOC:      i64 = 2
const ELF_SHF_EXECINSTR:  i64 = 4

pub const ELF_SHN_UNDEF:  i64 = 0
pub const ELF_SHN_ABS:    i64 = 0xFFF1
pub const ELF_SHN_COMMON: i64 = 0xFFF2

pub const ELF_STB_LOCAL:   i64 = 0
pub const ELF_STB_GLOBAL:  i64 = 1
pub const ELF_STB_WEAK:    i64 = 2
pub const ELF_STT_NOTYPE:  i64 = 0
pub const ELF_STT_OBJECT:  i64 = 1
pub const ELF_STT_FUNC:    i64 = 2
pub const ELF_STT_SECTION: i64 = 3

// x86-64 ELF relocation types
pub const R_X86_64_NONE:          i64 = 0
pub const R_X86_64_64:            i64 = 1
pub const R_X86_64_PC32:          i64 = 2
pub const R_X86_64_PLT32:         i64 = 4
pub const R_X86_64_GLOB_DAT:      i64 = 6
pub const R_X86_64_JUMP_SLOT:     i64 = 7
pub const R_X86_64_RELATIVE:      i64 = 8
pub const R_X86_64_GOTPCREL:      i64 = 9
pub const R_X86_64_32:            i64 = 10
pub const R_X86_64_32S:           i64 = 11
pub const R_X86_64_PC64:          i64 = 24
pub const R_X86_64_GOTPCRELX:     i64 = 41
pub const R_X86_64_REX_GOTPCRELX: i64 = 42

/// Flat struct-of-arrays collection of selected ELF-64 x86-64 `.o` objects
/// ready for section layout and relocation patching by `compiler/elf_linker.grace`.
pub struct ElfStaticSet {
    pub ok: bool,
    pub num_objs: i64,
    // Raw object byte spans inside `raw_pool`
    pub raw_pool: Bytes,
    pub obj_raw_off: Vec[i64],
    pub obj_raw_len: Vec[i64],
    // Flat sections across all included objects
    pub obj_sec_start: Vec[i64],
    pub obj_sec_count: Vec[i64],
    pub sec_seg: Vec[i64],
    pub sec_file_off: Vec[i64], // offset within `raw_pool`
    pub sec_size: Vec[i64],
    pub sec_align: Vec[i64],
    pub sec_out_off: Vec[i64],
    pub sec_out_vaddr: Vec[i64],
    // Flat symbols across all included objects
    pub obj_sym_start: Vec[i64],
    pub obj_sym_count: Vec[i64],
    pub sym_names: StrVec,
    pub sym_obj: Vec[i64],
    pub sym_bind: Vec[i64],
    pub sym_type: Vec[i64],
    pub sym_shndx: Vec[i64],
    pub sym_val: Vec[i64],
    pub sym_size: Vec[i64],
    // Flat RELA relocations across all included objects
    pub rel_obj: Vec[i64],
    pub rel_sec: Vec[i64],    // flat section index
    pub rel_off: Vec[i64],    // byte offset inside `rel_sec`
    pub rel_sym: Vec[i64],    // flat symbol index
    pub rel_type: Vec[i64],
    pub rel_addend: Vec[i64],
    // Global/weak/common defined symbol lookup: name -> flat symbol index
    pub def_map: StrMap,
    // Common symbols allocated in `.bss`: name -> index in `common_*`
    pub common_map: StrMap,
    pub common_sizes: Vec[i64],
    pub common_aligns: Vec[i64],
    pub common_vaddrs: Vec[i64],
}

fn obj_take_bytes(take b: Bytes) -> Bytes { b }
fn obj_take_vec(take v: Vec[i64]) -> Vec[i64] { v }
fn obj_take_strs(take s: StrVec) -> StrVec { s }
fn obj_take_strmap(take m: StrMap) -> StrMap { m }

impl ElfStaticSet {
    pub fn __drop(mut self) {
        let _0 = obj_take_bytes(take self.raw_pool)
        let _1 = obj_take_vec(take self.obj_raw_off)
        let _2 = obj_take_vec(take self.obj_raw_len)
        let _3 = obj_take_vec(take self.obj_sec_start)
        let _4 = obj_take_vec(take self.obj_sec_count)
        let _5 = obj_take_vec(take self.sec_seg)
        let _6 = obj_take_vec(take self.sec_file_off)
        let _7 = obj_take_vec(take self.sec_size)
        let _8 = obj_take_vec(take self.sec_align)
        let _9 = obj_take_vec(take self.sec_out_off)
        let _10 = obj_take_vec(take self.sec_out_vaddr)
        let _11 = obj_take_vec(take self.obj_sym_start)
        let _12 = obj_take_vec(take self.obj_sym_count)
        let _13 = obj_take_strs(take self.sym_names)
        let _13b = obj_take_vec(take self.sym_obj)
        let _14 = obj_take_vec(take self.sym_bind)
        let _15 = obj_take_vec(take self.sym_type)
        let _16 = obj_take_vec(take self.sym_shndx)
        let _17 = obj_take_vec(take self.sym_val)
        let _18 = obj_take_vec(take self.sym_size)
        let _19 = obj_take_vec(take self.rel_obj)
        let _20 = obj_take_vec(take self.rel_sec)
        let _21 = obj_take_vec(take self.rel_off)
        let _22 = obj_take_vec(take self.rel_sym)
        let _23 = obj_take_vec(take self.rel_type)
        let _24 = obj_take_vec(take self.rel_addend)
        let _25 = obj_take_strmap(take self.def_map)
        let _26 = obj_take_strmap(take self.common_map)
        let _27 = obj_take_vec(take self.common_sizes)
        let _28 = obj_take_vec(take self.common_aligns)
        let _29 = obj_take_vec(take self.common_vaddrs)
    }
}

pub fn elf_static_set_empty(ok: bool) -> ElfStaticSet {
    ElfStaticSet {
        ok: ok,
        num_objs: 0,
        raw_pool: Bytes.new(),
        obj_raw_off: Vec.new(),
        obj_raw_len: Vec.new(),
        obj_sec_start: Vec.new(),
        obj_sec_count: Vec.new(),
        sec_seg: Vec.new(),
        sec_file_off: Vec.new(),
        sec_size: Vec.new(),
        sec_align: Vec.new(),
        sec_out_off: Vec.new(),
        sec_out_vaddr: Vec.new(),
        obj_sym_start: Vec.new(),
        obj_sym_count: Vec.new(),
        sym_names: StrVec.new(),
        sym_obj: Vec.new(),
        sym_bind: Vec.new(),
        sym_type: Vec.new(),
        sym_shndx: Vec.new(),
        sym_val: Vec.new(),
        sym_size: Vec.new(),
        rel_obj: Vec.new(),
        rel_sec: Vec.new(),
        rel_off: Vec.new(),
        rel_sym: Vec.new(),
        rel_type: Vec.new(),
        rel_addend: Vec.new(),
        def_map: StrMap.new(),
        common_map: StrMap.new(),
        common_sizes: Vec.new(),
        common_aligns: Vec.new(),
        common_vaddrs: Vec.new(),
    }
}

pub fn elf_is_static_path(path: str) -> bool {
    str.ends_with(path, ".o") || str.ends_with(path, ".a")
}

fn read_u16_le_at(b: Bytes, off: i64) -> i64 {
    b[off] | (b[off + 1] << 8)
}

fn read_cstr_slice(b: Bytes, base: i64, limit: i64, str_off: i64) -> str {
    if str_off < 0 || base + str_off >= limit { return "" }
    let start = base + str_off
    var end = start
    while end < limit && b[end] != 0 {
        end += 1
    }
    if end == start { return "" }
    b.slice_str(start, end - start)
}

pub fn elf_span_is_archive(buf: Bytes, off: i64, len: i64) -> bool {
    if len < 8 || off < 0 || off + 8 > buf.len() { return false }
    // "!<arch>\n"
    buf[off] == 33 && buf[off + 1] == 60 && buf[off + 2] == 97 && buf[off + 3] == 114 &&
    buf[off + 4] == 99 && buf[off + 5] == 104 && buf[off + 6] == 62 && buf[off + 7] == 10
}

pub fn elf_span_is_rel_x64(buf: Bytes, off: i64, len: i64) -> bool {
    if len < 64 || off < 0 || off + 64 > buf.len() { return false }
    if buf[off] != 0x7F || buf[off + 1] != 0x45 || buf[off + 2] != 0x4C || buf[off + 3] != 0x46 {
        return false
    }
    if buf[off + 4] != 2 || buf[off + 5] != 1 { return false } // ELFCLASS64, ELFDATA2LSB
    let e_type = read_u16_le_at(buf, off + 16)
    let e_machine = read_u16_le_at(buf, off + 18)
    e_type == ELF_ET_REL && e_machine == ELF_EM_X86_64
}

fn parse_ar_dec(buf: Bytes, off: i64, width: i64) -> i64 {
    var val: i64 = 0
    var seen = false
    var i: i64 = 0
    while i < width {
        let c = buf[off + i]
        if c >= 48 && c <= 57 {
            val = val * 10 + (c - 48)
            seen = true
        } else if c == 32 {
            if seen { break }
        } else {
            return -1
        }
        i += 1
    }
    if !seen { return -1 }
    val
}

// Appends all ELF-64 x86-64 ET_REL member spans inside a GNU `ar` archive span
// into `(out_offs, out_lens)`. Returns `false` if the archive is malformed.
fn ar_scan_members(
    buf: Bytes,
    ar_off: i64,
    ar_len: i64,
    mut out_offs: Vec[i64],
    mut out_lens: Vec[i64],
) -> bool {
    if !elf_span_is_archive(buf, ar_off, ar_len) { return false }
    let ar_end = ar_off + ar_len
    var pos = ar_off + 8
    while pos + 60 <= ar_end {
        if buf[pos + 58] != 0x60 || buf[pos + 59] != 0x0A { return false }
        let msize = parse_ar_dec(buf, pos + 48, 10)
        if msize < 0 || pos + 60 + msize > ar_end { return false }
        let body_off = pos + 60
        if elf_span_is_rel_x64(buf, body_off, msize) {
            out_offs.push(body_off)
            out_lens.push(msize)
        }
        pos = body_off + msize
        if (pos & 1) != 0 && pos < ar_end { pos += 1 }
    }
    true
}

// Scans only defined global/weak symbols of an ELF-64 ET_REL member to build the
// archive member symbol index without fully copying the member until needed.
fn index_ar_member_defs(
    buf: Bytes,
    off: i64,
    len: i64,
    member_id: i64,
    mut sym_to_member: StrMap,
    mut sym_is_strong: StrMap,
) -> bool {
    if !elf_span_is_rel_x64(buf, off, len) { return false }
    let e_shoff = buf.read_u64_le(off + 40)
    let e_shentsize = read_u16_le_at(buf, off + 58)
    let e_shnum = read_u16_le_at(buf, off + 60)
    if e_shoff <= 0 || e_shentsize < 64 || e_shnum <= 0 { return true }
    if e_shoff + e_shnum * e_shentsize > len { return false }

    var si: i64 = 0
    while si < e_shnum {
        let sh = off + e_shoff + si * e_shentsize
        let sh_type = buf.read_u32_le(sh + 4)
        if sh_type == ELF_SHT_SYMTAB {
            let sym_off = buf.read_u64_le(sh + 24)
            let sym_sz = buf.read_u64_le(sh + 32)
            let str_sec = buf.read_u32_le(sh + 40)
            let entsz = buf.read_u64_le(sh + 56)
            if entsz < 24 || sym_off + sym_sz > len || str_sec < 0 || str_sec >= e_shnum { return false }
            let str_sh = off + e_shoff + str_sec * e_shentsize
            let str_off = buf.read_u64_le(str_sh + 24)
            let str_sz = buf.read_u64_le(str_sh + 32)
            if str_off + str_sz > len { return false }
            let str_base = off + str_off
            let str_lim = str_base + str_sz
            let nsyms = sym_sz / entsz
            var k: i64 = 1
            while k < nsyms {
                let sp = off + sym_off + k * entsz
                let st_name = buf.read_u32_le(sp)
                let st_info = buf[sp + 4]
                let st_shndx = read_u16_le_at(buf, sp + 6)
                let bind = st_info >> 4
                if (bind == ELF_STB_GLOBAL || bind == ELF_STB_WEAK) && st_shndx != ELF_SHN_UNDEF {
                    let nm = read_cstr_slice(buf, str_base, str_lim, st_name)
                    if str.len(nm) > 0 {
                        let prev = sym_to_member.get_or(nm, -1)
                        if prev < 0 || (bind == ELF_STB_GLOBAL && sym_is_strong.get_or(nm, 0) == 0) {
                            sym_to_member.insert(nm, member_id)
                            if bind == ELF_STB_GLOBAL { sym_is_strong.insert(nm, 1) }
                        }
                    }
                }
                k += 1
            }
        }
        si += 1
    }
    true
}

// Parses one ELF-64 x86-64 ET_REL object from `src_buf[off .. off + len]` into `out`,
// appending any newly referenced undefined global/weak symbol names to `undef_wl`.
fn append_rel_obj(
    mut out: ElfStaticSet,
    src_buf: Bytes,
    off: i64,
    len: i64,
    mut undef_wl: StrVec,
) -> bool {
    if !elf_span_is_rel_x64(src_buf, off, len) { return false }
    let e_shoff = src_buf.read_u64_le(off + 40)
    let e_shentsize = read_u16_le_at(src_buf, off + 58)
    let e_shnum = read_u16_le_at(src_buf, off + 60)
    let e_shstrndx = read_u16_le_at(src_buf, off + 62)
    if e_shoff <= 0 || e_shentsize < 64 || e_shnum <= 0 { return false }
    if e_shoff + e_shnum * e_shentsize > len { return false }

    let obj_id = out.num_objs
    let raw_base = out.raw_pool.len()
    out.raw_pool.push_bytes_slice(src_buf, off, len)
    out.obj_raw_off.push(raw_base)
    out.obj_raw_len.push(len)
    out.num_objs += 1

    // Locate `.shstrtab` so we can skip non-runtime unwind sections (`.eh_frame`)
    var shstr_base: i64 = 0
    var shstr_lim: i64 = 0
    if e_shstrndx > 0 && e_shstrndx < e_shnum {
        let ssh = off + e_shoff + e_shstrndx * e_shentsize
        let sso = src_buf.read_u64_le(ssh + 24)
        let ssz = src_buf.read_u64_le(ssh + 32)
        if sso >= 0 && sso + ssz <= len {
            shstr_base = off + sso
            shstr_lim = shstr_base + ssz
        }
    }

    // 1. Parse section headers
    let sec_start = out.sec_seg.len()
    out.obj_sec_start.push(sec_start)
    out.obj_sec_count.push(e_shnum)

    var symtab_idx: i64 = -1
    var si: i64 = 0
    while si < e_shnum {
        let sh = off + e_shoff + si * e_shentsize
        let sh_name = src_buf.read_u32_le(sh)
        let sh_type = src_buf.read_u32_le(sh + 4)
        let sh_flags = src_buf.read_u64_le(sh + 8)
        let sh_offset = src_buf.read_u64_le(sh + 24)
        let sh_size = src_buf.read_u64_le(sh + 32)
        var sh_align = src_buf.read_u64_le(sh + 48)
        if sh_align < 1 { sh_align = 1 }

        if sh_type == ELF_SHT_SYMTAB { symtab_idx = si }

        var seg = OBJ_SEG_NONE
        if (sh_flags & ELF_SHF_ALLOC) != 0 && sh_size > 0 &&
           sh_type != ELF_SHT_NOTE && sh_type != 0x70000001
        {
            let sname = if shstr_lim > shstr_base {
                read_cstr_slice(src_buf, shstr_base, shstr_lim, sh_name)
            } else { "" }
            if !str.eq(sname, ".eh_frame") && !str.starts_with(sname, ".note.") {
                if sh_type == ELF_SHT_NOBITS {
                    seg = OBJ_SEG_BSS
                } else if sh_type == ELF_SHT_PROGBITS || sh_type == ELF_SHT_INIT_ARRAY || sh_type == ELF_SHT_FINI_ARRAY {
                    if sh_offset < 0 || sh_offset + sh_size > len { return false }
                    if (sh_flags & ELF_SHF_EXECINSTR) != 0 {
                        seg = OBJ_SEG_RX
                    } else if (sh_flags & ELF_SHF_WRITE) != 0 {
                        seg = OBJ_SEG_RW
                    } else {
                        seg = OBJ_SEG_RO
                    }
                }
            }
        }
        out.sec_seg.push(seg)
        out.sec_file_off.push(raw_base + sh_offset)
        out.sec_size.push(sh_size)
        out.sec_align.push(sh_align)
        out.sec_out_off.push(0)
        out.sec_out_vaddr.push(0)
        si += 1
    }

    // 2. Parse `.symtab`
    let sym_start = out.sym_bind.len()
    out.obj_sym_start.push(sym_start)
    var nsyms: i64 = 0
    if symtab_idx >= 0 {
        let sh = off + e_shoff + symtab_idx * e_shentsize
        let sym_off = src_buf.read_u64_le(sh + 24)
        let sym_sz = src_buf.read_u64_le(sh + 32)
        let str_sec = src_buf.read_u32_le(sh + 40)
        let entsz = src_buf.read_u64_le(sh + 56)
        if entsz < 24 || sym_off + sym_sz > len || str_sec < 0 || str_sec >= e_shnum { return false }
        let str_sh = off + e_shoff + str_sec * e_shentsize
        let str_off = src_buf.read_u64_le(str_sh + 24)
        let str_sz = src_buf.read_u64_le(str_sh + 32)
        if str_off + str_sz > len { return false }
        let str_base = off + str_off
        let str_lim = str_base + str_sz
        nsyms = sym_sz / entsz

        var k: i64 = 0
        while k < nsyms {
            let sp = off + sym_off + k * entsz
            let st_name = src_buf.read_u32_le(sp)
            let st_info = src_buf[sp + 4]
            let st_shndx = read_u16_le_at(src_buf, sp + 6)
            let st_val = src_buf.read_u64_le(sp + 8)
            let st_size = src_buf.read_u64_le(sp + 16)
            let bind = st_info >> 4
            let stype = st_info & 0x0F
            let nm = if k == 0 { "" } else { read_cstr_slice(src_buf, str_base, str_lim, st_name) }
            let flat_sym = sym_start + k
            out.sym_names.push(nm)
            out.sym_obj.push(obj_id)
            out.sym_bind.push(bind)
            out.sym_type.push(stype)
            out.sym_shndx.push(st_shndx)
            out.sym_val.push(st_val)
            out.sym_size.push(st_size)

            if k > 0 && str.len(nm) > 0 && (bind == ELF_STB_GLOBAL || bind == ELF_STB_WEAK) {
                if st_shndx == ELF_SHN_UNDEF {
                    undef_wl.push(nm)
                } else if st_shndx == ELF_SHN_COMMON {
                    let prev_def = out.def_map.get_or(nm, -1)
                    if prev_def < 0 {
                        let cid = out.common_map.get_or(nm, -1)
                        var calign = st_val
                        if calign < 1 { calign = 1 }
                        var csz = st_size
                        if csz < 1 { csz = 1 }
                        if cid < 0 {
                            out.common_map.insert(nm, out.common_sizes.len())
                            out.common_sizes.push(csz)
                            out.common_aligns.push(calign)
                            out.common_vaddrs.push(0)
                        } else {
                            if csz > out.common_sizes[cid] { out.common_sizes[cid] = csz }
                            if calign > out.common_aligns[cid] { out.common_aligns[cid] = calign }
                        }
                    }
                } else {
                    let prev_def = out.def_map.get_or(nm, -1)
                    if prev_def < 0 || (bind == ELF_STB_GLOBAL && out.sym_bind[prev_def] == ELF_STB_WEAK) {
                        out.def_map.insert(nm, flat_sym)
                    }
                }
            }
            k += 1
        }
    }
    out.obj_sym_count.push(nsyms)

    // 3. Parse `SHT_RELA` sections targeting allocated sections
    si = 0
    while si < e_shnum {
        let sh = off + e_shoff + si * e_shentsize
        let sh_type = src_buf.read_u32_le(sh + 4)
        if sh_type == ELF_SHT_RELA {
            let target_sec = src_buf.read_u32_le(sh + 44) // sh_info
            if target_sec >= 0 && target_sec < e_shnum && out.sec_seg[sec_start + target_sec] != OBJ_SEG_NONE {
                let rel_off = src_buf.read_u64_le(sh + 24)
                let rel_sz = src_buf.read_u64_le(sh + 32)
                let entsz = src_buf.read_u64_le(sh + 56)
                if entsz < 24 || rel_off + rel_sz > len { return false }
                let nrels = rel_sz / entsz
                var ri: i64 = 0
                while ri < nrels {
                    let rp = off + rel_off + ri * entsz
                    let r_offset = src_buf.read_u64_le(rp)
                    let r_info = src_buf.read_u64_le(rp + 8)
                    let r_addend = src_buf.read_u64_le(rp + 16)
                    let r_sym = (r_info >> 32) & 0xFFFFFFFF
                    let r_type = r_info & 0xFFFFFFFF
                    if r_sym < 0 || r_sym >= nsyms { return false }
                    if r_type != R_X86_64_NONE {
                        out.rel_obj.push(obj_id)
                        out.rel_sec.push(sec_start + target_sec)
                        out.rel_off.push(r_offset)
                        out.rel_sym.push(sym_start + r_sym)
                        out.rel_type.push(r_type)
                        out.rel_addend.push(r_addend)
                    }
                    ri += 1
                }
            }
        }
        si += 1
    }
    true
}

/// Resolves static `.o` objects (included unconditionally) and GNU `ar` `.a`
/// archives (selectively extracted by fixpoint symbol resolution) against
/// `seed_undefs` (external symbols referenced by Grace code) and `grace_exports`.
pub fn elf_resolve_static_blobs(
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
    seed_undefs: StrVec,
    grace_exports: StrVec,
) -> ElfStaticSet {
    let nblobs = static_offs.len()
    if nblobs == 0 { return elf_static_set_empty(true) }

    var out = elf_static_set_empty(true)
    var ar_member_offs = Vec[i64].new()
    var ar_member_lens = Vec[i64].new()
    var ar_sym_member = StrMap.with_capacity(128)
    var ar_sym_strong = StrMap.with_capacity(128)
    var undef_wl = StrVec.with_capacity(seed_undefs.len() + 32)

    var si: i64 = 0
    while si < seed_undefs.len() {
        undef_wl.push(seed_undefs.get(si))
        si += 1
    }

    var gexp_map = StrMap.with_capacity(grace_exports.len() + 8)
    var gi: i64 = 0
    while gi < grace_exports.len() {
        gexp_map.insert(grace_exports.get(gi), 1)
        gi += 1
    }

    // Pass 1: unconditionally include standalone `.o` files and index `.a` archive members
    var bi: i64 = 0
    while bi < nblobs {
        let boff = static_offs[bi]
        let blen = static_lens[bi]
        if elf_span_is_rel_x64(static_data, boff, blen) {
            if !append_rel_obj(mut out, static_data, boff, blen, mut undef_wl) {
                return elf_static_set_empty(false)
            }
        } else if elf_span_is_archive(static_data, boff, blen) {
            let first_m = ar_member_offs.len()
            if !ar_scan_members(static_data, boff, blen, mut ar_member_offs, mut ar_member_lens) {
                return elf_static_set_empty(false)
            }
            var mi = first_m
            while mi < ar_member_offs.len() {
                if !index_ar_member_defs(
                    static_data, ar_member_offs[mi], ar_member_lens[mi],
                    mi, mut ar_sym_member, mut ar_sym_strong,
                ) {
                    return elf_static_set_empty(false)
                }
                mi += 1
            }
        } else {
            return elf_static_set_empty(false)
        }
        bi += 1
    }

    // Pass 2: fixpoint selective extraction of `.a` archive members
    let total_ar_members = ar_member_offs.len()
    if total_ar_members > 0 {
        var ar_loaded = Bytes.zeroed(total_ar_members)
        var wi: i64 = 0
        while wi < undef_wl.len() {
            let nm = undef_wl.get(wi)
            wi += 1
            if str.len(nm) == 0 { continue }
            if out.def_map.contains(nm) || gexp_map.contains(nm) { continue }
            let mid = ar_sym_member.get_or(nm, -1)
            if mid >= 0 && ar_loaded[mid] == 0 {
                ar_loaded[mid] = 1
                if !append_rel_obj(mut out, static_data, ar_member_offs[mid], ar_member_lens[mid], mut undef_wl) {
                    return elf_static_set_empty(false)
                }
            }
        }
    }

    out
}
