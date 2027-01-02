//! Direct Windows ARM64 PE32+ linker. Share section layout, import grouping
//! and base relocations with the AMD64 linker. Supports direct ARM64 COFF
//! `.o`/`.obj` and `ar`/`.lib` static archive linking with zero ABI thunks
//! (Windows ARM64 uses AAPCS64 with x18 TEB and `[x18, #0x28]` for Grace TLS).

use std.collections.{StrMap}
use std.fs
use std.io
use std.str
use compiler.mir.*
use compiler.arm64_enc.*
use compiler.arm64_isel.{arm64_codegen}
use compiler.elf_obj.{OBJ_SEG_NONE, OBJ_SEG_RX, OBJ_SEG_RO, OBJ_SEG_RW, OBJ_SEG_BSS}
use compiler.coff_obj.*
use compiler.pe_linker.{IMAGE_BASE, PAGE, MAX_IMAGE, REL_PC32_IAT, align_up, pad_to, collect_calls,
    pe_intern_import, emit_imports_list, valid_ro, pe_coff_resolve_defined_rva,
    pe_coff_sym_is_defined, emit_relocs, image}

const IMAGE_FILE_MACHINE_ARM64: i64 = 0xaa64

fn startup_args(mut a: Arm64Asm) {
    // The Windows runtime reads the command line and environment itself.
    // Store the aligned main-thread TLS pointer in NT_TIB.ArbitraryUserPointer (`[x18, #0x28]`)
    // so C callbacks never see a clobbered TLS register.
    a64_mov(mut a, 0, 31)
    a64_mov(mut a, 1, 31)
    a64_mov(mut a, 2, 31)
    a64_addr(mut a, 3, 31, 0)
    a64_mem(mut a, true, MW_I64, 3, 18, 0x28)
}

fn emit_start(mut a: Arm64Asm, entry: i64, init: i64, exit: i64, returns_void: bool) {
    a64_emit(mut a, 0xA9BF7BFD) // stp fp, lr, [sp, #-16]!
    a64_addr(mut a, 29, 31, 0)
    a64_addr(mut a, 3, 31, -128)
    a64_emit(mut a, 0x927AE463) // and x3, x3, #-64
    a64_addr(mut a, 31, 3, 0)
    var i = 0
    while i < 8 {
        a64_emit(mut a, 0xA9007FFF | (i << 16)) // stp xzr, xzr, [sp, #16*i]
        i += 1
    }
    if init >= 0 {
        startup_args(mut a)
        a64_call(mut a, init, false, false)
    }
    startup_args(mut a)
    a64_call(mut a, entry, false, false)
    if returns_void { a64_mov_imm(mut a, 0, 0) }
    if exit >= 0 { a64_call(mut a, exit, false, false) } // the runtime puts the console back first
    else { a64_call(mut a, A64_PE_EXIT, true, false) } // ExitProcess consumes w0
    a64_emit(mut a, 0xD4200000) // brk #0
}

// The getter returns the address immediately after its RET. CreateThread
// supplies the join record in x0. Preserve NT_TIB.ArbitraryUserPointer (`[x18, #0x28]`)
// across the worker call while pointing it at the worker's Grace thread record.
fn emit_thread_start(mut a: Arm64Asm) {
    a64_emit(mut a, 0x10000040) // adr x0, .+8
    a64_emit(mut a, 0xD65F03C0)
    a64_emit(mut a, 0xA9BE7BFD) // stp fp, lr, [sp, #-32]!
    a64_addr(mut a, 29, 31, 0)
    a64_mem(mut a, false, MW_I64, 17, 18, 0x28)
    a64_mem(mut a, true, MW_I64, 17, 31, 16)
    a64_addr(mut a, 17, 0, 40)
    a64_mem(mut a, true, MW_I64, 17, 18, 0x28)
    a64_mem(mut a, false, MW_I64, 16, 0, 32)
    a64_emit(mut a, 0xD63F0200) // blr x16
    a64_mem(mut a, false, MW_I64, 17, 31, 16)
    a64_mem(mut a, true, MW_I64, 17, 18, 0x28)
    a64_emit(mut a, 0xA8C27BFD) // ldp fp, lr, [sp], #32
    a64_emit(mut a, 0xD65F03C0)
}

// Fixed-arity Win32 / C calls already use the selector's AAPCS64 layout,
// including independent GP/FP registers and 16-byte struct pair pass/return.
// A tail branch through IP0 preserves LR, SP and every argument register.
fn emit_import(mut a: Arm64Asm, imp_id: i64) {
    a64_symbol(mut a, 16, REL_PC32_IAT, imp_id, 0)
    a64_mem(mut a, false, MW_I64, 16, 16, 0)
    a64_emit(mut a, 0xD61F0200) // br x16
}

fn a64_pe_sext32(v: i64) -> i64 {
    let u = v & 0xFFFFFFFF
    if (u & 0x80000000) != 0 { u - 0x100000000 } else { u }
}

fn a64_pe_ldst_shift(word: i64) -> i64 {
    let size = (word >> 30) & 3
    let is_fp = ((word >> 26) & 1) != 0
    let opc_hi = (word >> 23) & 1
    if is_fp && size == 0 && opc_hi != 0 { return 4 } // 128-bit Q register
    size
}

fn patch_code(
    mut a: Arm64Asm,
    m: MirMod,
    text_len: i64,
    ro_rva: i64,
    globals: Vec[i64],
    thunks: Vec[i64],
    exit_thunk_rva: i64,
    iat_rvas: Vec[i64],
    st: CoffStaticSet,
    gexp_map: StrMap,
    gexp_rvas: Vec[i64],
) -> bool {
    var i = 0
    while i < a.rel_pos.len() {
        let pos = a.rel_pos[i]
        let id = a.rel_sym[i]
        var kind = a.rel_kind[i]
        var target = 0
        if kind == A64_REL_CALL || kind == A64_REL_FN {
            if id < 0 || id >= a.fn_offs.len() || id >= m.fn_names.len() ||
               a.fn_offs[id] < 0 || a.fn_offs[id] >= text_len || (a.fn_offs[id] & 3) != 0 { return false }
            target = PAGE + a.fn_offs[id]
        } else if kind == A64_REL_RO {
            if !valid_ro(m, id) { return false }
            target = ro_rva + m.ro_offs[id]
        } else if kind == A64_REL_GLOB {
            if id < 0 || id >= globals.len() { return false }
            target = globals[id]
        } else if kind == A64_REL_EXT {
            if id == A64_PE_EXIT {
                target = exit_thunk_rva
            } else {
                let tv = thunks[id]
                if tv > 0 {
                    target = tv
                } else if tv == -2 {
                    let dsym = st.def_map.get_or(m.ext_syms.get(id), -1)
                    if dsym < 0 { return false }
                    let (ok_r, rva) = pe_coff_resolve_defined_rva(st, st.sym_obj[dsym], dsym, gexp_map, gexp_rvas)
                    if !ok_r { return false }
                    target = rva
                } else if tv == -3 {
                    let gei = gexp_map.get_or(m.ext_syms.get(id), -1)
                    if gei < 0 || gei >= gexp_rvas.len() { return false }
                    target = gexp_rvas[gei]
                } else {
                    return false
                }
            }
        } else if kind == REL_PC32_IAT {
            if id < 0 || id >= iat_rvas.len() || iat_rvas[id] == 0 { return false }
            target = iat_rvas[id]
            kind = A64_REL_GLOB // ADRP + ADD of the loader-filled IAT slot
        } else { return false }
        let addend = a.rel_addend[i]
        if target <= 0 || addend < -target || addend > MAX_IMAGE - target ||
           !a64_patch_reloc(mut a.code, pos, kind, PAGE + pos, target + addend) { return false }
        i += 1
    }
    true
}

fn link_error(mut a: Arm64Asm, msg: str) -> Bytes {
    a.error = msg
    Bytes.new()
}

/// Append startup and import stubs to the selected code and patch it in
/// place. On failure return an empty buffer with a diagnostic in a.error.
pub fn arm64_pe_link_bytes(m: MirMod, mut a: Arm64Asm, entry_fn: i64, init_fn: i64) -> Bytes {
    arm64_pe_link_bytes_link(m, mut a, entry_fn, init_fn, Bytes.new(), Vec.new(), Vec.new())
}

pub fn arm64_pe_link_bytes_link(
    m: MirMod,
    mut a: Arm64Asm,
    entry_fn: i64,
    init_fn: i64,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> Bytes {
    if !a64_fix_labels(mut a) { return Bytes.new() }
    let text_len = a.code.len()
    if text_len == 0 || (text_len & 3) != 0 || entry_fn < 0 || entry_fn >= m.fn_ret_ty.len() ||
       init_fn < -1 || init_fn >= m.fn_names.len() { return link_error(mut a, "invalid code or entry point") }
    let nrel = a.rel_pos.len()
    if a.rel_kind.len() != nrel || a.rel_sym.len() != nrel || a.rel_addend.len() != nrel {
        return link_error(mut a, "inconsistent relocation table")
    }

    let n = m.ext_syms.len()
    var sites = Vec[i64].zeroed(n)
    if n > 0 && !collect_calls(m, mut sites) { return link_error(mut a, "invalid import signature") }
    var thunks = Vec[i64].zeroed(n)
    var seed_undefs = StrVec.new()
    var i = 0
    while i < nrel {
        let kind = a.rel_kind[i]
        let pos = a.rel_pos[i]
        let width = if kind == A64_REL_CALL || kind == A64_REL_EXT { 4 } else { 8 }
        if pos < 0 || pos > text_len - width || (pos & 3) != 0 || kind == REL_PC32_IAT {
            return link_error(mut a, "invalid code relocation")
        }
        let id = a.rel_sym[i]
        if kind == A64_REL_EXT && id != A64_PE_EXIT {
            if id < 0 || id >= n || sites[id] == 0 { return link_error(mut a, "invalid import") }
            if thunks[id] == 0 {
                thunks[id] = -1
                seed_undefs.push(m.ext_syms.get(id))
            }
        }
        i += 1
    }

    // Collect Grace `@export` functions directly callable by ARM64 COFF code
    var gexp_names = StrVec.new()
    var gexp_rvas = Vec[i64].new()
    var gexp_map = StrMap.with_capacity(16)
    if static_offs.len() > 0 {
        var efid = 0
        while efid < m.fn_names.len() {
            if (m.fn_flags[efid] & MF_EXPORT) != 0 && efid < a.fn_offs.len() && a.fn_offs[efid] >= 0 {
                let nm = m.fn_names.get(efid)
                gexp_map.insert(nm, gexp_names.len())
                gexp_names.push(nm)
                gexp_rvas.push(PAGE + a.fn_offs[efid])
            }
            efid += 1
        }
    }

    // 1. Resolve static ARM64 COFF `.o`/`.obj`/`.a`/`.lib` blobs
    var st = coff_resolve_static_blobs(
        static_data, static_offs, static_lens, seed_undefs, gexp_names, COFF_MACHINE_ARM64,
    )
    if !st.ok { return link_error(mut a, "invalid or incompatible ARM64 COFF static object/archive") }

    // 2. Collect PE DLL imports (from ExitProcess, unresolved Grace ext_syms, and unresolved COFF symbols)
    var imp_names = StrVec.new()
    var imp_map = StrMap.with_capacity(64)
    let exit_imp_id = pe_intern_import(mut imp_names, mut imp_map, "ExitProcess")

    var coff_need_stub = StrMap.with_capacity(32)
    var coff_stub_imp_ids = Vec[i64].new()
    var ori = 0
    while ori < st.rel_type.len() {
        let fsym = st.rel_sym[ori]
        if !pe_coff_sym_is_defined(st, fsym, gexp_map) {
            let nm = st.sym_names.get(fsym)
            if str.len(nm) == 0 { return link_error(mut a, "empty external symbol in ARM64 COFF object") }
            if str.starts_with(nm, "__imp_") {
                let real_nm = str.slice(nm, 6, str.len(nm))
                if str.len(real_nm) == 0 { return link_error(mut a, "empty __imp_ symbol in ARM64 COFF object") }
                let _ = pe_intern_import(mut imp_names, mut imp_map, real_nm)
            } else {
                let imp_id = pe_intern_import(mut imp_names, mut imp_map, nm)
                if !coff_need_stub.contains(nm) {
                    coff_need_stub.insert(nm, coff_stub_imp_ids.len())
                    coff_stub_imp_ids.push(imp_id)
                }
            }
        }
        ori += 1
    }

    // 3. Emit `_start`, Grace import stubs, COFF import stubs, and static COFF RX sections into `.text`.
    let start = PAGE + text_len
    let exit_fn = mir_find_fn(m, "grace_rt_exit")
    let exit_ok = exit_fn >= 0 && exit_fn < a.fn_offs.len() && a.fn_offs[exit_fn] >= 0
    emit_start(mut a, entry_fn, init_fn, if exit_ok { exit_fn } else { -1 }, m.fn_ret_ty[entry_fn] == MT_VOID)
    let exit_thunk_rva = PAGE + a.code.len()
    emit_import(mut a, exit_imp_id)

    i = 0
    while i < n {
        if thunks[i] == -1 {
            let name = m.ext_syms.get(i)
            if str.len(name) == 0 || str.count_byte(name, 0) != 0 { return link_error(mut a, "invalid import name") }
            if str.eq(name, "grace_win_thread_start") {
                if m.in_aux_len[sites[i] - 1] != 0 { return link_error(mut a, "invalid thread getter signature") }
                thunks[i] = PAGE + a.code.len()
                emit_thread_start(mut a)
            } else if st.def_map.contains(name) {
                thunks[i] = -2 // direct BL to static ARM64 COFF function!
            } else if gexp_map.contains(name) {
                thunks[i] = -3 // direct BL to Grace @export!
            } else {
                let imp_id = pe_intern_import(mut imp_names, mut imp_map, name)
                thunks[i] = PAGE + a.code.len()
                emit_import(mut a, imp_id)
            }
        }
        i += 1
    }

    var coff_stub_rvas = Vec[i64].with_capacity(coff_stub_imp_ids.len())
    var csi = 0
    while csi < coff_stub_imp_ids.len() {
        coff_stub_rvas.push(PAGE + a.code.len())
        emit_import(mut a, coff_stub_imp_ids[csi])
        csi += 1
    }

    var ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            let aligned = align_up(a.code.len(), if st.sec_align[ssi] < 4 { 4 } else { st.sec_align[ssi] })
            pad_to(mut a.code, aligned)
            st.sec_out_off[ssi] = a.code.len()
            st.sec_out_rva[ssi] = PAGE + a.code.len()
            a.code.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
        }
        ssi += 1
    }

    // 4. Lay out `.rdata` (Grace rodata + static COFF RO sections + PE Import Directory & IAT)
    let ro_rva = align_up(PAGE + a.code.len(), PAGE)
    if ro_rva + m.rodata.len() > MAX_IMAGE { return link_error(mut a, "image too large") }
    var ro = Bytes.with_capacity(m.rodata.len() + 256 + imp_names.len() * 64)
    ro.push_bytes(m.rodata)
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RO {
            let aligned = align_up(ro.len(), st.sec_align[ssi])
            pad_to(mut ro, aligned)
            st.sec_out_off[ssi] = ro.len()
            st.sec_out_rva[ssi] = ro_rva + ro.len()
            ro.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
        }
        ssi += 1
    }
    var iat_rvas = Vec[i64].zeroed(imp_names.len())
    let imports = emit_imports_list(imp_names, mut ro, ro_rva, mut iat_rvas)

    // 5. Lay out `.data` (Grace initialized globals + static COFF RW + Grace BSS + static COFF BSS & COMMON)
    let data_rva = align_up(ro_rva + ro.len(), PAGE)
    let ng = m.glob_sizes.len()
    if m.glob_init_i64.len() != ng || m.glob_ro_id.len() != ng {
        return link_error(mut a, "invalid global layout")
    }
    var globals = Vec[i64].zeroed(ng)
    var cur_rva = data_rva
    var data = Bytes.new()
    var fixes = Vec[i64].new()

    var g = 0
    while g < ng {
        let rid = m.glob_ro_id[g]
        if rid >= 0 || m.glob_init_i64[g] != 0 {
            let size = m.glob_sizes[g]
            if size < 0 || size > MAX_IMAGE { return link_error(mut a, "invalid global size") }
            let bytes = if size < 8 { 8 } else { align_up(size, 8) }
            let ga = if bytes >= 16 { 16 } else { 8 }
            cur_rva = align_up(cur_rva, ga)
            globals[g] = cur_rva
            pad_to(mut data, cur_rva - data_rva)
            if rid >= 0 {
                if !valid_ro(m, rid) { return link_error(mut a, "invalid global initializer") }
                data.push_u64_le(IMAGE_BASE + ro_rva + m.ro_offs[rid])
                fixes.push(cur_rva)
            } else {
                data.push_u64_le(m.glob_init_i64[g])
            }
            cur_rva += bytes
            pad_to(mut data, cur_rva - data_rva)
            if cur_rva > MAX_IMAGE { return link_error(mut a, "image too large") }
        }
        g += 1
    }
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RW {
            cur_rva = align_up(cur_rva, st.sec_align[ssi])
            pad_to(mut data, cur_rva - data_rva)
            st.sec_out_off[ssi] = data.len()
            st.sec_out_rva[ssi] = cur_rva
            data.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
            cur_rva += st.sec_size[ssi]
            if cur_rva > MAX_IMAGE { return link_error(mut a, "image too large") }
        }
        ssi += 1
    }
    g = 0
    while g < ng {
        let rid = m.glob_ro_id[g]
        if rid < 0 && m.glob_init_i64[g] == 0 {
            let size = m.glob_sizes[g]
            if size < 0 || size > MAX_IMAGE { return link_error(mut a, "invalid global size") }
            let bytes = if size < 8 { 8 } else { align_up(size, 8) }
            let ga = if bytes >= 16 { 16 } else { 8 }
            cur_rva = align_up(cur_rva, ga)
            globals[g] = cur_rva
            cur_rva += bytes
            if cur_rva > MAX_IMAGE { return link_error(mut a, "image too large") }
        }
        g += 1
    }
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_BSS {
            cur_rva = align_up(cur_rva, st.sec_align[ssi])
            st.sec_out_rva[ssi] = cur_rva
            cur_rva += st.sec_size[ssi]
            if cur_rva > MAX_IMAGE { return link_error(mut a, "image too large") }
        }
        ssi += 1
    }
    var cmi = 0
    while cmi < st.common_sizes.len() {
        cur_rva = align_up(cur_rva, st.common_aligns[cmi])
        st.common_rvas[cmi] = cur_rva
        cur_rva += st.common_sizes[cmi]
        if cur_rva > MAX_IMAGE { return link_error(mut a, "image too large") }
        cmi += 1
    }
    let data_size = cur_rva - data_rva

    // 6. Patch Grace `.text` and import stubs
    if !patch_code(mut a, m, text_len, ro_rva, globals, thunks, exit_thunk_rva, iat_rvas, st, gexp_map, gexp_rvas) {
        return link_error(mut a, "invalid or out-of-range relocation")
    }

    // 7. Patch ALL static ARM64 COFF relocations across `.text`, `.rdata`, and `.data`
    ori = 0
    while ori < st.rel_type.len() {
        let obj_id = st.rel_obj[ori]
        let fsec = st.rel_sec[ori]
        let roff = st.rel_off[ori]
        let fsym = st.rel_sym[ori]
        let rtype = st.rel_type[ori]
        let width = if rtype == IMAGE_REL_ARM64_ADDR64 { 8 } else { 4 }
        if roff < 0 || roff > st.sec_size[fsec] - width {
            return link_error(mut a, "out-of-bounds ARM64 COFF relocation offset")
        }

        let sec_seg = st.sec_seg[fsec]
        let buf_off = st.sec_out_off[fsec] + roff
        let site_rva = st.sec_out_rva[fsec] + roff

        let (is_def, def_rva) = pe_coff_resolve_defined_rva(st, obj_id, fsym, gexp_map, gexp_rvas)
        var target_rva = def_rva
        if !is_def {
            let nm = st.sym_names.get(fsym)
            if str.starts_with(nm, "__imp_") {
                let real_nm = str.slice(nm, 6, str.len(nm))
                let imp_id = imp_map.get_or(real_nm, -1)
                if imp_id < 0 || iat_rvas[imp_id] == 0 {
                    return link_error(mut a, "missing IAT slot for " + nm)
                }
                target_rva = iat_rvas[imp_id]
            } else {
                let sid = coff_need_stub.get_or(nm, -1)
                if sid < 0 { return link_error(mut a, "missing import stub for " + nm) }
                target_rva = coff_stub_rvas[sid]
            }
        }

        if rtype == IMAGE_REL_ARM64_BRANCH26 {
            let word = a.code.read_u32_le(buf_off)
            let raw26 = word & 0x3FFFFFF
            let add_w = if (raw26 & 0x2000000) != 0 { raw26 - 0x4000000 } else { raw26 }
            let delta = (target_rva + (add_w << 2)) - site_rva
            if (delta & 3) != 0 || delta < -134217728 || delta >= 134217728 {
                return link_error(mut a, "out-of-range IMAGE_REL_ARM64_BRANCH26")
            }
            a.code.write_u32_le(buf_off, (word & 0xFC000000) | ((delta >> 2) & 0x3FFFFFF))
        } else if rtype == IMAGE_REL_ARM64_PAGEBASE_REL21 {
            let word = a.code.read_u32_le(buf_off)
            let raw21 = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
            let add_p = if (raw21 & 0x100000) != 0 { raw21 - 0x200000 } else { raw21 }
            let pages = ((target_rva + (add_p << 12)) >> 12) - (site_rva >> 12)
            if pages < -1048576 || pages >= 1048576 {
                return link_error(mut a, "out-of-range IMAGE_REL_ARM64_PAGEBASE_REL21")
            }
            a.code.write_u32_le(buf_off, (word & 0x9F00001F) | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5))
        } else if rtype == IMAGE_REL_ARM64_REL21 {
            let word = a.code.read_u32_le(buf_off)
            let raw21 = ((word >> 29) & 3) | (((word >> 5) & 0x7FFFF) << 2)
            let add_b = if (raw21 & 0x100000) != 0 { raw21 - 0x200000 } else { raw21 }
            let delta = (target_rva + add_b) - site_rva
            if delta < -1048576 || delta >= 1048576 {
                return link_error(mut a, "out-of-range IMAGE_REL_ARM64_REL21")
            }
            a.code.write_u32_le(buf_off, (word & 0x9F00001F) | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5))
        } else if rtype == IMAGE_REL_ARM64_PAGEOFFSET_12A {
            let word = a.code.read_u32_le(buf_off)
            let addend = (word >> 10) & 0xFFF
            let imm = (target_rva + addend) & 0xFFF
            a.code.write_u32_le(buf_off, (word & 0xFFC003FF) | (imm << 10))
        } else if rtype == IMAGE_REL_ARM64_PAGEOFFSET_12L {
            let word = a.code.read_u32_le(buf_off)
            let shift = a64_pe_ldst_shift(word)
            let addend = ((word >> 10) & 0xFFF) << shift
            let imm = ((target_rva + addend) & 0xFFF) >> shift
            a.code.write_u32_le(buf_off, (word & 0xFFC003FF) | (imm << 10))
        } else if rtype == IMAGE_REL_ARM64_ADDR64 {
            let addend = if sec_seg == OBJ_SEG_RX { a.code.read_u64_le(buf_off) }
                else if sec_seg == OBJ_SEG_RO { ro.read_u64_le(buf_off) }
                else { data.read_u64_le(buf_off) }
            let val = IMAGE_BASE + target_rva + addend
            if sec_seg == OBJ_SEG_RX { a.code.write_u64_le(buf_off, val) }
            else if sec_seg == OBJ_SEG_RO { ro.write_u64_le(buf_off, val) }
            else { data.write_u64_le(buf_off, val) }
            fixes.push(site_rva)
        } else if rtype == IMAGE_REL_ARM64_ADDR32NB {
            let addend = a64_pe_sext32(if sec_seg == OBJ_SEG_RX { a.code.read_u32_le(buf_off) }
                else if sec_seg == OBJ_SEG_RO { ro.read_u32_le(buf_off) }
                else { data.read_u32_le(buf_off) })
            let val = target_rva + addend
            if sec_seg == OBJ_SEG_RX { a.code.write_u32_le(buf_off, val) }
            else if sec_seg == OBJ_SEG_RO { ro.write_u32_le(buf_off, val) }
            else { data.write_u32_le(buf_off, val) }
        } else if rtype == IMAGE_REL_ARM64_REL32 {
            let addend = a64_pe_sext32(if sec_seg == OBJ_SEG_RX { a.code.read_u32_le(buf_off) }
                else if sec_seg == OBJ_SEG_RO { ro.read_u32_le(buf_off) }
                else { data.read_u32_le(buf_off) })
            let delta = target_rva - (site_rva + 4) + addend
            if delta < -2147483648 || delta > 2147483647 {
                return link_error(mut a, "out-of-range IMAGE_REL_ARM64_REL32")
            }
            if sec_seg == OBJ_SEG_RX { a.code.write_u32_le(buf_off, delta) }
            else if sec_seg == OBJ_SEG_RO { ro.write_u32_le(buf_off, delta) }
            else { data.write_u32_le(buf_off, delta) }
        } else {
            return link_error(mut a, "unsupported ARM64 COFF relocation type " + str.from_i64(rtype))
        }
        ori += 1
    }

    let exe = image(a.code, start, ro, ro_rva, imports, data, data_rva, data_size, emit_relocs(fixes), IMAGE_FILE_MACHINE_ARM64)
    if exe.len() == 0 { return link_error(mut a, "image too large") }
    exe
}

/// Write a standalone Windows ARM64 executable and return its size or zero.
pub fn arm64_pe_codegen_module(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str) -> i64 with fs.Write {
    arm64_pe_codegen_module_link(m, entry_fn, init_fn, out_path, Bytes.new(), Vec.new(), Vec.new())
}

pub fn arm64_pe_codegen_module_link(
    m: MirMod,
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = arm64_new()
    a.windows = true
    if !arm64_codegen(mut a, m, false) {
        io.eprintln("error: Windows ARM64 code generation failed: " + a.error)
        return 0
    }
    let exe = arm64_pe_link_bytes_link(m, mut a, entry_fn, init_fn, static_data, static_offs, static_lens)
    if exe.len() == 0 {
        io.eprintln("error: ARM64 PE: " + a.error)
        return 0
    }
    let parent = fs.path_parent(out_path)
    if str.len(parent) > 0 && !fs.mkdir_all(parent) { return 0 }
    if !fs.write_bytes(out_path, exe) { return 0 }
    exe.len()
}
