//! Direct Windows x64 PE32+ linker. Grace functions use SysV throughout.
//! Entry, Win64->SysV C callbacks, import thunks, and static COFF C calls cross ABIs.
//! Supports direct COFF `.o`/`.obj` and `ar`/`.lib` static archive linking.
//! Addresses in the image are RVAs except the explicit DIR64 fixups.

use std.collections.{StrMap}
use std.fs
use std.io
use std.str
use compiler.mir.*
use compiler.x64_enc.*
use compiler.x64_regalloc.*
use compiler.x64_isel.{x64_codegen_to_asm_windows}
use compiler.elf_obj.{OBJ_SEG_NONE, OBJ_SEG_RX, OBJ_SEG_RO, OBJ_SEG_RW, OBJ_SEG_BSS}
use compiler.coff_obj.*

pub const IMAGE_BASE: i64 = 0x140000000
const FILE_ALIGN: i64 = 512
pub const PAGE: i64 = 4096
pub const MAX_IMAGE: i64 = 0x7ffff000
pub const REL_PC32_IAT: i64 = 100      // call/jmp [rip + disp32] targeting PE IAT slot
pub const REL_PC32_COFF_SYM: i64 = 101 // call rel32 targeting static COFF flat symbol

pub fn align_up(n: i64, alignment: i64) -> i64 {
    if alignment <= 1 { return n }
    (n + alignment - 1) & -alignment
}

pub fn pad_to(mut buf: Bytes, end: i64) {
    while buf.len() < end { buf.push(0) }
}

fn pe_is_ucrt_sym(name: str) -> bool {
    if str.starts_with(name, "__stdio_common_") || str.starts_with(name, "__acrt_") { return true }
    let key = " " + name + " "
    if str.contains(" malloc calloc realloc free _msize abort exit _exit qsort bsearch getenv strtod strtof strtol strtoll strtoul strtoull atoi atol atoll atof rand srand abs labs llabs div ldiv lldiv ", key) {
        return true
    }
    if str.contains(" memcpy memmove memset memcmp memchr strlen strnlen strcmp strncmp strcpy strncpy strcat strncat strchr strrchr strstr strspn strcspn strpbrk strerror _strdup strdup _stricmp _strnicmp ", key) {
        return true
    }
    if str.contains(" fputc fputs putc puts putchar fwrite fread fopen fclose fflush fseek ftell feof ferror clearerr fgets fgetc getc ungetc setvbuf rewind remove rename tmpfile perror _errno _dclass _fdclass _ldclass _dsign _fdsign _ldsign _isnan _finite _fpclass ", key) {
        return true
    }
    if str.contains(" sin cos tan asin acos atan atan2 sinh cosh tanh asinh acosh atanh exp exp2 expm1 log log2 log10 log1p pow sqrt cbrt hypot ceil floor trunc round lround llround rint lrint llrint fmod remainder remquo modf frexp ldexp scalbn scalbln ilogb logb copysign fma fmax fmin fdim fabs nan nearbyint nextafter nexttoward erf erfc tgamma lgamma ", key) {
        return true
    }
    if str.contains(" sinf cosf tanf asinf acosf atanf atan2f expf logf powf sqrtf ceilf floorf truncf roundf fmodf fabsf ", key) {
        return true
    }
    if str.contains(" time _time64 clock difftime mktime _mktime64 _localtime64_s _gmtime64_s strftime setlocale localeconv isalpha isdigit isspace isalnum isxdigit isupper islower isprint ispunct iscntrl isgraph tolower toupper wcslen wcscmp wcsncmp wcscpy wcsncpy wcscat wcschr wcsrchr ", key) {
        return true
    }
    false
}

// The MIR / COFF symbol is the exact spelling in the exporting DLL.
// Standard C99/UCRT symbols resolve from ucrtbase.dll; Win32 APIs default to kernel32.dll.
pub fn import_dll(name: str) -> str {
    if str.eq(name, "WaitOnAddress") || str.eq(name, "WakeByAddressSingle") ||
       str.eq(name, "WakeByAddressAll") { return "api-ms-win-core-synch-l1-2-0.dll" }
    if str.starts_with(name, "Nt") || str.starts_with(name, "Zw") ||
       str.starts_with(name, "Rtl") || str.starts_with(name, "Ldr") { return "ntdll.dll" }
    if str.eq(name, "GetNetworkParams") || str.starts_with(name, "GetAdapters") ||
       str.eq(name, "if_nametoindex") {
        return "iphlpapi.dll"
    }
    if str.starts_with(name, "Cert") || str.starts_with(name, "CryptBinaryToString") ||
       str.starts_with(name, "CryptStringToBinary") { return "crypt32.dll" }
    if str.starts_with(name, "BCrypt") { return "bcrypt.dll" }
    if str.eq(name, "CommandLineToArgvW") || str.starts_with(name, "ShellExecute") ||
       str.starts_with(name, "SHGet") { return "shell32.dll" }
    if (str.starts_with(name, "Reg") && !str.starts_with(name, "Register")) ||
       str.starts_with(name, "GetUserName") || str.starts_with(name, "SystemFunction") ||
       str.starts_with(name, "CryptAcquireContext") || str.eq(name, "CryptGenRandom") ||
       str.eq(name, "CryptReleaseContext") { return "advapi32.dll" }
    if str.starts_with(name, "WinHttp") { return "winhttp.dll" }
    if str.starts_with(name, "MessageBox") { return "user32.dll" }
    if str.starts_with(name, "WSA") || str.starts_with(name, "WSC") ||
       str.starts_with(name, "GetAddrInfo") || str.starts_with(name, "FreeAddrInfo") ||
       str.starts_with(name, "SetAddrInfo") || str.starts_with(name, "InetNtop") ||
       str.starts_with(name, "InetPton") || str.eq(name, "GetHostNameW") ||
       str.eq(name, "GetNameInfoW") || str.eq(name, "__WSAFDIsSet") { return "ws2_32.dll" }
    let key = " " + name + " "
    if str.contains(" accept bind closesocket connect getpeername getsockname getsockopt htonl htons ioctlsocket listen ntohl ntohs recv recvfrom select send sendto setsockopt shutdown socket ", key) ||
       str.contains(" getaddrinfo freeaddrinfo getnameinfo gethostbyaddr gethostbyname gethostname getprotobyname getprotobynumber getservbyname getservbyport inet_addr inet_ntoa inet_ntop inet_pton ", key) {
        return "ws2_32.dll"
    }
    if pe_is_ucrt_sym(name) { return "ucrtbase.dll" }
    "kernel32.dll"
}

pub fn pe_intern_import(mut imp_names: StrVec, mut imp_map: StrMap, name: str) -> i64 {
    let cur = imp_map.get_or(name, -1)
    if cur >= 0 { return cur }
    let id = imp_names.len()
    imp_names.push(name)
    imp_map.insert(name, id)
    id
}

fn call_iat(mut a: X64Asm, imp_id: i64) {
    a.code.push(0xff)
    a.code.push(0x15)
    let pos = a.code.len()
    x64_add_reloc(mut a, pos, REL_PC32_IAT, imp_id, 0)
    a.code.push_u32_le(0)
}

fn jmp_iat(mut a: X64Asm, imp_id: i64) {
    a.code.push(0xff)
    a.code.push(0x25)
    let pos = a.code.len()
    x64_add_reloc(mut a, pos, REL_PC32_IAT, imp_id, 0)
    a.code.push_u32_le(0)
}

fn call_coff_sym(mut a: X64Asm, flat_sym: i64) {
    a.code.push(0xe8)
    let pos = a.code.len()
    x64_add_reloc(mut a, pos, REL_PC32_COFF_SYM, flat_sym, 0)
    a.code.push_u32_le(0)
}

// Store RCX in NT_TIB.ArbitraryUserPointer, leaving the OS's GS base intact.
fn set_thread_ptr(mut a: X64Asm) {
    a.code.push(0x65); a.code.push(0x48); a.code.push(0x89)
    a.code.push(0x0c); a.code.push(0x25); a.code.push_u32_le(0x28)
}

fn emit_start(mut a: X64Asm, entry: i64, init: i64, exit: i64, exit_imp_id: i64) {
    xor_rr(mut a, RBP, RBP)
    and_ri(mut a, RSP, -64)
    sub_ri(mut a, RSP, 128)
    mov_ri64(mut a, RDI, 0)
    mov_ri64(mut a, RSI, 0)
    mov_ri64(mut a, RDX, 0)
    var off = 0
    while off < 128 {
        mov_mr(mut a, RSP, off, RDX)
        off += 8
    }
    mov_rr(mut a, RCX, RSP)
    set_thread_ptr(mut a)
    if init >= 0 { call_fn(mut a, init) }
    call_fn(mut a, entry)
    if exit >= 0 {
        // The runtime puts the console back first
        mov_rr32(mut a, RDI, RAX)
        call_fn(mut a, exit)
    } else {
        mov_rr32(mut a, RCX, RAX)
        sub_ri(mut a, RSP, 32)
        call_iat(mut a, exit_imp_id)
    }
    ud2(mut a)
}

// MOVAPS [rsp+base_off+disp], xmmN (or the reverse). The callback frame is aligned
// and even a scalar Grace program must preserve XMM6..15 on Windows x64.
// Use baseline SSE here so callbacks work without AVX.
fn callback_xmm_at(mut a: X64Asm, base_off: i64, restore: bool) {
    let opcode = if restore { 0x28 } else { 0x29 }
    var reg = 6
    while reg <= 15 {
        if reg >= 8 { a.code.push(0x44) } // REX.R
        a.code.push(0x0f)
        a.code.push(opcode)
        a.code.push(0x84 | ((reg & 7) << 3))
        a.code.push(0x24)
        a.code.push_u32_le(base_off + (reg - 6) * 16)
        reg += 1
    }
}

// The getter returns the address immediately after its RET. On entry from
// Windows preserve RDI/RSI and the low 128 bits of XMM6..15, which SysV
// considers volatile. The spare eight bytes align the stack for CALL.
fn callback_start(mut a: X64Asm) {
    a.code.push(0x48); a.code.push(0x8d); a.code.push(0x05)
    a.code.push_u32_le(1) // lea rax, [rip+1]
    ret(mut a)
    push_r(mut a, RDI)
    push_r(mut a, RSI)
    sub_ri(mut a, RSP, 168)
    callback_xmm_at(mut a, 0, false)
}

fn callback_end(mut a: X64Asm) {
    callback_xmm_at(mut a, 0, true)
    add_ri(mut a, RSP, 168)
    pop_r(mut a, RSI)
    pop_r(mut a, RDI)
    ret(mut a)
}

// CreateThread invokes this callback with the join record in RCX.
fn emit_thread_start(mut a: X64Asm) {
    callback_start(mut a)
    mov_gs_disp(mut a, RAX, 0x28)
    mov_mr(mut a, RSP, 160, RAX)
    mov_rr(mut a, RDI, RCX)
    lea_rm(mut a, RCX, RDI, 40)
    set_thread_ptr(mut a)
    mov_rm(mut a, RAX, RDI, 32)
    call_r(mut a, RAX)
    mov_rm(mut a, RCX, RSP, 160)
    set_thread_ptr(mut a)
    callback_end(mut a)
}

fn win_reg(i: i64) -> i64 {
    if i == 0 { return RCX }
    if i == 1 { return RDX }
    if i == 2 { return R8 }
    R9
}

fn arg_type(m: MirMod, call: i64, i: i64) -> i64 {
    m.vreg_ty[m.aux_a[m.in_aux_start[call] + i]]
}

// Keep one signature per referenced symbol. Unlinked/dead call instructions
// may still be present in the module-wide pools after MIR optimization.
pub fn collect_calls(m: MirMod, mut sites: Vec[i64]) -> bool {
    var call = 0
    while call < m.in_op.len() {
        if m.in_op[call] == MOP_CALL_EXT && m.in_dead[call] == 0 &&
           m.in_bb[call] >= 0 && m.bb_dead[m.in_bb[call]] == 0 {
            let id = m.in_imm[call]
            if id < 0 || id >= m.ext_syms.len() { return false }
            let old = sites[id] - 1
            let n = m.in_aux_len[call]
            if old >= 0 {
                if m.in_aux_len[old] != n { return false }
                if (m.in_sub[old] & CALL_SUB_PAIR_RET) != (m.in_sub[call] & CALL_SUB_PAIR_RET) {
                    return false
                }
            }
            var i = 0
            while i < n {
                let ty = arg_type(m, call, i)
                // Windows passes large vectors indirectly. The runtime
                // exposes such parameters as explicit pointers instead.
                if ty == MT_V128 || ty == MT_V256 { return false }
                if old >= 0 {
                    if x64_ty_is_xmm(ty) != x64_ty_is_xmm(arg_type(m, old, i)) { return false }
                    if m.aux_b[m.in_aux_start[old] + i] != m.aux_b[m.in_aux_start[call] + i] { return false }
                }
                i += 1
            }
            sites[id] = call + 1
        }
        call += 1
    }
    true
}

// SysV Grace caller -> Win64 callee thunk (handles both PE IAT imports and static COFF C functions,
// including 16-byte `extern "C" struct` by-value args and hidden-sret 16-byte struct returns).
//
// Argument source encodings:
//   kind 0 = scalar GPR (`src0` = SysV GPR reg, or `-(1 + caller_stk_off)` if from caller stack)
//   kind 1 = float XMM  (`src0` = SysV XMM reg, or `-(1 + caller_stk_off)` if from caller stack)
//   kind 2 = 16B pair   (`src0`/`src1` = SysV GPR or `-(1 + caller_stk_off)`, copied to `[rsp + buf_off]`)
fn emit_thunk(mut a: X64Asm, m: MirMod, call: i64, is_static: bool, target_id: i64) {
    let n = m.in_aux_len[call]
    let aux0 = m.in_aux_start[call]
    let has_sret = (m.in_sub[call] & CALL_SUB_PAIR_RET) != 0

    var c_kind = Vec[i64].with_capacity(n)
    var c_src0 = Vec[i64].with_capacity(n)
    var c_src1 = Vec[i64].with_capacity(n)
    var c_buf = Vec[i64].with_capacity(n)

    var sysv_gp = 0
    var sysv_fp = 0
    var sysv_stk = 0
    var num_pairs = 0
    var i = 0
    while i < n {
        let is_pair = m.aux_b[aux0 + i] != 0 && i + 1 < n
        if is_pair {
            var s0 = 0
            var s1 = 0
            if sysv_gp < 5 {
                s0 = x64_sysv_int_reg(sysv_gp)
                s1 = x64_sysv_int_reg(sysv_gp + 1)
                sysv_gp += 2
            } else {
                // SysV pair-spill rule: matching x64_isel, leave sysv_gp unchanged if == 5
                s0 = -(1 + sysv_stk)
                s1 = -(1 + sysv_stk + 8)
                sysv_stk += 16
            }
            c_kind.push(2)
            c_src0.push(s0)
            c_src1.push(s1)
            c_buf.push(num_pairs)
            num_pairs += 1
            i += 2
        } else {
            let floating = x64_ty_is_xmm(arg_type(m, call, i))
            if floating {
                if sysv_fp < 8 {
                    c_src0.push(sysv_fp)
                    sysv_fp += 1
                } else {
                    c_src0.push(-(1 + sysv_stk))
                    sysv_stk += 8
                }
                c_kind.push(1)
            } else {
                if sysv_gp < 6 {
                    c_src0.push(x64_sysv_int_reg(sysv_gp))
                    sysv_gp += 1
                } else {
                    c_src0.push(-(1 + sysv_stk))
                    sysv_stk += 8
                }
                c_kind.push(0)
            }
            c_src1.push(0)
            c_buf.push(-1)
            i += 1
        }
    }

    let num_c = c_kind.len()
    let sret_slots = if has_sret { 1 } else { 0 }
    let win_n = sret_slots + num_c
    let out_bytes = align_up(if win_n > 4 { win_n * 8 } else { 32 }, 16)
    let sret_off = out_bytes
    let pairs_base = out_bytes + (if has_sret { 16 } else { 0 })
    let total_local = pairs_base + num_pairs * 16
    let frame = align_up(total_local + 8, 16) - 8

    var left = frame
    while left >= PAGE {
        sub_ri(mut a, RSP, PAGE)
        mov_mr(mut a, RSP, 0, RAX)
        left -= PAGE
    }
    sub_ri(mut a, RSP, left)

    // 1. Copy all 16-byte struct pair args into `[rsp + pairs_base + p*16]` before mutating any arg regs
    var ci = 0
    while ci < num_c {
        if c_kind[ci] == 2 {
            let boff = pairs_base + c_buf[ci] * 16
            let s0 = c_src0[ci]
            let s1 = c_src1[ci]
            if s0 >= 0 {
                mov_mr(mut a, RSP, boff, s0)
            } else {
                mov_rm(mut a, R11, RSP, frame + 8 + (-1 - s0))
                mov_mr(mut a, RSP, boff, R11)
            }
            if s1 >= 0 {
                mov_mr(mut a, RSP, boff + 8, s1)
            } else {
                mov_rm(mut a, R11, RSP, frame + 8 + (-1 - s1))
                mov_mr(mut a, RSP, boff + 8, R11)
            }
        }
        ci += 1
    }

    // 2. Store outgoing Win64 stack arguments (`win_idx >= 4`) before parallel register copies
    ci = 0
    while ci < num_c {
        let wi = sret_slots + ci
        if wi >= 4 {
            let k = c_kind[ci]
            if k == 2 {
                lea_rm(mut a, R11, RSP, pairs_base + c_buf[ci] * 16)
                mov_mr(mut a, RSP, wi * 8, R11)
            } else if c_src0[ci] < 0 {
                mov_rm(mut a, R11, RSP, frame + 8 + (-1 - c_src0[ci]))
                mov_mr(mut a, RSP, wi * 8, R11)
            } else if k == 1 {
                movsd_mx(mut a, RSP, wi * 8, c_src0[ci])
            } else {
                mov_mr(mut a, RSP, wi * 8, c_src0[ci])
            }
        }
        ci += 1
    }

    // 3. Marshal register-to-register Win64 args (`win_idx < 4`) via parallel copies
    var pc = pc_new()
    ci = 0
    while ci < num_c {
        let wi = sret_slots + ci
        if wi < 4 {
            let k = c_kind[ci]
            if k == 0 && c_src0[ci] >= 0 {
                pc_add(mut pc, PC_GPR, win_reg(wi), PC_GPR, c_src0[ci])
            } else if k == 1 && c_src0[ci] >= 0 {
                pc_add(mut pc, PC_XMM64, wi, PC_XMM64, c_src0[ci])
            }
        }
        ci += 1
    }
    x64_emit_parallel_copies(mut a, pc)

    // 4. Materialize sret pointer, pair arg pointers, and caller-stack args into `win_idx < 4`
    if has_sret {
        lea_rm(mut a, RCX, RSP, sret_off)
    }
    ci = 0
    while ci < num_c {
        let wi = sret_slots + ci
        if wi < 4 {
            let k = c_kind[ci]
            if k == 2 {
                lea_rm(mut a, win_reg(wi), RSP, pairs_base + c_buf[ci] * 16)
            } else if c_src0[ci] < 0 {
                let soff = frame + 8 + (-1 - c_src0[ci])
                if k == 1 { movsd_xm(mut a, wi, RSP, soff) }
                else { mov_rm(mut a, win_reg(wi), RSP, soff) }
            }
        }
        ci += 1
    }

    // 5. Invoke Win64 target
    if is_static { call_coff_sym(mut a, target_id) }
    else { call_iat(mut a, target_id) }

    // 6. Unpack hidden sret buffer into SysV RAX:RDX pair return
    if has_sret {
        mov_rm(mut a, RAX, RSP, sret_off)
        mov_rm(mut a, RDX, RSP, sret_off + 8)
    }
    add_ri(mut a, RSP, frame)
    ret(mut a)
}

// Win64 caller -> SysV Grace `extern "C" fn` / `@export` callback trampoline.
// Preserves Win64 callee-saved RDI, RSI, and XMM6..15, unpacks Win64 16-byte struct
// pointer args into SysV register/stack pairs, and packs SysV RAX:RDX returns into
// the caller's Win64 hidden sret pointer when MF_C_PAIR_RET is set.
fn emit_c_callback_thunk(mut a: X64Asm, m: MirMod, fid: i64) {
    let has_sret = (m.fn_flags[fid] & MF_C_PAIR_RET) != 0
    let pstart = m.fn_param_vregs_start[fid]
    let np = m.fn_nparams[fid]

    // Group MIR params into C params (kind: 0=GPR, 1=XMM, 2=16B struct pair)
    var p_kind = Vec[i64].with_capacity(np)
    var sysv_gp = 0
    var sysv_fp = 0
    var sysv_stk = 0
    var i = 0
    while i < np {
        let pv = m.fn_param_vregs[pstart + i]
        let is_pair = pv >= 0 && m.vreg_def[pv] >= 0 && m.in_sub[m.vreg_def[pv]] != 0 && i + 1 < np
        if is_pair {
            p_kind.push(2)
            if sysv_gp < 5 { sysv_gp += 2 }
            else { sysv_stk += 16 }
            i += 2
        } else {
            let ty = if pv >= 0 { m.vreg_ty[pv] } else { MT_I64 }
            if x64_ty_is_xmm(ty) {
                p_kind.push(1)
                if sysv_fp < 8 { sysv_fp += 1 }
                else { sysv_stk += 8 }
            } else {
                p_kind.push(0)
                if sysv_gp < 6 { sysv_gp += 1 }
                else { sysv_stk += 8 }
            }
            i += 1
        }
    }

    let out_stk = align_up(sysv_stk, 16)
    let xmm_base = out_stk
    // Entry RSP%16 == 8; after 2 pushes (16B), RSP%16 == 8; sub_sz = xmm_base + 168 => RSP%16 == 0
    let sub_sz = xmm_base + 168
    // Caller's Win64 home space begins at entry_rsp + 8 = rsp + sub_sz + 24
    let home_base = sub_sz + 24

    push_r(mut a, RDI)
    push_r(mut a, RSI)
    sub_ri(mut a, RSP, sub_sz)
    callback_xmm_at(mut a, xmm_base, false)

    // Spill up to 4 incoming Win64 register args into the caller's 32-byte Win64 shadow/home space
    let sret_slots = if has_sret { 1 } else { 0 }
    if has_sret {
        mov_mr(mut a, RSP, home_base, RCX)
    }
    var pi = 0
    while pi < p_kind.len() {
        let wi = sret_slots + pi
        if wi >= 4 { break }
        if p_kind[pi] == 1 {
            movsd_mx(mut a, RSP, home_base + wi * 8, wi)
        } else {
            mov_mr(mut a, RSP, home_base + wi * 8, win_reg(wi))
        }
        pi += 1
    }

    // Load all C parameters from `[rsp + home_base + wi*8]` into SysV registers & outgoing stack
    sysv_gp = 0
    sysv_fp = 0
    sysv_stk = 0
    pi = 0
    while pi < p_kind.len() {
        let wi = sret_slots + pi
        let src_off = home_base + wi * 8
        let k = p_kind[pi]
        if k == 2 {
            // Win64 passed a pointer to the 16-byte struct; unpack two 8-byte words for SysV
            mov_rm(mut a, R11, RSP, src_off)
            if sysv_gp < 5 {
                mov_rm(mut a, x64_sysv_int_reg(sysv_gp), R11, 0)
                mov_rm(mut a, x64_sysv_int_reg(sysv_gp + 1), R11, 8)
                sysv_gp += 2
            } else {
                mov_rm(mut a, RAX, R11, 0)
                mov_mr(mut a, RSP, sysv_stk, RAX)
                mov_rm(mut a, RAX, R11, 8)
                mov_mr(mut a, RSP, sysv_stk + 8, RAX)
                sysv_stk += 16
            }
        } else if k == 1 {
            if sysv_fp < 8 {
                movsd_xm(mut a, sysv_fp, RSP, src_off)
                sysv_fp += 1
            } else {
                mov_rm(mut a, RAX, RSP, src_off)
                mov_mr(mut a, RSP, sysv_stk, RAX)
                sysv_stk += 8
            }
        } else {
            if sysv_gp < 6 {
                mov_rm(mut a, x64_sysv_int_reg(sysv_gp), RSP, src_off)
                sysv_gp += 1
            } else {
                mov_rm(mut a, RAX, RSP, src_off)
                mov_mr(mut a, RSP, sysv_stk, RAX)
                sysv_stk += 8
            }
        }
        pi += 1
    }

    call_fn(mut a, fid)

    if has_sret {
        mov_rm(mut a, RCX, RSP, home_base)
        mov_mr(mut a, RCX, 0, RAX)
        mov_mr(mut a, RCX, 8, RDX)
        mov_rr(mut a, RAX, RCX)
    }

    callback_xmm_at(mut a, xmm_base, true)
    add_ri(mut a, RSP, sub_sz)
    pop_r(mut a, RSI)
    pop_r(mut a, RDI)
    ret(mut a)
}

pub struct ImportDirectory {
    pub rva: i64,
    pub size: i64,
    pub iat_rva: i64,
    pub iat_size: i64,
}

// Put the descriptors, lookup tables, contiguous IAT and hint/name records
// after the immutable constants. The loader temporarily unprotects the IAT
// while resolving imports. Fills `iat_rvas[i]` for every `imp_names.get(i)`.
pub fn emit_imports_list(imp_names: StrVec, mut ro: Bytes, base: i64, mut iat_rvas: Vec[i64]) -> ImportDirectory {
    let count = imp_names.len()
    var dlls = StrVec.new()
    var sym_dll = Vec[i64].with_capacity(count)
    var i = 0
    while i < count {
        let dll = import_dll(imp_names.get(i))
        var d = 0
        while d < dlls.len() && !str.eq(dlls.get(d), dll) { d += 1 }
        if d == dlls.len() { dlls.push(dll) }
        sym_dll.push(d + 1)
        i += 1
    }
    let dir = align_up(ro.len(), 8)
    let size = (dlls.len() + 1) * 20
    let lookup = align_up(dir + size, 8)
    let table_size = (count + dlls.len()) * 8 // one null terminator per DLL
    let iat = lookup + table_size
    pad_to(mut ro, iat + table_size)
    var d = 0
    var offset = 0
    while d < dlls.len() {
        let desc = dir + d * 20
        ro.write_u32_le(desc, base + lookup + offset)
        let dll_rva = base + ro.len()
        ro.write_u32_le(desc + 12, dll_rva)
        ro.write_u32_le(desc + 16, base + iat + offset)
        ro.push_str(dlls.get(d))
        ro.push(0)
        i = 0
        while i < count {
            if sym_dll[i] == d + 1 {
                if ro.len() % 2 != 0 { ro.push(0) }
                let hint_rva = base + ro.len()
                ro.write_u32_le(lookup + offset, hint_rva)
                ro.write_u32_le(iat + offset, hint_rva)
                ro.push_u16_le(0)
                ro.push_str(imp_names.get(i))
                ro.push(0)
                iat_rvas[i] = base + iat + offset
                offset += 8
            }
            i += 1
        }
        offset += 8
        d += 1
    }
    ImportDirectory { rva: base + dir, size: size, iat_rva: base + iat, iat_size: table_size }
}

// Legacy wrapper preserved for compatibility.
pub fn emit_imports(names: StrVec, rel_kind: Vec[i64], rel_sym: Vec[i64], first: i64, mut ro: Bytes, base: i64,
                mut slots: Vec[i64]) -> ImportDirectory {
    var imp_names = StrVec.new()
    var imp_map = StrMap.with_capacity(32)
    var id_to_imp = Vec[i64].with_capacity(slots.len())
    var k = 0
    while k < slots.len() { id_to_imp.push(-1); k += 1 }
    var i = first
    while i < rel_kind.len() {
        if rel_kind[i] == REL_PC32_IAT {
            let id = rel_sym[i]
            if id_to_imp[id] < 0 {
                let nm = if id == names.len() { "ExitProcess" } else { names.get(id) }
                id_to_imp[id] = pe_intern_import(mut imp_names, mut imp_map, nm)
            }
        }
        i += 1
    }
    var iat_rvas = Vec[i64].zeroed(imp_names.len())
    let dir = emit_imports_list(imp_names, mut ro, base, mut iat_rvas)
    k = 0
    while k < slots.len() {
        if id_to_imp[k] >= 0 { slots[k] = iat_rvas[id_to_imp[k]] }
        k += 1
    }
    dir
}

fn valid_fn(a: X64Asm, id: i64, text_len: i64) -> bool {
    id >= 0 && id < a.fn_offs.len() && a.fn_offs[id] >= 0 && a.fn_offs[id] < text_len
}

pub fn valid_ro(m: MirMod, id: i64) -> bool {
    id >= 0 && id < m.ro_offs.len() && m.ro_offs[id] >= 0 && m.ro_offs[id] < m.rodata.len()
}

// Place all zero-initialized objects in the virtual tail of .data, so even
// very large zeroed globals consume no file space.
pub fn layout_globals(m: MirMod, base: i64, mut globals: Vec[i64]) -> i64 {
    if m.glob_sizes.len() != m.glob_init_i64.len() || m.glob_sizes.len() != m.glob_ro_id.len() {
        return -1
    }
    var end = base
    var pass = 0
    while pass < 2 {
        var i = 0
        while i < globals.len() {
            let initialized = m.glob_ro_id[i] >= 0 || m.glob_init_i64[i] != 0
            if initialized == (pass == 0) {
                let size = m.glob_sizes[i]
                if size < 0 || size > MAX_IMAGE { return -1 }
                let bytes = if size < 8 { 8 } else { align_up(size, 8) }
                let alignment = if bytes >= 16 { 16 } else { 8 }
                end = align_up(end, alignment)
                globals[i] = end
                end += bytes
                if end > MAX_IMAGE { return -1 }
            }
            i += 1
        }
        pass += 1
    }
    end - base
}

pub fn pe_coff_resolve_defined_rva(
    st: CoffStaticSet,
    obj_id: i64,
    fsym: i64,
    gexp_map: StrMap,
    gexp_rvas: Vec[i64],
) -> (bool, i64) {
    let kind = st.sym_kind[fsym]
    if st.sym_class[fsym] == COFF_CLASS_STATIC {
        if kind == COFF_SYM_ABS { return (true, st.sym_val[fsym]) }
        if kind != COFF_SYM_SECT { return (false, 0) }
        let fsec = st.obj_sec_start[obj_id] + st.sym_sect[fsym]
        if fsec < 0 || fsec >= st.sec_out_rva.len() || st.sec_seg[fsec] == OBJ_SEG_NONE {
            return (false, 0)
        }
        return (true, st.sec_out_rva[fsec] + st.sym_val[fsym])
    }
    let nm = st.sym_names.get(fsym)
    let dsym = st.def_map.get_or(nm, -1)
    if dsym >= 0 {
        let dk = st.sym_kind[dsym]
        if dk == COFF_SYM_ABS { return (true, st.sym_val[dsym]) }
        if dk != COFF_SYM_SECT { return (false, 0) }
        let dobj = st.sym_obj[dsym]
        let fsec = st.obj_sec_start[dobj] + st.sym_sect[dsym]
        if fsec < 0 || fsec >= st.sec_out_rva.len() || st.sec_seg[fsec] == OBJ_SEG_NONE {
            return (false, 0)
        }
        return (true, st.sec_out_rva[fsec] + st.sym_val[dsym])
    }
    let gei = gexp_map.get_or(nm, -1)
    if gei >= 0 && gei < gexp_rvas.len() && gexp_rvas[gei] > 0 {
        return (true, gexp_rvas[gei])
    }
    let cid = st.common_map.get_or(nm, -1)
    if cid >= 0 { return (true, st.common_rvas[cid]) }
    if kind == COFF_SYM_WEAK {
        let fb = st.sym_val[fsym]
        if fb >= 0 && fb < st.sym_kind.len() && fb != fsym {
            return pe_coff_resolve_defined_rva(st, st.sym_obj[fb], fb, gexp_map, gexp_rvas)
        }
    }
    (false, 0)
}

pub fn pe_coff_sym_is_defined(st: CoffStaticSet, fsym: i64, gexp_map: StrMap) -> bool {
    let kind = st.sym_kind[fsym]
    if st.sym_class[fsym] == COFF_CLASS_STATIC {
        return kind == COFF_SYM_SECT || kind == COFF_SYM_ABS
    }
    let nm = st.sym_names.get(fsym)
    if st.def_map.contains(nm) || gexp_map.contains(nm) || st.common_map.contains(nm) {
        return true
    }
    if kind == COFF_SYM_WEAK {
        let fb = st.sym_val[fsym]
        if fb >= 0 && fb < st.sym_kind.len() && fb != fsym {
            return pe_coff_sym_is_defined(st, fb, gexp_map)
        }
    }
    false
}

fn pe_sext32(v: i64) -> i64 {
    let u = v & 0xFFFFFFFF
    if (u & 0x80000000) != 0 { u - 0x100000000 } else { u }
}

fn patch_code(
    mut a: X64Asm,
    m: MirMod,
    text_len: i64,
    ro_rva: i64,
    globals: Vec[i64],
    thunks: Vec[i64],
    cb_thunks: Vec[i64],
    iat_rvas: Vec[i64],
    st: CoffStaticSet,
    gexp_map: StrMap,
    gexp_rvas: Vec[i64],
    mut fixes: Vec[i64],
) -> bool {
    var i = 0
    while i < a.rel_pos.len() {
        let pos = a.rel_pos[i]
        let kind = a.rel_kind[i]
        let id = a.rel_sym[i]
        let addend = a.rel_addend[i]
        let absolute = kind == REL_ABS64_FN || kind == REL_ABS64_RO
        let width = if absolute { 8 } else { 4 }
        if pos < 0 || pos > a.code.len() - width || id < 0 { return false }
        var target = 0
        if kind == REL_PC32_FN || kind == REL_ABS64_FN {
            if !valid_fn(a, id, text_len) { return false }
            let is_direct_branch = kind == REL_PC32_FN && pos >= 1 &&
                (a.code[pos - 1] == 0xe8 || a.code[pos - 1] == 0xe9)
            if pos < text_len && !is_direct_branch && id < cb_thunks.len() && cb_thunks[id] > 0 {
                // Address-of an `extern "C" fn` / `@export` returns its Win64 callback wrapper
                target = cb_thunks[id]
            } else {
                target = PAGE + a.fn_offs[id]
            }
        } else if kind == REL_PC32_RO || kind == REL_ABS64_RO {
            if !valid_ro(m, id) { return false }
            target = ro_rva + m.ro_offs[id]
        } else if kind == REL_PC32_GLOB {
            if id >= globals.len() { return false }
            target = globals[id]
        } else if kind == REL_PC32_EXT {
            if id >= thunks.len() || thunks[id] <= 0 { return false }
            target = thunks[id]
        } else if kind == REL_PC32_IAT {
            if id >= iat_rvas.len() || iat_rvas[id] == 0 { return false }
            target = iat_rvas[id]
        } else if kind == REL_PC32_COFF_SYM {
            let (ok_r, rva) = pe_coff_resolve_defined_rva(st, st.sym_obj[id], id, gexp_map, gexp_rvas)
            if !ok_r { return false }
            target = rva
        } else { return false }
        let rva = PAGE + pos
        if absolute {
            let address = IMAGE_BASE + target + addend
            a.code.write_u64_le(pos, address)
            fixes.push(rva)
        } else {
            let delta = target - (rva + 4)
            if addend < -2147483648 - delta || addend > 2147483647 - delta { return false }
            a.code.write_u32_le(pos, delta + addend)
        }
        i += 1
    }
    true
}

pub fn emit_data(m: MirMod, globals: Vec[i64], ro_rva: i64, data_rva: i64,
                 mut data: Bytes, mut fixes: Vec[i64]) -> bool {
    var i = 0
    while i < globals.len() {
        let id = m.glob_ro_id[i]
        if id >= 0 || m.glob_init_i64[i] != 0 {
            pad_to(mut data, globals[i] - data_rva)
            if id >= 0 {
                if !valid_ro(m, id) { return false }
                data.push_u64_le(IMAGE_BASE + ro_rva + m.ro_offs[id])
                fixes.push(globals[i])
            } else {
                data.push_u64_le(m.glob_init_i64[i])
            }
        }
        i += 1
    }
    true
}

// In-place heapsort (O(n log n) worst-case, zero recursion) so PE `.reloc`
// blocks are always emitted in ascending RVA order regardless of section mix.
fn pe_sort_i64(mut v: Vec[i64]) {
    let n = v.len()
    if n < 2 { return }
    var start = n / 2 - 1
    while start >= 0 {
        var root = start
        while root * 2 + 1 < n {
            var child = root * 2 + 1
            if child + 1 < n && v[child] < v[child + 1] { child += 1 }
            if v[root] < v[child] {
                let tmp = v[root]
                v[root] = v[child]
                v[child] = tmp
                root = child
            } else { break }
        }
        start -= 1
    }
    var end = n - 1
    while end > 0 {
        let tmp = v[end]
        v[end] = v[0]
        v[0] = tmp
        var root = 0
        while root * 2 + 1 < end {
            var child = root * 2 + 1
            if child + 1 < end && v[child] < v[child + 1] { child += 1 }
            if v[root] < v[child] {
                let t2 = v[root]
                v[root] = v[child]
                v[child] = t2
                root = child
            } else { break }
        }
        end -= 1
    }
}

// Each IMAGE_BASE_RELOCATION block covers a single 4 KiB page.
pub fn emit_relocs(fixes_in: Vec[i64]) -> Bytes {
    var fixes = Vec[i64].with_capacity(fixes_in.len())
    var k = 0
    while k < fixes_in.len() { fixes.push(fixes_in[k]); k += 1 }
    pe_sort_i64(mut fixes)
    var relocs = Bytes.new()
    if fixes.len() == 0 {
        // A fully RIP-relative image can still be rebased. Include a valid
        // block with two IMAGE_REL_BASED_ABSOLUTE (no-op) padding entries.
        relocs.push_u32_le(PAGE)
        relocs.push_u32_le(12)
        relocs.push_u32_le(0)
        return relocs
    }
    var i = 0
    while i < fixes.len() {
        let page = fixes[i] & -PAGE
        let begin = relocs.len()
        relocs.push_u32_le(page)
        relocs.push_u32_le(0)
        var prev = -1
        while i < fixes.len() && (fixes[i] & -PAGE) == page {
            if fixes[i] != prev {
                relocs.push_u16_le(0xa000 | (fixes[i] - page)) // IMAGE_REL_BASED_DIR64
                prev = fixes[i]
            }
            i += 1
        }
        if relocs.len() % 4 != 0 { relocs.push_u16_le(0) }
        let size = relocs.len() - begin
        relocs.write_u32_le(begin + 4, size)
    }
    relocs
}

fn section(mut exe: Bytes, name: str, rva: i64, virtual_size: i64,
           file_off: i64, raw_size: i64, flags: i64) {
    let end = exe.len() + 8
    exe.push_str(name)
    pad_to(mut exe, end)
    exe.push_u32_le(virtual_size)
    exe.push_u32_le(rva)
    exe.push_u32_le(raw_size)
    exe.push_u32_le(file_off)
    exe.push_u64_le(0) // no COFF relocations or line numbers
    exe.push_u32_le(0)
    exe.push_u32_le(flags)
}

// The DOS header, PE signature, COFF header, 240-byte PE32+ optional header
// and at most four section headers fit in one 512-byte file alignment unit.
pub fn image(text: Bytes, entry: i64, ro: Bytes, ro_rva: i64, imports: ImportDirectory,
         data: Bytes, data_rva: i64, data_size: i64, relocs: Bytes, machine: i64) -> Bytes {
    let text_raw = align_up(text.len(), FILE_ALIGN)
    let ro_raw = align_up(ro.len(), FILE_ALIGN)
    let data_raw = align_up(data.len(), FILE_ALIGN)
    let reloc_raw = align_up(relocs.len(), FILE_ALIGN)
    let ro_off = FILE_ALIGN + text_raw
    let data_off = ro_off + ro_raw
    let reloc_off = data_off + data_raw
    let reloc_rva = align_up(data_rva + data_size, PAGE)
    let image_size = align_up(reloc_rva + relocs.len(), PAGE)
    if image_size > MAX_IMAGE { return Bytes.new() }
    var exe = Bytes.with_capacity(reloc_off + reloc_raw)
    exe.push_u16_le(0x5a4d) // MZ
    pad_to(mut exe, 60)
    exe.push_u32_le(64)
    exe.push_u32_le(0x4550)
    exe.push_u16_le(machine)
    let sections = if data_size == 0 { 3 } else { 4 }
    exe.push_u16_le(sections)
    exe.push_u32_le(0) // deterministic TimeDateStamp
    exe.push_u64_le(0)
    exe.push_u16_le(240)
    exe.push_u16_le(0x22) // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    exe.push_u16_le(0x20b)
    exe.push_u16_le(1)
    exe.push_u32_le(text_raw)
    exe.push_u32_le(ro_raw + data_raw + reloc_raw)
    let zero_fill = if data_size > data_raw { data_size - data_raw } else { 0 }
    exe.push_u32_le(zero_fill)
    exe.push_u32_le(entry)
    exe.push_u32_le(PAGE)
    exe.push_u64_le(IMAGE_BASE)
    exe.push_u32_le(PAGE)
    exe.push_u32_le(FILE_ALIGN)
    exe.push_u32_le(6) // minimum OS 6.0
    exe.push_u32_le(0)
    exe.push_u32_le(6) // subsystem version 6.0
    exe.push_u32_le(0)
    exe.push_u32_le(image_size)
    exe.push_u32_le(FILE_ALIGN)
    exe.push_u32_le(0)
    exe.push_u16_le(3) // Windows console
    exe.push_u16_le(0x8160) // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
    exe.push_u64_le(16 * 1024 * 1024) // stack reserve
    exe.push_u64_le(64 * 1024)        // stack commit
    exe.push_u64_le(1024 * 1024)      // heap reserve
    exe.push_u64_le(PAGE)             // heap commit
    exe.push_u32_le(0)
    exe.push_u32_le(16)
    var i = 0
    while i < 16 {
        if i == 1 {
            exe.push_u32_le(imports.rva)
            exe.push_u32_le(imports.size)
        } else if i == 5 {
            exe.push_u32_le(reloc_rva)
            exe.push_u32_le(relocs.len())
        } else if i == 12 {
            exe.push_u32_le(imports.iat_rva)
            exe.push_u32_le(imports.iat_size)
        } else { exe.push_u64_le(0) }
        i += 1
    }
    section(mut exe, ".text", PAGE, text.len(), FILE_ALIGN, text_raw, 0x60000020)
    section(mut exe, ".rdata", ro_rva, ro.len(), ro_off, ro_raw, 0x40000040)
    if data_size > 0 {
        let off = if data_raw == 0 { 0 } else { data_off }
        let flags = if data_raw == 0 { 0xc0000080 } else { 0xc0000040 }
        section(mut exe, ".data", data_rva, data_size, off, data_raw, flags)
    }
    section(mut exe, ".reloc", reloc_rva, relocs.len(), reloc_off, reloc_raw, 0x42000040)
    pad_to(mut exe, FILE_ALIGN)
    exe.push_bytes(text)
    pad_to(mut exe, ro_off)
    exe.push_bytes(ro)
    pad_to(mut exe, data_off)
    exe.push_bytes(data)
    pad_to(mut exe, reloc_off)
    exe.push_bytes(relocs)
    pad_to(mut exe, reloc_off + reloc_raw)
    exe
}

/// Append startup and thunks, resolve the assembled module in place and
/// return its complete PE image. A failed link produces an empty buffer.
pub fn pe_link_bytes(m: MirMod, mut a: X64Asm, entry_fn: i64, init_fn: i64) -> Bytes {
    pe_link_bytes_link(m, mut a, entry_fn, init_fn, Bytes.new(), Vec.new(), Vec.new())
}

pub fn pe_link_bytes_link(
    m: MirMod,
    mut a: X64Asm,
    entry_fn: i64,
    init_fn: i64,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> Bytes {
    let text_len = a.code.len()
    if str.len(a.error) > 0 || a.fix_pos.len() != 0 || !valid_fn(a, entry_fn, text_len) ||
       (init_fn >= 0 && !valid_fn(a, init_fn, text_len)) { return Bytes.new() }
    let nrel = a.rel_pos.len()
    if a.rel_kind.len() != nrel || a.rel_sym.len() != nrel || a.rel_addend.len() != nrel {
        return Bytes.new()
    }

    let n = m.ext_syms.len()
    var sites = Vec[i64].zeroed(n)
    var thunks = Vec[i64].zeroed(n)
    if n > 0 && !collect_calls(m, mut sites) { return Bytes.new() }

    // 1. Collect live external calls AND C-ABI callback functions whose address is taken
    let nfns = m.fn_names.len()
    var need_cb = Bytes.zeroed(if nfns > 0 { nfns } else { 1 })
    var seed_undefs = StrVec.new()
    var i = 0
    while i < nrel {
        let pos = a.rel_pos[i]
        let kind = a.rel_kind[i]
        let width = if kind == REL_ABS64_FN || kind == REL_ABS64_RO { 8 } else { 4 }
        if pos < 0 || pos > text_len - width || kind == REL_PC32_IAT || kind == REL_PC32_COFF_SYM {
            return Bytes.new()
        }
        if kind == REL_PC32_EXT {
            let id = a.rel_sym[i]
            if id < 0 || id >= n || sites[id] == 0 { return Bytes.new() }
            if thunks[id] == 0 {
                thunks[id] = -1
                seed_undefs.push(m.ext_syms.get(id))
            }
        } else if kind == REL_PC32_FN || kind == REL_ABS64_FN {
            let id = a.rel_sym[i]
            if id >= 0 && id < nfns && valid_fn(a, id, text_len) && (m.fn_flags[id] & (MF_C_ABI | MF_EXPORT)) != 0 {
                let is_direct = kind == REL_PC32_FN && pos >= 1 &&
                    (a.code[pos - 1] == 0xe8 || a.code[pos - 1] == 0xe9)
                if !is_direct { need_cb[id] = 1 }
            }
        }
        i += 1
    }

    // Collect Grace `@export` functions callable from static COFF objects
    var gexp_names = StrVec.new()
    var gexp_fids = Vec[i64].new()
    var gexp_map = StrMap.with_capacity(16)
    if static_offs.len() > 0 {
        var efid = 0
        while efid < nfns {
            if (m.fn_flags[efid] & MF_EXPORT) != 0 && valid_fn(a, efid, text_len) {
                let nm = m.fn_names.get(efid)
                gexp_map.insert(nm, gexp_names.len())
                gexp_names.push(nm)
                gexp_fids.push(efid)
                need_cb[efid] = 1
            }
            efid += 1
        }
    }

    // 2. Resolve static AMD64 COFF `.o`/`.obj`/`.a`/`.lib` blobs
    var st = coff_resolve_static_blobs(
        static_data, static_offs, static_lens, seed_undefs, gexp_names, COFF_MACHINE_AMD64,
    )
    if !st.ok { return Bytes.new() }

    // 3. Build unified PE DLL import table & identify static COFF direct-call IAT jump stubs
    var imp_names = StrVec.new()
    var imp_map = StrMap.with_capacity(64)
    let exit_imp_id = pe_intern_import(mut imp_names, mut imp_map, "ExitProcess")

    // Collect unresolved external imports from static COFF relocations
    var coff_need_stub = StrMap.with_capacity(32)
    var coff_stub_imp_ids = Vec[i64].new()
    var ori = 0
    while ori < st.rel_type.len() {
        let fsym = st.rel_sym[ori]
        if !pe_coff_sym_is_defined(st, fsym, gexp_map) {
            let nm = st.sym_names.get(fsym)
            if str.len(nm) == 0 { return Bytes.new() }
            if str.starts_with(nm, "__imp_") {
                let real_nm = str.slice(nm, 6, str.len(nm))
                if str.len(real_nm) == 0 { return Bytes.new() }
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

    // 4. Emit `_start`, Grace -> Win64 thunks, Win64 -> SysV callback trampolines,
    //    COFF Win64 IAT jump stubs, and static COFF RX sections into `.text`.
    x64_align(mut a, 16)
    let start = PAGE + a.code.len()
    let exit_fn = mir_find_fn(m, "grace_rt_exit")
    emit_start(mut a, entry_fn, init_fn, if exit_fn >= 0 && valid_fn(a, exit_fn, text_len) { exit_fn } else { -1 }, exit_imp_id)

    i = 0
    while i < n {
        if thunks[i] == -1 {
            let name = m.ext_syms.get(i)
            if str.len(name) == 0 || str.count_byte(name, 0) != 0 { return Bytes.new() }
            x64_align(mut a, 16)
            thunks[i] = PAGE + a.code.len()
            if str.eq(name, "grace_win_thread_start") {
                if m.in_aux_len[sites[i] - 1] != 0 { return Bytes.new() }
                emit_thread_start(mut a)
            } else {
                let dsym = st.def_map.get_or(name, -1)
                if dsym >= 0 {
                    emit_thunk(mut a, m, sites[i] - 1, true, dsym)
                } else {
                    let gei = gexp_map.get_or(name, -1)
                    if gei >= 0 {
                        // Calling a Grace @export function from Grace: direct SysV jump!
                        thunks[i] = PAGE + a.fn_offs[gexp_fids[gei]]
                    } else {
                        let imp_id = pe_intern_import(mut imp_names, mut imp_map, name)
                        emit_thunk(mut a, m, sites[i] - 1, false, imp_id)
                    }
                }
            }
        }
        i += 1
    }

    var cb_thunks = Vec[i64].zeroed(nfns)
    var fid = 0
    while fid < nfns {
        if need_cb[fid] != 0 {
            x64_align(mut a, 16)
            cb_thunks[fid] = PAGE + a.code.len()
            emit_c_callback_thunk(mut a, m, fid)
        }
        fid += 1
    }

    var gexp_rvas = Vec[i64].with_capacity(gexp_fids.len())
    var gi = 0
    while gi < gexp_fids.len() {
        gexp_rvas.push(cb_thunks[gexp_fids[gi]])
        gi += 1
    }

    // 6-byte Win64 IAT jump stubs (`jmp [rip + iat_slot]`) for direct calls from static C `.o` to DLL imports
    var coff_stub_rvas = Vec[i64].with_capacity(coff_stub_imp_ids.len())
    var csi = 0
    while csi < coff_stub_imp_ids.len() {
        x64_align(mut a, 8)
        coff_stub_rvas.push(PAGE + a.code.len())
        jmp_iat(mut a, coff_stub_imp_ids[csi])
        csi += 1
    }

    // Append static COFF RX sections right into `.text` (`a.code`)
    var ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_RX {
            let aligned = align_up(a.code.len(), st.sec_align[ssi])
            pad_to(mut a.code, aligned)
            st.sec_out_off[ssi] = a.code.len()
            st.sec_out_rva[ssi] = PAGE + a.code.len()
            a.code.push_bytes_slice(st.raw_pool, st.sec_file_off[ssi], st.sec_size[ssi])
        }
        ssi += 1
    }

    // 5. Lay out `.rdata` (Grace rodata + static COFF RO sections + PE Import Directory & IAT)
    let ro_rva = align_up(PAGE + a.code.len(), PAGE)
    if ro_rva + m.rodata.len() > MAX_IMAGE { return Bytes.new() }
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

    // 6. Lay out `.data` (Grace initialized globals + static COFF RW + Grace BSS + static COFF BSS & COMMON)
    let data_rva = align_up(ro_rva + ro.len(), PAGE)
    let ng = m.glob_sizes.len()
    if m.glob_init_i64.len() != ng || m.glob_ro_id.len() != ng { return Bytes.new() }
    var globals = Vec[i64].zeroed(ng)
    var cur_rva = data_rva
    var data = Bytes.new()
    var fixes = Vec[i64].new()

    // Pass 0: initialized Grace globals + file-backed static COFF RW sections
    var g = 0
    while g < ng {
        let rid = m.glob_ro_id[g]
        if rid >= 0 || m.glob_init_i64[g] != 0 {
            let size = m.glob_sizes[g]
            if size < 0 || size > MAX_IMAGE { return Bytes.new() }
            let bytes = if size < 8 { 8 } else { align_up(size, 8) }
            let ga = if bytes >= 16 { 16 } else { 8 }
            cur_rva = align_up(cur_rva, ga)
            globals[g] = cur_rva
            pad_to(mut data, cur_rva - data_rva)
            if rid >= 0 {
                if !valid_ro(m, rid) { return Bytes.new() }
                data.push_u64_le(IMAGE_BASE + ro_rva + m.ro_offs[rid])
                fixes.push(cur_rva)
            } else {
                data.push_u64_le(m.glob_init_i64[g])
            }
            cur_rva += bytes
            pad_to(mut data, cur_rva - data_rva)
            if cur_rva > MAX_IMAGE { return Bytes.new() }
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
            if cur_rva > MAX_IMAGE { return Bytes.new() }
        }
        ssi += 1
    }
    // Pass 1: virtual BSS tail (Grace zero globals + static COFF BSS + COMMON)
    g = 0
    while g < ng {
        let rid = m.glob_ro_id[g]
        if rid < 0 && m.glob_init_i64[g] == 0 {
            let size = m.glob_sizes[g]
            if size < 0 || size > MAX_IMAGE { return Bytes.new() }
            let bytes = if size < 8 { 8 } else { align_up(size, 8) }
            let ga = if bytes >= 16 { 16 } else { 8 }
            cur_rva = align_up(cur_rva, ga)
            globals[g] = cur_rva
            cur_rva += bytes
            if cur_rva > MAX_IMAGE { return Bytes.new() }
        }
        g += 1
    }
    ssi = 0
    while ssi < st.sec_seg.len() {
        if st.sec_seg[ssi] == OBJ_SEG_BSS {
            cur_rva = align_up(cur_rva, st.sec_align[ssi])
            st.sec_out_rva[ssi] = cur_rva
            cur_rva += st.sec_size[ssi]
            if cur_rva > MAX_IMAGE { return Bytes.new() }
        }
        ssi += 1
    }
    var cmi = 0
    while cmi < st.common_sizes.len() {
        cur_rva = align_up(cur_rva, st.common_aligns[cmi])
        st.common_rvas[cmi] = cur_rva
        cur_rva += st.common_sizes[cmi]
        if cur_rva > MAX_IMAGE { return Bytes.new() }
        cmi += 1
    }
    let data_size = cur_rva - data_rva

    // 7. Patch Grace `.text` + thunk/stub relocations
    if !patch_code(
        mut a, m, text_len, ro_rva, globals, thunks, cb_thunks,
        iat_rvas, st, gexp_map, gexp_rvas, mut fixes,
    ) {
        return Bytes.new()
    }

    // 8. Patch ALL static AMD64 COFF relocations across `.text`, `.rdata`, and `.data`
    ori = 0
    while ori < st.rel_type.len() {
        let obj_id = st.rel_obj[ori]
        let fsec = st.rel_sec[ori]
        let roff = st.rel_off[ori]
        let fsym = st.rel_sym[ori]
        let rtype = st.rel_type[ori]
        let width = if rtype == IMAGE_REL_AMD64_ADDR64 { 8 } else { 4 }
        if roff < 0 || roff > st.sec_size[fsec] - width { return Bytes.new() }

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
                if imp_id < 0 || iat_rvas[imp_id] == 0 { return Bytes.new() }
                target_rva = iat_rvas[imp_id]
            } else {
                let sid = coff_need_stub.get_or(nm, -1)
                if sid < 0 { return Bytes.new() }
                target_rva = coff_stub_rvas[sid]
            }
        }

        if rtype == IMAGE_REL_AMD64_ADDR64 {
            let addend = if sec_seg == OBJ_SEG_RX { a.code.read_u64_le(buf_off) }
                else if sec_seg == OBJ_SEG_RO { ro.read_u64_le(buf_off) }
                else { data.read_u64_le(buf_off) }
            let val = IMAGE_BASE + target_rva + addend
            if sec_seg == OBJ_SEG_RX { a.code.write_u64_le(buf_off, val) }
            else if sec_seg == OBJ_SEG_RO { ro.write_u64_le(buf_off, val) }
            else { data.write_u64_le(buf_off, val) }
            fixes.push(site_rva)
        } else if rtype == IMAGE_REL_AMD64_ADDR32NB {
            let addend = pe_sext32(if sec_seg == OBJ_SEG_RX { a.code.read_u32_le(buf_off) }
                else if sec_seg == OBJ_SEG_RO { ro.read_u32_le(buf_off) }
                else { data.read_u32_le(buf_off) })
            let val = target_rva + addend
            if sec_seg == OBJ_SEG_RX { a.code.write_u32_le(buf_off, val) }
            else if sec_seg == OBJ_SEG_RO { ro.write_u32_le(buf_off, val) }
            else { data.write_u32_le(buf_off, val) }
        } else if rtype >= IMAGE_REL_AMD64_REL32 && rtype <= IMAGE_REL_AMD64_REL32_5 {
            let extra = rtype - IMAGE_REL_AMD64_REL32
            let addend = pe_sext32(if sec_seg == OBJ_SEG_RX { a.code.read_u32_le(buf_off) }
                else if sec_seg == OBJ_SEG_RO { ro.read_u32_le(buf_off) }
                else { data.read_u32_le(buf_off) })
            let delta = target_rva - (site_rva + 4 + extra) + addend
            if delta < -2147483648 || delta > 2147483647 { return Bytes.new() }
            if sec_seg == OBJ_SEG_RX { a.code.write_u32_le(buf_off, delta) }
            else if sec_seg == OBJ_SEG_RO { ro.write_u32_le(buf_off, delta) }
            else { data.write_u32_le(buf_off, delta) }
        } else {
            return Bytes.new()
        }
        ori += 1
    }

    let relocs = emit_relocs(fixes)
    image(a.code, start, ro, ro_rva, imports, data, data_rva, data_size, relocs, COFF_MACHINE_AMD64)
}

/// Generate a standalone Windows x64 console executable. Returns the number
/// of bytes written, or zero on code generation, link or filesystem errors.
pub fn pe_codegen_module(m: MirMod, entry_fn: i64, init_fn: i64, out_path: str) -> i64 with fs.Write {
    pe_codegen_module_link(m, entry_fn, init_fn, out_path, Bytes.new(), Vec.new(), Vec.new())
}

pub fn pe_codegen_module_link(
    m: MirMod,
    entry_fn: i64,
    init_fn: i64,
    out_path: str,
    static_data: Bytes,
    static_offs: Vec[i64],
    static_lens: Vec[i64],
) -> i64 with fs.Write {
    var a = x64_codegen_to_asm_windows(m)
    if str.len(a.error) > 0 {
        io.eprintln("error: " + a.error)
        return 0
    }
    let exe = pe_link_bytes_link(m, mut a, entry_fn, init_fn, static_data, static_offs, static_lens)
    if exe.len() == 0 { return 0 }
    let parent = fs.path_parent(out_path)
    if str.len(parent) > 0 && !fs.mkdir_all(parent) { return 0 }
    if !fs.write_bytes(out_path, exe) { return 0 }
    exe.len()
}
