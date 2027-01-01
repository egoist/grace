// Native whole-program pipeline. Parse and type-check before cache lookup.
// All supported executables are linked directly from verified MIR.

use std.sync.{AtomicI64}
use std.fs
use std.io
use std.str
use std.sys
use std.time
use std.crypto
use std.enc
use compiler.par.*
use compiler.ast.*
use compiler.elf_direct.*
use compiler.checker.*
use compiler.mono.*
use compiler.parser.*
use compiler.derive.{expand_derives_and_comptime, expand_comptime_for_post_mono}
use compiler.effects_lower.*
use compiler.mir.*
use compiler.mir_lower.*
use compiler.mir_own.*
use compiler.mir_opt.*
use compiler.x64_isel.*
use compiler.elf_obj.{elf_is_static_path}

use compiler.native_target.*
use compiler.arm64_elf.*
use compiler.macho_linker.*
use compiler.pe_linker.*
use compiler.arm64_pe.*
use compiler.mir_wasm.*
use compiler.native_cache.*
use compiler.pkg.{
    PkgAst, pkg_find_root, pkg_ast_load, pkg_ast_format_error,
    pkg_ast_read_libs, pkg_ast_read_caps, pkg_ast_read_ffi_policy,
    pkg_ast_read_dep_grants, pkg_ast_read_grants, pkg_ast_read_hash_policy
}

static mut g_native_link_libs: StrVec = 0
static mut g_native_link_libs_init: i64 = 0

pub fn native_clear_link_libs() {
    if g_native_link_libs_init == 0 {
        g_native_link_libs = StrVec.new()
        g_native_link_libs_init = 1
    } else {
        g_native_link_libs.clear()
    }
}

pub fn native_add_link_lib(lib: str) {
    if str.len(lib) == 0 { return }
    if g_native_link_libs_init == 0 {
        g_native_link_libs = StrVec.new()
        g_native_link_libs_init = 1
    }
    var i: i64 = 0
    while i < g_native_link_libs.len() {
        if str.eq(g_native_link_libs.get(i), lib) { return }
        i += 1
    }
    g_native_link_libs.push(lib)
}

fn native_collect_link_libs(path: str, pkg_ast: PkgAst) -> StrVec {
    var out = StrVec.new()
    if !str.eq(path, "<repl>") {
        let plibs = pkg_ast_read_libs(pkg_ast)
        var pi: i64 = 0
        while pi < plibs.len() {
            let lib = plibs.get(pi)
            var dup = false
            var j: i64 = 0
            while j < out.len() {
                if str.eq(out.get(j), lib) { dup = true; break }
                j += 1
            }
            if !dup { out.push(lib) }
            pi += 1
        }
    }
    if g_native_link_libs_init != 0 {
        var ci: i64 = 0
        while ci < g_native_link_libs.len() {
            let lib = g_native_link_libs.get(ci)
            var dup = false
            var j: i64 = 0
            while j < out.len() {
                if str.eq(out.get(j), lib) { dup = true; break }
                j += 1
            }
            if !dup { out.push(lib) }
            ci += 1
        }
    }
    out
}

fn native_resolve_static_path(entry_path: str, pkg_root: str, lib: str) -> str with fs.Read {
    if fs.is_file(lib) { return str.concat(lib, "") }
    if !str.starts_with(lib, "/") {
        let ep = fs.path_parent(entry_path)
        if str.len(ep) > 0 {
            let cand = fs.path_join(ep, lib)
            if fs.is_file(cand) { return cand }
        }
        if str.len(pkg_root) > 0 {
            let cand = fs.path_join(pkg_root, lib)
            if fs.is_file(cand) { return cand }
        }
    }
    str.concat(lib, "")
}

fn native_basename(path: str) -> str {
    let slash = str.rfind(path, "/")
    if slash >= 0 { return str.slice(path, slash + 1, str.len(path)) }
    str.concat(path, "")
}

fn native_target_key(target: i64, triple: str) -> str {
    let lbl = target_label(target)
    if str.ends_with(triple, "-musl") { return str.concat(lbl, "-musl") }
    lbl
}

fn native_expand_lib_target(lib: str, target: i64, triple: str) -> str {
    let idx = str.find(lib, "{target}")
    if idx < 0 { return str.concat(lib, "") }
    let tkey = native_target_key(target, triple)
    var sb = StringBuilder.with_capacity(str.len(lib) + str.len(tkey))
    var cur = 0
    while cur < str.len(lib) {
        let pos = str.find_from(lib, "{target}", cur)
        if pos < 0 {
            sb.push_str(str.slice(lib, cur, str.len(lib)))
            break
        }
        if pos > cur { sb.push_str(str.slice(lib, cur, pos)) }
        sb.push_str(tkey)
        cur = pos + 8
    }
    sb.finish()
}

fn native_libs_cache_key(entry_path: str, libs: StrVec, target: i64, triple: str) -> str with fs.Read {
    if libs.len() == 0 { return "" }
    let root = if !str.eq(entry_path, "<repl>") { pkg_find_root(fs.path_parent(entry_path)) } else { "" }
    var sb = StringBuilder.with_capacity(64)
    var i: i64 = 0
    while i < libs.len() {
        if i > 0 { sb.push_byte(44) }
        let lib = native_expand_lib_target(libs.get(i), target, triple)
        sb.push_str(lib)
        if elf_is_static_path(lib) {
            let resolved = native_resolve_static_path(entry_path, root, lib)
            if fs.is_file(resolved) {
                let raw = fs.read_bytes(resolved)
                sb.push_byte(61)
                sb.push_str(crypto.sha256_bytes(raw))
            }
        }
        i += 1
    }
    sb.finish()
}

pub fn native_supports_target(triple: str) -> bool {
    native_target(triple) != NATIVE_NONE
}

// The temporary file is adjacent to the destination for atomic publication.
// This also permits rebuilding a currently running executable.
pub fn native_tmp(dir: str) -> str {
    let suffix = enc.hex_encode_bytes(crypto.random_bytes(16))
    let filename = str.concat(".grace-", suffix)
    if target_windows(native_host()) { return fs.path_join(dir, str.concat(filename, ".exe")) }
    fs.path_join(dir, filename)
}

fn native_verify(m: MirMod, phase: str) -> bool {
    let problem = mir_verify(m)
    if str.len(problem) == 0 { return true }
    io.eprintln(str.concat("error: invalid MIR after ", str.concat(phase, str.concat(": ", problem))))
    false
}

static mut g_native_last_server_fns: i64 = 0

pub fn native_last_server_fn_count() -> i64 {
    g_native_last_server_fns
}

fn native_count_server_fns(mod_node: i64) -> i64 {
    if mod_node < 0 { return 0 }
    var cnt: i64 = 0
    let n = ast_clen(mod_node)
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        if g_n_kind[it] == NK_FN && (g_n_i0[it] & FN_SERVER) != 0 {
            cnt += 1
        }
        i += 1
    }
    cnt
}

pub fn native_compile(
    path: str, src: str, out: str, level: i64, checked: bool,
    tests: bool, emit_mir: bool, supercompile: bool, target: i64, triple: str,
) -> bool with fs.Read + fs.Write {
    native_compile_ex(path, src, out, level, checked, tests, emit_mir, supercompile, false, target, triple)
}

pub fn native_compile_ex(
    path: str, src: str, out: str, level: i64, checked: bool,
    tests: bool, emit_mir: bool, supercompile: bool, emit_shared: bool, target: i64, triple: str,
) -> bool with fs.Read + fs.Write {
    compile_program(path, src, out, level, checked, tests, emit_mir, supercompile, emit_shared, target, triple, "")
}

/// Compiles `path` to a WebAssembly module that needs no browser host. A
/// nonempty `component` is the name of the WIT world to wrap the module in.
pub fn wasm_compile(path: str, src: str, out: str, level: i64, checked: bool, component: str) -> bool with fs.Read + fs.Write {
    compile_program(path, src, out, level, checked, false, false, false, false, NATIVE_WASM, "wasm32", component)
}

// What a standalone module exports: every `@export` function, and the `pub`
// functions and `main` of the entry file. A generic function has no single
// signature to export.
fn wasm_entry_exports(root: i64) -> Vec[i64] {
    var out = Vec[i64].new()
    var i = 0
    while i < ast_clen(root) {
        let f = ast_child(root, i)
        if g_n_kind[f] == NK_FN && g_n_i2[f] >= 0 && ast_gparam_count(f) == 0 && ((g_n_i0[f] & FN_EXPORT) != 0 ||
           (g_n_mod[f] == 0 && ((g_n_i0[f] & FN_PUB) != 0 || g_n_sym0[f] == SYM_MAIN))) { out.push(f) }
        i += 1
    }
    if !exports_text(out) { return out }
    // The host needs the allocator to pass a string and to free a result.
    i = 0
    while i < ast_clen(root) {
        let f = ast_child(root, i)
        if g_n_kind[f] == NK_FN && str.eq(g_mod_key.get(g_n_mod[f]), "std.rt_alloc") {
            let name = sym_str(g_n_sym0[f])
            if str.eq(name, "grace_alloc") || str.eq(name, "grace_free") { out.push(f) }
        }
        i += 1
    }
    out
}

fn exports_text(fns: Vec[i64]) -> bool {
    for f in fns {
        if is_str_type(g_n_i1[f]) { return true }
        var i = 0
        while i < ast_clen(f) {
            let p = ast_child(f, i)
            if g_n_kind[p] == NK_PARAM && is_str_type(g_n_i1[p]) { return true }
            i += 1
        }
    }
    false
}

fn is_str_type(ty: i64) -> bool {
    ty >= 0 && g_n_kind[ty] == NK_TY_PATH && str.eq(sym_str(g_n_sym1[ty]), "str")
}

fn compile_program(
    path: str, src: str, out: str, level: i64, checked: bool,
    tests: bool, emit_mir: bool, supercompile: bool, emit_shared: bool, target: i64, triple: str, component: str,
) -> bool with fs.Read + fs.Write {
    let prof = sys.has_env("GRACE_PROFILE")
    let t_start = if prof { time.now_ns() } else { 0 }
    g_native_last_server_fns = 0
    let pkg_root_c = if !str.eq(path, "<repl>") { pkg_find_root(path) } else { "" }
    let pkg_ast = pkg_ast_load(pkg_root_c)
    if !pkg_ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root_c, pkg_ast))
        return false
    }
    let extra_libs = native_collect_link_libs(path, pkg_ast)
    native_cache_set_link_libs(native_libs_cache_key(path, extra_libs, target, triple))
    let cache_triple = if emit_shared { triple + "-shared" } else if str.len(component) > 0 { triple + "-component-" + component } else { triple + "" }
    if !emit_mir && !supercompile && !str.eq(path, "<repl>") {
        var fast_hit = NativeFastHit { srv_fns: 0 }
        if native_cache_fast_restore(path, src, out, level, checked, tests, target, cache_triple, mut fast_hit) {
            g_native_last_server_fns = fast_hit.srv_fns
            return true
        }
    }
    let cold_cache = !emit_mir && !supercompile && !str.eq(path, "<repl>") && native_cache_is_cold()
    defer { native_cache_await_identity() }
    let t_parse0 = if prof { time.now_ns() } else { 0 }
    // .gmeta interfaces omit bodies, so they cannot be used for MIR lowering.
    let root = parse_program_for_target(path, src, false, "mir", target)
    let t_parse1 = if prof { time.now_ns() } else { 0 }
    if g_mod_by_key.contains("std.ui") && target_ui_unsupported(target) {
        if target_windows(target) {
            io.eprintln("error: Windows desktop UI is not supported")
        } else if target_ios(target) {
            io.eprintln("error: iOS native UI is not supported")
        } else if target == NATIVE_WASM {
            io.eprintln("error: `std.ui` needs a browser host; build this program with `--target web`")
        } else {
            io.eprintln("error: Android native UI is not supported")
        }
        return false
    }
    let srv_fns = native_count_server_fns(root)
    g_native_last_server_fns = srv_fns
    // The key covers the compiler image and every parsed source, so a hit is
    // the output of an earlier successful check and needs no second check.
    var cache = ""
    if cold_cache && diag_error_count() == 0 && diag_warn_count() == 0 {
        native_cache_prefetch_identity()
    } else if !emit_mir && !supercompile && !str.eq(path, "<repl>") && diag_error_count() == 0 && diag_warn_count() == 0 {
        cache = native_cache_path(path, level, checked, tests, target, cache_triple)
        if native_cache_restore_ex(cache, out, !target_wasm(target)) {
            native_cache_fast_store(path, level, checked, tests, target, cache_triple, cache, srv_fns)
            return true
        }
    }
    let wasm_exports = if target == NATIVE_WASM { wasm_entry_exports(root) } else { Vec[i64].new() }
    let t_derive0 = if prof { time.now_ns() } else { 0 }
    expand_derives_and_comptime(root)
    let t_mono0 = if prof { time.now_ns() } else { 0 }
    let mono_errs = mono_module(root)
    expand_comptime_for_post_mono(root)
    let t_eff0 = if prof { time.now_ns() } else { 0 }
    effects_lower_module(root)
    let t_chk0 = if prof { time.now_ns() } else { 0 }
    var pkg_caps = StrVec.new()
    var pkg_tcaps = StrVec.new()
    let pkg_enforced = pkg_ast_read_caps(pkg_ast, mut pkg_caps, mut pkg_tcaps)
    chk_set_pkg_caps(pkg_enforced, pkg_caps, pkg_tcaps)
    var pkg_ffi_libs = StrVec.new()
    let pkg_ffi_pol = pkg_ast_read_ffi_policy(pkg_ast, mut pkg_ffi_libs)
    chk_set_pkg_ffi_policy(pkg_ffi_pol, pkg_ffi_libs)
    var dep_aliases = StrVec.new()
    var dep_caps = StrVec.new()
    var dep_ffis = StrVec.new()
    var dep_ffi_libs = StrVec.new()
    pkg_ast_read_dep_grants(pkg_ast, mut dep_aliases, mut dep_caps, mut dep_ffis, mut dep_ffi_libs)
    chk_set_pkg_dep_grants(dep_aliases, dep_caps, dep_ffis, dep_ffi_libs)
    var grant_vias = StrVec.new()
    var grant_caps = StrVec.new()
    var grant_ffis = StrVec.new()
    var grant_ffi_libs = StrVec.new()
    pkg_ast_read_grants(pkg_ast, mut grant_vias, mut grant_caps, mut grant_ffis, mut grant_ffi_libs)
    chk_set_pkg_grants(grant_vias, grant_caps, grant_ffis, grant_ffi_libs)
    chk_set_pkg_hash_policy(pkg_ast_read_hash_policy(pkg_ast))
    let errs = if mono_errs > 0 { diag_error_count() } else { check_module(root) }
    let t_chk1 = if prof { time.now_ns() } else { 0 }
    let rendered = diag_render_all(src, path)
    if str.len(rendered) > 0 { io.eprint(rendered) }
    if errs > 0 { return false }
    let had_warns = diag_warn_count() > 0
    diag_clear()
    effects_finalize_for_codegen()
    for f in wasm_exports { g_n_i0[f] = g_n_i0[f] | FN_EXPORT }
    let t_lower0 = if prof { time.now_ns() } else { 0 }
    var m = mir_new()
    var shards = Vec[MirMod].new()
    var sfids = Vec[i64].new()
    var sstarts = Vec[i64].new()
    var slens = Vec[i64].new()
    var sowner = Vec[i64].new()
    var lowered_sharded = false
    let supports_sharded = target == NATIVE_LINUX_X64 || target == NATIVE_MAC_ARM64 ||
        target == NATIVE_LINUX_ARM64 || target == NATIVE_IOS_ARM64 ||
        target == NATIVE_IOS_SIM || target == NATIVE_ANDROID_ARM64
    if !emit_mir && supports_sharded {
        lowered_sharded = mir_lower_module_sharded(root, checked, tests, mut m, mut shards, mut sowner)
        if lowered_sharded {
            mir_build_shard_index(sowner, shards.len(), mut sfids, mut sstarts, mut slens)
        }
    } else {
        m = mir_lower_module(root, checked, tests)
    }
    var lli: i64 = 0
    while lli < extra_libs.len() {
        mir_add_link_lib(mut m, extra_libs.get(lli))
        lli += 1
    }
    let mir_arch = if target_arm64(target) {
        MIR_ARCH_ARM64
    } else if target_wasm(target) {
        MIR_ARCH_WASM
    } else {
        MIR_ARCH_X64
    }
    m.target_arch = mir_arch
    if lowered_sharded {
        var si: i64 = 0
        while si < shards.len() {
            shards[si].target_arch = mir_arch
            si += 1
        }
    }
    let t_ver1_0 = if prof { time.now_ns() } else { 0 }
    if diag_error_count() > 0 {
        io.eprint(diag_render_all(src, path))
        return false
    }
    var t_own0: i64 = 0
    var own_errs: i64 = 0
    if lowered_sharded {
        t_own0 = t_ver1_0
        own_errs = mir_verify_and_check_ownership_sharded(m, shards, sfids, sstarts, slens, sowner, true)
        if own_errs < 0 {
            mir_shards_merge_into(mut m, shards, sfids, sstarts, slens, mir_op_mask_table())
            let _ = native_verify(m, "lowering")
            return false
        }
    } else {
        if !native_verify(m, "lowering") { return false }
        t_own0 = if prof { time.now_ns() } else { 0 }
        own_errs = mir_check_ownership(m)
    }
    let t_opt0 = if prof { time.now_ns() } else { 0 }
    if own_errs > 0 || diag_error_count() > 0 {
        io.eprint(diag_render_all(src, path))
        return false
    }
    let entry = mir_find_fn(m, "main")
    let init = mir_find_fn(m, "grace_rt_init")
    let entry_ok = if entry < 0 { false } else if lowered_sharded {
        let ow = sowner[entry]
        ow >= 0 && shards[ow].fn_entry_bb[entry] >= 0
    } else { m.fn_entry_bb[entry] >= 0 }
    let init_ok = if init < 0 { false } else if lowered_sharded {
        let ow = sowner[init]
        ow >= 0 && shards[ow].fn_entry_bb[init] >= 0
    } else { m.fn_entry_bb[init] >= 0 }
    if !emit_shared && !entry_ok && target != NATIVE_WASM {
        io.eprintln("error: native executable requires a main function")
        return false
    }
    if !init_ok {
        io.eprintln("error: missing native runtime entry grace_rt_init")
        return false
    }
    if emit_shared && target != NATIVE_LINUX_X64 {
        io.eprintln("error: --emit shared currently supports linux-x64 and linux-x64-musl targets")
        return false
    }

    // Load any static `.o`/`.obj` object or `.a`/`.lib` archive inputs referenced via `-l`, `@link`, or `package.grace`.
    // Supports `{target}` path substitution (e.g. `build/qjs/{target}/libquickjs.a`) across all native targets.
    var static_data = Bytes.new()
    var static_offs = Vec[i64].new()
    var static_lens = Vec[i64].new()
    var seen_static = StrVec.new()
    var has_inline_static = false
    var sl_i: i64 = 0
    while sl_i < m.link_libs.len() {
        let raw_lpath = m.link_libs.get(sl_i)
        let lpath = native_expand_lib_target(raw_lpath, target, triple)
        if elf_is_static_path(lpath) {
            if target_wasm(target) {
                io.eprintln("error: direct static `.o`/`.a` linking is not supported for `--target " + target_label(target) + "` (`" + lpath + "`)")
                return false
            }
            var in_extra = false
            var ei_chk: i64 = 0
            while ei_chk < extra_libs.len() {
                if str.eq(extra_libs.get(ei_chk), raw_lpath) { in_extra = true; break }
                ei_chk += 1
            }
            if !in_extra { has_inline_static = true }
            let resolved = native_resolve_static_path(path, pkg_root_c, lpath)
            var dup_st = false
            var di_st: i64 = 0
            while di_st < seen_static.len() {
                if str.eq(seen_static.get(di_st), resolved) { dup_st = true; break }
                di_st += 1
            }
            if !dup_st {
                seen_static.push(resolved)
                if !fs.is_file(resolved) {
                    io.eprintln(str.concat("error: cannot read static object/archive `", str.concat(lpath, "`")))
                    return false
                }
                let blob = fs.read_bytes(resolved)
                if blob.len() == 0 {
                    io.eprintln(str.concat("error: empty static object/archive `", str.concat(lpath, "`")))
                    return false
                }
                static_offs.push(static_data.len())
                static_lens.push(blob.len())
                static_data.push_bytes(blob)
            }
        }
        sl_i += 1
    }
    let soname = if emit_shared { native_basename(out) } else { "" }
    let dir = fs.path_parent(out)
    if str.len(dir) > 0 && !fs.mkdir_all(dir) {
        io.eprintln(str.concat("error: cannot create output directory ", dir))
        return false
    }
    let tmp = native_tmp(dir)
    var ok = false
    var t_ver2_0: i64 = 0
    var t_cg0: i64 = 0
    var used_direct_shards = false
    if !emit_mir && supports_sharded {
        let rc = if lowered_sharded {
            mir_optimize_shards_direct(mut m, level, true, mut shards, sfids, sstarts, slens, sowner)
        } else {
            mir_optimize_into_shards(mut m, level, true, mut shards, mut sfids, mut sstarts, mut slens, mut sowner)
        }
        if rc < 0 {
            mir_shards_merge_into(mut m, shards, sfids, sstarts, slens, mir_op_mask_table())
            let _ = native_verify(m, "optimization")
            return false
        }
        if rc > 0 {
            used_direct_shards = true
            t_ver2_0 = if prof { time.now_ns() } else { 0 }
            t_cg0 = t_ver2_0
            if target == NATIVE_LINUX_X64 {
                ok = x64_codegen_shards_module_link(
                    m, shards, sfids, sstarts, slens, sowner, entry, init, tmp, true,
                    str.ends_with(triple, "-musl"), level == 0,
                    emit_shared, soname, static_data, static_offs, static_lens,
                ) > 0
            } else if target == NATIVE_MAC_ARM64 {
                ok = macho_codegen_shards_module_for_link(
                    m, shards, sfids, sstarts, slens, sowner, entry, init, tmp, MACH_PLATFORM_MACOS,
                    static_data, static_offs, static_lens,
                ) > 0
            } else if target == NATIVE_IOS_ARM64 {
                ok = macho_codegen_shards_module_for_link(
                    m, shards, sfids, sstarts, slens, sowner, entry, init, tmp, MACH_PLATFORM_IOS,
                    static_data, static_offs, static_lens,
                ) > 0
            } else if target == NATIVE_IOS_SIM {
                ok = macho_codegen_shards_module_for_link(
                    m, shards, sfids, sstarts, slens, sowner, entry, init, tmp, MACH_PLATFORM_IOSSIMULATOR,
                    static_data, static_offs, static_lens,
                ) > 0
            } else if target == NATIVE_ANDROID_ARM64 {
                ok = arm64_elf_codegen_shards_module_android_link(
                    m, shards, sfids, sstarts, slens, sowner, entry, init, tmp,
                    static_data, static_offs, static_lens,
                ) > 0
            } else {
                ok = arm64_elf_codegen_shards_module_link(
                    m, shards, sfids, sstarts, slens, sowner, entry, init, tmp, str.ends_with(triple, "-musl"),
                    static_data, static_offs, static_lens,
                ) > 0
            }
        }
    }
    if !used_direct_shards {
        if target == NATIVE_WASM { wasm_lower_traps(mut m) }
        mir_optimize(mut m, level)
        t_ver2_0 = if prof { time.now_ns() } else { 0 }
        if !native_verify(m, "optimization") { return false }
        t_cg0 = if prof { time.now_ns() } else { 0 }
        if emit_mir {
            ok = fs.write_text(tmp, mir_dump(m))
        } else if target_wasm(target) {
            var wasm = if target == NATIVE_WEB { wasm_codegen_mir(m, entry, init) } else { wasm_codegen_standalone(m, init) }
            if str.len(wasm_mir_error()) > 0 { io.eprintln("error: " + wasm_mir_error()); return false }
            if str.len(component) > 0 { wasm = wasm_wrap_component(wasm, root, component) }
            ok = wasm.len() > 0 && fs.write_bytes(tmp, wasm)
        } else if target == NATIVE_WINDOWS_ARM64 {
            ok = arm64_pe_codegen_module_link(m, entry, init, tmp, static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_WINDOWS_X64 {
            ok = pe_codegen_module_link(m, entry, init, tmp, static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_MAC_X64 {
            ok = macho_x64_codegen_module_link(m, entry, init, tmp, static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_MAC_ARM64 {
            ok = macho_codegen_module_for_link(m, entry, init, tmp, MACH_PLATFORM_MACOS, static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_IOS_ARM64 {
            ok = macho_codegen_module_for_link(m, entry, init, tmp, MACH_PLATFORM_IOS, static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_IOS_SIM {
            ok = macho_codegen_module_for_link(m, entry, init, tmp, MACH_PLATFORM_IOSSIMULATOR, static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_ANDROID_ARM64 {
            ok = arm64_elf_codegen_module_android_link(m, entry, init, tmp, static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_LINUX_ARM64 {
            ok = arm64_elf_codegen_module_link(m, entry, init, tmp, str.ends_with(triple, "-musl"), static_data, static_offs, static_lens) > 0
        } else if target == NATIVE_LINUX_X64 {
            ok = x64_codegen_module_link(
                m, entry, init, tmp, true, str.ends_with(triple, "-musl"),
                emit_shared, soname, static_data, static_offs, static_lens,
            ) > 0
        }
    }
    let t_cg1 = if prof { time.now_ns() } else { 0 }
    if ok && supercompile && target == NATIVE_LINUX_X64 && native_host() == target {
        if !sc_is_program_pure_closed(root) {
            io.eprintln(str.concat("note: --supercompile skipped (impure/open program: ", str.concat(sc_last_reject_reason(), ")")))
        } else {
            var eval_args = StrVec.with_capacity(1)
            eval_args.push(fs.abs_path(tmp))
            let rc = sys.exec_capture(eval_args)
            if rc >= 0 && rc <= 125 && str.len(sys.last_stderr()) == 0 {
                ok = elf_emit_x64_stdout(tmp, sys.last_stdout(), rc) > 0
            } else {
                io.eprintln("note: --supercompile evaluation failed, keeping the native executable")
            }
        }
    }
    if ok && !has_inline_static && !had_warns && cold_cache {
        native_cache_await_identity()
        cache = native_cache_path(path, level, checked, tests, target, cache_triple)
    }
    if ok && !has_inline_static && !had_warns && str.len(cache) > 0 {
        native_cache_store(cache, tmp)
        native_cache_fast_store(path, level, checked, tests, target, cache_triple, cache, srv_fns)
    }
    if !ok || !fs.rename(tmp, out) {
        let _ = fs.remove(tmp)
        io.eprintln(str.concat("error: cannot write native output ", out))
        return false
    }
    if prof {
        let t_end = time.now_ns()
        var pb = StringBuilder.with_capacity(512)
        pb.push_str("[PROFILE] ")
        pb.push_str(path)
        pb.push_str(" -O")
        pb.push_i64(level)
        pb.push_str(" | parse=")
        pb.push_i64((t_parse1 - t_parse0) / 100000)
        pb.push_str(" derive=")
        pb.push_i64((t_mono0 - t_derive0) / 100000)
        pb.push_str(" mono=")
        pb.push_i64((t_eff0 - t_mono0) / 100000)
        pb.push_str(" eff=")
        pb.push_i64((t_chk0 - t_eff0) / 100000)
        pb.push_str(" check=")
        pb.push_i64((t_chk1 - t_chk0) / 100000)
        pb.push_str(" lower=")
        pb.push_i64((t_ver1_0 - t_lower0) / 100000)
        pb.push_str(" ver1=")
        pb.push_i64((t_own0 - t_ver1_0) / 100000)
        pb.push_str(" own=")
        pb.push_i64((t_opt0 - t_own0) / 100000)
        pb.push_str(" opt=")
        pb.push_i64((t_ver2_0 - t_opt0) / 100000)
        pb.push_str(" ver2=")
        pb.push_i64((t_cg0 - t_ver2_0) / 100000)
        pb.push_str(" cg=")
        pb.push_i64((t_cg1 - t_cg0) / 100000)
        pb.push_str(" cache_fin=")
        pb.push_i64((t_end - t_cg1) / 100000)
        pb.push_str(" total=")
        pb.push_i64((t_end - t_start) / 100000)
        pb.push_str(" (0.1ms units) | mods=")
        pb.push_i64(g_mod_count)
        pb.push_str(" ast=")
        pb.push_i64(g_n_kind.len())
        pb.push_str(" fns=")
        pb.push_i64(m.fn_names.len())
        var tot_bbs: i64 = m.bb_first.len()
        var tot_ins: i64 = m.in_op.len()
        if lowered_sharded {
            tot_bbs = 0
            tot_ins = 0
            var wi: i64 = 0
            while wi < shards.len() {
                tot_bbs += shards[wi].bb_first.len()
                tot_ins += shards[wi].in_op.len()
                wi += 1
            }
        }
        pb.push_str(" bbs=")
        pb.push_i64(tot_bbs)
        pb.push_str(" ins=")
        pb.push_i64(tot_ins)
        io.eprintln(pb.finish())
    }
    true
}

pub fn native_run(path: str, dir: str, level: i64, checked: bool, tests: bool, args: StrVec) -> i64 with fs.Read + fs.Write {
    if !native_supports_target("native") {
        io.eprintln("error: no native backend for this host")
        return 1
    }
    let bin = native_tmp(dir)
    if !native_compile(path, fs.read_text(path), bin, level, checked, tests, false, false, native_host(), "native") { return 1 }
    var argv = StrVec.with_capacity(args.len() + 1)
    argv.push(bin)
    var i = 0
    while i < args.len() { argv.push(args.get(i)); i += 1 }
    let status = sys.exec_argv(argv)
    let _ = fs.remove(bin)
    status
}

pub fn native_repl_eval(src: str, dir: str) with fs.Read + fs.Write {
    let bin = native_tmp(dir)
    if !native_compile("<repl>", src, bin, 0, false, false, false, false, native_host(), "native") { return }
    var argv = StrVec.with_capacity(1)
    argv.push(bin)
    let _ = sys.exec_argv(argv)
    let _ = fs.remove(bin)
}
