// compiler/checker.grace — High-Speed Symbol-Driven Semantic Checker,
// Borrow/Provenance/Effect/Must Verifier, Compile-Time Regex/SQL/HTML Validator,
// and Zero-Allocation Octagon/DBM Bounds & Div0 Prover.

use std.str
use std.bits
use std.collections.{HashMap, HashSet, StrMap, Dict}
use std.sync.AtomicI64
use std.time
use std.io
use std.sys
use compiler.par.*
use compiler.ast.*
use compiler.lends.*
use compiler.mono.{mono_origin_tmpl_ro, mono_plain_name, mono_dyn_trait_node}
use compiler.view_dsl.*
use compiler.relprove.*
use compiler.effects_lower.*

// ---------------------------------------------------------------------------
// Global Checker Symbol Tables (Integer-Keyed, Zero String Allocations!)
// ---------------------------------------------------------------------------
static mut g_chk_inited: i64 = 0

static mut g_eff_map: HashMap    = 0 // eff_sym -> 1
static mut g_ctl_ops: HashSet    = 0 // sym_concat_dot(eff_sym, op_sym) -> 1 for ctl effect ops
static mut g_global_mut: HashMap = 0 // (mid << 32) | sym -> 1 (const/static) | 2 (static mut)
static mut g_global_ty: HashMap  = 0 // (mid << 32) | sym -> TY_*
static mut g_global_tn: HashMap  = 0 // (mid << 32) | sym -> tname SymId
static mut g_global_tnode: HashMap = 0 // (mid << 32) | sym -> canonical tnode
static mut g_global_tup: HashMap = 0 // (mid << 32) | sym -> tuple signature SymId
static mut g_global_ity: HashMap = 0 // (mid << 32) | sym -> ITY_*
static mut g_chk_clones: Vec[i64] = 0 // see `chk_report_no_clone`
static mut g_lit_ty: HashMap     = 0 // `[..]`, `(..)` or a struct or enum -> a type node for it, filled in when the literal is checked
static mut g_chk_fu: Vec[i64]    = 0 // see `out_fu`
static mut g_chk_fa: Vec[i64]    = 0 // see `out_fa`
static mut g_impl_fn: HashMap    = 0 // (mid << 32) | sym_concat_dot(target, method) -> fn_node
static mut g_var_seen: HashMap   = 0 // (mid << 32) | vsym -> first enum node
static mut g_var_ambig: HashMap  = 0 // (mid << 32) | vsym -> 1 if ambiguous across enums in mid
static mut g_chk_has_alias: i64  = 0 // 1 if any NK_TYPE_ALIAS exists in the program
static mut g_struct_has_drop: HashMap  = 0 // NK_STRUCT node_id -> its fn __drop
static mut g_struct_is_copy: HashSet   = 0 // NK_STRUCT node_id -> valid `copy struct`
static mut g_enum_has_payload: HashSet = 0 // NK_ENUM node_id -> has >= 1 payload variant

// Static checker type tags
const TY_ANY: i64   = 0
const TY_INT: i64   = 1
const TY_FLOAT: i64 = 2
const TY_BOOL: i64  = 3
const TY_STR: i64   = 4
const TY_FN: i64    = 5
const TY_NAMED: i64 = 6
const TY_SIMD: i64  = 7
const TY_UNIT: i64  = 8

// Canonical nominal type IDs:
//   0         = unknown / generic / trait / unconstrained
//   >= 1      = AST node (tnode - 1) of NK_STRUCT or NK_ENUM
//   -1        = tuple type (structural signature in g_loc_tup / g_chk_last_tup)
//   <= -101   = ambient builtin concrete type (sym = -(tnode + 100))
const TNODE_NONE: i64  = 0
const TNODE_TUPLE: i64 = -1
const PART_MADE: i64 = -2 // not a type: made by a function (given as the element type) that may have put parts of its arguments in it
const PART_AT: i64 = -3 // not a type either: the place given as the element type
const PART_IN: i64 = 1 << 40 // with the element type: of a field of something made that way
const PART_PLAIN: i64 = 1 << 41 // ... or a struct with nothing to free, which is gone only with the buffer it is in

// Narrow & unsigned integer subtype tags
const ITY_NONE: i64 = 0
const ITY_I8: i64   = 1
const ITY_U8: i64   = 2
const ITY_I16: i64  = 3
const ITY_U16: i64  = 4
const ITY_I32: i64  = 5
const ITY_U32: i64  = 6
const ITY_U64: i64  = 7

const LF_MUT: i64        = 1
const LF_MOVED: i64      = 2
const LF_REF: i64        = 4
const LF_PARAM: i64      = 8
const LF_NONNEG: i64     = 16
const LF_NONZERO: i64    = 32
const LF_POS: i64        = 64
const LF_HAS_CONST: i64  = 128
const LF_TAKE_PARAM: i64 = 256
const LF_BORROWED: i64   = 512
const LF_OWNED_VAL: i64  = 1024
const LF_MUST_LIVE: i64  = 4096 // unconsumed `must struct` / `must enum` linear obligation
const LF_MUST_ELEM: i64  = 8192 // `Vec[MustT]` holding linear `must` elements
const LF_ONCE_FN: i64    = 16384 // `once fn(...)` affine-linear callable (moved after 1st call)
const LF_ALIAS: i64      = 32768 // shares a value that something else owns; readable, never movable
const LF_STALE: i64      = 65536 // names a part of a value that a call since may have replaced: see `chk_stale_use`
const LF_VIEW: i64       = 131072 // names a plain struct inside a container's buffer
const LF_GONE: i64       = 98306 // LF_MOVED | LF_ALIAS | LF_STALE: what a branch may have done to a local's ownership
const LF_DBM_MASK: i64   = 240 // LF_NONNEG | LF_NONZERO | LF_POS | LF_HAS_CONST

const SAFE_STEP_MAX: i64 = 1048576            // 2^20

// Encoded provenance origins (1..999999 = local/param slot index + 1; immune to shadowing!)
const PROV_SLOT_MAX: i64    = 999999
const PROV_TEMP: i64        = 1000001
const PROV_STATIC_OWN: i64  = 1000002
const PROV_ESCAPED_LOC: i64 = 1000003
const PROV_STATIC_REF: i64  = 1000004

// 3-valued static precondition verdict
const REQ_VIOLATED: i64 = -1
const REQ_UNKNOWN: i64  = 0
const REQ_PROVED: i64   = 1
static mut g_stat_use: Vec[i64] = 0 // where the source names a `static mut` that owns something: module and offset, static
static mut g_stat_sw: Vec[i64] = 0 // `out_sw`, `out_sc` and `out_sg` of all workers
static mut g_stat_sc: Vec[i64] = 0
static mut g_stat_sg: Vec[i64] = 0
static mut g_lit_full: HashMap = 0 // tuple or array literal -> type node with numbers and text as well, which `g_lit_ty` leaves out
static mut g_prim_ty: Vec[i64] = 0 // TY_* -> a type node for it, or -1
static mut g_chk_mod_std_str: i64 = -2

// How a value is handed over: to an enum, a `Vec` or another name (0), by `take` (1), or to a name
// that owns it only when the branch taken did
const MV_IF_OWNED: i64 = 2
const MV_STORED: i64 = 3 // see `chk_stored`
const MV_INTO: i64 = 1000 // plus a local: like MV_IF_OWNED, for a local that may live longer than where the value comes from
static mut g_chk_mod_std_ui: i64 = -1
static mut g_chk_mod_std_simd: i64 = -1
static mut g_chk_mod_std_collections: i64 = -2
static mut g_chk_mod_std_sync: i64 = -2
static mut g_chk_mod_std_thread: i64 = -2
static mut g_chk_mod_std_task: i64 = -2

// Additional checker-specific well-known SymIds (cached once per process)
static mut g_chk_syms_inited: i64 = 0
static mut CS_FS_READ: i64 = 0
static mut CS_FS_WRITE: i64 = 0
static mut CS_CLOCK: i64 = 0
static mut CS_NET_HTTP: i64 = 0
static mut CS_FS_READ_TEXT: i64 = 0
static mut CS_FS_READ_BYTES: i64 = 0
static mut CS_FS_WRITE_TEXT: i64 = 0
static mut CS_FS_WRITE_BYTES: i64 = 0
static mut CS_CLOCK_NOW: i64 = 0
static mut CS_NET_GET: i64 = 0
static mut CS_NET_POST: i64 = 0
static mut g_chk_pkg_caps_init: i64 = 0
static mut g_chk_pkg_caps_enforced: i64 = 0
static mut g_chk_pkg_caps: StrMap = 0
static mut g_chk_pkg_test_caps: StrMap = 0
static mut g_chk_pkg_ffi_pol: i64 = 0
static mut g_chk_pkg_hash_sec: bool = false
static mut g_chk_pkg_ffi_libs: StrMap = 0
static mut g_chk_dep_ffi_init: i64 = 0
static mut g_chk_dep_ffi: Dict = 0       // dep alias -> "Deny" | "SandboxWasm" | "TrustedNative"
static mut g_chk_dep_ffi_libs: Dict = 0  // dep alias -> comma-separated TrustedNative libraries
static mut g_chk_dep_caps: Dict = 0      // dep alias -> "*" (unconstrained) or comma-separated caps
static mut g_chk_direct_deps: StrMap = 0 // direct dependency aliases from root package.grace
static mut g_chk_grant_vias: StrVec = 0
static mut g_chk_grant_caps: StrVec = 0
static mut g_chk_grant_ffi: StrVec = 0
static mut g_chk_grant_ffi_libs: StrVec = 0

struct GrantInfo {
    alias: str,
    caps: str,
    ffi: str,
    libs: str,
    constrained: bool,
    is_dep: bool,
}

pub fn chk_set_pkg_ffi_policy(policy: i64, trusted_libs: StrVec) {
    if g_chk_pkg_caps_init == 0 {
        g_chk_pkg_caps = StrMap.with_capacity(16)
        g_chk_pkg_test_caps = StrMap.with_capacity(16)
        g_chk_pkg_ffi_libs = StrMap.with_capacity(8)
        g_chk_pkg_caps_init = 1
    } else {
        g_chk_pkg_ffi_libs.clear()
    }
    g_chk_pkg_ffi_pol = policy
    var i: i64 = 0
    while i < trusted_libs.len() {
        g_chk_pkg_ffi_libs.insert(trusted_libs.get(i), 1)
        i += 1
    }
}

/// Enforces manifest `hash: .Secure` by rejecting unkeyed std.collections hash-map/set
/// constructors in user modules (stdlib internals remain exempt).
pub fn chk_set_pkg_hash_policy(policy: i64) {
    g_chk_pkg_hash_sec = policy == 1
}

/// Thread-safe, O(1) check invoked on each `NK_METHOD_CALL` under `hash: .Secure`.
/// Resolves direct imports, aliased imports, type aliases, module-qualified calls,
/// and monomorphized generic instantiations (`Map[K, V]`, `Set[T]`, `IndexMap[K, V]`,
/// `IndexSet[T]`) against `std.collections` without flagging user-defined structs.
fn chk_check_secure_hash_ctor(mut c: ChkCtx, e: i64, recv: i64, msym: i64) {
    if !g_chk_pkg_hash_sec || g_chk_mod_std_collections < 0 { return }
    if chk_is_std_mod(c.cur_mod) { return }
    if msym != SYM_NEW && msym != SYM_WITH_CAPACITY && !str.eq(c_sym_str(c, msym), "zeroed") { return }
    if recv < 0 { return }
    var snode: i64 = -1
    let rk: i64 = g_n_kind[recv]
    if rk == NK_PATH {
        let rsym: i64 = g_n_sym0[recv]
        if loc_find_sym(mut c, rsym) < 0 {
            snode = chk_resolve_struct_node(mut c, rsym)
        }
    } else if rk == NK_FIELD_ACCESS {
        let rbase: i64 = g_n_i0[recv]
        if rbase >= 0 && g_n_kind[rbase] == NK_PATH && loc_find_sym(mut c, g_n_sym0[rbase]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[rbase])
            if tmod >= 0 {
                let mem = c_resolve_member_sym(mut c, tmod, g_n_sym0[recv])
                if mem >= 0 && g_n_kind[mem] == NK_STRUCT { snode = mem }
            }
        }
    }
    if snode < 0 { return }
    let orig = mono_origin_tmpl_ro(g_n_sym0[snode])
    let base_node = if orig >= 0 && g_n_kind[orig] == NK_STRUCT { orig } else { snode }
    if g_n_mod[base_node] != g_chk_mod_std_collections { return }
    let tname = c_sym_str(c, g_n_sym0[base_node])
    if str.eq(tname, "HashMap") || str.eq(tname, "HashSet") ||
       str.eq(tname, "StrMap") || str.eq(tname, "Dict") ||
       str.eq(tname, "Map") || str.eq(tname, "Set") ||
       str.eq(tname, "IndexMap") || str.eq(tname, "IndexSet")
    {
        let m = c_sym_str(c, msym)
        c_diag_error(mut c,
            "insecure_hash_default",
            str.concat("package.grace sets `hash: .Secure`, but `std.collections.", str.concat(tname, str.concat(".", str.concat(m, "()` uses an unkeyed hash")))),
            g_n_start[e], g_n_end[e],
            "use `std.collections.SecureMap` (keyed SipHash-1-3, `i64 -> i64`) or `std.collections_ext.BTreeMap`/`BTreeSet` for HashDoS-resistant maps/sets, or set `hash: .Fast` for trusted data"
        )
    }
}

pub fn chk_set_pkg_caps(enforced: bool, caps: StrVec, test_caps: StrVec) {
    if g_chk_pkg_caps_init == 0 {
        g_chk_pkg_caps = StrMap.with_capacity(16)
        g_chk_pkg_test_caps = StrMap.with_capacity(16)
        g_chk_pkg_ffi_libs = StrMap.with_capacity(8)
        g_chk_pkg_caps_init = 1
    } else {
        g_chk_pkg_caps.clear()
        g_chk_pkg_test_caps.clear()
    }
    g_chk_pkg_caps_enforced = if enforced { 1 } else { 0 }
    if enforced {
        var i: i64 = 0
        while i < caps.len() {
            g_chk_pkg_caps.insert(caps.get(i), 1)
            i += 1
        }
        i = 0
        while i < test_caps.len() {
            g_chk_pkg_test_caps.insert(test_caps.get(i), 1)
            i += 1
        }
    }
}

pub fn chk_set_pkg_dep_grants(
    aliases: StrVec, caps_csv: StrVec, ffi_tiers: StrVec, ffi_libs_csv: StrVec,
) {
    if g_chk_dep_ffi_init == 0 {
        g_chk_dep_ffi = Dict.with_capacity(8)
        g_chk_dep_ffi_libs = Dict.with_capacity(8)
        g_chk_dep_caps = Dict.with_capacity(8)
        g_chk_direct_deps = StrMap.with_capacity(8)
        g_chk_grant_vias = StrVec.with_capacity(8)
        g_chk_grant_caps = StrVec.with_capacity(8)
        g_chk_grant_ffi = StrVec.with_capacity(8)
        g_chk_grant_ffi_libs = StrVec.with_capacity(8)
        g_chk_dep_ffi_init = 1
    } else {
        g_chk_dep_ffi.clear()
        g_chk_dep_ffi_libs.clear()
        g_chk_dep_caps.clear()
        g_chk_direct_deps.clear()
        g_chk_grant_vias.clear()
        g_chk_grant_caps.clear()
        g_chk_grant_ffi.clear()
        g_chk_grant_ffi_libs.clear()
    }
    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        g_chk_direct_deps.insert(al, 1)
        g_chk_dep_ffi.set(al, ffi_tiers.get(i))
        g_chk_dep_ffi_libs.set(al, ffi_libs_csv.get(i))
        g_chk_dep_caps.set(al, caps_csv.get(i))
        i += 1
    }
}

pub fn chk_set_pkg_grants(vias: StrVec, caps_csv: StrVec, ffi_tiers: StrVec, ffi_libs_csv: StrVec) {
    if g_chk_dep_ffi_init == 0 {
        g_chk_dep_ffi = Dict.with_capacity(8)
        g_chk_dep_ffi_libs = Dict.with_capacity(8)
        g_chk_dep_caps = Dict.with_capacity(8)
        g_chk_direct_deps = StrMap.with_capacity(8)
        g_chk_grant_vias = StrVec.with_capacity(8)
        g_chk_grant_caps = StrVec.with_capacity(8)
        g_chk_grant_ffi = StrVec.with_capacity(8)
        g_chk_grant_ffi_libs = StrVec.with_capacity(8)
        g_chk_dep_ffi_init = 1
    } else {
        g_chk_grant_vias.clear()
        g_chk_grant_caps.clear()
        g_chk_grant_ffi.clear()
        g_chk_grant_ffi_libs.clear()
    }
    var i: i64 = 0
    while i < vias.len() {
        g_chk_grant_vias.push(vias.get(i))
        g_chk_grant_caps.push(caps_csv.get(i))
        g_chk_grant_ffi.push(ffi_tiers.get(i))
        g_chk_grant_ffi_libs.push(ffi_libs_csv.get(i))
        i += 1
    }
}

/// Resolves the effective capability and FFI grant for a module purely from
/// read-only module-origin and manifest tables (safe under `par_run`).
fn chk_resolve_grant_for_module(mid: i64) -> GrantInfo {
    if mid < 0 || mid >= g_mod_key.len() || g_mod_is_std[mid] != 0 || g_chk_dep_ffi_init == 0 {
        return GrantInfo { alias: "", caps: "*", ffi: "", libs: "", constrained: false, is_dep: false }
    }
    let orig: i64 = if mid < g_mod_origin.len() { g_mod_origin[mid] } else { MOD_ORIGIN_ROOT }
    if orig == MOD_ORIGIN_ROOT {
        return GrantInfo { alias: "", caps: "*", ffi: "", libs: "", constrained: false, is_dep: false }
    }
    let chain = if mid < g_mod_dep_chain.len() { g_mod_dep_chain.get(mid) } else { "" }
    let label = if str.len(chain) > 0 { chain } else { g_mod_key.get(mid) }
    if orig == MOD_ORIGIN_DIRECT_DEP {
        if g_chk_direct_deps.contains(chain) {
            let dc = g_chk_dep_caps.get_or(chain, "*")
            let df = g_chk_dep_ffi.get_or(chain, "Deny")
            let dl = g_chk_dep_ffi_libs.get_or(chain, "")
            let cons = !(str.eq(dc, "*") && str.len(df) == 0)
            return GrantInfo { alias: label, caps: dc, ffi: df, libs: dl, constrained: cons, is_dep: true }
        }
        return GrantInfo { alias: label, caps: "", ffi: "Deny", libs: "", constrained: true, is_dep: true }
    }
    // Transitive dependency: match an explicit root `Grant { via: [...] }` by full
    // dependency chain (e.g. "foreign/trans"). Fail closed if no grant matches.
    var best: i64 = -1
    var i: i64 = 0
    while i < g_chk_grant_vias.len() {
        if str.eq(g_chk_grant_vias.get(i), chain) {
            best = i
            break
        }
        i += 1
    }
    if best < 0 {
        return GrantInfo { alias: label, caps: "", ffi: "Deny", libs: "", constrained: true, is_dep: true }
    }
    GrantInfo {
        alias: label,
        caps: g_chk_grant_caps.get(best),
        ffi: g_chk_grant_ffi.get(best),
        libs: g_chk_grant_ffi_libs.get(best),
        constrained: true,
        is_dep: true,
    }
}

fn chk_csv_has(csv: str, needle: str) -> bool {
    if str.len(csv) == 0 { return false }
    if str.eq(str.trim(csv), needle) { return true }
    let parts = str.split(csv, ",")
    var i: i64 = 0
    while i < parts.len() {
        if str.eq(str.trim(parts.get(i)), needle) { return true }
        i += 1
    }
    false
}

fn chk_cap_in_csv(csv: str, eff: str) -> bool {
    if str.eq(csv, "*") { return true }
    if !chk_is_builtin_host_cap(eff) { return true }
    if chk_csv_has(csv, "All") || chk_csv_has(csv, "IO") { return true }
    chk_csv_has(csv, eff)
}

fn chk_is_builtin_host_cap(eff: str) -> bool {
    str.eq(eff, "fs.Read") || str.eq(eff, "fs.Write") ||
    str.eq(eff, "net.Listen") || str.eq(eff, "net.Http") || str.eq(eff, "net.Tcp") ||
    str.eq(eff, "Clock") || str.eq(eff, "Env") || str.eq(eff, "Process") ||
    str.eq(eff, "Db") || str.eq(eff, "IO")
}

fn chk_pkg_allows_cap(eff: str, is_test: bool) -> bool {
    if g_chk_pkg_caps_enforced == 0 { return true }
    if !chk_is_builtin_host_cap(eff) { return true }
    if g_chk_pkg_caps.contains(eff) || g_chk_pkg_caps.contains("All") || g_chk_pkg_caps.contains("IO") {
        return true
    }
    if is_test {
        if g_chk_pkg_test_caps.contains(eff) || g_chk_pkg_test_caps.contains("All") || g_chk_pkg_test_caps.contains("IO") {
            return true
        }
    }
    false
}

static mut CS_READ_U16_LE: i64 = 0
static mut CS_READ_U16_BE: i64 = 0
static mut CS_WRITE_U16_LE: i64 = 0
static mut CS_READ_U32_LE: i64 = 0
static mut CS_READ_U32_BE: i64 = 0
static mut CS_READ_I32_LE: i64 = 0
static mut CS_WRITE_U32_LE: i64 = 0
static mut CS_WRITE_F32_LE: i64 = 0
static mut CS_READ_U64_LE: i64 = 0
static mut CS_READ_U64_BE: i64 = 0
static mut CS_READ_I64_LE: i64 = 0
static mut CS_WRITE_U64_LE: i64 = 0
static mut CS_WRITE_F64_LE: i64 = 0
static mut CS_ANY: i64 = 0
static mut CS_ALL_L: i64 = 0
static mut CS_NONE: i64 = 0
static mut CS_BITMASK: i64 = 0
static mut CS_MOVEMASK: i64 = 0
static mut CS_COUNT_ONES: i64 = 0
static mut CS_FIRST_SET: i64 = 0
static mut CS_DOT_I8: i64 = 0
static mut CS_DOT_U8_I8: i64 = 0
static mut CS_SUM_I8: i64 = 0
static mut CS_DOT_I8_VEC: i64 = 0
static mut CS_DOT_U8_I8_VEC: i64 = 0
static mut CS_DOT_I8_VEC16: i64 = 0
static mut CS_DOT_U8_I8_VEC16: i64 = 0
static mut CS_REDUCE_ADD: i64 = 0
static mut CS_REDUCE_MIN: i64 = 0
static mut CS_REDUCE_MAX: i64 = 0
static mut CS_LANE: i64 = 0
static mut CS_TO_F32X4: i64 = 0
static mut CS_TO_F32X8: i64 = 0
static mut CS_TO_F32X16: i64 = 0
static mut CS_TO_I32X4: i64 = 0
static mut CS_TO_I32X8: i64 = 0
static mut CS_TO_I32X16: i64 = 0
static mut CS_AS_F32X4: i64 = 0
static mut CS_AS_F32X8: i64 = 0
static mut CS_AS_F32X16: i64 = 0
static mut CS_AS_I32X4: i64 = 0
static mut CS_AS_U8X16: i64 = 0
static mut CS_AS_I32X8: i64 = 0
static mut CS_AS_U8X32: i64 = 0
static mut CS_CONCAT: i64 = 0
static mut CS_WINDOW_L: i64 = 0
static mut CS_ROUTER_L: i64 = 0
static mut CS_RESULT: i64 = 0
static mut CS_SELF_UPPER: i64 = 0
static mut CS_NAMED_STUB: i64 = 0
static mut CS_I8: i64 = 0
static mut CS_U8: i64 = 0
static mut CS_I16: i64 = 0
static mut CS_U16: i64 = 0
static mut CS_I32: i64 = 0
static mut CS_U32: i64 = 0
static mut CS_U64: i64 = 0
static mut CS_USIZE: i64 = 0
static mut CS_FROM_STR: i64 = 0

// RouteCtx & Router method return-type maps (SymId -> TY_*)
static mut g_rctx_mth_ty: HashMap = 0
static mut g_rtr_mth_ty: HashMap  = 0

fn chk_init_syms() {
    if g_chk_syms_inited == 1 { return }
    CS_FS_READ = sym_intern_str("fs.Read")
    CS_FS_WRITE = sym_intern_str("fs.Write")
    CS_CLOCK = sym_intern_str("Clock")
    CS_NET_HTTP = sym_intern_str("net.Http")
    CS_FS_READ_TEXT = sym_intern_str("read_text")
    CS_FS_READ_BYTES = sym_intern_str("read_bytes")
    CS_FS_WRITE_TEXT = sym_intern_str("write_text")
    CS_FS_WRITE_BYTES = sym_intern_str("write_bytes")
    CS_CLOCK_NOW = sym_intern_str("now")
    CS_NET_GET = sym_intern_str("get")
    CS_NET_POST = sym_intern_str("post")
    CS_READ_U16_LE = sym_intern_str("read_u16_le")
    CS_READ_U16_BE = sym_intern_str("read_u16_be")
    CS_WRITE_U16_LE = sym_intern_str("write_u16_le")
    CS_READ_U32_LE = sym_intern_str("read_u32_le")
    CS_READ_U32_BE = sym_intern_str("read_u32_be")
    CS_READ_I32_LE = sym_intern_str("read_i32_le")
    CS_WRITE_U32_LE = sym_intern_str("write_u32_le")
    CS_WRITE_F32_LE = sym_intern_str("write_f32_le")
    CS_READ_U64_LE = sym_intern_str("read_u64_le")
    CS_READ_U64_BE = sym_intern_str("read_u64_be")
    CS_READ_I64_LE = sym_intern_str("read_i64_le")
    CS_WRITE_U64_LE = sym_intern_str("write_u64_le")
    CS_WRITE_F64_LE = sym_intern_str("write_f64_le")
    CS_ANY = sym_intern_str("any")
    CS_ALL_L = sym_intern_str("all")
    CS_NONE = sym_intern_str("none")
    CS_BITMASK = sym_intern_str("bitmask")
    CS_MOVEMASK = sym_intern_str("movemask")
    CS_COUNT_ONES = sym_intern_str("count_ones")
    CS_FIRST_SET = sym_intern_str("first_set")
    CS_DOT_I8 = sym_intern_str("dot_i8")
    CS_DOT_U8_I8 = sym_intern_str("dot_u8_i8")
    CS_SUM_I8 = sym_intern_str("sum_i8")
    CS_DOT_I8_VEC = sym_intern_str("dot_i8_vec")
    CS_DOT_U8_I8_VEC = sym_intern_str("dot_u8_i8_vec")
    CS_DOT_I8_VEC16 = sym_intern_str("dot_i8_vec16")
    CS_DOT_U8_I8_VEC16 = sym_intern_str("dot_u8_i8_vec16")
    CS_REDUCE_ADD = sym_intern_str("reduce_add")
    CS_REDUCE_MIN = sym_intern_str("reduce_min")
    CS_REDUCE_MAX = sym_intern_str("reduce_max")
    CS_LANE = sym_intern_str("lane")
    CS_TO_F32X4 = sym_intern_str("to_f32x4")
    CS_TO_F32X8 = sym_intern_str("to_f32x8")
    CS_TO_F32X16 = sym_intern_str("to_f32x16")
    CS_TO_I32X4 = sym_intern_str("to_i32x4")
    CS_TO_I32X8 = sym_intern_str("to_i32x8")
    CS_TO_I32X16 = sym_intern_str("to_i32x16")
    CS_AS_F32X4 = sym_intern_str("as_f32x4")
    CS_AS_F32X8 = sym_intern_str("as_f32x8")
    CS_AS_F32X16 = sym_intern_str("as_f32x16")
    CS_AS_I32X4 = sym_intern_str("as_i32x4")
    CS_AS_U8X16 = sym_intern_str("as_u8x16")
    CS_AS_I32X8 = sym_intern_str("as_i32x8")
    CS_AS_U8X32 = sym_intern_str("as_u8x32")
    CS_CONCAT = sym_intern_str("concat")
    CS_WINDOW_L = sym_intern_str("window")
    CS_ROUTER_L = sym_intern_str("router")
    CS_RESULT = sym_intern_str("result")
    CS_SELF_UPPER = sym_intern_str("Self")
    CS_NAMED_STUB = sym_intern_str("__named")
    CS_I8 = sym_intern_str("i8")
    CS_U8 = sym_intern_str("u8")
    CS_I16 = sym_intern_str("i16")
    CS_U16 = sym_intern_str("u16")
    CS_I32 = sym_intern_str("i32")
    CS_U32 = sym_intern_str("u32")
    CS_U64 = sym_intern_str("u64")
    CS_USIZE = sym_intern_str("usize")
    CS_FROM_STR = sym_intern_str("from_str")

    g_rctx_mth_ty = HashMap.with_capacity(64)
    g_rctx_mth_ty.insert(sym_intern_str("param_i64"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("search_i64"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("tab_count"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("stack_depth"), TY_INT)
    g_rctx_mth_ty.insert(sym_intern_str("param_f64"), TY_FLOAT)
    g_rctx_mth_ty.insert(sym_intern_str("param_bool"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("search_bool"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("is_pending"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("is_ssr"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("can_pop"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("is_modal"), TY_BOOL)
    g_rctx_mth_ty.insert(sym_intern_str("path"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("full_path"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("param"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("search"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("search_or"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("hash"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("data"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("error"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("active_tab"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_id"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_label"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_icon"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("tab_href"), TY_STR)
    g_rctx_mth_ty.insert(sym_intern_str("presentation"), TY_STR)

    g_rtr_mth_ty = HashMap.with_capacity(32)
    g_rtr_mth_ty.insert(sym_intern_str("stack_depth"), TY_INT)
    g_rtr_mth_ty.insert(sym_intern_str("route_count"), TY_INT)
    g_rtr_mth_ty.insert(sym_intern_str("scroll_x"), TY_FLOAT)
    g_rtr_mth_ty.insert(sym_intern_str("scroll_y"), TY_FLOAT)
    g_rtr_mth_ty.insert(sym_intern_str("can_back"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("can_forward"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("matches"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("is_modal"), TY_BOOL)
    g_rtr_mth_ty.insert(sym_intern_str("path"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("peek_path"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("full_path"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("query_raw"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("query"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("hash"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("param"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("route_at"), TY_STR)
    g_rtr_mth_ty.insert(sym_intern_str("active_tab"), TY_STR)

    g_chk_syms_inited = 1
}

static mut g_chk_fn_count: i64 = 0

const C_EXTRA_SYM_BIT: i64 = 536870912 // 1 << 29

struct ChkCtx {
    is_par: i64,
    cur_task_idx: i64,

    // What the prover (compiler/relprove.grace) needs to know about every local variable
    loc_uid: Vec[i64],
    gl_node: Vec[i64],
    gl_uid: Vec[i64],
    loc_rb: Vec[i64],
    rb_cls: Vec[i64],
    rb_ity: Vec[i64],
    rb_ety: Vec[i64],
    rb_mut: Vec[i64],
    rb_ref: Vec[i64],
    rb_task: Vec[i64],
    rb_task_s: Vec[i64],
    rb_base: i64,
    rq_call: Vec[i64],
    rq_fn: Vec[i64],
    rr_task: Vec[i64],
    rr_val: Vec[i64],
    rr_rty: Vec[i64],
    rr_site: Vec[i64],

    // Per-worker local variable stack & symbol->slot map
    sym_to_loc: Vec[i64],
    loc_sym: Vec[i64],
    loc_prev: Vec[i64],
    loc_flags: Vec[i64],
    loc_prov: Vec[i64],
    loc_borrow: Vec[i64],
    loc_decl_end: Vec[i64],
    loc_last_use: Vec[i64],
    loc_lu_from: Vec[i64], // the last answer of `chk_used_after`, or -1: for uses after this offset
    loc_lu: Vec[i64], // ... the last one, or 0
    loc_const: Vec[i64],
    loc_ty: Vec[i64],
    loc_tname: Vec[i64],
    loc_tnode: Vec[i64],
    loc_tup: Vec[i64],
    loc_ity: Vec[i64],
    loc_refine: Vec[i64],
    loc_velem: Vec[i64],
    loc_velem_tnode: Vec[i64],
    loc_velem_tup: Vec[i64],
    loc_stmt_id: Vec[i64],
    loc_blk_depth: Vec[i64],
    loc_arena_src: Vec[i64],
    loc_decl_prov: Vec[i64],
    loc_own: Vec[i64], // owning slot + 1: what an alias shares, or what a pattern binding was taken from
    loc_own_uid: Vec[i64], // uid of that owner: its slot may be reused by another local
    vw_ev: Vec[i64], // (uid, EV_*, detail) until the function has been checked
    vw_uid: Vec[i64], // locals that may be a view, each with ...
    vw_of: Vec[i64], // ... one that it may be, see `g_chk_ev`
    loc_pat: Vec[i64], // for a name from a pattern: that pattern
    loc_body: Vec[i64], // ... and the block it is for, or -1
    loc_stat: Vec[i64], // the statics that it may have or name a part of: bit i for local i
    loc_own_for: Vec[i64], // the `for` whose item this is, or -1: an element of `loc_own_e`
    loc_own_e: Vec[i64], // place expression an alias was read from
    hole_loc: Vec[i64],
    loc_ty_node: Vec[i64], // the type a local is declared with, or -1
    loc_fn_node: Vec[i64], // resolved NK_FN node for locals initialized from a named fn, or -1
    loc_cl_node: Vec[i64], // NK_CLOSURE or NK_FN node for locals holding a closure/fn value, or -1
    val_ty: HashMap, // expression -> type node of its value, when that has type arguments
    val_el: HashMap, // ... or, for a vector without one, TY_* of its elements and 16 times their TNODE_*
    loc_full: HashMap, // id of a local without a type -> type node of the literal it was given, see `g_lit_full`
    stat_seen: i64, // 1 once a local of this function names a part of one of them
    stat_n: i64, // how many of the first locals stand for a `static mut`, see `chk_push_statics`
    out_sw: Vec[i64], // writes to a static: function (or -1 for a closure as well), static, place, RW_*
    out_sc: Vec[i64], // calls: function, and the one it calls or -1
    out_sg: Vec[i64], // uses of names for parts of statics after a call, see `chk_report_static_gone`
    cl_ty: HashMap, // closure -> type node of what it returns
    cl_ret_ty: HashMap, // closure -> inferred or explicit TY_* return tag
    lit_at: HashMap, // array literal -> where its elements start in `lit_el`
    lit_el: Vec[i64], // type, tnode, tuple and integer kind of each element
    hole_fsym: Vec[i64],
    hole_st: Vec[i64],
    hole_en: Vec[i64],
    suppress_hole_path: i64,
    fn_has_velem: i64,

    str_pool: StrVec,
    snap_fl: Vec[i64],
    snap_cv: Vec[i64],
    call_mproj_stk: Vec[i64],
    call_arg_provs: Vec[i64],
    call_arg_arenas: Vec[i64],
    arena_loc_marks: Vec[i64],

    ce_ok: i64,
    ce_ity: i64,
    ce_untyped: i64,
    param_ity: i64,
    init_cval: i64,

    cur_mod: i64,
    cur_fn_node: i64,
    cur_fn_has_ens: i64,
    cur_fn_body: i64,
    cur_fn_is_main_or_test: i64,
    cur_fn_ret_is_ref: i64,
    cur_fn_ret_is_mut_ref: i64,
    cur_fn_ret_prov: i64,
    cur_fn_ret_allows_static: i64,
    cur_fn_ret_has_prov: i64,
    cur_fn_is_drop: i64,
    cur_fn_is_generic_tmpl: i64,
    cur_dep_suppress: i64,
    cur_fn_ret_ty: i64,
    cur_fn_ret_ty_node: i64,
    cur_fn_ret_tnode: i64,
    cur_fn_ret_tup: i64,
    cur_fn_ret_ity: i64,
    cur_fn_ret_refine: i64,
    cur_owner_sym: i64,
    cur_owner_tnode: i64,
    cur_blk_depth: i64,
    cur_arena_depth: i64,
    cur_fn_effs: Vec[i64],
    active_with_effs: Vec[i64],
    loop_starts: Vec[i64],
    loop_nloc: Vec[i64], // locals declared before each open loop
    loop_mv: Vec[i64], // per open loop: moved bits at entry, then moved bits seen at `break`
    loop_broke: Vec[i64], // per open loop: 1 if an unnested `break` targets this loop
    loop_brk_ty: Vec[i64], // per open loop: merged TY_* of `break` values (-1 unset, -2 mixed)
    loop_brk_tn: Vec[i64],
    loop_brk_tnode: Vec[i64],
    loop_brk_tup: Vec[i64],
    loop_brk_ity: Vec[i64],
    loop_brk_mode: Vec[i64], // 0 = while/for, 1 = loop (value used), 2 = loop (discarded)
    loop_base: i64, // depth of `loop_broke` at enclosing closure boundary
    st_uid: Vec[i64], // calls that made a local stale: its uid, ...
    st_call: Vec[i64],
    st_ty: Vec[i64],
    st_place: Vec[i64],
    st_arg: Vec[i64], // ... and what they may have changed
    out_set: Vec[i64], // see `g_chk_set`
    out_no_drop: Vec[i64], // see `g_chk_no_drop`
    out_view: Vec[i64], // see `g_chk_views`
    out_cast: Vec[i64], // see `g_chk_cast`
    out_fu: Vec[i64], // uses of closures, other than calls: closure or `fn` parameter, and the expression (-1: unknown, -2: the parameter was seen)
    out_fa: Vec[i64], // ... and where such an expression goes: expression, function that is called (-1: another name for it), argument
    out_ev: Vec[i64], // see `g_chk_ev`
    out_kept: Vec[i64], // see `g_chk_kept`
    out_gone: Vec[i64], // see `g_rp_gone`
    out_cl: Vec[i64], // (closure, CL_*), see `g_chk_closures`
    as_callee: i64, // the name checked next is being called
    out_copy: Vec[i64], // see `g_chk_view_copy`
    out_clone: Vec[i64], // see `chk_report_no_clone`
    out_clone_runs: i64, // see `g_clone_runs`
    cloned_early: Vec[i64], // locals: a `Vec` without a type that was cloned before anything was pushed
    left: Vec[i64], // (start, end) of each block that leaves the function at its end
    pt_uid: Vec[i64], // locals that are, or hold, a part of something else (`loc_prov` says of what), each with ...
    pt_n: Vec[i64], // ... what type that part has (`TNODE_*`)
    pt_en: Vec[i64], // ... and, for a `Vec`, its elements
    pa_n: Vec[i64], // the same for the expression being checked
    pa_en: Vec[i64],
    blk_fty: i64, // `last_field_ty` of the value of the last block
    blk_uid: i64, // the local whose whole value the last block had as its value, or -1
    call_recv_fty: i64, // type node of the receiver, like `last_field_ty`
    cap_log: Vec[i64], // (uid, position) of what closures read from outside
    mv_log: Vec[i64], // (uid, start, end) of each move inside an open loop
    mv_e: i64, // compound expression whose result is being moved, or -1
    mv_take: i64, // 1: moved by `take`, 0: moved into an enum payload or `Vec`, MV_IF_OWNED
    mv_kept: i64, // an MV_IF_OWNED branch named a value that stays with its owner
    mv_pty: i64, // type node of the parameter or payload the result goes to, or -1
    cl_is_move: i64,
    cl_consumes: i64, // the closure being checked moves a captured value out
    cl_once: Vec[i64], // closure nodes that may run only once
    diag_n: i64,
    is_scrut_ref: i64,
    in_cond: i64, // checking the right side of `&&`: a payload may be read there, not taken
    own_depth: i64,
    own_false: Vec[i64],
    part_memo: HashMap, // see `chk_has_part`
    own_memo: HashMap, // type definition -> 1 owns something droppable, 0 does not
    active_ref_count: i64,
    fn_count: i64,
    cl_hint_p0: i64,
    cl_hint_p1: i64,
    cl_hint_tn0: i64,
    cl_hint_p0_ty: i64,
    cl_hint_p1_ty: i64,
    in_sync_lock: i64,
    chk_race_lock: i64,
    in_deterministic: i64,
    len_lo: i64,
    len_hi: i64,
    len_has_hi: i64,
    cur_self_split: i64,
    in_use_close: i64,
    closure_loc_base: i64,
    last_tn: i64,
    last_tnode: i64,
    last_tup: i64,
    last_ity: i64,
    last_view: i64, // the struct or tuple just checked holds something that is only borrowed
    stored_prov: i64, // what the value that `chk_stored` just looked at is borrowed from, or 0
    view_acc: i64, // ... so does one of those checked so far
    last_field_ty: i64, // type node of the last name, field, element or call result, or -1
    last_fn_node: i64, // resolved NK_FN node of the last expression when it names a function, or -1
    last_diverges: i64, // 1 if the last checked expression/stmt/block unconditionally diverges
    call_mut_self: i64, // 1: the call just checked changes its receiver, 2: a builtin that drops elements
    last_call_ty: i64, // the same while a call is being checked
    last_prov: i64,
    last_arena: i64,
    last_is_ref_val: i64,
    last_is_mut: i64,
    last_escaped_name: str,
    checking_tail: i64,
    in_ret_pos: i64,
    bind_sym: i64,
    bind_expr: i64,
    bind_ity: i64,
    dbm_subst_from: i64,
    dbm_subst_to: i64,

    // Pure module resolution scratch (replaces g_res_mod/sym/pub)
    res_mod: i64,
    res_sym: i64,
    res_pub: i64,

    // Worker-local extra symbols (tuple sigs / borrow projections)
    extra_syms: StrVec,
    extra_ht: StrMap,

    // Worker-local proof/result accumulators (merged deterministically after Pass 2)
    out_req_unproved: Vec[i64],
    out_req_called: Vec[i64],
    out_refine_unproved: Vec[i64],
    out_proved_refines: i64,
    out_refine_checked: Vec[i64],
    out_f64_vecs: Vec[i64],
    out_vec_elem_stmts: Vec[i64],
    out_vec_elem_vals: Vec[i64],

    // Worker-local diagnostics tagged with task index for exact deterministic ordering
    diag_task: Vec[i64],
    diag_sev: Vec[i64],
    diag_st: Vec[i64],
    diag_en: Vec[i64],
    diag_code: StrVec,
    diag_msg: StrVec,
    diag_help: StrVec,
}

fn chk_ctx_new(is_par: i64) -> ChkCtx {
    ChkCtx {
        is_par: is_par,
        cur_task_idx: 0,
        loc_uid: Vec[i64].new(),
        gl_node: Vec[i64].new(),
        gl_uid: Vec[i64].new(),
        loc_rb: Vec[i64].new(),
        rb_cls: Vec[i64].new(),
        rb_ity: Vec[i64].new(),
        rb_ety: Vec[i64].new(),
        rb_mut: Vec[i64].new(),
        rb_ref: Vec[i64].new(),
        rb_task: Vec[i64].new(),
        rb_task_s: Vec[i64].new(),
        rb_base: 0,
        rq_call: Vec[i64].new(),
        rq_fn: Vec[i64].new(),
        rr_task: Vec[i64].new(),
        rr_val: Vec[i64].new(),
        rr_rty: Vec[i64].new(),
        rr_site: Vec[i64].new(),
        sym_to_loc: Vec[i64].new(),
        loc_sym: Vec[i64].with_capacity(64),
        loc_prev: Vec[i64].with_capacity(64),
        loc_flags: Vec[i64].with_capacity(64),
        loc_prov: Vec[i64].with_capacity(64),
        loc_borrow: Vec[i64].with_capacity(64),
        loc_decl_end: Vec[i64].with_capacity(64),
        loc_last_use: Vec[i64].with_capacity(64),
        loc_lu_from: Vec[i64].with_capacity(64),
        loc_lu: Vec[i64].with_capacity(64),
        loc_const: Vec[i64].with_capacity(64),
        loc_ty: Vec[i64].with_capacity(64),
        loc_tname: Vec[i64].with_capacity(64),
        loc_tnode: Vec[i64].with_capacity(64),
        loc_tup: Vec[i64].with_capacity(64),
        loc_ity: Vec[i64].with_capacity(64),
        loc_refine: Vec[i64].with_capacity(64),
        loc_velem: Vec[i64].with_capacity(64),
        loc_velem_tnode: Vec[i64].with_capacity(64),
        loc_velem_tup: Vec[i64].with_capacity(64),
        loc_stmt_id: Vec[i64].with_capacity(64),
        loc_blk_depth: Vec[i64].with_capacity(64),
        loc_arena_src: Vec[i64].with_capacity(64),
        loc_decl_prov: Vec[i64].with_capacity(64),
        loc_own: Vec[i64].with_capacity(64),
        vw_ev: Vec[i64].new(),
        vw_uid: Vec[i64].new(),
        vw_of: Vec[i64].new(),
        loc_pat: Vec[i64].with_capacity(64),
        loc_body: Vec[i64].with_capacity(64),
        loc_own_for: Vec[i64].with_capacity(64),
        loc_stat: Vec[i64].with_capacity(64),
        loc_own_e: Vec[i64].with_capacity(64),
        loc_own_uid: Vec[i64].with_capacity(64),
        hole_loc: Vec[i64].new(),
        loc_ty_node: Vec[i64].with_capacity(64),
        loc_fn_node: Vec[i64].with_capacity(64),
        loc_cl_node: Vec[i64].with_capacity(64),
        val_ty: HashMap.new(),
        val_el: HashMap.new(),
        loc_full: HashMap.new(),
        stat_seen: 0,
        stat_n: 0,
        out_sw: Vec[i64].new(),
        out_sc: Vec[i64].new(),
        out_sg: Vec[i64].new(),
        cl_ty: HashMap.new(),
        cl_ret_ty: HashMap.new(),
        lit_at: HashMap.new(),
        lit_el: Vec[i64].new(),
        hole_fsym: Vec[i64].new(),
        hole_st: Vec[i64].new(),
        hole_en: Vec[i64].new(),
        suppress_hole_path: 0,
        fn_has_velem: 0,
        str_pool: StrVec.with_capacity(32),
        snap_fl: Vec[i64].with_capacity(256),
        snap_cv: Vec[i64].with_capacity(256),
        call_mproj_stk: Vec[i64].with_capacity(16),
        call_arg_provs: Vec[i64].with_capacity(32),
        call_arg_arenas: Vec[i64].with_capacity(32),
        arena_loc_marks: Vec[i64].with_capacity(8),
        ce_ok: 0,
        ce_ity: 0,
        ce_untyped: 0,
        param_ity: 0,
        init_cval: 0,
        cur_mod: 0,
        cur_fn_node: -1,
        cur_fn_has_ens: 0,
        cur_fn_body: -1,
        cur_fn_is_main_or_test: 0,
        cur_fn_ret_is_ref: 0,
        cur_fn_ret_is_mut_ref: 0,
        cur_fn_ret_prov: 0,
        cur_fn_ret_allows_static: 0,
        cur_fn_ret_has_prov: 0,
        cur_fn_is_drop: 0,
        cur_fn_is_generic_tmpl: 0,
        cur_dep_suppress: 0,
        cur_fn_ret_ty: TY_ANY,
        cur_fn_ret_ty_node: -1,
        cur_fn_ret_tnode: 0,
        cur_fn_ret_tup: 0,
        cur_fn_ret_ity: 0,
        cur_fn_ret_refine: -1,
        cur_owner_sym: 0,
        cur_owner_tnode: 0,
        cur_blk_depth: 0,
        cur_arena_depth: 0,
        cur_fn_effs: Vec[i64].with_capacity(8),
        active_with_effs: Vec[i64].with_capacity(8),
        loop_starts: Vec[i64].with_capacity(8),
        loop_nloc: Vec[i64].with_capacity(8),
        loop_mv: Vec[i64].with_capacity(64),
        loop_broke: Vec[i64].with_capacity(8),
        loop_brk_ty: Vec[i64].with_capacity(8),
        loop_brk_tn: Vec[i64].with_capacity(8),
        loop_brk_tnode: Vec[i64].with_capacity(8),
        loop_brk_tup: Vec[i64].with_capacity(8),
        loop_brk_ity: Vec[i64].with_capacity(8),
        loop_brk_mode: Vec[i64].with_capacity(8),
        loop_base: 0,
        st_uid: Vec[i64].new(),
        st_call: Vec[i64].new(),
        st_ty: Vec[i64].new(),
        st_place: Vec[i64].new(),
        st_arg: Vec[i64].new(),
        out_set: Vec[i64].new(),
        out_no_drop: Vec[i64].new(),
        out_view: Vec[i64].new(),
        out_cast: Vec[i64].new(),
        out_fu: Vec[i64].new(),
        out_fa: Vec[i64].new(),
        out_ev: Vec[i64].new(),
        out_kept: Vec[i64].new(),
        out_gone: Vec[i64].new(),
        out_cl: Vec[i64].new(),
        as_callee: 0,
        out_copy: Vec[i64].new(),
        out_clone: Vec[i64].new(),
        out_clone_runs: 0,
        cloned_early: Vec[i64].new(),
        left: Vec[i64].new(),
        pt_uid: Vec[i64].new(),
        pt_n: Vec[i64].new(),
        pt_en: Vec[i64].new(),
        pa_n: Vec[i64].new(),
        pa_en: Vec[i64].new(),
        blk_fty: -1,
        blk_uid: -1,
        call_recv_fty: -1,
        cap_log: Vec[i64].new(),
        mv_log: Vec[i64].with_capacity(16),
        mv_e: -1,
        mv_take: 0,
        mv_kept: 0,
        mv_pty: -1,
        cl_is_move: 0,
        cl_consumes: 0,
        cl_once: Vec[i64].with_capacity(4),
        diag_n: 0,
        is_scrut_ref: 0,
        in_cond: 0,
        own_depth: 0,
        own_false: Vec[i64].with_capacity(8),
        part_memo: HashMap.with_capacity(8),
        own_memo: HashMap.with_capacity(32),
        active_ref_count: 0,
        fn_count: 0,
        cl_hint_p0: TY_ANY,
        cl_hint_p1: TY_ANY,
        cl_hint_tn0: 0,
        cl_hint_p0_ty: -1,
        cl_hint_p1_ty: -1,
        in_sync_lock: 0,
        chk_race_lock: 0,
        in_deterministic: 0,
        len_lo: 0,
        len_hi: 0,
        len_has_hi: 0,
        cur_self_split: 0,
        in_use_close: 0,
        closure_loc_base: 0,
        last_tn: 0,
        last_tnode: 0,
        last_tup: 0,
        last_ity: 0,
        last_view: 0,
        stored_prov: 0,
        view_acc: 0,
        last_field_ty: -1,
        last_fn_node: -1,
        last_diverges: 0,
        call_mut_self: 0,
        last_call_ty: -1,
        last_prov: 0,
        last_arena: 0,
        last_is_ref_val: 0,
        last_is_mut: 0,
        last_escaped_name: "",
        checking_tail: 0,
        in_ret_pos: 0,
        bind_sym: 0,
        bind_expr: -1,
        bind_ity: 0,
        dbm_subst_from: 0,
        dbm_subst_to: 0,
        res_mod: -1,
        res_sym: 0,
        res_pub: 0,
        extra_syms: StrVec.new(),
        extra_ht: StrMap.with_capacity(8),
        out_req_unproved: Vec[i64].new(),
        out_req_called: Vec[i64].new(),
        out_refine_unproved: Vec[i64].new(),
        out_proved_refines: 0,
        out_refine_checked: Vec[i64].new(),
        out_f64_vecs: Vec[i64].new(),
        out_vec_elem_stmts: Vec[i64].new(),
        out_vec_elem_vals: Vec[i64].new(),
        diag_task: Vec[i64].new(),
        diag_sev: Vec[i64].new(),
        diag_st: Vec[i64].new(),
        diag_en: Vec[i64].new(),
        diag_code: StrVec.new(),
        diag_msg: StrVec.new(),
        diag_help: StrVec.new(),
    }
}

fn chk_ctx_init_sym_table(mut c: ChkCtx, n_syms: i64) {
    let cur = c.sym_to_loc.len()
    if cur < n_syms {
        c.sym_to_loc.reserve(n_syms - cur)
        var i = cur
        while i < n_syms {
            c.sym_to_loc.push(-1)
            i += 1
        }
    }
}

@inline
fn c_resolve_local_sym(mut c: ChkCtx, cur_mod: i64, sym: i64) -> i64 {
    let r = mod_resolve_local_pure(cur_mod, sym)
    c.res_mod = r.rmod
    c.res_sym = r.rsym
    c.res_pub = r.rpub
    r.nid
}

@inline
fn c_resolve_member_sym(mut c: ChkCtx, target_mod: i64, mem_sym: i64) -> i64 {
    let r = mod_resolve_member_pure(target_mod, mem_sym)
    c.res_mod = r.rmod
    c.res_sym = r.rsym
    c.res_pub = r.rpub
    r.nid
}

@inline
fn c_resolve_member(mut c: ChkCtx, target_mod: i64, member: str) -> i64 {
    let r = mod_resolve_member_str_pure(target_mod, member)
    c.res_mod = r.rmod
    c.res_sym = r.rsym
    c.res_pub = r.rpub
    r.nid
}

@inline
fn c_lookup_sym(s: str) -> i64 {
    let r = sym_lookup_str_ro(s)
    if r < 0 { return 0 }
    r
}

fn c_intern_local(mut c: ChkCtx, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    if c.is_par == 0 { return sym_intern_str(s) }
    let ex = sym_lookup_str_ro(s)
    if ex >= 0 { return ex }
    let lex = c.extra_ht.get_or(s, -1)
    if lex >= 0 { return C_EXTRA_SYM_BIT | lex }
    let idx = c.extra_syms.len()
    c.extra_syms.push(s)
    c.extra_ht.insert(s, idx)
    C_EXTRA_SYM_BIT | idx
}

@inline
fn c_sym_str(c: ChkCtx, id: i64) -> str {
    if id < 0 { return sym_str(g_n_sym0[-1 - id]) }
    if id >= C_EXTRA_SYM_BIT { return c.extra_syms.get(id & (C_EXTRA_SYM_BIT - 1)) }
    sym_str(id)
}

fn c_diag_error(mut c: ChkCtx, code: str, msg: str, start: i64, end_pos: i64, help: str) {
    c.diag_n += 1
    if c.is_par == 0 {
        diag_error(code, msg, start, end_pos, help)
        return
    }
    c.diag_task.push(c.cur_task_idx)
    c.diag_sev.push(1)
    c.diag_st.push(start)
    c.diag_en.push(end_pos)
    c.diag_code.push(code)
    c.diag_msg.push(msg)
    c.diag_help.push(help)
}

fn c_diag_warn(mut c: ChkCtx, code: str, msg: str, start: i64, end_pos: i64, help: str) {
    if c.is_par == 0 {
        diag_warn(code, msg, start, end_pos, help)
        return
    }
    c.diag_task.push(c.cur_task_idx)
    c.diag_sev.push(0)
    c.diag_st.push(start)
    c.diag_en.push(end_pos)
    c.diag_code.push(code)
    c.diag_msg.push(msg)
    c.diag_help.push(help)
}

fn chk_is_user_project_mod(mid: i64) -> bool {
    if mid < 0 || mid >= g_mod_is_rt.len() { return false }
    if g_mod_is_rt[mid] != 0 || g_mod_is_std[mid] != 0 { return false }
    if mid < g_mod_origin.len() && g_mod_origin[mid] != MOD_ORIGIN_ROOT { return false }
    true
}

fn chk_is_unused_value_expr(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_FLOAT || k == NK_LIT_BOOL || k == NK_LIT_CHAR ||
       k == NK_LIT_BYTE || k == NK_LIT_STR || k == NK_LIT_BSTR || k == NK_LIT_CSTR ||
       k == NK_LIT_TAGSTR || k == NK_LIT_BYTES || k == NK_INTERP_STR ||
       k == NK_PATH || k == NK_FIELD_ACCESS || k == NK_INDEX ||
       k == NK_CAST || k == NK_IS || k == NK_RANGE ||
       k == NK_STRUCT_LIT || k == NK_ARRAY_LIT ||
       k == NK_CLOSURE || k == NK_VIEW
    {
        return true
    }
    if k == NK_TUPLE {
        return ast_clen(e) > 0
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        return op == UOP_NEG || op == UOP_NOT || op == UOP_BITNOT
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op == BOP_AND || op == BOP_OR || op == BOP_COALESCE {
            return chk_is_unused_value_expr(g_n_i1[e]) && chk_is_unused_value_expr(g_n_i2[e])
        }
        return true
    }
    false
}

fn chk_is_non_syntax_type_label(act_lbl: str) -> bool {
    str.eq(act_lbl, "struct/container") || str.eq(act_lbl, "function") ||
        str.eq(act_lbl, "fn") || str.eq(act_lbl, "simd") || str.eq(act_lbl, "tuple") ||
        str.eq(act_lbl, "value") || str.eq(act_lbl, "unknown") ||
        str.contains(act_lbl, "__mono_") || str.contains(act_lbl, "__dyn_") ||
        str.contains(act_lbl, "struct/container") ||
        str.contains(act_lbl, ", fn)") || str.contains(act_lbl, ", fn,") ||
        str.contains(act_lbl, "(fn,") || str.contains(act_lbl, "(fn)") ||
        str.contains(act_lbl, ", simd)") || str.contains(act_lbl, ", simd,") ||
        str.contains(act_lbl, "(simd,") || str.contains(act_lbl, "(simd)") ||
        str.contains(act_lbl, ", tuple)") || str.contains(act_lbl, ", tuple,") ||
        str.contains(act_lbl, "(tuple,") || str.contains(act_lbl, "(tuple)") ||
        str.contains(act_lbl, ", unknown)") || str.contains(act_lbl, ", unknown,") ||
        str.contains(act_lbl, "(unknown,") || str.contains(act_lbl, "(unknown)")
}

fn chk_warn_unused_value(mut c: ChkCtx, e: i64, ty: i64, tnode: i64, tup: i64, is_fn_tail: bool) {
    if e < 0 || ty == TY_UNIT { return }
    if chk_is_must_tnode(tnode) { return }
    if !chk_is_user_project_mod(c.cur_mod) { return }
    if !chk_is_unused_value_expr(e) { return }
    let act_lbl = chk_type_label_full(mut c, ty, tnode, tup)
    let non_syntax = chk_is_non_syntax_type_label(act_lbl)
    let sug_lbl = if non_syntax { "Type" } else { act_lbl }
    let msg = if non_syntax {
        "unused expression value"
    } else {
        str.concat("unused expression value of type `", str.concat(act_lbl, "`"))
    }
    let help = if is_fn_tail {
        if c.cur_fn_ret_ty_node < 0 {
            str.concat("functions without `-> Type` return `()`; add `-> ", str.concat(sug_lbl, "` to return this value, or bind with `let _ = ...` to discard it"))
        } else {
            str.concat("change the return type to `-> ", str.concat(sug_lbl, "` to return this value, or bind with `let _ = ...` to discard it"))
        }
    } else {
        "bind with `let _ = ...` to explicitly discard this value, or remove it"
    }
    c_diag_warn(mut c, "unused_value", msg, g_n_start[e], g_n_end[e], help)
}

// Emit `warning[deprecated]` at a reference site for a declaration annotated
// with `@deprecated`. Warnings are non-fatal (`unused_value` parity), only
// reported for user project modules, and suppressed when the enclosing
// function/item is itself `@deprecated` or compiler-synthesized `__dyn_*` glue.
fn chk_warn_deprecated(mut c: ChkCtx, decl: i64, site: i64, fallback_name: str) {
    if decl < 0 || site < 0 || g_ast_has_deprecated == 0 { return }
    if c.cur_dep_suppress != 0 { return }
    if c.cur_fn_node >= 0 && ast_is_deprecated(c.cur_fn_node) { return }
    if !chk_is_user_project_mod(c.cur_mod) { return }
    if !ast_is_deprecated(decl) { return }
    let dname = ast_deprecated_name(decl)
    let name = if str.len(dname) > 0 {
        dname
    } else if g_n_sym0[decl] > 0 {
        c_sym_str(c, g_n_sym0[decl])
    } else {
        fallback_name
    }
    let reason = ast_deprecated_reason(decl)
    let help = if str.len(reason) > 0 {
        reason
    } else {
        str.concat("replace this use of deprecated `", str.concat(name, "`"))
    }
    c_diag_warn(mut c, "deprecated", str.concat(name, " is deprecated"), g_n_start[site], g_n_end[site], help)
}

fn chk_warn_deprecated_impl_trait(mut c: ChkCtx, impl_node: i64) {
    if g_ast_has_deprecated == 0 { return }
    let tty = g_impl_trait_ty.get_or(impl_node, -1)
    if tty < 0 || g_n_kind[tty] != NK_TY_PATH { return }
    let saved_mod = c.cur_mod
    c.cur_mod = g_n_mod[impl_node]
    let tsym: i64 = g_n_sym1[tty]
    let full: str = c_sym_str(c, g_n_sym0[tty])
    let dot = str.find(full, ".")
    var tdecl: i64 = -1
    if dot > 0 {
        let tmod = mod_resolve_alias(c.cur_mod, str.slice(full, 0, dot))
        if tmod >= 0 { tdecl = c_resolve_member_sym(mut c, tmod, tsym) }
    } else {
        tdecl = c_resolve_local_sym(mut c, c.cur_mod, tsym)
    }
    chk_warn_deprecated(mut c, tdecl, tty, c_sym_str(c, tsym))
    c.cur_mod = saved_mod
}

fn chk_init() {
    chk_init_syms()
    g_proved_preconds = 0
    g_proved_refines = 0
    g_req_unproved_fns.clear()
    g_req_called_fns.clear()
    g_ens_proved_fns.clear()
    g_refine_unproved.clear()
    g_refine_checked.clear()
    g_chk_f64_vecs.clear()
    g_chk_vec_elems.clear()
    g_chk_view_copy.clear()
    g_chk_closures.clear()
    g_chk_no_drop.clear()
    g_chk_clones = Vec[i64].new()
    g_chk_kept = Vec[i64].new()
    g_chk_cast = HashSet.with_capacity(8)
    g_chk_set = HashSet.with_capacity(8)
    g_chk_ev = Vec[i64].new()
    g_chk_ret_view = HashMap.with_capacity(8)
    g_chk_fn_views = HashMap.with_capacity(8)
    g_chk_views = Vec[i64].new()
    g_chk_ran = 1
    g_chk_has_alias = 0
    g_chk_fn_count = 0
    g_chk_mod_std_str = g_mod_by_key.get_or("std.str", -2)
    g_chk_mod_std_collections = g_mod_by_key.get_or("std.collections", -2)
    g_chk_mod_std_sync = g_mod_by_key.get_or("std.sync", -2)
    g_chk_mod_std_thread = g_mod_by_key.get_or("std.thread", -2)
    g_chk_mod_std_task = g_mod_by_key.get_or("std.task", -2)
    g_chk_mod_std_ui = g_mod_by_key.get_or("std.ui", -1)
    g_chk_mod_std_simd = g_mod_by_key.get_or("std.simd", -1)
    if g_chk_inited == 1 {
        g_eff_map.clear()
        g_ctl_ops.clear()
        g_global_mut.clear()
        g_global_ty.clear()
        g_global_tn.clear()
        g_global_tnode.clear()
        g_global_tup.clear()
        g_global_ity.clear()
        g_impl_fn.clear()
        g_var_seen.clear()
        g_var_ambig.clear()
        g_struct_has_drop.clear()
        g_struct_is_copy.clear()
        g_enum_has_payload.clear()
        return
    }
    g_eff_map      = HashMap.with_capacity(32)
    g_ctl_ops      = HashSet.with_capacity(16)
    g_global_mut   = HashMap.with_capacity(256)
    g_global_ty    = HashMap.with_capacity(256)
    g_global_tn    = HashMap.with_capacity(256)
    g_global_tnode = HashMap.with_capacity(256)
    g_global_tup   = HashMap.with_capacity(64)
    g_global_ity   = HashMap.with_capacity(64)
    g_impl_fn      = HashMap.with_capacity(256)
    g_var_seen     = HashMap.with_capacity(64)
    g_var_ambig    = HashMap.with_capacity(16)
    g_struct_has_drop  = HashMap.with_capacity(32)
    g_struct_is_copy   = HashSet.with_capacity(16)
    g_enum_has_payload = HashSet.with_capacity(32)
    g_chk_inited = 1
}

fn loc_find_sym(mut c: ChkCtx, sym: i64) -> i64 {
    if sym <= 0 || sym >= c.sym_to_loc.len() { return -1 }
    c.sym_to_loc[sym]
}

fn loc_find_sym_lim(c: ChkCtx, sym: i64, lim: i64) -> i64 {
    if sym <= 0 || sym >= c.sym_to_loc.len() { return -1 }
    var idx = c.sym_to_loc[sym]
    while idx >= 0 && idx >= lim {
        idx = c.loc_prev[idx]
    }
    if idx < c.stat_n { return -1 }
    idx
}

fn loc_push_ty(mut c: ChkCtx, sym: i64, flags: i64, prov: i64, cval: i64, ty: i64, tname: i64) {
    let slot = c.loc_flags.len()
    var prev: i64 = -1
    if sym > 0 && sym < c.sym_to_loc.len() {
        prev = c.sym_to_loc[sym]
        c.sym_to_loc[sym] = slot
    }
    if (flags & LF_REF) != 0 { c.active_ref_count += 1 }
    c.loc_sym.push(sym)
    c.loc_prev.push(prev)
    c.loc_flags.push(flags)
    c.loc_prov.push(prov)
    c.loc_borrow.push(0)
    c.loc_decl_end.push(0)
    c.loc_last_use.push(0)
    c.loc_lu_from.push(-1)
    c.loc_lu.push(0)
    c.loc_const.push(cval)
    c.loc_ty.push(ty)
    c.loc_tname.push(tname)
    c.loc_tnode.push(0)
    c.loc_tup.push(0)
    c.loc_ity.push(0)
    c.loc_refine.push(-1)
    c.loc_velem.push(TY_ANY)
    c.loc_velem_tnode.push(0)
    c.loc_velem_tup.push(0)
    c.loc_ty_node.push(-1)
    c.loc_fn_node.push(-1)
    c.loc_cl_node.push(-1)
    c.loc_stmt_id.push(-1)
    c.loc_blk_depth.push(c.cur_blk_depth)
    c.loc_arena_src.push(0)
    c.loc_decl_prov.push(0)
    c.loc_own.push(0)
    c.loc_own_e.push(-1)
    c.loc_own_for.push(-1)
    c.loc_stat.push(0)
    c.loc_pat.push(-1)
    c.loc_body.push(-1)
    c.loc_own_uid.push(0)
    c.loc_uid.push(rp_uid(c.cur_task_idx, c.rb_cls.len() - c.rb_base))
    c.loc_rb.push(c.rb_cls.len())
    c.rb_cls.push(chk_rb_class(flags, ty, tname, 0))
    c.rb_ity.push(RT_UNK)
    c.rb_ety.push(RT_UNK)
    c.rb_mut.push(if (flags & LF_MUT) != 0 { 1 } else { 0 })
    c.rb_ref.push(-1)
}

// Prover binding for a global container: every function that mentions one gets its own view of it
fn chk_global_uid(mut c: ChkCtx, node: i64) -> i64 {
    if node < 0 || g_n_kind[node] != NK_STATIC { return 0 }
    var i: i64 = c.gl_node.len() - 1
    while i >= 0 {
        if c.gl_node[i] == node { return c.gl_uid[i] }
        i -= 1
    }
    let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
    let cls = if g_global_tnode.get_or(gk, 0) >= 1 { RC_OTHER } else { chk_rb_class(0, g_global_ty.get_or(gk, TY_ANY), g_global_tn.get_or(gk, 0), 0) }
    var uid: i64 = 0
    if cls == RC_CONT || cls == RC_BYTES {
        uid = rp_uid(c.cur_task_idx, c.rb_cls.len() - c.rb_base)
        c.rb_cls.push(cls)
        c.rb_ity.push(RT_UNK)
        c.rb_ety.push(if cls == RC_BYTES { RT_U8 } else { chk_rt_of_elem(mut c, g_n_i0[node]) })
        c.rb_mut.push(RB_GLOBAL)
        c.rb_ref.push(-1)
    }
    c.gl_node.push(node)
    c.gl_uid.push(uid)
    uid
}

// How the prover tracks a variable: an integer, a growable container, a string, or not at all
fn chk_rb_class(flags: i64, ty: i64, tname: i64, tnode: i64) -> i64 {
    if (flags & LF_REF) != 0 { return RC_OTHER }
    if ty == TY_STR { return RC_STR }
    if (ty == TY_NAMED || ty == TY_ANY) && tnode < 1 {
        if tname == SYM_VEC || tname == SYM_STRVEC { return RC_CONT }
        if tname == SYM_BYTES { return RC_BYTES }
    }
    if ty == TY_INT || (ty == TY_ANY && tname <= 0) { return RC_INT }
    RC_OTHER
}

// Record the type of local `slot` (`ty_node` < 0: inferred from its initializer when `infer`)
fn chk_rb_set(mut c: ChkCtx, slot: i64, ty_node: i64, infer: bool) {
    let i = c.loc_rb[slot]
    c.rb_cls[i] = chk_rb_class(c.loc_flags[slot], c.loc_ty[slot], c.loc_tname[slot], c.loc_tnode[slot])
    c.rb_ity[i] = if ty_node >= 0 { chk_rt_of_type(mut c, ty_node) } else if infer { RT_INFER } else { RT_UNK }
    c.rb_ety[i] = if c.rb_cls[i] == RC_BYTES { RT_U8 } else { chk_rt_of_elem(mut c, ty_node) }
    c.rb_ref[i] = c.loc_refine[slot]
}

// RT_* of a declared type; RT_UNK unless it is certain
fn chk_rt_of_type(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return RT_UNK }
    let t = chk_unwrap_type_alias(mut c, ty)
    if g_n_kind[t] == NK_TY_REFINED { return chk_rt_of_type(mut c, g_n_i0[t]) }
    if g_n_kind[t] != NK_TY_PATH || ast_clen(t) > 0 { return RT_UNK }
    rp_sym_rt(g_n_sym1[t])
}

// RT_* of the elements of a declared `Vec[T]` / `[T; N]` type
fn chk_rt_of_elem(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return RT_UNK }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { return chk_rt_of_elem(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_rt_of_elem(mut c, g_n_i0[t]) }
    if k == NK_TY_ARRAY { return chk_rt_of_type(mut c, g_n_i0[t]) }
    if k == NK_TY_PATH && g_n_sym1[t] == SYM_VEC && ast_clen(t) > 0 { return chk_rt_of_type(mut c, ast_child(t, 0)) }
    if k == NK_TY_PATH && g_n_sym1[t] == SYM_BYTES { return RT_U8 }
    RT_UNK
}

// The same for `Vec[T].new()` and friends
fn chk_rt_of_init_elem(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL { return RT_UNK }
    let r: i64 = g_n_i0[e]
    if r < 0 || g_n_kind[r] != NK_INDEX { return RT_UNK }
    let b: i64 = g_n_i0[r]
    let x: i64 = g_n_i1[r]
    if b < 0 || g_n_kind[b] != NK_PATH || g_n_sym0[b] != SYM_VEC || x < 0 { return RT_UNK }
    if g_n_kind[x] == NK_TY_PATH { return chk_rt_of_type(mut c, x) }
    if g_n_kind[x] == NK_PATH && (sym_flags(g_n_sym0[x]) & SYMF_PRIM_ANY) != 0 { return rp_sym_rt(g_n_sym0[x]) }
    RT_UNK
}

// RT_* of `base[i]`; called right after `base` was checked
fn chk_rt_of_index(mut c: ChkCtx, base: i64, b_tn: i64, b_tnode: i64, field_ty: i64) -> i64 {
    if base < 0 || b_tnode >= 1 { return RT_UNK }
    if b_tn == SYM_BYTES { return RT_U8 }
    let k: i64 = g_n_kind[base]
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[base])
        if idx >= 0 { return if b_tn == SYM_VEC { c.rb_ety[c.loc_rb[idx]] } else { RT_UNK } }
        let d = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[base])
        if d >= 0 && (g_n_kind[d] == NK_CONST || g_n_kind[d] == NK_STATIC) {
            let sm = c.cur_mod
            c.cur_mod = c.res_mod
            let t = chk_rt_of_elem(mut c, g_n_i0[d])
            c.cur_mod = sm
            return t
        }
        return RT_UNK
    }
    if k == NK_FIELD_ACCESS { return chk_rt_of_elem(mut c, field_ty) }
    RT_UNK
}

// What a function returns, as far as the prover cares
fn chk_rt_of_ret(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return RT_OTHER }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return RT_REF }
    if k == NK_TY_NEVER { return RT_NEVER }
    if k == NK_TY_UNIT { return RT_OTHER }
    let t = chk_ty_from_type_node(mut c, ty)
    if t == TY_INT { return chk_rt_of_type(mut c, ty) }
    if t == TY_BOOL || t == TY_FLOAT || t == TY_STR || t == TY_SIMD || t == TY_UNIT { return RT_OTHER }
    RT_OPAQUE
}

fn chk_rp_ety(e: i64, t: i64) {
    g_rp_b[e] = (g_rp_b[e] & ((1 << RPB_ETY_SHIFT) - 1)) | ((t + 1) << RPB_ETY_SHIFT)
}

// Arguments of a builtin call: passed the way they are written
fn chk_rp_args(e: i64) {
    let n = ast_clen(e)
    var i: i64 = 0
    while i < n {
        let arg = ast_child(e, i)
        g_rp_a[arg] = 1 + g_n_i1[arg]
        i += 1
    }
}

fn loc_push_full(mut c: ChkCtx, sym: i64, flags: i64, prov: i64, cval: i64, ty: i64, tname: i64, tnode: i64, tup: i64, ity: i64, refine: i64) {
    loc_push_ty(mut c, sym, flags, prov, cval, ty, tname)
    let slot = c.loc_flags.len() - 1
    c.loc_tnode[slot] = tnode
    c.loc_tup[slot] = tup
    c.loc_ity[slot] = ity
    c.loc_refine[slot] = refine
    chk_rb_set(mut c, slot, -1, false)
}

fn loc_push(mut c: ChkCtx, sym: i64, flags: i64, prov: i64, cval: i64) {
    loc_push_ty(mut c, sym, flags, prov, cval, TY_ANY, 0)
}

fn loc_truncate(mut c: ChkCtx, mark: i64) {
    let cur = c.loc_flags.len()
    if cur <= mark { return }
    var i: i64 = cur - 1
    while i >= mark {
        if (c.loc_flags[i] & LF_REF) != 0 { c.active_ref_count -= 1 }
        let s: i64 = c.loc_sym[i]
        if s > 0 && s < c.sym_to_loc.len() { c.sym_to_loc[s] = c.loc_prev[i] }
        i -= 1
    }
    c.loc_sym.set_len(mark)
    c.loc_prev.set_len(mark)
    c.loc_flags.set_len(mark)
    c.loc_prov.set_len(mark)
    c.loc_borrow.set_len(mark)
    c.loc_decl_end.set_len(mark)
    c.loc_last_use.set_len(mark)
    c.loc_lu_from.set_len(mark)
    c.loc_lu.set_len(mark)
    c.loc_const.set_len(mark)
    c.loc_ty.set_len(mark)
    c.loc_tname.set_len(mark)
    c.loc_tnode.set_len(mark)
    c.loc_tup.set_len(mark)
    c.loc_ity.set_len(mark)
    c.loc_refine.set_len(mark)
    c.loc_velem.set_len(mark)
    c.loc_velem_tnode.set_len(mark)
    c.loc_velem_tup.set_len(mark)
    c.loc_ty_node.set_len(mark)
    c.loc_fn_node.set_len(mark)
    c.loc_cl_node.set_len(mark)
    c.loc_stmt_id.set_len(mark)
    c.loc_blk_depth.set_len(mark)
    c.loc_arena_src.set_len(mark)
    c.loc_decl_prov.set_len(mark)
    c.loc_own.set_len(mark)
    c.loc_own_e.set_len(mark)
    c.loc_own_for.set_len(mark)
    c.loc_stat.set_len(mark)
    c.loc_pat.set_len(mark)
    c.loc_body.set_len(mark)
    c.loc_own_uid.set_len(mark)
    c.loc_uid.set_len(mark)
    c.loc_rb.set_len(mark)
    i = 0
    while i < c.hole_loc.len() {
        if c.hole_loc[i] >= mark { chk_hole_clear(mut c, c.hole_loc[i], 0) } else { i += 1 }
    }
}

fn chk_pool_put(mut c: ChkCtx, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    let idx = c.str_pool.len()
    c.str_pool.push(s)
    0 - idx - 1
}

fn chk_pool_str(mut c: ChkCtx, id: i64) -> str {
    if id == 0 { return "" }
    if id > 0 { return c_sym_str(c, id) }
    c.str_pool.get(0 - id - 1)
}

fn chk_vec_elem_ty_from_type(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return TY_ANY }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return chk_vec_elem_ty_from_type(mut c, g_n_i1[ty]) }
    if k == NK_TY_PATH && g_n_sym1[ty] == SYM_VEC && ast_clen(ty) > 0 {
        return chk_ty_from_type_node(mut c, ast_child(ty, 0))
    }
    TY_ANY
}

// One of the values that `e` may have when it branches
fn chk_value_leaf(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return e }
    let k: i64 = g_n_kind[e]
    if k == NK_BLOCK && g_n_i0[e] >= 0 { return chk_value_leaf(mut c, g_n_i0[e]) }
    if k == NK_IF { return chk_value_leaf(mut c, if expr_always_exits(mut c, g_n_i1[e]) { g_n_i2[e] } else { g_n_i1[e] }) }
    if k == NK_MATCH { for i in 0..ast_clen(e) { if !expr_always_exits(mut c, g_n_i2[ast_child(e, i)]) { return chk_value_leaf(mut c, g_n_i2[ast_child(e, i)]) } } }
    e
}

fn chk_vec_elem_ty_from_init(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL { return TY_ANY }
    let r: i64 = g_n_i0[e]
    let ms: i64 = g_n_sym0[e]
    if ms != SYM_NEW && ms != SYM_WITH_CAPACITY && ms != SYM_ZEROED { return TY_ANY }
    if r >= 0 && g_n_kind[r] == NK_INDEX {
        let b: i64 = g_n_i0[r]
        let idx: i64 = g_n_i1[r]
        if b >= 0 && g_n_kind[b] == NK_PATH && g_n_sym0[b] == SYM_VEC && idx >= 0 {
            if g_n_kind[idx] >= NK_TY_PATH && g_n_kind[idx] <= NK_TY_REFINED {
                return chk_ty_from_type_node(mut c, idx)
            }
            if g_n_kind[idx] == NK_PATH {
                let fl = sym_flags(g_n_sym0[idx])
                if (fl & SYMF_PRIM_INT) != 0 { return TY_INT }
                if (fl & SYMF_PRIM_FLOAT) != 0 { return TY_FLOAT }
                if (fl & SYMF_PRIM_BOOL) != 0 { return TY_BOOL }
                if (fl & SYMF_PRIM_STR) != 0 { return TY_STR }
                return TY_NAMED
            }
        }
    }
    TY_ANY
}

fn chk_is_vec_init(e: i64) -> bool {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL { return false }
    let r: i64 = g_n_i0[e]
    let ms: i64 = g_n_sym0[e]
    if ms != SYM_NEW && ms != SYM_WITH_CAPACITY && ms != SYM_ZEROED { return false }
    if r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_VEC { return true }
    if r >= 0 && g_n_kind[r] == NK_INDEX {
        let b: i64 = g_n_i0[r]
        if b >= 0 && g_n_kind[b] == NK_PATH && g_n_sym0[b] == SYM_VEC { return true }
    }
    false
}

@inline
fn chk_is_ambient_builtin_sym(sym: i64) -> bool {
    sym == SYM_VEC || sym == SYM_BYTES || sym == SYM_STRVEC || sym == SYM_SB || sym == SYM_ARENA
}

fn chk_resolve_type_path_def(mut c: ChkCtx, ty: i64) -> i64 {
    if g_n_i3[ty] > 0 { return g_n_i3[ty] - 1 }
    let full_sym: i64 = g_n_sym0[ty]
    let last_sym: i64 = g_n_sym1[ty]
    let tmod: i64 = g_n_mod[ty]
    if full_sym != last_sym {
        let dot = sym_find_dot(full_sym)
        if dot > 0 {
            let target = mod_resolve_alias_sym(tmod, sym_prefix_lookup_ro(full_sym, dot))
            if target >= 0 { return c_resolve_member_sym(mut c, target, last_sym) }
        }
        return -1
    }
    c_resolve_local_sym(mut c, tmod, last_sym)
}

fn chk_unwrap_type_alias(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 || g_chk_has_alias == 0 { return ty }
    var cur = ty
    var depth: i64 = 0
    while cur >= 0 && depth < 8 && g_n_kind[cur] == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[cur]
        if (sym_flags(last_sym) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 { return cur }
        if chk_is_ambient_builtin_sym(last_sym) { return cur }
        let nid = chk_resolve_type_path_def(mut c, cur)
        if nid >= 0 && g_n_kind[nid] == NK_TYPE_ALIAS && g_n_i0[nid] >= 0 {
            cur = g_n_i0[nid]
            depth += 1
        } else {
            break
        }
    }
    cur
}

fn chk_ty_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return TY_ANY }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[t]
        let fl = sym_flags(last_sym)
        if (fl & SYMF_PRIM_INT) != 0 { return TY_INT }
        if (fl & SYMF_PRIM_FLOAT) != 0 { return TY_FLOAT }
        if (fl & SYMF_PRIM_BOOL) != 0 { return TY_BOOL }
        if (fl & SYMF_PRIM_STR) != 0 { return TY_STR }
        if (fl & SYMF_SIMD) != 0 { return TY_SIMD }
        if chk_is_ambient_builtin_sym(last_sym) || (fl & SYMF_MOD_OWNED_RT) != 0 ||
            last_sym == CS_SELF_UPPER || last_sym == CS_NAMED_STUB {
            return TY_NAMED
        }
        let nid = chk_resolve_type_path_def(mut c, t)
        if nid >= 0 {
            let nk: i64 = g_n_kind[nid]
            if nk == NK_STRUCT || nk == NK_ENUM || nk == NK_TRAIT { return TY_NAMED }
        }
        return TY_ANY
    }
    if k == NK_TY_REF { return chk_ty_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_ty_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_FN { return TY_FN }
    if k == NK_TY_SLICE || k == NK_TY_ARRAY { return TY_NAMED }
    if k == NK_TY_UNIT { return TY_UNIT }
    if k == NK_TY_TUPLE { return if ast_clen(t) > 0 { TY_NAMED } else { TY_UNIT } }
    TY_ANY
}

fn chk_fn_ret_ty_from_node(mut c: ChkCtx, ret_ty: i64) -> i64 {
    if ret_ty < 0 { return TY_UNIT }
    chk_ty_from_type_node(mut c, ret_ty)
}

fn chk_fn_is_unit_ret(mut c: ChkCtx, ret_ty: i64) -> bool {
    if ret_ty < 0 { return true }
    chk_ty_from_type_node(mut c, ret_ty) == TY_UNIT
}

fn chk_is_never_type_node(mut c: ChkCtx, ty: i64) -> bool {
    if ty < 0 { return false }
    if g_n_kind[ty] == NK_TY_NEVER { return true }
    let sm = c.cur_mod
    if g_n_mod[ty] >= 0 { c.cur_mod = g_n_mod[ty] }
    let t = chk_unwrap_type_alias(mut c, ty)
    c.cur_mod = sm
    t >= 0 && g_n_kind[t] == NK_TY_NEVER
}

fn chk_tname_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return 0 }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_PATH {
        let s: i64 = g_n_sym1[t]
        if s == CS_SELF_UPPER && c.cur_owner_sym > 0 { return c.cur_owner_sym }
        return s
    }
    if k == NK_TY_REF { return chk_tname_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_tname_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_SLICE || k == NK_TY_ARRAY { return SYM_VEC }
    0
}

fn chk_tnode_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return TNODE_NONE }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { return chk_tnode_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_tnode_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_TUPLE { return if ast_clen(t) > 0 { TNODE_TUPLE } else { TNODE_NONE } }
    if k == NK_TY_PATH {
        let last_sym: i64 = g_n_sym1[t]
        if last_sym == CS_SELF_UPPER && c.cur_owner_tnode != 0 { return c.cur_owner_tnode }
        if chk_is_ambient_builtin_sym(last_sym) { return 0 - last_sym - 100 }
        if (sym_flags(last_sym) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 { return TNODE_NONE }
        let nid = chk_resolve_type_path_def(mut c, t)
        if nid >= 0 && (g_n_kind[nid] == NK_STRUCT || g_n_kind[nid] == NK_ENUM) {
            return nid + 1
        }
    }
    TNODE_NONE
}

fn chk_ity_from_sym(sym: i64) -> i64 {
    if sym <= 0 { return ITY_NONE }
    if sym == CS_U8 { return ITY_U8 }
    if sym == CS_I8 { return ITY_I8 }
    if sym == CS_U16 { return ITY_U16 }
    if sym == CS_I16 { return ITY_I16 }
    if sym == CS_U32 { return ITY_U32 }
    if sym == CS_I32 { return ITY_I32 }
    if sym == CS_U64 || sym == CS_USIZE { return ITY_U64 }
    ITY_NONE
}

fn chk_ity_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return ITY_NONE }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { return chk_ity_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_ity_from_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_PATH { return chk_ity_from_sym(g_n_sym1[t]) }
    ITY_NONE
}

fn chk_ity_label(ity: i64) -> str {
    if ity == ITY_I8 { return "i8" }
    if ity == ITY_U8 { return "u8" }
    if ity == ITY_I16 { return "i16" }
    if ity == ITY_U16 { return "u16" }
    if ity == ITY_I32 { return "i32" }
    if ity == ITY_U32 { return "u32" }
    if ity == ITY_U64 { return "u64" }
    "i64"
}

@inline
fn chk_ity_is_unsigned(ity: i64) -> bool {
    ity == ITY_U8 || ity == ITY_U16 || ity == ITY_U32 || ity == ITY_U64
}

@inline
fn chk_ity_is_narrow(ity: i64) -> bool {
    ity >= ITY_I8 && ity <= ITY_U32
}

@inline
fn chk_ity_bits(ity: i64) -> i64 {
    if ity == ITY_I8 || ity == ITY_U8 { return 8 }
    if ity == ITY_I16 || ity == ITY_U16 { return 16 }
    if ity == ITY_I32 || ity == ITY_U32 { return 32 }
    64
}

@inline
fn chk_ity_narrow(v: i64, ity: i64) -> i64 {
    if ity == ITY_U8 { return v & 0xFF }
    if ity == ITY_U16 { return v & 0xFFFF }
    if ity == ITY_U32 { return v & 0xFFFFFFFF }
    if ity == ITY_I8 { return (v << 56) >> 56 }
    if ity == ITY_I16 { return (v << 48) >> 48 }
    if ity == ITY_I32 { return (v << 32) >> 32 }
    v
}

// Does value `v` (interpreted as `v_ity`, or untyped bare literal when `v_untyped != 0`)
// fit losslessly in integer type `dst_ity` without wrapping or sign flip?
fn chk_ity_val_fits(v: i64, v_ity: i64, v_untyped: i64, dst_ity: i64) -> bool {
    if dst_ity == ITY_U64 {
        if v_untyped != 0 || chk_ity_is_unsigned(v_ity) { return true }
        return v >= 0
    }
    if dst_ity == ITY_NONE {
        if v_ity == ITY_U64 { return v >= 0 }
        return true
    }
    if (v_untyped != 0 || v_ity == ITY_U64) && v < 0 { return false }
    if chk_ity_is_unsigned(dst_ity) && v < 0 { return false }
    v == chk_ity_narrow(v, dst_ity)
}

// Is casting `src_ity -> dst_ity` strictly value-preserving (injective and sign-preserving)?
fn chk_cast_is_widening(src_ity: i64, dst_ity: i64) -> bool {
    if src_ity == dst_ity { return true }
    let sb = chk_ity_bits(src_ity)
    let db = chk_ity_bits(dst_ity)
    let su = chk_ity_is_unsigned(src_ity)
    let du = chk_ity_is_unsigned(dst_ity)
    if su && db > sb { return true }
    if !su && !du && db > sb { return true }
    false
}

fn chk_refine_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return -1 }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REFINED { return t }
    if k == NK_TY_REF { return chk_refine_from_type_node(mut c, g_n_i1[t]) }
    -1
}

fn chk_tup_encode_elem(mut c: ChkCtx, ety: i64, etnode: i64, etup: i64, mut sb: StringBuilder) {
    if ety == TY_INT { sb.push_byte(105); return }
    if ety == TY_FLOAT { sb.push_byte(102); return }
    if ety == TY_BOOL { sb.push_byte(98); return }
    if ety == TY_STR { sb.push_byte(115); return }
    if ety == TY_FN { sb.push_str("fn"); return }
    if ety == TY_SIMD { sb.push_byte(118); return }
    if ety == TY_UNIT { sb.push_byte(117); return }
    if ety == TY_NAMED {
        if etup > 0 { sb.push_str(c_sym_str(c, etup)); return }
        if etnode != 0 {
            sb.push_byte(110)
            sb.push_i64(etnode)
            return
        }
        sb.push_str("n0")
        return
    }
    sb.push_byte(63)
}

fn chk_tup_from_type_node(mut c: ChkCtx, ty: i64) -> i64 {
    if ty < 0 { return 0 }
    let t = chk_unwrap_type_alias(mut c, ty)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { return chk_tup_from_type_node(mut c, g_n_i1[t]) }
    if k == NK_TY_REFINED { return chk_tup_from_type_node(mut c, g_n_i0[t]) }
    if k != NK_TY_TUPLE { return 0 }
    let n = ast_clen(t)
    if n == 0 { return 0 }
    var sb = StringBuilder.with_capacity(n * 4 + 2)
    sb.push_byte(40)
    var i: i64 = 0
    while i < n {
        if i > 0 { sb.push_byte(44) }
        let et = ast_child(t, i)
        chk_tup_encode_elem(mut c, chk_ty_from_type_node(mut c, et), chk_tnode_from_type_node(mut c, et), chk_tup_from_type_node(mut c, et), mut sb)
        i += 1
    }
    sb.push_byte(41)
    c_intern_local(mut c, sb.finish())
}

fn chk_tup_scan_elem_end(s: str, pos: i64, end_pos: i64) -> i64 {
    var i = pos
    var depth: i64 = 0
    while i < end_pos {
        let c = str.byte_at(s, i)
        if c == 40 { depth += 1 }
        else if c == 41 { depth -= 1 }
        else if c == 44 && depth == 0 { return i }
        i += 1
    }
    end_pos
}

fn chk_tup_elem_slice(ts: str, idx: i64) -> str {
    let n = str.len(ts)
    if n < 2 || idx < 0 || str.byte_at(ts, 0) != 40 || str.byte_at(ts, n - 1) != 41 { return "" }
    var p: i64 = 1
    let end_p = n - 1
    var cur: i64 = 0
    while p < end_p {
        let ep = chk_tup_scan_elem_end(ts, p, end_p)
        if cur == idx { return str.slice(ts, p, ep) }
        cur += 1
        p = ep + 1
    }
    ""
}

fn chk_tup_arity(ts: str) -> i64 {
    let n = str.len(ts)
    if n < 2 || str.byte_at(ts, 0) != 40 || str.byte_at(ts, n - 1) != 41 { return 0 }
    if n == 2 { return 0 }
    var p: i64 = 1
    let end_p = n - 1
    var cnt: i64 = 0
    while p < end_p {
        let ep = chk_tup_scan_elem_end(ts, p, end_p)
        cnt += 1
        p = ep + 1
    }
    cnt
}

fn chk_tnodes_same(a: i64, b: i64) -> bool {
    if a == b { return true }
    if a >= 1 && b >= 1 {
        let na = a - 1
        let nb = b - 1
        if g_n_kind[na] == g_n_kind[nb] && g_n_sym0[na] == g_n_sym0[nb] {
            let ma: i64 = g_n_mod[na]
            let mb: i64 = g_n_mod[nb]
            if ma >= 0 && mb >= 0 && ma != mb {
                let fa = g_mod_fpath.get(ma)
                let fb = g_mod_fpath.get(mb)
                if str.len(fa) > 0 && str.len(fb) > 0 {
                    if str.eq(fa, fb) { return true }
                    if str.ends_with(fa, str.concat("/", fb)) || str.ends_with(fb, str.concat("/", fa)) {
                        return true
                    }
                }
                let ha = g_mod_src_hash.get(ma)
                let hb = g_mod_src_hash.get(mb)
                if str.len(ha) > 0 && str.eq(ha, hb) { return true }
            }
        }
    }
    false
}

fn chk_tup_str_compat(a: str, b: str) -> bool {
    if str.eq(a, b) { return true }
    let na = str.len(a)
    let nb = str.len(b)
    if na < 2 || nb < 2 || str.byte_at(a, 0) != 40 || str.byte_at(b, 0) != 40 { return true }
    var pa: i64 = 1
    var pb: i64 = 1
    let ea = na - 1
    let eb = nb - 1
    while pa < ea && pb < eb {
        let ena = chk_tup_scan_elem_end(a, pa, ea)
        let enb = chk_tup_scan_elem_end(b, pb, eb)
        let ta = str.slice(a, pa, ena)
        let tb = str.slice(b, pb, enb)
        if !str.eq(ta, "?") && !str.eq(tb, "?") && !str.eq(ta, tb) {
            let ca = if str.len(ta) > 0 { str.byte_at(ta, 0) } else { 0 }
            let cb = if str.len(tb) > 0 { str.byte_at(tb, 0) } else { 0 }
            if ca == 40 && cb == 40 {
                if !chk_tup_str_compat(ta, tb) { return false }
            } else if ca == 40 {
                if !str.eq(tb, "n0") { return false }
            } else if cb == 40 {
                if !str.eq(ta, "n0") { return false }
            } else if ca == 110 && cb == 110 {
                if !str.eq(ta, "n0") && !str.eq(tb, "n0") {
                    let tna = chk_tup_elem_tnode(ta)
                    let tnb = chk_tup_elem_tnode(tb)
                    if !chk_tnodes_same(tna, tnb) { return false }
                }
            } else {
                return false
            }
        }
        pa = ena + 1
        pb = enb + 1
    }
    pa >= ea && pb >= eb
}

@inline
fn chk_tup_compat(mut c: ChkCtx, exp_tup: i64, act_tup: i64) -> bool {
    if exp_tup == 0 || act_tup == 0 || exp_tup == act_tup { return true }
    chk_tup_str_compat(c_sym_str(c, exp_tup), c_sym_str(c, act_tup))
}

fn chk_tup_elem_ty(tok: str) -> i64 {
    let n = str.len(tok)
    if n == 0 { return TY_ANY }
    let c = str.byte_at(tok, 0)
    if c == 105 && n == 1 { return TY_INT }
    if c == 102 && n == 1 { return TY_FLOAT }
    if c == 98 && n == 1 { return TY_BOOL }
    if c == 115 && n == 1 { return TY_STR }
    if c == 118 && n == 1 { return TY_SIMD }
    if c == 117 && n == 1 { return TY_UNIT }
    if c == 102 && str.eq(tok, "fn") { return TY_FN }
    if c == 40 || c == 110 { return TY_NAMED }
    TY_ANY
}

fn chk_tup_elem_tnode(tok: str) -> i64 {
    let n = str.len(tok)
    if n == 0 { return TNODE_NONE }
    let c = str.byte_at(tok, 0)
    if c == 40 { return TNODE_TUPLE }
    if c == 110 && n > 1 { return str.parse_i64_or(str.slice(tok, 1, n), 0) }
    TNODE_NONE
}

fn chk_tup_elem_tup(mut c: ChkCtx, tok: str) -> i64 {
    if str.len(tok) >= 2 && str.byte_at(tok, 0) == 40 { return c_intern_local(mut c, tok) }
    0
}

fn chk_tup_elem_tname(tok: str) -> i64 {
    let tn = chk_tup_elem_tnode(tok)
    if tn >= 1 { return g_n_sym0[tn - 1] }
    if tn <= -101 { return 0 - tn - 100 }
    0
}

fn chk_tup_tok_label(tok: str) -> str {
    let n = str.len(tok)
    if n == 0 || str.eq(tok, "?") { return "unknown" }
    let c = str.byte_at(tok, 0)
    if c == 105 && n == 1 { return "i64" }
    if c == 102 && n == 1 { return "f64" }
    if c == 98 && n == 1 { return "bool" }
    if c == 115 && n == 1 { return "str" }
    if c == 118 && n == 1 { return "simd" }
    if c == 117 && n == 1 { return "()" }
    if str.eq(tok, "fn") { return "fn" }
    if c == 40 { return chk_tup_str_label(tok) }
    if c == 110 && n > 1 {
        let tn = str.parse_i64_or(str.slice(tok, 1, n), 0)
        if tn >= 1 { return sym_str(g_n_sym0[tn - 1]) }
        if tn <= -101 { return sym_str(0 - tn - 100) }
        return "struct/container"
    }
    "unknown"
}

fn chk_tup_str_label(s: str) -> str {
    let n = str.len(s)
    if n < 2 || str.byte_at(s, 0) != 40 || str.byte_at(s, n - 1) != 41 { return "tuple" }
    var sb = StringBuilder.with_capacity(n * 4)
    sb.push_byte(40)
    var p: i64 = 1
    let end_p = n - 1
    var first = true
    while p < end_p {
        let ep = chk_tup_scan_elem_end(s, p, end_p)
        if !first { sb.push_str(", ") }
        first = false
        sb.push_str(chk_tup_tok_label(str.slice(s, p, ep)))
        p = ep + 1
    }
    sb.push_byte(41)
    sb.finish()
}

fn chk_tup_label(mut c: ChkCtx, tup_sig: i64) -> str {
    if tup_sig <= 0 { return "tuple" }
    chk_tup_str_label(c_sym_str(c, tup_sig))
}

fn chk_ty_label(t: i64) -> str {
    if t == TY_INT { return "i64" }
    if t == TY_FLOAT { return "f64" }
    if t == TY_BOOL { return "bool" }
    if t == TY_STR { return "str" }
    if t == TY_FN { return "fn" }
    if t == TY_NAMED { return "struct/container" }
    if t == TY_SIMD { return "simd" }
    if t == TY_UNIT { return "()" }
    "unknown"
}

fn chk_type_label_full(mut c: ChkCtx, ty: i64, tnode: i64, tup: i64) -> str {
    if ty == TY_NAMED {
        if tup > 0 { return chk_tup_label(mut c, tup) }
        if tnode >= 1 { return c_sym_str(c, g_n_sym0[tnode - 1]) }
        if tnode <= -101 { return c_sym_str(c, 0 - tnode - 100) }
        if tnode == TNODE_TUPLE { return "tuple" }
    }
    chk_ty_label(ty)
}

@inline
fn chk_is_std_mod(mid: i64) -> bool {
    mid >= 0 && mid < g_mod_is_std.len() && g_mod_is_std[mid] != 0
}

fn check_type_node(mut c: ChkCtx, ty: i64) {
    if ty < 0 { return }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_PATH {
        let cl = ast_clen(ty)
        var i: i64 = 0
        while i < cl { check_type_node(mut c, ast_child(ty, i)); i += 1 }
        let full_sym: i64 = g_n_sym0[ty]
        let last_sym: i64 = g_n_sym1[ty]
        var dep_decl: i64 = -1
        if full_sym == last_sym {
            let tname = c_sym_str(c, last_sym)
            if str.eq(tname, "i128") || str.eq(tname, "u128") || str.eq(tname, "f16") {
                c_diag_error(mut c,
                    "post_v05_scalar_type",
                    str.concat("primitive type `", str.concat(tname, "` is post-v0.5 and is never silently degraded to 64-bit")),
                    g_n_start[ty], g_n_end[ty],
                    "use i64/u64 (bits.mul_u128_hi for 128-bit intermediate math) and math.f16_to_f32/f32_to_f16 for half precision")
            }
        }
        if full_sym != last_sym {
            let full = c_sym_str(c, full_sym)
            let dot = str.find(full, ".")
            if dot > 0 {
                let alias = str.slice(full, 0, dot)
                let tmod = mod_resolve_alias(c.cur_mod, alias)
                let st: i64 = g_n_start[ty]
                let en: i64 = g_n_end[ty]
                if tmod < 0 {
                    c_diag_error(mut c, 
                        "undefined_type",
                        str.concat("unknown module `", str.concat(alias, str.concat("` in type `", str.concat(full, "`")))),
                        st, en,
                        "import the module with `use`"
                    )
                } else {
                    let sym = c_resolve_member_sym(mut c, tmod, last_sym)
                    dep_decl = sym
                    if sym < 0 {
                        c_diag_error(mut c, 
                            "unknown_module_item",
                            str.concat("module `", str.concat(g_mod_key.get(tmod), str.concat("` has no type `", str.concat(c_sym_str(c, last_sym), "`")))),
                            st, en,
                            chk_suggest_mod_type(c, tmod, c_sym_str(c, last_sym))
                        )
                    } else if tmod != c.cur_mod && c.res_pub == 0 {
                        c_diag_error(mut c, 
                            "private_item",
                            str.concat("type `", str.concat(c_sym_str(c, last_sym), str.concat("` in module `", str.concat(g_mod_key.get(tmod), "` is private")))),
                            st, en, "mark it `pub` to access from another module"
                        )
                    }
                }
            }
        } else if (sym_flags(last_sym) & SYMF_MOD_OWNED_RT) != 0 {
            let tmod_ty: i64 = g_n_mod[ty]
            if c_resolve_local_sym(mut c, c.cur_mod, last_sym) < 0 &&
                !(tmod_ty >= 0 && tmod_ty != c.cur_mod && c_resolve_local_sym(mut c, tmod_ty, last_sym) >= 0)
            {
                c_diag_error(mut c, 
                    "undefined_type",
                    str.concat("type `", str.concat(c_sym_str(c, last_sym), "` is not in scope")),
                    g_n_start[ty], g_n_end[ty],
                    "import it from its `std.*` module with `use`"
                )
            }
        }
        if dep_decl < 0 && full_sym == last_sym && last_sym > 0 {
            let dyn_tr = mono_dyn_trait_node(last_sym)
            if dyn_tr >= 0 {
                dep_decl = dyn_tr
            } else if (sym_flags(last_sym) & (SYMF_PRIM_ANY | SYMF_SIMD)) == 0 {
                dep_decl = c_resolve_local_sym(mut c, c.cur_mod, last_sym)
            }
        }
        if dep_decl >= 0 {
            chk_warn_deprecated(mut c, dep_decl, ty, c_sym_str(c, last_sym))
        }
        return
    }
    if k == NK_TY_REF { check_type_node(mut c, g_n_i1[ty]); return }
    if k == NK_TY_REFINED {
        let base_ty: i64 = g_n_i0[ty]
        let pred: i64 = g_n_i1[ty]
        let bsym: i64 = g_n_sym0[ty]
        check_type_node(mut c, base_ty)
        if pred >= 0 {
            let mark = c.loc_flags.len()
            let saved_tail = c.checking_tail
            c.checking_tail = 0
            loc_push_full(mut c, 
                bsym, 0, 0, 0,
                chk_ty_from_type_node(mut c, base_ty),
                chk_tname_from_type_node(mut c, base_ty),
                chk_tnode_from_type_node(mut c, base_ty),
                chk_tup_from_type_node(mut c, base_ty),
                chk_ity_from_type_node(mut c, base_ty),
                -1
            )
            let pty = check_expr(mut c, pred, false)
            c.checking_tail = saved_tail
            loc_truncate(mut c, mark)
            if pty != TY_ANY && pty != TY_BOOL {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("refinement predicate must be `bool`, found `", str.concat(chk_ty_label(pty), "`")),
                    g_n_start[pred], g_n_end[pred], ""
                )
            }
        }
        return
    }
    if k == NK_TY_SLICE || k == NK_TY_ARRAY { check_type_node(mut c, g_n_i0[ty]); return }
    if k == NK_TY_TUPLE {
        var i: i64 = 0
        while i < ast_clen(ty) { check_type_node(mut c, ast_child(ty, i)); i += 1 }
        return
    }
    if k == NK_TY_FN {
        var i: i64 = 0
        while i < ast_clen(ty) { check_type_node(mut c, ast_child(ty, i)); i += 1 }
        check_type_node(mut c, g_n_i0[ty])
        return
    }
}

fn chk_resolve_struct_node(mut c: ChkCtx, tsym: i64) -> i64 {
    if tsym <= 0 { return -1 }
    if tsym == CS_SELF_UPPER && c.cur_owner_tnode >= 1 && g_n_kind[c.cur_owner_tnode - 1] == NK_STRUCT {
        return c.cur_owner_tnode - 1
    }
    let sym = c_resolve_local_sym(mut c, c.cur_mod, tsym)
    if sym >= 0 && g_n_kind[sym] == NK_STRUCT { return sym }
    if sym >= 0 && g_n_kind[sym] == NK_TYPE_ALIAS && g_n_i0[sym] >= 0 {
        let tn = chk_tnode_from_type_node(mut c, g_n_i0[sym])
        if tn >= 1 && g_n_kind[tn - 1] == NK_STRUCT { return tn - 1 }
    }
    // Handle module-qualified struct name `mod.Struct` if ever present
    let s = c_sym_str(c, tsym)
    let dot = str.find(s, ".")
    if dot > 0 {
        let alias = str.slice(s, 0, dot)
        let sname = str.slice(s, dot + 1, str.len(s))
        let tmod = mod_resolve_alias(c.cur_mod, alias)
        if tmod >= 0 {
            let ms = c_resolve_member(mut c, tmod, sname)
            if ms >= 0 && g_n_kind[ms] == NK_STRUCT { return ms }
        }
    }
    -1
}

fn chk_resolve_struct_lit(mut c: ChkCtx, e: i64) -> i64 {
    let ssym: i64 = g_n_sym0[e]
    let ms: i64 = g_n_sym1[e]
    if ms > 0 {
        let tmod = mod_resolve_alias_sym(c.cur_mod, ms)
        if tmod >= 0 {
            let nid = c_resolve_member_sym(mut c, tmod, ssym)
            if nid >= 0 && g_n_kind[nid] == NK_STRUCT { return nid }
        }
        return -1
    }
    chk_resolve_struct_node(mut c, ssym)
}

fn chk_resolve_enum_node(mut c: ChkCtx, tsym: i64) -> i64 {
    if tsym <= 0 { return -1 }
    if tsym == CS_SELF_UPPER && c.cur_owner_tnode >= 1 && g_n_kind[c.cur_owner_tnode - 1] == NK_ENUM {
        return c.cur_owner_tnode - 1
    }
    let sym = c_resolve_local_sym(mut c, c.cur_mod, tsym)
    if sym >= 0 && g_n_kind[sym] == NK_ENUM { return sym }
    if sym >= 0 && g_n_kind[sym] == NK_TYPE_ALIAS && g_n_i0[sym] >= 0 {
        let tn = chk_tnode_from_type_node(mut c, g_n_i0[sym])
        if tn >= 1 && g_n_kind[tn - 1] == NK_ENUM { return tn - 1 }
    }
    -1
}

fn chk_find_enum_variant(en_node: i64, vsym: i64) -> i64 {
    if en_node < 0 || g_n_kind[en_node] != NK_ENUM || vsym <= 0 { return -1 }
    let n = ast_clen(en_node)
    var i: i64 = 0
    while i < n {
        let v = ast_child(en_node, i)
        if g_n_kind[v] == NK_VARIANT && g_n_sym0[v] == vsym { return v }
        i += 1
    }
    -1
}

@inline
fn chk_is_var_ambig(mid: i64, vsym: i64) -> bool {
    g_var_ambig.contains((mid << 32) | (vsym & 0xFFFFFFFF))
}

fn chk_find_struct_field(snode: i64, fsym: i64) -> i64 {
    if snode < 0 || (g_n_kind[snode] != NK_STRUCT && g_n_kind[snode] != NK_VARIANT) { return -1 }
    let n = ast_clen(snode)
    var i: i64 = 0
    while i < n {
        let f = ast_child(snode, i)
        if g_n_kind[f] == NK_FIELD && g_n_sym0[f] == fsym { return f }
        i += 1
    }
    -1
}

fn chk_impl_method_by_tnode(tnode: i64, msym: i64) -> i64 {
    if tnode < 1 || msym <= 0 { return -1 }
    let owner = tnode - 1
    let pair = sym_concat_dot_ro(g_n_sym0[owner], msym)
    g_impl_fn.get_or((g_n_mod[owner] << 32) | (pair & 0xFFFFFFFF), -1)
}

fn chk_impl_method(mut c: ChkCtx, tsym: i64, msym: i64) -> i64 {
    var owner = chk_resolve_struct_node(mut c, tsym)
    if owner < 0 { owner = chk_resolve_enum_node(mut c, tsym) }
    if owner < 0 { return -1 }
    let pair = sym_concat_dot_ro(g_n_sym0[owner], msym)
    g_impl_fn.get_or((g_n_mod[owner] << 32) | (pair & 0xFFFFFFFF), -1)
}

fn chk_op_method_sym(op: i64) -> i64 {
    if op == BOP_ADD { return SYM_ADD }
    if op == BOP_SUB { return SYM_SUB }
    if op == BOP_MUL { return SYM_MUL }
    if op == BOP_DIV { return SYM_DIV }
    if op == BOP_MOD { return SYM_REM }
    if op == BOP_BITAND { return SYM_BITAND }
    if op == BOP_BITOR { return SYM_BITOR }
    if op == BOP_BITXOR { return SYM_BITXOR }
    if op == BOP_SHL { return SYM_SHL }
    if op == BOP_SHR { return SYM_SHR }
    if op == BOP_EQ || op == BOP_NE { return SYM_EQ }
    if op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE { return SYM_CMP }
    0
}

fn chk_is_lossless_conv(dst_sym: i64, src_ty: i64, src_ity: i64) -> bool {
    let ds = sym_str(dst_sym)
    if src_ty == TY_FLOAT {
        return str.eq(ds, "f64") || str.eq(ds, "f32")
    }
    if src_ty != TY_INT { return true }
    if str.eq(ds, "f64") {
        // i8/i16/i32/u8/u16/u32 are lossless into f64 (53-bit significand)
        return src_ity == ITY_I8 || src_ity == ITY_I16 || src_ity == ITY_I32 ||
            src_ity == ITY_U8 || src_ity == ITY_U16 || src_ity == ITY_U32 || src_ity == ITY_NONE
    }
    if str.eq(ds, "f32") {
        return src_ity == ITY_I8 || src_ity == ITY_I16 || src_ity == ITY_U8 || src_ity == ITY_U16
    }
    if src_ity == ITY_NONE {
        // Plain i64 integer literal or i64 local
        return str.eq(ds, "i64") || str.eq(ds, "isize")
    }
    if src_ity == ITY_I8 { return str.eq(ds, "i8") || str.eq(ds, "i16") || str.eq(ds, "i32") || str.eq(ds, "i64") || str.eq(ds, "isize") }
    if src_ity == ITY_I16 { return str.eq(ds, "i16") || str.eq(ds, "i32") || str.eq(ds, "i64") || str.eq(ds, "isize") }
    if src_ity == ITY_I32 { return str.eq(ds, "i32") || str.eq(ds, "i64") || str.eq(ds, "isize") }
    if src_ity == ITY_U8 { return str.eq(ds, "u8") || str.eq(ds, "u16") || str.eq(ds, "u32") || str.eq(ds, "u64") || str.eq(ds, "usize") || str.eq(ds, "i16") || str.eq(ds, "i32") || str.eq(ds, "i64") || str.eq(ds, "isize") }
    if src_ity == ITY_U16 { return str.eq(ds, "u16") || str.eq(ds, "u32") || str.eq(ds, "u64") || str.eq(ds, "usize") || str.eq(ds, "i32") || str.eq(ds, "i64") || str.eq(ds, "isize") }
    if src_ity == ITY_U32 { return str.eq(ds, "u32") || str.eq(ds, "u64") || str.eq(ds, "usize") || str.eq(ds, "i64") || str.eq(ds, "isize") }
    if src_ity == ITY_U64 { return str.eq(ds, "u64") || str.eq(ds, "usize") }
    true
}

fn chk_simd_method_ret_tname(rt_rec: i64, msym: i64) -> i64 {
    if msym == CS_TO_F32X4 || msym == CS_AS_F32X4 { return SYM_F32X4 }
    if msym == CS_TO_F32X8 || msym == CS_AS_F32X8 { return SYM_F32X8 }
    if msym == CS_TO_F32X16 || msym == CS_AS_F32X16 { return SYM_F32X16 }
    if msym == CS_TO_I32X4 || msym == CS_AS_I32X4 { return SYM_I32X4 }
    if msym == CS_TO_I32X8 || msym == CS_AS_I32X8 { return SYM_I32X8 }
    if msym == CS_TO_I32X16 { return SYM_I32X16 }
    if msym == CS_AS_U8X16 { return SYM_U8X16 }
    if msym == CS_AS_U8X32 { return SYM_U8X32 }
    if msym == CS_DOT_I8_VEC || msym == CS_DOT_U8_I8_VEC { return SYM_I32X8 }
    if msym == CS_DOT_I8_VEC16 || msym == CS_DOT_U8_I8_VEC16 { return SYM_I32X16 }
    if msym == CS_CONCAT {
        if rt_rec == SYM_U8X16 { return SYM_U8X32 }
        if rt_rec == SYM_F32X8 { return SYM_F32X16 }
    }
    if msym != SYM_STORE && msym != SYM_STORE_VEC && msym != CS_REDUCE_ADD &&
       msym != CS_REDUCE_MIN && msym != CS_REDUCE_MAX && msym != CS_LANE &&
       msym != CS_DOT_I8 && msym != CS_DOT_U8_I8 && msym != CS_SUM_I8 &&
       msym != CS_ANY && msym != CS_ALL_L && msym != CS_NONE &&
       msym != CS_BITMASK && msym != CS_MOVEMASK && msym != CS_COUNT_ONES &&
       msym != CS_FIRST_SET
    {
        return rt_rec
    }
    0
}

fn chk_method_ret_tname(mut c: ChkCtx, r: i64, msym: i64, r_tn: i64) -> i64 {
    if r >= 0 && g_n_kind[r] == NK_FIELD_ACCESS {
        let base = g_n_i0[r]
        if base >= 0 && g_n_kind[base] == NK_PATH && loc_find_sym(mut c, g_n_sym0[base]) < 0 {
            let mid = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[base])
            if mid >= 0 && mid == g_chk_mod_std_ui {
                let pair = sym_concat_dot_ro(g_n_sym0[r], msym)
                let method = g_impl_fn.get_or((mid << 32) | (pair & 0xFFFFFFFF), -1)
                if method >= 0 { return chk_tname_from_type_node(mut c, g_n_i1[method]) }
            }
        }
    }
    if r >= 0 && g_n_kind[r] == NK_PATH {
        let rsym: i64 = g_n_sym0[r]
        let rfl = sym_flags(rsym)
        if (rfl & SYMF_SIMD) != 0 { return rsym }
        if (rfl & SYMF_UI_CTOR_SELF) != 0 { return rsym }
        if loc_find_sym(mut c, rsym) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, rsym)
            if tmod >= 0 {
                let sym = c_resolve_member_sym(mut c, tmod, msym)
                if sym >= 0 && g_n_kind[sym] == NK_FN {
                    return chk_tname_from_type_node(mut c, g_n_i1[sym])
                }
            } else {
                let method = chk_impl_method(mut c, rsym, msym)
                if method >= 0 { return chk_tname_from_type_node(mut c, g_n_i1[method]) }
            }
        }
    }
    if r_tn > 0 {
        if msym == CS_WINDOW_L && r_tn == SYM_APP { return SYM_WINDOW }
        if msym == CS_ROUTER_L && r_tn == SYM_ROUTE_CTX { return SYM_ROUTER }
        if msym == SYM_OUTLET && r_tn == SYM_ROUTE_CTX { return SYM_UINODE }
        if msym == SYM_RENDER_VIEW && r_tn == SYM_ROUTER { return SYM_UINODE }
        if r_tn == SYM_STYLE || r_tn == SYM_COLOR || r_tn == SYM_ROUTE { return r_tn }
        if (sym_flags(r_tn) & SYMF_SIMD) != 0 {
            return chk_simd_method_ret_tname(r_tn, msym)
        }
    }
    0
}

fn chk_method_ret_ty(mut c: ChkCtx, r: i64, msym: i64, recv_ty: i64, r_tn: i64, mod_fn_node: i64) -> i64 {
    if r >= 0 && g_n_kind[r] == NK_PATH {
        let rsym: i64 = g_n_sym0[r]
        if (sym_flags(rsym) & SYMF_SIMD) != 0 && (sym_flags(msym) & SYMF_SIMD_LOAD_MTH) != 0 {
            return TY_SIMD
        }
        if mod_fn_node >= 0 {
            return chk_fn_ret_ty_from_node(mut c, g_n_i1[mod_fn_node])
        }
    }
    if r_tn == SYM_ROUTE_CTX {
        let rt = g_rctx_mth_ty.get_or(msym, -1)
        if rt >= 0 { return rt }
    } else if r_tn == SYM_ROUTER {
        let rt = g_rtr_mth_ty.get_or(msym, -1)
        if rt >= 0 { return rt }
    }
    let mfl = sym_flags(msym)
    if recv_ty == TY_STR && (mfl & SYMF_STR_OWNED_MTH) != 0 { return TY_STR }
    if recv_ty == TY_STR && str.eq(c_sym_str(c, msym), "is_match") { return TY_BOOL }
    if recv_ty == TY_SIMD {
        if msym == CS_ANY || msym == CS_ALL_L || msym == CS_NONE { return TY_BOOL }
        if msym == CS_BITMASK || msym == CS_MOVEMASK || msym == CS_COUNT_ONES ||
           msym == CS_FIRST_SET || msym == CS_DOT_I8 || msym == CS_DOT_U8_I8 || msym == CS_SUM_I8 { return TY_INT }
        if msym == SYM_STORE || msym == SYM_STORE_VEC { return TY_UNIT }
        if msym == CS_REDUCE_ADD || msym == CS_REDUCE_MIN || msym == CS_REDUCE_MAX ||
           msym == CS_LANE { return TY_ANY }
        return TY_SIMD
    }
    if r_tn == SYM_VEC {
        if msym == SYM_PUSH || msym == SYM_CLEAR || msym == SYM_SET_LEN || msym == SYM_TRUNCATE { return TY_UNIT }
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "reserve") || str.eq(mn, "sort") || str.eq(mn, "reverse") { return TY_UNIT }
    } else if r_tn == SYM_STRVEC {
        if msym == SYM_PUSH || msym == SYM_CLEAR { return TY_UNIT }
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "set") || str.eq(mn, "sort") || str.eq(mn, "reserve") { return TY_UNIT }
    } else if r_tn == SYM_SB {
        if msym == SYM_CLEAR { return TY_UNIT }
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "reserve") || str.eq(mn, "push_bytes_slice") || str.eq(mn, "push_str") ||
           str.eq(mn, "push_slice") || str.eq(mn, "push_byte") || str.eq(mn, "push_i64") ||
           str.eq(mn, "push_u64") || str.eq(mn, "push_f64") { return TY_UNIT }
    } else if r_tn == SYM_BYTES {
        if msym == SYM_PUSH || msym == SYM_CLEAR || msym == SYM_TRUNCATE { return TY_UNIT }
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "push_byte") || str.eq(mn, "push_str") || str.eq(mn, "push_bytes") ||
           str.eq(mn, "push_bytes_slice") || str.eq(mn, "push_u16_le") || str.eq(mn, "push_u16_be") ||
           str.eq(mn, "push_u24_be") || str.eq(mn, "push_u32_le") || str.eq(mn, "push_u32_be") ||
           str.eq(mn, "push_u64_le") || str.eq(mn, "push_u64_be") || str.eq(mn, "write_u16_le") ||
           str.eq(mn, "write_u16_be") || str.eq(mn, "write_u32_le") || str.eq(mn, "write_u32_be") ||
           str.eq(mn, "write_u64_le") || str.eq(mn, "write_u64_be") || str.eq(mn, "write_f32_le") ||
           str.eq(mn, "write_f64_le") || str.eq(mn, "shift_front") || str.eq(mn, "fill") ||
           str.eq(mn, "reserve") || str.eq(mn, "copy_from") { return TY_UNIT }
    }
    if (mfl & SYMF_MTH_RET_INT) != 0 { return TY_INT }
    if msym == SYM_STATUS {
        if r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_RESPONSE { return TY_NAMED }
        return TY_INT
    }
    if msym == SYM_FIND && (recv_ty == TY_STR || (r >= 0 && g_n_kind[r] == NK_PATH && g_n_sym0[r] == SYM_STR)) {
        return TY_INT
    }
    if (mfl & SYMF_MTH_RET_BOOL) != 0 { return TY_BOOL }
    if (mfl & SYMF_MTH_RET_STR) != 0 { return TY_STR }
    if (msym == SYM_QUERY || msym == SYM_QUERY_OR) && (r_tn == SYM_REQUEST || r_tn == SYM_ROUTER) {
        return TY_STR
    }
    if (mfl & SYMF_MTH_RET_FLOAT) != 0 { return TY_FLOAT }
    TY_ANY
}

// Standalone inference (only used for Pass 1 const/static initializers & field-assign target)
fn chk_infer_expr_tname(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_STRUCT_LIT { return g_n_sym0[e] }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 { return c.loc_tname[idx] }
        return 0
    }
    if k == NK_IF {
        let tb: i64 = g_n_i1[e]
        if tb >= 0 && g_n_i0[tb] >= 0 { return chk_infer_expr_tname(mut c, g_n_i0[tb]) }
        return 0
    }
    if k == NK_BLOCK {
        let t: i64 = g_n_i0[e]
        if t >= 0 { return chk_infer_expr_tname(mut c, t) }
        return 0
    }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return chk_infer_expr_tname(mut c, g_n_i1[e])
    }
    if k == NK_FIELD_ACCESS {
        let base_tn = chk_infer_expr_tname(mut c, g_n_i0[e])
        if base_tn > 0 {
            let snode = chk_resolve_struct_node(mut c, base_tn)
            let fnode = chk_find_struct_field(snode, g_n_sym0[e])
            if fnode >= 0 { return chk_tname_from_type_node(mut c, g_n_i0[fnode]) }
        }
        return 0
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if sym >= 0 && g_n_kind[sym] == NK_FN {
                return chk_tname_from_type_node(mut c, g_n_i1[sym])
            }
        }
        return 0
    }
    if k == NK_BINARY {
        let lt = chk_infer_expr_tname(mut c, g_n_i1[e])
        if (sym_flags(lt) & SYMF_SIMD) != 0 { return lt }
        return chk_infer_expr_tname(mut c, g_n_i2[e])
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        return chk_method_ret_tname(mut c, r, msym, chk_infer_expr_tname(mut c, r))
    }
    0
}

fn chk_infer_expr_ty(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return TY_ANY }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_CHAR || k == NK_LIT_BYTE { return TY_INT }
    if k == NK_LIT_FLOAT { return TY_FLOAT }
    if k == NK_LIT_BOOL || k == NK_IS { return TY_BOOL }
    if k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_TAGSTR || k == NK_INTERP_STR { return TY_STR }
    if k == NK_VIEW { return if g_n_i0[e] == VIEW_UI { TY_NAMED } else { TY_STR } }
    if k == NK_CLOSURE { return TY_FN }
    if k == NK_TUPLE { return if ast_clen(e) > 0 { TY_NAMED } else { TY_UNIT } }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_LIT_BSTR || k == NK_LIT_BYTES { return TY_NAMED }
    if k == NK_CAST { return chk_ty_from_type_node(mut c, g_n_i1[e]) }
    if k == NK_PATH {
        let nsym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, nsym)
        if idx >= 0 { return c.loc_ty[idx] }
        let sym = c_resolve_local_sym(mut c, c.cur_mod, nsym)
        if sym >= 0 {
            let sk: i64 = g_n_kind[sym]
            if sk == NK_FN {
                if (g_n_i0[sym] & FN_HAS_REQ) != 0 { c.out_req_unproved.push(sym) }
                return TY_FN
            }
            if sk == NK_CONST || sk == NK_STATIC {
                return g_global_ty.get_or((c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF), TY_ANY)
            }
        }
        return TY_ANY
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        let it = chk_infer_expr_ty(mut c, g_n_i1[e])
        if op == UOP_NOT { return TY_BOOL }
        if op == UOP_BITNOT { return if it == TY_SIMD { TY_SIMD } else { TY_INT } }
        return it
    }
    if k == NK_FIELD_ACCESS {
        let base_tn = chk_infer_expr_tname(mut c, g_n_i0[e])
        if base_tn > 0 {
            let snode = chk_resolve_struct_node(mut c, base_tn)
            let fnode = chk_find_struct_field(snode, g_n_sym0[e])
            if fnode >= 0 { return chk_ty_from_type_node(mut c, g_n_i0[fnode]) }
        }
        return TY_ANY
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op == BOP_COALESCE { return chk_infer_expr_ty(mut c, g_n_i1[e]) }
        if op >= BOP_EQ && op <= BOP_OR { return TY_BOOL }
        let lt = chk_infer_expr_ty(mut c, g_n_i1[e])
        let rt = chk_infer_expr_ty(mut c, g_n_i2[e])
        if lt == TY_SIMD || rt == TY_SIMD { return TY_SIMD }
        if op == BOP_ADD && lt == TY_STR && rt == TY_STR { return TY_STR }
        if lt == TY_FLOAT || rt == TY_FLOAT { return TY_FLOAT }
        if lt == TY_INT && rt == TY_INT { return TY_INT }
        return TY_ANY
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let csym: i64 = g_n_sym0[cal]
            if csym == SYM_SIZEOF || csym == SYM_ALIGNOF { return TY_INT }
            let sym = c_resolve_local_sym(mut c, c.cur_mod, csym)
            if sym >= 0 && g_n_kind[sym] == NK_FN {
                return chk_fn_ret_ty_from_node(mut c, g_n_i1[sym])
            }
        }
        return TY_ANY
    }
    if k == NK_METHOD_CALL {
        let r: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        var mod_fn_node: i64 = -1
        if r >= 0 && g_n_kind[r] == NK_PATH && loc_find_sym(mut c, g_n_sym0[r]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[r])
            if tmod >= 0 {
                let sym = c_resolve_member_sym(mut c, tmod, msym)
                if sym >= 0 && g_n_kind[sym] == NK_FN { mod_fn_node = sym }
            }
        }
        let r_tn = chk_infer_expr_tname(mut c, r)
        let recv_ty = chk_infer_expr_ty(mut c, r)
        return chk_method_ret_ty(mut c, r, msym, recv_ty, r_tn, mod_fn_node)
    }
    if k == NK_IF {
        if g_n_i2[e] < 0 { return TY_UNIT }
        let tb: i64 = g_n_i1[e]
        if tb >= 0 && g_n_i0[tb] >= 0 { return chk_infer_expr_ty(mut c, g_n_i0[tb]) }
    }
    if k == NK_BLOCK {
        if g_n_i0[e] >= 0 { return chk_infer_expr_ty(mut c, g_n_i0[e]) }
        if !expr_always_exits(mut c, e) { return TY_UNIT }
    }
    if k == NK_WHILE || k == NK_FOR || k == NK_ASSIGN { return TY_UNIT }
    if k == NK_COMPTIME || k == NK_TRY {
        return chk_infer_expr_ty(mut c, g_n_i0[e])
    }
    TY_ANY
}

@inline
fn chk_types_compat(expected: i64, actual: i64) -> bool {
    expected == TY_ANY || actual == TY_ANY || expected == actual
}

fn chk_eff_matches(need: i64, have: i64) -> bool {
    have == need || have == SYM_IO || have == SYM_ALL
}

fn has_with_effect(c: ChkCtx, eff_sym: i64) -> bool {
    var i: i64 = 0
    let m = c.active_with_effs.len()
    while i < m {
        let e: i64 = c.active_with_effs[i]
        if chk_eff_matches(eff_sym, e) { return true }
        i += 1
    }
    false
}

fn chk_row_has_eff(c: ChkCtx, eff_sym: i64) -> bool {
    var i: i64 = 0
    let n = c.cur_fn_effs.len()
    while i < n {
        let e: i64 = c.cur_fn_effs[i]
        if chk_eff_matches(eff_sym, e) { return true }
        i += 1
    }
    false
}

// ---------------------------------------------------------------------------
// Compile-Time Tagged String Validation (`re"..."`, `sql"..."`)
// ---------------------------------------------------------------------------
fn check_regex_literal(mut c: ChkCtx, pat: str, st: i64, en: i64) {
    let pb = Bytes.from_str(pat)
    let n = pb.len()
    var paren: i64 = 0
    var in_class = false
    var i: i64 = 0
    while i < n {
        let ch = pb[i]
        if ch == 92 {
            if i + 1 >= n {
                c_diag_error(mut c, "invalid_regex", "trailing escape `\\` in regex literal", st, en, "")
                return
            }
            i += 2
            continue
        }
        if in_class {
            if ch == 93 { in_class = false }
        } else {
            if ch == 91 { in_class = true }
            else if ch == 40 { paren += 1 }
            else if ch == 41 {
                paren -= 1
                if paren < 0 {
                    c_diag_error(mut c, "invalid_regex", "unmatched `)` in regex literal", st, en, "")
                    return
                }
            }
        }
        i += 1
    }
    if in_class {
        c_diag_error(mut c, "invalid_regex", "unclosed character class `[` in regex literal", st, en, "")
    }
    if paren != 0 {
        c_diag_error(mut c, "invalid_regex", "unclosed group `(` in regex literal", st, en, "")
    }
}

fn check_sql_literal(mut c: ChkCtx, query: str, has_interp: i64, st: i64, en: i64) {
    if has_interp != 0 {
        let qb = Bytes.from_str(query)
        let n = qb.len()
        var in_sq = false
        var i: i64 = 0
        while i < n {
            let ch = qb[i]
            if ch == 39 { in_sq = !in_sq }
            if in_sq && ch == 36 {
                c_diag_error(mut c, "sql_injection", "interpolated variable inside SQL string quote risks SQL injection", st, en, "use parameterized `$$var` outside single quotes")
                return
            }
            i += 1
        }
    }
}

// ---------------------------------------------------------------------------
// Place Mutability, Borrow Root, and DBM Helpers
// ---------------------------------------------------------------------------
fn root_place_sym(e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH { return g_n_sym0[e] }
    if k == NK_FIELD_ACCESS || k == NK_INDEX || k == NK_CAST { return root_place_sym(g_n_i0[e]) }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return root_place_sym(g_n_i1[e])
    }
    0
}

fn place_proj_key(e: i64) -> str {
    if e < 0 { return "" }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH { return sym_str(g_n_sym0[e]) }
    if k == NK_FIELD_ACCESS {
        let base = place_proj_key(g_n_i0[e])
        if str.len(base) == 0 { return "" }
        return str.concat(base, str.concat(".", sym_str(g_n_sym0[e])))
    }
    if k == NK_INDEX { return place_proj_key(g_n_i0[e]) }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return place_proj_key(g_n_i1[e])
    }
    ""
}

fn collect_ref_borrow_projs(mut c: ChkCtx, init_e: i64) -> i64 {
    if init_e < 0 { return 0 }
    let k: i64 = g_n_kind[init_e]
    if k == NK_UNARY && g_n_i0[init_e] == UOP_MUT {
        return collect_ref_borrow_projs(mut c, g_n_i1[init_e])
    }
    if k == NK_PATH {
        let psym: i64 = g_n_sym0[init_e]
        let idx = loc_find_sym(mut c, psym)
        if idx >= 0 && (c.loc_flags[idx] & LF_REF) != 0 {
            let bp: i64 = c.loc_borrow[idx]
            if bp != 0 { return bp }
        }
        return psym
    }
    let pk = place_proj_key(init_e)
    if str.len(pk) > 0 { return chk_pool_put(mut c, pk) }
    if k == NK_CALL || k == NK_METHOD_CALL {
        var sb = StringBuilder.with_capacity(32)
        if k == NK_METHOD_CALL {
            let rp = place_proj_key(g_n_i0[init_e])
            if str.len(rp) > 0 && loc_find_sym(mut c, root_place_sym(g_n_i0[init_e])) >= 0 {
                sb.push_str(rp)
            }
        }
        let n = ast_clen(init_e)
        var i: i64 = 0
        while i < n {
            let av: i64 = g_n_i0[ast_child(init_e, i)]
            let ap = place_proj_key(av)
            if str.len(ap) > 0 && loc_find_sym(mut c, root_place_sym(av)) >= 0 {
                if sb.len() > 0 { sb.push_byte(44) }
                sb.push_str(ap)
            }
            i += 1
        }
        return chk_pool_put(mut c, sb.finish())
    }
    0
}

fn places_overlap(a: str, b: str) -> bool {
    if str.len(a) == 0 || str.len(b) == 0 { return false }
    if str.eq(a, b) { return true }
    let ap = str.concat(a, ".")
    if str.starts_with(b, ap) { return true }
    let bp = str.concat(b, ".")
    if str.starts_with(a, bp) { return true }
    false
}

fn borrow_list_overlaps(proj_list: str, target_proj: str) -> bool {
    if str.len(proj_list) == 0 || str.len(target_proj) == 0 { return false }
    if str.find(proj_list, ",") < 0 {
        return places_overlap(proj_list, target_proj)
    }
    let parts = str.split(proj_list, ",")
    var i: i64 = 0
    while i < parts.len() {
        if places_overlap(parts.get(i), target_proj) { return true }
        i += 1
    }
    false
}

fn find_last_use_after(node: i64, name_sym: i64, decl_end: i64) -> i64 {
    if node < 0 { return 0 }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH {
        if g_n_start[node] > decl_end && g_n_sym0[node] == name_sym {
            return g_n_end[node]
        }
        return 0
    }
    var best: i64 = 0
    if k == NK_BLOCK {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let st = ast_child(node, i)
            let sk: i64 = g_n_kind[st]
            if (sk == NK_STMT_LET || sk == NK_STMT_VAR) && g_n_start[st] > decl_end && g_n_sym0[st] == name_sym {
                let u0 = find_last_use_after(g_n_i1[st], name_sym, decl_end)
                if u0 > best { best = u0 }
                return best
            }
            let u = find_last_use_after(st, name_sym, decl_end)
            if u > best { best = u }
            i += 1
        }
        let tu = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        if tu > best { best = tu }
        return best
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        var u = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        if ast_clen(node) > 0 {
            let u2 = find_last_use_after(ast_child(node, 0), name_sym, decl_end)
            if u2 > u { u = u2 }
        }
        return u
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BECOME || k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME ||
       k == NK_LOOP || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS ||
       k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP ||
       k == NK_VNODE_STMT || k == NK_VNODE_CODE || k == NK_VATTR
    {
        return find_last_use_after(g_n_i0[node], name_sym, decl_end)
    }
    if k == NK_STMT_ASSERT || k == NK_STMT_CHECK || k == NK_INDEX || k == NK_WHILE || k == NK_RANGE || k == NK_CATCH {
        let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        return if u0 > u1 { u0 } else { u1 }
    }
    if k == NK_FOR {
        let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        if g_n_start[node] > decl_end && g_n_sym0[node] == name_sym { return u0 }
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        return if u0 > u1 { u0 } else { u1 }
    }
    if k == NK_UNARY {
        return find_last_use_after(g_n_i1[node], name_sym, decl_end)
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        let u2 = find_last_use_after(g_n_i2[node], name_sym, decl_end)
        return if u1 > u2 { u1 } else { u2 }
    }
    if k == NK_IF {
        let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let u1 = find_last_use_after(g_n_i1[node], name_sym, decl_end)
        let u2 = find_last_use_after(g_n_i2[node], name_sym, decl_end)
        best = u0
        if u1 > best { best = u1 }
        if u2 > best { best = u2 }
        return best
    }
    if k == NK_MATCH {
        best = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arm = ast_child(node, i)
            let ug = find_last_use_after(g_n_i1[arm], name_sym, decl_end)
            let ub = find_last_use_after(g_n_i2[arm], name_sym, decl_end)
            if ug > best { best = ug }
            if ub > best { best = ub }
            i += 1
        }
        return best
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        best = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let u = find_last_use_after(g_n_i0[ast_child(node, i)], name_sym, decl_end)
            if u > best { best = u }
            i += 1
        }
        return best
    }
    if k == NK_WITH || k == NK_HANDLE {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let u = find_last_use_after(ast_child(node, i), name_sym, decl_end)
            if u > best { best = u }
            i += 1
        }
        let ub = find_last_use_after(g_n_i0[node], name_sym, decl_end)
        if ub > best { best = ub }
        return best
    }
    if k == NK_CLOSURE {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let p = ast_child(node, i)
            if g_n_kind[p] == NK_PARAM && g_n_sym0[p] == name_sym { return 0 }
            i += 1
        }
        return find_last_use_after(g_n_i0[node], name_sym, decl_end)
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR ||
       k == NK_VIEW || k == NK_VNODE_ELEM || k == NK_VNODE_IF || k == NK_VNODE_FOR
    {
        if k == NK_VNODE_IF || k == NK_VNODE_FOR {
            let u0 = find_last_use_after(g_n_i0[node], name_sym, decl_end)
            if u0 > best { best = u0 }
        }
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let ch = ast_child(node, i)
            var u: i64 = 0
            if k == NK_STRUCT_LIT && g_n_kind[ch] == NK_ARG {
                u = find_last_use_after(g_n_i0[ch], name_sym, decl_end)
            } else {
                u = find_last_use_after(ch, name_sym, decl_end)
            }
            if u > best { best = u }
            i += 1
        }
        return best
    }
    0
}

fn ref_is_live_at(mut c: ChkCtx, idx: i64, site_st: i64) -> bool {
    let lu: i64 = c.loc_last_use[idx]
    if lu <= 0 { return false }
    if site_st < lu { return true }
    let de: i64 = c.loc_decl_end[idx]
    var li: i64 = 0
    while li < c.loop_starts.len() {
        let lst: i64 = c.loop_starts[li]
        if de < lst && lu >= lst { return true }
        li += 1
    }
    false
}

fn check_active_borrows_proj(mut c: ChkCtx, proj: str, rroot_sym: i64, only_mut_refs: bool, st: i64, en: i64) {
    if c.active_ref_count == 0 || str.len(proj) == 0 { return }
    var i: i64 = 0
    let n = c.loc_flags.len()
    while i < n {
        let fl: i64 = c.loc_flags[i]
        if (fl & LF_REF) != 0 {
            let rsym: i64 = c.loc_sym[i]
            if rsym != rroot_sym {
                if !only_mut_refs || (fl & LF_MUT) != 0 {
                    let bproj = chk_pool_str(mut c, c.loc_borrow[i])
                    if borrow_list_overlaps(bproj, proj) && ref_is_live_at(mut c, i, st) {
                        c_diag_error(mut c, 
                            "borrow_conflict",
                            str.concat("cannot mutate or re-borrow `", str.concat(proj, str.concat("` while reference `", str.concat(c_sym_str(c, rsym), "` is still live")))),
                            st, en,
                            "finish using the reference before mutating the borrowed value, or copy the value out first"
                        )
                        return
                    }
                }
            }
        }
        i += 1
    }
}

fn check_active_borrows(mut c: ChkCtx, target: i64, only_mut_refs: bool, st: i64, en: i64) {
    if c.active_ref_count == 0 { return }
    let proj = place_proj_key(target)
    if str.len(proj) == 0 { return }
    check_active_borrows_proj(mut c, proj, root_place_sym(target), only_mut_refs, st, en)
}

// ---------------------------------------------------------------------------
// Unified Modular Provenance, Ownership, Copy-Struct & Arena Safety Helpers
// ---------------------------------------------------------------------------
fn prov_has(mut c: ChkCtx, pset: i64, orig: i64) -> bool {
    if pset == 0 || orig <= 0 { return false }
    if pset > 0 { return pset == orig }
    let s = c.str_pool.get(0 - pset - 1)
    let hay = str.concat(",", str.concat(s, ","))
    let ned = str.concat(",", str.concat(str.from_i64(orig), ","))
    str.find(hay, ned) >= 0
}

fn prov_add(mut c: ChkCtx, pset: i64, orig: i64) -> i64 {
    if orig <= 0 { return pset }
    if pset == 0 { return orig }
    if pset == orig { return pset }
    if prov_has(mut c, pset, orig) { return pset }
    if pset > 0 {
        return chk_pool_put(mut c, str.concat(str.from_i64(pset), str.concat(",", str.from_i64(orig))))
    }
    chk_pool_put(mut c, str.concat(c.str_pool.get(0 - pset - 1), str.concat(",", str.from_i64(orig))))
}

fn prov_union(mut c: ChkCtx, a: i64, b: i64) -> i64 {
    if a == 0 { return b }
    if b == 0 || a == b { return a }
    if b > 0 { return prov_add(mut c, a, b) }
    if a > 0 { return prov_add(mut c, b, a) }
    var res = a
    let parts = str.split(c.str_pool.get(0 - b - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 { res = prov_add(mut c, res, v) }
        i += 1
    }
    res
}

fn prov_escape_inner_locals(mut c: ChkCtx, pset: i64, mark: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset <= PROV_SLOT_MAX && (pset - 1) >= mark {
            let slot = pset - 1
            if slot < c.loc_sym.len() { c.last_escaped_name = c_sym_str(c, c.loc_sym[slot]) }
            return PROV_ESCAPED_LOC
        }
        return pset
    }
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var res: i64 = 0
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 && v <= PROV_SLOT_MAX && (v - 1) >= mark {
            let slot = v - 1
            if slot < c.loc_sym.len() { c.last_escaped_name = c_sym_str(c, c.loc_sym[slot]) }
            res = prov_add(mut c, res, PROV_ESCAPED_LOC)
        } else if v > 0 {
            res = prov_add(mut c, res, v)
        }
        i += 1
    }
    res
}

fn prov_to_borrow_projs(mut c: ChkCtx, pset: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset <= PROV_SLOT_MAX {
            let slot = pset - 1
            if slot >= 0 && slot < c.loc_sym.len() {
                if (c.loc_flags[slot] & LF_REF) != 0 && c.loc_borrow[slot] != 0 {
                    return c.loc_borrow[slot]
                }
                return c.loc_sym[slot]
            }
        }
        return 0
    }
    var sb = StringBuilder.with_capacity(32)
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 && v <= PROV_SLOT_MAX {
            let slot = v - 1
            if slot >= 0 && slot < c.loc_sym.len() {
                let s = if (c.loc_flags[slot] & LF_REF) != 0 && c.loc_borrow[slot] != 0 {
                    chk_pool_str(mut c, c.loc_borrow[slot])
                } else {
                    c_sym_str(c, c.loc_sym[slot])
                }
                if str.len(s) > 0 {
                    if sb.len() > 0 { sb.push_byte(44) }
                    sb.push_str(s)
                }
            }
        }
        i += 1
    }
    let out = sb.finish()
    if str.len(out) == 0 { return 0 }
    chk_pool_put(mut c, out)
}

fn chk_is_droppable_builtin_sym(sym: i64) -> bool {
    if sym <= 0 { return false }
    if sym == SYM_VEC || sym == SYM_BYTES || sym == SYM_STRVEC || sym == SYM_SB || sym == SYM_ARENA {
        return true
    }
    let s = sym_str(sym)
    str.eq(s, "HashMap") || str.eq(s, "HashSet") || str.eq(s, "StrMap") ||
        str.eq(s, "BitSet") || str.eq(s, "Deque") || str.eq(s, "Heap") ||
        str.eq(s, "Dict") || str.eq(s, "Html") || str.eq(s, "UiNode") ||
        str.eq(s, "HttpServer") || str.eq(s, "HttpResponse") || str.eq(s, "HttpClientResp") ||
        str.eq(s, "JsonDoc") || str.eq(s, "JsonBuilder") || str.eq(s, "Rng") ||
        str.eq(s, "Atomic") || str.eq(s, "Regex") ||
        str.eq(s, "EventLoop")
}

fn chk_is_len_container_sym(sym: i64) -> bool {
    if sym <= 0 { return false }
    if sym == SYM_VEC || sym == SYM_BYTES || sym == SYM_STRVEC || sym == SYM_SB { return true }
    let s = sym_str(sym)
    str.eq(s, "HashMap") || str.eq(s, "HashSet") || str.eq(s, "StrMap") ||
        str.eq(s, "BitSet") || str.eq(s, "Deque") || str.eq(s, "Heap") ||
        str.eq(s, "Dict") || str.eq(s, "str")
}

fn chk_is_builtin_len_call(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 || g_n_kind[e] != NK_METHOD_CALL || g_n_sym0[e] != SYM_LEN { return false }
    let r: i64 = g_n_i0[e]
    let cl = ast_clen(e)
    if cl == 1 {
        return r >= 0 && g_n_kind[r] == NK_PATH && loc_find_sym(mut c, g_n_sym0[r]) < 0 &&
            mod_resolve_alias_sym(c.cur_mod, g_n_sym0[r]) == g_chk_mod_std_str
    }
    if cl != 0 || r < 0 { return false }
    let rk: i64 = g_n_kind[r]
    if rk == NK_LIT_STR || rk == NK_LIT_CSTR || rk == NK_INTERP_STR || rk == NK_LIT_BSTR || rk == NK_LIT_BYTES || rk == NK_ARRAY_LIT {
        return true
    }
    if rk == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[r])
        if idx >= 0 {
            if c.loc_ty[idx] == TY_STR { return true }
            if chk_is_len_container_sym(c.loc_tname[idx]) { return true }
            return false
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[r])
        if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
            let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
            if g_global_ty.get_or(gk, TY_ANY) == TY_STR { return true }
            return chk_is_len_container_sym(g_global_tn.get_or(gk, 0))
        }
        return false
    }
    let rt = chk_infer_expr_ty(mut c, r)
    if rt == TY_STR { return true }
    chk_is_len_container_sym(chk_infer_expr_tname(mut c, r))
}

fn chk_is_droppable_type(ty: i64, tname: i64, tnode: i64) -> bool {
    if tnode >= 1 && g_n_kind[tnode - 1] == NK_STRUCT {
        if g_struct_has_drop.contains(tnode - 1) { return true }
    }
    if tnode <= -101 { return chk_is_droppable_builtin_sym(0 - tnode - 100) }
    if ty == TY_NAMED && tname > 0 { return chk_is_droppable_builtin_sym(tname) }
    false
}

fn chk_is_noncopy_type(ty: i64, tname: i64, tnode: i64, tup: i64) -> bool {
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_SIMD || ty == TY_UNIT || ty == TY_ANY { return false }
    if ty == TY_STR { return true }
    if ty == TY_FN { return false }
    if tnode >= 1 {
        let def = tnode - 1
        let dk: i64 = g_n_kind[def]
        if dk == NK_STRUCT {
            return !g_struct_is_copy.contains(def)
        }
        if dk == NK_ENUM {
            return g_enum_has_payload.contains(def)
        }
        return false
    }
    if tnode <= -101 {
        return chk_is_droppable_builtin_sym(0 - tnode - 100)
    }
    if tnode == TNODE_TUPLE || tup > 0 {
        return true
    }
    if tname > 0 && chk_is_droppable_builtin_sym(tname) { return true }
    if ty == TY_NAMED && tnode == 0 { return true }
    false
}

fn chk_is_arena_alloc_type(ty: i64, tname: i64, tnode: i64, tup: i64) -> bool {
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_SIMD || ty == TY_STR || ty == TY_UNIT || ty == TY_ANY {
        return false
    }
    if ty == TY_FN { return true }
    if tnode >= 1 {
        let def = tnode - 1
        let dk: i64 = g_n_kind[def]
        if dk == NK_STRUCT {
            return !g_struct_has_drop.contains(def) && !chk_is_droppable_builtin_sym(g_n_sym0[def])
        }
        if dk == NK_ENUM {
            return g_enum_has_payload.contains(def)
        }
        return false
    }
    if tnode == TNODE_TUPLE || tup > 0 { return true }
    false
}

fn chk_is_copy_type_node(mut c: ChkCtx, ty_n: i64) -> bool {
    if ty_n < 0 { return true }
    let t = chk_unwrap_type_alias(mut c, ty_n)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF || k == NK_TY_FN || k == NK_TY_SLICE { return false }
    if k == NK_TY_REFINED { return chk_is_copy_type_node(mut c, g_n_i0[t]) }
    if k == NK_TY_UNIT || k == NK_TY_NEVER { return true }
    let ty = chk_ty_from_type_node(mut c, t)
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_SIMD || ty == TY_UNIT { return true }
    if ty == TY_STR { return false }
    let tn = chk_tnode_from_type_node(mut c, t)
    if tn >= 1 {
        let def = tn - 1
        if g_n_kind[def] == NK_STRUCT { return g_struct_is_copy.contains(def) }
        if g_n_kind[def] == NK_ENUM { return !g_enum_has_payload.contains(def) }
    }
    false
}

fn chk_expr_is_static_str(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_TAGSTR
}

fn chk_expr_may_mutate(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT || k == NK_LIT_FLOAT || k == NK_LIT_BOOL || k == NK_LIT_CHAR ||
        k == NK_LIT_BYTE || k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_BSTR || k == NK_LIT_BYTES ||
        k == NK_LIT_TAGSTR || k == NK_PATH
    {
        return false
    }
    if k == NK_ASSIGN { return true }
    if k == NK_BINARY {
        return chk_expr_may_mutate(g_n_i1[e]) || chk_expr_may_mutate(g_n_i2[e])
    }
    if k == NK_UNARY {
        return g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE || chk_expr_may_mutate(g_n_i1[e])
    }
    if k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS || k == NK_TRY || k == NK_COMPTIME {
        return chk_expr_may_mutate(g_n_i0[e])
    }
    if k == NK_INDEX || k == NK_RANGE {
        return chk_expr_may_mutate(g_n_i0[e]) || chk_expr_may_mutate(g_n_i1[e])
    }
    if k == NK_BLOCK {
        if ast_clen(e) > 0 { return true }
        return chk_expr_may_mutate(g_n_i0[e])
    }
    if k == NK_METHOD_CALL {
        let mfl = sym_flags(g_n_sym0[e])
        if (mfl & SYMF_MUTATING_MTH) != 0 { return true }
        if chk_expr_may_mutate(g_n_i0[e]) { return true }
        var i: i64 = 0
        while i < ast_clen(e) {
            let a = ast_child(e, i)
            if g_n_i1[a] != PM_READ || chk_expr_may_mutate(g_n_i0[a]) { return true }
            i += 1
        }
        return false
    }
    if k == NK_CALL {
        var i: i64 = 0
        while i < ast_clen(e) {
            let a = ast_child(e, i)
            if g_n_i1[a] != PM_READ || chk_expr_may_mutate(g_n_i0[a]) { return true }
            i += 1
        }
        return false
    }
    true
}

// Resolve declared provenance for a function signature `fn_node`.
// When `in_cur_fn` is true, maps names into current function's `slot + 1` origins and validates them;
// also sets `g_cur_fn_ret_allows_static` and `g_cur_fn_ret_has_prov`.
fn chk_setup_cur_fn_ret_prov(mut c: ChkCtx, f: i64) {
    c.cur_fn_ret_prov = 0
    c.cur_fn_ret_allows_static = 0
    c.cur_fn_ret_has_prov = 0
    let rty: i64 = g_n_i1[f]
    if rty < 0 { return }
    let is_ref = g_n_kind[rty] == NK_TY_REF
    let psym = ast_ty_prov_sym(rty)
    if psym > 0 {
        c.cur_fn_ret_has_prov = 1
        let parts = str.split(c_sym_str(c, psym), ",")
        var i: i64 = 0
        while i < parts.len() {
            let raw = str.trim(parts.get(i))
            if str.len(raw) > 0 {
                if str.eq(raw, "static") {
                    c.cur_fn_ret_allows_static = 1
                } else {
                    let tsym = c_lookup_sym(raw)
                    if tsym > 0 && g_ast_origin_params.contains(tsym) {
                        i += 1
                        continue
                    }
                    let idx = loc_find_sym(mut c, tsym)
                    if idx < 0 || (c.loc_flags[idx] & LF_PARAM) == 0 {
                        c_diag_error(mut c, 
                            "invalid_provenance",
                            str.concat("provenance `of(", str.concat(raw, ")` does not match any parameter of this function")),
                            g_n_start[rty], g_n_end[rty],
                            "list borrowing parameter names (e.g. `of(self)` or `of(a, b)`) or `of(static)`"
                        )
                    } else if (c.loc_flags[idx] & LF_TAKE_PARAM) != 0 {
                        c_diag_error(mut c, 
                            "invalid_provenance",
                            str.concat("cannot return borrow `of(", str.concat(raw, ")` from consuming `take` parameter")),
                            g_n_start[rty], g_n_end[rty],
                            "borrow the parameter instead of using `take`, or return an owned value"
                        )
                    } else {
                        c.cur_fn_ret_prov = prov_add(mut c, c.cur_fn_ret_prov, idx + 1)
                    }
                }
            }
            i += 1
        }
        return
    }
    if !is_ref { return }
    // Elided `-> ref T`: apply single-source elision rules (self, then ref params, then borrowing params)
    c.cur_fn_ret_has_prov = 1
    let n = ast_clen(f)
    var i: i64 = 0
    while i < n {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM && g_n_i2[ch] != 0 {
            if g_n_i0[ch] != PM_TAKE {
                let sidx = loc_find_sym(mut c, g_n_sym0[ch])
                if sidx >= 0 { c.cur_fn_ret_prov = prov_add(mut c, 0, sidx + 1) }
            }
            return
        }
        i += 1
    }
    var ref_prov: i64 = 0
    var borrow_prov: i64 = 0
    i = 0
    while i < n {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM && g_n_i0[ch] != PM_TAKE {
            let pidx = loc_find_sym(mut c, g_n_sym0[ch])
            if pidx >= 0 {
                let pty: i64 = g_n_i1[ch]
                if (pty >= 0 && g_n_kind[pty] == NK_TY_REF) || g_n_i0[ch] == PM_MUT {
                    ref_prov = prov_add(mut c, ref_prov, pidx + 1)
                }
                borrow_prov = prov_add(mut c, borrow_prov, pidx + 1)
            }
        }
        i += 1
    }
    if ref_prov != 0 { c.cur_fn_ret_prov = ref_prov }
    else { c.cur_fn_ret_prov = borrow_prov }
}

// Compute the caller-side provenance origin contributed by actual argument `arg_e` with `arg_prov`.
fn chk_arg_borrow_origin(mut c: ChkCtx, arg_e: i64, arg_prov: i64) -> i64 {
    if arg_e < 0 { return arg_prov }
    if chk_expr_is_static_str(arg_e) { return PROV_STATIC_REF }
    var res = arg_prov
    let rsym = root_place_sym(arg_e)
    if rsym > 0 {
        let idx = loc_find_sym(mut c, rsym)
        if idx >= 0 {
            if (c.loc_flags[idx] & (LF_REF | LF_BORROWED)) != 0 {
                if c.loc_prov[idx] != 0 { res = prov_union(mut c, res, c.loc_prov[idx]) }
                else { res = prov_add(mut c, res, idx + 1) }
            } else {
                res = prov_add(mut c, res, idx + 1)
            }
            return res
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, rsym)
        if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
            if res == PROV_STATIC_OWN || res == PROV_STATIC_REF { return res }
            return prov_add(mut c, res, PROV_STATIC_REF)
        }
    }
    if res != 0 { return res }
    PROV_TEMP
}

// Substitute callee `fn_node`'s signature provenance (`of(...)` or elided `-> ref T`)
// with caller actual arguments stored in `c.call_arg_provs[arg_base .. arg_base + nargs]`.
fn chk_call_subst_ret_prov(mut c: ChkCtx, fn_node: i64, call_e: i64, recv_e: i64, recv_prov: i64, arg_base: i64, nargs: i64) -> i64 {
    if fn_node < 0 { return 0 }
    let rty: i64 = g_n_i1[fn_node]
    if rty < 0 { return 0 }
    let is_ref = g_n_kind[rty] == NK_TY_REF
    let psym = ast_ty_prov_sym(rty)
    if psym <= 0 && !is_ref { return 0 }

    var res: i64 = 0
    if psym > 0 {
        let parts = str.split(c_sym_str(c, psym), ",")
        var pi: i64 = 0
        while pi < parts.len() {
            let raw = str.trim(parts.get(pi))
            if str.len(raw) > 0 {
                if str.eq(raw, "static") {
                    res = prov_add(mut c, res, PROV_STATIC_REF)
                } else {
                    let tsym = c_lookup_sym(raw)
                    var p_idx: i64 = 0
                    var has_self = false
                    var fi: i64 = 0
                    let fcl = ast_clen(fn_node)
                    while fi < fcl {
                        let ch = ast_child(fn_node, fi)
                        if g_n_kind[ch] == NK_PARAM {
                            if p_idx == 0 && g_n_i2[ch] != 0 && recv_e >= 0 {
                                has_self = true
                                if g_n_sym0[ch] == tsym || str.eq(raw, "self") {
                                    res = prov_union(mut c, res, chk_arg_borrow_origin(mut c, recv_e, recv_prov))
                                    break
                                }
                            } else if g_n_sym0[ch] == tsym {
                                let ai = if has_self { p_idx - 1 } else { p_idx }
                                if ai >= 0 && ai < nargs {
                                    let ae: i64 = g_n_i0[ast_child(call_e, ai)]
                                    res = prov_union(mut c, res, chk_arg_borrow_origin(mut c, ae, c.call_arg_provs[arg_base + ai]))
                                }
                                break
                            }
                            p_idx += 1
                        }
                        fi += 1
                    }
                }
            }
            pi += 1
        }
        return res
    }
    // Elided `-> ref T`: mirror elision rules
    let fcl = ast_clen(fn_node)
    var p_idx: i64 = 0
    var has_self = false
    var fi: i64 = 0
    while fi < fcl {
        let ch = ast_child(fn_node, fi)
        if g_n_kind[ch] == NK_PARAM {
            if p_idx == 0 && g_n_i2[ch] != 0 && recv_e >= 0 {
                if g_n_i0[ch] != PM_TAKE {
                    return chk_arg_borrow_origin(mut c, recv_e, recv_prov)
                }
                return 0
            }
            break
        }
        fi += 1
    }
    var ref_res: i64 = 0
    var all_res: i64 = 0
    p_idx = 0
    fi = 0
    while fi < fcl {
        let ch = ast_child(fn_node, fi)
        if g_n_kind[ch] == NK_PARAM {
            if p_idx == 0 && g_n_i2[ch] != 0 && recv_e >= 0 {
                has_self = true
            } else if g_n_i0[ch] != PM_TAKE {
                let ai = if has_self { p_idx - 1 } else { p_idx }
                if ai >= 0 && ai < nargs {
                    let ae: i64 = g_n_i0[ast_child(call_e, ai)]
                    let ao = chk_arg_borrow_origin(mut c, ae, c.call_arg_provs[arg_base + ai])
                    let pty: i64 = g_n_i1[ch]
                    if (pty >= 0 && g_n_kind[pty] == NK_TY_REF) || g_n_i0[ch] == PM_MUT {
                        ref_res = prov_union(mut c, ref_res, ao)
                    }
                    all_res = prov_union(mut c, all_res, ao)
                }
            }
            p_idx += 1
        }
        fi += 1
    }
    if ref_res != 0 { return ref_res }
    all_res
}

fn check_take_source(mut c: ChkCtx, aval: i64, st: i64, en: i64) {
    if aval < 0 { return }
    let k: i64 = g_n_kind[aval]
    if k == NK_UNARY && g_n_i0[aval] == UOP_TAKE {
        check_take_source(mut c, g_n_i1[aval], st, en)
        return
    }
    if k == NK_PATH {
        let nsym: i64 = g_n_sym0[aval]
        let idx = loc_find_sym(mut c, nsym)
        if idx >= 0 {
            let fl: i64 = c.loc_flags[idx]
            let is_nc = chk_is_noncopy_type(c.loc_ty[idx], c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx])
            if (fl & LF_REF) != 0 {
                c_diag_error(mut c, 
                    "cannot_move_borrowed",
                    str.concat("cannot move out of borrowed reference `", str.concat(c_sym_str(c, nsym), "`")),
                    st, en,
                    "pass an owned value or clone explicitly"
                )
            } else if is_nc && (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0 {
                c_diag_error(mut c, 
                    "cannot_move_borrowed",
                    str.concat("cannot move out of borrowed parameter `", str.concat(c_sym_str(c, nsym), "`")),
                    st, en,
                    "declare the parameter with `take` to transfer ownership"
                )
            } else if is_nc && (fl & LF_BORROWED) != 0 {
                c_diag_error(mut c, 
                    "cannot_move_borrowed",
                    str.concat("cannot move out of borrowed alias `", str.concat(c_sym_str(c, nsym), "`")),
                    st, en,
                    "move the owning binding with `take` or clone explicitly"
                )
            }
        }
        return
    }
    if k == NK_FIELD_ACCESS && c.cur_fn_is_drop == 0 {
        let rsym = root_place_sym(aval)
        if rsym > 0 {
            let idx = loc_find_sym(mut c, rsym)
            if idx >= 0 {
                let fl: i64 = c.loc_flags[idx]
                if ((fl & LF_PARAM) != 0 && (fl & (LF_TAKE_PARAM | LF_MUT)) == 0) || (fl & LF_REF) != 0 || (fl & LF_BORROWED) != 0 {
                    c_diag_error(mut c, 
                        "cannot_move_borrowed",
                        str.concat("cannot move field out of borrowed value `", str.concat(c_sym_str(c, rsym), "`")),
                        st, en,
                        "accept ownership with `take` or clone the field explicitly"
                    )
                }
            }
        }
    }
}

fn chk_is_plain_struct(tnode: i64) -> bool {
    tnode >= 1 && g_n_kind[tnode - 1] == NK_STRUCT && !g_struct_is_copy.contains(tnode - 1)
}

// Whether freeing a value of this type frees memory it owns. `str` is shareable and does not count.
fn chk_type_owns(mut c: ChkCtx, ty: i64, tname: i64, tnode: i64, tup: i64) -> bool {
    if tup > 0 {
        // `(i,n12,(s,n-34))`: every `n` followed by a number is a named type
        let ts = c_sym_str(c, tup)
        var i: i64 = 0
        while i < str.len(ts) {
            if str.byte_at(ts, i) == 110 && i + 1 < str.len(ts) {
                let neg = str.byte_at(ts, i + 1) == 45
                var v: i64 = 0
                i = if neg { i + 2 } else { i + 1 }
                while i < str.len(ts) && str.byte_at(ts, i) >= 48 && str.byte_at(ts, i) <= 57 { v = v * 10 + str.byte_at(ts, i) - 48; i += 1 }
                if neg { v = 0 - v }
                if v != 0 && chk_type_owns(mut c, TY_NAMED, if v <= -101 { 0 - v - 100 } else { 0 }, v, 0) { return true }
            } else { i += 1 }
        }
        return false
    }
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_STR || ty == TY_SIMD || ty == TY_FN || ty == TY_UNIT { return false }
    if chk_is_droppable_type(ty, tname, tnode) { return true }
    if tnode < 1 { return false }
    let def = tnode - 1
    let dk: i64 = g_n_kind[def]
    if dk == NK_STRUCT && g_struct_is_copy.contains(def) { return false }
    if dk == NK_ENUM && !g_enum_has_payload.contains(def) { return false }
    if dk != NK_STRUCT && dk != NK_ENUM { return false }
    let memo = c.own_memo.get_or(def, -1)
    if memo >= 0 { return memo != 0 }
    c.own_memo.insert(def, 0)
    c.own_depth += 1
    let smod = c.cur_mod
    c.cur_mod = g_n_mod[def]
    var res = false
    var i: i64 = 0
    while i < ast_clen(def) && !res {
        let ch = ast_child(def, i)
        if g_n_kind[ch] == NK_FIELD {
            res = chk_type_node_owns(mut c, g_n_i0[ch])
        } else if g_n_kind[ch] == NK_VARIANT {
            var j: i64 = 0
            while j < ast_clen(ch) && !res {
                res = chk_type_node_owns(mut c, g_n_i0[ast_child(ch, j)])
                j += 1
            }
        }
        i += 1
    }
    c.cur_mod = smod
    c.own_depth -= 1
    if res { c.own_memo.insert(def, 1) } else { c.own_false.push(def) }
    if c.own_depth == 0 {
        // In a cycle, "owns nothing" was only a guess while an outer type was still open
        if res {
            i = 0
            while i < c.own_false.len() { c.own_memo.insert(c.own_false[i], -1); i += 1 }
        }
        c.own_false.clear()
    }
    res
}

fn chk_type_node_owns(mut c: ChkCtx, tyn: i64) -> bool {
    if tyn < 0 || g_n_kind[tyn] == NK_TY_REF { return false }
    chk_type_owns(mut c, chk_ty_from_type_node(mut c, tyn), chk_tname_from_type_node(mut c, tyn), chk_tnode_from_type_node(mut c, tyn), chk_tup_from_type_node(mut c, tyn))
}

// Expressions whose value is the value of one of their branches
fn chk_is_branching(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    k == NK_BLOCK || k == NK_IF || k == NK_MATCH || k == NK_CATCH || (k == NK_BINARY && g_n_i0[e] == BOP_COALESCE)
}

// Call before checking `e`, whose value is about to be moved. Each branch of a branching expression
// is then moved where it is checked, while the locals it names are still in scope.
fn chk_move_begin(mut c: ChkCtx, e: i64, by_take: i64, pty: i64) {
    if !chk_is_branching(e) { return }
    c.mv_e = e
    c.mv_take = by_take
    c.mv_pty = pty
}

// Call after checking `e` (type `ty`, details still in `c.last_*`): gives its value away.
// Every way of handing a value to a new owner goes through here.
fn chk_move_out(mut c: ChkCtx, e: i64, ty: i64, by_take: i64, pty: i64) {
    if e < 0 || chk_is_branching(e) { return }
    if by_take != 1 && c.cur_fn_is_generic_tmpl != 0 { return }
    let tn = c.last_tn
    let tnode = c.last_tnode
    let tup = c.last_tup
    let ity = c.last_ity
    let prov = c.last_prov
    let arena = c.last_arena
    let is_ref = c.last_is_ref_val
    let is_mut = c.last_is_mut
    c.stored_prov = 0
    chk_move_value(mut c, e, ty, tn, tnode, prov, is_ref, by_take, pty)
    c.last_tn = tn
    c.last_tnode = tnode
    c.last_tup = tup
    c.last_ity = ity
    c.last_prov = if by_take == MV_STORED && c.stored_prov != 0 { c.stored_prov } else { prov }
    c.last_arena = arena
    c.last_is_ref_val = is_ref
    c.last_is_mut = is_mut
}

fn chk_move_value(mut c: ChkCtx, e: i64, ty: i64, tn: i64, tnode: i64, prov: i64, is_ref: i64, how: i64, pty: i64) {
    let k: i64 = g_n_kind[e]
    var by_take = how
    if how >= MV_INTO {
        // A part of something that dies first has to be taken out of it
        var o = if k == NK_PATH || k == NK_FIELD_ACCESS || k == NK_INDEX { loc_find_sym(mut c, root_place_sym(e)) } else { -1 }
        if o >= 0 && (c.loc_flags[o] & LF_ALIAS) != 0 { o = chk_owner_of(c, o) - 1 }
        let last = (o > how - MV_INTO || (o == how - MV_INTO && k == NK_FIELD_ACCESS)) && is_ref == 0 && (c.loc_flags[o] & (LF_REF | LF_BORROWED | LF_ALIAS)) == 0 && ((c.loc_flags[o] & LF_PARAM) == 0 || (c.loc_flags[o] & LF_TAKE_PARAM) != 0)
        by_take = if last && (k != NK_PATH || (c.loc_flags[loc_find_sym(mut c, root_place_sym(e))] & LF_ALIAS) != 0) { 0 } else { MV_IF_OWNED }
    }
    let st: i64 = g_n_start[e]
    let en: i64 = g_n_end[e]
    let owns = chk_type_owns(mut c, ty, tn, tnode, c.last_tup) || chk_type_node_owns(mut c, pty)
    if by_take != 1 && !owns { return }
    if by_take == MV_STORED { chk_stored(mut c, e, ty, tn, tnode, c.last_tup); return }
    if owns && c.last_view != 0 && by_take != MV_IF_OWNED && (k == NK_STRUCT_LIT || k == NK_TUPLE) {
        chk_cannot_move(mut c, "cannot give this value away: it holds something that is only borrowed here", st, en, "take ownership of that with `take`, or clone it")
        return
    }
    if by_take == MV_IF_OWNED && (is_ref != 0 || ((k == NK_PATH || k == NK_FIELD_ACCESS || k == NK_INDEX) && chk_scrut_owner(mut c, e) < 0)) {
        // Somebody else keeps the value: the new name only reads it
        c.mv_kept = 1
        return
    }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx < 0 {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[e])
            if owns && sym >= 0 && g_n_kind[sym] == NK_STATIC {
                chk_cannot_move(mut c, str.concat("cannot move out of `static` `", str.concat(c_sym_str(c, g_n_sym0[e]), "`")), st, en, "clone it, or swap in a new value first")
            }
            return
        }
        if (c.loc_flags[idx] & LF_MOVED) != 0 { return }
        if (c.loc_flags[idx] & LF_ALIAS) != 0 && (owns || ty == TY_STR || ty == TY_ANY) {
            chk_cannot_move(mut c,
                str.concat("cannot move out of `", str.concat(c_sym_str(c, g_n_sym0[e]), str.concat("`: ", chk_alias_reason(mut c, idx)))),
                st, en, "move the owner instead, or clone explicitly"
            )
            return
        }
        let errs = c.diag_n
        check_take_source(mut c, e, st, en)
        if c.diag_n > errs { return }
        check_active_borrows(mut c, e, false, st, en)
        dbm_invalidate_var(mut c, g_n_sym0[e])
        mark_moved(mut c, e, st, en)
        chk_moved_from(mut c, idx, e, owns, st, en)
        if owns { c.out_cl.push(e); c.out_cl.push(CL_MOVED) }
        return
    }
    if k == NK_FIELD_ACCESS || k == NK_INDEX {
        var b = e
        var by_index = false
        while b >= 0 && (g_n_kind[b] == NK_FIELD_ACCESS || g_n_kind[b] == NK_INDEX) {
            if g_n_kind[b] == NK_INDEX && (g_n_i1[b] < 0 || g_n_kind[g_n_i1[b]] != NK_RANGE) { by_index = true }
            b = g_n_i0[b]
        }
        if by_index && (owns || (by_take == 1 && ty == TY_STR)) {
            chk_cannot_move(mut c, "cannot move an element out of a container by indexing it", st, en, "use `.pop()` or `.remove(i)` to take it out, or clone it")
            return
        }
        let idx = if b >= 0 && g_n_kind[b] == NK_PATH { loc_find_sym(mut c, g_n_sym0[b]) } else { -1 }
        if idx < 0 {
            if owns && b >= 0 && g_n_kind[b] == NK_PATH {
                let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[b])
                if sym >= 0 && g_n_kind[sym] == NK_STATIC {
                    chk_cannot_move(mut c, str.concat("cannot move a field out of `static` `", str.concat(c_sym_str(c, g_n_sym0[b]), "`")), st, en, "clone it, or swap in a new value first")
                }
            } else if owns && is_ref != 0 {
                chk_cannot_move(mut c, "cannot move out of a borrowed value", st, en, "clone it explicitly")
            }
            return
        }
        if (c.loc_flags[idx] & LF_ALIAS) != 0 && owns {
            chk_cannot_move(mut c,
                str.concat("cannot move a field out of `", str.concat(c_sym_str(c, g_n_sym0[b]), str.concat("`: ", chk_alias_reason(mut c, idx)))),
                st, en, "move it out of the owner instead, or clone explicitly"
            )
            return
        }
        let errs = c.diag_n
        check_take_source(mut c, e, st, en)
        if c.diag_n > errs {
            mark_moved(mut c, e, st, en)
            return
        }
        check_active_borrows(mut c, e, false, st, en)
        dbm_invalidate_var(mut c, g_n_sym0[b])
        mark_moved(mut c, e, st, en)
        chk_moved_from(mut c, idx, e, owns, st, en)
        if owns { c.out_cl.push(e); c.out_cl.push(CL_MOVED) }
        return
    }
    if owns && by_take == MV_IF_OWNED && chk_lent(e) { return }
    if owns && (is_ref != 0 || chk_lent(e)) && (k == NK_CALL || k == NK_METHOD_CALL || k == NK_CAST || k == NK_TRY) {
        chk_cannot_move(mut c, "cannot move out of a borrowed value", st, en, "this expression returns a borrow; clone it or take the owned value")
    }
}

// A collection hands out its own value from these methods: fine for numbers and `str`, which are copied,
// but two owners for anything that has to be freed
fn chk_check_copy_out(mut c: ChkCtx, f: i64, msym: i64, st: i64, en: i64) {
    if g_n_mod[f] != g_chk_mod_std_collections || c.cur_mod == g_chk_mod_std_collections || !chk_type_node_owns(mut c, g_n_i1[f]) { return }
    var m = c_sym_str(c, msym)
    if str.starts_with(m, "__mono_mth_") { m = str.slice(m, 11, str.len(m)) }
    if str.starts_with(m, "get_index") || !(str.starts_with(m, "get") || str.starts_with(m, "val_at") || str.starts_with(m, "key_at") || m == "at" || str.starts_with(m, "at__")) { return }
    let help = if str.starts_with(m, "get") { "read it with `.with_get(key, |v| ...)`, or take it out with `.remove(key)`" } else { "read it in `.for_each(...)`, or take it out with `.remove(key)`" }
    chk_cannot_move(mut c, "cannot copy this value out of the collection, which still owns it", st, en, help)
}

fn chk_cannot_move(mut c: ChkCtx, msg: str, st: i64, en: i64, help: str) {
    if g_mod_is_rt[c.cur_mod] != 0 { return } // runtime modules free their memory by hand
    c_diag_error(mut c, "cannot_move_borrowed", msg, st, en, help)
}

// Whether `e` calls a function that returns a part of one of its arguments
fn chk_lent(e: i64) -> bool {
    var x = e
    while x >= 0 && g_n_kind[x] == NK_TRY { x = g_n_i0[x] }
    x >= 0 && (g_n_kind[x] == NK_CALL || g_n_kind[x] == NK_METHOD_CALL) && g_rp_a[x] > 0 && g_fn_lends.contains(g_rp_a[x] - 1)
}

// A struct or tuple takes what it is given, like any other owner. What the function only borrows can go into
// one too: the struct is then a view, and lives no longer than what it was made from.
fn chk_stored(mut c: ChkCtx, e: i64, ty: i64, tn: i64, tnode: i64, tup: i64) {
    let k: i64 = g_n_kind[e]
    if g_mod_is_rt[c.cur_mod] != 0 || c.cur_fn_is_generic_tmpl != 0 { return }
    let lent = chk_lent(e)
    if (!lent && k != NK_PATH && k != NK_FIELD_ACCESS && k != NK_INDEX) || !chk_type_owns(mut c, ty, tn, tnode, tup) { return }
    if lent { chk_kept(mut c, e, tnode); return }
    if chk_in_container(e) {
        chk_cannot_move(mut c, "cannot move an element out of a container by indexing it", g_n_start[e], g_n_end[e], "use `.pop()` or `.remove(i)` to take it out, or clone it")
        return
    }
    let idx = chk_root_loc(mut c, e)
    if idx < 0 { return }
    let fl: i64 = c.loc_flags[idx]
    if (fl & (LF_REF | LF_BORROWED | LF_ALIAS)) != 0 || ((fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0) || c.last_is_ref_val != 0 {
        if (fl & LF_ALIAS) != 0 && (chk_owner_of(c, idx) == 0 || c.loc_own_for[idx] >= 0 || chk_in_container(c.loc_own_e[idx])) {
            chk_cannot_move(mut c, str.concat("cannot store `", str.concat(c_sym_str(c, c.loc_sym[idx]), str.concat("`: ", chk_alias_reason(mut c, idx)))), g_n_start[e], g_n_end[e], "move the owner instead, or clone explicitly")
        } else {
            chk_kept(mut c, e, tnode)
            c.stored_prov = if c.last_prov != 0 { c.last_prov } else if (fl & LF_ALIAS) != 0 { chk_owner_of(c, idx) } else { idx + 1 }
            c.last_prov = c.stored_prov
        }
        return
    }
    c.last_tn = tn
    c.last_tnode = tnode
    c.last_tup = tup
    chk_move_out(mut c, e, ty, 0, -1)
}

fn chk_ev(mut c: ChkCtx, what: i64, view: i64, detail: i64) { c.out_ev.push(what); c.out_ev.push(view); c.out_ev.push(detail) }

// Whether `e` calls a function that may return a view of its arguments
fn chk_view_call(e: i64) -> bool {
    if (g_n_kind[e] != NK_CALL && g_n_kind[e] != NK_METHOD_CALL) || g_rp_a[e] <= 0 { return false }
    let ty: i64 = g_n_i1[g_rp_a[e] - 1]
    ty >= 0 && g_n_kind[ty] != NK_TY_REF && ast_ty_prov_sym(ty) > 0 && !g_fn_lends.contains(g_rp_a[e] - 1)
}

// Local `uid` may be any view that `e` may be
fn chk_take_views(mut c: ChkCtx, uid: i64, e: i64) {
    if e < 0 { return }
    let k: i64 = g_n_kind[e]
    if k == NK_BLOCK || k == NK_TRY { chk_take_views(mut c, uid, g_n_i0[e]) }
    else if k == NK_IF || k == NK_BINARY { chk_take_views(mut c, uid, g_n_i1[e]); chk_take_views(mut c, uid, g_n_i2[e]) }
    else if k == NK_CATCH { chk_take_views(mut c, uid, g_n_i0[e]); chk_take_views(mut c, uid, g_n_i1[e]) }
    else if k == NK_MATCH { for i in 0..ast_clen(e) { chk_take_views(mut c, uid, g_n_i2[ast_child(e, i)]) } }
    else if (k == NK_STRUCT_LIT && ast_has_view(c, e)) || chk_view_call(e) { c.vw_uid.push(uid); c.vw_of.push(e) }
    else if k == NK_PATH && g_rp_a[e] > 0 {
        for i in 0..c.vw_uid.len() { if c.vw_uid[i] == g_rp_a[e] { let v: i64 = c.vw_of[i]; c.vw_uid.push(uid); c.vw_of.push(v) } }
    }
}

fn ast_has_view(c: ChkCtx, e: i64) -> bool {
    var i: i64 = c.out_cl.len() - 2
    while i >= 0 && i + 4096 > c.out_cl.len() { if c.out_cl[i] == e && c.out_cl[i + 1] == CL_VIEW { return true }; i -= 2 }
    false
}

// Something happens to every view that local `i` may be, at any time: see `chk_flush_views`
fn chk_ev_local(mut c: ChkCtx, what: i64, i: i64, detail: i64) {
    c.vw_ev.push(if i >= 0 { c.loc_uid[i] } else { -1 })
    c.vw_ev.push(what)
    c.vw_ev.push(detail)
}

// The function has been checked: now it is known what its locals may be
fn chk_flush_views(mut c: ChkCtx) {
    for i in 0..c.vw_ev.len() / 3 {
        let what: i64 = c.vw_ev[i * 3 + 1]
        let d: i64 = c.vw_ev[i * 3 + 2]
        var any = false
        for j in 0..c.vw_uid.len() {
            if c.vw_uid[j] == c.vw_ev[i * 3] { any = true; if what != EV_PART { chk_ev(mut c, what, c.vw_of[j], if what == EV_ESC { 0 } else { d }) } }
        }
        // A view that is in something else must outlive the function with it, which nobody can arrange
        if (what == EV_RET && !any) || ((what == EV_ESC || what == EV_PART) && any && d > 0) { chk_ev(mut c, EV_RET, -1, d) }
    }
    c.vw_ev.clear()
    c.vw_uid.clear()
    c.vw_of.clear()
}

// `e` is what the current function, which returns `T of(x)`, returns
fn chk_returned_view(mut c: ChkCtx, e: i64, ty: i64) {
    if !chk_type_owns(mut c, ty, c.last_tn, c.last_tnode, c.last_tup) { return }
    if g_n_kind[e] == NK_STRUCT_LIT {
        // One that owns all it has is dropped the same way
        if !chk_mark_view(mut c, e) && c.last_tnode >= 1 {
            c.out_cl.push(e)
            c.out_cl.push(CL_VIEW)
            c.out_view.push(c.last_tnode - 1)
            c.out_view.push(e)
        }
        chk_ev(mut c, EV_RET, e, c.cur_fn_node)
        return
    }
    if chk_view_call(e) { chk_ev(mut c, EV_RET, e, c.cur_fn_node); return }
    chk_ev_local(mut c, EV_RET, if g_n_kind[e] == NK_PATH { loc_find_sym(mut c, g_n_sym0[e]) } else { -1 }, c.cur_fn_node)
}

// `e` replaces local `idx`. When that is a view, what it owns is gone then.
fn chk_self_parts(mut c: ChkCtx, e: i64, idx: i64) {
    if e < 0 { return }
    let k: i64 = g_n_kind[e]
    if k == NK_STRUCT_LIT { for i in 0..ast_clen(e) { chk_self_parts(mut c, g_n_i0[ast_child(e, i)], idx) } }
    else if k == NK_TUPLE { for i in 0..ast_clen(e) { chk_self_parts(mut c, ast_child(e, i), idx) } }
    else if k == NK_BLOCK { chk_self_parts(mut c, g_n_i0[e], idx) }
    else if k == NK_IF || k == NK_BINARY { chk_self_parts(mut c, g_n_i1[e], idx); chk_self_parts(mut c, g_n_i2[e], idx) }
    else if k == NK_MATCH { for i in 0..ast_clen(e) { chk_self_parts(mut c, g_n_i2[ast_child(e, i)], idx) } }
    else if k == NK_FIELD_ACCESS && loc_find_sym(mut c, root_place_sym(e)) == idx {
        var b = e
        while g_n_kind[g_n_i0[b]] == NK_FIELD_ACCESS { b = g_n_i0[b] }
        chk_ev_local(mut c, EV_SELF, idx, b)
    }
}

// Whether struct literal `e` was given something that belongs to somebody else. Marks it, and those in it, with CL_VIEW.
fn chk_mark_view(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_STRUCT_LIT {
        var view = false
        for i in 0..ast_clen(e) {
            let x: i64 = g_n_i0[ast_child(e, i)]
            if !chk_mark_view(mut c, x) { continue }
            view = true
            // Only what is kept as a whole can be told to the caller
            if c.cur_fn_ret_has_prov != 0 && (chk_is_branching(x) || g_n_kind[x] == NK_TUPLE) { chk_ev(mut c, EV_RET, -1, c.cur_fn_node) }
        }
        if view { c.out_cl.push(e); c.out_cl.push(CL_VIEW) }
        return view
    }
    if k == NK_TUPLE {
        var view = false
        for i in 0..ast_clen(e) { if chk_mark_view(mut c, ast_child(e, i)) { view = true } }
        return view
    }
    if k == NK_BLOCK { return chk_mark_view(mut c, g_n_i0[e]) }
    if k == NK_IF { let a = chk_mark_view(mut c, g_n_i1[e]); let b = chk_mark_view(mut c, g_n_i2[e]); return a || b }
    if k == NK_CATCH { let a = chk_mark_view(mut c, g_n_i0[e]); let b = chk_mark_view(mut c, g_n_i1[e]); return a || b }
    if k == NK_BINARY { let a = chk_mark_view(mut c, g_n_i1[e]); let b = chk_mark_view(mut c, g_n_i2[e]); return a || b }
    if k == NK_MATCH {
        var view = false
        for i in 0..ast_clen(e) { if chk_mark_view(mut c, g_n_i2[ast_child(e, i)]) { view = true } }
        return view
    }
    if k == NK_PATH || k == NK_FIELD_ACCESS || k == NK_CALL || k == NK_METHOD_CALL || k == NK_TRY {
        var i: i64 = c.out_cl.len() - 2
        while i >= 0 && i + 4096 > c.out_cl.len() { if c.out_cl[i] == e && c.out_cl[i + 1] == CL_KEPT { return true }; i -= 2 }
    }
    false
}

// Whether `e` may be an address cast to a type
fn chk_from_address(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_CAST { return !(g_n_kind[g_n_i0[e]] == NK_LIT_INT && g_n_i0[g_n_i0[e]] == 0) }
    if k == NK_BLOCK { return chk_from_address(g_n_i0[e]) }
    if k == NK_IF { return chk_from_address(g_n_i1[e]) || chk_from_address(g_n_i2[e]) }
    if k == NK_MATCH { for i in 0..ast_clen(e) { if chk_from_address(g_n_i2[ast_child(e, i)]) { return true } } }
    false
}

// Whether `e` is an address, which somebody else may own, or a name for a value of unknown type, which goes to a field of type `fty` that owns what it has
fn chk_unknown(mut c: ChkCtx, e: i64, ty: i64, tnode: i64, fty: i64) -> bool {
    if chk_from_address(e) { return fty < 0 || chk_type_node_owns(mut c, fty) }
    ty == TY_ANY && tnode == 0 && (g_n_kind[e] == NK_PATH || g_n_kind[e] == NK_FIELD_ACCESS || g_n_kind[e] == NK_INDEX) && (fty < 0 || chk_type_node_owns(mut c, fty))
}

// The value of `e` goes into a struct or tuple but still belongs to somebody else
fn chk_kept(mut c: ChkCtx, e: i64, tnode: i64) {
    c.view_acc = 1
    c.out_cl.push(e)
    c.out_cl.push(CL_KEPT)
    if g_n_kind[e] == NK_CALL || g_n_kind[e] == NK_METHOD_CALL { return }
    let idx = chk_root_loc(mut c, e)
    chk_ev_local(mut c, if g_n_kind[e] == NK_PATH { EV_ESC } else { EV_PART }, idx, if c.cur_fn_ret_has_prov != 0 { c.cur_fn_node } else { 0 })
    let own: i64 = if idx >= 0 { c.loc_own_e[idx] } else { -1 }
    if own >= 0 && g_n_kind[e] == NK_PATH && g_n_kind[own] == NK_FIELD_ACCESS { chk_part(mut c, PART_AT, own); c.out_kept.push(own); return }
    if own >= 0 { chk_part(mut c, tnode, chk_tnode_from_type_node(mut c, chk_elem_ty_node(mut c, -1, c.last_field_ty))) }
    else { chk_part(mut c, PART_AT, e) }
    if g_n_kind[e] == NK_FIELD_ACCESS { c.out_kept.push(e) }
}

// Whether `e` names an element of a container, or a field of one
fn chk_in_container(e: i64) -> bool {
    var b = e
    while b >= 0 && (g_n_kind[b] == NK_FIELD_ACCESS || g_n_kind[b] == NK_INDEX) {
        if g_n_kind[b] == NK_INDEX && (g_n_i1[b] < 0 || g_n_kind[g_n_i1[b]] != NK_RANGE) { return true }
        b = g_n_i0[b]
    }
    false
}

// `e` (type `ty`, details in `c.last_*`) is what the function returns: the caller becomes its owner
fn chk_returned(mut c: ChkCtx, e: i64, ty: i64) {
    let k: i64 = g_n_kind[e]
    if k != NK_PATH && k != NK_FIELD_ACCESS && k != NK_INDEX { return }
    if c.last_prov != 0 || c.last_is_ref_val != 0 || !chk_type_owns(mut c, ty, c.last_tn, c.last_tnode, c.last_tup) { return }
    if k != NK_PATH && chk_in_container(e) {
        chk_cannot_move(mut c, "cannot move an element out of a container by indexing it", g_n_start[e], g_n_end[e], "use `.pop()` or `.remove(i)` to take it out, or clone it")
        return
    }
    let idx = loc_find_sym(mut c, root_place_sym(e))
    // A closure can give what it captured away only once
    if idx >= 0 && idx < c.closure_loc_base && (c.loc_flags[idx] & LF_ALIAS) == 0 {
        chk_moved_from(mut c, idx, e, true, g_n_start[e], g_n_end[e])
        return
    }
    if k != NK_PATH { return }
    if idx >= 0 && (c.loc_flags[idx] & LF_ALIAS) != 0 && (c.loc_own_for[idx] >= 0 || (chk_owner_of(c, idx) == 0 && c.loc_own_e[idx] >= 0)) {
        chk_cannot_move(mut c,
            str.concat("cannot return `", str.concat(c_sym_str(c, g_n_sym0[e]), str.concat("`: ", chk_alias_reason(mut c, idx)))),
            g_n_start[e], g_n_end[e], "move the owner instead, or clone explicitly"
        )
    }
}

fn chk_set_owner(mut c: ChkCtx, i: i64, owner: i64) {
    if owner > 0 && owner <= c.stat_n { c.stat_seen = 1 }
    c.loc_own[i] = owner
    c.loc_own_uid[i] = if owner > 0 { c.loc_uid[owner - 1] } else { 0 }
}

fn chk_owner_of(c: ChkCtx, i: i64) -> i64 {
    let own: i64 = c.loc_own[i]
    if own > 0 && own <= c.loc_uid.len() && c.loc_uid[own - 1] == c.loc_own_uid[i] { own } else { 0 }
}

fn chk_alias_reason(mut c: ChkCtx, idx: i64) -> str {
    let own = chk_owner_of(c, idx)
    if own > 0 { return str.concat("it shares its value with `", str.concat(c_sym_str(c, c.loc_sym[own - 1]), "`")) }
    "its value is owned elsewhere"
}

// `idx` (or the field `e` of it) was just moved: nothing that shared the value may be used again
fn chk_moved_from(mut c: ChkCtx, idx: i64, e: i64, owns: bool, st: i64, en: i64) {
    if c.loop_nloc.len() > 0 {
        c.mv_log.push(c.loc_uid[idx])
        c.mv_log.push(st)
        c.mv_log.push(en)
    }
    if idx < c.closure_loc_base && (owns || chk_is_noncopy_type(c.loc_ty[idx], c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx])) {
        if c.cl_is_move == 0 && owns {
            chk_cannot_move(mut c,
                str.concat("cannot move captured `", str.concat(c_sym_str(c, c.loc_sym[idx]), "` out of a closure that borrows it")),
                st, en, "write `move || ...` so the closure owns it, or clone it"
            )
        }
        if owns { c.cl_consumes = 1 }
    }
    if !owns { return }
    let whole = g_n_kind[e] == NK_PATH
    chk_mark_sharers(mut c, idx, whole, if whole { "" } else { place_proj_key(e) })
    // A pattern binding takes part of the value it was matched from
    var x = idx
    while whole && (c.loc_flags[x] & LF_ALIAS) == 0 && chk_owner_of(c, x) > 0 {
        let o = chk_owner_of(c, x) - 1
        if (c.loc_flags[o] & LF_MOVED) != 0 { break }
        c.loc_flags[o] = (c.loc_flags[o] | LF_MOVED) & ~LF_MUST_LIVE
        if o < c.closure_loc_base && x >= c.closure_loc_base { chk_moved_from(mut c, o, c.loc_own_e[x], true, st, en); break }
        if c.loop_nloc.len() > 0 {
            c.mv_log.push(c.loc_uid[o])
            c.mv_log.push(st)
            c.mv_log.push(en)
        }
        chk_mark_sharers(mut c, o, false, "")
        x = o
    }
}

// `idx` lost its value (or just the place `key`): so did every local reading through it.
// `parts` also covers the values a pattern bound out of it.
fn chk_mark_sharers(mut c: ChkCtx, idx: i64, parts: bool, key: str) {
    var j: i64 = 0
    while j < c.loc_flags.len() {
        let fl: i64 = c.loc_flags[j]
        if j != idx && (fl & (LF_MOVED | LF_REF)) == 0 {
            let borrows = (fl & (LF_ALIAS | LF_BORROWED)) != 0
            if (chk_owner_of(c, j) == idx + 1 && (borrows || (parts && c.loc_own_e[j] >= 0))) || ((fl & LF_BORROWED) != 0 && prov_has(mut c, c.loc_prov[j], idx + 1)) {
                let jkey = place_proj_key(c.loc_own_e[j])
                if str.len(key) == 0 || str.len(jkey) == 0 || places_overlap(jkey, key) {
                    c.loc_flags[j] = fl | LF_MOVED
                    chk_mark_sharers(mut c, j, true, "")
                }
            }
        }
        j += 1
    }
}

// A `static mut` that owns something is like a local of every function that names it, for what goes on in that
// function: one of the first locals, without a name that `loc_find_sym` finds, stands for it.

// Finds where the program names such statics
fn chk_find_statics() {
    g_stat_use = Vec[i64].new()
    g_stat_sw = Vec[i64].new()
    g_stat_sc = Vec[i64].new()
    g_stat_sg = Vec[i64].new()
    var names = Bytes.zeroed(sym_count() + 1)
    var some = false
    var c = chk_ctx_new(0)
    for i in 0..g_n_kind.len() {
        if g_n_kind[i] != NK_STATIC || g_n_i2[i] == 0 || g_n_i0[i] < 0 || g_n_mod[i] < 0 || g_mod_is_rt[g_n_mod[i]] != 0 { continue }
        if chk_type_node_owns(mut c, g_n_i0[i]) { names[g_n_sym0[i]] = 1; some = true }
    }
    if !some { return }
    for i in 0..g_n_kind.len() {
        let k: i64 = g_n_kind[i]
        if (k != NK_PATH && k != NK_FIELD_ACCESS) || names[g_n_sym0[i]] == 0 { continue }
        var m: i64 = g_n_mod[i]
        if k == NK_FIELD_ACCESS {
            let b: i64 = g_n_i0[i]
            if b < 0 || g_n_kind[b] != NK_PATH { continue }
            m = mod_resolve_alias_sym(m, g_n_sym0[b])
        }
        let d = if m >= 0 { if k == NK_PATH { mod_resolve_local_pure(m, g_n_sym0[i]).nid } else { mod_resolve_member_pure(m, g_n_sym0[i]).nid } } else { -1 }
        if d >= 0 && g_n_kind[d] == NK_STATIC && g_n_i2[d] != 0 && g_mod_is_rt[g_n_mod[d]] == 0 && chk_type_node_owns(mut c, g_n_i0[d]) {
            g_stat_use.push((g_n_mod[i] << 32) | g_n_start[i])
            g_stat_use.push(d)
        }
    }
    sort_pairs(mut g_stat_use)
}

// Sorts pairs by their first value, by merging
fn sort_pairs(mut v: Vec[i64]) {
    let n = v.len() / 2
    var sorted = true
    for i in 1..n { if v[i * 2] < v[i * 2 - 2] { sorted = false; break } }
    if sorted { return }
    var w: i64 = 1
    while w < n {
        var old = Vec[i64].with_capacity(v.len())
        for x in v { old.push(x) }
        var lo: i64 = 0
        while lo < n {
            let mid = if lo + w < n { lo + w } else { n }
            let hi = if mid + w < n { mid + w } else { n }
            var a = lo
            var b = mid
            for at in lo..hi {
                let left = b >= hi || (a < mid && old[a * 2] <= old[b * 2])
                let i = if left { a } else { b }
                if left { a += 1 } else { b += 1 }
                v[at * 2] = old[i * 2]
                v[at * 2 + 1] = old[i * 2 + 1]
            }
            lo = hi
        }
        w *= 2
    }
}

// Makes the first locals those that stand for the statics named in function or test `f`
fn chk_push_statics(mut c: ChkCtx, f: i64) {
    c.stat_n = 0
    c.stat_seen = 0
    let n = if g_mod_is_rt[c.cur_mod] == 0 { g_stat_use.len() / 2 } else { 0 }
    if n == 0 || c.loc_flags.len() != 0 { return }
    let from = (c.cur_mod << 32) | g_n_start[f]
    let to = (c.cur_mod << 32) | g_n_end[f]
    var lo = chk_stat_use_at(from)
    while lo < n && g_stat_use[lo * 2] < to {
        let d: i64 = g_stat_use[lo * 2 + 1]
        lo += 1
        var seen = false
        for j in 0..c.stat_n { if c.loc_sym[j] == -1 - d { seen = true } }
        if seen { continue }
        let ty: i64 = g_n_i0[d]
        loc_push_full(mut c, 0, LF_PARAM, 0, 0, chk_ty_from_type_node(mut c, ty), chk_tname_from_type_node(mut c, ty), chk_tnode_from_type_node(mut c, ty), chk_tup_from_type_node(mut c, ty), ITY_NONE, -1)
        c.loc_sym[c.stat_n] = -1 - d
        c.loc_ty_node[c.stat_n] = ty
        c.stat_n += 1
    }
}

// The static that `e` is or is in, or -1
fn chk_root_static(mut c: ChkCtx, e: i64) -> i64 {
    var b = e
    while b >= 0 && ((g_n_kind[b] == NK_FIELD_ACCESS && !(g_n_kind[g_n_i0[b]] == NK_PATH && loc_find_sym(mut c, g_n_sym0[g_n_i0[b]]) < 0 && mod_resolve_alias_sym(c.cur_mod, g_n_sym0[g_n_i0[b]]) >= 0)) || g_n_kind[b] == NK_INDEX || (g_n_kind[b] == NK_UNARY && (g_n_i0[b] == UOP_MUT || g_n_i0[b] == UOP_TAKE))) {
        b = if g_n_kind[b] == NK_UNARY { g_n_i1[b] } else { g_n_i0[b] }
    }
    if b < 0 { return -1 }
    let d = if g_n_kind[b] == NK_PATH { if loc_find_sym(mut c, g_n_sym0[b]) >= 0 { -1 } else { mod_resolve_local_pure(c.cur_mod, g_n_sym0[b]).nid } }
        else if g_n_kind[b] == NK_FIELD_ACCESS { mod_resolve_member_pure(mod_resolve_alias_sym(c.cur_mod, g_n_sym0[g_n_i0[b]]), g_n_sym0[b]).nid } else { -1 }
    if d >= 0 && g_n_kind[d] == NK_STATIC { d } else { -1 }
}

// The local at the root of `e`, or the one that stands for the static there
fn chk_root_loc(mut c: ChkCtx, e: i64) -> i64 {
    let idx = loc_find_sym(mut c, root_place_sym(e))
    if idx >= 0 || c.stat_n == 0 { return idx }
    let d = chk_root_static(mut c, e)
    if d >= 0 { for j in 0..c.stat_n { if c.loc_sym[j] == -1 - d { return j } } }
    -1
}

// Whether the function goes on to use local `j` after offset `from`
fn chk_used_after(mut c: ChkCtx, j: i64, from: i64) -> bool {
    if c.loc_lu_from[j] < 0 || from < c.loc_lu_from[j] {
        c.loc_lu_from[j] = from
        c.loc_lu[j] = find_last_use_after(c.cur_fn_body, c.loc_sym[j], from)
    }
    c.loc_lu[j] > from
}

// Local `idx` was given `e`, which borrows from a static: notes from which
fn chk_from_statics(mut c: ChkCtx, idx: i64, e: i64) {
    if c.stat_n == 0 || e < 0 || c.stat_n > 62 { return }
    let p: i64 = c.loc_prov[idx]
    if !prov_has(mut c, p, PROV_STATIC_OWN) && !prov_has(mut c, p, PROV_STATIC_REF) { return }
    if (c.loc_flags[idx] & LF_REF) == 0 && (c.loc_ty[idx] == TY_ANY || c.loc_ty[idx] == TY_INT || c.loc_ty[idx] == TY_STR || c.loc_ty[idx] == TY_BOOL || c.loc_ty[idx] == TY_FLOAT || c.loc_ty[idx] == TY_FN || c.loc_ty[idx] == TY_UNIT) { return }
    var mask: i64 = c.loc_stat[idx]
    let to = (c.cur_mod << 32) | g_n_end[e]
    var i = chk_stat_use_at((c.cur_mod << 32) | g_n_start[e])
    while i * 2 < g_stat_use.len() && g_stat_use[i * 2] < to {
        for j in 0..c.stat_n { if c.loc_sym[j] == -1 - g_stat_use[i * 2 + 1] { mask = mask | (1 << j) } }
        i += 1
    }
    for j in c.stat_n..c.loc_flags.len() { if c.loc_stat[j] != 0 && j != idx && c.loc_sym[j] > 0 && find_last_use_after(e, c.loc_sym[j], 0) > 0 { mask = mask | c.loc_stat[j] } }
    c.loc_stat[idx] = mask
    if mask != 0 { c.stat_seen = 1 }
}

// The first entry of `g_stat_use` that is not before `from`
fn chk_stat_use_at(from: i64) -> i64 {
    var lo: i64 = 0
    var hi = g_stat_use.len() / 2
    while lo < hi {
        let mid = (lo + hi) / 2
        if g_stat_use[mid * 2] < from { lo = mid + 1 } else { hi = mid }
    }
    lo
}

// Static `at` was changed here, or may have been by `call`: what borrows from it is gone
fn chk_static_parts(mut c: ChkCtx, at: i64, place: i64, kind: i64, call: i64) {
    for j in c.stat_n..c.loc_flags.len() {
        if c.loc_stat[j] == 0 || (at >= 0 && (c.loc_stat[j] & (1 << at)) == 0) || (c.loc_flags[j] & LF_MOVED) != 0 || (kind == RW_ADD && (c.loc_flags[j] & LF_REF) == 0) { continue }
        let again = c.loop_nloc.len() > 0 && j < c.loop_nloc[c.loop_nloc.len() - 1]
        if !chk_used_after(mut c, j, if again { chk_loop_from(c, g_n_start[place]) } else { g_n_end[place] }) { continue }
        if call >= 0 { chk_mark_stale(mut c, j, call, ST_STATIC, -1, -1); continue }
        c.loc_flags[j] = c.loc_flags[j] | LF_MOVED
        if again { c.mv_log.push(c.loc_uid[j]); c.mv_log.push(g_n_start[place]); c.mv_log.push(g_n_end[place]) }
    }
}

// `place`, when that is in a static, is written to
fn chk_static_write(mut c: ChkCtx, place: i64, kind: i64) {
    let j = if c.stat_n > 0 { chk_root_loc(mut c, place) } else { -1 }
    if j < 0 || j >= c.stat_n { return }
    if c.stat_seen != 0 { chk_static_parts(mut c, j, place, kind, -1) }
    c.out_sw.push(c.cur_fn_node)
    c.out_sw.push(-1 - c.loc_sym[j])
    c.out_sw.push(place)
    c.out_sw.push(kind)
    if c.closure_loc_base > 0 { c.out_sw.push(-1); c.out_sw.push(-1 - c.loc_sym[j]); c.out_sw.push(place); c.out_sw.push(kind) }
}

// The function that `call` runs, -1 when nobody knows, or -2 for one that cannot touch a static of the program
fn chk_static_callee(call: i64) -> i64 {
    for i in 0..ast_clen(call) { let a: i64 = g_n_i0[ast_child(call, i)]; if g_rp_a[call] <= 0 && a >= 0 && g_n_kind[a] == NK_CLOSURE { return -1 } }
    if g_rp_a[call] > 0 { let f = g_rp_a[call] - 1; return if g_n_kind[f] != NK_FN || (g_n_mod[f] >= 0 && g_mod_is_rt[g_n_mod[f]] != 0) { -2 } else { f } }
    if g_n_kind[call] == NK_CALL && g_rp_a[call] == 0 { -1 } else { -2 }
}

// After `call`, names for parts of statics may be names for something that is gone
fn chk_static_call(mut c: ChkCtx, e: i64) {
    let f = chk_static_callee(e)
    if f == -2 { return }
    c.out_sc.push(c.cur_fn_node)
    c.out_sc.push(f)
    if c.closure_loc_base > 0 { c.out_sc.push(-1); c.out_sc.push(f) }
    if c.stat_n == 0 { return }
    if c.stat_seen != 0 { chk_static_parts(mut c, -1, e, RW_ALL, e) }
    for j in c.stat_n..(if c.stat_seen != 0 { c.loc_flags.len() } else { c.stat_n }) {
        if (c.loc_flags[j] & (LF_MOVED | LF_REF)) != 0 || c.loc_own_e[j] < 0 { continue }
        let own = chk_static_owner(c, j)
        if own < 0 || (c.loc_sym[j] == 0 && c.loc_const[j] == 0) { continue }
        let again = c.loop_nloc.len() > 0 && j < c.loop_nloc[c.loop_nloc.len() - 1]
        if c.loc_sym[j] != 0 && !chk_used_after(mut c, j, if again { chk_loop_from(c, g_n_start[e]) } else { g_n_end[e] }) { continue }
        chk_mark_stale(mut c, j, e, ST_STATIC, own, -1)
    }
    if f < 0 { return }
    // It also must not change what it was given a part of
    var n: i64 = 0
    while n < ast_clen(f) && g_n_kind[ast_child(f, n)] == NK_PARAM { n += 1 }
    let na = ast_clen(e)
    for i in 0..n {
        let p = ast_child(f, i)
        let ai = i - (n - na)
        let a: i64 = if ai >= 0 { g_n_i0[ast_child(e, ai)] } else if g_n_kind[e] == NK_METHOD_CALL { g_n_i0[e] } else { -1 }
        if a < 0 || g_n_i0[p] == PM_TAKE || g_n_i0[p] == PM_MUT || (g_n_i1[p] >= 0 && !chk_type_node_owns(mut c, g_n_i1[p])) { continue }
        let r = chk_root_loc(mut c, a)
        let own = if r >= 0 && r < c.stat_n { r } else if r >= 0 { chk_static_owner(c, r) } else { -1 }
        if own < 0 { continue }
        c.out_sg.push(a)
        c.out_sg.push(e)
        c.out_sg.push(if r < c.stat_n { a } else { c.loc_own_e[r] })
        c.out_sg.push(SG_ARG)
        c.out_sg.push(-1 - c.loc_sym[own])
    }
}

// The static whose value local `j` names all or a part of, as a local, or -1
fn chk_static_owner(c: ChkCtx, j: i64) -> i64 {
    var i = j
    for _n in 0..8 {
        let o = chk_owner_of(c, i) - 1
        if o < 0 { return -1 }
        if o < c.stat_n { return o }
        i = o
    }
    -1
}

const ST_STATIC: i64 = 1 << 40 // `st_arg` when a call may replace part of a static
const SG_AGAIN: i64 = 1
const SG_ITEM: i64 = 2 // the name is for an element of the place
const SG_VIEW: i64 = 4 // ... which is stored in the buffer itself
const SG_ARG: i64 = 8 // the place is an argument
const SG_DEEP: i64 = 32 // the name is for something in `part`, or for all of a static when that is -1
const SG_COPY: i64 = 16 // ... and it is as good to copy it

// `a.b[i].c` as text in which a prefix is what contains it
fn chk_place_text(e: i64) -> str {
    if e < 0 { return "" }
    let k: i64 = g_n_kind[e]
    if k == NK_UNARY { return chk_place_text(g_n_i1[e]) }
    if k == NK_FIELD_ACCESS { return str.concat(chk_place_text(g_n_i0[e]), str.concat("." , str.concat(sym_str(g_n_sym0[e]), "/"))) }
    if k == NK_INDEX { return str.concat(chk_place_text(g_n_i0[e]), "[]/") }
    ""
}

// The text of `place` from static `d` on
fn chk_static_text(d: i64, place: i64) -> str {
    let t = chk_place_text(place)
    let name = str.concat(".", str.concat(sym_str(g_n_sym0[d]), "/"))
    var b = place
    while b >= 0 && g_n_kind[b] != NK_PATH { b = if g_n_kind[b] == NK_UNARY { g_n_i1[b] } else { g_n_i0[b] } }
    // `module.static`
    if b >= 0 && g_n_sym0[b] != g_n_sym0[d] && str.starts_with(t, name) { str.slice(t, str.len(name), str.len(t)) } else { t }
}

// Names for parts of statics, used after a call that may have replaced those, and calls that get a part of a static
// and may replace it while they have it
fn chk_report_static_gone() {
    if g_stat_sg.len() == 0 || g_stat_sw.len() == 0 { return }
    var from = Vec[i64].new() // who calls: (callee, caller), by callee
    for i in 0..g_stat_sc.len() / 2 { from.push(g_stat_sc[i * 2 + 1]); from.push(g_stat_sc[i * 2]) }
    sort_pairs(mut from)
    var first = HashMap.with_capacity(64)
    for i in 0..from.len() / 2 { let at = from.len() / 2 - 1 - i; first.insert(from[at * 2], at) }
    var last: i64 = -1
    for i in 0..g_stat_sg.len() / 5 {
        let u = g_stat_sg[i * 5]
        let call = g_stat_sg[i * 5 + 1]
        let part = g_stat_sg[i * 5 + 2]
        let how = g_stat_sg[i * 5 + 3]
        let d = g_stat_sg[i * 5 + 4]
        if u == last { continue }
        let text = str.concat(chk_static_text(d, part), if (how & SG_ITEM) != 0 { "[]/" } else { "" })
        var seen = HashSet.new()
        var todo = Vec[i64].new()
        for w in 0..g_stat_sw.len() / 4 {
            if g_stat_sw[w * 4 + 1] != d { continue }
            let kind = g_stat_sw[w * 4 + 3]
            let t = chk_static_text(d, g_stat_sw[w * 4 + 2])
            let hit = if (how & (SG_ARG | SG_DEEP)) != 0 && str.starts_with(t, text) { kind != RW_ADD || (how & SG_VIEW) != 0 }
                else if kind == RW_SET { str.starts_with(text, t) }
                else if kind == RW_ALL { str.starts_with(text, t) && str.len(text) > str.len(t) }
                else { str.starts_with(text, str.concat(t, "[]/")) && (kind != RW_ADD || (how & SG_VIEW) != 0) }
            if hit { todo.push(g_stat_sw[w * 4]) }
        }
        let f = chk_static_callee(call)
        while todo.len() > 0 && !seen.contains(f) {
            let g = todo.pop()
            if seen.contains(g) { continue }
            seen.insert(g)
            var at: i64 = first.get_or(g, from.len())
            while at * 2 < from.len() && from[at * 2] == g { todo.push(from[at * 2 + 1]); at += 1 }
        }
        if !seen.contains(f) { continue }
        if (how & SG_COPY) != 0 { g_chk_view_copy.insert(if (how & SG_ITEM) != 0 { u } else { part }); continue }
        last = u
        let name = str.concat("`", str.concat(if part < 0 { sym_str(g_n_sym0[d]) } else { place_proj_key(part) }, "`"))
        let help = "use it before the call, or clone it"
        if (how & SG_ARG) != 0 { diag_error("use_after_move", str.concat("this call may replace something in the static that ", str.concat(name, " is, or is in, and goes on using it")), g_n_start[u], g_n_end[u], "pass a clone, or let the function read the static itself") }
        else if (how & SG_AGAIN) != 0 { diag_error("use_after_move", str.concat("this call may replace ", str.concat(name, ", which has another name that the loop uses again")), g_n_start[call], g_n_end[call], help) }
        else { diag_error("use_after_move", str.concat("`", str.concat(sym_str(g_n_sym0[u]), str.concat("` may be gone: it names all or a part of ", str.concat(name, str.concat(", which the call on line ", str.concat(chk_line_of(g_n_start[call]), " may replace")))))), g_n_start[u], g_n_end[u], help) }
    }
}

// Reading a place without `take` leaves the value where it was: slot + 1 of the local that holds it,
// -1 when something else does, 0 when `e` is not a place or owns nothing
fn chk_shared_owner(mut c: ChkCtx, e: i64, ty: i64, tn: i64, tnode: i64, tup: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k != NK_PATH && k != NK_FIELD_ACCESS && k != NK_INDEX { return 0 }
    // Element types are often unknown here: assume the worst, which matters only if it is moved
    if (ty == TY_ANY || (ty == TY_NAMED && tn == 0 && tnode == 0 && tup <= 0)) && k != NK_PATH { return if chk_root_loc(mut c, e) >= 0 || k == NK_INDEX { -1 } else { 0 } }
    if !chk_type_owns(mut c, ty, tn, tnode, tup) { return 0 }
    let root = root_place_sym(e)
    let idx = if root > 0 { chk_root_loc(mut c, e) } else { -1 }
    if idx >= 0 { return idx + 1 }
    if root > 0 && k != NK_INDEX {
        let sym = c_resolve_local_sym(mut c, c.cur_mod, root)
        if sym < 0 || g_n_kind[sym] != NK_STATIC { return 0 }
    }
    if k == NK_FIELD_ACCESS && root <= 0 { return 0 }
    -1
}

// `x = v` makes `x` the owner when `v` was one; `v` stays readable as an alias of it
fn chk_assign_owner(mut c: ChkCtx, idx: i64, val: i64, fl: i64) -> i64 {
    c.loc_own_e[idx] = val
    let shared = if (fl & LF_REF) != 0 { 0 } else { chk_shared_owner(mut c, val, c.loc_ty[idx], c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx]) }
    if shared > 0 && shared != idx + 1 && g_n_kind[val] == NK_PATH {
        let v = shared - 1
        let vfl: i64 = c.loc_flags[v]
        if (vfl & (LF_REF | LF_ALIAS | LF_BORROWED)) == 0 && ((vfl & LF_PARAM) == 0 || (vfl & LF_TAKE_PARAM) != 0) && chk_owner_of(c, v) == 0 && v >= c.closure_loc_base {
            chk_set_owner(mut c, idx, 0)
            chk_set_owner(mut c, v, idx + 1)
            c.loc_own_e[v] = -1
            c.loc_flags[v] = vfl | LF_ALIAS
            return fl & ~LF_ALIAS
        }
    }
    chk_set_owner(mut c, idx, if shared > 0 { shared } else { 0 })
    if shared != 0 { fl | LF_ALIAS } else { fl & ~LF_ALIAS }
}

// Who owns what a pattern would bind: slot + 1 of a local, 0 for a fresh value, -1 for a borrow
fn chk_scrut_owner(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx < 0 {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[e])
            return if sym >= 0 && g_n_kind[sym] == NK_STATIC { -1 } else { 0 }
        }
        let fl: i64 = c.loc_flags[idx]
        if (fl & (LF_REF | LF_BORROWED | LF_ALIAS)) != 0 || ((fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0) { return -1 }
        return idx + 1
    }
    if k == NK_FIELD_ACCESS || k == NK_INDEX { return -1 }
    if (k == NK_CALL || k == NK_METHOD_CALL || k == NK_TRY) && (c.last_is_ref_val != 0 || chk_lent(e)) { return -1 }
    0
}

// Locals from `mark` on were bound by a pattern matched against `scrut`, owned by `owner`
fn chk_set_pat_owner(mut c: ChkCtx, mark: i64, owner: i64, scrut: i64, pat: i64, body: i64) {
    for j in mark..c.loc_flags.len() { c.loc_pat[j] = pat; c.loc_body[j] = body }
    if owner == 0 { return }
    var i = mark
    while i < c.loc_flags.len() {
        if c.loc_own[i] == 0 && (c.loc_flags[i] & LF_ALIAS) == 0 {
            if owner > 0 {
                chk_set_owner(mut c, i, owner)
                c.loc_own_e[i] = scrut
            } else if chk_type_owns(mut c, c.loc_ty[i], c.loc_tname[i], c.loc_tnode[i], c.loc_tup[i]) {
                c.loc_flags[i] = c.loc_flags[i] | LF_ALIAS
                c.loc_own_e[i] = scrut
                let root = if g_n_kind[scrut] == NK_FIELD_ACCESS || g_n_kind[scrut] == NK_PATH { chk_root_loc(mut c, scrut) } else { -1 }
                if root >= 0 && root < mark && (g_n_kind[scrut] == NK_FIELD_ACCESS || root < c.stat_n) {
                    chk_set_owner(mut c, i, root + 1)
                    c.loc_own_for[i] = scrut
                }
            }
        }
        i += 1
    }
}

// A loop body runs again, so a value from outside it can be moved only on a path that leaves the loop
fn chk_loop_enter(mut c: ChkCtx) {
    let n = c.loc_flags.len()
    c.loop_nloc.push(n)
    var i: i64 = 0
    while i < n { c.loop_mv.push(c.loc_flags[i] & LF_MOVED); i += 1 }
    i = 0
    while i < n { c.loop_mv.push(0); i += 1 }
}

fn chk_loop_again(mut c: ChkCtx, loop_st: i64, st: i64, en: i64) {
    if c.loop_nloc.len() == 0 { return }
    let n: i64 = c.loop_nloc[c.loop_nloc.len() - 1]
    let base = c.loop_mv.len() - 2 * n
    var i: i64 = 0
    while i < n {
        if (c.loc_flags[i] & (LF_STALE | LF_MOVED)) == LF_STALE && find_last_use_after(c.cur_fn_body, c.loc_sym[i], loop_st) > 0 { chk_stale_use(mut c, i, c.loc_own_e[i], loop_st, GONE_AGAIN) }
        if (c.loc_flags[i] & LF_MOVED) != 0 && c.loop_mv[base + i] == 0 {
            c.loop_mv[base + i] = LF_MOVED
            var ms = st
            var me = en
            var l: i64 = 0
            while l < c.mv_log.len() {
                if c.mv_log[l] == c.loc_uid[i] { ms = c.mv_log[l + 1]; me = c.mv_log[l + 2] }
                l += 3
            }
            let gone = chk_part_of_live(mut c, i) || (c.loc_own_e[i] >= 0 && g_n_kind[c.loc_own_e[i]] == NK_CLOSURE)
            c_diag_error(mut c,
                "use_after_move",
                str.concat("`", str.concat(c_sym_str(c, c.loc_sym[i]), if gone { "` still has what this replaces, and the loop may use it again" } else { "` is moved here, and the loop may run again" })),
                ms, me,
                "clone it, `break` after the move, or assign it a new value before the next iteration"
            )
        } else if (c.loc_flags[i] & (LF_MOVED | LF_ALIAS)) == LF_ALIAS && c.loc_own[i] == 0 && c.loc_own_e[i] == -1 {
            var l: i64 = 0
            while l < c.mv_log.len() {
                if c.mv_log[l] == 0 - c.loc_uid[i] && c.mv_log[l + 1] >= loop_st {
                    c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, c.loc_sym[i]), "` is stored here, and the loop may run again")), c.mv_log[l + 1], c.mv_log[l + 2], "clone it, or `break` afterwards")
                    c.mv_log[l] = 0
                }
                l += 3
            }
        }
        i += 1
    }
    chk_source_again(mut c, n + 1, loop_st)
    i = 0
    while i < c.hole_loc.len() {
        if c.hole_loc[i] < n && c.hole_st[i] >= loop_st {
            c_diag_error(mut c,
                "use_after_move",
                str.concat("field `", str.concat(c_sym_str(c, c.loc_sym[c.hole_loc[i]]), str.concat(".", str.concat(c_sym_str(c, c.hole_fsym[i]), "` is moved here, and the loop may run again")))),
                c.hole_st[i], c.hole_en[i],
                "clone it, `break` after the move, or refill the field before the next iteration"
            )
            c.hole_st[i] = -1
        }
        i += 1
    }
}

fn chk_can_iterate(mut c: ChkCtx, e: i64, ty: i64, tn: i64, tnode: i64) -> bool {
    if e < 0 || g_n_kind[e] == NK_RANGE { return true }
    if ty == TY_INT || ty == TY_BOOL || ty == TY_FLOAT || ty == TY_FN || ty == TY_UNIT { return false }
    if ty != TY_NAMED { return true }
    if tnode >= 1 { return (g_n_kind[tnode - 1] != NK_STRUCT && g_n_kind[tnode - 1] != NK_ENUM) || chk_impl_method_by_tnode(tnode, SYM_NEXT) >= 0 }
    let name = if tn > 0 { c_sym_str(c, tn) } else { "" }
    !(name == "HashMap" || name == "HashSet" || name == "StrMap" || name == "Dict" || name == "Deque" || name == "BinaryHeap" || name == "BitSet")
}

// Local `i` stands for the container that a `for` loop goes through. The body may not replace it or, when the
// elements own something, remove any, and then go on.
fn chk_source_again(mut c: ChkCtx, i: i64, loop_st: i64) {
    if i >= c.loc_flags.len() || c.loc_sym[i] != 0 || c.loc_own_for[i] < 0 || g_n_start[c.loc_own_for[i]] != loop_st { return }
    let src: i64 = c.loc_own_e[i]
    if (c.loc_flags[i] & LF_MOVED) != 0 {
        c_diag_error(mut c, "use_after_move", str.concat("the loop goes on reading `", str.concat(place_proj_key(src), "`, which its body replaces or removes elements from")), g_n_start[src], g_n_end[src], "`break` after the change, or change it after the loop")
    } else if (c.loc_flags[i] & LF_STALE) != 0 { chk_stale_use(mut c, i, src, loop_st, GONE_AGAIN) }
    c.loc_flags[i] = c.loc_flags[i] & ~(LF_MOVED | LF_STALE)
}

fn chk_loop_break(mut c: ChkCtx) {
    if c.loop_nloc.len() == 0 { return }
    let n: i64 = c.loop_nloc[c.loop_nloc.len() - 1]
    let base = c.loop_mv.len() - n
    var i: i64 = 0
    while i < n {
        if (c.loc_flags[i] & LF_MOVED) != 0 { c.loop_mv[base + i] = LF_MOVED }
        i += 1
    }
}

fn chk_loop_exit(mut c: ChkCtx) {
    let n: i64 = c.loop_nloc.pop()
    let base = c.loop_mv.len() - n
    var i: i64 = 0
    while i < n {
        c.loc_flags[i] = c.loc_flags[i] | c.loop_mv[base + i]
        i += 1
    }
    c.loop_mv.set_len(base - n)
    if c.loop_nloc.len() == 0 { c.mv_log.clear() }
}

// Moved-out fields, copied around branches the way moved flags are
fn chk_holes_copy(c: ChkCtx) -> Vec[i64] {
    var v = Vec[i64].new()
    var i: i64 = 0
    while i < c.hole_loc.len() {
        v.push(c.hole_loc[i])
        v.push(c.hole_fsym[i])
        v.push(c.hole_st[i])
        v.push(c.hole_en[i])
        i += 1
    }
    v
}

fn chk_holes_reset(mut c: ChkCtx, v: Vec[i64]) {
    c.hole_loc.clear()
    c.hole_fsym.clear()
    c.hole_st.clear()
    c.hole_en.clear()
    chk_holes_join(mut c, v)
}

fn chk_holes_join(mut c: ChkCtx, v: Vec[i64]) {
    var i: i64 = 0
    while i < v.len() {
        var seen = false
        var j: i64 = 0
        while j < c.hole_loc.len() {
            if c.hole_loc[j] == v[i] && c.hole_fsym[j] == v[i + 1] { seen = true; break }
            j += 1
        }
        if !seen {
            c.hole_loc.push(v[i])
            c.hole_fsym.push(v[i + 1])
            c.hole_st.push(v[i + 2])
            c.hole_en.push(v[i + 3])
        }
        i += 4
    }
}

// The `.a.b` part of a field path rooted at a local, or 0
fn chk_hole_path(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 || g_n_kind[e] != NK_FIELD_ACCESS { return 0 }
    let base: i64 = g_n_i0[e]
    if base < 0 { return 0 }
    if g_n_kind[base] == NK_PATH { return g_n_sym0[e] }
    let bp = chk_hole_path(mut c, base)
    if bp <= 0 { return 0 }
    c_intern_local(mut c, str.concat(c_sym_str(c, bp), str.concat(".", c_sym_str(c, g_n_sym0[e]))))
}

fn chk_origin_label(mut c: ChkCtx, orig: i64) -> str {
    if orig == PROV_TEMP { return "<temporary>" }
    if orig == PROV_STATIC_OWN { return "static" }
    if orig == PROV_ESCAPED_LOC {
        if str.len(c.last_escaped_name) > 0 { return str.concat("", c.last_escaped_name) }
        return "<local>"
    }
    if orig == PROV_STATIC_REF { return "static" }
    if orig > 0 && orig <= PROV_SLOT_MAX {
        let slot = orig - 1
        if slot >= 0 && slot < c.loc_sym.len() { return c_sym_str(c, c.loc_sym[slot]) }
    }
    "<local>"
}

fn chk_check_single_ret_origin(mut c: ChkCtx, orig: i64, rv: i64, st: i64, en: i64) -> bool {
    if orig <= 0 { return true }
    if orig == PROV_STATIC_REF {
        if c.cur_fn_ret_is_ref != 0 && c.cur_fn_ret_has_prov != 0 && c.cur_fn_ret_prov != 0 && c.cur_fn_ret_allows_static == 0 {
            // Static literals outlive every scope; allow returning static into any `ref` return
            return true
        }
        return true
    }
    if orig == PROV_STATIC_OWN {
        if c.cur_fn_ret_is_ref != 0 || c.cur_fn_ret_allows_static != 0 { return true }
        c_diag_error(mut c, 
            "borrowed_value_escape",
            "cannot return `static` owned value by value",
            st, en,
            "return a borrow (`-> ref T of(static)`) or clone the value explicitly"
        )
        return false
    }
    if orig == PROV_TEMP {
        if c.cur_fn_ret_is_ref != 0 || c.cur_fn_ret_has_prov != 0 {
            c_diag_error(mut c, 
                "dangling_ref_escape",
                "cannot return reference borrowing a temporary value",
                st, en,
                "return an owned value or borrow from a function parameter"
            )
            return false
        }
        return true
    }
    if orig == PROV_ESCAPED_LOC {
        c_diag_error(mut c, 
            "dangling_ref_escape",
            str.concat("cannot return value borrowing local `", str.concat(chk_origin_label(mut c, orig), "`")),
            st, en,
            "return an owned value or borrow from a function parameter"
        )
        return false
    }
    if orig <= PROV_SLOT_MAX {
        let slot = orig - 1
        if slot < 0 || slot >= c.loc_flags.len() {
            c_diag_error(mut c, "dangling_ref_escape", "cannot return value borrowing a local variable", st, en, "return an owned value instead")
            return false
        }
        let fl: i64 = c.loc_flags[slot]
        let nm = c_sym_str(c, c.loc_sym[slot])
        let is_borrow_param = (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0
        if !is_borrow_param {
            c_diag_error(mut c, 
                "dangling_ref_escape",
                str.concat("cannot return reference or borrowed value pointing to local `", str.concat(nm, "`")),
                st, en,
                "return an owned value (or transfer ownership with `take`) instead"
            )
            return false
        }
        // Origin is a borrowing parameter (`PM_READ` / `PM_MUT` / `ref`)
        if prov_has(mut c, c.cur_fn_ret_prov, orig) { return true }
        if c.cur_fn_ret_is_ref != 0 || c.cur_fn_ret_has_prov != 0 {
            c_diag_error(mut c, 
                "provenance_mismatch",
                str.concat("cannot return borrow of parameter `", str.concat(nm, "` not listed in return provenance `of(...)`")),
                st, en,
                str.concat("add `", str.concat(nm, "` to the return type's `of(...)` clause"))
            )
            return false
        }
        c_diag_error(mut c, 
            "borrowed_value_escape",
            str.concat("cannot return borrowed parameter `", str.concat(nm, "` as an owned value")),
            st, en,
            str.concat("take ownership with `take ", str.concat(nm, str.concat("`, return a borrow with `ref ... of(", str.concat(nm, ")`, or construct/clone a fresh value"))))
        )
        return false
    }
    true
}

fn check_return_ownership_and_escape(mut c: ChkCtx, rv: i64, rty: i64, rtn: i64, rtnode: i64, rtup: i64, rprov: i64, rarena: i64, ris_mut: i64, st: i64, en: i64) {
    if rv < 0 { return }
    if c.cur_fn_is_generic_tmpl != 0 { return }
    // 1. Arena escape check: returning an arena-allocated value from inside `with Arena.new()`
    if c.cur_arena_depth > 0 {
        if rarena > 0 || chk_is_arena_alloc_type(rty, rtn, rtnode, rtup) || chk_is_arena_alloc_type(c.cur_fn_ret_ty, 0, c.cur_fn_ret_tnode, c.cur_fn_ret_tup) {
            if !chk_is_droppable_type(rty, rtn, rtnode) && !chk_is_droppable_type(c.cur_fn_ret_ty, 0, c.cur_fn_ret_tnode) {
                c_diag_error(mut c, 
                    "arena_escape",
                    "cannot return arena-allocated value out of `with Arena.new()` scope",
                    st, en,
                    "return a scalar/heap-owned value or allocate outside `with Arena.new()`"
                )
                return
            }
        }
    }
    // 2. If returning `ref T` / `ref mut T`: compute full borrow origin of `rv`
    if c.last_diverges != 0 { return }
    var check_p = rprov
    if c.cur_fn_ret_is_ref != 0 {
        if check_p == 0 { check_p = chk_arg_borrow_origin(mut c, rv, rprov) }
        if c.cur_fn_ret_is_mut_ref != 0 && ris_mut == 0 {
            let rs = root_place_sym(rv)
            let ridx = if rs > 0 { loc_find_sym(mut c, rs) } else { -1 }
            if ridx >= 0 && (c.loc_flags[ridx] & LF_MUT) == 0 {
                c_diag_error(mut c, 
                    "cannot_mutate_ref",
                    str.concat("cannot return immutable binding `", str.concat(c_sym_str(c, rs), "` as `ref mut`")),
                    st, en,
                    "declare the source `mut` or return an immutable `ref`"
                )
            }
        }
    } else if c.cur_fn_ret_has_prov == 0 && !chk_is_noncopy_type(rty, rtn, rtnode, rtup) &&
        !chk_is_noncopy_type(c.cur_fn_ret_ty, 0, c.cur_fn_ret_tnode, c.cur_fn_ret_tup) && rty != TY_FN
    {
        // Returning a pure Copy primitive (`i64`, `f64`, `bool`, unit enum, `copy struct`) by value
        return
    }
    if check_p == 0 { return }
    if check_p > 0 {
        let _ = chk_check_single_ret_origin(mut c, check_p, rv, st, en)
        return
    }
    let parts = str.split(c.str_pool.get(0 - check_p - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 && !chk_check_single_ret_origin(mut c, v, rv, st, en) { return }
        i += 1
    }
}

fn chk_prov_has_local_at_or_above(mut c: ChkCtx, pset: i64, min_blk_depth: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset == PROV_TEMP || pset == PROV_ESCAPED_LOC { return pset }
        if pset <= PROV_SLOT_MAX {
            let slot = pset - 1
            if slot >= 0 && slot < c.loc_blk_depth.len() && c.loc_blk_depth[slot] >= min_blk_depth && (c.loc_flags[slot] & LF_PARAM) == 0 {
                return pset
            }
        }
        return 0
    }
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 {
            let hit = chk_prov_has_local_at_or_above(mut c, v, min_blk_depth)
            if hit > 0 { return hit }
        }
        i += 1
    }
    0
}

fn chk_prov_has_non_self_origin(mut c: ChkCtx, pset: i64, allowed_slot: i64) -> i64 {
    if pset == 0 { return 0 }
    if pset > 0 {
        if pset == PROV_STATIC_REF { return 0 }
        if allowed_slot >= 0 && pset == allowed_slot + 1 { return 0 }
        return pset
    }
    let parts = str.split(c.str_pool.get(0 - pset - 1), ",")
    var i: i64 = 0
    while i < parts.len() {
        let v = str.parse_i64_or(parts.get(i), 0)
        if v > 0 {
            let hit = chk_prov_has_non_self_origin(mut c, v, allowed_slot)
            if hit > 0 { return hit }
        }
        i += 1
    }
    0
}

fn chk_scan_closure_free_prov(mut c: ChkCtx, node: i64, param_mark: i64) -> i64 {
    if node < 0 { return 0 }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[node])
        if idx >= 0 && idx < param_mark {
            let fl: i64 = c.loc_flags[idx]
            if (fl & LF_REF) != 0 {
                if c.loc_prov[idx] != 0 { return c.loc_prov[idx] }
                return idx + 1
            }
            if chk_is_noncopy_type(c.loc_ty[idx], c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx]) {
                if c.loc_prov[idx] != 0 { return c.loc_prov[idx] }
                if (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0 { return idx + 1 }
                if (fl & LF_OWNED_VAL) != 0 || (fl & LF_TAKE_PARAM) != 0 { return idx + 1 }
            }
        }
        return 0
    }
    if k == NK_LIT_INT || k == NK_LIT_FLOAT || k == NK_LIT_BOOL || k == NK_LIT_CHAR ||
        k == NK_LIT_BYTE || k == NK_LIT_STR || k == NK_LIT_CSTR || k == NK_LIT_BSTR || k == NK_LIT_BYTES ||
        k == NK_LIT_TAGSTR || k == NK_CONTINUE
    {
        return 0
    }
    var res: i64 = 0
    if k == NK_BLOCK {
        var i: i64 = 0
        while i < ast_clen(node) {
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, ast_child(node, i), param_mark))
            i += 1
        }
        return prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark))
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { return chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark) }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
        k == NK_BECOME || k == NK_BREAK || k == NK_TRY || k == NK_COMPTIME ||
        k == NK_LOOP || k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS
    {
        return chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
    }
    if k == NK_UNARY { return chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark) }
    if k == NK_BINARY || k == NK_ASSIGN {
        return prov_union(mut c, chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark), chk_scan_closure_free_prov(mut c, g_n_i2[node], param_mark))
    }
    if k == NK_INDEX || k == NK_WHILE || k == NK_FOR || k == NK_RANGE || k == NK_CATCH ||
        k == NK_STMT_CHECK || k == NK_STMT_ASSERT
    {
        return prov_union(mut c, chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark), chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark))
    }
    if k == NK_IF {
        res = chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
        res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i1[node], param_mark))
        return prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i2[node], param_mark))
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        res = chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
        var i: i64 = 0
        while i < ast_clen(node) {
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i0[ast_child(node, i)], param_mark))
            i += 1
        }
        return res
    }
    if k == NK_MATCH {
        res = chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i1[arm], param_mark))
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, g_n_i2[arm], param_mark))
            i += 1
        }
        return res
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            res = prov_union(mut c, res, chk_scan_closure_free_prov(mut c, ev, param_mark))
            i += 1
        }
        return res
    }
    if k == NK_CLOSURE { return chk_scan_closure_free_prov(mut c, g_n_i0[node], param_mark) }
    0
}

fn chk_is_non_send_type_name(name: str) -> bool {
    str.eq(name, "Scope") || str.eq(name, "TaskScope") ||
    str.starts_with(name, "LockGuard") || str.starts_with(name, "__mono_LockGuard") || str.starts_with(name, "__mono_gm_std_sync__LockGuard__") ||
    str.starts_with(name, "ReadGuard") || str.starts_with(name, "__mono_ReadGuard") || str.starts_with(name, "__mono_gm_std_sync__ReadGuard__") ||
    str.starts_with(name, "WriteGuard") || str.starts_with(name, "__mono_WriteGuard") || str.starts_with(name, "__mono_gm_std_sync__WriteGuard__")
}

fn chk_is_unmoved_container_name(name: str) -> bool {
    str.eq(name, "Vec") || str.eq(name, "Bytes") || str.eq(name, "StrVec") || str.eq(name, "StringBuilder") ||
    str.eq(name, "HashMap") || str.eq(name, "SecureMap") || str.eq(name, "HashSet") || str.eq(name, "StrMap") ||
    str.eq(name, "Dict") || str.eq(name, "Deque") || str.eq(name, "BinaryHeap") || str.eq(name, "BitSet") ||
    str.eq(name, "JsonDoc") || str.eq(name, "JsonBuilder") || str.eq(name, "Regex") ||
    str.starts_with(name, "__mono_gm_std_collections__Map__") || str.starts_with(name, "__mono_gm_std_collections__Set__") ||
    str.eq(name, "Map") || str.eq(name, "Set")
}

fn chk_is_non_send_type_node(mut c: ChkCtx, ty: i64, depth: i64) -> bool {
    if ty < 0 || depth > 12 { return false }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return true }
    if k == NK_TY_REFINED { return chk_is_non_send_type_node(mut c, g_n_i0[ty], depth + 1) }
    if k == NK_TY_ARRAY { return chk_is_non_send_type_node(mut c, g_n_i0[ty], depth + 1) }
    if k == NK_TY_TUPLE {
        var i: i64 = 0
        while i < ast_clen(ty) {
            if chk_is_non_send_type_node(mut c, ast_child(ty, i), depth + 1) { return true }
            i += 1
        }
        return false
    }
    if k == NK_TY_PATH {
        let lsym: i64 = g_n_sym1[ty]
        if lsym > 0 && chk_is_non_send_type_name(c_sym_str(c, lsym)) { return true }
        var ti: i64 = 0
        let nt = ast_targ_count(ty)
        while ti < nt {
            if chk_is_non_send_type_node(mut c, ast_targ_at(ty, ti), depth + 1) { return true }
            ti += 1
        }
        let saved_mod = c.cur_mod
        if g_n_mod[ty] >= 0 { c.cur_mod = g_n_mod[ty] }
        let snode = chk_resolve_struct_node(mut c, lsym)
        if snode >= 0 {
            let ns_mod = g_n_mod[snode]
            c.cur_mod = ns_mod
            var fi: i64 = 0
            while fi < ast_clen(snode) {
                if chk_is_non_send_type_node(mut c, g_n_i0[ast_child(snode, fi)], depth + 1) {
                    c.cur_mod = saved_mod
                    return true
                }
                fi += 1
            }
            c.cur_mod = saved_mod
            return false
        }
        let enode = chk_resolve_enum_node(mut c, lsym)
        if enode >= 0 {
            c.cur_mod = g_n_mod[enode]
            var vi: i64 = 0
            while vi < ast_clen(enode) {
                let v = ast_child(enode, vi)
                var pi: i64 = 0
                while pi < ast_clen(v) {
                    if chk_is_non_send_type_node(mut c, g_n_i0[ast_child(v, pi)], depth + 1) {
                        c.cur_mod = saved_mod
                        return true
                    }
                    pi += 1
                }
                vi += 1
            }
        }
        c.cur_mod = saved_mod
    }
    false
}

fn chk_is_non_send_tnode(mut c: ChkCtx, tnode: i64, tname: i64) -> bool {
    if tname > 0 && chk_is_non_send_type_name(c_sym_str(c, tname)) { return true }
    if tnode >= 1 {
        let decl = tnode - 1
        let dk: i64 = g_n_kind[decl]
        let saved_mod = c.cur_mod
        c.cur_mod = g_n_mod[decl]
        if dk == NK_STRUCT {
            var fi: i64 = 0
            while fi < ast_clen(decl) {
                if chk_is_non_send_type_node(mut c, g_n_i0[ast_child(decl, fi)], 1) {
                    c.cur_mod = saved_mod
                    return true
                }
                fi += 1
            }
        } else if dk == NK_ENUM {
            var vi: i64 = 0
            while vi < ast_clen(decl) {
                let v = ast_child(decl, vi)
                var pi: i64 = 0
                while pi < ast_clen(v) {
                    if chk_is_non_send_type_node(mut c, g_n_i0[ast_child(v, pi)], 1) {
                        c.cur_mod = saved_mod
                        return true
                    }
                    pi += 1
                }
                vi += 1
            }
        }
        c.cur_mod = saved_mod
    }
    false
}

fn chk_sym_in_vec(v: Vec[i64], sym: i64) -> bool {
    var i: i64 = 0
    while i < v.len() {
        if v[i] == sym { return true }
        i += 1
    }
    false
}

// --- Race freedom & !Send capture analysis ----------------------------------
const SEND_DETACHED: i64 = 1 // thread.spawn, ThreadPool.submit / try_submit
const SEND_SCOPED: i64   = 2 // thread.Scope.spawn, TaskScope.spawn (outside deterministic)
const SEND_FN_BODY: i64  = 4 // named fn body passed directly as thread/task callback

fn chk_mth_base_is(mn_raw: str, want: str) -> bool {
    var m = mn_raw
    if str.starts_with(m, "__mono_mth_") { m = str.slice(m, 11, str.len(m)) }
    if str.eq(m, want) { return true }
    let wl = str.len(want)
    str.len(m) >= wl + 2 && str.starts_with(m, want) && str.eq(str.slice(m, wl, wl + 2), "__")
}

fn chk_decl_origin_struct(decl: i64) -> i64 {
    if decl < 0 || g_n_kind[decl] != NK_STRUCT { return -1 }
    let orig = mono_origin_tmpl_ro(g_n_sym0[decl])
    if orig >= 0 && g_n_kind[orig] == NK_STRUCT { return orig }
    decl
}

fn chk_origin_struct_decl(mut c: ChkCtx, tnode: i64, tn: i64) -> i64 {
    if tn > 0 {
        let orig_tn = mono_origin_tmpl_ro(tn)
        if orig_tn >= 0 && g_n_kind[orig_tn] == NK_STRUCT { return orig_tn }
    }
    var decl: i64 = -1
    if tnode >= 1 && g_n_kind[tnode - 1] == NK_STRUCT {
        decl = tnode - 1
    } else if tn > 0 {
        decl = chk_resolve_struct_node(mut c, tn)
    }
    chk_decl_origin_struct(decl)
}

fn chk_is_std_mod_struct(mut c: ChkCtx, tnode: i64, tn: i64, want_mod: i64, want_name: str) -> bool {
    if want_mod < 0 { return false }
    let orig = chk_origin_struct_decl(mut c, tnode, tn)
    orig >= 0 && g_n_mod[orig] == want_mod && str.eq(c_sym_str(c, g_n_sym0[orig]), want_name)
}

fn chk_is_std_sync_wrapper(mut c: ChkCtx, tnode: i64, tn: i64) -> bool {
    let orig = chk_origin_struct_decl(mut c, tnode, tn)
    if orig < 0 { return false }
    let om: i64 = g_n_mod[orig]
    let s = c_sym_str(c, g_n_sym0[orig])
    if g_chk_mod_std_sync >= 0 && om == g_chk_mod_std_sync {
        return str.eq(s, "Mutex") || str.eq(s, "RwLock") ||
            str.eq(s, "AtomicI64") || str.eq(s, "AtomicBool") ||
            str.eq(s, "RawMutex") || str.eq(s, "RawRwLock") ||
            str.eq(s, "Shared") || str.eq(s, "Channel") ||
            str.eq(s, "Condvar") || str.eq(s, "Barrier") ||
            str.eq(s, "Once") || str.eq(s, "Semaphore")
    }
    if g_chk_mod_std_thread >= 0 && om == g_chk_mod_std_thread {
        return str.eq(s, "Scope") || str.eq(s, "ThreadPool")
    }
    if g_chk_mod_std_task >= 0 && om == g_chk_mod_std_task {
        return str.eq(s, "TaskScope")
    }
    false
}

fn chk_collect_pat_syms(pat: i64, mut bound: Vec[i64]) {
    if pat < 0 { return }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_IDENT {
        let s: i64 = g_n_sym0[pat]
        if s > 0 { bound.push(s) }
        return
    }
    if pk == NK_PAT_VARIANT || pk == NK_PAT_TUPLE || pk == NK_PAT_OR {
        var i: i64 = 0
        while i < ast_clen(pat) {
            chk_collect_pat_syms(ast_child(pat, i), mut bound)
            i += 1
        }
    }
}

fn chk_cl_loc_find_decl(syms: Vec[i64], decls: Vec[i64], sym: i64) -> i64 {
    var i = syms.len() - 1
    while i >= 0 {
        if syms[i] == sym { return decls[i] }
        i -= 1
    }
    -1
}

fn chk_race_expr_struct_decl(mut c: ChkCtx, e: i64, bound: Vec[i64], loc_lim: i64,
                             cl_syms: Vec[i64], cl_decls: Vec[i64], depth: i64) -> i64 {
    if e < 0 || depth > 8 { return -1 }
    let k: i64 = g_n_kind[e]
    if k == NK_UNARY && (g_n_i0[e] == UOP_TAKE || g_n_i0[e] == UOP_MUT) {
        return chk_race_expr_struct_decl(mut c, g_n_i1[e], bound, loc_lim, cl_syms, cl_decls, depth + 1)
    }
    if k == NK_BLOCK && ast_clen(e) == 0 && g_n_i0[e] >= 0 {
        return chk_race_expr_struct_decl(mut c, g_n_i0[e], bound, loc_lim, cl_syms, cl_decls, depth + 1)
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let cl_d = chk_cl_loc_find_decl(cl_syms, cl_decls, sym)
        if cl_d >= 0 { return cl_d }
        if chk_sym_in_vec(bound, sym) { return -1 }
        let li = loc_find_sym_lim(c, sym, loc_lim)
        if li >= 0 {
            let tn: i64 = c.loc_tnode[li]
            if tn >= 1 && g_n_kind[tn - 1] == NK_STRUCT { return tn - 1 }
            if c.loc_tname[li] > 0 { return chk_resolve_struct_node(mut c, c.loc_tname[li]) }
            return -1
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
            let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
            let gtnode = g_global_tnode.get_or(gk, 0)
            if gtnode >= 1 && g_n_kind[gtnode - 1] == NK_STRUCT { return gtnode - 1 }
            let gtn = g_global_tn.get_or(gk, 0)
            if gtn > 0 {
                let sm = c.cur_mod
                c.cur_mod = c.res_mod
                let sd = chk_resolve_struct_node(mut c, gtn)
                c.cur_mod = sm
                return sd
            }
        }
        return -1
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bsym: i64 = g_n_sym0[base]
            if !chk_sym_in_vec(bound, bsym) && loc_find_sym_lim(c, bsym, loc_lim) < 0 {
                let tmod = mod_resolve_alias_sym(c.cur_mod, bsym)
                if tmod >= 0 {
                    let mem = c_resolve_member_sym(mut c, tmod, g_n_sym0[e])
                    if mem >= 0 && (g_n_kind[mem] == NK_STATIC || g_n_kind[mem] == NK_CONST) {
                        let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
                        let gtnode = g_global_tnode.get_or(gk, 0)
                        if gtnode >= 1 && g_n_kind[gtnode - 1] == NK_STRUCT { return gtnode - 1 }
                        let gtn = g_global_tn.get_or(gk, 0)
                        if gtn > 0 {
                            let sm = c.cur_mod
                            c.cur_mod = c.res_mod
                            let sd = chk_resolve_struct_node(mut c, gtn)
                            c.cur_mod = sm
                            return sd
                        }
                    }
                    return -1
                }
            }
        }
        let bdecl = chk_race_expr_struct_decl(mut c, base, bound, loc_lim, cl_syms, cl_decls, depth + 1)
        if bdecl >= 0 {
            let fnode = chk_find_struct_field(bdecl, g_n_sym0[e])
            if fnode >= 0 {
                let sm = c.cur_mod
                if g_n_mod[bdecl] >= 0 { c.cur_mod = g_n_mod[bdecl] }
                let ftn = chk_tnode_from_type_node(mut c, g_n_i0[fnode])
                c.cur_mod = sm
                if ftn >= 1 && g_n_kind[ftn - 1] == NK_STRUCT { return ftn - 1 }
            }
        }
        return -1
    }
    if k == NK_METHOD_CALL {
        let rdecl = chk_race_expr_struct_decl(mut c, g_n_i0[e], bound, loc_lim, cl_syms, cl_decls, depth + 1)
        if rdecl >= 0 {
            let orig = chk_decl_origin_struct(rdecl)
            if orig >= 0 && g_chk_mod_std_sync >= 0 && g_n_mod[orig] == g_chk_mod_std_sync {
                let tname = c_sym_str(c, g_n_sym0[orig])
                let mname = c_sym_str(c, g_n_sym0[e])
                let allowed =
                    (str.eq(tname, "Shared") && (chk_mth_base_is(mname, "get") || chk_mth_base_is(mname, "clone"))) ||
                    (str.eq(tname, "Mutex") && (chk_mth_base_is(mname, "lock") || chk_mth_base_is(mname, "try_lock") || chk_mth_base_is(mname, "try_lock_ns"))) ||
                    (str.eq(tname, "RwLock") && (chk_mth_base_is(mname, "write_lock") || chk_mth_base_is(mname, "try_write_lock") || chk_mth_base_is(mname, "try_write_lock_ns")))
                if allowed {
                    let mfn = chk_impl_method_by_tnode(rdecl + 1, g_n_sym0[e])
                    if mfn >= 0 && g_n_i1[mfn] >= 0 {
                        let sm = c.cur_mod
                        if g_n_mod[mfn] >= 0 { c.cur_mod = g_n_mod[mfn] }
                        let rtn = chk_tnode_from_type_node(mut c, g_n_i1[mfn])
                        c.cur_mod = sm
                        if rtn >= 1 && g_n_kind[rtn - 1] == NK_STRUCT { return rtn - 1 }
                    }
                }
            }
        }
        return -1
    }
    -1
}

fn chk_is_excl_closure_lock_call(mut c: ChkCtx, mcall: i64, bound: Vec[i64], loc_lim: i64,
                                 cl_syms: Vec[i64], cl_decls: Vec[i64]) -> bool {
    if mcall < 0 || g_n_kind[mcall] != NK_METHOD_CALL || g_chk_mod_std_sync < 0 { return false }
    let rdecl = chk_race_expr_struct_decl(mut c, g_n_i0[mcall], bound, loc_lim, cl_syms, cl_decls, 0)
    let orig = chk_decl_origin_struct(rdecl)
    if orig < 0 || g_n_mod[orig] != g_chk_mod_std_sync { return false }
    let tname = c_sym_str(c, g_n_sym0[orig])
    let mname = c_sym_str(c, g_n_sym0[mcall])
    if str.eq(tname, "Mutex") {
        return chk_mth_base_is(mname, "with_lock") || chk_mth_base_is(mname, "try_with_lock")
    }
    if str.eq(tname, "RwLock") {
        // Only exclusive write locks serialize concurrent writers; shared read/try_read do NOT!
        return chk_mth_base_is(mname, "write") || chk_mth_base_is(mname, "try_write")
    }
    false
}

/// Returns: 1 = unconditional lexical guard (Mutex.lock / RwLock.write_lock),
///          2 = fallible guard (try_lock / try_lock_ns / try_write_lock / try_write_lock_ns),
///          0 = not a guard acquisition.
fn chk_lex_guard_acquire_kind(mut c: ChkCtx, init: i64, bound: Vec[i64], loc_lim: i64,
                              cl_syms: Vec[i64], cl_decls: Vec[i64]) -> i64 {
    if init < 0 || g_n_kind[init] != NK_METHOD_CALL || g_chk_mod_std_sync < 0 { return 0 }
    let rdecl = chk_race_expr_struct_decl(mut c, g_n_i0[init], bound, loc_lim, cl_syms, cl_decls, 0)
    let orig = chk_decl_origin_struct(rdecl)
    if orig < 0 || g_n_mod[orig] != g_chk_mod_std_sync { return 0 }
    let tname = c_sym_str(c, g_n_sym0[orig])
    let mname = c_sym_str(c, g_n_sym0[init])
    if str.eq(tname, "Mutex") {
        if chk_mth_base_is(mname, "lock") { return 1 }
        if chk_mth_base_is(mname, "try_lock") || chk_mth_base_is(mname, "try_lock_ns") { return 2 }
    } else if str.eq(tname, "RwLock") {
        if chk_mth_base_is(mname, "write_lock") { return 1 }
        if chk_mth_base_is(mname, "try_write_lock") || chk_mth_base_is(mname, "try_write_lock_ns") { return 2 }
    }
    0
}

fn chk_raw_lock_key(mut c: ChkCtx, mcall: i64, is_acquire: bool, is_try: bool,
                    bound: Vec[i64], loc_lim: i64, cl_syms: Vec[i64], cl_decls: Vec[i64]) -> i64 {
    if mcall < 0 || g_n_kind[mcall] != NK_METHOD_CALL || g_chk_mod_std_sync < 0 { return 0 }
    let recv: i64 = g_n_i0[mcall]
    if recv < 0 || g_n_kind[recv] != NK_PATH { return 0 }
    let rdecl = chk_race_expr_struct_decl(mut c, recv, bound, loc_lim, cl_syms, cl_decls, 0)
    let orig = chk_decl_origin_struct(rdecl)
    if orig < 0 || g_n_mod[orig] != g_chk_mod_std_sync { return 0 }
    let tname = c_sym_str(c, g_n_sym0[orig])
    let mname = c_sym_str(c, g_n_sym0[mcall])
    let rsym: i64 = g_n_sym0[recv]
    if is_acquire {
        if str.eq(tname, "RawMutex") {
            if !is_try && chk_mth_base_is(mname, "lock") { return 0 - rsym }
            if is_try && (chk_mth_base_is(mname, "try_lock") || chk_mth_base_is(mname, "try_lock_ns")) { return 0 - rsym }
        } else if str.eq(tname, "RawRwLock") {
            if !is_try && chk_mth_base_is(mname, "write_lock") { return 0 - rsym }
            if is_try && (chk_mth_base_is(mname, "try_write_lock") || chk_mth_base_is(mname, "try_write_lock_ns")) { return 0 - rsym }
        }
    } else {
        if str.eq(tname, "LockGuard") && chk_mth_base_is(mname, "unlock") { return rsym }
        if str.eq(tname, "WriteGuard") && (chk_mth_base_is(mname, "unlock") || chk_mth_base_is(mname, "downgrade")) { return rsym }
        if str.eq(tname, "RawMutex") && chk_mth_base_is(mname, "unlock") { return 0 - rsym }
        if str.eq(tname, "RawRwLock") && (chk_mth_base_is(mname, "write_unlock") || chk_mth_base_is(mname, "downgrade")) { return 0 - rsym }
    }
    0
}

fn chk_lex_lock_release_key(mut c: ChkCtx, key: i64, mut lex_locks: Vec[i64]) -> i64 {
    if key == 0 { return -1 }
    var i = lex_locks.len() - 1
    while i >= 0 {
        if lex_locks[i] == key {
            lex_locks[i] = 0
            if c.chk_race_lock > 0 { c.chk_race_lock -= 1 }
            return i
        }
        i -= 1
    }
    -1
}

fn chk_cond_excl_lock_key(mut c: ChkCtx, cond: i64, bound: Vec[i64], loc_lim: i64,
                          cl_syms: Vec[i64], cl_decls: Vec[i64], try_guards: Vec[i64]) -> i64 {
    if cond < 0 { return 0 }
    if g_n_kind[cond] == NK_METHOD_CALL {
        let recv: i64 = g_n_i0[cond]
        if recv >= 0 && g_n_kind[recv] == NK_PATH && g_n_sym0[cond] > 0 &&
            chk_mth_base_is(c_sym_str(c, g_n_sym0[cond]), "is_locked") &&
            chk_sym_in_vec(try_guards, g_n_sym0[recv])
        {
            return g_n_sym0[recv]
        }
        return chk_raw_lock_key(mut c, cond, true, true, bound, loc_lim, cl_syms, cl_decls)
    }
    0
}

fn chk_is_copy_capture_val(c: ChkCtx, li: i64) -> bool {
    let fl: i64 = c.loc_flags[li]
    if (fl & LF_REF) != 0 { return false }
    let ty: i64 = c.loc_ty[li]
    if ty == TY_INT || ty == TY_FLOAT || ty == TY_BOOL || ty == TY_STR ||
        ty == TY_UNIT || ty == TY_SIMD || ty == TY_FN || ty == TY_ANY
    {
        return true
    }
    let tnode: i64 = c.loc_tnode[li]
    tnode >= 1 && g_n_kind[tnode - 1] == NK_ENUM && !g_enum_has_payload.contains(tnode - 1)
}

fn chk_local_is_mut_shared(c: ChkCtx, li: i64) -> bool {
    var cur = li
    var steps: i64 = 0
    while cur >= c.stat_n && steps < 16 {
        let fl: i64 = c.loc_flags[cur]
        if (fl & LF_MUT) != 0 { return true }
        let o = chk_owner_of(c, cur) - 1
        if o < 0 || o == cur { break }
        if o < c.stat_n {
            let d = -1 - c.loc_sym[o]
            if d >= 0 && g_n_kind[d] == NK_STATIC && g_n_i2[d] != 0 { return true }
            break
        }
        cur = o
        steps += 1
    }
    false
}

fn chk_report_static_mut_race(mut c: ChkCtx, mod_id: i64, sym: i64, node: i64, label: str, mut rep_static: Vec[i64]) {
    let gk = (mod_id << 32) | (sym & 0xFFFFFFFF)
    if chk_sym_in_vec(rep_static, gk) { return }
    let gm = g_global_mut.get_or(gk, 0)
    if gm == 2 {
        rep_static.push(gk)
        c_diag_error(mut c,
            "static_mut_data_race",
            str.concat("mutable static `", str.concat(label, "` is shared across concurrent threads without synchronization")),
            g_n_start[node], g_n_end[node],
            "use std.sync.Shared[Mutex[T]] / AtomicI64, or guard access with an exclusive lock (Mutex.with_lock / RwLock.write / Mutex.lock)"
        )
    }
}

fn chk_scan_send_node(mut c: ChkCtx, node: i64, send_mode: i64, is_move: bool, loc_lim: i64,
                      mut bound: Vec[i64], mut reported: Vec[i64], mut rep_static: Vec[i64],
                      mut lex_locks: Vec[i64], mut try_guards: Vec[i64],
                      mut cl_syms: Vec[i64], mut cl_decls: Vec[i64], mut visited_cls: Vec[i64]) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[node]
        if chk_sym_in_vec(bound, sym) { return }
        let li = if (send_mode & SEND_FN_BODY) != 0 { -1 } else { loc_find_sym_lim(c, sym, loc_lim) }
        if li < 0 {
            if c.chk_race_lock == 0 {
                let gsym = c_resolve_local_sym(mut c, c.cur_mod, sym)
                if gsym >= 0 && g_n_kind[gsym] == NK_STATIC {
                    chk_report_static_mut_race(mut c, c.res_mod, c.res_sym, node, c_sym_str(c, sym), mut rep_static)
                }
            }
            return
        }
        if chk_sym_in_vec(reported, sym) { return }
        let fl: i64 = c.loc_flags[li]
        let tn: i64 = c.loc_tname[li]
        let tnode: i64 = c.loc_tnode[li]
        let is_detached = (send_mode & SEND_DETACHED) != 0
        if is_detached && (fl & LF_REF) != 0 {
            reported.push(sym)
            c_diag_error(mut c,
                "non_send_capture",
                str.concat("cannot capture borrowed reference `", str.concat(c_sym_str(c, sym), "` in non-scoped thread closure")),
                g_n_start[node], g_n_end[node],
                "use `thread.scope` to borrow stack data safely, or wrap shared state in `Shared[T]`"
            )
            return
        }
        let is_scope_handle = chk_is_std_mod_struct(mut c, tnode, tn, g_chk_mod_std_thread, "Scope") ||
            chk_is_std_mod_struct(mut c, tnode, tn, g_chk_mod_std_task, "TaskScope")
        if (is_detached || !is_scope_handle) && chk_is_non_send_tnode(mut c, tnode, tn) {
            reported.push(sym)
            c_diag_error(mut c,
                "non_send_capture",
                str.concat("cannot capture `!Send` value `", str.concat(c_sym_str(c, sym), "` across thread boundary")),
                g_n_start[node], g_n_end[node],
                "release lock guards / references before spawning, or pass `Mutex[T]` / `RwLock[T]` via `thread.scope` or `Shared[T]`"
            )
            return
        }
        if is_detached && !is_move && tn > 0 && chk_is_unmoved_container_name(c_sym_str(c, tn)) {
            reported.push(sym)
            c_diag_error(mut c,
                "non_send_capture",
                str.concat("cannot borrow container `", str.concat(c_sym_str(c, sym), "` in detached thread closure without `move`")),
                g_n_start[node], g_n_end[node],
                "use `move || { ... }` to transfer ownership into the thread, `thread.scope` to borrow safely, or `Shared[Mutex[T]]`"
            )
            return
        }
        if c.chk_race_lock == 0 && g_mod_is_rt[c.cur_mod] == 0 {
            let exclusively_moved = is_move &&
                chk_is_noncopy_type(c.loc_ty[li], tn, tnode, c.loc_tup[li]) &&
                (fl & (LF_REF | LF_BORROWED | LF_ALIAS)) == 0 &&
                ((fl & LF_PARAM) == 0 || (fl & LF_TAKE_PARAM) != 0)
            if !exclusively_moved && !chk_is_copy_capture_val(c, li) &&
                !chk_is_std_sync_wrapper(mut c, tnode, tn) &&
                chk_local_is_mut_shared(c, li)
            {
                reported.push(sym)
                c_diag_error(mut c,
                    "captured_mut_data_race",
                    str.concat("mutable binding `", str.concat(c_sym_str(c, sym), "` is shared across concurrent threads without synchronization")),
                    g_n_start[node], g_n_end[node],
                    "wrap shared mutable state in std.sync.Mutex[T] / AtomicI64, guard access with an exclusive lock, or transfer ownership with `move ||`"
                )
            }
        }
        return
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[node]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bsym: i64 = g_n_sym0[base]
            if !chk_sym_in_vec(bound, bsym) &&
                ((send_mode & SEND_FN_BODY) != 0 || loc_find_sym_lim(c, bsym, loc_lim) < 0)
            {
                let tmod = mod_resolve_alias_sym(c.cur_mod, bsym)
                if tmod >= 0 {
                    if c.chk_race_lock == 0 {
                        let mem = c_resolve_member_sym(mut c, tmod, g_n_sym0[node])
                        if mem >= 0 && g_n_kind[mem] == NK_STATIC {
                            let lbl = str.concat(c_sym_str(c, bsym), str.concat(".", c_sym_str(c, g_n_sym0[node])))
                            chk_report_static_mut_race(mut c, c.res_mod, c.res_sym, node, lbl, mut rep_static)
                        }
                    }
                    return
                }
            }
        }
        chk_scan_send_node(mut c, base, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        return
    }
    if k == NK_BLOCK {
        let b_mark = bound.len()
        let lex_mark = lex_locks.len()
        let tg_mark = try_guards.len()
        let cl_mark = cl_syms.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            let st = ast_child(node, i)
            let sk: i64 = g_n_kind[st]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                let init_e: i64 = g_n_i1[st]
                chk_scan_send_node(mut c, init_e, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
                if ast_clen(st) > 0 {
                    chk_scan_send_node(mut c, ast_child(st, 0), send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
                }
                let bsym: i64 = g_n_sym0[st]
                let init_decl = if bsym > 0 { chk_race_expr_struct_decl(mut c, init_e, bound, loc_lim, cl_syms, cl_decls, 0) } else { -1 }
                let gk = if bsym > 0 { chk_lex_guard_acquire_kind(mut c, init_e, bound, loc_lim, cl_syms, cl_decls) } else { 0 }
                if g_n_i3[st] >= 0 { chk_collect_pat_syms(g_n_i3[st], mut bound) }
                if bsym > 0 {
                    bound.push(bsym)
                    if init_decl >= 0 {
                        cl_syms.push(bsym)
                        cl_decls.push(init_decl)
                    }
                    if gk == 1 {
                        lex_locks.push(bsym)
                        c.chk_race_lock += 1
                    } else if gk == 2 {
                        try_guards.push(bsym)
                    }
                }
            } else {
                chk_scan_send_node(mut c, st, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            }
            i += 1
        }
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        var li_k = lex_mark
        while li_k < lex_locks.len() {
            if lex_locks[li_k] != 0 && c.chk_race_lock > 0 { c.chk_race_lock -= 1 }
            li_k += 1
        }
        lex_locks.set_len(lex_mark)
        try_guards.set_len(tg_mark)
        cl_syms.set_len(cl_mark)
        cl_decls.set_len(cl_mark)
        bound.set_len(b_mark)
        return
    }
    if k == NK_STMT_DEFER {
        // Deferred cleanup runs at scope exit, so unlocking inside `defer` must not
        // prematurely clear locks held for the rest of the current block.
        let saved_lk = c.chk_race_lock
        var d_locks = Vec[i64].with_capacity(lex_locks.len())
        var di: i64 = 0
        while di < lex_locks.len() { d_locks.push(lex_locks[di]); di += 1 }
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut d_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        c.chk_race_lock = saved_lk
        return
    }
    if k == NK_STMT_EXPR || k == NK_RETURN || k == NK_BREAK || k == NK_THROW ||
        k == NK_BECOME || k == NK_CAST || k == NK_IS || k == NK_TRY || k == NK_COMPTIME ||
        k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE || k == NK_VNODE_STMT || k == NK_VATTR
    {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        return
    }
    if k == NK_LOOP {
        let pre_lk = c.chk_race_lock
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        if c.chk_race_lock < pre_lk {
            chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        }
        return
    }
    if k == NK_WHILE {
        let pre_lk = c.chk_race_lock
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        if c.chk_race_lock < pre_lk {
            chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        }
        return
    }
    if k == NK_FOR {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        let b_mark = bound.len()
        if g_n_sym0[node] > 0 { bound.push(g_n_sym0[node]) }
        let pre_lk = c.chk_race_lock
        chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        if c.chk_race_lock < pre_lk {
            chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        }
        bound.set_len(b_mark)
        return
    }
    if k == NK_CATCH {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        let b_mark = bound.len()
        if g_n_sym0[node] > 0 { bound.push(g_n_sym0[node]) }
        chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        bound.set_len(b_mark)
        return
    }
    if k == NK_WITH {
        var i: i64 = 0
        while i < ast_clen(node) {
            chk_scan_send_node(mut c, ast_child(node, i), send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            i += 1
        }
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        return
    }
    if k == NK_HANDLE {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        var i: i64 = 0
        while i < ast_clen(node) {
            let h = ast_child(node, i)
            if g_n_kind[h] == NK_HANDLER {
                var j: i64 = 0
                while j < ast_clen(h) {
                    let m = ast_child(h, j)
                    if g_n_kind[m] == NK_FN {
                        let b_mark = bound.len()
                        var pi: i64 = 0
                        while pi < ast_clen(m) {
                            let p = ast_child(m, pi)
                            if g_n_kind[p] == NK_PARAM && g_n_sym0[p] > 0 { bound.push(g_n_sym0[p]) }
                            pi += 1
                        }
                        chk_scan_send_node(mut c, g_n_i2[m], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
                        bound.set_len(b_mark)
                    }
                    j += 1
                }
            }
            i += 1
        }
        return
    }
    if k == NK_UNARY {
        let inner: i64 = g_n_i1[node]
        chk_scan_send_node(mut c, inner, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        if g_n_i0[node] == UOP_TAKE && inner >= 0 && g_n_kind[inner] == NK_PATH {
            let _ = chk_lex_lock_release_key(mut c, g_n_sym0[inner], mut lex_locks)
        }
        return
    }
    if k == NK_BINARY {
        chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        chk_scan_send_node(mut c, g_n_i2[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        return
    }
    if k == NK_ASSIGN {
        let lhs: i64 = g_n_i1[node]
        let rhs: i64 = g_n_i2[node]
        chk_scan_send_node(mut c, lhs, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        var rel_idx: i64 = -1
        if lhs >= 0 && g_n_kind[lhs] == NK_PATH && g_n_sym0[lhs] > 0 {
            let lsym0: i64 = g_n_sym0[lhs]
            rel_idx = chk_lex_lock_release_key(mut c, lsym0, mut lex_locks)
            var ti: i64 = 0
            while ti < try_guards.len() {
                if try_guards[ti] == lsym0 { try_guards[ti] = 0 }
                ti += 1
            }
        }
        chk_scan_send_node(mut c, rhs, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        if g_n_i0[node] == AOP_ASSIGN && lhs >= 0 && g_n_kind[lhs] == NK_PATH && g_n_sym0[lhs] > 0 {
            let lsym: i64 = g_n_sym0[lhs]
            let gk = chk_lex_guard_acquire_kind(mut c, rhs, bound, loc_lim, cl_syms, cl_decls)
            if gk == 1 {
                if rel_idx >= 0 && rel_idx < lex_locks.len() { lex_locks[rel_idx] = lsym }
                else { lex_locks.push(lsym) }
                c.chk_race_lock += 1
            } else if gk == 2 {
                if !chk_sym_in_vec(try_guards, lsym) { try_guards.push(lsym) }
            }
        }
        return
    }
    if k == NK_INDEX || k == NK_RANGE || k == NK_STMT_CHECK || k == NK_STMT_ASSERT {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        return
    }
    if k == NK_IF {
        let cond: i64 = g_n_i0[node]
        chk_scan_send_node(mut c, cond, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        let cond_key = chk_cond_excl_lock_key(mut c, cond, bound, loc_lim, cl_syms, cl_decls, try_guards)
        let snap_len = lex_locks.len()
        let snap_cnt = c.chk_race_lock
        var snap = Vec[i64].with_capacity(snap_len)
        var si: i64 = 0
        while si < snap_len { snap.push(lex_locks[si]); si += 1 }
        if cond_key != 0 {
            lex_locks.push(cond_key)
            c.chk_race_lock += 1
        }
        chk_scan_send_node(mut c, g_n_i1[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        if cond_key != 0 {
            if snap_len < lex_locks.len() && lex_locks[snap_len] != 0 && c.chk_race_lock > 0 { c.chk_race_lock -= 1 }
        }
        var then_locks = Vec[i64].with_capacity(snap_len)
        si = 0
        while si < snap_len { then_locks.push(lex_locks[si]); si += 1 }
        lex_locks.set_len(snap_len)
        si = 0
        while si < snap_len { lex_locks[si] = snap[si]; si += 1 }
        c.chk_race_lock = snap_cnt
        if g_n_i2[node] >= 0 {
            chk_scan_send_node(mut c, g_n_i2[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        }
        si = 0
        while si < snap_len {
            if lex_locks[si] != 0 && then_locks[si] == 0 {
                lex_locks[si] = 0
                if c.chk_race_lock > 0 { c.chk_race_lock -= 1 }
            }
            si += 1
        }
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        let is_excl_cl_lock = k == NK_METHOD_CALL && chk_is_excl_closure_lock_call(mut c, node, bound, loc_lim, cl_syms, cl_decls)
        var i: i64 = 0
        while i < ast_clen(node) {
            let aexpr = g_n_i0[ast_child(node, i)]
            var guarded = false
            if is_excl_cl_lock && aexpr >= 0 {
                if g_n_kind[aexpr] == NK_CLOSURE {
                    let b_mark = bound.len()
                    var ci: i64 = 0
                    while ci < ast_clen(aexpr) {
                        bound.push(g_n_sym0[ast_child(aexpr, ci)])
                        ci += 1
                    }
                    c.chk_race_lock += 1
                    chk_scan_send_node(mut c, g_n_i0[aexpr], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
                    if c.chk_race_lock > 0 { c.chk_race_lock -= 1 }
                    bound.set_len(b_mark)
                    guarded = true
                } else if g_n_kind[aexpr] == NK_PATH && !chk_sym_in_vec(bound, g_n_sym0[aexpr]) && (send_mode & SEND_FN_BODY) == 0 {
                    let cli = loc_find_sym_lim(c, g_n_sym0[aexpr], loc_lim)
                    if cli >= 0 && c.loc_cl_node[cli] >= 0 && g_n_kind[c.loc_cl_node[cli]] == NK_CLOSURE &&
                        !chk_sym_in_vec(visited_cls, c.loc_cl_node[cli])
                    {
                        let cnode = c.loc_cl_node[cli]
                        visited_cls.push(cnode)
                        c.chk_race_lock += 1
                        var cbound = Vec[i64].with_capacity(4)
                        var ci: i64 = 0
                        while ci < ast_clen(cnode) { cbound.push(g_n_sym0[ast_child(cnode, ci)]); ci += 1 }
                        var cl_s2 = Vec[i64].new()
                        var cl_d2 = Vec[i64].new()
                        var tg2 = Vec[i64].new()
                        var ll2 = Vec[i64].new()
                        chk_scan_send_node(mut c, g_n_i0[cnode], send_mode, g_n_i2[cnode] != 0, cli, mut cbound, mut reported, mut rep_static, mut ll2, mut tg2, mut cl_s2, mut cl_d2, mut visited_cls)
                        if c.chk_race_lock > 0 { c.chk_race_lock -= 1 }
                        guarded = true
                    }
                }
            }
            if !guarded {
                chk_scan_send_node(mut c, aexpr, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            }
            i += 1
        }
        if k == NK_CALL && (send_mode & SEND_FN_BODY) == 0 {
            let cal: i64 = g_n_i0[node]
            if cal >= 0 && g_n_kind[cal] == NK_PATH && !chk_sym_in_vec(bound, g_n_sym0[cal]) {
                let cli = loc_find_sym_lim(c, g_n_sym0[cal], loc_lim)
                if cli >= 0 && c.loc_cl_node[cli] >= 0 && g_n_kind[c.loc_cl_node[cli]] == NK_CLOSURE &&
                    !chk_sym_in_vec(visited_cls, c.loc_cl_node[cli])
                {
                    let cnode = c.loc_cl_node[cli]
                    visited_cls.push(cnode)
                    var cbound = Vec[i64].with_capacity(4)
                    var ci: i64 = 0
                    while ci < ast_clen(cnode) { cbound.push(g_n_sym0[ast_child(cnode, ci)]); ci += 1 }
                    var cl_s2 = Vec[i64].new()
                    var cl_d2 = Vec[i64].new()
                    var tg2 = Vec[i64].new()
                    var ll2 = Vec[i64].new()
                    chk_scan_send_node(mut c, g_n_i0[cnode], send_mode, g_n_i2[cnode] != 0, cli, mut cbound, mut reported, mut rep_static, mut ll2, mut tg2, mut cl_s2, mut cl_d2, mut visited_cls)
                }
            }
        }
        if k == NK_METHOD_CALL {
            let rel_key = chk_raw_lock_key(mut c, node, false, false, bound, loc_lim, cl_syms, cl_decls)
            if rel_key != 0 {
                let _ = chk_lex_lock_release_key(mut c, rel_key, mut lex_locks)
            } else {
                let acq_key = chk_raw_lock_key(mut c, node, true, false, bound, loc_lim, cl_syms, cl_decls)
                if acq_key != 0 {
                    lex_locks.push(acq_key)
                    c.chk_race_lock += 1
                }
            }
        }
        return
    }
    if k == NK_MATCH {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        let snap_len = lex_locks.len()
        let snap_cnt = c.chk_race_lock
        var snap = Vec[i64].with_capacity(snap_len)
        var inter = Vec[i64].with_capacity(snap_len)
        var si: i64 = 0
        while si < snap_len { snap.push(lex_locks[si]); inter.push(lex_locks[si]); si += 1 }
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            let b_mark = bound.len()
            chk_collect_pat_syms(g_n_i0[arm], mut bound)
            chk_scan_send_node(mut c, g_n_i1[arm], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            chk_scan_send_node(mut c, g_n_i2[arm], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            bound.set_len(b_mark)
            si = 0
            while si < snap_len {
                if lex_locks[si] == 0 { inter[si] = 0 }
                lex_locks[si] = snap[si]
                si += 1
            }
            lex_locks.set_len(snap_len)
            c.chk_race_lock = snap_cnt
            i += 1
        }
        si = 0
        while si < snap_len {
            if lex_locks[si] != 0 && inter[si] == 0 {
                lex_locks[si] = 0
                if c.chk_race_lock > 0 { c.chk_race_lock -= 1 }
            }
            si += 1
        }
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR || k == NK_VIEW || k == NK_VNODE_ELEM {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            chk_scan_send_node(mut c, ev, send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            i += 1
        }
        return
    }
    if k == NK_VNODE_IF {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        var i: i64 = 0
        while i < ast_clen(node) {
            chk_scan_send_node(mut c, ast_child(node, i), send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            i += 1
        }
        return
    }
    if k == NK_VNODE_FOR {
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
        let b_mark = bound.len()
        if g_n_sym0[node] > 0 { bound.push(g_n_sym0[node]) }
        var i: i64 = 0
        while i < ast_clen(node) {
            chk_scan_send_node(mut c, ast_child(node, i), send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
            i += 1
        }
        bound.set_len(b_mark)
        return
    }
    if k == NK_CLOSURE {
        let mark = bound.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            bound.push(g_n_sym0[ast_child(node, i)])
            i += 1
        }
        let saved_lk = c.chk_race_lock
        c.chk_race_lock = 0
        var empty_locks = Vec[i64].new()
        var empty_tg = Vec[i64].new()
        chk_scan_send_node(mut c, g_n_i0[node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut empty_locks, mut empty_tg, mut cl_syms, mut cl_decls, mut visited_cls)
        c.chk_race_lock = saved_lk
        bound.set_len(mark)
    }
}

fn chk_check_send_closure_ex(mut c: ChkCtx, cl_node: i64, send_mode: i64, loc_lim: i64, pre_bound: Vec[i64]) {
    if cl_node < 0 || g_n_kind[cl_node] != NK_CLOSURE { return }
    let is_move = g_n_i2[cl_node] != 0
    var bound = Vec[i64].with_capacity(pre_bound.len() + 8)
    var bi: i64 = 0
    while bi < pre_bound.len() {
        bound.push(pre_bound[bi])
        bi += 1
    }
    var reported = Vec[i64].with_capacity(4)
    var rep_static = Vec[i64].with_capacity(4)
    var lex_locks = Vec[i64].with_capacity(4)
    var try_guards = Vec[i64].with_capacity(4)
    var cl_syms = Vec[i64].with_capacity(4)
    var cl_decls = Vec[i64].with_capacity(4)
    var visited_cls = Vec[i64].with_capacity(4)
    visited_cls.push(cl_node)
    var i: i64 = 0
    while i < ast_clen(cl_node) {
        bound.push(g_n_sym0[ast_child(cl_node, i)])
        i += 1
    }
    let saved_lock = c.chk_race_lock
    c.chk_race_lock = 0
    chk_scan_send_node(mut c, g_n_i0[cl_node], send_mode, is_move, loc_lim, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
    c.chk_race_lock = saved_lock
}

fn chk_check_send_fn_body(mut c: ChkCtx, fn_node: i64, send_mode: i64) {
    if fn_node < 0 || g_n_kind[fn_node] != NK_FN || g_n_i2[fn_node] < 0 { return }
    let fmod: i64 = g_n_mod[fn_node]
    if fmod >= 0 && fmod < g_mod_is_rt.len() && g_mod_is_rt[fmod] != 0 { return }
    var bound = Vec[i64].with_capacity(8)
    var reported = Vec[i64].with_capacity(4)
    var rep_static = Vec[i64].with_capacity(4)
    var lex_locks = Vec[i64].with_capacity(4)
    var try_guards = Vec[i64].with_capacity(4)
    var cl_syms = Vec[i64].with_capacity(4)
    var cl_decls = Vec[i64].with_capacity(4)
    var visited_cls = Vec[i64].with_capacity(4)
    var i: i64 = 0
    while i < ast_clen(fn_node) {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM && g_n_sym0[ch] > 0 { bound.push(g_n_sym0[ch]) }
        i += 1
    }
    let saved_mod = c.cur_mod
    let saved_lock = c.chk_race_lock
    if fmod >= 0 { c.cur_mod = fmod }
    c.chk_race_lock = 0
    chk_scan_send_node(mut c, g_n_i2[fn_node], send_mode | SEND_FN_BODY, false, 0, mut bound, mut reported, mut rep_static, mut lex_locks, mut try_guards, mut cl_syms, mut cl_decls, mut visited_cls)
    c.cur_mod = saved_mod
    c.chk_race_lock = saved_lock
}

fn chk_check_spawn_arg_d(mut c: ChkCtx, aval: i64, send_mode: i64, mut blk_bound: Vec[i64], depth: i64) {
    if aval < 0 || depth > 16 { return }
    let ak: i64 = g_n_kind[aval]
    if ak == NK_CLOSURE {
        chk_check_send_closure_ex(mut c, aval, send_mode, c.loc_flags.len(), blk_bound)
        return
    }
    if ak == NK_UNARY && g_n_i0[aval] == UOP_TAKE {
        chk_check_spawn_arg_d(mut c, g_n_i1[aval], send_mode, mut blk_bound, depth + 1)
        return
    }
    if ak == NK_BLOCK {
        let b_mark = blk_bound.len()
        let tail: i64 = g_n_i0[aval]
        let tail_sym: i64 = if tail >= 0 && g_n_kind[tail] == NK_PATH { g_n_sym0[tail] } else { 0 }
        var matched_idx: i64 = -1
        if tail_sym > 0 {
            var si = ast_clen(aval) - 1
            while si >= 0 {
                let st = ast_child(aval, si)
                let sk: i64 = g_n_kind[st]
                if (sk == NK_STMT_LET || sk == NK_STMT_VAR) && g_n_sym0[st] == tail_sym {
                    matched_idx = si
                    break
                }
                si -= 1
            }
        }
        let lim = if matched_idx >= 0 { matched_idx } else { ast_clen(aval) }
        var si: i64 = 0
        while si < lim {
            let st = ast_child(aval, si)
            let sk: i64 = g_n_kind[st]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                if g_n_i3[st] >= 0 { chk_collect_pat_syms(g_n_i3[st], mut blk_bound) }
                if g_n_sym0[st] > 0 { blk_bound.push(g_n_sym0[st]) }
            }
            si += 1
        }
        if matched_idx >= 0 {
            chk_check_spawn_arg_d(mut c, g_n_i1[ast_child(aval, matched_idx)], send_mode, mut blk_bound, depth + 1)
        } else {
            chk_check_spawn_arg_d(mut c, tail, send_mode, mut blk_bound, depth + 1)
        }
        blk_bound.set_len(b_mark)
        return
    }
    if ak == NK_IF {
        chk_check_spawn_arg_d(mut c, g_n_i1[aval], send_mode, mut blk_bound, depth + 1)
        chk_check_spawn_arg_d(mut c, g_n_i2[aval], send_mode, mut blk_bound, depth + 1)
        return
    }
    if ak == NK_MATCH {
        var mi: i64 = 0
        while mi < ast_clen(aval) {
            let arm = ast_child(aval, mi)
            let b_mark = blk_bound.len()
            chk_collect_pat_syms(g_n_i0[arm], mut blk_bound)
            chk_check_spawn_arg_d(mut c, g_n_i2[arm], send_mode, mut blk_bound, depth + 1)
            blk_bound.set_len(b_mark)
            mi += 1
        }
        return
    }
    if ak == NK_PATH {
        let sym: i64 = g_n_sym0[aval]
        if chk_sym_in_vec(blk_bound, sym) { return }
        let li = loc_find_sym(mut c, sym)
        if li >= 0 {
            let cn: i64 = c.loc_cl_node[li]
            if cn >= 0 {
                if g_n_kind[cn] == NK_CLOSURE {
                    let empty_b = Vec[i64].new()
                    chk_check_send_closure_ex(mut c, cn, send_mode, li, empty_b)
                } else if g_n_kind[cn] == NK_FN {
                    chk_check_send_fn_body(mut c, cn, send_mode)
                }
            }
            return
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if gsym >= 0 && g_n_kind[gsym] == NK_FN {
            chk_check_send_fn_body(mut c, gsym, send_mode)
        }
        return
    }
    if ak == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[aval]
        if base >= 0 && g_n_kind[base] == NK_PATH && !chk_sym_in_vec(blk_bound, g_n_sym0[base]) && loc_find_sym(mut c, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let mem = c_resolve_member_sym(mut c, tmod, g_n_sym0[aval])
                if mem >= 0 && g_n_kind[mem] == NK_FN {
                    chk_check_send_fn_body(mut c, mem, send_mode)
                }
            }
        }
    }
}

fn chk_check_spawn_arg(mut c: ChkCtx, aval: i64, send_mode: i64) {
    var blk_bound = Vec[i64].new()
    chk_check_spawn_arg_d(mut c, aval, send_mode, mut blk_bound, 0)
}

fn chk_collect_move_captures(node: i64, mut bound: Vec[i64], mut seen: Vec[i64], mut nodes: Vec[i64]) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[node]
        if sym > 0 && !chk_sym_in_vec(bound, sym) && !chk_sym_in_vec(seen, sym) {
            seen.push(sym)
            nodes.push(node)
        }
        return
    }
    if k == NK_BLOCK {
        let mark = bound.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            let st = ast_child(node, i)
            let sk: i64 = g_n_kind[st]
            if sk == NK_STMT_LET || sk == NK_STMT_VAR {
                chk_collect_move_captures(g_n_i1[st], mut bound, mut seen, mut nodes)
                if ast_clen(st) > 0 { chk_collect_move_captures(ast_child(st, 0), mut bound, mut seen, mut nodes) }
                bound.push(g_n_sym0[st])
            } else {
                chk_collect_move_captures(st, mut bound, mut seen, mut nodes)
            }
            i += 1
        }
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        bound.set_len(mark)
        return
    }
    if k == NK_STMT_EXPR || k == NK_RETURN || k == NK_THROW || k == NK_STMT_DEFER ||
        k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS ||
        k == NK_TRY || k == NK_COMPTIME || k == NK_WITH || k == NK_HANDLE || k == NK_LOOP
    {
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        return
    }
    if k == NK_UNARY {
        chk_collect_move_captures(g_n_i1[node], mut bound, mut seen, mut nodes)
        return
    }
    if k == NK_BINARY || k == NK_ASSIGN {
        chk_collect_move_captures(g_n_i1[node], mut bound, mut seen, mut nodes)
        chk_collect_move_captures(g_n_i2[node], mut bound, mut seen, mut nodes)
        return
    }
    if k == NK_INDEX || k == NK_WHILE || k == NK_RANGE || k == NK_CATCH ||
        k == NK_STMT_CHECK || k == NK_STMT_ASSERT
    {
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        chk_collect_move_captures(g_n_i1[node], mut bound, mut seen, mut nodes)
        return
    }
    if k == NK_FOR {
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        let mark = bound.len()
        bound.push(g_n_sym0[node])
        chk_collect_move_captures(g_n_i1[node], mut bound, mut seen, mut nodes)
        bound.set_len(mark)
        return
    }
    if k == NK_IF {
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        chk_collect_move_captures(g_n_i1[node], mut bound, mut seen, mut nodes)
        chk_collect_move_captures(g_n_i2[node], mut bound, mut seen, mut nodes)
        return
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        var i: i64 = 0
        while i < ast_clen(node) {
            chk_collect_move_captures(g_n_i0[ast_child(node, i)], mut bound, mut seen, mut nodes)
            i += 1
        }
        return
    }
    if k == NK_MATCH {
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        var i: i64 = 0
        while i < ast_clen(node) {
            let arm = ast_child(node, i)
            let mark = bound.len()
            let pat = g_n_i0[arm]
            if pat >= 0 {
                if g_n_kind[pat] == NK_PAT_IDENT { bound.push(g_n_sym0[pat]) }
                else {
                    var pi: i64 = 0
                    while pi < ast_clen(pat) {
                        let ps = ast_child(pat, pi)
                        if g_n_kind[ps] == NK_PAT_IDENT { bound.push(g_n_sym0[ps]) }
                        pi += 1
                    }
                }
            }
            chk_collect_move_captures(g_n_i1[arm], mut bound, mut seen, mut nodes)
            chk_collect_move_captures(g_n_i2[arm], mut bound, mut seen, mut nodes)
            bound.set_len(mark)
            i += 1
        }
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            let ev = if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }
            chk_collect_move_captures(ev, mut bound, mut seen, mut nodes)
            i += 1
        }
        return
    }
    if k == NK_CLOSURE {
        let mark = bound.len()
        var i: i64 = 0
        while i < ast_clen(node) {
            bound.push(g_n_sym0[ast_child(node, i)])
            i += 1
        }
        chk_collect_move_captures(g_n_i0[node], mut bound, mut seen, mut nodes)
        bound.set_len(mark)
    }
}

fn dbm_invalidate_var_slot(mut c: ChkCtx, idx: i64) {
    if idx < 0 || idx >= c.loc_flags.len() { return }
    c.loc_flags[idx] = c.loc_flags[idx] & ~LF_DBM_MASK
}

fn dbm_invalidate_borrowed_targets(mut c: ChkCtx, ref_idx: i64) {
    if c.active_ref_count == 0 { return }
    if ref_idx < 0 || ref_idx >= c.loc_flags.len() { return }
    if (c.loc_flags[ref_idx] & LF_REF) == 0 { return }
    let bid: i64 = c.loc_borrow[ref_idx]
    if bid == 0 { return }
    if bid > 0 {
        let tidx = loc_find_sym(mut c, bid)
        if tidx >= 0 && tidx != ref_idx { dbm_invalidate_var_slot(mut c, tidx) }
        return
    }
    let bproj = c.str_pool.get(0 - bid - 1)
    let parts = str.split(bproj, ",")
    var i: i64 = 0
    while i < parts.len() {
        let p = parts.get(i)
        let dot = str.find(p, ".")
        let rn = if dot > 0 { str.slice(p, 0, dot) } else { p }
        let tidx = loc_find_sym(mut c, c_lookup_sym(rn))
        if tidx >= 0 && tidx != ref_idx {
            dbm_invalidate_var_slot(mut c, tidx)
        }
        i += 1
    }
}

fn dbm_invalidate_var(mut c: ChkCtx, vsym: i64) {
    if vsym <= 0 { return }
    let idx = loc_find_sym(mut c, vsym)
    if idx >= 0 {
        dbm_invalidate_var_slot(mut c, idx)
        dbm_invalidate_borrowed_targets(mut c, idx)
    }
}

fn dbm_has_any_facts(mut c: ChkCtx, limit: i64) -> bool {
    var i: i64 = 0
    while i < limit {
        if (c.loc_flags[i] & LF_DBM_MASK) != 0 { return true }
        i += 1
    }
    false
}

@inline
fn dbm_is_int_loc(mut c: ChkCtx, idx: i64) -> bool {
    idx >= 0 && (c.loc_ty[idx] == TY_INT || c.loc_ty[idx] == TY_ANY)
}

fn dbm_prescan_loop_mutations(mut c: ChkCtx, node: i64, limit: i64) {
    if node < 0 { return }
    let k: i64 = g_n_kind[node]
    if k == NK_ASSIGN {
        let target: i64 = g_n_i1[node]
        let aop: i64 = g_n_i0[node]
        let val: i64 = g_n_i2[node]
        let rsym = root_place_sym(target)
        let idx = loc_find_sym(mut c, rsym)
        if idx >= 0 && idx < limit {
            if g_n_kind[target] == NK_INDEX {
                dbm_invalidate_borrowed_targets(mut c, idx)
            } else {
                dbm_invalidate_var_slot(mut c, idx)
                dbm_invalidate_borrowed_targets(mut c, idx)
            }
        }
        dbm_prescan_loop_mutations(mut c, val, limit)
        return
    }
    if k == NK_METHOD_CALL {
        let recv: i64 = g_n_i0[node]
        let msym: i64 = g_n_sym0[node]
        let mfl = sym_flags(msym)
        let rsym = root_place_sym(recv)
        dbm_prescan_loop_mutations(mut c, recv, limit)
        let is_simd_inplace_store = (msym == SYM_STORE || msym == SYM_STORE_VEC) &&
            (sym_flags(chk_infer_expr_tname(mut c, recv)) & SYMF_SIMD) != 0
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arg = ast_child(node, i)
            let av: i64 = g_n_i0[arg]
            if g_n_i1[arg] == PM_MUT && !is_simd_inplace_store {
                let aidx = loc_find_sym(mut c, root_place_sym(av))
                if aidx >= 0 && aidx < limit {
                    dbm_invalidate_var_slot(mut c, aidx)
                    dbm_invalidate_borrowed_targets(mut c, aidx)
                }
            }
            dbm_prescan_loop_mutations(mut c, av, limit)
            i += 1
        }
        return
    }
    if k == NK_CALL {
        var fn_node: i64 = -1
        let cal: i64 = g_n_i0[node]
        dbm_prescan_loop_mutations(mut c, cal, limit)
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if sym >= 0 && g_n_kind[sym] == NK_FN { fn_node = sym }
        }
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arg = ast_child(node, i)
            let av: i64 = g_n_i0[arg]
            var is_mut_arg = g_n_i1[arg] == PM_MUT
            if !is_mut_arg && fn_node >= 0 {
                var pi: i64 = 0
                var pcnt: i64 = 0
                let fcl = ast_clen(fn_node)
                while pi < fcl {
                    let ch = ast_child(fn_node, pi)
                    if g_n_kind[ch] == NK_PARAM {
                        if pcnt == i {
                            if g_n_i0[ch] == PM_MUT { is_mut_arg = true }
                            break
                        }
                        pcnt += 1
                    }
                    pi += 1
                }
            }
            if is_mut_arg {
                let aidx = loc_find_sym(mut c, root_place_sym(av))
                if aidx >= 0 && aidx < limit {
                    dbm_invalidate_var_slot(mut c, aidx)
                    dbm_invalidate_borrowed_targets(mut c, aidx)
                }
            }
            dbm_prescan_loop_mutations(mut c, av, limit)
            i += 1
        }
        return
    }
    if k == NK_BLOCK {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n { dbm_prescan_loop_mutations(mut c, ast_child(node, i), limit); i += 1 }
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR { dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit); return }
    if k == NK_WITH || k == NK_HANDLE {
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n { dbm_prescan_loop_mutations(mut c, ast_child(node, i), limit); i += 1 }
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        return
    }
    if k == NK_LOOP {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        return
    }
    if k == NK_CLOSURE {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        return
    }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_RETURN || k == NK_THROW ||
       k == NK_BECOME || k == NK_BREAK || k == NK_TRY
    {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        return
    }
    if k == NK_WHILE {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit)
        return
    }
    if k == NK_FOR {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit)
        return
    }
    if k == NK_CATCH || k == NK_STMT_CHECK || k == NK_STMT_ASSERT {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit)
        return
    }
    if k == NK_IF {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit)
        dbm_prescan_loop_mutations(mut c, g_n_i2[node], limit)
        return
    }
    if k == NK_MATCH {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        let n = ast_clen(node)
        var i: i64 = 0
        while i < n {
            let arm = ast_child(node, i)
            dbm_prescan_loop_mutations(mut c, g_n_i1[arm], limit)
            dbm_prescan_loop_mutations(mut c, g_n_i2[arm], limit)
            i += 1
        }
        return
    }
    if k == NK_BINARY {
        dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit)
        dbm_prescan_loop_mutations(mut c, g_n_i2[node], limit)
        return
    }
    if k == NK_UNARY { dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit); return }
    if k == NK_INDEX || k == NK_RANGE {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        dbm_prescan_loop_mutations(mut c, g_n_i1[node], limit)
        return
    }
    if k == NK_FIELD_ACCESS || k == NK_CAST || k == NK_IS {
        dbm_prescan_loop_mutations(mut c, g_n_i0[node], limit)
        return
    }
    if k == NK_STRUCT_LIT || k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        var i: i64 = 0
        while i < ast_clen(node) {
            let ch = ast_child(node, i)
            dbm_prescan_loop_mutations(mut c, if g_n_kind[ch] == NK_ARG { g_n_i0[ch] } else { ch }, limit)
            i += 1
        }
    }
}

fn check_place_mutable(mut c: ChkCtx, e: i64, st: i64, en: i64) {
    var cur: i64 = e
    while cur >= 0 {
        let ck: i64 = g_n_kind[cur]
        if ck == NK_UNARY && g_n_i0[cur] == UOP_MUT { cur = g_n_i1[cur]; continue }
        if ck == NK_FIELD_ACCESS {
            let base = g_n_i0[cur]
            let fsym: i64 = g_n_sym0[cur]
            var snode: i64 = -1
            if base >= 0 && g_n_kind[base] == NK_PATH {
                let bi = loc_find_sym(mut c, g_n_sym0[base])
                if bi >= 0 && c.loc_tnode[bi] >= 1 && g_n_kind[c.loc_tnode[bi] - 1] == NK_STRUCT {
                    snode = c.loc_tnode[bi] - 1
                }
            }
            if snode < 0 {
                let btn = chk_infer_expr_tname(mut c, base)
                if btn > 0 { snode = chk_resolve_struct_node(mut c, btn) }
            }
            if snode >= 0 && g_n_mod[snode] != c.cur_mod {
                let fnode = chk_find_struct_field(snode, fsym)
                if fnode >= 0 && g_n_i1[fnode] == FIELD_PUB_READ {
                    c_diag_error(mut c,
                        "private_field",
                        str.concat("cannot mutate `pub(read)` field `", str.concat(c_sym_str(c, fsym), str.concat("` of struct `", str.concat(c_sym_str(c, g_n_sym0[snode]), "` outside its defining module")))),
                        st, en,
                        "use a mutating method provided by the struct's defining module"
                    )
                }
            }
            cur = base
            continue
        }
        if ck == NK_INDEX { cur = g_n_i0[cur]; continue }
        break
    }
    let rsym = root_place_sym(e)
    if rsym <= 0 { return }
    // Enforce signature-level split borrow `mut self.{f1, f2}` inside method body!
    if c.cur_self_split > 0 && rsym == SYM_SELF {
        var first_f: i64 = 0
        var pcur: i64 = e
        while pcur >= 0 {
            let pk: i64 = g_n_kind[pcur]
            if pk == NK_UNARY && g_n_i0[pcur] == UOP_MUT { pcur = g_n_i1[pcur]; continue }
            if pk == NK_FIELD_ACCESS {
                first_f = g_n_sym0[pcur]
                pcur = g_n_i0[pcur]
                continue
            }
            if pk == NK_INDEX { pcur = g_n_i0[pcur]; continue }
            break
        }
        let allowed = c_sym_str(c, c.cur_self_split)
        if first_f <= 0 {
            c_diag_error(mut c,
                "split_borrow_violation",
                "cannot mutably borrow all of `self` in a split-borrow method",
                st, en,
                "only mutate fields listed in `mut self.{...}`, or take `mut self`"
            )
            return
        }
        let needle = str.concat("|", str.concat(c_sym_str(c, first_f), "|"))
        if str.find(allowed, needle) < 0 {
            c_diag_error(mut c,
                "split_borrow_violation",
                str.concat("cannot mutate `self.", str.concat(c_sym_str(c, first_f), "`: field is not listed in `mut self.{...}`")),
                st, en,
                str.concat("add `", str.concat(c_sym_str(c, first_f), "` to `mut self.{...}` in the method signature"))
            )
            return
        }
    }
    let idx = loc_find_sym(mut c, rsym)
    if idx >= 0 {
        let fl: i64 = c.loc_flags[idx]
        if (fl & LF_MUT) == 0 {
            let rname = c_sym_str(c, rsym)
            if (fl & LF_REF) != 0 {
                c_diag_error(mut c, 
                    "cannot_mutate_ref",
                    str.concat("cannot mutate through immutable reference `", str.concat(rname, "`")),
                    st, en,
                    "bind a mutable reference (`var &r = mut place`) or clone explicitly"
                )
            } else {
                c_diag_error(mut c, 
                    "cannot_mutate_immutable",
                    str.concat("cannot mutate immutable binding `", str.concat(rname, "` (declared with `let` or read-borrow parameter)")),
                    st, en,
                    str.concat("declare `", str.concat(rname, "` with `var` or take `mut`"))
                )
            }
        }
        return
    }
    let gsym = c_resolve_local_sym(mut c, c.cur_mod, rsym)
    if gsym >= 0 {
        let gm = g_global_mut.get_or((c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF), 0)
        if gm == 1 {
            c_diag_error(mut c, 
                "cannot_mutate_immutable",
                str.concat("cannot mutate immutable global `", str.concat(c_sym_str(c, rsym), "`")),
                st, en,
                "declare with `static mut`"
            )
        }
    }
}

fn chk_is_must_tnode(tnode: i64) -> bool {
    if tnode < 1 { return false }
    let decl = tnode - 1
    let dk: i64 = g_n_kind[decl]
    if dk != NK_STRUCT && dk != NK_ENUM { return false }
    if (g_n_i0[decl] & STRUCT_MUST) != 0 { return true }
    // Also detect concrete user structs with a `must` field even without monomorphization
    if dk == NK_STRUCT {
        var fi: i64 = 0
        let nf = ast_clen(decl)
        while fi < nf {
            let f = ast_child(decl, fi)
            let fty: i64 = g_n_i0[f]
            if fty >= 0 && g_n_kind[fty] == NK_TY_PATH {
                let fd = mod_resolve_local_sym(g_n_mod[decl], g_n_sym1[fty])
                if fd >= 0 && fd != decl && (g_n_kind[fd] == NK_STRUCT || g_n_kind[fd] == NK_ENUM) && (g_n_i0[fd] & STRUCT_MUST) != 0 {
                    return true
                }
            }
            fi += 1
        }
    }
    false
}

fn chk_vec_elem_tnode(mut c: ChkCtx, ty_node: i64, init_e: i64) -> i64 {
    var ety: i64 = -1
    if ty_node >= 0 {
        var t = ty_node
        if g_n_kind[t] == NK_TY_REF { t = g_n_i1[t] }
        if t >= 0 && g_n_kind[t] == NK_TY_PATH && g_n_sym1[t] == SYM_VEC && ast_clen(t) >= 1 {
            ety = ast_child(t, 0)
        }
    }
    if ety < 0 && init_e >= 0 && g_n_kind[init_e] == NK_METHOD_CALL {
        let r: i64 = g_n_i0[init_e]
        if r >= 0 && g_n_kind[r] == NK_INDEX && g_n_i0[r] >= 0 && g_n_kind[g_n_i0[r]] == NK_PATH && g_n_sym0[g_n_i0[r]] == SYM_VEC {
            let idx_n: i64 = g_n_i1[r]
            if idx_n >= 0 && g_n_kind[idx_n] == NK_TY_PATH { ety = idx_n }
            else if idx_n >= 0 && g_n_kind[idx_n] == NK_PATH {
                let d = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[idx_n])
                if d >= 0 && (g_n_kind[d] == NK_STRUCT || g_n_kind[d] == NK_ENUM) { return d + 1 }
            }
        }
    }
    if ety >= 0 {
        let ed = chk_resolve_type_path_def(mut c, ety)
        if ed >= 0 && (g_n_kind[ed] == NK_STRUCT || g_n_kind[ed] == NK_ENUM) { return ed + 1 }
    }
    0
}

fn chk_vec_has_must_elem(mut c: ChkCtx, ty_node: i64, init_e: i64) -> bool {
    let tn = chk_vec_elem_tnode(mut c, ty_node, init_e)
    tn >= 1 && chk_is_must_tnode(tn)
}

fn chk_resolve_decl_prov_in_scope(mut c: ChkCtx, ty_node: i64) -> i64 {
    if ty_node < 0 { return 0 }
    let psym = ast_ty_prov_sym(ty_node)
    if psym <= 0 { return 0 }
    var res: i64 = 0
    let parts = str.split(c_sym_str(c, psym), ",")
    var i: i64 = 0
    while i < parts.len() {
        let raw = str.trim(parts.get(i))
        if str.len(raw) > 0 {
            if str.eq(raw, "static") {
                res = prov_add(mut c, res, PROV_STATIC_REF)
            } else {
                let tsym = c_lookup_sym(raw)
                if tsym > 0 && !g_ast_origin_params.contains(tsym) {
                    let idx = loc_find_sym(mut c, tsym)
                    if idx >= 0 { res = prov_add(mut c, res, idx + 1) }
                }
            }
        }
        i += 1
    }
    res
}

fn chk_prov_is_subset(mut c: ChkCtx, sub_p: i64, sup_p: i64) -> bool {
    if sub_p == 0 || sup_p == 0 || sub_p == sup_p { return true }
    if sub_p > 0 {
        return prov_has(mut c, sup_p, sub_p)
    }
    let parts = str.split(chk_pool_str(mut c, sub_p), ",")
    var i: i64 = 0
    while i < parts.len() {
        let s = parts.get(i)
        if str.len(s) > 0 {
            let v = s.parse_i64()
            if v > 0 && !prov_has(mut c, sup_p, v) { return false }
        }
        i += 1
    }
    true
}

// A closure that gives away a value it captured must not be called again
fn chk_runs_once(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 { return false }
    if g_n_kind[e] == NK_CLOSURE {
        var i: i64 = 0
        while i < c.cl_once.len() {
            if c.cl_once[i] == e { return true }
            i += 1
        }
        return false
    }
    if g_n_kind[e] != NK_PATH { return false }
    let idx = loc_find_sym(mut c, g_n_sym0[e])
    idx >= 0 && (c.loc_flags[idx] & LF_ONCE_FN) != 0
}

fn chk_check_callable_qual(mut c: ChkCtx, ty_node: i64, val_e: i64, val_prov: i64, st: i64, en: i64) {
    if ty_node < 0 || g_n_kind[ty_node] != NK_TY_FN { return }
    let qual: i64 = g_n_i3[ty_node]
    let ret: i64 = g_n_i0[ty_node]
    if val_e >= 0 && g_n_kind[val_e] == NK_PATH && loc_find_sym(mut c, g_n_sym0[val_e]) < 0 && ret >= 0 && g_n_kind[ret] != NK_TY_REF && ast_ty_prov_sym(ret) <= 0 {
        let f = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[val_e])
        let fr: i64 = if f >= 0 && g_n_kind[f] == NK_FN { g_n_i1[f] } else { -1 }
        if fr >= 0 && (g_n_kind[fr] == NK_TY_REF || ast_ty_prov_sym(fr) > 0) &&
            chk_type_owns(mut c, chk_ty_from_type_node(mut c, fr), chk_tname_from_type_node(mut c, fr), chk_tnode_from_type_node(mut c, fr), chk_tup_from_type_node(mut c, fr))
        {
            c_diag_error(mut c, "borrowed_value_escape", str.concat("`", str.concat(c_sym_str(c, g_n_sym0[val_e]), "` returns a borrow, but the caller of this function type owns what it gets")), st, en, "declare the result as `ref T`, or wrap the function in a closure that clones it")
        }
    }
    if (qual & FN_QUAL_ONCE) == 0 && chk_runs_once(mut c, val_e) {
        c_diag_error(mut c,
            "once_fn_expected",
            "this closure moves a captured value out, so it can run only once",
            st, en,
            "declare the callable as `once fn(...)`, or clone the captured value inside the closure"
        )
    }
    if (qual & FN_QUAL_OWN) != 0 && val_e >= 0 && g_n_kind[val_e] == NK_CLOSURE && g_n_i2[val_e] == 0 && val_prov != 0 {
        c_diag_error(mut c,
            "own_fn_borrows_local",
            "`own fn` callable cannot capture outer local variables by reference",
            st, en,
            "use a `move || ...` closure to transfer ownership of captured values"
        )
    }
}

@inline
fn chk_hole_overlap(mut c: ChkCtx, a: i64, b: i64) -> bool {
    a == b || places_overlap(c_sym_str(c, a), c_sym_str(c, b))
}

fn chk_hole_add(mut c: ChkCtx, idx: i64, fsym: i64, st: i64, en: i64) {
    var i: i64 = 0
    while i < c.hole_loc.len() {
        if c.hole_loc[i] == idx && chk_hole_overlap(mut c, c.hole_fsym[i], fsym) {
            c_diag_error(mut c,
                "use_after_move",
                str.concat("field `", str.concat(c_sym_str(c, c.loc_sym[idx]), str.concat(".", str.concat(c_sym_str(c, fsym), "` was already moved out")))),
                st, en,
                "refill the field before moving from it again"
            )
            return
        }
        i += 1
    }
    chk_hole_put(mut c, idx, fsym, st, en)
}

fn chk_hole_put(mut c: ChkCtx, idx: i64, fsym: i64, st: i64, en: i64) {
    c.hole_loc.push(idx)
    c.hole_fsym.push(fsym)
    c.hole_st.push(st)
    c.hole_en.push(en)
}

// Assigning `fsym` (or the whole local, when 0) refills it and everything under it
fn chk_hole_clear(mut c: ChkCtx, idx: i64, fsym: i64) {
    var i: i64 = 0
    while i < c.hole_loc.len() {
        let h: i64 = c.hole_fsym[i]
        if c.hole_loc[i] == idx && (fsym == 0 || h == fsym || str.starts_with(c_sym_str(c, h), str.concat(c_sym_str(c, fsym), "."))) {
            let last = c.hole_loc.len() - 1
            if i != last {
                c.hole_loc[i] = c.hole_loc[last]
                c.hole_fsym[i] = c.hole_fsym[last]
                c.hole_st[i] = c.hole_st[last]
                c.hole_en[i] = c.hole_en[last]
            }
            let _ = c.hole_loc.pop()
            let _ = c.hole_fsym.pop()
            let _ = c.hole_st.pop()
            let _ = c.hole_en.pop()
        } else {
            i += 1
        }
    }
}

fn chk_hole_check_whole(mut c: ChkCtx, idx: i64, st: i64, en: i64) {
    if c.hole_loc.len() == 0 { return }
    var i: i64 = 0
    while i < c.hole_loc.len() {
        if c.hole_loc[i] == idx {
            c_diag_error(mut c,
                "use_after_move",
                str.concat("cannot use `", str.concat(c_sym_str(c, c.loc_sym[idx]), str.concat("` while moved-out field `.", str.concat(c_sym_str(c, c.hole_fsym[i]), "` is not yet refilled")))),
                st, en,
                str.concat("assign a new value to `", str.concat(c_sym_str(c, c.loc_sym[idx]), str.concat(".", str.concat(c_sym_str(c, c.hole_fsym[i]), "` first"))))
            )
            return
        }
        i += 1
    }
}

fn chk_hole_check_field(mut c: ChkCtx, idx: i64, fsym: i64, st: i64, en: i64) {
    if c.hole_loc.len() == 0 { return }
    var i: i64 = 0
    while i < c.hole_loc.len() {
        if c.hole_loc[i] == idx && chk_hole_overlap(mut c, c.hole_fsym[i], fsym) {
            c_diag_error(mut c,
                "use_after_move",
                str.concat("cannot read moved-out field `", str.concat(c_sym_str(c, c.loc_sym[idx]), str.concat(".", str.concat(c_sym_str(c, fsym), "` before refilling it")))),
                st, en,
                str.concat("assign a new value to `", str.concat(c_sym_str(c, c.loc_sym[idx]), str.concat(".", str.concat(c_sym_str(c, fsym), "` first"))))
            )
            return
        }
        i += 1
    }
}

fn chk_hole_check_exit(mut c: ChkCtx, from_idx: i64, to_idx: i64, st: i64, en: i64) {
    if c.hole_loc.len() == 0 { return }
    var i: i64 = 0
    while i < c.hole_loc.len() {
        let li: i64 = c.hole_loc[i]
        if li >= from_idx && li < to_idx {
            let fl: i64 = c.loc_flags[li]
            let is_mut_borrow = (fl & LF_MUT) != 0 && (((fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0) || (fl & LF_REF) != 0)
            if is_mut_borrow {
                c_diag_error(mut c,
                    "partial_move_hole",
                    str.concat("partially moved variable `", str.concat(c_sym_str(c, c.loc_sym[li]), str.concat("` has unrefilled field hole `.", str.concat(c_sym_str(c, c.hole_fsym[i]), "` before leaving scope")))),
                    st, en,
                    str.concat("refill `", str.concat(c_sym_str(c, c.loc_sym[li]), str.concat(".", str.concat(c_sym_str(c, c.hole_fsym[i]), "` before exiting the scope"))))
                )
            }
            let last = c.hole_loc.len() - 1
            if i != last {
                c.hole_loc[i] = c.hole_loc[last]
                c.hole_fsym[i] = c.hole_fsym[last]
                c.hole_st[i] = c.hole_st[last]
                c.hole_en[i] = c.hole_en[last]
            }
            let _ = c.hole_loc.pop()
            let _ = c.hole_fsym.pop()
            let _ = c.hole_st.pop()
            let _ = c.hole_en.pop()
        } else {
            i += 1
        }
    }
}

fn chk_consume_must_expr(mut c: ChkCtx, e: i64) {
    if e < 0 { return }
    let k: i64 = g_n_kind[e]
    if k == NK_UNARY && g_n_i0[e] == UOP_TAKE {
        chk_consume_must_expr(mut c, g_n_i1[e])
        return
    }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 && (c.loc_flags[idx] & LF_MUST_LIVE) != 0 {
            c.loc_flags[idx] = c.loc_flags[idx] & ~LF_MUST_LIVE
        }
        return
    }
    if k == NK_BLOCK {
        chk_consume_must_expr(mut c, g_n_i0[e])
    }
}

fn chk_check_unconsumed_must(mut c: ChkCtx, from_idx: i64, to_idx: i64, st: i64, en: i64) {
    if c.cur_mod > 0 && g_mod_is_std[c.cur_mod] != 0 { return }
    var i: i64 = from_idx
    while i < to_idx {
        let fl: i64 = c.loc_flags[i]
        if (fl & LF_MUST_LIVE) != 0 {
            let vname = c_sym_str(c, c.loc_sym[i])
            let tname = if c.loc_tname[i] > 0 { c_sym_str(c, c.loc_tname[i]) } else { "must" }
            c_diag_error(mut c,
                "unconsumed_must",
                str.concat("must-use linear value `", str.concat(vname, str.concat("` of type `", str.concat(tname, "` was not consumed before leaving scope")))),
                st, en,
                str.concat("consume `", str.concat(vname, str.concat("` via a `take self` method (e.g. `.close()` / `.commit()`), pass `take ", str.concat(vname, "`, return it, or bind with `use`"))))
            )
            c.loc_flags[i] = fl & ~LF_MUST_LIVE
        }
        i += 1
    }
}

fn mark_moved(mut c: ChkCtx, e: i64, st: i64, en: i64) {
    if e < 0 { return }
    if g_n_kind[e] == NK_FIELD_ACCESS {
        let root = root_place_sym(e)
        if c.cur_fn_is_drop != 0 && root == SYM_SELF { return }
        let bidx = loc_find_sym(mut c, root)
        let hp = chk_hole_path(mut c, e)
        if bidx >= 0 && hp > 0 { chk_hole_add(mut c, bidx, hp, st, en) }
        return
    }
    if g_n_kind[e] == NK_PATH {
        let nsym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, nsym)
        if idx >= 0 {
            let fl: i64 = c.loc_flags[idx]
            if (fl & LF_MOVED) != 0 {
                c_diag_error(mut c, "use_after_move", str.concat("use of moved value `", str.concat(c_sym_str(c, nsym), "`")), st, en, "")
            } else {
                c.loc_flags[idx] = (fl | LF_MOVED) & ~LF_MUST_LIVE
            }
        }
    }
}

fn cond_can_narrow_or_bind(cond: i64) -> bool {
    if cond < 0 { return false }
    let k: i64 = g_n_kind[cond]
    if k == NK_IS { return true }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[cond]
        return op == BOP_AND || op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE || op == BOP_NE
    }
    if k == NK_METHOD_CALL {
        let ms: i64 = g_n_sym0[cond]
        return ast_clen(cond) == 1 && (ms == SYM_LIKELY || ms == SYM_UNLIKELY)
    }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[cond]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let cs: i64 = g_n_sym0[cal]
            return ast_clen(cond) == 1 && (cs == SYM_LIKELY || cs == SYM_UNLIKELY)
        }
    }
    false
}

@inline
fn dbm_loc_for_path(mut c: ChkCtx, e: i64) -> i64 {
    var s: i64 = g_n_sym0[e]
    if c.dbm_subst_from > 0 && s == c.dbm_subst_from { s = c.dbm_subst_to }
    loc_find_sym(mut c, s)
}

fn apply_dbm_guard_subst(mut c: ChkCtx, cond: i64, from_sym: i64, to_sym: i64) {
    if cond < 0 || from_sym <= 0 || to_sym <= 0 { return }
    let sf = c.dbm_subst_from
    let st = c.dbm_subst_to
    c.dbm_subst_from = from_sym
    c.dbm_subst_to = to_sym
    apply_dbm_guard(mut c, cond)
    c.dbm_subst_from = sf
    c.dbm_subst_to = st
}

fn apply_dbm_guard(mut c: ChkCtx, cond: i64) {
    if cond < 0 { return }
    let k: i64 = g_n_kind[cond]
    if k == NK_METHOD_CALL && ast_clen(cond) == 1 {
        let ms: i64 = g_n_sym0[cond]
        if ms == SYM_LIKELY || ms == SYM_UNLIKELY {
            apply_dbm_guard(mut c, g_n_i0[ast_child(cond, 0)])
            return
        }
    }
    if k == NK_CALL && ast_clen(cond) == 1 {
        let cal: i64 = g_n_i0[cond]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let cs: i64 = g_n_sym0[cal]
            if cs == SYM_LIKELY || cs == SYM_UNLIKELY {
                apply_dbm_guard(mut c, g_n_i0[ast_child(cond, 0)])
                return
            }
        }
    }
    if k != NK_BINARY { return }
    let op: i64 = g_n_i0[cond]
    let lhs: i64 = g_n_i1[cond]
    let rhs: i64 = g_n_i2[cond]

    if op == BOP_AND {
        apply_dbm_guard(mut c, lhs)
        dbm_prescan_loop_mutations(mut c, rhs, c.loc_sym.len())
        apply_dbm_guard(mut c, rhs)
        return
    }
    if lhs < 0 || rhs < 0 { return }

    let lk: i64 = g_n_kind[lhs]
    let rk: i64 = g_n_kind[rhs]

    if op == BOP_GE && lk == NK_PATH && rk == NK_LIT_INT {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) {
            let lity: i64 = c.loc_ity[lidx]
            let cv: i64 = g_n_i0[rhs]
            if lity == ITY_U64 {
                if cv != 0 { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[lidx] | LF_NONNEG
                if cv > 0 { fl = fl | LF_POS | LF_NONZERO }
                c.loc_flags[lidx] = fl
            }
        }
    }
    if op == BOP_GT && lk == NK_PATH && rk == NK_LIT_INT {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) {
            let lity: i64 = c.loc_ity[lidx]
            let cv: i64 = g_n_i0[rhs]
            if lity == ITY_U64 {
                c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[lidx] | LF_NONNEG | LF_POS | LF_NONZERO
                c.loc_flags[lidx] = fl
            }
        }
    }
    if op == BOP_NE && lk == NK_PATH && rk == NK_LIT_INT && g_n_i0[rhs] == 0 {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
    }
    if op == BOP_NE && lk == NK_LIT_INT && g_n_i0[lhs] == 0 && rk == NK_PATH {
        let ridx = dbm_loc_for_path(mut c, rhs)
        if dbm_is_int_loc(mut c, ridx) { c.loc_flags[ridx] = c.loc_flags[ridx] | LF_NONZERO }
    }
    if (op == BOP_LE || op == BOP_LT) && lk == NK_LIT_INT && rk == NK_PATH {
        let ridx = dbm_loc_for_path(mut c, rhs)
        if dbm_is_int_loc(mut c, ridx) {
            let rity: i64 = c.loc_ity[ridx]
            let cv: i64 = g_n_i0[lhs]
            if rity == ITY_U64 {
                if op == BOP_LT || cv != 0 { c.loc_flags[ridx] = c.loc_flags[ridx] | LF_NONZERO }
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[ridx] | LF_NONNEG
                if op == BOP_LT || cv > 0 { fl = fl | LF_POS | LF_NONZERO }
                c.loc_flags[ridx] = fl
            }
        }
    }
}

fn apply_dbm_neg_guard(mut c: ChkCtx, cond: i64) {
    if cond < 0 { return }
    let k: i64 = g_n_kind[cond]
    if k == NK_METHOD_CALL && ast_clen(cond) == 1 {
        let ms: i64 = g_n_sym0[cond]
        if ms == SYM_LIKELY || ms == SYM_UNLIKELY {
            apply_dbm_neg_guard(mut c, g_n_i0[ast_child(cond, 0)])
            return
        }
    }
    if k == NK_UNARY && g_n_i0[cond] == UOP_NOT {
        apply_dbm_guard(mut c, g_n_i1[cond])
        return
    }
    if k != NK_BINARY { return }
    let op: i64 = g_n_i0[cond]
    let lhs: i64 = g_n_i1[cond]
    let rhs: i64 = g_n_i2[cond]
    if op == BOP_OR {
        apply_dbm_neg_guard(mut c, lhs)
        dbm_prescan_loop_mutations(mut c, rhs, c.loc_sym.len())
        apply_dbm_neg_guard(mut c, rhs)
        return
    }
    if lhs < 0 || rhs < 0 { return }
    let lk: i64 = g_n_kind[lhs]
    let rk: i64 = g_n_kind[rhs]
    if (op == BOP_LT || op == BOP_LE) && lk == NK_PATH && rk == NK_LIT_INT {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) {
            let lity: i64 = c.loc_ity[lidx]
            let cv: i64 = g_n_i0[rhs]
            if lity == ITY_U64 {
                if op == BOP_LE || cv != 0 { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
            } else if cv >= 0 {
                var fl: i64 = c.loc_flags[lidx] | LF_NONNEG
                if op == BOP_LE || cv > 0 { fl = fl | LF_POS | LF_NONZERO }
                c.loc_flags[lidx] = fl
            }
        }
    }
    if op == BOP_EQ && lk == NK_PATH && rk == NK_LIT_INT && g_n_i0[rhs] == 0 {
        let lidx = dbm_loc_for_path(mut c, lhs)
        if dbm_is_int_loc(mut c, lidx) { c.loc_flags[lidx] = c.loc_flags[lidx] | LF_NONZERO }
    }
    if op == BOP_EQ && lk == NK_LIT_INT && g_n_i0[lhs] == 0 && rk == NK_PATH {
        let ridx = dbm_loc_for_path(mut c, rhs)
        if dbm_is_int_loc(mut c, ridx) { c.loc_flags[ridx] = c.loc_flags[ridx] | LF_NONZERO }
    }
}

fn ast_has_unnested_break(e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_BREAK { return true }
    if k == NK_LOOP || k == NK_WHILE || k == NK_FOR || k == NK_CLOSURE { return false }
    if k == NK_STMT_EXPR || k == NK_STMT_DEFER || k == NK_STMT_ASSERT ||
        k == NK_RETURN || k == NK_THROW || k == NK_BECOME || k == NK_TRY ||
        k == NK_COMPTIME || k == NK_WITH || k == NK_HANDLE || k == NK_FIELD_ACCESS ||
        k == NK_CAST || k == NK_IS
    {
        return ast_has_unnested_break(g_n_i0[e])
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        if ast_has_unnested_break(g_n_i1[e]) { return true }
        if ast_clen(e) > 0 && ast_has_unnested_break(ast_child(e, 0)) { return true }
        return false
    }
    if k == NK_STMT_CHECK || k == NK_INDEX || k == NK_RANGE || k == NK_CATCH {
        return ast_has_unnested_break(g_n_i0[e]) || ast_has_unnested_break(g_n_i1[e])
    }
    if k == NK_UNARY { return ast_has_unnested_break(g_n_i1[e]) }
    if k == NK_BINARY || k == NK_ASSIGN {
        return ast_has_unnested_break(g_n_i1[e]) || ast_has_unnested_break(g_n_i2[e])
    }
    if k == NK_BLOCK {
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            if ast_has_unnested_break(ast_child(e, i)) { return true }
            i += 1
        }
        return ast_has_unnested_break(g_n_i0[e])
    }
    if k == NK_IF {
        return ast_has_unnested_break(g_n_i0[e]) ||
            ast_has_unnested_break(g_n_i1[e]) ||
            ast_has_unnested_break(g_n_i2[e])
    }
    if k == NK_MATCH {
        if ast_has_unnested_break(g_n_i0[e]) { return true }
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            let arm = ast_child(e, i)
            if ast_has_unnested_break(g_n_i1[arm]) || ast_has_unnested_break(g_n_i2[arm]) { return true }
            i += 1
        }
        return false
    }
    if k == NK_CALL || k == NK_METHOD_CALL {
        if ast_has_unnested_break(g_n_i0[e]) { return true }
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            if ast_has_unnested_break(g_n_i0[ast_child(e, i)]) { return true }
            i += 1
        }
        return false
    }
    if k == NK_ARRAY_LIT || k == NK_TUPLE || k == NK_INTERP_STR {
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            if ast_has_unnested_break(ast_child(e, i)) { return true }
            i += 1
        }
        return false
    }
    if k == NK_STRUCT_LIT {
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            if ast_has_unnested_break(g_n_i0[ast_child(e, i)]) { return true }
            i += 1
        }
        return false
    }
    false
}

fn expr_always_exits(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_RETURN || k == NK_BREAK || k == NK_CONTINUE || k == NK_THROW || k == NK_BECOME { return true }
    if k == NK_STMT_EXPR { return expr_always_exits(mut c, g_n_i0[e]) }
    if k == NK_STMT_ASSERT {
        let cond: i64 = g_n_i0[e]
        return cond >= 0 && g_n_kind[cond] == NK_LIT_BOOL && g_n_i0[cond] == 0
    }
    if k == NK_LOOP { return !ast_has_unnested_break(g_n_i0[e]) }
    if k == NK_CALL {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && loc_find_sym(mut c, g_n_sym0[cal]) < 0 {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if sym >= 0 && g_n_kind[sym] == NK_FN && chk_is_never_type_node(mut c, g_n_i1[sym]) { return true }
        }
        return false
    }
    if k == NK_METHOD_CALL {
        let recv: i64 = g_n_i0[e]
        if recv >= 0 && g_n_kind[recv] == NK_PATH && loc_find_sym(mut c, g_n_sym0[recv]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[recv])
            if tmod >= 0 {
                let sym = c_resolve_member_sym(mut c, tmod, g_n_sym0[e])
                if sym >= 0 && g_n_kind[sym] == NK_FN && chk_is_never_type_node(mut c, g_n_i1[sym]) { return true }
            }
        }
        return false
    }
    if k == NK_BLOCK {
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            if expr_always_exits(mut c, ast_child(e, i)) { return true }
            i += 1
        }
        return expr_always_exits(mut c, g_n_i0[e])
    }
    if k == NK_IF {
        let eb: i64 = g_n_i2[e]
        return eb >= 0 && expr_always_exits(mut c, g_n_i1[e]) && expr_always_exits(mut c, eb)
    }
    if k == NK_MATCH {
        let n = ast_clen(e)
        if n == 0 { return false }
        var has_catchall = false
        var i: i64 = 0
        while i < n {
            let arm = ast_child(e, i)
            if !expr_always_exits(mut c, g_n_i2[arm]) { return false }
            if g_n_i1[arm] < 0 && chk_pat_is_irrefutable(mut c, g_n_i0[arm]) {
                has_catchall = true
            }
            i += 1
        }
        return has_catchall
    }
    if k == NK_WITH { return expr_always_exits(mut c, g_n_i0[e]) }
    false
}

fn is_expr_nonneg(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let raw: i64 = g_n_i0[e]
        if raw < 0 { return false }
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let ity = chk_ity_from_sym(sf)
            if ity != ITY_NONE && ity != ITY_U64 { return chk_ity_narrow(raw, ity) >= 0 }
        }
        return true
    }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 { return (c.loc_flags[idx] & LF_NONNEG) != 0 }
        return false
    }
    if k == NK_METHOD_CALL && g_n_sym0[e] == SYM_LEN { return chk_is_builtin_len_call(mut c, e) }
    false
}

fn is_expr_nonzero(mut c: ChkCtx, e: i64) -> bool {
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let raw: i64 = g_n_i0[e]
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let ity = chk_ity_from_sym(sf)
            if ity != ITY_NONE && ity != ITY_U64 { return chk_ity_narrow(raw, ity) != 0 }
        }
        return raw != 0
    }
    if k == NK_UNARY && g_n_i0[e] == UOP_NEG {
        let inner: i64 = g_n_i1[e]
        if inner >= 0 && g_n_kind[inner] == NK_LIT_INT {
            let raw: i64 = g_n_i0[inner]
            let sf: i64 = g_n_sym1[inner]
            if sf > 0 {
                let ity = chk_ity_from_sym(sf)
                if ity != ITY_NONE && ity != ITY_U64 { return chk_ity_narrow(0 - raw, ity) != 0 }
            }
            return raw != 0
        }
    }
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 { return (c.loc_flags[idx] & LF_NONZERO) != 0 }
    }
    false
}

// ---------------------------------------------------------------------------
// Static Precondition (`requires`), Refinement & Postcondition Verifier
// ---------------------------------------------------------------------------
fn chk_find_param_arg(mut c: ChkCtx, psym: i64, fn_node: i64, call_e: i64, recv: i64) -> i64 {
    c.param_ity = ITY_NONE
    if fn_node < 0 || psym <= 0 { return -1 }
    let fcl = ast_clen(fn_node)
    let nargs = if call_e >= 0 { ast_clen(call_e) } else { 0 }
    var p_idx: i64 = 0
    var has_self = false
    var i: i64 = 0
    while i < fcl {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM {
            if p_idx == 0 && g_n_i2[ch] != 0 && recv >= 0 {
                has_self = true
                if g_n_sym0[ch] == psym {
                    c.param_ity = chk_ity_from_type_node(mut c, g_n_i1[ch])
                    return recv
                }
            } else if g_n_sym0[ch] == psym {
                c.param_ity = chk_ity_from_type_node(mut c, g_n_i1[ch])
                if call_e < 0 { return -1 }
                let ai = if has_self { p_idx - 1 } else { p_idx }
                if ai >= 0 && ai < nargs { return g_n_i0[ast_child(call_e, ai)] }
                return -1
            }
            p_idx += 1
        }
        i += 1
    }
    -1
}

fn chk_find_param_ity(mut c: ChkCtx, psym: i64, fn_node: i64) -> i64 {
    if fn_node < 0 || psym <= 0 { return -1 }
    let fcl = ast_clen(fn_node)
    var i: i64 = 0
    while i < fcl {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM && g_n_sym0[ch] == psym {
            return chk_ity_from_type_node(mut c, g_n_i1[ch])
        }
        i += 1
    }
    -1
}

fn chk_subst_req_expr(mut c: ChkCtx, e: i64, fn_node: i64, call_e: i64, recv: i64) -> i64 {
    if e >= 0 && g_n_kind[e] == NK_PATH {
        if fn_node >= 0 {
            let arg = chk_find_param_arg(mut c, g_n_sym0[e], fn_node, call_e, recv)
            if arg >= 0 { return arg }
        } else if c.bind_sym > 0 && g_n_sym0[e] == c.bind_sym && c.bind_expr >= 0 {
            return c.bind_expr
        }
    }
    e
}

// Combines operand integer types matching `mir_lower.grace:ml_bin_combine_ftag`.
// Returns `-1` on mixed `u64` vs non-literal signed operands so the prover stays conservative (`REQ_UNKNOWN`).
fn chk_combine_req_ity(op: i64, le: i64, lity: i64, luntyped: i64, re: i64, rity: i64, runtyped: i64) -> i64 {
    if op == BOP_SHL || op == BOP_SHR { return lity }
    if lity == rity { return lity }
    if lity != ITY_NONE && runtyped != 0 {
        if lity != ITY_U64 && chk_ity_is_unsigned(lity) && re >= 0 && g_n_kind[re] == NK_LIT_INT && g_n_i0[re] < 0 {
            return -1
        }
        return lity
    }
    if rity != ITY_NONE && luntyped != 0 {
        if rity != ITY_U64 && chk_ity_is_unsigned(rity) && le >= 0 && g_n_kind[le] == NK_LIT_INT && g_n_i0[le] < 0 {
            return -1
        }
        return rity
    }
    if chk_ity_is_unsigned(lity) && chk_ity_is_unsigned(rity) { return ITY_U64 }
    if lity == ITY_U64 || rity == ITY_U64 { return -1 }
    ITY_NONE
}

fn chk_infer_req_ity(mut c: ChkCtx, e: i64, fn_node: i64, depth: i64) -> i64 {
    if e < 0 || depth > 16 { return ITY_NONE }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        return if sf > 0 { chk_ity_from_sym(sf) } else { ITY_NONE }
    }
    if k == NK_CAST {
        return chk_ity_from_type_node(mut c, g_n_i1[e])
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        if fn_node >= 0 {
            let pity = chk_find_param_ity(mut c, sym, fn_node)
            if pity >= 0 { return pity }
            let saved_mod = c.cur_mod
            c.cur_mod = g_n_mod[fn_node]
            let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
            let rmod = c.res_mod
            c.cur_mod = saved_mod
            if nid >= 0 && (g_n_kind[nid] == NK_CONST || g_n_kind[nid] == NK_STATIC) {
                let s2 = c.cur_mod
                c.cur_mod = rmod
                let city = chk_ity_from_type_node(mut c, g_n_i0[nid])
                c.cur_mod = s2
                return city
            }
            return ITY_NONE
        }
        if c.bind_sym > 0 && sym == c.bind_sym { return c.bind_ity }
        let idx = loc_find_sym(mut c, sym)
        if idx >= 0 { return c.loc_ity[idx] }
        let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if nid >= 0 && (g_n_kind[nid] == NK_CONST || g_n_kind[nid] == NK_STATIC) {
            let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
            return g_global_ity.get_or(gk, ITY_NONE)
        }
        return ITY_NONE
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        if op == UOP_NEG || op == UOP_BITNOT || op == UOP_MUT || op == UOP_TAKE {
            return chk_infer_req_ity(mut c, g_n_i1[e], fn_node, depth + 1)
        }
        return ITY_NONE
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        if op >= BOP_EQ && op <= BOP_OR { return ITY_NONE }
        let le: i64 = g_n_i1[e]
        let re: i64 = g_n_i2[e]
        let lity = chk_infer_req_ity(mut c, le, fn_node, depth + 1)
        let rity = chk_infer_req_ity(mut c, re, fn_node, depth + 1)
        let lu: i64 = if le >= 0 && g_n_kind[le] == NK_LIT_INT && g_n_sym1[le] == 0 { 1 } else { 0 }
        let ru: i64 = if re >= 0 && g_n_kind[re] == NK_LIT_INT && g_n_sym1[re] == 0 { 1 } else { 0 }
        let c = chk_combine_req_ity(op, le, lity, lu, re, rity, ru)
        return if c >= 0 { c } else { ITY_NONE }
    }
    if k == NK_COMPTIME {
        let inner: i64 = g_n_i0[e]
        if inner >= 0 && g_n_kind[inner] == NK_BLOCK && ast_clen(inner) == 0 {
            return chk_infer_req_ity(mut c, g_n_i0[inner], fn_node, depth + 1)
        }
        return chk_infer_req_ity(mut c, inner, fn_node, depth + 1)
    }
    if k == NK_CALL && fn_node < 0 {
        let cal: i64 = g_n_i0[e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH && loc_find_sym(mut c, g_n_sym0[cal]) < 0 {
            let nid = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if nid >= 0 && g_n_kind[nid] == NK_FN {
                let s2 = c.cur_mod
                c.cur_mod = c.res_mod
                let rity = chk_ity_from_type_node(mut c, g_n_i1[nid])
                c.cur_mod = s2
                return rity
            }
        }
    }
    ITY_NONE
}

fn chk_eval_req_int(mut c: ChkCtx, e: i64, fn_node: i64, call_e: i64, recv: i64, depth: i64) -> i64 {
    c.ce_ok = 0
    c.ce_ity = ITY_NONE
    c.ce_untyped = 0
    if e < 0 || depth > 24 { return 0 }
    let k: i64 = g_n_kind[e]
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        let raw: i64 = g_n_i0[e]
        if sf > 0 {
            let ity = chk_ity_from_sym(sf)
            if ity != ITY_NONE && ity != ITY_U64 {
                if raw < 0 || raw != chk_ity_narrow(raw, ity) { return 0 }
            }
            c.ce_ity = ity
            c.ce_untyped = 0
            c.ce_ok = 1
            return raw
        }
        c.ce_ity = ITY_NONE
        c.ce_untyped = 1
        c.ce_ok = 1
        return raw
    }
    if k == NK_LIT_CHAR || k == NK_LIT_BYTE || k == NK_LIT_BOOL {
        c.ce_ity = ITY_NONE
        c.ce_untyped = 0
        c.ce_ok = 1
        return g_n_i0[e]
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        if fn_node >= 0 {
            let arg = chk_find_param_arg(mut c, sym, fn_node, call_e, recv)
            let pity = c.param_ity
            if arg >= 0 {
                let v = chk_eval_req_int(mut c, arg, -1, -1, -1, depth + 1)
                if c.ce_ok == 0 { return 0 }
                if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, pity) {
                    c.ce_ok = 0
                    return 0
                }
                c.ce_ity = pity
                c.ce_untyped = 0
                return chk_ity_narrow(v, pity)
            }
            // Callee-module constant reference
            let saved_mod = c.cur_mod
            c.cur_mod = g_n_mod[fn_node]
            let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
            let rmod = c.res_mod
            c.cur_mod = saved_mod
            if nid >= 0 && g_n_kind[nid] == NK_CONST {
                let s2 = c.cur_mod
                c.cur_mod = rmod
                let city = chk_ity_from_type_node(mut c, g_n_i0[nid])
                let v = chk_eval_req_int(mut c, g_n_i1[nid], -1, -1, -1, depth + 1)
                c.cur_mod = s2
                if c.ce_ok == 0 { return 0 }
                if city != ITY_NONE {
                    if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, city) {
                        c.ce_ok = 0
                        return 0
                    }
                    c.ce_ity = city
                    c.ce_untyped = 0
                    return chk_ity_narrow(v, city)
                }
                return v
            }
            return 0
        }
        if c.bind_sym > 0 && sym == c.bind_sym && c.bind_expr >= 0 {
            let saved_sym = c.bind_sym
            let saved_expr = c.bind_expr
            let saved_ity = c.bind_ity
            c.bind_sym = 0
            c.bind_expr = -1
            c.bind_ity = ITY_NONE
            let v = chk_eval_req_int(mut c, saved_expr, -1, -1, -1, depth + 1)
            c.bind_sym = saved_sym
            c.bind_expr = saved_expr
            c.bind_ity = saved_ity
            if c.ce_ok == 0 { return 0 }
            if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, saved_ity) {
                c.ce_ok = 0
                return 0
            }
            c.ce_ity = saved_ity
            c.ce_untyped = 0
            return chk_ity_narrow(v, saved_ity)
        }
        let idx = loc_find_sym(mut c, sym)
        if idx >= 0 {
            if (c.loc_flags[idx] & LF_HAS_CONST) != 0 {
                c.ce_ok = 1
                c.ce_ity = c.loc_ity[idx]
                c.ce_untyped = 0
                return c.loc_const[idx]
            }
            return 0
        }
        let nid = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if nid >= 0 && g_n_kind[nid] == NK_CONST {
            let saved_mod = c.cur_mod
            c.cur_mod = c.res_mod
            let city = chk_ity_from_type_node(mut c, g_n_i0[nid])
            let v = chk_eval_req_int(mut c, g_n_i1[nid], -1, -1, -1, depth + 1)
            c.cur_mod = saved_mod
            if c.ce_ok == 0 { return 0 }
            if city != ITY_NONE {
                if !chk_ity_val_fits(v, c.ce_ity, c.ce_untyped, city) {
                    c.ce_ok = 0
                    return 0
                }
                c.ce_ity = city
                c.ce_untyped = 0
                return chk_ity_narrow(v, city)
            }
            return v
        }
        return 0
    }
    if k == NK_CAST {
        let dst_ty_node: i64 = g_n_i1[e]
        if chk_ty_from_type_node(mut c, dst_ty_node) != TY_INT { return 0 }
        let v = chk_eval_req_int(mut c, g_n_i0[e], fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let dity = chk_ity_from_type_node(mut c, dst_ty_node)
        c.ce_ity = dity
        c.ce_untyped = 0
        return chk_ity_narrow(v, dity)
    }
    if k == NK_COMPTIME {
        let inner: i64 = g_n_i0[e]
        if inner >= 0 && g_n_kind[inner] == NK_BLOCK && ast_clen(inner) == 0 {
            return chk_eval_req_int(mut c, g_n_i0[inner], fn_node, call_e, recv, depth + 1)
        }
        return chk_eval_req_int(mut c, inner, fn_node, call_e, recv, depth + 1)
    }
    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        let inner: i64 = g_n_i1[e]
        let i64_min: i64 = -9223372036854775807 - 1
        if op == UOP_NEG && inner >= 0 && g_n_kind[inner] == NK_LIT_INT {
            let sf: i64 = g_n_sym1[inner]
            let ity = if sf > 0 { chk_ity_from_sym(sf) } else { ITY_NONE }
            let mag: i64 = g_n_i0[inner]
            if chk_ity_is_unsigned(ity) {
                if mag != 0 { return 0 }
                c.ce_ok = 1; c.ce_ity = ity; c.ce_untyped = 0; return 0
            }
            if mag == 0 {
                c.ce_ok = 1; c.ce_ity = ity; c.ce_untyped = 0; return 0
            }
            if ity == ITY_NONE {
                if mag == i64_min { c.ce_ok = 1; c.ce_ity = ITY_NONE; c.ce_untyped = 0; return i64_min }
                if mag < 0 { return 0 }
                c.ce_ok = 1; c.ce_ity = ITY_NONE; c.ce_untyped = 0; return 0 - mag
            }
            if mag < 0 { return 0 }
            var ok = false
            if ity == ITY_I8 { ok = mag <= 128 }
            else if ity == ITY_I16 { ok = mag <= 32768 }
            else if ity == ITY_I32 { ok = mag <= 2147483648 }
            if !ok { return 0 }
            c.ce_ok = 1; c.ce_ity = ity; c.ce_untyped = 0; return 0 - mag
        }
        if op != UOP_NEG && op != UOP_BITNOT { return 0 }
        let v = chk_eval_req_int(mut c, inner, fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let ity = c.ce_ity
        if op == UOP_NEG {
            if chk_ity_is_unsigned(ity) {
                if v != 0 { c.ce_ok = 0; return 0 }
                c.ce_untyped = 0
                return 0
            }
            if v == i64_min { c.ce_ok = 0; return 0 }
            let res = 0 - v
            if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            c.ce_untyped = 0
            return res
        }
        // UOP_BITNOT
        c.ce_untyped = 0
        return chk_ity_narrow(~v, ity)
    }
    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        let le: i64 = g_n_i1[e]
        let re: i64 = g_n_i2[e]
        let lv = chk_eval_req_int(mut c, le, fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let lity = c.ce_ity
        let luntyped = c.ce_untyped
        let rv = chk_eval_req_int(mut c, re, fn_node, call_e, recv, depth + 1)
        if c.ce_ok == 0 { return 0 }
        let rity = c.ce_ity
        let runtyped = c.ce_untyped
        let ity = chk_combine_req_ity(op, le, lity, luntyped, re, rity, runtyped)
        if ity < 0 { c.ce_ok = 0; return 0 }
        if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, ity) { c.ce_ok = 0; return 0 }
        if op != BOP_SHL && op != BOP_SHR && runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, ity) {
            c.ce_ok = 0
            return 0
        }
        let is_u = chk_ity_is_unsigned(ity)
        let i64_min: i64 = -9223372036854775807 - 1
        let i64_max: i64 = 0x7FFFFFFFFFFFFFFF
        var res: i64 = 0
        if op == BOP_ADD {
            if ity == ITY_U64 {
                res = bits.add_wrap(lv, rv)
                if bits.ult(res, lv) { c.ce_ok = 0; return 0 }
            } else {
                if (lv > 0 && rv > i64_max - lv) || (lv < 0 && rv < i64_min - lv) { c.ce_ok = 0; return 0 }
                res = lv + rv
                if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            }
        } else if op == BOP_SUB {
            if ity == ITY_U64 {
                if bits.ult(lv, rv) { c.ce_ok = 0; return 0 }
                res = bits.sub_wrap(lv, rv)
            } else {
                if (rv < 0 && lv > i64_max + rv) || (rv > 0 && lv < i64_min + rv) { c.ce_ok = 0; return 0 }
                res = lv - rv
                if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            }
        } else if op == BOP_MUL {
            if ity == ITY_U64 {
                if bits.mul_u128_hi(lv, rv) != 0 { c.ce_ok = 0; return 0 }
                res = bits.mul_wrap(lv, rv)
            } else {
                res = bits.mul_wrap(lv, rv)
                if lv != 0 && ((lv == -1 && rv == i64_min) || (rv == -1 && lv == i64_min) || (res / lv != rv)) {
                    c.ce_ok = 0
                    return 0
                }
                if ity != ITY_NONE && res != chk_ity_narrow(res, ity) { c.ce_ok = 0; return 0 }
            }
        } else if op == BOP_DIV {
            if rv == 0 { c.ce_ok = 0; return 0 }
            if is_u {
                res = bits.udiv(lv, rv)
            } else {
                let tmin: i64 = if ity == ITY_I8 { -128 }
                    else if ity == ITY_I16 { -32768 }
                    else if ity == ITY_I32 { -2147483648 }
                    else { i64_min }
                if lv == tmin && rv == -1 { c.ce_ok = 0; return 0 }
                res = lv / rv
            }
        } else if op == BOP_MOD {
            if rv == 0 { c.ce_ok = 0; return 0 }
            if is_u {
                res = bits.urem(lv, rv)
            } else {
                let tmin: i64 = if ity == ITY_I8 { -128 }
                    else if ity == ITY_I16 { -32768 }
                    else if ity == ITY_I32 { -2147483648 }
                    else { i64_min }
                if lv == tmin && rv == -1 { c.ce_ok = 0; return 0 }
                res = lv % rv
            }
        } else if op == BOP_SHL {
            let w = chk_ity_bits(ity)
            if (rity == ITY_U64 && !bits.ult(rv, w)) || (rity != ITY_U64 && (rv < 0 || rv >= w)) {
                c.ce_ok = 0
                return 0
            }
            res = chk_ity_narrow(lv << rv, ity)
        } else if op == BOP_SHR {
            let w = chk_ity_bits(ity)
            if (rity == ITY_U64 && !bits.ult(rv, w)) || (rity != ITY_U64 && (rv < 0 || rv >= w)) {
                c.ce_ok = 0
                return 0
            }
            res = if is_u { bits.lshr(lv, rv) } else { lv >> rv }
            res = chk_ity_narrow(res, ity)
        } else if op == BOP_BITAND {
            res = chk_ity_narrow(lv & rv, ity)
        } else if op == BOP_BITOR {
            res = chk_ity_narrow(lv | rv, ity)
        } else if op == BOP_BITXOR {
            res = chk_ity_narrow(lv ^ rv, ity)
        } else {
            c.ce_ok = 0
            return 0
        }
        c.ce_ity = ity
        c.ce_untyped = 0
        c.ce_ok = 1
        return res
    }
    0
}

fn chk_req_expr_flags(mut c: ChkCtx, e: i64, depth: i64) -> i64 {
    if e < 0 || depth > 12 { return 0 }
    let cv = chk_eval_req_int(mut c, e, -1, -1, -1, depth)
    if c.ce_ok != 0 {
        if c.ce_ity == ITY_U64 {
            if cv == 0 { return LF_NONNEG }
            if cv > 0 { return LF_NONNEG | LF_POS | LF_NONZERO }
            return LF_NONZERO
        }
        if cv > 0 { return LF_NONNEG | LF_POS | LF_NONZERO }
        if cv == 0 { return LF_NONNEG }
        return LF_NONZERO
    }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[e])
        if idx >= 0 {
            var fl: i64 = c.loc_flags[idx] & (LF_NONNEG | LF_POS | LF_NONZERO)
            let lity: i64 = c.loc_ity[idx]
            if lity == ITY_U8 || lity == ITY_U16 || lity == ITY_U32 { fl = fl | LF_NONNEG }
            return fl
        }
        return 0
    }
    if k == NK_METHOD_CALL && g_n_sym0[e] == SYM_LEN {
        if chk_is_builtin_len_call(mut c, e) { return LF_NONNEG }
        return 0
    }
    if k == NK_CAST {
        let dst_ty_node: i64 = g_n_i1[e]
        if chk_ty_from_type_node(mut c, dst_ty_node) != TY_INT { return 0 }
        let dity = chk_ity_from_type_node(mut c, dst_ty_node)
        var fl: i64 = 0
        if dity == ITY_U8 || dity == ITY_U16 || dity == ITY_U32 { fl = LF_NONNEG }
        let src_e: i64 = g_n_i0[e]
        if chk_infer_expr_ty(mut c, src_e) != TY_INT { return fl }
        let sity = chk_infer_req_ity(mut c, src_e, -1, depth + 1)
        if chk_cast_is_widening(sity, dity) {
            return fl | chk_req_expr_flags(mut c, src_e, depth + 1)
        }
        if (sity == ITY_NONE && dity == ITY_U64) || (sity == ITY_U64 && dity == ITY_NONE) {
            let sfl = chk_req_expr_flags(mut c, src_e, depth + 1)
            if (sfl & LF_NONNEG) != 0 { return fl | sfl }
            if (sfl & LF_NONZERO) != 0 { return fl | LF_NONZERO }
        }
        return fl
    }
    if k == NK_BINARY && g_n_i0[e] == BOP_ADD {
        let bl: i64 = g_n_i1[e]
        let br: i64 = g_n_i2[e]
        // Only prove positive sum when overflow is impossible (e.g. builtin container `.len() + small_pos_const`)
        let lc = chk_eval_req_int(mut c, bl, -1, -1, -1, depth + 1)
        let lok = c.ce_ok
        let lity = c.ce_ity
        let rc = chk_eval_req_int(mut c, br, -1, -1, -1, depth + 1)
        let rok = c.ce_ok
        let rity = c.ce_ity
        if chk_is_builtin_len_call(mut c, bl) && rok != 0 && rity != ITY_U64 && rc >= 1 && rc <= SAFE_STEP_MAX {
            return LF_NONNEG | LF_POS | LF_NONZERO
        }
        if chk_is_builtin_len_call(mut c, br) && lok != 0 && lity != ITY_U64 && lc >= 1 && lc <= SAFE_STEP_MAX {
            return LF_NONNEG | LF_POS | LF_NONZERO
        }
    }
    0
}

fn chk_adapt_flags_for_ity(fl: i64, src_ity: i64, dst_ity: i64) -> i64 {
    var base: i64 = if dst_ity == ITY_U8 || dst_ity == ITY_U16 || dst_ity == ITY_U32 { LF_NONNEG } else { 0 }
    if chk_cast_is_widening(src_ity, dst_ity) { return base | fl }
    if (src_ity == ITY_NONE && dst_ity == ITY_U64) || (src_ity == ITY_U64 && dst_ity == ITY_NONE) {
        if (fl & LF_NONNEG) != 0 { return base | fl }
        if (fl & LF_NONZERO) != 0 { return base | LF_NONZERO }
    }
    base
}

// --- Container refinement length bounds -------------------------------------
// Evaluates `.len()` / `.is_empty()` refinement predicates against statically
// sound length intervals `[len_lo, len_hi]` (or `[len_lo, +inf)` when
// `len_has_hi == 0`). Inside functions, check elision is always delegated to
// `relprove.grace`'s sound DBM length/alias/mutation analysis; this checker
// fast-path only reports statically provable violations/proofs on constructors,
// array literals, `const` arrays, and immutable `str` bindings.

fn chk_is_zero_arg_len_call(e: i64) -> bool {
    e >= 0 && g_n_kind[e] == NK_METHOD_CALL && g_n_sym0[e] == SYM_LEN && ast_clen(e) == 0
}

fn chk_is_zero_arg_is_empty_call(e: i64) -> bool {
    e >= 0 && g_n_kind[e] == NK_METHOD_CALL && g_n_sym0[e] == SYM_IS_EMPTY && ast_clen(e) == 0
}

fn chk_subst_len_recv(mut c: ChkCtx, e: i64, fn_node: i64, call_e: i64, recv: i64) -> i64 {
    if e < 0 { return -1 }
    if g_n_kind[e] == NK_PATH { return chk_subst_req_expr(mut c, e, fn_node, call_e, recv) }
    e
}

fn chk_is_builtin_zero_ctor_sym(mut c: ChkCtx, rsym: i64) -> bool {
    if rsym != SYM_VEC && rsym != SYM_BYTES && rsym != SYM_STRVEC && rsym != SYM_SB { return false }
    if loc_find_sym(mut c, rsym) >= 0 { return false }
    chk_resolve_struct_node(mut c, rsym) < 0
}

fn chk_is_std_collections_zero_ctor_recv(mut c: ChkCtx, recv: i64) -> bool {
    if recv < 0 || g_chk_mod_std_collections < 0 { return false }
    var snode: i64 = -1
    let rk: i64 = g_n_kind[recv]
    if rk == NK_PATH {
        let rsym: i64 = g_n_sym0[recv]
        if loc_find_sym(mut c, rsym) < 0 {
            snode = chk_resolve_struct_node(mut c, rsym)
        }
    } else if rk == NK_FIELD_ACCESS {
        let rbase: i64 = g_n_i0[recv]
        if rbase >= 0 && g_n_kind[rbase] == NK_PATH && loc_find_sym(mut c, g_n_sym0[rbase]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[rbase])
            if tmod >= 0 {
                let mem = c_resolve_member_sym(mut c, tmod, g_n_sym0[recv])
                if mem >= 0 && g_n_kind[mem] == NK_STRUCT { snode = mem }
            }
        }
    }
    if snode < 0 { return false }
    let orig = chk_decl_origin_struct(snode)
    if orig < 0 || g_n_mod[orig] != g_chk_mod_std_collections { return false }
    let tname = c_sym_str(c, g_n_sym0[orig])
    str.eq(tname, "HashMap") || str.eq(tname, "SecureMap") || str.eq(tname, "HashSet") ||
        str.eq(tname, "StrMap") || str.eq(tname, "Dict") || str.eq(tname, "Deque") ||
        str.eq(tname, "BinaryHeap") || str.eq(tname, "Map") || str.eq(tname, "Set") ||
        str.eq(tname, "IndexMap") || str.eq(tname, "IndexSet")
}

fn chk_pred_extract_len_bounds_expr(mut c: ChkCtx, pred: i64, bsym: i64, negated: bool, depth: i64) -> bool {
    if pred < 0 || bsym <= 0 || depth > 8 { return false }
    let k: i64 = g_n_kind[pred]
    if k == NK_UNARY && g_n_i0[pred] == UOP_NOT {
        return chk_pred_extract_len_bounds_expr(mut c, g_n_i1[pred], bsym, !negated, depth + 1)
    }
    if k == NK_BLOCK && ast_clen(pred) == 0 && g_n_i0[pred] >= 0 {
        return chk_pred_extract_len_bounds_expr(mut c, g_n_i0[pred], bsym, negated, depth + 1)
    }
    if chk_is_zero_arg_is_empty_call(pred) {
        let r: i64 = g_n_i0[pred]
        if r < 0 || g_n_kind[r] != NK_PATH || g_n_sym0[r] != bsym { return false }
        if !negated {
            c.len_lo = 0; c.len_hi = 0; c.len_has_hi = 1
        } else {
            c.len_lo = 1; c.len_hi = 0; c.len_has_hi = 0
        }
        return true
    }
    if k != NK_BINARY { return false }
    let op: i64 = g_n_i0[pred]
    let lhs: i64 = g_n_i1[pred]
    let rhs: i64 = g_n_i2[pred]
    if (op == BOP_AND && !negated) || (op == BOP_OR && negated) {
        let ok1 = chk_pred_extract_len_bounds_expr(mut c, lhs, bsym, negated, depth + 1)
        let lo1 = c.len_lo
        let hi1 = c.len_hi
        let h1 = c.len_has_hi
        let ok2 = chk_pred_extract_len_bounds_expr(mut c, rhs, bsym, negated, depth + 1)
        let lo2 = c.len_lo
        let hi2 = c.len_hi
        let h2 = c.len_has_hi
        if !ok1 && !ok2 { return false }
        if ok1 && !ok2 { c.len_lo = lo1; c.len_hi = hi1; c.len_has_hi = h1; return true }
        if !ok1 && ok2 { c.len_lo = lo2; c.len_hi = hi2; c.len_has_hi = h2; return true }
        let lo = if lo1 > lo2 { lo1 } else { lo2 }
        var has_hi: i64 = 0
        var hi: i64 = 0
        if h1 != 0 && h2 != 0 {
            has_hi = 1
            hi = if hi1 < hi2 { hi1 } else { hi2 }
        } else if h1 != 0 {
            has_hi = 1
            hi = hi1
        } else if h2 != 0 {
            has_hi = 1
            hi = hi2
        }
        if has_hi != 0 && lo > hi { return false }
        c.len_lo = lo
        c.len_hi = hi
        c.len_has_hi = has_hi
        return true
    }
    if op < BOP_EQ || op > BOP_GE { return false }
    let ll = chk_is_zero_arg_len_call(lhs)
    let rl = chk_is_zero_arg_len_call(rhs)
    if ll == rl { return false }
    let le = if ll { lhs } else { rhs }
    let re = if ll { rhs } else { lhs }
    let recv: i64 = g_n_i0[le]
    if recv < 0 || g_n_kind[recv] != NK_PATH || g_n_sym0[recv] != bsym { return false }
    let saved_bsym = c.bind_sym
    let saved_bexpr = c.bind_expr
    let saved_bity = c.bind_ity
    c.bind_sym = 0
    c.bind_expr = -1
    c.bind_ity = ITY_NONE
    let kv = chk_eval_req_int(mut c, re, -1, -1, -1, 0)
    let kok = c.ce_ok
    let kity = c.ce_ity
    let kuntyped = c.ce_untyped
    c.bind_sym = saved_bsym
    c.bind_expr = saved_bexpr
    c.bind_ity = saved_bity
    if kok == 0 || chk_ity_is_unsigned(kity) { return false }
    if kuntyped != 0 && !chk_ity_val_fits(kv, kity, kuntyped, ITY_NONE) { return false }
    var eff = op
    if rl {
        if op == BOP_LT { eff = BOP_GT }
        else if op == BOP_LE { eff = BOP_GE }
        else if op == BOP_GT { eff = BOP_LT }
        else if op == BOP_GE { eff = BOP_LE }
    }
    if negated {
        if eff == BOP_EQ { eff = BOP_NE }
        else if eff == BOP_NE { eff = BOP_EQ }
        else if eff == BOP_LT { eff = BOP_GE }
        else if eff == BOP_LE { eff = BOP_GT }
        else if eff == BOP_GT { eff = BOP_LE }
        else if eff == BOP_GE { eff = BOP_LT }
    }
    if eff == BOP_EQ {
        if kv < 0 { return false }
        c.len_lo = kv; c.len_hi = kv; c.len_has_hi = 1
        return true
    }
    if eff == BOP_NE {
        if kv == 0 { c.len_lo = 1; c.len_hi = 0; c.len_has_hi = 0; return true }
        return false
    }
    if eff == BOP_GE {
        c.len_lo = if kv > 0 { kv } else { 0 }
        c.len_hi = 0; c.len_has_hi = 0
        return true
    }
    if eff == BOP_GT {
        if kv == 9223372036854775807 { return false }
        c.len_lo = if kv >= 0 { kv + 1 } else { 0 }
        c.len_hi = 0; c.len_has_hi = 0
        return true
    }
    if eff == BOP_LE {
        if kv < 0 { return false }
        c.len_lo = 0; c.len_hi = kv; c.len_has_hi = 1
        return true
    }
    if eff == BOP_LT {
        if kv <= 0 { return false }
        c.len_lo = 0; c.len_hi = kv - 1; c.len_has_hi = 1
        return true
    }
    false
}

/// Computes a sound length interval `(c.len_lo, c.len_hi, c.len_has_hi)` for
/// expression `e`. Returns `false` whenever the length is not statically certain.
fn chk_len_bounds(mut c: ChkCtx, e0: i64, fn_node: i64, call_e: i64, recv: i64) -> bool {
    var e = e0
    while e >= 0 && g_n_kind[e] == NK_UNARY && g_n_i0[e] == UOP_TAKE { e = g_n_i1[e] }
    if e < 0 { return false }
    let k: i64 = g_n_kind[e]
    if k == NK_ARRAY_LIT {
        let n = ast_clen(e)
        c.len_lo = n; c.len_hi = n; c.len_has_hi = 1
        return true
    }
    if k == NK_METHOD_CALL {
        let msym: i64 = g_n_sym0[e]
        let mn = c_sym_str(c, msym)
        var r: i64 = g_n_i0[e]
        if r >= 0 && g_n_kind[r] == NK_INDEX { r = g_n_i0[r] }
        let nargs = ast_clen(e)
        if r >= 0 && g_n_kind[r] == NK_PATH && chk_is_builtin_zero_ctor_sym(mut c, g_n_sym0[r]) {
            let rsym: i64 = g_n_sym0[r]
            if (chk_mth_base_is(mn, "new") && nargs == 0) ||
                (chk_mth_base_is(mn, "with_capacity") && nargs == 1)
            {
                c.len_lo = 0; c.len_hi = 0; c.len_has_hi = 1
                return true
            }
            if (rsym == SYM_VEC || rsym == SYM_BYTES) && chk_mth_base_is(mn, "zeroed") && nargs == 1 {
                let a0: i64 = g_n_i0[ast_child(e, 0)]
                let nv = chk_eval_req_int(mut c, a0, fn_node, call_e, recv, 0)
                if c.ce_ok != 0 && !chk_ity_is_unsigned(c.ce_ity) &&
                    (c.ce_untyped == 0 || chk_ity_val_fits(nv, c.ce_ity, c.ce_untyped, ITY_NONE))
                {
                    let exact = if nv > 0 { nv } else { 0 }
                    c.len_lo = exact; c.len_hi = exact; c.len_has_hi = 1
                    return true
                }
                return false
            }
            return false
        }
        if chk_is_std_collections_zero_ctor_recv(mut c, r) {
            if (chk_mth_base_is(mn, "new") && nargs == 0) ||
                (chk_mth_base_is(mn, "with_capacity") && nargs == 1)
            {
                c.len_lo = 0; c.len_hi = 0; c.len_has_hi = 1
                return true
            }
        }
        return false
    }
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, sym)
        if idx >= 0 {
            // Mutable-handle containers (`Vec`, `Bytes`, ...) can be mutated in place
            // or through aliases; `relprove.grace` handles their length facts soundly.
            // Only immutable `let` `str` bindings are guaranteed length-immutable here.
            if (c.loc_flags[idx] & LF_MUT) == 0 && c.loc_ty[idx] == TY_STR && c.loc_refine[idx] >= 0 {
                let rty: i64 = c.loc_refine[idx]
                if g_n_kind[rty] == NK_TY_REFINED {
                    return chk_pred_extract_len_bounds_expr(mut c, g_n_i1[rty], g_n_sym0[rty], false, 0)
                }
            }
            return false
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if gsym >= 0 && g_n_kind[gsym] == NK_CONST && g_n_i1[gsym] >= 0 && g_n_kind[g_n_i1[gsym]] == NK_ARRAY_LIT {
            let n = ast_clen(g_n_i1[gsym])
            c.len_lo = n; c.len_hi = n; c.len_has_hi = 1
            return true
        }
        return false
    }
    false
}

fn chk_eval_len_cmp(mut c: ChkCtx, op: i64, lhs: i64, rhs: i64,
                    fn_node: i64, call_e: i64, recv: i64) -> i64 {
    let ll = chk_is_zero_arg_len_call(lhs)
    let rl = chk_is_zero_arg_len_call(rhs)
    if ll == rl { return REQ_UNKNOWN }
    var eff = op
    var le = lhs
    var re = rhs
    if rl {
        le = rhs
        re = lhs
        if op == BOP_LT { eff = BOP_GT }
        else if op == BOP_LE { eff = BOP_GE }
        else if op == BOP_GT { eff = BOP_LT }
        else if op == BOP_GE { eff = BOP_LE }
    }
    let k = chk_eval_req_int(mut c, re, fn_node, call_e, recv, 0)
    if c.ce_ok == 0 || chk_ity_is_unsigned(c.ce_ity) { return REQ_UNKNOWN }
    if c.ce_untyped != 0 && !chk_ity_val_fits(k, c.ce_ity, c.ce_untyped, ITY_NONE) { return REQ_UNKNOWN }
    let orig_recv: i64 = g_n_i0[le]
    let target = chk_subst_len_recv(mut c, orig_recv, fn_node, call_e, recv)
    if (fn_node >= 0 || c.bind_sym > 0) && target == orig_recv && orig_recv >= 0 && g_n_kind[orig_recv] == NK_PATH {
        return REQ_UNKNOWN
    }
    if !chk_len_bounds(mut c, target, fn_node, call_e, recv) { return REQ_UNKNOWN }
    let lo = c.len_lo
    let hi = c.len_hi
    let has_hi = c.len_has_hi != 0
    if eff == BOP_EQ {
        if has_hi && lo == hi && lo == k { return REQ_PROVED }
        if k < lo || (has_hi && k > hi) { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    if eff == BOP_NE {
        if k < lo || (has_hi && k > hi) { return REQ_PROVED }
        if has_hi && lo == hi && lo == k { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    if eff == BOP_LT {
        if has_hi && hi < k { return REQ_PROVED }
        if lo >= k { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    if eff == BOP_LE {
        if has_hi && hi <= k { return REQ_PROVED }
        if lo > k { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    if eff == BOP_GT {
        if lo > k { return REQ_PROVED }
        if has_hi && hi <= k { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    if eff == BOP_GE {
        if lo >= k { return REQ_PROVED }
        if has_hi && hi < k { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    REQ_UNKNOWN
}

fn chk_eval_precond(mut c: ChkCtx, req: i64, fn_node: i64, call_e: i64, recv: i64) -> i64 {
    if req < 0 { return REQ_UNKNOWN }
    let k: i64 = g_n_kind[req]
    if k == NK_LIT_BOOL {
        return if g_n_i0[req] != 0 { REQ_PROVED } else { REQ_VIOLATED }
    }
    if k == NK_METHOD_CALL && chk_is_zero_arg_is_empty_call(req) {
        let orig_recv: i64 = g_n_i0[req]
        let target = chk_subst_len_recv(mut c, orig_recv, fn_node, call_e, recv)
        if !((fn_node >= 0 || c.bind_sym > 0) && target == orig_recv && orig_recv >= 0 && g_n_kind[orig_recv] == NK_PATH) {
            if chk_len_bounds(mut c, target, fn_node, call_e, recv) {
                if c.len_has_hi != 0 && c.len_lo == 0 && c.len_hi == 0 { return REQ_PROVED }
                if c.len_lo > 0 { return REQ_VIOLATED }
            }
        }
        return REQ_UNKNOWN
    }
    if k == NK_PATH {
        let s = chk_subst_req_expr(mut c, req, fn_node, call_e, recv)
        if s >= 0 && g_n_kind[s] == NK_LIT_BOOL {
            return if g_n_i0[s] != 0 { REQ_PROVED } else { REQ_VIOLATED }
        }
        return REQ_UNKNOWN
    }
    if k == NK_UNARY && g_n_i0[req] == UOP_NOT {
        let r = chk_eval_precond(mut c, g_n_i1[req], fn_node, call_e, recv)
        if r == REQ_PROVED { return REQ_VIOLATED }
        if r == REQ_VIOLATED { return REQ_PROVED }
        return REQ_UNKNOWN
    }
    if k != NK_BINARY { return REQ_UNKNOWN }
    let op: i64 = g_n_i0[req]
    let lhs: i64 = g_n_i1[req]
    let rhs: i64 = g_n_i2[req]
    if op == BOP_AND {
        let lv = chk_eval_precond(mut c, lhs, fn_node, call_e, recv)
        let rv = chk_eval_precond(mut c, rhs, fn_node, call_e, recv)
        if lv == REQ_VIOLATED || rv == REQ_VIOLATED { return REQ_VIOLATED }
        if lv == REQ_PROVED && rv == REQ_PROVED { return REQ_PROVED }
        return REQ_UNKNOWN
    }
    if op == BOP_OR {
        let lv = chk_eval_precond(mut c, lhs, fn_node, call_e, recv)
        let rv = chk_eval_precond(mut c, rhs, fn_node, call_e, recv)
        if lv == REQ_PROVED || rv == REQ_PROVED { return REQ_PROVED }
        if lv == REQ_VIOLATED && rv == REQ_VIOLATED { return REQ_VIOLATED }
        return REQ_UNKNOWN
    }
    if op < BOP_EQ || op > BOP_GE { return REQ_UNKNOWN }

    let lr = chk_eval_len_cmp(mut c, op, lhs, rhs, fn_node, call_e, recv)
    if lr != REQ_UNKNOWN { return lr }

    let lv = chk_eval_req_int(mut c, lhs, fn_node, call_e, recv, 0)
    let lok = c.ce_ok
    let lity = c.ce_ity
    let luntyped = c.ce_untyped
    let rv = chk_eval_req_int(mut c, rhs, fn_node, call_e, recv, 0)
    let rok = c.ce_ok
    let rity = c.ce_ity
    let runtyped = c.ce_untyped
    if lok != 0 && rok != 0 {
        let cmp_ity = chk_combine_req_ity(op, lhs, lity, luntyped, rhs, rity, runtyped)
        if cmp_ity < 0 { return REQ_UNKNOWN }
        if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, cmp_ity) { return REQ_UNKNOWN }
        if runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, cmp_ity) { return REQ_UNKNOWN }
        var sat = false
        if op == BOP_EQ { sat = lv == rv }
        else if op == BOP_NE { sat = lv != rv }
        else if chk_ity_is_unsigned(cmp_ity) {
            let i64_min: i64 = -9223372036854775807 - 1
            let ul = lv ^ i64_min
            let ur = rv ^ i64_min
            if op == BOP_LT { sat = ul < ur }
            else if op == BOP_LE { sat = ul <= ur }
            else if op == BOP_GT { sat = ul > ur }
            else if op == BOP_GE { sat = ul >= ur }
        } else {
            if op == BOP_LT { sat = lv < rv }
            else if op == BOP_LE { sat = lv <= rv }
            else if op == BOP_GT { sat = lv > rv }
            else if op == BOP_GE { sat = lv >= rv }
        }
        return if sat { REQ_PROVED } else { REQ_VIOLATED }
    }

    let sl = chk_subst_req_expr(mut c, lhs, fn_node, call_e, recv)
    let sr = chk_subst_req_expr(mut c, rhs, fn_node, call_e, recv)
    let pred_lity = if lok != 0 { lity } else { chk_infer_req_ity(mut c, lhs, fn_node, 0) }
    let pred_rity = if rok != 0 { rity } else { chk_infer_req_ity(mut c, rhs, fn_node, 0) }
    if sl >= 0 && sr >= 0 && g_n_kind[sl] == NK_PATH && g_n_kind[sr] == NK_PATH && g_n_sym0[sl] == g_n_sym0[sr] &&
       pred_lity == pred_rity
    {
        let sidx = loc_find_sym(mut c, g_n_sym0[sl])
        if sidx < 0 || c.loc_ty[sidx] != TY_FLOAT {
            if op == BOP_EQ || op == BOP_LE || op == BOP_GE { return REQ_PROVED }
            return REQ_VIOLATED
        }
    }

    let cmp_ity = chk_combine_req_ity(
        op, lhs, pred_lity, if lok != 0 { luntyped } else { 0 },
        rhs, pred_rity, if rok != 0 { runtyped } else { 0 }
    )
    if cmp_ity < 0 { return REQ_UNKNOWN }

    let saved_bsym = c.bind_sym
    let saved_bexpr = c.bind_expr
    let saved_bity = c.bind_ity
    c.bind_sym = 0
    c.bind_expr = -1
    c.bind_ity = ITY_NONE
    var lfl: i64 = 0
    if sl >= 0 && (sl != lhs || (fn_node < 0 && saved_bsym == 0)) {
        lfl = chk_req_expr_flags(mut c, sl, 0)
        if sl != lhs {
            let sl_ity = chk_infer_req_ity(mut c, sl, -1, 0)
            lfl = chk_adapt_flags_for_ity(lfl, sl_ity, pred_lity)
        }
    }
    var rfl: i64 = 0
    if sr >= 0 && (sr != rhs || (fn_node < 0 && saved_bsym == 0)) {
        rfl = chk_req_expr_flags(mut c, sr, 0)
        if sr != rhs {
            let sr_ity = chk_infer_req_ity(mut c, sr, -1, 0)
            rfl = chk_adapt_flags_for_ity(rfl, sr_ity, pred_rity)
        }
    }
    c.bind_sym = saved_bsym
    c.bind_expr = saved_bexpr
    c.bind_ity = saved_bity

    if chk_ity_is_unsigned(cmp_ity) {
        if rok != 0 {
            if runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, cmp_ity) { return REQ_UNKNOWN }
            if rv == 0 {
                if op == BOP_GE && chk_ity_is_unsigned(pred_lity) { return REQ_PROVED }
                if op == BOP_LT && chk_ity_is_unsigned(pred_lity) { return REQ_VIOLATED }
                if (op == BOP_NE || op == BOP_GT) && (lfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if (op == BOP_EQ || op == BOP_LE) && (lfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            } else if rv == 1 {
                if op == BOP_GE && (lfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_LT && (lfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            }
        }
        if lok != 0 {
            if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, cmp_ity) { return REQ_UNKNOWN }
            if lv == 0 {
                if op == BOP_LE && chk_ity_is_unsigned(pred_rity) { return REQ_PROVED }
                if op == BOP_GT && chk_ity_is_unsigned(pred_rity) { return REQ_VIOLATED }
                if (op == BOP_NE || op == BOP_LT) && (rfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if (op == BOP_EQ || op == BOP_GE) && (rfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            } else if lv == 1 {
                if op == BOP_LE && (rfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_GT && (rfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
            }
        }
    } else {
        if rok != 0 {
            if runtyped != 0 && !chk_ity_val_fits(rv, rity, runtyped, cmp_ity) { return REQ_UNKNOWN }
            if rv == 0 {
                if op == BOP_NE && (lfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_EQ && (lfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
                if op == BOP_GE && (lfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if op == BOP_GT && (lfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_LT && (lfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
                if op == BOP_LE && (lfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if rv == 1 {
                if op == BOP_GE && (lfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_LT && (lfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if rv < 0 {
                if (op == BOP_GT || op == BOP_GE || op == BOP_NE) && (lfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if (op == BOP_LT || op == BOP_LE || op == BOP_EQ) && (lfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
            }
        }
        if lok != 0 {
            if luntyped != 0 && !chk_ity_val_fits(lv, lity, luntyped, cmp_ity) { return REQ_UNKNOWN }
            if lv == 0 {
                if op == BOP_NE && (rfl & LF_NONZERO) != 0 { return REQ_PROVED }
                if op == BOP_EQ && (rfl & LF_NONZERO) != 0 { return REQ_VIOLATED }
                if op == BOP_LE && (rfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if op == BOP_LT && (rfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_GT && (rfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
                if op == BOP_GE && (rfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if lv == 1 {
                if op == BOP_LE && (rfl & LF_POS) != 0 { return REQ_PROVED }
                if op == BOP_GT && (rfl & LF_POS) != 0 { return REQ_VIOLATED }
            } else if lv < 0 {
                if (op == BOP_LT || op == BOP_LE || op == BOP_NE) && (rfl & LF_NONNEG) != 0 { return REQ_PROVED }
                if (op == BOP_GT || op == BOP_GE || op == BOP_EQ) && (rfl & LF_NONNEG) != 0 { return REQ_VIOLATED }
            }
        }
    }
    REQ_UNKNOWN
}

fn check_call_preconds(mut c: ChkCtx, fn_node: i64, call_e: i64, recv: i64, callee_label: str) {
    if fn_node < 0 { return }
    c.out_req_called.push(fn_node)
    // Only the prover can say that the runtime check is unnecessary
    rp_obligation(call_e, RPB_REQ, c.cur_task_idx)
    c.rq_call.push(call_e)
    c.rq_fn.push(fn_node)
    let fcl = ast_clen(fn_node)
    var ci: i64 = 0
    while ci < fcl {
        let ch = ast_child(fn_node, ci)
        if g_n_kind[ch] == NK_CLAUSE_REQ {
            let res = chk_eval_precond(mut c, g_n_i0[ch], fn_node, call_e, recv)
            if res == REQ_VIOLATED {
                c.out_req_unproved.push(fn_node)
                c_diag_error(mut c, 
                    "precondition_violated",
                    str.concat("call to `", str.concat(callee_label, "` violates `requires` precondition")),
                    g_n_start[call_e], g_n_end[call_e],
                    "ensure arguments satisfy the function's `requires` clause"
                )
            }
        }
        ci += 1
    }
}

fn chk_eval_pred_with_bind(mut c: ChkCtx, pred: i64, bsym: i64, bity: i64, val_e: i64) -> i64 {
    if pred < 0 || bsym <= 0 || val_e < 0 { return REQ_UNKNOWN }
    let saved_sym = c.bind_sym
    let saved_expr = c.bind_expr
    let saved_ity = c.bind_ity
    c.bind_sym = bsym
    c.bind_expr = val_e
    c.bind_ity = bity
    let res = chk_eval_precond(mut c, pred, -1, -1, -1)
    c.bind_sym = saved_sym
    c.bind_expr = saved_expr
    c.bind_ity = saved_ity
    res
}

fn chk_check_int_lit_range_ity(mut c: ChkCtx, ity: i64, val_e: i64, err_st: i64, err_en: i64) {
    if ity == ITY_NONE || val_e < 0 { return }
    let k: i64 = g_n_kind[val_e]
    if k == NK_LIT_INT {
        if ity == ITY_U64 { return }
        let raw: i64 = g_n_i0[val_e]
        var ok = false
        if raw >= 0 {
            if ity == ITY_I8 { ok = raw <= 127 }
            else if ity == ITY_U8 { ok = raw <= 255 }
            else if ity == ITY_I16 { ok = raw <= 32767 }
            else if ity == ITY_U16 { ok = raw <= 65535 }
            else if ity == ITY_I32 { ok = raw <= 2147483647 }
            else if ity == ITY_U32 { ok = raw <= 4294967295 }
            else { ok = true }
        }
        if !ok {
            let vlbl = if raw >= 0 { str.from_i64(raw) } else { "integer" }
            let st: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_start[val_e] } else { err_st }
            let en: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_end[val_e] } else { err_en }
            c_diag_error(mut c, 
                "int_literal_overflow",
                str.concat("integer literal `", str.concat(vlbl, str.concat("` is out of range for `", str.concat(chk_ity_label(ity), "`")))),
                st, en,
                "use a value in range or an explicit cast with `as`"
            )
        }
        return
    }
    if k == NK_UNARY && g_n_i0[val_e] == UOP_NEG {
        let inner: i64 = g_n_i1[val_e]
        if inner >= 0 && g_n_kind[inner] == NK_LIT_INT {
            let mag: i64 = g_n_i0[inner]
            if mag == 0 { return }
            var ok = false
            if mag > 0 {
                if ity == ITY_I8 { ok = mag <= 128 }
                else if ity == ITY_I16 { ok = mag <= 32768 }
                else if ity == ITY_I32 { ok = mag <= 2147483648 }
            }
            if !ok {
                let vlbl = if mag > 0 { str.concat("-", str.from_i64(mag)) } else { "negative integer" }
                let st: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_start[val_e] } else { err_st }
                let en: i64 = if g_n_start[val_e] > 0 || g_n_end[val_e] > 0 { g_n_end[val_e] } else { err_en }
                c_diag_error(mut c, 
                    "int_literal_overflow",
                    str.concat("integer literal `", str.concat(vlbl, str.concat("` is out of range for `", str.concat(chk_ity_label(ity), "`")))),
                    st, en,
                    "use a value in range or an explicit cast with `as`"
                )
            }
        }
        return
    }
    if k == NK_IF {
        let tb: i64 = g_n_i1[val_e]
        if tb >= 0 && g_n_i0[tb] >= 0 { chk_check_int_lit_range_ity(mut c, ity, g_n_i0[tb], err_st, err_en) }
        let eb: i64 = g_n_i2[val_e]
        if eb >= 0 { chk_check_int_lit_range_ity(mut c, ity, eb, err_st, err_en) }
        return
    }
    if k == NK_BLOCK {
        if g_n_i0[val_e] >= 0 { chk_check_int_lit_range_ity(mut c, ity, g_n_i0[val_e], err_st, err_en) }
    }
}

fn chk_check_int_lit_range_ty(mut c: ChkCtx, ty_node: i64, val_e: i64, err_st: i64, err_en: i64) {
    if ty_node < 0 || val_e < 0 { return }
    let t = chk_unwrap_type_alias(mut c, ty_node)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REF { chk_check_int_lit_range_ty(mut c, g_n_i1[t], val_e, err_st, err_en); return }
    if k == NK_TY_REFINED { chk_check_int_lit_range_ty(mut c, g_n_i0[t], val_e, err_st, err_en); return }
    if k == NK_TY_TUPLE && g_n_kind[val_e] == NK_TUPLE {
        let n = ast_clen(t)
        let m = ast_clen(val_e)
        var i: i64 = 0
        while i < n && i < m {
            chk_check_int_lit_range_ty(mut c, ast_child(t, i), ast_child(val_e, i), err_st, err_en)
            i += 1
        }
        return
    }
    let ity = chk_ity_from_type_node(mut c, t)
    if ity != ITY_NONE {
        chk_check_int_lit_range_ity(mut c, ity, val_e, err_st, err_en)
    }
}

fn chk_check_refinement(mut c: ChkCtx, rty: i64, val_e: i64, site_node: i64, ctx_prefix: str) {
    if rty < 0 || val_e < 0 { return }
    let pred: i64 = g_n_i1[rty]
    if pred < 0 { return }
    c.out_refine_checked.push(rty)
    let bsym: i64 = g_n_sym0[rty]
    let bity: i64 = chk_ity_from_type_node(mut c, g_n_i0[rty])
    var res: i64 = REQ_UNKNOWN
    if g_n_kind[val_e] == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[val_e])
        if idx >= 0 && c.loc_refine[idx] == rty {
            if c.cur_fn_body < 0 || (c.loc_ty[idx] == TY_INT || ((c.loc_flags[idx] & LF_MUT) == 0 && c.loc_ty[idx] == TY_STR)) {
                res = REQ_PROVED
            }
        }
    }
    if res == REQ_UNKNOWN {
        res = chk_eval_pred_with_bind(mut c, pred, bsym, bity, val_e)
    }
    if res != REQ_VIOLATED && c.cur_fn_body >= 0 {
        chk_pend_refinement(mut c, rty, val_e, site_node)
    } else if res == REQ_PROVED {
        c.out_proved_refines += 1 // outside any function: the prover never sees it
    } else if res == REQ_VIOLATED {
        c.out_refine_unproved.push(rty)
        if site_node >= 0 { c.out_refine_unproved.push(site_node) }
        c_diag_error(mut c, 
            "refinement_violated",
            str.concat(ctx_prefix, "value violates refinement type predicate"),
            g_n_start[val_e], g_n_end[val_e],
            "ensure the value satisfies the refinement predicate"
        )
    } else {
        c.out_refine_unproved.push(rty)
        if site_node >= 0 { c.out_refine_unproved.push(site_node) }
    }
}

// Let the prover decide whether (v: value of `val_e`) satisfies `rty`
fn chk_pend_refinement(mut c: ChkCtx, rty: i64, val_e: i64, site_node: i64) {
    rp_obligation(val_e, RPB_REFINE, c.cur_task_idx)
    c.rr_task.push(c.cur_task_idx)
    c.rr_val.push(val_e)
    c.rr_rty.push(rty)
    c.rr_site.push(site_node)
}

fn chk_mark_fn_refines_unproved(mut c: ChkCtx, fn_node: i64) {
    if fn_node < 0 || g_n_kind[fn_node] != NK_FN { return }
    let fcl = ast_clen(fn_node)
    var i: i64 = 0
    while i < fcl {
        let ch = ast_child(fn_node, i)
        if g_n_kind[ch] == NK_PARAM {
            let rty = chk_refine_from_type_node(mut c, g_n_i1[ch])
            if rty >= 0 {
                c.out_refine_unproved.push(rty)
                c.out_refine_unproved.push(ch)
            }
        }
        i += 1
    }
}

const CHK_CTX_ASSIGN: i64       = 1
const CHK_CTX_FIELD_ASSIGN: i64 = 2
const CHK_CTX_ARG: i64          = 3
const CHK_CTX_MARG: i64         = 4
const CHK_CTX_FIELD_INIT: i64   = 5

@cold
fn chk_fmt_ctx(kind: i64, s0: i64, s1: i64) -> str {
    if kind == CHK_CTX_ASSIGN {
        return str.concat("assignment to `", str.concat(sym_str(s0), "`: "))
    }
    if kind == CHK_CTX_FIELD_ASSIGN {
        return str.concat("assignment to field `", str.concat(sym_str(s0), "`: "))
    }
    if kind == CHK_CTX_ARG {
        return str.concat("argument type mismatch for `", str.concat(sym_str(s0), "`: "))
    }
    if kind == CHK_CTX_MARG {
        let lbl = if s0 > 0 { str.concat(sym_str(s0), str.concat(".", sym_str(s1))) } else { sym_str(s1) }
        return str.concat("argument type mismatch for `", str.concat(lbl, "`: "))
    }
    if kind == CHK_CTX_FIELD_INIT {
        return str.concat("field `", str.concat(sym_str(s0), str.concat("` of struct `", str.concat(sym_str(s1), "`: "))))
    }
    "type mismatch: "
}

// Compact signature encoding for ambient builtins (`StrVec`, `StringBuilder`,
// `Bytes`, `Arena`, `Vec` constructors) and `str` instance methods that have no
// AST declaration loaded into the current module.
const BSIG_NONE: i64  = 0
const BSIG_INT: i64   = 1
const BSIG_FLOAT: i64 = 2
const BSIG_STR: i64   = 3
const BSIG_BYTES: i64 = 4
const BSIG_ANY: i64   = 5

@inline
fn chk_bsig(min_a: i64, max_a: i64, t0: i64, t1: i64, t2: i64, t3: i64) -> i64 {
    min_a | (max_a << 4) | (t0 << 8) | (t1 << 12) | (t2 << 16) | (t3 << 20)
}

fn chk_builtin_target_label(target_ty: i64, target_tn: i64) -> str {
    if target_tn == SYM_STRVEC { return "StrVec" }
    if target_tn == SYM_SB { return "StringBuilder" }
    if target_tn == SYM_BYTES { return "Bytes" }
    if target_tn == SYM_ARENA { return "Arena" }
    if target_tn == SYM_VEC { return "Vec" }
    if target_ty == TY_STR { return "str" }
    ""
}

fn chk_builtin_method_sig(c: ChkCtx, is_static: bool, target_ty: i64, target_tn: i64, msym: i64) -> i64 {
    if is_static {
        if target_tn == SYM_BYTES {
            if msym == SYM_NEW { return chk_bsig(0, 0, 0, 0, 0, 0) }
            if msym == SYM_WITH_CAPACITY || msym == SYM_ZEROED { return chk_bsig(1, 1, BSIG_INT, 0, 0, 0) }
            if msym == CS_FROM_STR { return chk_bsig(1, 1, BSIG_STR, 0, 0, 0) }
            return -1
        }
        if target_tn == SYM_STRVEC || target_tn == SYM_SB || target_tn == SYM_ARENA {
            if msym == SYM_NEW { return chk_bsig(0, 0, 0, 0, 0, 0) }
            if msym == SYM_WITH_CAPACITY { return chk_bsig(1, 1, BSIG_INT, 0, 0, 0) }
            return -1
        }
        if target_tn == SYM_VEC {
            if msym == SYM_NEW { return chk_bsig(0, 0, 0, 0, 0, 0) }
            if msym == SYM_WITH_CAPACITY || msym == SYM_ZEROED { return chk_bsig(1, 1, BSIG_INT, 0, 0, 0) }
            return -1
        }
        return -1
    }
    if target_tn == SYM_STRVEC {
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "push") || str.eq(mn, "join") { return chk_bsig(1, 1, BSIG_STR, 0, 0, 0) }
        if str.eq(mn, "get") { return chk_bsig(1, 1, BSIG_INT, 0, 0, 0) }
        if str.eq(mn, "set") { return chk_bsig(2, 2, BSIG_INT, BSIG_STR, 0, 0) }
        if str.eq(mn, "pop") || str.eq(mn, "len") || str.eq(mn, "is_empty") ||
            str.eq(mn, "sort") || str.eq(mn, "clear") || str.eq(mn, "clone")
        {
            return chk_bsig(0, 0, 0, 0, 0, 0)
        }
        return -1
    }
    if target_tn == SYM_SB {
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "push_str") { return chk_bsig(1, 1, BSIG_STR, 0, 0, 0) }
        if str.eq(mn, "push_slice") { return chk_bsig(3, 3, BSIG_STR, BSIG_INT, BSIG_INT, 0) }
        if str.eq(mn, "push_bytes_slice") { return chk_bsig(3, 3, BSIG_BYTES, BSIG_INT, BSIG_INT, 0) }
        if str.eq(mn, "push_byte") || str.eq(mn, "push_i64") || str.eq(mn, "push_u64") || str.eq(mn, "reserve") {
            return chk_bsig(1, 1, BSIG_INT, 0, 0, 0)
        }
        if str.eq(mn, "push_f64") { return chk_bsig(1, 1, BSIG_FLOAT, 0, 0, 0) }
        if str.eq(mn, "capacity") || str.eq(mn, "len") || str.eq(mn, "clear") ||
            str.eq(mn, "finish") || str.eq(mn, "clone")
        {
            return chk_bsig(0, 0, 0, 0, 0, 0)
        }
        return -1
    }
    if target_tn == SYM_BYTES {
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "push_str") { return chk_bsig(1, 1, BSIG_STR, 0, 0, 0) }
        if str.eq(mn, "push_bytes") || str.eq(mn, "eq") { return chk_bsig(1, 1, BSIG_BYTES, 0, 0, 0) }
        if str.eq(mn, "push_bytes_slice") { return chk_bsig(3, 3, BSIG_BYTES, BSIG_INT, BSIG_INT, 0) }
        if str.eq(mn, "slice_eq_str") { return chk_bsig(3, 3, BSIG_INT, BSIG_INT, BSIG_STR, 0) }
        if str.eq(mn, "slice_eq") { return chk_bsig(4, 4, BSIG_INT, BSIG_INT, BSIG_BYTES, BSIG_INT) }
        if str.eq(mn, "copy_from") { return chk_bsig(4, 4, BSIG_INT, BSIG_BYTES, BSIG_INT, BSIG_INT) }
        if str.eq(mn, "push") || str.eq(mn, "push_byte") ||
            str.eq(mn, "push_u16_le") || str.eq(mn, "push_u16_be") || str.eq(mn, "push_u24_be") ||
            str.eq(mn, "push_u32_le") || str.eq(mn, "push_u32_be") ||
            str.eq(mn, "push_u64_le") || str.eq(mn, "push_u64_be") ||
            str.eq(mn, "shift_front") || str.eq(mn, "truncate") || str.eq(mn, "reserve") ||
            str.eq(mn, "set_len") || str.eq(mn, "count_byte") || str.eq(mn, "fill")
        {
            return chk_bsig(1, 1, BSIG_INT, 0, 0, 0)
        }
        if str.eq(mn, "slice_copy") || str.eq(mn, "slice_str") ||
            str.eq(mn, "slice_hash") || str.eq(mn, "slice_parse_i64") || str.eq(mn, "find_byte")
        {
            return chk_bsig(2, 2, BSIG_INT, BSIG_INT, 0, 0)
        }
        if str.starts_with(mn, "read_") && (str.ends_with(mn, "_le") || str.ends_with(mn, "_be")) {
            return chk_bsig(1, 1, BSIG_INT, 0, 0, 0)
        }
        if str.starts_with(mn, "write_") && (str.ends_with(mn, "_le") || str.ends_with(mn, "_be")) {
            let vty = if str.find(mn, "_f") >= 0 { BSIG_FLOAT } else { BSIG_INT }
            return chk_bsig(2, 2, BSIG_INT, vty, 0, 0)
        }
        if str.eq(mn, "pop") || str.eq(mn, "to_str") || str.eq(mn, "to_str_lossy") ||
            str.eq(mn, "len") || str.eq(mn, "cap") || str.eq(mn, "is_empty") ||
            str.eq(mn, "clear") || str.eq(mn, "clone")
        {
            return chk_bsig(0, 0, 0, 0, 0, 0)
        }
        return -1
    }
    if target_tn == SYM_ARENA {
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "reset") || str.eq(mn, "bytes_used") { return chk_bsig(0, 0, 0, 0, 0, 0) }
        if str.eq(mn, "alloc_raw") { return chk_bsig(1, 1, BSIG_INT, 0, 0, 0) }
        if str.eq(mn, "alloc") { return chk_bsig(1, 1, BSIG_ANY, 0, 0, 0) }
        return -1
    }
    if target_ty == TY_STR {
        let mn = c_sym_str(c, msym)
        if str.eq(mn, "contains") || str.eq(mn, "starts_with") || str.eq(mn, "ends_with") ||
            str.eq(mn, "split") || str.eq(mn, "find") || str.eq(mn, "rfind") ||
            str.eq(mn, "eq") || str.eq(mn, "cmp") ||
            str.eq(mn, "strip_prefix") || str.eq(mn, "strip_suffix") || str.eq(mn, "is_match")
        {
            return chk_bsig(1, 1, BSIG_STR, 0, 0, 0)
        }
        if str.eq(mn, "replace") || str.eq(mn, "replace_all") {
            return chk_bsig(2, 2, BSIG_STR, BSIG_STR, 0, 0)
        }
        if str.eq(mn, "find_from") { return chk_bsig(2, 2, BSIG_STR, BSIG_INT, 0, 0) }
        if str.eq(mn, "byte_at") || str.eq(mn, "count_byte") || str.eq(mn, "repeat") {
            return chk_bsig(1, 1, BSIG_INT, 0, 0, 0)
        }
        if str.eq(mn, "slice") { return chk_bsig(2, 2, BSIG_INT, BSIG_INT, 0, 0) }
        if str.eq(mn, "pad_left") || str.eq(mn, "pad_right") {
            return chk_bsig(2, 2, BSIG_INT, BSIG_STR, 0, 0)
        }
        if str.eq(mn, "parse_i64") || str.eq(mn, "parse_i64_or") ||
            str.eq(mn, "parse_u64") || str.eq(mn, "parse_u64_or")
        {
            return chk_bsig(0, 1, BSIG_INT, 0, 0, 0)
        }
        if str.eq(mn, "parse_f64") || str.eq(mn, "parse_f64_or") {
            return chk_bsig(0, 1, BSIG_FLOAT, 0, 0, 0)
        }
        if str.eq(mn, "len") || str.eq(mn, "is_empty") || str.eq(mn, "trim") ||
            str.eq(mn, "to_lower") || str.eq(mn, "to_upper") ||
            str.eq(mn, "to_ascii_lower") || str.eq(mn, "to_ascii_upper") ||
            str.eq(mn, "lines") || str.eq(mn, "is_valid_utf8") || str.eq(mn, "clone")
        {
            return chk_bsig(0, 0, 0, 0, 0, 0)
        }
        return -1
    }
    -1
}

fn chk_check_builtin_arg(mut c: ChkCtx, bsig: i64, idx: i64, b_tname: str, msym: i64, aty: i64, atnode: i64, atup: i64, aval: i64) {
    if bsig < 0 || idx >= 4 || aty == TY_ANY { return }
    let ek = (bsig >> (8 + idx * 4)) & 15
    if ek == BSIG_NONE || ek == BSIG_ANY { return }
    var ok = true
    var exp_lbl = ""
    if ek == BSIG_INT {
        if aty != TY_INT { ok = false; exp_lbl = "i64" }
    } else if ek == BSIG_FLOAT {
        if aty != TY_FLOAT { ok = false; exp_lbl = "f64" }
    } else if ek == BSIG_STR {
        if aty != TY_STR { ok = false; exp_lbl = "str" }
    } else if ek == BSIG_BYTES {
        if aty != TY_NAMED || (atnode != TNODE_NONE && atnode != (0 - SYM_BYTES - 100)) {
            ok = false
            exp_lbl = "Bytes"
        }
    }
    if !ok {
        c_diag_error(mut c,
            "type_mismatch",
            str.concat("argument type mismatch for `", str.concat(b_tname, str.concat(".", str.concat(c_sym_str(c, msym), str.concat("`: expected `", str.concat(exp_lbl, str.concat("`, found `", str.concat(chk_type_label_full(mut c, aty, atnode, atup), "`")))))))),
            g_n_start[aval], g_n_end[aval], ""
        )
    }
}

fn chk_resolve_expr_struct_node(mut c: ChkCtx, e: i64) -> i64 {
    if e < 0 { return -1 }
    let k: i64 = g_n_kind[e]
    if k == NK_PATH {
        let sym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, sym)
        if idx >= 0 {
            let tn: i64 = c.loc_tnode[idx]
            if tn >= 1 && g_n_kind[tn - 1] == NK_STRUCT { return tn - 1 }
            if c.loc_tname[idx] > 0 { return chk_resolve_struct_node(mut c, c.loc_tname[idx]) }
            return -1
        }
        let gsym = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
            let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
            let gtn = g_global_tnode.get_or(gk, 0)
            if gtn >= 1 && g_n_kind[gtn - 1] == NK_STRUCT { return gtn - 1 }
        }
        return -1
    }
    if k == NK_STRUCT_LIT { return chk_resolve_struct_lit(mut c, e) }
    if k == NK_UNARY && (g_n_i0[e] == UOP_MUT || g_n_i0[e] == UOP_TAKE) {
        return chk_resolve_expr_struct_node(mut c, g_n_i1[e])
    }
    if k == NK_BLOCK { return chk_resolve_expr_struct_node(mut c, g_n_i0[e]) }
    if k == NK_IF {
        let tb: i64 = g_n_i1[e]
        let r = if tb >= 0 { chk_resolve_expr_struct_node(mut c, g_n_i0[tb]) } else { -1 }
        if r >= 0 { return r }
        return chk_resolve_expr_struct_node(mut c, g_n_i2[e])
    }
    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH && loc_find_sym(mut c, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                let gsym = c_resolve_member_sym(mut c, tmod, g_n_sym0[e])
                if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
                    let gk = (tmod << 32) | (c.res_sym & 0xFFFFFFFF)
                    let gtn = g_global_tnode.get_or(gk, 0)
                    if gtn >= 1 && g_n_kind[gtn - 1] == NK_STRUCT { return gtn - 1 }
                }
                return -1
            }
        }
        let ps = chk_resolve_expr_struct_node(mut c, base)
        if ps >= 0 {
            let fnode = chk_find_struct_field(ps, g_n_sym0[e])
            if fnode >= 0 && g_n_i0[fnode] >= 0 {
                let sm = c.cur_mod
                if g_n_mod[ps] >= 0 { c.cur_mod = g_n_mod[ps] }
                let tn = chk_tnode_from_type_node(mut c, g_n_i0[fnode])
                c.cur_mod = sm
                if tn >= 1 && g_n_kind[tn - 1] == NK_STRUCT { return tn - 1 }
            }
        }
        return -1
    }
    if k == NK_INDEX {
        let base: i64 = g_n_i0[e]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bidx = loc_find_sym(mut c, g_n_sym0[base])
            if bidx >= 0 {
                let vetn: i64 = c.loc_velem_tnode[bidx]
                if vetn >= 1 && g_n_kind[vetn - 1] == NK_STRUCT { return vetn - 1 }
            }
        }
        return -1
    }
    let tn_sym = chk_infer_expr_tname(mut c, e)
    if tn_sym > 0 { return chk_resolve_struct_node(mut c, tn_sym) }
    -1
}

fn chk_check_fn_ret_compat_inner(mut c: ChkCtx, exp_ret_ty: i64, exp_ret_tnode: i64, exp_ret_tup: i64, val_e: i64, pfx: str, err_st: i64, err_en: i64) {
    if exp_ret_ty == TY_ANY || val_e < 0 { return }

    var act_ret_n: i64 = -1
    var act_ret_ty: i64 = TY_ANY
    var act_ret_tnode: i64 = TNODE_NONE
    var act_ret_tup: i64 = 0
    var act_is_unann_closure = false

    let vk: i64 = g_n_kind[val_e]
    if vk == NK_BLOCK {
        let tail: i64 = g_n_i0[val_e]
        if tail >= 0 {
            chk_check_fn_ret_compat_inner(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup, tail, pfx, err_st, err_en)
        }
        return
    }
    if vk == NK_IF {
        let tb: i64 = g_n_i1[val_e]
        let eb: i64 = g_n_i2[val_e]
        let err_before = c.diag_n
        if tb >= 0 {
            chk_check_fn_ret_compat_inner(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup, tb, pfx, err_st, err_en)
        }
        if eb >= 0 && c.diag_n == err_before {
            chk_check_fn_ret_compat_inner(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup, eb, pfx, err_st, err_en)
        }
        return
    }
    if vk == NK_PATH {
        let idx = loc_find_sym(mut c, g_n_sym0[val_e])
        if idx >= 0 {
            if c.loc_ty_node[idx] >= 0 {
                var at = chk_unwrap_type_alias(mut c, c.loc_ty_node[idx])
                if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
                if at >= 0 && g_n_kind[at] == NK_TY_FN {
                    act_ret_n = g_n_i0[at]
                    let sm = c.cur_mod
                    if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                    act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                    act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                    act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                    c.cur_mod = sm
                }
            }
            if act_ret_ty == TY_ANY {
                let fnode: i64 = c.loc_fn_node[idx]
                if fnode >= 0 && g_n_kind[fnode] == NK_FN {
                    act_ret_n = g_n_i1[fnode]
                    let sm = c.cur_mod
                    if g_n_mod[fnode] >= 0 { c.cur_mod = g_n_mod[fnode] }
                    act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                    act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                    act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                    c.cur_mod = sm
                } else if fnode >= 0 && g_n_kind[fnode] == NK_CLOSURE {
                    let cl_rty_raw: i64 = g_n_i1[fnode]
                    if cl_rty_raw > 0 && g_n_kind[cl_rty_raw] >= NK_TY_PATH && g_n_kind[cl_rty_raw] <= NK_TY_REFINED {
                        act_ret_n = cl_rty_raw
                        act_ret_ty = chk_ty_from_type_node(mut c, act_ret_n)
                        act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                        act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                    } else {
                        act_ret_ty = c.cl_ret_ty.get_or(fnode, TY_ANY)
                        let cty_n = c.cl_ty.get_or(fnode, -1)
                        if cty_n >= 0 {
                            act_ret_tnode = chk_tnode_from_type_node(mut c, cty_n)
                            act_ret_tup = chk_tup_from_type_node(mut c, cty_n)
                        }
                        act_is_unann_closure = true
                    }
                } else if c.loc_own_e[idx] >= 0 && g_n_kind[c.loc_own_e[idx]] == NK_CLOSURE {
                    let cl = c.loc_own_e[idx]
                    let cl_rty_raw: i64 = g_n_i1[cl]
                    if cl_rty_raw > 0 && g_n_kind[cl_rty_raw] >= NK_TY_PATH && g_n_kind[cl_rty_raw] <= NK_TY_REFINED {
                        act_ret_n = cl_rty_raw
                        act_ret_ty = chk_ty_from_type_node(mut c, act_ret_n)
                        act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                        act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                    } else {
                        act_ret_ty = c.cl_ret_ty.get_or(cl, TY_ANY)
                        let cty_n = c.cl_ty.get_or(cl, -1)
                        if cty_n >= 0 {
                            act_ret_tnode = chk_tnode_from_type_node(mut c, cty_n)
                            act_ret_tup = chk_tup_from_type_node(mut c, cty_n)
                        }
                        act_is_unann_closure = true
                    }
                }
            }
        } else {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[val_e])
            if sym >= 0 && g_n_kind[sym] == NK_FN {
                act_ret_n = g_n_i1[sym]
                let sm = c.cur_mod
                if g_n_mod[sym] >= 0 { c.cur_mod = g_n_mod[sym] }
                act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                c.cur_mod = sm
            } else if sym >= 0 && (g_n_kind[sym] == NK_STATIC || g_n_kind[sym] == NK_CONST) && g_n_i0[sym] >= 0 {
                let sm = c.cur_mod
                if g_n_mod[sym] >= 0 { c.cur_mod = g_n_mod[sym] }
                var at = chk_unwrap_type_alias(mut c, g_n_i0[sym])
                if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
                if at >= 0 && g_n_kind[at] == NK_TY_FN {
                    act_ret_n = g_n_i0[at]
                    if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                    act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                    act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                    act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                }
                c.cur_mod = sm
            }
        }
    } else if vk == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[val_e]
        var handled_mod = false
        if base >= 0 && g_n_kind[base] == NK_PATH && loc_find_sym(mut c, g_n_sym0[base]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[base])
            if tmod >= 0 {
                handled_mod = true
                let sym = c_resolve_member_sym(mut c, tmod, g_n_sym0[val_e])
                if sym >= 0 && g_n_kind[sym] == NK_FN {
                    act_ret_n = g_n_i1[sym]
                    let sm = c.cur_mod
                    c.cur_mod = tmod
                    act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                    act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                    act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                    c.cur_mod = sm
                } else if sym >= 0 && (g_n_kind[sym] == NK_STATIC || g_n_kind[sym] == NK_CONST) && g_n_i0[sym] >= 0 {
                    let sm = c.cur_mod
                    c.cur_mod = tmod
                    var at = chk_unwrap_type_alias(mut c, g_n_i0[sym])
                    if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
                    if at >= 0 && g_n_kind[at] == NK_TY_FN {
                        act_ret_n = g_n_i0[at]
                        if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                        act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                        act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                        act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                    }
                    c.cur_mod = sm
                }
            }
        }
        if !handled_mod {
            if base >= 0 && g_n_kind[base] == NK_PATH {
                let bidx = loc_find_sym(mut c, g_n_sym0[base])
                let tidx = sym_parse_tuple_idx(g_n_sym0[val_e])
                if bidx >= 0 && tidx >= 0 && c.loc_ty_node[bidx] >= 0 {
                    var tt = chk_unwrap_type_alias(mut c, c.loc_ty_node[bidx])
                    if tt >= 0 && g_n_kind[tt] == NK_TY_REF { tt = chk_unwrap_type_alias(mut c, g_n_i1[tt]) }
                    if tt >= 0 && g_n_kind[tt] == NK_TY_TUPLE && tidx < ast_clen(tt) {
                        var at = chk_unwrap_type_alias(mut c, ast_child(tt, tidx))
                        if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
                        if at >= 0 && g_n_kind[at] == NK_TY_FN {
                            act_ret_n = g_n_i0[at]
                            let sm = c.cur_mod
                            if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                            act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                            act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                            act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                            c.cur_mod = sm
                        }
                    }
                }
            }
            if act_ret_ty == TY_ANY {
                let snode = chk_resolve_expr_struct_node(mut c, base)
                if snode >= 0 {
                    let fnode = chk_find_struct_field(snode, g_n_sym0[val_e])
                    if fnode >= 0 && g_n_i0[fnode] >= 0 {
                        let sm = c.cur_mod
                        if g_n_mod[snode] >= 0 { c.cur_mod = g_n_mod[snode] }
                        var at = chk_unwrap_type_alias(mut c, g_n_i0[fnode])
                        if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
                        if at >= 0 && g_n_kind[at] == NK_TY_FN {
                            act_ret_n = g_n_i0[at]
                            if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                            act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                            act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                            act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                        }
                        c.cur_mod = sm
                    }
                }
            }
        }
    } else if vk == NK_INDEX {
        let base: i64 = g_n_i0[val_e]
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bidx = loc_find_sym(mut c, g_n_sym0[base])
            if bidx >= 0 {
                var ety_n = chk_elem_ty_node(mut c, bidx, -1)
                if ety_n < 0 && c.loc_ty_node[bidx] >= 0 {
                    var bt = chk_unwrap_type_alias(mut c, c.loc_ty_node[bidx])
                    if bt >= 0 && g_n_kind[bt] == NK_TY_REF { bt = chk_unwrap_type_alias(mut c, g_n_i1[bt]) }
                    if bt >= 0 && (g_n_kind[bt] == NK_TY_ARRAY || g_n_kind[bt] == NK_TY_SLICE) { ety_n = g_n_i0[bt] }
                }
                if ety_n >= 0 {
                    var at = chk_unwrap_type_alias(mut c, ety_n)
                    if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
                    if at >= 0 && g_n_kind[at] == NK_TY_FN {
                        act_ret_n = g_n_i0[at]
                        let sm = c.cur_mod
                        if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                        act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                        act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                        act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                        c.cur_mod = sm
                    }
                }
            }
        }
    } else if vk == NK_CALL {
        let cal: i64 = g_n_i0[val_e]
        if cal >= 0 && g_n_kind[cal] == NK_PATH {
            let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
            if sym >= 0 && g_n_kind[sym] == NK_FN && g_n_i1[sym] >= 0 {
                let sm = c.cur_mod
                if g_n_mod[sym] >= 0 { c.cur_mod = g_n_mod[sym] }
                var at = chk_unwrap_type_alias(mut c, g_n_i1[sym])
                if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
                if at >= 0 && g_n_kind[at] == NK_TY_FN {
                    act_ret_n = g_n_i0[at]
                    if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                    act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                    act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                    act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
                }
                c.cur_mod = sm
            }
        }
    } else if vk == NK_METHOD_CALL {
        let recv: i64 = g_n_i0[val_e]
        let msym: i64 = g_n_sym0[val_e]
        var mfn: i64 = -1
        var ret_ty_node: i64 = -1
        if recv >= 0 && g_n_kind[recv] == NK_PATH && loc_find_sym(mut c, g_n_sym0[recv]) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[recv])
            if tmod >= 0 {
                let sym = c_resolve_member_sym(mut c, tmod, msym)
                if sym >= 0 && g_n_kind[sym] == NK_FN { mfn = sym }
            } else {
                let sd = chk_resolve_struct_node(mut c, g_n_sym0[recv])
                let ed = if sd < 0 { chk_resolve_enum_node(mut c, g_n_sym0[recv]) } else { sd }
                if ed >= 0 { mfn = chk_impl_method_by_tnode(ed + 1, msym) }
            }
        }
        if mfn < 0 {
            var r_tnode: i64 = TNODE_NONE
            if recv >= 0 && g_n_kind[recv] == NK_PATH {
                let ridx = loc_find_sym(mut c, g_n_sym0[recv])
                if ridx >= 0 {
                    r_tnode = c.loc_tnode[ridx]
                    if r_tnode >= 1 { mfn = chk_impl_method_by_tnode(r_tnode, msym) }
                    if mfn < 0 && c.loc_tname[ridx] > 0 { mfn = chk_impl_method(mut c, c.loc_tname[ridx], msym) }
                }
            }
            if mfn < 0 {
                let snode = chk_resolve_expr_struct_node(mut c, recv)
                if snode >= 0 {
                    r_tnode = snode + 1
                    mfn = chk_impl_method_by_tnode(r_tnode, msym)
                }
            }
            if mfn < 0 {
                let rtn = chk_infer_expr_tname(mut c, recv)
                if rtn > 0 { mfn = chk_impl_method(mut c, rtn, msym) }
            }
            if mfn < 0 && r_tnode >= 1 && g_n_kind[r_tnode - 1] == NK_STRUCT {
                let fnode = chk_find_struct_field(r_tnode - 1, msym)
                if fnode >= 0 && g_n_i0[fnode] >= 0 {
                    let sm = c.cur_mod
                    if g_n_mod[r_tnode - 1] >= 0 { c.cur_mod = g_n_mod[r_tnode - 1] }
                    var ft = chk_unwrap_type_alias(mut c, g_n_i0[fnode])
                    if ft >= 0 && g_n_kind[ft] == NK_TY_REF { ft = chk_unwrap_type_alias(mut c, g_n_i1[ft]) }
                    if ft >= 0 && g_n_kind[ft] == NK_TY_FN { ret_ty_node = g_n_i0[ft] }
                    c.cur_mod = sm
                }
            }
        }
        if mfn >= 0 && g_n_kind[mfn] == NK_FN { ret_ty_node = g_n_i1[mfn] }
        if ret_ty_node >= 0 {
            let sm = c.cur_mod
            if mfn >= 0 && g_n_mod[mfn] >= 0 { c.cur_mod = g_n_mod[mfn] }
            else if g_n_mod[ret_ty_node] >= 0 { c.cur_mod = g_n_mod[ret_ty_node] }
            var at = chk_unwrap_type_alias(mut c, ret_ty_node)
            if at >= 0 && g_n_kind[at] == NK_TY_REF { at = chk_unwrap_type_alias(mut c, g_n_i1[at]) }
            if at >= 0 && g_n_kind[at] == NK_TY_FN {
                act_ret_n = g_n_i0[at]
                if act_ret_n >= 0 && g_n_mod[act_ret_n] >= 0 { c.cur_mod = g_n_mod[act_ret_n] }
                act_ret_ty = chk_fn_ret_ty_from_node(mut c, act_ret_n)
                act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
                act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
            }
            c.cur_mod = sm
        }
    } else if vk == NK_CLOSURE {
        let cl_rty_raw: i64 = g_n_i1[val_e]
        if cl_rty_raw > 0 && g_n_kind[cl_rty_raw] >= NK_TY_PATH && g_n_kind[cl_rty_raw] <= NK_TY_REFINED {
            act_ret_n = cl_rty_raw
            act_ret_ty = chk_ty_from_type_node(mut c, act_ret_n)
            act_ret_tnode = chk_tnode_from_type_node(mut c, act_ret_n)
            act_ret_tup = chk_tup_from_type_node(mut c, act_ret_n)
        } else {
            act_ret_ty = c.cl_ret_ty.get_or(val_e, TY_ANY)
            let cty_n = c.cl_ty.get_or(val_e, -1)
            if cty_n >= 0 {
                act_ret_tnode = chk_tnode_from_type_node(mut c, cty_n)
                act_ret_tup = chk_tup_from_type_node(mut c, cty_n)
            }
            act_is_unann_closure = true
        }
    }

    if act_ret_ty == TY_ANY { return }
    if act_is_unann_closure && exp_ret_ty == TY_UNIT { return }
    if exp_ret_ty != act_ret_ty {
        let exp_lbl = chk_type_label_full(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup)
        let act_lbl = chk_type_label_full(mut c, act_ret_ty, act_ret_tnode, act_ret_tup)
        c_diag_error(mut c,
            "type_mismatch",
            str.concat(pfx, str.concat("function return type mismatch: expected `fn(...) -> ", str.concat(exp_lbl, str.concat("`, found `fn(...) -> ", str.concat(act_lbl, "`"))))),
            err_st, err_en, ""
        )
        return
    }
    if exp_ret_ty == TY_NAMED {
        if exp_ret_tnode != TNODE_NONE && act_ret_tnode != TNODE_NONE && !chk_tnodes_same(exp_ret_tnode, act_ret_tnode) {
            let exp_lbl = chk_type_label_full(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup)
            let act_lbl = chk_type_label_full(mut c, act_ret_ty, act_ret_tnode, act_ret_tup)
            c_diag_error(mut c,
                "type_mismatch",
                str.concat(pfx, str.concat("function return type mismatch: expected `fn(...) -> ", str.concat(exp_lbl, str.concat("`, found `fn(...) -> ", str.concat(act_lbl, "`"))))),
                err_st, err_en, ""
            )
            return
        }
        if exp_ret_tup > 0 && act_ret_tup > 0 && !chk_tup_compat(mut c, exp_ret_tup, act_ret_tup) {
            c_diag_error(mut c,
                "type_mismatch",
                str.concat(pfx, str.concat("function return type mismatch: expected `fn(...) -> ", str.concat(chk_tup_label(mut c, exp_ret_tup), str.concat("`, found `fn(...) -> ", str.concat(chk_tup_label(mut c, act_ret_tup), "`"))))),
                err_st, err_en, ""
            )
        }
    }
}

fn chk_check_fn_ret_compat(mut c: ChkCtx, exp_ty_node: i64, val_e: i64, pfx: str, err_st: i64, err_en: i64) {
    if exp_ty_node < 0 || val_e < 0 { return }
    let smod_e = c.cur_mod
    if g_n_mod[exp_ty_node] >= 0 { c.cur_mod = g_n_mod[exp_ty_node] }
    var et = chk_unwrap_type_alias(mut c, exp_ty_node)
    if et >= 0 && g_n_kind[et] == NK_TY_REF { et = chk_unwrap_type_alias(mut c, g_n_i1[et]) }
    if et < 0 || g_n_kind[et] != NK_TY_FN {
        c.cur_mod = smod_e
        return
    }
    let exp_ret_n: i64 = g_n_i0[et]
    if exp_ret_n >= 0 && g_n_mod[exp_ret_n] >= 0 { c.cur_mod = g_n_mod[exp_ret_n] }
    let exp_ret_ty = chk_fn_ret_ty_from_node(mut c, exp_ret_n)
    let exp_ret_tnode = chk_tnode_from_type_node(mut c, exp_ret_n)
    let exp_ret_tup = chk_tup_from_type_node(mut c, exp_ret_n)
    c.cur_mod = smod_e
    chk_check_fn_ret_compat_inner(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup, val_e, pfx, err_st, err_en)
}

fn chk_check_fn_ret_compat_node(mut c: ChkCtx, exp_node: i64, val_e: i64, pfx: str, err_st: i64, err_en: i64) {
    if exp_node < 0 || val_e < 0 { return }
    let ek: i64 = g_n_kind[exp_node]
    if ek == NK_FN {
        let exp_ret_n: i64 = g_n_i1[exp_node]
        let sm = c.cur_mod
        if g_n_mod[exp_node] >= 0 { c.cur_mod = g_n_mod[exp_node] }
        let exp_ret_ty = chk_fn_ret_ty_from_node(mut c, exp_ret_n)
        let exp_ret_tnode = chk_tnode_from_type_node(mut c, exp_ret_n)
        let exp_ret_tup = chk_tup_from_type_node(mut c, exp_ret_n)
        c.cur_mod = sm
        chk_check_fn_ret_compat_inner(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup, val_e, pfx, err_st, err_en)
        return
    }
    if ek == NK_CLOSURE {
        let cl_rty_raw: i64 = g_n_i1[exp_node]
        var exp_ret_ty: i64 = TY_ANY
        var exp_ret_tnode: i64 = TNODE_NONE
        var exp_ret_tup: i64 = 0
        if cl_rty_raw > 0 && g_n_kind[cl_rty_raw] >= NK_TY_PATH && g_n_kind[cl_rty_raw] <= NK_TY_REFINED {
            exp_ret_ty = chk_ty_from_type_node(mut c, cl_rty_raw)
            exp_ret_tnode = chk_tnode_from_type_node(mut c, cl_rty_raw)
            exp_ret_tup = chk_tup_from_type_node(mut c, cl_rty_raw)
        } else {
            exp_ret_ty = c.cl_ret_ty.get_or(exp_node, TY_ANY)
            let cty_n = c.cl_ty.get_or(exp_node, -1)
            if cty_n >= 0 {
                exp_ret_tnode = chk_tnode_from_type_node(mut c, cty_n)
                exp_ret_tup = chk_tup_from_type_node(mut c, cty_n)
            }
        }
        chk_check_fn_ret_compat_inner(mut c, exp_ret_ty, exp_ret_tnode, exp_ret_tup, val_e, pfx, err_st, err_en)
    }
}

fn chk_check_value_lazy(mut c: ChkCtx, 
    exp_ty: i64, exp_tnode: i64, exp_tup: i64, exp_ity: i64, exp_ty_node: i64,
    act_ty: i64, act_tnode: i64, act_tup: i64, act_ity: i64, val_e: i64,
    site_node: i64, ctx_kind: i64, ctx_s0: i64, ctx_s1: i64, err_st: i64, err_en: i64
) {
    if exp_ty_node >= 0 && g_n_kind[exp_ty_node] == NK_TY_FN && g_n_i1[exp_ty_node] != 0 && val_e >= 0 {
        if g_n_kind[val_e] == NK_CLOSURE {
            let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
            c_diag_error(mut c,
                "c_fn_ptr_closure",
                str.concat(pfx, "cannot use a closure where `extern \"C\" fn` is expected"),
                err_st, err_en,
                "pass a top-level function or `0` (null) instead of a closure"
            )
            return
        }
        if g_n_kind[val_e] == NK_LIT_INT && g_n_i0[val_e] == 0 {
            return
        }
    }
    if exp_ty_node >= 0 && g_n_kind[exp_ty_node] == NK_TY_ARRAY && val_e >= 0 {
        let vk = g_n_kind[val_e]
        if vk == NK_LIT_BSTR { return }
        if vk == NK_LIT_INT && g_n_i0[val_e] == 0 { return }
    }
    if exp_ty != TY_ANY && act_ty != TY_ANY {
        if exp_ty != act_ty {
            let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(pfx, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                err_st, err_en, ""
            )
            return
        }
        if exp_ty == TY_INT && exp_ity != ITY_NONE && act_ity != ITY_NONE && exp_ity != act_ity {
            let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(pfx, str.concat("expected `", str.concat(chk_ity_label(exp_ity), str.concat("`, found `", str.concat(chk_ity_label(act_ity), "`"))))),
                err_st, err_en,
                "use an explicit cast with `as`"
            )
            return
        }
        if exp_ty == TY_NAMED {
            if exp_tnode != TNODE_NONE && act_tnode != TNODE_NONE && !chk_tnodes_same(exp_tnode, act_tnode) {
                let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(pfx, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
            if exp_tup > 0 && act_tup > 0 && !chk_tup_compat(mut c, exp_tup, act_tup) {
                let pfx = chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1)
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(pfx, str.concat("expected `", str.concat(chk_tup_label(mut c, exp_tup), str.concat("`, found `", str.concat(chk_tup_label(mut c, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
        }
        if exp_ty == TY_FN && exp_ty_node >= 0 && val_e >= 0 {
            chk_check_fn_ret_compat(mut c, exp_ty_node, val_e, chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1), err_st, err_en)
        }
    }
    if val_e >= 0 {
        if exp_ty_node >= 0 {
            chk_check_int_lit_range_ty(mut c, exp_ty_node, val_e, err_st, err_en)
            let rty = chk_refine_from_type_node(mut c, exp_ty_node)
            if rty >= 0 {
                chk_check_refinement(mut c, rty, val_e, site_node, chk_fmt_ctx(ctx_kind, ctx_s0, ctx_s1))
            }
            chk_check_elems(mut c, exp_ty_node, val_e, site_node)
        } else if exp_ity != ITY_NONE {
            chk_check_int_lit_range_ity(mut c, exp_ity, val_e, err_st, err_en)
        }
    }
}

// Vectors of different types, such as `Vec[i64]` and `Vec[str]`, are not the same type, nor are tuples of such
fn chk_check_type_args(mut c: ChkCtx, want: i64, e: i64) {
    let have = c.val_ty.get_or(e, -1)
    let el = if have < 0 { c.val_el.get_or(e, 0) } else { 0 }
    var bad = have >= 0 && chk_type_args_differ(mut c, want, have, false)
    if el != 0 {
        var w = chk_unwrap_type_alias(mut c, want)
        if g_n_kind[w] == NK_TY_REF { w = chk_unwrap_type_alias(mut c, g_n_i1[w]) }
        if g_n_kind[w] == NK_TY_PATH && g_n_sym1[w] == SYM_VEC && ast_clen(w) > 0 {
            bad = chk_known_differ(chk_ty_from_type_node(mut c, ast_child(w, 0)), chk_tnode_from_type_node(mut c, ast_child(w, 0)), el & 15, el >> 4)
        }
    }
    if !bad { return }
    let found = if have >= 0 { chk_type_node_label(mut c, have) } else { str.concat("Vec[", str.concat(chk_type_label_full(mut c, el & 15, el >> 4, 0), "]")) }
    c_diag_error(mut c, "type_mismatch", str.concat("expected `", str.concat(chk_type_node_label(mut c, want), str.concat("`, found `", str.concat(found, "`")))),
        g_n_start[e], g_n_end[e], "convert the elements one by one")
}

fn chk_known_differ(a: i64, an: i64, b: i64, bn: i64) -> bool {
    if a == TY_ANY || b == TY_ANY { return false }
    a != b || (a == TY_NAMED && an != TNODE_NONE && bn != TNODE_NONE && !chk_tnodes_same(an, bn))
}

// Whether the type arguments in `a` and `b` differ for certain; `inner`: or the two types themselves
fn chk_type_args_differ(mut c: ChkCtx, a0: i64, b0: i64, inner: bool) -> bool {
    if a0 < 0 || b0 < 0 { return false }
    let a = chk_unwrap_type_alias(mut c, a0)
    let b = chk_unwrap_type_alias(mut c, b0)
    let ak: i64 = g_n_kind[a]
    let bk: i64 = g_n_kind[b]
    if ak == NK_TY_REF { return chk_type_args_differ(mut c, g_n_i1[a], b, inner) }
    if bk == NK_TY_REF { return chk_type_args_differ(mut c, a, g_n_i1[b], inner) }
    if ak == NK_TY_REFINED { return chk_type_args_differ(mut c, g_n_i0[a], b, inner) }
    if bk == NK_TY_REFINED { return chk_type_args_differ(mut c, a, g_n_i0[b], inner) }
    if ak == bk && ((ak == NK_TY_PATH && g_n_sym1[a] == g_n_sym1[b]) || ak == NK_TY_TUPLE) && ast_clen(a) == ast_clen(b) && ast_clen(a) > 0 {
        for i in 0..ast_clen(a) { if chk_type_args_differ(mut c, ast_child(a, i), ast_child(b, i), true) { return true } }
        return false
    }
    if !inner { return false }
    let at = chk_ty_from_type_node(mut c, a)
    if chk_known_differ(at, chk_tnode_from_type_node(mut c, a), chk_ty_from_type_node(mut c, b), chk_tnode_from_type_node(mut c, b)) { return true }
    at == TY_INT && chk_ty_from_type_node(mut c, b) == TY_INT && chk_ity_from_type_node(mut c, a) != chk_ity_from_type_node(mut c, b)
}

// `ty` as it is written in the source
fn chk_type_node_label(mut c: ChkCtx, ty: i64) -> str {
    if ty < 0 { return "_" }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REF { return chk_type_node_label(mut c, g_n_i1[ty]) }
    if k == NK_TY_PATH && ast_clen(ty) == 0 && chk_tnode_from_type_node(mut c, ty) < 1 { return c_sym_str(c, g_n_sym1[ty]) }
    if k != NK_TY_TUPLE && (k != NK_TY_PATH || ast_clen(ty) == 0) { return chk_type_label_full(mut c, chk_ty_from_type_node(mut c, ty), chk_tnode_from_type_node(mut c, ty), chk_tup_from_type_node(mut c, ty)) }
    var parts = ""
    for i in 0..ast_clen(ty) { parts = str.concat(parts, str.concat(if i > 0 { ", " } else { "" }, chk_type_node_label(mut c, ast_child(ty, i)))) }
    if k == NK_TY_TUPLE { str.concat("(", str.concat(parts, ")")) } else { str.concat(c_sym_str(c, g_n_sym1[ty]), str.concat("[", str.concat(parts, "]"))) }
}

// Checks the elements of the array literals that `e` evaluates to against the vector type `ty0`
fn chk_check_elems(mut c: ChkCtx, ty0: i64, e: i64, site: i64) {
    if e < 0 || ty0 < 0 { return }
    let k: i64 = g_n_kind[e]
    if k == NK_BLOCK { chk_check_elems(mut c, ty0, g_n_i0[e], site); return }
    if k == NK_IF || k == NK_CATCH || (k == NK_BINARY && g_n_i0[e] == BOP_COALESCE) {
        if k != NK_BINARY { chk_check_elems(mut c, ty0, if k == NK_IF { g_n_i1[e] } else { g_n_i0[e] }, site) }
        chk_check_elems(mut c, ty0, if k == NK_CATCH { g_n_i1[e] } else { g_n_i2[e] }, site)
        return
    }
    if k == NK_MATCH {
        var i: i64 = 0
        while i < ast_clen(e) { chk_check_elems(mut c, ty0, g_n_i2[ast_child(e, i)], site); i += 1 }
        return
    }
    if k != NK_ARRAY_LIT && k != NK_TUPLE {
        if c.cur_fn_is_generic_tmpl == 0 && g_mod_is_rt[c.cur_mod] == 0 { chk_check_type_args(mut c, ty0, e) }
        return
    }
    var ty = chk_unwrap_type_alias(mut c, ty0)
    if g_n_kind[ty] == NK_TY_REF { ty = chk_unwrap_type_alias(mut c, g_n_i1[ty]) }
    if k == NK_TUPLE {
        if g_n_kind[ty] != NK_TY_TUPLE { return }
        var i: i64 = 0
        while i < ast_clen(e) && i < ast_clen(ty) { chk_check_elems(mut c, ast_child(ty, i), ast_child(e, i), site); i += 1 }
        return
    }
    if chk_tnode_from_type_node(mut c, ty) >= 1 && !chk_is_ambient_builtin_sym(g_n_sym1[ty]) {
        c_diag_error(mut c, "type_mismatch", str.concat("expected `", str.concat(chk_type_label_full(mut c, TY_NAMED, chk_tnode_from_type_node(mut c, ty), 0), "`, found an array literal")), g_n_start[e], g_n_end[e], "")
        return
    }
    let at = c.lit_at.get_or(e, -1)
    if at < 0 { return }
    var ety: i64 = -1
    if g_n_kind[ty] == NK_TY_ARRAY || g_n_kind[ty] == NK_TY_SLICE { ety = g_n_i0[ty] }
    else if g_n_kind[ty] == NK_TY_PATH && g_n_sym1[ty] == SYM_VEC && ast_clen(ty) > 0 { ety = ast_child(ty, 0) }
    let is_strvec = g_n_kind[ty] == NK_TY_PATH && g_n_sym1[ty] == SYM_STRVEC
    if ety < 0 && !is_strvec { return }
    var i: i64 = 0
    while i < ast_clen(e) {
        let el = ast_child(e, i)
        let o = at + i * 4
        chk_check_value_against_type(mut c,
            if is_strvec { TY_STR } else { chk_ty_from_type_node(mut c, ety) }, chk_tnode_from_type_node(mut c, ety), chk_tup_from_type_node(mut c, ety), chk_ity_from_type_node(mut c, ety), ety,
            c.lit_el[o], c.lit_el[o + 1], c.lit_el[o + 2], c.lit_el[o + 3], el, site,
            "element type mismatch: ", g_n_start[el], g_n_end[el]
        )
        i += 1
    }
}

// ---------------------------------------------------------------------------
// `x.clone()` for a type without a method of that name: the compiler copies the value (`ml_emit_clone_val`)
// ---------------------------------------------------------------------------

// The type in `tyn` that owns something but has no `clone`, as a TNODE_*, or 0 when all of it can be copied.
// `e` is the call that copies it.
fn chk_no_clone(mut c: ChkCtx, tyn: i64, e: i64) -> i64 {
    if tyn < 0 { return 0 }
    let t = chk_unwrap_type_alias(mut c, tyn)
    let k: i64 = g_n_kind[t]
    if k == NK_TY_REFINED { return chk_no_clone(mut c, g_n_i0[t], e) }
    if k == NK_TY_TUPLE || (k == NK_TY_PATH && g_n_sym1[t] == SYM_VEC) {
        for i in 0..ast_clen(t) {
            let bad = chk_no_clone(mut c, ast_child(t, i), e)
            if bad != 0 { return bad }
        }
        return 0
    }
    if k == NK_TY_ARRAY { return if chk_type_node_owns(mut c, g_n_i0[t]) { chk_tnode_from_type_node(mut c, g_n_i0[t]) } else { 0 } }
    if k != NK_TY_PATH { return 0 }
    chk_no_clone_def(mut c, chk_ty_from_type_node(mut c, t), chk_tname_from_type_node(mut c, t), chk_tnode_from_type_node(mut c, t), e)
}

fn chk_no_clone_def(mut c: ChkCtx, ty: i64, tn: i64, tnode: i64, e: i64) -> i64 {
    if tnode == 0 - SYM_VEC - 100 || tnode == 0 - SYM_BYTES - 100 || tnode == 0 - SYM_STRVEC - 100 || tnode == 0 - SYM_SB - 100 { return 0 }
    let f = if tnode < 1 { -1 } else if g_enum_clone.contains(tnode - 1) { g_enum_clone.get_or(tnode - 1, -1) } else { chk_impl_method_by_tnode(tnode, SYM_CLONE) }
    if f < 0 { return if chk_type_owns(mut c, ty, tn, tnode, 0) { if tnode != 0 { tnode } else { 0 - tn - 100 } } else { 0 } }
    if g_n_i2[f] < 0 { return 0 }
    // Running it without a call in the source only works for `fn clone(self) -> T`
    if g_n_i3[f] >= 0 || ast_clen(f) != 1 { return tnode }
    c.out_clone_runs = 1
    if g_mono_inst.contains(f) { c.out_clone.push(c.cur_fn_node); c.out_clone.push(e); c.out_clone.push(f); c.out_clone.push(0) }
    0
}

// Checks call `e` of `clone` on a value of this type, and types the result: a new value that nobody else owns.
// `idx`: the local it is called on, or -1
fn chk_clone(mut c: ChkCtx, e: i64, idx: i64, ty: i64, tn: i64, tnode: i64, tup: i64, ity: i64, fty: i64) -> i64 {
    var tyn = if fty >= 0 { chk_unwrap_type_alias(mut c, fty) } else { -1 }
    if tyn >= 0 && g_n_kind[tyn] == NK_TY_REF { tyn = g_n_i1[tyn] }
    let velem: i64 = if tyn < 0 && idx >= 0 && tn == SYM_VEC { c.loc_velem_tnode[idx] } else { 0 }
    if c.cur_fn_is_generic_tmpl == 0 {
        let bad = if tyn >= 0 { chk_no_clone(mut c, tyn, e) } else if velem != 0 { chk_no_clone_def(mut c, TY_NAMED, 0, velem, e) } else { chk_no_clone_def(mut c, ty, tn, tnode, e) }
        if bad != 0 {
            if c.cur_fn_node >= 0 && g_mono_inst.contains(c.cur_fn_node) { c.out_clone.push(c.cur_fn_node); c.out_clone.push(e); c.out_clone.push(-1); c.out_clone.push(bad) }
            else { c_diag_error(mut c, "missing_clone", chk_no_clone_msg(bad), g_n_start[e], g_n_end[e], chk_no_clone_help(bad)) }
        }
        if velem >= 1 { chk_lit_elem_ty(mut c, e, 0, g_lit_ty.get_or(velem - 1, -1)) }
        // What the elements are only shows later: see where `push` finds out
        if tyn < 0 && velem == 0 && idx >= 0 && tn == SYM_VEC && c.loc_velem[idx] == TY_ANY { c.cloned_early.push(c.loc_uid[idx]) }
    }
    c.last_tn = tn
    c.last_tnode = tnode
    c.last_tup = tup
    c.last_ity = ity
    c.last_call_ty = if tyn >= 0 { tyn } else if velem >= 1 { chk_lit_ty(e) } else { -1 }
    c.last_prov = 0
    c.last_is_ref_val = 0
    c.last_is_mut = 0
    c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(ty, tn, tnode, tup) { c.cur_arena_depth } else { 0 }
    ty
}

fn chk_cloned_early(c: ChkCtx, uid: i64) -> bool {
    for u in c.cloned_early { if u == uid { return true } }
    false
}

fn chk_no_clone_msg(bad: i64) -> str {
    let n = if bad >= 1 { mono_plain_name(g_n_sym0[bad - 1]) } else { sym_str(0 - bad - 100) }
    let f = chk_impl_method_by_tnode(bad, SYM_CLONE)
    if f >= 0 { return str.concat("cannot clone this: ", str.concat(if g_n_i3[f] >= 0 || ast_clen(f) != 1 { "the `clone` of `" } else { "a fixed-size array holds `" }, str.concat(n, if g_n_i3[f] >= 0 || ast_clen(f) != 1 { "` can throw or has other parameters, so it has to be called for each element" } else { "`, which owns something" }))) }
    str.concat("cannot clone this: `", str.concat(n, "` owns something and has no `clone`"))
}

fn chk_no_clone_help(bad: i64) -> str {
    if bad < 1 || ast_clen(bad - 1) == 0 { return "make a new one, or share it with `Shared[T]`" }
    if chk_impl_method_by_tnode(bad, SYM_CLONE) >= 0 { return "clone the elements one by one" }
    let n = mono_plain_name(g_n_sym0[bad - 1])
    str.concat("add `@derive(Clone)` to `", str.concat(n, str.concat("`, or write `fn clone(self) -> ", str.concat(n, "`"))))
}

// A generic function or method may copy a `T` that has no `clone`. That is only wrong for those who call it with
// such a `T`. `g_chk_clones` has four values for each: the function, the call in it, and either -1 and the type
// without `clone`, or the instance that is called and 0.
fn chk_report_no_clone() {
    let a = g_chk_clones
    var bad = HashMap.with_capacity(8) // function -> the type that it cannot copy
    for i in 0..a.len() / 4 { if a[i * 4 + 2] < 0 { bad.insert(a[i * 4], a[i * 4 + 3]) } }
    var more = bad.len() > 0
    while more {
        more = false
        for i in 0..a.len() / 4 {
            let f = a[i * 4]
            let t = if a[i * 4 + 2] >= 0 { bad.get_or(a[i * 4 + 2], 0) } else { 0 }
            if t != 0 && f >= 0 && g_mono_inst.contains(f) && !bad.contains(f) { bad.insert(f, t); more = true }
        }
    }
    if bad.len() == 0 { return }
    for i in 0..a.len() / 4 {
        let f = a[i * 4]
        let t = if a[i * 4 + 2] >= 0 { bad.get_or(a[i * 4 + 2], 0) } else { 0 }
        if t != 0 && (f < 0 || !g_mono_inst.contains(f)) { diag_error("missing_clone", chk_no_clone_msg(t), g_n_start[a[i * 4 + 1]], g_n_end[a[i * 4 + 1]], chk_no_clone_help(t)) }
    }
}

// Type node of the elements of the vector held by local `idx` or field `fty`, or -1
// Literals have no type in the source. Gives each a type node of its own before the workers start, as they cannot
// add nodes, and one to each struct and enum for values made with a struct literal.
fn chk_make_lit_types() {
    let n = g_n_kind.len()
    g_chk_fu = Vec[i64].new()
    g_chk_fa = Vec[i64].new()
    g_lit_ty = HashMap.with_capacity(1024)
    g_lit_full = HashMap.with_capacity(1024)
    g_prim_ty = []
    for name in ["", "i64", "f64", "bool", "str", "", "", ""] {
        g_prim_ty.push(if name == "" { -1 } else { ast_new_sym(NK_TY_PATH, 0, 0, 0, 0, 0, 0, sym_intern_str(name), sym_intern_str(name)) })
    }
    g_prim_ty.push(ast_new_sym(NK_TY_UNIT, 0, 0, 0, 0, 0, 0, 0, 0))
    for i in 0..n {
        let k: i64 = g_n_kind[i]
        if k == NK_STRUCT || k == NK_ENUM {
            let t = ast_new_sym(NK_TY_PATH, g_n_start[i], g_n_start[i], 0, 0, 0, i + 1, g_n_sym0[i], g_n_sym0[i])
            g_n_mod[t] = g_n_mod[i]
            g_lit_ty.insert(i, t)
        } else if k == NK_ARRAY_LIT || k == NK_TUPLE {
            let len = if k == NK_TUPLE { ast_clen(i) } else { 1 }
            if ast_clen(i) == 0 { continue }
            let t = ast_new_sym(if k == NK_TUPLE { NK_TY_TUPLE } else { NK_TY_PATH }, g_n_start[i], g_n_start[i], 0, 0, 0, 0, if k == NK_TUPLE { 0 } else { SYM_VEC }, if k == NK_TUPLE { 0 } else { SYM_VEC })
            g_n_mod[t] = g_n_mod[i]
            g_n_cstart[t] = g_ch.len()
            g_n_clen[t] = len
            for j in 0..len { g_ch.push(-1) }
            g_lit_ty.insert(i, t)
            let u = ast_new_sym(g_n_kind[t], g_n_start[i], g_n_start[i], 0, 0, 0, 0, g_n_sym0[t], g_n_sym1[t])
            g_n_mod[u] = g_n_mod[i]
            g_n_cstart[u] = g_ch.len()
            g_n_clen[u] = len
            for j in 0..len { g_ch.push(-1) }
            g_lit_full.insert(i, u)
        } else if k == NK_METHOD_CALL && g_n_sym0[i] == SYM_CLONE {
            // `v.clone()` of a vector that has no type in the source either
            g_ast_has_clone = 1
            let t = ast_new_sym(NK_TY_PATH, g_n_start[i], g_n_start[i], 0, 0, 0, 0, SYM_VEC, SYM_VEC)
            g_n_mod[t] = g_n_mod[i]
            g_n_cstart[t] = g_ch.len()
            g_n_clen[t] = 1
            g_ch.push(-1)
            g_lit_ty.insert(i, t)
        }
    }
}

// Element `i` of literal `e` has type node `ty`, when that is known. Only what owns something matters here.
fn chk_lit_elem_ty(mut c: ChkCtx, e: i64, i: i64, ty: i64) {
    let t: i64 = g_lit_ty.get_or(e, -1)
    if t >= 0 && ty >= 0 && g_ch[g_n_cstart[t] + i] < 0 && g_n_kind[ty] != NK_TY_REF && chk_type_node_owns(mut c, ty) { g_ch[g_n_cstart[t] + i] = ty }
}

// Fills the type node in `g_lit_full` of literal `e`, whose elements were just checked. `tup`: the types in a tuple
fn chk_lit_full(mut c: ChkCtx, e: i64, tup: i64) {
    let t: i64 = g_lit_full.get_or(e, -1)
    if t < 0 { return }
    let at = if g_n_kind[e] == NK_ARRAY_LIT { c.lit_at.get_or(e, -1) } else { -1 }
    for i in 0..ast_clen(t) {
        let x = ast_child(e, i)
        let ty: i64 = if at >= 0 { c.lit_el[at] } else if tup > 0 { chk_tup_elem_ty(chk_tup_elem_slice(c_sym_str(c, tup), i)) } else { TY_ANY }
        g_ch[g_n_cstart[t] + i] = if g_lit_full.contains(x) { g_lit_full.get_or(x, -1) } else if c.val_ty.contains(x) { c.val_ty.get_or(x, -1) } else { g_prim_ty[ty] }
    }
    // An array of text without a type is a `StrVec`
    if at >= 0 && c.lit_el[at] == TY_STR { g_n_clen[t] = 0; g_n_sym0[t] = SYM_STRVEC; g_n_sym1[t] = SYM_STRVEC }
}

// The type node of literal `e`, or -1 when nothing in it is known
fn chk_lit_ty(e: i64) -> i64 {
    let t: i64 = g_lit_ty.get_or(e, -1)
    if t >= 0 { for i in 0..ast_clen(t) { if ast_child(t, i) >= 0 { return t } } }
    -1
}

// The names in pattern `pat` from local `mark` on get their type nodes from that of what is matched
fn chk_pat_types(mut c: ChkCtx, pat: i64, ty: i64, mark: i64) {
    if pat < 0 || ty < 0 { return }
    let k: i64 = g_n_kind[pat]
    if k == NK_PAT_IDENT {
        let i = loc_find_sym(mut c, g_n_sym0[pat])
        if i >= mark && c.loc_ty_node[i] < 0 { c.loc_ty_node[i] = ty }
    } else if k == NK_PAT_TUPLE && g_n_kind[ty] == NK_TY_TUPLE && ast_clen(ty) == ast_clen(pat) {
        for i in 0..ast_clen(pat) { chk_pat_types(mut c, ast_child(pat, i), ast_child(ty, i), mark) }
    }
}

fn chk_elem_ty_node(mut c: ChkCtx, idx: i64, fty: i64) -> i64 {
    let ty0 = if idx >= 0 { c.loc_ty_node[idx] } else { fty }
    if ty0 < 0 { return -1 }
    var ty = chk_unwrap_type_alias(mut c, ty0)
    if g_n_kind[ty] == NK_TY_REF { ty = chk_unwrap_type_alias(mut c, g_n_i1[ty]) }
    if ty >= 0 && g_n_kind[ty] == NK_TY_PATH && g_n_sym1[ty] == SYM_VEC && ast_clen(ty) > 0 { ast_child(ty, 0) } else { -1 }
}

// Type of an element taken out of the vector held by local `idx` or field `fty`. The caller owns it.
fn chk_taken_elem(mut c: ChkCtx, idx: i64, fty: i64) -> i64 {
    let ety = chk_elem_ty_node(mut c, idx, fty)
    let ve = if ety < 0 && idx >= 0 { c.loc_velem_tnode[idx] } else { TNODE_NONE }
    c.last_tn = if ety >= 0 { chk_tname_from_type_node(mut c, ety) } else if ve >= 1 { g_n_sym0[ve - 1] } else { 0 }
    c.last_tnode = if ety >= 0 { chk_tnode_from_type_node(mut c, ety) } else { ve }
    c.last_tup = if ety >= 0 { chk_tup_from_type_node(mut c, ety) } else { 0 }
    c.last_ity = if ety >= 0 { chk_ity_from_type_node(mut c, ety) } else { 0 }
    c.last_call_ty = ety
    c.last_prov = 0
    c.last_arena = 0
    c.last_is_ref_val = if ety >= 0 && g_n_kind[ety] == NK_TY_REF { 1 } else { 0 }
    c.last_is_mut = 0
    if ety >= 0 { chk_ty_from_type_node(mut c, ety) } else if ve >= 1 { TY_NAMED } else if idx >= 0 { c.loc_velem[idx] } else { TY_ANY }
}

fn chk_check_elem(mut c: ChkCtx, ety: i64, aty: i64, atnode: i64, atup: i64, aity: i64, val: i64, site: i64, prefix: str) {
    if ety < 0 { return }
    chk_check_value_against_type(mut c,
        chk_ty_from_type_node(mut c, ety), chk_tnode_from_type_node(mut c, ety), chk_tup_from_type_node(mut c, ety), chk_ity_from_type_node(mut c, ety), ety,
        aty, atnode, atup, aity, val, site, prefix, g_n_start[val], g_n_end[val]
    )
}

fn chk_check_value_against_type(mut c: ChkCtx, 
    exp_ty: i64, exp_tnode: i64, exp_tup: i64, exp_ity: i64, exp_ty_node: i64,
    act_ty: i64, act_tnode: i64, act_tup: i64, act_ity: i64, val_e: i64,
    site_node: i64, msg_prefix: str, err_st: i64, err_en: i64
) {
    if exp_ty_node >= 0 && g_n_kind[exp_ty_node] == NK_TY_ARRAY && val_e >= 0 {
        let vk = g_n_kind[val_e]
        if vk == NK_LIT_BSTR { return }
        if vk == NK_LIT_INT && g_n_i0[val_e] == 0 { return }
    }
    if exp_ty != TY_ANY && act_ty != TY_ANY {
        if exp_ty != act_ty {
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(msg_prefix, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                err_st, err_en, ""
            )
            return
        }
        if exp_ty == TY_INT && exp_ity != ITY_NONE && act_ity != ITY_NONE && exp_ity != act_ity {
            c_diag_error(mut c, 
                "type_mismatch",
                str.concat(msg_prefix, str.concat("expected `", str.concat(chk_ity_label(exp_ity), str.concat("`, found `", str.concat(chk_ity_label(act_ity), "`"))))),
                err_st, err_en,
                "use an explicit cast with `as`"
            )
            return
        }
        if exp_ty == TY_NAMED {
            if exp_tnode != TNODE_NONE && act_tnode != TNODE_NONE && !chk_tnodes_same(exp_tnode, act_tnode) {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(msg_prefix, str.concat("expected `", str.concat(chk_type_label_full(mut c, exp_ty, exp_tnode, exp_tup), str.concat("`, found `", str.concat(chk_type_label_full(mut c, act_ty, act_tnode, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
            if exp_tup > 0 && act_tup > 0 && !chk_tup_compat(mut c, exp_tup, act_tup) {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat(msg_prefix, str.concat("expected `", str.concat(chk_tup_label(mut c, exp_tup), str.concat("`, found `", str.concat(chk_tup_label(mut c, act_tup), "`"))))),
                    err_st, err_en, ""
                )
                return
            }
        }
        if exp_ty == TY_FN && exp_ty_node >= 0 && val_e >= 0 {
            chk_check_fn_ret_compat(mut c, exp_ty_node, val_e, msg_prefix, err_st, err_en)
        }
    }
    if val_e >= 0 {
        if exp_ty_node >= 0 {
            chk_check_int_lit_range_ty(mut c, exp_ty_node, val_e, err_st, err_en)
            let rty = chk_refine_from_type_node(mut c, exp_ty_node)
            if rty >= 0 {
                chk_check_refinement(mut c, rty, val_e, site_node, msg_prefix)
            }
            chk_check_elems(mut c, exp_ty_node, val_e, site_node)
        } else if exp_ity != ITY_NONE {
            chk_check_int_lit_range_ity(mut c, exp_ity, val_e, err_st, err_en)
        }
    }
}

// `a += b` on a user type calls its operator method
fn chk_rp_assign_op(mut c: ChkCtx, e: i64, aop: i64, tn: i64, tnode: i64) {
    let ms = chk_op_method_sym(aop - 1)
    if ms <= 0 { return }
    let f = if tnode >= 1 { chk_impl_method_by_tnode(tnode, ms) } else if tn > 0 { chk_impl_method(mut c, tn, ms) } else { -1 }
    if f >= 0 { g_rp_a[e] = f + 1 }
}

// Tell the prover what a method call resolves to
fn chk_rp_method(mut c: ChkCtx, e: i64, recv_ty: i64, r_tn: i64, r_tnode: i64, is_mod_call: bool, is_ui: bool, chk_fn: i64, impl_fn: i64, static_fn: i64) {
    let recv: i64 = g_n_i0[e]
    let is_ns = recv >= 0 && g_n_kind[recv] == NK_PATH && loc_find_sym(mut c, g_n_sym0[recv]) < 0 &&
        (g_rp_a[recv] >= -1 || g_n_kind[0 - g_rp_a[recv] - 2] == NK_STRUCT)
    if chk_is_builtin_len_call(mut c, e) {
        g_rp_b[e] = g_rp_b[e] | RPB_LEN | (if ast_clen(e) == 1 { RPB_ARGBASE } else { 0 })
        return
    }
    if is_ui { return }
    if chk_fn >= 0 {
        g_rp_a[e] = chk_fn + 1
        if chk_fn == impl_fn && !is_ns && !is_mod_call { g_rp_b[e] = g_rp_b[e] | RPB_SELF }
        return
    }
    if recv_ty == TY_SIMD && !is_ns && !is_mod_call {
        g_rp_b[e] = g_rp_b[e] | RPB_OTHER
        chk_rp_args(e)
        return
    }
    let bfn = if static_fn >= 0 { static_fn } else { impl_fn }
    if !is_mod_call && bfn >= 0 && g_n_i2[bfn] < 0 && g_mod_is_std[g_n_mod[bfn]] != 0 {
        // Declared in `std` without a body: implemented natively
        if rp_pure_type(if is_ns { g_n_sym0[recv] } else { r_tn }) {
            if is_ns { g_rp_a[e] = -1 } else { g_rp_b[e] = g_rp_b[e] | RPB_OTHER }
            chk_rp_args(e)
            return
        }
    }
    if is_mod_call || impl_fn >= 0 || static_fn >= 0 { return }
    if is_ns {
        let rs: i64 = g_n_sym0[recv]
        if rs == SYM_VEC || rs == SYM_BYTES || rs == SYM_STRVEC || rs == SYM_SB || (sym_flags(rs) & (SYMF_SIMD | SYMF_PRIM_ANY)) != 0 {
            g_rp_a[e] = -1
        }
        return
    }
    if r_tnode >= 1 { return }
    if (recv_ty == TY_NAMED || recv_ty == TY_ANY) && (r_tn == SYM_VEC || r_tn == SYM_BYTES || r_tn == SYM_STRVEC) {
        g_rp_b[e] = g_rp_b[e] | RPB_CONT
    } else if recv_ty == TY_INT || recv_ty == TY_FLOAT || recv_ty == TY_BOOL || recv_ty == TY_STR || recv_ty == TY_SIMD || r_tn == SYM_SB {
        g_rp_b[e] = g_rp_b[e] | RPB_OTHER
    }
}

fn chk_check_variant_call(mut c: ChkCtx, en_node: i64, vnode: i64, call_e: i64, label: str) {
    let expected: i64 = g_n_i0[vnode]
    let nargs = ast_clen(call_e)
    if nargs != expected {
        c_diag_error(mut c, 
            "arity_mismatch",
            str.concat("enum variant `", str.concat(label, str.concat("` expects ", str.concat(str.from_i64(expected), str.concat(" argument(s), got ", str.from_i64(nargs)))))),
            g_n_start[call_e], g_n_end[call_e], ""
        )
    }
    let nf = ast_clen(vnode)
    var vprov: i64 = 0
    var varena: i64 = if c.cur_arena_depth > 0 && expected > 0 { c.cur_arena_depth } else { 0 }
    chk_rp_args(call_e)
    var i: i64 = 0
    while i < nargs {
        let arg = ast_child(call_e, i)
        let aval: i64 = g_n_i0[arg]
        // Dropping an enum frees its payload, so building one gives the payload away
        let pty: i64 = if i < nf { g_n_i0[ast_child(vnode, i)] } else { -1 }
        let by_take: i64 = if g_n_i1[arg] == PM_TAKE { 1 } else { 0 }
        let moves = pty < 0 || g_n_kind[pty] != NK_TY_REF
        if moves { chk_move_begin(mut c, aval, by_take, pty) }
        let aty = check_expr(mut c, aval, false)
        if moves { chk_move_out(mut c, aval, aty, by_take, pty) }
        let atnode = c.last_tnode
        let atup = c.last_tup
        let aity = c.last_ity
        let aprov = c.last_prov
        let aarena = c.last_arena
        if aprov != 0 { vprov = prov_union(mut c, vprov, aprov) }
        if aarena > varena { varena = aarena }
        if i < nf {
            let fnode = ast_child(vnode, i)
            let fty: i64 = g_n_i0[fnode]
            chk_check_value_against_type(mut c, 
                chk_ty_from_type_node(mut c, fty), chk_tnode_from_type_node(mut c, fty),
                chk_tup_from_type_node(mut c, fty), chk_ity_from_type_node(mut c, fty), fty,
                aty, atnode, atup, aity, aval, arg,
                str.concat("payload argument type mismatch for `", str.concat(label, "`: ")),
                g_n_start[aval], g_n_end[aval]
            )
        }
        i += 1
    }
    c.last_prov = vprov
    c.last_arena = varena
}

fn chk_pat_is_irrefutable(mut c: ChkCtx, pat: i64) -> bool {
    if pat < 0 { return true }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_WILD { return true }
    if pk == NK_PAT_IDENT {
        let sym: i64 = g_n_sym0[pat]
        if sym == SYM_UNDERSCORE { return true }
        let id = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if id >= 0 && g_n_kind[id] == NK_CONST { return false }
        if mod_resolve_variant_sym(c.cur_mod, sym) >= 0 { return false }
        return true
    }
    if pk == NK_PAT_TUPLE {
        let n = ast_clen(pat)
        var i: i64 = 0
        while i < n {
            if !chk_pat_is_irrefutable(mut c, ast_child(pat, i)) { return false }
            i += 1
        }
        return true
    }
    if pk == NK_PAT_OR {
        let n = ast_clen(pat)
        var i: i64 = 0
        while i < n {
            if chk_pat_is_irrefutable(mut c, ast_child(pat, i)) { return true }
            i += 1
        }
        return false
    }
    false
}

fn chk_bool_pat_mask(mut c: ChkCtx, pat: i64) -> i64 {
    if pat < 0 { return 3 }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_WILD { return 3 }
    if pk == NK_PAT_IDENT {
        if chk_pat_is_irrefutable(mut c, pat) { return 3 }
        return 0
    }
    if pk == NK_PAT_LIT {
        let lit: i64 = g_n_i0[pat]
        if lit >= 0 && g_n_kind[lit] == NK_LIT_BOOL {
            return if g_n_i0[lit] != 0 { 2 } else { 1 }
        }
        return 0
    }
    if pk == NK_PAT_OR {
        var mask: i64 = 0
        let n = ast_clen(pat)
        var i: i64 = 0
        while i < n {
            mask = mask | chk_bool_pat_mask(mut c, ast_child(pat, i))
            i += 1
        }
        return mask
    }
    0
}

fn chk_mark_enum_pat(mut c: ChkCtx, pat: i64, en_node: i64, mut covered: Vec) -> bool {
    if pat < 0 { return false }
    let pk: i64 = g_n_kind[pat]
    if pk == NK_PAT_WILD { return true }
    if pk == NK_PAT_OR {
        let n = ast_clen(pat)
        var i: i64 = 0
        var catch_all = false
        while i < n {
            if chk_mark_enum_pat(mut c, ast_child(pat, i), en_node, mut covered) { catch_all = true }
            i += 1
        }
        return catch_all
    }
    if pk == NK_PAT_IDENT {
        let sym: i64 = g_n_sym0[pat]
        if sym == SYM_UNDERSCORE { return true }
        let id = c_resolve_local_sym(mut c, c.cur_mod, sym)
        if id >= 0 && g_n_kind[id] == NK_CONST { return false }
        let nv = ast_clen(en_node)
        var vi: i64 = 0
        while vi < nv {
            if g_n_sym0[ast_child(en_node, vi)] == sym {
                covered[vi] = 1
                return false
            }
            vi += 1
        }
        if mod_resolve_variant_sym(c.cur_mod, sym) >= 0 { return false }
        return true
    }
    if pk == NK_PAT_VARIANT {
        let vsym: i64 = g_n_sym0[pat]
        let full_sym: i64 = g_n_sym1[pat]
        if full_sym != vsym && full_sym > 0 {
            let full = c_sym_str(c, full_sym)
            let d1 = str.find(full, ".")
            if d1 > 0 {
                let seg0 = c_lookup_sym(str.slice(full, 0, d1))
                let rest = str.slice(full, d1 + 1, str.len(full))
                let d2 = str.find(rest, ".")
                var pat_en: i64 = -1
                if d2 > 0 {
                    let tmod = mod_resolve_alias_sym(c.cur_mod, seg0)
                    if tmod >= 0 {
                        let m = c_resolve_member_sym(mut c, tmod, c_lookup_sym(str.slice(rest, 0, d2)))
                        if m >= 0 && g_n_kind[m] == NK_ENUM { pat_en = m }
                    }
                } else {
                    let m = c_resolve_local_sym(mut c, c.cur_mod, seg0)
                    if m >= 0 && g_n_kind[m] == NK_ENUM { pat_en = m }
                }
                if pat_en >= 0 && pat_en != en_node { return false }
            }
        }
        let nsub = ast_clen(pat)
        var si: i64 = 0
        while si < nsub {
            if !chk_pat_is_irrefutable(mut c, ast_child(pat, si)) { return false }
            si += 1
        }
        let nv = ast_clen(en_node)
        var vi: i64 = 0
        while vi < nv {
            if g_n_sym0[ast_child(en_node, vi)] == vsym {
                covered[vi] = 1
                return false
            }
            vi += 1
        }
    }
    false
}

fn chk_check_enum_exhaustiveness(mut c: ChkCtx, match_e: i64, en_node: i64) -> bool {
    let nv = ast_clen(en_node)
    if nv <= 0 { return false }
    var covered = Vec.with_capacity(nv)
    var vi: i64 = 0
    while vi < nv { covered.push(0); vi += 1 }
    let narms = ast_clen(match_e)
    var ai: i64 = 0
    var has_catch_all = false
    while ai < narms {
        let arm = ast_child(match_e, ai)
        if g_n_i1[arm] < 0 {
            if chk_mark_enum_pat(mut c, g_n_i0[arm], en_node, mut covered) {
                has_catch_all = true
                break
            }
        }
        ai += 1
    }
    if has_catch_all { return true }
    var sb = StringBuilder.with_capacity(64)
    var missing: i64 = 0
    let ename = c_sym_str(c, g_n_sym0[en_node])
    vi = 0
    while vi < nv {
        if covered[vi] == 0 {
            if missing > 0 { sb.push_str(", ") }
            sb.push_byte(96)
            sb.push_str(ename)
            sb.push_byte(46)
            sb.push_str(c_sym_str(c, g_n_sym0[ast_child(en_node, vi)]))
            sb.push_byte(96)
            missing += 1
        }
        vi += 1
    }
    if missing > 0 {
        c_diag_error(mut c, 
            "non_exhaustive_match",
            str.concat("non-exhaustive `match` on enum `", str.concat(ename, str.concat("`: missing variant(s) ", sb.finish()))),
            g_n_start[match_e], g_n_end[match_e],
            "cover all enum variants or add a wildcard `_` arm"
        )
        return false
    }
    true
}

fn chk_check_fn_ensures(mut c: ChkCtx, rv: i64, st: i64, en: i64) {
    if c.cur_fn_has_ens == 0 || c.cur_fn_node < 0 { return }
    if rv < 0 { return }
    let fcl = ast_clen(c.cur_fn_node)
    var ci: i64 = 0
    while ci < fcl {
        let ch = ast_child(c.cur_fn_node, ci)
        if g_n_kind[ch] == NK_CLAUSE_ENS {
            let res = chk_eval_pred_with_bind(mut c, g_n_i0[ch], CS_RESULT, c.cur_fn_ret_ity, rv)
            if res == REQ_VIOLATED {
                c_diag_error(mut c, 
                    "postcondition_violated",
                    str.concat("return value in `", str.concat(c_sym_str(c, g_n_sym0[c.cur_fn_node]), "` violates `ensures` postcondition")),
                    st, en,
                    "ensure every return path satisfies the function's `ensures` clause"
                )
            }
        }
        ci += 1
    }
}

// ---------------------------------------------------------------------------
// Statement & Expression Checking (Single-Pass Bottom-Up Type Propagation!)
// ---------------------------------------------------------------------------
// The value of a block cannot point into a local that is dropped when the block ends
fn chk_block_escape(mut c: ChkCtx, tail: i64, mark: i64, prov: i64, ty: i64, tn: i64, tnode: i64, tup: i64, is_ref: i64) {
    if g_mod_is_rt[c.cur_mod] != 0 || (is_ref == 0 && !chk_type_owns(mut c, ty, tn, tnode, tup)) { return }
    for i in mark..c.loc_flags.len() {
        if (c.loc_flags[i] & (LF_MOVED | LF_ALIAS | LF_REF)) != 0 || c.loc_uid[i] == c.blk_uid || !prov_has(mut c, prov, i + 1) || !chk_type_owns(mut c, c.loc_ty[i], c.loc_tname[i], c.loc_tnode[i], c.loc_tup[i]) { continue }
        let name = c_sym_str(c, c.loc_sym[i])
        c_diag_error(mut c, "dangling_ref_escape", str.concat("the value of this block is or has a part of `", str.concat(name, "`, which ends with the block")), g_n_start[tail], g_n_end[tail], str.concat("declare `", str.concat(name, "` outside the block, or clone the part")))
        return
    }
}

fn chk_loop_brk_push(mut c: ChkCtx, mode: i64) {
    c.loop_broke.push(0)
    c.loop_brk_ty.push(-1)
    c.loop_brk_tn.push(0)
    c.loop_brk_tnode.push(0)
    c.loop_brk_tup.push(0)
    c.loop_brk_ity.push(0)
    c.loop_brk_mode.push(mode)
}

fn check_block_with_void(mut c: ChkCtx, blk: i64, discard_tail: bool) -> i64 {
    let is_tail = c.checking_tail
    let in_ret = c.in_ret_pos
    if is_tail != 0 { c.checking_tail = 0 }
    if in_ret != 0 { c.in_ret_pos = 0 }
    c.last_tn = 0
    c.last_tnode = 0
    c.last_tup = 0
    c.last_ity = 0
    c.last_prov = 0
    c.last_arena = 0
    c.last_is_ref_val = 0
    c.last_is_mut = 0
    c.last_diverges = 0
    if blk < 0 { return TY_ANY }
    let moved_out = c.mv_e == blk
    let mv_take = c.mv_take
    let mv_pty = c.mv_pty
    c.mv_e = -1
    let mark = c.loc_flags.len()
    c.cur_blk_depth += 1
    let n = ast_clen(blk)
    var blk_diverges = false
    var i: i64 = 0
    while i < n {
        c.last_diverges = 0
        check_stmt(mut c, ast_child(blk, i))
        if c.last_diverges != 0 { blk_diverges = true }
        i += 1
    }
    var tail_ty: i64 = TY_ANY
    var tail_tn: i64 = 0
    var tail_tnode: i64 = 0
    var tail_tup: i64 = 0
    var tail_ity: i64 = 0
    var tail_prov: i64 = 0
    var tail_arena: i64 = 0
    var tail_is_ref: i64 = 0
    var tail_is_mut: i64 = 0
    var tail_fty: i64 = -1
    let tail: i64 = g_n_i0[blk]
    if tail >= 0 {
        let errs_before = c.diag_n
        c.checking_tail = is_tail
        c.in_ret_pos = if !discard_tail { in_ret } else { 0 }
        if moved_out { chk_move_begin(mut c, tail, mv_take, mv_pty) }
        tail_ty = check_expr(mut c, tail, discard_tail)
        let tail_div = c.last_diverges != 0
        if tail_div { blk_diverges = true }
        if moved_out { chk_move_out(mut c, tail, tail_ty, mv_take, mv_pty) }
        c.checking_tail = 0
        c.in_ret_pos = 0
        tail_tn = c.last_tn
        tail_tnode = c.last_tnode
        tail_tup = c.last_tup
        tail_ity = c.last_ity
        tail_prov = c.last_prov
        tail_arena = c.last_arena
        tail_is_ref = c.last_is_ref_val
        tail_is_mut = c.last_is_mut
        tail_fty = c.last_field_ty
        if !discard_tail {
            if !blk_diverges {
                chk_consume_must_expr(mut c, tail)
                if tail_prov != 0 {
                    // All of a local goes to whoever gets the value
                    let tk: i64 = g_n_kind[tail]
                    let t = if tk == NK_PATH { loc_find_sym(mut c, g_n_sym0[tail]) } else { -1 }
                    if tk != NK_BLOCK { c.blk_uid = if t < 0 { -1 } else if (c.loc_flags[t] & LF_ALIAS) != 0 && c.loc_own_e[t] >= 0 && g_n_kind[c.loc_own_e[t]] == NK_PATH && c.loc_pat[t] < 0 && chk_owner_of(c, t) > 0 { c.loc_uid[chk_owner_of(c, t) - 1] } else { c.loc_uid[t] } }
                    let before = tail_prov
                    tail_prov = prov_escape_inner_locals(mut c, tail_prov, mark)
                    if blk != c.cur_fn_body && tail_prov != before && !tail_div { chk_block_escape(mut c, tail, mark, before, tail_ty, tail_tn, tail_tnode, tail_tup, tail_is_ref) }
                }
            }
        } else if !blk_diverges && chk_is_must_tnode(tail_tnode) {
            c_diag_error(mut c,
                "unconsumed_must",
                "discarded `must` linear value without consuming it",
                g_n_start[tail], g_n_end[tail],
                "bind it and consume via a `take self` method, return it, or bind with `use`"
            )
        } else if !blk_diverges && c.diag_n == errs_before {
            chk_warn_unused_value(mut c, tail, tail_ty, tail_tnode, tail_tup, blk == c.cur_fn_body && c.cur_fn_node >= 0)
        }
    }
    if blk_diverges {
        tail_ty = TY_ANY
        tail_tn = 0
        tail_tnode = 0
        tail_tup = 0
        tail_ity = 0
        tail_prov = 0
        tail_arena = 0
        tail_is_ref = 0
        tail_is_mut = 0
        tail_fty = -1
    } else if tail < 0 {
        tail_ty = TY_UNIT
    }
    if !blk_diverges {
        chk_check_unconsumed_must(mut c, mark, c.loc_flags.len(), g_n_start[blk], g_n_end[blk])
        chk_hole_check_exit(mut c, mark, c.loc_flags.len(), g_n_start[blk], g_n_end[blk])
    }
    c.cur_blk_depth -= 1
    loc_truncate(mut c, mark)
    c.last_tn = tail_tn
    c.last_tnode = tail_tnode
    c.last_tup = tail_tup
    c.last_ity = tail_ity
    c.last_prov = tail_prov
    c.last_arena = tail_arena
    c.last_is_ref_val = tail_is_ref
    c.last_is_mut = tail_is_mut
    c.blk_fty = tail_fty
    c.last_diverges = if blk_diverges { 1 } else { 0 }
    tail_ty
}

@inline
fn chk_note_leaves(mut c: ChkCtx, blk: i64) {
    if blk >= 0 && g_n_kind[blk] == NK_BLOCK && c.loop_nloc.len() == 0 && chk_leaves_fn(blk) { c.left.push(g_n_start[blk]); c.left.push(g_n_end[blk]) }
}

fn check_block(mut c: ChkCtx, blk: i64) -> i64 {
    let ty = check_block_with_void(mut c, blk, false)
    chk_note_leaves(mut c, blk)
    ty
}

fn chk_init_dbm_flags(mut c: ChkCtx, val_e: i64, var_ty: i64, var_ity: i64, base_fl: i64) -> i64 {
    c.init_cval = 0
    if var_ty != TY_INT && var_ty != TY_ANY { return base_fl }
    var fl: i64 = base_fl
    if var_ity == ITY_U8 || var_ity == ITY_U16 || var_ity == ITY_U32 {
        fl = fl | LF_NONNEG
    }
    if val_e < 0 { return fl }
    let vk: i64 = g_n_kind[val_e]
    if vk == NK_LIT_INT || (vk == NK_UNARY && g_n_i0[val_e] == UOP_NEG) || vk == NK_CAST {
        let cv = chk_eval_req_int(mut c, val_e, -1, -1, -1, 0)
        if c.ce_ok != 0 && chk_ity_val_fits(cv, c.ce_ity, c.ce_untyped, var_ity) {
            let nv = chk_ity_narrow(cv, var_ity)
            c.init_cval = nv
            fl = fl | LF_HAS_CONST
            if var_ity == ITY_U64 {
                if nv == 0 { fl = fl | LF_NONNEG }
                else if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                else { fl = fl | LF_NONZERO }
            } else {
                if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                else if nv == 0 { fl = fl | LF_NONNEG }
                else { fl = fl | LF_NONZERO }
            }
            return fl
        }
        if vk == NK_CAST {
            let cfl = chk_req_expr_flags(mut c, val_e, 0)
            let city = chk_infer_req_ity(mut c, val_e, -1, 0)
            fl = fl | chk_adapt_flags_for_ity(cfl, city, var_ity)
        }
        return fl
    }
    if vk == NK_PATH {
        let sidx = loc_find_sym(mut c, g_n_sym0[val_e])
        if dbm_is_int_loc(mut c, sidx) {
            let sfl = c.loc_flags[sidx]
            let sity = c.loc_ity[sidx]
            if (sfl & LF_HAS_CONST) != 0 && chk_ity_val_fits(c.loc_const[sidx], sity, 0, var_ity) {
                let nv = chk_ity_narrow(c.loc_const[sidx], var_ity)
                c.init_cval = nv
                fl = fl | LF_HAS_CONST
                if var_ity == ITY_U64 {
                    if nv == 0 { fl = fl | LF_NONNEG }
                    else if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                    else { fl = fl | LF_NONZERO }
                } else {
                    if nv > 0 { fl = fl | LF_NONNEG | LF_POS | LF_NONZERO }
                    else if nv == 0 { fl = fl | LF_NONNEG }
                    else { fl = fl | LF_NONZERO }
                }
                return fl
            }
            fl = fl | chk_adapt_flags_for_ity(sfl & (LF_NONNEG | LF_POS | LF_NONZERO), sity, var_ity)
        }
        return fl
    }
    if vk == NK_METHOD_CALL && g_n_sym0[val_e] == SYM_LEN && chk_is_builtin_len_call(mut c, val_e) {
        if var_ity == ITY_NONE || var_ity == ITY_U64 { fl = fl | LF_NONNEG }
        return fl
    }
    fl
}

fn check_stmt(mut c: ChkCtx, st_id: i64) {
    let n = c.pa_n.len()
    check_stmt_parts(mut c, st_id)
    if c.pa_n.len() > n {
        c.pa_n.set_len(n)
        c.pa_en.set_len(n)
    }
}

fn check_stmt_parts(mut c: ChkCtx, st_id: i64) {
    c.last_diverges = 0
    if st_id < 0 { return }
    let k: i64 = g_n_kind[st_id]
    if k == NK_STMT_EXPR {
        let ex: i64 = g_n_i0[st_id]
        let errs_before = c.diag_n
        let ex_ty = check_expr(mut c, ex, true)
        let ex_div = c.last_diverges != 0
        if !ex_div {
            if chk_is_must_tnode(c.last_tnode) {
                c_diag_error(mut c,
                    "unconsumed_must",
                    "discarded `must` linear value without consuming it",
                    g_n_start[st_id], g_n_end[st_id],
                    "bind it and consume via a `take self` method, return it, or bind with `use`"
                )
            } else if c.diag_n == errs_before {
                chk_warn_unused_value(mut c, ex, ex_ty, c.last_tnode, c.last_tup, false)
            }
        }
        c.last_diverges = if ex_div { 1 } else { 0 }
        return
    }
    if k == NK_STMT_LET || k == NK_STMT_VAR {
        let init_e: i64 = g_n_i1[st_id]
        var init_ty: i64 = TY_ANY
        var init_ty_node: i64 = -1
        var init_fn_node: i64 = -1
        var init_view = false
        var init_div = false
        var init_tn: i64 = 0
        var init_tnode: i64 = 0
        var init_tup: i64 = 0
        var init_ity: i64 = 0
        var init_prov: i64 = 0
        var init_arena: i64 = 0
        var init_is_ref_val: i64 = 0
        let saved_keep = c.mv_kept
        let parts0 = c.pa_n.len()
        c.mv_kept = 0
        if init_e >= 0 {
            if g_n_i2[st_id] == 0 && (g_n_i0[st_id] < 0 || g_n_kind[g_n_i0[st_id]] != NK_TY_REF) { chk_move_begin(mut c, init_e, MV_IF_OWNED, g_n_i0[st_id]) }
            init_ty = check_expr(mut c, init_e, false)
            init_div = c.last_diverges != 0
            init_ty_node = c.last_field_ty
            init_fn_node = c.last_fn_node
            init_view = c.last_view != 0
            init_tn = c.last_tn
            init_tnode = c.last_tnode
            init_tup = c.last_tup
            init_ity = c.last_ity
            init_prov = c.last_prov
            init_arena = c.last_arena
            init_is_ref_val = c.last_is_ref_val
        }
        let init_kept = c.mv_kept != 0
        c.mv_kept = saved_keep

        let scrut_own: i64 = if g_n_i3[st_id] >= 0 && init_e >= 0 { chk_scrut_owner(mut c, init_e) } else { 0 }
        let bsym: i64 = g_n_sym0[st_id]
        let is_ref: i64 = g_n_i2[st_id]
        let ty_node: i64 = g_n_i0[st_id]
        if ty_node >= 0 { check_type_node(mut c, ty_node) }
        var fl: i64 = 0
        if k == NK_STMT_VAR { fl = fl | LF_MUT }
        let decl_is_ref = is_ref != 0 || (ty_node >= 0 && g_n_kind[ty_node] == NK_TY_REF)
        if decl_is_ref { fl = fl | LF_REF }

        let decl_ty = chk_ty_from_type_node(mut c, ty_node)
        let decl_tnode = chk_tnode_from_type_node(mut c, ty_node)
        if decl_tnode >= 1 && init_e >= 0 && g_n_kind[init_e] == NK_METHOD_CALL && g_n_kind[g_n_i0[init_e]] == NK_PATH && g_n_sym0[g_n_i0[init_e]] == SYM_RT && g_mod_is_rt[c.cur_mod] == 0 { c.out_cast.push(decl_tnode - 1) }
        let decl_tup = chk_tup_from_type_node(mut c, ty_node)
        let decl_ity = chk_ity_from_type_node(mut c, ty_node)
        let decl_refine = chk_refine_from_type_node(mut c, ty_node)
        if ty_node >= 0 {
            chk_check_value_against_type(mut c, 
                decl_ty, decl_tnode, decl_tup, decl_ity, ty_node,
                init_ty, init_tnode, init_tup, init_ity, init_e, st_id,
                "type mismatch: ", g_n_start[st_id], g_n_end[st_id]
            )
            chk_check_callable_qual(mut c, ty_node, init_e, init_prov, g_n_start[st_id], g_n_end[st_id])
            if g_n_kind[ty_node] == NK_TY_FN && (g_n_i3[ty_node] & FN_QUAL_ONCE) != 0 {
                fl = fl | LF_ONCE_FN
            }
        }
        let decl_prov = chk_resolve_decl_prov_in_scope(mut c, ty_node)
        if decl_prov != 0 && init_prov != 0 && !chk_prov_is_subset(mut c, init_prov, decl_prov) {
            c_diag_error(mut c,
                "provenance_mismatch",
                "initializer provenance does not match declared `of(...)` provenance",
                g_n_start[st_id], g_n_end[st_id],
                "allocate from the matching arena or widen the `of(...)` provenance clause"
            )
        }
        let final_ty = if decl_ty != TY_ANY { decl_ty } else { init_ty }
        var final_tn = chk_tname_from_type_node(mut c, ty_node)
        if final_tn == 0 { final_tn = init_tn }
        var final_tnode = if decl_tnode != TNODE_NONE { decl_tnode } else { init_tnode }
        let final_tup = if decl_tup > 0 { decl_tup } else { init_tup }
        let final_ity = if decl_ity != ITY_NONE { decl_ity } else { init_ity }

        var prov: i64 = 0
        var cval: i64 = 0
        if init_e >= 0 {
            fl = chk_init_dbm_flags(mut c, init_e, final_ty, final_ity, fl)
            cval = c.init_cval
            if decl_is_ref {
                check_active_borrows(mut c, init_e, k == NK_STMT_LET, g_n_start[st_id], g_n_end[st_id])
                prov = chk_arg_borrow_origin(mut c, init_e, init_prov)
            }
        }
        let vec_e = chk_value_leaf(mut c, init_e)
        if final_tn == 0 && vec_e >= 0 && ((g_n_kind[vec_e] == NK_METHOD_CALL && chk_is_vec_init(vec_e)) || (g_n_kind[vec_e] == NK_ARRAY_LIT && ty_node < 0)) {
            final_tn = SYM_VEC
            if final_tnode == TNODE_NONE { final_tnode = 0 - SYM_VEC - 100 }
        }
        if !decl_is_ref && init_e >= 0 &&
            (chk_is_noncopy_type(final_ty, final_tn, final_tnode, final_tup) || final_ty == TY_FN ||
             (final_ty == TY_ANY && init_prov != 0))
        {
            if init_prov != 0 {
                prov = init_prov
                fl = fl | LF_BORROWED
            } else if init_is_ref_val != 0 {
                fl = fl | LF_BORROWED
            } else if g_n_kind[init_e] == NK_PATH {
                let sidx = loc_find_sym(mut c, g_n_sym0[init_e])
                if sidx >= 0 && ((c.loc_flags[sidx] & LF_OWNED_VAL) != 0 || (c.loc_flags[sidx] & LF_TAKE_PARAM) != 0) {
                    if chk_is_droppable_type(c.loc_ty[sidx], c.loc_tname[sidx], c.loc_tnode[sidx]) ||
                        c.loc_ty[sidx] == TY_STR || c.loc_arena_src[sidx] > 0
                    {
                        // Aliasing a droppable/heap-str/arena local (`let t = s` without `take`) borrows `s`
                        prov = sidx + 1
                        fl = fl | LF_BORROWED
                    }
                }
            } else if g_n_kind[init_e] == NK_FIELD_ACCESS {
                let rsym = root_place_sym(init_e)
                let ridx = if rsym > 0 { loc_find_sym(mut c, rsym) } else { -1 }
                if ridx >= 0 && (c.loc_flags[ridx] & LF_OWNED_VAL) != 0 &&
                    chk_is_droppable_type(c.loc_ty[ridx], c.loc_tname[ridx], c.loc_tnode[ridx])
                {
                    prov = ridx + 1
                    fl = fl | LF_BORROWED
                }
            } else if !chk_expr_is_static_str(init_e) {
                fl = fl | LF_OWNED_VAL
            }
        }
        let pat_node: i64 = g_n_i3[st_id]
        // `let pat = expr else { ... }` irrefutable early-exit binding
        if k == NK_STMT_LET && ast_clen(st_id) > 0 {
            let else_blk = ast_child(st_id, 0)
            let nloc_le = c.loc_flags.len()
            let smark_le = c.snap_fl.len()
            var si_le: i64 = 0
            while si_le < nloc_le {
                c.snap_fl.push(c.loc_flags[si_le])
                c.snap_cv.push(c.loc_const[si_le])
                si_le += 1
            }
            let _ = check_block_with_void(mut c, else_blk, true)
            if c.last_diverges == 0 {
                c_diag_error(mut c,
                    "let_else_must_diverge",
                    "`let ... else` block must diverge",
                    g_n_start[else_blk], g_n_end[else_blk],
                    "end the `else` block with `return`, `throw`, `break`, or `continue`"
                )
            }
            si_le = 0
            while si_le < nloc_le {
                let pi_le = smark_le + si_le
                c.loc_flags[si_le] = c.snap_fl[pi_le]
                c.loc_const[si_le] = c.snap_cv[pi_le]
                si_le += 1
            }
            c.snap_fl.set_len(smark_le)
            c.snap_cv.set_len(smark_le)
            let scrut_en_le = if final_tnode >= 1 && g_n_kind[final_tnode - 1] == NK_ENUM { final_tnode - 1 } else { -1 }
            chk_consume_must_expr(mut c, init_e)
            let bm_le = c.loc_flags.len()
            bind_match_pat_locals(mut c, pat_node, scrut_en_le, final_tup)
            chk_set_pat_owner(mut c, bm_le, scrut_own, init_e, pat_node, -1)
            var bi_le = bm_le
            while bi_le < c.loc_flags.len() {
                if chk_is_must_tnode(c.loc_tnode[bi_le]) {
                    c.loc_flags[bi_le] = c.loc_flags[bi_le] | LF_MUST_LIVE
                }
                bi_le += 1
            }
            c.last_diverges = if init_div { 1 } else { 0 }
            return
        }
        let is_use_bind = g_n_sym1[st_id] == 1
        let is_must_vec = final_tn == SYM_VEC && chk_vec_has_must_elem(mut c, ty_node, init_e)
        if is_must_vec { fl = fl | LF_MUST_ELEM }
        if !is_use_bind && !decl_is_ref && (fl & LF_BORROWED) == 0 && (chk_is_must_tnode(final_tnode) || is_must_vec) {
            if bsym <= 0 || bsym == SYM_UNDERSCORE {
                c_diag_error(mut c,
                    "unconsumed_must",
                    "cannot discard `must` linear value with `_`",
                    g_n_start[st_id], g_n_end[st_id],
                    "bind it and consume via a `take self` method, return it, or bind with `use`"
                )
            } else {
                fl = fl | LF_MUST_LIVE
            }
        }
        if init_e >= 0 && g_n_kind[init_e] == NK_PATH && (chk_is_must_tnode(final_tnode) || is_must_vec) {
            chk_consume_must_expr(mut c, init_e)
        }
        if pat_node >= 0 && g_n_kind[pat_node] == NK_PAT_TUPLE {
            let bm_tp = c.loc_flags.len()
            bind_tuple_pat_locals(mut c, pat_node, final_tup, k == NK_STMT_VAR)
            chk_set_pat_owner(mut c, bm_tp, scrut_own, init_e, pat_node, -1)
            chk_pat_types(mut c, g_n_i3[st_id], if ty_node >= 0 { ty_node } else { init_ty_node }, bm_tp)
            for li in bm_tp..c.loc_flags.len() { chk_take_parts(mut c, li, parts0) }
        } else if bsym > 0 {
            if init_e >= 0 && final_ty == TY_FN && chk_runs_once(mut c, init_e) { fl = fl | LF_ONCE_FN }
            let shared = if decl_is_ref { 0 } else { chk_shared_owner(mut c, init_e, final_ty, final_tn, final_tnode, final_tup) }
            if shared != 0 || (init_kept && !decl_is_ref) { fl = fl | LF_ALIAS }
            loc_push_full(mut c, bsym, fl, prov, cval, final_ty, final_tn, final_tnode, final_tup, final_ity, decl_refine)
            let lidx = c.loc_flags.len() - 1
            if shared > 0 { chk_set_owner(mut c, lidx, shared) }
            if prov != 0 { chk_take_parts(mut c, lidx, parts0) }
            if prov != 0 && shared == 0 { chk_from_statics(mut c, lidx, init_e) }
            if init_e >= 0 && final_ty != TY_INT && final_ty != TY_STR {
                if init_view { let _ = chk_mark_view(mut c, init_e) }
                chk_take_views(mut c, c.loc_uid[lidx], init_e)
            }
            if init_e >= 0 && g_n_kind[init_e] == NK_CLOSURE && k == NK_STMT_LET {
                c.loc_own_e[lidx] = init_e
                c.out_fa.push(init_e); c.out_fa.push(-1); c.out_fa.push(0)
            } else if init_e >= 0 && g_n_kind[init_e] == NK_PATH && k == NK_STMT_LET && final_ty == TY_FN {
                // Another name for it
                let o = loc_find_sym(mut c, g_n_sym0[init_e])
                if o >= 0 && o != lidx && c.loc_ty[o] == TY_FN && c.loc_own_e[o] >= 0 && g_n_kind[c.loc_own_e[o]] == NK_CLOSURE {
                    c.loc_own_e[lidx] = c.loc_own_e[o]
                    c.out_fa.push(init_e); c.out_fa.push(-1); c.out_fa.push(0)
                }
            }
            if shared != 0 { c.loc_own_e[lidx] = init_e }
            else if !decl_is_ref && init_e >= 0 && g_n_kind[init_e] == NK_INDEX && (fl & LF_ALIAS) == 0 && chk_is_plain_struct(final_tnode) {
                let vi = chk_root_loc(mut c, init_e)
                if vi >= 0 && vi != lidx {
                    chk_set_owner(mut c, lidx, vi + 1)
                    c.loc_own_e[lidx] = init_e
                    c.loc_flags[lidx] = fl | LF_VIEW
                }
            }
            c.loc_ty_node[lidx] = if ty_node >= 0 { ty_node } else { init_ty_node }
            if init_e >= 0 && g_n_kind[init_e] == NK_CLOSURE {
                c.loc_cl_node[lidx] = init_e
            } else if init_fn_node >= 0 {
                c.loc_cl_node[lidx] = init_fn_node
            } else if init_e >= 0 && g_n_kind[init_e] == NK_PATH {
                let s_idx = loc_find_sym_lim(c, g_n_sym0[init_e], lidx)
                if s_idx >= 0 && c.loc_cl_node[s_idx] >= 0 { c.loc_cl_node[lidx] = c.loc_cl_node[s_idx] }
            }
            if ty_node < 0 {
                if init_fn_node >= 0 {
                    c.loc_fn_node[lidx] = init_fn_node
                } else if init_e >= 0 && g_n_kind[init_e] == NK_CLOSURE {
                    c.loc_fn_node[lidx] = init_e
                }
            }
            if ty_node < 0 && init_e >= 0 && g_n_kind[init_e] == NK_TUPLE { c.loc_full.insert(c.loc_uid[lidx], g_lit_full.get_or(init_e, -1)) }
            g_rp_a[st_id] = c.loc_uid[lidx]
            chk_rb_set(mut c, lidx, ty_node, true)
            if ty_node < 0 && c.rb_cls[c.loc_rb[lidx]] == RC_CONT { c.rb_ety[c.loc_rb[lidx]] = chk_rt_of_init_elem(mut c, init_e) }
            if decl_prov != 0 { c.loc_decl_prov[lidx] = decl_prov }
            if init_arena > 0 { c.loc_arena_src[lidx] = init_arena }
            else if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(final_ty, final_tn, final_tnode, final_tup) && init_e >= 0 && g_n_kind[init_e] != NK_PATH {
                c.loc_arena_src[lidx] = c.cur_arena_depth
            }
            if decl_refine >= 0 {
                apply_dbm_guard_subst(mut c, g_n_i1[decl_refine], g_n_sym0[decl_refine], bsym)
            }
            if final_tn == SYM_VEC {
                var ve_ty = chk_vec_elem_ty_from_type(mut c, ty_node)
                if ve_ty == TY_ANY { ve_ty = chk_vec_elem_ty_from_init(mut c, vec_e) }
                if ve_ty == TY_ANY && vec_e >= 0 && g_n_kind[vec_e] == NK_METHOD_CALL && g_n_sym0[vec_e] == SYM_CLONE && g_n_kind[g_n_i0[vec_e]] == NK_PATH {
                    let src = loc_find_sym(mut c, g_n_sym0[g_n_i0[vec_e]])
                    if src >= 0 && src != lidx && c.loc_tname[src] == SYM_VEC { ve_ty = c.loc_velem[src] }
                }
                c.loc_velem[lidx] = ve_ty
                c.loc_velem_tnode[lidx] = chk_vec_elem_tnode(mut c, ty_node, vec_e)
                let at = if ty_node < 0 && vec_e >= 0 && g_n_kind[vec_e] == NK_ARRAY_LIT && ast_clen(vec_e) > 0 { c.lit_at.get_or(vec_e, -1) } else { -1 }
                if at >= 0 {
                    ve_ty = c.lit_el[at]
                    c.loc_velem_tup[lidx] = c.lit_el[at + 2]
                    c.loc_velem[lidx] = ve_ty
                    c.loc_velem_tnode[lidx] = if ve_ty == TY_NAMED && c.lit_el[at + 1] == 0 && g_n_kind[ast_child(vec_e, 0)] == NK_ARRAY_LIT { 0 - SYM_VEC - 100 } else { c.lit_el[at + 1] }
                }
                if ve_ty != TY_ANY { c.fn_has_velem = 1 }
                else if ty_node < 0 { c.loc_stmt_id[lidx] = st_id }
            }
            if (fl & LF_REF) != 0 && init_e >= 0 {
                var bprojs: i64 = 0
                let ik2: i64 = g_n_kind[init_e]
                if ik2 == NK_CALL || ik2 == NK_METHOD_CALL {
                    bprojs = prov_to_borrow_projs(mut c, prov)
                } else {
                    bprojs = collect_ref_borrow_projs(mut c, init_e)
                    if bprojs == 0 && prov != 0 { bprojs = prov_to_borrow_projs(mut c, prov) }
                }
                let de: i64 = g_n_end[st_id]
                let lu = find_last_use_after(c.cur_fn_body, bsym, de)
                c.loc_borrow[lidx] = bprojs
                c.loc_decl_end[lidx] = de
                c.loc_last_use[lidx] = lu
            }
        }
        c.last_diverges = if init_div { 1 } else { 0 }
        return
    }
    if k == NK_STMT_DEFER {
        let is_use_close = (g_n_i1[st_id] & 2) != 0
        let saved_uc = c.in_use_close
        let saved_holes = c.hole_loc.len()
        if is_use_close { c.in_use_close = 1 }
        // The body runs at scope exit: by then every `var` may hold another value
        let nloc = c.loc_flags.len()
        let smark = c.snap_fl.len()
        var si: i64 = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_cv.push(c.loc_const[si])
            if (c.loc_flags[si] & LF_MUT) != 0 { c.loc_flags[si] = c.loc_flags[si] & ~LF_DBM_MASK }
            si += 1
        }
        let _ = check_expr(mut c, g_n_i0[st_id], true)
        si = 0
        while si < nloc {
            c.loc_flags[si] = (c.loc_flags[si] & ~LF_DBM_MASK) | (c.snap_fl[smark + si] & LF_DBM_MASK)
            c.loc_const[si] = c.snap_cv[smark + si]
            si += 1
        }
        c.snap_fl.set_len(smark)
        c.snap_cv.set_len(smark)
        dbm_prescan_loop_mutations(mut c, g_n_i0[st_id], nloc)
        c.in_use_close = saved_uc
        while c.hole_loc.len() > saved_holes {
            let _ = c.hole_loc.pop()
            let _ = c.hole_fsym.pop()
            let _ = c.hole_st.pop()
            let _ = c.hole_en.pop()
        }
        c.last_diverges = 0
        return
    }
    if k == NK_STMT_CHECK {
        let cond: i64 = g_n_i0[st_id]
        let else_e: i64 = g_n_i1[st_id]
        let cct = check_expr(mut c, cond, false)
        let cond_div = c.last_diverges != 0
        if cct == TY_UNIT {
            c_diag_error(mut c, "type_mismatch", "`check` condition must be `bool`, found `()`", g_n_start[cond], g_n_end[cond], "")
        }
        let nloc = c.loc_flags.len()
        let smark = c.snap_fl.len()
        var si: i64 = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_cv.push(c.loc_const[si])
            si += 1
        }
        apply_dbm_neg_guard(mut c, cond)
        let _ = check_expr(mut c, else_e, false)
        let else_div = c.last_diverges != 0
        if else_div {
            si = 0
            while si < nloc {
                let pi = smark + si
                c.loc_flags[si] = c.snap_fl[pi]
                c.loc_const[si] = c.snap_cv[pi]
                si += 1
            }
            apply_dbm_guard(mut c, cond)
        } else {
            // Non-diverging `check cond else { ... }` falls through: join DBM states!
            si = 0
            while si < nloc {
                let efl: i64 = c.loc_flags[si]
                let pfl: i64 = c.snap_fl[smark + si]
                var joined_dbm = (pfl & efl) & LF_DBM_MASK
                if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[smark + si] != c.loc_const[si] {
                    joined_dbm = joined_dbm & ~LF_HAS_CONST
                }
                c.loc_flags[si] = (pfl & ~LF_DBM_MASK) | ((pfl | efl) & LF_GONE) | joined_dbm
                si += 1
            }
        }
        c.snap_fl.set_len(smark)
        c.snap_cv.set_len(smark)
        let cond_is_false = cond >= 0 && g_n_kind[cond] == NK_LIT_BOOL && g_n_i0[cond] == 0
        c.last_diverges = if cond_div || (else_div && cond_is_false) { 1 } else { 0 }
        return
    }
    if k == NK_STMT_ASSERT {
        let cond: i64 = g_n_i0[st_id]
        let act = check_expr(mut c, cond, false)
        let cond_div = c.last_diverges != 0
        if act == TY_UNIT {
            c_diag_error(mut c, "type_mismatch", "`assert` condition must be `bool`, found `()`", g_n_start[cond], g_n_end[cond], "")
        }
        let msg: i64 = g_n_i1[st_id]
        if msg >= 0 { let _ = check_expr(mut c, msg, false) }
        apply_dbm_guard(mut c, cond)
        let cond_is_false = cond >= 0 && g_n_kind[cond] == NK_LIT_BOOL && g_n_i0[cond] == 0
        c.last_diverges = if cond_div || cond_is_false { 1 } else { 0 }
        return
    }
}

fn check_view_node(mut c: ChkCtx, vn: i64, is_html: bool) {
    if vn < 0 { return }
    let k: i64 = g_n_kind[vn]
    if k == NK_VNODE_ELEM {
        let nattr: i64 = g_n_i0[vn]
        let total = ast_clen(vn)
        if is_html && total > nattr {
            let tag = ast_str0(vn)
            if is_void_html_tag(tag) {
                c_diag_error(mut c, 
                    "void_html_children",
                    str.concat("HTML void element `<", str.concat(tag, ">` cannot have child nodes")),
                    g_n_start[vn], g_n_end[vn],
                    "remove the `{ ... }` body on void elements"
                )
            }
        }
        var i: i64 = 0
        while i < nattr {
            let attr = ast_child(vn, i)
            let av: i64 = g_n_i0[attr]
            if av >= 0 { let _ = check_expr(mut c, av, false) }
            i += 1
        }
        while i < total {
            check_view_node(mut c, ast_child(vn, i), is_html)
            i += 1
        }
        return
    }
    if k == NK_VNODE_TEXT || k == NK_VNODE_RAW || k == NK_VNODE_COMP || k == NK_VNODE_CODE {
        let _ = check_expr(mut c, g_n_i0[vn], false)
        return
    }
    if k == NK_VNODE_IF {
        let _ = check_expr(mut c, g_n_i0[vn], false)
        let total = ast_clen(vn)
        var i: i64 = 0
        while i < total {
            check_view_node(mut c, ast_child(vn, i), is_html)
            i += 1
        }
        return
    }
    if k == NK_VNODE_FOR {
        let _ = check_expr(mut c, g_n_i0[vn], false)
        let mark = c.loc_flags.len()
        loc_push(mut c, g_n_sym0[vn], 0, 0, 0)
        g_rp_a[vn] = c.loc_uid[mark]
        let total = ast_clen(vn)
        var i: i64 = 0
        while i < total {
            check_view_node(mut c, ast_child(vn, i), is_html)
            i += 1
        }
        loc_truncate(mut c, mark)
        return
    }
    if k == NK_VNODE_STMT {
        check_stmt(mut c, g_n_i0[vn])
        return
    }
}

fn chk_host_grant_section(mut c: ChkCtx) -> str {
    let g = chk_resolve_grant_for_module(c.cur_mod)
    if g.is_dep { return "`Dep.caps` or `Grant.caps`" }
    if c.cur_fn_is_main_or_test == 2 { return "`caps` or `test_caps`" }
    "`caps`"
}

// One authorization predicate for a concrete host capability: an enclosing
// with, the function effect row, or (for main and test) the applicable
// package.grace grant. A parser-wide `effect` parameter is not authority.
fn chk_host_cap_held(mut c: ChkCtx, eff_sym: i64) -> bool {
    if has_with_effect(c, eff_sym) { return true }
    if c.cur_fn_is_main_or_test != 0 {
        if c.cur_mod >= 0 && (c.cur_mod == 0 || g_mod_is_std[c.cur_mod] == 0) {
            let eff = c_sym_str(c, eff_sym)
            let is_test = c.cur_fn_is_main_or_test == 2
            let root_ok = if g_chk_pkg_caps_enforced != 0 { chk_pkg_allows_cap(eff, is_test) } else { true }
            let g = chk_resolve_grant_for_module(c.cur_mod)
            let dep_ok = chk_cap_in_csv(g.caps, eff)
            if !root_ok || (g.constrained && !dep_ok) { return false }
        }
        return true
    }
    chk_row_has_eff(c, eff_sym)
}

fn chk_atten_missing(mut c: ChkCtx, eff_sym: i64, who: str, st: i64, en: i64) {
    if chk_host_cap_held(mut c, eff_sym) { return }
    let eff = c_sym_str(c, eff_sym)
    if c.cur_fn_is_main_or_test != 0 {
        c_diag_error(mut c,
            "undeclared_capability",
            str.concat("`", str.concat(who, str.concat("` does not grant `", str.concat(eff, "`, and package.grace does not grant it")))),
            st, en,
            str.concat("add ", str.concat(eff, str.concat(" to ", str.concat(chk_host_grant_section(mut c), "; a with attenuation is not a grant"))))
        )
        return
    }
    c_diag_error(mut c,
        "unhandled_effect",
        str.concat("`", str.concat(who, str.concat("` requires `", str.concat(eff, "` on the enclosing function and does not grant it")))),
        st, en,
        str.concat("add with ", str.concat(eff, " to this function; a with attenuation is not a grant"))
    )
}

fn check_effect_requirement(mut c: ChkCtx, eff_sym: i64, who: str, st: i64, en: i64) {
    let raw = c_sym_str(c, eff_sym)
    let eff = c_sym_str(c, el_effect_display_sym(eff_sym))
    if chk_is_builtin_host_cap(raw) {
        if chk_host_cap_held(mut c, eff_sym) { return }
        if c.cur_fn_is_main_or_test != 0 {
            c_diag_error(mut c,
                "undeclared_capability",
                str.concat("package.grace does not grant capability `", str.concat(eff, str.concat("` required by `", str.concat(who, "`")))),
                st, en,
                str.concat("add ", str.concat(eff, str.concat(" to ", str.concat(chk_host_grant_section(mut c), " in package.grace"))))
            )
            return
        }
        c_diag_error(mut c,
            "unhandled_effect",
            str.concat("calling `", str.concat(who, str.concat("` requires effect `", str.concat(eff, "`, which is not in scope")))),
            st, en,
            str.concat("add with ", str.concat(eff, " to this function"))
        )
        return
    }
    if has_with_effect(c, eff_sym) { return }
    // Generated constructors are checked where they are installed, including main and test.
    // Other non-host requirements in main and test are not manifest capabilities.
    let install = str.starts_with(who, "__eff_mk_") && el_is_user_effect_auth(eff_sym)
    if c.cur_fn_is_main_or_test != 0 && !install { return }
    if g_ast_eff_params.contains(eff_sym) || chk_row_has_eff(c, eff_sym) { return }
    c_diag_error(mut c,
        "unhandled_effect",
        str.concat("calling `", str.concat(who, str.concat("` requires effect `", str.concat(eff, "`, which is not in scope")))),
        st, en,
        str.concat("add `with ", str.concat(eff, "` to this function or handle it in a `with ... { ... }` block"))
    )
}

fn check_builtin_effect_call_sym(mut c: ChkCtx, rsym: i64, msym: i64, st: i64, en: i64) {
    if rsym == SYM_FS {
        if msym == CS_FS_READ_TEXT || msym == CS_FS_READ_BYTES {
            check_effect_requirement(mut c, CS_FS_READ, str.concat("fs.", c_sym_str(c, msym)), st, en)
        } else if msym == CS_FS_WRITE_TEXT || msym == CS_FS_WRITE_BYTES {
            check_effect_requirement(mut c, CS_FS_WRITE, str.concat("fs.", c_sym_str(c, msym)), st, en)
        }
    } else if rsym == CS_CLOCK && msym == CS_CLOCK_NOW {
        check_effect_requirement(mut c, CS_CLOCK, "Clock.now", st, en)
    } else if (msym == CS_NET_GET || msym == CS_NET_POST) && str.eq(c_sym_str(c, rsym), "net") {
        check_effect_requirement(mut c, CS_NET_HTTP, str.concat("net.", c_sym_str(c, msym)), st, en)
    }
}

// net.allow_hosts narrows hosts for a net capability the caller already holds.
// It must not push net.Http or net.Tcp: that skipped enclosing rows and grants,
// and pushing both turned one net capability into the other.
fn chk_require_net_attenuation(mut c: ChkCtx, st: i64, en: i64) {
    let tcp = sym_intern_str("net.Tcp")
    if chk_host_cap_held(mut c, CS_NET_HTTP) || chk_host_cap_held(mut c, tcp) { return }
    if c.cur_fn_is_main_or_test != 0 {
        c_diag_error(mut c,
            "undeclared_capability",
            "`net.allow_hosts` does not grant `net.Http` or `net.Tcp`, and package.grace does not grant either",
            st, en,
            str.concat("add `net.Http` or `net.Tcp` to ", str.concat(chk_host_grant_section(mut c), "; `net.allow_hosts` does not turn one into the other")))
        return
    }
    c_diag_error(mut c,
        "unhandled_effect",
        "`net.allow_hosts` requires `net.Http` or `net.Tcp` on the enclosing function and does not grant either",
        st, en,
        "add `with net.Http` or `with net.Tcp` to this function; `net.allow_hosts` does not turn one into the other")
}

// Whether closure `cl` reads the local with id `uid`
fn chk_captures(c: ChkCtx, cl: i64, uid: i64) -> bool {
    var i: i64 = 0
    while i < c.cap_log.len() {
        if c.cap_log[i] == uid && c.cap_log[i + 1] >= g_n_start[cl] && c.cap_log[i + 1] < g_n_end[cl] { return true }
        i += 2
    }
    false
}

// The expression being checked has a part of something else, of type `n` with elements of type `en`
fn chk_part(mut c: ChkCtx, n: i64, en: i64) {
    if n >= 1 || n <= -101 || n == TNODE_TUPLE || n == PART_MADE || n == PART_AT { c.pa_n.push(n); c.pa_en.push(en) }
}

// The result of call `e`, whose details are in `c.last_*`, belongs to an argument or was made from parts of one
fn chk_call_parts(mut c: ChkCtx, e: i64, ty: i64) {
    if chk_view_call(e) { chk_ev(mut c, EV_CALL, e, g_rp_a[e] - 1) }
    if c.last_prov == 0 || g_rp_a[e] <= 0 { return }
    let n = c.last_tnode
    if chk_lent(e) {
        if chk_type_owns(mut c, ty, c.last_tn, n, c.last_tup) { chk_part(mut c, n, chk_tnode_from_type_node(mut c, chk_elem_ty_node(mut c, -1, c.last_field_ty))) }
        else if chk_is_plain_struct(n) { chk_part(mut c, n, PART_PLAIN) }
    } else if n >= 1 && g_n_kind[n - 1] == NK_STRUCT {
        for i in 0..ast_clen(n - 1) {
            let f = ast_child(n - 1, i)
            if g_n_kind[f] == NK_FIELD && chk_type_node_owns(mut c, g_n_i0[f]) { chk_part(mut c, chk_tnode_from_type_node(mut c, g_n_i0[f]), PART_IN + chk_tnode_from_type_node(mut c, chk_elem_ty_node(mut c, -1, g_n_i0[f]))) }
        }
        chk_part(mut c, PART_MADE, g_rp_a[e] - 1)
    }
}

// Local `i` was given a value with the parts found since `mark`
fn chk_take_parts(mut c: ChkCtx, i: i64, mark: i64) {
    for j in mark..c.pa_n.len() { c.pt_uid.push(c.loc_uid[i]); c.pt_n.push(c.pa_n[j]); c.pt_en.push(c.pa_en[j]) }
}

// Whether a value of type `n` (elements `en`) can contain one of type `pn` (elements `pen`)
fn chk_has_part(mut c: ChkCtx, n: i64, en: i64, pn: i64, pen: i64, depth: i64) -> bool {
    if n == pn && (n >= 1 || en == pen || en == 0 || pen == 0) { return true }
    if n < 1 { return en != 0 && chk_has_part(mut c, en, 0, pn, pen, depth + 1) }
    if depth > 6 { return true }
    let def = n - 1
    let key = (def << 32) | ((pn * 31 + pen) & 0xffffffff)
    let have = c.part_memo.get_or(key, -1)
    if have >= 0 { return have != 0 }
    c.part_memo.insert(key, 0)
    var res = false
    for i in 0..ast_clen(def) {
        let ch = ast_child(def, i)
        if g_n_kind[ch] == NK_FIELD { res = res || chk_node_has_part(mut c, g_n_i0[ch], pn, pen, depth + 1) }
        if g_n_kind[ch] == NK_VARIANT { for j in 0..ast_clen(ch) { res = res || chk_node_has_part(mut c, g_n_i0[ast_child(ch, j)], pn, pen, depth + 1) } }
    }
    if res { c.part_memo.insert(key, 1) }
    res
}

// Whether something inside a value of type `n`, or 0 when that is not known, can have type `pn`
fn chk_can_hold(mut c: ChkCtx, n: i64, pn: i64, pen: i64) -> bool {
    if n < 1 { return true }
    if g_n_kind[n - 1] != NK_STRUCT { return chk_has_part(mut c, n, 0, pn, pen, 0) }
    for i in 0..ast_clen(n - 1) {
        let f = ast_child(n - 1, i)
        if g_n_kind[f] == NK_FIELD && chk_node_has_part(mut c, g_n_i0[f], pn, pen, 1) { return true }
    }
    false
}

fn chk_node_has_part(mut c: ChkCtx, ty: i64, pn: i64, pen: i64, depth: i64) -> bool {
    if ty < 0 || g_n_kind[ty] == NK_TY_REF { return false }
    if chk_has_part(mut c, chk_tnode_from_type_node(mut c, ty), chk_tnode_from_type_node(mut c, chk_elem_ty_node(mut c, -1, ty)), pn, pen, depth) { return true }
    let k: i64 = g_n_kind[ty]
    if k == NK_TY_REFINED || k == NK_TY_ARRAY { return chk_node_has_part(mut c, g_n_i0[ty], pn, pen, depth) }
    if k != NK_TY_PATH && k != NK_TY_TUPLE { return false }
    for i in 0..ast_clen(ty) { if chk_node_has_part(mut c, ast_child(ty, i), pn, pen, depth) { return true } }
    false
}

// The type of the elements of `recv`, the receiver of the method call just checked, or 0
fn chk_recv_elem(mut c: ChkCtx, recv: i64) -> i64 {
    let n = chk_tnode_from_type_node(mut c, chk_elem_ty_node(mut c, -1, c.call_recv_fty))
    let i = if n == 0 && g_n_kind[recv] == NK_PATH { loc_find_sym(mut c, g_n_sym0[recv]) } else { -1 }
    if i >= 0 { c.loc_velem_tnode[i] } else { n }
}

// The type of `place` when that is a local or a field, else 0
fn chk_place_tnode(mut c: ChkCtx, place: i64) -> i64 {
    if place >= 0 && g_n_kind[place] == NK_FIELD_ACCESS {
        let b = chk_place_tnode(mut c, g_n_i0[place])
        let f = if b >= 1 { chk_find_struct_field(b - 1, g_n_sym0[place]) } else { -1 }
        return if f >= 0 { chk_tnode_from_type_node(mut c, g_n_i0[f]) } else { 0 }
    }
    let i = if place >= 0 && g_n_kind[place] == NK_PATH { loc_find_sym(mut c, g_n_sym0[place]) } else { -1 }
    if i >= 0 { c.loc_tnode[i] } else { 0 }
}

// Where the innermost loop starts, or `at` in the condition of a `while`
fn chk_loop_from(c: ChkCtx, at: i64) -> i64 { if c.loop_starts.len() == c.loop_nloc.len() { c.loop_starts[c.loop_starts.len() - 1] } else { at } }

// `call` may have replaced what local `j` names: `arg` is the changed argument, or -1 - i for entry i of `pt_uid`
fn chk_mark_stale(mut c: ChkCtx, j: i64, call: i64, arg: i64, ty: i64, place: i64) {
    if (c.loc_flags[j] & LF_STALE) == 0 {
        // What is left is from a path that does not lead here
        for i in 0..c.st_uid.len() { if c.st_uid[i] == c.loc_uid[j] { c.st_uid[i] = -1 } }
        c.loc_flags[j] = c.loc_flags[j] | LF_STALE
    }
    c.st_uid.push(c.loc_uid[j])
    c.st_call.push(call)
    c.st_arg.push(arg)
    c.st_ty.push(ty)
    c.st_place.push(place)
}

// `place` changed as for `chk_replaced`. What was there had type `n` (elements `en`), or all of the local went
// (`n` -1). Locals with a part of it are dead now. When a call (`what` 1) may have changed something in it, `n` is
// the type of `place`, or 0.
fn chk_parts_replaced(mut c: ChkCtx, place: i64, what: i64, call: i64, n: i64, en: i64) {
    if c.pt_uid.len() == 0 { return }
    let root = root_place_sym(place)
    let idx = if root > 0 && g_mod_is_rt[c.cur_mod] == 0 { chk_root_loc(mut c, place) } else { -1 }
    if idx < c.stat_n { return } // see `chk_static_parts`
    for j in 0..c.loc_flags.len() {
        if j == idx || c.loc_prov[j] == 0 || (c.loc_flags[j] & (LF_MOVED | LF_REF)) != 0 || c.loc_sym[j] <= 0 || !prov_has(mut c, c.loc_prov[j], idx + 1) { continue }
        for i in 0..c.pt_uid.len() {
            if c.pt_uid[i] != c.loc_uid[j] { continue }
            let pn: i64 = c.pt_n[i]
            if pn == PART_AT {
                let at: i64 = c.pt_en[i]
                if root_place_sym(at) != root || (what == 1 && g_n_kind[at] == NK_PATH) { continue }
                let k = place_proj_key(place)
                let ak = place_proj_key(at)
                if what != 1 && ak != k && !str.starts_with(ak, str.concat(k, ".")) { continue }
            }
            let plain = pn >= 1 && c.pt_en[i] == PART_PLAIN
            if what == 3 && (pn < 1 || g_n_kind[pn - 1] != NK_STRUCT || n != pn) { continue }
            if plain && ((what == 0 && n > -101 && n != -1) || what == 2) { continue }
            let inside = !plain && pn != PART_MADE && c.pt_en[i] >= PART_IN / 2
            if what == 1 && (inside || (pn != PART_MADE && pn != PART_AT && !chk_can_hold(mut c, n, pn, if plain { 0 } else { c.pt_en[i] }))) { continue }
            if what != 1 && n != -1 && pn != PART_AT && (pn == PART_MADE || !chk_has_part(mut c, n, en, pn, if inside { c.pt_en[i] - PART_IN } else if plain { 0 } else { c.pt_en[i] }, 0)) { continue }
            let again = c.loop_nloc.len() > 0 && j < c.loop_nloc[c.loop_nloc.len() - 1]
            let from = if again { chk_loop_from(c, g_n_start[place]) } else { g_n_end[if call >= 0 { call } else { place }] }
            if find_last_use_after(c.cur_fn_body, c.loc_sym[j], from) <= 0 { break }
            if what != 1 {
                c.loc_flags[j] = c.loc_flags[j] | LF_MOVED
                if again { c.mv_log.push(c.loc_uid[j]); c.mv_log.push(g_n_start[place]); c.mv_log.push(g_n_end[place]) }
                break
            }
            chk_mark_stale(mut c, j, call, -1 - i, n, place)
        }
    }
}

fn chk_part_of_live(mut c: ChkCtx, idx: i64) -> bool {
    for i in 0..c.pt_uid.len() { if c.pt_uid[i] == c.loc_uid[idx] { return true } }
    false
}

fn chk_is_enum_loc(c: ChkCtx, i: i64) -> bool { c.loc_tnode[i] >= 1 && g_n_kind[c.loc_tnode[i] - 1] == NK_ENUM }

// The identifier pattern in `pat` that binds `sym`, or -1
fn chk_pat_of(pat: i64, sym: i64) -> i64 {
    if pat < 0 { return -1 }
    if g_n_kind[pat] == NK_PAT_IDENT { return if g_n_sym0[pat] == sym { pat } else { -1 } }
    for i in 0..ast_clen(pat) {
        let p = chk_pat_of(ast_child(pat, i), sym)
        if p >= 0 { return p }
    }
    -1
}

// Whether a statement of block `body` itself, not one in a branch, assigns to `place`
fn chk_assigned_in(body: i64, place: i64) -> bool {
    if body < 0 { return false }
    if g_n_kind[body] == NK_ASSIGN { return g_n_i1[body] == place }
    if g_n_kind[body] != NK_BLOCK { return false }
    for i in 0..ast_clen(body) {
        let st = ast_child(body, i)
        let x: i64 = if g_n_kind[st] == NK_STMT_EXPR { g_n_i0[st] } else { st }
        if x >= 0 && g_n_kind[x] == NK_ASSIGN && g_n_i1[x] == place { return true }
    }
    g_n_i0[body] >= 0 && g_n_kind[g_n_i0[body]] == NK_ASSIGN && g_n_i1[g_n_i0[body]] == place
}

// Names for a field or an element of `place` are dead once that was replaced or removed. `what`: 0 `place`
// itself got a new value (`val`), 1 a function may have changed anything in it, 2 it lost elements, 3 it grew,
// which moves plain structs.
fn chk_replaced(mut c: ChkCtx, place: i64, what: i64, call: i64, val: i64) {
    let root = root_place_sym(place)
    let idx = if root > 0 && g_mod_is_rt[c.cur_mod] == 0 { chk_root_loc(mut c, place) } else { -1 }
    if idx < 0 { return }
    if idx < c.stat_n && call < 0 { chk_static_write(mut c, place, RW_SET) }
    if idx < c.stat_n && c.stat_seen == 0 { return }
    var key = ""
    var j: i64 = 0
    while j < c.loc_flags.len() {
        let own: i64 = c.loc_own_e[j]
        if what == 0 && idx < c.stat_n && j >= c.stat_n && own >= 0 && (c.loc_flags[j] & (LF_MOVED | LF_REF)) == 0 && g_n_kind[own] == g_n_kind[place] && c.loc_own_for[j] < 0 && chk_owner_of(c, j) == idx + 1 &&
            chk_static_text(-1 - c.loc_sym[idx], own) == "" && chk_static_text(-1 - c.loc_sym[idx], place) == ""
        {
            // Another name for the whole static
            let again = c.loop_nloc.len() > 0 && j < c.loop_nloc[c.loop_nloc.len() - 1]
            if find_last_use_after(c.cur_fn_body, c.loc_sym[j], if again { chk_loop_from(c, g_n_start[place]) } else { g_n_end[val] }) > 0 {
                c.loc_flags[j] = c.loc_flags[j] | LF_MOVED
                if again { c.mv_log.push(c.loc_uid[j]); c.mv_log.push(g_n_start[place]); c.mv_log.push(g_n_end[place]) }
            }
        }
        if what < 2 && own >= 0 && g_n_kind[place] == NK_PATH && j > idx && c.loc_pat[j] >= 0 && (c.loc_flags[j] & (LF_REF | LF_MOVED)) == 0 && g_n_kind[own] == NK_PATH && c.loc_own_for[j] < 0 &&
            (if (c.loc_flags[j] & LF_ALIAS) == 0 { chk_owner_of(c, j) == idx + 1 } else { g_n_sym0[own] == root && (c.loc_flags[idx] & (LF_PARAM | LF_MUT)) == LF_PARAM | LF_MUT && chk_is_enum_loc(c, idx) })
        {
            if what == 1 {
                // The function may give the variable another value, and then what is matched here is gone
                let again = c.loop_nloc.len() > 0 && j < c.loop_nloc[c.loop_nloc.len() - 1]
                if chk_is_enum_loc(c, idx) && find_last_use_after(c.cur_fn_body, c.loc_sym[j], if again { chk_loop_from(c, g_n_start[place]) } else { g_n_end[if call >= 0 { call } else { place }] }) > 0 {
                    c.loc_flags[j] = c.loc_flags[j] | LF_MOVED
                    if again { c.mv_log.push(c.loc_uid[j]); c.mv_log.push(g_n_start[place]); c.mv_log.push(g_n_end[place]) }
                }
                j += 1
                continue
            }
            let p = chk_pat_of(c.loc_pat[j], c.loc_sym[j])
            if p >= 0 { c.out_cl.push(p); c.out_cl.push(CL_TAKEN) }
            if chk_assigned_in(c.loc_body[j], place) { chk_set_owner(mut c, j, 0); c.loc_own_e[j] = -1; c.loc_prov[j] = 0; c.loc_flags[j] = c.loc_flags[j] & ~LF_ALIAS }
        }
        if what == 0 && own >= 0 && g_n_kind[own] == NK_CLOSURE && g_n_kind[place] == NK_PATH && (c.loc_flags[j] & LF_MOVED) == 0 && g_n_i2[own] == 0 &&
            chk_type_owns(mut c, c.loc_ty[idx], c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx]) && chk_captures(c, own, c.loc_uid[idx])
        {
            // The closure has the value that `place` had when it was made, and that is gone
            let again = c.loop_nloc.len() > 0 && j < c.loop_nloc[c.loop_nloc.len() - 1]
            let from = if again { chk_loop_from(c, g_n_start[place]) } else { g_n_end[val] }
            if find_last_use_after(c.cur_fn_body, c.loc_sym[j], from) > 0 {
                c.loc_flags[j] = c.loc_flags[j] | LF_MOVED
                if again {
                    c.mv_log.push(c.loc_uid[j])
                    c.mv_log.push(g_n_start[place])
                    c.mv_log.push(g_n_end[place])
                }
            }
        }
        if j != idx && own >= 0 && (c.loc_sym[j] != 0 || what != 2 || c.loc_const[j] != 0) && (c.loc_flags[j] & (LF_MOVED | LF_REF)) == 0 && (g_n_kind[own] != NK_PATH || c.loc_own_for[j] >= 0) && chk_owner_of(c, j) == idx + 1 &&
            (c.loc_flags[j] & (LF_ALIAS | LF_BORROWED | LF_VIEW)) != 0 && (what < 2 || (what == 3) == ((c.loc_flags[j] & LF_VIEW) != 0))
        {
            if str.len(key) == 0 { key = place_proj_key(place) }
            let jkey = place_proj_key(own)
            if what == 0 && jkey == key && g_n_kind[own] == NK_FIELD_ACCESS && c.loc_own_for[j] < 0 && !chk_in_container(own) {
                // `let old = w.f; w.f = new`: the old value is now only `old`'s
                c.loc_flags[j] = c.loc_flags[j] & ~(LF_ALIAS | LF_BORROWED | LF_STALE)
                c.loc_prov[j] = 0
                chk_set_owner(mut c, j, 0)
                c.out_cl.push(own)
                c.out_cl.push(CL_OLD)
            } else if jkey == key || str.starts_with(jkey, str.concat(key, ".")) {
                let view = (c.loc_flags[j] & LF_VIEW) != 0
                var hit = c.loc_own_for[j] >= 0
                var b = own
                while b >= 0 && (g_n_kind[b] == NK_FIELD_ACCESS || g_n_kind[b] == NK_INDEX) && !hit {
                    if g_n_kind[b] == NK_INDEX { hit = true }
                    else if what < 2 && str.len(place_proj_key(b)) > str.len(key) { hit = true }
                    b = g_n_i0[b]
                }
                // Written back where it is
                if hit && view && val >= 0 && g_n_kind[val] == NK_PATH && g_n_sym0[val] == c.loc_sym[j] { hit = false }
                if hit && what == 1 {
                    chk_mark_stale(mut c, j, call, place, 0, place)
                } else if hit && view && (c.loc_flags[j] & LF_MUT) == 0 {
                    c.out_copy.push(if c.loc_own_for[j] >= 0 { c.loc_own_for[j] } else { own })
                    c.loc_flags[j] = c.loc_flags[j] & ~(LF_VIEW | LF_STALE)
                } else if hit {
                    c.loc_flags[j] = c.loc_flags[j] | LF_MOVED
                    if !view { chk_mark_sharers(mut c, j, true, "") }
                }
            }
        }
        j += 1
    }
}

// Local `idx` is used at `use_e` after calls that may have replaced what it names. Whether one of them does
// is only known once every function has been checked.
fn chk_stale_use(mut c: ChkCtx, idx: i64, use_e: i64, from: i64, again: i64) {
    var i: i64 = 0
    while i < c.st_uid.len() {
        if c.st_uid[i] == c.loc_uid[idx] && again == 0 && !chk_leads_to(c, g_n_start[c.st_call[i]], g_n_start[use_e]) { i += 1; continue }
        if c.st_uid[i] == c.loc_uid[idx] && c.st_arg[i] == ST_STATIC && c.st_ty[i] < 0 {
            for j in 0..c.stat_n {
                if (c.loc_stat[idx] & (1 << j)) == 0 || g_n_start[c.st_call[i]] < from { continue }
                c.out_sg.push(use_e)
                c.out_sg.push(c.st_call[i])
                c.out_sg.push(-1)
                c.out_sg.push(SG_DEEP | (if again != 0 { SG_AGAIN } else { 0 }) | (if (c.loc_flags[idx] & LF_REF) != 0 { SG_VIEW } else { 0 }))
                c.out_sg.push(-1 - c.loc_sym[j])
            }
            i += 1
            continue
        }
        if c.st_uid[i] == c.loc_uid[idx] && c.st_arg[i] == ST_STATIC {
            if g_n_start[c.st_call[i]] >= from {
                let fl: i64 = c.loc_flags[idx]
                let item = c.loc_own_for[idx] >= 0 && (c.loc_sym[idx] != 0 || c.loc_const[idx] != 0)
                var top = idx
                while chk_owner_of(c, top) - 1 >= c.stat_n { top = chk_owner_of(c, top) - 1 }
                let dup = (fl & LF_VIEW) != 0 && (fl & LF_MUT) == 0 && top == idx
                c.out_sg.push(if dup && item { c.loc_own_for[idx] } else { use_e })
                c.out_sg.push(c.st_call[i])
                c.out_sg.push(c.loc_own_e[top])
                c.out_sg.push((if again != 0 { SG_AGAIN } else { 0 }) | (if item || top != idx { SG_ITEM } else { 0 }) | (if (fl & LF_VIEW) != 0 { SG_VIEW } else { 0 }) | (if dup { SG_COPY } else { 0 }))
                c.out_sg.push(-1 - c.loc_sym[c.st_ty[i]])
            }
            i += 1
            continue
        }
        if c.st_uid[i] == c.loc_uid[idx] && g_n_start[c.st_call[i]] >= from && c.st_arg[i] < 0 {
            // A part that some function picked. The answer does not depend on the use, so one is enough.
            let p: i64 = -1 - c.st_arg[i]
            c.out_gone.push(use_e)
            c.out_gone.push(c.st_call[i])
            c.out_gone.push(c.pt_n[p])
            c.out_gone.push(c.pt_en[p])
            c.out_gone.push(again | GONE_PART)
            c.out_gone.push(if c.pt_n[p] == PART_AT { c.st_place[i] } else { c.st_ty[i] })
            c.st_uid[i] = -1
        } else if c.st_uid[i] == c.loc_uid[idx] && g_n_start[c.st_call[i]] >= from {
            c.out_gone.push(use_e)
            c.out_gone.push(c.st_call[i])
            c.out_gone.push(c.st_arg[i])
            c.out_gone.push(c.loc_own_e[idx])
            let fl: i64 = c.loc_flags[idx]
            c.out_gone.push(again | (if c.loc_own_for[idx] >= 0 && (c.loc_sym[idx] != 0 || c.loc_const[idx] != 0) { GONE_ITEM } else { 0 }) |
                (if (fl & LF_VIEW) == 0 { 0 } else if (fl & LF_MUT) == 0 { GONE_VIEW | GONE_COPY } else { GONE_VIEW }))
            c.out_gone.push(c.loc_own_for[idx])
        }
        i += 1
    }
}

// Whether an argument of `call` other than `place` names what `place` is in
fn chk_named_again(call: i64, place: i64) -> bool {
    let sym = root_place_sym(place)
    if g_n_i0[call] >= 0 && g_n_i0[call] != place && find_last_use_after(g_n_i0[call], sym, 0) > 0 { return true }
    for i in 0..ast_clen(call) {
        let a = g_n_i0[ast_child(call, i)]
        if a >= 0 && a != place && find_last_use_after(a, sym, 0) > 0 { return true }
    }
    false
}

// `f(mut x, x.y)`: the function may not change `x` and get a part of it at the same time
fn chk_mut_and_moved(mut c: ChkCtx, place: i64, call: i64) {
    let idx = loc_find_sym(mut c, root_place_sym(place))
    if idx < 0 || g_mod_is_rt[c.cur_mod] != 0 { return }
    if (c.loc_flags[idx] & LF_MOVED) != 0 && c.diag_n == 0 && chk_named_again(call, place) {
        c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, c.loc_sym[idx]), "` is passed to be changed, and given away by another argument")), g_n_start[place], g_n_end[place], "take the value out before the call")
        return
    }
    var i: i64 = 0
    while i < c.hole_loc.len() {
        if c.hole_loc[i] == idx && c.hole_st[i] >= g_n_start[call] && c.hole_en[i] <= g_n_end[call] {
            c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, c.loc_sym[idx]), "` is passed to be changed, while this gives a part of it away")), c.hole_st[i], c.hole_en[i], "take the part out before the call")
            return
        }
        i += 1
    }
}

// `call` may change `place`
fn chk_view_changed(mut c: ChkCtx, place: i64, call: i64) {
    let i = loc_find_sym(mut c, root_place_sym(place))
    if i >= 0 && c.loc_ty[i] == TY_NAMED && c.loc_tnode[i] >= 1 { chk_ev_local(mut c, EV_MUT, i, call) }
}

fn chk_after_call(mut c: ChkCtx, e: i64) {
    let what: i64 = c.call_mut_self
    if g_stat_use.len() > 0 && g_mod_is_rt[c.cur_mod] == 0 {
        if what != 0 && g_n_i0[e] >= 0 { chk_static_write(mut c, g_n_i0[e], if what == 1 { RW_ALL } else if what == 2 { RW_DROP } else { RW_ADD }) }
        for i in 0..ast_clen(e) { let a = ast_child(e, i); if g_n_i1[a] == PM_MUT && g_n_i0[a] >= 0 { chk_static_write(mut c, g_n_i0[a], RW_ALL) } }
        chk_static_call(mut c, e)
    }
    if what == 1 && g_n_i0[e] >= 0 { chk_view_changed(mut c, g_n_i0[e], e) }
    if what != 0 && g_n_i0[e] >= 0 { chk_mut_and_moved(mut c, g_n_i0[e], e); chk_replaced(mut c, g_n_i0[e], what, e, -1); chk_parts_replaced(mut c, g_n_i0[e], what, e, if what == 1 { chk_place_tnode(mut c, g_n_i0[e]) } else { chk_recv_elem(mut c, g_n_i0[e]) }, 0) }
    var i: i64 = 0
    while i < ast_clen(e) {
        let a = ast_child(e, i)
        if g_n_i1[a] == PM_MUT && g_n_i0[a] >= 0 { chk_view_changed(mut c, g_n_i0[a], e) }
        if g_n_i1[a] == PM_MUT && g_n_i0[a] >= 0 { chk_mut_and_moved(mut c, g_n_i0[a], e); chk_replaced(mut c, g_n_i0[a], 1, e, -1); chk_parts_replaced(mut c, g_n_i0[a], 1, e, chk_place_tnode(mut c, g_n_i0[a]), 0) }
        i += 1
    }
}

// Whether block `e`, which is not in a loop, ends with leaving the function
fn chk_leaves_fn(e: i64) -> bool {
    let n = ast_clen(e)
    var x: i64 = if g_n_i0[e] >= 0 { g_n_i0[e] } else if n > 0 { ast_child(e, n - 1) } else { -1 }
    if x >= 0 && g_n_kind[x] == NK_STMT_EXPR { x = g_n_i0[x] }
    x >= 0 && (g_n_kind[x] == NK_RETURN || g_n_kind[x] == NK_THROW)
}

// Whether the code at `at` runs before `use_at` on some path
fn chk_leads_to(c: ChkCtx, at: i64, use_at: i64) -> bool {
    for i in 0..c.left.len() / 2 { if at >= c.left[i * 2] && at < c.left[i * 2 + 1] && use_at >= c.left[i * 2 + 1] { return false } }
    true
}

// Leaves the type node of `e` in `last_field_ty` when it is known, not that of something inside `e`
fn check_expr_typed(mut c: ChkCtx, e: i64, discarded: bool) -> i64 {
    let saved_mut = c.call_mut_self
    c.call_mut_self = 0
    let saved_acc = c.view_acc
    c.view_acc = 0
    var ty = check_expr_inner(mut c, e, discarded)
    let saved_div = c.last_diverges
    let k: i64 = if e >= 0 { g_n_kind[e] } else { -1 }
    if k == NK_STRUCT_LIT && c.view_acc != 0 && c.last_tnode >= 1 { c.out_view.push(c.last_tnode - 1); c.out_view.push(e) }
    c.last_view = if k == NK_STRUCT_LIT || k == NK_TUPLE || chk_is_branching(e) { c.view_acc } else { 0 }
    c.view_acc = saved_acc | c.last_view
    if k == NK_CALL || k == NK_METHOD_CALL {
        c.last_field_ty = c.last_call_ty
        if c.last_field_ty < 0 && k == NK_CALL && g_n_kind[g_n_i0[e]] == NK_PATH {
            // A call of a local closure gives what its body does
            let f = loc_find_sym(mut c, g_n_sym0[g_n_i0[e]])
            var ret: i64 = -1
            if f >= 0 && c.loc_own_e[f] >= 0 && g_n_kind[c.loc_own_e[f]] == NK_CLOSURE { ret = c.cl_ty.get_or(c.loc_own_e[f], -1) }
            else if f >= 0 && c.loc_ty_node[f] >= 0 && g_n_kind[c.loc_ty_node[f]] == NK_TY_FN { ret = g_n_i0[c.loc_ty_node[f]] }
            if ret >= 0 && g_n_kind[ret] != NK_TY_REF && chk_type_node_owns(mut c, ret) {
                c.last_field_ty = ret
                if ty == TY_ANY {
                    ty = chk_ty_from_type_node(mut c, ret)
                    c.last_tn = chk_tname_from_type_node(mut c, ret)
                    c.last_tnode = chk_tnode_from_type_node(mut c, ret)
                    c.last_tup = chk_tup_from_type_node(mut c, ret)
                }
            }
        }
        c.last_call_ty = -1
        if g_rp_a[e] > 0 && g_mono_inst.contains(g_rp_a[e] - 1) { c.out_clone.push(c.cur_fn_node); c.out_clone.push(e); c.out_clone.push(g_rp_a[e] - 1); c.out_clone.push(0) }
        chk_call_parts(mut c, e, ty)
        for i in 0..ast_clen(e) {
            let a: i64 = g_n_i0[ast_child(e, i)]
            if a >= 0 && (g_n_kind[a] == NK_STRUCT_LIT || chk_is_branching(a)) && g_n_i1[ast_child(e, i)] != PM_TAKE && g_rp_a[e] > 0 { let _ = chk_mark_view(mut c, a) }
        }
        if g_rp_a[e] > 0 && g_n_kind[g_rp_a[e] - 1] == NK_FN {
            for i in 0..ast_clen(e) {
                let a: i64 = g_n_i0[ast_child(e, i)]
                if a >= 0 && (g_n_kind[a] == NK_CLOSURE || g_n_kind[a] == NK_PATH) && g_n_sym0[ast_child(e, i)] == 0 { c.out_fa.push(a); c.out_fa.push(g_rp_a[e] - 1); c.out_fa.push(ast_clen(e) - i) }
            }
        }
        chk_after_call(mut c, e)
    } else if k == NK_CLOSURE {
        c.last_field_ty = -1
        c.out_fu.push(e)
        c.out_fu.push(e)
    } else if k == NK_BLOCK || k == NK_IF || k == NK_MATCH {
        c.last_field_ty = c.blk_fty
    } else if k == NK_ARRAY_LIT || k == NK_TUPLE {
        c.last_field_ty = chk_lit_ty(e)
        chk_lit_full(mut c, e, c.last_tup)
        if k == NK_ARRAY_LIT && c.last_field_ty >= 0 { c.last_tn = SYM_VEC; c.last_tnode = 0 - SYM_VEC - 100 }
    } else if k == NK_STRUCT_LIT {
        c.last_field_ty = if c.last_tnode >= 1 { g_lit_ty.get_or(c.last_tnode - 1, -1) } else { -1 }
    } else if k != NK_PATH && k != NK_FIELD_ACCESS && k != NK_INDEX && !(k == NK_UNARY && (g_n_i0[e] == UOP_TAKE || g_n_i0[e] == UOP_MUT)) {
        c.last_field_ty = -1
    }
    c.call_mut_self = saved_mut
    if c.last_field_ty >= 0 && ast_clen(c.last_field_ty) > 0 { c.val_ty.insert(e, c.last_field_ty) }
    else if k == NK_PATH && c.last_tup > 0 {
        let i = loc_find_sym(mut c, g_n_sym0[e])
        let t = if i >= 0 { c.loc_full.get_or(c.loc_uid[i], -1) } else { -1 }
        if t >= 0 { c.val_ty.insert(e, t) }
    } else if k == NK_PATH && c.last_tn == SYM_VEC {
        let i = loc_find_sym(mut c, g_n_sym0[e])
        if i >= 0 && c.loc_velem[i] != TY_ANY { c.val_el.insert(e, c.loc_velem_tnode[i] * 16 + c.loc_velem[i]) }
    }
    c.last_diverges = saved_div
    ty
}

fn check_expr(mut c: ChkCtx, e: i64, discarded: bool) -> i64 {
    if c.checking_tail == 0 && c.in_ret_pos == 0 { return check_expr_typed(mut c, e, discarded) }
    let k: i64 = if e >= 0 { g_n_kind[e] } else { 0 }
    if k == NK_BLOCK || k == NK_IF || k == NK_MATCH {
        let ty = check_expr_inner(mut c, e, discarded)
        c.last_field_ty = c.blk_fty
        return ty
    }
    let was_tail = c.checking_tail
    let was_ret = c.in_ret_pos
    c.checking_tail = 0
    c.in_ret_pos = 0
    let ty = check_expr_typed(mut c, e, discarded)
    let div = c.last_diverges
    if e >= 0 && div == 0 {
        if was_ret != 0 && c.cur_fn_ret_is_ref == 0 && c.cur_fn_ret_has_prov == 0 && c.cur_fn_is_generic_tmpl == 0 { chk_returned(mut c, e, ty) }
        if was_ret != 0 && c.cur_fn_ret_is_ref == 0 && c.cur_fn_ret_has_prov != 0 && c.cur_fn_is_generic_tmpl == 0 && g_mod_is_rt[c.cur_mod] == 0 { chk_returned_view(mut c, e, ty) }
        if was_ret != 0 && c.cur_fn_ret_is_ref != 0 {
            c.last_prov = chk_arg_borrow_origin(mut c, e, c.last_prov)
            if c.cur_fn_ret_is_mut_ref != 0 && c.last_is_mut == 0 {
                let rs = root_place_sym(e)
                let ridx = if rs > 0 { loc_find_sym(mut c, rs) } else { -1 }
                if ridx >= 0 && (c.loc_flags[ridx] & LF_MUT) == 0 {
                    c_diag_error(mut c, 
                        "cannot_mutate_ref",
                        str.concat("cannot return immutable binding `", str.concat(c_sym_str(c, rs), "` as `ref mut`")),
                        g_n_start[e], g_n_end[e],
                        "declare the source `mut` or return an immutable `ref`"
                    )
                    c.last_is_mut = 1
                }
            }
        }
        if was_tail != 0 {
            if c.cur_fn_ret_refine >= 0 {
                chk_check_refinement(mut c, c.cur_fn_ret_refine, e, c.cur_fn_node, "return value: ")
            }
            if c.cur_fn_has_ens != 0 {
                chk_check_fn_ensures(mut c, e, g_n_start[e], g_n_end[e])
            }
        }
    }
    c.last_diverges = div
    ty
}

// ---------------------------------------------------------------------------
// "Did you mean" suggestions for unresolved names (undefined_name,
// undefined_function, undefined_method, unknown_field, unknown_module_item,
// unknown_variant)
// ---------------------------------------------------------------------------

const MEM_KIND_FIELDS: i64   = 1
const MEM_KIND_METHODS: i64  = 2
const MEM_KIND_VARIANTS: i64 = 3

fn chk_push_cand(mut out: StrVec, nm: str) {
    if str.len(nm) > 0 && !str.starts_with(nm, "__") {
        out.push(nm)
    }
}

fn chk_item_decl_kind(k: i64) -> bool {
    k == NK_FN || k == NK_STRUCT || k == NK_ENUM || k == NK_TYPE_ALIAS ||
    k == NK_CONST || k == NK_STATIC || k == NK_EFFECT || k == NK_TRAIT || k == NK_HANDLER
}

fn chk_push_enum_variants(c: ChkCtx, en: i64, payload_only: bool, mut out: StrVec) {
    if en < 0 || g_n_kind[en] != NK_ENUM { return }
    let n = ast_clen(en)
    var i: i64 = 0
    while i < n {
        let v = ast_child(en, i)
        i += 1
        if g_n_kind[v] == NK_VARIANT {
            if payload_only && g_n_i0[v] <= 0 { continue }
            let s: i64 = g_n_sym0[v]
            if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
        }
    }
}

fn chk_push_mod_callables(c: ChkCtx, tmod: i64, pub_only: bool, mut out: StrVec) {
    if tmod < 0 || tmod >= g_mod_count { return }
    let root: i64 = g_mod_root[tmod]
    if root < 0 { return }
    let cnt = ast_clen(root)
    var i: i64 = 0
    while i < cnt {
        let it = ast_child(root, i)
        i += 1
        let k: i64 = g_n_kind[it]
        if k == NK_FN && (!pub_only || mod_item_is_pub(it) != 0) {
            let s: i64 = g_n_sym0[it]
            if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
        } else if (k == NK_CONST || k == NK_STATIC) && (!pub_only || mod_item_is_pub(it) != 0) {
            let s: i64 = g_n_sym0[it]
            if s > 0 {
                let gk = (tmod << 32) | (s & 0xFFFFFFFF)
                if g_global_ty.get_or(gk, TY_ANY) == TY_FN {
                    chk_push_cand(mut out, c_sym_str(c, s))
                }
            }
        } else if k == NK_ENUM && (!pub_only || mod_item_is_pub(it) != 0) {
            chk_push_enum_variants(c, it, true, mut out)
        } else if k == NK_EXTERN {
            let fn_cnt = ast_clen(it)
            var fi: i64 = 0
            while fi < fn_cnt {
                let ef = ast_child(it, fi)
                fi += 1
                if g_n_kind[ef] == NK_FN && (!pub_only || mod_item_is_pub(ef) != 0) {
                    let s: i64 = g_n_sym0[ef]
                    if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                }
            }
        }
    }
}

fn chk_use_sym_cand(c: ChkCtx, cur_mod: i64, tmod: i64, orig_name: str, local_name: str, callables_only: bool, mut out: StrVec) {
    if str.len(orig_name) == 0 || str.len(local_name) == 0 { return }
    let res = mod_resolve_member_str_pure(tmod, orig_name)
    if res.nid < 0 { return }
    if tmod != cur_mod && res.rpub == 0 { return }
    if callables_only {
        let rk: i64 = g_n_kind[res.nid]
        if rk == NK_FN {
            chk_push_cand(mut out, local_name)
        } else if rk == NK_CONST || rk == NK_STATIC {
            let gk = (tmod << 32) | (res.rsym & 0xFFFFFFFF)
            if g_global_ty.get_or(gk, TY_ANY) == TY_FN {
                chk_push_cand(mut out, local_name)
            }
        } else if rk == NK_ENUM {
            chk_push_enum_variants(c, res.nid, true, mut out)
        }
    } else {
        chk_push_cand(mut out, local_name)
        if g_n_kind[res.nid] == NK_ENUM {
            chk_push_enum_variants(c, res.nid, false, mut out)
        }
    }
}

/// Names a resolved `use` item makes visible without a qualifier.
/// Unresolved modules, missing items and inaccessible private items are skipped.
fn chk_use_names(c: ChkCtx, cur_mod: i64, it: i64, callables_only: bool, mut out: StrVec) {
    let tmod: i64 = g_n_i1[it]
    if tmod < 0 || tmod >= g_mod_count { return }
    let uk: i64 = g_n_i0[it]
    if uk == USE_MODULE {
        if callables_only { return }
        let al: i64 = g_n_sym1[it]
        if al > 0 {
            if mod_resolve_alias_sym(cur_mod, al) >= 0 {
                chk_push_cand(mut out, c_sym_str(c, al))
            }
            return
        }
        let p = ast_str0(it)
        let dot = str.rfind(p, ".")
        if dot >= 0 && dot + 1 < str.len(p) {
            let seg = str.slice(p, dot + 1, str.len(p))
            if mod_resolve_alias(cur_mod, seg) >= 0 { chk_push_cand(mut out, seg) }
        } else if str.len(p) > 0 && mod_resolve_alias(cur_mod, p) >= 0 {
            chk_push_cand(mut out, p)
        }
    } else if uk == USE_SYMBOL {
        let spec = c_sym_str(c, g_n_sym1[it])
        let eq = str.find(spec, "=")
        if eq >= 0 {
            if eq == 0 || eq + 1 >= str.len(spec) { return }
            let orig_name = str.slice(spec, 0, eq)
            let local_name = str.slice(spec, eq + 1, str.len(spec))
            chk_use_sym_cand(c, cur_mod, tmod, orig_name, local_name, callables_only, mut out)
        } else if str.len(spec) > 0 {
            chk_use_sym_cand(c, cur_mod, tmod, spec, spec, callables_only, mut out)
        }
    } else if uk == USE_GLOB {
        if callables_only {
            chk_push_mod_callables(c, tmod, tmod != cur_mod, mut out)
        } else {
            ast_mod_item_names(tmod, tmod != cur_mod, mut out)
            let troot: i64 = g_mod_root[tmod]
            if troot >= 0 {
                let tn = ast_clen(troot)
                var j: i64 = 0
                while j < tn {
                    let tit = ast_child(troot, j)
                    j += 1
                    if g_n_kind[tit] == NK_ENUM && (tmod == cur_mod || mod_item_is_pub(tit) != 0) {
                        chk_push_enum_variants(c, tit, false, mut out)
                    }
                }
            }
        }
    }
}

/// Names visible without a qualifier at the current point of `cur_mod`:
/// locals in scope, module-level declarations, names brought in by resolved
/// `use` imports, and the ambient prelude names. When `callables_only` is true,
/// only callable locals, functions, payload enum variants and callable builtins
/// are collected. Internal `__*` names are always skipped.
fn chk_scope_names(c: ChkCtx, cur_mod: i64, callables_only: bool, mut out: StrVec) {
    var i: i64 = 0
    while i < c.loc_sym.len() {
        let s: i64 = c.loc_sym[i]
        if s > 0 && (!callables_only || c.loc_ty[i] == TY_FN) {
            chk_push_cand(mut out, c_sym_str(c, s))
        }
        i += 1
    }
    let root: i64 = g_mod_root[cur_mod]
    if root >= 0 {
        let cnt = ast_clen(root)
        i = 0
        while i < cnt {
            let it = ast_child(root, i)
            i += 1
            let k: i64 = g_n_kind[it]
            if callables_only {
                if k == NK_FN {
                    let s: i64 = g_n_sym0[it]
                    if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                } else if k == NK_CONST || k == NK_STATIC {
                    let s: i64 = g_n_sym0[it]
                    if s > 0 {
                        let gk = (cur_mod << 32) | (s & 0xFFFFFFFF)
                        if g_global_ty.get_or(gk, TY_ANY) == TY_FN {
                            chk_push_cand(mut out, c_sym_str(c, s))
                        }
                    }
                } else if k == NK_ENUM {
                    chk_push_enum_variants(c, it, true, mut out)
                } else if k == NK_EXTERN {
                    let fn_cnt = ast_clen(it)
                    var fi: i64 = 0
                    while fi < fn_cnt {
                        let ef = ast_child(it, fi)
                        fi += 1
                        if g_n_kind[ef] == NK_FN {
                            let s: i64 = g_n_sym0[ef]
                            if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                        }
                    }
                } else if k == NK_USE {
                    chk_use_names(c, cur_mod, it, true, mut out)
                }
            } else {
                if chk_item_decl_kind(k) {
                    let s: i64 = g_n_sym0[it]
                    if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                    if k == NK_ENUM { chk_push_enum_variants(c, it, false, mut out) }
                } else if k == NK_EXTERN {
                    let fn_cnt = ast_clen(it)
                    var fi: i64 = 0
                    while fi < fn_cnt {
                        let ef = ast_child(it, fi)
                        fi += 1
                        if g_n_kind[ef] == NK_FN {
                            let s: i64 = g_n_sym0[ef]
                            if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                        }
                    }
                } else if k == NK_USE {
                    chk_use_names(c, cur_mod, it, false, mut out)
                }
            }
        }
    }
    if callables_only {
        out.push("println"); out.push("print"); out.push("eprintln"); out.push("eprint")
        out.push("sizeof"); out.push("alignof")
    } else {
        out.push("Vec"); out.push("Bytes"); out.push("StrVec"); out.push("StringBuilder"); out.push("Arena")
        out.push("println"); out.push("print"); out.push("eprintln"); out.push("eprint")
        out.push("Clock"); out.push("task"); out.push("sim")
    }
}

fn chk_field_is_fn_type(def_mod: i64, fnode: i64) -> bool {
    var fty: i64 = g_n_i0[fnode]
    var depth: i64 = 0
    while fty >= 0 && depth < 8 {
        let fk: i64 = g_n_kind[fty]
        if fk == NK_TY_FN { return true }
        if fk == NK_TY_REF {
            fty = g_n_i1[fty]
            depth += 1
            continue
        }
        if fk == NK_TY_PATH && g_n_sym0[fty] == g_n_sym1[fty] && def_mod >= 0 && def_mod < g_mod_count {
            let res = mod_resolve_local_pure(def_mod, g_n_sym1[fty])
            if res.nid >= 0 && g_n_kind[res.nid] == NK_TYPE_ALIAS {
                fty = g_n_i0[res.nid]
                depth += 1
                continue
            }
        }
        return false
    }
    false
}

/// Member names of type/variant node `def` filtered strictly by `mem_kind`
/// (`MEM_KIND_FIELDS`, `MEM_KIND_METHODS`, or `MEM_KIND_VARIANTS`), honoring
/// cross-module visibility and excluding internal `__*` names.
fn chk_type_member_names(c: ChkCtx, def: i64, mem_kind: i64, mut out: StrVec) {
    if def < 0 { return }
    let dk: i64 = g_n_kind[def]
    let mid: i64 = g_n_mod[def]
    let cross_mod = mid != c.cur_mod
    if mem_kind == MEM_KIND_FIELDS {
        if dk == NK_STRUCT || dk == NK_VARIANT {
            let n = ast_clen(def)
            var i: i64 = 0
            while i < n {
                let f = ast_child(def, i)
                i += 1
                if g_n_kind[f] == NK_FIELD {
                    if dk == NK_STRUCT && cross_mod && g_n_i1[f] != FIELD_PUB { continue }
                    let s: i64 = g_n_sym0[f]
                    if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                }
            }
        }
        return
    }
    if mem_kind == MEM_KIND_VARIANTS {
        chk_push_enum_variants(c, def, false, mut out)
        return
    }
    if mem_kind == MEM_KIND_METHODS {
        if dk == NK_STRUCT {
            let n = ast_clen(def)
            var i: i64 = 0
            while i < n {
                let f = ast_child(def, i)
                i += 1
                if g_n_kind[f] == NK_FIELD {
                    if cross_mod && g_n_i1[f] == FIELD_PRIV { continue }
                    if !chk_field_is_fn_type(mid, f) { continue }
                    let s: i64 = g_n_sym0[f]
                    if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                }
            }
        }
        if mid < 0 || mid >= g_mod_count { return }
        let root: i64 = g_mod_root[mid]
        if root < 0 { return }
        let tsym: i64 = g_n_sym0[def]
        let is_gmeta = g_mod_from_gmeta[mid] != 0
        let kern = ast_clen(root)
        var i: i64 = 0
        while i < kern {
            let it = ast_child(root, i)
            i += 1
            if g_n_kind[it] == NK_IMPL && g_n_sym0[it] == tsym {
                let is_trait_impl = !is_gmeta && g_n_sym1[it] > 0
                let mn = ast_clen(it)
                var j: i64 = 0
                while j < mn {
                    let mf = ast_child(it, j)
                    j += 1
                    if g_n_kind[mf] != NK_FN { continue }
                    if cross_mod && !is_trait_impl && mod_item_is_pub(mf) == 0 { continue }
                    let s: i64 = g_n_sym0[mf]
                    if s > 0 { chk_push_cand(mut out, c_sym_str(c, s)) }
                }
            }
        }
    }
}

fn chk_suggest_scope(c: ChkCtx, name: str, fallback: str) -> str {
    let n = str.len(name)
    if n < 3 || n > 64 { return str.slice(fallback, 0, str.len(fallback)) }
    var cands = StrVec.with_capacity(64)
    chk_scope_names(c, c.cur_mod, false, mut cands)
    name_suggest_help(name, cands, fallback)
}

fn chk_suggest_callable(c: ChkCtx, name: str, fallback: str) -> str {
    let n = str.len(name)
    if n < 3 || n > 64 { return str.slice(fallback, 0, str.len(fallback)) }
    var cands = StrVec.with_capacity(64)
    chk_scope_names(c, c.cur_mod, true, mut cands)
    name_suggest_help(name, cands, fallback)
}

fn chk_suggest_mod_member(c: ChkCtx, tmod: i64, name: str) -> str {
    let n = str.len(name)
    if n < 3 || n > 64 { return "" }
    var cands = StrVec.with_capacity(64)
    ast_mod_item_names(tmod, tmod != c.cur_mod, mut cands)
    name_suggest_help(name, cands, "")
}

fn chk_suggest_mod_type(c: ChkCtx, tmod: i64, name: str) -> str {
    let n = str.len(name)
    if n < 3 || n > 64 { return "" }
    var cands = StrVec.with_capacity(32)
    ast_mod_type_names(tmod, tmod != c.cur_mod, mut cands)
    name_suggest_help(name, cands, "")
}

fn chk_suggest_type_member(c: ChkCtx, def: i64, name: str, mem_kind: i64) -> str {
    let n = str.len(name)
    if n < 3 || n > 64 { return "" }
    var cands = StrVec.with_capacity(32)
    chk_type_member_names(c, def, mem_kind, mut cands)
    name_suggest_help(name, cands, "")
}

fn check_expr_inner(mut c: ChkCtx, e: i64, discarded: bool) -> i64 {
    c.last_tn = 0
    c.last_tnode = 0
    c.last_tup = 0
    c.last_ity = 0
    c.last_field_ty = -1
    c.last_fn_node = -1
    c.last_prov = 0
    c.last_arena = 0
    c.last_is_ref_val = 0
    c.last_is_mut = 0
    c.last_diverges = 0
    if e < 0 { return TY_ANY }
    let k: i64 = g_n_kind[e]

    // Fast literal returns (no recursion, no allocations!)
    if k == NK_LIT_INT {
        let sf: i64 = g_n_sym1[e]
        if sf > 0 {
            let sity = chk_ity_from_sym(sf)
            if sity != ITY_NONE {
                chk_check_int_lit_range_ity(mut c, sity, e, g_n_start[e], g_n_end[e])
                c.last_ity = sity
            }
        }
        return TY_INT
    }
    if k == NK_LIT_CHAR || k == NK_LIT_BYTE { return TY_INT }
    if k == NK_LIT_STR || k == NK_LIT_CSTR { return TY_STR }
    if k == NK_LIT_BOOL { return TY_BOOL }
    if k == NK_LIT_FLOAT { return TY_FLOAT }
    if k == NK_LIT_BSTR || k == NK_LIT_BYTES {
        c.last_tn = SYM_BYTES
        c.last_tnode = 0 - SYM_BYTES - 100
        return TY_NAMED
    }

    if k == NK_PATH {
        let nsym: i64 = g_n_sym0[e]
        let idx = loc_find_sym(mut c, nsym)
        g_rp_a[e] = if idx >= 0 { c.loc_uid[idx] } else { -1 }
        let called = c.as_callee != 0
        c.as_callee = 0
        if idx >= 0 {
            let fl: i64 = c.loc_flags[idx]
            if c.loc_prov[idx] != 0 && c.pt_uid.len() > 0 {
                for i in 0..c.pt_uid.len() { if c.pt_uid[i] == c.loc_uid[idx] { chk_part(mut c, c.pt_n[i], c.pt_en[i]) } }
            }
            if idx < c.closure_loc_base { c.cap_log.push(c.loc_uid[idx]); c.cap_log.push(g_n_start[e]) }
            if c.loc_ty[idx] == TY_FN && c.loc_own_e[idx] >= 0 && g_n_kind[c.loc_own_e[idx]] == NK_CLOSURE && (!called || idx < c.closure_loc_base) {
                c.out_fu.push(c.loc_own_e[idx])
                c.out_fu.push(if idx < c.closure_loc_base { -1 } else { e })
            } else if c.loc_ty[idx] == TY_FN && c.loc_pat[idx] >= 0 && g_n_kind[c.loc_pat[idx]] == NK_PARAM && (!called || idx < c.closure_loc_base) {
                c.out_fu.push(c.loc_pat[idx])
                c.out_fu.push(if idx < c.closure_loc_base { -1 } else { e })
            }
            if (fl & LF_MOVED) != 0 {
                let own: i64 = c.loc_own_e[idx]
                if c.loc_stat[idx] != 0 && own < 0 {
                    c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, nsym), "` may be gone: it is or has a part of a static that was replaced since")), g_n_start[e], g_n_end[e], "use it before the change, or clone it")
                } else if own >= 0 && c.loc_pat[idx] >= 0 && g_n_kind[own] == NK_PATH && (c.loc_own[idx] == 0 || (c.loc_flags[c.loc_own[idx] - 1] & LF_MOVED) == 0) {
                    c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, nsym), str.concat("` may be gone: it was matched from `", str.concat(c_sym_str(c, g_n_sym0[own]), "`, which a call could have given another value since")))), g_n_start[e], g_n_end[e], "use it before the call, or clone it")
                } else if (fl & (LF_ALIAS | LF_VIEW)) != 0 && own >= 0 && (g_n_kind[own] != NK_PATH || c.loc_own_for[idx] >= 0 || c.loc_own[idx] <= c.stat_n) && c.loc_own[idx] > 0 && (c.loc_flags[c.loc_own[idx] - 1] & LF_MOVED) == 0 {
                    c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, nsym), str.concat("` may be gone: it names a part of `", str.concat(c_sym_str(c, c.loc_sym[c.loc_own[idx] - 1]), "` that could have been replaced since")))), g_n_start[e], g_n_end[e], "use it before the change, take it out first (`take x.field`, `.pop()`, `.remove(i)`), or clone it")
                } else if c.loc_prov[idx] != 0 && own < 0 && chk_part_of_live(mut c, idx) {
                    c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, nsym), "` may be gone: it is or has a part of something that was replaced since")), g_n_start[e], g_n_end[e], "use it before the change, or clone it")
                } else if own >= 0 && g_n_kind[own] == NK_CLOSURE && (fl & LF_ONCE_FN) == 0 {
                    c_diag_error(mut c, "use_after_move", str.concat("`", str.concat(c_sym_str(c, nsym), "` can no longer be called: it reads a local that was moved or given a new value since")), g_n_start[e], g_n_end[e], "call it before that, or write the closure again after it")
                } else { c_diag_error(mut c, "use_after_move", str.concat("use of moved value `", str.concat(c_sym_str(c, nsym), "`")), g_n_start[e], g_n_end[e], "") }
            }
            if (fl & (LF_STALE | LF_MOVED)) == LF_STALE { chk_stale_use(mut c, idx, e, 0, 0) }
            if c.suppress_hole_path == 0 {
                chk_hole_check_whole(mut c, idx, g_n_start[e], g_n_end[e])
            }
            let lty: i64 = c.loc_ty[idx]
            let ltn: i64 = c.loc_tname[idx]
            let ltnode: i64 = c.loc_tnode[idx]
            let ltup: i64 = c.loc_tup[idx]
            c.last_tn = ltn
            c.last_tnode = ltnode
            c.last_tup = ltup
            c.last_ity = c.loc_ity[idx]
            c.last_arena = c.loc_arena_src[idx]
            c.last_field_ty = c.loc_ty_node[idx]
            c.last_fn_node = c.loc_fn_node[idx]
            c.last_is_mut = if (fl & LF_MUT) != 0 { 1 } else { 0 }
            if (fl & LF_REF) != 0 {
                c.last_is_ref_val = 1
                c.last_prov = if c.loc_prov[idx] != 0 { c.loc_prov[idx] } else { idx + 1 }
            } else if c.loc_prov[idx] != 0 {
                c.last_prov = c.loc_prov[idx]
                if (fl & LF_BORROWED) != 0 { c.last_is_ref_val = 1 }
            } else if (fl & LF_PARAM) != 0 && (fl & LF_TAKE_PARAM) == 0 && chk_is_noncopy_type(lty, ltn, ltnode, ltup) {
                c.last_prov = idx + 1
            }
            return lty
        }
        let sym = c_resolve_local_sym(mut c, c.cur_mod, nsym)
        if sym >= 0 {
            let sk: i64 = g_n_kind[sym]
            chk_warn_deprecated(mut c, sym, e, c_sym_str(c, nsym))
            g_rp_a[e] = 0 - sym - 2
            if sk == NK_FN {
                if (g_n_i0[sym] & FN_HAS_REQ) != 0 { c.out_req_unproved.push(sym) }
                chk_mark_fn_refines_unproved(mut c, sym)
                c.last_fn_node = sym
                return TY_FN
            }
            if sk == NK_CONST || sk == NK_STATIC {
                let gu = chk_global_uid(mut c, sym)
                if gu > 0 { g_rp_a[e] = gu }
                let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
                let gty = g_global_ty.get_or(gk, TY_ANY)
                let gtn = g_global_tn.get_or(gk, 0)
                let gtnode = g_global_tnode.get_or(gk, 0)
                c.last_tn = gtn
                c.last_tnode = gtnode
                c.last_tup = g_global_tup.get_or(gk, 0)
                c.last_field_ty = g_n_i0[sym]
                c.last_ity = g_global_ity.get_or(gk, 0)
                if sk == NK_STATIC && chk_is_droppable_type(gty, gtn, gtnode) {
                    c.last_prov = PROV_STATIC_OWN
                }
                if sk == NK_STATIC && g_n_i2[sym] != 0 { c.last_is_mut = 1 }
                return gty
            }
            return TY_ANY
        }
        if mod_resolve_alias_sym(c.cur_mod, nsym) >= 0 { return TY_ANY }
        let var_en = mod_resolve_variant_sym(c.cur_mod, nsym)
        if var_en >= 0 {
            chk_warn_deprecated(mut c, var_en, e, c_sym_str(c, nsym))
            if !chk_is_var_ambig(c.cur_mod, nsym) {
                c.last_tn = g_n_sym0[var_en]
                c.last_tnode = var_en + 1
                return TY_NAMED
            }
            return TY_ANY
        }
        let nfl = sym_flags(nsym)
        if (nfl & SYMF_STD_INTRINSIC) != 0 {
            if chk_is_std_mod(c.cur_mod) || mod_has_intrinsic(c.cur_mod, nsym) { return TY_ANY }
            if mod_intrinsic_bit(nsym) != 0 {
                let iname = c_sym_str(c, nsym)
                c_diag_error(mut c,
                    "intrinsic_not_imported",
                    str.concat("compiler intrinsic `", str.concat(iname, "` is not in scope")),
                    g_n_start[e], g_n_end[e],
                    str.concat("add `use ", str.concat(iname, "` at the top of the module to explicitly opt in"))
                )
                return TY_ANY
            }
        }
        if (nfl & SYMF_BUILTIN_NS) != 0 { return TY_ANY }
        var hint: str = "import it from its `std.*` module with `use`"
        if (nfl & SYMF_MOD_OWNED_RT) == 0 {
            hint = chk_suggest_scope(c, c_sym_str(c, nsym), "declare it locally or import it with `use`")
        }
        c_diag_error(mut c, 
            "undefined_name",
            str.concat("undefined identifier `", str.concat(c_sym_str(c, nsym), "`")),
            g_n_start[e], g_n_end[e],
            hint
        )
        return TY_ANY
    }

    if k == NK_BINARY {
        let op: i64 = g_n_i0[e]
        let lhs: i64 = g_n_i1[e]
        let rhs: i64 = g_n_i2[e]
        let moved_out = c.mv_e == e
        let mv_take = c.mv_take
        let mv_pty = c.mv_pty
        c.mv_e = -1
        let lt = check_expr(mut c, lhs, false)
        let lhs_div = c.last_diverges != 0
        if moved_out { chk_move_out(mut c, lhs, lt, mv_take, mv_pty) }
        let ltn = c.last_tn
        let ltnode = c.last_tnode
        let ltup = c.last_tup
        let lity = c.last_ity
        let lprov = c.last_prov
        let larena = c.last_arena
        var rt: i64 = TY_ANY
        var rhs_div = false
        var rtn: i64 = 0
        var rity: i64 = 0
        var rprov: i64 = 0
        var rarena: i64 = 0
        if op == BOP_AND || op == BOP_OR {
            let nloc = c.loc_flags.len()
            let smark = c.snap_fl.len()
            var si: i64 = 0
            while si < nloc {
                c.snap_fl.push(c.loc_flags[si])
                c.snap_cv.push(c.loc_const[si])
                si += 1
            }
            if op == BOP_AND {
                apply_dbm_guard(mut c, lhs)
                c.in_cond = 1
                bind_condition_locals(mut c, lhs)
                c.in_cond = 0
            } else {
                apply_dbm_neg_guard(mut c, lhs)
            }
            rt = check_expr(mut c, rhs, false)
            rhs_div = c.last_diverges != 0
            rtn = c.last_tn
            rity = c.last_ity
            rprov = c.last_prov
            rarena = c.last_arena
            loc_truncate(mut c, nloc)
            // Sound join: rhs may or may not execute, so intersect pre-rhs and post-rhs DBM facts!
            si = 0
            while si < nloc {
                let sidx = smark + si
                let pfl: i64 = c.snap_fl[sidx]
                let rfl: i64 = c.loc_flags[si]
                var joined_dbm = (pfl & rfl) & LF_DBM_MASK
                if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[sidx] != c.loc_const[si] {
                    joined_dbm = joined_dbm & ~LF_HAS_CONST
                }
                c.loc_flags[si] = (pfl & ~LF_DBM_MASK) | ((pfl | rfl) & (LF_MOVED | LF_STALE)) | joined_dbm
                c.loc_const[si] = c.snap_cv[sidx]
                si += 1
            }
            c.snap_fl.set_len(smark)
            c.snap_cv.set_len(smark)
        } else {
            if moved_out { chk_move_begin(mut c, rhs, mv_take, mv_pty) }
            rt = check_expr(mut c, rhs, false)
            rhs_div = c.last_diverges != 0
            if moved_out { chk_move_out(mut c, rhs, rt, mv_take, mv_pty) }
            rtn = c.last_tn
            rity = c.last_ity
            rprov = c.last_prov
            rarena = c.last_arena
        }
        let bin_div = if op == BOP_AND || op == BOP_OR || op == BOP_COALESCE { lhs_div } else { lhs_div || rhs_div }
        var op_mfn: i64 = -1
        if lt == TY_NAMED && ltn > 0 {
            let oms = chk_op_method_sym(op)
            if oms > 0 {
                op_mfn = if ltnode >= 1 { chk_impl_method_by_tnode(ltnode, oms) } else { chk_impl_method(mut c, ltn, oms) }
            }
        }
        if op == BOP_ADD {
            if op_mfn < 0 && lt != TY_ANY && rt != TY_ANY && lt != TY_SIMD && rt != TY_SIMD {
                let both_str = lt == TY_STR && rt == TY_STR
                let both_num = (lt == TY_INT || lt == TY_FLOAT) && (rt == TY_INT || rt == TY_FLOAT)
                if !both_str && !both_num {
                    c_diag_error(mut c, "type_mismatch", str.concat("cannot apply `+` to `", str.concat(chk_ty_label(lt), str.concat("` and `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
                }
            }
        } else if op == BOP_SUB || op == BOP_MUL || op == BOP_DIV || op == BOP_MOD {
            if op_mfn < 0 && lt != TY_SIMD && rt != TY_SIMD &&
                ((lt != TY_ANY && lt != TY_INT && lt != TY_FLOAT) || (rt != TY_ANY && rt != TY_INT && rt != TY_FLOAT))
            {
                c_diag_error(mut c, "type_mismatch", str.concat("arithmetic operator requires numeric operands, found `", str.concat(chk_ty_label(lt), str.concat("` and `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
            }
            if op_mfn < 0 && (op == BOP_DIV || op == BOP_MOD) && (lt == TY_INT || lt == TY_ANY) && (rt == TY_INT || rt == TY_ANY) {
                rp_obligation(e, RPB_DIV, c.cur_task_idx)
            }
        } else if op == BOP_BITAND || op == BOP_BITOR || op == BOP_BITXOR || op == BOP_SHL || op == BOP_SHR {
            if op_mfn < 0 && (lt == TY_UNIT || rt == TY_UNIT) {
                c_diag_error(mut c, "type_mismatch", str.concat("bitwise operator requires integer operands, found `", str.concat(chk_ty_label(lt), str.concat("` and `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
            }
        } else if op == BOP_AND || op == BOP_OR {
            if lt == TY_UNIT || rt == TY_UNIT {
                c_diag_error(mut c, "type_mismatch", str.concat("logical operator requires `bool` operands, found `", str.concat(chk_ty_label(lt), str.concat("` and `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
            }
        } else if op == BOP_LT || op == BOP_LE || op == BOP_GT || op == BOP_GE {
            if op_mfn < 0 && (lt == TY_UNIT || rt == TY_UNIT) {
                c_diag_error(mut c, "type_mismatch", str.concat("cannot order `", str.concat(chk_ty_label(lt), str.concat("` and `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
            }
        } else if op == BOP_EQ || op == BOP_NE {
            if op_mfn < 0 && ((lt == TY_UNIT && rt != TY_ANY && rt != TY_UNIT) || (rt == TY_UNIT && lt != TY_ANY && lt != TY_UNIT)) {
                c_diag_error(mut c, "type_mismatch", str.concat("cannot compare `", str.concat(chk_ty_label(lt), str.concat("` with `", str.concat(chk_ty_label(rt), "`")))), g_n_start[e], g_n_end[e], "")
            }
        } else if op == BOP_COALESCE {
            if lt == TY_UNIT {
                c_diag_error(mut c, "type_mismatch", "cannot apply `??` to `()`", g_n_start[e], g_n_end[e], "")
            }
        }
        if op_mfn >= 0 { g_rp_a[e] = op_mfn + 1 }
        if bin_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        if op == BOP_COALESCE {
            if ltnode >= 1 && g_n_kind[ltnode - 1] == NK_ENUM {
                let en_n = ltnode - 1
                if ast_clen(en_n) == 2 {
                    let v0 = ast_child(en_n, 0)
                    let v1 = ast_child(en_n, 1)
                    if g_n_kind[v0] == NK_VARIANT && g_n_i0[v0] == 0 && g_n_kind[v1] == NK_VARIANT && g_n_i0[v1] == 1 && ast_clen(v1) >= 1 {
                        let fty: i64 = g_n_i0[ast_child(v1, 0)]
                        c.last_tn = chk_tname_from_type_node(mut c, fty)
                        c.last_tnode = chk_tnode_from_type_node(mut c, fty)
                        c.last_tup = chk_tup_from_type_node(mut c, fty)
                        c.last_ity = if fty >= 0 && g_n_kind[fty] == NK_TY_PATH { chk_ity_from_sym(g_n_sym1[fty]) } else { 0 }
                        c.last_prov = prov_union(mut c, lprov, rprov)
                        c.last_arena = if larena > rarena { larena } else { rarena }
                        c.last_is_ref_val = 0
                        c.last_is_mut = 0
                        return chk_ty_from_type_node(mut c, fty)
                    }
                }
            }
            c.last_tn = if (sym_flags(ltn) & SYMF_SIMD) != 0 { ltn } else { rtn }
            c.last_tnode = ltnode
            c.last_tup = ltup
            c.last_ity = 0
            c.last_prov = prov_union(mut c, lprov, rprov)
            c.last_arena = if larena > rarena { larena } else { rarena }
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return lt
        }
        if op >= BOP_EQ && op <= BOP_OR {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return TY_BOOL
        }
        if op_mfn >= 0 {
            let rty_n: i64 = g_n_i1[op_mfn]
            let ret_ty = if rty_n >= 0 { chk_ty_from_type_node(mut c, rty_n) } else { TY_NAMED }
            let ret_tn = if rty_n >= 0 { chk_tname_from_type_node(mut c, rty_n) } else { ltn }
            c.last_tn = if ret_tn > 0 { ret_tn } else { ltn }
            c.last_tnode = if rty_n >= 0 { chk_resolve_type_path_def(mut c, rty_n) + 1 } else { ltnode }
            if c.last_tnode < 1 { c.last_tnode = ltnode }
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return ret_ty
        }
        c.last_tn = if (sym_flags(ltn) & SYMF_SIMD) != 0 { ltn } else { rtn }
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = if lity != ITY_NONE && lity == rity { lity } else { ITY_NONE }
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        if lt == TY_SIMD || rt == TY_SIMD { return TY_SIMD }
        if op == BOP_ADD && lt == TY_STR && rt == TY_STR { return TY_STR }
        if lt == TY_FLOAT || rt == TY_FLOAT { return TY_FLOAT }
        if lt == TY_INT && rt == TY_INT { return TY_INT }
        return TY_ANY
    }

    if k == NK_INDEX {
        let base: i64 = g_n_i0[e]
        let idx_e: i64 = g_n_i1[e]
        if base >= 0 && g_n_kind[base] == NK_PATH && g_n_sym0[base] == SYM_VEC && loc_find_sym(mut c, SYM_VEC) < 0 {
            if idx_e >= 0 && g_n_kind[idx_e] >= NK_TY_PATH && g_n_kind[idx_e] <= NK_TY_REFINED {
                check_type_node(mut c, idx_e)
                return TY_ANY
            }
            if idx_e >= 0 && g_n_kind[idx_e] == NK_PATH && (sym_flags(g_n_sym0[idx_e]) & SYMF_PRIM_ANY) != 0 {
                return TY_ANY
            }
            let _ = check_expr(mut c, idx_e, false)
            return TY_ANY
        }
        c.last_field_ty = -1
        let base_ty = check_expr(mut c, base, false)
        let base_div = c.last_diverges != 0
        let b_tn = c.last_tn
        let b_tnode = c.last_tnode
        let b_field_ty = c.last_field_ty
        let b_prov = c.last_prov
        let b_arena = c.last_arena
        let b_is_mut = c.last_is_mut
        chk_rp_ety(e, chk_rt_of_index(mut c, base, b_tn, b_tnode, c.last_field_ty))
        let idx_ty = check_expr(mut c, idx_e, false)
        let idx_div = c.last_diverges != 0
        c.last_field_ty = -1
        if base_ty == TY_INT || base_ty == TY_FLOAT || base_ty == TY_BOOL || base_ty == TY_FN || base_ty == TY_UNIT {
            c_diag_error(mut c, "type_mismatch", str.concat("cannot index a value of type `", str.concat(chk_ty_label(base_ty), "`")), g_n_start[e], g_n_end[e], "")
        } else if idx_ty == TY_UNIT || ((base_ty == TY_STR || b_tn == SYM_VEC || b_tn == SYM_STRVEC || b_tn == SYM_BYTES) && (idx_ty == TY_STR || (idx_ty == TY_FLOAT && base_ty == TY_STR) || idx_ty == TY_BOOL || idx_ty == TY_FN)) {
            c_diag_error(mut c, "type_mismatch", str.concat("expected an integer index, found `", str.concat(chk_ty_label(idx_ty), "`")), g_n_start[idx_e], g_n_end[idx_e], "")
        }
        if base_div || idx_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        if idx_e >= 0 && g_n_kind[idx_e] == NK_RANGE {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_prov = 0
            c.last_arena = 0
            if base_ty == TY_STR { return TY_STR }
            if b_tn == SYM_BYTES {
                c.last_tn = SYM_BYTES
                return TY_NAMED
            }
            if b_tn > 0 {
                let sfn = if b_tnode >= 1 { chk_impl_method_by_tnode(b_tnode, SYM_SLICE) } else { chk_impl_method(mut c, b_tn, SYM_SLICE) }
                if sfn >= 0 { g_rp_a[e] = sfn + 1 }
                if sfn >= 0 && g_n_i1[sfn] >= 0 {
                    let rty_n: i64 = g_n_i1[sfn]
                    c.last_tn = chk_tname_from_type_node(mut c, rty_n)
                    let rdef = chk_resolve_type_path_def(mut c, rty_n)
                    if rdef >= 0 { c.last_tnode = rdef + 1 }
                    return chk_ty_from_type_node(mut c, rty_n)
                }
            }
            return TY_ANY
        }
        if base_ty == TY_NAMED && b_tn > 0 {
            let ifn = if b_tnode >= 1 { chk_impl_method_by_tnode(b_tnode, SYM_INDEX) } else { chk_impl_method(mut c, b_tn, SYM_INDEX) }
            if ifn >= 0 {
                g_rp_a[e] = ifn + 1
                let rty_n: i64 = g_n_i1[ifn]
                c.last_tn = if rty_n >= 0 { chk_tname_from_type_node(mut c, rty_n) } else { 0 }
                let rdef = if rty_n >= 0 { chk_resolve_type_path_def(mut c, rty_n) } else { -1 }
                c.last_tnode = if rdef >= 0 { rdef + 1 } else { 0 }
                c.last_tup = 0
                c.last_ity = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_PATH { chk_ity_from_sym(g_n_sym1[rty_n]) } else { 0 }
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                c.last_prov = b_prov
                c.last_arena = b_arena
                return if rty_n >= 0 { chk_ty_from_type_node(mut c, rty_n) } else { TY_ANY }
            }
        }
        let bdef = b_tnode - 1
        if base_ty == TY_NAMED && bdef >= 0 && (g_n_kind[bdef] == NK_STRUCT || g_n_kind[bdef] == NK_ENUM) && !chk_is_std_mod(g_n_mod[bdef]) {
            c_diag_error(mut c, "type_mismatch", str.concat("cannot index a value of type `", str.concat(chk_type_label_full(mut c, base_ty, b_tnode, 0), "`")), g_n_start[e], g_n_end[e], "define an `index` method to support `value[i]`")
        } else if base_ty == TY_NAMED && idx_ty == TY_FLOAT {
            c_diag_error(mut c, "type_mismatch", "expected an integer index, found `f64`", g_n_start[idx_e], g_n_end[idx_e], "")
        }
        rp_obligation(e, RPB_BOUNDS, c.cur_task_idx)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_is_ref_val = 0
        c.last_is_mut = b_is_mut
        // StrVec / Dict indexing allocates a fresh owned `str` copy
        if b_tn == SYM_STRVEC || (b_tn > 0 && str.eq(c_sym_str(c, b_tn), "Dict")) {
            c.last_prov = 0
            c.last_arena = 0
            return TY_STR
        }
        c.last_prov = b_prov
        c.last_arena = b_arena
        if b_tn == SYM_VEC && b_field_ty >= 0 {
            var fty_u = chk_unwrap_type_alias(mut c, b_field_ty)
            if fty_u >= 0 && g_n_kind[fty_u] == NK_TY_REF { fty_u = chk_unwrap_type_alias(mut c, g_n_i1[fty_u]) }
            var ety_n: i64 = -1
            if fty_u >= 0 && g_n_kind[fty_u] == NK_TY_PATH && g_n_sym1[fty_u] == SYM_VEC && ast_clen(fty_u) > 0 {
                ety_n = ast_child(fty_u, 0)
            } else if fty_u >= 0 && (g_n_kind[fty_u] == NK_TY_ARRAY || g_n_kind[fty_u] == NK_TY_SLICE) {
                ety_n = g_n_i0[fty_u]
            }
            if ety_n >= 0 {
                let ety = chk_ty_from_type_node(mut c, ety_n)
                c.last_tn = chk_tname_from_type_node(mut c, ety_n)
                c.last_tnode = chk_tnode_from_type_node(mut c, ety_n)
                c.last_tup = chk_tup_from_type_node(mut c, ety_n)
                c.last_ity = chk_ity_from_type_node(mut c, ety_n)
                c.last_field_ty = ety_n
                // An element that owns something still belongs to the container
                if !chk_type_owns(mut c, ety, c.last_tn, c.last_tnode, c.last_tup) { c.last_prov = 0 }
                if ety == TY_INT || ety == TY_FLOAT || ety == TY_BOOL {
                    c.last_arena = 0
                }
                return ety
            }
        }
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bi = loc_find_sym(mut c, g_n_sym0[base])
            if bi >= 0 && (c.loc_velem[bi] != TY_ANY || c.loc_velem_tnode[bi] != 0) {
                let ve_tn: i64 = c.loc_velem_tnode[bi]
                if c.loc_velem_tup[bi] > 0 {
                    c.last_tup = c.loc_velem_tup[bi]
                    c.last_tnode = ve_tn
                    if !chk_type_owns(mut c, TY_NAMED, 0, 0, c.last_tup) { c.last_prov = 0 }
                    return TY_NAMED
                }
                if ve_tn >= 1 || ve_tn <= -101 {
                    c.last_tnode = ve_tn
                    c.last_tn = if ve_tn >= 1 { g_n_sym0[ve_tn - 1] } else { 0 - ve_tn - 100 }
                    if !chk_type_owns(mut c, TY_NAMED, c.last_tn, ve_tn, 0) { c.last_prov = 0 }
                    return TY_NAMED
                }
                if c.loc_velem[bi] == TY_INT || c.loc_velem[bi] == TY_FLOAT || c.loc_velem[bi] == TY_BOOL {
                    c.last_prov = 0
                    c.last_arena = 0
                }
                return c.loc_velem[bi]
            }
        }
        return TY_ANY
    }

    if k == NK_ASSIGN {
        let target: i64 = g_n_i1[e]
        let val: i64 = g_n_i2[e]
        let aop: i64 = g_n_i0[e]
        let into_vec = aop == AOP_ASSIGN && target >= 0 && g_n_kind[target] == NK_INDEX
        let into_loc = aop == AOP_ASSIGN && target >= 0 && g_n_kind[target] == NK_PATH && loc_find_sym(mut c, g_n_sym0[target]) >= 0
        let saved_keep = c.mv_kept
        let parts0 = c.pa_n.len()
        c.mv_kept = 0
        let into = if into_loc { MV_INTO + loc_find_sym(mut c, g_n_sym0[target]) } else { MV_IF_OWNED }
        if aop == AOP_ASSIGN { chk_move_begin(mut c, val, if into_vec { 0 } else if target >= 0 && g_n_kind[target] == NK_FIELD_ACCESS { MV_STORED } else { into }, -1) }
        let vt = check_expr(mut c, val, false)
        let val_div = c.last_diverges != 0
        var tgt_div = false
        let vtn = c.last_tn
        let vtnode = c.last_tnode
        let vtup = c.last_tup
        let vity = c.last_ity
        let vprov = c.last_prov
        let varena = c.last_arena
        let vfty = c.last_field_ty
        let vfn_node = c.last_fn_node
        if into_vec { chk_move_out(mut c, val, vt, 0, -1) }
        else if into_loc && ((g_n_kind[val] == NK_PATH && g_n_sym0[val] != g_n_sym0[target]) || g_n_kind[val] == NK_FIELD_ACCESS || g_n_kind[val] == NK_INDEX) { chk_move_out(mut c, val, vt, into, -1) }
        let val_kept = c.mv_kept != 0
        c.mv_kept = saved_keep
        check_place_mutable(mut c, target, g_n_start[target], g_n_end[target])
        check_active_borrows(mut c, target, false, g_n_start[target], g_n_end[target])
        // `x = x` does nothing
        if into_loc && val >= 0 && g_n_kind[val] == NK_PATH && g_n_sym0[val] == g_n_sym0[target] {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = 0
            return TY_UNIT
        }
        if aop == AOP_ASSIGN && c.cur_fn_is_generic_tmpl == 0 {
            let trs = root_place_sym(target)
            let tidx = if trs > 0 { loc_find_sym(mut c, trs) } else { -1 }
            let val_is_arena = varena > 0 || (c.cur_arena_depth > 0 && chk_is_arena_alloc_type(vt, vtn, vtnode, vtup))
            let val_is_nc = chk_is_noncopy_type(vt, vtn, vtnode, vtup) || vt == TY_FN
            if tidx < 0 && trs > 0 {
                // Target is a `static mut` global!
                if val_is_arena {
                    c_diag_error(mut c, "arena_escape", "cannot store arena-allocated value into `static mut`", g_n_start[e], g_n_end[e], "allocate outside `with Arena.new()`")
                } else if val_is_nc && vprov != 0 && vprov != PROV_STATIC_REF && !(into_vec && vt == TY_NAMED && vtnode >= 1 && !chk_type_owns(mut c, vt, vtn, vtnode, vtup)) &&
                    !(vprov == PROV_STATIC_OWN && !chk_is_droppable_type(vt, vtn, vtnode))
                {
                    c_diag_error(mut c, "borrowed_value_escape", "cannot store borrowed value into `static mut`", g_n_start[e], g_n_end[e], "pass ownership with `take` or clone/construct a fresh value")
                }
            } else if tidx >= 0 {
                let tfl: i64 = c.loc_flags[tidx]
                // Outer arena escape check
                if val_is_arena && c.arena_loc_marks.len() > 0 {
                    let top_amark: i64 = c.arena_loc_marks[c.arena_loc_marks.len() - 1]
                    if tidx < top_amark {
                        c_diag_error(mut c, "arena_escape", str.concat("cannot store arena-allocated value into outer variable `", str.concat(c_sym_str(c, trs), "`")), g_n_start[e], g_n_end[e], "keep arena-allocated values within `with Arena.new()`")
                    }
                }
                if (tfl & LF_PARAM) != 0 && (tfl & LF_TAKE_PARAM) == 0 && (tfl & LF_MUT) != 0 {
                    // Assigning into a `mut` parameter (`out = val` or `out.field = val`)!
                    if val_is_nc && vprov != 0 {
                        let bad_o = chk_prov_has_non_self_origin(mut c, vprov, tidx)
                        if bad_o > 0 {
                            let is_local_o = bad_o == PROV_TEMP || bad_o == PROV_ESCAPED_LOC ||
                                (bad_o <= PROV_SLOT_MAX && (c.loc_flags[bad_o - 1] & LF_PARAM) == 0)
                            let is_drop_val = chk_is_droppable_type(vt, vtn, vtnode) ||
                                (bad_o <= PROV_SLOT_MAX && chk_is_droppable_type(c.loc_ty[bad_o - 1], c.loc_tname[bad_o - 1], c.loc_tnode[bad_o - 1]))
                            if is_local_o || (target >= 0 && g_n_kind[target] == NK_PATH) || is_drop_val || vt != TY_STR {
                                c_diag_error(mut c, 
                                    "borrowed_value_escape",
                                    str.concat("cannot store borrowed value `", str.concat(chk_origin_label(mut c, bad_o), str.concat("` into `mut` parameter `", str.concat(c_sym_str(c, trs), "`")))),
                                    g_n_start[e], g_n_end[e],
                                    "take ownership with `take` or clone/construct a fresh value"
                                )
                            }
                        }
                    } else if val_is_nc && val >= 0 && g_n_kind[val] == NK_PATH {
                        let vidx = loc_find_sym(mut c, g_n_sym0[val])
                        if vidx >= 0 && (c.loc_flags[vidx] & LF_OWNED_VAL) != 0 && chk_is_droppable_type(c.loc_ty[vidx], c.loc_tname[vidx], c.loc_tnode[vidx]) {
                            c_diag_error(mut c, 
                                "borrowed_value_escape",
                                str.concat("cannot store local owned value `", str.concat(c_sym_str(c, g_n_sym0[val]), str.concat("` into `mut` parameter `", str.concat(c_sym_str(c, trs), "` without `take`")))),
                                g_n_start[e], g_n_end[e],
                                str.concat("transfer ownership explicitly with `take ", str.concat(c_sym_str(c, g_n_sym0[val]), "`"))
                            )
                        }
                    }
                } else if val_is_nc {
                    // Assigning into a local `var`: check inner-block borrow escape & propagate provenance!
                    let bad_inner = chk_prov_has_local_at_or_above(mut c, vprov, c.loc_blk_depth[tidx] + 1)
                    if bad_inner > 0 {
                        c_diag_error(mut c, 
                            "dangling_ref_escape",
                            str.concat("cannot store value borrowing inner local `", str.concat(chk_origin_label(mut c, bad_inner), str.concat("` into outer variable `", str.concat(c_sym_str(c, trs), "`")))),
                            g_n_start[e], g_n_end[e],
                            "declare the value in the outer scope or clone it"
                        )
                    } else if vprov != 0 {
                        let dprov = c.loc_decl_prov[tidx]
                        if dprov != 0 && !chk_prov_is_subset(mut c, vprov, dprov) {
                            c_diag_error(mut c,
                                "provenance_mismatch",
                                str.concat("cannot assign value with incompatible provenance into `", str.concat(c_sym_str(c, trs), "`")),
                                g_n_start[e], g_n_end[e],
                                "allocate from the matching arena or declare compatible `of(...)` provenance"
                            )
                        }
                        c.loc_prov[tidx] = prov_union(mut c, c.loc_prov[tidx], vprov)
                        c.loc_flags[tidx] = c.loc_flags[tidx] | LF_BORROWED
                    }
                    if val_is_arena && c.loc_arena_src[tidx] < c.cur_arena_depth {
                        c.loc_arena_src[tidx] = if varena > 0 { varena } else { c.cur_arena_depth }
                    }
                }
            }
        }
        if target >= 0 && g_n_kind[target] == NK_PATH {
            let vsym: i64 = g_n_sym0[target]
            let idx = loc_find_sym(mut c, vsym)
            g_rp_a[target] = if idx >= 0 { c.loc_uid[idx] } else {
                let gu = chk_global_uid(mut c, c_resolve_local_sym(mut c, c.cur_mod, vsym))
                if gu > 0 { gu } else { -1 }
            }
            if (aop == AOP_DIV || aop == AOP_MOD) && (vt == TY_INT || vt == TY_ANY) { rp_obligation(e, RPB_DIV, c.cur_task_idx) }
            if aop != AOP_ASSIGN && idx >= 0 && c.loc_ty[idx] == TY_NAMED { chk_rp_assign_op(mut c, e, aop, c.loc_tname[idx], c.loc_tnode[idx]) }
            if idx >= 0 {
                if idx < c.closure_loc_base {
                    c_diag_error(mut c,
                        "cannot_mutate_captured_var",
                        str.concat("cannot reassign captured outer variable `", str.concat(c_sym_str(c, vsym), "` inside closure (closures capture locals by value)")),
                        g_n_start[e], g_n_end[e],
                        "use a return value / `fold`, mutate a captured struct field or `Vec`, or use `Mutex` / `AtomicI64` for shared state"
                    )
                }
                let tt: i64 = c.loc_ty[idx]
                let tref: i64 = c.loc_refine[idx]
                if aop != AOP_ASSIGN && (tt == TY_UNIT || vt == TY_UNIT) {
                    c_diag_error(mut c, "type_mismatch", "cannot use value of type `()` in compound assignment", g_n_start[e], g_n_end[e], "")
                } else if aop == AOP_ADD && vt != TY_ANY && tt != TY_ANY && (tt == TY_STR) != (vt == TY_STR) {
                    c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
                }
                if aop == AOP_ASSIGN {
                    let tfl_r: i64 = c.loc_flags[idx]
                    let ttn_r: i64 = c.loc_tnode[idx]
                    if (tfl_r & LF_PARAM) != 0 && (tfl_r & LF_TAKE_PARAM) == 0 && (tfl_r & LF_MUT) != 0 {
                        let is_handle_param = vsym == SYM_SELF ||
                            (tt == TY_NAMED && !(ttn_r >= 1 && g_n_kind[ttn_r - 1] == NK_ENUM)) ||
                            tt == TY_SIMD
                        if is_handle_param {
                            c_diag_error(mut c,
                                "cannot_rebind_mut_handle",
                                str.concat("cannot rebind `mut` struct/handle parameter `", str.concat(c_sym_str(c, vsym), "` by whole-value assignment")),
                                g_n_start[e], g_n_end[e],
                                "mutate fields in place (`param.field = ...`), use a method, or return a new value"
                            )
                        }
                    }
                    let assign_ty_node: i64 = if tt == TY_FN && c.loc_ty_node[idx] >= 0 { c.loc_ty_node[idx] } else { tref }
                    chk_check_value_lazy(mut c, 
                        tt, c.loc_tnode[idx], c.loc_tup[idx], c.loc_ity[idx], assign_ty_node,
                        vt, vtnode, vtup, vity, val, e,
                        CHK_CTX_ASSIGN, vsym, 0,
                        g_n_start[e], g_n_end[e]
                    )
                    if tt == TY_FN && vt == TY_FN {
                        if val >= 0 && g_n_kind[val] == NK_CLOSURE {
                            c.loc_cl_node[idx] = val
                        } else if vfn_node >= 0 {
                            c.loc_cl_node[idx] = vfn_node
                        } else if val >= 0 && g_n_kind[val] == NK_PATH {
                            let s_idx = loc_find_sym(mut c, g_n_sym0[val])
                            c.loc_cl_node[idx] = if s_idx >= 0 { c.loc_cl_node[s_idx] } else { -1 }
                        } else {
                            c.loc_cl_node[idx] = -1
                        }
                    }
                    if tt == TY_FN && c.loc_ty_node[idx] < 0 && vt == TY_FN {
                        if c.loc_fn_node[idx] >= 0 {
                            let err_before = c.diag_n
                            chk_check_fn_ret_compat_node(mut c, c.loc_fn_node[idx], val, chk_fmt_ctx(CHK_CTX_ASSIGN, vsym, 0), g_n_start[e], g_n_end[e])
                            if c.diag_n == err_before {
                                if vfn_node >= 0 { c.loc_fn_node[idx] = vfn_node }
                                else if val >= 0 && g_n_kind[val] == NK_CLOSURE && g_n_i1[val] > 0 && g_n_kind[g_n_i1[val]] >= NK_TY_PATH && g_n_kind[g_n_i1[val]] <= NK_TY_REFINED { c.loc_fn_node[idx] = val }
                            }
                        } else {
                            if vfty >= 0 { c.loc_ty_node[idx] = vfty }
                            else if vfn_node >= 0 { c.loc_fn_node[idx] = vfn_node }
                            else if val >= 0 && g_n_kind[val] == NK_CLOSURE { c.loc_fn_node[idx] = val }
                        }
                    }
                    chk_check_elems(mut c, c.loc_ty_node[idx], val, e)
                    var fl: i64 = c.loc_flags[idx] & ~(LF_MOVED | LF_STALE | LF_DBM_MASK)
                    chk_hole_clear(mut c, idx, 0)
                    fl = chk_assign_owner(mut c, idx, val, fl)
                    if val_kept { fl = fl | LF_ALIAS }
                    if vprov == 0 && (fl & LF_REF) == 0 {
                        c.loc_prov[idx] = 0
                        fl = fl & ~LF_BORROWED
                    }
                    let tgt_ity: i64 = c.loc_ity[idx]
                    fl = chk_init_dbm_flags(mut c, val, tt, tgt_ity, fl)
                    c.loc_const[idx] = c.init_cval
                    c.loc_flags[idx] = fl
                    if tref >= 0 {
                        apply_dbm_guard_subst(mut c, g_n_i1[tref], g_n_sym0[tref], vsym)
                    }
                } else if aop == AOP_ADD {
                    let tgt_ity: i64 = c.loc_ity[idx]
                    var fl: i64 = c.loc_flags[idx] & ~LF_DBM_MASK
                    if tgt_ity == ITY_U8 || tgt_ity == ITY_U16 || tgt_ity == ITY_U32 { fl = fl | LF_NONNEG }
                    c.loc_flags[idx] = fl
                    if tref >= 0 {
                        c.out_refine_unproved.push(tref)
                        c.out_refine_unproved.push(e)
                    }
                } else {
                    c.loc_flags[idx] = c.loc_flags[idx] & ~LF_DBM_MASK
                    if tref >= 0 {
                        c.out_refine_unproved.push(tref)
                        c.out_refine_unproved.push(e)
                    }
                }
                dbm_invalidate_borrowed_targets(mut c, idx)
                if aop == AOP_ASSIGN {
                    chk_replaced(mut c, target, 0, -1, val)
                    chk_parts_replaced(mut c, target, 0, e, -1, 0)
                    chk_take_parts(mut c, idx, parts0)
                    if chk_owner_of(c, idx) == 0 { chk_from_statics(mut c, idx, val) }
                    if (c.loc_flags[idx] & LF_REF) == 0 && vprov != 0 && idx >= c.closure_loc_base && prov_has(mut c, vprov, idx + 1) && chk_type_owns(mut c, tt, c.loc_tname[idx], c.loc_tnode[idx], c.loc_tup[idx]) {
                        chk_cannot_move(mut c, str.concat("cannot replace `", str.concat(c_sym_str(c, vsym), "` by something that is or has a part of it")), g_n_start[val], g_n_end[val], "take that out of it first, or clone it")
                    }
                    // So is another name for one of its fields
                    let ai = if g_n_kind[val] == NK_PATH { loc_find_sym(mut c, g_n_sym0[val]) } else { -1 }
                    if ai >= 0 && ai != idx && (c.loc_flags[ai] & LF_ALIAS) != 0 && c.loc_own_e[ai] >= 0 && g_n_kind[c.loc_own_e[ai]] != NK_PATH && chk_owner_of(c, ai) == idx + 1 && (c.loc_flags[idx] & (LF_REF | LF_BORROWED)) == 0 {
                        chk_cannot_move(mut c, str.concat("cannot replace `", str.concat(c_sym_str(c, vsym), "` by something that is or has a part of it")), g_n_start[val], g_n_end[val], "take that out of it first, or clone it")
                    }
                    chk_self_parts(mut c, val, idx)
                    let _ = chk_mark_view(mut c, val)
                    if tt != TY_INT && tt != TY_STR { chk_take_views(mut c, c.loc_uid[idx], val) }
                }
            } else {
                let gsym = c_resolve_local_sym(mut c, c.cur_mod, vsym)
                if gsym >= 0 && (g_n_kind[gsym] == NK_STATIC || g_n_kind[gsym] == NK_CONST) {
                    let gk = (c.res_mod << 32) | (c.res_sym & 0xFFFFFFFF)
                    let gty = g_global_ty.get_or(gk, TY_ANY)
                    if aop != AOP_ASSIGN && (gty == TY_UNIT || vt == TY_UNIT) {
                        c_diag_error(mut c, "type_mismatch", "cannot use value of type `()` in compound assignment", g_n_start[e], g_n_end[e], "")
                    } else if aop == AOP_ADD && vt != TY_ANY && gty != TY_ANY && (gty == TY_STR) != (vt == TY_STR) {
                        c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
                    } else if aop == AOP_ASSIGN {
                        chk_replaced(mut c, target, 0, -1, val)
                        let sj = chk_root_loc(mut c, target)
                        let vi = if sj >= 0 && g_n_kind[val] == NK_PATH { loc_find_sym(mut c, g_n_sym0[val]) } else { -1 }
                        if vi >= c.closure_loc_base && vi >= 0 && (c.loc_flags[vi] & (LF_REF | LF_ALIAS | LF_BORROWED)) == 0 && ((c.loc_flags[vi] & LF_PARAM) == 0 || (c.loc_flags[vi] & LF_TAKE_PARAM) != 0) {
                            // From now on that local is another name for what the static has
                            chk_set_owner(mut c, vi, sj + 1)
                            c.loc_own_e[vi] = target
                            c.loc_flags[vi] = c.loc_flags[vi] | LF_ALIAS
                        }
                        let is_zero_handle = gty == TY_NAMED && g_n_kind[val] == NK_LIT_INT && g_n_i0[val] == 0
                        if !is_zero_handle {
                            chk_check_value_lazy(mut c, 
                                gty, g_global_tnode.get_or(gk, 0), g_global_tup.get_or(gk, 0),
                                g_global_ity.get_or(gk, 0), g_n_i0[gsym],
                                vt, vtnode, vtup, vity, val, e,
                                CHK_CTX_ASSIGN, vsym, 0,
                                g_n_start[e], g_n_end[e]
                            )
                        }
                    }
                } else if aop != AOP_ASSIGN && vt == TY_UNIT {
                    c_diag_error(mut c, "type_mismatch", "cannot use value of type `()` in compound assignment", g_n_start[e], g_n_end[e], "")
                } else if aop == AOP_ADD && vt != TY_ANY {
                    let tt = chk_infer_expr_ty(mut c, target)
                    if tt != TY_ANY && (tt == TY_STR) != (vt == TY_STR) {
                        c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
                    }
                }
            }
        } else {
            if aop == AOP_ASSIGN { chk_replaced(mut c, if into_vec { g_n_i0[target] } else { target }, 0, -1, val) }
            let refill = if c.hole_loc.len() > 0 && aop == AOP_ASSIGN { chk_hole_path(mut c, target) } else { 0 }
            if refill > 0 {
                let bidx_r = loc_find_sym(mut c, root_place_sym(target))
                if bidx_r >= 0 { chk_hole_clear(mut c, bidx_r, refill) }
            }
            let tt = check_expr(mut c, target, false)
            tgt_div = c.last_diverges != 0
            let ttnode = c.last_tnode
            let ttup = c.last_tup
            let tity = c.last_ity
            let tfty = c.last_field_ty
            if aop == AOP_ASSIGN && target >= 0 && g_n_kind[target] == NK_FIELD_ACCESS {
                let vi = loc_find_sym(mut c, root_place_sym(target))
                var b = target
                while g_n_kind[g_n_i0[b]] == NK_FIELD_ACCESS { b = g_n_i0[b] }
                if vi >= 0 { chk_ev_local(mut c, EV_SET, vi, b) }
            }
            if aop == AOP_ASSIGN && target >= 0 && g_n_kind[target] == NK_FIELD_ACCESS && vt != TY_INT && vt != TY_BOOL && vt != TY_FLOAT && vt != TY_STR { c.out_set.push(if tfty >= 0 { tfty } else { -1 - g_n_sym0[target] }) }
            if aop == AOP_ASSIGN && target >= 0 && g_n_kind[target] == NK_FIELD_ACCESS && sym_parse_tuple_idx(g_n_sym0[target]) >= 0 && g_n_kind[g_n_i0[target]] == NK_PATH {
                let vi = loc_find_sym(mut c, g_n_sym0[g_n_i0[target]])
                if vi >= 0 && (c.loc_flags[vi] & LF_BORROWED) != 0 && (c.loc_flags[vi] & LF_PARAM) == 0 && chk_type_owns(mut c, tt, 0, ttnode, ttup) {
                    c_diag_error(mut c, "cannot_replace_borrowed", "cannot replace an element of a tuple that was given something it only borrows", g_n_start[target], g_n_end[target], "make a new tuple instead")
                }
            }
            if aop == AOP_ASSIGN { chk_parts_replaced(mut c, target, 0, e, ttnode, chk_tnode_from_type_node(mut c, chk_elem_ty_node(mut c, -1, tfty))) }
            if aop == AOP_ASSIGN && !into_vec && (tfty < 0 || g_n_kind[tfty] != NK_TY_REF) {
                c.last_prov = vprov
                c.last_is_ref_val = 0
                // `let old = x.a; x.a = x.b; x.b = old`: a `mut` parameter may be without a field for a while
                let hi = if g_mod_is_rt[c.cur_mod] == 0 && g_n_kind[val] == NK_FIELD_ACCESS && !chk_in_container(val) { loc_find_sym(mut c, root_place_sym(val)) } else { -1 }
                if hi >= 0 && (c.loc_flags[hi] & (LF_PARAM | LF_TAKE_PARAM | LF_MUT | LF_REF | LF_BORROWED | LF_ALIAS)) == (LF_PARAM | LF_MUT) {
                    c.last_tn = vtn
                    c.last_tnode = vtnode
                    c.last_tup = vtup
                    chk_move_out(mut c, val, vt, 0, -1)
                } else { chk_stored(mut c, val, vt, vtn, vtnode, vtup) }
                if c.view_acc != 0 && g_mod_is_rt[c.cur_mod] == 0 && c.cur_fn_is_generic_tmpl == 0 {
                    chk_cannot_move(mut c, "cannot store this value in a field: it is or has something that is only borrowed here", g_n_start[val], g_n_end[val], "take ownership of that with `take`, clone it, or make a new struct")
                }
                if g_mod_is_rt[c.cur_mod] == 0 && c.cur_fn_is_generic_tmpl == 0 && (c.view_acc != 0 || chk_unknown(mut c, val, vt, vtnode, tfty)) { c.out_no_drop.push(if tfty >= 0 { tfty } else { -1 - g_n_sym0[target] }) }
            }
            if aop != AOP_ASSIGN && tt == TY_NAMED { chk_rp_assign_op(mut c, e, aop, c.last_tn, ttnode) }
            if aop != AOP_ASSIGN && (tt == TY_UNIT || vt == TY_UNIT) {
                c_diag_error(mut c, "type_mismatch", "cannot use value of type `()` in compound assignment", g_n_start[e], g_n_end[e], "")
            } else if aop == AOP_ADD && vt != TY_ANY && tt != TY_ANY && (tt == TY_STR) != (vt == TY_STR) {
                c_diag_error(mut c, "type_mismatch", "string addition requires two string operands", g_n_start[e], g_n_end[e], "")
            }
            if target >= 0 && g_n_kind[target] == NK_INDEX && aop == AOP_ASSIGN {
                let vb: i64 = g_n_i0[target]
                let vidx = if vb >= 0 && g_n_kind[vb] == NK_PATH { loc_find_sym(mut c, g_n_sym0[vb]) } else { -1 }
                var idx_ety: i64 = if vidx >= 0 { chk_elem_ty_node(mut c, vidx, -1) } else { -1 }
                if idx_ety < 0 { idx_ety = tfty }
                if idx_ety >= 0 {
                    chk_check_elem(mut c, idx_ety, vt, vtnode, vtup, vity, val, e, "element type mismatch: ")
                } else if vt == TY_UNIT && tt != TY_ANY && tt != TY_UNIT {
                    chk_check_value_against_type(mut c,
                        tt, ttnode, ttup, tity, -1,
                        vt, vtnode, vtup, vity, val, e,
                        "element type mismatch: ", g_n_start[val], g_n_end[val]
                    )
                }
            }
            if target >= 0 && g_n_kind[target] == NK_FIELD_ACCESS && aop == AOP_ASSIGN {
                chk_check_value_lazy(mut c, 
                    tt, ttnode, ttup, tity, tfty,
                    vt, vtnode, vtup, vity, val, e,
                    CHK_CTX_FIELD_ASSIGN, g_n_sym0[target], 0,
                    g_n_start[e], g_n_end[e]
                )
            }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        if val_div || tgt_div {
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        return TY_UNIT
    }

    if k == NK_CALL {
        let callee: i64 = g_n_i0[e]
        let nargs = ast_clen(e)
        var fn_node: i64 = -1
        var var_en_node: i64 = -1
        var csym: i64 = 0
        var is_known_callable = false
        var is_unit_builtin = false
        var call_div = false
        var callee_ty_node: i64 = -1
        var callee_fn_node: i64 = -1
        var callee_cl_node: i64 = -1
        if callee >= 0 && g_n_kind[callee] == NK_PATH {
            csym = g_n_sym0[callee]
            if csym == SYM_SIZEOF || csym == SYM_ALIGNOF {
                if nargs >= 1 {
                    let a0: i64 = g_n_i0[ast_child(e, 0)]
                    g_rp_a[e] = -1
                    if a0 >= 0 && g_n_kind[a0] == NK_PATH && (sym_flags(g_n_sym0[a0]) & (SYMF_PRIM_ANY | SYMF_SIMD)) != 0 {
                        g_rp_a[a0] = -1
                        c.last_tn = 0
                        c.last_tnode = 0
                        c.last_tup = 0
                        return TY_INT
                    }
                    let _ = check_expr(mut c, a0, false)
                }
                c.last_tn = 0
                c.last_tnode = 0
                c.last_tup = 0
                return TY_INT
            }
            if csym == SYM_PRINTLN || csym == SYM_PRINT || csym == SYM_EPRINTLN || csym == SYM_EPRINT {
                is_known_callable = true
                is_unit_builtin = true
                g_rp_a[e] = -1
            } else if loc_find_sym(mut c, csym) >= 0 {
                is_known_callable = true
                c.as_callee = 1
                let _ = check_expr(mut c, callee, false)
                callee_ty_node = c.last_field_ty
                callee_fn_node = c.last_fn_node
                let cidx = loc_find_sym(mut c, csym)
                if cidx >= 0 && c.loc_own_e[cidx] >= 0 && g_n_kind[c.loc_own_e[cidx]] == NK_CLOSURE {
                    callee_cl_node = c.loc_own_e[cidx]
                }
                if cidx >= 0 && (c.loc_flags[cidx] & LF_ONCE_FN) != 0 {
                    c.loc_flags[cidx] = c.loc_flags[cidx] | LF_MOVED
                    if c.loop_nloc.len() > 0 {
                        c.mv_log.push(c.loc_uid[cidx])
                        c.mv_log.push(g_n_start[e])
                        c.mv_log.push(g_n_end[e])
                    }
                }
            } else {
                let sym = c_resolve_local_sym(mut c, c.cur_mod, csym)
                if sym >= 0 {
                    is_known_callable = true
                    if g_n_kind[sym] == NK_FN { fn_node = sym }
                    chk_warn_deprecated(mut c, sym, callee, c_sym_str(c, csym))
                } else {
                    let ven = mod_resolve_variant_sym(c.cur_mod, csym)
                    if ven >= 0 {
                        is_known_callable = true
                        chk_warn_deprecated(mut c, ven, callee, c_sym_str(c, csym))
                        if !chk_is_var_ambig(c.cur_mod, csym) { var_en_node = ven }
                    }
                }
            }
            if !is_known_callable {
                if csym == SYM_RESUME {
                    c_diag_error(mut c,
                        "resume_outside_ctl",
                        "`resume(...)` can only be called inside a `ctl` algebraic effect handler arm",
                        g_n_start[e], g_n_end[e],
                        "define a `ctl fn` operation in an `effect` and handle it with `handle { ... } with Eff { ctl fn op(...) { ... resume(val) } }`"
                    )
                } else {
                    c_diag_error(mut c, 
                        "undefined_function",
                        str.concat("undefined function `", str.concat(c_sym_str(c, csym), "`")),
                        g_n_start[e], g_n_end[e],
                        chk_suggest_callable(c, c_sym_str(c, csym), "define it or import it with `use`")
                    )
                }
            }
        } else {
            let _ = check_expr(mut c, callee, false)
            if c.last_diverges != 0 { call_div = true }
            callee_ty_node = c.last_field_ty
            callee_fn_node = c.last_fn_node
            if callee >= 0 && g_n_kind[callee] == NK_CLOSURE { callee_cl_node = callee }
        }

        if var_en_node >= 0 {
            let vnode = chk_find_enum_variant(var_en_node, csym)
            if vnode >= 0 {
                g_rp_a[e] = -1
                chk_check_variant_call(mut c, var_en_node, vnode, e, c_sym_str(c, csym))
                c.last_tn = g_n_sym0[var_en_node]
                c.last_tnode = var_en_node + 1
                c.last_tup = 0
                c.last_ity = 0
                return TY_NAMED
            }
        }

        if fn_node >= 0 {
            g_rp_a[e] = fn_node + 1
            var expected_params: i64 = 0
            var pi: i64 = 0
            let fcl = ast_clen(fn_node)
            while pi < fcl {
                if g_n_kind[ast_child(fn_node, pi)] == NK_PARAM { expected_params += 1 }
                pi += 1
            }
            let is_var = (g_n_i0[fn_node] & FN_VARIADIC) != 0
            if (is_var && nargs < expected_params) || (!is_var && nargs != expected_params) {
                let quant = if is_var { "at least " } else { "" }
                c_diag_error(mut c, 
                    "arity_mismatch",
                    str.concat("function `", str.concat(c_sym_str(c, csym), str.concat("` expects ", str.concat(quant, str.concat(str.from_i64(expected_params), str.concat(" argument(s), got ", str.from_i64(nargs))))))),
                    g_n_start[e], g_n_end[e], ""
                )
            }
        }

        let mproj_mark: i64 = c.call_mproj_stk.len()
        let aprov_mark: i64 = c.call_arg_provs.len()
        var fcl_cached: i64 = if fn_node >= 0 { ast_clen(fn_node) } else { 0 }
        var p_cursor: i64 = 0
        var p_idx: i64 = 0
        var i: i64 = 0
        while i < nargs {
            let arg = ast_child(e, i)
            let aval: i64 = g_n_i0[arg]
            var amode: i64 = g_n_i1[arg]
            var param_node: i64 = -1
            var param_ty_node: i64 = -1
            if fn_node >= 0 {
                while p_cursor < fcl_cached {
                    let ch = ast_child(fn_node, p_cursor)
                    p_cursor += 1
                    if g_n_kind[ch] == NK_PARAM {
                        if p_idx == i {
                            let pm: i64 = g_n_i0[ch]
                            if pm != PM_READ { amode = pm }
                            param_node = ch
                            param_ty_node = g_n_i1[ch]
                            p_idx += 1
                            break
                        }
                        p_idx += 1
                    }
                }
            }
            g_rp_a[arg] = 1 + amode
            let sh0 = c.cl_hint_p0
            let sh1 = c.cl_hint_p1
            let stn0 = c.cl_hint_tn0
            let sht0 = c.cl_hint_p0_ty
            let sht1 = c.cl_hint_p1_ty
            let saved_sync_lock = c.in_sync_lock
            if param_ty_node >= 0 && g_n_kind[param_ty_node] == NK_TY_FN && g_n_kind[aval] == NK_CLOSURE {
                let p0 = if ast_clen(param_ty_node) > 0 { ast_child(param_ty_node, 0) } else { -1 }
                let p1 = if ast_clen(param_ty_node) > 1 { ast_child(param_ty_node, 1) } else { -1 }
                let smod_h = c.cur_mod
                if p0 >= 0 { c.cur_mod = g_n_mod[p0] }
                c.cl_hint_p0 = chk_ty_from_type_node(mut c, p0)
                c.cl_hint_tn0 = if c.cl_hint_p0 == TY_NAMED { chk_tname_from_type_node(mut c, p0) } else { 0 }
                if p1 >= 0 { c.cur_mod = g_n_mod[p1] }
                c.cl_hint_p1 = chk_ty_from_type_node(mut c, p1)
                c.cur_mod = smod_h
                c.cl_hint_p0_ty = p0
                c.cl_hint_p1_ty = p1
            }
            if g_n_kind[aval] == NK_CLOSURE && csym > 0 {
                let cs = c_sym_str(c, csym)
                if (str.contains(cs, "Mutex__") && (str.contains(cs, "__with_lock") || str.contains(cs, "__try_with_lock"))) ||
                    (str.contains(cs, "RwLock__") && (str.contains(cs, "__read") || str.contains(cs, "__try_read") ||
                     str.contains(cs, "__write") || str.contains(cs, "__try_write")))
                {
                    c.in_sync_lock += 1
                }
            }
            if i == 0 && fn_node >= 0 && g_chk_mod_std_thread >= 0 &&
                g_n_mod[fn_node] == g_chk_mod_std_thread && str.eq(c_sym_str(c, g_n_sym0[fn_node]), "spawn")
            {
                chk_check_spawn_arg(mut c, aval, SEND_DETACHED)
            }
            if amode == PM_TAKE { chk_move_begin(mut c, aval, 1, param_ty_node) }
            let aty = check_expr(mut c, aval, false)
            if c.last_diverges != 0 { call_div = true }
            let atn = c.last_tn
            let atnode = c.last_tnode
            let atup = c.last_tup
            let aity = c.last_ity
            let a_prov = c.last_prov
            let a_is_ref = c.last_is_ref_val
            c.call_arg_provs.push(c.last_prov)
            c.call_arg_arenas.push(c.last_arena)
            c.cl_hint_p0 = sh0
            c.cl_hint_p1 = sh1
            c.cl_hint_tn0 = stn0
            c.cl_hint_p0_ty = sht0
            c.cl_hint_p1_ty = sht1
            c.in_sync_lock = saved_sync_lock
            if param_ty_node >= 0 {
                chk_check_callable_qual(mut c, param_ty_node, aval, c.last_prov, g_n_start[aval], g_n_end[aval])
                let ptk: i64 = g_n_kind[param_ty_node]
                let pty_c = chk_ty_from_type_node(mut c, param_ty_node)
                let p_may_alias = g_chk_has_alias != 0 && ptk == NK_TY_PATH && (sym_flags(g_n_sym1[param_ty_node]) & SYMF_PRIM_ANY) == 0
                if !(!p_may_alias && ptk == NK_TY_PATH && pty_c == aty && pty_c != TY_NAMED && (pty_c != TY_INT || chk_ity_from_sym(g_n_sym1[param_ty_node]) == ITY_NONE)) {
                    chk_check_value_lazy(mut c, 
                        pty_c,
                        chk_tnode_from_type_node(mut c, param_ty_node),
                        chk_tup_from_type_node(mut c, param_ty_node),
                        chk_ity_from_type_node(mut c, param_ty_node),
                        param_ty_node,
                        aty, atnode, atup, aity, aval, param_node,
                        CHK_CTX_ARG, csym, 0,
                        g_n_start[aval], g_n_end[aval]
                    )
                }
            }
            if amode == PM_MUT {
                check_place_mutable(mut c, aval, g_n_start[aval], g_n_end[aval])
                check_active_borrows(mut c, aval, false, g_n_start[aval], g_n_end[aval])
                dbm_invalidate_var(mut c, root_place_sym(aval))
                let proj = place_proj_key(aval)
                if str.len(proj) > 0 {
                    let psym = c_intern_local(mut c, proj)
                    var j: i64 = mproj_mark
                    let mlen = c.call_mproj_stk.len()
                    while j < mlen {
                        let prev_psym = c.call_mproj_stk[j]
                        if prev_psym == psym || places_overlap(c_sym_str(c, prev_psym), proj) {
                            c_diag_error(mut c, 
                                "conflicting_mut_borrow",
                                str.concat("cannot mutably borrow `", str.concat(proj, "` more than once at a time")),
                                g_n_start[aval], g_n_end[aval],
                                "use disjoint struct fields or separate statements"
                            )
                        }
                        j += 1
                    }
                    c.call_mproj_stk.push(psym)
                }
            } else if amode == PM_TAKE {
                let explicit_take = g_n_i1[arg] == PM_TAKE
                let copy_implicit = !explicit_take && param_ty_node >= 0 && chk_is_copy_type_node(mut c, param_ty_node)
                if !copy_implicit {
                    c.last_tn = atn
                    c.last_tnode = atnode
                    c.last_prov = a_prov
                    c.last_is_ref_val = a_is_ref
                    chk_move_out(mut c, aval, aty, 1, param_ty_node)
                }
            }
            i += 1
        }
        if c.call_mproj_stk.len() > mproj_mark { c.call_mproj_stk.set_len(mproj_mark) }

        if fn_node >= 0 {
            let fflags: i64 = g_n_i0[fn_node]
            if c.in_sync_lock > 0 && (fflags & FN_CTL) != 0 {
                c_diag_error(mut c,
                    "cannot_suspend_under_lock",
                    str.concat("cannot invoke suspending `ctl` effect `", str.concat(c_sym_str(c, csym), "` while holding a synchronous lock")),
                    g_n_start[e], g_n_end[e],
                    "release the lock before suspending or copy the needed data out of the critical section"
                )
            }
            if discarded && (fflags & FN_MUST) != 0 {
                c_diag_error(mut c, 
                    "unused_must",
                    str.concat("unused `must` return value from `", str.concat(c_sym_str(c, csym), "`")),
                    g_n_start[e], g_n_end[e],
                    "bind, return, or handle the returned value"
                )
            }
            var ci: i64 = p_cursor
            while ci < fcl_cached {
                let ch = ast_child(fn_node, ci)
                let ck: i64 = g_n_kind[ch]
                if ck == NK_CLAUSE_EFF {
                    let decl_mod = if g_n_mod[fn_node] >= 0 { g_n_mod[fn_node] } else { c.cur_mod }
                    check_effect_requirement(mut c, el_resolved_clause_sym(decl_mod, g_n_sym0[ch]), c_sym_str(c, csym), g_n_start[e], g_n_end[e])
                }
                ci += 1
            }
            if (g_n_i0[fn_node] & FN_HAS_REQ) != 0 {
                check_call_preconds(mut c, fn_node, e, -1, c_sym_str(c, csym))
            }
            let rty_n: i64 = g_n_i1[fn_node]
            if chk_is_never_type_node(mut c, rty_n) { call_div = true }
            let rprov = chk_call_subst_ret_prov(mut c, fn_node, e, -1, 0, aprov_mark, nargs)
            c.call_arg_provs.set_len(aprov_mark)
            c.call_arg_arenas.set_len(aprov_mark)
            let res_ty = chk_fn_ret_ty_from_node(mut c, rty_n)
            let res_tn = chk_tname_from_type_node(mut c, rty_n)
            let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
            let res_tup = chk_tup_from_type_node(mut c, rty_n)
            c.last_tn = res_tn
            c.last_tnode = res_tnode
            c.last_tup = res_tup
            c.last_ity = chk_ity_from_type_node(mut c, rty_n)
            c.last_call_ty = rty_n
            c.last_prov = rprov
            c.last_is_ref_val = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
            c.last_is_mut = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
            c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
            c.last_diverges = if call_div { 1 } else { 0 }
            return if call_div { TY_ANY } else { res_ty }
        }
        c.call_arg_provs.set_len(aprov_mark)
        c.call_arg_arenas.set_len(aprov_mark)
        if is_unit_builtin {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = if call_div { 1 } else { 0 }
            return if call_div { TY_ANY } else { TY_UNIT }
        }
        if callee_fn_node >= 0 && g_n_kind[callee_fn_node] == NK_FN {
            let rty_n: i64 = g_n_i1[callee_fn_node]
            let sm = c.cur_mod
            if g_n_mod[callee_fn_node] >= 0 { c.cur_mod = g_n_mod[callee_fn_node] }
            if chk_is_never_type_node(mut c, rty_n) { call_div = true }
            let res_ty = chk_fn_ret_ty_from_node(mut c, rty_n)
            let res_tn = chk_tname_from_type_node(mut c, rty_n)
            let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
            let res_tup = chk_tup_from_type_node(mut c, rty_n)
            let res_ity = chk_ity_from_type_node(mut c, rty_n)
            c.cur_mod = sm
            c.last_tn = res_tn
            c.last_tnode = res_tnode
            c.last_tup = res_tup
            c.last_ity = res_ity
            c.last_call_ty = rty_n
            c.last_prov = 0
            c.last_is_ref_val = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
            c.last_is_mut = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
            c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
            c.last_diverges = if call_div { 1 } else { 0 }
            return if call_div { TY_ANY } else { res_ty }
        }
        if callee_ty_node >= 0 {
            var ct = chk_unwrap_type_alias(mut c, callee_ty_node)
            if ct >= 0 && g_n_kind[ct] == NK_TY_REF { ct = chk_unwrap_type_alias(mut c, g_n_i1[ct]) }
            if ct >= 0 && g_n_kind[ct] == NK_TY_FN {
                let rty_n: i64 = g_n_i0[ct]
                let sm = c.cur_mod
                if rty_n >= 0 && g_n_mod[rty_n] >= 0 { c.cur_mod = g_n_mod[rty_n] }
                if chk_is_never_type_node(mut c, rty_n) { call_div = true }
                let res_ty = chk_fn_ret_ty_from_node(mut c, rty_n)
                let res_tn = chk_tname_from_type_node(mut c, rty_n)
                let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
                let res_tup = chk_tup_from_type_node(mut c, rty_n)
                let res_ity = chk_ity_from_type_node(mut c, rty_n)
                c.cur_mod = sm
                c.last_tn = res_tn
                c.last_tnode = res_tnode
                c.last_tup = res_tup
                c.last_ity = res_ity
                c.last_call_ty = rty_n
                c.last_prov = 0
                c.last_is_ref_val = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
                c.last_is_mut = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
                c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
                c.last_diverges = if call_div { 1 } else { 0 }
                return if call_div { TY_ANY } else { res_ty }
            }
        }
        if callee_fn_node >= 0 && g_n_kind[callee_fn_node] == NK_CLOSURE && callee_cl_node < 0 {
            callee_cl_node = callee_fn_node
        }
        if callee_cl_node >= 0 {
            let cl_rty_raw: i64 = g_n_i1[callee_cl_node]
            if cl_rty_raw > 0 && g_n_kind[cl_rty_raw] >= NK_TY_PATH && g_n_kind[cl_rty_raw] <= NK_TY_REFINED {
                if chk_is_never_type_node(mut c, cl_rty_raw) { call_div = true }
                let res_ty = chk_ty_from_type_node(mut c, cl_rty_raw)
                let res_tn = chk_tname_from_type_node(mut c, cl_rty_raw)
                let res_tnode = chk_tnode_from_type_node(mut c, cl_rty_raw)
                let res_tup = chk_tup_from_type_node(mut c, cl_rty_raw)
                c.last_tn = res_tn
                c.last_tnode = res_tnode
                c.last_tup = res_tup
                c.last_ity = chk_ity_from_type_node(mut c, cl_rty_raw)
                c.last_call_ty = cl_rty_raw
                c.last_prov = 0
                c.last_is_ref_val = if g_n_kind[cl_rty_raw] == NK_TY_REF { 1 } else { 0 }
                c.last_is_mut = if g_n_kind[cl_rty_raw] == NK_TY_REF && g_n_i0[cl_rty_raw] != 0 { 1 } else { 0 }
                c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
                c.last_diverges = if call_div { 1 } else { 0 }
                return if call_div { TY_ANY } else { res_ty }
            }
            let crty = c.cl_ret_ty.get_or(callee_cl_node, TY_ANY)
            let cty_n = c.cl_ty.get_or(callee_cl_node, -1)
            if cty_n >= 0 {
                let res_ty = if crty != TY_ANY { crty } else { chk_ty_from_type_node(mut c, cty_n) }
                let res_tn = chk_tname_from_type_node(mut c, cty_n)
                let res_tnode = chk_tnode_from_type_node(mut c, cty_n)
                let res_tup = chk_tup_from_type_node(mut c, cty_n)
                c.last_tn = res_tn
                c.last_tnode = res_tnode
                c.last_tup = res_tup
                c.last_ity = chk_ity_from_type_node(mut c, cty_n)
                c.last_call_ty = if g_n_kind[cty_n] != NK_TY_REF && chk_type_node_owns(mut c, cty_n) { cty_n } else { -1 }
                c.last_prov = 0
                c.last_is_ref_val = if g_n_kind[cty_n] == NK_TY_REF { 1 } else { 0 }
                c.last_is_mut = if g_n_kind[cty_n] == NK_TY_REF && g_n_i0[cty_n] != 0 { 1 } else { 0 }
                c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
                c.last_diverges = if call_div { 1 } else { 0 }
                return if call_div { TY_ANY } else { res_ty }
            }
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = if call_div { 1 } else { 0 }
            return if call_div { TY_ANY } else { crty }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        c.last_diverges = if call_div { 1 } else { 0 }
        return TY_ANY
    }

    if k == NK_METHOD_CALL {
        let recv: i64 = g_n_i0[e]
        let msym: i64 = g_n_sym0[e]
        let nargs = ast_clen(e)
        chk_check_secure_hash_ctor(mut c, e, recv, msym)

        // First-class typed `@server fn` RPC call
        if msym == SYM_RPC || msym == SYM_RPC_WITH_STATUS {
            var sfn: i64 = -1
            if recv >= 0 && g_n_kind[recv] == NK_PATH {
                let rsym: i64 = g_n_sym0[recv]
                if loc_find_sym(mut c, rsym) < 0 {
                    let sym = c_resolve_local_sym(mut c, c.cur_mod, rsym)
                    if sym >= 0 && g_n_kind[sym] == NK_FN { sfn = sym }
                }
            } else if recv >= 0 && g_n_kind[recv] == NK_FIELD_ACCESS {
                let base: i64 = g_n_i0[recv]
                let fsym: i64 = g_n_sym0[recv]
                if base >= 0 && g_n_kind[base] == NK_PATH && loc_find_sym(mut c, g_n_sym0[base]) < 0 {
                    let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[base])
                    if tmod >= 0 {
                        let sym = c_resolve_member_sym(mut c, tmod, fsym)
                        if sym >= 0 && g_n_kind[sym] == NK_FN {
                            if tmod != c.cur_mod && c.res_pub == 0 {
                                c_diag_error(mut c, "private_item", str.concat("item `", str.concat(c_sym_str(c, fsym), "` is private")), g_n_start[e], g_n_end[e], "mark it `pub`")
                            }
                            sfn = sym
                        }
                    }
                }
            }
            if sfn >= 0 {
                let sname = c_sym_str(c, g_n_sym0[sfn])
                if (g_n_i0[sfn] & FN_SERVER) == 0 {
                    c_diag_error(mut c, 
                        "not_server_fn",
                        str.concat("function `", str.concat(sname, "` is not a `@server` function and cannot be called via `.rpc(...)`")),
                        g_n_start[e], g_n_end[e],
                        "annotate the function with `@server`"
                    )
                }
                var expected_params: i64 = 0
                var pi: i64 = 0
                let fcl = ast_clen(sfn)
                while pi < fcl {
                    if g_n_kind[ast_child(sfn, pi)] == NK_PARAM { expected_params += 1 }
                    pi += 1
                }
                let ret_ty = chk_ty_from_type_node(mut c, g_n_i1[sfn])
                let allow_no_cb = msym == SYM_RPC && g_n_i1[sfn] < 0
                if nargs != expected_params + 1 && !(allow_no_cb && nargs == expected_params) {
                    c_diag_error(mut c, 
                        "arity_mismatch",
                        str.concat("RPC call `", str.concat(sname, str.concat(".", str.concat(c_sym_str(c, msym), str.concat("` expects ", str.concat(str.from_i64(expected_params), str.concat(" argument(s) plus a callback closure, got ", str.from_i64(nargs)))))))),
                        g_n_start[e], g_n_end[e], ""
                    )
                }
                var ai: i64 = 0
                while ai < nargs {
                    let arg = ast_child(e, ai)
                    let aval: i64 = g_n_i0[arg]
                    if ai < expected_params {
                        var pcnt: i64 = 0
                        var pty: i64 = TY_ANY
                        var pj: i64 = 0
                        while pj < fcl {
                            let ch = ast_child(sfn, pj)
                            if g_n_kind[ch] == NK_PARAM {
                                if pcnt == ai { pty = chk_ty_from_type_node(mut c, g_n_i1[ch]); break }
                                pcnt += 1
                            }
                            pj += 1
                        }
                        let aty = check_expr(mut c, aval, false)
                        if pty != TY_ANY && aty != TY_ANY && pty != aty {
                            c_diag_error(mut c, 
                                "type_mismatch",
                                str.concat("RPC argument type mismatch for `", str.concat(sname, str.concat("`: expected `", str.concat(chk_ty_label(pty), str.concat("`, found `", str.concat(chk_ty_label(aty), "`")))))),
                                g_n_start[aval], g_n_end[aval], ""
                            )
                        }
                    } else {
                        let sh0 = c.cl_hint_p0
                        let sh1 = c.cl_hint_p1
                        if msym == SYM_RPC_WITH_STATUS {
                            c.cl_hint_p0 = TY_INT
                            c.cl_hint_p1 = ret_ty
                        } else {
                            c.cl_hint_p0 = ret_ty
                            c.cl_hint_p1 = TY_ANY
                        }
                        let _ = check_expr(mut c, aval, false)
                        c.cl_hint_p0 = sh0
                        c.cl_hint_p1 = sh1
                    }
                    ai += 1
                }
                c.last_tn = 0
                return TY_ANY
            }
        }

        // Honest lossless primitive widening: `T.from(x)` on integer/float primitive types
        if recv >= 0 && g_n_kind[recv] == NK_PATH && loc_find_sym(mut c, g_n_sym0[recv]) < 0 && msym == SYM_FROM && nargs == 1 &&
            ((sym_flags(g_n_sym0[recv]) & (SYMF_PRIM_INT | SYMF_PRIM_FLOAT)) != 0)
        {
            let p_sym: i64 = g_n_sym0[recv]
            let a0: i64 = g_n_i0[ast_child(e, 0)]
            g_rp_a[e] = -1
            chk_rp_args(e)
            chk_rp_ety(e, rp_sym_rt(p_sym))
            let aty = check_expr(mut c, a0, false)
            let aity = c.last_ity
            if !chk_is_lossless_conv(p_sym, aty, aity) {
                let ds = c_sym_str(c, p_sym)
                c_diag_error(mut c,
                    "lossy_conversion",
                    str.concat("`", str.concat(ds, ".from(...)` requires a lossless widening conversion")),
                    g_n_start[e], g_n_end[e],
                    str.concat("use `", str.concat(ds, str.concat(".try_from(x)` for checked narrowing or `x.truncate[", str.concat(ds, "]()` for explicit truncation"))))
                )
            }
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = chk_ity_from_sym(p_sym)
            c.last_prov = 0
            c.last_arena = 0
            return if (sym_flags(p_sym) & SYMF_PRIM_FLOAT) != 0 { TY_FLOAT } else { TY_INT }
        }

        let recv_ty = check_expr(mut c, recv, false)
        var mcall_div = c.last_diverges != 0
        let r_fty = c.last_field_ty
        c.call_recv_fty = r_fty
        let r_tn = c.last_tn
        let r_tnode = c.last_tnode
        let r_prov = c.last_prov
        let r_arena = c.last_arena
        let r_is_ref = c.last_is_ref_val
        let r_is_mut = c.last_is_mut
        let r_tup = c.last_tup
        let r_ity = c.last_ity
        var mod_fn_node: i64 = -1
        var static_impl_fn: i64 = -1
        var is_mod_call = false
        var recv_is_path = recv >= 0 && g_n_kind[recv] == NK_PATH
        var recv_sym: i64 = if recv_is_path { g_n_sym0[recv] } else { 0 }

        // Explicit primitive conversion / wrapping / saturating methods
        if (msym == SYM_TRUNCATE || msym == SYM_SATURATE || msym == SYM_BITCAST) && nargs == 0 && ast_targ_count(e) == 1 {
            let tnode = ast_targ_at(e, 0)
            let rty = chk_ty_from_type_node(mut c, tnode)
            g_rp_a[e] = -1
            if rty == TY_INT { chk_rp_ety(e, chk_rt_of_type(mut c, tnode)) }
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = if g_n_kind[tnode] == NK_TY_PATH { chk_ity_from_sym(g_n_sym1[tnode]) } else { 0 }
            c.last_prov = 0
            c.last_arena = 0
            return rty
        }
        if (msym == SYM_WRAPPING_ADD || msym == SYM_WRAPPING_SUB || msym == SYM_WRAPPING_MUL ||
            msym == SYM_SATURATING_ADD || msym == SYM_SATURATING_SUB || msym == SYM_SATURATING_MUL) && nargs == 1
        {
            g_rp_a[e] = -1
            chk_rp_args(e)
            let _ = check_expr(mut c, g_n_i0[ast_child(e, 0)], false)
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_prov = 0
            c.last_arena = 0
            return recv_ty
        }

        // Enum variant payload construction: `E.Int(...)` or `mod.E.Int(...)`
        if recv_is_path && loc_find_sym(mut c, recv_sym) < 0 {
            let en = chk_resolve_enum_node(mut c, recv_sym)
            if en >= 0 {
                if recv_sym != CS_SELF_UPPER && c_resolve_local_sym(mut c, c.cur_mod, recv_sym) != en {
                    chk_warn_deprecated(mut c, en, e, c_sym_str(c, recv_sym))
                }
                let vnode = chk_find_enum_variant(en, msym)
                if vnode >= 0 {
                    g_rp_a[e] = -1
                    chk_check_variant_call(mut c, en, vnode, e, str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))))
                    c.last_tn = g_n_sym0[en]
                    c.last_tnode = en + 1
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_NAMED
                }
                if chk_impl_method_by_tnode(en + 1, msym) < 0 {
                    c_diag_error(mut c, 
                        "unknown_variant",
                        str.concat("enum `", str.concat(c_sym_str(c, recv_sym), str.concat("` has no variant `", str.concat(c_sym_str(c, msym), "`")))),
                        g_n_start[e], g_n_end[e],
                        chk_suggest_type_member(c, en, c_sym_str(c, msym), MEM_KIND_VARIANTS)
                    )
                    c.last_tn = g_n_sym0[en]
                    c.last_tnode = en + 1
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_NAMED
                }
            }
        } else if recv >= 0 && g_n_kind[recv] == NK_FIELD_ACCESS {
            let rbase: i64 = g_n_i0[recv]
            if rbase >= 0 && g_n_kind[rbase] == NK_PATH && loc_find_sym(mut c, g_n_sym0[rbase]) < 0 {
                let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[rbase])
                if tmod >= 0 {
                    let mem = c_resolve_member_sym(mut c, tmod, g_n_sym0[recv])
                    if mem >= 0 && g_n_kind[mem] == NK_ENUM {
                        let vnode = chk_find_enum_variant(mem, msym)
                        if vnode >= 0 {
                            g_rp_a[e] = -1
                            chk_check_variant_call(mut c, mem, vnode, e, str.concat(c_sym_str(c, g_n_sym0[mem]), str.concat(".", c_sym_str(c, msym))))
                            c.last_tn = g_n_sym0[mem]
                            c.last_tnode = mem + 1
                            c.last_tup = 0
                            c.last_ity = 0
                            return TY_NAMED
                        }
                        if chk_impl_method_by_tnode(mem + 1, msym) < 0 {
                            c_diag_error(mut c, 
                                "unknown_variant",
                                str.concat("enum `", str.concat(c_sym_str(c, g_n_sym0[mem]), str.concat("` has no variant `", str.concat(c_sym_str(c, msym), "`")))),
                                g_n_start[e], g_n_end[e],
                                chk_suggest_type_member(c, mem, c_sym_str(c, msym), MEM_KIND_VARIANTS)
                            )
                            c.last_tn = g_n_sym0[mem]
                            c.last_tnode = mem + 1
                            c.last_tup = 0
                            c.last_ity = 0
                            return TY_NAMED
                        }
                    }
                    if mem >= 0 && (g_n_kind[mem] == NK_STRUCT || g_n_kind[mem] == NK_ENUM) {
                        static_impl_fn = chk_impl_method_by_tnode(mem + 1, msym)
                    }
                }
            }
        }

        if recv_is_path && loc_find_sym(mut c, recv_sym) < 0 {
            let tmod = mod_resolve_alias_sym(c.cur_mod, recv_sym)
            if tmod >= 0 {
                is_mod_call = true
                let sym = c_resolve_member_sym(mut c, tmod, msym)
                if sym < 0 {
                    c_diag_error(mut c, 
                        "unknown_module_item",
                        str.concat("module `", str.concat(g_mod_key.get(tmod), str.concat("` has no item `", str.concat(c_sym_str(c, msym), "`")))),
                        g_n_start[e], g_n_end[e],
                        chk_suggest_mod_member(c, tmod, c_sym_str(c, msym))
                    )
                } else if tmod != c.cur_mod && c.res_pub == 0 {
                    c_diag_error(mut c, 
                        "private_item",
                        str.concat("item `", str.concat(c_sym_str(c, msym), str.concat("` in module `", str.concat(g_mod_key.get(tmod), "` is private")))),
                        g_n_start[e], g_n_end[e], "mark it `pub` to access from another module"
                    )
                } else if g_n_kind[sym] == NK_FN {
                    mod_fn_node = sym
                }
            } else {
                check_builtin_effect_call_sym(mut c, recv_sym, msym, g_n_start[e], g_n_end[e])
                if g_eff_map.contains(recv_sym) {
                    check_effect_requirement(mut c, recv_sym, str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))), g_n_start[e], g_n_end[e])
                }
                let sd = chk_resolve_struct_node(mut c, recv_sym)
                let ed = if sd < 0 { chk_resolve_enum_node(mut c, recv_sym) } else { sd }
                if ed >= 0 {
                    static_impl_fn = chk_impl_method_by_tnode(ed + 1, msym)
                }
            }
        }
        // Width of a bounds-checked access: > 0 on the receiver, < 0 on the first argument
        var ob_w: i64 = 0
        if msym == SYM_BYTE_AT {
            if is_mod_call && nargs == 2 && mod_fn_node >= 0 && g_n_mod[mod_fn_node] == g_chk_mod_std_str {
                ob_w = 0 - 1
            } else if !is_mod_call && nargs == 1 && recv_ty == TY_STR {
                ob_w = 1
            }
        }
        if recv_is_path && nargs >= 2 && (sym_flags(recv_sym) & SYMF_SIMD) != 0 {
            if msym == SYM_LOAD {
                let bw = sym_simd_w(recv_sym)
                if bw > 0 { ob_w = 0 - (bw) }
            } else if msym == SYM_LOAD_VEC || msym == SYM_LOAD_I8 || msym == SYM_LOAD_U8 {
                let ln = sym_simd_ln(recv_sym)
                if ln > 0 { ob_w = 0 - (ln) }
            } else if msym == SYM_LOAD_I16 || msym == SYM_LOAD_U16 {
                let ln = sym_simd_ln(recv_sym)
                if ln > 0 { ob_w = 0 - (ln * 2) }
            }
        }
        if nargs >= 1 {
            if msym == CS_READ_U16_LE || msym == CS_READ_U16_BE || msym == CS_WRITE_U16_LE {
                ob_w = 2
            } else if msym == CS_READ_U32_LE || msym == CS_READ_U32_BE || msym == CS_READ_I32_LE ||
                msym == SYM_READ_F32_LE || msym == CS_WRITE_U32_LE || msym == CS_WRITE_F32_LE {
                ob_w = 4
            } else if msym == CS_READ_U64_LE || msym == CS_READ_U64_BE || msym == CS_READ_I64_LE ||
                msym == SYM_READ_F64_LE || msym == CS_WRITE_U64_LE || msym == CS_WRITE_F64_LE {
                ob_w = 8
            }
        }
        if nargs >= 2 && (msym == SYM_STORE || msym == SYM_STORE_VEC) && (sym_flags(r_tn) & SYMF_SIMD) != 0 {
            if msym == SYM_STORE {
                let bw = sym_simd_w(r_tn)
                if bw > 0 { ob_w = 0 - (bw) }
            } else {
                let ln = sym_simd_ln(r_tn)
                if ln > 0 { ob_w = 0 - (ln) }
            }
        }
        if ob_w != 0 {
            let w = if ob_w < 0 { 0 - ob_w } else { ob_w }
            rp_obligation(e, RPB_BOUNDS | (if ob_w < 0 { RPB_ARGBASE } else { 0 }) | (w << 8), c.cur_task_idx)
        }
        var is_user_mut_self = false
        var is_user_take_self = false
        var declared_read = false
        var is_ui_handle = false
        var ui_method: i64 = -1
        var impl_fn_node: i64 = -1
        if !is_mod_call && (r_tn > 0 || r_tnode >= 1) {
            is_ui_handle = r_tn > 0 && (sym_flags(r_tn) & SYMF_UI_HANDLE) != 0
            var imf: i64 = -1
            if r_tnode >= 1 { imf = chk_impl_method_by_tnode(r_tnode, msym) }
            if imf < 0 && r_tn > 0 { imf = chk_impl_method(mut c, r_tn, msym) }
            if imf < 0 && recv_ty == TY_SIMD && r_tn > 0 && g_chk_mod_std_simd >= 0 {
                let pair = sym_concat_dot_ro(r_tn, msym)
                imf = g_impl_fn.get_or((g_chk_mod_std_simd << 32) | (pair & 0xFFFFFFFF), -1)
            }
            impl_fn_node = imf
            if is_ui_handle {
                ui_method = imf
                if ui_method < 0 && g_chk_mod_std_ui >= 0 {
                    let pair = sym_concat_dot_ro(r_tn, msym)
                    ui_method = g_impl_fn.get_or((g_chk_mod_std_ui << 32) | (pair & 0xFFFFFFFF), -1)
                }
            }
            if imf >= 0 && ast_clen(imf) > 0 {
                let p0 = ast_child(imf, 0)
                if g_n_kind[p0] == NK_PARAM && g_n_i2[p0] != 0 {
                    is_user_mut_self = g_n_i0[p0] == PM_MUT
                    is_user_take_self = g_n_i0[p0] == PM_TAKE
                    declared_read = g_n_i0[p0] == PM_READ
                }
            }
        }
        let mproj_mark: i64 = c.call_mproj_stk.len()
        let self_split: i64 = if impl_fn_node >= 0 && ast_clen(impl_fn_node) > 0 &&
            g_n_kind[ast_child(impl_fn_node, 0)] == NK_PARAM && g_n_i2[ast_child(impl_fn_node, 0)] != 0
        {
            g_n_sym1[ast_child(impl_fn_node, 0)]
        } else { 0 }
        let mfl = sym_flags(msym)
        let drops_elems = r_tn == SYM_VEC && ((mfl & SYMF_SHRINKING_MTH) != 0 || msym == SYM_SET_LEN || msym == SYM_SWAP_REMOVE)
        c.call_mut_self = if is_user_mut_self { 1 } else if drops_elems { 2 } else if r_tn == SYM_VEC && (mfl & SYMF_MUTATING_MTH) != 0 { 3 } else { 0 }
        if impl_fn_node >= 0 && c.cur_fn_is_generic_tmpl == 0 { chk_check_copy_out(mut c, impl_fn_node, msym, g_n_start[e], g_n_end[e]) }
        let is_readonly_overload = declared_read || (msym == SYM_KEY && nargs == 0) ||
            (msym == SYM_TEXT && nargs == 0) || (msym == SYM_CLEAR && nargs == 1)
        let is_auto_close = c.in_use_close != 0 && str.eq(c_sym_str(c, msym), "close")
        if is_auto_close && r_tnode >= 1 && impl_fn_node < 0 {
            c_diag_error(mut c,
                "undefined_method",
                str.concat("`use` binding of type `", str.concat(c_sym_str(c, g_n_sym0[r_tnode - 1]), "` has no `.close()` method")),
                g_n_start[e], g_n_end[e],
                "implement `fn close(mut self)` or `fn close(take self)` on the type, or use `let` instead of `use`"
            )
        }
        if is_user_take_self {
            if !is_auto_close {
                c.last_tn = r_tn
                c.last_tnode = r_tnode
                c.last_prov = 0
                c.last_is_ref_val = r_is_ref
                chk_move_out(mut c, recv, recv_ty, 1, -1)
            }
        } else if !is_mod_call && r_tn == SYM_VEC && (msym == SYM_CLEAR || msym == SYM_TRUNCATE) {
            let rrs = root_place_sym(recv)
            let rli = if rrs > 0 { loc_find_sym(mut c, rrs) } else { -1 }
            if rli >= 0 && (c.loc_flags[rli] & LF_MUST_ELEM) != 0 {
                c_diag_error(mut c,
                    "cannot_drop_must",
                    str.concat("cannot call `.clear()` / `.truncate()` on `Vec` containing linear `must` elements (`", str.concat(c_sym_str(c, rrs), "`)")),
                    g_n_start[e], g_n_end[e],
                    "consume elements explicitly with `.pop()` or `for take x in vec { ... }`"
                )
            }
        }
        if !is_user_take_self && !is_mod_call && !is_ui_handle && !is_readonly_overload && !is_auto_close && recv_ty != TY_SIMD &&
            ((mfl & SYMF_MUTATING_MTH) != 0 || is_user_mut_self)
        {
            if r_is_ref != 0 && r_is_mut == 0 {
                c_diag_error(mut c, 
                    "cannot_mutate_ref",
                    str.concat("cannot call mutating method `", str.concat(c_sym_str(c, msym), "` on immutable reference")),
                    g_n_start[recv], g_n_end[recv],
                    "return or bind a `ref mut` instead"
                )
            } else {
                check_place_mutable(mut c, recv, g_n_start[recv], g_n_end[recv])
            }
            let rroot = root_place_sym(recv)
            let rproj = place_proj_key(recv)
            if is_user_mut_self && self_split > 0 && str.len(rproj) > 0 {
                let sp_s = c_sym_str(c, self_split)
                let parts = str.split(sp_s, "|")
                var pi_s: i64 = 0
                while pi_s < parts.len() {
                    let fnm = parts.get(pi_s)
                    if str.len(fnm) > 0 {
                        let fproj = str.concat(rproj, str.concat(".", fnm))
                        check_active_borrows_proj(mut c, fproj, rroot, false, g_n_start[recv], g_n_end[recv])
                        c.call_mproj_stk.push(c_intern_local(mut c, fproj))
                    }
                    pi_s += 1
                }
            } else {
                check_active_borrows(mut c, recv, false, g_n_start[recv], g_n_end[recv])
                if is_user_mut_self && str.len(rproj) > 0 {
                    c.call_mproj_stk.push(c_intern_local(mut c, rproj))
                }
            }
        }
        var chk_fn_node: i64 = mod_fn_node
        var chk_fn_skip_self: i64 = 0
        if chk_fn_node < 0 && static_impl_fn >= 0 && g_n_i2[static_impl_fn] >= 0 {
            chk_fn_node = static_impl_fn
        } else if chk_fn_node < 0 && impl_fn_node >= 0 && g_n_i2[impl_fn_node] >= 0 && !is_ui_handle && r_tnode >= 1 {
            chk_fn_node = impl_fn_node
            if ast_clen(impl_fn_node) > 0 {
                let p0 = ast_child(impl_fn_node, 0)
                if g_n_kind[p0] == NK_PARAM && g_n_i2[p0] != 0 { chk_fn_skip_self = 1 }
            }
        }
        // Body-less declarations (e.g. std runtime handle, UI, and SIMD methods)
        // have no body node (`g_n_i2 < 0`), so `chk_fn_node` stays -1. Their
        // `NK_PARAM` type signatures and arities are still authoritative: use a
        // separate signature node so mismatched pointers/types/arities are rejected.
        var sig_fn_node: i64 = chk_fn_node
        var sig_skip_self: i64 = chk_fn_skip_self
        if sig_fn_node < 0 && static_impl_fn >= 0 {
            sig_fn_node = static_impl_fn
        } else if sig_fn_node < 0 && is_ui_handle && ui_method >= 0 && (r_tnode < 1 || g_n_mod[r_tnode - 1] == g_n_mod[ui_method]) {
            sig_fn_node = ui_method
            if ast_clen(ui_method) > 0 {
                let p0 = ast_child(ui_method, 0)
                if g_n_kind[p0] == NK_PARAM && g_n_i2[p0] != 0 { sig_skip_self = 1 }
            }
        } else if sig_fn_node < 0 && impl_fn_node >= 0 && !is_ui_handle && (r_tnode >= 1 || recv_ty == TY_SIMD) {
            sig_fn_node = impl_fn_node
            if ast_clen(impl_fn_node) > 0 {
                let p0 = ast_child(impl_fn_node, 0)
                if g_n_kind[p0] == NK_PARAM && g_n_i2[p0] != 0 { sig_skip_self = 1 }
            }
        }
        // Method call deprecation check (module functions, impl methods, UI methods)
        var method_decl: i64 = mod_fn_node
        if method_decl < 0 { method_decl = static_impl_fn }
        if method_decl < 0 { method_decl = impl_fn_node }
        if method_decl < 0 { method_decl = ui_method }
        chk_warn_deprecated(mut c, method_decl, e, c_sym_str(c, msym))
        var sfcl: i64 = if sig_fn_node >= 0 { ast_clen(sig_fn_node) } else { 0 }
        // `std.http.Response` has short overloads handled in mir_lower:
        //   html/text/json(body: str)  -> status defaults to 200 (shift param index by 1)
        //   redirect(location: str)    -> status defaults to 302
        //   empty()                    -> status defaults to 204
        var sig_param_shift: i64 = 0
        var sig_short_overload = false
        if sig_fn_node >= 0 && chk_fn_node < 0 && sig_fn_node == static_impl_fn &&
            g_n_mod[static_impl_fn] >= 0 &&
            g_mod_key_sym[g_n_mod[static_impl_fn]] == SYM_MOD_STD_HTTP &&
            g_n_sym1[static_impl_fn] == SYM_RESPONSE
        {
            let rms = c_sym_str(c, msym)
            if nargs == 1 && (str.eq(rms, "html") || str.eq(rms, "text") || str.eq(rms, "json")) {
                sig_param_shift = 1
                sig_short_overload = true
            } else if (nargs == 1 && str.eq(rms, "redirect")) || (nargs == 0 && str.eq(rms, "empty")) {
                sig_short_overload = true
            }
        }
        var mfcl: i64 = if chk_fn_node >= 0 { ast_clen(chk_fn_node) } else { 0 }
        chk_rp_method(mut c, e, recv_ty, r_tn, r_tnode, is_mod_call, is_ui_handle, chk_fn_node, impl_fn_node, static_impl_fn)
        if msym == SYM_CLONE && nargs == 0 && chk_fn_node < 0 && static_impl_fn < 0 && !is_mod_call && !is_ui_handle && (recv_ty != TY_ANY || r_tn > 0) {
            return chk_clone(mut c, e, if recv_is_path { loc_find_sym(mut c, recv_sym) } else { -1 }, recv_ty, r_tn, r_tnode, r_tup, r_ity, r_fty)
        }
        var bsig: i64 = -1
        var b_tname: str = ""
        if sig_fn_node < 0 && !is_mod_call {
            if chk_is_vec_init(e) {
                bsig = chk_builtin_method_sig(c, true, TY_NAMED, SYM_VEC, msym)
                if bsig >= 0 { b_tname = "Vec" }
            } else if recv_is_path && loc_find_sym(mut c, recv_sym) < 0 &&
                (recv_sym == SYM_BYTES || recv_sym == SYM_STRVEC || recv_sym == SYM_SB || recv_sym == SYM_ARENA || recv_sym == SYM_VEC)
            {
                bsig = chk_builtin_method_sig(c, true, TY_NAMED, recv_sym, msym)
                if bsig >= 0 { b_tname = chk_builtin_target_label(TY_NAMED, recv_sym) }
            } else if r_tnode < 1 && (recv_ty == TY_STR || r_tn == SYM_STRVEC || r_tn == SYM_SB || r_tn == SYM_BYTES || r_tn == SYM_ARENA) {
                bsig = chk_builtin_method_sig(c, false, recv_ty, r_tn, msym)
                if bsig >= 0 { b_tname = chk_builtin_target_label(recv_ty, r_tn) }
            } else if r_tnode < 1 && r_tn == SYM_VEC && recv_is_path && msym != SYM_PUSH {
                let rli_sv = loc_find_sym(mut c, recv_sym)
                if rli_sv >= 0 && c.loc_velem[rli_sv] == TY_STR {
                    bsig = chk_builtin_method_sig(c, false, TY_NAMED, SYM_STRVEC, msym)
                    if bsig >= 0 { b_tname = "StrVec" }
                }
            }
        }
        if sig_fn_node >= 0 && !sig_short_overload {
            var expected_params: i64 = 0
            var pi: i64 = 0
            while pi < sfcl {
                if g_n_kind[ast_child(sig_fn_node, pi)] == NK_PARAM { expected_params += 1 }
                pi += 1
            }
            expected_params -= sig_skip_self
            let is_var = (g_n_i0[sig_fn_node] & FN_VARIADIC) != 0
            if (is_var && nargs < expected_params) || (!is_var && nargs != expected_params) {
                let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                let quant = if is_var { "at least " } else { "" }
                c_diag_error(mut c, 
                    "arity_mismatch",
                    str.concat("function `", str.concat(lbl, str.concat("` expects ", str.concat(quant, str.concat(str.from_i64(expected_params), str.concat(" argument(s), got ", str.from_i64(nargs))))))),
                    g_n_start[e], g_n_end[e], ""
                )
            }
        } else if bsig >= 0 {
            let bmin = bsig & 15
            let bmax = (bsig >> 4) & 15
            if nargs < bmin || nargs > bmax {
                let exp_s = if bmin == bmax {
                    str.from_i64(bmin)
                } else {
                    str.concat(str.from_i64(bmin), str.concat("..", str.from_i64(bmax)))
                }
                c_diag_error(mut c,
                    "arity_mismatch",
                    str.concat("function `", str.concat(b_tname, str.concat(".", str.concat(c_sym_str(c, msym), str.concat("` expects ", str.concat(exp_s, str.concat(" argument(s), got ", str.from_i64(nargs)))))))),
                    g_n_start[e], g_n_end[e], ""
                )
            }
        }
        let maprov_mark: i64 = c.call_arg_provs.len()
        var mp_cursor: i64 = 0
        var mp_idx: i64 = 0
        var i: i64 = 0
        while i < nargs {
            let arg = ast_child(e, i)
            let aval: i64 = g_n_i0[arg]
            var amode: i64 = g_n_i1[arg]
            var param_node: i64 = -1
            var param_ty_node: i64 = -1
            if sig_fn_node >= 0 {
                let want_idx = i + sig_skip_self + sig_param_shift
                while mp_cursor < sfcl {
                    let ch = ast_child(sig_fn_node, mp_cursor)
                    mp_cursor += 1
                    if g_n_kind[ch] == NK_PARAM {
                        if mp_idx == want_idx {
                            if chk_fn_node >= 0 && g_n_i0[ch] != PM_READ { amode = g_n_i0[ch] }
                            param_node = ch
                            param_ty_node = g_n_i1[ch]
                            mp_idx += 1
                            break
                        }
                        mp_idx += 1
                    }
                }
            }
            g_rp_a[arg] = 1 + amode
            let sh0 = c.cl_hint_p0
            let sh1 = c.cl_hint_p1
            let stn0 = c.cl_hint_tn0
            let sht0 = c.cl_hint_p0_ty
            let sht1 = c.cl_hint_p1_ty
            let saved_sync_lock = c.in_sync_lock
            var cb_ty: i64 = -1
            if ui_method >= 0 && i + 1 < ast_clen(ui_method) && g_n_kind[aval] == NK_CLOSURE {
                cb_ty = g_n_i1[ast_child(ui_method, i + 1)]
            } else if param_ty_node >= 0 && g_n_kind[param_ty_node] == NK_TY_FN && g_n_kind[aval] == NK_CLOSURE {
                cb_ty = param_ty_node
            }
            if cb_ty >= 0 && g_n_kind[cb_ty] == NK_TY_FN {
                let p0 = if ast_clen(cb_ty) > 0 { ast_child(cb_ty, 0) } else { -1 }
                let p1 = if ast_clen(cb_ty) > 1 { ast_child(cb_ty, 1) } else { -1 }
                let smod_h = c.cur_mod
                if p0 >= 0 { c.cur_mod = g_n_mod[p0] }
                c.cl_hint_p0 = chk_ty_from_type_node(mut c, p0)
                c.cl_hint_tn0 = if c.cl_hint_p0 == TY_NAMED { chk_tname_from_type_node(mut c, p0) } else { 0 }
                if p1 >= 0 { c.cur_mod = g_n_mod[p1] }
                c.cl_hint_p1 = chk_ty_from_type_node(mut c, p1)
                c.cur_mod = smod_h
                c.cl_hint_p0_ty = p0
                c.cl_hint_p1_ty = p1
            }
            if g_n_kind[aval] == NK_CLOSURE && !is_mod_call && r_tn > 0 {
                let rt_s = c_sym_str(c, r_tn)
                var mn_s = c_sym_str(c, msym)
                if str.starts_with(mn_s, "__mono_mth_") { mn_s = str.slice(mn_s, 11, str.len(mn_s)) }
                if (str.starts_with(rt_s, "Mutex") || str.starts_with(rt_s, "__mono_Mutex") || str.starts_with(rt_s, "__mono_gm_std_sync__Mutex__")) &&
                    (str.starts_with(mn_s, "with_lock") || str.starts_with(mn_s, "try_with_lock"))
                {
                    c.in_sync_lock += 1
                } else if (str.starts_with(rt_s, "RwLock") || str.starts_with(rt_s, "__mono_RwLock") || str.starts_with(rt_s, "__mono_gm_std_sync__RwLock__")) &&
                    (str.starts_with(mn_s, "read") || str.starts_with(mn_s, "try_read") ||
                     str.starts_with(mn_s, "write") || str.starts_with(mn_s, "try_write"))
                {
                    c.in_sync_lock += 1
                }
            }
            if i == 0 {
                let mn_s = c_sym_str(c, msym)
                let is_nonscoped_spawn =
                    (is_mod_call && mod_fn_node >= 0 && g_chk_mod_std_thread >= 0 &&
                        g_n_mod[mod_fn_node] == g_chk_mod_std_thread && chk_mth_base_is(mn_s, "spawn")) ||
                    (!is_mod_call && chk_is_std_mod_struct(mut c, r_tnode, r_tn, g_chk_mod_std_thread, "ThreadPool") &&
                        (chk_mth_base_is(mn_s, "submit") || chk_mth_base_is(mn_s, "try_submit")))
                if is_nonscoped_spawn {
                    chk_check_spawn_arg(mut c, aval, SEND_DETACHED)
                } else {
                    let is_thread_scoped_spawn = !is_mod_call &&
                        chk_is_std_mod_struct(mut c, r_tnode, r_tn, g_chk_mod_std_thread, "Scope") &&
                        chk_mth_base_is(mn_s, "spawn")
                    let is_task_scoped_spawn = !is_mod_call && c.in_deterministic == 0 &&
                        chk_is_std_mod_struct(mut c, r_tnode, r_tn, g_chk_mod_std_task, "TaskScope") &&
                        chk_mth_base_is(mn_s, "spawn")
                    if is_thread_scoped_spawn || is_task_scoped_spawn {
                        chk_check_spawn_arg(mut c, aval, SEND_SCOPED)
                    }
                }
            }
            let into_vec = !is_mod_call && msym == SYM_PUSH && i == 0 && r_tn == SYM_VEC && amode != PM_TAKE
            if amode == PM_TAKE || into_vec { chk_move_begin(mut c, aval, if into_vec { 0 } else { 1 }, param_ty_node) }
            let aty = check_expr(mut c, aval, false)
            if c.last_diverges != 0 { mcall_div = true }
            let atn = c.last_tn
            let atnode = c.last_tnode
            let atup = c.last_tup
            let aity = c.last_ity
            let aprov = c.last_prov
            if into_vec { chk_move_out(mut c, aval, aty, 0, -1) }
            let a_prov = aprov
            let a_is_ref = c.last_is_ref_val
            let aarena = c.last_arena
            c.call_arg_provs.push(aprov)
            c.call_arg_arenas.push(aarena)
            c.cl_hint_p0 = sh0
            c.cl_hint_p1 = sh1
            c.cl_hint_tn0 = stn0
            c.cl_hint_p0_ty = sht0
            c.cl_hint_p1_ty = sht1
            c.in_sync_lock = saved_sync_lock
            if param_ty_node >= 0 {
                chk_check_callable_qual(mut c, param_ty_node, aval, aprov, g_n_start[aval], g_n_end[aval])
                let ptk: i64 = g_n_kind[param_ty_node]
                let pty_m = chk_ty_from_type_node(mut c, param_ty_node)
                let p_may_alias = g_chk_has_alias != 0 && ptk == NK_TY_PATH && (sym_flags(g_n_sym1[param_ty_node]) & SYMF_PRIM_ANY) == 0
                // Body-less `std.ui` declarations and `UiNode.prop_f64` explicitly
                // convert numeric `i64 <-> f64` arguments in mir_lower (`ml_ui_method`
                // / `ml_to_f64_numeric`). Keep all other body-less stdlib calls strict
                // so `i64`/`f64` bitcast mismatches and narrow-int/refinement checks
                // are never bypassed.
                let allow_num_coerce = chk_fn_node < 0 && sig_fn_node >= 0 && pty_m != aty &&
                    ((g_n_mod[sig_fn_node] >= 0 && g_n_mod[sig_fn_node] == g_chk_mod_std_ui &&
                        (pty_m == TY_INT || pty_m == TY_FLOAT) &&
                        (aty == TY_INT || aty == TY_FLOAT)) ||
                     (r_tn == SYM_UINODE && msym == SYM_PROP_F64 && i == 1 && pty_m == TY_FLOAT && aty == TY_INT &&
                        g_n_mod[sig_fn_node] >= 0 && g_mod_key_sym[g_n_mod[sig_fn_node]] == SYM_MOD_STD_WEB))
                if !allow_num_coerce && !(!p_may_alias && ptk == NK_TY_PATH && pty_m == aty && pty_m != TY_NAMED && (pty_m != TY_INT || chk_ity_from_sym(g_n_sym1[param_ty_node]) == ITY_NONE)) {
                    let saved_osym = c.cur_owner_sym
                    let saved_otn = c.cur_owner_tnode
                    if sig_fn_node >= 0 && (sig_fn_node == impl_fn_node || sig_fn_node == ui_method) && r_tnode >= 1 {
                        c.cur_owner_sym = g_n_sym0[r_tnode - 1]
                        c.cur_owner_tnode = r_tnode
                    } else if sig_fn_node >= 0 && (sig_fn_node == static_impl_fn || sig_fn_node == impl_fn_node || sig_fn_node == ui_method) {
                        let osym = g_n_sym1[sig_fn_node]
                        if osym > 0 {
                            c.cur_owner_sym = osym
                            var od = c_resolve_local_sym(mut c, g_n_mod[sig_fn_node], osym)
                            c.cur_owner_tnode = if od >= 0 && (g_n_kind[od] == NK_STRUCT || g_n_kind[od] == NK_ENUM) { od + 1 } else { TNODE_NONE }
                        }
                    }
                    chk_check_value_lazy(mut c, 
                        pty_m,
                        chk_tnode_from_type_node(mut c, param_ty_node),
                        chk_tup_from_type_node(mut c, param_ty_node),
                        chk_ity_from_type_node(mut c, param_ty_node),
                        param_ty_node,
                        aty, atnode, atup, aity, aval, param_node,
                        CHK_CTX_MARG, if recv_is_path { recv_sym } else { 0 }, msym,
                        g_n_start[aval], g_n_end[aval]
                    )
                    c.cur_owner_sym = saved_osym
                    c.cur_owner_tnode = saved_otn
                }
            }
            if !is_mod_call && msym == SYM_PUSH && amode != PM_TAKE && !into_vec { chk_stored(mut c, aval, aty, atn, atnode, atup) }
            let declared_ety = if !is_mod_call && msym == SYM_PUSH && i == 0 && r_tn == SYM_VEC { chk_elem_ty_node(mut c, if recv_is_path { loc_find_sym(mut c, recv_sym) } else { -1 }, r_fty) } else { -1 }
            chk_check_elem(mut c, declared_ety, aty, atnode, atup, aity, aval, arg, "argument type mismatch for `Vec.push`: ")
            if bsig >= 0 {
                chk_check_builtin_arg(mut c, bsig, i, b_tname, msym, aty, atnode, atup, aval)
            }
            if !is_mod_call && msym == SYM_PUSH && i == 0 && r_tn == SYM_VEC {
                if recv_is_path {
                    let rli = loc_find_sym(mut c, recv_sym)
                    if rli >= 0 && aty != TY_ANY {
                        let cur_ve: i64 = c.loc_velem[rli]
                        if cur_ve == TY_ANY {
                            if c.cloned_early.len() > 0 && (g_n_kind[aval] == NK_ARRAY_LIT || (g_n_kind[aval] == NK_TUPLE && chk_lit_ty(aval) >= 0) || chk_type_owns(mut c, aty, atn, atnode, atup)) && chk_cloned_early(c, c.loc_uid[rli]) {
                                c_diag_error(mut c, "missing_type", str.concat("`", str.concat(c_sym_str(c, recv_sym), "` was cloned before it was known what it holds")), g_n_start[aval], g_n_end[aval], "give it a type where it is declared: `Vec[T]`")
                            }
                            c.loc_velem[rli] = aty
                            c.fn_has_velem = 1
                            if atnode >= 1 && g_n_kind[atnode - 1] == NK_STRUCT {
                                c.loc_velem_tnode[rli] = atnode
                                if c.loc_stmt_id[rli] >= 0 {
                                    c.out_vec_elem_stmts.push(c.loc_stmt_id[rli])
                                    c.out_vec_elem_vals.push(atnode)
                                }
                            } else if atnode >= 1 {
                                c.loc_velem_tnode[rli] = atnode
                            } else if aty == TY_FLOAT && c.loc_stmt_id[rli] >= 0 {
                                c.out_f64_vecs.push(c.loc_stmt_id[rli])
                            } else if aty == TY_BOOL && c.loc_stmt_id[rli] >= 0 {
                                c.out_vec_elem_stmts.push(c.loc_stmt_id[rli])
                                c.out_vec_elem_vals.push(-1)
                            } else if aty == TY_STR && c.loc_stmt_id[rli] >= 0 {
                                c.out_vec_elem_stmts.push(c.loc_stmt_id[rli])
                                c.out_vec_elem_vals.push(-2)
                            }
                        } else if declared_ety < 0 && cur_ve != aty {
                            c_diag_error(mut c, 
                                "type_mismatch",
                                str.concat("argument type mismatch for `Vec.push`: expected `", str.concat(chk_ty_label(cur_ve), str.concat("`, found `", str.concat(chk_ty_label(aty), "`")))),
                                g_n_start[aval], g_n_end[aval],
                                "keep element types consistent"
                            )
                        }
                    }
                }
                // Guard against pushing arena-allocated or escaping borrowed/local values into outer Vec
                if c.cur_fn_is_generic_tmpl == 0 {
                    let rrs = root_place_sym(recv)
                    let rli_root = if rrs > 0 { loc_find_sym(mut c, rrs) } else { -1 }
                    if (aarena > 0 || (c.cur_arena_depth > 0 && chk_is_arena_alloc_type(aty, atn, atnode, atup))) && c.arena_loc_marks.len() > 0 {
                        if rli_root < 0 || rli_root < c.arena_loc_marks[c.arena_loc_marks.len() - 1] {
                            c_diag_error(mut c, "arena_escape", "cannot push arena-allocated value into outer `Vec`", g_n_start[aval], g_n_end[aval], "allocate outside `with Arena.new()`")
                        }
                    }
                    if recv_is_path && amode != PM_TAKE && chk_is_noncopy_type(aty, atn, atnode, atup) {
                        let rli = loc_find_sym(mut c, recv_sym)
                        var aorig: i64 = aprov
                        if aorig == 0 && aval >= 0 && g_n_kind[aval] == NK_PATH &&
                            (chk_is_droppable_type(aty, atn, atnode) || aty == TY_STR)
                        {
                            let alidx = loc_find_sym(mut c, g_n_sym0[aval])
                            if alidx >= 0 && ((c.loc_flags[alidx] & LF_OWNED_VAL) != 0 || (c.loc_flags[alidx] & LF_TAKE_PARAM) != 0) {
                                aorig = alidx + 1
                            }
                        }
                        if aorig != 0 && aorig != PROV_STATIC_REF {
                            if rli < 0 {
                                c_diag_error(mut c, "borrowed_value_escape", "cannot push borrowed or local value into `static mut` `Vec`", g_n_start[aval], g_n_end[aval], "transfer ownership with `take` or clone it")
                            } else if (c.loc_flags[rli] & LF_PARAM) != 0 && (c.loc_flags[rli] & LF_TAKE_PARAM) == 0 {
                                let bad_o = chk_prov_has_non_self_origin(mut c, aorig, rli)
                                if bad_o > 0 {
                                    c_diag_error(mut c, "borrowed_value_escape", "cannot push borrowed or local value into `mut` parameter `Vec`", g_n_start[aval], g_n_end[aval], "transfer ownership with `take` or clone it")
                                }
                            } else {
                                let bad_inner = chk_prov_has_local_at_or_above(mut c, aorig, c.loc_blk_depth[rli] + 1)
                                if bad_inner > 0 {
                                    c_diag_error(mut c, 
                                        "dangling_ref_escape",
                                        str.concat("cannot push value borrowing inner local `", str.concat(chk_origin_label(mut c, bad_inner), "` into outer `Vec`")),
                                        g_n_start[aval], g_n_end[aval],
                                        "declare the value in the outer scope or clone it"
                                    )
                                } else {
                                    c.loc_prov[rli] = prov_union(mut c, c.loc_prov[rli], aorig)
                                }
                            }
                        }
                    }
                }
            }
            if amode == PM_TAKE {
                let explicit_take = g_n_i1[arg] == PM_TAKE
                let copy_implicit = !explicit_take && param_ty_node >= 0 && chk_is_copy_type_node(mut c, param_ty_node)
                if !copy_implicit {
                    c.last_tn = atn
                    c.last_tnode = atnode
                    c.last_prov = a_prov
                    c.last_is_ref_val = a_is_ref
                    chk_move_out(mut c, aval, aty, 1, param_ty_node)
                }
            } else if amode == PM_MUT {
                check_place_mutable(mut c, aval, g_n_start[aval], g_n_end[aval])
                check_active_borrows(mut c, aval, false, g_n_start[aval], g_n_end[aval])
                if !(recv_ty == TY_SIMD && (msym == SYM_STORE || msym == SYM_STORE_VEC)) {
                    dbm_invalidate_var(mut c, root_place_sym(aval))
                }
                let aproj = place_proj_key(aval)
                if str.len(aproj) > 0 {
                    let apsym = c_intern_local(mut c, aproj)
                    var mj: i64 = mproj_mark
                    let mlen = c.call_mproj_stk.len()
                    while mj < mlen {
                        let prev_psym = c.call_mproj_stk[mj]
                        if prev_psym == apsym || places_overlap(c_sym_str(c, prev_psym), aproj) {
                            c_diag_error(mut c,
                                "conflicting_mut_borrow",
                                str.concat("cannot mutably borrow `", str.concat(aproj, "` more than once at a time")),
                                g_n_start[aval], g_n_end[aval],
                                "use disjoint struct fields, `mut self.{...}` split borrows, or separate statements"
                            )
                        }
                        mj += 1
                    }
                    c.call_mproj_stk.push(apsym)
                }
            }
            i += 1
        }
        c.call_mproj_stk.set_len(mproj_mark)
        if c.in_sync_lock > 0 && recv_is_path {
            let rn = c_sym_str(c, recv_sym)
            let mn = c_sym_str(c, msym)
            let is_builtin_ctl = (str.eq(rn, "task") && (str.eq(mn, "sleep") || str.eq(mn, "race") || str.eq(mn, "all") || str.eq(mn, "timeout"))) ||
                (str.eq(rn, "Async") && str.eq(mn, "sleep")) ||
                (str.eq(rn, "Yield") && str.eq(mn, "yield"))
            let pair_ctl = sym_concat_dot_ro(recv_sym, msym)
            if is_builtin_ctl || (pair_ctl > 0 && g_ctl_ops.contains(pair_ctl)) {
                c_diag_error(mut c,
                    "cannot_suspend_under_lock",
                    str.concat("cannot invoke suspending `ctl` operation `", str.concat(rn, str.concat(".", str.concat(mn, "` while holding a synchronous lock")))),
                    g_n_start[e], g_n_end[e],
                    "release the lock before suspending or copy the needed data out of the critical section"
                )
            }
        }
        let must_fn_node = if mod_fn_node >= 0 { mod_fn_node } else { chk_fn_node }
        if discarded && must_fn_node >= 0 && (g_n_i0[must_fn_node] & FN_MUST) != 0 {
            let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
            c_diag_error(mut c, "unused_must", str.concat("unused `must` return value from `", str.concat(lbl, "`")), g_n_start[e], g_n_end[e], "bind, return, or handle the returned value")
        }
        if mod_fn_node >= 0 {
            let fflags: i64 = g_n_i0[mod_fn_node]
            if c.in_sync_lock > 0 && (fflags & FN_CTL) != 0 {
                let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                c_diag_error(mut c,
                    "cannot_suspend_under_lock",
                    str.concat("cannot invoke suspending `ctl` effect `", str.concat(lbl, "` while holding a synchronous lock")),
                    g_n_start[e], g_n_end[e],
                    "release the lock before suspending or copy the needed data out of the critical section"
                )
            }
            var ci: i64 = mp_cursor
            while ci < mfcl {
                let ch = ast_child(mod_fn_node, ci)
                let ck: i64 = g_n_kind[ch]
                if ck == NK_CLAUSE_EFF {
                    let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                    let decl_mod = if g_n_mod[mod_fn_node] >= 0 { g_n_mod[mod_fn_node] } else { c.cur_mod }
                    check_effect_requirement(mut c, el_resolved_clause_sym(decl_mod, g_n_sym0[ch]), lbl, g_n_start[e], g_n_end[e])
                }
                ci += 1
            }
            if (g_n_i0[mod_fn_node] & FN_HAS_REQ) != 0 {
                let lbl = if recv_is_path { str.concat(c_sym_str(c, recv_sym), str.concat(".", c_sym_str(c, msym))) } else { c_sym_str(c, msym) }
                check_call_preconds(mut c, mod_fn_node, e, -1, lbl)
            }
            let rty_n: i64 = g_n_i1[mod_fn_node]
            if chk_is_never_type_node(mut c, rty_n) { mcall_div = true }
            let rprov = chk_call_subst_ret_prov(mut c, mod_fn_node, e, -1, 0, maprov_mark, nargs)
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
            let res_ty = chk_fn_ret_ty_from_node(mut c, rty_n)
            let res_tn = chk_tname_from_type_node(mut c, rty_n)
            let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
            let res_tup = chk_tup_from_type_node(mut c, rty_n)
            c.last_tn = res_tn
            c.last_tnode = res_tnode
            c.last_tup = res_tup
            c.last_ity = chk_ity_from_type_node(mut c, rty_n)
            c.last_call_ty = rty_n
            c.last_prov = rprov
            c.last_is_ref_val = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
            c.last_is_mut = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
            c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
            c.last_diverges = if mcall_div { 1 } else { 0 }
            return if mcall_div { TY_ANY } else { res_ty }
        } else if static_impl_fn >= 0 {
            if (g_n_i0[static_impl_fn] & FN_HAS_REQ) != 0 {
                check_call_preconds(mut c, static_impl_fn, e, -1, c_sym_str(c, msym))
            }
            let rty_n: i64 = g_n_i1[static_impl_fn]
            let rprov = chk_call_subst_ret_prov(mut c, static_impl_fn, e, -1, 0, maprov_mark, nargs)
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
            if rty_n >= 0 {
                if chk_is_never_type_node(mut c, rty_n) { mcall_div = true }
                let saved_osym = c.cur_owner_sym
                let saved_otn = c.cur_owner_tnode
                let osym = g_n_sym1[static_impl_fn]
                if osym > 0 {
                    c.cur_owner_sym = osym
                    let od = c_resolve_local_sym(mut c, g_n_mod[static_impl_fn], osym)
                    if od >= 0 && (g_n_kind[od] == NK_STRUCT || g_n_kind[od] == NK_ENUM) { c.cur_owner_tnode = od + 1 }
                }
                let res_tn = chk_tname_from_type_node(mut c, rty_n)
                let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
                let res_tup = chk_tup_from_type_node(mut c, rty_n)
                c.last_tn = res_tn
                c.last_tnode = res_tnode
                c.last_tup = res_tup
                c.last_ity = chk_ity_from_type_node(mut c, rty_n)
                c.last_call_ty = rty_n
                let res_ty = chk_ty_from_type_node(mut c, rty_n)
                c.cur_owner_sym = saved_osym
                c.cur_owner_tnode = saved_otn
                c.last_prov = rprov
                c.last_is_ref_val = if g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
                c.last_is_mut = if g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
                c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
                c.last_diverges = if mcall_div { 1 } else { 0 }
                return if mcall_div { TY_ANY } else { res_ty }
            }
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_call_ty = -1
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = if mcall_div { 1 } else { 0 }
            return if mcall_div { TY_ANY } else { TY_UNIT }
        } else if impl_fn_node >= 0 {
            if (g_n_i0[impl_fn_node] & FN_HAS_REQ) != 0 {
                check_call_preconds(mut c, impl_fn_node, e, recv, c_sym_str(c, msym))
            }
            let rprov = chk_call_subst_ret_prov(mut c, impl_fn_node, e, recv, r_prov, maprov_mark, nargs)
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
            if r_tnode >= 1 && !is_ui_handle {
                let rty_n: i64 = g_n_i1[impl_fn_node]
                if rty_n >= 0 {
                    if chk_is_never_type_node(mut c, rty_n) { mcall_div = true }
                    let saved_osym = c.cur_owner_sym
                    let saved_otn = c.cur_owner_tnode
                    c.cur_owner_sym = g_n_sym0[r_tnode - 1]
                    c.cur_owner_tnode = r_tnode
                    let res_tn = chk_tname_from_type_node(mut c, rty_n)
                    let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
                    let res_tup = chk_tup_from_type_node(mut c, rty_n)
                    c.last_tn = res_tn
                    c.last_tnode = res_tnode
                    c.last_tup = res_tup
                    c.last_ity = chk_ity_from_type_node(mut c, rty_n)
                    c.last_call_ty = rty_n
                    let res_ty = chk_ty_from_type_node(mut c, rty_n)
                    c.cur_owner_sym = saved_osym
                    c.cur_owner_tnode = saved_otn
                    c.last_prov = rprov
                    c.last_is_ref_val = if g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
                    c.last_is_mut = if g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
                    c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else if rprov != 0 { r_arena } else { 0 }
                    c.last_diverges = if mcall_div { 1 } else { 0 }
                    return if mcall_div { TY_ANY } else { res_ty }
                }
                c.last_tn = 0
                c.last_tnode = 0
                c.last_tup = 0
                c.last_ity = 0
                c.last_call_ty = -1
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                c.last_diverges = if mcall_div { 1 } else { 0 }
                return if mcall_div { TY_ANY } else { TY_UNIT }
            }
            if g_n_i1[impl_fn_node] >= 0 && chk_is_never_type_node(mut c, g_n_i1[impl_fn_node]) { mcall_div = true }
        } else {
            c.call_arg_provs.set_len(maprov_mark)
            c.call_arg_arenas.set_len(maprov_mark)
            if recv_ty == TY_UNIT && !is_mod_call && msym != SYM_CLONE && c.cur_fn_is_generic_tmpl == 0 {
                c_diag_error(mut c,
                    "type_mismatch",
                    str.concat("cannot call method `", str.concat(c_sym_str(c, msym), "` on value of type `()`")),
                    g_n_start[e], g_n_end[e], ""
                )
            } else if r_tnode >= 1 && !is_mod_call && !is_ui_handle {
                let def = r_tnode - 1
                if g_n_kind[def] == NK_STRUCT {
                    let fnode = chk_find_struct_field(def, msym)
                    if fnode >= 0 {
                        var fty = chk_unwrap_type_alias(mut c, g_n_i0[fnode])
                        if fty >= 0 && g_n_kind[fty] == NK_TY_REF { fty = chk_unwrap_type_alias(mut c, g_n_i1[fty]) }
                        if fty >= 0 && g_n_kind[fty] == NK_TY_FN {
                            let rty_n: i64 = g_n_i0[fty]
                            let sm = c.cur_mod
                            if rty_n >= 0 && g_n_mod[rty_n] >= 0 { c.cur_mod = g_n_mod[rty_n] }
                            if chk_is_never_type_node(mut c, rty_n) { mcall_div = true }
                            let res_ty = chk_fn_ret_ty_from_node(mut c, rty_n)
                            let res_tn = chk_tname_from_type_node(mut c, rty_n)
                            let res_tnode = chk_tnode_from_type_node(mut c, rty_n)
                            let res_tup = chk_tup_from_type_node(mut c, rty_n)
                            let res_ity = chk_ity_from_type_node(mut c, rty_n)
                            c.cur_mod = sm
                            c.last_tn = res_tn
                            c.last_tnode = res_tnode
                            c.last_tup = res_tup
                            c.last_ity = res_ity
                            c.last_call_ty = rty_n
                            c.last_prov = 0
                            c.last_is_ref_val = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF { 1 } else { 0 }
                            c.last_is_mut = if rty_n >= 0 && g_n_kind[rty_n] == NK_TY_REF && g_n_i0[rty_n] != 0 { 1 } else { 0 }
                            c.last_arena = if c.cur_arena_depth > 0 && chk_is_arena_alloc_type(res_ty, res_tn, res_tnode, res_tup) { c.cur_arena_depth } else { 0 }
                            c.last_diverges = if mcall_div { 1 } else { 0 }
                            return if mcall_div { TY_ANY } else { res_ty }
                        }
                    }
                }
                // What the runtime implements is declared without a body, and not always completely
                if c.cur_fn_is_generic_tmpl == 0 && g_mod_is_rt[c.cur_mod] == 0 && msym != SYM_CLONE && msym != SYM_FREE &&
                    (g_n_kind[def] == NK_STRUCT || g_n_kind[def] == NK_ENUM) && ast_item(def, msym) < 0 && (ast_clen(def) > 0 || g_mod_is_std[g_n_mod[def]] == 0)
                {
                    c_diag_error(mut c, "undefined_method", str.concat("`", str.concat(mono_plain_name(g_n_sym0[def]), str.concat("` has no method `", str.concat(c_sym_str(c, msym), "`")))), g_n_start[e], g_n_end[e], chk_suggest_type_member(c, def, c_sym_str(c, msym), MEM_KIND_METHODS))
                }
            }
        }
        if mcall_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_call_ty = -1
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        if is_ui_handle && ui_method >= 0 && g_n_i1[ui_method] < 0 {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_call_ty = -1
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return TY_UNIT
        }
        // Ambient builtin constructors (`Vec.new()`, `Bytes.new()`, `StrVec.new()`, `StringBuilder.new()`, `Arena.new()`)
        if chk_is_vec_init(e) {
            c.last_tn = SYM_VEC
            c.last_tnode = 0 - SYM_VEC - 100
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return TY_NAMED
        }
        if recv_is_path && loc_find_sym(mut c, recv_sym) < 0 {
            if recv_sym == SYM_BYTES && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY || msym == SYM_ZEROED || msym == CS_FROM_STR) {
                c.last_tn = SYM_BYTES
                c.last_tnode = 0 - SYM_BYTES - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_STRVEC && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY) {
                c.last_tn = SYM_STRVEC
                c.last_tnode = 0 - SYM_STRVEC - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_SB && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY) {
                c.last_tn = SYM_SB
                c.last_tnode = 0 - SYM_SB - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_ARENA && (msym == SYM_NEW || msym == SYM_WITH_CAPACITY) {
                c.last_tn = SYM_ARENA
                c.last_tnode = 0 - SYM_ARENA - 100
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_TASK && msym == SYM_TASK_ALL && nargs == 2 {
                let a0 = g_n_i0[ast_child(e, 0)]
                let a1 = g_n_i0[ast_child(e, 1)]
                let b0 = if a0 >= 0 && g_n_kind[a0] == NK_CLOSURE { g_n_i0[a0] } else { a0 }
                let b1 = if a1 >= 0 && g_n_kind[a1] == NK_CLOSURE { g_n_i0[a1] } else { a1 }
                let t0 = if b0 >= 0 { chk_infer_expr_ty(mut c, b0) } else { TY_ANY }
                let t1 = if b1 >= 0 { chk_infer_expr_ty(mut c, b1) } else { TY_ANY }
                var sb = StringBuilder.with_capacity(12)
                sb.push_byte(40)
                chk_tup_encode_elem(mut c, t0, 0, 0, mut sb)
                sb.push_byte(44)
                chk_tup_encode_elem(mut c, t1, 0, 0, mut sb)
                sb.push_byte(41)
                c.last_tn = 0
                c.last_tnode = 0
                c.last_tup = c_intern_local(mut c, sb.finish())
                c.last_ity = 0
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
            if recv_sym == SYM_TASK && msym == SYM_TIMEOUT && nargs == 2 {
                let a1 = g_n_i0[ast_child(e, 1)]
                let b1 = if a1 >= 0 && g_n_kind[a1] == NK_CLOSURE { g_n_i0[a1] } else { a1 }
                let t1 = if b1 >= 0 { chk_infer_expr_ty(mut c, b1) } else { TY_ANY }
                var sb = StringBuilder.with_capacity(12)
                sb.push_str("(b,")
                chk_tup_encode_elem(mut c, t1, 0, 0, mut sb)
                sb.push_byte(41)
                c.last_tn = 0
                c.last_tnode = 0
                c.last_tup = c_intern_local(mut c, sb.finish())
                c.last_ity = 0
                c.last_prov = 0
                c.last_arena = 0
                c.last_is_ref_val = 0
                c.last_is_mut = 0
                return TY_NAMED
            }
        }
        if !is_mod_call && r_tn == SYM_ARENA {
            let am = c_sym_str(c, msym)
            if str.eq(am, "reset") {
                check_place_mutable(mut c, recv, g_n_start[recv], g_n_end[recv])
                check_active_borrows(mut c, recv, false, g_n_start[recv], g_n_end[recv])
                c.last_tn = 0; c.last_tnode = 0; c.last_tup = 0; c.last_ity = 0; c.last_prov = 0; c.last_arena = 0; c.last_is_ref_val = 0; c.last_is_mut = 0
                return TY_UNIT
            }
            if str.eq(am, "bytes_used") {
                c.last_tn = 0; c.last_tnode = 0; c.last_tup = 0; c.last_ity = 0; c.last_prov = 0; c.last_arena = 0; c.last_is_ref_val = 0; c.last_is_mut = 0
                return TY_INT
            }
            if str.eq(am, "alloc_raw") {
                let aprov_a = chk_arg_borrow_origin(mut c, recv, r_prov)
                c.last_tn = 0; c.last_tnode = 0; c.last_tup = 0; c.last_ity = 0
                c.last_prov = aprov_a
                c.last_arena = 0
                c.last_is_ref_val = 1
                c.last_is_mut = 0
                return TY_INT
            }
            if str.eq(am, "alloc") && nargs == 1 {
                let aprov_a = chk_arg_borrow_origin(mut c, recv, r_prov)
                let a0 = g_n_i0[ast_child(e, 0)]
                let a0_ty = chk_infer_expr_ty(mut c, a0)
                let a0_tn = chk_infer_expr_tname(mut c, a0)
                var a0_tnode: i64 = TNODE_NONE
                if a0_tn > 0 {
                    let sd = chk_resolve_struct_node(mut c, a0_tn)
                    if sd >= 0 { a0_tnode = sd + 1 }
                }
                c.last_tn = a0_tn
                c.last_tnode = a0_tnode
                c.last_tup = 0
                c.last_ity = 0
                c.last_prov = aprov_a
                c.last_arena = 0
                c.last_is_ref_val = 1
                c.last_is_mut = 0
                return if a0_tnode >= 1 { TY_NAMED } else { a0_ty }
            }
        }
        if !is_mod_call && r_tn == SYM_VEC && (msym == SYM_POP || msym == SYM_REMOVE || msym == SYM_SWAP_REMOVE) {
            return chk_taken_elem(mut c, if recv_is_path { loc_find_sym(mut c, recv_sym) } else { -1 }, r_fty)
        }
        if !is_mod_call && recv_ty == TY_STR && (msym == SYM_SPLIT || msym == SYM_LINES) {
            c.last_tn = SYM_STRVEC
            c.last_tnode = 0 - SYM_STRVEC - 100
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return TY_NAMED
        }
        let ret_tn = chk_method_ret_tname(mut c, recv, msym, r_tn)
        c.last_tn = ret_tn
        c.last_tnode = if ret_tn > 0 && chk_is_ambient_builtin_sym(ret_tn) { 0 - ret_tn - 100 } else { TNODE_NONE }
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        return chk_method_ret_ty(mut c, recv, msym, recv_ty, r_tn, mod_fn_node)
    }

    if k == NK_FIELD_ACCESS {
        let base: i64 = g_n_i0[e]
        let fsym: i64 = g_n_sym0[e]
        let saved_shp_fa = c.suppress_hole_path
        let hole_fa = if c.hole_loc.len() > 0 { chk_hole_path(mut c, e) } else { 0 }
        c.suppress_hole_path = if hole_fa > 0 { 1 } else { 0 }
        let base_ty = check_expr(mut c, base, false)
        let base_div = c.last_diverges != 0
        c.suppress_hole_path = saved_shp_fa
        if hole_fa > 0 && saved_shp_fa == 0 {
            let bidx_fa = loc_find_sym(mut c, root_place_sym(e))
            if bidx_fa >= 0 { chk_hole_check_field(mut c, bidx_fa, hole_fa, g_n_start[e], g_n_end[e]) }
        }
        if base_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        let base_tn = c.last_tn
        let base_tnode = c.last_tnode
        let base_tup = c.last_tup
        let base_fty: i64 = c.last_field_ty
        let base_prov = c.last_prov
        let base_arena = c.last_arena
        let base_is_mut = c.last_is_mut
        if base >= 0 && g_n_kind[base] == NK_PATH {
            let bsym: i64 = g_n_sym0[base]
            if loc_find_sym(mut c, bsym) < 0 {
                let tmod = mod_resolve_alias_sym(c.cur_mod, bsym)
                if tmod >= 0 {
                    let sym = c_resolve_member_sym(mut c, tmod, fsym)
                    chk_warn_deprecated(mut c, sym, e, c_sym_str(c, fsym))
                    if sym >= 0 && g_n_kind[sym] == NK_CONST { g_rp_a[e] = 0 - sym - 2 }
                    if sym < 0 {
                        c_diag_error(mut c, 
                            "unknown_module_item",
                            str.concat("module `", str.concat(g_mod_key.get(tmod), str.concat("` has no item `", str.concat(c_sym_str(c, fsym), "`")))),
                            g_n_start[e], g_n_end[e],
                            chk_suggest_mod_member(c, tmod, c_sym_str(c, fsym))
                        )
                    } else if tmod != c.cur_mod && c.res_pub == 0 {
                        c_diag_error(mut c, 
                            "private_item",
                            str.concat("item `", str.concat(c_sym_str(c, fsym), str.concat("` in module `", str.concat(g_mod_key.get(tmod), "` is private")))),
                            g_n_start[e], g_n_end[e], "mark it `pub` to access from another module"
                        )
                    } else if g_n_kind[sym] == NK_FN {
                        if (g_n_i0[sym] & FN_HAS_REQ) != 0 { c.out_req_unproved.push(sym) }
                        chk_mark_fn_refines_unproved(mut c, sym)
                        c.last_tn = 0
                        c.last_tnode = 0
                        c.last_tup = 0
                        c.last_ity = 0
                        c.last_fn_node = sym
                        return TY_FN
                    } else if g_n_kind[sym] == NK_CONST || g_n_kind[sym] == NK_STATIC {
                        let gk = (tmod << 32) | (c.res_sym & 0xFFFFFFFF)
                        c.last_tn = g_global_tn.get_or(gk, 0)
                        c.last_tnode = g_global_tnode.get_or(gk, 0)
                        c.last_tup = g_global_tup.get_or(gk, 0)
                        c.last_field_ty = g_n_i0[sym]
                        c.last_ity = g_global_ity.get_or(gk, 0)
                        return g_global_ty.get_or(gk, TY_ANY)
                    }
                    c.last_tn = 0
                    c.last_tnode = 0
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_ANY
                }
                // Enum unit variant access `Color.Red`
                let en = chk_resolve_enum_node(mut c, bsym)
                if en >= 0 {
                    let vnode = chk_find_enum_variant(en, fsym)
                    if vnode >= 0 {
                        if g_n_i0[vnode] > 0 {
                            c_diag_error(mut c, 
                                "arity_mismatch",
                                str.concat("enum variant `", str.concat(c_sym_str(c, bsym), str.concat(".", str.concat(c_sym_str(c, fsym), str.concat("` expects ", str.concat(str.from_i64(g_n_i0[vnode]), " argument(s), got 0")))))),
                                g_n_start[e], g_n_end[e], ""
                            )
                        }
                        c.last_tn = g_n_sym0[en]
                        c.last_tnode = en + 1
                        c.last_tup = 0
                        c.last_ity = 0
                        return TY_NAMED
                    }
                    c_diag_error(mut c, 
                        "unknown_variant",
                        str.concat("enum `", str.concat(c_sym_str(c, bsym), str.concat("` has no variant `", str.concat(c_sym_str(c, fsym), "`")))),
                        g_n_start[e], g_n_end[e],
                        chk_suggest_type_member(c, en, c_sym_str(c, fsym), MEM_KIND_VARIANTS)
                    )
                    c.last_tn = g_n_sym0[en]
                    c.last_tnode = en + 1
                    c.last_tup = 0
                    c.last_ity = 0
                    return TY_NAMED
                }
            }
        } else if base >= 0 && g_n_kind[base] == NK_FIELD_ACCESS {
            // Module-qualified enum unit variant `mod.Color.Red`
            let b0: i64 = g_n_i0[base]
            if b0 >= 0 && g_n_kind[b0] == NK_PATH && loc_find_sym(mut c, g_n_sym0[b0]) < 0 {
                let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[b0])
                if tmod >= 0 {
                    let en = c_resolve_member_sym(mut c, tmod, g_n_sym0[base])
                    if en >= 0 && g_n_kind[en] == NK_ENUM {
                        let vnode = chk_find_enum_variant(en, fsym)
                        if vnode >= 0 {
                            if g_n_i0[vnode] > 0 {
                                c_diag_error(mut c, 
                                    "arity_mismatch",
                                    str.concat("enum variant `", str.concat(c_sym_str(c, g_n_sym0[en]), str.concat(".", str.concat(c_sym_str(c, fsym), str.concat("` expects ", str.concat(str.from_i64(g_n_i0[vnode]), " argument(s), got 0")))))),
                                    g_n_start[e], g_n_end[e], ""
                                )
                            }
                            c.last_tn = g_n_sym0[en]
                            c.last_tnode = en + 1
                            c.last_tup = 0
                            c.last_ity = 0
                            return TY_NAMED
                        }
                    }
                }
            }
        }
        if base_ty == TY_UNIT {
            c_diag_error(mut c,
                "type_mismatch",
                str.concat("cannot access field `", str.concat(c_sym_str(c, fsym), "` on value of type `()`")),
                g_n_start[e], g_n_end[e], ""
            )
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_mut = 0
            return TY_ANY
        }
        // Tuple element projection `t.0`, `t.1`, ...
        if base_tup > 0 {
            let tidx = sym_parse_tuple_idx(fsym)
            if tidx >= 0 {
                let tok = chk_tup_elem_slice(c_sym_str(c, base_tup), tidx)
                if str.len(tok) > 0 {
                    let fty = chk_tup_elem_ty(tok)
                    let ftn = chk_tup_elem_tname(tok)
                    let ftnode = chk_tup_elem_tnode(tok)
                    let ftup = chk_tup_elem_tup(mut c, tok)
                    let tup_ty = chk_unwrap_type_alias(mut c, base_fty)
                    c.last_field_ty = if tup_ty >= 0 && g_n_kind[tup_ty] == NK_TY_TUPLE && tidx < ast_clen(tup_ty) { ast_child(tup_ty, tidx) } else { -1 }
                    c.last_tn = ftn
                    c.last_tnode = ftnode
                    c.last_tup = ftup
                    c.last_ity = ITY_NONE
                    c.last_is_mut = base_is_mut
                    if chk_is_noncopy_type(fty, ftn, ftnode, ftup) {
                        c.last_prov = base_prov
                        c.last_arena = base_arena
                    } else {
                        c.last_prov = 0
                        c.last_arena = 0
                    }
                    return fty
                }
            }
        }
        var snode: i64 = -1
        if base_tnode >= 1 && g_n_kind[base_tnode - 1] == NK_STRUCT {
            snode = base_tnode - 1
        } else if base_tn > 0 {
            snode = chk_resolve_struct_node(mut c, base_tn)
        }
        if snode >= 0 {
            let fnode = chk_find_struct_field(snode, fsym)
            if fnode >= 0 {
                let fvis: i64 = g_n_i1[fnode]
                let cross_mod = g_n_mod[snode] != c.cur_mod
                if cross_mod && fvis == FIELD_PRIV {
                    c_diag_error(mut c,
                        "private_field",
                        str.concat("field `", str.concat(c_sym_str(c, fsym), str.concat("` of struct `", str.concat(c_sym_str(c, g_n_sym0[snode]), "` is private")))),
                        g_n_start[e], g_n_end[e],
                        "mark the field `pub` or `pub(read)`, or access it through a public method"
                    )
                }
                let fty: i64 = g_n_i0[fnode]
                let rft = chk_ty_from_type_node(mut c, fty)
                let rftn = chk_tname_from_type_node(mut c, fty)
                let rftnode = chk_tnode_from_type_node(mut c, fty)
                let rftup = chk_tup_from_type_node(mut c, fty)
                c.last_tn = rftn
                c.last_tnode = rftnode
                c.last_tup = rftup
                c.last_ity = chk_ity_from_type_node(mut c, fty)
                c.last_field_ty = fty
                if rft == TY_INT { chk_rp_ety(e, chk_rt_of_type(mut c, fty)) }
                c.last_is_mut = if cross_mod && fvis != FIELD_PUB { 0 } else { base_is_mut }
                if chk_is_noncopy_type(rft, rftn, rftnode, rftup) {
                    var fp = base_prov
                    if fp == 0 && base >= 0 && g_n_kind[base] == NK_PATH && g_struct_has_drop.contains(snode) {
                        let bidx = loc_find_sym(mut c, g_n_sym0[base])
                        if bidx >= 0 { fp = bidx + 1 }
                    }
                    c.last_prov = fp
                    c.last_arena = base_arena
                } else {
                    c.last_prov = 0
                    c.last_arena = 0
                }
                return rft
            }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_mut = base_is_mut
        return TY_ANY
    }

    if k == NK_UNARY {
        let op: i64 = g_n_i0[e]
        let inner: i64 = g_n_i1[e]
        if op == UOP_NEG && inner >= 0 && g_n_kind[inner] == NK_LIT_INT && g_n_sym1[inner] > 0 {
            let sity = chk_ity_from_sym(g_n_sym1[inner])
            if sity != ITY_NONE {
                chk_check_int_lit_range_ity(mut c, sity, e, g_n_start[e], g_n_end[e])
                c.last_ity = sity
                return TY_INT
            }
        }
        if op == UOP_TAKE { chk_move_begin(mut c, inner, 1, -1) }
        let it = check_expr(mut c, inner, false)
        let inner_div = c.last_diverges != 0
        let itn = c.last_tn
        let itnode = c.last_tnode
        let itup = c.last_tup
        let iity = c.last_ity
        let iprov = c.last_prov
        let iarena = c.last_arena
        if op == UOP_TAKE {
            chk_move_out(mut c, inner, it, 1, -1)
        } else if op == UOP_MUT {
            check_place_mutable(mut c, inner, g_n_start[e], g_n_end[e])
        } else if op == UOP_NOT {
            if it != TY_ANY && it != TY_BOOL {
                c_diag_error(mut c, "type_mismatch", str.concat("cannot apply `!` to `", str.concat(chk_ty_label(it), "`")), g_n_start[e], g_n_end[e], "")
            }
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = if inner_div { 1 } else { 0 }
            return if inner_div { TY_ANY } else { TY_BOOL }
        } else if op == UOP_BITNOT {
            if it == TY_UNIT {
                c_diag_error(mut c, "type_mismatch", "cannot apply `~` to `()`", g_n_start[e], g_n_end[e], "")
            }
            c.last_tn = if it == TY_SIMD { itn } else { 0 }
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = if inner_div { 1 } else { 0 }
            return if inner_div { TY_ANY } else if it == TY_SIMD { TY_SIMD } else { TY_INT }
        } else if op == UOP_NEG && it == TY_UNIT {
            c_diag_error(mut c, "type_mismatch", "cannot apply unary `-` to `()`", g_n_start[e], g_n_end[e], "")
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = if inner_div { 1 } else { 0 }
            return TY_ANY
        }
        if inner_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_mut = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        if op == UOP_MUT || op == UOP_TAKE {
            c.last_tn = itn
            c.last_tnode = itnode
            c.last_tup = itup
            c.last_ity = iity
            c.last_prov = if op == UOP_TAKE { 0 } else { iprov }
            c.last_arena = iarena
            c.last_is_mut = if op == UOP_MUT { 1 } else { 0 }
        } else if op == UOP_NEG && it == TY_NAMED && itn > 0 {
            let nfn = if itnode >= 1 { chk_impl_method_by_tnode(itnode, SYM_NEG) } else { chk_impl_method(mut c, itn, SYM_NEG) }
            if nfn >= 0 {
                g_rp_a[e] = nfn + 1
                let rty_n: i64 = g_n_i1[nfn]
                c.last_tn = if rty_n >= 0 { chk_tname_from_type_node(mut c, rty_n) } else { itn }
                c.last_tnode = itnode
                c.last_tup = 0
                c.last_ity = 0
                c.last_prov = 0
                c.last_arena = 0
                return if rty_n >= 0 { chk_ty_from_type_node(mut c, rty_n) } else { TY_NAMED }
            }
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
        } else {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
        }
        return it
    }

    if k == NK_IF {
        let is_tail = c.checking_tail
        let in_ret = c.in_ret_pos
        if is_tail != 0 { c.checking_tail = 0 }
        if in_ret != 0 { c.in_ret_pos = 0 }
        let moved_out = c.mv_e == e
        let mv_take = c.mv_take
        let mv_pty = c.mv_pty
        c.mv_e = -1
        let cond: i64 = g_n_i0[e]
        let then_b: i64 = g_n_i1[e]
        let else_e: i64 = g_n_i2[e]
        let ct = check_expr(mut c, cond, false)
        let cond_div = c.last_diverges != 0
        if ct != TY_ANY && ct != TY_BOOL {
            c_diag_error(mut c, "type_mismatch", str.concat("`if` condition must be `bool`, found `", str.concat(chk_ty_label(ct), "`")), g_n_start[cond], g_n_end[cond], "")
        }
        let nloc = c.loc_flags.len()
        let pre_mark = c.snap_fl.len()
        var i: i64 = 0
        while i < nloc {
            c.snap_fl.push(c.loc_flags[i])
            c.snap_cv.push(c.loc_const[i])
            i += 1
        }
        apply_dbm_guard(mut c, cond)
        bind_condition_locals(mut c, cond)
        // Polonius CFG-aware branch loan liveness: when active refs exist and `then_b`
        // unconditionally exits (or is mutually exclusive with `else_e`), compute the
        // branch-local last-use so fall-through/sibling uses do not falsely block mutations!
        let then_exits_pre = expr_always_exits(mut c, then_b)
        var pol_idx = Vec[i64].new()
        var pol_old_lu = Vec[i64].new()
        if c.active_ref_count > 0 && (then_exits_pre || else_e >= 0) {
            var pi: i64 = 0
            while pi < nloc {
                if (c.loc_flags[pi] & LF_REF) != 0 {
                    let old_lu: i64 = c.loc_last_use[pi]
                    if then_exits_pre {
                        pol_idx.push(pi)
                        pol_old_lu.push(old_lu)
                        c.loc_last_use[pi] = find_last_use_after(then_b, c.loc_sym[pi], c.loc_decl_end[pi])
                    } else if else_e >= 0 && old_lu >= g_n_start[else_e] && old_lu <= g_n_end[else_e] {
                        pol_idx.push(pi)
                        pol_old_lu.push(old_lu)
                        let lu_then = find_last_use_after(then_b, c.loc_sym[pi], c.loc_decl_end[pi])
                        let lu_after = find_last_use_after(c.cur_fn_body, c.loc_sym[pi], g_n_end[e])
                        c.loc_last_use[pi] = if lu_after > lu_then { lu_after } else { lu_then }
                    }
                }
                pi += 1
            }
        }
        if else_e >= 0 {
            c.checking_tail = is_tail
            c.in_ret_pos = in_ret
        }
        let holes_pre = chk_holes_copy(c)
        if moved_out { chk_move_begin(mut c, then_b, mv_take, mv_pty) }
        let then_ty = check_block_with_void(mut c, then_b, discarded || else_e < 0)
        let then_exits = c.last_diverges != 0
        let then_fty: i64 = if then_exits { -1 } else { c.blk_fty }
        chk_note_leaves(mut c, then_b)
        let holes_then = chk_holes_copy(c)
        if holes_pre.len() + holes_then.len() > 0 { chk_holes_reset(mut c, holes_pre) }
        var pri: i64 = 0
        while pri < pol_idx.len() {
            c.loc_last_use[pol_idx[pri]] = pol_old_lu[pri]
            pri += 1
        }
        c.checking_tail = 0
        c.in_ret_pos = 0
        let then_tn = c.last_tn
        let then_tnode = c.last_tnode
        let then_tup = c.last_tup
        let then_ity = c.last_ity
        let then_prov = c.last_prov
        let then_arena = c.last_arena
        let then_is_ref = c.last_is_ref_val
        let then_is_mut = c.last_is_mut
        loc_truncate(mut c, nloc)
        let then_mark = c.snap_fl.len()
        i = 0
        while i < nloc {
            c.snap_fl.push(c.loc_flags[i])
            c.snap_cv.push(c.loc_const[i])
            let pi = pre_mark + i
            c.loc_flags[i] = c.snap_fl[pi]
            c.loc_const[i] = c.snap_cv[pi]
            i += 1
        }
        if else_e < 0 && then_exits {
            c.snap_fl.set_len(pre_mark)
            c.snap_cv.set_len(pre_mark)
            apply_dbm_neg_guard(mut c, cond)
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = if cond_div { 1 } else { 0 }
            return if cond_div { TY_ANY } else { TY_UNIT }
        }
        if else_e < 0 && is_tail != 0 {
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        var else_ty: i64 = TY_ANY
        var else_exits = false
        var else_tn: i64 = 0
        var else_tnode: i64 = 0
        var else_tup: i64 = 0
        var else_ity: i64 = 0
        var else_prov: i64 = 0
        var else_arena: i64 = 0
        var else_is_ref: i64 = 0
        var else_is_mut: i64 = 0
        if else_e >= 0 {
            apply_dbm_neg_guard(mut c, cond)
            let else_exits_pre = expr_always_exits(mut c, else_e)
            var epol_idx = Vec[i64].new()
            var epol_old_lu = Vec[i64].new()
            if c.active_ref_count > 0 && else_exits_pre {
                var epi: i64 = 0
                while epi < nloc {
                    if (c.loc_flags[epi] & LF_REF) != 0 {
                        epol_idx.push(epi)
                        epol_old_lu.push(c.loc_last_use[epi])
                        c.loc_last_use[epi] = find_last_use_after(else_e, c.loc_sym[epi], c.loc_decl_end[epi])
                    }
                    epi += 1
                }
            }
            c.checking_tail = is_tail
            c.in_ret_pos = in_ret
            if moved_out { chk_move_begin(mut c, else_e, mv_take, mv_pty) }
            else_ty = check_expr(mut c, else_e, discarded)
            else_exits = c.last_diverges != 0
            c.blk_fty = if then_fty >= 0 { then_fty } else if !else_exits { c.last_field_ty } else { -1 }
            var epri: i64 = 0
            while epri < epol_idx.len() {
                c.loc_last_use[epol_idx[epri]] = epol_old_lu[epri]
                epri += 1
            }
            c.checking_tail = 0
            c.in_ret_pos = 0
            else_tn = c.last_tn
            else_tnode = c.last_tnode
            else_tup = c.last_tup
            else_ity = c.last_ity
            else_prov = c.last_prov
            else_arena = c.last_arena
            else_is_ref = c.last_is_ref_val
            else_is_mut = c.last_is_mut
        }
        if holes_then.len() > 0 && !then_exits {
            if else_exits { chk_holes_reset(mut c, holes_then) } else { chk_holes_join(mut c, holes_then) }
        }
        i = 0
        while i < nloc {
            let efl: i64 = c.loc_flags[i]
            let tfl: i64 = c.snap_fl[then_mark + i]
            let pfl: i64 = c.snap_fl[pre_mark + i]
            var joined_dbm = (tfl & efl) & LF_DBM_MASK
            if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[then_mark + i] != c.loc_const[i] {
                joined_dbm = joined_dbm & ~LF_HAS_CONST
            }
            let must_bit = if then_exits && else_exits { 0 }
                else if then_exits { efl & LF_MUST_LIVE }
                else if else_exits { tfl & LF_MUST_LIVE }
                else { (tfl | efl) & LF_MUST_LIVE }
            let moved_bit = if then_exits && !else_exits { efl & LF_GONE }
                else if else_exits && !then_exits { tfl & LF_GONE }
                else { (tfl | efl) & LF_GONE }
            let base_fl = (pfl & ~(LF_DBM_MASK | LF_MUST_LIVE | LF_GONE)) | moved_bit | must_bit
            c.loc_flags[i] = base_fl | joined_dbm
            i += 1
        }
        c.snap_fl.set_len(pre_mark)
        c.snap_cv.set_len(pre_mark)
        if cond_div || (else_e >= 0 && then_exits && else_exits) {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        if then_exits && else_e >= 0 {
            c.last_tn = else_tn
            c.last_tnode = else_tnode
            c.last_tup = else_tup
            c.last_ity = else_ity
            c.last_prov = else_prov
            c.last_arena = else_arena
            c.last_is_ref_val = else_is_ref
            c.last_is_mut = else_is_mut
            return else_ty
        }
        if else_e < 0 {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            return TY_UNIT
        }
        if !discarded && !then_exits && !else_exits {
            chk_check_value_against_type(mut c, 
                then_ty, then_tnode, then_tup, then_ity, -1,
                else_ty, else_tnode, else_tup, else_ity, -1,
                e, "`if`/`else` branch type mismatch: ", g_n_start[else_e], g_n_end[else_e]
            )
        }
        if then_ty == TY_ANY && !else_exits && else_ty != TY_ANY {
            c.last_tn = else_tn
            c.last_tnode = else_tnode
            c.last_tup = else_tup
            c.last_ity = else_ity
            c.last_prov = prov_union(mut c, then_prov, else_prov)
            c.last_arena = if else_arena > then_arena { else_arena } else { then_arena }
            c.last_is_ref_val = if then_is_ref != 0 || else_is_ref != 0 { 1 } else { 0 }
            c.last_is_mut = if then_is_mut != 0 && else_is_mut != 0 { 1 } else { 0 }
            return else_ty
        }
        c.last_tn = then_tn
        c.last_tnode = then_tnode
        c.last_tup = then_tup
        c.last_ity = then_ity
        c.last_prov = if !else_exits { prov_union(mut c, then_prov, else_prov) } else { then_prov }
        c.last_arena = if !else_exits && else_arena > then_arena { else_arena } else { then_arena }
        c.last_is_ref_val = if then_is_ref != 0 || (!else_exits && else_is_ref != 0) { 1 } else { 0 }
        c.last_is_mut = if then_is_mut != 0 && (else_exits || else_is_mut != 0) { 1 } else { 0 }
        return then_ty
    }

    if k == NK_RETURN {
        let rv: i64 = g_n_i0[e]
        if rv >= 0 {
            let need_tail = if c.cur_fn_has_ens != 0 || c.cur_fn_ret_refine >= 0 { 1 } else { 0 }
            c.checking_tail = need_tail
            c.in_ret_pos = if c.cur_fn_ret_ty == TY_UNIT { 0 } else { 1 }
            let rty = check_expr(mut c, rv, false)
            let rv_div = c.last_diverges != 0
            c.checking_tail = 0
            c.in_ret_pos = 0
            let rtn = c.last_tn
            let rtnode = c.last_tnode
            let rtup = c.last_tup
            let rity = c.last_ity
            let rprov = c.last_prov
            let rarena = c.last_arena
            let ris_mut = c.last_is_mut
            if !rv_div {
                if c.cur_fn_ret_ty == TY_UNIT {
                    if rty != TY_ANY && rty != TY_UNIT {
                        let act_lbl = chk_type_label_full(mut c, rty, rtnode, rtup)
                        let sug_lbl = if chk_is_non_syntax_type_label(act_lbl) { "Type" } else { act_lbl }
                        let help = if c.cur_fn_ret_ty_node < 0 {
                            str.concat("functions without `-> Type` return `()`; add `-> ", str.concat(sug_lbl, "` to the function signature or remove the return value"))
                        } else {
                            str.concat("change the return type to `-> ", str.concat(sug_lbl, "` or remove the return value"))
                        }
                        c_diag_error(mut c,
                            "type_mismatch",
                            str.concat("return type mismatch: expected `()`, found `", str.concat(act_lbl, "`")),
                            g_n_start[e], g_n_end[e],
                            help
                        )
                    }
                } else {
                    check_return_ownership_and_escape(mut c, rv, rty, rtn, rtnode, rtup, rprov, rarena, ris_mut, g_n_start[e], g_n_end[e])
                    let pass_ty_node: i64 = if c.cur_fn_ret_refine >= 0 { -1 } else { c.cur_fn_ret_ty_node }
                    chk_check_value_against_type(mut c, 
                        c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, pass_ty_node,
                        rty, rtnode, rtup, rity, rv, e,
                        "return type mismatch: ", g_n_start[e], g_n_end[e]
                    )
                }
                chk_consume_must_expr(mut c, rv)
                if c.cur_fn_ret_refine >= 0 && c.cur_fn_ret_ty_node >= 0 {
                    chk_check_int_lit_range_ty(mut c, c.cur_fn_ret_ty_node, rv, g_n_start[e], g_n_end[e])
                }
            }
        } else {
            if c.cur_fn_ret_ty != TY_ANY && c.cur_fn_ret_ty != TY_UNIT {
                c_diag_error(mut c,
                    "type_mismatch",
                    str.concat("return type mismatch: expected `", str.concat(chk_type_label_full(mut c, c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup), "`, found `()`")),
                    g_n_start[e], g_n_end[e],
                    "return a value of the declared return type"
                )
            }
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        chk_check_unconsumed_must(mut c, 0, c.loc_flags.len(), g_n_start[e], g_n_end[e])
        chk_hole_check_exit(mut c, 0, c.loc_flags.len(), g_n_start[e], g_n_end[e])
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_diverges = 1
        return TY_ANY
    }

    if k == NK_BLOCK {
        let ty = check_block_with_void(mut c, e, discarded)
        chk_note_leaves(mut c, e)
        return ty
    }

    if k == NK_WHILE {
        let cond: i64 = g_n_i0[e]
        let body: i64 = g_n_i1[e]
        let nloc = c.loc_flags.len()
        chk_loop_enter(mut c)
        if dbm_has_any_facts(mut c, nloc) {
            dbm_prescan_loop_mutations(mut c, cond, nloc)
            dbm_prescan_loop_mutations(mut c, body, nloc)
        }
        let ct = check_expr(mut c, cond, false)
        let cond_div = c.last_diverges != 0
        if ct != TY_ANY && ct != TY_BOOL {
            c_diag_error(mut c, "type_mismatch", str.concat("`while` condition must be `bool`, found `", str.concat(chk_ty_label(ct), "`")), g_n_start[cond], g_n_end[cond], "")
        }
        let smark = c.snap_fl.len()
        var i: i64 = 0
        while i < nloc {
            c.snap_fl.push(c.loc_flags[i])
            c.snap_cv.push(c.loc_const[i])
            i += 1
        }
        c.loop_starts.push(g_n_start[e])
        chk_loop_brk_push(mut c, 0)
        apply_dbm_guard(mut c, cond)
        bind_condition_locals(mut c, cond)
        let _ = check_block_with_void(mut c, body, true)
        let body_exits = c.last_diverges != 0
        let _ = c.loop_broke.pop()
        let _ = c.loop_brk_ty.pop()
        let _ = c.loop_brk_tn.pop()
        let _ = c.loop_brk_tnode.pop()
        let _ = c.loop_brk_tup.pop()
        let _ = c.loop_brk_ity.pop()
        let _ = c.loop_brk_mode.pop()
        loc_truncate(mut c, nloc)
        let _ = c.loop_starts.pop()
        if !body_exits { chk_loop_again(mut c, g_n_start[e], g_n_start[e], g_n_end[cond]) }
        i = 0
        while i < nloc {
            let bfl: i64 = c.loc_flags[i]
            let sfl: i64 = c.snap_fl[smark + i]
            var joined_dbm = (bfl & sfl) & LF_DBM_MASK
            if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[smark + i] != c.loc_const[i] {
                joined_dbm = joined_dbm & ~LF_HAS_CONST
            }
            let base_fl = (sfl & ~LF_DBM_MASK) | (if body_exits { 0 } else { bfl & LF_GONE })
            c.loc_flags[i] = base_fl | joined_dbm
            c.loc_const[i] = c.snap_cv[smark + i]
            i += 1
        }
        chk_loop_exit(mut c)
        c.snap_fl.set_len(smark)
        c.snap_cv.set_len(smark)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        if cond_div {
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        return TY_UNIT
    }

    if k == NK_LOOP {
        let body: i64 = g_n_i0[e]
        let nloc = c.loc_flags.len()
        if dbm_has_any_facts(mut c, nloc) { dbm_prescan_loop_mutations(mut c, body, nloc) }
        c.loop_starts.push(g_n_start[e])
        chk_loop_enter(mut c)
        chk_loop_brk_push(mut c, if discarded { 2 } else { 1 })
        let _ = check_block_with_void(mut c, body, true)
        let body_exits = c.last_diverges != 0
        let broke = c.loop_broke.pop()
        let brk_ty = c.loop_brk_ty.pop()
        let brk_tn = c.loop_brk_tn.pop()
        let brk_tnode = c.loop_brk_tnode.pop()
        let brk_tup = c.loop_brk_tup.pop()
        let brk_ity = c.loop_brk_ity.pop()
        let _ = c.loop_brk_mode.pop()
        let _ = c.loop_starts.pop()
        if !body_exits { chk_loop_again(mut c, g_n_start[e], g_n_start[e], g_n_start[body]) }
        chk_loop_exit(mut c)
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        if broke == 0 {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        if brk_ty >= 0 {
            c.last_tn = brk_tn
            c.last_tnode = brk_tnode
            c.last_tup = brk_tup
            c.last_ity = brk_ity
            return brk_ty
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        return TY_ANY
    }

    if k == NK_FOR {
        let iter_e: i64 = g_n_i0[e]
        let body: i64 = g_n_i1[e]
        let vsym: i64 = g_n_sym0[e]
        let iter_ty = check_expr(mut c, iter_e, false)
        let iter_div = c.last_diverges != 0
        let iter_tn = c.last_tn
        let iter_tnode = c.last_tnode
        let iter_ety = chk_elem_ty_node(mut c, -1, c.last_field_ty)
        let mark = c.loc_flags.len()
        if !chk_can_iterate(mut c, iter_e, iter_ty, iter_tn, iter_tnode) {
            c_diag_error(mut c, "not_iterable", "cannot loop over this value", g_n_start[iter_e], g_n_end[iter_e], "loop over a range, a `Vec`, `StrVec`, `Bytes`, `str` or something with a `next(mut self) -> Option[T]` method; maps and sets have `.for_each(...)`")
        }
        var fl: i64 = 0
        var elem_ty: i64 = TY_ANY
        var elem_tn: i64 = 0
        var elem_tnode: i64 = 0
        var elem_tup: i64 = 0
        var elem_fty: i64 = iter_ety
        var from_iter = false
        if iter_e >= 0 && g_n_kind[iter_e] == NK_RANGE {
            elem_ty = TY_INT
            let rlo: i64 = g_n_i0[iter_e]
            if is_expr_nonneg(mut c, rlo) { fl = fl | LF_NONNEG }
        } else if iter_ty == TY_NAMED && iter_tn > 0 {
            let nfn = if iter_tnode >= 1 { chk_impl_method_by_tnode(iter_tnode, SYM_NEXT) } else { chk_impl_method(mut c, iter_tn, SYM_NEXT) }
            if nfn >= 0 { from_iter = true }
            if nfn >= 0 && g_n_i1[nfn] >= 0 {
                let rdef = chk_resolve_type_path_def(mut c, g_n_i1[nfn])
                if rdef >= 0 && g_n_kind[rdef] == NK_ENUM {
                    var vi: i64 = 0
                    while vi < ast_clen(rdef) {
                        let v = ast_child(rdef, vi)
                        if g_n_kind[v] == NK_VARIANT && g_n_i0[v] == 1 && ast_clen(v) >= 1 {
                            let fty: i64 = g_n_i0[ast_child(v, 0)]
                            elem_fty = fty
                            elem_ty = chk_ty_from_type_node(mut c, fty)
                            elem_tn = chk_tname_from_type_node(mut c, fty)
                            let edef = chk_resolve_type_path_def(mut c, fty)
                            if edef >= 0 { elem_tnode = edef + 1 }
                            break
                        }
                        vi += 1
                    }
                }
            }
        }
        if elem_ty == TY_ANY && iter_ety >= 0 {
            elem_ty = chk_ty_from_type_node(mut c, iter_ety)
            elem_tn = chk_tname_from_type_node(mut c, iter_ety)
            elem_tnode = chk_tnode_from_type_node(mut c, iter_ety)
            elem_tup = chk_tup_from_type_node(mut c, iter_ety)
        }
        let is_for_take = g_ast_for_take.contains(e)
        var take_must_elem = false
        if iter_e >= 0 && g_n_kind[iter_e] == NK_PATH {
            let vidx = loc_find_sym(mut c, g_n_sym0[iter_e])
            if vidx >= 0 {
                if elem_ty == TY_ANY {
                    elem_ty = c.loc_velem[vidx]
                    elem_tnode = c.loc_velem_tnode[vidx]
                    elem_tup = c.loc_velem_tup[vidx]
                    if elem_tnode >= 1 { elem_ty = TY_NAMED; elem_tn = g_n_sym0[elem_tnode - 1] }
                    else if elem_tnode <= -101 { elem_ty = TY_NAMED; elem_tn = 0 - elem_tnode - 100 }
                }
                if is_for_take {
                    if (c.loc_flags[vidx] & LF_MUST_ELEM) != 0 { take_must_elem = true }
                    c.loc_flags[vidx] = (c.loc_flags[vidx] | LF_MOVED) & ~LF_MUST_LIVE
                }
            }
        }
        if take_must_elem { fl = fl | LF_MUST_LIVE }
        chk_loop_enter(mut c)
        loc_push(mut c, vsym, fl, 0, 0)
        if elem_ty != TY_ANY {
            c.loc_ty[mark] = elem_ty
            c.loc_tname[mark] = elem_tn
            c.loc_tnode[mark] = elem_tnode
            c.loc_tup[mark] = elem_tup
            c.loc_ty_node[mark] = elem_fty
        }
        g_rp_a[e] = c.loc_uid[mark]
        chk_rb_set(mut c, mark, -1, false)
        if iter_e >= 0 && g_n_kind[iter_e] == NK_RANGE { c.rb_ity[c.loc_rb[mark]] = RT_I64 }
        if dbm_has_any_facts(mut c, mark + 1) { dbm_prescan_loop_mutations(mut c, body, mark + 1) }
        c.loop_starts.push(g_n_start[e])
        // Without `take` the items still belong to the container; an iterator hands out fresh ones
        if !is_for_take && !from_iter && !(iter_e >= 0 && g_n_kind[iter_e] == NK_RANGE) {
            let root = root_place_sym(iter_e)
            let oi = if root > 0 { chk_root_loc(mut c, iter_e) } else { -1 }
            let view = chk_is_plain_struct(elem_tnode) && !chk_type_owns(mut c, elem_ty, elem_tn, elem_tnode, elem_tup)
            c.loc_flags[mark] = c.loc_flags[mark] | (if view { LF_ALIAS | LF_VIEW } else { LF_ALIAS })
            c.loc_own_e[mark] = iter_e
            if oi >= 0 && oi != mark && (view || chk_type_owns(mut c, elem_ty, elem_tn, elem_tnode, elem_tup)) {
                chk_set_owner(mut c, mark, oi + 1)
                c.loc_own_for[mark] = e
            }
            if oi >= 0 && oi != mark && iter_ty != TY_STR {
                // Stands for what the loop reads in every iteration: see `chk_source_again`
                loc_push(mut c, 0, LF_ALIAS, 0, if chk_type_owns(mut c, elem_ty, elem_tn, elem_tnode, elem_tup) { 1 } else { 0 })
                chk_set_owner(mut c, mark + 1, oi + 1)
                c.loc_own_e[mark + 1] = iter_e
                c.loc_own_for[mark + 1] = e
            }
        }
        chk_loop_brk_push(mut c, 0)
        let _ = check_block_with_void(mut c, body, true)
        let body_exits = c.last_diverges != 0
        let _ = c.loop_broke.pop()
        let _ = c.loop_brk_ty.pop()
        let _ = c.loop_brk_tn.pop()
        let _ = c.loop_brk_tnode.pop()
        let _ = c.loop_brk_tup.pop()
        let _ = c.loop_brk_ity.pop()
        let _ = c.loop_brk_mode.pop()
        let _ = c.loop_starts.pop()
        if !body_exits { chk_loop_again(mut c, g_n_start[e], g_n_start[e], g_n_start[body]) }
        chk_loop_exit(mut c)
        if take_must_elem {
            chk_check_unconsumed_must(mut c, mark, mark + 1, g_n_start[e], g_n_end[e])
        }
        loc_truncate(mut c, mark)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        if iter_div {
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        return TY_UNIT
    }

    if k == NK_MATCH {
        let is_tail = c.checking_tail
        let in_ret = c.in_ret_pos
        if is_tail != 0 { c.checking_tail = 0 }
        if in_ret != 0 { c.in_ret_pos = 0 }
        let moved_out = c.mv_e == e
        let mv_take = c.mv_take
        let mv_pty = c.mv_pty
        c.mv_e = -1
        let scrut_ty = check_expr(mut c, g_n_i0[e], false)
        let scrut_div = c.last_diverges != 0
        let scrut_fty: i64 = c.last_field_ty
        let scrut_own = chk_scrut_owner(mut c, g_n_i0[e])
        let holes_pre = chk_holes_copy(c)
        var holes_acc = Vec[i64].new()
        var any_arm_falls = false
        let scrut_tnode = c.last_tnode
        let scrut_tup = c.last_tup
        var scrut_en: i64 = -1
        var enum_exhaustive = false
        if scrut_tnode >= 1 && g_n_kind[scrut_tnode - 1] == NK_ENUM {
            scrut_en = scrut_tnode - 1
            enum_exhaustive = chk_check_enum_exhaustiveness(mut c, e, scrut_en)
            if chk_is_must_tnode(scrut_tnode) {
                chk_consume_must_expr(mut c, g_n_i0[e])
            }
        }
        let nloc = c.loc_flags.len()
        let pre_mark = c.snap_fl.len()
        var si: i64 = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_cv.push(c.loc_const[si])
            si += 1
        }
        // Accumulator slice in g_snap_* for sound pointwise-intersection across arms
        let acc_mark = c.snap_fl.len()
        si = 0
        while si < nloc {
            c.snap_fl.push(c.snap_fl[pre_mark + si])
            c.snap_cv.push(c.snap_cv[pre_mark + si])
            si += 1
        }
        var acc_inited = false
        let n = ast_clen(e)
        var res_ty: i64 = TY_ANY
        var res_tn: i64 = 0
        var res_tnode: i64 = 0
        var res_tup: i64 = 0
        var res_prov: i64 = 0
        var res_arena: i64 = 0
        var res_is_ref: i64 = 0
        var res_is_mut: i64 = 1
        var res_fty: i64 = -1
        var res_set = false
        var res_mixed = false
        var has_irrefut = enum_exhaustive
        var bool_mask: i64 = 0
        var i: i64 = 0
        while i < n {
            // Restore pre-match DBM state before EVERY arm!
            si = 0
            while si < nloc {
                let pi = pre_mark + si
                c.loc_flags[si] = c.snap_fl[pi]
                c.loc_const[si] = c.snap_cv[pi]
                si += 1
            }
            let arm = ast_child(e, i)
            let mark = c.loc_flags.len()
            c.cur_blk_depth += 1
            let gd: i64 = g_n_i1[arm]
            if gd < 0 {
                if chk_pat_is_irrefutable(mut c, g_n_i0[arm]) { has_irrefut = true }
                if scrut_ty == TY_BOOL {
                    bool_mask = bool_mask | chk_bool_pat_mask(mut c, g_n_i0[arm])
                }
            }
            bind_match_pat_locals(mut c, g_n_i0[arm], scrut_en, scrut_tup)
            chk_set_pat_owner(mut c, mark, scrut_own, g_n_i0[e], g_n_i0[arm], g_n_i2[arm])
            chk_pat_types(mut c, g_n_i0[arm], scrut_fty, mark)
            if gd >= 0 { let _ = check_expr(mut c, gd, false) }
            let abody: i64 = g_n_i2[arm]
            let arm_errs_before = c.diag_n
            c.checking_tail = is_tail
            c.in_ret_pos = in_ret
            if moved_out { chk_move_begin(mut c, abody, mv_take, mv_pty) }
            let aty = check_expr(mut c, abody, discarded)
            let arm_exits = c.last_diverges != 0
            if res_fty < 0 && !arm_exits { res_fty = c.last_field_ty }
            if moved_out { chk_move_out(mut c, abody, aty, mv_take, mv_pty) }
            else if !discarded && c.cur_fn_is_generic_tmpl == 0 && chk_scrut_owner(mut c, abody) > 0 { chk_move_out(mut c, abody, aty, 0, -1) }
            c.checking_tail = 0
            c.in_ret_pos = 0
            let atn = c.last_tn
            let atnode = c.last_tnode
            let atup = c.last_tup
            if discarded && !arm_exits && g_n_kind[abody] != NK_BLOCK && c.diag_n == arm_errs_before {
                chk_warn_unused_value(mut c, abody, aty, atnode, atup, false)
            }
            if c.hole_loc.len() + holes_pre.len() > 0 {
                if !arm_exits {
                    let holes_arm = chk_holes_copy(c)
                    chk_holes_reset(mut c, holes_acc)
                    chk_holes_join(mut c, holes_arm)
                    holes_acc = chk_holes_copy(c)
                }
                chk_holes_reset(mut c, holes_pre)
            }
            if !arm_exits { any_arm_falls = true }
            var aprov = c.last_prov
            let aarena = c.last_arena
            let ais_ref = c.last_is_ref_val
            let ais_mut = c.last_is_mut
            if !arm_exits {
                if aprov != 0 { aprov = prov_escape_inner_locals(mut c, aprov, mark) }
                if c.cur_fn_ret_is_ref != 0 {
                    let ars = root_place_sym(abody)
                    if ars > 0 && loc_find_sym(mut c, ars) >= mark {
                        c.last_escaped_name = c_sym_str(c, ars)
                        aprov = prov_add(mut c, aprov, PROV_ESCAPED_LOC)
                    }
                }
                res_prov = prov_union(mut c, res_prov, aprov)
                if aarena > res_arena { res_arena = aarena }
                if ais_ref != 0 { res_is_ref = 1 }
                if ais_mut == 0 { res_is_mut = 0 }
                // Join this arm's DBM state into accumulator
                if !acc_inited {
                    si = 0
                    while si < nloc {
                        let ai = acc_mark + si
                        c.snap_fl[ai] = c.loc_flags[si]
                        c.snap_cv[ai] = c.loc_const[si]
                        si += 1
                    }
                    acc_inited = true
                } else {
                    si = 0
                    while si < nloc {
                        let ai = acc_mark + si
                        let afl: i64 = c.snap_fl[ai]
                        let bfl: i64 = c.loc_flags[si]
                        var joined_dbm = (afl & bfl) & LF_DBM_MASK
                        if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[ai] != c.loc_const[si] {
                            joined_dbm = joined_dbm & ~LF_HAS_CONST
                        }
                        c.snap_fl[ai] = (afl & ~(LF_DBM_MASK | LF_MUST_LIVE)) | ((afl | bfl) & (LF_GONE | LF_MUST_LIVE)) | joined_dbm
                        si += 1
                    }
                }
            }
            if !arm_exits && aty != TY_ANY {
                if !res_set {
                    res_ty = aty
                    res_tn = atn
                    res_tnode = atnode
                    res_tup = atup
                    res_set = true
                } else {
                    let mism = res_ty != aty ||
                        (res_ty == TY_NAMED && res_tnode != 0 && atnode != 0 && !chk_tnodes_same(res_tnode, atnode)) ||
                        (res_ty == TY_NAMED && res_tup > 0 && atup > 0 && !chk_tup_compat(mut c, res_tup, atup))
                    if mism {
                        res_mixed = true
                        if !discarded {
                            chk_check_value_against_type(mut c, 
                                res_ty, res_tnode, res_tup, ITY_NONE, -1,
                                aty, atnode, atup, ITY_NONE, -1,
                                arm, "`match` arm type mismatch: ", g_n_start[abody], g_n_end[abody]
                            )
                        }
                    }
                }
            }
            c.cur_blk_depth -= 1
            loc_truncate(mut c, mark)
            i += 1
        }
        if scrut_ty == TY_BOOL && bool_mask == 3 { has_irrefut = true }
        let match_diverges = scrut_div || (n > 0 && has_irrefut && !any_arm_falls)
        if is_tail != 0 && !has_irrefut {
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        if any_arm_falls && holes_pre.len() + holes_acc.len() > 0 {
            if has_irrefut { chk_holes_reset(mut c, holes_acc) } else { chk_holes_join(mut c, holes_acc) }
        }
        // Install joined DBM state (if non-exhaustive, also intersect with pre-match state!)
        si = 0
        while si < nloc {
            if acc_inited {
                let ai = acc_mark + si
                if !has_irrefut {
                    let pi = pre_mark + si
                    let afl: i64 = c.snap_fl[ai]
                    let pfl: i64 = c.snap_fl[pi]
                    var joined_dbm = (afl & pfl) & LF_DBM_MASK
                    if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[ai] != c.snap_cv[pi] {
                        joined_dbm = joined_dbm & ~LF_HAS_CONST
                    }
                    c.loc_flags[si] = (pfl & ~(LF_DBM_MASK | LF_MUST_LIVE)) | ((afl | pfl) & (LF_GONE | LF_MUST_LIVE)) | joined_dbm
                    c.loc_const[si] = c.snap_cv[pi]
                } else {
                    c.loc_flags[si] = c.snap_fl[ai]
                    c.loc_const[si] = c.snap_cv[ai]
                }
            } else {
                let pi = pre_mark + si
                c.loc_flags[si] = c.snap_fl[pi]
                c.loc_const[si] = c.snap_cv[pi]
            }
            si += 1
        }
        c.snap_fl.set_len(pre_mark)
        c.snap_cv.set_len(pre_mark)
        if match_diverges {
            c.blk_fty = -1
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_is_ref_val = 0
            c.last_is_mut = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        c.blk_fty = res_fty
        c.last_prov = res_prov
        c.last_arena = res_arena
        c.last_is_ref_val = res_is_ref
        c.last_is_mut = if res_set { res_is_mut } else { 0 }
        if res_set && !res_mixed {
            c.last_tn = res_tn
            c.last_tnode = res_tnode
            c.last_tup = res_tup
            c.last_ity = 0
            return res_ty
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        if !any_arm_falls && !(scrut_en >= 0 && !enum_exhaustive) { return TY_UNIT }
        return TY_ANY
    }

    if k == NK_STRUCT_LIT {
        let ssym: i64 = g_n_sym0[e]
        let ms: i64 = g_n_sym1[e]
        var snode = chk_resolve_struct_lit(mut c, e)
        var enum_owner: i64 = -1
        if snode < 0 && ms > 0 {
            let en = chk_resolve_enum_node(mut c, ms)
            if en >= 0 {
                let vn = chk_find_enum_variant(en, ssym)
                if vn >= 0 {
                    snode = vn
                    enum_owner = en
                }
            }
        }
        if enum_owner >= 0 {
            chk_warn_deprecated(mut c, enum_owner, e, c_sym_str(c, ms))
        } else {
            chk_warn_deprecated(mut c, snode, e, c_sym_str(c, ssym))
        }
        let n = ast_clen(e)
        var seen_syms = Vec.with_capacity(n)
        var lit_prov: i64 = 0
        var lit_arena: i64 = 0
        var lit_div = false
        var i: i64 = 0
        while i < n {
            let ch = ast_child(e, i)
            if g_n_kind[ch] == NK_ARG {
                let fsym: i64 = g_n_sym0[ch]
                let fval: i64 = g_n_i0[ch]
                let pf = chk_find_struct_field(snode, fsym)
                let by_ref = pf >= 0 && g_n_kind[g_n_i0[pf]] == NK_TY_REF
                let moves = enum_owner >= 0 && pf >= 0 && !by_ref
                if !by_ref { chk_move_begin(mut c, fval, if moves { 0 } else { MV_STORED }, if moves { g_n_i0[pf] } else { -1 }) }
                let act_ty = check_expr(mut c, fval, false)
                if c.last_diverges != 0 { lit_div = true }
                if moves { chk_move_out(mut c, fval, act_ty, 0, g_n_i0[pf]) } else if enum_owner < 0 && !by_ref { chk_stored(mut c, fval, act_ty, c.last_tn, c.last_tnode, c.last_tup) }
                if snode >= 0 && enum_owner < 0 && !by_ref && g_mod_is_rt[c.cur_mod] == 0 && c.cur_fn_is_generic_tmpl == 0 && pf >= 0 && chk_unknown(mut c, fval, act_ty, c.last_tnode, g_n_i0[pf]) { c.out_no_drop.push(snode) }
                chk_consume_must_expr(mut c, fval)
                let act_tn = c.last_tn
                let act_tnode = c.last_tnode
                let act_tup = c.last_tup
                let act_ity = c.last_ity
                let act_prov = c.last_prov
                let act_arena = c.last_arena
                if act_prov != 0 && chk_is_noncopy_type(act_ty, act_tn, act_tnode, act_tup) {
                    lit_prov = prov_union(mut c, lit_prov, act_prov)
                }
                if act_arena > lit_arena { lit_arena = act_arena }
                if snode >= 0 && ast_clen(snode) > 0 && fsym > 0 {
                    var dup = false
                    var si: i64 = 0
                    while si < seen_syms.len() {
                        if seen_syms[si] == fsym { dup = true; break }
                        si += 1
                    }
                    if dup {
                        c_diag_error(mut c, 
                            "duplicate_field",
                            str.concat("duplicate field `", str.concat(c_sym_str(c, fsym), str.concat("` in struct literal `", str.concat(c_sym_str(c, ssym), "`")))),
                            g_n_start[ch], g_n_end[ch], ""
                        )
                    } else {
                        seen_syms.push(fsym)
                    }
                    let fnode = chk_find_struct_field(snode, fsym)
                    if fnode < 0 {
                        c_diag_error(mut c, 
                            "unknown_field",
                            str.concat("struct `", str.concat(c_sym_str(c, ssym), str.concat("` has no field `", str.concat(c_sym_str(c, fsym), "`")))),
                            g_n_start[ch], g_n_end[ch],
                            chk_suggest_type_member(c, snode, c_sym_str(c, fsym), MEM_KIND_FIELDS)
                        )
                    } else {
                        if g_n_mod[snode] != c.cur_mod && g_n_i1[fnode] != FIELD_PUB {
                            c_diag_error(mut c,
                                "private_field",
                                str.concat("cannot construct struct `", str.concat(c_sym_str(c, ssym), str.concat("` with non-`pub` field `", str.concat(c_sym_str(c, fsym), "` outside its defining module")))),
                                g_n_start[ch], g_n_end[ch],
                                "use a public constructor function or mark the field `pub`"
                            )
                        }
                        let fty_node: i64 = g_n_i0[fnode]
                        chk_check_value_lazy(mut c, 
                            chk_ty_from_type_node(mut c, fty_node),
                            chk_tnode_from_type_node(mut c, fty_node),
                            chk_tup_from_type_node(mut c, fty_node),
                            chk_ity_from_type_node(mut c, fty_node),
                            fty_node,
                            act_ty, act_tnode, act_tup, act_ity, fval, ch,
                            CHK_CTX_FIELD_INIT, fsym, ssym,
                            g_n_start[fval], g_n_end[fval]
                        )
                    }
                }
            } else {
                let _ = check_expr(mut c, ch, false)
                if c.last_diverges != 0 { lit_div = true }
            }
            i += 1
        }
        if snode >= 0 && ast_clen(snode) > 0 {
            let nf = ast_clen(snode)
            var fi: i64 = 0
            while fi < nf {
                let f = ast_child(snode, fi)
                if g_n_kind[f] == NK_FIELD {
                    let req: i64 = g_n_sym0[f]
                    var found = false
                    var si: i64 = 0
                    while si < seen_syms.len() {
                        if seen_syms[si] == req { found = true; break }
                        si += 1
                    }
                    if !found {
                        c_diag_error(mut c, 
                            "missing_field",
                            str.concat("missing field `", str.concat(c_sym_str(c, req), str.concat("` in initializer of struct `", str.concat(c_sym_str(c, ssym), "`")))),
                            g_n_start[e], g_n_end[e], ""
                        )
                    }
                }
                fi += 1
            }
        }
        if enum_owner >= 0 {
            c.last_tn = g_n_sym0[enum_owner]
            c.last_tnode = enum_owner + 1
            if c.cur_arena_depth > 0 { lit_arena = c.cur_arena_depth }
        } else if snode >= 0 {
            c.last_tn = g_n_sym0[snode]
            c.last_tnode = snode + 1
            if c.cur_arena_depth > 0 && !g_struct_has_drop.contains(snode) { lit_arena = c.cur_arena_depth }
        } else {
            c.last_tn = ssym
            c.last_tnode = TNODE_NONE
            if c.cur_arena_depth > 0 { lit_arena = c.cur_arena_depth }
        }
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = lit_prov
        c.last_arena = lit_arena
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        if lit_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        return TY_NAMED
    }

    if k == NK_VIEW {
        let is_html = g_n_i0[e] == VIEW_HTML
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n { check_view_node(mut c, ast_child(e, i), is_html); i += 1 }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_diverges = 0
        return if is_html { TY_STR } else { TY_NAMED }
    }

    if k == NK_ARRAY_LIT {
        let n = ast_clen(e)
        var aprov: i64 = 0
        var aarena: i64 = 0
        var arr_div = false
        var i: i64 = 0
        var els = Vec[i64].with_capacity(n * 4)
        while i < n {
            chk_move_begin(mut c, ast_child(e, i), 0, -1)
            let et = check_expr(mut c, ast_child(e, i), false)
            if c.last_diverges != 0 { arr_div = true }
            chk_lit_elem_ty(mut c, e, 0, c.last_field_ty)
            els.push(et)
            els.push(c.last_tnode)
            els.push(c.last_tup)
            els.push(c.last_ity)
            chk_move_out(mut c, ast_child(e, i), et, 0, -1)
            if c.last_prov != 0 && chk_is_noncopy_type(et, c.last_tn, c.last_tnode, c.last_tup) {
                aprov = prov_union(mut c, aprov, c.last_prov)
            }
            if c.last_arena > aarena { aarena = c.last_arena }
            i += 1
        }
        let at = c.lit_el.len()
        i = 0
        while i < els.len() { c.lit_el.push(els[i]); i += 1 }
        let errors = c.diag_n
        i = 1
        while i < n {
            let el = ast_child(e, i)
            chk_check_value_against_type(mut c,
                els[0], els[1], els[2], els[3], -1,
                els[i * 4], els[i * 4 + 1], els[i * 4 + 2], els[i * 4 + 3], -1, e,
                "element type mismatch: ", g_n_start[el], g_n_end[el]
            )
            if c.diag_n > errors { break }
            i += 1
        }
        if i >= n { c.lit_at.insert(e, at) }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = aprov
        c.last_arena = aarena
        if arr_div {
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        return TY_NAMED
    }

    if k == NK_TUPLE {
        let n = ast_clen(e)
        if n == 0 {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = 0
            return TY_UNIT
        }
        var sb = StringBuilder.with_capacity(n * 4 + 2)
        sb.push_byte(40)
        var tprov: i64 = 0
        var tarena: i64 = if c.cur_arena_depth > 0 { c.cur_arena_depth } else { 0 }
        var tup_div = false
        var i: i64 = 0
        while i < n {
            if i > 0 { sb.push_byte(44) }
            chk_move_begin(mut c, ast_child(e, i), MV_STORED, -1)
            let ety = check_expr(mut c, ast_child(e, i), false)
            if c.last_diverges != 0 { tup_div = true }
            chk_lit_elem_ty(mut c, e, i, c.last_field_ty)
            chk_stored(mut c, ast_child(e, i), ety, c.last_tn, c.last_tnode, c.last_tup)
            if c.last_prov != 0 && chk_is_noncopy_type(ety, c.last_tn, c.last_tnode, c.last_tup) {
                tprov = prov_union(mut c, tprov, c.last_prov)
            }
            if c.last_arena > tarena { tarena = c.last_arena }
            chk_tup_encode_elem(mut c, ety, c.last_tnode, c.last_tup, mut sb)
            i += 1
        }
        sb.push_byte(41)
        if tup_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_tn = 0
        c.last_tnode = TNODE_TUPLE
        c.last_tup = c_intern_local(mut c, sb.finish())
        c.last_ity = 0
        c.last_prov = tprov
        c.last_arena = tarena
        c.last_diverges = 0
        return TY_NAMED
    }

    if k == NK_CAST {
        let _ = check_expr(mut c, g_n_i0[e], false)
        let cast_div = c.last_diverges != 0
        let ty: i64 = g_n_i1[e]
        check_type_node(mut c, ty)
        c.last_tn = chk_tname_from_type_node(mut c, ty)
        c.last_tnode = chk_tnode_from_type_node(mut c, ty)
        if c.last_tnode >= 1 && g_mod_is_rt[c.cur_mod] == 0 && chk_from_address(e) { c.out_cast.push(c.last_tnode - 1) }
        c.last_tup = chk_tup_from_type_node(mut c, ty)
        c.last_ity = chk_ity_from_type_node(mut c, ty)
        let cast_ty = chk_ty_from_type_node(mut c, ty)
        chk_rp_ety(e, if cast_ty == TY_INT { chk_rt_of_type(mut c, ty) } else { RT_OTHER })
        if cast_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        return cast_ty
    }

    if k == NK_IS {
        let _ = check_expr(mut c, g_n_i0[e], false)
        let is_div = c.last_diverges != 0
        c.is_scrut_ref = c.last_is_ref_val
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        if is_div {
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_diverges = 0
        return TY_BOOL
    }

    if k == NK_TRY || k == NK_COMPTIME {
        let inner_ty = check_expr(mut c, g_n_i0[e], false)
        if k == NK_TRY && g_n_i1[e] == 1 {
            c.last_diverges = 0
        }
        return inner_ty
    }

    if k == NK_THROW || k == NK_BECOME {
        if k == NK_BECOME {
            if c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                if c.cur_fn_node >= 0 { c.out_refine_unproved.push(c.cur_fn_node) }
            }
        }
        let _ = check_expr(mut c, g_n_i0[e], false)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_diverges = 1
        return TY_ANY
    }

    if k == NK_HANDLE {
        let _ = check_expr(mut c, g_n_i0[e], false)
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_diverges = 0
        return TY_ANY
    }

    if k == NK_CATCH {
        let nloc = c.loc_flags.len()
        let smark = c.snap_fl.len()
        var si: i64 = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_cv.push(c.loc_const[si])
            si += 1
        }
        let moved_out = c.mv_e == e
        let mv_take = c.mv_take
        let mv_pty = c.mv_pty
        c.mv_e = -1
        let ok_ty = check_expr(mut c, g_n_i0[e], false)
        let ok_div = c.last_diverges != 0
        let ok_tn = c.last_tn
        let ok_tnode = c.last_tnode
        let ok_tup = c.last_tup
        let ok_prov = c.last_prov
        let ok_arena = c.last_arena
        let post_mark = c.snap_fl.len()
        si = 0
        while si < nloc {
            c.snap_fl.push(c.loc_flags[si])
            c.snap_cv.push(c.loc_const[si])
            let pi = smark + si
            c.loc_flags[si] = c.snap_fl[pi]
            c.loc_const[si] = c.snap_cv[pi]
            si += 1
        }
        if dbm_has_any_facts(mut c, nloc) { dbm_prescan_loop_mutations(mut c, g_n_i0[e], nloc) }
        let mark = c.loc_flags.len()
        let bsym: i64 = g_n_sym0[e]
        if bsym > 0 {
            loc_push(mut c, bsym, 0, 0, 0)
            // Resolve error type from throwing callee in `g_n_i0[e]` so `catch { .Variant => ... }` checks exhaustively
            var err_ty_n: i64 = -1
            var ce: i64 = g_n_i0[e]
            if ce >= 0 && g_n_kind[ce] == NK_TRY { ce = g_n_i0[ce] }
            if ce >= 0 && g_n_kind[ce] == NK_CALL {
                let cal: i64 = g_n_i0[ce]
                if cal >= 0 && g_n_kind[cal] == NK_PATH {
                    let sym = c_resolve_local_sym(mut c, c.cur_mod, g_n_sym0[cal])
                    if sym >= 0 && g_n_kind[sym] == NK_FN { err_ty_n = g_n_i3[sym] }
                }
            } else if ce >= 0 && g_n_kind[ce] == NK_METHOD_CALL {
                let r: i64 = g_n_i0[ce]
                if r >= 0 && g_n_kind[r] == NK_PATH && loc_find_sym(mut c, g_n_sym0[r]) < 0 {
                    let tmod = mod_resolve_alias_sym(c.cur_mod, g_n_sym0[r])
                    if tmod >= 0 {
                        let sym = c_resolve_member_sym(mut c, tmod, g_n_sym0[ce])
                        if sym >= 0 && g_n_kind[sym] == NK_FN { err_ty_n = g_n_i3[sym] }
                    }
                }
            }
            if err_ty_n >= 0 {
                c.loc_ty[mark] = chk_ty_from_type_node(mut c, err_ty_n)
                c.loc_tname[mark] = chk_tname_from_type_node(mut c, err_ty_n)
                let edef = chk_resolve_type_path_def(mut c, err_ty_n)
                if edef >= 0 { c.loc_tnode[mark] = edef + 1 }
            }
        }
        if moved_out { chk_move_begin(mut c, g_n_i1[e], mv_take, mv_pty) }
        let c_ty = check_expr(mut c, g_n_i1[e], false)
        let c_div = c.last_diverges != 0
        if moved_out { chk_move_out(mut c, g_n_i1[e], c_ty, mv_take, mv_pty) }
        let c_prov = c.last_prov
        let c_arena = c.last_arena
        loc_truncate(mut c, mark)
        si = 0
        while si < nloc {
            let afl: i64 = c.snap_fl[post_mark + si]
            let bfl: i64 = c.loc_flags[si]
            var joined_dbm = (afl & bfl) & LF_DBM_MASK
            if (joined_dbm & LF_HAS_CONST) != 0 && c.snap_cv[post_mark + si] != c.loc_const[si] {
                joined_dbm = joined_dbm & ~LF_HAS_CONST
            }
            c.loc_flags[si] = (c.snap_fl[smark + si] & ~LF_DBM_MASK) | ((afl | bfl) & LF_GONE) | joined_dbm
            si += 1
        }
        c.snap_fl.set_len(smark)
        c.snap_cv.set_len(smark)
        if ok_div && c_div {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_tn = ok_tn
        c.last_tnode = ok_tnode
        c.last_tup = ok_tup
        c.last_ity = 0
        c.last_prov = prov_union(mut c, ok_prov, c_prov)
        c.last_arena = if c_arena > ok_arena { c_arena } else { ok_arena }
        c.last_diverges = 0
        return ok_ty
    }

    if k == NK_RANGE {
        let lo_e: i64 = g_n_i0[e]
        let hi_e: i64 = g_n_i1[e]
        let lo_ty = check_expr(mut c, lo_e, false)
        let lo_div = c.last_diverges != 0
        if lo_e >= 0 && lo_ty == TY_UNIT {
            c_diag_error(mut c, "type_mismatch", "range bound cannot have type `()`", g_n_start[lo_e], g_n_end[lo_e], "")
        }
        let hi_ty = check_expr(mut c, hi_e, false)
        let hi_div = c.last_diverges != 0
        if hi_e >= 0 && hi_ty == TY_UNIT {
            c_diag_error(mut c, "type_mismatch", "range bound cannot have type `()`", g_n_start[hi_e], g_n_end[hi_e], "")
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_diverges = if lo_div || hi_div { 1 } else { 0 }
        return TY_ANY
    }

    if k == NK_CLOSURE {
        let mark = c.loc_flags.len()
        let saved_loop_base = c.loop_base
        c.loop_base = c.loop_broke.len()
        let saved_fn_node = c.cur_fn_node
        let saved_has_ens = c.cur_fn_has_ens
        let saved_ret_is_ref = c.cur_fn_ret_is_ref
        let saved_ret_is_mut_ref = c.cur_fn_ret_is_mut_ref
        let saved_ret_prov = c.cur_fn_ret_prov
        let saved_ret_allows_static = c.cur_fn_ret_allows_static
        let saved_ret_has_prov = c.cur_fn_ret_has_prov
        let saved_is_drop = c.cur_fn_is_drop
        let saved_ret_ty = c.cur_fn_ret_ty
        let saved_ret_ty_node = c.cur_fn_ret_ty_node
        let saved_ret_tnode = c.cur_fn_ret_tnode
        let saved_ret_tup = c.cur_fn_ret_tup
        let saved_ret_ity = c.cur_fn_ret_ity
        let saved_ret_refine = c.cur_fn_ret_refine
        let saved_tail = c.checking_tail
        let saved_in_ret = c.in_ret_pos
        let saved_cl_base = c.closure_loc_base
        c.closure_loc_base = mark
        let saved_cl_move = c.cl_is_move
        let saved_cl_cons = c.cl_consumes
        c.cl_is_move = if g_n_i2[e] != 0 { 1 } else { 0 }
        c.cl_consumes = 0
        let hp0 = c.cl_hint_p0
        let hp1 = c.cl_hint_p1
        let htn0 = c.cl_hint_tn0
        let hty0 = c.cl_hint_p0_ty
        let hty1 = c.cl_hint_p1_ty
        c.cl_hint_p0 = TY_ANY
        c.cl_hint_p1 = TY_ANY
        c.cl_hint_tn0 = 0
        c.cl_hint_p0_ty = -1
        c.cl_hint_p1_ty = -1
        let cl_rty_raw: i64 = g_n_i1[e]
        let cl_rty: i64 = if cl_rty_raw > 0 && g_n_kind[cl_rty_raw] >= NK_TY_PATH && g_n_kind[cl_rty_raw] <= NK_TY_REFINED { cl_rty_raw } else { -1 }
        if cl_rty >= 0 { check_type_node(mut c, cl_rty) }
        c.cur_fn_node = -1
        c.cur_fn_has_ens = 0
        c.cur_fn_ret_is_ref = if cl_rty >= 0 && g_n_kind[cl_rty] == NK_TY_REF { 1 } else { 0 }
        c.cur_fn_ret_is_mut_ref = if c.cur_fn_ret_is_ref != 0 && g_n_i0[cl_rty] != 0 { 1 } else { 0 }
        c.cur_fn_ret_prov = 0
        c.cur_fn_ret_allows_static = 0
        c.cur_fn_ret_has_prov = c.cur_fn_ret_is_ref
        c.cur_fn_is_drop = 0
        c.cur_fn_ret_ty = chk_ty_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_ty_node = cl_rty
        c.cur_fn_ret_tnode = chk_tnode_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_tup = chk_tup_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_ity = chk_ity_from_type_node(mut c, cl_rty)
        c.cur_fn_ret_refine = chk_refine_from_type_node(mut c, cl_rty)
        c.checking_tail = 0
        c.in_ret_pos = 0
        let n = ast_clen(e)
        var i: i64 = 0
        while i < n {
            let p = ast_child(e, i)
            var fl: i64 = LF_PARAM
            let hty = if i == 0 { hty0 } else if i == 1 { hty1 } else { -1 }
            let raw_pty: i64 = g_n_i1[p]
            let pty: i64 = if raw_pty >= 0 { raw_pty } else { hty }
            if hty >= 0 && g_n_kind[hty] == NK_TY_REF && g_n_i0[hty] == 0 &&
                (g_n_i0[p] == PM_MUT || (raw_pty >= 0 && g_n_kind[raw_pty] == NK_TY_REF && g_n_i0[raw_pty] != 0))
            {
                c_diag_error(mut c,
                    "cannot_mutate_ref",
                    str.concat("closure parameter `", str.concat(c_sym_str(c, g_n_sym0[p]), "` cannot be `mut` where a read-only `ref` is expected")),
                    g_n_start[p], g_n_end[p],
                    "remove `mut` or acquire a write/exclusive lock"
                )
            }
            if g_n_i0[p] == PM_MUT || g_n_i0[p] == PM_TAKE { fl = fl | LF_MUT }
            if g_n_i0[p] == PM_TAKE { fl = fl | LF_TAKE_PARAM }
            if raw_pty >= 0 {
                check_type_node(mut c, raw_pty)
            }
            if pty >= 0 {
                if g_n_kind[pty] == NK_TY_REF {
                    fl = fl | LF_REF
                    if g_n_i0[pty] != 0 { fl = fl | LF_MUT }
                }
            }
            let saved_pty_mod = c.cur_mod
            if raw_pty < 0 && pty >= 0 { c.cur_mod = g_n_mod[pty] }
            var cty = chk_ty_from_type_node(mut c, pty)
            var ctn = chk_tname_from_type_node(mut c, pty)
            let ctnode = chk_tnode_from_type_node(mut c, pty)
            let ctup = chk_tup_from_type_node(mut c, pty)
            let city = chk_ity_from_type_node(mut c, pty)
            let cref = chk_refine_from_type_node(mut c, pty)
            c.cur_mod = saved_pty_mod
            if city == ITY_U8 || city == ITY_U16 || city == ITY_U32 { fl = fl | LF_NONNEG }
            if cty == TY_ANY {
                if i == 0 && hp0 != TY_ANY { cty = hp0 }
                else if i == 1 && hp1 != TY_ANY { cty = hp1 }
            }
            if ctn == 0 && i == 0 && htn0 > 0 { ctn = htn0 }
            loc_push_full(mut c, g_n_sym0[p], fl, 0, 0, cty, ctn, ctnode, ctup, city, cref)
            g_rp_a[p] = c.loc_uid[c.loc_uid.len() - 1]
            chk_rb_set(mut c, c.loc_uid.len() - 1, raw_pty, false)
            if cref >= 0 {
                apply_dbm_guard_subst(mut c, g_n_i1[cref], g_n_sym0[cref], g_n_sym0[p])
                c.out_refine_unproved.push(cref)
                c.out_refine_unproved.push(p)
            }
            i += 1
        }
        if c.cur_fn_ret_refine >= 0 { c.out_refine_unproved.push(c.cur_fn_ret_refine) }
        let cl_body: i64 = g_n_i0[e]
        let cl_discard = cl_rty >= 0 && c.cur_fn_ret_ty == TY_UNIT && cl_body >= 0 && g_n_kind[cl_body] == NK_BLOCK
        c.in_ret_pos = if cl_discard { 0 } else { 1 }
        let cl_bty = if cl_discard { check_block_with_void(mut c, cl_body, true) } else { check_expr(mut c, cl_body, false) }
        let cl_body_div = c.last_diverges != 0
        if c.last_field_ty >= 0 { c.cl_ty.insert(e, c.last_field_ty) }
        if cl_rty >= 0 {
            c.cl_ret_ty.insert(e, c.cur_fn_ret_ty)
        } else if cl_body >= 0 && !cl_body_div {
            c.cl_ret_ty.insert(e, cl_bty)
        }
        c.in_ret_pos = 0
        let cl_btn = c.last_tn
        let cl_btnode = c.last_tnode
        let cl_btup = c.last_tup
        let cl_bity = c.last_ity
        let cl_bprov = c.last_prov
        let cl_barena = c.last_arena
        let cl_bmut = c.last_is_mut
        if cl_body >= 0 && !cl_body_div {
            if !cl_discard {
                check_return_ownership_and_escape(mut c, cl_body, cl_bty, cl_btn, cl_btnode, cl_btup, cl_bprov, cl_barena, cl_bmut, g_n_start[cl_body], g_n_end[cl_body])
                if cl_rty >= 0 {
                    chk_check_value_against_type(mut c,
                        c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, cl_rty,
                        cl_bty, cl_btnode, cl_btup, cl_bity, cl_body, e,
                        "return type mismatch: ", g_n_start[cl_body], g_n_end[cl_body]
                    )
                }
            }
        }
        let cap_prov = chk_scan_closure_free_prov(mut c, cl_body, mark)
        c.loop_base = saved_loop_base
        c.cur_fn_node = saved_fn_node
        c.cur_fn_has_ens = saved_has_ens
        c.cur_fn_ret_is_ref = saved_ret_is_ref
        c.cur_fn_ret_is_mut_ref = saved_ret_is_mut_ref
        c.cur_fn_ret_prov = saved_ret_prov
        c.cur_fn_ret_allows_static = saved_ret_allows_static
        c.cur_fn_ret_has_prov = saved_ret_has_prov
        c.cur_fn_is_drop = saved_is_drop
        c.cur_fn_ret_ty = saved_ret_ty
        c.cur_fn_ret_ty_node = saved_ret_ty_node
        c.cur_fn_ret_tnode = saved_ret_tnode
        c.cur_fn_ret_tup = saved_ret_tup
        c.cur_fn_ret_ity = saved_ret_ity
        c.cur_fn_ret_refine = saved_ret_refine
        c.checking_tail = saved_tail
        c.in_ret_pos = saved_in_ret
        c.closure_loc_base = saved_cl_base
        if c.cl_consumes != 0 { c.cl_once.push(e); c.out_cl.push(e); c.out_cl.push(CL_ONCE) }
        c.cl_is_move = saved_cl_move
        c.cl_consumes = saved_cl_cons
        loc_truncate(mut c, mark)
        // Moving closure (`move || ...`): transfer ownership of captured non-Copy outer locals!
        if g_n_i2[e] != 0 {
            var mbound = Vec[i64].with_capacity(n + 4)
            var mi: i64 = 0
            while mi < n { mbound.push(g_n_sym0[ast_child(e, mi)]); mi += 1 }
            var mseen = Vec[i64].with_capacity(8)
            var mnodes = Vec[i64].with_capacity(8)
            chk_collect_move_captures(cl_body, mut mbound, mut mseen, mut mnodes)
            mi = 0
            while mi < mseen.len() {
                let csym: i64 = mseen[mi]
                let cn: i64 = mnodes[mi]
                let cli = loc_find_sym(mut c, csym)
                if cli >= 0 {
                    let cfl: i64 = c.loc_flags[cli]
                    let is_nc = chk_is_noncopy_type(c.loc_ty[cli], c.loc_tname[cli], c.loc_tnode[cli], c.loc_tup[cli])
                    if is_nc {
                        if (cfl & LF_REF) != 0 || ((cfl & LF_PARAM) != 0 && (cfl & LF_TAKE_PARAM) == 0) || (cfl & LF_BORROWED) != 0 {
                            c_diag_error(mut c,
                                "cannot_move_borrowed",
                                str.concat("cannot move borrowed value `", str.concat(c_sym_str(c, csym), "` into `move` closure")),
                                g_n_start[cn], g_n_end[cn],
                                "pass an owned value (via `take`) or clone explicitly before moving"
                            )
                        } else if (cfl & LF_MOVED) == 0 {
                            c.loc_flags[cli] = (cfl | LF_MOVED) & ~LF_MUST_LIVE
                        }
                    }
                }
                mi += 1
            }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = if g_n_i2[e] != 0 { 0 } else { cap_prov }
        c.last_arena = if c.cur_arena_depth > 0 { c.cur_arena_depth } else { 0 }
        c.last_diverges = 0
        return TY_FN
    }

    if k == NK_WITH {
        let nh = ast_clen(e)
        let mark = c.active_with_effs.len()
        let saved_det = c.in_deterministic
        var is_arena_with = false
        var h_div = false
        var i: i64 = 0
        while i < nh {
            let h = ast_child(e, i)
            var is_att_cap_h = false
            if g_n_kind[h] == NK_METHOD_CALL {
                let hr: i64 = g_n_i0[h]
                if hr >= 0 && g_n_kind[hr] == NK_PATH {
                    let hrn = c_sym_str(c, g_n_sym0[hr])
                    let hmn = c_sym_str(c, g_n_sym0[h])
                    if (str.eq(hrn, "env") && str.eq(hmn, "allow_keys")) ||
                       (str.eq(hrn, "proc") && str.eq(hmn, "allow_bins")) ||
                       (str.eq(hrn, "net") && str.eq(hmn, "allow_hosts"))
                    {
                        is_att_cap_h = true
                        var ai_h: i64 = 0
                        while ai_h < ast_clen(h) {
                            let _ = check_expr(mut c, g_n_i0[ast_child(h, ai_h)], false)
                            if c.last_diverges != 0 { h_div = true }
                            ai_h += 1
                        }
                        // Attenuation restricts a capability already in scope. Pushing
                        // it here skipped the enclosing effect row and manifest grants.
                        if str.eq(hrn, "env") {
                            chk_atten_missing(mut c, sym_intern_str("Env"), "env.allow_keys", g_n_start[h], g_n_end[h])
                        } else if str.eq(hrn, "proc") {
                            chk_atten_missing(mut c, sym_intern_str("Process"), "proc.allow_bins", g_n_start[h], g_n_end[h])
                        } else {
                            chk_require_net_attenuation(mut c, g_n_start[h], g_n_end[h])
                        }
                    }
                }
            }
            if !is_att_cap_h {
                let _ = check_expr(mut c, h, false)
                if c.last_diverges != 0 { h_div = true }
            }
            if !is_att_cap_h && g_n_kind[h] == NK_METHOD_CALL {
                let r: i64 = g_n_i0[h]
                if r >= 0 && g_n_kind[r] == NK_PATH {
                    let rsym: i64 = g_n_sym0[r]
                    if rsym == SYM_ARENA { is_arena_with = true }
                    if rsym == SYM_FS {
                        c.active_with_effs.push(CS_FS_READ)
                        let is_ro_sd = g_n_sym0[h] == SYM_SCOPED_DIR && ast_clen(h) >= 2 &&
                            g_n_i0[ast_child(h, 1)] >= 0 && g_n_kind[g_n_i0[ast_child(h, 1)]] == NK_LIT_BOOL &&
                            g_n_i0[g_n_i0[ast_child(h, 1)]] != 0
                        if !is_ro_sd { c.active_with_effs.push(CS_FS_WRITE) }
                    } else if (rsym == SYM_TASK || (g_chk_mod_std_task >= 0 && mod_resolve_alias_sym(c.cur_mod, rsym) == g_chk_mod_std_task)) &&
                        (g_n_sym0[h] == SYM_DETERMINISTIC || g_n_sym0[h] == SYM_MULTI_THREAD)
                    {
                        c.active_with_effs.push(SYM_TASK)
                        if g_n_sym0[h] == SYM_DETERMINISTIC {
                            c.active_with_effs.push(CS_CLOCK)
                            if rsym == SYM_TASK { c.in_deterministic = 1 }
                        } else {
                            c.in_deterministic = 0
                        }
                    } else {
                        c.active_with_effs.push(rsym)
                    }
                }
            } else if g_n_kind[h] == NK_PATH || g_n_kind[h] == NK_CALL {
                let smode: i64 = g_n_i1[e]
                if smode == 1 {
                    c.active_with_effs.push(CS_FS_READ)
                } else if smode == 2 {
                    c.active_with_effs.push(CS_FS_READ)
                    c.active_with_effs.push(CS_FS_WRITE)
                } else if g_n_sym0[h] == sym_intern_str("eff_rt_scope_marker") ||
                    (g_n_kind[h] == NK_CALL && g_n_i0[h] >= 0 && g_n_kind[g_n_i0[h]] == NK_PATH &&
                        g_n_sym0[g_n_i0[h]] == sym_intern_str("eff_rt_scope_marker"))
                {
                    // The symbol is the handled effect's identity. A user effect
                    // that shares a host-capability spelling uses a distinct identity,
                    // so this push does not grant that host capability.
                    let esym: i64 = g_n_sym0[e]
                    if esym != 0 {
                        c.active_with_effs.push(esym)
                    }
                }
            }
            i += 1
        }
        if is_arena_with {
            c.cur_arena_depth += 1
            c.arena_loc_marks.push(c.loc_flags.len())
        }
        let wblk: i64 = g_n_i0[e]
        let wty = check_block_with_void(mut c, wblk, discarded)
        let wdiv = c.last_diverges != 0
        let wtn = c.last_tn
        let wtnode = c.last_tnode
        let wtup = c.last_tup
        let wity = c.last_ity
        let wprov = c.last_prov
        var warena = c.last_arena
        if is_arena_with {
            let this_depth = c.cur_arena_depth
            if !discarded && wblk >= 0 && g_n_i0[wblk] >= 0 && !wdiv {
                if warena >= this_depth || chk_is_arena_alloc_type(wty, wtn, wtnode, wtup) {
                    if !chk_is_droppable_type(wty, wtn, wtnode) {
                        c_diag_error(mut c, 
                            "arena_escape",
                            "cannot return arena-allocated value from `with Arena.new()` block",
                            g_n_start[e], g_n_end[e],
                            "return a scalar/heap-owned value or allocate outside `with Arena.new()`"
                        )
                    }
                }
            }
            let _ = c.arena_loc_marks.pop()
            c.cur_arena_depth -= 1
            if warena >= this_depth { warena = 0 }
        }
        c.active_with_effs.set_len(mark)
        c.in_deterministic = saved_det
        if h_div || wdiv {
            c.last_tn = 0
            c.last_tnode = 0
            c.last_tup = 0
            c.last_ity = 0
            c.last_prov = 0
            c.last_arena = 0
            c.last_diverges = 1
            return TY_ANY
        }
        c.last_tn = wtn
        c.last_tnode = wtnode
        c.last_tup = wtup
        c.last_ity = wity
        c.last_prov = wprov
        c.last_arena = warena
        c.last_diverges = 0
        return wty
    }

    if k == NK_INTERP_STR {
        let n = ast_clen(e)
        var interp_div = false
        var i: i64 = 0
        while i < n {
            let _ = check_expr(mut c, ast_child(e, i), false)
            if c.last_diverges != 0 { interp_div = true }
            i += 1
        }
        c.last_tn = 0
        c.last_diverges = if interp_div { 1 } else { 0 }
        return if interp_div { TY_ANY } else { TY_STR }
    }

    if k == NK_LIT_TAGSTR {
        let tsym: i64 = g_n_sym1[e]
        let body = ast_str0(e)
        if tsym == SYM_RE { check_regex_literal(mut c, body, g_n_start[e], g_n_end[e]) }
        else if tsym == SYM_SQL { check_sql_literal(mut c, body, g_n_i0[e], g_n_start[e], g_n_end[e]) }
        c.last_tn = 0
        c.last_diverges = 0
        return TY_STR
    }

    if k == NK_BREAK {
        var bty: i64 = TY_UNIT
        var btn: i64 = 0
        var btnode: i64 = 0
        var btup: i64 = 0
        var bity: i64 = 0
        var bval_div = false
        let bval: i64 = g_n_i0[e]
        if bval >= 0 {
            bty = check_expr(mut c, bval, false)
            bval_div = c.last_diverges != 0
            btn = c.last_tn
            btnode = c.last_tnode
            btup = c.last_tup
            bity = c.last_ity
        }
        chk_loop_break(mut c)
        if c.loop_broke.len() > c.loop_base && !bval_div {
            let top = c.loop_broke.len() - 1
            c.loop_broke[top] = 1
            let mode: i64 = c.loop_brk_mode[top]
            if mode != 0 {
                let prev_ty: i64 = c.loop_brk_ty[top]
                if prev_ty == -1 {
                    c.loop_brk_ty[top] = bty
                    c.loop_brk_tn[top] = btn
                    c.loop_brk_tnode[top] = btnode
                    c.loop_brk_tup[top] = btup
                    c.loop_brk_ity[top] = bity
                } else if prev_ty >= 0 {
                    if prev_ty == TY_ANY && bty != TY_ANY {
                        c.loop_brk_ty[top] = bty
                        c.loop_brk_tn[top] = btn
                        c.loop_brk_tnode[top] = btnode
                        c.loop_brk_tup[top] = btup
                        c.loop_brk_ity[top] = bity
                    } else if bty != TY_ANY {
                        let mism = prev_ty != bty ||
                            (prev_ty == TY_NAMED && c.loop_brk_tnode[top] != 0 && btnode != 0 && !chk_tnodes_same(c.loop_brk_tnode[top], btnode)) ||
                            (prev_ty == TY_NAMED && c.loop_brk_tup[top] > 0 && btup > 0 && !chk_tup_compat(mut c, c.loop_brk_tup[top], btup))
                        if mism {
                            if mode == 1 {
                                chk_check_value_against_type(mut c,
                                    prev_ty, c.loop_brk_tnode[top], c.loop_brk_tup[top], c.loop_brk_ity[top], -1,
                                    bty, btnode, btup, bity, -1,
                                    e, "`break` value type mismatch: ", g_n_start[e], g_n_end[e]
                                )
                            }
                            c.loop_brk_ty[top] = -2
                        }
                    }
                }
            }
        }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        c.last_diverges = 1
        return TY_ANY
    }
    if k == NK_CONTINUE {
        if c.loop_starts.len() > 0 { chk_loop_again(mut c, c.loop_starts[c.loop_starts.len() - 1], g_n_start[e], g_n_end[e]) }
        c.last_tn = 0
        c.last_tnode = 0
        c.last_tup = 0
        c.last_ity = 0
        c.last_prov = 0
        c.last_arena = 0
        c.last_is_ref_val = 0
        c.last_is_mut = 0
        c.last_diverges = 1
        return TY_ANY
    }

    TY_ANY
}

fn bind_condition_locals(mut c: ChkCtx, cond: i64) {
    if cond < 0 { return }
    let k: i64 = g_n_kind[cond]
    if k == NK_IS {
        let scr: i64 = g_n_i0[cond]
        var scrut_en: i64 = -1
        var scrut_tup: i64 = 0
        if scr >= 0 && g_n_kind[scr] == NK_PATH {
            let lidx = loc_find_sym(mut c, g_n_sym0[scr])
            if lidx >= 0 {
                let tn: i64 = c.loc_tnode[lidx]
                if tn >= 1 && g_n_kind[tn - 1] == NK_ENUM { scrut_en = tn - 1 }
                scrut_tup = c.loc_tup[lidx]
            }
        }
        if scrut_en < 0 {
            let tname = chk_infer_expr_tname(mut c, scr)
            if tname > 0 {
                let ed = chk_resolve_enum_node(mut c, tname)
                if ed >= 0 { scrut_en = ed }
            }
        }
        let mark = c.loc_flags.len()
        bind_match_pat_locals(mut c, g_n_i1[cond], scrut_en, scrut_tup)
        c.last_is_ref_val = 0
        c.last_prov = 0
        if scr >= 0 && (g_n_kind[scr] == NK_CALL || g_n_kind[scr] == NK_METHOD_CALL) { c.last_is_ref_val = c.is_scrut_ref }
        chk_set_pat_owner(mut c, mark, if c.in_cond != 0 { -1 } else { chk_scrut_owner(mut c, scr) }, scr, g_n_i1[cond], -1)
        return
    }
    if k == NK_BINARY && g_n_i0[cond] == BOP_AND {
        bind_condition_locals(mut c, g_n_i1[cond])
        bind_condition_locals(mut c, g_n_i2[cond])
    }
}

fn bind_tuple_pat_locals(mut c: ChkCtx, pat: i64, tup_sig: i64, force_mut: bool) {
    if pat < 0 { return }
    let k: i64 = g_n_kind[pat]
    if k == NK_PAT_WILD { return }
    if k == NK_PAT_IDENT {
        let nsym: i64 = g_n_sym0[pat]
        if nsym != SYM_UNDERSCORE && nsym > 0 {
            let fl = if force_mut || g_n_i0[pat] != 0 { LF_MUT } else { 0 }
            let tnode = if tup_sig > 0 { TNODE_TUPLE } else { TNODE_NONE }
            let ty = if tup_sig > 0 { TY_NAMED } else { TY_ANY }
            loc_push_full(mut c, nsym, fl, 0, 0, ty, 0, tnode, tup_sig, ITY_NONE, -1)
        }
        return
    }
    if k == NK_PAT_TUPLE {
        let n = ast_clen(pat)
        let ts = if tup_sig > 0 { c_sym_str(c, tup_sig) } else { "" }
        if tup_sig > 0 {
            let ar = chk_tup_arity(ts)
            if ar > 0 && ar != n {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("tuple pattern arity mismatch: expected ", str.concat(str.from_i64(ar), str.concat(" element(s), found ", str.from_i64(n)))),
                    g_n_start[pat], g_n_end[pat], ""
                )
            }
        }
        var i: i64 = 0
        while i < n {
            let sub = ast_child(pat, i)
            let tok = if tup_sig > 0 { chk_tup_elem_slice(ts, i) } else { "" }
            if str.len(tok) > 0 {
                let sk: i64 = g_n_kind[sub]
                if sk == NK_PAT_IDENT {
                    let nsym: i64 = g_n_sym0[sub]
                    if nsym != SYM_UNDERSCORE && nsym > 0 {
                        let fl = if force_mut || g_n_i0[sub] != 0 { LF_MUT } else { 0 }
                        loc_push_full(mut c, 
                            nsym, fl, 0, 0,
                            chk_tup_elem_ty(tok), chk_tup_elem_tname(tok),
                            chk_tup_elem_tnode(tok), chk_tup_elem_tup(mut c, tok),
                            ITY_NONE, -1
                        )
                    }
                } else if sk == NK_PAT_TUPLE {
                    bind_tuple_pat_locals(mut c, sub, chk_tup_elem_tup(mut c, tok), force_mut)
                } else {
                    bind_pattern_locals(mut c, sub)
                }
            } else {
                bind_tuple_pat_locals(mut c, sub, 0, force_mut)
            }
            i += 1
        }
        return
    }
    bind_pattern_locals(mut c, pat)
}

fn bind_match_pat_locals(mut c: ChkCtx, pat: i64, scrut_en: i64, scrut_tup: i64) {
    if pat < 0 { return }
    let k: i64 = g_n_kind[pat]
    if k == NK_PAT_WILD { return }
    if k == NK_PAT_TUPLE && scrut_tup > 0 {
        bind_tuple_pat_locals(mut c, pat, scrut_tup, false)
        return
    }
    if k == NK_PAT_OR {
        let n = ast_clen(pat)
        var i: i64 = 0
        while i < n { bind_match_pat_locals(mut c, ast_child(pat, i), scrut_en, scrut_tup); i += 1 }
        return
    }
    if k == NK_PAT_VARIANT {
        let vsym: i64 = g_n_sym0[pat]
        let full_sym: i64 = g_n_sym1[pat]
        if full_sym != vsym && full_sym > 0 {
            let full = c_sym_str(c, full_sym)
            let d1 = str.find(full, ".")
            if d1 > 0 {
                let seg0 = c_lookup_sym(str.slice(full, 0, d1))
                let rest = str.slice(full, d1 + 1, str.len(full))
                let d2 = str.find(rest, ".")
                var pat_en: i64 = -1
                if d2 > 0 {
                    let tmod = mod_resolve_alias_sym(c.cur_mod, seg0)
                    if tmod >= 0 {
                        let m = c_resolve_member_sym(mut c, tmod, c_lookup_sym(str.slice(rest, 0, d2)))
                        if m >= 0 && g_n_kind[m] == NK_ENUM { pat_en = m }
                    }
                } else {
                    let m = c_resolve_local_sym(mut c, c.cur_mod, seg0)
                    if m >= 0 && g_n_kind[m] == NK_ENUM { pat_en = m }
                }
                if pat_en >= 0 {
                    chk_warn_deprecated(mut c, pat_en, pat, c_sym_str(c, g_n_sym0[pat_en]))
                }
            }
        }
        var en = scrut_en
        if en < 0 {
            let ven = mod_resolve_variant_sym(c.cur_mod, vsym)
            if ven >= 0 && !chk_is_var_ambig(c.cur_mod, vsym) { en = ven }
        }
        let vnode = if en >= 0 { chk_find_enum_variant(en, vsym) } else { -1 }
        let n = ast_clen(pat)
        let nf = if vnode >= 0 { ast_clen(vnode) } else { 0 }
        var i: i64 = 0
        while i < n {
            let sub = ast_child(pat, i)
            if i < nf {
                let fty: i64 = g_n_i0[ast_child(vnode, i)]
                let sk: i64 = g_n_kind[sub]
                if sk == NK_PAT_IDENT {
                    let nsym: i64 = g_n_sym0[sub]
                    if nsym != SYM_UNDERSCORE && nsym > 0 {
                        let fl = if g_n_i0[sub] != 0 { LF_MUT } else { 0 }
                        loc_push_full(mut c, 
                            nsym, fl, 0, 0,
                            chk_ty_from_type_node(mut c, fty), chk_tname_from_type_node(mut c, fty),
                            chk_tnode_from_type_node(mut c, fty), chk_tup_from_type_node(mut c, fty),
                            chk_ity_from_type_node(mut c, fty), chk_refine_from_type_node(mut c, fty)
                        )
                        c.loc_ty_node[c.loc_ty_node.len() - 1] = fty
                    }
                } else {
                    let sub_tn = chk_tnode_from_type_node(mut c, fty)
                    let sub_en = if sub_tn >= 1 && g_n_kind[sub_tn - 1] == NK_ENUM { sub_tn - 1 } else { -1 }
                    let sub_at = c.loc_flags.len()
                    bind_match_pat_locals(mut c, sub, sub_en, chk_tup_from_type_node(mut c, fty))
                    chk_pat_types(mut c, sub, fty, sub_at)
                }
            } else {
                bind_pattern_locals(mut c, sub)
            }
            i += 1
        }
        return
    }
    if k == NK_PAT_IDENT {
        let nsym: i64 = g_n_sym0[pat]
        if nsym != SYM_UNDERSCORE && nsym > 0 {
            let fl = if g_n_i0[pat] != 0 { LF_MUT } else { 0 }
            if scrut_en >= 0 && chk_find_enum_variant(scrut_en, nsym) < 0 {
                loc_push_full(mut c, nsym, fl, 0, 0, TY_NAMED, g_n_sym0[scrut_en], scrut_en + 1, 0, ITY_NONE, -1)
            } else if scrut_tup > 0 {
                loc_push_full(mut c, nsym, fl, 0, 0, TY_NAMED, 0, TNODE_TUPLE, scrut_tup, ITY_NONE, -1)
            } else {
                loc_push(mut c, nsym, fl, 0, 0)
            }
        }
        return
    }
    bind_pattern_locals(mut c, pat)
}

fn bind_pattern_locals(mut c: ChkCtx, pat: i64) {
    if pat < 0 { return }
    let k: i64 = g_n_kind[pat]
    if k == NK_PAT_IDENT {
        let nsym: i64 = g_n_sym0[pat]
        if nsym != SYM_UNDERSCORE && nsym > 0 {
            let fl = if g_n_i0[pat] != 0 { LF_MUT } else { 0 }
            loc_push(mut c, nsym, fl, 0, 0)
        }
        return
    }
    let n = ast_clen(pat)
    var i: i64 = 0
    while i < n { bind_pattern_locals(mut c, ast_child(pat, i)); i += 1 }
}

// ---------------------------------------------------------------------------
// Function & Module Driver
// ---------------------------------------------------------------------------
fn check_fn_node(mut c: ChkCtx, f: i64, owner_sym: i64) {
    let body: i64 = g_n_i2[f]
    if body < 0 { return }
    c.fn_count += 1
    c.cur_mod = g_n_mod[f]
    c.cur_fn_node = f
    c.cur_fn_has_ens = if (g_n_i0[f] & FN_HAS_ENS) != 0 { 1 } else { 0 }
    c.cur_fn_body = body
    c.cur_owner_sym = owner_sym
    c.cur_owner_tnode = TNODE_NONE
    if owner_sym > 0 {
        if chk_is_ambient_builtin_sym(owner_sym) {
            c.cur_owner_tnode = 0 - owner_sym - 100
        } else {
            var od = chk_resolve_struct_node(mut c, owner_sym)
            if od < 0 { od = chk_resolve_enum_node(mut c, owner_sym) }
            if od >= 0 { c.cur_owner_tnode = od + 1 }
        }
    }
    c.cur_fn_is_drop = if g_n_sym0[f] == SYM_DROP { 1 } else { 0 }
    c.cur_self_split = 0
    c.cur_fn_is_generic_tmpl = if g_gp_map.contains(f) || (c.cur_owner_tnode >= 1 && g_gp_map.contains(c.cur_owner_tnode - 1)) { 1 } else { 0 }
    let is_dyn_synth = (g_n_sym0[f] > 0 && str.starts_with(c_sym_str(c, g_n_sym0[f]), "__dyn_")) ||
        (owner_sym > 0 && str.starts_with(c_sym_str(c, owner_sym), "__dyn_"))
    c.cur_dep_suppress = if is_dyn_synth || ast_is_deprecated(f) || (c.cur_owner_tnode >= 1 && ast_is_deprecated(c.cur_owner_tnode - 1)) { 1 } else { 0 }
    c.cur_blk_depth = 0
    c.cur_arena_depth = 0
    c.arena_loc_marks.clear()
    c.fn_has_velem = 0
    c.loop_starts.clear()
    c.loop_nloc.clear()
    c.loop_mv.clear()
    c.loop_broke.clear()
    c.loop_brk_ty.clear()
    c.loop_brk_tn.clear()
    c.loop_brk_tnode.clear()
    c.loop_brk_tup.clear()
    c.loop_brk_ity.clear()
    c.loop_brk_mode.clear()
    c.loop_base = 0
    c.last_diverges = 0
    c.mv_log.clear()
    c.cap_log.clear()
    chk_flush_views(mut c)
    c.left.clear()
    c.pt_uid.clear()
    c.pt_n.clear()
    c.pt_en.clear()
    c.pa_n.clear()
    c.pa_en.clear()
    c.mv_e = -1
    c.cl_is_move = 0
    c.cl_consumes = 0
    c.cl_once.clear()
    c.st_uid.clear()
    c.st_call.clear()
    c.st_arg.clear()
    c.st_ty.clear()
    c.st_place.clear()
    c.hole_loc.clear()
    c.hole_fsym.clear()
    c.hole_st.clear()
    c.hole_en.clear()
    c.suppress_hole_path = 0

    c.cur_fn_is_main_or_test = if c.cur_mod == 0 && g_n_sym0[f] == SYM_MAIN { 1 } else { 0 }

    let ret_ty: i64 = g_n_i1[f]
    if ret_ty >= 0 { check_type_node(mut c, ret_ty) }
    let is_unit_ret = chk_fn_is_unit_ret(mut c, ret_ty)
    c.cur_fn_ret_is_ref = if ret_ty >= 0 && g_n_kind[ret_ty] == NK_TY_REF { 1 } else { 0 }
    c.cur_fn_ret_is_mut_ref = if c.cur_fn_ret_is_ref != 0 && g_n_i0[ret_ty] != 0 { 1 } else { 0 }
    c.cur_fn_ret_ty_node = ret_ty
    c.cur_fn_ret_ty = chk_fn_ret_ty_from_node(mut c, ret_ty)
    c.cur_fn_ret_tnode = chk_tnode_from_type_node(mut c, ret_ty)
    c.cur_fn_ret_tup = chk_tup_from_type_node(mut c, ret_ty)
    c.cur_fn_ret_ity = chk_ity_from_type_node(mut c, ret_ty)
    c.cur_fn_ret_refine = chk_refine_from_type_node(mut c, ret_ty)
    g_rp_a[f] = c.cur_fn_ret_refine + 1
    g_rp_b[f] = 1 + chk_rt_of_ret(mut c, ret_ty)

    c.cur_fn_effs.clear()
    c.active_with_effs.clear()
    let mark = c.loc_flags.len()
    chk_push_statics(mut c, f)
    let is_pub_fn = (g_n_i0[f] & (FN_PUB | FN_EXPORT)) != 0

    let n = ast_clen(f)
    var i: i64 = 0
    while i < n {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM {
            let psym: i64 = g_n_sym0[ch]
            var fl: i64 = LF_PARAM
            if g_n_i0[ch] == PM_MUT || g_n_i0[ch] == PM_TAKE { fl = fl | LF_MUT }
            if g_n_i0[ch] == PM_TAKE { fl = fl | LF_TAKE_PARAM }
            let pty: i64 = g_n_i1[ch]
            if pty >= 0 {
                check_type_node(mut c, pty)
                if g_n_kind[pty] == NK_TY_REF {
                    fl = fl | LF_REF
                    if g_n_i0[pty] != 0 { fl = fl | LF_MUT }
                }
            }
            var pt = chk_ty_from_type_node(mut c, pty)
            var ptn = chk_tname_from_type_node(mut c, pty)
            var ptnode = chk_tnode_from_type_node(mut c, pty)
            let ptup = chk_tup_from_type_node(mut c, pty)
            let pity = chk_ity_from_type_node(mut c, pty)
            let prefine = chk_refine_from_type_node(mut c, pty)
            if pity == ITY_U8 || pity == ITY_U16 || pity == ITY_U32 { fl = fl | LF_NONNEG }
            if g_n_i2[ch] != 0 && owner_sym > 0 {
                pt = TY_NAMED
                ptn = owner_sym
                ptnode = c.cur_owner_tnode
                if g_n_sym1[ch] > 0 {
                    c.cur_self_split = g_n_sym1[ch]
                    if c.cur_owner_tnode >= 1 && g_n_kind[c.cur_owner_tnode - 1] == NK_STRUCT {
                        let sdecl = c.cur_owner_tnode - 1
                        let sp_parts = str.split(c_sym_str(c, c.cur_self_split), "|")
                        var spi: i64 = 0
                        while spi < sp_parts.len() {
                            let fnm = sp_parts.get(spi)
                            if str.len(fnm) > 0 {
                                let fs = sym_lookup_str_ro(fnm)
                                if fs <= 0 || chk_find_struct_field(sdecl, fs) < 0 {
                                    c_diag_error(mut c,
                                        "unknown_field",
                                        str.concat("struct `", str.concat(c_sym_str(c, owner_sym), str.concat("` has no field `", str.concat(fnm, "` in `mut self.{...}`")))),
                                        g_n_start[ch], g_n_end[ch],
                                        chk_suggest_type_member(c, sdecl, fnm, MEM_KIND_FIELDS)
                                    )
                                }
                            }
                            spi += 1
                        }
                    }
                }
            }
            if g_n_i0[ch] == PM_TAKE && g_n_i2[ch] == 0 && !str.eq(c_sym_str(c, psym), "__dself") && chk_is_must_tnode(ptnode) { fl = fl | LF_MUST_LIVE }
            if pty >= 0 && g_n_kind[pty] == NK_TY_FN && (g_n_i3[pty] & FN_QUAL_ONCE) != 0 { fl = fl | LF_ONCE_FN }
            loc_push_full(mut c, psym, fl, 0, 0, pt, ptn, ptnode, ptup, pity, prefine)
            g_rp_a[ch] = c.loc_uid[c.loc_uid.len() - 1]
            if pt == TY_FN {
                c.loc_pat[c.loc_pat.len() - 1] = ch
                c.out_fu.push(ch)
                c.out_fu.push(-2)
            }
            chk_rb_set(mut c, c.loc_uid.len() - 1, pty, false)
            c.loc_ty_node[c.loc_uid.len() - 1] = pty
            if prefine >= 0 {
                apply_dbm_guard_subst(mut c, g_n_i1[prefine], g_n_sym0[prefine], psym)
                if is_pub_fn || owner_sym > 0 {
                    c.out_refine_unproved.push(prefine)
                    c.out_refine_unproved.push(ch)
                }
            }
            if ptn == SYM_VEC {
                let pve = chk_vec_elem_ty_from_type(mut c, pty)
                c.loc_velem_tnode[c.loc_flags.len() - 1] = chk_vec_elem_tnode(mut c, pty, -1)
                if pve != TY_ANY {
                    c.loc_velem[c.loc_flags.len() - 1] = pve
                    c.fn_has_velem = 1
                }
            }
        }
        i += 1
    }
    chk_setup_cur_fn_ret_prov(mut c, f)

    i = 0
    while i < n {
        let ch = ast_child(f, i)
        let ck: i64 = g_n_kind[ch]
        if ck == NK_CLAUSE_EFF {
            let eff_sym = el_resolved_clause_sym(c.cur_mod, g_n_sym0[ch])
            let eff = c_sym_str(c, eff_sym)
            if c.cur_mod > 0 && g_mod_is_std[c.cur_mod] == 0 && chk_is_builtin_host_cap(eff) {
                let g = chk_resolve_grant_for_module(c.cur_mod)
                if g.is_dep {
                    let root_ok = if g_chk_pkg_caps_enforced != 0 { chk_pkg_allows_cap(eff, false) } else { true }
                    if !root_ok || (g.constrained && !chk_cap_in_csv(g.caps, eff)) {
                        let dmsg = str.concat("package.grace does not grant capability `", str.concat(eff, str.concat("` to dependency `", str.concat(g.alias, str.concat("` (module `", str.concat(g_mod_key.get(c.cur_mod), "`)" ))))))
                        c_diag_error(mut c,
                            "undeclared_capability",
                            dmsg,
                            g_n_start[ch], g_n_end[ch],
                            "grant it via `Dep.caps` or a root `Grant { via: [...], caps: [...] }` in package.grace, or handle it in a `with ... { ... }` block")
                    }
                }
            }
            c.cur_fn_effs.push(eff_sym)
        } else if ck == NK_CLAUSE_REQ {
            let req_e: i64 = g_n_i0[ch]
            let rty = check_expr(mut c, req_e, false)
            if rty != TY_ANY && rty != TY_BOOL {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("`requires` condition must be `bool`, found `", str.concat(chk_ty_label(rty), "`")),
                    g_n_start[req_e], g_n_end[req_e], ""
                )
            }
            apply_dbm_guard(mut c, req_e)
        } else if ck == NK_CLAUSE_ENS {
            let ens_e: i64 = g_n_i0[ch]
            let emark = c.loc_flags.len()
            loc_push_full(mut c, 
                CS_RESULT, 0, 0, 0,
                c.cur_fn_ret_ty, chk_tname_from_type_node(mut c, ret_ty),
                c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, c.cur_fn_ret_refine
            )
            let ety = check_expr(mut c, ens_e, false)
            loc_truncate(mut c, emark)
            if ety != TY_ANY && ety != TY_BOOL {
                c_diag_error(mut c, 
                    "type_mismatch",
                    str.concat("`ensures` condition must be `bool`, found `", str.concat(chk_ty_label(ety), "`")),
                    g_n_start[ens_e], g_n_end[ens_e], ""
                )
            }
        }
        i += 1
    }

    let need_tail = if c.cur_fn_has_ens != 0 || c.cur_fn_ret_refine >= 0 { 1 } else { 0 }
    if (g_n_i0[f] & FN_EXPR_BODY) != 0 {
        c.checking_tail = need_tail
        c.in_ret_pos = if !is_unit_ret { 1 } else { 0 }
        let bt = check_expr(mut c, body, false)
        let body_div = c.last_diverges != 0
        c.checking_tail = 0
        c.in_ret_pos = 0
        let btn = c.last_tn
        let btnode = c.last_tnode
        let btup = c.last_tup
        let bity = c.last_ity
        let bprov = c.last_prov
        let barena = c.last_arena
        let bmut = c.last_is_mut
        if !body_div {
            if is_unit_ret {
                if bt != TY_ANY && bt != TY_UNIT {
                    let act_lbl = chk_type_label_full(mut c, bt, btnode, btup)
                    let sug_lbl = if chk_is_non_syntax_type_label(act_lbl) { "Type" } else { act_lbl }
                    let help = if ret_ty < 0 {
                        str.concat("functions without `-> Type` return `()`; add `-> ", str.concat(sug_lbl, "` to the function signature"))
                    } else {
                        str.concat("change the return type to `-> ", str.concat(sug_lbl, "` or return `()`"))
                    }
                    c_diag_error(mut c,
                        "type_mismatch",
                        str.concat("return type mismatch: expected `()`, found `", str.concat(act_lbl, "`")),
                        g_n_start[body], g_n_end[body],
                        help
                    )
                }
            } else {
                check_return_ownership_and_escape(mut c, body, bt, btn, btnode, btup, bprov, barena, bmut, g_n_start[body], g_n_end[body])
                let pass_ty_node: i64 = if c.cur_fn_ret_refine >= 0 { -1 } else { ret_ty }
                chk_check_value_against_type(mut c, 
                    c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, pass_ty_node,
                    bt, btnode, btup, bity, body, f,
                    "return type mismatch: ", g_n_start[body], g_n_end[body]
                )
                if c.cur_fn_ret_refine >= 0 && ret_ty >= 0 {
                    chk_check_int_lit_range_ty(mut c, ret_ty, body, g_n_start[body], g_n_end[body])
                }
            }
        }
    } else {
        let discard_tail = is_unit_ret
        c.checking_tail = need_tail
        c.in_ret_pos = if !discard_tail { 1 } else { 0 }
        let tt = check_block_with_void(mut c, body, discard_tail)
        let body_div = c.last_diverges != 0
        c.checking_tail = 0
        c.in_ret_pos = 0
        let ttn = c.last_tn
        let ttnode = c.last_tnode
        let ttup = c.last_tup
        let tity = c.last_ity
        let tprov = c.last_prov
        let tarena = c.last_arena
        let tmut = c.last_is_mut
        let tail: i64 = g_n_i0[body]
        if tail >= 0 {
            if !discard_tail && !body_div {
                check_return_ownership_and_escape(mut c, tail, tt, ttn, ttnode, ttup, tprov, tarena, tmut, g_n_start[tail], g_n_end[tail])
                let pass_ty_node: i64 = if c.cur_fn_ret_refine >= 0 { -1 } else { ret_ty }
                chk_check_value_against_type(mut c, 
                    c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, pass_ty_node,
                    tt, ttnode, ttup, tity, tail, f,
                    "return type mismatch: ", g_n_start[tail], g_n_end[tail]
                )
                if c.cur_fn_ret_refine >= 0 && ret_ty >= 0 {
                    chk_check_int_lit_range_ty(mut c, ret_ty, tail, g_n_start[tail], g_n_end[tail])
                }
            }
        } else if !body_div {
            if !discard_tail && c.cur_fn_ret_ty != TY_ANY && c.cur_fn_ret_ty != TY_UNIT {
                chk_check_value_against_type(mut c,
                    c.cur_fn_ret_ty, c.cur_fn_ret_tnode, c.cur_fn_ret_tup, c.cur_fn_ret_ity, -1,
                    tt, 0, 0, 0, -1, f,
                    "return type mismatch: ", g_n_start[body], g_n_end[body]
                )
            }
            if need_tail != 0 && c.cur_fn_ret_refine >= 0 {
                c.out_refine_unproved.push(c.cur_fn_ret_refine)
                c.out_refine_unproved.push(f)
            }
        }
        if !body_div {
            chk_check_unconsumed_must(mut c, mark, c.loc_flags.len(), g_n_start[f], g_n_end[f])
            chk_hole_check_exit(mut c, mark, c.loc_flags.len(), g_n_start[f], g_n_end[f])
        }
    }
    loc_truncate(mut c, mark)
    c.cur_fn_node = -1
    c.cur_fn_has_ens = 0
    c.cur_fn_body = -1
    c.cur_fn_ret_is_ref = 0
    c.cur_fn_ret_is_mut_ref = 0
    c.cur_fn_ret_prov = 0
    c.cur_fn_ret_allows_static = 0
    c.cur_fn_ret_has_prov = 0
    c.cur_fn_is_drop = 0
    c.cur_fn_is_generic_tmpl = 0
    c.cur_dep_suppress = 0
    c.cur_fn_ret_ty_node = -1
    c.cur_fn_ret_tnode = 0
    c.cur_fn_ret_tup = 0
    c.cur_fn_ret_ity = 0
    c.cur_fn_ret_refine = -1
    c.cur_owner_sym = 0
    c.cur_owner_tnode = 0
    c.cur_blk_depth = 0
    c.cur_arena_depth = 0
    c.arena_loc_marks.clear()
    c.checking_tail = 0
    c.in_ret_pos = 0
    c.loop_starts.clear()
}

// Pass 2 task kinds
const CTASK_FN: i64     = 1
const CTASK_STRUCT: i64 = 2
const CTASK_ENUM: i64   = 3
const CTASK_ALIAS: i64  = 4
const CTASK_GLOBAL: i64 = 5
const CTASK_TEST: i64   = 6
const CTASK_SIGS: i64   = 7

fn check_fn_sig_types(mut c: ChkCtx, f: i64) {
    c.cur_mod = g_n_mod[f]
    let ret_ty: i64 = g_n_i1[f]
    if ret_ty >= 0 { check_type_node(mut c, ret_ty) }
    let n = ast_clen(f)
    var i: i64 = 0
    while i < n {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_PARAM {
            let pty: i64 = g_n_i1[ch]
            if pty >= 0 { check_type_node(mut c, pty) }
        }
        i += 1
    }
}

fn chk_run_task(mut c: ChkCtx, task_idx: i64, tk: i64, nid: i64, owner: i64) {
    chk_do_task(mut c, task_idx, tk, nid, owner)
    chk_flush_views(mut c)
}

fn chk_do_task(mut c: ChkCtx, task_idx: i64, tk: i64, nid: i64, owner: i64) {
    c.cur_task_idx = task_idx
    c.rb_base = c.rb_cls.len()
    c.gl_node.clear()
    c.gl_uid.clear()
    c.rb_task.push(task_idx)
    c.rb_task_s.push(c.rb_base)
    c.cur_dep_suppress = 0
    if tk == CTASK_FN {
        check_fn_node(mut c, nid, owner)
        return
    }
    if tk == CTASK_SIGS {
        c.cur_mod = g_n_mod[nid]
        let outer_dep = ast_is_deprecated(nid)
        var si: i64 = 0
        while si < ast_clen(nid) {
            let mf = ast_child(nid, si)
            if g_n_kind[mf] == NK_FN {
                c.cur_dep_suppress = if outer_dep || ast_is_deprecated(mf) { 1 } else { 0 }
                check_fn_sig_types(mut c, mf)
            }
            si += 1
        }
        c.cur_dep_suppress = 0
        return
    }
    if tk == CTASK_STRUCT {
        c.cur_mod = g_n_mod[nid]
        c.cur_dep_suppress = if ast_is_deprecated(nid) { 1 } else { 0 }
        var fi: i64 = 0
        while fi < ast_clen(nid) {
            check_type_node(mut c, g_n_i0[ast_child(nid, fi)])
            fi += 1
        }
        c.cur_dep_suppress = 0
        return
    }
    if tk == CTASK_ENUM {
        c.cur_mod = g_n_mod[nid]
        c.cur_dep_suppress = if ast_is_deprecated(nid) { 1 } else { 0 }
        var vi: i64 = 0
        while vi < ast_clen(nid) {
            let vn = ast_child(nid, vi)
            var fi: i64 = 0
            while fi < ast_clen(vn) {
                check_type_node(mut c, g_n_i0[ast_child(vn, fi)])
                fi += 1
            }
            vi += 1
        }
        c.cur_dep_suppress = 0
        return
    }
    if tk == CTASK_ALIAS {
        c.cur_mod = g_n_mod[nid]
        c.cur_dep_suppress = if ast_is_deprecated(nid) { 1 } else { 0 }
        check_type_node(mut c, g_n_i0[nid])
        c.cur_dep_suppress = 0
        return
    }
    if tk == CTASK_GLOBAL {
        c.cur_mod = g_n_mod[nid]
        c.cur_dep_suppress = if ast_is_deprecated(nid) { 1 } else { 0 }
        c.cur_fn_node = -1
        c.cur_fn_has_ens = 0
        c.cur_fn_is_main_or_test = 0
        c.cur_fn_is_generic_tmpl = 0
        c.cur_fn_effs.clear()
        c.active_with_effs.clear()
        c.loop_broke.clear()
        c.loop_brk_ty.clear()
        c.loop_brk_tn.clear()
        c.loop_brk_tnode.clear()
        c.loop_brk_tup.clear()
        c.loop_brk_ity.clear()
        c.loop_brk_mode.clear()
        c.loop_base = 0
        c.last_diverges = 0
        let ty_n: i64 = g_n_i0[nid]
        let init_e: i64 = g_n_i1[nid]
        check_type_node(mut c, ty_n)
        if init_e >= 0 {
            let _ = check_expr(mut c, init_e, false)
            if g_n_kind[nid] == NK_CONST {
                let ik: i64 = g_n_kind[init_e]
                if ik == NK_STRUCT_LIT || ik == NK_TUPLE || ik == NK_CLOSURE || ik == NK_INTERP_STR || ik == NK_VIEW {
                    c_diag_error(mut c,
                        "const_eval",
                        str.concat("constant `", str.concat(c_sym_str(c, g_n_sym0[nid]), "` initializer cannot be evaluated at compile time")),
                        g_n_start[nid], g_n_end[nid],
                        "use a scalar, string, byte-string (`b\"...\"`), or fixed array literal of constant expressions"
                    )
                } else if ty_n >= 0 && g_n_kind[ty_n] == NK_TY_ARRAY && (ik == NK_ARRAY_LIT || ik == NK_LIT_BSTR) {
                    let len_e = g_n_i1[ty_n]
                    if len_e >= 0 {
                        let decl_len = chk_eval_req_int(mut c, len_e, -1, -1, -1, 0)
                        if c.ce_ok != 0 {
                            let actual_len = if ik == NK_LIT_BSTR { ast_blit_len(g_n_i0[init_e]) } else { ast_clen(init_e) }
                            if actual_len != decl_len {
                                c_diag_error(mut c,
                                    "const_array_len",
                                    str.concat("constant array length mismatch: declared ", str.concat(str.from_i64(decl_len), str.concat(", got ", str.from_i64(actual_len)))),
                                    g_n_start[init_e], g_n_end[init_e],
                                    "match the array literal length to the declared `[T; N]` size"
                                )
                            }
                        }
                    }
                }
            }
            if ty_n >= 0 {
                chk_check_int_lit_range_ty(mut c, ty_n, init_e, g_n_start[nid], g_n_end[nid])
                let rty = chk_refine_from_type_node(mut c, ty_n)
                if rty >= 0 {
                    chk_check_refinement(mut c, rty, init_e, nid, "initializer: ")
                }
            }
        }
        return
    }
    if tk == CTASK_TEST {
        c.fn_count += 1
        c.cur_mod = g_n_mod[nid]
        c.cur_fn_node = -1
        c.cur_fn_has_ens = 0
        c.cur_fn_body = g_n_i0[nid]
        c.fn_has_velem = 0
        c.loop_starts.clear()
        c.loop_broke.clear()
        c.loop_brk_ty.clear()
        c.loop_brk_tn.clear()
        c.loop_brk_tnode.clear()
        c.loop_brk_tup.clear()
        c.loop_brk_ity.clear()
        c.loop_brk_mode.clear()
        c.loop_base = 0
        c.last_diverges = 0
        c.cur_fn_is_main_or_test = 2
        c.cur_fn_ret_is_ref = 0
        c.cur_fn_ret_is_mut_ref = 0
        c.cur_fn_ret_prov = 0
        c.cur_fn_ret_allows_static = 0
        c.cur_fn_ret_has_prov = 0
        c.cur_fn_is_drop = 0
        c.cur_fn_is_generic_tmpl = 0
        c.cur_fn_ret_ty = TY_UNIT
        c.cur_fn_ret_ty_node = -1
        c.cur_fn_ret_tnode = 0
        c.cur_fn_ret_tup = 0
        c.cur_fn_ret_ity = 0
        c.cur_fn_ret_refine = -1
        c.cur_owner_sym = 0
        c.cur_owner_tnode = 0
        c.cur_blk_depth = 0
        c.cur_arena_depth = 0
        c.arena_loc_marks.clear()
        c.checking_tail = 0
        c.in_ret_pos = 0
        c.cur_fn_effs.clear()
        c.active_with_effs.clear()
        let smark = c.loc_flags.len()
        chk_push_statics(mut c, nid)
        let _ = check_block_with_void(mut c, g_n_i0[nid], true)
        chk_note_leaves(mut c, g_n_i0[nid])
        loc_truncate(mut c, smark)
        c.stat_n = 0
        c.cur_fn_body = -1
        c.loop_starts.clear()
    }
}

fn chk_merge_worker_outputs(c: ChkCtx) {
    g_chk_fn_count += c.fn_count
    g_proved_refines += c.out_proved_refines
    var i: i64 = 0
    while i < c.out_req_unproved.len() { g_req_unproved_fns.insert(c.out_req_unproved[i]); i += 1 }
    i = 0
    while i < c.out_req_called.len() { g_req_called_fns.insert(c.out_req_called[i]); i += 1 }
    i = 0
    while i < c.out_refine_unproved.len() { g_refine_unproved.insert(c.out_refine_unproved[i]); i += 1 }
    i = 0
    while i < c.out_refine_checked.len() { g_refine_checked.insert(c.out_refine_checked[i]); i += 1 }
    i = 0
    while i + 1 < c.out_cl.len() { g_chk_closures.insert(c.out_cl[i], g_chk_closures.get_or(c.out_cl[i], 0) | c.out_cl[i + 1]); i += 2 }
    i = 0
    while i < c.out_copy.len() { g_chk_view_copy.insert(c.out_copy[i]); i += 1 }
    for x in c.out_clone { g_chk_clones.push(x) }
    if c.out_clone_runs != 0 { g_clone_runs = 1 }
    i = 0
    while i < c.out_f64_vecs.len() { g_chk_f64_vecs.insert(c.out_f64_vecs[i]); i += 1 }
    i = 0
    while i < c.out_vec_elem_stmts.len() {
        g_chk_vec_elems.insert(c.out_vec_elem_stmts[i], c.out_vec_elem_vals[i])
        i += 1
    }
}

// Hand the recorded bindings and open obligations to the prover, in task order
fn chk_merge_prover_inputs(workers: Vec[ChkCtx], n_tasks: i64) {
    var pend = Vec[i64].zeroed(n_tasks + 1)
    g_rp_gone = Vec[i64].new()
    for c in workers {
        var i: i64 = 0
        while i < c.rb_task.len() {
            let e = if i + 1 < c.rb_task_s.len() { c.rb_task_s[i + 1] } else { c.rb_cls.len() }
            rp_add_task(c.rb_task[i], c.rb_cls, c.rb_ity, c.rb_mut, c.rb_ref, c.rb_task_s[i], e)
            i += 1
        }
        i = 0
        while i < c.out_gone.len() { g_rp_gone.push(c.out_gone[i]); i += 1 }
        for x in c.out_kept { g_chk_kept.push(x) }
        for x in c.out_sw { g_stat_sw.push(x) }
        for x in c.out_sc { g_stat_sc.push(x) }
        for x in c.out_sg { g_stat_sg.push(x) }
        for x in c.out_ev { g_chk_ev.push(x) }
        for x in c.out_fu { g_chk_fu.push(x) }
        for x in c.out_fa { g_chk_fa.push(x) }
        for x in c.out_cast { g_chk_cast.insert(x); g_chk_no_drop.insert(x) }
        for x in c.out_set { g_chk_set.insert(x) }
        for x in c.out_no_drop { g_chk_no_drop.insert(x) }
        for x in c.out_view { g_chk_views.push(x) }
        i = 0
        while i < c.rq_call.len() { rp_add_req(c.rq_call[i], c.rq_fn[i]); i += 1 }
        i = 0
        while i < c.rr_task.len() { pend[c.rr_task[i]] = 1; i += 1 }
    }
    var t: i64 = 0
    while t < n_tasks {
        if pend[t] != 0 {
            for c in workers {
                var i: i64 = 0
                while i < c.rr_task.len() {
                    if c.rr_task[i] == t { rp_add_refine(t, c.rr_val[i], c.rr_rty[i], c.rr_site[i]) }
                    i += 1
                }
            }
        }
        t += 1
    }
}

fn chk_line_of(at: i64) -> str {
    let loc = ast_format_loc(at)
    str.slice(loc, str.rfind(loc, ":") + 1, str.len(loc))
}

// Uses of a name for a part of a value, after a call that replaces that part
// The literal behind view `v`, or -1
fn chk_view_lit(v: i64) -> i64 { if v < 0 || g_n_kind[v] == NK_STRUCT_LIT { v } else { chk_fn_view(g_rp_a[v] - 1) } }

// Whether two literals of one struct keep the same fields for others
fn chk_same_kept(a: i64, b: i64) -> bool {
    if ast_clen(a) != ast_clen(b) { return false }
    for i in 0..ast_clen(a) {
        let x: i64 = g_n_i0[ast_child(a, i)]
        let y: i64 = ast_item(b, g_n_sym0[ast_child(a, i)])
        let nested = ast_kept(x) && g_n_kind[x] == NK_STRUCT_LIT
        if ast_kept(x) != ast_kept(y) || (nested && (g_n_kind[y] != NK_STRUCT_LIT || !chk_same_kept(x, y))) || (!nested && ast_kept(y) && g_n_kind[y] == NK_STRUCT_LIT) { return false }
    }
    true
}

fn ast_item(lit: i64, fsym: i64) -> i64 {
    for i in 0..ast_clen(lit) { if g_n_sym0[ast_child(lit, i)] == fsym { return g_n_i0[ast_child(lit, i)] } }
    -1
}

fn chk_keeps(lit: i64, fsym: i64) -> bool { ast_kept(ast_item(lit, fsym)) }

fn chk_fld_owns(lit: i64, fsym: i64) -> bool {
    var c = chk_ctx_new(0)
    let f = chk_find_struct_field(chk_lit_def(lit), fsym)
    f >= 0 && chk_type_node_owns(mut c, g_n_i0[f])
}

fn chk_lit_def(lit: i64) -> i64 {
    for i in 0..g_chk_views.len() / 2 { if g_chk_views[i * 2 + 1] == lit { return g_chk_views[i * 2] } }
    -1
}

// The fields of literal `lit` of struct `def` that it keeps for others and that are assigned somewhere, as for `rp_may_set`
fn chk_kept_set(def: i64, lit: i64) -> Vec[i64] {
    var v = Vec[i64].new()
    for i in 0..ast_clen(lit) {
        let item = ast_child(lit, i)
        let f = chk_find_struct_field(def, g_n_sym0[item])
        if f >= 0 && ast_kept(g_n_i0[item]) && (g_chk_set.contains(g_n_i0[f]) || g_chk_set.contains(-1 - g_n_sym0[item])) { v.push(g_n_sym0[item]); v.push(0) }
    }
    v
}

// A call may not replace what a view only borrows
fn chk_report_view_sets(ctxs: Vec[RpCtx]) {
    var todo = Vec[i64].new()
    for i in 0..g_chk_ev.len() / 3 {
        let lit = if g_chk_ev[i * 3] == EV_MUT { chk_view_lit(g_chk_ev[i * 3 + 1]) } else { -1 }
        let def = if lit >= 0 { chk_lit_def(lit) } else { -1 }
        if def >= 0 && !g_chk_no_drop.contains(def) && chk_kept_set(def, lit).len() > 0 { todo.push(def); todo.push(lit); todo.push(g_chk_ev[i * 3 + 2]) }
    }
    if todo.len() == 0 { return }
    var q = rp_reach_new(ctxs)
    for i in 0..todo.len() / 3 {
        let set = chk_kept_set(todo[i * 3], todo[i * 3 + 1])
        let call: i64 = todo[i * 3 + 2]
        if !rp_may_set(mut q, ctxs, call, set) { continue }
        diag_error("cannot_replace_borrowed", str.concat("this call may replace `", str.concat(sym_str(set[0]), "` of a struct that only borrows the value it has there")), g_n_start[call], g_n_end[call], "make a new struct instead, or give it a value of its own from the start")
    }
}

// Whether the expression `x`, which is a closure, is a mere argument of a function that only calls it, or gives
// another name to it. `to` says where expressions go, see `out_fa`.
fn chk_only_called(x: i64, to: HashMap, keeps: HashSet, seen: HashSet) -> bool {
    let at: i64 = if x >= 0 { to.get_or(x, -1) } else { -1 }
    if at < 0 { return false }
    let f: i64 = g_chk_fa[at + 1]
    if f < 0 { return true }
    // Counted from the last one, as the first may be `self`
    var n: i64 = 0
    while n < ast_clen(f) && g_n_kind[ast_child(f, n)] == NK_PARAM { n += 1 }
    let i = n - g_chk_fa[at + 2]
    i >= 0 && seen.contains(ast_child(f, i)) && !keeps.contains(ast_child(f, i))
}

// A closure that is only ever called by the function that made it, or by functions that it hands it to and which
// do not keep it, is gone when that function ends: what it captured stays with the locals there.
fn chk_find_local_closures() {
    var to = HashMap.with_capacity(64)
    var keeps = HashSet.with_capacity(64)
    var seen = HashSet.with_capacity(64)
    for i in 0..g_chk_fa.len() / 3 { to.insert(g_chk_fa[i * 3], i * 3) }
    for i in 0..g_chk_fu.len() / 2 { if g_chk_fu[i * 2 + 1] == -2 { seen.insert(g_chk_fu[i * 2]) } }
    var more = true
    while more {
        more = false
        for i in 0..g_chk_fu.len() / 2 {
            let p: i64 = g_chk_fu[i * 2]
            if g_chk_fu[i * 2 + 1] == -2 || g_n_kind[p] != NK_PARAM || keeps.contains(p) || chk_only_called(g_chk_fu[i * 2 + 1], to, keeps, seen) { continue }
            keeps.insert(p)
            more = true
        }
    }
    for i in 0..g_chk_fu.len() / 2 {
        let e: i64 = g_chk_fu[i * 2]
        if g_n_kind[e] != NK_CLOSURE { continue }
        g_chk_closures.insert(e, g_chk_closures.get_or(e, 0) | CL_LOCAL | (if chk_only_called(g_chk_fu[i * 2 + 1], to, keeps, seen) { 0 } else { CL_VALUE }))
    }
}

// Fills `g_chk_no_drop`. A struct has a destructor unless addresses are cast to it, or some view of that type goes
// where nobody knows what it does not own.
fn chk_find_no_drop() {
    for i in 0..g_chk_ev.len() / 3 { if g_chk_ev[i * 3] == EV_RET && g_chk_ev[i * 3 + 1] >= 0 { let _ = chk_fn_view(g_chk_ev[i * 3 + 2]) } }
    for i in 0..g_chk_views.len() / 2 {
        let def: i64 = g_chk_views[i * 2]
        let lit: i64 = g_chk_views[i * 2 + 1]
        var bad = (g_chk_closures.get_or(lit, 0) & CL_VIEW) == 0
        var why: i64 = 0
        for j in 0..g_chk_ev.len() / 3 {
            if bad { break }
            let what: i64 = g_chk_ev[j * 3]
            let d: i64 = g_chk_ev[j * 3 + 2]
            // Every view made in a function that returns one has to be the kind that it returns
            if what == EV_RET && g_n_mod[d] == g_n_mod[lit] && g_n_start[lit] >= g_n_start[d] && g_n_end[lit] <= g_n_end[d] && chk_fn_view(d) < 0 { bad = true; why = d + 1; break }
            if what == EV_RET || what == EV_CALL || chk_view_lit(g_chk_ev[j * 3 + 1]) != lit { continue }
            if what == EV_ESC && chk_kept_set(def, lit).len() > 0 { bad = true; why = -1 }
        }
        if !bad { continue }
        // Addresses are cast to it: then it is managed by hand
        let by_hand = g_chk_no_drop.contains(def)
        g_chk_no_drop.insert(def)
        if by_hand || g_mod_is_rt[g_n_mod[lit]] != 0 || diag_error_count() > 0 { continue }
        var kept = ""
        for j in 0..ast_clen(lit) { if str.len(kept) == 0 && ast_kept(g_n_i0[ast_child(lit, j)]) { kept = str.concat("`", str.concat(sym_str(g_n_sym0[ast_child(lit, j)]), "`")) } }
        if str.len(kept) == 0 { continue }
        let f = why
        let rest = if f > 0 { str.concat(", but `", str.concat(sym_str(g_n_sym0[f - 1]), "` does not always return one like that, so the caller cannot tell what to drop")) }
            else if why < 0 { str.concat(", and has other names through which ", str.concat(kept, " may be replaced")) }
            else { ", and goes to something that would own it" }
        diag_error("mixed_ownership", str.concat("this struct only borrows ", str.concat(kept, rest)), g_n_start[lit], g_n_end[lit], if f > 0 { "borrow the same fields in every struct that is returned, or clone" } else { "clone it" })
    }
    for i in 0..g_chk_ev.len() / 3 {
        let at: i64 = g_chk_ev[i * 3 + 2]
        let self_lit = if g_chk_ev[i * 3] == EV_SELF { chk_view_lit(g_chk_ev[i * 3 + 1]) } else { -1 }
        if self_lit >= 0 && ast_item(self_lit, g_n_sym0[at]) >= 0 && !chk_keeps(self_lit, g_n_sym0[at]) && !g_chk_no_drop.contains(chk_lit_def(self_lit)) && chk_fld_owns(self_lit, g_n_sym0[at]) {
            diag_error("cannot_move_borrowed", str.concat("`", str.concat(sym_str(g_n_sym0[at]), "` belongs to the struct that is replaced here, and is gone with it")), g_n_start[at], g_n_end[at], "clone it, or make a struct with another name")
        }
        let lit = if g_chk_ev[i * 3] == EV_SET { chk_view_lit(g_chk_ev[i * 3 + 1]) } else { -1 }
        if lit >= 0 && chk_keeps(lit, g_n_sym0[at]) && !g_chk_no_drop.contains(chk_lit_def(lit)) {
            diag_error("cannot_replace_borrowed", str.concat("cannot replace `", str.concat(sym_str(g_n_sym0[at]), "`: the struct was given a value there that it only borrows")), g_n_start[at], g_n_end[at], "make a new struct instead, or give it a value of its own from the start")
        }
    }
    for i in 0..g_chk_ev.len() / 3 {
        if g_chk_ev[i * 3] != EV_RET && g_chk_ev[i * 3] != EV_CALL { continue }
        let f: i64 = g_chk_ev[i * 3 + 2]
        let lit = chk_fn_view(f)
        if lit >= 0 && chk_drops_fields(lit) { g_chk_ret_view.insert(if g_chk_ev[i * 3] == EV_RET { f } else { g_chk_ev[i * 3 + 1] }, lit) }
    }
}

// Whether the destructor of the struct that `lit` makes has fields to drop, besides what a `__drop` that somebody
// wrote for it frees by hand
fn chk_drops_fields(lit: i64) -> bool {
    let def = chk_lit_def(lit)
    let own = g_struct_has_drop.get_or(def, -1)
    if own < 0 { return true }
    for i in 0..ast_clen(def) {
        let f: i64 = g_n_sym0[ast_child(def, i)]
        if !ast_frees(g_n_i2[own], f) && chk_fld_owns(lit, f) { return true }
    }
    false
}

// The literal that stands for what function `f` returns, or -1
fn chk_fn_view(f: i64) -> i64 {
    let have = g_chk_fn_views.get_or(f, -2)
    if have != -2 { return have - 1 }
    g_chk_fn_views.insert(f, 0)
    var lit: i64 = -2
    for i in 0..g_chk_ev.len() / 3 {
        if g_chk_ev[i * 3] != EV_RET || g_chk_ev[i * 3 + 2] != f || lit == -1 { continue }
        let x = chk_view_lit(g_chk_ev[i * 3 + 1])
        lit = if x >= 0 && (lit == -2 || chk_same_kept(lit, x)) { x } else { -1 }
    }
    if lit < 0 { lit = -1 }
    g_chk_fn_views.insert(f, lit + 1)
    lit
}

// What happens to views, which do not own all they have: (EV_*, view, detail). A view is the literal that makes it,
// or a call of a function that returns one.
const EV_RET: i64 = 1 // function `detail` returns it, or something else when the view is -1
const EV_SET: i64 = 2 // `detail`, a field of it, is assigned
const EV_MUT: i64 = 3 // call `detail` may change it
const EV_PART: i64 = 7 // one of its fields is in something else
const EV_SELF: i64 = 6 // what is in `detail`, a field of it, goes to what replaces it
const EV_CALL: i64 = 5 // it is a call of function `detail`
const EV_ESC: i64 = 4 // it gets other names that this does not keep track of
static mut g_chk_ev: Vec[i64] = 0
static mut g_chk_fn_views: HashMap = 0 // function -> the view it returns + 1, 0 when it does not always return that, -1 while finding out
static mut g_chk_set: HashSet = 0 // fields that are assigned: the type node of the field, or -1 - its name
static mut g_chk_views: Vec[i64] = 0 // (struct, literal) of each literal that was given something borrowed
static mut g_chk_cast: HashSet = 0 // structs that some address is cast to: their values are freed by hand, if at all
static mut g_chk_kept: Vec[i64] = 0 // fields whose value goes into a struct but stays where it is

// The fields that can contain a value of type `n` (elements `en`): symbol, and 1 when inside a container
fn chk_fields_with(mut c: ChkCtx, n: i64, elem: i64, arg: i64) -> Vec[i64] {
    var en = elem
    var v = Vec[i64].new()
    if n == PART_MADE {
        for e in g_chk_kept {
            var b = e
            while g_n_start[e] >= g_n_start[en] && g_n_end[e] <= g_n_end[en] && b >= 0 && (g_n_kind[b] == NK_FIELD_ACCESS || g_n_kind[b] == NK_INDEX) {
                if g_n_kind[b] == NK_FIELD_ACCESS { v.push(g_n_sym0[b]); v.push(0) }
                b = g_n_i0[b]
            }
        }
        return v
    }
    let plain = en == PART_PLAIN
    if arg <= -101 { v.push(RW_ELEM); v.push(1) }
    if plain { en = 0 }
    if (n >= 1 && g_chk_cast.contains(n - 1)) || !chk_can_hold(mut c, arg, n, en) { return v }
    for def in 0..g_n_kind.len() {
        if g_n_kind[def] != NK_STRUCT || g_n_mod[def] < 0 || g_n_mod[def] >= g_mod_is_rt.len() || g_mod_is_rt[g_n_mod[def]] != 0 { continue }
        for i in 0..ast_clen(def) {
            let f = ast_child(def, i)
            let fc = g_n_kind[f] == NK_FIELD && chk_tnode_from_type_node(mut c, g_n_i0[f]) <= -101
            if g_n_kind[f] == NK_FIELD && (fc || !plain) && chk_node_has_part(mut c, g_n_i0[f], n, en, 0) {
                v.push(g_n_sym0[f])
                v.push(if fc { 1 } else { 0 })
            }
        }
    }
    v
}

fn chk_report_gone(ctxs: Vec[RpCtx]) {
    var c = chk_ctx_new(0)
    var with_n = Vec[i64].new()
    var with_en = Vec[i64].new()
    var with_arg = Vec[i64].new()
    var with_f = Vec[Vec[i64]].new()
    var q = rp_reach_new(ctxs)
    var last: i64 = -1
    var i: i64 = 0
    while i + 5 < g_rp_gone.len() {
        let u: i64 = g_rp_gone[i]
        let call: i64 = g_rp_gone[i + 1]
        let own: i64 = g_rp_gone[i + 3]
        let how: i64 = g_rp_gone[i + 4]
        let again = (how & GONE_AGAIN) != 0
        if (how & GONE_PART) != 0 {
            if !again && u == last { i += 6; continue }
            let n: i64 = g_rp_gone[i + 2]
            var w: i64 = 0
            while w < with_n.len() && (with_n[w] != n || with_en[w] != own || with_arg[w] != g_rp_gone[i + 5]) { w += 1 }
            if w == with_n.len() && n != PART_AT { with_n.push(n); with_en.push(own); with_arg.push(g_rp_gone[i + 5]); with_f.push(chk_fields_with(mut c, n, own, g_rp_gone[i + 5])) }
            if if n == PART_AT { rp_may_replace(mut q, ctxs, call, g_rp_gone[i + 5], own, false, RW_ALL) } else { rp_may_set(mut q, ctxs, call, with_f[w]) } {
                last = u
                let what = if u >= 0 && g_n_kind[u] == NK_PATH { str.concat("`", str.concat(sym_str(g_n_sym0[u]), "`")) } else { "a local" }
                if again { diag_error("use_after_move", "this call may replace something that a local has a part of, and the loop uses that again", g_n_start[call], g_n_end[call], "get it again in every iteration, or clone it") }
                else { diag_error("use_after_move", str.concat(what, str.concat(" may be gone: it is or has a part of something that the call on line ", str.concat(chk_line_of(g_n_start[call]), " may replace"))), g_n_start[u], g_n_end[u], "use it before the call, or clone it") }
            }
            i += 6
            continue
        }
        if (again || u != last) && rp_may_replace(mut q, ctxs, call, g_rp_gone[i + 2], own, (how & GONE_ITEM) != 0, if (how & GONE_VIEW) != 0 { RW_VIEW } else { RW_ALL }) {
            if (how & GONE_COPY) != 0 { g_chk_view_copy.insert(if (how & GONE_ITEM) != 0 { g_rp_gone[i + 5] } else { own }); i += 6; continue }
            last = u
            let part = str.concat("`", str.concat(place_proj_key(own), "`"))
            let help = "use it before the call, take it out first (`take x.field`, `.pop()`, `.remove(i)`), or clone it"
            if again { diag_error("use_after_move", str.concat("this call may replace ", str.concat(part, ", which has another name that the loop uses again")), g_n_start[call], g_n_end[call], help) }
            else { diag_error("use_after_move", str.concat("`", str.concat(sym_str(g_n_sym0[u]), str.concat("` may be gone: it names a part of ", str.concat(part, str.concat(", which the call on line ", str.concat(chk_line_of(g_n_start[call]), " may replace")))))), g_n_start[u], g_n_end[u], help) }
        }
        i += 6
    }
}

// Pass 3: decide which runtime checks are unnecessary (compiler/relprove.grace)
fn chk_run_prover(n_tasks: i64, t_kind: Vec[i64], t_nid: Vec[i64], t_wt: Vec[i64], total_wt: i64) {
    var todo = Vec[i64].with_capacity(n_tasks)
    var big: i64 = 0
    var pass: i64 = 0
    while pass < 2 {
        var i: i64 = 0
        while i < n_tasks {
            if (t_kind[i] == CTASK_FN || t_kind[i] == CTASK_TEST) && (t_wt[i] >= 4096) == (pass == 0) { todo.push(i) }
            i += 1
        }
        if pass == 0 { big = todo.len() }
        pass += 1
    }
    let n = todo.len()
    let nw = if n < 16 || total_wt < 16384 { 1 } else { par_worker_count(total_wt, 65536) }
    var ctxs = Vec[RpCtx].with_capacity(nw)
    var wi: i64 = 0
    while wi < nw { ctxs.push(rp_ctx_new()); wi += 1 }
    pass = 0
    while pass < 2 {
        if nw <= 1 {
            var i: i64 = 0
            while i < n {
                let t = todo[i]
                if pass == 0 { rp_graph_fn(mut ctxs[0], t, t_nid[t]) } else { rp_prove_fn(mut ctxs[0], t, t_nid[t]) }
                i += 1
            }
        } else {
            let next = AtomicI64.new(0)
            let ps = pass
            par_run(nw, |wid: i64| {
                while true {
                    var s = next.fetch_add(1)
                    if s >= n { break }
                    var e = s + 1
                    if s >= big {
                        // Small functions: take eight at a time
                        s = big + (s - big) * 8
                        e = s + 8
                        if s >= n { break }
                        if e > n { e = n }
                    }
                    while s < e {
                        let t = todo[s]
                        if ps == 0 { rp_graph_fn(mut ctxs[wid], t, t_nid[t]) } else { rp_prove_fn(mut ctxs[wid], t, t_nid[t]) }
                        s += 1
                    }
                }
            })
            next.free()
        }
        if pass == 0 {
            rp_solve_levels(ctxs)
            if g_rp_gone.len() > 0 { chk_report_gone(ctxs) }
            chk_report_view_sets(ctxs)
            chk_report_static_gone()
        }
        pass += 1
    }
    rp_finish(ctxs)
}

pub fn check_module(mod_node: i64) -> i64 {
    let prof = sys.has_env("GRACE_PROFILE")
    let tc0 = if prof { time.now_ns() } else { 0 }
    chk_init()
    let n = ast_clen(mod_node)
    var c0 = chk_ctx_new(0)
    chk_ctx_init_sym_table(mut c0, sym_count())

    // Pass 1: register top-level effects, type aliases, enum variant ambiguity, globals, drop/copy metadata, and impl methods
    var i: i64 = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        if k == NK_TYPE_ALIAS { g_chk_has_alias = 1 }
        else if k == NK_EXTERN && g_mod_is_std[g_n_mod[it]] == 0 {
            let tier: i64 = g_n_i0[it]
            let lib_sym: i64 = g_n_sym1[it]
            let lib_name = if lib_sym > 0 { sym_str(lib_sym) } else { "" }
            let g = chk_resolve_grant_for_module(g_n_mod[it])
            let dep_tier = g.ffi
            let dep_label = if str.len(g.alias) > 0 { g.alias } else { g_mod_key.get(g_n_mod[it]) }
            // Root policy and per-dep grants intersect: a dependency can only
            // restrict FFI further, never escalate beyond the root manifest.
            let eff_deny = g_chk_pkg_ffi_pol == FFI_POL_DENY || str.eq(dep_tier, "Deny")
            let eff_sandbox = g_chk_pkg_ffi_pol == FFI_POL_SANDBOX_WASM || str.eq(dep_tier, "SandboxWasm")
            if eff_deny {
                diag_error(
                    "ffi_policy_denied",
                    if str.eq(dep_tier, "Deny") && g_chk_pkg_ffi_pol != FFI_POL_DENY {
                        str.concat("package.grace denies FFI (`ffi: .Deny`) for dependency `", str.concat(dep_label, "`"))
                    } else {
                        "package.grace sets `ffi: .Deny`, forbidding all `extern` FFI declarations"
                    },
                    g_n_start[it], g_n_end[it],
                    "set `ffi: .SandboxWasm` for sandboxed Wasm FFI or `ffi: .TrustedNative([...])` for native FFI"
                )
            } else if eff_sandbox && tier != EXTERN_TIER_SANDBOX_WASM {
                diag_error(
                    "ffi_policy_denied",
                    "package.grace restricts FFI to `FfiGrant.SandboxWasm`, but this `extern` block is not `extern (sandbox: wasm)`",
                    g_n_start[it], g_n_end[it],
                    "annotate with `extern (sandbox: wasm)` or grant `ffi: .TrustedNative([...])` in package.grace"
                )
            } else if tier != EXTERN_TIER_SANDBOX_WASM {
                if g_chk_pkg_ffi_pol == FFI_POL_TRUSTED_NATIVE {
                    if str.len(lib_name) == 0 {
                        diag_error(
                            "ffi_policy_denied",
                            "unannotated native `extern` block has no library name under package.grace `TrustedNative` allowlist",
                            g_n_start[it], g_n_end[it],
                            "specify a library with `extern (trusted: native) \"<lib>\"` or `@link(\"<lib>\")` and allowlist it in `ffi: .TrustedNative([...])`"
                        )
                    } else {
                        var lcur: i64 = 0
                        let llen = str.len(lib_name)
                        while lcur < llen {
                            let nl = str.find_from(lib_name, "\n", lcur)
                            let lend = if nl < 0 { llen } else { nl }
                            if lend > lcur {
                                let one_lib = str.slice(lib_name, lcur, lend)
                                if !g_chk_pkg_ffi_libs.contains(one_lib) {
                                    diag_error(
                                        "ffi_policy_denied",
                                        str.concat("native FFI library `", str.concat(one_lib, "` is not in package.grace `TrustedNative` allowlist")),
                                        g_n_start[it], g_n_end[it],
                                        str.concat("add `\"", str.concat(one_lib, "\"` to `ffi: .TrustedNative([...])` in package.grace"))
                                    )
                                }
                            }
                            if nl < 0 { break }
                            lcur = nl + 1
                        }
                    }
                }
                if str.eq(dep_tier, "TrustedNative") {
                    let dep_libs = g.libs
                    if str.len(lib_name) == 0 {
                        diag_error(
                            "ffi_policy_denied",
                            str.concat("unannotated native `extern` block in dependency `", str.concat(dep_label, "` has no library name under `TrustedNative` allowlist")),
                            g_n_start[it], g_n_end[it],
                            "specify a library with `extern (trusted: native) \"<lib>\"` or `@link(\"<lib>\")` and allowlist it in the dependency's `ffi: .TrustedNative([...])` grant"
                        )
                    } else {
                        var lcur2: i64 = 0
                        let llen2 = str.len(lib_name)
                        while lcur2 < llen2 {
                            let nl2 = str.find_from(lib_name, "\n", lcur2)
                            let lend2 = if nl2 < 0 { llen2 } else { nl2 }
                            if lend2 > lcur2 {
                                let one_lib2 = str.slice(lib_name, lcur2, lend2)
                                if !chk_csv_has(dep_libs, one_lib2) {
                                    diag_error(
                                        "ffi_policy_denied",
                                        str.concat("native FFI library `", str.concat(one_lib2, str.concat("` is not granted to dependency `", str.concat(dep_label, "`")))),
                                        g_n_start[it], g_n_end[it],
                                        str.concat("add `\"", str.concat(one_lib2, "\"` to the dependency's `ffi: .TrustedNative([...])` grant"))
                                    )
                                }
                            }
                            if nl2 < 0 { break }
                            lcur2 = nl2 + 1
                        }
                    }
                }
            }
        }
        else if k == NK_IMPL {
            chk_warn_deprecated_impl_trait(mut c0, it)
        }
        else if k == NK_ENUM {
            let mid: i64 = g_n_mod[it]
            let nv = ast_clen(it)
            var has_pl = false
            var vi: i64 = 0
            while vi < nv {
                let vn = ast_child(it, vi)
                if g_n_i0[vn] > 0 { has_pl = true }
                let vsym: i64 = g_n_sym0[vn]
                let vk = (mid << 32) | (vsym & 0xFFFFFFFF)
                let prev = g_var_seen.get_or(vk, -1)
                if prev >= 0 && prev != it { g_var_ambig.insert(vk, 1) }
                else { g_var_seen.insert(vk, it) }
                vi += 1
            }
            if has_pl { g_enum_has_payload.insert(it) }
        }
        i += 1
    }
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        if k == NK_EFFECT {
            let esym = g_n_sym0[it]
            g_eff_map.insert(esym, 1)
            var oi: i64 = 0
            while oi < ast_clen(it) {
                let op = ast_child(it, oi)
                if g_n_kind[op] == NK_FN && (g_n_i0[op] & FN_CTL) != 0 {
                    g_ctl_ops.insert(sym_concat_dot(esym, g_n_sym0[op]))
                }
                oi += 1
            }
        } else if k == NK_CONST {
            let mk = (mid << 32) | (g_n_sym0[it] & 0xFFFFFFFF)
            g_global_mut.insert(mk, 1)
            let ty_n: i64 = g_n_i0[it]
            var cty = chk_ty_from_type_node(mut c0, ty_n)
            if cty == TY_ANY { cty = chk_infer_expr_ty(mut c0, g_n_i1[it]) }
            g_global_ty.insert(mk, cty)
            var ctn = chk_tname_from_type_node(mut c0, ty_n)
            if ctn == 0 && g_n_i1[it] >= 0 {
                let iek = g_n_kind[g_n_i1[it]]
                if iek == NK_ARRAY_LIT || iek == NK_LIT_BSTR { ctn = SYM_VEC }
                if iek == NK_LIT_BYTES { ctn = SYM_BYTES }
            }
            if ctn > 0 { g_global_tn.insert(mk, ctn) }
            let ctnode = chk_tnode_from_type_node(mut c0, ty_n)
            if ctnode != TNODE_NONE { g_global_tnode.insert(mk, ctnode) }
            let ctup = chk_tup_from_type_node(mut c0, ty_n)
            if ctup > 0 { g_global_tup.insert(mk, ctup) }
            let city = chk_ity_from_type_node(mut c0, ty_n)
            if city != ITY_NONE { g_global_ity.insert(mk, city) }
        } else if k == NK_STATIC {
            let mk = (mid << 32) | (g_n_sym0[it] & 0xFFFFFFFF)
            g_global_mut.insert(mk, if g_n_i2[it] != 0 { 2 } else { 1 })
            let ty_n: i64 = g_n_i0[it]
            var sty = chk_ty_from_type_node(mut c0, ty_n)
            if sty == TY_ANY { sty = chk_infer_expr_ty(mut c0, g_n_i1[it]) }
            g_global_ty.insert(mk, sty)
            let stn = chk_tname_from_type_node(mut c0, ty_n)
            if stn > 0 { g_global_tn.insert(mk, stn) }
            let stnode = chk_tnode_from_type_node(mut c0, ty_n)
            if stnode != TNODE_NONE { g_global_tnode.insert(mk, stnode) }
            let stup = chk_tup_from_type_node(mut c0, ty_n)
            if stup > 0 { g_global_tup.insert(mk, stup) }
            let sity = chk_ity_from_type_node(mut c0, ty_n)
            if sity != ITY_NONE { g_global_ity.insert(mk, sity) }
        } else if k == NK_IMPL {
            let target_sym: i64 = g_n_sym0[it]
            let mn = ast_clen(it)
            var drop_fn: i64 = -1
            var j: i64 = 0
            while j < mn {
                let mf = ast_child(it, j)
                let msym: i64 = g_n_sym0[mf]
                if msym == SYM_DROP { drop_fn = mf }
                let pair = sym_concat_dot(target_sym, msym)
                g_impl_fn.insert((mid << 32) | (pair & 0xFFFFFFFF), mf)
                j += 1
            }
            if drop_fn >= 0 {
                let snode = mod_resolve_local_sym(mid, target_sym)
                if snode >= 0 && g_n_kind[snode] == NK_STRUCT {
                    g_struct_has_drop.insert(snode, drop_fn)
                }
            }
        }
        i += 1
    }

    // Pass 1.5: resolve and validate `copy struct` declarations
    var cp_iter: i64 = 0
    var cp_changed = true
    while cp_changed && cp_iter < 8 {
        cp_changed = false
        cp_iter += 1
        i = 0
        while i < n {
            let it = ast_child(mod_node, i)
            if g_n_kind[it] == NK_STRUCT && (g_n_i0[it] & STRUCT_COPY) != 0 && !g_struct_is_copy.contains(it) {
                if !g_struct_has_drop.contains(it) {
                    var all_copy = true
                    var fi: i64 = 0
                    while fi < ast_clen(it) {
                        if !chk_is_copy_type_node(mut c0, g_n_i0[ast_child(it, fi)]) { all_copy = false; break }
                        fi += 1
                    }
                    if all_copy {
                        g_struct_is_copy.insert(it)
                        cp_changed = true
                    }
                }
            }
            i += 1
        }
    }
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let mid: i64 = g_n_mod[it]
        if g_n_kind[it] == NK_STRUCT && (g_n_i0[it] & STRUCT_COPY) != 0 && g_mod_from_gmeta[mid] == 0 {
            if g_struct_has_drop.contains(it) {
                diag_error(
                    "invalid_copy_struct",
                    str.concat("`copy struct ", str.concat(sym_str(g_n_sym0[it]), "` cannot implement `__drop`")),
                    g_n_start[it], g_n_end[it],
                    "remove `copy` or remove `fn __drop`"
                )
            } else if !g_struct_is_copy.contains(it) {
                diag_error(
                    "invalid_copy_struct",
                    str.concat("`copy struct ", str.concat(sym_str(g_n_sym0[it]), "` contains a non-copy field")),
                    g_n_start[it], g_n_end[it],
                    "every field of a `copy struct` must be a primitive, unit enum, or another `copy struct`"
                )
            }
        }
        i += 1
    }

    // Merge any rare Pass 1 outputs (e.g. from chk_infer_expr_ty on const/static)
    chk_merge_worker_outputs(c0)

    let tc1 = if prof { time.now_ns() } else { 0 }

    find_lending_fns(mod_node)

    // Pass 2: build flat list of independent checking tasks (splitting impls per method)
    var t_kind = Vec[i64].with_capacity(n + 256)
    var t_nid = Vec[i64].with_capacity(n + 256)
    var t_owner = Vec[i64].with_capacity(n + 256)
    var t_wt = Vec[i64].with_capacity(n + 256)
    var total_wt: i64 = 0
    i = 0
    while i < n {
        let it = ast_child(mod_node, i)
        let k: i64 = g_n_kind[it]
        let mid: i64 = g_n_mod[it]
        if k == NK_FN {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_FN); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_IMPL {
            let target_sym: i64 = g_n_sym0[it]
            let mn = ast_clen(it)
            var j: i64 = 0
            while j < mn {
                let mf = ast_child(it, j)
                let w = g_n_end[mf] - g_n_start[mf] + 1
                t_kind.push(CTASK_FN); t_nid.push(mf); t_owner.push(target_sym); t_wt.push(w)
                total_wt += w
                j += 1
            }
        } else if k == NK_STRUCT && g_mod_from_gmeta[mid] == 0 {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_STRUCT); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_ENUM && g_mod_from_gmeta[mid] == 0 {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_ENUM); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_TYPE_ALIAS && g_mod_from_gmeta[mid] == 0 {
            t_kind.push(CTASK_ALIAS); t_nid.push(it); t_owner.push(0); t_wt.push(32)
            total_wt += 32
        } else if (k == NK_CONST || k == NK_STATIC) && g_mod_from_gmeta[mid] == 0 {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_GLOBAL); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if (k == NK_TRAIT || k == NK_EXTERN) && g_mod_from_gmeta[mid] == 0 {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_SIGS); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        } else if k == NK_TEST {
            let w = g_n_end[it] - g_n_start[it] + 1
            t_kind.push(CTASK_TEST); t_nid.push(it); t_owner.push(0); t_wt.push(w)
            total_wt += w
        }
        i += 1
    }

    let n_tasks = t_kind.len()
    chk_make_lit_types()
    chk_find_statics()
    rp_begin(n_tasks)
    i = 0
    while i < n { rp_note_names(ast_child(mod_node, i)); i += 1 }
    let nw = if n_tasks < 16 || total_wt < 16384 { 1 } else {
        let ww = par_worker_count(total_wt, 65536)
        let wt = par_worker_count(n_tasks, 16)
        if ww < wt { ww } else { wt }
    }

    if nw <= 1 {
        // Zero-overhead sequential path for tiny programs
        var c1 = chk_ctx_new(0)
        chk_ctx_init_sym_table(mut c1, sym_count())
        var ti: i64 = 0
        while ti < n_tasks {
            chk_run_task(mut c1, ti, t_kind[ti], t_nid[ti], t_owner[ti])
            ti += 1
        }
        chk_merge_worker_outputs(c1)
        var one = Vec[ChkCtx].with_capacity(1)
        one.push(c1)
        chk_merge_prover_inputs(one, n_tasks)
        chk_find_no_drop()
        chk_find_local_closures()
    } else {
        // 3-bucket LPT dispatch: huge items (>= 4096B) sorted descending first,
        // then medium (>= 512B) chunk=1, then small (< 512B) chunk=8.
        var big_q = Vec[i64].with_capacity(128)
        var med_q = Vec[i64].with_capacity(n_tasks / 2 + 16)
        var sml_q = Vec[i64].with_capacity(n_tasks)
        var ti: i64 = 0
        while ti < n_tasks {
            let w = t_wt[ti]
            if w >= 4096 { big_q.push(ti) }
            else if w >= 512 { med_q.push(ti) }
            else { sml_q.push(ti) }
            ti += 1
        }
        // Sort big_q descending by weight so monster functions (e.g. check_expr_inner) start at t=0
        let nb = big_q.len()
        var bi: i64 = 1
        while bi < nb {
            let key = big_q[bi]
            let kw = t_wt[key]
            var bj = bi - 1
            while bj >= 0 && t_wt[big_q[bj]] < kw {
                big_q[bj + 1] = big_q[bj]
                bj -= 1
            }
            big_q[bj + 1] = key
            bi += 1
        }
        let nm = med_q.len()
        let ns = sml_q.len()
        let n_syms = sym_count()

        var workers = Vec[ChkCtx].with_capacity(nw)
        var wi: i64 = 0
        while wi < nw {
            workers.push(chk_ctx_new(1))
            wi += 1
        }

        let next_big = AtomicI64.new(0)
        let next_med = AtomicI64.new(0)
        let next_sml = AtomicI64.new(0)
        par_run(nw, |wid: i64| {
            chk_ctx_init_sym_table(mut workers[wid], n_syms)
            while true {
                let s = next_big.fetch_add(1)
                if s >= nb { break }
                let tid = big_q[s]
                chk_run_task(mut workers[wid], tid, t_kind[tid], t_nid[tid], t_owner[tid])
            }
            while true {
                let s = next_med.fetch_add(1)
                if s >= nm { break }
                let tid = med_q[s]
                chk_run_task(mut workers[wid], tid, t_kind[tid], t_nid[tid], t_owner[tid])
            }
            while true {
                let s = next_sml.fetch_add(8)
                if s >= ns { break }
                var en = s + 8
                if en > ns { en = ns }
                var k = s
                while k < en {
                    let tid = sml_q[k]
                    chk_run_task(mut workers[wid], tid, t_kind[tid], t_nid[tid], t_owner[tid])
                    k += 1
                }
            }
        })
        next_big.free()
        next_med.free()
        next_sml.free()

        chk_merge_prover_inputs(workers, n_tasks)

        // Merge proof/result outputs & emit any diagnostics in exact original task order
        var total_diags: i64 = 0
        wi = 0
        while wi < nw {
            chk_merge_worker_outputs(workers[wi])
            total_diags += workers[wi].diag_task.len()
            wi += 1
        }
        chk_find_no_drop()
        chk_find_local_closures()
        if total_diags > 0 {
            var d_w = Vec[i64].with_capacity(total_diags)
            var d_i = Vec[i64].with_capacity(total_diags)
            var d_t = Vec[i64].with_capacity(total_diags)
            wi = 0
            while wi < nw {
                let nd = workers[wi].diag_task.len()
                var di: i64 = 0
                while di < nd {
                    d_w.push(wi)
                    d_i.push(di)
                    d_t.push(workers[wi].diag_task[di])
                    di += 1
                }
                wi += 1
            }
            // Stable sort by (task_idx, original_seq_in_worker)
            var si: i64 = 1
            while si < total_diags {
                let kw = d_w[si]
                let ki = d_i[si]
                let kt = d_t[si]
                var sj = si - 1
                while sj >= 0 && (d_t[sj] > kt || (d_t[sj] == kt && d_i[sj] > ki)) {
                    d_w[sj + 1] = d_w[sj]
                    d_i[sj + 1] = d_i[sj]
                    d_t[sj + 1] = d_t[sj]
                    sj -= 1
                }
                d_w[sj + 1] = kw
                d_i[sj + 1] = ki
                d_t[sj + 1] = kt
                si += 1
            }
            var dk: i64 = 0
            while dk < total_diags {
                let ww = d_w[dk]
                let ii = d_i[dk]
                if workers[ww].diag_sev[ii] == 0 {
                    diag_warn(
                        workers[ww].diag_code.get(ii),
                        workers[ww].diag_msg.get(ii),
                        workers[ww].diag_st[ii],
                        workers[ww].diag_en[ii],
                        workers[ww].diag_help.get(ii)
                    )
                } else {
                    diag_error(
                        workers[ww].diag_code.get(ii),
                        workers[ww].diag_msg.get(ii),
                        workers[ww].diag_st[ii],
                        workers[ww].diag_en[ii],
                        workers[ww].diag_help.get(ii)
                    )
                }
                dk += 1
            }
        }
    }

    let tc2 = if prof { time.now_ns() } else { 0 }
    chk_report_no_clone()
    if diag_error_count() == 0 { chk_run_prover(n_tasks, t_kind, t_nid, t_wt, total_wt) }

    if prof {
        let tc3 = time.now_ns()
        var sb = StringBuilder.with_capacity(128)
        sb.push_str("  [CHECK-PAR nw=")
        sb.push_i64(nw)
        sb.push_str(" tasks=")
        sb.push_i64(n_tasks)
        sb.push_str("] p1=")
        sb.push_i64((tc1 - tc0) / 100000)
        sb.push_str(" p2=")
        sb.push_i64((tc2 - tc1) / 100000)
        sb.push_str(" prove=")
        sb.push_i64((tc3 - tc2) / 100000)
        sb.push_str(" (0.1ms)")
        io.eprintln(sb.finish())
    }
    diag_error_count()
}

pub fn chk_checked_fn_count() -> i64 { g_chk_fn_count }
