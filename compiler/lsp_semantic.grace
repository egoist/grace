//! compiler/lsp_semantic.grace — Semantic symbol index for cross-package LSP.
//!
//! Builds canonical `module.name` declarations from real Grace ASTs and
//! `use` import edges (including aliases and glob imports). Resolution is
//! deterministic, bounded, and fail-closed on ambiguity: when a name maps to
//! more than one canonical symbol without an explicit import or qualifier, no
//! location is fabricated. Zero cost outside `grace lsp`.

use std.str
use std.collections.{StrMap, Dict}
use compiler.ast.*
use compiler.parser.*

struct SemLineCursor {
    off: i64,
    line: i64,
    ls: i64,
}

// O(1) lookup indices mirrored alongside `syms` and `imports`.
static mut g_sem_idx_init: i64 = 0
static mut g_sem_idx_ready: i64 = 0
static mut g_sem_idx_sym_count: i64 = 0
static mut g_sem_sym_idx: StrMap = 0        // key -> 0-based index in syms
static mut g_sem_mod_set: StrMap = 0        // module -> symbol count (>0 => known)
static mut g_sem_name_cnt: StrMap = 0       // bare name (field 3) -> occurrence count
static mut g_sem_name_first: Dict = 0       // bare name (field 3) -> first canonical key
static mut g_sem_imp_ready: i64 = 0
static mut g_sem_imp_count: i64 = 0
static mut g_sem_imp_idx: StrMap = 0        // uri\tlocal -> 0-based index in parallel import vecs
static mut g_sem_imp_mod: StrVec = 0
static mut g_sem_imp_sym: StrVec = 0
static mut g_sem_imp_kind: Vec = 0
static mut g_sem_imp_aliased: Vec = 0
static mut g_sem_glob_by_uri: Dict = 0      // uri -> tab-separated glob-imported module names
static mut g_sem_alias_by_uri_key: Dict = 0 // uri\tkey -> tab-separated explicit `as` aliases

fn sem_idx_ensure() {
    if g_sem_idx_init == 0 {
        g_sem_sym_idx = StrMap.with_capacity(512)
        g_sem_mod_set = StrMap.with_capacity(128)
        g_sem_name_cnt = StrMap.with_capacity(512)
        g_sem_name_first = Dict.with_capacity(512)
        g_sem_imp_idx = StrMap.with_capacity(256)
        g_sem_imp_mod = StrVec.with_capacity(256)
        g_sem_imp_sym = StrVec.with_capacity(256)
        g_sem_imp_kind = Vec.with_capacity(256)
        g_sem_imp_aliased = Vec.with_capacity(256)
        g_sem_glob_by_uri = Dict.with_capacity(128)
        g_sem_alias_by_uri_key = Dict.with_capacity(64)
        g_sem_idx_init = 1
    }
}

fn sem_reset_imp_idx() {
    sem_idx_ensure()
    g_sem_imp_idx.clear()
    g_sem_imp_mod.clear()
    g_sem_imp_sym.clear()
    g_sem_imp_kind.clear()
    g_sem_imp_aliased.clear()
    g_sem_glob_by_uri.clear()
    g_sem_alias_by_uri_key.clear()
    g_sem_imp_ready = 0
    g_sem_imp_count = 0
}

/// Clears all O(1) semantic lookup indices alongside a workspace rebuild.
pub fn sem_reset() {
    sem_idx_ensure()
    g_sem_sym_idx.clear()
    g_sem_mod_set.clear()
    g_sem_name_cnt.clear()
    g_sem_name_first.clear()
    sem_reset_imp_idx()
    g_sem_idx_ready = 1
    g_sem_idx_sym_count = 0
}

fn sem_next_tab(s: str, from: i64) -> i64 {
    let n = str.len(s)
    var i = from
    while i < n && str.byte_at(s, i) != 9 { i += 1 }
    i
}

/// True when `item` is an exact tab-delimited element of `list`.
pub fn sem_tab_list_has(list: str, item: str) -> bool {
    let n = str.len(list)
    let m = str.len(item)
    if n == 0 || m == 0 { return false }
    var p: i64 = 0
    while p < n {
        var e = p
        while e < n && str.byte_at(list, e) != 9 { e += 1 }
        if e - p == m && str.eq(str.slice(list, p, e), item) { return true }
        p = e + 1
    }
    false
}

fn sem_idx_add_sym(idx: i64, key: str, module: str, name: str) {
    if !g_sem_sym_idx.contains(key) {
        g_sem_sym_idx.insert(key, idx)
    }
    g_sem_mod_set.insert(module, g_sem_mod_set.get_or(module, 0) + 1)
    let cnt = g_sem_name_cnt.get_or(name, 0)
    if cnt == 0 {
        g_sem_name_first.set(name, key)
    }
    g_sem_name_cnt.insert(name, cnt + 1)
}

fn sem_idx_add_import(uri: str, local: str, module: str, sym: str, uk: i64, aliased: bool) {
    if str.eq(local, "*") {
        let prev = g_sem_glob_by_uri.get(uri)
        if str.len(prev) == 0 {
            g_sem_glob_by_uri.set(uri, module)
        } else if !sem_tab_list_has(prev, module) {
            g_sem_glob_by_uri.set(uri, str.concat(prev, str.concat("\t", module)))
        }
        return
    }
    let lk = str.concat(uri, str.concat("\t", local))
    if !g_sem_imp_idx.contains(lk) {
        let idx = g_sem_imp_mod.len()
        g_sem_imp_idx.insert(lk, idx)
        g_sem_imp_mod.push(module)
        g_sem_imp_sym.push(sym)
        g_sem_imp_kind.push(uk)
        g_sem_imp_aliased.push(if aliased { 1 } else { 0 })
    }
    if aliased && str.len(sym) > 0 && str.len(local) > 0 {
        let ak = str.concat(uri, str.concat("\t", str.concat(module, str.concat(".", sym))))
        let prev = g_sem_alias_by_uri_key.get(ak)
        if str.len(prev) == 0 {
            g_sem_alias_by_uri_key.set(ak, local)
        } else if !sem_tab_list_has(prev, local) {
            g_sem_alias_by_uri_key.set(ak, str.concat(prev, str.concat("\t", local)))
        }
    }
}

fn sem_ensure_sym_idx(mut syms: StrVec) {
    sem_idx_ensure()
    if g_sem_idx_ready == 1 && g_sem_idx_sym_count == syms.len() { return }
    g_sem_sym_idx.clear()
    g_sem_mod_set.clear()
    g_sem_name_cnt.clear()
    g_sem_name_first.clear()
    var i: i64 = 0
    while i < syms.len() {
        let rec = syms.get(i)
        let n = str.len(rec)
        let t0 = sem_next_tab(rec, 0)
        let t1 = if t0 < n { sem_next_tab(rec, t0 + 1) } else { n }
        let t2 = if t1 < n { sem_next_tab(rec, t1 + 1) } else { n }
        let t3 = if t2 < n { sem_next_tab(rec, t2 + 1) } else { n }
        let key = if t0 < n { str.slice(rec, t0 + 1, t1) } else { "" }
        let module = if t1 < n { str.slice(rec, t1 + 1, t2) } else { "" }
        let name = if t2 < n { str.slice(rec, t2 + 1, t3) } else { "" }
        if str.len(key) > 0 {
            sem_idx_add_sym(i, key, module, name)
        }
        i += 1
    }
    g_sem_idx_sym_count = syms.len()
    g_sem_idx_ready = 1
}

fn sem_ensure_imp_idx(mut imports: StrVec) {
    sem_idx_ensure()
    if g_sem_imp_ready == 1 && g_sem_imp_count == imports.len() { return }
    sem_reset_imp_idx()
    var i: i64 = 0
    while i < imports.len() {
        let rec = imports.get(i)
        let n = str.len(rec)
        let t0 = sem_next_tab(rec, 0)
        let t1 = if t0 < n { sem_next_tab(rec, t0 + 1) } else { n }
        let t2 = if t1 < n { sem_next_tab(rec, t1 + 1) } else { n }
        let t3 = if t2 < n { sem_next_tab(rec, t2 + 1) } else { n }
        let t4 = if t3 < n { sem_next_tab(rec, t3 + 1) } else { n }
        let uri = str.slice(rec, 0, t0)
        let local = if t0 < n { str.slice(rec, t0 + 1, t1) } else { "" }
        let module = if t1 < n { str.slice(rec, t1 + 1, t2) } else { "" }
        let sym = if t2 < n { str.slice(rec, t2 + 1, t3) } else { "" }
        let uk = if t3 < n { str.parse_i64_or(str.slice(rec, t3 + 1, t4), 0) } else { 0 }
        let aliased = t4 + 1 < n && str.byte_at(rec, t4 + 1) == 49
        sem_idx_add_import(uri, local, module, sym, uk, aliased)
        i += 1
    }
    g_sem_imp_count = imports.len()
    g_sem_imp_ready = 1
}

/// Returns tab-separated explicit `as` aliases in `uri` targeting `key`, or `""`.
pub fn sem_file_aliases_for_key(mut imports: StrVec, uri: str, key: str) -> str {
    sem_ensure_imp_idx(mut imports)
    g_sem_alias_by_uri_key.get(str.concat(uri, str.concat("\t", key)))
}

// Byte offset -> 0-based line and UTF-16 column.
pub fn sem_offset_line_col(src: str, off: i64) -> (i64, i64) {
    let bsrc = Bytes.from_str(src)
    var lc = SemLineCursor { off: 0, line: 0, ls: 0 }
    sem_offset_line_col_bytes(bsrc, off, mut lc)
}

fn sem_offset_line_col_bytes(bsrc: Bytes, off: i64, mut lc: SemLineCursor) -> (i64, i64) {
    let n = bsrc.len()
    var at = off
    if at < 0 { at = 0 }
    if at > n { at = n }
    if at < lc.off {
        lc.off = 0
        lc.line = 0
        lc.ls = 0
    }
    var i = lc.off
    while i < at {
        let nl = bsrc.find_byte(10, i)
        if nl < 0 || nl >= at { break }
        lc.line += 1
        lc.ls = nl + 1
        i = nl + 1
    }
    lc.off = at
    var u: i64 = 0
    i = lc.ls
    while i < at && i < n {
        let c = bsrc[i]
        if c < 128 { i += 1; u += 1 }
        else if c < 224 { i += if i + 1 < n { 2 } else { 1 }; u += 1 }
        else if c < 240 { i += if i + 2 < n { 3 } else { 1 }; u += 1 }
        else { i += if i + 3 < n { 4 } else { 1 }; u += 2 }
    }
    (lc.line, u)
}

pub fn sem_last_segment(path: str) -> str {
    var dot: i64 = -1
    var i: i64 = 0
    while i < str.len(path) {
        if str.byte_at(path, i) == 46 { dot = i }
        i += 1
    }
    if dot >= 0 && dot + 1 < str.len(path) {
        return str.slice(path, dot + 1, str.len(path))
    }
    str.slice(path, 0, str.len(path))
}

fn sem_record(uri: str, key: str, module: str, name: str, kind: str,
              line: i64, col: i64, tier: str, deprecated: bool) -> str {
    var sb = StringBuilder.with_capacity(str.len(key) + str.len(module) + str.len(uri) + 64)
    sb.push_str(uri)
    sb.push_byte(9)
    sb.push_str(key)
    sb.push_byte(9)
    sb.push_str(module)
    sb.push_byte(9)
    sb.push_str(name)
    sb.push_byte(9)
    sb.push_str(kind)
    sb.push_byte(9)
    sb.push_i64(line)
    sb.push_byte(9)
    sb.push_i64(col)
    sb.push_byte(9)
    sb.push_str(tier)
    sb.push_byte(9)
    if deprecated { sb.push_str("1") } else { sb.push_str("0") }
    sb.finish()
}

fn sem_import_record(uri: str, local: str, module: str, symbol: str,
                     usekind: i64, aliased: bool) -> str {
    var sb = StringBuilder.with_capacity(str.len(uri) + str.len(module) + 52)
    sb.push_str(uri)
    sb.push_byte(9)
    sb.push_str(local)
    sb.push_byte(9)
    sb.push_str(module)
    sb.push_byte(9)
    sb.push_str(symbol)
    sb.push_byte(9)
    sb.push_i64(usekind)
    sb.push_byte(9)
    if aliased { sb.push_str("1") } else { sb.push_str("0") }
    sb.finish()
}

fn sem_item_kind(k: i64) -> str {
    if k == NK_FN { return "fn" }
    if k == NK_STRUCT { return "struct" }
    if k == NK_ENUM { return "enum" }
    if k == NK_TRAIT { return "trait" }
    if k == NK_EFFECT { return "effect" }
    if k == NK_CONST { return "const" }
    if k == NK_STATIC { return "static" }
    if k == NK_TYPE_ALIAS { return "type" }
    if k == NK_IMPL { return "impl" }
    if k == NK_EXTERN { return "extern" }
    ""
}

fn sem_is_ident_char(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95
}

fn sem_name_offset_bytes(bsrc: Bytes, start: i64, name: str) -> i64 {
    let n = bsrc.len()
    let w = str.len(name)
    if w == 0 || start < 0 || start + w > n { return start }
    let first = str.byte_at(name, 0)
    var limit = start + 160
    if limit > n - w { limit = n - w }
    var k = start
    while k <= limit {
        if bsrc[k] == first &&
           (k == 0 || !sem_is_ident_char(bsrc[k - 1])) &&
           (k + w >= n || !sem_is_ident_char(bsrc[k + w])) &&
           bsrc.slice_eq_str(k, w, name) {
            return k
        }
        k += 1
    }
    start
}

fn sem_add_node(mut syms: StrVec, uri: str, module: str, name: str, kind: str,
                node: i64, bsrc: Bytes, mut lc: SemLineCursor) {
    if str.len(name) == 0 || str.len(kind) == 0 { return }
    let bare = sem_last_segment(name)
    let (line, col) = sem_offset_line_col_bytes(bsrc, sem_name_offset_bytes(bsrc, g_n_start[node], bare), mut lc)
    var tier = ast_api_tier(node)
    if str.len(tier) == 0 { tier = "stable" }
    let key = str.concat(module, str.concat(".", name))
    let idx = syms.len()
    syms.push(sem_record(uri, key, module, name, kind, line, col, tier, ast_is_deprecated(node)))
    sem_idx_add_sym(idx, key, module, name)
    g_sem_idx_sym_count = syms.len()
}

/// Parses `src` with the real compiler parser and appends canonical symbol and
/// import records for `module` / `uri`. Bounded to 4000 AST nodes per file.
pub fn sem_index_file(uri: str, module: str, src: str,
                      mut syms: StrVec, mut imports: StrVec) {
    if str.len(src) == 0 || str.len(uri) == 0 { return }
    sem_idx_ensure()
    if syms.len() == 0 && g_sem_idx_sym_count != 0 {
        sem_reset()
    } else if g_sem_idx_ready == 0 || g_sem_idx_sym_count != syms.len() {
        sem_ensure_sym_idx(mut syms)
    }
    let root = parse_single_file(uri, src)
    if root < 0 { return }
    let n = ast_clen(root)
    if n > 4000 { return }
    let bsrc = Bytes.from_str(src)
    var lc = SemLineCursor { off: 0, line: 0, ls: 0 }
    var i: i64 = 0
    while i < n {
        let it = ast_child(root, i)
        let k = g_n_kind[it]
        if k == NK_USE {
            let usekind = g_n_i0[it]
            let modpath = sym_str(g_n_sym0[it])
            let spec = sym_str(g_n_sym1[it])
            if usekind == USE_SYMBOL {
                // `use lib.{foo as bar}` encodes `symbol=alias` in sym1.
                let eq = str.find(spec, "=")
                var sym = spec
                var alias = spec
                var aliased = false
                if eq > 0 {
                    sym = str.slice(spec, 0, eq)
                    alias = str.slice(spec, eq + 1, str.len(spec))
                    aliased = true
                }
                imports.push(sem_import_record(uri, alias, modpath, sym, usekind, aliased))
            } else if usekind == USE_MODULE {
                let aliased = str.len(spec) > 0
                let alias = if aliased { spec } else { sem_last_segment(modpath) }
                imports.push(sem_import_record(uri, alias, modpath, "", usekind, aliased))
            } else if usekind == USE_AUTO {
                // Preserve `spec` (empty unless `as <alias>` was written) for sem_normalize_imports.
                imports.push(sem_import_record(uri, spec, modpath, "", usekind, str.len(spec) > 0))
            } else if usekind == USE_GLOB {
                imports.push(sem_import_record(uri, "*", modpath, "", usekind, false))
            }
            g_sem_imp_ready = 0
            i += 1
            continue
        }
        if k == NK_IMPL {
            let target = sym_str(g_n_sym0[it])
            let mn = ast_clen(it)
            var mi: i64 = 0
            while mi < mn {
                let mf = ast_child(it, mi)
                if g_n_kind[mf] == NK_FN {
                    let mname = sym_str(g_n_sym0[mf])
                    if str.len(mname) > 0 && !str.starts_with(mname, "__") {
                        sem_add_node(mut syms, uri, module, str.concat(target, str.concat(".", mname)), "method", mf, bsrc, mut lc)
                    }
                }
                mi += 1
            }
            i += 1
            continue
        }
        if k == NK_EXTERN {
            let en = ast_clen(it)
            var ei: i64 = 0
            while ei < en {
                let ef = ast_child(it, ei)
                if g_n_kind[ef] == NK_FN {
                    sem_add_node(mut syms, uri, module, sym_str(g_n_sym0[ef]), "fn", ef, bsrc, mut lc)
                }
                ei += 1
            }
            i += 1
            continue
        }
        let kind = sem_item_kind(k)
        if str.len(kind) > 0 {
            sem_add_node(mut syms, uri, module, sym_str(g_n_sym0[it]), kind, it, bsrc, mut lc)
        }
        i += 1
    }
}

pub fn sem_import_info(mut imports: StrVec, uri: str, local: str) -> (str, str, i64, bool) {
    sem_ensure_imp_idx(mut imports)
    let idx = g_sem_imp_idx.get_or(str.concat(uri, str.concat("\t", local)), -1)
    if idx < 0 { return ("", "", 0, false) }
    (g_sem_imp_mod.get(idx), g_sem_imp_sym.get(idx),
     g_sem_imp_kind[idx], g_sem_imp_aliased[idx] != 0)
}

fn sem_resolve_impl(uri: str, module: str, word: str, qualifier: str,
                    allow_global_fallback: bool,
                    mut syms: StrVec, mut imports: StrVec) -> str {
    if str.len(word) == 0 { return "" }
    sem_ensure_sym_idx(mut syms)
    sem_ensure_imp_idx(mut imports)
    if str.len(qualifier) > 0 {
        let imp = sem_import_info(mut imports, uri, qualifier)
        if str.len(imp.0) > 0 {
            if str.len(imp.1) == 0 {
                // Module alias (`use sub2.util` or `use lib as l`): strictly target imp.0.
                let key = str.concat(imp.0, str.concat(".", word))
                if g_sem_sym_idx.contains(key) { return key }
                return ""
            }
            // Imported type (`use lib.Point` or `use lib.{Point as P}`): `Point.method`.
            let tkey = str.concat(imp.0, str.concat(".", str.concat(imp.1, str.concat(".", word))))
            if g_sem_sym_idx.contains(tkey) { return tkey }
            return ""
        }
        // Full dotted qualifier (`sub2.util.foo`, `lib.Point.origin`) or `<mod_alias>.<Type>.<m>`.
        let fdot = str.find(qualifier, ".")
        if fdot > 0 {
            let direct = str.concat(qualifier, str.concat(".", word))
            if g_sem_sym_idx.contains(direct) { return direct }
            let head = str.slice(qualifier, 0, fdot)
            let rest = str.slice(qualifier, fdot + 1, str.len(qualifier))
            let himp = sem_import_info(mut imports, uri, head)
            if str.len(himp.0) > 0 && str.len(himp.1) == 0 {
                let hkey = str.concat(himp.0, str.concat(".", str.concat(rest, str.concat(".", word))))
                if g_sem_sym_idx.contains(hkey) { return hkey }
                return ""
            }
            return ""
        }
        // Same-module type-associated method (`<module>.<qualifier>.<word>`, e.g. `Point.origin`).
        if str.len(module) > 0 {
            let mkey = str.concat(module, str.concat(".", str.concat(qualifier, str.concat(".", word))))
            if g_sem_sym_idx.contains(mkey) { return mkey }
        }
        // Glob-imported type-associated method (`use lib.*; Point.origin`), fail closed on ambiguity.
        var g_type_hit = ""
        var g_type_cnt: i64 = 0
        let globs_t = g_sem_glob_by_uri.get(uri)
        let gtlen = str.len(globs_t)
        var gp_t: i64 = 0
        while gp_t < gtlen {
            var ge_t = gp_t
            while ge_t < gtlen && str.byte_at(globs_t, ge_t) != 9 { ge_t += 1 }
            if ge_t > gp_t {
                let gmod = str.slice(globs_t, gp_t, ge_t)
                let gtkey = str.concat(gmod, str.concat(".", str.concat(qualifier, str.concat(".", word))))
                if g_sem_sym_idx.contains(gtkey) && !str.eq(gtkey, g_type_hit) {
                    g_type_hit = gtkey
                    g_type_cnt += 1
                    if g_type_cnt > 1 { return "" }
                }
            }
            gp_t = ge_t + 1
        }
        if g_type_cnt == 1 { return g_type_hit }
        // Exact known module name (`lib.shared_helper`).
        if g_sem_mod_set.get_or(qualifier, 0) > 0 {
            let key = str.concat(qualifier, str.concat(".", word))
            if g_sem_sym_idx.contains(key) { return key }
        }
        return ""
    }

    // Explicit symbol import wins over any same-named declaration elsewhere.
    let imp = sem_import_info(mut imports, uri, word)
    if str.len(imp.0) > 0 && str.len(imp.1) > 0 {
        let key = str.concat(imp.0, str.concat(".", imp.1))
        if g_sem_sym_idx.contains(key) { return key }
        return ""
    }

    // Local module declaration before any glob/global fallback.
    if str.len(module) > 0 {
        let local_key = str.concat(module, str.concat(".", word))
        if g_sem_sym_idx.contains(local_key) { return local_key }
    }

    // Glob-imported modules in this file; fail closed on double-glob ambiguity (`use a.*; use b.*`).
    var glob_hit = ""
    var glob_cnt: i64 = 0
    let globs = g_sem_glob_by_uri.get(uri)
    let glen = str.len(globs)
    var gp: i64 = 0
    while gp < glen {
        var ge = gp
        while ge < glen && str.byte_at(globs, ge) != 9 { ge += 1 }
        if ge > gp {
            let gmod = str.slice(globs, gp, ge)
            let gkey = str.concat(gmod, str.concat(".", word))
            if g_sem_sym_idx.contains(gkey) && !str.eq(gkey, glob_hit) {
                glob_hit = gkey
                glob_cnt += 1
                if glob_cnt > 1 { return "" }
            }
        }
        gp = ge + 1
    }
    if glob_cnt == 1 { return glob_hit }

    if !allow_global_fallback { return "" }

    // Unique unqualified symbol across the indexed graph; fail closed on ambiguity.
    if g_sem_name_cnt.get_or(word, 0) == 1 {
        return g_sem_name_first.get(word)
    }
    ""
}

/// Resolves a single identifier (with optional `qualifier.`) to a canonical
/// `module.name` key. Returns `""` on ambiguity or missing symbol: never
/// fabricates a definition.
pub fn sem_resolve(uri: str, module: str, word: str, qualifier: str,
                   mut syms: StrVec, mut imports: StrVec) -> str {
    sem_resolve_impl(uri, module, word, qualifier, true, mut syms, mut imports)
}

/// Strict scoped resolution for reference/rename collection: requires an
/// explicit import, matching qualifier, same-module scope, or unambiguous
/// glob import — never falls back to an un-imported global symbol.
pub fn sem_resolve_scoped(uri: str, module: str, word: str, qualifier: str,
                          mut syms: StrVec, mut imports: StrVec) -> str {
    sem_resolve_impl(uri, module, word, qualifier, false, mut syms, mut imports)
}

/// True when `word` has no explicit import/qualifier/local binding and maps to
/// more than one canonical declaration (including double-glob `use a.*; use b.*`).
/// Callers must fail closed (emit null or empty results) rather than falling
/// back to a lexical guess.
pub fn sem_is_ambiguous(uri: str, module: str, word: str, qualifier: str,
                        mut syms: StrVec, mut imports: StrVec) -> bool {
    if str.len(word) == 0 || str.len(qualifier) > 0 { return false }
    sem_ensure_sym_idx(mut syms)
    sem_ensure_imp_idx(mut imports)
    let imp = sem_import_info(mut imports, uri, word)
    if str.len(imp.0) > 0 && str.len(imp.1) > 0 { return false }
    if str.len(module) > 0 && g_sem_sym_idx.contains(str.concat(module, str.concat(".", word))) { return false }
    var glob_hits: i64 = 0
    var first_gkey = ""
    let globs = g_sem_glob_by_uri.get(uri)
    let glen = str.len(globs)
    var gp: i64 = 0
    while gp < glen {
        var ge = gp
        while ge < glen && str.byte_at(globs, ge) != 9 { ge += 1 }
        if ge > gp {
            let gmod = str.slice(globs, gp, ge)
            let gkey = str.concat(gmod, str.concat(".", word))
            if g_sem_sym_idx.contains(gkey) && !str.eq(gkey, first_gkey) {
                first_gkey = gkey
                glob_hits += 1
                if glob_hits > 1 { return true }
            }
        }
        gp = ge + 1
    }
    if glob_hits == 1 { return false }
    if glob_hits > 1 { return true }
    g_sem_name_cnt.get_or(word, 0) > 1
}

pub fn sem_decl_record(mut syms: StrVec, key: str) -> str {
    sem_ensure_sym_idx(mut syms)
    let idx = g_sem_sym_idx.get_or(key, -1)
    if idx >= 0 && idx < syms.len() { return syms.get(idx) }
    ""
}

/// Resolves `USE_AUTO` import records against the indexed symbol table using
/// the same module-first, then symbol-fallback rule as the compiler linker.
/// Unresolved records are dropped rather than fabricating a semantic binding.
pub fn sem_normalize_imports(mut syms: StrVec, mut imports: StrVec) -> StrVec {
    sem_ensure_sym_idx(mut syms)
    sem_reset_imp_idx()
    var out = StrVec.with_capacity(imports.len())
    var i: i64 = 0
    while i < imports.len() {
        let rec = imports.get(i)
        let n = str.len(rec)
        let t0 = sem_next_tab(rec, 0)
        let t1 = if t0 < n { sem_next_tab(rec, t0 + 1) } else { n }
        let t2 = if t1 < n { sem_next_tab(rec, t1 + 1) } else { n }
        let t3 = if t2 < n { sem_next_tab(rec, t2 + 1) } else { n }
        let t4 = if t3 < n { sem_next_tab(rec, t3 + 1) } else { n }
        let uri = str.slice(rec, 0, t0)
        let local = if t0 < n { str.slice(rec, t0 + 1, t1) } else { "" }
        let upath = if t1 < n { str.slice(rec, t1 + 1, t2) } else { "" }
        let sym = if t2 < n { str.slice(rec, t2 + 1, t3) } else { "" }
        let uk = if t3 < n { str.parse_i64_or(str.slice(rec, t3 + 1, t4), 0) } else { 0 }
        let aliased = t4 + 1 < n && str.byte_at(rec, t4 + 1) == 49
        if uk != USE_AUTO {
            out.push(rec)
            sem_idx_add_import(uri, local, upath, sym, uk, aliased)
            i += 1
            continue
        }
        if g_sem_mod_set.get_or(upath, 0) > 0 {
            let alias = if str.len(local) > 0 { local } else { sem_last_segment(upath) }
            out.push(sem_import_record(uri, alias, upath, "", USE_MODULE, aliased))
            sem_idx_add_import(uri, alias, upath, "", USE_MODULE, aliased)
        } else {
            var dot: i64 = -1
            var ci: i64 = 0
            while ci < str.len(upath) {
                if str.byte_at(upath, ci) == 46 { dot = ci }
                ci += 1
            }
            if dot > 0 {
                let parent = str.slice(upath, 0, dot)
                let ssym = str.slice(upath, dot + 1, str.len(upath))
                let key = str.concat(parent, str.concat(".", ssym))
                if g_sem_sym_idx.contains(key) {
                    let alias = if str.len(local) > 0 { local } else { ssym }
                    out.push(sem_import_record(uri, alias, parent, ssym, USE_SYMBOL, aliased))
                    sem_idx_add_import(uri, alias, parent, ssym, USE_SYMBOL, aliased)
                }
            }
        }
        i += 1
    }
    g_sem_imp_count = out.len()
    g_sem_imp_ready = 1
    out
}
