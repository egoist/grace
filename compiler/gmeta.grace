// Cache directory selection and the legacy .gmeta interface reader.
// Only callers explicitly requesting bare "check" mode can use these stubs.
// CLI checks use the fully parsed program and compiler.native_cache instead.

use std.str
use std.fs
use std.sys
use std.crypto
use std.collections.{StrMap}
use compiler.embedded.*
use compiler.ast.*

pub const GMETA_SCHEMA: str = "2"

pub fn gmeta_cache_root_ro() -> str {
    if sys.has_env("GRACE_CACHE_DIR") {
        let d = sys.env("GRACE_CACHE_DIR")
        if str.len(d) > 0 { return d }
    }
    if sys.has_env("XDG_CACHE_HOME") {
        let xdg = sys.env("XDG_CACHE_HOME")
        if str.len(xdg) > 0 { return fs.path_join(xdg, "grace") }
    }
    if sys.has_env("HOME") {
        let home = sys.env("HOME")
        if str.len(home) > 0 { return fs.path_join(fs.path_join(home, ".cache"), "grace") }
    }
    if sys.has_env("LOCALAPPDATA") {
        let lap = sys.env("LOCALAPPDATA")
        if str.len(lap) > 0 { return fs.path_join(lap, "grace") }
    }
    if sys.has_env("USERPROFILE") {
        let up = sys.env("USERPROFILE")
        if str.len(up) > 0 { return fs.path_join(fs.path_join(up, ".cache"), "grace") }
    }
    fs.path_join(sys.temp_dir(), "grace-cache")
}

pub fn gmeta_cache_root() -> str with fs.Read + fs.Write {
    let d = gmeta_cache_root_ro()
    let _ = fs.mkdir_all(d)
    d
}

pub fn gmeta_meta_path_ro(mod_key: str, src_hash: str) -> str {
    let mdir = fs.path_join(gmeta_cache_root_ro(), "meta")
    var pfx = mod_sym_prefix(mod_key)
    if str.len(pfx) == 0 { pfx = "gm_main" }
    let short_h = str.slice(src_hash, 0, 24)
    fs.path_join(mdir, str.concat(pfx, str.concat("_", str.concat(short_h, ".gmeta"))))
}

pub fn gmeta_meta_path(mod_key: str, src_hash: str) -> str with fs.Read + fs.Write {
    let root = gmeta_cache_root()
    let mdir = fs.path_join(root, "meta")
    let _ = fs.mkdir_all(mdir)
    var pfx = mod_sym_prefix(mod_key)
    if str.len(pfx) == 0 { pfx = "gm_main" }
    let short_h = str.slice(src_hash, 0, 24)
    fs.path_join(mdir, str.concat(pfx, str.concat("_", str.concat(short_h, ".gmeta"))))
}

pub fn gmeta_escape(s: str) -> str {
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n + 8)
    var i: i64 = 0
    while i < n {
        let b = str.byte_at(s, i)
        if b == 92 { sb.push_str("\\\\") }
        else if b == 10 { sb.push_str("\\n") }
        else if b == 13 { sb.push_str("\\r") }
        else if b == 9 { sb.push_str("\\t") }
        else { sb.push_byte(b) }
        i += 1
    }
    sb.finish()
}

pub fn gmeta_unescape(s: str) -> str {
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n)
    var i: i64 = 0
    while i < n {
        let b = str.byte_at(s, i)
        if b == 92 && i + 1 < n {
            let nx = str.byte_at(s, i + 1)
            if nx == 92 { sb.push_byte(92); i += 2; continue }
            if nx == 110 { sb.push_byte(10); i += 2; continue }
            if nx == 114 { sb.push_byte(13); i += 2; continue }
            if nx == 116 { sb.push_byte(9); i += 2; continue }
        }
        sb.push_byte(b)
        i += 1
    }
    sb.finish()
}

fn gmeta_stub_ty_node(ty_tag: i64) -> i64 {
    if ty_tag >= 10 {
        return ast_new(NK_TY_REF, 0, 0, 0, gmeta_stub_ty_node(ty_tag - 10), 0, 0, "", "")
    }
    if ty_tag == 1 { return ast_new(NK_TY_PATH, 0, 0, 0, 0, 0, 0, "i64", "i64") }
    if ty_tag == 2 { return ast_new(NK_TY_PATH, 0, 0, 0, 0, 0, 0, "f64", "f64") }
    if ty_tag == 3 { return ast_new(NK_TY_PATH, 0, 0, 0, 0, 0, 0, "bool", "bool") }
    if ty_tag == 4 { return ast_new(NK_TY_PATH, 0, 0, 0, 0, 0, 0, "str", "str") }
    if ty_tag == 5 { return ast_new(NK_TY_FN, 0, 0, -1, 0, 0, 0, "", "") }
    if ty_tag == 6 { return ast_new(NK_TY_PATH, 0, 0, 0, 0, 0, 0, "__named", "__named") }
    if ty_tag == 7 { return ast_new(NK_TY_PATH, 0, 0, 0, 0, 0, 0, "u8x32", "u8x32") }
    if ty_tag == 8 { return ast_new(NK_TY_UNIT, 0, 0, 0, 0, 0, 0, "", "") }
    -1
}

fn gmeta_tab_field(line: str, field_idx: i64) -> str {
    let n = str.len(line)
    var cur: i64 = 0
    var st: i64 = 0
    var i: i64 = 0
    while i <= n {
        if i == n || str.byte_at(line, i) == 9 {
            if cur == field_idx { return str.slice(line, st, i) }
            cur += 1
            st = i + 1
        }
        i += 1
    }
    ""
}

/// Validates `.gmeta` header, compiler version, `SRC` hash, and all `INC` (`include_str`)
/// file hashes on disk. Populates `deps_out` with direct `DEP` module keys.
pub fn gmeta_validate_header(gmeta_txt: str, mod_key: str, src_hash: str, mut deps_out: StrVec) -> bool with fs.Read {
    if str.len(gmeta_txt) == 0 { return false }
    let lines = str.lines(gmeta_txt)
    if lines.len() < 4 { return false }

    let l0 = lines.get(0)
    if !str.eq(gmeta_tab_field(l0, 0), "GMETA") { return false }
    if !str.eq(gmeta_tab_field(l0, 1), GMETA_SCHEMA) { return false }
    if !str.eq(gmeta_tab_field(l0, 2), GRACE_VERSION) { return false }

    var saw_key = false
    var saw_src = false
    var saw_abi = false
    var i: i64 = 1
    while i < lines.len() {
        let ln = lines.get(i)
        if str.eq(ln, "---BODY---") { break }
        let tag = gmeta_tab_field(ln, 0)
        if str.eq(tag, "KEY") {
            if !str.eq(gmeta_tab_field(ln, 1), mod_key) { return false }
            saw_key = true
        } else if str.eq(tag, "SRC") {
            if !str.eq(gmeta_tab_field(ln, 1), src_hash) { return false }
            saw_src = true
        } else if str.eq(tag, "ABI") {
            if str.len(gmeta_tab_field(ln, 1)) > 0 { saw_abi = true }
        } else if str.eq(tag, "DEP") {
            let dk = gmeta_tab_field(ln, 1)
            if str.len(dk) > 0 { deps_out.push(dk) }
        } else if str.eq(tag, "INC") {
            let ipath = gmeta_unescape(gmeta_tab_field(ln, 1))
            let ihash = gmeta_tab_field(ln, 2)
            if !fs.is_file(ipath) { return false }
            let cur_h = crypto.sha256_bytes(fs.read_bytes(ipath))
            if !str.eq(cur_h, ihash) { return false }
        }
        i += 1
    }
    saw_key && saw_src && saw_abi
}

/// Checks that every `DEP_ABI` recorded in `gmeta_txt` matches the loaded dependency's
/// current `g_mod_abi_hash` (enabling sound early cutoff across transitive deps!).
pub fn gmeta_dep_abis_match(gmeta_txt: str) -> bool {
    let lines = str.lines(gmeta_txt)
    var i: i64 = 0
    while i < lines.len() {
        let ln = lines.get(i)
        if str.eq(ln, "---BODY---") { break }
        let tag = gmeta_tab_field(ln, 0)
        if str.eq(tag, "DEP_ABI") {
            let dk = gmeta_tab_field(ln, 1)
            let want_abi = gmeta_tab_field(ln, 2)
            let dmid = g_mod_by_key.get_or(dk, -1)
            if dmid < 0 { return false }
            let cur_abi = g_mod_abi_hash.get(dmid)
            if str.len(cur_abi) == 0 || !str.eq(cur_abi, want_abi) {
                return false
            }
        }
        i += 1
    }
    true
}

fn gmeta_build_fn_stub(
    mid: i64, owner: str, fname: str, is_pub: i64, is_must: i64,
    is_thr: i64, tailcc: i64, ret_lk: i64, ret_ty: i64, ret_stype: str,
    ret_tkinds: str, nreqs: i64, params_csv: str, effs_csv: str,
    ret_velem: str, param_lks: str
) -> i64 {
    var flags: i64 = 0
    if is_pub != 0 { flags = flags | FN_PUB }
    if (is_must & 1) != 0 { flags = flags | FN_MUST }
    if (is_must & 2) != 0 { flags = flags | FN_SERVER }
    if (is_must & 4) != 0 { flags = flags | FN_HAS_ENS }
    if nreqs > 0 { flags = flags | FN_HAS_REQ }
    let rty_node = gmeta_stub_ty_node(ret_ty)
    var thr_node: i64 = -1
    if is_thr != 0 { thr_node = 0 }
    let fn_id = ast_new(NK_FN, 0, 0, flags, rty_node, -1, thr_node, fname, owner)

    var kids = Vec.with_capacity(8)
    // Parse params_csv: "<mode>:<ty>,<mode>:<ty>,..."
    if str.len(params_csv) > 0 {
        let parts = str.split(params_csv, ",")
        var pi: i64 = 0
        while pi < parts.len() {
            let ps = parts.get(pi)
            let col = str.find(ps, ":")
            var pmode: i64 = 0
            var pty_tag: i64 = 0
            if col >= 0 {
                pmode = str.parse_i64_or(str.slice(ps, 0, col), 0)
                pty_tag = str.parse_i64_or(str.slice(ps, col + 1, str.len(ps)), 0)
            }
            let pty_n = gmeta_stub_ty_node(pty_tag)
            let pn = str.concat("_p", str.from_i64(pi))
            kids.push(ast_new(NK_PARAM, 0, 0, pmode, pty_n, 0, 0, pn, ""))
            pi += 1
        }
    }
    // Parse effs_csv: "fs.Read,fs.Write"
    if str.len(effs_csv) > 0 {
        let eparts = str.split(effs_csv, ",")
        var ei: i64 = 0
        while ei < eparts.len() {
            let ef = eparts.get(ei)
            if str.len(ef) > 0 {
                kids.push(ast_new(NK_CLAUSE_EFF, 0, 0, 0, 0, 0, 0, ef, ""))
            }
            ei += 1
        }
    }
    var ri: i64 = 0
    while ri < nreqs {
        kids.push(ast_new(NK_CLAUSE_REQ, 0, 0, -1, 0, 0, 0, "", ""))
        ri += 1
    }
    ast_set_children(fn_id, kids)

    // Record exact codegen metadata keyed by mangled symbol
    var ms: str = mod_mangle(mid, fname)
    if str.len(owner) > 0 { ms = str.concat(owner, str.concat("_", fname)) }
    g_gmeta_fn_ret_lk.insert(ms, ret_lk)
    if tailcc != 0 { g_gmeta_fn_tailcc.insert(ms, 1) }
    if is_thr != 0 { g_gmeta_fn_throws.insert(ms, 1) }
    if str.len(ret_stype) > 0 { g_gmeta_fn_ret_stype.insert(ms, gmeta_pool_put(ret_stype)) }
    if str.len(ret_tkinds) > 0 { g_gmeta_fn_ret_tkinds.insert(ms, gmeta_pool_put(ret_tkinds)) }
    if str.len(ret_velem) > 0 { g_gmeta_fn_ret_velem.insert(ms, gmeta_pool_put(ret_velem)) }
    if str.len(param_lks) > 0 { g_gmeta_fn_param_lks.insert(ms, gmeta_pool_put(param_lks)) }
    fn_id
}

/// Hydrates module `mid` directly from validated `gmeta_txt` into stub AST nodes,
/// avoiding lexing, parsing, and body checking of cached unchanged modules!
pub fn gmeta_hydrate_module(mid: i64, gmeta_txt: str) -> i64 {
    let saved_mod = g_cur_parse_mod
    g_cur_parse_mod = mid

    let lines = str.lines(gmeta_txt)
    var deps_sb = StringBuilder.with_capacity(64)
    var incs_sb = StringBuilder.with_capacity(64)
    var items = Vec.with_capacity(32)
    var impl_map = StrMap.with_capacity(8)
    var impl_nodes = Vec.with_capacity(8)
    var impl_m_lists = Vec.with_capacity(16)
    var in_body = false

    var i: i64 = 0
    while i < lines.len() {
        let ln = lines.get(i)
        if str.eq(ln, "---BODY---") {
            in_body = true
            i += 1
            continue
        }
        let tag = gmeta_tab_field(ln, 0)
        if !in_body {
            if str.eq(tag, "ABI") {
                g_mod_abi_hash.set(mid, gmeta_tab_field(ln, 1))
            } else if str.eq(tag, "DEP") {
                let dk = gmeta_tab_field(ln, 1)
                if str.len(dk) > 0 {
                    if deps_sb.len() > 0 { deps_sb.push_byte(44) }
                    deps_sb.push_str(dk)
                }
            } else if str.eq(tag, "INC") {
                let ip = gmeta_unescape(gmeta_tab_field(ln, 1))
                let ih = gmeta_tab_field(ln, 2)
                if incs_sb.len() > 0 { incs_sb.push_byte(10) }
                incs_sb.push_str(ip)
                incs_sb.push_byte(124)
                incs_sb.push_str(ih)
            } else if str.eq(tag, "PRIV") {
                let pnm = gmeta_tab_field(ln, 1)
                if str.len(pnm) > 0 {
                    items.push(ast_new(NK_TYPE_ALIAS, 0, 0, -1, 0, 0, 0, pnm, ""))
                }
            }
            i += 1
            continue
        }

        if str.eq(tag, "FN") {
            let fname = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            let is_must = str.parse_i64_or(gmeta_tab_field(ln, 3), 0)
            let is_thr = str.parse_i64_or(gmeta_tab_field(ln, 4), 0)
            let tailcc = str.parse_i64_or(gmeta_tab_field(ln, 5), 0)
            let ret_lk = str.parse_i64_or(gmeta_tab_field(ln, 6), 0)
            let ret_ty = str.parse_i64_or(gmeta_tab_field(ln, 7), 0)
            let ret_stype = gmeta_tab_field(ln, 8)
            let ret_tkinds = gmeta_tab_field(ln, 9)
            let nreqs = str.parse_i64_or(gmeta_tab_field(ln, 10), 0)
            let params_csv = gmeta_tab_field(ln, 11)
            let effs_csv = gmeta_tab_field(ln, 12)
            let ret_velem = gmeta_tab_field(ln, 13)
            let param_lks = gmeta_tab_field(ln, 14)
            items.push(gmeta_build_fn_stub(mid, "", fname, is_pub, is_must, is_thr, tailcc, ret_lk, ret_ty, ret_stype, ret_tkinds, nreqs, params_csv, effs_csv, ret_velem, param_lks))
        } else if str.eq(tag, "STRUCT") {
            let sname = gmeta_tab_field(ln, 1)
            let sflags = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            let fields_csv = gmeta_tab_field(ln, 3)
            let s_size = str.parse_i64_or(gmeta_tab_field(ln, 4), -1)
            let s_align = str.parse_i64_or(gmeta_tab_field(ln, 5), 8)
            let sid = ast_new(NK_STRUCT, 0, 0, sflags, 0, 0, 0, sname, "")
            let mangled_s = mod_mangle(mid, sname)
            var fkids = Vec.with_capacity(8)
            if str.len(fields_csv) > 0 {
                let fparts = str.split(fields_csv, ",")
                var fi: i64 = 0
                while fi < fparts.len() {
                    let fp = fparts.get(fi)
                    let cols = str.split(fp, "|")
                    if cols.len() >= 2 {
                        let fnm = cols.get(0)
                        let flk = str.parse_i64_or(cols.get(1), 0)
                        var fst: str = ""
                        var foff: i64 = fi * 8
                        var ftag: i64 = 0
                        var fve: str = ""
                        if cols.len() >= 3 { fst = cols.get(2) }
                        if cols.len() >= 4 { foff = str.parse_i64_or(cols.get(3), fi * 8) }
                        if cols.len() >= 5 { ftag = str.parse_i64_or(cols.get(4), 0) }
                        if cols.len() >= 6 { fve = cols.get(5) }
                        let fkey = str.concat(mangled_s, str.concat(".", fnm))
                        g_gmeta_struct_flk.insert(fkey, flk)
                        g_gmeta_struct_foff.insert(fkey, foff)
                        g_gmeta_struct_ftag.insert(fkey, ftag)
                        if str.len(fst) > 0 { g_gmeta_struct_fstype.insert(fkey, gmeta_pool_put(fst)) }
                        if str.len(fve) > 0 { g_gmeta_struct_fvelem.insert(fkey, gmeta_pool_put(fve)) }
                        fkids.push(ast_new(NK_FIELD, 0, 0, -1, 1, 0, 0, fnm, ""))
                    }
                    fi += 1
                }
            }
            if s_size >= 0 { g_gmeta_struct_size.insert(mangled_s, s_size) }
            else { g_gmeta_struct_size.insert(mangled_s, fkids.len() * 8) }
            g_gmeta_struct_align.insert(mangled_s, s_align)
            ast_set_children(sid, fkids)
            items.push(sid)
        } else if str.eq(tag, "ENUM") {
            let ename = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            let vars_csv = gmeta_tab_field(ln, 3)
            let eid = ast_new(NK_ENUM, 0, 0, is_pub, 0, 0, 0, ename, "")
            var vkids = Vec.with_capacity(8)
            if str.len(vars_csv) > 0 {
                let vparts = str.split(vars_csv, ",")
                var vi: i64 = 0
                while vi < vparts.len() {
                    let vp = vparts.get(vi)
                    let c1 = str.find(vp, ":")
                    if c1 >= 0 {
                        let vnm = str.slice(vp, 0, c1)
                        let ar = str.parse_i64_or(str.slice(vp, c1 + 1, str.len(vp)), 0)
                        vkids.push(ast_new(NK_VARIANT, 0, 0, ar, 0, 0, 0, vnm, ""))
                    }
                    vi += 1
                }
            }
            ast_set_children(eid, vkids)
            items.push(eid)
        } else if str.eq(tag, "IMPL") {
            let tlocal = gmeta_tab_field(ln, 1)
            let tmangled = gmeta_tab_field(ln, 2)
            let mname = gmeta_tab_field(ln, 3)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 4), 1)
            let is_thr = str.parse_i64_or(gmeta_tab_field(ln, 5), 0)
            let tailcc = str.parse_i64_or(gmeta_tab_field(ln, 6), 0)
            let ret_lk = str.parse_i64_or(gmeta_tab_field(ln, 7), 0)
            let ret_ty = str.parse_i64_or(gmeta_tab_field(ln, 8), 0)
            let ret_stype = gmeta_tab_field(ln, 9)
            let ret_tkinds = gmeta_tab_field(ln, 10)
            let nreqs = str.parse_i64_or(gmeta_tab_field(ln, 11), 0)
            let params_csv = gmeta_tab_field(ln, 12)
            let effs_csv = gmeta_tab_field(ln, 13)
            let ret_velem = gmeta_tab_field(ln, 14)
            let param_lks = gmeta_tab_field(ln, 15)

            let mf = gmeta_build_fn_stub(mid, tmangled, mname, is_pub, 0, is_thr, tailcc, ret_lk, ret_ty, ret_stype, ret_tkinds, nreqs, params_csv, effs_csv, ret_velem, param_lks)
            var idx = impl_map.get_or(tmangled, -1)
            if idx < 0 {
                idx = impl_nodes.len()
                impl_map.insert(tmangled, idx)
                let imp_id = ast_new(NK_IMPL, 0, 0, 0, 0, 0, 0, tlocal, tmangled)
                impl_nodes.push(imp_id)
                items.push(imp_id)
            }
            impl_m_lists.push((idx << 32) | (mf & 0xFFFFFFFF))
        } else if str.eq(tag, "CONST_I") {
            let cnm = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            let cty = str.parse_i64_or(gmeta_tab_field(ln, 3), 1)
            let cval = str.parse_i64_or(gmeta_tab_field(ln, 4), 0)
            let ty_n = gmeta_stub_ty_node(cty)
            var lk_lit: i64 = NK_LIT_INT
            if cty == 2 { lk_lit = NK_LIT_FLOAT }
            let val_n = ast_new(lk_lit, 0, 0, cval, 0, 0, 0, "", "")
            items.push(ast_new(NK_CONST, 0, 0, ty_n, val_n, is_pub, 0, cnm, ""))
        } else if str.eq(tag, "CONST_S") {
            let cnm = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            let sval = gmeta_unescape(gmeta_tab_field(ln, 3))
            let ty_n = gmeta_stub_ty_node(4)
            let val_n = ast_new(NK_LIT_STR, 0, 0, 0, 0, 0, 0, sval, "")
            items.push(ast_new(NK_CONST, 0, 0, ty_n, val_n, is_pub, 0, cnm, ""))
        } else if str.eq(tag, "STATIC") {
            let snm = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            let is_mut = str.parse_i64_or(gmeta_tab_field(ln, 3), 0)
            let slk = str.parse_i64_or(gmeta_tab_field(ln, 4), 0)
            let sty = str.parse_i64_or(gmeta_tab_field(ln, 5), 0)
            let sstype = gmeta_tab_field(ln, 6)
            let svelem = gmeta_tab_field(ln, 7)
            let ms = mod_mangle(mid, snm)
            g_gmeta_static_lk.insert(ms, slk)
            if str.len(sstype) > 0 { g_gmeta_static_stype.insert(ms, gmeta_pool_put(sstype)) }
            if str.len(svelem) > 0 { g_gmeta_static_velem.insert(ms, gmeta_pool_put(svelem)) }
            let ty_n = gmeta_stub_ty_node(sty)
            items.push(ast_new(NK_STATIC, 0, 0, ty_n, -1, is_mut, is_pub, snm, ""))
        } else if str.eq(tag, "EFFECT") {
            let enm = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            items.push(ast_new(NK_EFFECT, 0, 0, is_pub, 0, 0, 0, enm, ""))
        } else if str.eq(tag, "TRAIT") {
            let tnm = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            items.push(ast_new(NK_TRAIT, 0, 0, is_pub, 0, 0, 0, tnm, ""))
        } else if str.eq(tag, "ALIAS") {
            let anm = gmeta_tab_field(ln, 1)
            let is_pub = str.parse_i64_or(gmeta_tab_field(ln, 2), 1)
            items.push(ast_new(NK_TYPE_ALIAS, 0, 0, -1, is_pub, 0, 0, anm, ""))
        }
        i += 1
    }

    // Finalize children for each synthesized NK_IMPL node
    var ii: i64 = 0
    while ii < impl_nodes.len() {
        let imp_id = impl_nodes[ii]
        var mkids = Vec.with_capacity(8)
        var mj: i64 = 0
        while mj < impl_m_lists.len() {
            let packed: i64 = impl_m_lists[mj]
            if (packed >> 32) == ii {
                mkids.push(packed & 0xFFFFFFFF)
            }
            mj += 1
        }
        ast_set_children(imp_id, mkids)
        ii += 1
    }

    g_mod_deps_str.set(mid, deps_sb.finish())
    g_mod_incs_str.set(mid, incs_sb.finish())
    g_mod_from_gmeta[mid] = 1
    let mod_node = ast_new(NK_MODULE, 0, 0, 0, 0, 0, 0, g_mod_key.get(mid), "")
    ast_set_children(mod_node, items)
    g_cur_parse_mod = saved_mod
    mod_node
}
