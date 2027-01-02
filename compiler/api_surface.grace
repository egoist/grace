//! compiler/api_surface.grace — Machine-readable public API surface snapshots & diffs.
//!
//! `grace api surface [path] [--out <file>] [--private]` emits canonical, sorted
//! JSON Lines: one object per public item with `module`, `kind`, `name`,
//! `signature`, `tier` and `deprecated` fields.
//!
//! `grace api diff <old> <new> [--strict]` compares two snapshots (JSONL files
//! or Grace source trees) and reports added/removed/changed/deprecated items.
//! Under `--strict`, breaking changes to `@stable` (or untagged default-Stable)
//! public items — including removals, signature changes, and tier demotions from
//! `@stable` to `@experimental` / `@internal` — fail closed with exit 1.
//! Experimental/internal changes are informational: no silent compatibility
//! promise is invented.

use std.str
use std.io
use std.fs
use std.sys
use std.json.{JsonDoc}
use compiler.ast.*
use compiler.docgen.*

const API_TIER_STABLE: str = "stable"

fn api_json_str(s: str) -> str {
    var out = StringBuilder.with_capacity(s.len() + 8)
    out.push_byte(34)
    var i: i64 = 0
    while i < str.len(s) {
        let b = str.byte_at(s, i)
        if b == 34 {
            out.push_str("\\\"")
        } else if b == 92 {
            out.push_str("\\\\")
        } else if b == 10 {
            out.push_str("\\n")
        } else if b == 13 {
            out.push_str("\\r")
        } else if b == 9 {
            out.push_str("\\t")
        } else if b < 32 {
            out.push_str("\\u00")
            let hex = "0123456789abcdef"
            out.push_byte(str.byte_at(hex, (b >> 4) & 15))
            out.push_byte(str.byte_at(hex, b & 15))
        } else {
            out.push_byte(b)
        }
        i += 1
    }
    out.push_byte(34)
    out.finish()
}

fn api_module_name(rel: str) -> str {
    var name = rel
    if str.ends_with(name, ".grace") {
        name = str.slice(name, 0, str.len(name) - 6)
    }
    str.replace_all(name, "/", ".")
}

fn api_collect_snapshot(path: str, include_private: bool, mut lines: StrVec) -> str with fs.Read {
    var files = StrVec.with_capacity(32)
    var rels = StrVec.with_capacity(32)
    if fs.is_file(path) {
        files.push(path)
        let base = fs.path_stem(path)
        rels.push(str.concat(base, ".grace"))
    } else if fs.is_dir(path) {
        doc_collect_dir(path, include_private, mut files, mut rels)
    } else {
        return str.concat("error: cannot find `", str.concat(path, "`"))
    }
    var fi: i64 = 0
    while fi < files.len() {
        let fp = files.get(fi)
        let rel = rels.get(fi)
        let src = fs.read_text(fp)
        if str.len(src) == 0 && !fs.is_file(fp) {
            return str.concat("error: cannot read `", str.concat(fp, "`"))
        }
        if g_ast_inited != 0 { diag_clear() }
        var kinds = StrVec.with_capacity(16)
        var names = StrVec.with_capacity(16)
        var sigs = StrVec.with_capacity(16)
        var docs = StrVec.with_capacity(16)
        var effs = StrVec.with_capacity(16)
        var flags = Vec.with_capacity(16)
        var srclines = Vec.with_capacity(16)
        var tiers = StrVec.with_capacity(16)
        var deps = StrVec.with_capacity(16)
        let _ = doc_extract_items_with_contract(fp, src, include_private,
            mut kinds, mut names, mut sigs, mut docs, mut effs, mut flags,
            mut srclines, mut tiers, mut deps)
        if diag_error_count() > 0 {
            let rendered = diag_render_all(src, fp)
            diag_clear()
            if str.len(rendered) > 0 {
                return str.trim(rendered)
            }
            return str.concat("error: parse error in `", str.concat(fp, "`"))
        }
        let modname = api_module_name(rel)
        var i: i64 = 0
        while i < kinds.len() {
            let t = tiers.get(i)
            let tier = if str.len(t) > 0 { t } else { API_TIER_STABLE }
            let dep = str.eq(deps.get(i), "1")
            var line = StringBuilder.with_capacity(256)
            line.push_str("{\"module\":")
            line.push_str(api_json_str(modname))
            line.push_str(",\"kind\":")
            line.push_str(api_json_str(kinds.get(i)))
            line.push_str(",\"name\":")
            line.push_str(api_json_str(names.get(i)))
            line.push_str(",\"signature\":")
            line.push_str(api_json_str(api_collapse_ws(sigs.get(i))))
            line.push_str(",\"tier\":")
            line.push_str(api_json_str(tier))
            line.push_str(",\"deprecated\":")
            if dep { line.push_str("true") } else { line.push_str("false") }
            line.push_str("}")
            lines.push(line.finish())
            i += 1
        }
        fi += 1
    }
    ""
}

fn api_sort_lines(mut lines: StrVec) {
    let n = lines.len()
    var i: i64 = 0
    while i < n {
        var best = i
        var j = i + 1
        while j < n {
            if str.cmp(lines.get(j), lines.get(best)) < 0 { best = j }
            j += 1
        }
        if best != i {
            let tmp = lines.get(i)
            lines.set(i, lines.get(best))
            lines.set(best, tmp)
        }
        i += 1
    }
}

fn api_snapshot_text(path: str, include_private: bool) -> (str, str) with fs.Read {
    var lines = StrVec.with_capacity(256)
    let err = api_collect_snapshot(path, include_private, mut lines)
    if str.len(err) > 0 { return ("", err) }
    api_sort_lines(mut lines)
    var out = StringBuilder.with_capacity(lines.len() * 160)
    var i: i64 = 0
    while i < lines.len() {
        out.push_str(lines.get(i))
        out.push_byte(10)
        i += 1
    }
    (out.finish(), "")
}

// ---------------------------------------------------------------------------
// API surface diff (structured parallel tables — no delimiter packing)
// ---------------------------------------------------------------------------

struct ApiTable {
    mods: StrVec,
    kinds: StrVec,
    names: StrVec,
    tiers: StrVec,
    deps: Vec,
    sigs: StrVec,
    order: Vec,
}

fn api_table_new() -> ApiTable {
    ApiTable {
        mods: StrVec.with_capacity(256),
        kinds: StrVec.with_capacity(256),
        names: StrVec.with_capacity(256),
        tiers: StrVec.with_capacity(256),
        deps: Vec.with_capacity(256),
        sigs: StrVec.with_capacity(256),
        order: Vec.with_capacity(256),
    }
}

fn api_entry_cmp(m1: str, k1: str, n1: str, m2: str, k2: str, n2: str) -> i64 {
    let c1 = str.cmp(m1, m2)
    if c1 != 0 { return c1 }
    let c2 = str.cmp(k1, k2)
    if c2 != 0 { return c2 }
    str.cmp(n1, n2)
}

fn api_table_sort(mut t: ApiTable) {
    let n = t.order.len()
    var i: i64 = 0
    while i < n {
        var best = i
        var j = i + 1
        while j < n {
            let bi = t.order[best]
            let ji = t.order[j]
            if api_entry_cmp(
                t.mods.get(ji), t.kinds.get(ji), t.names.get(ji),
                t.mods.get(bi), t.kinds.get(bi), t.names.get(bi)
            ) < 0 {
                best = j
            }
            j += 1
        }
        if best != i {
            let tmp = t.order[i]
            t.order[i] = t.order[best]
            t.order[best] = tmp
        }
        i += 1
    }
}

fn api_load_entries(arg: str, include_private: bool, mut tbl: ApiTable) -> str with fs.Read {
    var text: str = ""
    var from_snapshot = false
    if (str.ends_with(arg, ".jsonl") || str.ends_with(arg, ".json")) && fs.is_file(arg) {
        text = fs.read_text(arg)
        from_snapshot = true
    } else {
        let (snap, err) = api_snapshot_text(arg, include_private)
        if str.len(err) > 0 { return err }
        text = snap
    }
    let raw = str.split(text, "\n")
    var i: i64 = 0
    while i < raw.len() {
        let ln = str.trim(raw.get(i))
        if str.len(ln) > 0 {
            let doc = JsonDoc.parse(ln)
            if !doc.is_valid() {
                return str.concat("error[api_surface_parse]: malformed API surface line ", str.from_i64(i + 1))
            }
            let module = doc.get_str("module")
            let kind = doc.get_str("kind")
            let name = doc.get_str("name")
            let signature = doc.get_str("signature")
            if str.len(module) == 0 || str.len(kind) == 0 || str.len(name) == 0 {
                return str.concat("error[api_surface_parse]: malformed API surface line ", str.from_i64(i + 1))
            }
            var tier = doc.get_str("tier")
            if str.len(tier) == 0 { tier = API_TIER_STABLE }
            let dep: i64 = if doc.get_bool("deprecated") { 1 } else { 0 }
            let idx = tbl.mods.len()
            tbl.mods.push(module)
            tbl.kinds.push(kind)
            tbl.names.push(name)
            tbl.tiers.push(tier)
            tbl.deps.push(dep)
            tbl.sigs.push(signature)
            tbl.order.push(idx)
        }
        i += 1
    }
    if from_snapshot && tbl.order.len() == 0 {
        return "error[api_surface_parse]: empty API surface snapshot"
    }
    ""
}

fn api_diff_entry_label(module: str, kind: str, name: str, tier: str) -> str {
    str.concat("[", str.concat(tier, str.concat("] ", str.concat(module, str.concat(".", str.concat(name, str.concat(" (", str.concat(kind, ")"))))))))
}

fn api_diff(old_arg: str, new_arg: str, strict: bool) -> i64 with fs.Read {
    var old_tbl = api_table_new()
    var new_tbl = api_table_new()
    let e1 = api_load_entries(old_arg, false, mut old_tbl)
    if str.len(e1) > 0 { io.eprintln(e1); return 1 }
    let e2 = api_load_entries(new_arg, false, mut new_tbl)
    if str.len(e2) > 0 { io.eprintln(e2); return 1 }
    api_table_sort(mut old_tbl)
    api_table_sort(mut new_tbl)

    var added: i64 = 0
    var removed: i64 = 0
    var changed: i64 = 0
    var breaking: i64 = 0

    let on = old_tbl.order.len()
    let nn = new_tbl.order.len()
    var oi: i64 = 0
    var ni: i64 = 0
    while oi < on || ni < nn {
        if oi >= on {
            let nj = new_tbl.order[ni]
            println(str.concat("+ added ", api_diff_entry_label(
                new_tbl.mods.get(nj), new_tbl.kinds.get(nj),
                new_tbl.names.get(nj), new_tbl.tiers.get(nj))))
            added += 1
            ni += 1
        } else if ni >= nn {
            let oj = old_tbl.order[oi]
            let tier = old_tbl.tiers.get(oj)
            let label = api_diff_entry_label(
                old_tbl.mods.get(oj), old_tbl.kinds.get(oj),
                old_tbl.names.get(oj), tier)
            if strict && str.eq(tier, API_TIER_STABLE) {
                io.eprintln(str.concat("error[api_surface_diff]: - removed ", label))
                breaking += 1
            } else {
                println(str.concat("- removed ", label))
            }
            removed += 1
            oi += 1
        } else {
            let oj = old_tbl.order[oi]
            let nj = new_tbl.order[ni]
            let cmp = api_entry_cmp(
                old_tbl.mods.get(oj), old_tbl.kinds.get(oj), old_tbl.names.get(oj),
                new_tbl.mods.get(nj), new_tbl.kinds.get(nj), new_tbl.names.get(nj)
            )
            if cmp < 0 {
                let tier = old_tbl.tiers.get(oj)
                let label = api_diff_entry_label(
                    old_tbl.mods.get(oj), old_tbl.kinds.get(oj),
                    old_tbl.names.get(oj), tier)
                if strict && str.eq(tier, API_TIER_STABLE) {
                    io.eprintln(str.concat("error[api_surface_diff]: - removed ", label))
                    breaking += 1
                } else {
                    println(str.concat("- removed ", label))
                }
                removed += 1
                oi += 1
            } else if cmp > 0 {
                println(str.concat("+ added ", api_diff_entry_label(
                    new_tbl.mods.get(nj), new_tbl.kinds.get(nj),
                    new_tbl.names.get(nj), new_tbl.tiers.get(nj))))
                added += 1
                ni += 1
            } else {
                let old_sig = old_tbl.sigs.get(oj)
                let new_sig = new_tbl.sigs.get(nj)
                let old_tier = old_tbl.tiers.get(oj)
                let new_tier = new_tbl.tiers.get(nj)
                let old_dep = old_tbl.deps[oj]
                let new_dep = new_tbl.deps[nj]
                let sig_same = str.eq(old_sig, new_sig)
                let tier_same = str.eq(old_tier, new_tier)
                let dep_same = old_dep == new_dep
                if !sig_same || !tier_same || !dep_same {
                    let label = api_diff_entry_label(
                        old_tbl.mods.get(oj), old_tbl.kinds.get(oj),
                        old_tbl.names.get(oj), old_tier)
                    let tier_demoted = str.eq(old_tier, API_TIER_STABLE) && !str.eq(new_tier, API_TIER_STABLE)
                    if !sig_same && strict && str.eq(old_tier, API_TIER_STABLE) {
                        io.eprintln(str.concat("error[api_surface_diff]: ~ changed ", label))
                        breaking += 1
                    } else if tier_demoted && strict {
                        io.eprintln(str.concat("error[api_surface_diff]: ~ tier demoted ", str.concat(label, str.concat(" -> [", str.concat(new_tier, "]")))))
                        breaking += 1
                    } else if !dep_same && new_dep != 0 {
                        println(str.concat("~ deprecated ", label))
                    } else if !tier_same {
                        println(str.concat("~ tier ", str.concat(label, str.concat(" -> [", str.concat(new_tier, "]")))))
                    } else {
                        println(str.concat("~ changed ", label))
                    }
                    changed += 1
                }
                oi += 1
                ni += 1
            }
        }
    }
    io.eprintln(str.concat(str.concat(str.concat(str.concat(str.concat(
        "api diff: ", str.from_i64(added)), " added, "), str.from_i64(removed)),
        " removed, "), str.concat(str.concat(str.from_i64(changed), " changed, "),
        str.concat(str.from_i64(breaking), " stable-breaking"))))
    if breaking > 0 { return 1 }
    0
}

pub fn cmd_api_surface_dispatch(argc: i64) -> i64 with fs.Read + fs.Write {
    if argc < 3 {
        io.eprintln("usage: grace api surface [path] [--out <file>] [--private]")
        io.eprintln("       grace api diff <old.jsonl|old-path> <new.jsonl|new-path> [--strict]")
        return 1
    }
    let sub = sys.arg(2)
    if str.eq(sub, "surface") {
        var path: str = ""
        var out_path: str = ""
        var include_private = false
        var i: i64 = 3
        while i < argc {
            let a = sys.arg(i)
            if str.eq(a, "--out") || str.eq(a, "-o") {
                if i + 1 >= argc { io.eprintln("error: --out requires a path"); return 1 }
                i += 1
                out_path = sys.arg(i)
            } else if str.eq(a, "--private") {
                include_private = true
            } else if str.eq(a, "--help") || str.eq(a, "-h") {
                io.println("usage: grace api surface [path] [--out <file>] [--private]")
                return 0
            } else if str.len(path) == 0 && !str.starts_with(a, "-") {
                path = a
            } else {
                io.eprintln(str.concat("error: unexpected api surface argument `", str.concat(a, "`")))
                return 1
            }
            i += 1
        }
        if str.len(path) == 0 {
            if fs.is_dir("std") { path = "std" }
            else { path = "." }
        }
        let (snap, err) = api_snapshot_text(path, include_private)
        if str.len(err) > 0 { io.eprintln(err); return 1 }
        if str.len(out_path) > 0 {
            if !fs.write_text(out_path, snap) {
                io.eprintln(str.concat("error: cannot write `", str.concat(out_path, "`")))
                return 1
            }
            io.eprintln(str.concat("wrote ", out_path))
        } else {
            io.print(snap)
        }
        return 0
    } else if str.eq(sub, "diff") {
        var strict = false
        var old_arg: str = ""
        var new_arg: str = ""
        var i: i64 = 3
        while i < argc {
            let a = sys.arg(i)
            if str.eq(a, "--help") || str.eq(a, "-h") {
                io.println("usage: grace api diff <old.jsonl|old-path> <new.jsonl|new-path> [--strict]")
                return 0
            } else if str.eq(a, "--strict") {
                strict = true
            } else if str.starts_with(a, "-") {
                io.eprintln(str.concat("error: unexpected api diff argument `", str.concat(a, "`")))
                return 1
            } else if str.len(old_arg) == 0 {
                old_arg = a
            } else if str.len(new_arg) == 0 {
                new_arg = a
            } else {
                io.eprintln(str.concat("error: unexpected api diff argument `", str.concat(a, "`")))
                return 1
            }
            i += 1
        }
        if str.len(old_arg) == 0 || str.len(new_arg) == 0 {
            io.eprintln("usage: grace api diff <old.jsonl|old-path> <new.jsonl|new-path> [--strict]")
            return 1
        }
        return api_diff(old_arg, new_arg, strict)
    }
    io.eprintln(str.concat("error: unknown api subcommand `", str.concat(sub, "` (expected `surface` or `diff`)")))
    1
}
