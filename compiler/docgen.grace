// compiler/docgen.grace — First-Class Documentation Generator (`grace doc`).
//
// Extracts `//!` module docs, `///` item docs, exact Grace signatures, algebraic effect
// rows (`with ...`), `must` obligations, `throws` clauses, and DBM `requires` contracts
// straight from Grace's AST, and renders:
// - `--format html` (default): self-contained Swiss-minimal API reference site with
//   instant client-side symbol search (`search-index.json`), sticky module & section
//   navigation, effect capability pills, syntax-highlighted signatures, collapsible
//   source view, and raw `.grace` mirrors.
// - `--format md`: clean GitHub-flavored Markdown API docs (`INDEX.md` + `<mod>.md`).
// - `--format json`: structured machine-readable API reference (`docs.json`).

use std.str
use std.sort
use std.io
use std.fs
use std.sys
use std.time
use std.web
use std.http
use std.json
use std.json.{JsonBuilder}
use compiler.embedded.*
use compiler.ast.*
use compiler.parser.*

const DF_PUB: i64      = 1
const DF_MUST: i64     = 2
const DF_THROWS: i64   = 4
const DF_REQUIRES: i64 = 8

// ---------------------------------------------------------------------------
// Source Doc Comment & Exact Signature Extraction
// ---------------------------------------------------------------------------
// AST spans are byte offsets. Index newlines once per file, keeping the
// length with the bytes so a lookup never scans for the source's final NUL.
fn doc_line_starts(src: Bytes) -> Vec {
    var starts = Vec.new()
    starts.push(0)
    var pos: i64 = 0
    while pos < src.len() {
        let nl = src.find_byte(10, pos)
        if nl < 0 { break }
        pos = nl + 1
        starts.push(pos)
    }
    starts
}

fn doc_trimmed_line(src: Bytes, starts: Vec, row: i64) -> str {
    let st = starts[row]
    let en = if row + 1 < starts.len() { starts[row + 1] - 1 } else { src.len() }
    str.trim(src.slice_str(st, en - st))
}

// Both /// and //! have a three-byte prefix followed by one optional space.
fn doc_comment_text(line: str) -> str {
    let n = str.len(line)
    let start = if n > 3 && str.byte_at(line, 3) == 32 { 4 } else { 3 }
    str.slice(line, start, n)
}

fn doc_extract_mod_doc(src: Bytes, starts: Vec) -> str {
    var sb = StringBuilder.with_capacity(256)
    var started = false
    var i: i64 = 0
    while i < starts.len() {
        let t = doc_trimmed_line(src, starts, i)
        if str.starts_with(t, "//!") {
            started = true
            sb.push_str(doc_comment_text(t))
            sb.push_byte(10)
        } else if str.len(t) == 0 {
            if started { sb.push_byte(10) }
        } else {
            break
        }
        i += 1
    }
    str.trim(sb.finish())
}

fn doc_first_summary(mod_doc: str) -> str {
    // Extracted comments are already trimmed. Only the first line is needed.
    if str.len(mod_doc) == 0 { return "" }
    let buf = Bytes.from_str(mod_doc)
    var en = buf.find_byte(10, 0)
    if en < 0 { en = buf.len() }
    var st: i64 = 0
    while st < en {
        let b = buf[st]
        if b != 35 && b != 45 && b != 42 && b != 32 && b != 9 { break }
        st += 1
    }
    if en - st <= 160 { return buf.slice_str(st, en - st) }
    en = st + 157
    // Back up to the leading byte if the cutoff splits a UTF-8 character.
    while en > st && (buf[en] & 192) == 128 { en -= 1 }
    str.concat(buf.slice_str(st, en - st), "...")
}

fn doc_extract_item_doc(src: Bytes, starts: Vec, row: i64) -> str {
    var rev = StrVec.with_capacity(8)
    var cursor = row
    while cursor > 0 {
        cursor -= 1
        let t = doc_trimmed_line(src, starts, cursor)
        if str.starts_with(t, "///") && !str.starts_with(t, "////") {
            rev.push(doc_comment_text(t))
        } else if !str.starts_with(t, "@") {
            break
        }
    }

    if rev.len() == 0 { return "" }
    var sb = StringBuilder.with_capacity(128)
    var i = rev.len() - 1
    while i >= 0 {
        sb.push_str(rev.get(i))
        if i > 0 { sb.push_byte(10) }
        i -= 1
    }
    str.trim(sb.finish())
}

fn doc_extract_sig(src: Bytes, st: i64, it: i64) -> str {
    var en: i64 = g_n_end[it]
    if g_n_kind[it] == NK_FN {
        let body: i64 = g_n_i2[it]
        if body >= 0 && g_n_start[body] > st { en = g_n_start[body] }
        if en > src.len() { en = src.len() }
        // Trim the expression-body '=' or opening brace before copying.
        while en > st {
            let b = src[en - 1]
            if b != 61 && b != 123 && b != 32 && b != 9 && b != 10 && b != 13 { break }
            en -= 1
        }
    }
    if en <= st { return "" }
    str.trim(src.slice_str(st, en - st))
}

fn doc_item_sig_start(src: Bytes, line_st: i64, node_st: i64) -> i64 {
    var sig_st = line_st
    var p = line_st
    let lim = if node_st < src.len() { node_st } else { src.len() }
    var depth: i64 = 0
    while p < lim {
        let b = src[p]
        if b == 47 && p + 1 < lim && src[p + 1] == 42 {
            p += 2
            var cd: i64 = 1
            while p < lim && cd > 0 {
                if src[p] == 47 && p + 1 < lim && src[p + 1] == 42 { cd += 1; p += 2 }
                else if src[p] == 42 && p + 1 < lim && src[p + 1] == 47 { cd -= 1; p += 2 }
                else { p += 1 }
            }
            continue
        }
        if b == 34 {
            p += 1
            while p < lim {
                let c = src[p]
                p += 1
                if c == 92 && p < lim { p += 1 }
                else if c == 34 { break }
            }
            continue
        }
        if b == 39 {
            p += 1
            while p < lim {
                let c = src[p]
                p += 1
                if c == 92 && p < lim { p += 1 }
                else if c == 39 { break }
            }
            continue
        }
        if b == 40 || b == 91 { depth += 1 }
        else if (b == 41 || b == 93) && depth > 0 { depth -= 1 }
        else if depth == 0 && (b == 123 || b == 125 || b == 59) {
            sig_st = p + 1
        }
        p += 1
    }
    sig_st
}

fn doc_record_source(src: Bytes, starts: Vec, it: i64, mut sigs: StrVec, mut docs: StrVec, mut lines: Vec) {
    // The count of line starts at or before this offset is its 1-based line.
    let line = sort.upper_bound(starts, g_n_start[it])
    let row = line - 1
    lines.push(line)
    let sig_st = doc_item_sig_start(src, starts[row], g_n_start[it])
    sigs.push(doc_extract_sig(src, sig_st, it))
    docs.push(doc_extract_item_doc(src, starts, row))
}

fn doc_collect_fn_effs_and_flags(f: i64, is_pub: bool) -> str {
    var effs = StringBuilder.with_capacity(32)
    let cl = ast_clen(f)
    var i: i64 = 0
    while i < cl {
        let ch = ast_child(f, i)
        if g_n_kind[ch] == NK_CLAUSE_EFF {
            if effs.len() > 0 { effs.push_byte(44) }
            effs.push_str(g_n_s0.get(ch))
        }
        i += 1
    }
    let _ = is_pub
    effs.finish()
}

fn doc_fn_flags(f: i64, is_pub: bool) -> i64 {
    var fl: i64 = 0
    if is_pub { fl = fl | DF_PUB }
    if (g_n_i0[f] & FN_MUST) != 0 { fl = fl | DF_MUST }
    if g_n_i3[f] >= 0 { fl = fl | DF_THROWS }
    let cl = ast_clen(f)
    var i: i64 = 0
    while i < cl {
        if g_n_kind[ast_child(f, i)] == NK_CLAUSE_REQ {
            fl = fl | DF_REQUIRES
            break
        }
        i += 1
    }
    fl
}

fn doc_kind_label(k: str) -> str {
    if str.eq(k, "effect") { return "Effects" }
    if str.eq(k, "trait")  { return "Traits" }
    if str.eq(k, "struct") { return "Structs" }
    if str.eq(k, "enum")   { return "Enums" }
    if str.eq(k, "const")  { return "Constants" }
    if str.eq(k, "static") { return "Statics" }
    if str.eq(k, "type")   { return "Type Aliases" }
    if str.eq(k, "fn")     { return "Functions" }
    if str.eq(k, "method") { return "Methods" }
    "Items"
}

fn doc_anchor_id(kind: str, name: str) -> str {
    let clean = name.replace(".", "-")
    str.concat(kind, str.concat("-", clean))
}

pub fn doc_extract_items(
    path: str, src: str, include_private: bool,
    mut kinds: StrVec, mut names: StrVec,
    mut sigs: StrVec, mut docs: StrVec, mut effs: StrVec,
    mut flags: Vec, mut lines: Vec
) -> str {
    var tiers = StrVec.with_capacity(kinds.len() + 16)
    var deps = StrVec.with_capacity(kinds.len() + 16)
    doc_extract_items_with_contract(path, src, include_private,
        mut kinds, mut names, mut sigs, mut docs, mut effs, mut flags, mut lines,
        mut tiers, mut deps)
}

// Same as `doc_extract_items`, plus one `@stable`/`@experimental`/`@internal`
// tier string and one `"0"`/`"1"` deprecation flag per extracted item.
pub fn doc_extract_items_with_contract(
    path: str, src: str, include_private: bool,
    mut kinds: StrVec, mut names: StrVec,
    mut sigs: StrVec, mut docs: StrVec, mut effs: StrVec,
    mut flags: Vec, mut lines: Vec,
    mut tiers: StrVec, mut deps: StrVec
) -> str {
    let root = parse_single_file(path, src)
    let buf = Bytes.from_str(src)
    let starts = doc_line_starts(buf)
    let n = ast_clen(root)
    var i: i64 = 0
    while i < n {
        let it = ast_child(root, i)
        let k: i64 = g_n_kind[it]
        let is_pub = mod_item_is_pub(it) != 0
        if k == NK_IMPL {
            let target = g_n_s0.get(it)
            let tr_name = g_n_s1.get(it)
            let recv = if str.len(tr_name) > 0 {
                str.concat("<", str.concat(target, str.concat(" as ", str.concat(tr_name, ">"))))
            } else {
                target
            }
            let mn = ast_clen(it)
            var mi: i64 = 0
            while mi < mn {
                let mf = ast_child(it, mi)
                let mpub = mod_item_is_pub(mf) != 0
                let mname = g_n_s0.get(mf)
                if (mpub && !str.starts_with(mname, "__")) || include_private {
                    kinds.push("method")
                    names.push(str.concat(recv, str.concat(".", mname)))
                    doc_record_source(buf, starts, mf, mut sigs, mut docs, mut lines)
                    effs.push(doc_collect_fn_effs_and_flags(mf, mpub))
                    flags.push(doc_fn_flags(mf, mpub))
                    tiers.push(ast_api_tier(mf))
                    deps.push(if ast_is_deprecated(mf) { "1" } else { "0" })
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
                    let epub = mod_item_is_pub(ef) != 0
                    if epub || include_private {
                        kinds.push("fn")
                        names.push(g_n_s0.get(ef))
                        doc_record_source(buf, starts, ef, mut sigs, mut docs, mut lines)
                        effs.push(doc_collect_fn_effs_and_flags(ef, epub))
                        flags.push(doc_fn_flags(ef, epub))
                        tiers.push(ast_api_tier(ef))
                        deps.push(if ast_is_deprecated(ef) { "1" } else { "0" })
                    }
                }
                ei += 1
            }
            i += 1
            continue
        }

        if !is_pub && !include_private { i += 1; continue }

        if k == NK_FN {
            kinds.push("fn")
            names.push(g_n_s0.get(it))
            doc_record_source(buf, starts, it, mut sigs, mut docs, mut lines)
            effs.push(doc_collect_fn_effs_and_flags(it, is_pub))
            flags.push(doc_fn_flags(it, is_pub))
            tiers.push(ast_api_tier(it))
            deps.push(if ast_is_deprecated(it) { "1" } else { "0" })
        } else if k == NK_EFFECT || k == NK_TRAIT || k == NK_STRUCT || k == NK_ENUM ||
            k == NK_CONST || k == NK_STATIC || k == NK_TYPE_ALIAS
        {
            var ks: str = "type"
            if k == NK_EFFECT { ks = "effect" }
            else if k == NK_TRAIT { ks = "trait" }
            else if k == NK_STRUCT { ks = "struct" }
            else if k == NK_ENUM { ks = "enum" }
            else if k == NK_CONST { ks = "const" }
            else if k == NK_STATIC { ks = "static" }
            kinds.push(ks)
            names.push(g_n_s0.get(it))
            doc_record_source(buf, starts, it, mut sigs, mut docs, mut lines)
            effs.push("")
            var fl: i64 = 0
            if is_pub { fl = DF_PUB }
            flags.push(fl)
            tiers.push(ast_api_tier(it))
            deps.push(if ast_is_deprecated(it) { "1" } else { "0" })
        }
        i += 1
    }
    doc_extract_mod_doc(buf, starts)
}

// ---------------------------------------------------------------------------
// Swiss-Minimal Dark Documentation CSS (Matches grace.egoist.dev!)
// ---------------------------------------------------------------------------
fn doc_css() -> str {
    var s = StringBuilder.with_capacity(4096)
    s.push_str(":root{--bg:#050505;--surface:#0d0d0d;--surface-2:#141414;--ink:#f5f3ee;--ink-2:#d4d1c9;--ink-3:#8c8982;--line:#222222;--line-2:#3a3a3a;--accent:#ff3b1f;--ok:#00e599;--warn:#f59e0b;--sans:'Inter','Helvetica Neue','Neue Haas Grotesk',-apple-system,BlinkMacSystemFont,sans-serif;--mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace}")
    s.push_str("*{box-sizing:border-box;margin:0;padding:0}html{background:var(--bg);color:var(--ink);font-family:var(--sans);-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;scroll-behavior:smooth}body{min-height:100vh;line-height:1.6}a{color:inherit;text-decoration:none}code,pre{font-family:var(--mono)}::selection{background:#ff3b1f;color:#050505}")
    s.push_str(".top-bar{position:sticky;top:0;z-index:40;height:76px;background:var(--bg);border-bottom:1px solid var(--line)}.top-inner{max-width:1380px;height:100%;margin:0 auto;padding:0 clamp(20px,4vw,56px);display:flex;align-items:center;justify-content:space-between;gap:24px}")
    s.push_str(".brand{display:inline-flex;align-items:flex-end;gap:12px;font-weight:800;font-size:17px;letter-spacing:-.02em;color:var(--ink)}.dot{color:var(--accent)}.brand-ver{font-family:var(--mono);font-size:13px;color:var(--ink-3);font-weight:500;letter-spacing:.02em}")
    s.push_str(".nav-links{display:flex;align-items:center;gap:clamp(16px,2.8vw,40px);font-family:var(--sans);font-size:15px;font-weight:600;letter-spacing:-.01em}.nav-links a{padding:6px 0;color:var(--ink-2);border-bottom:2px solid transparent;transition:color .14s,border-color .14s}.nav-links a:hover,.nav-links a.active{color:var(--ink);border-bottom-color:var(--accent)}")
    s.push_str(".doc-shell{max-width:1380px;margin:0 auto;padding:0 clamp(20px,4vw,56px);display:grid;grid-template-columns:256px minmax(0,1fr);gap:clamp(28px,4vw,56px);align-items:start}")
    s.push_str(".doc-sidebar{position:sticky;top:76px;max-height:calc(100vh - 76px);overflow-y:auto;padding:32px 0 48px;border-right:1px solid var(--line);padding-right:24px}")
    s.push_str(".sb-search{width:100%;background:var(--surface);border:1px solid var(--line-2);color:var(--ink);font-family:var(--mono);font-size:13px;padding:10px 12px;outline:none;margin-bottom:24px}.sb-search:focus{border-color:var(--accent)}")
    s.push_str(".sb-head{font-family:var(--mono);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--ink-3);margin:22px 0 10px}.sb-head:first-of-type{margin-top:0}")
    s.push_str(".sb-list{list-style:none;display:flex;flex-direction:column;gap:2px}.sb-list a{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:5px 8px;font-family:var(--mono);font-size:13px;color:var(--ink-2);border-left:2px solid transparent}.sb-list a:hover{color:var(--ink);background:var(--surface)}.sb-list a.active{color:var(--ink);border-left-color:var(--accent);background:var(--surface);font-weight:700}")
    s.push_str(".sb-cnt{font-size:11px;color:var(--ink-3)}")
    s.push_str(".doc-main{padding:clamp(36px,5vh,64px) 0 100px;min-width:0}")
    s.push_str(".doc-crumb{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:20px;font-family:var(--mono);font-size:12.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--ink-3)}.doc-crumb a{border-bottom:1px solid transparent}.doc-crumb a:hover{color:var(--ink);border-bottom-color:var(--accent)}.doc-actions{display:flex;gap:18px}")
    s.push_str(".doc-title{font-size:clamp(2.6rem,5.5vw,4.5rem);font-weight:900;letter-spacing:-.055em;line-height:.95;margin-bottom:18px}")
    s.push_str(".doc-import{display:inline-flex;align-items:center;gap:12px;background:var(--surface);border:1px solid var(--line-2);padding:8px 14px;font-family:var(--mono);font-size:13.5px;color:var(--accent);margin-bottom:28px}")
    s.push_str(".doc-lead{max-width:820px;margin-bottom:36px;color:var(--ink-2);font-size:16.5px}.doc-lead p{margin:12px 0}.doc-lead ul,.doc-lead ol{margin:12px 0 16px 22px}.doc-lead li{margin:6px 0}.doc-lead code{background:#141414;color:var(--ink);padding:2px 6px;font-size:.88em}.doc-lead pre{background:var(--surface);border-left:3px solid var(--accent);padding:16px 20px;margin:16px 0;overflow-x:auto;font-size:13.5px}.doc-lead pre code{background:none;padding:0}.doc-lead strong{color:var(--ink)}.doc-lead a{color:var(--ink);border-bottom:1.5px solid var(--accent)}")
    s.push_str(".toc-pills{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 40px;padding-bottom:28px;border-bottom:1px solid var(--line)}.toc-pill{font-family:var(--mono);font-size:12px;text-transform:uppercase;letter-spacing:.06em;padding:6px 12px;background:var(--surface);border:1px solid var(--line-2);color:var(--ink-2)}.toc-pill:hover{border-color:var(--accent);color:var(--ink)}")
    s.push_str(".sec-head{font-size:clamp(1.4rem,2.4vw,1.9rem);font-weight:800;letter-spacing:-.035em;margin:48px 0 18px;padding-top:24px;border-top:1px solid var(--line);display:flex;align-items:baseline;gap:12px}.sec-head:first-of-type{margin-top:0;padding-top:0;border-top:0}.sec-count{font-family:var(--mono);font-size:12px;color:var(--ink-3);font-weight:500}")
    s.push_str(".doc-item{background:var(--surface);border:1px solid var(--line);margin-bottom:16px;scroll-margin-top:86px;transition:border-color .15s}.doc-item:target{border-color:var(--accent)}.doc-item-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 18px;border-bottom:1px solid var(--line);background:rgba(255,255,255,.015)}")
    s.push_str(".doc-item-id{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.item-anchor{font-family:var(--mono);font-size:15px;font-weight:700;color:var(--ink)}.item-anchor:hover{color:var(--accent)}")
    s.push_str(".badge{display:inline-block;font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:.05em;padding:2px 7px;text-transform:uppercase;border:1px solid var(--line-2);color:var(--ink-2)}")
    s.push_str(".b-fn,.b-method{color:#9ec4ff;border-color:rgba(158,196,255,.28)}.b-struct,.b-enum,.b-type{color:var(--ok);border-color:rgba(52,211,153,.3)}.b-trait{color:#d6a8ff;border-color:rgba(214,168,255,.3)}.b-effect{color:var(--accent);border-color:rgba(255,46,23,.4)}.b-const,.b-static{color:#e2d9a8;border-color:rgba(226,217,168,.3)}")
    s.push_str(".b-eff{color:var(--warn);border-color:rgba(245,158,11,.4);text-transform:none}.b-must{color:var(--accent);border-color:rgba(255,46,23,.45)}.b-thr{color:#fb7185;border-color:rgba(251,113,133,.4)}.b-req{color:var(--ok);border-color:rgba(52,211,153,.4)}")
    s.push_str(".src-loc{font-family:var(--mono);font-size:12px;color:var(--ink-3)}.src-loc:hover{color:var(--ink)}")
    s.push_str(".doc-sig{padding:14px 18px;overflow-x:auto;font-size:13.5px;line-height:1.65;background:#080808;margin:0;border-bottom:1px solid var(--line)}.doc-sig:last-child{border-bottom:0}")
    s.push_str(".doc-prose{padding:14px 18px;color:var(--ink-2);font-size:15px;line-height:1.65}.doc-prose p{margin:6px 0}.doc-prose p:first-child{margin-top:0}.doc-prose p:last-child{margin-bottom:0}.doc-prose code{background:#161616;color:var(--ink);padding:1px 5px;font-size:.88em}.doc-prose ul,.doc-prose ol{margin:8px 0 8px 20px}.doc-prose strong{color:var(--ink)}.doc-prose a{color:var(--ink);border-bottom:1px solid var(--accent)}")
    s.push_str(".tok-kw{color:var(--accent);font-weight:700}.tok-ty{color:var(--ok);font-weight:600}.tok-fn{color:#fff;font-weight:600}.tok-str{color:#e2d9a8}.tok-num{color:#9ec4ff}.tok-cm{color:#74716b;font-style:italic}.tok-at{color:#d6a8ff}")
    s.push_str(".doc-src-details{margin-top:48px;border:1px solid var(--line-2);background:var(--surface)}.doc-src-details summary{cursor:pointer;padding:14px 18px;font-family:var(--mono);font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--ink-2);list-style:none;display:flex;justify-content:space-between;align-items:center}.doc-src-details summary:hover{color:var(--ink)}.doc-src-details pre.gr-code{margin:0;padding:18px 20px;border-top:1px solid var(--line);overflow-x:auto;font-size:13.5px;line-height:1.65;background:#080808}")
    s.push_str(".doc-pager{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-top:48px;padding-top:24px;border-top:1px solid var(--line);font-family:var(--mono);font-size:13.5px;color:var(--ink-2)}.doc-pager a:hover{color:var(--accent)}")
    s.push_str(".idx-wrap{max-width:1380px;margin:0 auto;padding:clamp(44px,7vh,84px) clamp(20px,4vw,56px) 100px}")
    s.push_str(".idx-stats{font-family:var(--mono);font-size:13px;color:var(--ink-3);margin-bottom:28px;text-transform:uppercase;letter-spacing:.06em}")
    s.push_str(".idx-search{width:100%;max-width:640px;background:var(--surface);border:1px solid var(--line-2);color:var(--ink);font-family:var(--mono);font-size:15px;padding:14px 16px;outline:none;margin-bottom:28px}.idx-search:focus{border-color:var(--accent)}")
    s.push_str(".sr-list{display:none;flex-direction:column;gap:10px;margin-bottom:44px}.sr-list.open{display:flex}.sr-hit{display:block;background:var(--surface);border:1px solid var(--line-2);padding:14px 18px}.sr-hit:hover{border-color:var(--accent)}.sr-top{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px;font-family:var(--mono);font-size:14px}.sr-mod{color:var(--ink-3);font-size:12.5px}.sr-sig{font-family:var(--mono);font-size:12.5px;color:var(--ink-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.sr-doc{font-size:13.5px;color:var(--ink-3);margin-top:4px}")
    s.push_str(".mod-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:16px}.mod-card{display:flex;flex-direction:column;justify-content:space-between;background:var(--surface);border:1px solid var(--line);padding:20px 22px;transition:border-color .15s}.mod-card:hover{border-color:var(--accent)}.mod-card-name{font-family:var(--mono);font-size:17px;font-weight:700;color:var(--ink);margin-bottom:8px}.mod-card:hover .mod-card-name{color:var(--accent)}.mod-card-desc{font-size:14px;color:var(--ink-2);line-height:1.55;margin-bottom:16px}.mod-card-meta{font-family:var(--mono);font-size:11.5px;color:var(--ink-3);text-transform:uppercase;letter-spacing:.05em}")
    s.push_str(".colophon{max-width:1380px;margin:0 auto;padding:28px clamp(20px,4vw,56px) 48px;border-top:1px solid var(--line);font-family:var(--mono);font-size:12.5px;color:var(--ink-3);display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}.colophon a:hover{color:var(--ink)}")
    s.push_str("@media(max-width:900px){.doc-shell{grid-template-columns:1fr}.doc-sidebar{position:static;max-height:none;border-right:0;border-bottom:1px solid var(--line);padding:20px 0}}")
    web.minify_css(s.finish())
}

fn doc_top_bar(site_home: str, site_back: str, in_site: bool) -> str {
    var home_href: str = "./index.html"
    if str.len(site_home) > 0 { home_href = site_home }
    var idx_href: str = "./index.html"
    if str.len(site_back) > 0 { idx_href = site_back }
    html {
        header.top-bar {
            .top-inner {
                a.brand(href: home_href) {
                    span { "← GRACE" }
                    span.brand-ver { {GRACE_VERSION} }
                }
                nav.nav-links {
                    if in_site {
                        a(href: "/docs") { "Docs" }
                        a(href: "/docs/tour") { "Tour" }
                        a.active(href: idx_href) { "Stdlib" }
                        a(href: "/spec") { "Spec" }
                        a(href: "https://github.com/egoist/grace", target: "_blank", rel: "noopener") { "GitHub" }
                    } else {
                        a(href: "./index.html") { "Modules" }
                        a(href: "./search-index.json") { "JSON Index" }
                    }
                }
            }
        }
    }
}

fn doc_render_section(
    kind: str, kinds: StrVec, names: StrVec, sigs: StrVec, docs: StrVec,
    effs: StrVec, flags: Vec, lines: Vec, repo_file_url: str
) -> str {
    var count: i64 = 0
    var i: i64 = 0
    while i < kinds.len() {
        if str.eq(kinds.get(i), kind) { count += 1 }
        i += 1
    }
    if count == 0 { return "" }

    let sec_id = str.concat("sec-", kind)
    let label = doc_kind_label(kind)
    let badge_cls = str.concat("badge b-", kind)

    var cards = StringBuilder.with_capacity(count * 384)
    i = 0
    while i < kinds.len() {
        if !str.eq(kinds.get(i), kind) { i += 1; continue }
        let nm = names.get(i)
        let anc = doc_anchor_id(kind, nm)
        let anc_href = str.concat("#", anc)
        let sig_hl = web.highlight_grace(sigs.get(i))
        let doc_txt = docs.get(i)
        let eff_csv = effs.get(i)
        let fl: i64 = flags[i]
        let ln: i64 = lines[i]
        let ln_lbl = str.concat("L", str.from_i64(ln))
        var loc_href: str = ""
        if str.len(repo_file_url) > 0 {
            loc_href = str.concat(repo_file_url, str.concat("#L", str.from_i64(ln)))
        }

        // Build effect capability badges
        var badges_sb = StringBuilder.with_capacity(128)
        if (fl & DF_MUST) != 0 {
            badges_sb.push_str("<span class=\"badge b-must\">must</span>")
        }
        if (fl & DF_THROWS) != 0 {
            badges_sb.push_str("<span class=\"badge b-thr\">throws</span>")
        }
        if (fl & DF_REQUIRES) != 0 {
            badges_sb.push_str("<span class=\"badge b-req\">dbm requires</span>")
        }
        if str.len(eff_csv) > 0 {
            let ep = str.split(eff_csv, ",")
            var ei: i64 = 0
            while ei < ep.len() {
                let ef = ep.get(ei)
                if str.len(ef) > 0 {
                    badges_sb.push_str("<span class=\"badge b-eff\">with ")
                    badges_sb.push_str(web.escape_html(ef))
                    badges_sb.push_str("</span>")
                }
                ei += 1
            }
        }
        let extra_badges = badges_sb.finish()

        let card_html = html {
            article.doc-item(id: anc, data-sym: nm) {
                .doc-item-head {
                    .doc-item-id {
                        span(class: badge_cls) { {kind} }
                        a.item-anchor(href: anc_href) { {nm} }
                        @raw(extra_badges)
                    }
                    if str.len(loc_href) > 0 {
                        a.src-loc(href: loc_href, target: "_blank", rel: "noopener") { {ln_lbl} }
                    } else {
                        span.src-loc { {ln_lbl} }
                    }
                }
                pre.doc-sig {
                    code { @raw(sig_hl) }
                }
                if str.len(doc_txt) > 0 {
                    .doc-prose {
                        @raw(web.markdown_to_html(doc_txt))
                    }
                }
            }
        }
        cards.push_str(card_html)
        i += 1
    }

    let cards_str = cards.finish()
    let count_str = str.from_i64(count)
    html {
        section(id: sec_id) {
            h2.sec-head {
                {label}
                span.sec-count { {count_str} }
            }
            @raw(cards_str)
        }
    }
}

fn doc_render_module_html(
    mod_name: str, slug: str, rel_file: str, src: str, mod_doc: str,
    kinds: StrVec, names: StrVec, sigs: StrVec, docs: StrVec,
    effs: StrVec, flags: Vec, lines: Vec,
    all_mod_names: StrVec, all_slugs: StrVec, all_counts: Vec,
    prev_mod: str, prev_slug: str, next_mod: str, next_slug: str,
    repo_base: str, site_home: str, site_back: str, css_min: str
) -> str {
    let in_site = str.len(site_home) > 0
    let page_title = str.concat(mod_name, " · Grace Docs")
    let summary = doc_first_summary(mod_doc)
    var meta_desc = str.concat("API documentation for ", mod_name)
    if str.len(summary) > 0 { meta_desc = summary }
    let import_line = str.concat("use ", mod_name)
    let raw_href = str.concat("./", str.concat(slug, ".grace"))
    var repo_file_url: str = ""
    if str.len(repo_base) > 0 {
        repo_file_url = str.concat(repo_base, str.concat("/", fs.path_stem(rel_file)))
        repo_file_url = str.concat(repo_file_url, ".grace")
    }
    var back_href: str = "./index.html"
    var back_lbl: str = "← All Modules"
    if str.len(site_back) > 0 && !str.eq(site_back, "./index.html") {
        back_href = site_back
        back_lbl = "← Stdlib Overview"
    }

    // Sidebar module list
    var sb_mods = StringBuilder.with_capacity(all_mod_names.len() * 96)
    var mi: i64 = 0
    while mi < all_mod_names.len() {
        let mn = all_mod_names.get(mi)
        let ms = all_slugs.get(mi)
        let mc: i64 = all_counts[mi]
        sb_mods.push_str("<li><a href=\"./")
        sb_mods.push_str(web.escape_attr(ms))
        sb_mods.push_str(".html\"")
        if str.eq(ms, slug) { sb_mods.push_str(" class=\"active\"") }
        sb_mods.push_str("><span>")
        sb_mods.push_str(web.escape_html(mn))
        sb_mods.push_str("</span><span class=\"sb-cnt\">")
        sb_mods.push_i64(mc)
        sb_mods.push_str("</span></a></li>")
        mi += 1
    }

    // Sidebar "On this page" symbols
    var sb_syms = StringBuilder.with_capacity(names.len() * 80)
    var si: i64 = 0
    while si < names.len() {
        let k = kinds.get(si)
        let nm = names.get(si)
        let anc = doc_anchor_id(k, nm)
        sb_syms.push_str("<li data-sb-sym=\"")
        sb_syms.push_str(web.escape_attr(str.to_lower(nm)))
        sb_syms.push_str("\"><a href=\"#")
        sb_syms.push_str(web.escape_attr(anc))
        sb_syms.push_str("\"><span>")
        sb_syms.push_str(web.escape_html(nm))
        sb_syms.push_str("</span><span class=\"sb-cnt\">")
        sb_syms.push_str(k)
        sb_syms.push_str("</span></a></li>")
        si += 1
    }

    // Section TOC pills + rendered sections in canonical order
    var sec_order = StrVec.with_capacity(9)
    sec_order.push("effect")
    sec_order.push("trait")
    sec_order.push("struct")
    sec_order.push("enum")
    sec_order.push("type")
    sec_order.push("const")
    sec_order.push("static")
    sec_order.push("fn")
    sec_order.push("method")

    var pills_sb = StringBuilder.with_capacity(256)
    var secs_sb = StringBuilder.with_capacity(4096)
    var oi: i64 = 0
    while oi < sec_order.len() {
        let k = sec_order.get(oi)
        var cnt: i64 = 0
        var j: i64 = 0
        while j < kinds.len() {
            if str.eq(kinds.get(j), k) { cnt += 1 }
            j += 1
        }
        if cnt > 0 {
            pills_sb.push_str("<a class=\"toc-pill\" href=\"#sec-")
            pills_sb.push_str(k)
            pills_sb.push_str("\">")
            pills_sb.push_str(doc_kind_label(k))
            pills_sb.push_str(" (")
            pills_sb.push_i64(cnt)
            pills_sb.push_str(")</a>")
            secs_sb.push_str(doc_render_section(k, kinds, names, sigs, docs, effs, flags, lines, repo_file_url))
        }
        oi += 1
    }

    let prev_href = str.concat("./", str.concat(prev_slug, ".html"))
    let prev_lbl = str.concat("← ", prev_mod)
    let next_href = str.concat("./", str.concat(next_slug, ".html"))
    let next_lbl = str.concat(next_mod, " →")
    let src_summary = str.concat("View full source (", str.concat(rel_file, ")"))
    let fav_href = if in_site { "../favicon.svg" } else { "./favicon.svg" }

    let filter_js = "const inp=document.getElementById('sb-filter');if(inp)inp.oninput=()=>{const q=inp.value.trim().toLowerCase();document.querySelectorAll('[data-sb-sym]').forEach(li=>{li.style.display=!q||li.dataset.sbSym.includes(q)?'':'none';});document.querySelectorAll('.doc-item').forEach(c=>{const s=(c.dataset.sym||'').toLowerCase();c.style.display=!q||s.includes(q)||c.textContent.toLowerCase().includes(q)?'':'none';});};"

    html {
        @raw("<!DOCTYPE html>")
        html(lang: "en") {
            head {
                meta(charset: "utf-8")
                meta(name: "viewport", content: "width=device-width,initial-scale=1")
                meta(name: "theme-color", content: "#050505")
                if in_site {
                    link(rel: "icon", type: "image/svg+xml", href: fav_href)
                }
                link(rel: "preconnect", href: "https://fonts.googleapis.com")
                link(rel: "preconnect", href: "https://fonts.gstatic.com")
                link(rel: "stylesheet", href: "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500;600;700&display=swap")
                title { {page_title} }
                meta(name: "description", content: meta_desc)
                style { @raw(css_min) }
            }
            body {
                @doc_top_bar(site_home, site_back, in_site)
                .doc-shell {
                    aside.doc-sidebar {
                        input#sb-filter.sb-search(type: "search", placeholder: "Filter symbols…", autocomplete: "off")
                        if names.len() > 0 {
                            p.sb-head { "On this page" }
                            ul.sb-list { @raw(sb_syms.finish()) }
                        }
                        if all_mod_names.len() > 1 {
                            p.sb-head { "Modules" }
                            ul.sb-list { @raw(sb_mods.finish()) }
                        }
                    }
                    main.doc-main {
                        .doc-crumb {
                            a(href: back_href) { {back_lbl} }
                            .doc-actions {
                                a(href: raw_href) { "Raw .grace" }
                                if str.len(repo_file_url) > 0 {
                                    a(href: repo_file_url, target: "_blank", rel: "noopener") { "GitHub ↗" }
                                }
                            }
                        }
                        h1.doc-title {
                            {mod_name}
                            span.dot { "." }
                        }
                        .doc-import {
                            code { {import_line} }
                        }
                        if str.len(mod_doc) > 0 {
                            .doc-lead {
                                @raw(web.markdown_to_html(mod_doc))
                            }
                        }
                        if pills_sb.len() > 0 {
                            nav.toc-pills { @raw(pills_sb.finish()) }
                        }
                        @raw(secs_sb.finish())
                        details.doc-src-details {
                            summary {
                                span { {src_summary} }
                                span { "expand ▾" }
                            }
                            @code(src)
                        }
                        if str.len(prev_slug) > 0 || str.len(next_slug) > 0 {
                            nav.doc-pager {
                                if str.len(prev_slug) > 0 {
                                    a(href: prev_href) { {prev_lbl} }
                                } else {
                                    span {}
                                }
                                if str.len(next_slug) > 0 {
                                    a(href: next_href) { {next_lbl} }
                                } else {
                                    span {}
                                }
                            }
                        }
                    }
                }
                footer.colophon {
                    span {
                        "Generated by "
                        code { "grace doc" }
                        " · Grace "
                        {GRACE_VERSION}
                    }
                    a(href: "./index.html") { "All Modules & Search" }
                }
                script { @raw(filter_js) }
            }
        }
    }
}

fn doc_render_index_html(
    doc_title: str, total_items: i64,
    all_mod_names: StrVec, all_slugs: StrVec, all_summaries: StrVec, all_counts: Vec,
    search_json: str, site_home: str, site_back: str, css_min: str
) -> str {
    let in_site = str.len(site_home) > 0
    let page_title = str.concat(doc_title, " · Grace Docs")
    var stats_sb = StringBuilder.with_capacity(96)
    stats_sb.push_i64(all_mod_names.len())
    stats_sb.push_str(" modules · ")
    stats_sb.push_i64(total_items)
    stats_sb.push_str(" documented items · grace ")
    stats_sb.push_str(GRACE_VERSION)
    let stats_str = stats_sb.finish()

    var cards = StringBuilder.with_capacity(all_mod_names.len() * 256)
    var i: i64 = 0
    while i < all_mod_names.len() {
        let mn = all_mod_names.get(i)
        let ms = all_slugs.get(i)
        let sm = all_summaries.get(i)
        let cnt: i64 = all_counts[i]
        let href = str.concat("./", str.concat(ms, ".html"))
        let meta = str.concat(str.from_i64(cnt), " items →")
        let card = html {
            a.mod-card(href: href) {
                div {
                    .mod-card-name { {mn} }
                    if str.len(sm) > 0 {
                        p.mod-card-desc { {sm} }
                    }
                }
                .mod-card-meta { {meta} }
            }
        }
        cards.push_str(card)
        i += 1
    }

    // Inline compact search index so instant search works offline & on file:// too!
    let safe_json = search_json.replace("</", "<\\/")
    var js = StringBuilder.with_capacity(str.len(safe_json) + 1024)
    js.push_str("const IDX=")
    js.push_str(safe_json)
    js.push_str(";const inp=document.getElementById('idx-q'),out=document.getElementById('sr-out'),grid=document.getElementById('mod-grid');const esc=s=>s.replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));if(inp)inp.oninput=()=>{const q=inp.value.trim().toLowerCase();if(!q){out.classList.remove('open');out.innerHTML='';grid.style.display='';return;}const hits=IDX.items.filter(it=>it.name.toLowerCase().includes(q)||it.module.toLowerCase().includes(q)||it.sig.toLowerCase().includes(q)||it.doc.toLowerCase().includes(q)||it.effects.toLowerCase().includes(q)).slice(0,40);grid.style.display='none';out.classList.add('open');out.innerHTML=hits.length?hits.map(it=>'<a class=\"sr-hit\" href=\"./'+esc(it.slug)+'.html#'+esc(it.anchor)+'\"><div class=\"sr-top\"><span class=\"badge b-'+esc(it.kind)+'\">'+esc(it.kind)+'</span><strong>'+esc(it.name)+'</strong><span class=\"sr-mod\">'+esc(it.module)+'</span>'+(it.effects?'<span class=\"badge b-eff\">with '+esc(it.effects)+'</span>':'')+'</div><div class=\"sr-sig\">'+esc(it.sig)+'</div>'+(it.doc?'<div class=\"sr-doc\">'+esc(it.doc)+'</div>':'')+'</a>').join(''):'<p style=\"color:var(--ink-3);font-family:var(--mono)\">No matching symbols.</p>';};")

    html {
        @raw("<!DOCTYPE html>")
        html(lang: "en") {
            head {
                meta(charset: "utf-8")
                meta(name: "viewport", content: "width=device-width,initial-scale=1")
                meta(name: "theme-color", content: "#050505")
                if in_site {
                    link(rel: "icon", type: "image/svg+xml", href: "../favicon.svg")
                }
                link(rel: "preconnect", href: "https://fonts.googleapis.com")
                link(rel: "preconnect", href: "https://fonts.gstatic.com")
                link(rel: "stylesheet", href: "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500;600;700&display=swap")
                title { {page_title} }
                meta(name: "description", content: stats_str)
                style { @raw(css_min) }
            }
            body {
                @doc_top_bar(site_home, site_back, in_site)
                main.idx-wrap {
                    if str.len(site_back) > 0 && !str.eq(site_back, "./index.html") {
                        .doc-crumb {
                            a(href: site_back) { "← Stdlib Overview & Benchmarks" }
                        }
                    }
                    h1.doc-title {
                        {doc_title}
                        span.dot { "." }
                    }
                    p.idx-stats { {stats_str} }
                    input#idx-q.idx-search(type: "search", placeholder: "Search functions, types, effects (e.g. sha256, fs.Read, HttpServer)…", autocomplete: "off")
                    #sr-out.sr-list {}
                    #mod-grid.mod-grid { @raw(cards.finish()) }
                }
                footer.colophon {
                    span {
                        "Generated by "
                        code { "grace doc" }
                        " · Grace "
                        {GRACE_VERSION}
                    }
                    a(href: "./search-index.json") { "search-index.json" }
                }
                script { @raw(js.finish()) }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Markdown Renderer (`--format md`)
// ---------------------------------------------------------------------------
fn doc_md_section(
    heading: str,
    want_kind: str,
    want_kind2: str,
    kinds: StrVec, names: StrVec, sigs: StrVec, docs: StrVec, effs: StrVec,
    lines: Vec, repo_file_url: str
) -> str {
    var count: i64 = 0
    var i: i64 = 0
    while i < kinds.len() {
        let k = kinds.get(i)
        if str.eq(k, want_kind) || (str.len(want_kind2) > 0 && str.eq(k, want_kind2)) { count += 1 }
        i += 1
    }
    if count == 0 { return "" }
    var sb = StringBuilder.with_capacity(count * 160)
    sb.push_str("## ")
    sb.push_str(heading)
    sb.push_str("\n\n")
    i = 0
    while i < kinds.len() {
        let k = kinds.get(i)
        if str.eq(k, want_kind) || (str.len(want_kind2) > 0 && str.eq(k, want_kind2)) {
            sb.push_str("### `")
            sb.push_str(names.get(i))
            sb.push_str("`")
            if str.len(repo_file_url) > 0 {
                let ln: i64 = lines[i]
                sb.push_str(" · [L")
                sb.push_i64(ln)
                sb.push_str("](")
                sb.push_str(repo_file_url)
                sb.push_str("#L")
                sb.push_i64(ln)
                sb.push_str(")")
            }
            sb.push_str("\n\n```grace\n")
            sb.push_str(sigs.get(i))
            sb.push_str("\n```\n\n")
            let ef = effs.get(i)
            if str.len(ef) > 0 {
                sb.push_str("**Effects:** `with ")
                sb.push_str(ef.replace(",", " + "))
                sb.push_str("`\n\n")
            }
            let d = docs.get(i)
            if str.len(d) > 0 {
                sb.push_str(d)
                sb.push_str("\n\n")
            }
        }
        i += 1
    }
    sb.finish()
}

fn doc_render_module_md(
    mod_name: str, slug: str, mod_doc: str,
    kinds: StrVec, names: StrVec, sigs: StrVec, docs: StrVec, effs: StrVec,
    lines: Vec, repo_base: str
) -> str {
    var repo_file_url: str = ""
    if str.len(repo_base) > 0 {
        repo_file_url = str.concat(repo_base, str.concat("/", str.concat(slug, ".grace")))
    }
    var sb = StringBuilder.with_capacity(4096)
    sb.push_str("# `")
    sb.push_str(mod_name)
    sb.push_str("`\n\n```grace\nuse ")
    sb.push_str(mod_name)
    sb.push_str("\n```\n\n")
    if str.len(mod_doc) > 0 {
        sb.push_str(mod_doc)
        sb.push_str("\n\n")
    }
    if str.len(repo_file_url) > 0 {
        sb.push_str("[View source on GitHub ↗](")
        sb.push_str(repo_file_url)
        sb.push_str(")\n\n")
    }
    sb.push_str(doc_md_section("Effects", "effect", "", kinds, names, sigs, docs, effs, lines, repo_file_url))
    sb.push_str(doc_md_section("Traits", "trait", "", kinds, names, sigs, docs, effs, lines, repo_file_url))
    sb.push_str(doc_md_section("Types & Structs", "struct", "type", kinds, names, sigs, docs, effs, lines, repo_file_url))
    sb.push_str(doc_md_section("Enums", "enum", "", kinds, names, sigs, docs, effs, lines, repo_file_url))
    sb.push_str(doc_md_section("Constants", "const", "static", kinds, names, sigs, docs, effs, lines, repo_file_url))
    sb.push_str(doc_md_section("Functions", "fn", "", kinds, names, sigs, docs, effs, lines, repo_file_url))
    sb.push_str(doc_md_section("Methods", "method", "", kinds, names, sigs, docs, effs, lines, repo_file_url))
    sb.finish()
}

pub fn doc_generate_md_dir(
    target_path: str, out_dir: str, prefix: str, title: str, repo_base: str
) -> i64 with fs.Read + fs.Write {
    if !fs.is_dir(target_path) { return 1 }
    if !fs.mkdir_all(out_dir) { return 1 }
    var files = StrVec.new()
    var rels = StrVec.new()
    doc_collect_dir(target_path, false, mut files, mut rels)
    if files.len() == 0 { return 1 }
    let intro = "Zero-dependency standard library embedded directly in the Grace compiler.\n\n"
    if doc_write_md(files, rels, out_dir, prefix, title, repo_base, false, intro) < 0 { return 1 }
    0
}

// Markdown needs neither the HTML search index nor a second parse of each module.
fn doc_write_md(
    files: StrVec, rels: StrVec, out_dir: str, prefix: str, title: str, repo_base: str,
    include_private: bool, intro: str
) -> i64 with fs.Read + fs.Write {
    var total_items: i64 = 0
    var idx_md = StringBuilder.with_capacity(4096)
    idx_md.push_str("# ")
    idx_md.push_str(title)
    idx_md.push_str("\n\n")
    idx_md.push_str(intro)
    idx_md.push_str("| Module | Items | Summary |\n|---|---:|---|\n")
    var mi: i64 = 0
    while mi < files.len() {
        let fp = files.get(mi)
        let rel = rels.get(mi)
        let src = fs.read_text(fp)
        let mname = doc_mod_name_from_rel(rel, prefix)
        let slug = doc_slug_from_rel(rel)
        var kinds = StrVec.with_capacity(16)
        var names = StrVec.with_capacity(16)
        var sigs = StrVec.with_capacity(16)
        var docs = StrVec.with_capacity(16)
        var effs = StrVec.with_capacity(16)
        var flags = Vec.with_capacity(16)
        var lines = Vec.with_capacity(16)
        let mdoc = doc_extract_items(fp, src, include_private, mut kinds, mut names, mut sigs, mut docs, mut effs, mut flags, mut lines)
        let msum = doc_first_summary(mdoc)
        let md_txt = doc_render_module_md(mname, slug, mdoc, kinds, names, sigs, docs, effs, lines, repo_base)
        if !fs.write_text(fs.path_join(out_dir, str.concat(slug, ".md")), md_txt) { return -1 }
        total_items += names.len()
        idx_md.push_str("| [`")
        idx_md.push_str(mname)
        idx_md.push_str("`](")
        idx_md.push_str(slug)
        idx_md.push_str(".md) | ")
        idx_md.push_i64(names.len())
        idx_md.push_str(" | ")
        idx_md.push_str(msum)
        idx_md.push_str(" |\n")
        mi += 1
    }
    if !fs.write_text(fs.path_join(out_dir, "INDEX.md"), idx_md.finish()) { return -1 }
    total_items
}

// ---------------------------------------------------------------------------
// Public CLI Entry Point (`grace doc [path] [flags]`)
// ---------------------------------------------------------------------------
fn doc_slug_from_rel(rel_path: str) -> str {
    var s = rel_path
    if str.ends_with(s, ".grace") { s = str.slice(s, 0, str.len(s) - 6) }
    s = s.replace("\\", "/")
    s = s.replace("/", "_")
    if str.len(s) == 0 { return "module" }
    s
}

fn doc_mod_name_from_rel(rel_path: str, prefix: str) -> str {
    var s = rel_path
    if str.ends_with(s, ".grace") { s = str.slice(s, 0, str.len(s) - 6) }
    s = s.replace("\\", "/")
    s = s.replace("/", ".")
    if str.len(prefix) > 0 { return str.concat(prefix, s) }
    s
}

fn doc_strip_root(root_dir: str, full_path: str) -> str {
    if (str.ends_with(root_dir, "/") || str.ends_with(root_dir, "\\")) && str.starts_with(full_path, root_dir) {
        return str.slice(full_path, str.len(root_dir), str.len(full_path))
    }
    let pfx1 = str.concat(root_dir, "/")
    if str.starts_with(full_path, pfx1) {
        return str.slice(full_path, str.len(pfx1), str.len(full_path))
    }
    let pfx2 = str.concat(root_dir, "\\")
    if str.starts_with(full_path, pfx2) {
        return str.slice(full_path, str.len(pfx2), str.len(full_path))
    }
    str.concat(full_path, "")
}

pub fn doc_collect_dir(target_path: str, include_private: bool, mut files: StrVec, mut rels: StrVec) with fs.Read {
    // The std directory contains runtime modules and private implementations
    // alongside the public APIs. These filename conventions are local to std.
    // Explicit file requests and --private still allow inspecting them.
    let absolute = fs.abs_path(target_path).replace("\\", "/")
    var end = str.len(absolute)
    while end > 0 && str.byte_at(absolute, end - 1) == 47 { end -= 1 }
    let public_std = !include_private && str.slice(absolute, 0, end).ends_with("/std")
    let walked = fs.walk_dir(target_path)
    for i in 0..walked.len() {
        let fp = walked.get(i)
        if !str.ends_with(fp, ".grace") { continue }
        let rel = doc_strip_root(target_path, fp)
        if public_std && !rel.contains("/") && !rel.contains("\\") {
            if rel.starts_with("rt_") || rel.ends_with("_pure.grace") { continue }
        }
        files.push(fp)
        rels.push(rel)
    }
}

fn doc_print_summary(fmt: str, out_dir: str, nmods: i64, total_items: i64, t0: i64) {
    let dt_tenths = (time.now_ns() - t0) / 100000
    var sum = StringBuilder.with_capacity(128)
    sum.push_str("generated ")
    sum.push_str(fmt)
    sum.push_str(" docs -> ")
    sum.push_str(out_dir)
    sum.push_str(" (")
    sum.push_i64(nmods)
    sum.push_str(" modules, ")
    sum.push_i64(total_items)
    sum.push_str(" items in ")
    sum.push_i64(dt_tenths / 10)
    sum.push_byte(46)
    sum.push_i64(dt_tenths % 10)
    sum.push_str("ms)")
    println(sum.finish())
}

/// Prints the `grace doc` option list shared by `grace --help` and `grace doc --help`.
pub fn doc_print_options() {
    println("    -o <dir>                 Output directory (default: docs)")
    println("    --format <html|md|json>  Output format (default: html)")
    println("    --title <title>          Package or site title")
    println("    --prefix <mod.>          Module name prefix (e.g. `std.`)")
    println("    --repo <url>             Source repository blob URL base")
    println("    --private                Include private items")
    println("    --serve [--port N]       Serve generated HTML docs locally")
}

pub fn cmd_doc(argc: i64) -> i64 with fs.Read + fs.Write + net.Listen {
    let t0 = time.now_ns()
    var target_path: str = ""
    var out_dir: str = "docs"
    var fmt: str = "html"
    var title: str = ""
    var prefix: str = ""
    var repo_base: str = ""
    var site_home: str = ""
    var site_back: str = ""
    var include_private = false
    var serve_after = false
    var port: i64 = 4000

    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--help") || str.eq(a, "-h") {
            println("usage: grace doc [path] [flags]")
            println("")
            println("Generate API docs from `//!` & `///` comments (HTML/MD/JSON).")
            println("The path defaults to `src`, then `std`, then the current directory.")
            println("")
            doc_print_options()
            println("    --help, -h               Print this help")
            return 0
        } else if str.eq(a, "-o") || str.eq(a, "--out") || str.eq(a, "--output") {
            if i + 1 < argc { i += 1; out_dir = sys.arg(i) }
        } else if str.eq(a, "--format") || str.eq(a, "-f") {
            if i + 1 < argc { i += 1; fmt = str.to_lower(sys.arg(i)) }
        } else if str.eq(a, "--title") {
            if i + 1 < argc { i += 1; title = sys.arg(i) }
        } else if str.eq(a, "--prefix") {
            if i + 1 < argc { i += 1; prefix = sys.arg(i) }
        } else if str.eq(a, "--repo") {
            if i + 1 < argc { i += 1; repo_base = sys.arg(i) }
        } else if str.eq(a, "--site-home") {
            if i + 1 < argc { i += 1; site_home = sys.arg(i) }
        } else if str.eq(a, "--site-back") {
            if i + 1 < argc { i += 1; site_back = sys.arg(i) }
        } else if str.eq(a, "--private") {
            include_private = true
        } else if str.eq(a, "--serve") || str.eq(a, "--open") {
            serve_after = true
        } else if str.eq(a, "--port") || str.eq(a, "-p") {
            if i + 1 < argc { i += 1; port = str.parse_i64_or(sys.arg(i), 4000) }
        } else if str.len(target_path) == 0 && !str.starts_with(a, "-") {
            target_path = a
        } else {
            io.eprintln(str.concat("error: unexpected doc argument `", str.concat(a, "` (run `grace doc --help`)")))
            return 1
        }
        i += 1
    }

    if str.len(target_path) == 0 {
        if fs.is_dir("src") { target_path = "src" }
        else if fs.is_dir("std") { target_path = "std" }
        else { target_path = "." }
    }

    var files = StrVec.with_capacity(32)
    var rels = StrVec.with_capacity(32)
    if fs.is_file(target_path) {
        files.push(target_path)
        rels.push(str.concat(fs.path_stem(target_path), ".grace"))
        if str.len(title) == 0 { title = fs.path_stem(target_path) }
    } else if fs.is_dir(target_path) {
        doc_collect_dir(target_path, include_private, mut files, mut rels)
        if str.len(title) == 0 { title = str.concat(target_path, " Documentation") }
    } else {
        io.eprintln(str.concat("error: cannot find `", str.concat(target_path, "`")))
        return 1
    }

    if files.len() == 0 {
        io.eprintln(str.concat("error: no `.grace` files found in `", str.concat(target_path, "`")))
        return 1
    }
    if !str.eq(fmt, "html") && !str.eq(fmt, "md") && !str.eq(fmt, "json") {
        io.eprintln(str.concat("error: unsupported doc format `", str.concat(fmt, "` (expected `html`, `md`, or `json`)")))
        return 1
    }
    if !fs.mkdir_all(out_dir) {
        io.eprintln(str.concat("error: cannot create output directory `", str.concat(out_dir, "`")))
        return 1
    }

    let nmods = files.len()
    if str.eq(fmt, "md") {
        let count = doc_write_md(files, rels, out_dir, prefix, title, repo_base, include_private, "")
        if count < 0 {
            io.eprintln(str.concat("error: cannot write Markdown docs to ", out_dir))
            return 1
        }
        doc_print_summary(fmt, out_dir, nmods, count, t0)
        return 0
    }

    // Pass 1: Extract module summaries, counts, and build search/JSON index
    var mod_names = StrVec.with_capacity(nmods)
    var mod_slugs = StrVec.with_capacity(nmods)
    var mod_sums = StrVec.with_capacity(nmods)
    var mod_counts = Vec.with_capacity(nmods)
    var mod_srcs = StrVec.with_capacity(nmods)

    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("title", title)
    jb.kv_str("grace_version", GRACE_VERSION)
    jb.key("modules")
    jb.begin_arr()

    var items_jb = JsonBuilder.new()
    items_jb.begin_arr()

    var total_items: i64 = 0
    var mi: i64 = 0
    while mi < nmods {
        let fp = files.get(mi)
        let rel = rels.get(mi)
        let src = fs.read_text(fp)
        let mname = doc_mod_name_from_rel(rel, prefix)
        let slug = doc_slug_from_rel(rel)

        var kinds = StrVec.with_capacity(16)
        var names = StrVec.with_capacity(16)
        var sigs = StrVec.with_capacity(16)
        var docs = StrVec.with_capacity(16)
        var effs = StrVec.with_capacity(16)
        var flags = Vec.with_capacity(16)
        var lines = Vec.with_capacity(16)
        let mdoc = doc_extract_items(fp, src, include_private, mut kinds, mut names, mut sigs, mut docs, mut effs, mut flags, mut lines)
        let msum = doc_first_summary(mdoc)

        mod_names.push(mname)
        mod_slugs.push(slug)
        mod_sums.push(msum)
        mod_counts.push(names.len())
        mod_srcs.push(src)
        total_items += names.len()

        jb.begin_obj()
        jb.kv_str("name", mname)
        jb.kv_str("slug", slug)
        jb.kv_str("file", rel)
        jb.kv_str("summary", msum)
        jb.kv_i64("item_count", names.len())
        jb.end_obj()

        var ii: i64 = 0
        while ii < names.len() {
            let k = kinds.get(ii)
            let nm = names.get(ii)
            items_jb.begin_obj()
            items_jb.kv_str("module", mname)
            items_jb.kv_str("slug", slug)
            items_jb.kv_str("kind", k)
            items_jb.kv_str("name", nm)
            items_jb.kv_str("anchor", doc_anchor_id(k, nm))
            items_jb.kv_str("sig", sigs.get(ii))
            items_jb.kv_str("doc", doc_first_summary(docs.get(ii)))
            items_jb.kv_str("effects", effs.get(ii))
            items_jb.kv_i64("line", lines[ii])
            items_jb.end_obj()
            ii += 1
        }
        mi += 1
    }
    jb.end_arr()
    items_jb.end_arr()
    let items_raw = items_jb.finish()
    jb.kv_raw("items", items_raw)
    jb.end_obj()
    let index_json = jb.finish()

    // Pass 2: Emit output files in requested format
    if str.eq(fmt, "json") {
        let dest = fs.path_join(out_dir, "docs.json")
        if !fs.write_text(dest, index_json) {
            io.eprintln(str.concat("error: cannot write ", dest))
            return 1
        }
    } else {
        let css_min = doc_css()
        let _ = fs.write_text(fs.path_join(out_dir, "search-index.json"), index_json)
        let idx_html = doc_render_index_html(title, total_items, mod_names, mod_slugs, mod_sums, mod_counts, index_json, site_home, site_back, css_min)
        if !fs.write_text(fs.path_join(out_dir, "index.html"), idx_html) {
            io.eprintln("error: cannot write docs index.html")
            return 1
        }

        mi = 0
        while mi < nmods {
            let fp = files.get(mi)
            let rel = rels.get(mi)
            let src = mod_srcs.get(mi)
            let mname = mod_names.get(mi)
            let slug = mod_slugs.get(mi)
            var kinds = StrVec.with_capacity(16)
            var names = StrVec.with_capacity(16)
            var sigs = StrVec.with_capacity(16)
            var docs = StrVec.with_capacity(16)
            var effs = StrVec.with_capacity(16)
            var flags = Vec.with_capacity(16)
            var lines = Vec.with_capacity(16)
            let mdoc = doc_extract_items(fp, src, include_private, mut kinds, mut names, mut sigs, mut docs, mut effs, mut flags, mut lines)

            var prev_m: str = ""
            var prev_s: str = ""
            var next_m: str = ""
            var next_s: str = ""
            if mi > 0 { prev_m = mod_names.get(mi - 1); prev_s = mod_slugs.get(mi - 1) }
            if mi + 1 < nmods { next_m = mod_names.get(mi + 1); next_s = mod_slugs.get(mi + 1) }

            let mhtml = doc_render_module_html(
                mname, slug, rel, src, mdoc,
                kinds, names, sigs, docs, effs, flags, lines,
                mod_names, mod_slugs, mod_counts,
                prev_m, prev_s, next_m, next_s,
                repo_base, site_home, site_back, css_min
            )
            let _ = fs.write_text(fs.path_join(out_dir, str.concat(slug, ".html")), mhtml)
            let _ = fs.write_text(fs.path_join(out_dir, str.concat(slug, ".grace")), src)
            mi += 1
        }
    }

    doc_print_summary(fmt, out_dir, nmods, total_items, t0)

    if serve_after && str.eq(fmt, "html") {
        var sm = StringBuilder.with_capacity(64)
        sm.push_str("serving docs ")
        sm.push_str(out_dir)
        sm.push_str(" on http://127.0.0.1:")
        sm.push_i64(port)
        println(sm.finish())
        let _ = http.serve_dir(port, out_dir)
    }
    0
}

// ---------------------------------------------------------------------------
// Signature Quick Reference (`grace api`)
// ---------------------------------------------------------------------------

fn api_strip_std(name: str) -> str {
    if str.starts_with(name, "std.") { return str.slice(name, 4, str.len(name)) }
    str.slice(name, 0, str.len(name))
}

fn api_is_ident_cont(c: i64) -> bool {
    (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 || (c >= 65 && c <= 90) || c >= 128
}

pub fn api_collapse_ws(s: str) -> str {
    let buf = Bytes.from_str(s)
    let n = buf.len()
    var sb = StringBuilder.with_capacity(n + 1)
    var i: i64 = 0
    var started = false
    var pending_ws = false
    var pending_comma = false
    var comma_ws_before = false
    while i < n {
        let b = buf[i]
        if b == 32 || b == 9 || b == 10 || b == 13 {
            if started || pending_comma { pending_ws = true }
            i += 1
            continue
        }
        if b == 47 && i + 1 < n && buf[i + 1] == 47 {
            if started || pending_comma { pending_ws = true }
            i += 2
            while i < n && buf[i] != 10 { i += 1 }
            continue
        }
        if b == 47 && i + 1 < n && buf[i + 1] == 42 {
            if started || pending_comma { pending_ws = true }
            i += 2
            var depth: i64 = 1
            while i < n && depth > 0 {
                if buf[i] == 47 && i + 1 < n && buf[i + 1] == 42 {
                    depth += 1
                    i += 2
                } else if buf[i] == 42 && i + 1 < n && buf[i + 1] == 47 {
                    depth -= 1
                    i += 2
                } else {
                    i += 1
                }
            }
            continue
        }
        if b == 44 {
            if pending_comma {
                if started && comma_ws_before { sb.push_byte(32) }
                sb.push_byte(44)
                started = true
            }
            pending_comma = true
            comma_ws_before = pending_ws
            pending_ws = false
            i += 1
            continue
        }
        if b == 125 {
            if pending_comma {
                let want_ws = pending_ws || comma_ws_before
                pending_comma = false
                comma_ws_before = false
                pending_ws = false
                if started && want_ws { sb.push_byte(32) }
            } else if pending_ws {
                if started { sb.push_byte(32) }
                pending_ws = false
            }
            sb.push_byte(125)
            started = true
            i += 1
            continue
        }
        if pending_comma {
            if started && comma_ws_before { sb.push_byte(32) }
            sb.push_byte(44)
            started = true
            pending_comma = false
            comma_ws_before = false
        }
        if pending_ws {
            if started { sb.push_byte(32) }
            pending_ws = false
        }
        if b == 114 && (i == 0 || !api_is_ident_cont(buf[i - 1])) && i + 1 < n && (buf[i + 1] == 34 || buf[i + 1] == 35) {
            var p = i + 1
            var hashes: i64 = 0
            while p < n && buf[p] == 35 {
                hashes += 1
                p += 1
            }
            if p < n && buf[p] == 34 {
                while i <= p {
                    sb.push_byte(buf[i])
                    i += 1
                }
                while i < n {
                    let c = buf[i]
                    sb.push_byte(c)
                    i += 1
                    if c == 34 {
                        var h: i64 = 0
                        while h < hashes && i + h < n && buf[i + h] == 35 { h += 1 }
                        if h == hashes {
                            var k: i64 = 0
                            while k < hashes {
                                sb.push_byte(35)
                                k += 1
                            }
                            i += hashes
                            break
                        }
                    }
                }
                started = true
                continue
            }
        }
        if b == 34 && i + 2 < n && buf[i + 1] == 34 && buf[i + 2] == 34 {
            sb.push_byte(34)
            sb.push_byte(34)
            sb.push_byte(34)
            i += 3
            while i < n {
                if i + 2 < n && buf[i] == 34 && buf[i + 1] == 34 && buf[i + 2] == 34 {
                    sb.push_byte(34)
                    sb.push_byte(34)
                    sb.push_byte(34)
                    i += 3
                    break
                }
                sb.push_byte(buf[i])
                i += 1
            }
            started = true
            continue
        }
        if b == 34 {
            sb.push_byte(34)
            i += 1
            while i < n {
                let c = buf[i]
                sb.push_byte(c)
                i += 1
                if c == 92 && i < n {
                    sb.push_byte(buf[i])
                    i += 1
                } else if c == 34 {
                    break
                }
            }
            started = true
            continue
        }
        if b == 39 {
            sb.push_byte(39)
            i += 1
            while i < n {
                let c = buf[i]
                sb.push_byte(c)
                i += 1
                if c == 92 && i < n {
                    sb.push_byte(buf[i])
                    i += 1
                } else if c == 39 {
                    break
                }
            }
            started = true
            continue
        }
        sb.push_byte(b)
        started = true
        i += 1
    }
    if pending_comma {
        if started && comma_ws_before { sb.push_byte(32) }
        sb.push_byte(44)
    }
    sb.finish()
}

fn api_kind_group(kind: str) -> str {
    if str.eq(kind, "effect") { return "effects" }
    if str.eq(kind, "trait") { return "traits" }
    if str.eq(kind, "struct") { return "structs" }
    if str.eq(kind, "enum") { return "enums" }
    if str.eq(kind, "type") { return "types" }
    if str.eq(kind, "const") || str.eq(kind, "static") { return "constants" }
    if str.eq(kind, "fn") { return "functions" }
    if str.eq(kind, "method") { return "methods" }
    "items"
}

fn api_item_matches(name: str, kind: str, sym: str) -> bool {
    if str.len(sym) == 0 { return true }
    if str.eq(name, sym) { return true }
    if str.starts_with(name, str.concat(sym, ".")) { return true }
    if str.starts_with(name, str.concat("<", str.concat(sym, " as "))) { return true }
    if str.eq(kind, "method") && !sym.contains(".") {
        let parts = str.split(name, ".")
        if parts.len() > 1 && str.eq(parts.get(parts.len() - 1), sym) { return true }
    }
    false
}

fn api_extract(
    src: str, rel: str,
    mut kinds: StrVec, mut names: StrVec, mut sigs: StrVec, mut docs: StrVec
) -> str {
    if g_ast_inited != 0 { diag_clear() }
    var effs = StrVec.with_capacity(32)
    var flags = Vec.with_capacity(32)
    var lines = Vec.with_capacity(32)
    doc_extract_items(rel, src, false, mut kinds, mut names, mut sigs, mut docs, mut effs, mut flags, mut lines)
}

fn api_print_item(sig: str, doc: str, show_docs: bool) {
    let line = api_collapse_ws(sig)
    if show_docs {
        let summary = doc_first_summary(doc)
        if str.len(summary) > 0 {
            println(str.concat(line, str.concat("  — ", summary)))
            return
        }
    }
    println(line)
}

fn api_print_group(
    kinds: StrVec, names: StrVec, sigs: StrVec, docs: StrVec,
    label: str, sym: str, show_docs: bool
) -> i64 {
    var count: i64 = 0
    var i: i64 = 0
    while i < kinds.len() {
        if str.eq(api_kind_group(kinds.get(i)), label) && api_item_matches(names.get(i), kinds.get(i), sym) { count += 1 }
        i += 1
    }
    if count == 0 { return 0 }
    println("")
    println(str.concat("## ", label))
    i = 0
    while i < kinds.len() {
        if str.eq(api_kind_group(kinds.get(i)), label) && api_item_matches(names.get(i), kinds.get(i), sym) {
            api_print_item(sigs.get(i), docs.get(i), show_docs)
        }
        i += 1
    }
    count
}

fn api_print_methods(
    kinds: StrVec, names: StrVec, sigs: StrVec, docs: StrVec,
    sym: str, show_docs: bool
) -> i64 {
    var count: i64 = 0
    var i: i64 = 0
    while i < kinds.len() {
        if str.eq(kinds.get(i), "method") && api_item_matches(names.get(i), "method", sym) { count += 1 }
        i += 1
    }
    if count == 0 { return 0 }
    println("")
    println("## methods")
    var seen = StrVec.with_capacity(8)
    i = 0
    while i < kinds.len() {
        if str.eq(kinds.get(i), "method") && api_item_matches(names.get(i), "method", sym) {
            let parts = str.split(names.get(i), ".")
            let ty = parts.get(0)
            var is_seen = false
            var s: i64 = 0
            while s < seen.len() {
                if str.eq(seen.get(s), ty) { is_seen = true; break }
                s += 1
            }
            if !is_seen {
                seen.push(ty)
                println(str.concat("### ", ty))
                let pfx = str.concat(ty, ".")
                var j: i64 = 0
                while j < kinds.len() {
                    if str.eq(kinds.get(j), "method") && api_item_matches(names.get(j), "method", sym) && str.starts_with(names.get(j), pfx) {
                        api_print_item(sigs.get(j), docs.get(j), show_docs)
                    }
                    j += 1
                }
            }
        }
        i += 1
    }
    count
}

fn api_print_items(
    kinds: StrVec, names: StrVec, sigs: StrVec, docs: StrVec,
    sym: str, show_docs: bool
) -> i64 {
    var printed: i64 = api_print_group(kinds, names, sigs, docs, "effects", sym, show_docs)
    printed += api_print_group(kinds, names, sigs, docs, "traits", sym, show_docs)
    printed += api_print_group(kinds, names, sigs, docs, "structs", sym, show_docs)
    printed += api_print_group(kinds, names, sigs, docs, "enums", sym, show_docs)
    printed += api_print_group(kinds, names, sigs, docs, "types", sym, show_docs)
    printed += api_print_group(kinds, names, sigs, docs, "constants", sym, show_docs)
    printed += api_print_group(kinds, names, sigs, docs, "functions", sym, show_docs)
    printed += api_print_methods(kinds, names, sigs, docs, sym, show_docs)
    printed
}

fn api_has_empty_segment(parts: StrVec) -> bool {
    if parts.len() == 0 { return true }
    var i: i64 = 0
    while i < parts.len() {
        if str.len(parts.get(i)) == 0 { return true }
        i += 1
    }
    false
}

fn api_print_module(src: str, path_label: str, display: str, sym: str, show_docs: bool, need_sep: bool) -> i64 {
    var kinds = StrVec.with_capacity(32)
    var names = StrVec.with_capacity(32)
    var sigs = StrVec.with_capacity(32)
    var docs = StrVec.with_capacity(32)
    let mdoc = api_extract(src, path_label, mut kinds, mut names, mut sigs, mut docs)
    if diag_error_count() > 0 {
        let rendered = diag_render_all(src, path_label)
        if str.len(rendered) > 0 {
            io.eprint(rendered)
        } else {
            io.eprintln(str.concat("error: parse error in ", path_label))
        }
        diag_clear()
        return 1
    }
    let summary = doc_first_summary(mdoc)
    var matched: i64 = 0
    var i: i64 = 0
    while i < names.len() {
        if api_item_matches(names.get(i), kinds.get(i), sym) { matched += 1 }
        i += 1
    }
    if matched == 0 {
        if str.len(sym) == 0 {
            io.eprintln(str.concat("error: no public items in ", path_label))
        } else {
            io.eprintln(str.concat("error: no public item `", str.concat(sym, str.concat("` in ", path_label))))
        }
        return 1
    }
    if need_sep { println("") }
    var head = StringBuilder.with_capacity(128)
    head.push_str(display)
    if str.len(summary) > 0 {
        head.push_str(" — ")
        head.push_str(summary)
    }
    println(head.finish())
    var meta = StringBuilder.with_capacity(96)
    meta.push_str(path_label)
    meta.push_str(" · ")
    meta.push_i64(names.len())
    meta.push_str(" public items")
    if matched != names.len() {
        meta.push_str(" · ")
        meta.push_i64(matched)
        meta.push_str(" matching")
    }
    println(meta.finish())
    let printed = api_print_items(kinds, names, sigs, docs, sym, show_docs)
    if printed == 0 { return 1 }
    0
}

fn api_list_modules() -> i64 {
    let all = embedded_std_names()
    var mods = StrVec.with_capacity(all.len())
    var i: i64 = 0
    while i < all.len() {
        let n = all.get(i)
        if !str.starts_with(n, "rt_") && !str.ends_with(n, "_pure") { mods.push(n) }
        i += 1
    }
    sort.sort_str_asc(mut mods)
    println(str.concat(str.from_i64(mods.len()), " standard library modules (run `grace api <module>` for signatures):"))
    println("")
    i = 0
    while i < mods.len() {
        let n = mods.get(i)
        let rel = str.concat("std/", str.concat(n, ".grace"))
        var kinds = StrVec.with_capacity(16)
        var names = StrVec.with_capacity(16)
        var sigs = StrVec.with_capacity(16)
        var docs = StrVec.with_capacity(16)
        let mdoc = api_extract(embedded_std_source(n), rel, mut kinds, mut names, mut sigs, mut docs)
        let summary = doc_first_summary(mdoc)
        var line = str.concat("std.", str.concat(n, str.concat(" (", str.concat(str.from_i64(names.len()), " items)"))))
        if str.len(summary) > 0 {
            line = str.concat(line, str.concat(" — ", summary))
        }
        println(line)
        i += 1
    }
    0
}

pub fn cmd_api(argc: i64) -> i64 with fs.Read {
    var show_docs = false
    var targets = StrVec.with_capacity(4)
    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--help") || str.eq(a, "-h") {
            println("usage: grace api [module | module.symbol | file.grace]... [flags]")
            println("       grace api surface [path] [--out <file>] [--private]")
            println("       grace api diff <old.jsonl|old-path> <new.jsonl|new-path> [--strict]")
            println("")
            println("Print compact public signatures for a standard library module, one symbol, or a Grace file.")
            println("With no arguments, list the public standard library modules.")
            println("")
            println("    --docs, -d               Append the first doc line to each signature")
            println("    --help, -h               Print this help")
            return 0
        } else if str.eq(a, "--docs") || str.eq(a, "-d") {
            show_docs = true
        } else if str.starts_with(a, "-") {
            io.eprintln(str.concat("error: unexpected api argument `", str.concat(a, "` (run `grace api --help`)")))
            return 1
        } else {
            targets.push(a)
        }
        i += 1
    }
    if targets.len() == 0 { return api_list_modules() }
    var rc: i64 = 0
    var printed_any = false
    var t: i64 = 0
    while t < targets.len() {
        let arg = targets.get(t)
        if str.ends_with(arg, ".grace") || arg.contains("/") || arg.contains("\\") {
            if !fs.is_file(arg) {
                io.eprintln(str.concat("error: file not found: ", arg))
                rc = 1
                t += 1
                continue
            }
            let disp = fs.path_stem(arg)
            if api_print_module(fs.read_text(arg), arg, disp, "", show_docs, printed_any) == 0 {
                printed_any = true
            } else {
                rc = 1
            }
            t += 1
            continue
        }
        let parts = str.split(arg, ".")
        var mname = ""
        var sym = ""
        if !api_has_empty_segment(parts) {
            let direct = api_strip_std(arg)
            if embedded_has_std(direct) {
                mname = direct
            } else {
                var p = parts.len() - 1
                while p >= 1 {
                    var pre = StringBuilder.with_capacity(32)
                    var k: i64 = 0
                    while k < p {
                        if k > 0 { pre.push_byte(46) }
                        pre.push_str(parts.get(k))
                        k += 1
                    }
                    let cand = api_strip_std(pre.finish())
                    if embedded_has_std(cand) {
                        var suf = StringBuilder.with_capacity(32)
                        var q: i64 = p
                        while q < parts.len() {
                            if q > p { suf.push_byte(46) }
                            suf.push_str(parts.get(q))
                            q += 1
                        }
                        let sym_cand = suf.finish()
                        if str.len(sym_cand) > 0 {
                            mname = cand
                            sym = sym_cand
                            break
                        }
                    }
                    p -= 1
                }
            }
        }
        if str.len(mname) == 0 {
            io.eprintln(str.concat("error: unknown module `", str.concat(arg, "` (run `grace api` to list standard library modules)")))
            rc = 1
            t += 1
            continue
        }
        let src = embedded_std_source(mname)
        let rel = str.concat("std/", str.concat(mname, ".grace"))
        let disp = str.concat("std.", mname)
        if api_print_module(src, rel, disp, sym, show_docs, printed_any) == 0 {
            printed_any = true
        } else {
            rc = 1
        }
        t += 1
    }
    rc
}
