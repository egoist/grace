// site/content.grace — Embedded Documentation, Specifications & Editorial HTML Wrapper

use std.str
use std.web

pub const DOC_COUNT: i64 = 19

pub fn doc_slug(idx: i64) -> str {
    if idx == 0  { return "index" }
    if idx == 1  { return "tour" }
    if idx == 2  { return "comptime" }
    if idx == 3  { return "ownership" }
    if idx == 4  { return "verification" }
    if idx == 5  { return "effects" }
    if idx == 6  { return "systems" }
    if idx == 7  { return "guide-native-ui" }
    if idx == 8  { return "guide-packages" }
    if idx == 9  { return "guide-data" }
    if idx == 10 { return "guide-cli" }
    if idx == 11 { return "guide-http" }
    if idx == 12 { return "guide-web-ui" }
    if idx == 13 { return "guide-testing" }
    if idx == 14 { return "guide-build" }
    if idx == 15 { return "guide-databases" }
    if idx == 16 { return "guide-ai" }
    if idx == 17 { return "from-rust-zig" }
    "api-stability"
}

pub fn doc_label(idx: i64) -> str {
    if idx == 0  { return "Overview & Install" }
    if idx == 1  { return "Language Tour" }
    if idx == 2  { return "Comptime & Metaprogramming" }
    if idx == 3  { return "Ownership, Borrows & Arenas" }
    if idx == 4  { return "Static Verification & DBM" }
    if idx == 5  { return "Effects & Concurrency" }
    if idx == 6  { return "Tail Calls, Traits & FFI" }
    if idx == 7  { return "Native & Web UI (std.ui)" }
    if idx == 8  { return "Packages & Dependencies" }
    if idx == 9  { return "JSON, TOML, YAML & SIMD" }
    if idx == 10 { return "Building CLI Tools" }
    if idx == 11 { return "HTTP/1.1, JSON & Clients" }
    if idx == 12 { return "HTML / UI DSL & Islands" }
    if idx == 13 { return "Testing, Tooling & Docs" }
    if idx == 14 { return "Builds, Cache & Cross-Compile" }
    if idx == 15 { return "SQLite & PostgreSQL" }
    if idx == 16 { return "AI Coding Guide" }
    if idx == 17 { return "Migrating from Rust & Zig" }
    "API Stability & Deprecation"
}

pub fn doc_kicker(idx: i64) -> str {
    if idx == 0  { return "GETTING STARTED" }
    if idx == 1  { return "LANGUAGE TOUR" }
    if idx == 2  { return "CORE · COMPTIME" }
    if idx == 3  { return "CORE · MEMORY & BORROWS" }
    if idx == 4  { return "CORE · STATIC PROOFS" }
    if idx == 5  { return "CORE · EFFECTS & ASYNC" }
    if idx == 6  { return "CORE · SYSTEMS & WASM" }
    if idx == 7  { return "GUIDE · NATIVE & WEB UI" }
    if idx == 8  { return "GUIDE · PACKAGES" }
    if idx == 9  { return "GUIDE · DATA & SIMD" }
    if idx == 10 { return "GUIDE · CLI TOOLS" }
    if idx == 11 { return "GUIDE · HTTP & JSON" }
    if idx == 12 { return "GUIDE · WEB & UI DSL" }
    if idx == 13 { return "GUIDE · TOOLING & DOCS" }
    if idx == 14 { return "GUIDE · BUILD & CROSS" }
    if idx == 15 { return "GUIDE · DATABASES" }
    if idx == 16 { return "GUIDE · AI CODING" }
    if idx == 17 { return "GUIDE · MIGRATION" }
    "GOVERNANCE · STABILITY"
}

pub fn doc_md(idx: i64) -> str {
    if idx == 0  { return include_str("docs/index.md") }
    if idx == 1  { return include_str("docs/tour.md") }
    if idx == 2  { return include_str("docs/comptime.md") }
    if idx == 3  { return include_str("docs/ownership.md") }
    if idx == 4  { return include_str("docs/verification.md") }
    if idx == 5  { return include_str("docs/effects.md") }
    if idx == 6  { return include_str("docs/systems.md") }
    if idx == 7  { return include_str("docs/guide-native-ui.md") }
    if idx == 8  { return include_str("docs/guide-packages.md") }
    if idx == 9  { return include_str("docs/guide-data.md") }
    if idx == 10 { return include_str("docs/guide-cli.md") }
    if idx == 11 { return include_str("docs/guide-http.md") }
    if idx == 12 { return include_str("docs/guide-web-ui.md") }
    if idx == 13 { return include_str("docs/guide-testing.md") }
    if idx == 14 { return include_str("docs/guide-build.md") }
    if idx == 15 { return include_str("docs/guide-databases.md") }
    if idx == 16 { return include_str("docs/guide-ai.md") }
    if idx == 17 { return include_str("docs/from-rust-zig.md") }
    include_str("docs/api-stability.md")
}

pub fn doc_path(idx: i64) -> str {
    if idx <= 0 { return "/docs" }
    str.concat("/docs/", doc_slug(idx))
}

pub fn find_doc_index(slug: str) -> i64 {
    var i: i64 = 0
    while i < DOC_COUNT {
        if str.eq(doc_slug(i), slug) { return i }
        i += 1
    }
    -1
}

// Public module routes are shared by the API sidebar, prerenderer and sitemap.
pub const STD_COUNT: i64 = 47

pub fn std_slug(idx: i64) -> str {
    if idx == 0  { return "ann" }
    if idx == 1  { return "bigint" }
    if idx == 2  { return "bits" }
    if idx == 3  { return "bytes" }
    if idx == 4  { return "cli" }
    if idx == 5  { return "collections" }
    if idx == 6  { return "collections_ext" }
    if idx == 7  { return "compress" }
    if idx == 8  { return "crypto" }
    if idx == 9  { return "csv" }
    if idx == 10 { return "datetime" }
    if idx == 11 { return "effects" }
    if idx == 12 { return "enc" }
    if idx == 13 { return "fs" }
    if idx == 14 { return "gguf" }
    if idx == 15 { return "h2" }
    if idx == 16 { return "hash" }
    if idx == 17 { return "hint" }
    if idx == 18 { return "http" }
    if idx == 19 { return "io" }
    if idx == 20 { return "json" }
    if idx == 21 { return "log" }
    if idx == 22 { return "math" }
    if idx == 23 { return "mem" }
    if idx == 24 { return "net" }
    if idx == 25 { return "postgres" }
    if idx == 26 { return "prelude" }
    if idx == 27 { return "rand" }
    if idx == 28 { return "regex" }
    if idx == 29 { return "simd" }
    if idx == 30 { return "sort" }
    if idx == 31 { return "sqlite" }
    if idx == 32 { return "sse" }
    if idx == 33 { return "str" }
    if idx == 34 { return "sync" }
    if idx == 35 { return "sys" }
    if idx == 36 { return "test" }
    if idx == 37 { return "thread" }
    if idx == 38 { return "time" }
    if idx == 39 { return "tls" }
    if idx == 40 { return "toml" }
    if idx == 41 { return "ui" }
    if idx == 42 { return "url" }
    if idx == 43 { return "uuid" }
    if idx == 44 { return "web" }
    if idx == 45 { return "ws" }
    if idx == 46 { return "yaml" }
    ""
}

pub fn spec_md(tab: i64) -> str {
    if tab == 0 { return include_str("DESIGN.md") }
    if tab == 1 { return include_str("GRACE.md") }
    include_str("STDLIB.md")
}

fn has_relative_href(html: str) -> bool {
    var pos: i64 = str.find_from(html, "href=\"", 0)
    while pos >= 0 {
        let v = pos + 6
        let c = str.byte_at(html, v)
        // Skip absolute URLs (`http...`), anchor links (`#...`), and root paths (`/...`)
        if c != 47 && c != 35 && !(c == 104 && str.starts_with(str.slice(html, v, v + 4), "http")) {
            return true
        }
        pos = str.find_from(html, "href=\"", v)
    }
    false
}

fn rewrite_editorial_links(html: str) -> str {
    if !has_relative_href(html) { return str.concat(html, "") }
    var out = str.concat(html, "")
    if str.contains(out, "href=\"./std/INDEX.md") { out = str.replace_all(out, "href=\"./std/INDEX.md", "href=\"/std") }
    if str.contains(out, "href=\"../STDLIB.md") { out = str.replace_all(out, "href=\"../STDLIB.md", "href=\"/spec/stdlib") }
    if str.contains(out, "href=\"../GRACE.md") { out = str.replace_all(out, "href=\"../GRACE.md", "href=\"/spec/grammar") }
    if str.contains(out, "href=\"../DESIGN.md") { out = str.replace_all(out, "href=\"../DESIGN.md", "href=\"/spec") }
    if str.contains(out, "href=\"../SECURITY.md") { out = str.replace_all(out, "href=\"../SECURITY.md", "href=\"https://github.com/egoist/grace/blob/master/SECURITY.md") }
    if str.contains(out, "href=\"../CONTRIBUTING.md") { out = str.replace_all(out, "href=\"../CONTRIBUTING.md", "href=\"https://github.com/egoist/grace/blob/master/CONTRIBUTING.md") }
    if str.contains(out, "href=\"../RELEASING.md") { out = str.replace_all(out, "href=\"../RELEASING.md", "href=\"https://github.com/egoist/grace/blob/master/RELEASING.md") }
    if str.contains(out, "href=\"../CHANGELOG.md") { out = str.replace_all(out, "href=\"../CHANGELOG.md", "href=\"https://github.com/egoist/grace/blob/master/CHANGELOG.md") }
    if str.contains(out, "href=\"../bootstrap/") { out = str.replace_all(out, "href=\"../bootstrap/", "href=\"https://github.com/egoist/grace/blob/master/bootstrap/") }
    if str.contains(out, "href=\"../.github/") { out = str.replace_all(out, "href=\"../.github/", "href=\"https://github.com/egoist/grace/blob/master/.github/") }
    if str.contains(out, "href=\"../bench/") { out = str.replace_all(out, "href=\"../bench/", "href=\"https://github.com/egoist/grace/blob/master/bench/") }
    if str.contains(out, "href=\"bench/") { out = str.replace_all(out, "href=\"bench/", "href=\"https://github.com/egoist/grace/blob/master/bench/") }
    if str.contains(out, "href=\"compiler/") { out = str.replace_all(out, "href=\"compiler/", "href=\"https://github.com/egoist/grace/blob/master/compiler/") }
    if str.contains(out, "href=\"std/sqlite.grace") { out = str.replace_all(out, "href=\"std/sqlite.grace", "href=\"/std/sqlite") }
    if str.contains(out, "href=\"std/postgres.grace") { out = str.replace_all(out, "href=\"std/postgres.grace", "href=\"/std/postgres") }
    if str.contains(out, "href=\"../std/index.html\"") { out = str.replace_all(out, "href=\"../std/index.html\"", "href=\"/std\"") }
    if str.contains(out, "href=\"../std/\"") { out = str.replace_all(out, "href=\"../std/\"", "href=\"/std\"") }
    if str.contains(out, "href=\"../std/") { out = str.replace_all(out, "href=\"../std/", "href=\"/std/") }
    if str.contains(out, "href=\"std/\"") { out = str.replace_all(out, "href=\"std/\"", "href=\"/std\"") }
    if str.contains(out, "href=\"std/") { out = str.replace_all(out, "href=\"std/", "href=\"/std/") }
    if str.contains(out, "href=\"../tests/") { out = str.replace_all(out, "href=\"../tests/", "href=\"https://github.com/egoist/grace/blob/master/tests/") }
    if str.contains(out, "href=\"../examples/") { out = str.replace_all(out, "href=\"../examples/", "href=\"https://github.com/egoist/grace/blob/master/examples/") }
    if str.contains(out, "href=\"examples/") { out = str.replace_all(out, "href=\"examples/", "href=\"https://github.com/egoist/grace/blob/master/examples/") }
    if str.contains(out, "href=\"../kampfer.html") { out = str.replace_all(out, "href=\"../kampfer.html", "href=\"/vs-kampfer") }
    if str.contains(out, "href=\"../ichor.html") { out = str.replace_all(out, "href=\"../ichor.html", "href=\"/vs-ichor") }
    if str.contains(out, "href=\"../stdlib.html") { out = str.replace_all(out, "href=\"../stdlib.html", "href=\"/std") }
    if str.contains(out, "href=\"../spec.html") { out = str.replace_all(out, "href=\"../spec.html", "href=\"/spec") }
    if str.contains(out, "href=\"../grammar.html") { out = str.replace_all(out, "href=\"../grammar.html", "href=\"/spec/grammar") }
    if str.contains(out, "href=\"../index.html") { out = str.replace_all(out, "href=\"../index.html", "href=\"/") }
    if str.contains(out, "href=\"./index.html") { out = str.replace_all(out, "href=\"./index.html", "href=\"/docs") }
    if str.contains(out, "href=\"./") || str.contains(out, "href=\"docs/") {
        var i = 0
        while i < DOC_COUNT {
            let sl = doc_slug(i)
            let href = "href=\"" + doc_path(i)
            let p1 = "href=\"./" + sl + ".html"
            if str.contains(out, p1) { out = str.replace_all(out, p1, href) }
            let p2 = "href=\"./" + sl + ".md"
            if str.contains(out, p2) { out = str.replace_all(out, p2, href) }
            let p3 = "href=\"docs/" + sl + ".md"
            if str.contains(out, p3) { out = str.replace_all(out, p3, href) }
            i += 1
        }
    }
    out
}

// Anchor GitHub generates for a heading: punctuation is dropped and every space becomes a dash.
fn github_slug(heading: str) -> str {
    let low = str.to_lower(heading)
    var sb = StringBuilder.with_capacity(low.len() + 1)
    var i: i64 = 0
    while i < low.len() {
        let c = str.byte_at(low, i)
        if c == 32 {
            sb.push_byte(45)
        } else if (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 95 {
            sb.push_byte(c)
        }
        i += 1
    }
    sb.finish()
}

// The Markdown sources link to GitHub's heading anchors; point those links at the IDs
// `web.markdown_to_html` generates.
fn rewrite_heading_anchors(html: str, md: str) -> str {
    var out = str.concat(html, "")
    if !str.contains(html, "href=\"#") { return out }
    let lines = str.lines(md)
    var in_fence = false
    var i: i64 = 0
    while i < lines.len() {
        let tr = str.trim(lines.get(i))
        if str.starts_with(tr, "```") {
            in_fence = !in_fence
        } else if !in_fence && str.starts_with(tr, "#") {
            var level: i64 = 0
            while level < tr.len() && str.byte_at(tr, level) == 35 { level += 1 }
            let h = str.trim(str.slice(tr, level, tr.len()))
            let from = "href=\"#" + github_slug(h) + "\""
            if str.contains(out, from) { out = str.replace_all(out, from, "href=\"#" + web.slugify(h) + "\"") }
        }
        i += 1
    }
    out
}

// Links `##` headings, plus nested `###` headings when `max_level` is 3.
fn build_toc_rail_html(md: str, max_level: i64) -> str {
    let lines = str.lines(md)
    var headings = StrVec.with_capacity(24)
    var in_fence = false
    var i: i64 = 0
    while i < lines.len() {
        let tr = str.trim(lines.get(i))
        if str.starts_with(tr, "```") {
            in_fence = !in_fence
        } else if !in_fence && (str.starts_with(tr, "## ") || (max_level >= 3 && str.starts_with(tr, "### "))) {
            headings.push(tr)
        }
        i += 1
    }
    if headings.len() < 2 { return "" }
    var sb = StringBuilder.with_capacity(1024)
    sb.push_str("<aside class=\"toc-rail\" aria-label=\"On this page\"><div class=\"toc-label\">ON THIS PAGE</div><ul class=\"toc-list\">")
    var j: i64 = 0
    while j < headings.len() {
        let line = headings.get(j)
        let nested = str.starts_with(line, "### ")
        let h = str.trim(str.slice(line, if nested { 4 } else { 3 }, line.len()))
        let slug = web.slugify(h)
        let clean = str.replace_all(h, "`", "")
        sb.push_str(if nested { "<li class=\"toc-h3\"><a href=\"#" } else { "<li><a href=\"#" })
        sb.push_str(slug)
        sb.push_str("\">")
        sb.push_str(clean)
        sb.push_str("</a></li>")
        j += 1
    }
    sb.push_str("</ul></aside>")
    sb.finish()
}

pub fn wrap_editorial_html(
    kicker_prefix: str,
    kicker: str,
    md: str,
    prev_href: str,
    prev_label: str,
    next_href: str,
    next_label: str,
    toc_max_level: i64
) -> str {
    let body_html = rewrite_heading_anchors(rewrite_editorial_links(web.markdown_to_html(md)), md)
    let toc_html = build_toc_rail_html(md, toc_max_level)
    let has_toc = toc_html.len() > 0

    let css = ":root{color-scheme:dark;--bg:#050505;--surface:#0d0d0d;--ink:#f5f3ee;--ink2:#d4d1c9;--ink3:#8c8982;--line:#222;--line2:#3a3a3a;--accent:#ff3b1f;--ok:#00e599;--sans:'Inter','Helvetica Neue','Neue Haas Grotesk',-apple-system,BlinkMacSystemFont,sans-serif;--mono:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,monospace}*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}::selection{background:#ff3b1f;color:#050505}html{scroll-behavior:smooth;background:#050505;color:#f5f3ee;font-size:16px}body{background:#050505;color:#d4d1c9;font-family:var(--sans);font-size:17.5px;line-height:1.65;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}.shell{display:grid;grid-template-columns:minmax(0,1fr) 210px;gap:48px;align-items:start;padding:0 0 0 48px}.shell.no-toc{grid-template-columns:minmax(0,1fr);max-width:960px;margin:0 auto;padding:0 36px}article{max-width:820px;min-width:0;padding:44px 0 96px}.kicker{font-family:var(--mono);font-size:12.5px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--ink3);margin:0 0 16px}.kicker span{color:var(--accent);margin:0 8px}h1,h2,h3,h4{scroll-margin-top:96px}h1{font-family:var(--sans);font-size:clamp(2rem,3.6vw,3.5rem);font-weight:900;letter-spacing:-.045em;line-height:1.04;margin:0 0 28px;color:var(--ink);text-wrap:balance;overflow-wrap:break-word}h2{font-family:var(--sans);font-size:clamp(1.45rem,2.3vw,2.05rem);font-weight:800;letter-spacing:-.035em;line-height:1.15;margin:64px 0 18px;padding-top:32px;border-top:1px solid var(--line);color:var(--ink);overflow-wrap:break-word}h3{font-family:var(--sans);font-size:clamp(1.2rem,1.9vw,1.5rem);font-weight:700;letter-spacing:-.025em;margin:36px 0 12px;color:var(--ink)}h4{font-size:17px;font-weight:700;margin:24px 0 10px;color:var(--ink)}p{color:var(--ink2);margin:14px 0;font-size:17.5px;line-height:1.65}strong{color:var(--ink);font-weight:700}ul,ol{margin:14px 0 22px 24px;color:var(--ink2);font-size:17px;line-height:1.65}li{margin:8px 0}blockquote{border-left:3px solid var(--accent);padding:6px 22px;margin:24px 0;color:var(--ink2)}code{font-family:var(--mono);font-size:.88em;color:var(--ink);background:#141414;padding:2px 6px}h1 code,h2 code,h3 code{background:none;padding:0;color:var(--accent);font-size:.9em}pre{position:relative;background:var(--surface);border-left:3px solid var(--accent);padding:20px 24px;margin:22px 0;overflow-x:auto;font-family:var(--mono);font-size:14.5px;line-height:1.72;color:var(--ink)}pre code{background:none;padding:0;font-size:inherit;color:inherit}.tok-kw{color:#ff3b1f;font-weight:700}.tok-ty{color:#00e599;font-weight:600}.tok-fn{color:#ffffff;font-weight:600}.tok-str{color:#e2d9a8}.tok-num{color:#9ec4ff}.tok-cm{color:#74716b;font-style:italic}.tok-at{color:#d6a8ff}.copy-btn{position:absolute;top:10px;right:10px;padding:4px 10px;border:1px solid var(--line2);background:var(--bg);color:var(--ink3);font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;cursor:pointer;opacity:0;transition:opacity .14s,color .14s,border-color .14s}pre:hover .copy-btn,.copy-btn:focus,.copy-btn.ok{opacity:1}.copy-btn:hover{color:var(--ink);border-color:var(--ink)}.copy-btn.ok{color:var(--ok);border-color:var(--ok)}a{color:var(--ink);text-decoration:none;border-bottom:1.5px solid var(--accent);transition:color .14s}a:hover{color:var(--accent)}hr{border:0;border-top:1px solid var(--line);margin:44px 0}.gr-table-wrap{overflow-x:auto;margin:24px 0}table{width:100%;border-collapse:collapse;font-size:15px;margin:24px 0}th,td{text-align:left;padding:13px 16px 13px 0;border-bottom:1px solid var(--line);vertical-align:top}th{font-family:var(--mono);font-size:12.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--ink3);font-weight:700}.toc-rail{position:sticky;top:96px;padding:44px 0 64px 20px;border-left:1px solid var(--line);max-height:calc(100vh - 112px);overflow-y:auto;scrollbar-width:thin}.toc-label{font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--ink3);margin-bottom:12px}.toc-list{list-style:none;margin:0;padding:0}.toc-list li{margin:2px 0}.toc-list a{display:block;padding:5px 0;font-size:13.5px;line-height:1.4;color:var(--ink3);border-bottom:0}.toc-list a:hover{color:var(--ink)}.toc-list .toc-h3 a{padding:3px 0 3px 14px;font-size:12.5px}.docs-pager{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px;margin-top:64px;padding-top:32px;border-top:1px solid var(--line)}.docs-pager a{display:flex;flex-direction:column;gap:6px;padding:18px 20px;border:1px solid var(--line);background:var(--surface);border-bottom:1px solid var(--line);transition:border-color .15s}.docs-pager a:hover{border-color:var(--accent)}.docs-pager a.next{text-align:right;grid-column:2}.pg-dir{font-family:var(--mono);font-size:11.5px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--ink3)}.pg-title{font-size:16px;font-weight:700;color:var(--ink);letter-spacing:-.02em}.docs-pager a:hover .pg-title{color:var(--accent)}@media(hover:none){.copy-btn{opacity:.85}}@media(max-width:1040px){.shell{grid-template-columns:minmax(0,1fr);padding:0 0 0 32px}.toc-rail{display:none}}@media(max-width:859px){.shell,.shell.no-toc{grid-template-columns:minmax(0,1fr);padding:0}article{padding:24px 0 64px}h1,h2,h3,h4{scroll-margin-top:128px}p,ul,ol{font-size:16px}ul,ol{margin-left:20px}code{word-break:break-word}pre{padding:14px 16px;font-size:13px}pre code{word-break:normal}table{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch;font-size:13.5px}th,td{padding:10px 12px 10px 0}.docs-pager{grid-template-columns:1fr;margin-top:44px}.docs-pager a.next{grid-column:1;text-align:left}}"

    let js = "document.querySelectorAll('pre').forEach(p=>{const c=p.querySelector('code');if(!c)return;const b=document.createElement('button');b.type='button';b.className='copy-btn';b.textContent='copy';b.onclick=()=>{const t=c.textContent||'';if(window.grace)window.grace.postMessage('copy:'+t);if(navigator.clipboard)navigator.clipboard.writeText(t).catch(()=>{});b.textContent='copied';b.classList.add('ok');setTimeout(()=>{b.textContent='copy';b.classList.remove('ok');},1100);};p.appendChild(b);});document.addEventListener('click',e=>{const a=e.target&&e.target.closest?e.target.closest('a'):null;if(!a)return;const h=a.getAttribute('href')||'';if(!h)return;if(e.metaKey||e.ctrlKey||e.shiftKey||e.altKey)return;if(h.startsWith('#')){e.preventDefault();const id=h.slice(1);if(!id){window.scrollTo({top:0,behavior:'smooth'});return;}let t=document.getElementById(id);if(!t){try{t=document.getElementById(decodeURIComponent(id));}catch(_){}}if(t&&t.scrollIntoView)t.scrollIntoView({behavior:'smooth',block:'start'});return;}if(h.startsWith('http://')||h.startsWith('https://')){e.preventDefault();if(window.grace)window.grace.postMessage('open:'+h);return;}e.preventDefault();if(window.grace)window.grace.postMessage('nav:'+h);});"

    var sb = StringBuilder.with_capacity(body_html.len() + 5200)
    sb.push_str("<!DOCTYPE html><html lang=\"en\" data-grace-shadow=\"1\"><head><meta charset=\"utf-8\">")
    sb.push_str("<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\"><link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>")
    sb.push_str("<link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500;600;700&display=swap\">")
    sb.push_str("<style>")
    sb.push_str(css)
    sb.push_str("</style></head><body><div class=\"shell")
    if !has_toc { sb.push_str(" no-toc") }
    sb.push_str("\"><article><div class=\"kicker\">")
    sb.push_str(kicker_prefix)
    sb.push_str("<span>/</span>")
    sb.push_str(kicker)
    sb.push_str("</div>")
    sb.push_str(body_html)
    if prev_href.len() > 0 || next_href.len() > 0 {
        sb.push_str("<nav class=\"docs-pager\" aria-label=\"Page navigation\">")
        if prev_href.len() > 0 {
            sb.push_str("<a class=\"prev\" href=\"")
            sb.push_str(prev_href)
            sb.push_str("\"><span class=\"pg-dir\">← Previous</span><span class=\"pg-title\">")
            sb.push_str(prev_label)
            sb.push_str("</span></a>")
        }
        if next_href.len() > 0 {
            sb.push_str("<a class=\"next\" href=\"")
            sb.push_str(next_href)
            sb.push_str("\"><span class=\"pg-dir\">Next →</span><span class=\"pg-title\">")
            sb.push_str(next_label)
            sb.push_str("</span></a>")
        }
        sb.push_str("</nav>")
    }
    sb.push_str("</article>")
    if has_toc { sb.push_str(toc_html) }
    sb.push_str("</div><script>")
    sb.push_str(js)
    sb.push_str("</script></body></html>")
    sb.finish()
}
