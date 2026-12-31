// site/pages/std_docs.grace — Unified Standard Library Reference (Rendered from `grace doc --format md`)

use std.str
use std.ui.{Color, Signal, Style, StrSignal}
use std.web.{UiNode}
use theme.*
use content.*
use components.*

pub fn std_name(idx: i64) -> str {
    str.concat("std.", std_slug(idx))
}

pub fn std_path(idx: i64) -> str {
    if idx < 0 { return "/std" }
    str.concat("/std/", std_slug(idx))
}

pub fn find_std_index(slug: str) -> i64 {
    var clean = slug
    if str.starts_with(clean, "std.") { clean = str.slice(clean, 4, clean.len()) }
    if str.ends_with(clean, ".html") { clean = str.slice(clean, 0, clean.len() - 5) }
    if str.ends_with(clean, ".md") { clean = str.slice(clean, 0, clean.len() - 3) }
    if str.ends_with(clean, ".grace") { clean = str.slice(clean, 0, clean.len() - 6) }
    var i: i64 = 0
    while i < STD_COUNT {
        if str.eq(std_slug(i), clean) { return i }
        i += 1
    }
    -1
}

pub fn std_md(idx: i64) -> str {
    let slug = std_slug(idx)
    if slug == "ann" { return include_str("docs/std/ann.md") }
    if slug == "bigint" { return include_str("docs/std/bigint.md") }
    if slug == "bits" { return include_str("docs/std/bits.md") }
    if slug == "bytes" { return include_str("docs/std/bytes.md") }
    if slug == "cli" { return include_str("docs/std/cli.md") }
    if slug == "collections" { return include_str("docs/std/collections.md") }
    if slug == "collections_ext" { return include_str("docs/std/collections_ext.md") }
    if slug == "compress" { return include_str("docs/std/compress.md") }
    if slug == "crypto" { return include_str("docs/std/crypto.md") }
    if slug == "csv" { return include_str("docs/std/csv.md") }
    if slug == "datetime" { return include_str("docs/std/datetime.md") }
    if slug == "effects" { return include_str("docs/std/effects.md") }
    if slug == "enc" { return include_str("docs/std/enc.md") }
    if slug == "fs" { return include_str("docs/std/fs.md") }
    if slug == "gguf" { return include_str("docs/std/gguf.md") }
    if slug == "h2" { return include_str("docs/std/h2.md") }
    if slug == "hash" { return include_str("docs/std/hash.md") }
    if slug == "hint" { return include_str("docs/std/hint.md") }
    if slug == "http" { return include_str("docs/std/http.md") }
    if slug == "io" { return include_str("docs/std/io.md") }
    if slug == "json" { return include_str("docs/std/json.md") }
    if slug == "log" { return include_str("docs/std/log.md") }
    if slug == "math" { return include_str("docs/std/math.md") }
    if slug == "mem" { return include_str("docs/std/mem.md") }
    if slug == "net" { return include_str("docs/std/net.md") }
    if slug == "postgres" { return include_str("docs/std/postgres.md") }
    if slug == "prelude" { return include_str("docs/std/prelude.md") }
    if slug == "rand" { return include_str("docs/std/rand.md") }
    if slug == "regex" { return include_str("docs/std/regex.md") }
    if slug == "simd" { return include_str("docs/std/simd.md") }
    if slug == "sort" { return include_str("docs/std/sort.md") }
    if slug == "sqlite" { return include_str("docs/std/sqlite.md") }
    if slug == "sse" { return include_str("docs/std/sse.md") }
    if slug == "str" { return include_str("docs/std/str.md") }
    if slug == "sync" { return include_str("docs/std/sync.md") }
    if slug == "sys" { return include_str("docs/std/sys.md") }
    if slug == "test" { return include_str("docs/std/test.md") }
    if slug == "thread" { return include_str("docs/std/thread.md") }
    if slug == "time" { return include_str("docs/std/time.md") }
    if slug == "tls" { return include_str("docs/std/tls.md") }
    if slug == "toml" { return include_str("docs/std/toml.md") }
    if slug == "ui" { return include_str("docs/std/ui.md") }
    if slug == "url" { return include_str("docs/std/url.md") }
    if slug == "uuid" { return include_str("docs/std/uuid.md") }
    if slug == "web" { return include_str("docs/std/web.md") }
    if slug == "ws" { return include_str("docs/std/ws.md") }
    if slug == "yaml" { return include_str("docs/std/yaml.md") }
    ""
}

fn std_sidebar_link(id: str, label: str, href: str, active: bool) -> UiNode {
    let base = Style.new().w_full().pl(12).pr(4).py(5).radius(0).justify("start").cursor_pointer()
    let st = if active {
        base.border_l(2, c_accent())
    } else {
        base.border_l(2, Color.transparent())
            .hover(Style.new().border_l(2, c_line2()))
    }
    let txt_st = if active {
        Style.new().w_full().mono().font_size(13.5).line_height(1.38).bold().color(c_ink())
    } else {
        Style.new().w_full().mono().font_size(13.5).line_height(1.38).color(c_ink2()).hover(Style.new().color(c_ink()))
    }
    ui {
        Link(id: id, href: href, style: st) {
            Text(style: txt_st) { { label } }
        }
    }
}

pub fn build_std_layout(vw: f64, cur: i64, filter_sig: StrSignal, nav_open: Signal) -> UiNode {
    let q = filter_sig.get()
    let lq = str.to_lower(str.trim(q))
    if vw < 860.0 {
        let is_open = nav_open.get_bool()
        let sticky_top: f64 = if vw < 640.0 { 60.0 } else { 76.0 }
        let cur_lbl = if cur < 0 { "Overview" } else { std_name(cur) }
        let mod_cols: i64 = if vw < 520.0 { 2 } else { 3 }
        return ui {
            VStack(gap: 0, style: Style.new().grow(1).w_full().bg(c_bg())) {
                HStack(gap: 0, style: Style.new().w_full().sticky(sticky_top).z_index(40).bg(c_bg()).border_b(1, c_line()).justify("center").shrink(0)) {
                    HStack(gap: 0, style: Style.new().w_full().max_w(1380).px_clamp(16.0, 4.0, 56.0)) {
                        Button#std-menu-btn(
                            style: Style.new().w_full().px(0).py(12).radius(0).bg(Color.transparent()).justify("between").items("center").cursor_pointer(),
                            on_click: || { let _ = nav_open.toggle() }
                        ) {
                            HStack(gap: 10, style: Style.new().flex(1).items("center")) {
                                Box(style: Style.new().w(2).h(14).bg(c_accent()).shrink(0)) {}
                                Text(style: Style.new().mono().font_size(12.5).bold().letter_spacing(0.06).color(c_ink()).truncate()) {
                                    if is_open { "CLOSE STDLIB MODULES" } else { "STDLIB · $cur_lbl" }
                                }
                            }
                            Text(style: Style.new().mono().font_size(15).bold().color(if is_open { c_accent() } else { c_ink2() }).shrink(0).pl(12)) {
                                if is_open { "✕" } else { "☰" }
                            }
                        }
                    }
                }
                if is_open {
                    VStack#std-mobile-drawer(gap: 14, style: Style.new().w_full().px_clamp(16.0, 4.0, 56.0).py(18).bg(c_surface()).border_b(1, c_line()).shrink(0)) {
                        Input#std-filter(
                            value: q,
                            placeholder: "Filter std modules...",
                            style: Style.new().w_full().h(38).px(12).radius(0).mono().font_size(13).bg(c_bg()).color(c_ink()).border(1, c_line2()).focus(Style.new().border_color(c_accent())),
                            on_change: |v| { filter_sig.set(v) }
                        )
                        Text(style: Style.new().mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "STANDARD LIBRARY" }
                        Grid(cols: mod_cols, gap: 4, style: Style.new().w_full()) {
                            @std_sidebar_link("std-m-all", "Overview", "/std", cur < 0)
                            for i in 0..STD_COUNT {
                                let sl = std_slug(i)
                                let nm = std_name(i)
                                if lq.len() == 0 || str.contains(nm, lq) {
                                    @std_sidebar_link("std-m-$sl", nm, std_path(i), cur == i)
                                }
                            }
                        }
                    }
                }
                HStack(gap: 0, style: Style.new().grow(1).w_full().justify("center")) {
                    HStack(gap: 0, style: Style.new().w_full().max_w(1380).px_clamp(16.0, 4.0, 56.0)) {
                        Outlet
                    }
                }
            }
        }
    }
    ui {
        HStack(gap: 0, style: Style.new().grow(1).w_full().bg(c_bg()).justify("center")) {
            HStack(gap: 0, style: Style.new().w_full().max_w(1380).px_clamp(20.0, 4.0, 56.0)) {
                ScrollView#std-sidebar(gap: 14, style: Style.new().w(240).h_full().sticky(76).grow(0).shrink(0).pt(32).pb(48).pr(20).bg(c_bg()).border_r(1, c_line())) {
                    Input#std-filter(
                        value: q,
                        placeholder: "Filter std modules...",
                        style: Style.new().w_full().h(36).px(10).radius(0).mono().font_size(12.5).bg(c_surface()).color(c_ink()).border(1, c_line2()).focus(Style.new().border_color(c_accent())),
                        on_change: |v| { filter_sig.set(v) }
                    )
                    VStack(gap: 2, style: Style.new().w_full()) {
                        Text(style: Style.new().pb(6).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "STANDARD LIBRARY" }
                        @std_sidebar_link("std-all", "Overview", "/std", cur < 0)
                        for i in 0..STD_COUNT {
                            let sl = std_slug(i)
                            let nm = std_name(i)
                            if lq.len() == 0 || str.contains(nm, lq) {
                                @std_sidebar_link("std-$sl", nm, std_path(i), cur == i)
                            }
                        }
                    }
                }

                // Right Content Pane filled by `/std` index or `/std/:mod` route
                Outlet
            }
        }
    }
}

fn rewrite_std_index_links(md: str) -> str {
    var out = md
    var i: i64 = 0
    while i < STD_COUNT {
        let sl = std_slug(i)
        out = str.replace_all(out, str.concat("](", str.concat(sl, ".md)")), str.concat("](/std/", str.concat(sl, ")")))
        i += 1
    }
    out
}

pub fn build_std_index_article(has_wv: bool, on_wv_msg: fn(str)) -> UiNode {
    let raw_md = rewrite_std_index_links(include_str("docs/std/INDEX.md"))
    let html_doc = wrap_editorial_html("STDLIB", "STANDARD LIBRARY · API REFERENCE", raw_md, "", "", std_path(0), std_name(0), 2)
    if has_wv {
        return ui {
            WebView#std-webview(
                html: html_doc,
                style: Style.new().flex(1).h_full().bg(c_bg()),
                on_message: on_wv_msg
            )
        }
    }
    native_markdown_reader("STANDARD LIBRARY", raw_md)
}

pub fn build_std_module_article(idx: i64, has_wv: bool, on_wv_msg: fn(str)) -> UiNode {
    let nm = std_name(idx)
    let raw_md = std_md(idx)
    let prev_href  = if idx > 0 { std_path(idx - 1) } else { "/std" }
    let prev_label = if idx > 0 { std_name(idx - 1) } else { "All Modules" }
    let next_href  = if idx + 1 < STD_COUNT { std_path(idx + 1) } else { "" }
    let next_label = if idx + 1 < STD_COUNT { std_name(idx + 1) } else { "" }
    let html_doc = wrap_editorial_html("STDLIB", str.to_upper(nm), raw_md, prev_href, prev_label, next_href, next_label, 2)
    if has_wv {
        return ui {
            WebView#std-webview(
                html: html_doc,
                style: Style.new().flex(1).h_full().bg(c_bg()),
                on_message: on_wv_msg
            )
        }
    }
    native_markdown_reader(nm, raw_md)
}
