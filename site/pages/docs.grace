// site/pages/docs.grace — Nested `/docs` Sidebar Layout & Editorial Article Pane

use std.ui.{Color, Signal, Style}
use std.web.{UiNode}
use theme.*
use content.*
use components.*

fn sidebar_doc_btn(id: str, label: str, href: str, active: bool, is_external: bool) -> UiNode {
    let base = Style.new().w_full().pl(12).pr(4).py(6).radius(0).justify("start").cursor_pointer()
    let st = if active {
        base.border_l(2, c_accent())
    } else {
        base.border_l(2, Color.transparent())
            .hover(Style.new().border_l(2, c_line2()))
    }
    let txt_st = if active {
        Style.new().w_full().font_size(14).line_height(1.38).bold().color(c_ink())
    } else {
        Style.new().w_full().font_size(14).line_height(1.38).color(c_ink2()).hover(Style.new().color(c_ink()))
    }
    if is_external {
        return ui {
            Link(id: id, href: href, external: true, style: st) {
                Text(style: txt_st) { { label } }
            }
        }
    }
    ui {
        Link(id: id, href: href, style: st) {
            Text(style: txt_st) { { label } }
        }
    }
}

pub fn build_docs_layout(vw: f64, cur: i64, nav_open: Signal) -> UiNode {
    if vw < 860.0 {
        let is_open = nav_open.get_bool()
        let sticky_top: f64 = if vw < 640.0 { 60.0 } else { 76.0 }
        let cur_lbl = doc_label(cur)
        return ui {
            VStack(gap: 0, style: Style.new().grow(1).w_full().bg(c_bg())) {
                HStack(gap: 0, style: Style.new().w_full().sticky(sticky_top).z_index(40).bg(c_bg()).border_b(1, c_line()).justify("center").shrink(0)) {
                    HStack(gap: 0, style: Style.new().w_full().max_w(1380).px_clamp(16.0, 4.0, 56.0)) {
                        Button#docs-menu-btn(
                            style: Style.new().w_full().px(0).py(12).radius(0).bg(Color.transparent()).justify("between").items("center").cursor_pointer(),
                            on_click: || { let _ = nav_open.toggle() }
                        ) {
                            HStack(gap: 10, style: Style.new().flex(1).items("center")) {
                                Box(style: Style.new().w(2).h(14).bg(c_accent()).shrink(0)) {}
                                Text(style: Style.new().mono().font_size(12.5).bold().letter_spacing(0.06).color(c_ink()).truncate()) {
                                    if is_open { "CLOSE DOCUMENTATION MENU" } else { "DOCS · $cur_lbl" }
                                }
                            }
                            Text(style: Style.new().mono().font_size(15).bold().color(if is_open { c_accent() } else { c_ink2() }).shrink(0).pl(12)) {
                                if is_open { "✕" } else { "☰" }
                            }
                        }
                    }
                }
                if is_open {
                    VStack#docs-mobile-drawer(gap: 18, style: Style.new().w_full().px_clamp(16.0, 4.0, 56.0).py(20).bg(c_surface()).border_b(1, c_line()).shrink(0)) {
                        VStack(gap: 2, style: Style.new().w_full()) {
                            Text(style: Style.new().pb(6).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "GETTING STARTED" }
                            for i in 0..2 {
                                let sl = doc_slug(i)
                                @sidebar_doc_btn("doc-m-$sl", doc_label(i), doc_path(i), cur == i, false)
                            }
                        }
                        VStack(gap: 2, style: Style.new().w_full()) {
                            Text(style: Style.new().pb(6).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "CORE FEATURES" }
                            for i in 2..7 {
                                let sl = doc_slug(i)
                                @sidebar_doc_btn("doc-m-$sl", doc_label(i), doc_path(i), cur == i, false)
                            }
                        }
                        VStack(gap: 2, style: Style.new().w_full()) {
                            Text(style: Style.new().pb(6).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "GUIDES" }
                            for i in 7..DOC_COUNT {
                                let sl = doc_slug(i)
                                @sidebar_doc_btn("doc-m-$sl", doc_label(i), doc_path(i), cur == i, false)
                            }
                        }
                        VStack(gap: 2, style: Style.new().w_full()) {
                            Text(style: Style.new().pb(6).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "REFERENCE" }
                            @sidebar_doc_btn("doc-m-ref-std",  "Standard Library", "/std",          false, false)
                            @sidebar_doc_btn("doc-m-ref-spec", "Architecture & Design", "/spec",         false, false)
                            @sidebar_doc_btn("doc-m-ref-grm",  "Formal Spec & Grammar", "/spec/grammar", false, false)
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
                ScrollView#docs-sidebar(gap: 22, style: Style.new().w(240).h_full().sticky(76).grow(0).shrink(0).pt(36).pb(48).pr(20).bg(c_bg()).border_r(1, c_line())) {
                    VStack(gap: 2, style: Style.new().w_full()) {
                        Text(style: Style.new().pb(8).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "GETTING STARTED" }
                        for i in 0..2 {
                            let sl = doc_slug(i)
                            @sidebar_doc_btn("doc-$sl", doc_label(i), doc_path(i), cur == i, false)
                        }
                    }
                    VStack(gap: 2, style: Style.new().w_full()) {
                        Text(style: Style.new().pb(8).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "CORE FEATURES" }
                        for i in 2..7 {
                            let sl = doc_slug(i)
                            @sidebar_doc_btn("doc-$sl", doc_label(i), doc_path(i), cur == i, false)
                        }
                    }
                    VStack(gap: 2, style: Style.new().w_full()) {
                        Text(style: Style.new().pb(8).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "GUIDES" }
                        for i in 7..DOC_COUNT {
                            let sl = doc_slug(i)
                            @sidebar_doc_btn("doc-$sl", doc_label(i), doc_path(i), cur == i, false)
                        }
                    }
                    VStack(gap: 2, style: Style.new().w_full()) {
                        Text(style: Style.new().pb(8).mono().font_size(11.5).bold().letter_spacing(0.10).color(c_ink3())) { "REFERENCE" }
                        @sidebar_doc_btn("doc-ref-std",  "Standard Library",     "/std",          false, false)
                        @sidebar_doc_btn("doc-ref-spec", "Architecture & Design",     "/spec",         false, false)
                        @sidebar_doc_btn("doc-ref-grm",  "Formal Spec & Grammar",     "/spec/grammar", false, false)
                    }
                }

                // Right Content Pane filled by nested `/docs` index or `/docs/:slug` route
                Outlet
            }
        }
    }
}

pub fn build_doc_article(cur: i64, has_wv: bool, on_wv_msg: fn(str)) -> UiNode {
    let kicker = doc_kicker(cur)
    let raw_md = doc_md(cur)
    let prev_href  = if cur > 0 { doc_path(cur - 1) } else { "" }
    let prev_label = if cur > 0 { doc_label(cur - 1) } else { "" }
    let next_href  = if cur + 1 < DOC_COUNT { doc_path(cur + 1) } else { "" }
    let next_label = if cur + 1 < DOC_COUNT { doc_label(cur + 1) } else { "" }
    let html_doc = wrap_editorial_html("DOCS", kicker, raw_md, prev_href, prev_label, next_href, next_label, 2)

    if has_wv {
        return ui {
            WebView#doc-webview(
                html: html_doc,
                style: Style.new().flex(1).h_full().bg(c_bg()),
                on_message: on_wv_msg
            )
        }
    }
    native_markdown_reader(kicker, raw_md)
}
