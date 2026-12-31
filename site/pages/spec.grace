// site/pages/spec.grace — Nested `/spec` Tab Bar Layout & Specification Pane

use std.ui.{Style}
use std.web.{UiNode}
use theme.*
use content.*
use components.*

pub fn build_spec_layout(vw: f64, st: i64) -> UiNode {
    let mobile = vw < 640.0
    let compact = vw < 768.0
    let sticky_top: f64 = if mobile { 60.0 } else { 76.0 }
    let bar_st = if mobile {
        Style.new().w_full().py(10).sticky(sticky_top).z_index(40).bg(c_bg()).border_b(1, c_line()).justify("center").items("center").shrink(0)
    } else {
        Style.new().w_full().h(58).sticky(sticky_top).z_index(40).bg(c_bg()).border_b(1, c_line()).justify("center").items("center").shrink(0)
    }
    let tab_fs: f64 = if mobile { 11.5 } else { 13.0 }
    ui {
        VStack(gap: 0, style: Style.new().grow(1).w_full().bg(c_bg())) {
            HStack(style: bar_st) {
                HStack(gap: if mobile { 12 } else { 24 }, style: Style.new().w_full().max_w(1380).px_clamp(16.0, 4.0, 56.0).justify("between").items("center").wrap()) {
                    HStack(gap: if mobile { 16 } else { 32 }, style: Style.new().items("center").wrap()) {
                        @underline_tab_link("spec-0", if mobile { "DESIGN.MD" } else { "ARCHITECTURE (DESIGN.MD)" }, "/spec",         st == 0, tab_fs)
                        @underline_tab_link("spec-1", if mobile { "GRACE.MD" }  else { "GRAMMAR (GRACE.MD)" },       "/spec/grammar", st == 1, tab_fs)
                        @underline_tab_link("spec-2", if mobile { "STDLIB.MD" } else { "STDLIB (STDLIB.MD)" },       "/spec/stdlib",  st == 2, tab_fs)
                    }
                    if !compact {
                        Text(style: Style.new().mono().font_size(12.5).color(c_ink3())) {
                            "embedded via comptime include_str()"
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

pub fn build_spec_article(st: i64, has_wv: bool, on_wv_msg: fn(str)) -> UiNode {
    let kicker = if st == 0 {
        "ARCHITECTURE & DESIGN (DESIGN.md)"
    } else if st == 1 {
        "FORMAL EBNF GRAMMAR (GRACE.md)"
    } else {
        "BENCHMARKS & OVERVIEW (STDLIB.md)"
    }
    let raw_md = spec_md(st)
    let html_doc = wrap_editorial_html("SPEC", kicker, raw_md, "", "", "", "", 3)
    if has_wv {
        return ui {
            WebView#spec-webview(
                html: html_doc,
                style: Style.new().flex(1).h_full().bg(c_bg()),
                on_message: on_wv_msg
            )
        }
    }
    native_markdown_reader(kicker, raw_md)
}
