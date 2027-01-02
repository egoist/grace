// tests/std_web_cli_pure_tests.grace — Exhaustive Tests & Differential Verification
// for 100% Pure-Grace `std.web_pure` and `std.cli`.

use std.str
use std.sys
use std.web
use std.web.{Html, UiNode}
use std.web_pure
use std.web_pure.{PureHtml, PureUiNode}
use std.cli
use std.cli.{Cli}
use std.term

// ===========================================================================
// 1. `PureHtml` Builder Tests + Differential Verification vs Legacy `Html`
// ===========================================================================

test "PureHtml builder: tags, attrs, XSS escaping, primitives, raw_len, clear, into_str" {
    var h = PureHtml.with_capacity(64)
    assert h.len() == 0

    h.open_id("section", "main<1>", "card \"hero\"")
    h.elem("h1", "title", "A < B & \"C\" 'D'")
    h.open("p", "")
    h.text("Count: ")
    h.i64(-42)
    h.raw(" | ok=")
    h.bool(true)
    h.raw(" | no=")
    h.bool(false)
    h.close("p")
    h.open_attrs("input", "type=\"text\" disabled")
    h.raw_len("<b>cut</b>IGNORED", 10)
    h.raw_len("nope", 0)
    h.raw_len("nope", -5)
    h.raw_len("ok", 99)
    h.link("nav-link", "/docs?a=1&b=2", "Docs <v1>")
    h.close("section")

    let out = h.finish()
    assert h.len() == str.len(out)
    assert str.contains(out, "<section id=\"main&lt;1&gt;\" class=\"card &quot;hero&quot;\">")
    assert str.contains(out, "<h1 class=\"title\">A &lt; B &amp; &quot;C&quot; &#39;D&#39;</h1>")
    assert str.contains(out, "<p>Count: -42 | ok=true | no=false</p>")
    assert str.contains(out, "<input type=\"text\" disabled><b>cut</b>ok")
    assert str.contains(out, "<a class=\"nav-link\" href=\"/docs?a=1&amp;b=2\">Docs &lt;v1&gt;</a>")
    assert str.ends_with(out, "</section>")

    // Clear and reuse
    h.clear()
    assert h.len() == 0
    h.open("div", "reused")
    h.text("fresh")
    h.close("div")
    let out2 = h.into_str()
    assert str.eq(out2, "<div class=\"reused\">fresh</div>")
}

test "PureHtml builder: code_grace, island, and byte-for-byte parity with legacy Html" {
    var ph = PureHtml.new()
    var lh = Html.new()

    ph.open_id("article", "post-1", "prose")
    lh.open_id("article", "post-1", "prose")

    ph.elem("h2", "hd", "Hello & <World>")
    lh.elem("h2", "hd", "Hello & <World>")

    ph.link("btn", "/go?x=1&y=2", "Click \"here\"")
    lh.link("btn", "/go?x=1&y=2", "Click \"here\"")

    ph.open_attrs("hr", "class=\"sep\"")
    lh.open_attrs("hr", "class=\"sep\"")

    ph.text("n=")
    lh.text("n=")
    ph.i64(12345)
    lh.i64(12345)

    let sample_code = "fn add(a: i64, b: i64) -> i64 { return a + b }"
    ph.code_grace(sample_code)
    lh.code_grace(sample_code)

    ph.island("counter", "/islands/counter.wasm", "", "{\"init\":1}", "<span>0</span>")
    lh.island("counter", "/islands/counter.wasm", "", "{\"init\":1}", "<span>0</span>")

    ph.island("chart", "/islands/chart.wasm", "idle", "", "<canvas></canvas>")
    lh.island("chart", "/islands/chart.wasm", "idle", "", "<canvas></canvas>")

    ph.close("article")
    lh.close("article")

    let p_out = ph.finish()
    let l_out = lh.finish()
    assert str.eq(p_out, l_out)
    assert str.contains(p_out, "<pre class=\"gr-code\"><code>")
    assert str.contains(p_out, "data-trigger=\"visible\"")
    assert str.contains(p_out, "data-props=\"{&quot;init&quot;:1}\"")
    assert str.contains(p_out, "data-trigger=\"idle\"")
}

// ===========================================================================
// 2. `PureUiNode` Retained Tree Tests + Parity with `ui { ... }` (`UiNode`)
// ===========================================================================

fn build_pure_app(count: i64, show_banner: bool) -> PureUiNode {
    var root = PureUiNode.elem("VStack", "root", "window")
    root.set_prop_i64("gap", 16)
    root.set_prop_i64("pad", 24)

    if show_banner {
        var banner = PureUiNode.elem("Text", "banner", "title")
        banner.append_text(str.concat("Count = ", str.from_i64(count)))
        root.append_child(banner)
    }

    var controls = PureUiNode.elem("HStack", "", "controls")
    controls.set_prop_i64("gap", 8)

    var dec = PureUiNode.elem("Button", "dec", "btn")
    dec.set_prop_bool("disabled", count <= 0)
    dec.append_text("-")
    controls.append_child(dec)

    var inc = PureUiNode.elem("Button", "inc", "btn")
    inc.set_prop_bool("primary", true)
    inc.append_text("+")
    controls.append_child(inc)

    root.append_child(controls)
    root
}

fn build_legacy_app(count: i64, show_banner: bool) -> UiNode {
    ui {
        VStack#root.window(gap: 16, pad: 24) {
            if show_banner {
                Text#banner.title { "Count = $count" }
            }
            HStack.controls(gap: 8) {
                Button#dec.btn(disabled: count <= 0) { "-" }
                Button#inc.btn(primary: true) { "+" }
            }
        }
    }
}

test "PureUiNode: full API, props, class merge, fragment flattening, fn/style, diffing" {
    var u0 = build_pure_app(0, true)
    var u1 = build_pure_app(1, true)
    var u2 = build_pure_app(1, false)

    assert str.eq(u0.tag(), "VStack")
    assert str.eq(u0.id(), "root")
    assert str.eq(u0.class(), "window")
    assert str.eq(u0.prop("id"), "root")
    assert str.eq(u0.prop("class"), "window")
    assert str.eq(u0.prop("gap"), "16")
    assert str.eq(u0.prop("pad"), "24")
    assert str.eq(u0.prop("missing"), "")
    assert u0.has_prop("id")
    assert u0.has_prop("class")
    assert u0.has_prop("gap")
    assert !u0.has_prop("missing")
    assert u0.child_count() == 2

    // Query by child index and find_id
    let c0 = u0.child(0)
    assert str.eq(c0.tag(), "Text")
    assert str.eq(c0.id(), "banner")
    assert str.eq(c0.text(), "Count = 0")

    let oob = u0.child(99)
    assert str.eq(oob.tag(), "fragment")
    let neg_c = u0.child(-1)
    assert str.eq(neg_c.tag(), "fragment")

    let dec0 = u0.find_id("dec")
    assert str.eq(dec0.tag(), "Button")
    assert dec0.has_prop("disabled")
    assert str.eq(dec0.prop("disabled"), "true")
    assert str.eq(dec0.text(), "-")

    let dec1 = u1.find_id("dec")
    assert !dec1.has_prop("disabled")

    let inc0 = u0.find_id("inc")
    assert inc0.has_prop("primary")
    assert str.eq(inc0.text(), "+")

    let missing_id = u0.find_id("does-not-exist")
    assert str.eq(missing_id.tag(), "fragment")

    // Full pre-order text collection
    assert str.eq(u0.text(), "Count = 0-+")

    // Structural diffing
    assert u0.diff_count(u0) == 0
    assert u0.diff_count(u1) > 0
    assert u1.diff_count(u2) > 0

    // Byte-for-byte HTML & JSON parity with legacy `ui { ... }`
    let leg0 = build_legacy_app(0, true)
    assert str.eq(u0.to_html(), leg0.to_html())
    assert str.eq(u0.to_json(), leg0.to_json())
    assert str.eq(u0.text(), leg0.text())
    assert u0.child_count() == leg0.child_count()

    // Class merging, id overwrite, prop overwrite, f64, fn props, style, append_bool, fragments
    var box_el = PureUiNode.elem("Box", "b1", "card")
    box_el.set_prop_str("class", "elevated")
    box_el.set_prop_str("class", "") // empty must not erase
    assert str.eq(box_el.class(), "card elevated")

    box_el.set_prop_str("id", "b2")
    assert str.eq(box_el.id(), "b2")

    box_el.set_prop_str("title", "old")
    box_el.set_prop_str("title", "new \"quote\"\nline")
    assert str.eq(box_el.prop("title"), "new \"quote\"\nline")

    box_el.set_prop_f64("opacity", 0.75)
    let op = box_el.prop_f64("opacity", -1.0)
    assert op > 0.74 && op < 0.76
    let miss_f = box_el.prop_f64("nope", 3.5)
    assert miss_f > 3.49 && miss_f < 3.51
    box_el.set_prop_str("bad_num", "not-a-float")
    let bad_f = box_el.prop_f64("bad_num", 9.25)
    assert bad_f > 9.24 && bad_f < 9.26

    box_el.set_prop_fn("on_click", 123456, 1)
    assert box_el.has_fn_prop("on_click")
    assert !box_el.has_fn_prop("on_hover")
    assert box_el.fn_prop_closure("on_click") == 123456
    assert box_el.fn_prop_arity("on_click") == 1
    box_el.set_prop_fn("on_click", 654321, 2)
    assert box_el.fn_prop_closure("on_click") == 654321
    assert box_el.fn_prop_arity("on_click") == 2

    box_el.set_style(98765)
    assert box_el.style() == 98765

    // Nested fragment flattening
    var inner_frag = PureUiNode.fragment()
    inner_frag.append_child(PureUiNode.elem("Span", "s1", ""))
    inner_frag.append_child(PureUiNode.text_node("hello"))
    var outer_frag = PureUiNode.fragment()
    outer_frag.append_child(inner_frag)
    outer_frag.append_i64(-77)
    outer_frag.append_bool(true)
    outer_frag.append_bool(false)
    outer_frag.append_text("") // empty text is no-op
    box_el.append_child(outer_frag)

    assert box_el.child_count() == 5
    assert str.eq(box_el.child(0).tag(), "Span")
    assert str.eq(box_el.child(1).tag(), "#text")
    assert str.eq(box_el.child(1).text(), "hello")
    assert str.eq(box_el.child(2).text(), "-77")
    assert str.eq(box_el.child(3).text(), "true")
    assert str.eq(box_el.child(4).text(), "false")

    let json = box_el.to_json()
    assert str.contains(json, "\"tag\":\"Box\"")
    assert str.contains(json, "\"id\":\"b2\"")
    assert str.contains(json, "\"class\":\"card elevated\"")
    assert str.contains(json, "\\\"quote\\\"\\nline")
    assert str.contains(json, "{\"text\":\"hello\"}")

    let html_s = box_el.to_html()
    assert str.contains(html_s, "<Box id=\"b2\" class=\"card elevated\"")
    assert str.contains(html_s, "title=\"new &quot;quote&quot;\nline\"")
    assert str.contains(html_s, "<Span id=\"s1\"></Span>hello-77truefalse</Box>")

    // Standalone fragment renders children only (no <fragment> wrapper)
    var standalone_frag = PureUiNode.fragment()
    standalone_frag.append_text("<ok>")
    assert str.eq(standalone_frag.to_html(), "&lt;ok&gt;")
}

// ===========================================================================
// 3. `std.web_pure` Top-Level Functions + Differential Verification vs `std.web`
// ===========================================================================

test "web_pure: escape_html, escape_attr, slugify parity" {
    assert str.eq(web_pure.escape_html(""), "")
    assert str.eq(web_pure.escape_html("plain text 123"), "plain text 123")
    let xss = "<script>alert(\"x\" & 'y')</script>"
    assert str.eq(web_pure.escape_html(xss), web.escape_html(xss))
    assert str.eq(web_pure.escape_attr(xss), web.escape_attr(xss))
    assert str.eq(web_pure.escape_html("<script>&\"'"), "&lt;script&gt;&amp;&quot;&#39;")

    assert str.eq(web_pure.slugify("Hello, Grace 2026!"), "hello-grace-2026")
    assert str.eq(web_pure.slugify("Hello, Grace 2026!"), web.slugify("Hello, Grace 2026!"))
    assert str.eq(web_pure.slugify("  ---Leading & Trailing---  "), web.slugify("  ---Leading & Trailing---  "))
    assert str.eq(web_pure.slugify("  ---Leading & Trailing---  "), "leading-trailing")
    assert str.eq(web_pure.slugify("!!!"), "")
    assert str.eq(web_pure.slugify(""), "")
}

test "web_pure: minify_css parity and edge cases" {
    let css1 = "/* Header comment */\nbody {\n  color: #111;\n  margin: 0 auto;\n  content: \"a  /* keep */  b\";\n}\n.a > .b, .c ~ .d {\n  font-family: 'JetBrains Mono', monospace;\n}\n"
    let p1 = web_pure.minify_css(css1)
    let l1 = web.minify_css(css1)
    assert str.eq(p1, l1)
    assert str.contains(p1, "content:\"a  /* keep */  b\"")
    assert str.contains(p1, "margin:0 auto")
    assert !str.contains(p1, "Header comment")

    // Unterminated comment must terminate cleanly
    let css2 = "a { color: red; } /* unterminated"
    let p2 = web_pure.minify_css(css2)
    assert str.eq(p2, "a{color:red;}")
}

test "web_pure: highlight_grace parity and token classes" {
    let src = "// line comment\n/* outer /* nested */ comment */\n@inline\npub fn compute(x: i64, s: str) -> Vec {\n    let msg = \"hi \\\"grace\\\" <ok>\"\n    var n: f64 = 3.14\n    println(msg)\n    x\n}"
    let phl = web_pure.highlight_grace(src)
    let lhl = web.highlight_grace(src)
    assert str.eq(phl, lhl)
    assert str.contains(phl, "<span class=\"tok-cm\">// line comment</span>")
    assert str.contains(phl, "<span class=\"tok-cm\">/* outer /* nested */ comment */</span>")
    assert str.contains(phl, "<span class=\"tok-at\">@inline</span>")
    assert str.contains(phl, "<span class=\"tok-kw\">pub</span>")
    assert str.contains(phl, "<span class=\"tok-kw\">fn</span>")
    assert str.contains(phl, "<span class=\"tok-fn\">compute</span>")
    assert str.contains(phl, "<span class=\"tok-ty\">i64</span>")
    assert str.contains(phl, "<span class=\"tok-ty\">Vec</span>")
    assert str.contains(phl, "<span class=\"tok-str\">&quot;hi \\&quot;grace\\&quot; &lt;ok&gt;&quot;</span>")
    assert str.contains(phl, "<span class=\"tok-num\">3.14</span>")
    assert str.contains(phl, "<span class=\"tok-fn\">println</span>")
}

test "web_pure: markdown_to_html full CommonMark/GFM feature set" {
    let md = "# Hello Grace\n\n## Sub Section!\n\nA paragraph with **bold**, *italic*, `x < 1`, and [Docs](https://grace.dev?a=1&b=2).\n\n- first item\n* second **item**\n\n5. fifth\n6. sixth\n\n> Quoted line one\n> and *two*\n\n---\n\n```grace\nfn main() {\n    println(42)\n}\n```\n\n```html\n<div>raw</div>\n```\n\n| Name | Value |\n| :--- | ---: |\n| `a` | **10** |\n| b | 20 |\n"

    let out = web_pure.markdown_to_html(md)

    // Headings with slugified IDs
    assert str.contains(out, "<h1 id=\"hello-grace\">Hello Grace</h1>\n")
    assert str.contains(out, "<h2 id=\"sub-section\">Sub Section!</h2>\n")
    // Inline formatting & escaping
    assert str.contains(out, "<p>A paragraph with <strong>bold</strong>, <em>italic</em>, <code>x &lt; 1</code>, and <a href=\"https://grace.dev?a=1&amp;b=2\">Docs</a>.</p>\n")
    // Unordered list
    assert str.contains(out, "<ul>\n<li>first item</li>\n<li>second <strong>item</strong></li>\n</ul>\n")
    // Ordered list with start attribute
    assert str.contains(out, "<ol start=\"5\">\n<li>fifth</li>\n<li>sixth</li>\n</ol>\n")
    // Blockquote (well-formed <p> inside <blockquote>)
    assert str.contains(out, "<blockquote><p>Quoted line one and <em>two</em></p></blockquote>\n")
    // Horizontal rule
    assert str.contains(out, "<hr>\n")
    // Grace fenced code block (highlighted)
    assert str.contains(out, "<pre class=\"gr-code\"><code><span class=\"tok-kw\">fn</span> <span class=\"tok-fn\">main</span>()")
    // Non-grace fenced code block (escaped, not highlighted)
    assert str.contains(out, "<pre class=\"gr-code\"><code>&lt;div&gt;raw&lt;/div&gt;</code></pre>\n")
    // GFM pipe table
    assert str.contains(out, "<div class=\"gr-table-wrap\"><table><thead>\n<tr><th>Name</th><th>Value</th></tr>\n</thead><tbody>\n<tr><td><code>a</code></td><td><strong>10</strong></td></tr>\n<tr><td>b</td><td>20</td></tr>\n</tbody></table></div>\n")

    // Also test h5/h6 and CRLF line endings
    let crlf_md = "##### Deep Heading\r\n\r\nLine 1\r\n"
    let crlf_out = web_pure.markdown_to_html(crlf_md)
    assert str.contains(crlf_out, "<h5 id=\"deep-heading\">Deep Heading</h5>\n")
    assert str.contains(crlf_out, "<p>Line 1</p>\n")

    // Parity with legacy std.web on common markdown
    let parity_md = "# Title\n\nHello **world** and `code` with [link](/a).\n\n- one\n- two\n\n| K | V |\n|---|---|\n| x | 1 |\n"
    assert str.eq(web_pure.markdown_to_html(parity_md), web.markdown_to_html(parity_md))
}

test "web_pure: document, island_tag, and islands_runtime_js exact parity" {
    let doc_p = web_pure.document("Grace <App>", "Fast & pure", "body { margin: 0; }", "<main>hi</main>", "<script>1</script>")
    let doc_l = web.document("Grace <App>", "Fast & pure", "body { margin: 0; }", "<main>hi</main>", "<script>1</script>")
    assert str.eq(doc_p, doc_l)
    assert str.contains(doc_p, "<!DOCTYPE html>")
    assert str.contains(doc_p, "<title>Grace &lt;App&gt;</title>")
    assert str.contains(doc_p, "<meta name=\"description\" content=\"Fast &amp; pure\">")
    assert str.contains(doc_p, "<style>body{margin:0;}</style>")
    assert str.contains(doc_p, "<main>hi</main>")
    assert str.contains(doc_p, "<script>1</script>")

    let doc_min_p = web_pure.document("Minimal", "", "", "<p>x</p>", "")
    let doc_min_l = web.document("Minimal", "", "", "<p>x</p>", "")
    assert str.eq(doc_min_p, doc_min_l)
    assert !str.contains(doc_min_p, "<style>")
    assert !str.contains(doc_min_p, "og:title")

    let it_p = web_pure.island_tag("demo", "/demo.wasm", "load", "{\"n\":3}", "<b>3</b>")
    let it_l = web.island_tag("demo", "/demo.wasm", "load", "{\"n\":3}", "<b>3</b>")
    assert str.eq(it_p, it_l)

    // Exact byte-for-byte parity on <grace-island> JS hydration runtime!
    let js_p = web_pure.islands_runtime_js()
    let js_l = web.islands_runtime_js()
    assert str.eq(js_p, js_l)
    assert str.contains(js_p, "grace-island")
    assert str.contains(js_p, "WebAssembly.instantiate")
}

// ===========================================================================
// 4. `Cli` argument parser tests
// ===========================================================================

fn cli_name_after_drop() -> str {
    let cmd = Cli.new("grâce-cli", "2.0.0-β", "  Fast UTF-8 🚀 search  ")
    cmd.name()
}

fn cli_version_after_drop() -> str {
    let cmd = Cli.new("grâce-cli", "2.0.0-β", "  Fast UTF-8 🚀 search  ")
    cmd.version()
}

fn cli_desc_after_drop() -> str {
    let cmd = Cli.new("grâce-cli", "2.0.0-β", "  Fast UTF-8 🚀 search  ")
    cmd.description()
}

fn cli_vtext_after_drop() -> str {
    let cmd = Cli.new("grâce-cli", "2.0.0-β", "  Fast UTF-8 🚀 search  ")
    cmd.version_text()
}

fn cli_empty_vtext_after_drop() -> str {
    let cmd = Cli.new("", "", "")
    cmd.version_text()
}

test "Cli exposes constructor metadata and the help header" {
    var cmd = Cli.new("gg", "0.1.0", "Recursive regex file search")
    assert str.eq(cmd.name(), "gg")
    assert str.eq(cmd.version(), "0.1.0")
    assert str.eq(cmd.description(), "Recursive regex file search")
    assert str.eq(cmd.version_text(), "gg 0.1.0")
    var args = StrVec.new()
    args.push("--version")
    assert cmd.parse_args(args)
    assert str.starts_with(cmd.help_text(), cmd.version_text() + "\n")
    let empty = Cli.new("tool", "dev", "")
    assert str.eq(empty.description(), "")
    assert str.eq(empty.version_text(), "tool dev")
}

test "Cli handles empty name and version combinations cleanly" {
    // Non-empty name, empty version
    let c_name = Cli.new("app", "", "")
    assert str.eq(c_name.name(), "app")
    assert str.eq(c_name.version(), "")
    assert str.eq(c_name.description(), "")
    assert str.eq(c_name.version_text(), "app")
    assert str.starts_with(c_name.help_text(), "app\n\nUSAGE:\n  app [OPTIONS]")
    assert str.starts_with(c_name.help_text(), c_name.version_text() + "\n")

    // Empty name, non-empty version
    let c_ver = Cli.new("", "1.0.0", "")
    assert str.eq(c_ver.name(), "")
    assert str.eq(c_ver.version(), "1.0.0")
    assert str.eq(c_ver.description(), "")
    assert str.eq(c_ver.version_text(), "1.0.0")
    assert str.starts_with(c_ver.help_text(), "1.0.0\n\nUSAGE:\n")
    assert str.starts_with(c_ver.help_text(), c_ver.version_text() + "\n")

    // Both name and version empty (owned empty string, no stray space)
    let c_empty = Cli.new("", "", "")
    assert str.eq(c_empty.name(), "")
    assert str.eq(c_empty.version(), "")
    assert str.eq(c_empty.description(), "")
    assert str.eq(c_empty.version_text(), "")
    assert !c_empty.version_text().contains(" ")
    assert str.starts_with(c_empty.help_text(), "\n\nUSAGE:\n")
    assert str.starts_with(c_empty.help_text(), c_empty.version_text() + "\n")

    // Empty name and version with non-empty description
    let c_desc = Cli.new("", "", "Only description")
    assert str.eq(c_desc.version_text(), "")
    assert str.eq(c_desc.description(), "Only description")
    assert str.starts_with(c_desc.help_text(), "\nOnly description\n\nUSAGE:\n")
    assert str.starts_with(c_desc.help_text(), c_desc.version_text() + "\n")
}

test "Cli metadata: UTF-8, whitespace, chained string methods, and survival after drop" {
    let raw_name = "  grâce tool  "
    let raw_ver = " 1.2.3-β 🚀 "
    let raw_desc = "Line 1 — café\n\tLine 2  "
    let exp_vtext = "  grâce tool    1.2.3-β 🚀 "

    var cmd = Cli.new(raw_name, raw_ver, raw_desc)
    assert str.eq(cmd.name(), raw_name)
    assert str.eq(cmd.version(), raw_ver)
    assert str.eq(cmd.description(), raw_desc)
    assert str.eq(cmd.version_text(), exp_vtext)
    assert str.starts_with(cmd.help_text(), exp_vtext + "\n" + raw_desc + "\n")

    // Whitespace-only name and version are non-empty, so the separator space is included
    let c_ws = Cli.new(" ", " ", " ")
    assert str.eq(c_ws.name(), " ")
    assert str.eq(c_ws.version(), " ")
    assert str.eq(c_ws.description(), " ")
    assert str.eq(c_ws.version_text(), "   ")

    // Chained string methods directly on returned owned metadata
    assert cmd.name().contains("grâce")
    assert str.eq(cmd.name().trim(), "grâce tool")
    assert cmd.version().contains("β 🚀")
    assert cmd.description().contains("café")
    assert cmd.description().lines().len() == 2
    assert cmd.version_text().contains("grâce tool")
    assert cmd.version_text().contains("1.2.3-β")

    // Repeated chained metadata calls + reparses exercise owned-str cleanup and slab stability
    var i: i64 = 0
    while i < 100 {
        var args = StrVec.new()
        args.push("item-" + str.from_i64(i))
        assert cmd.parse_args(args)
        assert cmd.version_text().contains("🚀")
        assert str.eq(cmd.name(), raw_name)
        i += 1
    }

    // Returned metadata strings remain valid after the parser is dropped
    let cn = cli_name_after_drop()
    let cv = cli_version_after_drop()
    let cd = cli_desc_after_drop()
    let ct = cli_vtext_after_drop()
    let ce = cli_empty_vtext_after_drop()
    assert str.eq(cn, "grâce-cli")
    assert str.eq(cv, "2.0.0-β")
    assert str.eq(cd, "  Fast UTF-8 🚀 search  ")
    assert str.eq(ct, "grâce-cli 2.0.0-β")
    assert str.eq(ce, "")
    assert ct.contains("2.0.0-β")
}

test "Cli: flags, options, clusters, --, positionals, subcommand, help_text" {
    var cmd = Cli.new("demo", "0.2.2", "Demo CLI utility")
    cmd.flag("verbose", "v", "Enable verbose logs")
    cmd.flag("json", "j", "Output JSON")
    cmd.flag("dry-run", "", "Simulate without writing")
    cmd.opt("port", "p", "3000", "Listen port")
    cmd.opt("host", "H", "127.0.0.1", "Bind address")

    var args = StrVec.new()
    args.push("serve")
    args.push("-vj")
    args.push("--port=9090")
    args.push("-H")
    args.push("0.0.0.0")
    args.push("--")
    args.push("--literal-file")

    assert cmd.parse_args(args)

    assert str.eq(cmd.subcommand(), "serve")
    assert cmd.has("verbose")
    assert cmd.has("json")
    assert !cmd.has("dry-run")
    assert str.eq(cmd.get("port"), "9090")
    assert cmd.get_i64("port", 0) == 9090
    assert str.eq(cmd.get("host"), "0.0.0.0")
    assert cmd.pos_count() == 2
    assert str.eq(cmd.pos(0), "serve")
    assert str.eq(cmd.pos(1), "--literal-file")
    assert str.eq(cmd.pos(2), "")
    assert str.eq(cmd.pos(-1), "")
    assert !cmd.wants_help()
    assert !cmd.wants_version()

    let help = cmd.help_text()
    assert str.contains(help, "--port <VAL>")
    assert str.contains(help, "[default: 3000]")
    assert str.contains(help, "      --dry-run    Simulate without writing")
}

test "Cli: repeatable options (get_list), get_f64, short attached values, help/version, re-parse" {
    var cmd = Cli.new("builder", "1.0.0", "Pure Grace build tool")
    cmd.flag("verbose", "v", "Verbose")
    cmd.opt("tag", "t", "", "Repeatable tag")
    cmd.opt("scale", "s", "1.5", "Scale factor")
    cmd.opt("port", "p", "8080", "Port")
    cmd.opt("empty-opt", "", "fallback", "Can be set empty")

    // Before parse: defaults apply, get_list is empty
    assert str.eq(cmd.get("port"), "8080")
    assert cmd.get_i64("port", 0) == 8080
    let s0 = cmd.get_f64("scale", 0.0)
    assert s0 > 1.49 && s0 < 1.51
    assert cmd.get_list("tag").len() == 0
    assert cmd.get_list("unknown").len() == 0

    // Parse repeatable options + attached short option + bare '-' positional + empty '=' value
    var a1 = StrVec.new()
    a1.push("--tag")
    a1.push("alpha")
    a1.push("--tag=beta")
    a1.push("-t")
    a1.push("gamma")
    a1.push("-tdelta")
    a1.push("-vp9999")
    a1.push("--scale=-2.25")
    a1.push("--empty-opt=")
    a1.push("-")
    a1.push("--unknown-flag")

    assert cmd.parse_args(a1)
    assert cmd.has("verbose")
    assert cmd.has("tag")
    assert str.eq(cmd.get("tag"), "delta")
    let tags = cmd.get_list("tag")
    assert tags.len() == 4
    assert str.eq(tags.get(0), "alpha")
    assert str.eq(tags.get(1), "beta")
    assert str.eq(tags.get(2), "gamma")
    assert str.eq(tags.get(3), "delta")

    assert cmd.get_i64("port", 0) == 9999
    let sc = cmd.get_f64("scale", 0.0)
    assert sc < -2.24 && sc > -2.26
    assert cmd.has("empty-opt")
    assert str.eq(cmd.get("empty-opt"), "")
    assert cmd.get_i64("empty-opt", 77) == 77
    assert cmd.get_f64("empty-opt", 4.5) > 4.49
    assert cmd.pos_count() == 1
    assert str.eq(cmd.pos(0), "-")

    // Re-parse resets previous state cleanly and detects -h / -V
    var a2 = StrVec.new()
    a2.push("--help")
    a2.push("-V")
    a2.push("--scale=not-a-num")
    assert cmd.parse_args(a2)
    assert cmd.wants_help()
    assert cmd.wants_version()
    assert !cmd.has("verbose")
    assert !cmd.has("tag")
    assert cmd.get_list("tag").len() == 0
    assert str.eq(cmd.get("port"), "8080")
    assert cmd.pos_count() == 0
    let fallback_f = cmd.get_f64("scale", 3.25)
    assert fallback_f > 3.24 && fallback_f < 3.26

    // Process argv parse() via std.sys.argc / std.sys.arg succeeds cleanly
    assert cmd.parse()
}

test "Cli collects strict diagnostics in order and resets on reparse" {
    var cmd = Cli.new("demo", "1", "")
    cmd.flag("verbose", "v", "")
    cmd.opt("port", "p", "", "")
    var bad = StrVec.new()
    bad.push("--unknown")
    bad.push("--other=val")
    bad.push("--=val")
    bad.push("-x")
    bad.push("-vx")
    bad.push("--verbose=1")
    bad.push("-vp")
    assert cmd.parse_args(bad)
    assert str.eq(cmd.errors(), "")
    cmd.strict(true)
    assert !cmd.parse_args(bad)
    let expected = "unknown option: --unknown\nunknown option: --other\nmissing option name before '='\nunknown option: -x\nunknown option: -x\nflag takes no value: --verbose\nmissing value for -p"
    assert str.eq(cmd.errors(), expected)

    var good = StrVec.new()
    good.push("-vhV")
    good.push("--port")
    good.push("-42")
    good.push("--")
    good.push("-x")
    assert cmd.parse_args(good)
    assert cmd.wants_help() && cmd.wants_version() && cmd.has("verbose")
    assert str.eq(cmd.get("port"), "-42")
    assert str.eq(cmd.pos(0), "-x")
    assert str.eq(cmd.errors(), "")

    var missing = StrVec.new()
    missing.push("--port")
    assert !cmd.parse_args(missing)
    assert str.eq(cmd.errors(), "missing value for --port")
    var short = StrVec.new()
    short.push("-p")
    assert !cmd.parse_args(short)
    assert str.eq(cmd.errors(), "missing value for -p")
    cmd.strict(false)
    assert cmd.parse_args(bad)
    assert str.eq(cmd.errors(), "")
}

test "Cli exposes individual diagnostics in argument order" {
    var cmd = Cli.new("demo", "1", "")
    cmd.strict(true)
    assert cmd.error_count() == 0
    assert str.eq(cmd.error(0), "")

    var args = StrVec.new()
    args.push("--bad")
    args.push("-xy")
    assert !cmd.parse_args(args)
    assert cmd.error_count() == 3
    assert str.eq(cmd.error(-1), "")
    assert str.eq(cmd.error(3), "")
    assert str.eq(cmd.error(2), "unknown option: -y")
    assert str.eq(cmd.error(0), "unknown option: --bad")
    assert str.eq(cmd.error(1), "unknown option: -x")

    let first = cmd.error(0)
    var good = StrVec.new()
    good.push("file")
    assert cmd.parse_args(good)
    assert cmd.error_count() == 0
    assert str.eq(cmd.error(0), "")
    assert str.eq(first, "unknown option: --bad")
}

test "strict short clusters prefer registered flags over help and version" {
    var cmd = Cli.new("demo", "1", "")
    cmd.strict(true)
    cmd.flag("hidden", "h", "")
    cmd.flag("verify", "V", "")
    var args = StrVec.new()
    args.push("-hV")
    assert cmd.parse_args(args)
    assert cmd.has("hidden") && cmd.has("verify")
    assert !cmd.wants_help() && !cmd.wants_version()
}

test "strict edge cases: --=, ---, --verbose=, --help=1, --version=, and strict --help/--version" {
    var cmd = Cli.new("demo", "1", "")
    cmd.flag("verbose", "v", "")
    cmd.strict(true)

    var bad = StrVec.new()
    bad.push("--=")
    bad.push("---")
    bad.push("--verbose=")
    bad.push("--help=1")
    bad.push("--version=")
    assert !cmd.parse_args(bad)
    let expected = "missing option name before '='\nunknown option: ---\nflag takes no value: --verbose\nflag takes no value: --help\nflag takes no value: --version"
    assert str.eq(cmd.errors(), expected)
    assert !cmd.wants_help() && !cmd.wants_version()

    // Unregistered --help and --version still work in strict mode
    var hv = StrVec.new()
    hv.push("--help")
    hv.push("--version")
    assert cmd.parse_args(hv)
    assert cmd.wants_help() && cmd.wants_version()
    assert str.eq(cmd.errors(), "")
}

test "strict UTF-8 short flags emit one valid UTF-8 error per codepoint" {
    var cmd = Cli.new("demo", "1", "")
    cmd.flag("verbose", "v", "")
    cmd.strict(true)

    // 2-byte UTF-8 alone
    var a1 = StrVec.new()
    a1.push("-é")
    assert !cmd.parse_args(a1)
    assert str.eq(cmd.errors(), "unknown option: -é")

    // ASCII flag clustered with 2-byte UTF-8
    var a2 = StrVec.new()
    a2.push("-vé")
    assert !cmd.parse_args(a2)
    assert cmd.has("verbose")
    assert str.eq(cmd.errors(), "unknown option: -é")

    // 4-byte UTF-8 emoji + mixed multi-codepoint cluster
    var a3 = StrVec.new()
    a3.push("-🚀")
    a3.push("-é🚀x")
    assert !cmd.parse_args(a3)
    let exp3 = "unknown option: -🚀\nunknown option: -é\nunknown option: -🚀\nunknown option: -x"
    assert str.eq(cmd.errors(), exp3)

    // Lenient mode skips multi-byte short flags without error
    cmd.strict(false)
    assert cmd.parse_args(a2)
    assert cmd.has("verbose")
    assert str.eq(cmd.errors(), "")
}

test "strict custom help/version options work consistently across short and long forms" {
    var cmd = Cli.new("demo", "1", "")
    cmd.opt("help", "h", "", "Help topic")
    cmd.opt("version", "V", "", "Version format")
    cmd.strict(true)

    var a_long = StrVec.new()
    a_long.push("--help")
    a_long.push("topics")
    a_long.push("--version=json")
    assert cmd.parse_args(a_long)
    assert cmd.has("help")
    assert str.eq(cmd.get("help"), "topics")
    assert cmd.has("version")
    assert str.eq(cmd.get("version"), "json")
    assert !cmd.wants_help()
    assert !cmd.wants_version()
    assert str.eq(cmd.errors(), "")

    var a_short = StrVec.new()
    a_short.push("-h")
    a_short.push("topics")
    a_short.push("-V")
    a_short.push("short")
    assert cmd.parse_args(a_short)
    assert cmd.has("help")
    assert str.eq(cmd.get("help"), "topics")
    assert cmd.has("version")
    assert str.eq(cmd.get("version"), "short")
    assert !cmd.wants_help()
    assert !cmd.wants_version()

    var a_eq = StrVec.new()
    a_eq.push("--help=commands")
    assert cmd.parse_args(a_eq)
    assert str.eq(cmd.get("help"), "commands")
    assert !cmd.wants_help()

    var a_miss = StrVec.new()
    a_miss.push("--help")
    assert !cmd.parse_args(a_miss)
    assert str.eq(cmd.errors(), "missing value for --help")
}

test "strict errors().contains(), errors().lines(), and repeated strict-error parse loops" {
    var cmd = Cli.new("demo", "1", "")
    cmd.flag("verbose", "v", "")
    cmd.opt("port", "p", "3000", "")
    cmd.strict(true)

    // Valid parse: empty errors(), contains() false, lines() empty
    var ok = StrVec.new()
    ok.push("-v")
    ok.push("--port=8080")
    assert cmd.parse_args(ok)
    assert !cmd.errors().contains("unknown")
    assert cmd.errors().lines().len() == 0

    // Repeated strict-error parse loop exercising all error paths + method chaining on errors()
    var iter: i64 = 0
    while iter < 200 {
        var bad = StrVec.new()
        bad.push("--bad-" + str.from_i64(iter))
        bad.push("--verbose=1")
        bad.push("-é")
        bad.push("--port")
        assert !cmd.parse_args(bad)
        assert cmd.errors().contains("unknown option: --bad-" + str.from_i64(iter))
        assert cmd.errors().contains("flag takes no value: --verbose")
        assert cmd.errors().contains("unknown option: -é")
        assert cmd.errors().contains("missing value for --port")
        let cl = cmd.errors().lines()
        assert cl.len() == 4
        assert str.eq(cl.get(0), "unknown option: --bad-" + str.from_i64(iter))
        assert str.eq(cl.get(1), "flag takes no value: --verbose")
        assert str.eq(cl.get(2), "unknown option: -é")
        assert str.eq(cl.get(3), "missing value for --port")
        iter += 1
    }

    // Final valid parse clears all accumulated error state
    assert cmd.parse_args(ok)
    assert str.eq(cmd.errors(), "")
}

// ===========================================================================
// 5. `std.cli` ANSI Styling, strip_ansi & Terminal Env Helpers
// ===========================================================================

test "cli: ANSI styling, NO_COLOR/FORCE_COLOR/TERM/COLUMNS, strip_ansi" {
    // Save existing env state
    let had_nc = sys.has_env("NO_COLOR")
    let old_nc = sys.env("NO_COLOR")
    let had_fc = sys.has_env("FORCE_COLOR")
    let old_fc = sys.env("FORCE_COLOR")
    let had_term = sys.has_env("TERM")
    let old_term = sys.env("TERM")
    let had_cols = sys.has_env("COLUMNS")
    let old_cols = sys.env("COLUMNS")

    // 1. FORCE_COLOR=1 enables ANSI SGR styling
    let _ = sys.unset_env("NO_COLOR")
    assert sys.set_env("FORCE_COLOR", "1")
    assert cli.color_enabled()

    let r = cli.red("boom")
    assert str.eq(r, "\x1b[31mboom\x1b[0m")
    assert str.eq(cli.strip_ansi(r), "boom")
    assert str.eq(cli.bold("hi"), "\x1b[1mhi\x1b[0m")
    assert str.eq(cli.dim("lo"), "\x1b[2mlo\x1b[0m")
    assert str.eq(cli.green("ok"), "\x1b[32mok\x1b[0m")
    assert str.eq(cli.yellow("warn"), "\x1b[33mwarn\x1b[0m")
    assert str.eq(cli.blue("info"), "\x1b[34minfo\x1b[0m")
    assert str.eq(cli.magenta("m"), "\x1b[35mm\x1b[0m")
    assert str.eq(cli.cyan("c"), "\x1b[36mc\x1b[0m")
    assert str.eq(cli.gray("g"), "\x1b[90mg\x1b[0m")
    assert str.eq(cli.style("1;4;32", "combo"), "\x1b[1;4;32mcombo\x1b[0m")
    assert str.eq(cli.style("", "plain"), "plain")

    let tc = cli.style("38;2;255;128;0", "fire")
    assert str.eq(tc, "\x1b[38;2;255;128;0mfire\x1b[0m")

    // strip_ansi on CSI, SGR sequences, nested styles, cursor codes, OSC hyperlinks, truncated ESC
    assert str.eq(cli.strip_ansi(tc), "fire")
    let nested = str.concat(cli.bold(cli.red("ERR")), str.concat(": ", cli.style("38;2;10;200;50", "fixed")))
    assert str.eq(cli.strip_ansi(nested), "ERR: fixed")
    assert str.eq(cli.strip_ansi("\x1b[2J\x1b[Hhello\x1b[K"), "hello")
    assert str.eq(cli.strip_ansi("\x1b]8;;https://grace.dev\x07Grace\x1b]8;;\x07"), "Grace")
    assert str.eq(cli.strip_ansi("\x1b]0;Window Title\x1b\\body"), "body")
    assert str.eq(cli.strip_ansi("plain text"), "plain text")
    assert str.eq(cli.strip_ansi("abc\x1b[31"), "abc")

    // 2. NO_COLOR=1 overrides FORCE_COLOR and disables all color emission
    assert sys.set_env("NO_COLOR", "1")
    assert !cli.color_enabled()
    assert str.eq(cli.bold("plain"), "plain")
    assert str.eq(cli.red("plain"), "plain")
    assert str.eq(cli.style("38;2;255;0;0", "plain"), "plain")

    // 3. Changing TERM cannot change whether stdout is a terminal.
    let _ = sys.unset_env("NO_COLOR")
    let _ = sys.unset_env("FORCE_COLOR")
    assert sys.set_env("TERM", "dumb")
    assert cli.is_tty() == term.is_tty_fd(1)

    assert sys.set_env("TERM", "xterm-256color")
    assert cli.is_tty() == term.is_tty_fd(1)

    // 4. COLUMNS-based term_width()
    assert sys.set_env("COLUMNS", "120")
    assert cli.term_width() == 120
    assert sys.set_env("COLUMNS", "not-a-number")
    assert cli.term_width() == 80
    let _ = sys.unset_env("COLUMNS")
    assert cli.term_width() == 80

    // Restore original env state
    if had_nc { let _ = sys.set_env("NO_COLOR", old_nc) } else { let _ = sys.unset_env("NO_COLOR") }
    if had_fc { let _ = sys.set_env("FORCE_COLOR", old_fc) } else { let _ = sys.unset_env("FORCE_COLOR") }
    if had_term { let _ = sys.set_env("TERM", old_term) } else { let _ = sys.unset_env("TERM") }
    if had_cols { let _ = sys.set_env("COLUMNS", old_cols) } else { let _ = sys.unset_env("COLUMNS") }
}

// ===========================================================================
// 6. Stress & Adversarial Edge Cases
// ===========================================================================

fn build_deep_ui(depth: i64) -> PureUiNode {
    if depth <= 0 {
        var leaf = PureUiNode.elem("Leaf", "deep-leaf", "")
        leaf.append_text("core")
        return leaf
    }
    var wrap = PureUiNode.elem("Wrap", "", "")
    let inner = build_deep_ui(depth - 1)
    wrap.append_child(inner)
    wrap
}

test "PureUiNode stress: 200-node tree, 40-level deep nesting, independent child copy, diff symmetry" {
    // 200-node list with dynamic props & text
    var list = PureUiNode.elem("ul", "big-list", "items")
    var i: i64 = 0
    while i < 200 {
        var li = PureUiNode.elem("li", str.concat("item-", str.from_i64(i)), "row")
        li.set_prop_i64("data-idx", i)
        li.append_text("val=")
        li.append_i64(i * 3)
        list.append_child(li)
        i += 1
    }
    assert list.child_count() == 200
    let item199 = list.find_id("item-199")
    assert str.eq(item199.tag(), "li")
    assert str.eq(item199.prop("data-idx"), "199")
    assert str.eq(item199.text(), "val=597")

    // Child copy is independent of parent
    var c5 = list.child(5)
    c5.set_prop_str("data-idx", "mutated")
    assert str.eq(c5.prop("data-idx"), "mutated")
    assert str.eq(list.child(5).prop("data-idx"), "5")

    // 40-level deep nesting
    let deep = build_deep_ui(40)
    assert str.eq(deep.find_id("deep-leaf").text(), "core")
    assert str.eq(deep.text(), "core")
    assert str.contains(deep.to_html(), "<Leaf id=\"deep-leaf\">core</Leaf>")
    assert str.contains(deep.to_json(), "\"id\":\"deep-leaf\"")

    // Empty tag defaults to "div"; empty keys / zero closure are no-ops
    var def_el = PureUiNode.elem("", "", "")
    assert str.eq(def_el.tag(), "div")
    def_el.set_prop_str("", "ignored")
    def_el.set_prop_fn("on_click", 0, 1)
    assert !def_el.has_fn_prop("on_click")

    // Diff symmetry
    var a = PureUiNode.elem("Div", "x", "c1")
    a.set_prop_str("k1", "v1")
    a.append_text("hello")
    var b = PureUiNode.elem("Span", "y", "c2")
    b.set_prop_str("k1", "v2")
    b.set_prop_str("k2", "v3")
    b.append_text("world")
    b.append_text("!")
    let dab = a.diff_count(b)
    let dba = b.diff_count(a)
    assert dab > 0
    assert dab == dba
}

test "web_pure adversarial edge cases: unterminated tokens, markdown boundaries, empty inputs" {
    // Empty inputs
    assert str.eq(web_pure.highlight_grace(""), "")
    assert str.eq(web_pure.markdown_to_html(""), "")
    assert str.eq(web_pure.minify_css(""), "")

    // Unterminated string, backslash at EOF, nested comment, @ non-ident, method on number
    let edge_code = "let a = 42.to_str()\nlet b = 0xFF_01\n@123\n/* nested /* unclosed"
    let hl = web_pure.highlight_grace(edge_code)
    assert str.contains(hl, "<span class=\"tok-num\">42</span>.<span class=\"tok-fn\">to_str</span>()")
    assert str.contains(hl, "<span class=\"tok-num\">0xFF_01</span>")
    assert str.contains(hl, "<span class=\"tok-cm\">/* nested /* unclosed</span>")
    assert str.contains(web_pure.highlight_grace("\"unterminated\\"), "<span class=\"tok-str\">&quot;unterminated\\</span>")

    // Unclosed markdown code fence & inline markers + transitions without blank lines
    let edge_md = "> quote\n- item\n1. ord\n| A | B\n|---|---\n| 1 | |\n```grace\nlet x = 1"
    let html_md = web_pure.markdown_to_html(edge_md)
    assert str.contains(html_md, "<blockquote><p>quote</p></blockquote>\n")
    assert str.contains(html_md, "<ul>\n<li>item</li>\n</ul>\n")
    assert str.contains(html_md, "<ol>\n<li>ord</li>\n</ol>\n")
    assert str.contains(html_md, "<tr><td>1</td><td></td></tr>\n")
    assert str.contains(html_md, "<span class=\"tok-kw\">let</span> x = <span class=\"tok-num\">1</span></code></pre>\n")

    // Unclosed inline syntax falls through safely
    assert str.eq(web_pure.markdown_to_html("`unclosed code"), "<p>`unclosed code</p>\n")
    assert str.eq(web_pure.markdown_to_html("**unclosed bold"), "<p>**unclosed bold</p>\n")
    assert str.eq(web_pure.markdown_to_html("*unclosed em"), "<p>*unclosed em</p>\n")
    assert str.eq(web_pure.markdown_to_html("[unclosed](url"), "<p>[unclosed](url</p>\n")
}

test "Cli stress & edge cases: 200 re-parses, multiple '=', negative values, missing val, private CSI" {
    var cmd = Cli.new("tool", "2.0.0", "")
    cmd.opt("define", "D", "", "Define key=val")
    cmd.opt("offset", "o", "10", "Signed offset")
    cmd.opt("port", "p", "3000", "Port")

    // Empty description omits the description line; subcommand is empty before parsing.
    assert str.starts_with(cmd.help_text(), "tool 2.0.0\n\nUSAGE:")
    assert str.eq(cmd.subcommand(), "")
    assert str.starts_with(Cli.new("tmp", "0.1.0", "ephemeral").help_text(), "tmp 0.1.0\nephemeral\n\nUSAGE:")

    // Multiple '=' signs, negative values, trailing option without value
    var args = StrVec.new()
    args.push("--define=FOO=bar=baz")
    args.push("-DKEY=1=2")
    args.push("--offset")
    args.push("-42")
    args.push("--port")
    assert cmd.parse_args(args)
    let defs = cmd.get_list("define")
    assert defs.len() == 2
    assert str.eq(defs.get(0), "FOO=bar=baz")
    assert str.eq(defs.get(1), "KEY=1=2")
    assert cmd.get_i64("offset", 0) == -42
    assert cmd.has("port")
    assert str.eq(cmd.get("port"), "3000") // missing trailing value keeps default

    // 200 repeated parse_args stress (verifies dyn_slab reset & zero corruption)
    var iter: i64 = 0
    while iter < 200 {
        var a = StrVec.new()
        a.push("--define=k=" + str.from_i64(iter))
        a.push("--offset=" + str.from_i64(-iter))
        a.push("pos-" + str.from_i64(iter))
        assert cmd.parse_args(a)
        assert cmd.get_i64("offset", 999) == -iter
        assert cmd.get_list("define").len() == 1
        assert cmd.pos_count() == 1
        assert str.eq(cmd.pos(0), "pos-" + str.from_i64(iter))
        assert str.eq(cmd.subcommand(), "pos-" + str.from_i64(iter))
        iter += 1
    }

    // strip_ansi extra edge cases: private CSI cursor hide/show, empty, lone ESC
    assert str.eq(cli.strip_ansi(""), "")
    assert str.eq(cli.strip_ansi("\x1b[?25lhidden\x1b[?25h"), "hidden")
    assert str.eq(cli.strip_ansi("tail\x1b"), "tail\x1b")
}
