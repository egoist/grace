# Guide: Unified `html` & `ui` View DSL and Wasm32 Islands

Grace includes a first-class, compile-time checked view DSL built directly into the parser and compiler. The **exact same syntax** compiles to:

- Zero-overhead coalesced HTML5 strings via `html { ... }` (with pure-static `.rodata` folding and automatic XSS escaping).
- Retained, diffable, target-agnostic `UiNode` widget trees via `ui { ... }` for native/desktop UIs and universal rendering.
- Standalone `< 4 KiB` Wasm32 interactive browser islands with zero Node.js, zero npm/Bun, and zero `wasm-ld`.

## Compile-Time `html { ... }` DSL

Elements support CSS shorthand (`tag#id.class1.class2`, or `.card` defaulting to `div`), named attributes `(href: "/", data-tab: 0)`, dynamic class merging, string/expression children, `if` / `else`, `for` loops, `@raw(...)`, `@code(...)`, and `@component(...)` calls:

```grace
use std.str

fn nav_bar(active: str) -> str {
    html {
        nav.top-nav {
            a.brand(href: "/") { "grace" }
            for label in ["docs", "api", "spec"] {
                let cls = if active == label { "active" } else { "" }
                a.item(href: "/$label", class: cls) { { label } }
            }
        }
    }
}

fn render_page(user: str) -> str {
    html {
        main#page.wrap {
            @nav_bar("docs")
            section.hero {
                // Automatic XSS escaping protects against `<script>` injection
                h1 { "Hello, " { user } }
                br
            }
        }
    }
}

fn main() -> i64 {
    let out = render_page("<Grace>")
    assert out.contains("&lt;Grace&gt;")
    assert out.contains("<a class=\"item active\" href=\"/docs\">docs</a>")
    0
}
```

### Compile-Time Safety & Optimizations

- **Void-element checking**: Writing `br { "text" }` or `img { ... }` fails at compile time with `error[void_html_children]`.
- **Static folding**: Pure-static `html { ... }` subtrees fold into a single `.rodata` C string at compile time (zero allocations at runtime).
- **Dynamic coalescing**: Adjacent literal markup fragments fuse into single bulk writes; dynamic text interpolations (`{ expr }` and `"$var"`) are always HTML-escaped unless wrapped explicitly in `@raw(trusted_html)`.

## Retained Native UI Trees (`ui { ... }` & `UiNode`)

Switch `html` to `ui` to emit a structured `UiNode` tree (imported from [std.web](../std/web.html)) that you can inspect, query by ID, diff across state changes, serialize to JSON, or render to HTML:

```grace
use std.str
use std.web.{UiNode}

fn counter_widget(count: i64, show_hint: bool) -> UiNode {
    ui {
        VStack#counter.card(gap: 12, padding: 16) {
            Text.heading { "Count: $count" }
            if show_hint {
                Text.muted { "Press + to increment" }
            }
            HStack(gap: 8) {
                Button#dec(on_click: "dec") { "-" }
                Button#inc.primary(on_click: "inc") { "+" }
            }
        }
    }
}

fn main() -> i64 {
    let v1 = counter_widget(1, true)
    let v2 = counter_widget(2, true)

    assert v1.tag() == "VStack"
    assert v1.id() == "counter"
    assert v1.prop("gap") == "12"
    assert v1.find_id("inc").text() == "+"
    assert v1.diff_count(v2) == 1
    assert v1.to_json().contains("\"VStack\"")
    0
}
```

## Zero-Toolchain Wasm32 Browser Islands

Embed interactive WebAssembly islands straight inside `html { ... }` using the `island(...)` element:

```grace
fn stage_markup() -> str {
    html {
        island.stage(
            name: "counter",
            wasm: "./islands/counter.wasm",
            trigger: "load",
            props: "0",
        ) {
            button(type: "button", data-on-click: "inc", data-arg: 1) { "+1" }
            canvas(width: 640, height: 240)
        }
    }
}
```

Place island source files in `site/islands/*.grace` and run Grace's built-in static site & Wasm32 builder:

```bash
grace web build site -o site/dist   # Compiles site.grace + all Wasm32 islands (~45ms)
grace web dev site --port 8080      # Local dev server with instant rebuild
grace web --help                    # List every option
```

Grace's pure-Grace Wasm32 binary emitter compiles each island directly into a `.wasm` module of ~1.5–3.5 KiB (about 10 KiB more if it uses `Vec` or builds strings) and ships `web.islands_runtime_js()` (`< 3 KiB`) for hydration — with zero JavaScript build tools. For full-app routing, SSR, and automatic static site generation with progressive WASM hydration (which now powers [grace.egoist.dev](https://grace.egoist.dev/) itself), see the [Native & Web UI (`std.ui`) Guide](./guide-native-ui.html).

## Browser WebView bridge

A browser `<WebView>` is a sandboxed iframe. On served pages with a concrete `http://` or `https://` origin, inline HTML (`webview_load_html`) wraps its bridge script in a private scope, creates a `MessageChannel`, and transfers one port to the parent's concrete origin with a per-load nonce. Startup `window.grace.postMessage` calls are queued on that channel until the parent validates `e.origin === "null"`, `e.source`, nonce, and mounted view state. `window.grace.postMessage` and host commands (`webview_eval_js`, back, forward, reload) travel only on that port; they are never posted to `*` or `"null"`.

The `srcdoc` attribute is not a credential. It remains after the iframe navigates, so the host does not trust it. Leaving the inline document (non-persisted `pagehide`), loading an external URL with `webview_load_url`, or removing/replacing the view during reconciliation permanently closes the channel and discards queued messages. A page kept in the back-forward cache (`persisted: true`) keeps its bridge. Reloading a bound inline view or moving a live keyed inline view during reconciliation creates a fresh generation with a new nonce and a new channel. External URLs do not receive the injected script. When a web build is opened directly as a `file://` page (opaque origin `"null"`), the view still renders, logs a console warning, and disables two-way WebView messaging to avoid wildcard `postMessage` targets.

Guest strings crossing this host fail closed. If allocation returns null or a span without room for the trailing NUL, the host throws and leaves guest memory unchanged. A read whose pointer is outside the Wasm buffer, or whose bytes have no trailing NUL, throws instead of decoding a slice through the last byte.
