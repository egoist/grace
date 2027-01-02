# Guide: Native Cross-Platform Desktop UI (`std.ui` + `ui { ... }`)

Grace compiles `ui { ... }` into a retained tree shared by desktop, browser and headless applications. The layout, event dispatch, router and reactive runtime are written in Grace.

- **Linux** uses GTK 4, Cairo and Pango for drawing, with native editors and optional WebKitGTK 6.0 views. Grace loads the desktop libraries dynamically, so building the program requires no GTK development headers.
- **macOS** uses AppKit, Core Graphics and optional `WKWebView` controls through the Objective-C runtime. The Grace host loads the frameworks dynamically.
- **Web** builds with `--target web`. Grace emits WebAssembly and packages a JavaScript host for the DOM, browser history and events. The same view can supply prerendered HTML, live server-rendered pages or a single-file HTML bundle.
- **Headless** runs layout, event simulation, animation stepping and JSON inspection without opening a display. Use `win.mount_headless()` or `app.run_frames(...)` for deterministic tests. Each headless app has its own clipboard.

Desktop `std.ui` currently supports Linux and macOS. The compiler rejects Windows desktop UI builds.

## Quick Start

```grace
use std.ui.{App, Signal, StrSignal, Color, Style}
use std.web.{UiNode}

fn main() -> i64 {
    let count = Signal.new(0)
    let name  = StrSignal.new("Grace")

    let app = App.new("Counter")
    let win = app.window("Grace Counter", 640, 420)

    let root = Style.new().fill().p(32).center().bg(Color.hex(0x09090b)).color(Color.hex(0xf4f4f5))
    let btn  = Style.new().px(16).py(8).radius(10).bg(Color.hex(0x27272a)).hover(Style.new().bg(Color.hex(0x3f3f46)))
    let pri  = btn.bg(Color.hex(0x4f46e5)).color(Color.white()).hover(Style.new().bg(Color.hex(0x6366f1)))

    win.render(|| {
        let c = count.get()
        let nm = name.get()
        ui {
            VStack(gap: 20, style: root) {
                Text(style: Style.new().font_size(30).bold()) { "Hello, $nm! ($c)" }
                Input(
                    value: nm,
                    placeholder: "Your name...",
                    style: Style.new().w(260).radius(10).bg(Color.hex(0x18181b)).border(1, Color.hex(0x3f3f46)),
                    on_change: |v| { name.set(v) }
                )
                HStack(gap: 12) {
                    Button(style: btn, on_click: || { let _ = count.add(-1) }) { "-" }
                    Button(style: pri, on_click: || { let _ = count.add(1) }) { "+" }
                }
            }
        }
    })

    app.run()
}
```

Run these commands from the repository root to build the desktop and browser versions.

```bash
# Native desktop (Linux GDK 4 / GTK 4 or macOS AppKit)
grace run examples/native_ui_studio.grace
grace build examples/native_ui_studio.grace --release -o grace-studio

# Web browser (WebAssembly + SSR/SSG + real Browser DOM — same source code!)
grace run examples/native_ui_studio.grace --target web --port 8080
grace build examples/native_ui_studio.grace --target web --release -o dist
grace build examples/native_ui_studio.grace --target web --release -o grace-studio.html
grace build examples/native_ui_studio.grace --target web --no-ssr -o dist-spa
```

## Core Architecture

1. **Compile-Time `ui { ... }` DSL + Order-Independent `Style` & `Color`:**
   - Supports semantic elements (`VStack`, `HStack`, `ZStack`, `Grid`, `Box`, `Card`, `ScrollView`, `Spacer`, `Divider`, `Badge`, `Text`, `H1`, `H2`, `H3`, `P`, `Code`, `Span`, `Button`, `Link`, `Input`, `PasswordInput`, `TextArea`, `Switch`, `Checkbox`, `Slider`, `Progress`, `Image`, `Canvas`, `WebView`).
   - **First-class immutable `Style` values** (`style: Style.new().p(16).bg(Color.hex(0x18181b)).radius(12)`):
     - **Typed style values** accept both constants and runtime values, including `w(user_width)` and `bg(Color.parse(user_hex))`.
     - **Order-independent box model** — `p()`/`px()`/`py()` is always inner padding, `m()` is always outer margin, and `bg`/`radius`/`border`/`shadow` always composite in the proper visual order regardless of method call order.
     - **Layout modifiers** such as `.flex(1)`, `.align_self("center")`, `.absolute().top(12).right(16)` and `.z_index(20)` are methods on `Style`.
     - **Built-in state & theme overrides** — `.hover(st)`, `.active(st)`, `.focus(st)`, `.dark(st)`, `.light(st)` (including nested `.dark(Style.new()...hover(...))`) and `.merge(other)` for composable design systems.
     - **Container spacing** can be set with `gap:` or `Style.new().gap(...)`. Use `.gap_xy(horizontal, vertical)` for separate axes and `cols:` on `Grid` for the column count.
   - **Packed RGBA colors** work in both `Style` and `UiCanvas`. Available methods include `Color.hex(0x6366f1)`, `Color.hexa(0x6366f1cc)`, `Color.rgb(r, g, b)`, `Color.rgba(r, g, b, a)`, `Color.parse(str)`, `Color.white()`, `Color.black()`, `Color.transparent()`, and `c.alpha(0.5)`.
   - Inline capturing closures directly in attributes (`on_click: || { ... }`, `on_change: |v| { ... }`, `on_toggle: |b| { ... }`, `on_slide: |v| { ... }`, `on_draw: |ctx| { ... }`, `on_message: |m| { ... }`).

2. **Fine-Grained Reactivity & Keyed Reconciliation:**
   - `Signal` and `StrSignal` automatically subscribe the active window on `.get()` and schedule coalesced re-renders on `.set()`.
   - Use `ui.batch(|| { ... })` to coalesce multiple mutations into a single render pass.
   - The runtime matches elements by sibling `key`, explicit `#id` or position. Give reordered children stable keys so keyboard focus, scroll offsets and in-flight transitions stay with the intended elements. Each window reuses layout buffers and style slots across renders.

3. **Embedded `WebView` controls**
   - Linux uses WebKitGTK and macOS uses `WKWebView`. Check `app.is_webview_available()` before relying on a desktop WebView. Desktop hosts load WebKit on demand.
   - For supported embedded documents, call `window.grace.postMessage(msg)` from JavaScript and handle the message with `on_message: |m| { ... }` in Grace. Use `win.webview_eval_js(id, js)` for the reverse direction.
   - The browser host injects the message bridge into app-provided iframe HTML inside a private scope. On served `http://` and `https://` pages, the iframe creates a `MessageChannel`, queues startup `window.grace.postMessage` calls, and transfers one port to the concrete parent origin with a per-load nonce. The parent validates `e.origin === "null"`, `e.source`, nonce, and mounted view state. Leaving the inline document (non-persisted `pagehide`), `load_url`, or view removal permanently closes the bridge; a page kept in the back-forward cache (`persisted: true`) keeps its bridge, `reload` starts a fresh generation with a new nonce, and moving a live keyed inline view starts a fresh binding. A leftover `srcdoc` attribute is not trusted, and messages are never posted to `*` or `"null"`. Pages opened directly as `file://` log a console warning and disable two-way WebView messaging. External URLs receive no injected script. Static inline content can render in a declarative shadow root.

4. **Deterministic Headless UI Testing:**
   - Call `win.mount_headless()`, `win.click_id(...)`, `win.type_into(...)`, `win.scroll_at(...)`, `win.step(dt_ms)`, `win.box_w(id)`, `win.render_ssr()`, and `win.layout_json()` inside standard `test "..." { ... }` blocks without a display server. Use `app.run_frames(frames, dt_ms)` to advance app timers as well as window animations. See [tests/native_ui_tests.grace](../tests/native_ui_tests.grace).

## Declarative Universal Routing (`Route`, `RouteCtx`, `Outlet`, `Router` & `Link`)

A `Route` tree describes nested layouts, loaders, redirects, error and pending views, and per-route metadata. `Router` manages navigation, history and scroll restoration. The same tree can also express tab stacks and modal or sheet presentations.

```grace
use std.str
use std.ui.{App, Router, Route, RouteCtx, Style, Color}
use std.web.{UiNode}

fn main() -> i64 {
    let app = App.new("DocsSite")
    let win = app.window("Grace Docs", 1280, 800)

    let docs = Route.layout("/docs")
        .view(|_| {
            ui {
                HStack(gap: 24, style: Style.new().flex(1).w_full()) {
                    VStack(gap: 8, style: Style.new().w(220)) {
                        Link(href: "/docs") { "Overview" }
                        Link(href: "/docs/tour") { "Language Tour" }
                        Link(href: "/docs/effects") { "Effects" }
                    }
                    Outlet // splices matched child route (`/docs` index or `/docs/:slug`)
                }
            }
        })
        .child(
            Route.index()
                .title("Overview · Docs")
                .view(|_| { ui { H1 { "Getting Started" } } })
        )
        .child(
            Route.screen("/:slug")
                .prerender_param("tour")
                .prerender_param("effects")
                .title_fn(|ctx| { str.concat(ctx.param("slug"), " · Docs") })
                .description_fn(|ctx| { str.concat("Documentation for ", ctx.param("slug")) })
                .view(|ctx| {
                    let slug = ctx.param("slug")
                    ui { H1 { "Guide: $slug" } }
                })
        )

    let root = Route.layout("/")
        .view(|_| {
            ui {
                VStack(gap: 16, style: Style.new().fill().p(32)) {
                    HStack(gap: 20) {
                        Link(href: "/") { "Home" }
                        Link(href: "/docs/tour") { "Tour" }
                        Link(href: "https://github.com/egoist/grace", external: true) { "GitHub ↗" }
                    }
                    Outlet
                }
            }
        })
        .not_found(|ctx| {
            let bad = ctx.path()
            ui { H1 { "404 — Not found: $bad" } }
        })
        .child(Route.index().title("Home · Docs").view(|_| { ui { H1 { "Welcome" } } }))
        .child(docs)

    // Mounts the route tree, syncs History API on Web, and auto-discovers SSG routes!
    let router = Router.from_routes(root)
    win.mount_router(router)
    app.run()
}
```

### Route Tree & Web Features

- **Route Node Kinds:** `Route.layout(path)`, `Route.index()`, `Route.screen(path)` (alias `Route.page(path)`), `Route.tabs(path)`, and `Route.stack(path)`.
- **Nested Layouts & Specificity:** Place bare `Outlet` inside `ui { ... }` (or `@ctx.outlet()`) to splice child routes at arbitrary nesting depth. Children match in strict specificity order: `index` → static segment → pathless container → `:param` → `*wildcard`. Unmatched paths render the nearest ancestor `.not_found(|ctx| ...)` inside its parent layout with automatic HTTP status `404`.
- **Typed `RouteCtx` Accessors:** `ctx.param(k)`, `ctx.param_i64(k, def)`, `ctx.param_f64(k, def)`, `ctx.param_bool(k, def)`, `ctx.search(k)`, `ctx.search_or(k, def)`, `ctx.search_i64(k, def)`, `ctx.search_bool(k, def)`, `ctx.hash()`, `ctx.path()`, `ctx.full_path()`, `ctx.is_ssr()`, and `ctx.router()`.
- **Route Guards (`before_load`):** `.before_load(|ctx| { if !authed { ctx.redirect("/login") } })` redirects seamlessly on client navigation and emits a real **HTTP `302 Found`** with `Location:` header during live SSR.
- **Per-Route Loaders, SWR Cache, Preloading & SSR Hydration:**
  - `.loader(|ctx| { ... })` supplies route data with `ctx.set_data(val)`. SSR includes the data in `<script id="__grace-state">` under `__r:<route_id>|<url>` so the browser can hydrate the matching route without repeating its initial fetch.
  - `.stale_ms(ms)` enables stale-while-revalidate caching; `router.invalidate()` forces fresh reload; `.pending(|ctx| ...)` renders while loading (when no stale data exists); `.error_view(|ctx| ...)` catches `ctx.set_error(msg)` with parent-layout boundary inheritance.
  - Hovering an internal `Link` can trigger **intent preloading** automatically (disable globally via `router.set_preload("off")` or per-link via `preload: "off"`).
- **Per-Route Head Metadata & Scroll Restoration:** `.title(...)`, `.title_fn(|ctx| ...)`, `.description(...)`, `.description_fn(|ctx| ...)`, `.status(code)`, plus dynamic `ctx.set_title`/`ctx.set_description`/`ctx.set_status`. Primary `ScrollView` scroll offsets are saved per history entry and automatically restored on `router.back()` / `router.forward()` (`router.scroll_x()`, `router.scroll_y()`).
- **Real `<a href>` Links:** `<Link href="/docs/tour">` renders a real HTML `<a>` in both SSR and live Browser DOM. Unmodified clicks perform instant client-side WASM navigation via `history.pushState`, while Cmd/Ctrl/Shift/Alt/middle-click and `external: true` / `target: "_blank"` preserve native browser tab/link behavior.

### Native Mobile Navigation Patterns (`Tabs`, `Stack`, `modal` / `sheet`)

- **Multi-Stack Tabs (`Route.tabs`):** Attach independent child stacks with `.tab(id, label, icon, child_route)`. Switching tabs via `router.select_tab(id)` or `ctx.select_tab(id)` remembers and restores each tab's deep navigation URL; selecting the already-active tab pops cleanly back to that tab's root (standard iOS/Android tab bar behavior). Inspect tabs inside `.view(|ctx| ...)` with `ctx.active_tab()`, `ctx.tab_count()`, `ctx.tab_id(i)`, `ctx.tab_label(i)`, `ctx.tab_icon(i)`, and `ctx.tab_href(i)`.
- **Navigation Stacks & Deep-Link Reconstruction (`Route.stack`):** `ctx.stack_depth()`, `ctx.can_pop()`, and `ctx.pop()` / `router.pop()` pop history when navigating in-app, and **automatically reconstruct the logical parent URL** on cold deep links (e.g., deep-linking directly into `/app/feed/42` with `can_back() == false` still reports `stack_depth() == 2` and `pop()` navigates cleanly to `/app/feed`).
- **Modal & Sheet Presentations:** Set `.presentation("modal")` or `.presentation("sheet")` on any route (or `.presentation("replace")` for history-replacing steps). Modal and sheet routes render in a `ZStack` overlay with a clickable dimmed backdrop **on top of the live background route**, and dismiss cleanly via backdrop tap, `ctx.dismiss()`, or `router.dismiss()`.

*(Imperative `Router.new("/")` with `router.matches(...)`, `router.param(...)`, `router.route(...)`, and `win.render(...)` remains fully supported for lightweight apps.)*

## Server-Side Rendering (SSR) & Static Site Generation (SSG)

The same UI tree can supply build-time static site generation (SSG) and on-demand server-side rendering (SSR).

### 1. Automatic Static Site Generation (SSG)

For a static directory build, run `grace web build <dir> -o dist` or `grace build app.grace --target web -o dist`. With `@server` functions or the `--server` flag, a directory build produces the server bundle described below. A static build follows these steps.

1. Grace compiles the app to WebAssembly (`dist/app.wasm`) and writes the DOM host (`dist/grace_web.js`).
2. It compiles and runs your app natively in SSR mode (`app.is_ssr() == true`), automatically discovering every static route and `.prerender_param(...)` / `.prerender_path(...)` expansion from your declarative `Route` tree (as well as any routes registered with `router.route(...)`).
3. It emits a complete static HTML5 file for every discovered route (`dist/index.html`, `dist/docs/tour/index.html`, ...) containing:
   - Per-route `<title>` and `<meta name="description">`.
   - Responsive Flexbox/Grid inline CSS plus deduplicated `:hover` / `:active` / `:focus` stylesheet rules.
   - Real semantic `<a href>`, `<h1>`–`<h3>`, `<p>`, `<input>`, and `<button>` elements.
   - Inline `<svg>` vector rendering of `<Canvas>` draw commands.
   - CSS-isolated Declarative Shadow DOM (`<template shadowrootmode="open">`) for inline `<WebView html=...>` content with `<script>` tags stripped.
   - HTML that can display before JavaScript loads. During hydration, the browser host reuses matching DOM elements and attaches the WebAssembly app to them.

Pass `--no-ssr` to `grace build --target web` if you want an empty SPA shell instead, or invoke `app.prerender(out_dir, "/grace_web.js", "/app.wasm")` directly from Grace code.

### 2. Live HTTP Server-Side Rendering & Full-Stack Server Functions (`@server fn`)

Combine `@server fn` with a route loader to fetch data on the server and update it from a browser event.

```grace
use std.fs
use std.str
use std.ui.{App, Router, Route, Style, Color}
use std.web.{UiNode}

@server
fn load_notes() -> str with fs.Read {
    // The native server reads the file and sends the returned text to the client.
    fs.read_text("notes.txt")
}

@server
fn add_note(text: str) -> str with fs.Read + fs.Write {
    let _ = fs.append_text("notes.txt", str.concat(text, "\n"))
    fs.read_text("notes.txt")
}

fn main() -> i64 {
    let app = App.new("Notes")
    let win = app.window("Notes", 960, 640)

    let root = Route.layout("/")
        .view(|_| { ui { VStack(style: Style.new().fill().p(32)) { Outlet } } })
        .not_found(|ctx| {
            let bad = ctx.path()
            ui { Text { "404: $bad" } }
        })
        .child(
            Route.index()
                .id("notes-index")
                .title("Notes · Grace")
                .stale_ms(30000)
                .loader(|ctx| {
                    // Runs synchronously on SSR (auto-hydrating `#__grace-state`) and via RPC on client!
                    if ctx.is_ssr() {
                        ctx.set_data(load_notes())
                    } else {
                        load_notes.rpc(|data| { ctx.set_data(data) })
                    }
                })
                .view(|ctx| {
                    let cur = ctx.data()
                    ui {
                        VStack(gap: 16) {
                            Text { "$cur" }
                            Button(on_click: || {
                                // Type-safe JSON RPC over POST /_rpc/add_note (auto-generated by compiler!)
                                add_note.rpc("Saved from browser!", |updated| {
                                    ctx.set_data(updated)
                                })
                            }) { "Add Note on Server" }
                        }
                    }
                })
        )

    let router = Router.from_routes(root)
    win.mount_router(router)
    app.run()
}
```

- **Server functions** run in the native server. The web compiler omits their bodies from `app.wasm` and lowers `.rpc(...)` and `.rpc_with_status(...)` to typed JSON requests sent by `fetch` to `POST /_rpc/<fn>`. Returned values, rendered HTML and hydration data are visible to the browser.
- **Zero-Config Dev & Production Builds:**
  ```bash
  # Live dev server with a WebAssembly client and native SSR/RPC server
  grace run examples/fullstack_app.grace --target web --port 3000

  # Production full-stack bundle (`dist/server` native binary + `dist/public/app.wasm`)
  grace build examples/fullstack_app.grace --target web --release -o dist
  PORT=3000 ./dist/server
  ```
- **Direct Async HTTP `fetch` & Low-Level SSR:** Call any external or custom REST endpoint from `on_click` with `app.fetch(method, url, body, content_type, |status, resp| { ... })` (`app.fetch_get` / `app.fetch_post`), render custom HTML with `win.render_ssr()` / `win.render_ssr_document("/grace_web.js", "/app.wasm")`, or embed the server directly with `app.serve(port, static_dir)`. See [examples/fullstack_app.grace](../examples/fullstack_app.grace).
