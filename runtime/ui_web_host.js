// Browser boundary for Grace's single-threaded MIR/Wasm runtime.
window.__graceBootWeb = async function (options) {
  "use strict";
  const { wasmUrl, wasmBase64 } = options;
  const root = document.getElementById("grace-root") || document.body;
  const encoder = new TextEncoder(), decoder = new TextDecoder();
  const scheme = matchMedia("(prefers-color-scheme: dark)");
  const style = document.getElementById("grace-ssr-css") || document.createElement("style");
  const template = document.createElement("template");
  const output = ["", "", ""];
  let wasm, hydrating = root.hasAttribute("data-grace-ssr");
  let cursor = null, pendingTraversal = null;
  const local = location.protocol === "file:";
  const currentURL = () => local ? (location.hash.slice(1) || "/") :
    location.pathname + location.search + location.hash;

  // Wasm i64 and pointer values cross the JS boundary as BigInts. Reacquire
  // views after every guest allocation since memory.grow detaches old ones.
  const memory = () => new Uint8Array(wasm.memory.buffer);
  function read(ptr) {
    if (!ptr) return "";
    const bytes = memory(), start = Number(ptr);
    if (!Number.isSafeInteger(start) || start < 0 || start >= bytes.length) {
      throw new Error("grace web string is out of bounds");
    }
    const end = bytes.indexOf(0, start);
    if (end < 0) throw new Error("grace web string is not terminated");
    return decoder.decode(bytes.subarray(start, end));
  }
  function alloc(text) {
    const bytes = encoder.encode(text);
    const ptr = wasm.grace_web_alloc(BigInt(bytes.length + 1));
    if (!ptr) throw new Error("grace web string allocation failed");
    const dest = memory(), at = Number(ptr);
    if (!Number.isSafeInteger(at) || at < 0 || at + bytes.length >= dest.length) {
      throw new Error("grace web string allocation is out of bounds");
    }
    dest.set(bytes, at);
    dest[at + bytes.length] = 0;
    return ptr;
  }
  function pass(text, fn) {
    const ptr = alloc(text);
    try { return fn(ptr); } finally { wasm.grace_web_free(ptr); }
  }
  const index = el => BigInt(el?.dataset.gr ?? -1);
  const message = (el, text) => pass(text, p => wasm.grace_web_webview_msg(index(el), p));

  // Script-bearing local WebViews run in a separate, unique origin. The
  // srcdoc attribute stays set after the frame navigates, so it is not a
  // credential. Each inline load gets a nonce and a MessageChannel; commands
  // and view messages travel only on that channel, and only while it is live.
  const bridges = new WeakMap();
  const navGuards = new WeakSet();
  const parentOrigin = () => {
    const origin = location.origin;
    return typeof origin === "string" && origin !== "" ? origin : "null";
  };
  function newNonce() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    let hex = "";
    for (const b of bytes) hex += b.toString(16).padStart(2, "0");
    return hex;
  }
  function dropBridge(frame, permanent) {
    const bridge = bridges.get(frame);
    if (!bridge) return;
    bridge.live = false;
    if (permanent) bridge.closed = true;
    const port = bridge.port;
    bridge.port = null;
    try { port?.close(); } catch { /* already closed */ }
  }
  function onPortMessage(frame, ev) {
    const bridge = bridges.get(frame);
    if (!bridge || bridge.closed || !bridge.port) return;
    const data = ev.data;
    if (!data || data.nonce !== bridge.nonce) return;
    if (data.graceBridge === "ready") {
      bridge.live = true;
      return;
    }
    if (bridge.live && typeof data.grace === "string") message(bridge.view, data.grace);
  }
  function grantPort(frame, bridge) {
    const channel = new MessageChannel();
    try { bridge.port?.close(); } catch { /* already closed */ }
    bridge.port = channel.port1;
    bridge.transferred = true;
    bridge.live = false;
    bridge.pendingReload = 0;
    bridge.allowRebind = false;
    bridge.port.onmessage = ev => onPortMessage(frame, ev);
    frame.contentWindow?.postMessage(
      { graceBridge: "bind", nonce: bridge.nonce },
      "null",
      [channel.port2]
    );
  }
  function ensureLoadGuard(frame) {
    if (navGuards.has(frame)) return;
    navGuards.add(frame);
    frame.addEventListener("load", () => {
      const bridge = bridges.get(frame);
      if (!bridge || bridge.closed) return;
      if (!bridge.sawLoad) {
        bridge.sawLoad = true;
        return;
      }
      // The load that follows a reload is still the inline document. A later
      // load is navigation away; the srcdoc attribute does not tell them apart.
      if (bridge.expectLoad) {
        bridge.expectLoad = false;
        bridge.allowRebind = false;
        return;
      }
      dropBridge(frame, true);
    });
  }
  function loadHTML(frame, html, base, view) {
    const prefix = document.createElement("base");
    if (base) prefix.href = base;
    dropBridge(frame, false);
    const bridge = {
      nonce: newNonce(),
      view: view || frame,
      port: null,
      live: false,
      closed: false,
      sawLoad: false,
      transferred: false,
      allowRebind: false,
      pendingReload: 0,
      reloadGen: 0,
      expectLoad: false,
    };
    bridges.set(frame, bridge);
    ensureLoadGuard(frame);
    const origin = parentOrigin();
    frame.setAttribute("sandbox", "allow-scripts allow-forms allow-popups");
    frame.srcdoc = (base ? prefix.outerHTML : "") + `<script>
      "use strict";
      const nonce = ${JSON.stringify(bridge.nonce)};
      const parentOrigin = ${JSON.stringify(origin)};
      let port = null;
      window.grace = { postMessage(m) { if (port) port.postMessage({ grace: String(m), nonce }); } };
      addEventListener("message", e => {
        if (e.source !== parent || !e.data || !e.ports || !e.ports[0]) return;
        if (e.origin !== parentOrigin) return;
        if (e.data.graceBridge !== "bind" || e.data.nonce !== nonce) return;
        port = e.ports[0];
        port.start();
        port.onmessage = ev => {
          const data = ev.data;
          if (!data || data.nonce !== nonce) return;
          if (data.cmd === "eval_js") (0, eval)(data.code);
          if (data.cmd === "go_back") history.back();
          if (data.cmd === "go_forward") history.forward();
          if (data.cmd === "reload") location.reload();
        };
        port.postMessage({ graceBridge: "ready", nonce });
      });
      addEventListener("pagehide", () => {
        parent.postMessage({ graceBridge: "end", nonce }, parentOrigin);
      });
      parent.postMessage({ graceBridge: "want", nonce }, parentOrigin);
    <\/script>` + html;
  }
  const contents = new WeakMap();
  function webview(el, model) {
    const markup = model.dataset.grHtml ?? model.firstElementChild?.innerHTML;
    if (markup == null || contents.get(el) === markup) return;
    const first = !contents.has(el);
    contents.set(el, markup);
    if (el.localName === "iframe") return loadHTML(el, markup);
    const shadow = el.shadowRoot || el.attachShadow({ mode: "open" });
    if (!shadow.childNodes.length || !first || !hydrating) shadow.innerHTML = markup;
    for (const code of shadow.querySelectorAll("pre > code")) {
      const button = document.createElement("button");
      button.className = "copy-btn";
      button.textContent = "copy";
      button.onclick = () => {
        message(el, "copy:" + code.textContent);
        button.textContent = "copied";
        setTimeout(() => { button.textContent = "copy"; }, 1100);
      };
      code.parentNode.append(button);
    }
    if (first) shadow.addEventListener("click", e => {
      const link = e.target.closest("a[href]");
      if (!link || modified(e)) return;
      e.preventDefault();
      const href = link.getAttribute("href");
      if (href.startsWith("#")) {
        let id = href.slice(1);
        try { id = decodeURIComponent(id); } catch {}
        if (id) shadow.getElementById(id)?.scrollIntoView({ block: "start" });
        else el.scrollTop = 0;
      } else message(el, (/^https?:/i.test(href) ? "open:" : "nav:") + href);
    });
  }

  // Reuse matching SSR elements, then reconcile keyed siblings in place.
  // Keeping the live input node preserves selection, composition and focus.
  const key = node => node?.dataset?.grKey || node?.id || "";
  function patch(parent, model) {
    let old = parent.firstChild, keyed;
    for (const next of model.childNodes) {
      const id = key(next);
      if (id && id !== key(old) && !hydrating) {
        keyed ||= new Map(Array.from(parent.children, el => [key(el), el]));
        const match = keyed.get(id);
        old = parent.insertBefore(match || next.cloneNode(false), old);
        keyed.delete(id);
      }
      if (!old || old.nodeName !== next.nodeName || (key(old) && key(old) !== id) ||
          (old.shadowRoot && !next.hasAttribute("data-gr-view"))) {
        const node = next.cloneNode(false);
        if (old) old.replaceWith(node);
        else parent.append(node);
        old = node;
      }
      if (next.nodeType === Node.TEXT_NODE) {
        if (old.data !== next.data) old.data = next.data;
      } else if (next.nodeType === Node.ELEMENT_NODE) {
        for (const attr of Array.from(old.attributes)) {
          if (!next.hasAttribute(attr.name) && attr.name !== "srcdoc" && attr.name !== "sandbox")
            old.removeAttribute(attr.name);
        }
        for (const attr of next.attributes) {
          if (old.getAttribute(attr.name) !== attr.value) old.setAttribute(attr.name, attr.value);
        }
        if (next.hasAttribute("data-gr-view")) webview(old, next);
        else patch(old, next);
        if (next.localName === "input" || next.localName === "textarea") {
          if (!old.composing && old.value !== next.value) old.value = next.value;
          if (next.type === "checkbox") old.checked = next.checked;
        }
      }
      old = old.nextSibling;
    }
    while (old) { const node = old; old = old.nextSibling; node.remove(); }
  }

  const grace = {
    grace_js_monotonic_ns: () => BigInt(Math.floor(performance.now() * 1e6)),
    grace_js_unix_ms: () => BigInt(Date.now()),
    grace_js_random(ptr, len) {
      const dest = memory().subarray(Number(ptr), Number(ptr + len));
      for (let i = 0; i < dest.length; i += 65536)
        crypto.getRandomValues(dest.subarray(i, i + 65536));
      return BigInt(dest.length);
    },
    grace_js_write(fd, ptr, len) {
      if (fd !== 1n && fd !== 2n) return -1n;
      const lines = (output[fd] + decoder.decode(memory().subarray(Number(ptr), Number(ptr + len)))).split("\n");
      output[fd] = lines.pop();
      for (const line of lines) (fd === 2n ? console.error : console.log)(line);
      return len;
    },
    grace_js_exit(code) {
      if (code === 0n) throw exit;
      throw new Error("Grace exited with status " + code);
    },
    grace_js_read(key, ptr, capacity) {
      const text = read(key) === "url" ? currentURL() : document.getElementById("__grace-state")?.textContent || "";
      const bytes = encoder.encode(text);
      if (!ptr) return BigInt(bytes.length);
      const part = bytes.subarray(0, Number(capacity));
      memory().set(part, Number(ptr));
      return BigInt(part.length);
    },
    grace_js_dark: () => BigInt(scheme.matches),
    grace_js_viewport: axis => [innerWidth, innerHeight, devicePixelRatio || 1][Number(axis)],
    grace_js_clipboard_set(text) { navigator.clipboard?.writeText(read(text)).catch(() => {}); },
    grace_js_open_url(ptr) {
      const url = read(ptr);
      if (!url || !URL.canParse(url, location.href)) return 0n;
      if (!/^(https?:|mailto:|tel:)$/.test(new URL(url, location.href).protocol)) return 0n;
      window.open(url, "_blank", "noopener,noreferrer");
      return 1n;
    },
    grace_js_commit(css, body) {
      const rules = read(css);
      if (style.textContent !== rules) style.textContent = rules;
      template.innerHTML = read(body);
      patch(root, template.content);
      root.removeAttribute("data-grace-ssr");
      hydrating = false;
    },
    grace_js_meta(title, description, dark) {
      document.title = read(title);
      document.documentElement.style.colorScheme = dark ? "dark" : "light";
      let meta = document.head.querySelector('meta[name="description"]');
      if (!meta) {
        meta = document.createElement("meta");
        meta.name = "description";
        document.head.append(meta);
      }
      meta.content = read(description);
    },
    grace_js_focus(i) {
      if (i < 0n) document.activeElement?.blur();
      else root.querySelector('[data-gr="' + i + '"]')?.focus({ preventScroll: true });
    },
    grace_js_history(path, pos, traverse, modal, x, y) {
      const url = read(path), next = Number(pos), previous = cursor;
      const first = cursor === null;
      cursor = next;
      if (!first && traverse && previous !== next) {
        pendingTraversal = url;
        history.go(next - previous);
      } else {
        const method = !first && previous < next ? "pushState" : "replaceState";
        history[method]({ ...history.state, graceCursor: next }, "", local ? "#" + url : url);
      }
      if (!first && !modal) {
        const page = root.querySelector(".gr-scroll") || window;
        page.scrollTo(x, y);
        if (page !== window) window.scrollTo(0, 0);
        const hash = url.indexOf("#");
        if (hash >= 0) document.getElementById(url.slice(hash + 1))?.scrollIntoView();
      }
    },
    async grace_js_fetch(app, id, verb, path, data, type) {
      const method = read(verb).toUpperCase(), url = read(path), headers = {};
      if (read(type)) headers["Content-Type"] = read(type);
      if (url.includes("/_rpc/")) headers["X-Grace-Rpc"] = "1";
      let status = 0n, text;
      try {
        const body = method === "GET" || method === "HEAD" ? undefined : read(data);
        const response = await fetch(url, { method, headers, body, credentials: "same-origin" });
        text = await response.text();
        status = BigInt(response.status);
      } catch (err) { text = err.message || "network error"; }
      wasm.grace_web_fetch_done(app, id, status, alloc(text));
    },
    grace_js_webview_cmd(id, command, a, b) {
      const el = document.getElementById(read(id));
      if (!el?.hasAttribute("data-gr-view")) return;
      const cmd = read(command), arg = read(a);
      let frame = el.localName === "iframe" ? el : el.shadowRoot?.querySelector("iframe");
      if (!frame && (cmd === "load_html" || cmd === "load_url")) {
        frame = document.createElement("iframe");
        frame.style.cssText = "width:100%;height:100%;border:0";
        el.shadowRoot.replaceChildren(frame);
      }
      if (!frame) return;
      if (cmd === "load_html") loadHTML(frame, arg, read(b), el);
      else if (cmd === "load_url") {
        if (/^https?:/i.test(arg)) {
          dropBridge(frame, true);
          frame.removeAttribute("srcdoc");
          frame.src = arg;
        }
      } else if (cmd === "reload") {
        const bridge = bridges.get(frame);
        if (bridge?.live && bridge.port && !bridge.closed) {
          bridge.reloadGen += 1;
          bridge.pendingReload = bridge.reloadGen;
          bridge.allowRebind = true;
          bridge.expectLoad = true;
          bridge.port.postMessage({ cmd, nonce: bridge.nonce });
        } else if (!bridge || bridge.closed) frame.src = frame.src;
      } else {
        const bridge = bridges.get(frame);
        if (!bridge?.live || bridge.closed || !bridge.port) return;
        bridge.port.postMessage({ cmd, code: arg, nonce: bridge.nonce });
      }
    },
  };

  const modified = e => e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey;
  function listen() {
    root.addEventListener("click", e => {
      if (modified(e)) return;
      const el = e.target.closest("[data-gr-click]");
      if (!el || el.disabled || (el.href && (el.target || el.origin !== location.origin))) return;
      if (wasm.grace_web_click(index(el)) && el.localName === "a") e.preventDefault();
    });
    for (const type of ["pointerover", "pointerout"]) root.addEventListener(type, e => {
      const el = e.target.closest("[data-gr-hover]");
      if (el && !el.contains(e.relatedTarget)) wasm.grace_web_hover(index(el), BigInt(type === "pointerover"));
    });
    root.addEventListener("focusin", e => wasm.grace_web_focus(index(e.target)));
    root.addEventListener("focusout", () => wasm.grace_web_focus(-1n));
    root.addEventListener("compositionstart", e => { e.target.composing = true; });
    root.addEventListener("compositionend", e => { e.target.composing = false; });
    root.addEventListener("input", ({ target: el }) => {
      if (el.type === "range") wasm.grace_web_slide(index(el), el.valueAsNumber);
      else if (el.type !== "checkbox") pass(el.value, p => wasm.grace_web_input(index(el), p));
    });
    for (const type of ["keydown", "keyup"]) window.addEventListener(type, e => {
      if (e.isComposing) return;
      const down = type === "keydown", el = e.target;
      if (el.localName === "input" || el.localName === "textarea") {
        if (down && e.key === "Enter" && el.localName === "input")
          wasm.grace_web_submit(index(el));
        if (!e.ctrlKey && !e.metaKey && e.key !== "Escape") return;
      }
      const mods = BigInt(+e.shiftKey | e.ctrlKey << 1 | e.altKey << 2 | e.metaKey << 3);
      const text = e.key.length === 1 ? e.key : "";
      pass(text ? text.toLowerCase() : e.key, k => pass(text, t => wasm.grace_web_key(k, t, mods, BigInt(down))));
    });
    root.addEventListener("scroll", ({ target: el }) => {
      if (el.hasAttribute("data-gr-scroll")) wasm.grace_web_scroll(index(el), el.scrollLeft, el.scrollTop);
    }, true);
    window.addEventListener("scroll", () => wasm.grace_web_scroll(-1n, scrollX, scrollY));
    window.addEventListener("resize", () => wasm.grace_web_resize(BigInt(innerWidth), BigInt(innerHeight), devicePixelRatio));
    scheme.addEventListener("change", () => wasm.grace_web_theme_changed(BigInt(scheme.matches)));
    window.addEventListener("message", e => {
      if (e.origin !== "null" || !e.data || typeof e.data !== "object") return;
      const data = e.data;
      if (data.graceBridge !== "want" && data.graceBridge !== "end") return;
      for (const el of root.querySelectorAll("[data-gr-view]")) {
        const frame = el.localName === "iframe" ? el : el.shadowRoot?.querySelector("iframe");
        if (!frame || frame.contentWindow !== e.source) continue;
        const bridge = bridges.get(frame);
        if (!bridge || bridge.closed || data.nonce !== bridge.nonce) continue;
        if (data.graceBridge === "want") {
          if (bridge.transferred && !bridge.allowRebind && !bridge.pendingReload) continue;
          bridge.view = bridge.view || el;
          grantPort(frame, bridge);
        } else {
          bridge.live = false;
          if (!bridge.allowRebind && !bridge.pendingReload) dropBridge(frame, true);
          else {
            const port = bridge.port;
            bridge.port = null;
            try { port?.close(); } catch { /* already closed */ }
          }
        }
      }
    });
    window.addEventListener("popstate", e => {
      const url = currentURL(), pos = e.state?.graceCursor ?? -1;
      const expected = pendingTraversal === url && cursor === pos;
      pendingTraversal = null;
      if (expected) return;
      cursor = pos < 0 ? 0 : pos;
      pass(url, p => wasm.grace_web_popstate(p, BigInt(pos)));
    });
  }

  if (globalThis.__GRACE_WEB_HOST_TEST === true && options.testWasm) {
    wasm = options.testWasm;
    listen();
    globalThis.__graceWebHostTest = {
      read,
      alloc,
      cmd: grace.grace_js_webview_cmd,
    };
    return 0n;
  }

  const bytes = wasmBase64 ? Uint8Array.from(atob(wasmBase64), c => c.charCodeAt(0)) :
    await (await fetch(wasmUrl)).arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, { grace });
  wasm = instance.exports;
  if (wasm.grace_web_frame) {
    if (!style.isConnected) document.head.append(style);
    listen();
  }
  const exit = new Error("Grace exit");
  let result;
  try { result = wasm.start(); }
  catch (error) {
    if (error === exit) return 0n;
    throw error;
  } finally {
    if (output[1]) console.log(output[1]);
    if (output[2]) console.error(output[2]);
    output[1] = output[2] = "";
  }
  window.__graceWeb = { wasm };
  if (wasm.grace_web_frame) {
    let previous = performance.now();
    function frame(now) {
      const dt = Math.max(0, Math.min(250, Math.round(now) - Math.round(previous)));
      previous = now;
      if (wasm.grace_web_frame(BigInt(dt))) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }
  return result;
};
