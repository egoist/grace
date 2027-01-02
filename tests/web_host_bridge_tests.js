// Defensive checks for the browser WebView bridge and guest-string helpers.
// Runs the unmodified production runtime/ui_web_host.js under Node by stubbing
// WebAssembly.instantiate and driving the real grace imports and DOM events.
"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const HOST = path.join(__dirname, "..", "runtime", "ui_web_host.js");
const PARENT_ORIGIN = "https://app.example";
const hostScript = new vm.Script(fs.readFileSync(HOST, "utf8"), { filename: HOST });

function flush() {
  return Promise.resolve();
}
function tick() {
  return new Promise(resolve => setImmediate(resolve));
}

class SyncPort {
  constructor() {
    this.other = null;
    this._onmessage = null;
    this.queue = [];
    this.closed = false;
  }
  get onmessage() { return this._onmessage; }
  set onmessage(fn) {
    this._onmessage = fn;
    if (fn && this.queue.length) {
      const pending = this.queue.splice(0, this.queue.length);
      for (const data of pending) {
        if (this.closed || !this._onmessage) break;
        this._onmessage({ data });
      }
    }
  }
  postMessage(data) {
    if (this.closed || !this.other || this.other.closed) return;
    if (this.other._onmessage) this.other._onmessage({ data });
    else this.other.queue.push(data);
  }
  start() {}
  close() {
    this.closed = true;
    this.queue.length = 0;
  }
}

class SyncChannel {
  constructor() {
    this.port1 = new SyncPort();
    this.port2 = new SyncPort();
    this.port1.other = this.port2;
    this.port2.other = this.port1;
  }
}

const NODE_ELEMENT = 1;
const NODE_TEXT = 3;

class Elem {
  constructor(name) {
    this.nodeType = NODE_ELEMENT;
    this.localName = name;
    this.nodeName = name.toUpperCase();
    this._attrs = new Map();
    this.listeners = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.dataset = {};
    this.style = {};
    this.shadowRoot = null;
    this.textContent = "";
    this._srcdoc = "";
    this._src = "";
    this.isConnected = true;
    this.contentWindow = null;
  }
  get attributes() {
    return Array.from(this._attrs.entries(), ([name, value]) => ({ name, value }));
  }
  setAttribute(name, value) {
    const str = String(value);
    this._attrs.set(name, str);
    if (name === "src") this._src = str;
    if (name === "srcdoc") this._srcdoc = str;
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[key] = str;
    }
  }
  getAttribute(name) { return this._attrs.has(name) ? this._attrs.get(name) : null; }
  hasAttribute(name) { return this._attrs.has(name); }
  removeAttribute(name) {
    this._attrs.delete(name);
    if (name === "srcdoc") this._srcdoc = "";
    if (name === "src") this._src = "";
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      delete this.dataset[key];
    }
  }
  addEventListener(type, fn) {
    const list = this.listeners.get(type) || [];
    list.push(fn);
    this.listeners.set(type, list);
  }
  dispatch(type) {
    for (const fn of this.listeners.get(type) || []) fn({ target: this });
  }
  get firstChild() { return this.childNodes[0] || null; }
  get firstElementChild() { return this.children[0] || null; }
  get nextSibling() {
    if (!this.parentNode) return null;
    const i = this.parentNode.childNodes.indexOf(this);
    return i >= 0 ? (this.parentNode.childNodes[i + 1] || null) : null;
  }
  get children() { return this.childNodes.filter(n => n.nodeType === NODE_ELEMENT); }
  attachShadow() {
    const sr = new Elem("shadow-root");
    Object.defineProperty(sr, "innerHTML", {
      get() { return sr._inner || ""; },
      set(v) {
        sr._inner = String(v);
        const frag = parseMiniHTML(sr._inner);
        sr.replaceChildren(...frag.childNodes);
      },
    });
    this.shadowRoot = sr;
    return sr;
  }
  append(node) {
    node.remove();
    node.parentNode = this;
    this.childNodes.push(node);
  }
  insertBefore(node, ref) {
    node.remove();
    node.parentNode = this;
    const i = ref ? this.childNodes.indexOf(ref) : -1;
    if (i >= 0) this.childNodes.splice(i, 0, node);
    else this.childNodes.push(node);
    return node;
  }
  replaceWith(node) {
    if (!this.parentNode) return;
    const i = this.parentNode.childNodes.indexOf(this);
    if (i >= 0) {
      this.parentNode.childNodes[i] = node;
      node.parentNode = this.parentNode;
      this.parentNode = null;
    }
  }
  remove() {
    if (!this.parentNode) return;
    const i = this.parentNode.childNodes.indexOf(this);
    if (i >= 0) this.parentNode.childNodes.splice(i, 1);
    this.parentNode = null;
  }
  replaceChildren(...nodes) {
    for (const old of this.childNodes) old.parentNode = null;
    this.childNodes = [];
    for (const n of nodes) this.append(n);
  }
  cloneNode() {
    const copy = new Elem(this.localName);
    for (const [k, v] of this._attrs) copy.setAttribute(k, v);
    copy.contentWindow = { postMessage() {} };
    return copy;
  }
  contains(target) {
    if (target === this) return true;
    for (const child of this.childNodes) {
      if (child === target) return true;
      if (child.contains && child.contains(target)) return true;
    }
    return false;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  querySelectorAll(sel) {
    const out = [];
    const visit = node => {
      if (node.nodeType === NODE_ELEMENT) {
        if (sel === "[data-gr-view]" && node.hasAttribute("data-gr-view")) out.push(node);
        else if (sel === "iframe" && node.localName === "iframe") out.push(node);
      }
      for (const child of node.childNodes || []) visit(child);
      if (node.shadowRoot) visit(node.shadowRoot);
    };
    visit(this);
    return out;
  }
  get outerHTML() {
    const href = this.getAttribute("href") || "";
    return `<base href="${href}">`;
  }
  set srcdoc(value) {
    this._srcdoc = String(value);
    this._attrs.set("srcdoc", this._srcdoc);
    this.dispatch("load");
  }
  get srcdoc() { return this._srcdoc; }
  set src(value) {
    this._src = String(value);
    this._attrs.set("src", this._src);
    this.dispatch("load");
  }
  get src() { return this._src; }
}

function parseMiniHTML(html) {
  const frag = new Elem("template-content");
  const re = /<(\/)?([a-z0-9-]+)((?:[^">]|"[^"]*")*)>/gi;
  const stack = [frag];
  let m;
  while ((m = re.exec(html)) !== null) {
    const [, close, tag, attrStr] = m;
    if (close) {
      if (stack.length > 1) stack.pop();
      continue;
    }
    const el = new Elem(tag.toLowerCase());
    const attrRe = /([a-z0-9:-]+)(?:="([^"]*)")?/gi;
    let am;
    while ((am = attrRe.exec(attrStr)) !== null) {
      el.setAttribute(am[1], am[2] ?? "");
    }
    stack[stack.length - 1].append(el);
    if (!["input", "br", "meta", "img"].includes(el.localName)) {
      stack.push(el);
    }
  }
  return frag;
}

function makeDocument(root) {
  const head = new Elem("head");
  const document = {
    body: root,
    head,
    documentElement: new Elem("html"),
    getElementById(id) {
      if (id === "grace-root") return root;
      const find = node => {
        if (node.getAttribute && node.getAttribute("id") === id) return node;
        for (const c of node.childNodes || []) {
          const hit = find(c);
          if (hit) return hit;
        }
        return null;
      };
      return find(root);
    },
    createElement(name) {
      const el = new Elem(name);
      if (name === "template") {
        let _inner = "";
        Object.defineProperty(el, "innerHTML", {
          get() { return _inner; },
          set(v) {
            _inner = String(v);
            el.content = parseMiniHTML(_inner);
          },
        });
      }
      return el;
    },
    createElementNS(_ns, name) { return new Elem(name); },
  };
  return document;
}

function makeWasm(messages, inputs) {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const raw = new Uint8Array(memory.buffer);
  raw.fill(0xA5);
  const state = { bump: 8n, forceAlloc: undefined };
  return {
    memory,
    raw,
    state,
    reset() {
      state.bump = 8n;
      state.forceAlloc = undefined;
      raw.fill(0xA5);
    },
    grace_web_alloc(n) {
      if (state.forceAlloc !== undefined) return state.forceAlloc;
      const size = Number(n);
      if (state.bump + BigInt(size) >= BigInt(raw.length)) return 0n;
      const ptr = state.bump;
      state.bump += BigInt(size);
      return ptr;
    },
    grace_web_free() {},
    grace_web_webview_msg(idx, ptr) {
      const start = Number(ptr);
      const end = raw.indexOf(0, start);
      messages.push({ idx, text: end < 0 ? null : Buffer.from(raw.subarray(start, end)).toString() });
    },
    grace_web_input(idx, ptr) {
      const start = Number(ptr);
      const end = raw.indexOf(0, start);
      inputs.push({ idx, text: end < 0 ? null : Buffer.from(raw.subarray(start, end)).toString() });
    },
    grace_web_frame() { return 0n; },
    start() { return 0n; },
  };
}

function freshFrame(posts) {
  const frame = new Elem("iframe");
  frame.setAttribute("id", "wv");
  frame.setAttribute("data-gr-view", "");
  frame.dataset.gr = "1";
  frame.contentWindow = {
    postMessage(data, targetOrigin, transfer) {
      posts.push({ data, targetOrigin, ports: transfer || [] });
    },
  };
  return frame;
}

async function bootHost(origin = PARENT_ORIGIN, protocol = origin === "null" || origin === "file://" ? "file:" : "https:") {
  const slot = { posts: [], frame: null };
  slot.frame = freshFrame(slot.posts);
  const root = new Elem("div");
  root.setAttribute("id", "grace-root");
  root.append(slot.frame);
  const document = makeDocument(root);
  const listeners = new Map();
  const rootListeners = new Map();
  const origAdd = root.addEventListener.bind(root);
  root.addEventListener = (type, fn) => {
    const list = rootListeners.get(type) || [];
    list.push(fn);
    rootListeners.set(type, list);
    origAdd(type, fn);
  };
  const messages = [];
  const inputs = [];
  const wasm = makeWasm(messages, inputs);
  let graceImports = null;
  const fakeWA = {
    Memory: WebAssembly.Memory,
    async instantiate(_bytes, imports) {
      graceImports = imports.grace;
      return { instance: { exports: wasm } };
    },
  };
  const warnings = [];
  const window = {
    document,
    Node: { ELEMENT_NODE: NODE_ELEMENT, TEXT_NODE: NODE_TEXT },
    location: {
      protocol,
      origin,
      href: protocol === "file:" ? "file:///app.html" : origin + "/",
      pathname: "/",
      search: "",
      hash: "",
    },
    addEventListener(type, fn) {
      const list = listeners.get(type) || [];
      list.push(fn);
      listeners.set(type, list);
    },
    dispatch(type, event) {
      for (const fn of listeners.get(type) || []) fn(event);
    },
    dispatchRoot(type, event) {
      for (const fn of rootListeners.get(type) || []) fn(event);
    },
    matchMedia() { return { matches: false, addEventListener() {} }; },
    performance: { now: () => 0 },
    crypto,
    TextEncoder,
    TextDecoder,
    WebAssembly: fakeWA,
    MessageChannel: SyncChannel,
    Uint8Array,
    BigInt,
    URL,
    console: { ...console, warn: (...args) => warnings.push(args.join(" ")) },
    setTimeout,
    clearTimeout,
    requestAnimationFrame() { return 0; },
    innerWidth: 800,
    innerHeight: 600,
    devicePixelRatio: 1,
    scrollX: 0,
    scrollY: 0,
    history: { state: null, pushState() {}, replaceState() {}, go() {} },
    navigator: {},
    atob(s) { return Buffer.from(s, "base64").toString("binary"); },
    open(url) { window._opened.push(url); },
    _opened: [],
    fetch() { return Promise.resolve({ arrayBuffer: async () => new Uint8Array([0]) }); },
  };
  window.window = window;
  window.parent = window;
  const context = vm.createContext(window);
  hostScript.runInContext(context);
  await window.__graceBootWeb({ wasmUrl: "/app.wasm" });
  assert.ok(graceImports, "WebAssembly.instantiate did not receive grace imports");
  return {
    document,
    root,
    get frame() { return slot.frame; },
    set frame(f) { slot.frame = f; },
    get posts() { return slot.posts; },
    warnings,
    messages,
    inputs,
    wasm,
    grace: graceImports,
    get opened() { return window._opened; },
    dispatch(data, source, msgOrigin, ports) {
      window.dispatch("message", { data, source, origin: msgOrigin, ports: ports || [] });
    },
    dispatchRoot(type, event) {
      window.dispatchRoot(type, event);
    },
    reset() {
      slot.posts.length = 0;
      messages.length = 0;
      inputs.length = 0;
      wasm.reset();
      const frame = freshFrame(slot.posts);
      root.replaceChildren(frame);
      slot.frame = frame;
    },
  };
}

function writeCString(raw, at, text) {
  const bytes = Buffer.from(text, "utf8");
  bytes.copy(raw, at);
  raw[at + bytes.length] = 0;
  return BigInt(at);
}

function command(host, name, arg = "", extra = "") {
  const savedBump = host.wasm.state.bump;
  const base = Number(savedBump);
  const raw = host.wasm.raw;
  const idPtr = writeCString(raw, base, "wv");
  const cmdPtr = writeCString(raw, base + 16, name);
  const argPtr = writeCString(raw, base + 48, arg);
  const extraPtr = writeCString(raw, base + 256, extra);
  host.grace.grace_js_webview_cmd(idPtr, cmdPtr, argPtr, extraPtr);
}

function nonceOf(frame) {
  const match = frame.srcdoc.match(/const nonce = "([0-9a-f]+)"/);
  assert.ok(match, "inline document did not receive a nonce");
  return match[1];
}

function bindChannel(host, nonce, source = host.frame.contentWindow, origin = "null") {
  const ch = new SyncChannel();
  host.dispatch({ graceBridge: "bind", nonce }, source, origin, [ch.port2]);
  return { framePort: ch.port1, hostPort: ch.port2 };
}

function establish(host, html = "<p>ok</p>") {
  command(host, "load_html", html, "");
  assert.equal(host.frame.getAttribute("sandbox"), "allow-scripts allow-forms allow-popups");
  assert.doesNotMatch(host.frame.srcdoc, /postMessage\([^)]*["']\*["']/);
  assert.doesNotMatch(host.frame.srcdoc, /postMessage\([^)]*["']null["']/);
  const nonce = nonceOf(host.frame);
  const { framePort, hostPort } = bindChannel(host, nonce);
  return { nonce, port: framePort, hostPort };
}

async function runInjectedScriptTests(srcdoc) {
  const match = srcdoc.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(match, "missing injected script");
  const script = match[1];

  const parentPosts = [];
  const openChannels = [];
  let back = 0;
  let reloaded = 0;
  let scriptRemoved = false;
  let pagehideOpts = null;
  class TrackedChannel extends MessageChannel {
    constructor() {
      super();
      openChannels.push(this);
    }
  }
  const sandbox = {
    document: {
      currentScript: {
        remove() { scriptRemoved = true; },
      },
    },
    parent: {
      postMessage(data, origin, transfer) {
        parentPosts.push({ data, origin, ports: transfer || [] });
      },
    },
    history: { back() { back += 1; }, forward() {} },
    location: { reload() { reloaded += 1; } },
    MessageChannel: TrackedChannel,
    addEventListener(type, fn, opts) {
      sandbox["on_" + type] = fn;
      if (type === "pagehide") pagehideOpts = opts;
    },
    console,
  };
  sandbox.window = sandbox;
  const ctx = vm.createContext(sandbox);
  try {
    vm.runInContext(script, ctx, { filename: "srcdoc.js" });
    assert.equal(scriptRemoved, true, "injected script must remove itself from DOM");
    assert.equal(pagehideOpts?.capture, true, "pagehide must register in capture phase");
    // App scripts must be able to declare nonce, parentOrigin and port, and
    // clobbering parent/port methods must not break init-captured bridge calls.
    vm.runInContext(
      'const nonce = "app-nonce"; const parentOrigin = "app-origin"; let port = "app-port";' +
      'if (nonce !== "app-nonce" || parentOrigin !== "app-origin" || port !== "app-port") throw new Error("scope leaked");' +
      'parent.postMessage = () => { throw new Error("clobbered parent.postMessage"); };',
      ctx,
      { filename: "app.js" }
    );
    openChannels[0].port1.postMessage = () => { throw new Error("clobbered port.postMessage"); };
    openChannels[0].port1.close = () => { throw new Error("clobbered port.close"); };
    assert.equal(parentPosts.length, 1);
    assert.equal(parentPosts[0].origin, PARENT_ORIGIN);
    assert.notEqual(parentPosts[0].origin, "*");
    assert.notEqual(parentPosts[0].origin, "null");
    assert.equal(parentPosts[0].data.graceBridge, "bind");
    assert.equal(parentPosts[0].ports.length, 1);

    // Startup message sent before parent attaches listener must be queued.
    sandbox.window.grace.postMessage("early-1");
    sandbox.window.grace.postMessage("early-2");

    const hostPort = parentPosts[0].ports[0];
    const got = [];
    hostPort.onmessage = ev => got.push(ev.data);
    await tick();
    assert.deepEqual(got.map(d => d.grace), ["early-1", "early-2"]);
    assert.ok(got.every(d => d.nonce === parentPosts[0].data.nonce));

    // Commands travel on the port and require the nonce.
    hostPort.postMessage({ cmd: "go_back", nonce: "wrong" });
    hostPort.postMessage({ cmd: "go_back", nonce: parentPosts[0].data.nonce });
    await tick();
    assert.equal(back, 1);

    // bfcache pagehide (persisted: true) must NOT tear down the port.
    sandbox.on_pagehide({ persisted: true });
    assert.equal(parentPosts.length, 1);
    sandbox.window.grace.postMessage("after-bfcache");
    await tick();
    assert.deepEqual(got.map(d => d.grace), ["early-1", "early-2", "after-bfcache"]);

    // Non-persisted pagehide sends end on the MessagePort and to the concrete
    // parent origin using init-captured bindings, then disables the port.
    sandbox.on_pagehide({ persisted: false });
    assert.equal(parentPosts.length, 2);
    assert.equal(parentPosts[1].data.graceBridge, "end");
    assert.equal(parentPosts[1].data.nonce, parentPosts[0].data.nonce);
    assert.equal(parentPosts[1].origin, PARENT_ORIGIN);
    sandbox.window.grace.postMessage("after-hide");
    await tick();
    assert.equal(got.length, 4);
    assert.deepEqual(got[3], { graceBridge: "end", nonce: parentPosts[0].data.nonce });
  } finally {
    for (const ch of openChannels) {
      delete ch.port1.postMessage;
      delete ch.port1.close;
      ch.port1.onmessage = null;
      ch.port2.onmessage = null;
      ch.port1.close();
      ch.port2.close();
    }
  }
}

(async () => {
  // 1. Happy path round-trip & navigation/load_url/reload isolation retaining retired ports.
  const host = await bootHost();
  const first = establish(host);
  await runInjectedScriptTests(host.frame.srcdoc);

  first.port.postMessage({ grace: "from-doc", nonce: first.nonce });
  assert.deepEqual(host.messages.map(m => m.text), ["from-doc"]);

  const inbox = [];
  first.port.onmessage = ev => inbox.push(ev.data);
  host.posts.length = 0;
  command(host, "go_back");
  assert.deepEqual(inbox.map(d => d.cmd), ["go_back"]);
  assert.equal(host.posts.length, 0);

  // Capture old handler to simulate an already-queued callback after drop.
  const staleHandler = first.hostPort.onmessage;

  // Navigation away (pagehide -> end): leftover srcdoc attribute must NOT keep the bridge alive.
  assert.ok(host.frame.hasAttribute("srcdoc"));
  host.dispatch({ graceBridge: "end", nonce: first.nonce }, host.frame.contentWindow, "null");
  host.frame.dispatch("load");
  inbox.length = 0;
  const countAfterNav = host.messages.length;
  command(host, "go_forward");
  first.port.postMessage({ grace: "after-nav-port", nonce: first.nonce });
  staleHandler({ data: { grace: "after-nav-queued", nonce: first.nonce } });
  const retryBind = bindChannel(host, first.nonce);
  retryBind.framePort.postMessage({ grace: "after-nav-rebind", nonce: first.nonce });
  assert.deepEqual(inbox, []);
  assert.equal(host.messages.length, countAfterNav);

  // Fresh inline load gets a new nonce and works; old port stays dead.
  const second = establish(host, "<p>again</p>");
  assert.notEqual(second.nonce, first.nonce);
  first.port.postMessage({ grace: "old-port-after-rebind", nonce: first.nonce });
  staleHandler({ data: { grace: "old-handler-after-rebind", nonce: second.nonce } });
  second.port.postMessage({ grace: "rebound", nonce: second.nonce });
  assert.deepEqual(host.messages.slice(countAfterNav).map(m => m.text), ["rebound"]);

  // load_url permanently drops the bridge and removes srcdoc.
  const secondInbox = [];
  second.port.onmessage = ev => secondInbox.push(ev.data);
  const secondHandler = second.hostPort.onmessage;
  command(host, "load_url", "https://example.test/page");
  const afterUrl = host.messages.length;
  command(host, "eval_js", "1");
  second.port.postMessage({ grace: "after-url", nonce: second.nonce });
  secondHandler({ data: { grace: "after-url-queued", nonce: second.nonce } });
  assert.deepEqual(secondInbox, []);
  assert.equal(host.messages.length, afterUrl);
  assert.equal(host.frame.getAttribute("srcdoc"), null);
  assert.equal(host.frame.src, "https://example.test/page");

  // Reload on a closed bridge does not re-inject a bridge.
  command(host, "reload");
  assert.equal(host.frame.getAttribute("srcdoc"), null);

  // Reload on a bound bridge starts a fresh generation with a new nonce.
  const third = establish(host, "<p>reloadable</p>");
  const thirdInbox = [];
  third.port.onmessage = ev => thirdInbox.push(ev.data);
  const thirdHandler = third.hostPort.onmessage;
  command(host, "reload");
  const reloadNonce = nonceOf(host.frame);
  assert.notEqual(reloadNonce, third.nonce);
  // Stale end from old nonce must not close the new pending bridge.
  host.dispatch({ graceBridge: "end", nonce: third.nonce }, host.frame.contentWindow, "null");
  const countBeforeOld = host.messages.length;
  third.port.postMessage({ grace: "old-after-reload", nonce: third.nonce });
  thirdHandler({ data: { grace: "old-queued-after-reload", nonce: third.nonce } });
  assert.deepEqual(thirdInbox, []);
  assert.equal(host.messages.length, countBeforeOld);
  // New generation binds cleanly.
  const fourth = bindChannel(host, reloadNonce);
  fourth.framePort.postMessage({ grace: "fresh-after-reload", nonce: reloadNonce });
  assert.deepEqual(host.messages.slice(countBeforeOld).map(m => m.text), ["fresh-after-reload"]);

  // 2. Startup messages queued before parent binds arrive in order; dropped ones do not.
  command(host, "load_html", "<p>startup</p>", "");
  const startupNonce = nonceOf(host.frame);
  const startupCh = new SyncChannel();
  startupCh.port1.postMessage({ grace: "boot-1", nonce: startupNonce });
  startupCh.port1.postMessage({ grace: "boot-2", nonce: startupNonce });
  const beforeBoot = host.messages.length;
  host.dispatch({ graceBridge: "bind", nonce: startupNonce }, host.frame.contentWindow, "null", [startupCh.port2]);
  assert.deepEqual(host.messages.slice(beforeBoot).map(m => m.text), ["boot-1", "boot-2"]);

  // Startup messages on a binding dropped before bind never arrive.
  command(host, "load_html", "<p>startup-drop</p>", "");
  const dropNonce = nonceOf(host.frame);
  const dropCh = new SyncChannel();
  dropCh.port1.postMessage({ grace: "should-drop", nonce: dropNonce });
  host.dispatch({ graceBridge: "end", nonce: dropNonce }, host.frame.contentWindow, "null");
  host.frame.dispatch("load"); // navigate away before bind
  const beforeDrop = host.messages.length;
  host.dispatch({ graceBridge: "bind", nonce: dropNonce }, host.frame.contentWindow, "null", [dropCh.port2]);
  assert.equal(host.messages.length, beforeDrop);

  // Two rapid inline loads: stale load events from the first document must not close the second bridge.
  host.reset();
  command(host, "load_html", "<p>first-rapid</p>", "");
  command(host, "load_html", "<p>second-rapid</p>", "");
  const rapidNonce = nonceOf(host.frame);
  const rapid = bindChannel(host, rapidNonce);
  host.frame.dispatch("load");
  host.frame.dispatch("load");
  const beforeRapid = host.messages.length;
  rapid.framePort.postMessage({ grace: "still-open-after-loads", nonce: rapidNonce });
  assert.deepEqual(host.messages.slice(beforeRapid).map(m => m.text), ["still-open-after-loads"]);

  // Moving a keyed sibling above an inline WebView starts a fresh binding and revokes the old port.
  host.reset();
  const cssMove = writeCString(host.wasm.raw, 512, "body{}");
  const bodyA = writeCString(
    host.wasm.raw,
    560,
    '<div data-gr-key="a">a</div><iframe id="wv" data-gr-key="v" data-gr-view data-gr="1"></iframe>'
  );
  host.grace.grace_js_commit(cssMove, bodyA);
  const movedFrame = host.document.getElementById("wv");
  assert.ok(movedFrame, "expected keyed iframe");
  movedFrame.contentWindow = { postMessage() {} };
  host.frame = movedFrame;
  const beforeMoveBind = establish(host, "<p>movable</p>");
  const oldMoveHandler = beforeMoveBind.hostPort.onmessage;
  const bodyB = writeCString(
    host.wasm.raw,
    560,
    '<iframe id="wv" data-gr-key="v" data-gr-view data-gr="1"></iframe><div data-gr-key="a">a</div>'
  );
  host.grace.grace_js_commit(cssMove, bodyB);
  const afterMoveNonce = nonceOf(movedFrame);
  assert.notEqual(afterMoveNonce, beforeMoveBind.nonce, "moving keyed WebView must start a fresh nonce");
  const markMove = host.messages.length;
  beforeMoveBind.port.postMessage({ grace: "old-after-move", nonce: beforeMoveBind.nonce });
  oldMoveHandler({ data: { grace: "old-queued-after-move", nonce: beforeMoveBind.nonce } });
  assert.equal(host.messages.length, markMove);
  const afterMoveBind = bindChannel(host, afterMoveNonce, movedFrame.contentWindow, "null");
  afterMoveBind.framePort.postMessage({ grace: "fresh-after-move", nonce: afterMoveNonce });
  assert.deepEqual(host.messages.slice(markMove).map(m => m.text), ["fresh-after-move"]);
  // A closed (navigated-away) WebView moved during reconciliation must stay closed.
  host.dispatch({ graceBridge: "end", nonce: afterMoveNonce }, movedFrame.contentWindow, "null");
  const bodyC = writeCString(
    host.wasm.raw,
    560,
    '<div data-gr-key="a">a</div><iframe id="wv" data-gr-key="v" data-gr-view data-gr="1"></iframe>'
  );
  host.grace.grace_js_commit(cssMove, bodyC);
  const closedMoveNonce = nonceOf(movedFrame);
  assert.equal(closedMoveNonce, afterMoveNonce, "closed WebView must not rebind on DOM move");

  // 3. Isolated single-fault negative tests against a fresh pending binding.
  const singleFaultCases = [
    { name: "origin-parent", fn: (h, n) => bindChannel(h, n, h.frame.contentWindow, PARENT_ORIGIN) },
    { name: "origin-other", fn: (h, n) => bindChannel(h, n, h.frame.contentWindow, "https://other.example") },
    { name: "source-other", fn: (h, n) => bindChannel(h, n, { postMessage() {} }, "null") },
    { name: "wrong-nonce", fn: (h) => bindChannel(h, "0".repeat(32), h.frame.contentWindow, "null") },
    {
      name: "no-ports",
      fn: (h, n) => {
        h.dispatch({ graceBridge: "bind", nonce: n }, h.frame.contentWindow, "null", []);
        return null;
      },
    },
    {
      name: "two-ports",
      fn: (h, n) => {
        const a = new SyncChannel(), b = new SyncChannel();
        h.dispatch({ graceBridge: "bind", nonce: n }, h.frame.contentWindow, "null", [a.port2, b.port2]);
        return { framePort: a.port1 };
      },
    },
    {
      name: "wrong-type",
      fn: (h, n) => {
        const ch = new SyncChannel();
        h.dispatch({ graceBridge: "want", nonce: n }, h.frame.contentWindow, "null", [ch.port2]);
        return { framePort: ch.port1 };
      },
    },
  ];
  for (const tc of singleFaultCases) {
    host.reset();
    command(host, "load_html", "<p>neg</p>", "");
    const n = nonceOf(host.frame);
    const bad = tc.fn(host, n);
    const before = host.messages.length;
    if (bad && bad.framePort) bad.framePort.postMessage({ grace: "bad-" + tc.name, nonce: n });
    command(host, "go_back");
    assert.equal(host.messages.length, before, `negative case ${tc.name} accepted message`);
    // Valid bind must still work because the rejected attempt did not consume pending state.
    const good = bindChannel(host, n);
    good.framePort.postMessage({ grace: "ok-" + tc.name, nonce: n });
    assert.deepEqual(host.messages.slice(before).map(m => m.text), ["ok-" + tc.name], `case ${tc.name} poisoned pending state`);
  }

  // Duplicate bind against an already-bound bridge must be ignored.
  host.reset();
  const active = establish(host);
  const dup = bindChannel(host, active.nonce);
  const beforeDup = host.messages.length;
  dup.framePort.postMessage({ grace: "dup-bind", nonce: active.nonce });
  active.port.postMessage({ grace: "orig-alive", nonce: active.nonce });
  assert.deepEqual(host.messages.slice(beforeDup).map(m => m.text), ["orig-alive"]);

  // Bind after pagehide ("end") must be rejected.
  host.reset();
  command(host, "load_html", "<p>ended</p>", "");
  const endedNonce = nonceOf(host.frame);
  host.dispatch({ graceBridge: "end", nonce: endedNonce }, host.frame.contentWindow, "null");
  const afterEnd = bindChannel(host, endedNonce);
  const beforeEnd = host.messages.length;
  afterEnd.framePort.postMessage({ grace: "post-end", nonce: endedNonce });
  assert.equal(host.messages.length, beforeEnd);

  // 3b. pagehide "end" over MessagePort, e.source === null, and reload guard on closed srcdoc.
  host.reset();
  const portEnd = establish(host, "<p>port-end</p>");
  // Wrong-nonce "end" over MessagePort must not close the bridge.
  portEnd.port.postMessage({ graceBridge: "end", nonce: "0".repeat(32) });
  assert.equal(portEnd.hostPort.closed, false);
  // Authenticated "end" over MessagePort immediately closes the bridge.
  portEnd.port.postMessage({ graceBridge: "end", nonce: portEnd.nonce });
  assert.equal(portEnd.hostPort.closed, true);
  assert.equal(portEnd.hostPort.onmessage, null);
  const beforePortEnd = host.messages.length;
  portEnd.port.postMessage({ grace: "after-port-end", nonce: portEnd.nonce });
  assert.equal(host.messages.length, beforePortEnd);
  // Reload on a closed srcdoc frame must NOT re-inject a bridge and must NOT set src="".
  assert.equal(host.frame.hasAttribute("srcdoc"), true);
  assert.equal(host.frame.hasAttribute("src"), false);
  command(host, "reload");
  assert.equal(nonceOf(host.frame), portEnd.nonce, "reload on closed srcdoc must not rebind");
  assert.equal(host.frame.hasAttribute("src"), false, "reload on closed srcdoc must not set src=''");

  // Reload on a closed URL frame (no srcdoc, has src) DOES reload src.
  let urlReloads = 0;
  command(host, "load_url", "https://example.test/reload-url");
  host.frame.addEventListener("load", () => { urlReloads += 1; });
  command(host, "reload");
  assert.equal(urlReloads, 1, "reload on URL frame should reload src");

  // e.source === null is accepted ONLY for nonce-matched "end" (with origin === "null"),
  // never for "bind", and never affects sibling frames with different nonces.
  host.reset();
  const sibPosts = [];
  const frame2 = freshFrame(sibPosts);
  frame2.setAttribute("id", "wv2");
  frame2.dataset.gr = "2";
  host.root.append(frame2);
  const firstFrameBind = establish(host, "<p>one</p>");
  // Load and bind second frame too.
  {
    const base = Number(host.wasm.state.bump);
    const raw = host.wasm.raw;
    host.grace.grace_js_webview_cmd(
      writeCString(raw, base, "wv2"),
      writeCString(raw, base + 16, "load_html"),
      writeCString(raw, base + 48, "<p>two</p>"),
      writeCString(raw, base + 256, "")
    );
  }
  const nonce2 = nonceOf(frame2);
  // "bind" with e.source === null must be rejected and must not poison pending state.
  const nullBindCh = new SyncChannel();
  host.dispatch({ graceBridge: "bind", nonce: nonce2 }, null, "null", [nullBindCh.port2]);
  const beforeNullBind = host.messages.length;
  nullBindCh.port1.postMessage({ grace: "null-source-bind", nonce: nonce2 });
  assert.equal(host.messages.length, beforeNullBind);
  // Valid bind for frame2 succeeds.
  const bind2 = bindChannel(host, nonce2, frame2.contentWindow, "null");
  bind2.framePort.postMessage({ grace: "two-live", nonce: nonce2 });
  assert.deepEqual(host.messages.slice(beforeNullBind).map(m => m.text), ["two-live"]);
  // "end" with e.source === null and non-"null" origin must be ignored.
  host.dispatch({ graceBridge: "end", nonce: firstFrameBind.nonce }, null, PARENT_ORIGIN);
  assert.equal(firstFrameBind.hostPort.closed, false);
  // "end" with e.source === null and e.origin === "null" closes ONLY frame1 (matched by nonce).
  host.dispatch({ graceBridge: "end", nonce: firstFrameBind.nonce }, null, "null");
  assert.equal(firstFrameBind.hostPort.closed, true);
  assert.equal(bind2.hostPort.closed, false, "e.source===null end must not close sibling frame");
  const beforeSibMsg = host.messages.length;
  firstFrameBind.port.postMessage({ grace: "one-dead", nonce: firstFrameBind.nonce });
  bind2.framePort.postMessage({ grace: "two-still-live", nonce: nonce2 });
  assert.deepEqual(host.messages.slice(beforeSibMsg).map(m => m.text), ["two-still-live"]);

  // 4. Reconciliation removal / replacement, html->url switch, data-gr-view removal, and shadow overwrite.
  host.reset();
  const mounted = establish(host);
  const mountedHandler = mounted.hostPort.onmessage;
  const beforeRemove = host.messages.length;
  // Commit new HTML that removes the iframe and replaces it with a new div reusing data-gr="1".
  const cssPtr = writeCString(host.wasm.raw, 512, "body{}");
  const bodyPtr = writeCString(host.wasm.raw, 560, '<div id="other" data-gr="1">replaced</div>');
  host.grace.grace_js_commit(cssPtr, bodyPtr);
  mounted.port.postMessage({ grace: "after-remove-port", nonce: mounted.nonce });
  mountedHandler({ data: { grace: "after-remove-queued", nonce: mounted.nonce } });
  assert.equal(host.messages.length, beforeRemove);

  // 4b. Declarative html: -> url: switch drops bridge, removes srcdoc, and clears contents cache.
  host.reset();
  const declHtmlBody = writeCString(
    host.wasm.raw,
    560,
    '<iframe id="wv" data-gr-view data-gr="1" data-gr-html="<p>decl</p>"></iframe>'
  );
  host.grace.grace_js_commit(cssPtr, declHtmlBody);
  const declFrame = host.document.getElementById("wv");
  declFrame.contentWindow = { postMessage() {} };
  host.frame = declFrame;
  const declNonce1 = nonceOf(declFrame);
  const declBind1 = bindChannel(host, declNonce1, declFrame.contentWindow, "null");
  const declHandler1 = declBind1.hostPort.onmessage;
  const beforeDeclSwitch = host.messages.length;
  declBind1.framePort.postMessage({ grace: "decl-live", nonce: declNonce1 });
  assert.deepEqual(host.messages.slice(beforeDeclSwitch).map(m => m.text), ["decl-live"]);
  // Switch declaratively to WebView(url: ...).
  const declUrlBody = writeCString(
    host.wasm.raw,
    560,
    '<iframe id="wv" data-gr-view data-gr="1" src="https://example.test/ext"></iframe>'
  );
  host.grace.grace_js_commit(cssPtr, declUrlBody);
  assert.equal(declBind1.hostPort.closed, true, "html->url switch must close old port");
  assert.equal(declFrame.hasAttribute("srcdoc"), false, "html->url switch must remove srcdoc");
  assert.equal(declFrame.getAttribute("src"), "https://example.test/ext");
  const afterDeclSwitch = host.messages.length;
  declBind1.framePort.postMessage({ grace: "after-html-to-url", nonce: declNonce1 });
  declHandler1({ data: { grace: "after-html-to-url-queued", nonce: declNonce1 } });
  assert.equal(host.messages.length, afterDeclSwitch);
  // Switching back to the same html: markup must re-load with a fresh nonce (contents cache cleared).
  const declHtmlBodyAgain = writeCString(
    host.wasm.raw,
    560,
    '<iframe id="wv" data-gr-view data-gr="1" data-gr-html="<p>decl</p>"></iframe>'
  );
  host.grace.grace_js_commit(cssPtr, declHtmlBodyAgain);
  assert.equal(declFrame.hasAttribute("srcdoc"), true);
  const declNonce2 = nonceOf(declFrame);
  assert.notEqual(declNonce2, declNonce1, "switching back to html: must generate a fresh nonce");
  const declBind2 = bindChannel(host, declNonce2, declFrame.contentWindow, "null");
  declBind2.framePort.postMessage({ grace: "decl-again", nonce: declNonce2 });
  assert.deepEqual(host.messages.slice(afterDeclSwitch).map(m => m.text), ["decl-again"]);

  // 4c. Removing data-gr-view from an <iframe> during reconciliation replaces and revokes it.
  const stripHandler = declBind2.hostPort.onmessage;
  const stripBody = writeCString(host.wasm.raw, 560, '<iframe id="wv" data-gr="1"></iframe>');
  host.grace.grace_js_commit(cssPtr, stripBody);
  const strippedFrame = host.document.getElementById("wv");
  assert.notEqual(strippedFrame, declFrame, "removing data-gr-view from iframe must replace element");
  assert.equal(strippedFrame.hasAttribute("data-gr-view"), false);
  assert.equal(strippedFrame.hasAttribute("srcdoc"), false);
  assert.equal(declBind2.hostPort.closed, true, "removing data-gr-view must close old port");
  const afterStrip = host.messages.length;
  declBind2.framePort.postMessage({ grace: "after-strip", nonce: declNonce2 });
  stripHandler({ data: { grace: "after-strip-queued", nonce: declNonce2 } });
  assert.equal(host.messages.length, afterStrip);

  // Direct DOM removal of data-gr-view also causes isMountedView() to fail closed.
  host.reset();
  const directStrip = establish(host, "<p>direct-strip</p>");
  host.frame.removeAttribute("data-gr-view");
  const beforeDirectStrip = host.messages.length;
  directStrip.port.postMessage({ grace: "after-direct-strip", nonce: directStrip.nonce });
  assert.equal(host.messages.length, beforeDirectStrip);
  assert.equal(directStrip.hostPort.closed, true);

  // 4d. Overwriting shadow DOM on <div data-gr-view> proactively revokes child iframe port.
  host.reset();
  const shadowBody1 = writeCString(
    host.wasm.raw,
    560,
    '<div id="wv" data-gr-view data-gr="1" data-gr-html="<p>v1</p>"></div>'
  );
  host.grace.grace_js_commit(cssPtr, shadowBody1);
  command(host, "load_html", "<p>shadow-frame</p>", "");
  const shadowDiv = host.document.getElementById("wv");
  const shadowIframe = shadowDiv.shadowRoot.querySelector("iframe");
  assert.ok(shadowIframe, "expected imperative child iframe in shadow root");
  shadowIframe.contentWindow = { postMessage() {} };
  const shadowNonce = nonceOf(shadowIframe);
  const shadowBind = bindChannel(host, shadowNonce, shadowIframe.contentWindow, "null");
  const beforeShadowOverwrite = host.messages.length;
  shadowBind.framePort.postMessage({ grace: "shadow-live", nonce: shadowNonce });
  assert.deepEqual(host.messages.slice(beforeShadowOverwrite).map(m => m.text), ["shadow-live"]);
  const shadowBody2 = writeCString(
    host.wasm.raw,
    560,
    '<div id="wv" data-gr-view data-gr="1" data-gr-html="<p>v2</p>"></div>'
  );
  host.grace.grace_js_commit(cssPtr, shadowBody2);
  assert.equal(shadowBind.hostPort.closed, true, "shadow overwrite must proactively close child iframe port");
  const afterShadowOverwrite = host.messages.length;
  shadowBind.framePort.postMessage({ grace: "shadow-stale", nonce: shadowNonce });
  assert.equal(host.messages.length, afterShadowOverwrite);

  // 5. File origin disables messaging with a clear warning, both for origin "null" and Chrome's origin "file://".
  for (const [label, origin, proto] of [
    ["opaque-null", "null", "file:"],
    ["chrome-file-origin", "file://", "file:"],
  ]) {
    const fileHost = await bootHost(origin, proto);
    command(fileHost, "load_html", "<p>file</p>", "");
    assert.ok(
      fileHost.warnings.some(w => /http:\/\//.test(w) && /https:\/\//.test(w)),
      `expected clear warning on ${label}`
    );
    assert.match(fileHost.frame.srcdoc, /const parentOrigin = null/, `expected null parentOrigin on ${label}`);
    assert.doesNotMatch(fileHost.frame.srcdoc, /postMessage\([^)]*["']\*["']/);
    assert.doesNotMatch(fileHost.frame.srcdoc, /postMessage\([^)]*["']null["']/);
    const fileNonce = nonceOf(fileHost.frame);
    const fileBind = bindChannel(fileHost, fileNonce);
    const beforeFile = fileHost.messages.length;
    fileBind.framePort.postMessage({ grace: "file-msg", nonce: fileNonce });
    assert.equal(fileHost.messages.length, beforeFile, `${label} must reject messages`);
  }

  // 6. Guest string read/alloc tests with independent hardcoded fixtures (no copied oracle).
  const strHost = await bootHost();
  const mem = strHost.wasm.raw;
  const page = mem.length;
  const readViaHost = ptr => strHost.grace.grace_js_open_url(ptr);

  // read(ptr) cases using grace_js_meta (throws synchronously on bad ptr)
  const readMeta = ptr => strHost.grace.grace_js_meta(ptr, 0n, 0n);
  mem.fill(0x41);
  // Null pointer -> ""
  strHost.document.title = "sentinel";
  readMeta(0n);
  assert.equal(strHost.document.title, "");
  // Out-of-bounds pointers throw.
  for (const badPtr of [-1n, BigInt(page), BigInt(page + 1), 2n ** 53n]) {
    assert.throws(() => readMeta(badPtr), /out of bounds/);
  }
  // Unterminated in-range buffer throws.
  assert.throws(() => readMeta(8n), /not terminated/);
  assert.throws(() => readMeta(BigInt(page - 1)), /not terminated/);
  // NUL at very last byte decodes empty string.
  mem[page - 1] = 0;
  readMeta(BigInt(page - 1));
  // Terminated valid UTF-8 string.
  const helloPtr = writeCString(mem, 32, "hello");
  readMeta(helloPtr);
  assert.equal(strHost.document.title, "hello");
  // Verify readViaHost rejects non-http scheme after valid decode (proving exact decoded bytes).
  const dataUrlPtr = writeCString(mem, 64, "data:text/plain,x");
  assert.equal(readViaHost(dataUrlPtr), 0n);
  assert.equal(strHost.opened.length, 0);
  const okUrlPtr = writeCString(mem, 96, "https://example.test/");
  assert.equal(readViaHost(okUrlPtr), 1n);
  assert.deepEqual(strHost.opened, ["https://example.test/"]);

  // alloc(text) via real input event handler (calls pass -> alloc).
  const inputEl = new Elem("input");
  inputEl.setAttribute("data-gr", "7");
  inputEl.value = "abc";
  strHost.root.append(inputEl);
  // OOM (grace_web_alloc returns 0n): throws and leaves entire memory untouched.
  const snapOom = new Uint8Array(mem);
  strHost.wasm.state.forceAlloc = 0n;
  assert.throws(() => strHost.dispatchRoot("input", { target: inputEl }), /allocation failed/);
  assert.deepEqual(mem, snapOom);

  // Nonzero pointer with no room for trailing NUL: throws and leaves entire memory untouched.
  for (const tightPtr of [BigInt(page - 3), BigInt(page - 2), BigInt(page - 1), BigInt(page), BigInt(page + 10), -1n]) {
    const snap = new Uint8Array(mem);
    strHost.wasm.state.forceAlloc = tightPtr;
    assert.throws(() => strHost.dispatchRoot("input", { target: inputEl }), /out of bounds/);
    assert.deepEqual(mem, snap);
  }
  // Exact-fit pointer (page - 4 for "abc\0") succeeds and writes exact bytes + NUL.
  strHost.wasm.state.forceAlloc = BigInt(page - 4);
  strHost.dispatchRoot("input", { target: inputEl });
  assert.deepEqual(Array.from(mem.subarray(page - 4, page)), [0x61, 0x62, 0x63, 0x00]);
  assert.equal(strHost.inputs.at(-1)?.text, "abc");

  // A url-declared WebView filled via webview_load_html must keep that loaded
  // HTML and live bridge across redraws with the same declared src, and drop
  // it when the declared src changes.
  {
    const urlHost = await bootHost();
    const cssPtr = writeCString(urlHost.wasm.raw, 512, "body{}");
    const sameSrcBody = writeCString(
      urlHost.wasm.raw,
      560,
      '<iframe id="wv" data-gr-view data-gr="1" src="https://example.test/page"></iframe>'
    );
    urlHost.grace.grace_js_commit(cssPtr, sameSrcBody);
    const frame = urlHost.document.getElementById("wv");
    assert.ok(frame, "expected url-declared iframe");
    frame.contentWindow = { postMessage() {} };
    urlHost.frame = frame;
    const loaded = establish(urlHost, "<p>imperative</p>");
    // Redraw with the exact same declared src must preserve srcdoc and bridge.
    urlHost.grace.grace_js_commit(cssPtr, sameSrcBody);
    assert.ok(frame.hasAttribute("srcdoc"), "redraw with same declared src cleared loaded html");
    const beforeSame = urlHost.messages.length;
    loaded.port.postMessage({ grace: "kept-across-redraw", nonce: loaded.nonce });
    assert.deepEqual(urlHost.messages.slice(beforeSame).map(m => m.text), ["kept-across-redraw"]);
    // Redraw with a different declared src must drop the inline bridge and srcdoc.
    const changedSrcBody = writeCString(
      urlHost.wasm.raw,
      560,
      '<iframe id="wv" data-gr-view data-gr="1" src="https://example.test/other"></iframe>'
    );
    urlHost.grace.grace_js_commit(cssPtr, changedSrcBody);
    assert.equal(frame.hasAttribute("srcdoc"), false, "changed declared src did not clear srcdoc");
    const beforeChanged = urlHost.messages.length;
    loaded.port.postMessage({ grace: "after-src-change", nonce: loaded.nonce });
    assert.equal(urlHost.messages.length, beforeChanged);
  }

  // 7. Every event order up to length 4, retaining retired ports across drops.
  const events = ["load_html", "bind", "command", "message", "navigate", "load_url", "reload"];
  function oracle(trace) {
    let phase = "unbound";
    const delivered = [];
    const accepted = [];
    for (const ev of trace) {
      if (ev === "load_html") phase = "pending";
      else if (ev === "bind" && phase === "pending") phase = "bound";
      else if (ev === "navigate" || ev === "load_url") phase = "closed";
      else if (ev === "reload" && phase === "bound") phase = "pending";
      else if (ev === "command") delivered.push(phase === "bound");
      else if (ev === "message") accepted.push(phase === "bound");
    }
    return { delivered, accepted };
  }
  const orderHost = await bootHost();
  function runTrace(trace) {
    orderHost.reset();
    let nonce = "";
    let port = null;
    const retired = [];
    const delivered = [];
    const accepted = [];
    for (const ev of trace) {
      if (ev === "load_html") {
        if (port) retired.push({ port, nonce });
        port = null;
        command(orderHost, "load_html", "<p>n</p>", "");
        nonce = nonceOf(orderHost.frame);
      } else if (ev === "bind") {
        if (nonce && orderHost.frame.srcdoc.includes(nonce)) {
          const ch = new SyncChannel();
          const before = orderHost.messages.length;
          orderHost.dispatch({ graceBridge: "bind", nonce }, orderHost.frame.contentWindow, "null", [ch.port2]);
          // Probe whether host actually bound this port only if needed later.
          if (!port) port = ch.port1;
          else retired.push({ port: ch.port1, nonce });
          assert.equal(orderHost.messages.length, before);
        }
      } else if (ev === "navigate") {
        if (port) retired.push({ port, nonce });
        orderHost.dispatch({ graceBridge: "end", nonce }, orderHost.frame.contentWindow, "null");
        orderHost.frame.dispatch("load");
      } else if (ev === "load_url") {
        if (port) retired.push({ port, nonce });
        command(orderHost, "load_url", "https://example.test/away");
      } else if (ev === "reload") {
        const wasBound = Boolean(port);
        if (wasBound) retired.push({ port, nonce });
        command(orderHost, "reload");
        if (orderHost.frame.hasAttribute("srcdoc")) {
          const nextNonce = nonceOf(orderHost.frame);
          if (nextNonce !== nonce) {
            nonce = nextNonce;
            port = null;
          }
        }
      } else if (ev === "command") {
        const seen = [];
        if (port) port.onmessage = e => seen.push(e.data);
        const retiredSeen = [];
        for (const r of retired) r.port.onmessage = e => retiredSeen.push(e.data);
        orderHost.posts.length = 0;
        command(orderHost, "go_back");
        assert.deepEqual(retiredSeen, [], "command delivered to retired port");
        assert.equal(orderHost.posts.length, 0, "command posted to window");
        delivered.push(seen.some(d => d && d.cmd === "go_back"));
      } else if (ev === "message") {
        const mark = orderHost.messages.length;
        for (const r of retired) r.port.postMessage({ grace: "retired", nonce: r.nonce });
        assert.equal(orderHost.messages.length, mark, "retired port message accepted");
        if (port) port.postMessage({ grace: "m", nonce });
        const gain = orderHost.messages.length - mark;
        assert.ok(gain === 0 || gain === 1, "frame message accepted more than once");
        accepted.push(gain === 1);
      }
    }
    return { delivered, accepted };
  }
  const sequences = [[]];
  for (let n = 1; n <= 4; n++) {
    const prev = sequences.filter(s => s.length === n - 1);
    for (const stem of prev) for (const ev of events) sequences.push(stem.concat(ev));
  }
  let checked = 0;
  for (const trace of sequences) {
    if (trace.length === 0) continue;
    const actual = runTrace(trace);
    const expected = oracle(trace);
    assert.deepEqual(actual, expected, JSON.stringify(trace));
    checked += 1;
  }
  assert.equal(checked, events.length ** 1 + events.length ** 2 + events.length ** 3 + events.length ** 4);

  console.log("web_host_bridge_tests: ok (" + checked + " event orders)");
})().catch(err => {
  console.error(err);
  process.exit(1);
});
