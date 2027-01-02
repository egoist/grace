// Defensive checks for the browser WebView bridge and guest-string helpers.
// Runs the real runtime/ui_web_host.js under Node. No exploit payload.
"use strict";

const assert = require("node:assert/strict");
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
  constructor() { this.other = null; this.onmessage = null; this.closed = false; }
  postMessage(data) {
    if (this.closed || !this.other || this.other.closed) return;
    if (this.other.onmessage) this.other.onmessage({ data });
  }
  start() {}
  close() { this.closed = true; }
}
class SyncChannel {
  constructor() {
    this.port1 = new SyncPort();
    this.port2 = new SyncPort();
    this.port1.other = this.port2;
    this.port2.other = this.port1;
  }
}

class Elem {
  constructor(name) {
    this.localName = name;
    this.nodeName = name.toUpperCase();
    this.attributes = new Map();
    this.listeners = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.dataset = {};
    this.style = {};
    this.shadowRoot = null;
    this._srcdoc = "";
    this._src = "";
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[key] = String(value);
    }
  }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
  hasAttribute(name) { return this.attributes.has(name); }
  removeAttribute(name) {
    this.attributes.delete(name);
    if (name === "srcdoc") this._srcdoc = "";
  }
  addEventListener(type, fn) {
    const list = this.listeners.get(type) || [];
    list.push(fn);
    this.listeners.set(type, list);
  }
  dispatch(type) {
    for (const fn of this.listeners.get(type) || []) fn({ target: this });
  }
  append(node) {
    node.parentNode = this;
    this.childNodes.push(node);
  }
  querySelector() { return null; }
  querySelectorAll(sel) {
    const out = [];
    const visit = node => {
      if (sel === "[data-gr-view]" && node.hasAttribute && node.hasAttribute("data-gr-view")) out.push(node);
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
    this.attributes.set("srcdoc", this._srcdoc);
    this.dispatch("load");
  }
  get srcdoc() { return this._srcdoc; }
  set src(value) {
    this._src = String(value);
    this.dispatch("load");
  }
  get src() { return this._src; }
}

function makeDocument(frame) {
  const body = new Elem("body");
  const head = new Elem("head");
  body.append(frame);
  const document = {
    body,
    head,
    documentElement: new Elem("html"),
    getElementById(id) {
      if (frame.getAttribute("id") === id) return frame;
      return null;
    },
    createElement(name) { return new Elem(name); },
    createElementNS(_ns, name) { return new Elem(name); },
  };
  head.querySelector = () => null;
  return document;
}

function makeWasm(messages) {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const raw = new Uint8Array(memory.buffer);
  raw.fill(0xA5);
  const state = { bump: 8n };
  return {
    memory,
    raw,
    reset() {
      state.bump = 8n;
      raw.fill(0xA5);
    },
    grace_web_alloc(n) {
      if (makeWasm.fail) return 0n;
      const size = Number(n);
      if (state.bump + BigInt(size) >= BigInt(raw.length)) return 0n;
      const ptr = state.bump;
      state.bump += BigInt(size);
      return ptr;
    },
    grace_web_free() {},
    grace_web_webview_msg(_idx, ptr) {
      const start = Number(ptr);
      const end = raw.indexOf(0, start);
      messages.push(end < 0 ? null : Buffer.from(raw.subarray(start, end)).toString());
    },
    grace_web_frame() { return 0n },
    start() { return 0n },
  };
}
makeWasm.fail = false;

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
function bootHost(origin = PARENT_ORIGIN) {
  const slot = { posts: [], frame: null };
  slot.frame = freshFrame(slot.posts);
  const document = makeDocument(slot.frame);
  document.getElementById = id => slot.frame.getAttribute("id") === id ? slot.frame : null;
  const listeners = new Map();
  const window = {
    document,
    location: {
      protocol: "https:",
      origin,
      href: origin === "null" ? "file:///app.html" : origin + "/",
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
    matchMedia() { return { matches: false, addEventListener() {} }; },
    performance: { now: () => 0 },
    crypto,
    TextEncoder,
    TextDecoder,
    WebAssembly,
    MessageChannel: SyncChannel,
    Uint8Array,
    BigInt,
    URL,
    console,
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
    fetch() { return Promise.reject(new Error("unused")); },
  };
  window.window = window;
  window.parent = window;
  window.__GRACE_WEB_HOST_TEST = true;
  const context = vm.createContext(window);
  hostScript.runInContext(context);
  const messages = [];
  const wasm = makeWasm(messages);
  return window.__graceBootWeb({ testWasm: wasm }).then(() => ({
    get frame() { return slot.frame; },
    get posts() { return slot.posts; },
    messages,
    wasm,
    read: window.__graceWebHostTest.read,
    alloc: window.__graceWebHostTest.alloc,
    cmd: window.__graceWebHostTest.cmd,
    dispatch(data, source, origin) {
      window.dispatch("message", { data, source, origin });
    },
    reset() {
      slot.posts.length = 0;
      messages.length = 0;
      wasm.reset();
      const frame = freshFrame(slot.posts);
      document.body.childNodes = [frame];
      frame.parentNode = document.body;
      slot.frame = frame;
    },
  }));
}

async function put(host, text) {
  return host.alloc(text);
}

async function command(host, name, arg = "", extra = "") {
  const id = await put(host, "wv");
  const cmd = await put(host, name);
  const a = await put(host, arg);
  const b = await put(host, extra);
  host.cmd(id, cmd, a, b);
}

function nonceOf(frame) {
  const match = frame.srcdoc.match(/const nonce = "([0-9a-f]+)"/);
  assert.ok(match, "inline document did not receive a nonce");
  return match[1];
}

async function handshake(host, nonce) {
  host.posts.length = 0;
  host.dispatch({ graceBridge: "want", nonce }, host.frame.contentWindow, "null");
  await flush();
  const bind = host.posts.find(p => p.data && p.data.graceBridge === "bind");
  assert.ok(bind, "host did not hand a channel to the inline document");
  assert.equal(bind.targetOrigin, "null");
  assert.notEqual(bind.targetOrigin, "*");
  assert.equal(bind.ports.length, 1);
  const port = bind.ports[0];
  port.postMessage({ graceBridge: "ready", nonce });
  await flush();
  return port;
}

async function establish(host, html = "<p>ok</p>") {
  await command(host, "load_html", html, "");
  await flush();
  assert.equal(host.frame.getAttribute("sandbox"), "allow-scripts allow-forms allow-popups");
  assert.doesNotMatch(host.frame.srcdoc, /postMessage\([^)]*["']\*["']/);
  const nonce = nonceOf(host.frame);
  const port = await handshake(host, nonce);
  return { nonce, port };
}

async function delivered(port) {
  const got = [];
  port.onmessage = ev => got.push(ev.data);
  await flush();
  return got.filter(data => data && data.cmd);
}

(async () => {
  const host = await bootHost();
  assert.equal(typeof host.cmd, "function");

  const first = await establish(host);
  const before = host.messages.length;
  first.port.postMessage({ grace: "from-doc", nonce: first.nonce });
  await flush();
  assert.deepEqual(host.messages.slice(before), ["from-doc"]);

  host.posts.length = 0;
  const inbox = [];
  first.port.onmessage = ev => inbox.push(ev.data);
  await command(host, "go_back");
  await flush();
  assert.deepEqual(inbox.map(data => data.cmd), ["go_back"]);
  assert.equal(host.posts.filter(p => p.data && p.data.cmd).length, 0);
  for (const post of host.posts) assert.notEqual(post.targetOrigin, "*");

  // A leftover srcdoc attribute must not keep the bridge after navigation.
  assert.ok(host.frame.hasAttribute("srcdoc"));
  host.frame.dispatch("load");
  await flush();
  inbox.length = 0;
  const count = host.messages.length;
  await command(host, "go_forward");
  await flush();
  host.dispatch({ grace: "after-nav", nonce: first.nonce }, host.frame.contentWindow, "null");
  host.dispatch({ graceBridge: "want", nonce: first.nonce }, host.frame.contentWindow, "null");
  await flush();
  assert.deepEqual(inbox, []);
  assert.equal(host.messages.length, count);
  assert.equal(host.posts.some(p => p.data && p.data.graceBridge === "bind"), false);

  const second = await establish(host, "<p>again</p>");
  assert.notEqual(second.nonce, first.nonce);
  second.port.postMessage({ grace: "rebound", nonce: second.nonce });
  await flush();
  assert.equal(host.messages.at(-1), "rebound");

  await command(host, "load_url", "https://example.test/page");
  await flush();
  const afterUrl = host.messages.length;
  await command(host, "eval_js", "1");
  host.dispatch({ grace: "after-url", nonce: second.nonce }, host.frame.contentWindow, "null");
  await flush();
  assert.equal(host.messages.length, afterUrl);
  assert.equal(host.frame.getAttribute("srcdoc"), null);
  assert.equal(host.frame.src, "https://example.test/page");

  // Reject a message that is not from the opaque inline document.
  const third = await establish(host);
  const held = host.messages.length;
  host.dispatch({ grace: "other-origin", nonce: third.nonce }, host.frame.contentWindow, PARENT_ORIGIN);
  host.dispatch({ graceBridge: "want", nonce: third.nonce }, host.frame.contentWindow, "https://other.example");
  host.dispatch({ grace: "other-window", nonce: third.nonce }, { postMessage() {} }, "null");
  host.dispatch({ graceBridge: "want", nonce: "0".repeat(32) }, host.frame.contentWindow, "null");
  await flush();
  assert.equal(host.messages.length, held);
  third.port.postMessage({ grace: "still-live", nonce: third.nonce });
  await flush();
  assert.equal(host.messages.at(-1), "still-live");

  // Reload of the same inline document may bind again. Navigation may not.
  const reloadInbox = [];
  third.port.onmessage = ev => reloadInbox.push(ev.data);
  await command(host, "reload");
  await flush();
  assert.deepEqual(reloadInbox.map(data => data.cmd), ["reload"]);
  host.dispatch({ graceBridge: "end", nonce: third.nonce }, host.frame.contentWindow, "null");
  host.frame.dispatch("load");
  await flush();
  const rebound = await handshake(host, third.nonce);
  rebound.postMessage({ grace: "after-reload", nonce: third.nonce });
  await flush();
  assert.equal(host.messages.at(-1), "after-reload");
  const earlyInbox = [];
  rebound.onmessage = ev => earlyInbox.push(ev.data);
  await command(host, "reload");
  await flush();
  assert.deepEqual(earlyInbox.map(data => data.cmd), ["reload"]);
  host.dispatch({ graceBridge: "end", nonce: third.nonce }, host.frame.contentWindow, "null");
  const early = await handshake(host, third.nonce);
  host.frame.dispatch("load");
  await flush();
  early.postMessage({ grace: "reload-before-load", nonce: third.nonce });
  await flush();
  assert.equal(host.messages.at(-1), "reload-before-load");

  // Guest string helpers. Expected answers come from the pointer and the
  // buffer, not from the helper under test.
  const mem = host.wasm.raw;
  const canary = mem[0];
  makeWasm.fail = true;
  assert.throws(() => host.alloc("oom"), /allocation failed/);
  assert.equal(mem[0], canary);
  makeWasm.fail = false;
  const ptr = host.alloc("ok");
  assert.notEqual(ptr, 0n);
  assert.equal(mem[0], canary);
  assert.equal(host.read(ptr), "ok");

  const page = mem.length;
  function expectRead(start, pattern) {
    const inRange = Number.isSafeInteger(start) && start >= 0 && start < pattern.length;
    const end = inRange ? pattern.indexOf(0, start) : -1;
    if (!inRange || end < 0) return { throw: true };
    return { throw: false, text: Buffer.from(pattern.subarray(start, end)).toString() };
  }
  const patterns = [
    (() => { const p = new Uint8Array(page); p.fill(1); p[100] = 0; return p; })(),
    (() => { const p = new Uint8Array(page); p.fill(2); return p; })(),
    (() => { const p = new Uint8Array(page); p.fill(3); p[page - 1] = 0; return p; })(),
  ];
  // Pointer 0 is the helper's null pointer, not a string at address 0.
  function expectPtr(start, pattern) {
    if (start === 0) return { throw: false, text: "" };
    return expectRead(start, pattern);
  }
  for (const pattern of patterns) {
    mem.set(pattern);
    for (const start of [-1, 0, 1, 99, 100, 101, page - 1, page, page + 1]) {
      const expected = expectPtr(start, pattern);
      if (expected.throw) {
        assert.throws(() => host.read(BigInt(start)), /out of bounds|not terminated/);
      } else {
        assert.equal(host.read(BigInt(start)), expected.text);
      }
    }
    const nul = pattern.indexOf(0);
    const scanTo = nul < 0 || nul < 128 ? 128 : 4;
    for (let start = 0; start < scanTo; start++) {
      const expected = expectPtr(start, pattern);
      let threw = false;
      let text = "";
      try { text = host.read(BigInt(start)); }
      catch (err) {
        threw = true;
        assert.match(err.message, /not terminated|out of bounds/);
      }
      assert.equal(threw, expected.throw);
      if (!expected.throw) assert.equal(text, expected.text);
    }
  }
  assert.equal(host.read(0n), "");

  // The injected script posts only to the parent origin and then uses the channel.
  const script = host.frame.srcdoc.match(/<script>([\s\S]*)<\/script>/)[1];
  const parentPosts = [];
  let back = 0;
  const locals = {
    parent: { postMessage(data, origin) { parentPosts.push({ data, origin }); } },
    history: { back() { back += 1; }, forward() {}, },
    location: { reload() {} },
    port: null,
  };
  locals.window = locals;
  locals.addEventListener = (type, fn) => { locals["on_" + type] = fn; };
  vm.runInNewContext(script, vm.createContext(locals), { filename: "srcdoc.js" });
  assert.equal(parentPosts.length, 1);
  assert.equal(parentPosts[0].origin, PARENT_ORIGIN);
  assert.notEqual(parentPosts[0].origin, "*");
  assert.equal(parentPosts[0].data.graceBridge, "want");
  const channel = new MessageChannel();
  locals.on_message({
    source: locals.parent,
    origin: PARENT_ORIGIN,
    data: { graceBridge: "bind", nonce: parentPosts[0].data.nonce },
    ports: [channel.port2],
  });
  await tick();
  channel.port1.postMessage({ cmd: "go_back", nonce: parentPosts[0].data.nonce });
  await tick();
  assert.equal(back, 1);
  locals.on_message({
    source: {},
    origin: PARENT_ORIGIN,
    data: { graceBridge: "bind", nonce: parentPosts[0].data.nonce },
    ports: [new MessageChannel().port2],
  });
  channel.port1.postMessage({ cmd: "go_back", nonce: "nope" });
  await tick();
  assert.equal(back, 1);

  // Every order of bridge events up to length 4. The expected answer is the
  // rule: a command is delivered, and a frame message is accepted, only while
  // the latest inline document is still bound. Navigation and load_url drop it.
  const events = ["load_html", "handshake", "command", "message", "navigate", "load_url", "reload"];
  function oracle(trace) {
    let phase = "unbound";
    const delivered = [];
    const accepted = [];
    for (const ev of trace) {
      if (ev === "load_html") phase = "pending";
      else if (ev === "handshake" && phase === "pending") phase = "bound";
      else if (ev === "navigate" || ev === "load_url") phase = "dropped";
      else if (ev === "reload" && phase === "bound") phase = "bound";
      else if (ev === "command") delivered.push(phase === "bound");
      else if (ev === "message") accepted.push(phase === "bound");
    }
    return { delivered, accepted };
  }
  const orderHost = await bootHost();
  async function runTrace(trace) {
    orderHost.reset();
    const box = orderHost;
    let nonce = "";
    let port = null;
    const delivered = [];
    const accepted = [];
    for (const ev of trace) {
      if (ev === "load_html") {
        port = null;
        await command(box, "load_html", "<p>n</p>", "");
        await flush();
        nonce = nonceOf(box.frame);
      } else if (ev === "handshake") {
        if (nonce && box.frame.srcdoc.includes(nonce)) {
          box.posts.length = 0;
          box.dispatch({ graceBridge: "want", nonce }, box.frame.contentWindow, "null");
          await flush();
          const bind = box.posts.find(p => p.data && p.data.graceBridge === "bind");
          if (bind) {
            port = bind.ports[0];
            port.postMessage({ graceBridge: "ready", nonce });
            await flush();
          }
        }
      } else if (ev === "navigate") {
        box.frame.dispatch("load");
        port = null;
        await flush();
      } else if (ev === "load_url") {
        await command(box, "load_url", "https://example.test/away");
        port = null;
        await flush();
      } else if (ev === "reload") {
        const seen = [];
        if (port) port.onmessage = evn => seen.push(evn.data);
        await command(box, "reload");
        await flush();
        if (seen.some(data => data && data.cmd === "reload") && nonce) {
          box.dispatch({ graceBridge: "end", nonce }, box.frame.contentWindow, "null");
          box.frame.dispatch("load");
          await flush();
          box.posts.length = 0;
          box.dispatch({ graceBridge: "want", nonce }, box.frame.contentWindow, "null");
          await flush();
          const bind = box.posts.find(p => p.data && p.data.graceBridge === "bind");
          if (bind) {
            port = bind.ports[0];
            port.postMessage({ graceBridge: "ready", nonce });
            await flush();
          } else port = null;
        }
      } else if (ev === "command") {
        const seen = [];
        if (port) port.onmessage = evn => seen.push(evn.data);
        box.posts.length = 0;
        await command(box, "go_back");
        await flush();
        const viaPort = seen.some(data => data && data.cmd === "go_back");
        const viaWindow = box.posts.some(p => p.data && p.data.cmd === "go_back");
        delivered.push(viaPort || viaWindow);
        for (const post of box.posts) assert.notEqual(post.targetOrigin, "*");
      } else if (ev === "message") {
        const mark = box.messages.length;
        if (port) port.postMessage({ grace: "m", nonce });
        box.dispatch({ grace: "m", nonce: nonce || "x" }, box.frame.contentWindow, "null");
        await flush();
        const gain = box.messages.length - mark;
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
    const actual = await runTrace(trace);
    const expected = oracle(trace);
    assert.deepEqual(actual, expected, JSON.stringify(trace));
    checked += 1;
  }
  assert.equal(checked, events.length ** 1 + events.length ** 2 + events.length ** 3 + events.length ** 4);

  // A good binding is reachable: the enumeration above includes it, and this
  // explicit trace keeps that from being an accident of an empty oracle.
  const good = await runTrace(["load_html", "handshake", "command", "message"]);
  assert.deepEqual(good, { delivered: [true], accepted: [true] });
  const dropped = await runTrace(["load_html", "handshake", "navigate", "command", "message"]);
  assert.deepEqual(dropped.delivered.slice(-1), [false]);
  assert.deepEqual(dropped.accepted.slice(-1), [false]);

  const fileHost = await bootHost("null");
  await command(fileHost, "load_html", "<p>file</p>", "");
  await flush();
  assert.match(fileHost.frame.srcdoc, /const parentOrigin = "null"/);
  assert.doesNotMatch(fileHost.frame.srcdoc, /postMessage\([^)]*["']\*["']/);

  console.log("web_host_bridge_tests: ok (" + checked + " event orders)");
})().catch(err => {
  console.error(err);
  process.exit(1);
});
