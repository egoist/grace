// Disposable headless Chrome verification for runtime/ui_web_host.js.
// Uses only loopback HTTP fixtures, a temporary Chrome profile, and Node stdlib.
// Run manually: node tests/web_host_browser_check.js
"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const HOST_JS = path.join(__dirname, "..", "runtime", "ui_web_host.js");
const CHROME_CANDIDATES = [
  process.env.CHROME_BIN,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].filter(Boolean);

function findChrome() {
  for (const bin of CHROME_CANDIDATES) {
    if (fs.existsSync(bin)) return bin;
  }
  throw new Error("No Chrome/Chromium binary found (set CHROME_BIN to override)");
}

function buildHarnessHTML(hostSource, origin) {
  return `<!doctype html>
<html>
<head><meta charset="utf-8"><title>grace web host browser check</title></head>
<body>
<div id="grace-root"><iframe id="wv" data-gr-view data-gr="1" style="width:320px;height:120px;border:0"></iframe></div>
<script>
window.__results = { messages: [], errors: [], awayRan: false, evalInAway: false };
window.addEventListener("error", e => window.__results.errors.push("error:" + e.message));
window.addEventListener("unhandledrejection", e => window.__results.errors.push("rejection:" + String(e.reason)));
window.__wasmMem = new WebAssembly.Memory({ initial: 2 });
let __bump = 16;
const __enc = new TextEncoder(), __dec = new TextDecoder();
const __wasm = {
  memory: window.__wasmMem,
  grace_web_alloc(n) {
    const size = Number(n);
    const ptr = __bump;
    __bump += size;
    if (__bump >= window.__wasmMem.buffer.byteLength) return 0n;
    return BigInt(ptr);
  },
  grace_web_free() {},
  grace_web_webview_msg(idx, ptr) {
    const buf = new Uint8Array(window.__wasmMem.buffer);
    const start = Number(ptr);
    const end = buf.indexOf(0, start);
    window.__results.messages.push({ idx: Number(idx), text: __dec.decode(buf.subarray(start, end)) });
  },
  grace_web_frame() { return 0n; },
  start() { return 0n; },
};
let __grace = null;
WebAssembly.instantiate = async (_bytes, imports) => {
  __grace = imports.grace;
  return { instance: { exports: __wasm } };
};
window.__writeC = (text) => {
  const bytes = __enc.encode(text);
  const ptr = Number(__wasm.grace_web_alloc(BigInt(bytes.length + 1)));
  const buf = new Uint8Array(window.__wasmMem.buffer);
  buf.set(bytes, ptr);
  buf[ptr + bytes.length] = 0;
  return BigInt(ptr);
};
window.__cmd = (cmd, arg = "", base = "") => {
  __grace.grace_js_webview_cmd(window.__writeC("wv"), window.__writeC(cmd), window.__writeC(arg), window.__writeC(base));
};
window.__bootReady = (async () => {
  // Load host script from the same script tag after overriding WebAssembly.instantiate.
  ${hostSource}
  await window.__graceBootWeb({ wasmBase64: "AA==" });
  return true;
})();
window.__runChecks = async () => {
  await window.__bootReady;
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const waitFor = async (pred, label, timeout = 3000) => {
    const end = Date.now() + timeout;
    while (Date.now() < end) {
      if (pred()) return;
      await wait(20);
    }
    throw new Error("timeout waiting for: " + label + " (messages=" + JSON.stringify(window.__results.messages) + ", errors=" + JSON.stringify(window.__results.errors) + ")");
  };
  const frame = document.getElementById("wv");
  const summary = {};

  // 1. Load inline HTML with startup message + colliding lexical names.
  const inlineHTML = \`<p id="p">inline</p><script>
    const nonce = "app-nonce";
    const parentOrigin = "app-origin";
    let port = "app-port";
    window.grace.postMessage("early-boot");
    window.addEventListener("load", () => window.grace.postMessage("inline-loaded"));
  <\\/script>\`;
  window.__cmd("load_html", inlineHTML, "");
  await waitFor(() => window.__results.messages.some(m => m.text === "early-boot") &&
                      window.__results.messages.some(m => m.text === "inline-loaded"), "initial round-trip");
  const firstNonce = (frame.srcdoc.match(/const nonce = "([0-9a-f]+)"/) || [])[1];
  assert(firstNonce, "missing nonce");
  window.__cmd("eval_js", 'window.grace.postMessage("from-eval")');
  await waitFor(() => window.__results.messages.some(m => m.text === "from-eval"), "eval_js round-trip");
  summary.initialRoundTrip = window.__results.messages.map(m => m.text);

  // 2. Reload bound inline view -> fresh nonce and working bridge.
  const beforeReload = window.__results.messages.length;
  window.__cmd("reload", "", "");
  await waitFor(() => window.__results.messages.slice(beforeReload).some(m => m.text === "inline-loaded"), "reload rebind");
  const reloadNonce = (frame.srcdoc.match(/const nonce = "([0-9a-f]+)"/) || [])[1];
  if (reloadNonce === firstNonce) throw new Error("reload reused old nonce");
  summary.reloadFreshNonce = true;
  summary.reloadMessages = window.__results.messages.slice(beforeReload).map(m => m.text);

  // 3. Navigate away from about:srcdoc while srcdoc attribute stays set.
  const beforeNav = window.__results.messages.length;
  const awayURL = ${JSON.stringify(origin + "/away")};
  window.__cmd("eval_js", "location.href = " + JSON.stringify(awayURL));
  await wait(400);
  if (!frame.hasAttribute("srcdoc")) throw new Error("expected srcdoc attribute to remain after in-frame navigation");
  window.__cmd("eval_js", "parent.postMessage({ graceBridge: 'eval-in-away' }, '*')");
  await wait(250);
  summary.srcdocRemainedAfterNav = true;
  summary.messagesAfterNav = window.__results.messages.slice(beforeNav).map(m => m.text);
  if (summary.messagesAfterNav.length > 0) throw new Error("accepted message after navigation: " + JSON.stringify(summary.messagesAfterNav));

  // 4. Fresh load_html after navigation rebinds cleanly with a new nonce.
  const beforeRebind = window.__results.messages.length;
  window.__cmd("load_html", '<p>rebound</p><script>window.grace.postMessage("after-rebind");<\\/script>', "");
  await waitFor(() => window.__results.messages.slice(beforeRebind).some(m => m.text === "after-rebind"), "fresh rebind");
  const thirdNonce = (frame.srcdoc.match(/const nonce = "([0-9a-f]+)"/) || [])[1];
  if (thirdNonce === reloadNonce) throw new Error("rebind reused old nonce");
  summary.rebindFreshNonce = true;

  // 5. load_url removes srcdoc and rejects commands/messages.
  const beforeUrl = window.__results.messages.length;
  window.__cmd("load_url", awayURL, "");
  await wait(400);
  if (frame.hasAttribute("srcdoc")) throw new Error("srcdoc remained after load_url");
  window.__cmd("eval_js", "parent.postMessage({ graceBridge: 'eval-in-away' }, '*')");
  await wait(250);
  summary.srcdocRemovedOnLoadUrl = true;
  summary.messagesAfterLoadUrl = window.__results.messages.slice(beforeUrl).map(m => m.text);
  if (summary.messagesAfterLoadUrl.length > 0) throw new Error("accepted message after load_url");

  // 6. Moving a keyed inline WebView via insertBefore (reconciliation) starts a fresh binding.
  const mvCss = window.__writeC("");
  const mvBody1 = window.__writeC('<div data-gr-key="a">a</div><iframe id="wv" data-gr-key="v" data-gr-view data-gr="1"></iframe>');
  __grace.grace_js_commit(mvCss, mvBody1);
  const movedEl = document.getElementById("wv");
  const mvBefore = window.__results.messages.length;
  __grace.grace_js_webview_cmd(
    window.__writeC("wv"),
    window.__writeC("load_html"),
    window.__writeC('<p>mv</p><script>window.grace.postMessage("mv-live");<\\/script>'),
    window.__writeC("")
  );
  await waitFor(() => window.__results.messages.slice(mvBefore).some(m => m.text === "mv-live"), "keyed wv initial bind");
  const mvNonce1 = (movedEl.srcdoc.match(/const nonce = "([0-9a-f]+)"/) || [])[1];
  const mvAfter = window.__results.messages.length;
  const mvBody2 = window.__writeC('<iframe id="wv" data-gr-key="v" data-gr-view data-gr="1"></iframe><div data-gr-key="a">a</div>');
  __grace.grace_js_commit(mvCss, mvBody2);
  await waitFor(() => window.__results.messages.slice(mvAfter).some(m => m.text === "mv-live"), "moved keyed wv rebind");
  const mvNonce2 = (movedEl.srcdoc.match(/const nonce = "([0-9a-f]+)"/) || [])[1];
  if (mvNonce2 === mvNonce1) throw new Error("moved keyed WebView reused old nonce");
  summary.movedKeyedRebindFreshNonce = true;

  summary.errors = window.__results.errors;
  summary.ok = window.__results.errors.length === 0;
  return summary;
};
function assert(cond, msg) { if (!cond) throw new Error(msg); }
</script>
</body>
</html>`;
}

async function runCDP(port, pageUrl) {
  const listRes = await fetch(`http://127.0.0.1:${port}/json/list`);
  const targets = await listRes.json();
  const page = targets.find(t => t.type === "page") || targets[0];
  assert.ok(page && page.webSocketDebuggerUrl, "no CDP page target");

  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  let id = 0;
  const pending = new Map();
  const awayHits = [];
  ws.addEventListener("message", ev => {
    const msg = JSON.parse(String(ev.data));
    if (msg.method === "Runtime.consoleAPICalled") {
      const text = (msg.params.args || []).map(a => a.value ?? a.description ?? "").join(" ");
      if (text.includes("AWAY_EVAL")) awayHits.push(text);
    }
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result);
    }
  });
  const call = (method, params = {}) => new Promise((resolve, reject) => {
    const cid = ++id;
    pending.set(cid, { resolve, reject });
    ws.send(JSON.stringify({ id: cid, method, params }));
  });
  try {
    await call("Runtime.enable");
    await call("Page.enable");
    await call("Page.navigate", { url: pageUrl });
    await new Promise(r => setTimeout(r, 300));
    const evalRes = await call("Runtime.evaluate", {
      expression: "window.__runChecks()",
      awaitPromise: true,
      returnByValue: true,
    });
    if (evalRes.exceptionDetails) {
      throw new Error("Browser check threw: " + (evalRes.exceptionDetails.exception?.description || evalRes.exceptionDetails.text));
    }
    return { summary: evalRes.result.value, awayHits };
  } finally {
    ws.close();
  }
}

(async () => {
  const chromeBin = findChrome();
  const hostSource = fs.readFileSync(HOST_JS, "utf8");
  let awayLoads = 0;
  const awayMessages = [];
  const server = http.createServer((req, res) => {
    if (req.url.startsWith("/away-msg")) {
      awayMessages.push(req.url);
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.url === "/away") {
      awayLoads += 1;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><body><p>away</p><script>
        window.addEventListener("message", e => {
          fetch("/away-msg?data=" + encodeURIComponent(JSON.stringify(e.data))).catch(() => {});
        });
        try {
          parent.postMessage({ grace: "from-away", nonce: "fake" }, "*");
          parent.postMessage({ graceBridge: "bind", nonce: "fake" }, "*");
        } catch (e) {}
      </script></body></html>`);
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(buildHarnessHTML(hostSource, `http://127.0.0.1:${server.address().port}`));
  });
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "grace-browser-check-"));
  const chrome = spawn(chromeBin, [
    "--headless=new",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-gpu",
    "--disable-background-networking",
    "--remote-debugging-port=0",
    `--user-data-dir=${profileDir}`,
    "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });

  try {
    const debugPort = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => reject(new Error("Chrome did not start CDP port")), 10000);
      chrome.stderr.on("data", chunk => {
        buf += String(chunk);
        const m = buf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
        if (m) {
          clearTimeout(timer);
          resolve(Number(m[1]));
        }
      });
      chrome.once("exit", code => {
        clearTimeout(timer);
        reject(new Error("Chrome exited early with code " + code + ": " + buf));
      });
    });

    const { summary, awayHits } = await runCDP(debugPort, origin + "/");
    summary.awayLoads = awayLoads;
    summary.awayMessages = awayMessages;
    summary.awayEvalHits = awayHits.length;
    assert.equal(summary.ok, true, "browser errors: " + JSON.stringify(summary.errors));
    assert.ok(summary.awayLoads >= 2, "expected at least 2 loads of /away (nav + load_url), got " + summary.awayLoads);
    assert.deepEqual(awayMessages, [], "away page received host messages: " + JSON.stringify(awayMessages));
    assert.equal(awayHits.length, 0);
    console.log("web_host_browser_check: ok " + JSON.stringify(summary));
  } finally {
    chrome.kill("SIGTERM");
    await new Promise(r => chrome.once("exit", r));
    server.close();
    fs.rmSync(profileDir, { recursive: true, force: true });
  }
})().catch(err => {
  console.error(err);
  process.exit(1);
});
