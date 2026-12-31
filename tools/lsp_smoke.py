#!/usr/bin/env python3
"""Smoke test for the built-in `grace lsp` JSON-RPC 2.0 server.

Exercises initialize, textDocument/didOpen diagnostics (clean and failing
sources), shutdown, and exit over stdio with Content-Length framing.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GRACE = os.environ.get("GRACE", str(ROOT / "build/grace"))


def frame(obj):
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def read_frames(stream):
    while True:
        headers = {}
        while True:
            line = stream.readline()
            if not line:
                return
            if line in (b"\r\n", b"\n"):
                break
            key, _, value = line.decode("ascii").partition(":")
            headers[key.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            continue
        yield json.loads(stream.read(length).decode("utf-8"))


def main():
    if not os.path.isfile(GRACE) or not os.access(GRACE, os.X_OK):
        print(f"error: {GRACE} not found; run 'sh bootstrap/build.sh' first", file=sys.stderr)
        return 1

    proc = subprocess.Popen(
        [GRACE, "lsp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
    )
    messages = read_frames(proc.stdout)

    def send(obj):
        proc.stdin.write(frame(obj))
        proc.stdin.flush()

    def next_response(expected_id):
        for msg in messages:
            if msg.get("id") == expected_id:
                return msg
        raise RuntimeError(f"no response for id={expected_id}")

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
    init = next_response(1)
    caps = init.get("result", {}).get("capabilities", {})
    assert caps.get("textDocumentSync") == 1, f"unexpected capabilities: {caps}"
    assert caps.get("documentFormattingProvider") is True, f"unexpected capabilities: {caps}"
    print("ok: initialize advertised capabilities")

    clean_uri = "file:///tmp/grace_lsp_clean.grace"
    send({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": clean_uri, "languageId": "grace", "version": 1,
                                    "text": "fn main() {\n    println(\"ok\")\n}\n"}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == clean_uri:
            assert msg["params"]["diagnostics"] == [], f"unexpected diagnostics: {msg}"
            break
    else:
        raise RuntimeError("no diagnostics published for clean source")
    print("ok: clean source published 0 diagnostics")

    bad_uri = "file:///tmp/grace_lsp_bad.grace"
    send({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": bad_uri, "languageId": "grace", "version": 1,
                                    "text": "fn main() {\n    let x: i64 = \"not an int\"\n}\n"}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == bad_uri:
            assert len(msg["params"]["diagnostics"]) > 0, "expected diagnostics for invalid source"
            break
    else:
        raise RuntimeError("no diagnostics published for invalid source")
    print("ok: invalid source published diagnostics")

    send({"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None})
    assert next_response(2).get("result") is None, "unexpected shutdown result"
    send({"jsonrpc": "2.0", "method": "exit", "params": None})
    proc.stdin.close()
    rc = proc.wait(timeout=10)
    assert rc == 0, f"lsp exited with {rc}: {proc.stderr.read().decode(errors='replace')}"
    print("ok: shutdown and exit completed")
    print("grace lsp smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
