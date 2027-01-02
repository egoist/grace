#!/usr/bin/env python3
"""Smoke test for the built-in `grace lsp` JSON-RPC 2.0 server.

Exercises initialize, textDocument/didOpen diagnostics (clean and failing
sources), shutdown, and exit over stdio with Content-Length framing.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_GRACE = (
    ROOT / "build/grace.exe"
    if os.name == "nt" and (ROOT / "build/grace.exe").is_file()
    else ROOT / "build/grace"
)
GRACE = os.environ.get("GRACE", str(_DEFAULT_GRACE))


def frame(obj, compact=True, ensure_ascii=False):
    if compact:
        body = json.dumps(obj, separators=(",", ":"), ensure_ascii=ensure_ascii).encode("utf-8")
    else:
        body = json.dumps(obj, ensure_ascii=ensure_ascii).encode("utf-8")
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

    def send(obj, compact=True, ensure_ascii=False):
        proc.stdin.write(frame(obj, compact=compact, ensure_ascii=ensure_ascii))
        proc.stdin.flush()

    def next_response(expected_id):
        for msg in messages:
            if msg.get("id") == expected_id:
                return msg
        raise RuntimeError(f"no response for id={expected_id}")

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
    init = next_response(1)
    caps = init.get("result", {}).get("capabilities", {})
    assert caps.get("textDocumentSync") == 2, f"unexpected capabilities: {caps}"
    assert caps.get("completionProvider", {}).get("triggerCharacters") == [".", ":"], f"unexpected capabilities: {caps}"
    assert caps.get("renameProvider") is True, f"unexpected capabilities: {caps}"
    assert init.get("result", {}).get("serverInfo", {}).get("version") == "0.5.0", f"unexpected serverInfo: {init}"
    assert caps.get("experimental", {}).get("semanticCrossPackage") is False, f"unexpected experimental caps: {caps}"
    assert caps.get("documentFormattingProvider") is True, f"unexpected capabilities: {caps}"
    for key in ("documentSymbolProvider", "definitionProvider", "hoverProvider",
                "referencesProvider", "workspaceSymbolProvider"):
        assert caps.get(key) is True, f"unexpected capabilities: {caps}"
    print("ok: initialize advertised capabilities (sync=2, completion, rename, references, workspaceSymbol)")

    clean_uri = "file:///tmp/grace_lsp_clean.grace"
    clean_src = (
        "static mut COUNTER: i64 = 0\n"
        "extern \"C\" fn c_add(a: i64, b: i64) -> i64 { a + b }\n"
        "fn helper(x: i64) -> i64 {\n"
        "    let local_only = 1\n"
        "    let _ = \"\"\"\n"
        "fn fake_in_str() {}\n"
        "\"\"\"\n"
        "    /*\n"
        "fn fake_comment() {}\n"
        "    */\n"
        "    x + local_only\n"
        "}\n"
        "\n"
        "fn main() {\n"
        "    println(helper(c_add(COUNTER, 41)))\n"
        "}\n"
    )
    send({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": clean_uri, "languageId": "grace", "version": 1,
                                    "text": clean_src}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == clean_uri:
            assert msg["params"]["diagnostics"] == [], f"unexpected diagnostics: {msg}"
            break
    else:
        raise RuntimeError("no diagnostics published for clean source")
    print("ok: clean source published 0 diagnostics")

    doc_syms = {
        "jsonrpc": "2.0", "id": 3, "method": "textDocument/documentSymbol",
        "params": {"textDocument": {"uri": clean_uri}},
    }
    send(doc_syms)
    syms = next_response(3).get("result", [])
    assert [s["name"] for s in syms] == ["COUNTER", "c_add", "helper", "main"], f"unexpected symbols: {syms}"
    assert syms[0]["selectionRange"]["start"]["character"] == len("static mut "), f"bad static mut col: {syms[0]}"
    assert syms[1]["selectionRange"]["start"]["character"] == len('extern "C" fn '), f"bad extern fn col: {syms[1]}"
    print("ok: documentSymbol parsed static mut, extern C fn, and ignored body/comment decls")

    def_pos = {"line": 14, "character": 14}
    send({"jsonrpc": "2.0", "id": 4, "method": "textDocument/definition",
          "params": {"textDocument": {"uri": clean_uri}, "position": def_pos}})
    defn = next_response(4).get("result")
    assert defn and defn["range"]["start"]["line"] == 2 and defn["range"]["start"]["character"] == 3, f"unexpected definition: {defn}"
    send({"jsonrpc": "2.0", "id": 5, "method": "textDocument/hover",
          "params": {"textDocument": {"uri": clean_uri}, "position": def_pos}})
    hover = next_response(5).get("result", {})
    assert "fn helper" in hover.get("contents", {}).get("value", ""), f"unexpected hover: {hover}"
    print("ok: definition and hover resolved symbol")

    # Null definition/hover on blank line must return valid JSON with result: null
    blank_pos = {"line": 12, "character": 0}
    send({"jsonrpc": "2.0", "id": 7, "method": "textDocument/definition",
          "params": {"textDocument": {"uri": clean_uri}, "position": blank_pos}})
    null_def = next_response(7)
    assert null_def.get("result") is None, f"expected null definition: {null_def}"
    send({"jsonrpc": "2.0", "id": 8, "method": "textDocument/hover",
          "params": {"textDocument": {"uri": clean_uri}, "position": blank_pos}})
    null_hover = next_response(8)
    assert null_hover.get("result") is None, f"expected null hover: {null_hover}"
    print("ok: null hover and definition returned valid JSON")

    # Formatting an open buffer that SHRINKS in line count must replace the full
    # original range without leaving duplicated trailing lines.
    def apply_text_edits(text, edits):
        lines = text.splitlines(keepends=True)
        def utf16_to_py_idx(line_str, u16_col):
            u = 0
            for idx, ch in enumerate(line_str):
                if u >= u16_col:
                    return idx
                u += 2 if ord(ch) > 0xFFFF else 1
            return len(line_str)
        def offset(pos):
            ln, ch = pos["line"], pos["character"]
            base = sum(len(lines[i]) for i in range(min(ln, len(lines))))
            if ln < len(lines):
                return base + utf16_to_py_idx(lines[ln], ch)
            return base + ch
        for ed in reversed(edits):
            s = offset(ed["range"]["start"])
            e = offset(ed["range"]["end"])
            text = text[:s] + ed["newText"] + text[e:]
        return text

    shrink_uri = "file:///tmp/grace_lsp_shrink.grace"
    shrink_src = "fn a() -> i64 {\n    1   \n}\n\n\n\n\nfn b() -> i64 {\n    2\n}\n"
    expected_fmt = "fn a() -> i64 {\n    1\n}\n\n\nfn b() -> i64 {\n    2\n}\n"
    send({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": shrink_uri, "languageId": "grace", "version": 1,
                                    "text": shrink_src}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == shrink_uri:
            break
    send({"jsonrpc": "2.0", "id": 9, "method": "textDocument/formatting",
          "params": {"textDocument": {"uri": shrink_uri}, "options": {"tabSize": 4, "insertSpaces": True}}})
    shrink_edits = next_response(9).get("result")
    assert shrink_edits and len(shrink_edits) == 1, f"unexpected shrink formatting edits: {shrink_edits}"
    applied = apply_text_edits(shrink_src, shrink_edits)
    assert applied == expected_fmt, f"formatting duplicated/corrupted text:\nGOT: {applied!r}\nEXP: {expected_fmt!r}"
    print("ok: documentFormatting shrank buffer cleanly without trailing duplication")

    # Requesting documentSymbol for an earlier open URI must still use that URI's buffer
    send({"jsonrpc": "2.0", "id": 10, "method": "textDocument/documentSymbol",
          "params": {"textDocument": {"uri": clean_uri}}})
    syms_again = next_response(10).get("result", [])
    assert [s["name"] for s in syms_again] == ["COUNTER", "c_add", "helper", "main"], f"multi-doc symbols mixed up: {syms_again}"
    print("ok: multi-document buffer map preserved earlier document")

    real_file = ROOT / "examples" / "cli_grep_tool.grace"
    real_uri = real_file.as_uri()
    send({"jsonrpc": "2.0", "id": 6, "method": "textDocument/formatting",
          "params": {"textDocument": {"uri": real_uri}, "options": {"tabSize": 4, "insertSpaces": True}}})
    edits = next_response(6).get("result")
    assert edits and len(edits) == 1 and len(edits[0]["newText"]) > 0, f"unexpected formatting: {edits}"
    print("ok: documentFormatting returned full-document edit")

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

    # Malformed package.grace must publish a manifest_parse diagnostic on EVERY
    # edit (never suppressed forever in a long-lived LSP), and clear once fixed.
    with tempfile.TemporaryDirectory(prefix="grace_lsp_pkg_") as td:
        td_p = Path(td)
        (td_p / "src").mkdir()
        pkg_file = td_p / "package.grace"
        src_file = td_p / "src" / "main.grace"
        pkg_file.write_text('Package {\n    name: "app"\n    arith: .Bogus\n}\n')
        src_text = "fn main() -> i64 { 0 }\n"
        src_file.write_text(src_text)
        pkg_uri = src_file.as_uri()
        for ver in (1, 2):
            method = "textDocument/didOpen" if ver == 1 else "textDocument/didChange"
            if ver == 1:
                params = {"textDocument": {"uri": pkg_uri, "languageId": "grace", "version": ver, "text": src_text}}
            else:
                params = {"textDocument": {"uri": pkg_uri, "version": ver}, "contentChanges": [{"text": src_text}]}
            send({"jsonrpc": "2.0", "method": method, "params": params})
            for msg in messages:
                if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == pkg_uri:
                    diags = msg["params"]["diagnostics"]
                    assert any("manifest_parse" in d.get("message", "") for d in diags), (
                        f"expected manifest_parse on ver={ver}, got: {diags}"
                    )
                    break
            else:
                raise RuntimeError(f"no diagnostics published for invalid manifest ver={ver}")
        pkg_file.write_text('Package {\n    name: "app"\n    arith: .Trap\n}\n')
        send({"jsonrpc": "2.0", "method": "textDocument/didChange",
              "params": {"textDocument": {"uri": pkg_uri, "version": 3},
                         "contentChanges": [{"text": src_text}]}})
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == pkg_uri:
                assert msg["params"]["diagnostics"] == [], f"manifest_parse did not clear: {msg}"
                break
        else:
            raise RuntimeError("no diagnostics published after fixing manifest")
    print("ok: invalid manifest published manifest_parse repeatedly and cleared when fixed")

    # Incremental sync (textDocumentSync=2), completion and rename.
    incr_uri = "file:///tmp/grace_lsp_incr.grace"
    incr_src = (
        "// 注释 alpha\n"
        "fn alpha() -> i64 {\n"
        "    let tag = \"alpha\"\n"
        "    1\n"
        "}\n"
    )
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": incr_uri, "languageId": "grace", "version": 1,
                                    "text": incr_src}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == incr_uri:
            assert not any(d.get("severity") == 1 for d in msg["params"]["diagnostics"]), msg
            break
    else:
        raise RuntimeError("no diagnostics published for incremental source")

    # Replace byte `1` at line 3 col 4..5 with `42` (UTF-16 <-> byte conversion
    # must handle the non-ASCII comment on line 0 without shifting later lines).
    send({
        "jsonrpc": "2.0", "method": "textDocument/didChange",
        "params": {"textDocument": {"uri": incr_uri, "version": 2},
                   "contentChanges": [{"range": {"start": {"line": 3, "character": 4},
                                                 "end": {"line": 3, "character": 5}},
                                       "text": "42"}]},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == incr_uri:
            assert not any(d.get("severity") == 1 for d in msg["params"]["diagnostics"]), msg
            break
    else:
        raise RuntimeError("no diagnostics published after incremental edit")
    incr_syms = {"jsonrpc": "2.0", "id": 11, "method": "textDocument/documentSymbol",
                 "params": {"textDocument": {"uri": incr_uri}}}
    send(incr_syms)
    assert [s["name"] for s in next_response(11).get("result", [])] == ["alpha"], (
        "incremental buffer state diverged"
    )
    print("ok: incremental didChange preserved UTF-8 offsets and buffer state")

    send({"jsonrpc": "2.0", "id": 12, "method": "textDocument/completion",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 4, "character": 0}}})
    labels = [it["label"] for it in next_response(12).get("result", [])]
    assert "alpha" in labels and "fn" in labels, f"unexpected completions: {labels}"
    send({"jsonrpc": "2.0", "id": 13, "method": "textDocument/completion",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 1, "character": 6}}})
    prefix_labels = [it["label"] for it in next_response(13).get("result", [])]
    assert prefix_labels == ["alpha"], f"unexpected prefix completions: {prefix_labels}"
    print("ok: completion returned keywords, declarations and prefix matches")

    send({"jsonrpc": "2.0", "id": 14, "method": "textDocument/rename",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 1, "character": 3}, "newName": "beta"}})
    ren = next_response(14).get("result", {})
    edits = ren.get("changes", {}).get(incr_uri, [])
    assert len(edits) == 1, f"rename touched comments/strings or missed occurrences: {edits}"
    assert edits[0]["range"]["start"] == {"line": 1, "character": 3}, f"bad rename range: {edits}"
    assert apply_text_edits(incr_src.replace("    1\n", "    42\n"), edits) == (
        "// 注释 alpha\nfn beta() -> i64 {\n    let tag = \"alpha\"\n    42\n}\n"
    ), "rename corrupted comments or strings"
    send({"jsonrpc": "2.0", "id": 15, "method": "textDocument/rename",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 1, "character": 3}, "newName": "9bad"}})
    bad_ren = next_response(15)
    assert bad_ren.get("error", {}).get("code") == -32602, f"expected invalid rename error: {bad_ren}"
    print("ok: rename skipped strings/comments and rejected invalid identifier")

    # 1. Regression: rename must ignore triple-quoted strings, NOT skip code after
    #    multi-line `/* ... */` comments, and reject numeric literals, keywords, and
    #    cursor-inside-string/comment rename targets.
    edge_uri = "file:///tmp/grace_lsp_edges.grace"
    edge_src = (
        "fn alpha() -> i64 {\n"
        "    let s = \"\"\"\n"
        "alpha inside triple string\n"
        "\"\"\"\n"
        "    /*\n"
        "    alpha inside block comment\n"
        "    */\n"
        "    let _ = \"中文😀\"; alpha()\n"
        "    let n = 123\n"
        "    n\n"
        "}\n"
        "fn also() -> i64 { 0 }\n"
    )
    # Use spaced JSON (`compact=False`) AND `\uXXXX` escapes (`ensure_ascii=True`)!
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": edge_uri, "languageId": "grace", "version": 1,
                                    "text": edge_src}},
    }, compact=False, ensure_ascii=True)
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == edge_uri:
            break
    else:
        raise RuntimeError("no diagnostics published for spaced/unicode didOpen")

    # Line 7: `    let _ = "中文😀"; alpha()`
    # UTF-16 column of `alpha`: len("    let _ = \"") (13) + 1(中) + 1(文) + 2(😀) + len("\"; ") (3) = 20.
    u16_alpha_col = 20
    send({"jsonrpc": "2.0", "id": 16, "method": "textDocument/definition",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 2}}}, compact=False)
    edef = next_response(16).get("result")
    assert edef and edef["range"]["start"] == {"line": 0, "character": 3}, f"UTF-16 definition failed: {edef}"
    send({"jsonrpc": "2.0", "id": 17, "method": "textDocument/hover",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 2}}}, compact=False)
    ehov = next_response(17).get("result", {})
    assert "fn alpha" in ehov.get("contents", {}).get("value", ""), f"UTF-16 hover failed: {ehov}"

    # Mid-word completion at `al|pha` (UTF-16 col 22 on line 7 -> prefix "al") must return BOTH `alpha` and `also`!
    send({"jsonrpc": "2.0", "id": 18, "method": "textDocument/completion",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 2}}}, compact=False)
    mid_labels = [it["label"] for it in next_response(18).get("result", [])]
    assert "alpha" in mid_labels and "also" in mid_labels, f"mid-word UTF-16 completion failed: {mid_labels}"
    print("ok: UTF-16 definition, hover, and mid-word completion (`al|pha`) succeeded")

    # Rename from UTF-16 offset after non-ASCII + emoji: must rename BOTH line 0 AND line 7
    # (after multi-line `/* ... */`), while skipping `"""..."""` (line 2) and `/* ... */` (line 5)!
    send({"jsonrpc": "2.0", "id": 19, "method": "textDocument/rename",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 1},
                     "newName": "gamma"}}, compact=False)
    eren = next_response(19).get("result", {})
    eedits = eren.get("changes", {}).get(edge_uri, [])
    assert len(eedits) == 2, f"expected 2 rename edits (decl + call after block comment), got: {eedits}"
    assert eedits[0]["range"]["start"] == {"line": 0, "character": 3}, eedits
    assert eedits[1]["range"]["start"] == {"line": 7, "character": u16_alpha_col}, eedits
    renamed_src = apply_text_edits(edge_src, eedits)
    assert "alpha inside triple string" in renamed_src, renamed_src
    assert "alpha inside block comment" in renamed_src, renamed_src
    assert 'let _ = "中文😀"; gamma()' in renamed_src, renamed_src
    print("ok: rename skipped triple-string/block-comment and renamed UTF-16 call after block comment")

    # Reject renaming numeric literal (`123`), keyword target (`fn`), keyword newName (`fn`),
    # and cursors inside triple string, block comment, regular string (`"alpha"`), and line comment (`// 注释 alpha`)!
    reject_cases = [
        (20, edge_uri, {"line": 8, "character": 13}, "num_lit", "numeric literal 123"),
        (21, edge_uri, {"line": 0, "character": 0}, "my_fn", "keyword target fn"),
        (22, edge_uri, {"line": 0, "character": 3}, "fn", "keyword newName fn"),
        (23, edge_uri, {"line": 2, "character": 2}, "gamma", "cursor inside triple string"),
        (24, edge_uri, {"line": 5, "character": 6}, "gamma", "cursor inside block comment"),
        (25, incr_uri, {"line": 2, "character": 16}, "gamma", "cursor inside regular string"),
        (26, incr_uri, {"line": 0, "character": 7}, "gamma", "cursor inside line comment"),
    ]
    for rid, target_uri, pos, new_nm, desc in reject_cases:
        send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/rename",
              "params": {"textDocument": {"uri": target_uri}, "position": pos, "newName": new_nm}}, compact=False)
        r = next_response(rid)
        assert r.get("error", {}).get("code") == -32602, f"expected -32602 for {desc}, got: {r}"
    print("ok: rename rejected numeric literal, keywords, and string/comment cursor positions")

    # 2. Regression: reversed JSON key order (`contentChanges` before `textDocument`,
    #    `text` before `range`), spaced JSON + `\uXXXX` escapes, and >64 incremental edits (70 edits)!
    rev_uri = "file:///tmp/grace_lsp_rev.grace"
    rev_src = "fn init_fn() -> i64 { 0 }\n"
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": rev_uri, "languageId": "grace", "version": 1,
                                    "text": rev_src}},
    }, compact=False)
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == rev_uri:
            break
    # Reversed key order: contentChanges BEFORE textDocument, text BEFORE range; 70 incremental edits!
    # Edit 0 inserts a Unicode comment `// 注释\n` encoded via `\uXXXX` (`ensure_ascii=True`).
    # Edit 1 replaces `init_fn` on line 1 with `f` (len 1), then 68 edits append `a` one char at a time -> `f` + 68*'a' (69 chars).
    changes = [
        {"text": "// 注释\n", "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 0}}},
        {"text": "f", "range": {"start": {"line": 1, "character": 3}, "end": {"line": 1, "character": 10}}},
    ]
    for k in range(68):
        col = 4 + k
        changes.append({
            "text": "a",
            "range": {"start": {"line": 1, "character": col}, "end": {"line": 1, "character": col}},
        })
    assert len(changes) == 70
    send({
        "jsonrpc": "2.0", "method": "textDocument/didChange",
        "params": {
            "contentChanges": changes,
            "textDocument": {"version": 2, "uri": rev_uri},
        },
    }, compact=False, ensure_ascii=True)
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == rev_uri:
            assert msg["params"]["diagnostics"] == [], f"unexpected diagnostics after 70 edits: {msg}"
            break
    else:
        raise RuntimeError("no diagnostics published after reversed-key 70-edit didChange")
    send({"jsonrpc": "2.0", "id": 27, "method": "textDocument/documentSymbol",
          "params": {"textDocument": {"uri": rev_uri}}}, compact=False)
    rev_syms = next_response(27).get("result", [])
    expected_name = "f" + ("a" * 68)
    assert [s["name"] for s in rev_syms] == [expected_name], f"70 edits / reversed key order failed: {rev_syms}"
    print("ok: reversed key order, spaced JSON, \\uXXXX escapes, and 70 incremental edits preserved buffer")

    # 3. LSP 0.4.0: textDocument/references (includeDeclaration, cross-position,
    #    strings/comments/local shadowing, UTF-16) and workspace/symbol.
    ref_uri = "file:///tmp/grace_lsp_refs.grace"
    ref_src = (
        "fn alpha() -> i64 { 1 }\n"
        "fn with_param(alpha: i64) -> i64 {\n"
        "    alpha\n"
        "}\n"
        "fn with_local() -> i64 {\n"
        "    let alpha = 2\n"
        "    alpha\n"
        "}\n"
        "fn main() -> i64 {\n"
        "    // alpha in line comment\n"
        "    let s = \"alpha\"\n"
        "    let t = \"\"\"\n"
        "alpha in triple string\n"
        "\"\"\"\n"
        "    /* alpha in block comment */\n"
        "    alpha() + with_param(3) + with_local()\n"
        "}\n"
    )
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": ref_uri, "languageId": "grace", "version": 1,
                                    "text": ref_src}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == ref_uri:
            assert msg["params"]["diagnostics"] == [], f"unexpected diagnostics for refs source: {msg}"
            break
    else:
        raise RuntimeError("no diagnostics published for references source")

    def ref_locs(rid, uri, pos, include_declaration, compact=True):
        send({
            "jsonrpc": "2.0", "id": rid, "method": "textDocument/references",
            "params": {"textDocument": {"uri": uri}, "position": pos,
                       "context": {"includeDeclaration": include_declaration}},
        }, compact=compact)
        return next_response(rid).get("result")

    def loc_pairs(locs, uri):
        return [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"],
                 loc["range"]["end"]["character"]) for loc in locs if loc["uri"] == uri]

    decl_pos = {"line": 0, "character": 3}
    call_pos = {"line": 15, "character": 5}
    expected_call = [(ref_uri, 15, 4, 9)]
    expected_decl_and_call = [(ref_uri, 0, 3, 8), (ref_uri, 15, 4, 9)]
    assert loc_pairs(ref_locs(30, ref_uri, decl_pos, False), ref_uri) == expected_call
    assert loc_pairs(ref_locs(31, ref_uri, decl_pos, True), ref_uri) == expected_decl_and_call
    # Cross-position: starting from the call site resolves the same declaration.
    assert loc_pairs(ref_locs(32, ref_uri, call_pos, False), ref_uri) == expected_call
    assert loc_pairs(ref_locs(33, ref_uri, call_pos, True), ref_uri) == expected_decl_and_call
    assert loc_pairs(ref_locs(60, ref_uri, decl_pos, True, compact=False), ref_uri) == expected_decl_and_call
    # Shadowed parameter/local, keywords, strings and comments must never be fabricated as references.
    empty_cases = [
        (34, {"line": 1, "character": 15}, "shadowing parameter"),
        (35, {"line": 5, "character": 8}, "shadowing let local"),
        (36, {"line": 6, "character": 6}, "shadowed local reference"),
        (37, {"line": 9, "character": 10}, "line comment"),
        (38, {"line": 10, "character": 18}, "regular string"),
        (39, {"line": 12, "character": 2}, "triple-quoted string"),
        (40, {"line": 14, "character": 10}, "block comment"),
        (41, {"line": 0, "character": 0}, "keyword fn"),
    ]
    for rid, pos, desc in empty_cases:
        assert ref_locs(rid, ref_uri, pos, True, compact=False) == [], f"expected [] for {desc}"
    # Unresolved top-level symbol -> [].
    unresolved_uri = "file:///tmp/grace_lsp_unresolved.grace"
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": unresolved_uri, "languageId": "grace", "version": 1,
                                    "text": "fn main() -> i64 {\n    let zzz = 1\n    zzz\n}\n"}},
    })
    assert ref_locs(42, unresolved_uri, {"line": 1, "character": 8}, True) == []
    # UTF-16 references on a line containing CJK + emoji (edge_uri from earlier).
    assert [(ln, c0, c1) for _, ln, c0, c1 in loc_pairs(
        ref_locs(43, edge_uri, {"line": 7, "character": u16_alpha_col + 1}, True), edge_uri)] == [
        (0, 3, 8), (7, u16_alpha_col, u16_alpha_col + 5)]
    # Incremental didChange must be reflected immediately in references with exact UTF-16 ranges.
    send({
        "jsonrpc": "2.0", "method": "textDocument/didChange",
        "params": {"textDocument": {"uri": ref_uri, "version": 2},
                   "contentChanges": [{"range": {"start": {"line": 15, "character": 4},
                                                 "end": {"line": 15, "character": 4}},
                                       "text": "alpha() + "}]},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == ref_uri:
            assert msg["params"]["diagnostics"] == [], f"unexpected diagnostics after incremental edit: {msg}"
            break
    assert [(ln, c0, c1) for _, ln, c0, c1 in loc_pairs(
        ref_locs(61, ref_uri, decl_pos, False), ref_uri)] == [(15, 4, 9), (15, 14, 19)]
    print("ok: references handled includeDeclaration, cross-position, UTF-16, incremental edits, and skipped strings/comments/locals")

    ws_a_uri = "file:///tmp/grace_lsp_ws_a.grace"
    ws_a_src = (
        "pub fn alpha_fn() -> i64 { 1 }\n"
        "pub struct alpha_struct { x: i64 }\n"
        "impl alpha_struct {\n"
        "    fn alpha_method(self) -> i64 { self.x }\n"
        "}\n"
        "fn other_fn() -> i64 { 0 }\n"
    )
    ws_b_uri = "file:///tmp/grace_lsp_ws_b.grace"
    ws_b_src = (
        "fn alpha_fn() -> i64 { 2 }\n"
        "static mut ALPHA_CONST: i64 = 3\n"
    )
    for u, text in ((ws_a_uri, ws_a_src), (ws_b_uri, ws_b_src), (ws_a_uri, ws_a_src)):
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": u, "languageId": "grace", "version": 1,
                                        "text": text}},
        }, compact=False)
    for u in (ws_a_uri, ws_b_uri):
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == u:
                break
        else:
            raise RuntimeError(f"no diagnostics published for {u}")

    def ws_symbols(rid, query):
        send({"jsonrpc": "2.0", "id": rid, "method": "workspace/symbol",
              "params": {"query": query}}, compact=False)
        return next_response(rid).get("result")

    alpha_syms = ws_symbols(44, "alpha")
    assert all("other_fn" != s["name"] for s in alpha_syms), alpha_syms
    got_a = {(s["name"], s["kind"], s["location"]["uri"],
              s["location"]["range"]["start"]["line"],
              s["location"]["range"]["start"]["character"]) for s in alpha_syms
             if s["location"]["uri"] == ws_a_uri}
    assert got_a == {
        ("alpha_fn", 12, ws_a_uri, 0, 7),
        ("alpha_struct", 23, ws_a_uri, 1, 11),
        ("alpha_struct", 5, ws_a_uri, 2, 5),
        ("alpha_method", 12, ws_a_uri, 3, 7),
    }, f"unexpected workspace/symbol entries for ws_a: {got_a}"
    got_b = {(s["name"], s["location"]["range"]["start"]["line"]) for s in alpha_syms
             if s["location"]["uri"] == ws_b_uri}
    assert got_b == {("alpha_fn", 0), ("ALPHA_CONST", 1)}, f"unexpected ws_b entries: {got_b}"
    all_syms = ws_symbols(45, "")
    assert len(all_syms) > 0 and len(all_syms) <= 120, f"unexpected empty-query count: {len(all_syms)}"
    keys = [(s["name"], s["location"]["uri"], s["location"]["range"]["start"]["line"],
             s["location"]["range"]["start"]["character"]) for s in all_syms]
    assert len(keys) == len(set(keys)), "workspace/symbol returned duplicate entries"
    assert ("other_fn", ws_a_uri, 5, 3) in keys, "empty query missed top-level symbol"
    # Closed documents must disappear from workspace/symbol.
    send({"jsonrpc": "2.0", "method": "textDocument/didClose", "params": {"textDocument": {"uri": ws_b_uri}}})
    assert not any(s["location"]["uri"] == ws_b_uri for s in ws_symbols(46, "ALPHA_CONST"))
    # Bounded response: 200 generated declarations, query matches only them -> capped at 120.
    gen_uri = "file:///tmp/grace_lsp_ws_gen.grace"
    gen_src = "".join(f"fn gen_{i}() -> i64 {{ {i} }}\n" for i in range(200))
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": gen_uri, "languageId": "grace", "version": 1,
                                    "text": gen_src}},
    })
    gen_syms = ws_symbols(47, "gen_")
    assert len(gen_syms) == 120, f"workspace/symbol cap violated: {len(gen_syms)}"
    print("ok: workspace/symbol filtered, deduplicated, honored didClose, and capped at 120")

    # 4. H8 & M4 regressions: all 7 references bugs + next-line `{` in impl + cross-doc shadowing.
    h8_uri = "file:///tmp/grace_lsp_h8.grace"
    h8_src = (
        "fn h8_alpha() -> i64 { 1 }\n"                     # 0
        "extern \"C\" fn ext_decl(h8_alpha: i64) -> i64\n" # 1: bodyless fn param must not leak
        "fn h8_beta(h8_beta: i64) -> i64 {\n"              # 2: self-named param must not shadow fn decl name
        "    h8_beta\n"                                    # 3
        "}\n"                                              # 4
        "extern \"C\" {\n"                                 # 5: extern block sets in_extern_block
        "    fn h8_ext_blk(x: i64) -> i64\n"               # 6
        "}\n"                                              # 7
        "fn h8_gamma() -> i64 { 2 }\n"                     # 8
        "fn h8_delta() -> i64 { 3 }\n"                     # 9
        "fn h8_multi(\n"                                   # 10: multi-line fn parameter list
        "    h8_delta: i64,\n"                             # 11
        ") -> i64 {\n"                                     # 12
        "    h8_delta\n"                                   # 13
        "}\n"                                              # 14
        "fn h8_use(xs: Vec[i64]) -> i64 {\n"               # 15
        "    let mut h8_alpha = h8_alpha()\n"              # 16: let mut + RHS before shadow
        "    let a = h8_alpha\n"                           # 17: shadowed
        "    for take h8_gamma in xs {\n"                  # 18: for take binder at loop depth
        "        let _ = h8_gamma\n"                       # 19: shadowed inside loop
        "    }\n"                                          # 20: loop binder pops here
        "    let h8_gamma = h8_gamma()\n"                  # 21: RHS h8_gamma() found; LHS shadows after
        "    let g = h8_gamma\n"                           # 22: shadowed
        "    a + g + h8_beta(1) + h8_delta() + h8_ext_blk(0) + h8_multi(0)\n"  # 23
        "}\n"                                              # 24
        "struct NextImpl { x: i64 }\n"                     # 25
        "impl NextImpl\n"                                  # 26: next-line `{` in impl (M4)
        "{\n"                                              # 27
        "    fn next_impl_method(self) -> i64 { self.x }\n"# 28
        "}\n"                                              # 29
    )
    h8_other_uri = "file:///tmp/grace_lsp_h8_other.grace"
    h8_other_src = (
        "fn h8_alpha() -> i64 { 99 }\n"
        "fn other_caller() -> i64 { h8_alpha() }\n"
    )
    for u, txt in ((h8_uri, h8_src), (h8_other_uri, h8_other_src)):
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": u, "languageId": "grace", "version": 1, "text": txt}},
        }, compact=False)
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == u:
                break

    # H8.1 + H8.4 + H8.6 + M4(cross-doc): h8_alpha must NOT leak from ext_decl,
    # must find RHS of `let mut h8_alpha = h8_alpha()`, skip LHS/line 17, and NOT bleed into h8_other_uri!
    r_alpha_all = ref_locs(70, h8_uri, {"line": 0, "character": 3}, False)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_alpha_all] == [(h8_uri, 16, 23)], f"H8.1/4/6/M4 h8_alpha failed: {r_alpha_all}"
    assert ref_locs(71, h8_uri, {"line": 16, "character": 14}, True) == [], "cursor on `let mut h8_alpha` LHS should be []"

    # H8.2: `fn h8_beta(h8_beta: i64)` — cursor on fn name works; includeDeclaration controls line 2; body line 3 skipped.
    r_beta_no = ref_locs(72, h8_uri, {"line": 2, "character": 3}, False)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_beta_no] == [(h8_uri, 23, 12)], f"H8.2 h8_beta (no decl) failed: {r_beta_no}"
    r_beta_inc = ref_locs(73, h8_uri, {"line": 2, "character": 3}, True)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_beta_inc] == [(h8_uri, 2, 3), (h8_uri, 23, 12)], f"H8.2 h8_beta (inc decl) failed: {r_beta_inc}"
    assert ref_locs(74, h8_uri, {"line": 2, "character": 12}, True) == [], "H8.2 cursor on self-named param should be []"

    # H8.3: `extern "C" { fn h8_ext_blk(...) }` honors includeDeclaration: false vs true.
    r_ext_no = ref_locs(75, h8_uri, {"line": 6, "character": 7}, False)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_ext_no] == [(h8_uri, 23, 38)], f"H8.3 extern block (no decl) failed: {r_ext_no}"
    r_ext_inc = ref_locs(76, h8_uri, {"line": 6, "character": 7}, True)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_ext_inc] == [(h8_uri, 6, 7), (h8_uri, 23, 38)], f"H8.3 extern block (inc decl) failed: {r_ext_inc}"

    # H8.4 + H8.5 + H8.6: `for take h8_gamma` pops after `}` at line 20; RHS of `let h8_gamma = h8_gamma()` on line 21 found; line 22 shadowed.
    r_gamma_no = ref_locs(77, h8_uri, {"line": 8, "character": 3}, False)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_gamma_no] == [(h8_uri, 21, 19)], f"H8.4/5/6 h8_gamma failed: {r_gamma_no}"

    # H8.7: multi-line `fn h8_multi(\n h8_delta: i64,\n)` shadows line 11 & 13, pops at line 14, finds call at line 23.
    r_delta_no = ref_locs(78, h8_uri, {"line": 9, "character": 3}, False)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_delta_no] == [(h8_uri, 23, 25)], f"H8.7 multi-line param h8_delta failed: {r_delta_no}"
    assert ref_locs(79, h8_uri, {"line": 11, "character": 5}, True) == [], "H8.7 cursor on multi-line param should be []"

    # M4: `impl NextImpl\n{ fn next_impl_method ... }` exposes `next_impl_method` in workspace/symbol.
    next_syms = ws_symbols(80, "next_impl_method")
    assert any(s["name"] == "next_impl_method" and s["location"]["uri"] == h8_uri and
               s["location"]["range"]["start"]["line"] == 28 for s in next_syms), (
        f"M4 next-line impl brace missed method: {next_syms}"
    )
    print("ok: H8 (all 7 reference bugs) and M4 (next-line impl brace + cross-doc scoping) passed")

    # 5. Regression: bodyless `extern "C" fn` parameter must NOT leak into a
    #    following `test`, `handler`, or `extern "C" { ... }` block.
    leak_uri = "file:///tmp/grace_lsp_bodyless_leak.grace"
    leak_src = (
        "fn alpha() -> i64 { 1 }\n"                         # 0
        "extern \"C\" fn ext(alpha: i64) -> i64\n"          # 1: bodyless fn followed by test
        "test \"t\" { let x = alpha() }\n"                  # 2: alpha() must NOT be shadowed
        "extern \"C\" fn ext2(beta: i64) -> i64\n"          # 3: bodyless fn followed by extern block
        "extern \"C\" {\n"                                  # 4
        "    fn beta() -> i64\n"                            # 5: extern fn beta decl must NOT be shadowed
        "}\n"                                               # 6
        "extern \"C\" fn ext3(alpha: i64) -> i64\n"         # 7: bodyless fn followed by single-line extern block
        "extern \"C\" { fn gamma() -> i64 }\n"              # 8
        "fn use_all() -> i64 { alpha() + beta() + gamma() }\n"  # 9
        "effect Ping { fn ping() -> i64 }\n"                # 10
        "extern \"C\" fn ext4(alpha: i64) -> i64\n"         # 11: bodyless fn followed by handler block
        "handler PingImpl for Ping {\n"                     # 12
        "    fn ping() -> i64 { alpha() }\n"                # 13: alpha() must NOT be shadowed
        "}\n"                                               # 14
    )
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": leak_uri, "languageId": "grace", "version": 1, "text": leak_src}},
    }, compact=False)
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == leak_uri:
            break
    else:
        raise RuntimeError("no diagnostics published for bodyless-leak source")

    r_leak_alpha_no = ref_locs(81, leak_uri, {"line": 0, "character": 3}, False)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_leak_alpha_no] == [
        (leak_uri, 2, 19), (leak_uri, 9, 22), (leak_uri, 13, 23)
    ], f"bodyless extern fn param leaked into test/extern/handler: {r_leak_alpha_no}"
    r_leak_alpha_from_test = ref_locs(82, leak_uri, {"line": 2, "character": 20}, True)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_leak_alpha_from_test] == [
        (leak_uri, 0, 3), (leak_uri, 2, 19), (leak_uri, 9, 22), (leak_uri, 13, 23)
    ], f"cursor on alpha() inside test failed: {r_leak_alpha_from_test}"
    assert ref_locs(83, leak_uri, {"line": 1, "character": 19}, True) == [], (
        "cursor on bodyless extern fn parameter should still return []"
    )
    r_leak_beta_no = ref_locs(84, leak_uri, {"line": 5, "character": 8}, False)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_leak_beta_no] == [(leak_uri, 9, 32)], (
        f"bodyless extern fn param leaked into extern block (no decl): {r_leak_beta_no}"
    )
    r_leak_beta_inc = ref_locs(85, leak_uri, {"line": 5, "character": 8}, True)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_leak_beta_inc] == [(leak_uri, 5, 7), (leak_uri, 9, 32)], (
        f"bodyless extern fn param leaked into extern block (inc decl): {r_leak_beta_inc}"
    )
    r_leak_gamma_inc = ref_locs(86, leak_uri, {"line": 8, "character": 17}, True)
    assert [(loc["uri"], loc["range"]["start"]["line"], loc["range"]["start"]["character"])
            for loc in r_leak_gamma_inc] == [(leak_uri, 8, 16), (leak_uri, 9, 41)], (
        f"single-line extern block after bodyless extern fn failed: {r_leak_gamma_inc}"
    )
    print("ok: bodyless extern fn parameters did not leak into test, extern block, or handler")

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
