#!/usr/bin/env python3
"""Smoke test for `grace lsp --semantic` (opt-in cross-package semantic LSP).

Builds canonical `module.name` declarations from real Grace ASTs and `use` edges.
Verifies cross-package definition/references/rename, alias and qualifier
resolution, ambiguity fail-closed, UTF-16 columns, incremental didChange, and
API tier/deprecation metadata in workspace/symbol. Zero cost in default mode.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_GRACE = (
    ROOT / "build/grace.exe"
    if os.name == "nt" and (ROOT / "build/grace.exe").is_file()
    else ROOT / "build/grace"
)
GRACE = os.environ.get("GRACE", str(_DEFAULT_GRACE))


def frame(obj):
    body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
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
        [GRACE, "lsp", "--semantic"],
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
    assert init.get("result", {}).get("serverInfo", {}).get("version") == "0.5.0", init
    assert caps.get("experimental", {}).get("semanticCrossPackage") is True, caps
    print("ok: --semantic advertised cross-package capability")

    with tempfile.TemporaryDirectory(prefix="grace_lsp_sem_") as td:
        pkg = Path(td)
        (pkg / "package.grace").write_text('Package {\n    name: "semtest"\n}\n')
        lib = pkg / "lib.grace"
        other = pkg / "other.grace"
        main_f = pkg / "main.grace"
        ambig = pkg / "ambig.grace"

        lib_src = (
            "@experimental\n"
            "pub fn shared_helper(x: i64) -> i64 { x + 1 }\n"
            "@deprecated(\"use shared_v2\")\n"
            "pub fn old_helper(x: i64) -> i64 { x }\n"
            "pub fn dup_name() -> i64 { 1 }\n"
        )
        lib.write_text(lib_src)
        other_src = (
            "pub fn dup_name() -> i64 { 2 }\n"
            "pub fn unrelated() -> i64 { 3 }\n"
        )
        other.write_text(other_src)
        main_src = (
            "use lib.shared_helper\n"
            "use lib.{old_helper as legacy_helper}\n"
            "pub fn dup_name() -> i64 { 3 }\n"
            "fn main() -> i64 {\n"
            "    // 注释 shared_helper\n"
            "    let s = \"shared_helper\"\n"
            "    let a = shared_helper(1)\n"
            "    let b = legacy_helper(2)\n"
            "    let c = lib.shared_helper(3)\n"
            "    a + b + c\n"
            "}\n"
        )
        main_f.write_text(main_src)
        ambig_src = "fn main() -> i64 {\n    dup_name()\n}\n"
        ambig.write_text(ambig_src)

        uris = {}
        for name, path, src in (
            ("lib", lib, lib_src),
            ("other", other, other_src),
            ("main", main_f, main_src),
            ("ambig", ambig, ambig_src),
        ):
            u = path.as_uri()
            uris[name] = u
            send({
                "jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": u, "languageId": "grace",
                                            "version": 1, "text": src}},
            })
            for msg in messages:
                if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == u:
                    break
            else:
                raise RuntimeError(f"no diagnostics published for {name}")

        def definition(rid, uri, pos):
            send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/definition",
                  "params": {"textDocument": {"uri": uri}, "position": pos}})
            return next_response(rid).get("result")

        def hover(rid, uri, pos):
            send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/hover",
                  "params": {"textDocument": {"uri": uri}, "position": pos}})
            return next_response(rid).get("result")

        def references(rid, uri, pos, include_decl):
            send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/references",
                  "params": {"textDocument": {"uri": uri}, "position": pos,
                             "context": {"includeDeclaration": include_decl}}})
            return next_response(rid).get("result")

        def rename(rid, uri, pos, new_name):
            send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/rename",
                  "params": {"textDocument": {"uri": uri}, "position": pos,
                             "newName": new_name}})
            return next_response(rid).get("result")

        def ws_symbols(rid, query):
            send({"jsonrpc": "2.0", "id": rid, "method": "workspace/symbol",
                  "params": {"query": query}})
            return next_response(rid).get("result")

        def norm_uri(u):
            return u.replace("file:///private/var/", "file:///var/")

        def loc_tuples(locs):
            return sorted((norm_uri(loc["uri"]), loc["range"]["start"]["line"],
                           loc["range"]["start"]["character"],
                           loc["range"]["end"]["character"]) for loc in (locs or []))

        # Direct symbol import resolves across file boundary to lib.grace.
        d = definition(10, uris["main"], {"line": 6, "character": 14})
        assert d and d["uri"] == uris["lib"] and d["range"]["start"] == {"line": 1, "character": 7}, d
        # Qualifier form resolves to the same canonical declaration.
        dq = definition(11, uris["main"], {"line": 8, "character": 20})
        assert dq and dq["uri"] == uris["lib"] and dq["range"]["start"] == {"line": 1, "character": 7}, dq
        # Aliased symbol import (`use lib.{old_helper=legacy_helper}`) resolves to lib.old_helper.
        da = definition(12, uris["main"], {"line": 7, "character": 14})
        assert da and da["uri"] == uris["lib"] and da["range"]["start"] == {"line": 3, "character": 7}, da
        print("ok: cross-package definition via direct import, qualifier and alias")

        expected_refs = sorted([
            (uris["lib"], 1, 7, 20),
            (uris["main"], 0, 8, 21),
            (uris["main"], 6, 12, 25),
            (uris["main"], 8, 16, 29),
        ])
        refs = references(13, uris["lib"], {"line": 1, "character": 10}, True)
        assert loc_tuples(refs) == expected_refs, f"unexpected semantic references: {loc_tuples(refs)}"
        refs_no_decl = references(14, uris["main"], {"line": 6, "character": 14}, False)
        assert loc_tuples(refs_no_decl) == expected_refs[1:], loc_tuples(refs_no_decl)
        print("ok: cross-package references resolved canonical key and excluded comments/strings")

        ren = rename(15, uris["main"], {"line": 6, "character": 14}, "shared_v2")
        changes = {norm_uri(k): v for k, v in (ren.get("changes", {}) if ren else {}).items()}
        assert set(changes) == {uris["lib"], uris["main"]}, changes
        assert len(changes[uris["lib"]]) == 1 and len(changes[uris["main"]]) == 3, changes
        assert all(ed["newText"] == "shared_v2" for eds in changes.values() for ed in eds)
        print("ok: cross-package rename rewrote declaration, import and all qualified/unqualified uses")

        # Ambiguous `dup_name` is declared in lib, other AND main; without a
        # disambiguating import or qualifier, no location may be fabricated.
        amb_def = definition(16, uris["ambig"], {"line": 1, "character": 6})
        assert amb_def is None, f"ambiguous symbol must fail closed: {amb_def}"
        print("ok: ambiguous unqualified symbol failed closed (no fabricated definition)")

        # API tier and deprecation metadata propagate into workspace/symbol detail.
        syms = ws_symbols(17, "shared_helper")
        assert len(syms) == 1 and syms[0]["name"] == "lib.shared_helper" and "[experimental]" in syms[0]["detail"], syms
        old = ws_symbols(18, "old_helper")
        assert len(old) == 1 and "(deprecated)" in old[0]["detail"], old
        print("ok: workspace/symbol exposed canonical module.name with tier and deprecation")

        # Incremental didChange must update semantic resolution immediately.
        new_main = main_src.replace("shared_helper(1)", "shared_helper(1) + shared_helper(9)")
        send({
            "jsonrpc": "2.0", "method": "textDocument/didChange",
            "params": {"textDocument": {"uri": uris["main"], "version": 2},
                       "contentChanges": [{"text": new_main}]},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == uris["main"]:
                break
        refs_after = references(19, uris["lib"], {"line": 1, "character": 10}, False)
        assert len(refs_after) == 4, loc_tuples(refs_after)
        print("ok: incremental didChange refreshed semantic references")

        # UTF-16 columns on a line with CJK + emoji must match semantic references.
        utf16 = pkg / "utf16.grace"
        utf16_src = (
            "use lib.shared_helper\n"
            "fn main() -> i64 {\n"
            "    let s = \"中文😀\"; lib.shared_helper(7)\n"
            "}\n"
        )
        utf16.write_text(utf16_src)
        utf16_uri = utf16.as_uri()
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": utf16_uri, "languageId": "grace",
                                        "version": 1, "text": utf16_src}},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == utf16_uri:
                break
        u16_refs = references(20, utf16_uri, {"line": 2, "character": 26}, False)
        assert (norm_uri(utf16_uri), 2, 24, 37) in loc_tuples(u16_refs), loc_tuples(u16_refs)
        print("ok: UTF-16 semantic reference columns handled CJK + emoji")

        # --- C2: Comment/string/char-literal cursor guard ---
        # Line 4 of main.grace is `    // 注释 shared_helper` (comment),
        # Line 5 is `    let s = "shared_helper"` (string).
        assert definition(21, uris["main"], {"line": 4, "character": 12}) is None, "comment cursor def must be null"
        assert references(22, uris["main"], {"line": 4, "character": 12}, True) == [], "comment cursor refs must be []"
        send({"jsonrpc": "2.0", "id": 23, "method": "textDocument/rename",
              "params": {"textDocument": {"uri": uris["main"]}, "position": {"line": 4, "character": 12}, "newName": "x"}})
        r_cmt = next_response(23)
        assert r_cmt.get("error", {}).get("code") == -32602, f"comment rename must return -32602: {r_cmt}"
        assert definition(24, uris["main"], {"line": 5, "character": 16}) is None, "string cursor def must be null"
        assert references(25, uris["main"], {"line": 5, "character": 16}, True) == [], "string cursor refs must be []"
        send({"jsonrpc": "2.0", "id": 26, "method": "textDocument/rename",
              "params": {"textDocument": {"uri": uris["main"]}, "position": {"line": 5, "character": 16}, "newName": "x"}})
        r_str = next_response(26)
        assert r_str.get("error", {}).get("code") == -32602, f"string rename must return -32602: {r_str}"
        print("ok: C2 comment and string cursors rejected on definition/references/rename")

        # --- C2: Shadowed local non-corruption & explicit `as` alias preservation ---
        shadow_f = pkg / "shadow.grace"
        shadow_src = (
            "pub fn touch_local(shared_helper: i64) -> i64 {\n"
            "    let old_helper = shared_helper + 1\n"
            "    old_helper\n"
            "}\n"
        )
        shadow_f.write_text(shadow_src)
        shadow_uri = shadow_f.as_uri()
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": shadow_uri, "languageId": "grace",
                                        "version": 1, "text": shadow_src}},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == shadow_uri:
                break
        # Renaming lib.shared_helper must NOT touch shadowed param/use in unrelated shadow.grace.
        ren_sh = rename(27, uris["lib"], {"line": 1, "character": 10}, "shared_v3")
        sh_changes = {norm_uri(k): v for k, v in (ren_sh.get("changes", {}) if ren_sh else {}).items()}
        assert shadow_uri not in sh_changes, f"shadowed local in unrelated file must never be renamed: {sh_changes}"
        # Cursor on shadowed local in shadow.grace must fail closed.
        assert definition(28, shadow_uri, {"line": 2, "character": 6}) is None, "shadowed local def must be null"
        assert references(29, shadow_uri, {"line": 2, "character": 6}, True) == [], "shadowed local refs must be []"
        # Renaming lib.old_helper must update ONLY lib.grace decl and `old_helper` in `use lib.{old_helper as legacy_helper}`,
        # leaving `legacy_helper` and `legacy_helper(2)` untouched!
        ren_alias = rename(30, uris["lib"], {"line": 3, "character": 10}, "renamed_old")
        al_changes = {norm_uri(k): v for k, v in (ren_alias.get("changes", {}) if ren_alias else {}).items()}
        assert shadow_uri not in al_changes, f"shadowed local old_helper must not be renamed: {al_changes}"
        assert set(al_changes) == {uris["lib"], uris["main"]}, al_changes
        assert len(al_changes[uris["main"]]) == 1, f"only imported name old_helper in use clause may be edited (not legacy_helper): {al_changes[uris['main']]}"
        assert al_changes[uris["main"]][0]["range"]["start"] == {"line": 1, "character": 9}, al_changes[uris["main"]]
        print("ok: C2 shadowed locals protected and explicit `as` alias preserved on rename")

        # --- H5: `use lib.shared_fn` local name & `use sub2.util` strict module binding ---
        (pkg / "sub1").mkdir()
        (pkg / "sub2").mkdir()
        sub1_u = pkg / "sub1" / "util.grace"
        sub2_u = pkg / "sub2" / "util.grace"
        sub1_src = "pub fn ping() -> i64 { 1 }\npub fn shared_helper(x: i64) -> i64 { x }\n"
        sub2_src = "pub fn ping() -> i64 { 2 }\n"
        sub1_u.write_text(sub1_src)
        sub2_u.write_text(sub2_src)
        caller_sub = pkg / "caller_sub.grace"
        caller_sub_src = (
            "use sub2.util\n"
            "use lib.shared_helper\n"
            "fn run() -> i64 {\n"
            "    util.ping() + shared_helper(4) + bogus.shared_helper(5)\n"
            "}\n"
        )
        caller_sub.write_text(caller_sub_src)
        for pth, txt in ((sub1_u, sub1_src), (sub2_u, sub2_src), (caller_sub, caller_sub_src)):
            u = pth.as_uri()
            send({
                "jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": u, "languageId": "grace", "version": 1, "text": txt}},
            })
            for msg in messages:
                if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == u:
                    break
        # `util.ping()` must resolve strictly to sub2/util.grace (NOT sub1/util.grace!).
        d_sub2 = definition(31, caller_sub.as_uri(), {"line": 3, "character": 10})
        assert d_sub2 and norm_uri(d_sub2["uri"]) == norm_uri(sub2_u.as_uri()), f"use sub2.util must bind to sub2.util: {d_sub2}"
        # `shared_helper(4)` with `use lib.shared_helper` must resolve to lib.grace even though sub1.util also defines shared_helper!
        d_imp = definition(32, caller_sub.as_uri(), {"line": 3, "character": 20})
        assert d_imp and norm_uri(d_imp["uri"]) == norm_uri(uris["lib"]), f"use lib.shared_helper must bind to lib: {d_imp}"
        # H6: bogus qualifier must return null (NEVER lexical fallback).
        d_bogus = definition(33, caller_sub.as_uri(), {"line": 3, "character": 46})
        assert d_bogus is None, f"bogus.shared_helper must fail closed (null): {d_bogus}"
        print("ok: H5 USE_AUTO normalization (sub2.util & lib.shared_helper) and H6 bogus qualifier fail-closed")

        # --- M15: Double-glob ambiguity (`use ga.*; use gb.*`) ---
        ga = pkg / "ga.grace"
        gb = pkg / "gb.grace"
        gcaller = pkg / "gcaller.grace"
        ga_src = "pub fn clash() -> i64 { 1 }\n"
        gb_src = "pub fn clash() -> i64 { 2 }\n"
        gcaller_src = "use ga.*\nuse gb.*\nfn f() -> i64 { clash() }\n"
        ga.write_text(ga_src)
        gb.write_text(gb_src)
        gcaller.write_text(gcaller_src)
        for pth, txt in ((ga, ga_src), (gb, gb_src), (gcaller, gcaller_src)):
            u = pth.as_uri()
            send({
                "jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": u, "languageId": "grace", "version": 1, "text": txt}},
            })
            for msg in messages:
                if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == u:
                    break
        assert definition(34, gcaller.as_uri(), {"line": 2, "character": 17}) is None, "double-glob def must be null"
        assert references(35, gcaller.as_uri(), {"line": 2, "character": 17}, True) == [], "double-glob refs must be []"
        ren_ga = rename(36, ga.as_uri(), {"line": 0, "character": 8}, "clash_a")
        ga_changes = {norm_uri(k): v for k, v in (ren_ga.get("changes", {}) if ren_ga else {}).items()}
        assert norm_uri(gcaller.as_uri()) not in ga_changes, f"ambiguous double-glob call must not be renamed: {ga_changes}"
        print("ok: M15 double-glob ambiguity failed closed on definition/references/rename")

        # --- M17 & L21: impl method `Point.origin` offset & workspace/symbol end range ---
        geom = pkg / "geom.grace"
        geom_src = (
            "pub struct Point { pub x: i64 }\n"
            "impl Point {\n"
            "    pub fn origin() -> Point { Point { x: 0 } }\n"
            "}\n"
            "pub fn mk() -> Point { Point.origin() }\n"
        )
        geom.write_text(geom_src)
        geom_uri = geom.as_uri()
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": geom_uri, "languageId": "grace", "version": 1, "text": geom_src}},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == geom_uri:
                break
        d_mth = definition(37, geom_uri, {"line": 4, "character": 31})
        assert d_mth and norm_uri(d_mth["uri"]) == norm_uri(geom_uri), d_mth
        assert d_mth["range"]["start"] == {"line": 2, "character": 11}, f"origin col must be 11 (not fn): {d_mth}"
        assert d_mth["range"]["end"] == {"line": 2, "character": 17}, d_mth
        ws_orig = ws_symbols(38, "origin")
        assert len(ws_orig) == 1, ws_orig
        rng = ws_orig[0]["location"]["range"]
        assert rng["start"] == {"line": 2, "character": 11} and rng["end"] == {"line": 2, "character": 17}, ws_orig
        print("ok: M17/L21 impl method Point.origin exact column & full workspace/symbol range")

        # --- M16: unknown CLI flag fails closed ---
        bad_cli = subprocess.run([GRACE, "lsp", "--bogus-flag"], capture_output=True, text=True, cwd=ROOT)
        assert bad_cli.returncode != 0, f"unknown lsp flag must fail: {bad_cli.returncode}"
        help_cli = subprocess.run([GRACE, "lsp", "--help"], capture_output=True, text=True, cwd=ROOT)
        assert help_cli.returncode == 0, f"lsp --help must exit 0: {help_cli.returncode}"

        # --- C2 extra: block comment, char literal, and shadowed let/for in importing file ---
        blk_f = pkg / "blk_shadow.grace"
        blk_src = (
            "use lib.shared_helper\n"
            "fn scoped() -> i64 {\n"
            "    /* block\n"
            "       shared_helper\n"
            "    */\n"
            "    let ch = 'a'\n"
            "    let shared_helper = shared_helper(10)\n"
            "    let mut total = shared_helper\n"
            "    for shared_helper in [1, 2] {\n"
            "        total += shared_helper\n"
            "    }\n"
            "    total\n"
            "}\n"
        )
        blk_f.write_text(blk_src)
        blk_uri = blk_f.as_uri()
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": blk_uri, "languageId": "grace", "version": 1, "text": blk_src}},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == blk_uri:
                break
        # Multi-line block comment cursor must fail closed (null / [] / -32602).
        assert definition(39, blk_uri, {"line": 3, "character": 10}) is None, "block comment def must be null"
        assert references(40, blk_uri, {"line": 3, "character": 10}, True) == [], "block comment refs must be []"
        send({"jsonrpc": "2.0", "id": 41, "method": "textDocument/rename",
              "params": {"textDocument": {"uri": blk_uri}, "position": {"line": 3, "character": 10}, "newName": "x"}})
        assert next_response(41).get("error", {}).get("code") == -32602, "block comment rename must return -32602"
        # Char literal cursor `'a'` must reject rename with -32602.
        send({"jsonrpc": "2.0", "id": 42, "method": "textDocument/rename",
              "params": {"textDocument": {"uri": blk_uri}, "position": {"line": 5, "character": 14}, "newName": "x"}})
        assert next_response(42).get("error", {}).get("code") == -32602, "char literal rename must return -32602"
        # Renaming lib.shared_helper must edit ONLY `use lib.shared_helper` (line 0) and RHS `shared_helper(10)` (line 6 col 24),
        # NOT LHS `let shared_helper`, NOT `total = shared_helper`, NOT `for shared_helper`, NOT loop body `shared_helper`!
        ren_blk = rename(43, uris["lib"], {"line": 1, "character": 10}, "shared_v4")
        blk_edits = {norm_uri(k): v for k, v in (ren_blk.get("changes", {}) if ren_blk else {}).items()}.get(norm_uri(blk_uri), [])
        blk_positions = sorted((e["range"]["start"]["line"], e["range"]["start"]["character"]) for e in blk_edits)
        assert blk_positions == [(0, 8), (6, 24)], f"shadowed let/for locals must not be edited: {blk_positions}"
        # M16: didClose of active doc + didSave invalidation still allows clean workspace/symbol.
        send({"jsonrpc": "2.0", "method": "textDocument/didClose", "params": {"textDocument": {"uri": blk_uri}}})
        send({"jsonrpc": "2.0", "method": "textDocument/didSave", "params": {"textDocument": {"uri": uris["lib"]}}})
        ws_after_close = ws_symbols(44, "shared_helper")
        assert len(ws_after_close) >= 1, ws_after_close
        print("ok: C2 block-comment/char-literal/let-for-shadowing & M16 CLI/didClose/didSave")

        # --- Chained .method(), leading-dot .Variant, enum variant, and struct field guards ---
        dotlib = pkg / "dotlib.grace"
        dotlib_src = (
            "pub fn shared_fn() -> i64 { 1 }\n"
            "pub struct Boxed { pub v: i64 }\n"
            "impl Boxed { pub fn shared_fn(self) -> i64 { self.v } }\n"
        )
        dotlib.write_text(dotlib_src)
        dotapp = pkg / "dotapp.grace"
        dotapp_src = (
            "use dotlib.shared_fn\n"
            "use dotlib.Boxed\n"
            "pub enum Kind { shared_fn, Carry(Boxed) }\n"
            "pub struct Holder { pub shared_fn: i64 }\n"
            "fn get_box() -> Boxed { Boxed { v: 1 } }\n"
            "fn run_dots(arr: Vec[Boxed]) -> i64 {\n"
            "    let a = get_box().shared_fn()\n"
            "    let b = arr[0].shared_fn()\n"
            "    let k: Kind = .shared_fn\n"
            "    let h = Holder { shared_fn: shared_fn() }\n"
            "    var s: i64 = 0\n"
            "    for i in 0..shared_fn() { s += i }\n"
            "    a + b + h.shared_fn + s\n"
            "}\n"
        )
        dotapp.write_text(dotapp_src)
        dotlib_uri = dotlib.as_uri()
        dotapp_uri = dotapp.as_uri()
        for u, txt in ((dotlib_uri, dotlib_src), (dotapp_uri, dotapp_src)):
            send({
                "jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": u, "languageId": "grace", "version": 1, "text": txt}},
            })
            for msg in messages:
                if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == u:
                    break
        # Chained `.method()`, leading-dot `.Variant`, enum variant, and field label must fail closed.
        assert definition(45, dotapp_uri, {"line": 6, "character": 24}) is None, "get_box().shared_fn() def must be null"
        assert definition(46, dotapp_uri, {"line": 7, "character": 21}) is None, "arr[0].shared_fn() def must be null"
        assert definition(47, dotapp_uri, {"line": 8, "character": 21}) is None, ".shared_fn def must be null"
        assert definition(48, dotapp_uri, {"line": 2, "character": 19}) is None, "enum variant shared_fn def must be null"
        assert definition(49, dotapp_uri, {"line": 3, "character": 26}) is None, "struct field decl shared_fn def must be null"
        assert definition(50, dotapp_uri, {"line": 9, "character": 23}) is None, "struct literal key shared_fn def must be null"
        # Hover must also fail closed on chained/leading-dot/enum-variant sites, and resolve real calls.
        assert hover(51, dotapp_uri, {"line": 6, "character": 24}) is None, "get_box().shared_fn() hover must be null"
        assert hover(52, dotapp_uri, {"line": 8, "character": 21}) is None, ".shared_fn hover must be null"
        assert hover(53, dotapp_uri, {"line": 2, "character": 19}) is None, "enum variant hover must be null"
        hv_real = hover(54, dotapp_uri, {"line": 9, "character": 35})
        assert hv_real and "pub fn shared_fn()" in hv_real.get("contents", {}).get("value", ""), hv_real
        # References / rename from chained/leading-dot/enum-variant cursors fail closed.
        assert references(55, dotapp_uri, {"line": 6, "character": 24}, True) == []
        assert references(56, dotapp_uri, {"line": 8, "character": 21}, True) == []
        assert references(57, dotapp_uri, {"line": 2, "character": 19}, True) == []
        assert rename(58, dotapp_uri, {"line": 6, "character": 24}, "bad_v2") == {"changes": {}}
        assert rename(59, dotapp_uri, {"line": 8, "character": 21}, "bad_v2") == {"changes": {}}
        # Enum payload type `Boxed` in `Carry(Boxed)` and range bound `0..shared_fn()` still resolve!
        d_payload = definition(60, dotapp_uri, {"line": 2, "character": 35})
        assert d_payload and norm_uri(d_payload["uri"]) == norm_uri(dotlib_uri) and d_payload["range"]["start"]["line"] == 1, d_payload
        d_range = definition(61, dotapp_uri, {"line": 11, "character": 18})
        assert d_range and norm_uri(d_range["uri"]) == norm_uri(dotlib_uri) and d_range["range"]["start"]["line"] == 0, d_range
        # Renaming dotlib.shared_fn must ONLY touch dotlib def, `use dotlib.shared_fn`,
        # the value call in `Holder { shared_fn: shared_fn() }`, and `0..shared_fn()`.
        ren_dot = rename(62, dotlib_uri, {"line": 0, "character": 9}, "shared_v2")
        dot_changes = {norm_uri(k): v for k, v in (ren_dot.get("changes", {}) if ren_dot else {}).items()}
        assert set(dot_changes) == {norm_uri(dotlib_uri), norm_uri(dotapp_uri)}, dot_changes
        dotlib_pos = sorted((e["range"]["start"]["line"], e["range"]["start"]["character"]) for e in dot_changes[norm_uri(dotlib_uri)])
        dotapp_pos = sorted((e["range"]["start"]["line"], e["range"]["start"]["character"]) for e in dot_changes[norm_uri(dotapp_uri)])
        assert dotlib_pos == [(0, 7)], f"impl Boxed method shared_fn must not be renamed: {dotlib_pos}"
        assert dotapp_pos == [(0, 11), (9, 32), (11, 16)], f"chained/leading-dot/enum/field sites must not be renamed: {dotapp_pos}"
        print("ok: chained .method(), leading-dot .Variant, enum variants, and struct fields protected")

    # --- Multi-file / glob-heavy performance sanity check ---
    with tempfile.TemporaryDirectory(prefix="grace_lsp_perf_") as ptd:
        ppkg = Path(ptd)
        (ppkg / "package.grace").write_text('Package {\n    name: "perftest"\n}\n')
        n_mods = 40
        for mi in range(n_mods):
            lines = [f"pub fn m{mi}_fn{fi}(x: i64) -> i64 {{ x + {fi} }}" for fi in range(25)]
            (ppkg / f"m{mi}.grace").write_text("\n".join(lines) + "\n")
        glob_uses = "\n".join(f"use m{mi}.*" for mi in range(25))
        for ci in range(10):
            body = "\n".join(f"    let v{k} = m0_fn0({k}) + m1_fn1({k})" for k in range(20))
            (ppkg / f"c{ci}.grace").write_text(f"{glob_uses}\nfn call_{ci}() -> i64 {{\n{body}\n    v0\n}}\n")
        c0_uri = (ppkg / "c0.grace").as_uri()
        c0_src = (ppkg / "c0.grace").read_text()
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": c0_uri, "languageId": "grace", "version": 1, "text": c0_src}},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == c0_uri:
                break
        # First definition triggers cold semantic build across 50 files / 1000+ symbols.
        t0 = time.monotonic()
        pdef1 = definition(70, c0_uri, {"line": 26, "character": 15})
        cold_ms = (time.monotonic() - t0) * 1000.0
        assert pdef1 and norm_uri(pdef1["uri"]) == norm_uri((ppkg / "m0.grace").as_uri()), pdef1
        # Cached definition must be fast (<200ms even on slow CI runners).
        t1 = time.monotonic()
        pdef2 = definition(71, c0_uri, {"line": 26, "character": 15})
        cached_ms = (time.monotonic() - t1) * 1000.0
        assert pdef2 == pdef1, pdef2
        assert cached_ms < 200.0, f"cached definition too slow: {cached_ms:.1f}ms"
        # Cross-file references across 50 glob-heavy files must finish well under 1s.
        t2 = time.monotonic()
        prefs = references(72, c0_uri, {"line": 26, "character": 15}, True)
        refs_ms = (time.monotonic() - t2) * 1000.0
        assert len(prefs) == 1 + 10 * 20, f"expected 201 refs, got {len(prefs)}"
        assert refs_ms < 1000.0, f"glob-heavy references too slow: {refs_ms:.1f}ms"
        print(f"ok: glob-heavy perf sanity (cold={cold_ms:.1f}ms, cached_def={cached_ms:.1f}ms, refs={refs_ms:.1f}ms)")

    send({"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None})
    assert next_response(2).get("result") is None
    send({"jsonrpc": "2.0", "method": "exit", "params": None})
    proc.stdin.close()
    rc = proc.wait(timeout=10)
    assert rc == 0, f"lsp exited with {rc}: {proc.stderr.read().decode(errors='replace')}"
    print("grace lsp --semantic smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
