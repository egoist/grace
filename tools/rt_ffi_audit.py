#!/usr/bin/env python3
"""Explicit per-file FFI/capability baseline gate for `std/rt_*.grace`.

Why this exists
---------------
`std/rt_*.grace` are trusted host-ABI platform runtimes. Their `extern "C"`
blocks declare raw C entry points, `@link("...")` attributes bind external
native libraries, `@export`/`@wasm` functions expose C/WASM ABI symbols, and
a few functions declare `with` effect sets. Excluding the whole directory from
static auditing created a blind spot: a new native symbol, library, ABI change,
export, or capability effect could be added without review.

This tool replaces blanket exclusion with an **explicit, fail-closed, auditable
baseline** (`tools/rt_ffi_baseline.json`) pinning for every `std/rt_*.grace`:
- every `extern` block/item header (ABI, tier, bracket library, `@link` libs, kind)
- every `extern "C"` symbol AND its normalized C ABI signature (param types, `...`, return type)
- every `extern "C" fn` callback definition AND its normalized signature
- every `@export` / `@wasm` exported function AND its normalized signature
- every `@link("...")` library name
- every `extern struct` name
- every function-signature `with` effect term (never scoped handler expressions like `with Arena.new()`)

Design law compliance ("Zero Silent Cost, Zero Silent Danger")
--------------------------------------------------------------
- No implicit global slowdown: plain stdlib Python only, runs once per CI job.
- No silent skips: every `std/rt_*.grace` must appear in the baseline; lexing
  uses a proper character-by-character Grace lexer (nested `/* /* */ */`,
  `"..."`, `b"..."`, `c"..."`, triple-quoted strings, `r#"..."#`, `'...'`, `b'...'`);
  unknown syntax, signature drift, new `@link`/`@export`, missing baseline
  entries, and unknown effects all fail closed.
- No implicit trust expansion: add/remove/change any symbol, signature, library,
  export, effect, or block header only by explicitly regenerating and reviewing
  the baseline with `python3 tools/rt_ffi_audit.py --update-baseline`.
- No network I/O, no environment-dependent behavior.

Usage
-----
  python3 tools/rt_ffi_audit.py [--check | check]
  python3 tools/rt_ffi_audit.py [--update-baseline | update-baseline]
  python3 tools/rt_ffi_audit.py [--selftest | selftest]
"""

from __future__ import annotations

import argparse
import functools
import json
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

SCHEMA = "grace-rt-ffi-baseline/v2"
SCHEMA_VERSION = 2
DEFAULT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = Path(__file__).resolve().parent / "rt_ffi_baseline.json"
RT_GLOB = "rt_*.grace"
RT_DIR = "std"
EFFECT_TERM_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*(?:\[[^\[\]]+\])?$"
)

# Multi-character punctuation tokens, longest first.
MULTI_PUNCT = (
    "...",
    "@!",
    "->",
    "=>",
    "..",
    "::",
    "<=",
    ">=",
    "==",
    "!=",
    "&&",
    "||",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "??",
    "<<",
    ">>",
)
SINGLE_PUNCT = set("{}()[];:+.,=<>!&|*/%^~?@#$-\\")

# Keywords that cannot start a tagged string literal `tag"..."`.
GRACE_KEYWORDS = {
    "as", "assert", "break", "const", "continue", "defer", "effect", "else",
    "enum", "extern", "false", "fn", "for", "handler", "if", "impl", "in",
    "let", "loop", "match", "move", "mut", "pub", "ref", "return", "self",
    "Self", "static", "struct", "take", "test", "throws", "trait", "true",
    "type", "use", "var", "where", "while", "with",
}


@dataclass(frozen=True)
class Tok:
    kind: str   # "ident", "str", "char", "num", "punct"
    text: str   # raw source spelling
    value: str  # decoded value for strings, same as text otherwise
    line: int


class AuditError(Exception):
    def __init__(self, code: str, message: str, location: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.location = location


def _is_ident_start(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ch == "_"


def _is_ident_cont(ch: str) -> bool:
    return _is_ident_start(ch) or ("0" <= ch <= "9")


def _scan_quoted_string(
    src: str, pos: int, rel_path: str, line: int, allow_interp: bool = True
) -> tuple[str, int, int]:
    """Scan starting right AFTER the opening `"` until the closing `"`.

    Mirrors `compiler/lexer.grace` (`lex_string`): when `allow_interp` is True
    (`"..."` and non-`re` tagged strings), handles `$$` escapes and `${ ... }`
    interpolation expressions (tracking `brace_depth` across nested strings,
    char literals, and comments inside `${ ... }`).
    """
    n = len(src)
    out: list[str] = []
    start_line = line
    brace_depth = 0
    while pos < n:
        ch = src[pos]
        if brace_depth == 0:
            if ch == "\\":
                if pos + 1 >= n:
                    raise AuditError(
                        "lex_error",
                        "unterminated escape in string literal",
                        f"{rel_path}:{start_line}",
                    )
                nxt = src[pos + 1]
                if nxt == "\n":
                    line += 1
                esc_map = {
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                    "0": "\0",
                    "\\": "\\",
                    '"': '"',
                    "'": "'",
                    "$": "$",
                }
                if nxt in esc_map:
                    out.append(esc_map[nxt])
                    pos += 2
                elif nxt == "x" and pos + 3 < n:
                    hex_part = src[pos + 2 : pos + 4]
                    try:
                        out.append(chr(int(hex_part, 16)))
                        pos += 4
                    except ValueError:
                        out.append(nxt)
                        pos += 2
                elif nxt == "u" and pos + 2 < n and src[pos + 2] == "{":
                    end_brace = src.find("}", pos + 3)
                    if end_brace < 0:
                        raise AuditError(
                            "lex_error",
                            "unterminated \\u{...} escape",
                            f"{rel_path}:{line}",
                        )
                    hex_part = src[pos + 3 : end_brace]
                    try:
                        out.append(chr(int(hex_part, 16)))
                    except ValueError:
                        out.append(src[pos : end_brace + 1])
                    pos = end_brace + 1
                else:
                    out.append(nxt)
                    pos += 2
                continue
            if ch == '"':
                return "".join(out), pos + 1, line
            if allow_interp and ch == "$" and pos + 1 < n:
                nxt = src[pos + 1]
                if nxt == "$":
                    out.append("$")
                    pos += 2
                    continue
                if nxt == "{":
                    out.append("${")
                    brace_depth = 1
                    pos += 2
                    continue
            if ch == "\n":
                line += 1
            out.append(ch)
            pos += 1
            continue

        # Inside `${ ... }` interpolation expression (`brace_depth > 0`):
        if ch == "\n":
            line += 1
            out.append(ch)
            pos += 1
            continue

        # Comments inside `${ ... }`
        if ch == "/" and pos + 1 < n:
            nxt = src[pos + 1]
            if nxt == "/":
                nl = src.find("\n", pos + 2)
                if nl < 0:
                    out.append(src[pos:])
                    pos = n
                else:
                    out.append(src[pos : nl + 1])
                    pos = nl + 1
                    line += 1
                continue
            if nxt == "*":
                cstart = pos
                cstart_line = line
                pos += 2
                cdepth = 1
                while pos < n and cdepth > 0:
                    if src[pos] == "\n":
                        line += 1
                        pos += 1
                    elif src[pos] == "/" and pos + 1 < n and src[pos + 1] == "*":
                        cdepth += 1
                        pos += 2
                    elif src[pos] == "*" and pos + 1 < n and src[pos + 1] == "/":
                        cdepth -= 1
                        pos += 2
                    else:
                        pos += 1
                if cdepth != 0:
                    raise AuditError(
                        "lex_error",
                        "unterminated block comment in string interpolation",
                        f"{rel_path}:{cstart_line}",
                    )
                out.append(src[cstart:pos])
                continue

        # Nested triple-quoted or quoted string inside `${ ... }`
        if ch == '"':
            if src.startswith('"""', pos):
                _, end_pos, line = _scan_triple_string(src, pos, rel_path, line)
            else:
                _, end_pos, line = _scan_quoted_string(
                    src, pos + 1, rel_path, line, allow_interp=True
                )
            out.append(src[pos:end_pos])
            pos = end_pos
            continue

        # Nested character literal `'...'` inside `${ ... }`
        if ch == "'":
            end_pos, line = _scan_char_literal(src, pos + 1, rel_path, line)
            out.append(src[pos:end_pos])
            pos = end_pos
            continue

        # Identifiers and raw/byte/C/tagged strings inside `${ ... }`
        if _is_ident_start(ch):
            if ch == "r" and pos + 1 < n and src[pos + 1] in ('"', "#"):
                cp = pos + 1
                while cp < n and src[cp] == "#":
                    cp += 1
                if cp < n and src[cp] == '"':
                    _, end_pos, line = _scan_raw_string(src, pos, rel_path, line)
                    out.append(src[pos:end_pos])
                    pos = end_pos
                    continue
            if ch == "b" and pos + 1 < n:
                if src[pos + 1] == '"':
                    _, end_pos, line = _scan_quoted_string(
                        src, pos + 2, rel_path, line, allow_interp=False
                    )
                    out.append(src[pos:end_pos])
                    pos = end_pos
                    continue
                if src[pos + 1] == "'":
                    end_pos, line = _scan_char_literal(src, pos + 2, rel_path, line)
                    out.append(src[pos:end_pos])
                    pos = end_pos
                    continue
            if ch == "c" and pos + 1 < n and src[pos + 1] == '"':
                _, end_pos, line = _scan_quoted_string(
                    src, pos + 2, rel_path, line, allow_interp=False
                )
                out.append(src[pos:end_pos])
                pos = end_pos
                continue
            end_pos = pos + 1
            while end_pos < n and _is_ident_cont(src[end_pos]):
                end_pos += 1
            word = src[pos:end_pos]
            if (
                end_pos < n
                and src[end_pos] == '"'
                and len(word) >= 2
                and "a" <= word[0] <= "z"
                and word not in GRACE_KEYWORDS
            ):
                _, str_end, line = _scan_quoted_string(
                    src, end_pos + 1, rel_path, line, allow_interp=(word != "re")
                )
                out.append(src[pos:str_end])
                pos = str_end
                continue
            out.append(word)
            pos = end_pos
            continue

        if ch == "{":
            brace_depth += 1
            out.append(ch)
            pos += 1
            continue
        if ch == "}":
            brace_depth -= 1
            out.append(ch)
            pos += 1
            continue

        out.append(ch)
        pos += 1

    raise AuditError("lex_error", "unterminated string literal", f"{rel_path}:{start_line}")


def _scan_raw_string(src: str, start: int, rel_path: str, line: int) -> tuple[str, int, int]:
    """Scan `r"..."`, `r#"..."#`, `r##"..."##`, etc. starting at `r`."""
    n = len(src)
    start_line = line
    p = start + 1
    hashes = 0
    while p < n and src[p] == "#":
        hashes += 1
        p += 1
    if p >= n or src[p] != '"':
        raise AuditError("lex_error", "malformed raw string literal", f"{rel_path}:{start_line}")
    p += 1
    body_start = p
    closing = '"' + ("#" * hashes)
    while p < n:
        if src.startswith(closing, p):
            val = src[body_start:p]
            return val, p + len(closing), line
        if src[p] == "\n":
            line += 1
        p += 1
    raise AuditError("lex_error", "unterminated raw string literal", f"{rel_path}:{start_line}")


def _scan_triple_string(src: str, start: int, rel_path: str, line: int) -> tuple[str, int, int]:
    """Scan `\"\"\"...\"\"\"` starting at the first `\"`."""
    n = len(src)
    start_line = line
    p = start + 3
    if p < n and src[p] == "\r":
        p += 1
    if p < n and src[p] == "\n":
        line += 1
        p += 1
    body_start = p
    while p + 2 < n:
        if src[p] == '"' and src[p + 1] == '"' and src[p + 2] == '"':
            val = src[body_start:p]
            return val, p + 3, line
        if src[p] == "\n":
            line += 1
        p += 1
    raise AuditError("lex_error", "unterminated triple-quoted string literal", f"{rel_path}:{start_line}")


def _scan_char_literal(src: str, pos: int, rel_path: str, line: int) -> tuple[int, int]:
    """Scan `'...'` starting right AFTER opening `'`."""
    n = len(src)
    start_line = line
    if pos >= n:
        raise AuditError("lex_error", "unterminated char literal", f"{rel_path}:{start_line}")
    while pos < n:
        ch = src[pos]
        if ch == "\\":
            if pos + 1 >= n:
                raise AuditError("lex_error", "unterminated escape in char literal", f"{rel_path}:{start_line}")
            if src[pos + 1] == "\n":
                line += 1
            pos += 2
            continue
        if ch == "'":
            return pos + 1, line
        if ch == "\n":
            raise AuditError("lex_error", "newline inside char literal", f"{rel_path}:{start_line}")
        pos += 1
    raise AuditError("lex_error", "unterminated char literal", f"{rel_path}:{start_line}")


def tokenize(src: str, rel_path: str) -> list[Tok]:
    """Lex `src`. `--selftest` swaps in `_tokenize_cached`, which reuses tokens only for an exact (text, path) match."""
    return _tokenize_impl(src, rel_path)


def _tokenize_uncached(src: str, rel_path: str) -> list[Tok]:
    """Character-by-character Grace lexer (nested block comments, all string forms)."""
    tokens: list[Tok] = []
    n = len(src)
    pos = 0
    line = 1

    while pos < n:
        ch = src[pos]

        # Whitespace
        if ch in (" ", "\t", "\r"):
            pos += 1
            continue
        if ch == "\n":
            line += 1
            pos += 1
            continue

        # Comments: `// ...` and nestable `/* ... /* ... */ ... */`
        if ch == "/" and pos + 1 < n:
            nxt = src[pos + 1]
            if nxt == "/":
                nl = src.find("\n", pos + 2)
                if nl < 0:
                    break
                pos = nl + 1
                line += 1
                continue
            if nxt == "*":
                start_line = line
                pos += 2
                depth = 1
                while pos < n and depth > 0:
                    if src[pos] == "\n":
                        line += 1
                        pos += 1
                    elif src[pos] == "/" and pos + 1 < n and src[pos + 1] == "*":
                        depth += 1
                        pos += 2
                    elif src[pos] == "*" and pos + 1 < n and src[pos + 1] == "/":
                        depth -= 1
                        pos += 2
                    else:
                        pos += 1
                if depth != 0:
                    raise AuditError("lex_error", "unterminated block comment", f"{rel_path}:{start_line}")
                continue

        # Triple-quoted string `"""..."""` or normal string `"..."`
        if ch == '"':
            tok_line = line
            if src.startswith('"""', pos):
                val, end_pos, line = _scan_triple_string(src, pos, rel_path, line)
                tokens.append(Tok("str", src[pos:end_pos], val, tok_line))
                pos = end_pos
            else:
                val, end_pos, line = _scan_quoted_string(
                    src, pos + 1, rel_path, line, allow_interp=True
                )
                tokens.append(Tok("str", src[pos:end_pos], val, tok_line))
                pos = end_pos
            continue

        # Character literal `'...'`
        if ch == "'":
            tok_line = line
            end_pos, line = _scan_char_literal(src, pos + 1, rel_path, line)
            tokens.append(Tok("char", src[pos:end_pos], src[pos:end_pos], tok_line))
            pos = end_pos
            continue

        # Identifiers, keywords, raw/byte/C/tagged strings
        if _is_ident_start(ch):
            tok_line = line
            # Raw string `r"..."`, `r#"..."#`, `r##"..."##`, ...
            if ch == "r" and pos + 1 < n and src[pos + 1] in ('"', "#"):
                cp = pos + 1
                while cp < n and src[cp] == "#":
                    cp += 1
                if cp < n and src[cp] == '"':
                    val, end_pos, line = _scan_raw_string(src, pos, rel_path, line)
                    tokens.append(Tok("str", src[pos:end_pos], val, tok_line))
                    pos = end_pos
                    continue
            # Byte string `b"..."` or byte literal `b'...'`
            if ch == "b" and pos + 1 < n:
                if src[pos + 1] == '"':
                    val, end_pos, line = _scan_quoted_string(
                        src, pos + 2, rel_path, line, allow_interp=False
                    )
                    tokens.append(Tok("str", src[pos:end_pos], val, tok_line))
                    pos = end_pos
                    continue
                if src[pos + 1] == "'":
                    end_pos, line = _scan_char_literal(src, pos + 2, rel_path, line)
                    tokens.append(Tok("char", src[pos:end_pos], src[pos:end_pos], tok_line))
                    pos = end_pos
                    continue
            # C string `c"..."`
            if ch == "c" and pos + 1 < n and src[pos + 1] == '"':
                val, end_pos, line = _scan_quoted_string(
                    src, pos + 2, rel_path, line, allow_interp=False
                )
                tokens.append(Tok("str", src[pos:end_pos], val, tok_line))
                pos = end_pos
                continue

            end_pos = pos + 1
            while end_pos < n and _is_ident_cont(src[end_pos]):
                end_pos += 1
            word = src[pos:end_pos]
            # Tagged string literal e.g. `re"..."`, `sql"..."`, `tag"..."`
            if (
                end_pos < n
                and src[end_pos] == '"'
                and len(word) >= 2
                and "a" <= word[0] <= "z"
                and word not in GRACE_KEYWORDS
            ):
                val, str_end, line = _scan_quoted_string(
                    src, end_pos + 1, rel_path, line, allow_interp=(word != "re")
                )
                tokens.append(Tok("str", src[pos:str_end], val, tok_line))
                pos = str_end
                continue
            tokens.append(Tok("ident", word, word, tok_line))
            pos = end_pos
            continue

        # Numbers: 0x..., 0b..., 0o..., decimal ints/floats
        if "0" <= ch <= "9":
            tok_line = line
            end_pos = pos
            if ch == "0" and pos + 1 < n and src[pos + 1] in ("x", "X", "b", "B", "o", "O"):
                end_pos += 2
                while end_pos < n and (src[end_pos] == "_" or src[end_pos] in "0123456789abcdefABCDEF"):
                    end_pos += 1
            else:
                while end_pos < n and ("0" <= src[end_pos] <= "9" or src[end_pos] == "_"):
                    end_pos += 1
                if end_pos + 1 < n and src[end_pos] == "." and "0" <= src[end_pos + 1] <= "9":
                    end_pos += 1
                    while end_pos < n and ("0" <= src[end_pos] <= "9" or src[end_pos] == "_"):
                        end_pos += 1
                if end_pos < n and src[end_pos] in ("e", "E"):
                    ep = end_pos + 1
                    if ep < n and src[ep] in ("+", "-"):
                        ep += 1
                    if ep < n and "0" <= src[ep] <= "9":
                        end_pos = ep + 1
                        while end_pos < n and ("0" <= src[end_pos] <= "9" or src[end_pos] == "_"):
                            end_pos += 1
            # Optional type suffix like `u64`, `i32`, `f64`
            while end_pos < n and _is_ident_cont(src[end_pos]):
                end_pos += 1
            num_txt = src[pos:end_pos]
            tokens.append(Tok("num", num_txt, num_txt, tok_line))
            pos = end_pos
            continue

        # Multi-character punctuation
        matched_multi = None
        for mp in MULTI_PUNCT:
            if src.startswith(mp, pos):
                matched_multi = mp
                break
        if matched_multi is not None:
            tokens.append(Tok("punct", matched_multi, matched_multi, line))
            pos += len(matched_multi)
            continue

        if ch in SINGLE_PUNCT:
            tokens.append(Tok("punct", ch, ch, line))
            pos += 1
            continue

        raise AuditError("lex_error", f"unrecognized source character {ch!r}", f"{rel_path}:{line}")

    return tokens


_tokenize_cached = functools.cache(_tokenize_uncached)
_tokenize_impl = _tokenize_uncached


def match_close(tokens: list[Tok], start: int, opener: str, closer: str, rel_path: str) -> int:
    depth = 0
    for k in range(start, len(tokens)):
        t = tokens[k].text
        if t == opener:
            depth += 1
        elif t == closer:
            depth -= 1
            if depth == 0:
                return k
    raise AuditError(
        "unbalanced_delimiter",
        f"unclosed `{opener}` starting at token {start}",
        f"{rel_path}:{tokens[start].line if start < len(tokens) else 1}",
    )


def _format_type_tokens(toks: list[Tok]) -> str:
    """Canonical formatting for a normalized Grace type token slice."""
    out: list[str] = []
    for idx, tok in enumerate(toks):
        t = tok.text
        if tok.kind == "str":
            t = json.dumps(tok.value)
        if not out:
            out.append(t)
            continue
        prev = out[-1]
        if t in (".", "[", "]", "(", ")", ",", ";", "?"):
            if t == "(" and prev == "extern":
                out.append(" " + t)
            elif t == "(" and prev in ("->", "|", ","):
                out.append(" " + t)
            else:
                out.append(t)
        elif t in ("->", "|"):
            out.append(" " + t)
        elif prev in (".", "[", "(", "*", "&"):
            out.append(t)
        elif prev in (",", ";", "->", "|"):
            out.append(" " + t)
        else:
            out.append(" " + t)
    return "".join(out).strip()


def _consume_type_suffixes(tokens: list[Tok], pos: int, end: int, rel_path: str) -> int:
    """Consume optional trailing `?` suffixes and `of(...)` provenance clauses."""
    while pos < end:
        if tokens[pos].text == "?":
            pos += 1
        elif (
            tokens[pos].kind == "ident"
            and tokens[pos].text == "of"
            and pos + 1 < end
            and tokens[pos + 1].text == "("
        ):
            close = match_close(tokens, pos + 1, "(", ")", rel_path)
            pos = close + 1
        else:
            break
    return pos


def _parse_base_type(tokens: list[Tok], pos: int, end: int, rel_path: str) -> tuple[str, int]:
    """Parse a single Grace type (excluding top-level union `|`), returning (norm_str, next_pos)."""
    if pos >= end:
        raise AuditError("unparsed_type", "unexpected EOF in type", f"{rel_path}:{tokens[-1].line if tokens else 1}")
    start = pos

    # Leading qualifiers: `mut`, `ref`, `take`, `*`, `&`
    while pos < end and tokens[pos].text in ("mut", "ref", "take", "*", "&"):
        pos += 1
    if pos >= end:
        raise AuditError("unparsed_type", "dangling type qualifier", f"{rel_path}:{tokens[start].line}")

    tok = tokens[pos]

    # `extern ["C"] fn(...) [-> T] [throws ...] [with ...]`
    if tok.kind == "ident" and tok.text == "extern":
        pos += 1
        if pos < end and tokens[pos].kind == "str":
            pos += 1
        if pos >= end or tokens[pos].text != "fn":
            raise AuditError("unparsed_type", "expected `fn` in extern function type", f"{rel_path}:{tok.line}")
        pos += 1
        if pos >= end or tokens[pos].text != "(":
            raise AuditError("unparsed_type", "expected `(` in extern function type", f"{rel_path}:{tok.line}")
        close = match_close(tokens, pos, "(", ")", rel_path)
        pos = close + 1
        if pos < end and tokens[pos].text == "->":
            pos += 1
            _, pos = _parse_base_type(tokens, pos, end, rel_path)
        pos = _consume_type_suffixes(tokens, pos, end, rel_path)
        return _format_type_tokens(tokens[start:pos]), pos

    # `fn(...) [-> T]`
    if tok.kind == "ident" and tok.text == "fn":
        pos += 1
        if pos >= end or tokens[pos].text != "(":
            raise AuditError("unparsed_type", "expected `(` in fn type", f"{rel_path}:{tok.line}")
        close = match_close(tokens, pos, "(", ")", rel_path)
        pos = close + 1
        if pos < end and tokens[pos].text == "->":
            pos += 1
            _, pos = _parse_base_type(tokens, pos, end, rel_path)
        pos = _consume_type_suffixes(tokens, pos, end, rel_path)
        return _format_type_tokens(tokens[start:pos]), pos

    # `dyn Trait[...]`
    if tok.kind == "ident" and tok.text == "dyn":
        pos += 1

    # Tuple `(T1, T2)` or parenthesized type
    if pos < end and tokens[pos].text == "(":
        close = match_close(tokens, pos, "(", ")", rel_path)
        pos = close + 1
        pos = _consume_type_suffixes(tokens, pos, end, rel_path)
        return _format_type_tokens(tokens[start:pos]), pos

    # Slice / fixed array `[T]` or `[T; N]`
    if pos < end and tokens[pos].text == "[":
        close = match_close(tokens, pos, "[", "]", rel_path)
        pos = close + 1
        pos = _consume_type_suffixes(tokens, pos, end, rel_path)
        return _format_type_tokens(tokens[start:pos]), pos

    # Named path `a.b.Type[Args]`
    if pos < end and tokens[pos].kind == "ident":
        pos += 1
        while pos + 1 < end and tokens[pos].text == "." and tokens[pos + 1].kind == "ident":
            pos += 2
        if pos < end and tokens[pos].text == "[":
            close = match_close(tokens, pos, "[", "]", rel_path)
            pos = close + 1
        pos = _consume_type_suffixes(tokens, pos, end, rel_path)
        return _format_type_tokens(tokens[start:pos]), pos

    raise AuditError(
        "unparsed_type",
        f"unexpected token `{tokens[pos].text}` in type",
        f"{rel_path}:{tokens[pos].line}",
    )


def _parse_type(tokens: list[Tok], pos: int, end: int, rel_path: str) -> tuple[str, int]:
    """Parse a Grace type including optional `| T` union."""
    first, pos = _parse_base_type(tokens, pos, end, rel_path)
    parts = [first]
    while pos < end and tokens[pos].text == "|":
        pos += 1
        nxt, pos = _parse_base_type(tokens, pos, end, rel_path)
        parts.append(nxt)
    return " | ".join(parts), pos


def _split_top_level_commas(tokens: list[Tok], start: int, end: int, rel_path: str) -> list[list[Tok]]:
    """Split `tokens[start:end]` on top-level `,` (respecting `()`, `[]`, `{}`)."""
    groups: list[list[Tok]] = []
    cur: list[Tok] = []
    depth = 0
    k = start
    while k < end:
        t = tokens[k].text
        if t in ("(", "[", "{"):
            depth += 1
            cur.append(tokens[k])
        elif t in (")", "]", "}"):
            depth -= 1
            if depth < 0:
                raise AuditError("unbalanced_delimiter", f"unexpected `{t}` in parameter list", f"{rel_path}:{tokens[k].line}")
            cur.append(tokens[k])
        elif t == "," and depth == 0:
            if cur:
                groups.append(cur)
                cur = []
        else:
            cur.append(tokens[k])
        k += 1
    if cur:
        groups.append(cur)
    return groups


def _normalize_param_list(
    tokens: list[Tok], lparen: int, rparen: int, rel_path: str, is_extern: bool
) -> tuple[str, list[tuple[str, int]]]:
    """Return canonical `(T1, T2, ...)` param signature AND any nested fn-type effect clauses."""
    nested_effects: list[tuple[str, int]] = []
    groups = _split_top_level_commas(tokens, lparen + 1, rparen, rel_path)
    norm_params: list[str] = []
    for grp in groups:
        if len(grp) == 1 and grp[0].text == "...":
            norm_params.append("...")
            continue
        # Strip optional leading param mode modifiers (`mut`, `take`, `&`, `&mut`)
        p = 0
        mods: list[str] = []
        while p < len(grp) and grp[p].text in ("mut", "take", "&"):
            mods.append(grp[p].text)
            p += 1
        # Check for top-level `:` separating parameter name from type
        colon = -1
        depth = 0
        for idx in range(p, len(grp)):
            t = grp[idx].text
            if t in ("(", "[", "{"):
                depth += 1
            elif t in (")", "]", "}"):
                depth -= 1
            elif t == ":" and depth == 0:
                colon = idx
                break
        if colon >= 0:
            # Strip optional default value `= expr` at top level
            eq_idx = len(grp)
            depth = 0
            for idx in range(colon + 1, len(grp)):
                t = grp[idx].text
                if t in ("(", "[", "{"):
                    depth += 1
                elif t in (")", "]", "}"):
                    depth -= 1
                elif t == "=" and depth == 0:
                    eq_idx = idx
                    break
            ty_slice = grp[colon + 1 : eq_idx]
            if not ty_slice:
                raise AuditError(
                    "unparsed_signature",
                    "missing parameter type after `:`",
                    f"{rel_path}:{grp[colon].line}",
                )
            ty_str, end_i = _parse_type(ty_slice, 0, len(ty_slice), rel_path)
            if end_i < len(ty_slice):
                # Allow `with ...` effect clause on a function-typed parameter
                if ty_slice[end_i].text == "with":
                    effs, end_i = _parse_effect_clause(ty_slice, end_i, len(ty_slice), rel_path)
                    nested_effects.extend(effs)
                    ty_str = f"{ty_str} with {' + '.join(e for e, _ in effs)}"
            if end_i != len(ty_slice):
                raise AuditError(
                    "unparsed_signature",
                    f"trailing tokens in parameter type starting at `{ty_slice[end_i].text}`",
                    f"{rel_path}:{ty_slice[end_i].line}",
                )
            prefix = (" ".join(mods) + " ") if mods else ""
            norm_params.append(f"{prefix}{ty_str}")
        else:
            # `self` or unnamed type in fn pointer / extern signature
            if p < len(grp) and grp[p].text == "self":
                prefix = (" ".join(mods) + " ") if mods else ""
                norm_params.append(f"{prefix}self")
            elif is_extern:
                ty_str, end_i = _parse_type(grp, p, len(grp), rel_path)
                if end_i != len(grp):
                    raise AuditError(
                        "unparsed_signature",
                        f"malformed extern parameter near `{grp[end_i].text}`",
                        f"{rel_path}:{grp[end_i].line}",
                    )
                prefix = (" ".join(mods) + " ") if mods else ""
                norm_params.append(f"{prefix}{ty_str}")
            else:
                norm_params.append(_format_type_tokens(grp))
    return "(" + ", ".join(norm_params) + ")", nested_effects


def _parse_effect_clause(
    tokens: list[Tok], pos: int, end: int, rel_path: str
) -> tuple[list[tuple[str, int]], int]:
    """Parse a function-signature `with` clause starting at `tokens[pos] == 'with'`."""
    assert tokens[pos].text == "with"
    wline = tokens[pos].line
    pos += 1
    if pos >= end:
        raise AuditError("unparsed_effect", "empty `with` clause", f"{rel_path}:{wline}")

    terms: list[tuple[str, int]] = []
    if tokens[pos].text in ("{", "("):
        opener = tokens[pos].text
        closer = "}" if opener == "{" else ")"
        close = match_close(tokens, pos, opener, closer, rel_path)
        k = pos + 1
        while k < close:
            tline = tokens[k].line
            term, k = _parse_base_type(tokens, k, close, rel_path)
            if not EFFECT_TERM_RE.match(term):
                raise AuditError("unparsed_effect", f"invalid effect term `{term}`", f"{rel_path}:{tline}")
            terms.append((term, tline))
            if k < close and tokens[k].text in (",", "+"):
                k += 1
            elif k < close:
                raise AuditError(
                    "unparsed_effect",
                    f"expected `,` or `+` in `with` clause, found `{tokens[k].text}`",
                    f"{rel_path}:{tokens[k].line}",
                )
        if not terms:
            raise AuditError("unparsed_effect", "empty `with` clause", f"{rel_path}:{wline}")
        return terms, close + 1

    # Unbraced: `with EffectA + EffectB`
    tline = tokens[pos].line
    term, pos = _parse_base_type(tokens, pos, end, rel_path)
    if not EFFECT_TERM_RE.match(term):
        raise AuditError("unparsed_effect", f"invalid effect term `{term}`", f"{rel_path}:{tline}")
    terms.append((term, tline))
    while pos < end and tokens[pos].text == "+":
        pos += 1
        if pos >= end:
            raise AuditError("unparsed_effect", "trailing `+` in `with` clause", f"{rel_path}:{wline}")
        tline = tokens[pos].line
        term, pos = _parse_base_type(tokens, pos, end, rel_path)
        if not EFFECT_TERM_RE.match(term):
            raise AuditError("unparsed_effect", f"invalid effect term `{term}`", f"{rel_path}:{tline}")
        terms.append((term, tline))
    return terms, pos


def _parse_fn_header(
    tokens: list[Tok], fn_pos: int, end: int, rel_path: str, is_extern: bool
) -> tuple[str, str, list[tuple[str, int]], int]:
    """Parse `fn <name>[generics](params) [-> Ret] [throws ...] [with ...]`."""
    fn_line = tokens[fn_pos].line
    pos = fn_pos + 1
    if pos >= end or tokens[pos].kind != "ident":
        raise AuditError(
            "unparsed_extern" if is_extern else "unparsed_fn",
            "expected function name after `fn`",
            f"{rel_path}:{fn_line}",
        )
    name = tokens[pos].text
    pos += 1
    # Optional generic parameters `[T, U]`
    if pos < end and tokens[pos].text == "[":
        close = match_close(tokens, pos, "[", "]", rel_path)
        pos = close + 1
    if pos >= end or tokens[pos].text != "(":
        raise AuditError(
            "unparsed_extern" if is_extern else "unparsed_fn",
            f"expected `(` after `fn {name}`",
            f"{rel_path}:{fn_line}",
        )
    rparen = match_close(tokens, pos, "(", ")", rel_path)
    params_sig, effects = _normalize_param_list(tokens, pos, rparen, rel_path, is_extern)
    pos = rparen + 1

    ret_sig = "void"
    if pos < end and tokens[pos].text == "->":
        pos += 1
        ret_sig, pos = _parse_type(tokens, pos, end, rel_path)

    # Optional `throws` / `with` clauses in either order (also support `with ... -> Ret` if written)
    while pos < end:
        t = tokens[pos].text
        if t == "throws":
            pos += 1
            _, pos = _parse_type(tokens, pos, end, rel_path)
        elif t == "with":
            clause_effs, pos = _parse_effect_clause(tokens, pos, end, rel_path)
            effects.extend(clause_effs)
            if pos < end and tokens[pos].text == "->" and ret_sig == "void":
                pos += 1
                ret_sig, pos = _parse_type(tokens, pos, end, rel_path)
        else:
            break

    sig = f"{params_sig} -> {ret_sig}"
    return name, sig, effects, pos


def _parse_attr(tokens: list[Tok], pos: int, end: int, rel_path: str) -> tuple[str, list[str], int, int]:
    """Parse `@name` or `@name(...)` or `@!name(...)`. Returns (attr_name, str_args, line, next_pos)."""
    line = tokens[pos].line
    pos += 1
    if pos >= end or tokens[pos].kind != "ident":
        raise AuditError("unparsed_attr", "expected attribute name after `@`", f"{rel_path}:{line}")
    name = tokens[pos].text
    pos += 1
    str_args: list[str] = []
    if pos < end and tokens[pos].text == "(":
        close = match_close(tokens, pos, "(", ")", rel_path)
        if name == "link":
            inner = tokens[pos + 1 : close]
            if not inner:
                raise AuditError("unparsed_attr", "@link() requires a library string literal", f"{rel_path}:{line}")
            for tok in inner:
                if tok.kind == "str":
                    if not tok.value:
                        raise AuditError("unparsed_attr", "@link(\"\") empty library name", f"{rel_path}:{tok.line}")
                    str_args.append(tok.value)
                elif tok.text == ",":
                    continue
                else:
                    raise AuditError(
                        "unparsed_attr",
                        f"non-string argument `{tok.text}` in @link(...)",
                        f"{rel_path}:{tok.line}",
                    )
            if not str_args:
                raise AuditError("unparsed_attr", "@link(...) missing library string literal", f"{rel_path}:{line}")
        pos = close + 1
    elif name == "link":
        raise AuditError("unparsed_attr", "@link attribute missing `(\"...\")` argument", f"{rel_path}:{line}")
    return name, str_args, line, pos


def _parse_extern_header(
    tokens: list[Tok], ext_pos: int, end: int, rel_path: str
) -> tuple[str | None, str, str | None, int]:
    """Parse optional `(tier)`, `[library]`, `"ABI"` after `extern`."""
    pos = ext_pos + 1
    tier = "default"
    library: str | None = None
    abi: str | None = None
    if pos < end and tokens[pos].text == "(":
        close = match_close(tokens, pos, "(", ")", rel_path)
        inner = [t.text for t in tokens[pos + 1 : close]]
        tier = "".join(inner).strip() or "empty"
        pos = close + 1
    if pos < end and tokens[pos].text == "[":
        close = match_close(tokens, pos, "[", "]", rel_path)
        parts = [t.value if t.kind == "str" else t.text for t in tokens[pos + 1 : close]]
        library = "".join(parts).strip()
        pos = close + 1
    if pos < end and tokens[pos].kind == "str":
        s_val = tokens[pos].value
        if tier != "default" and library is None and s_val != "C":
            library = s_val
        else:
            abi = s_val
        pos += 1
    return abi, tier, library, pos


def _skip_fn_clauses_before_body(tokens: list[Tok], pos: int, end: int, rel_path: str) -> int:
    """Advance past optional `where` / `requires` / `ensures` clauses between fn header and `{` or `;`."""
    while pos < end:
        t = tokens[pos].text
        if t in ("{", ";"):
            return pos
        if t in ("where", "requires", "ensures"):
            pos += 1
            while pos < end and tokens[pos].text not in ("{", ";", "where", "requires", "ensures"):
                if tokens[pos].text == "(":
                    pos = match_close(tokens, pos, "(", ")", rel_path) + 1
                elif tokens[pos].text == "[":
                    pos = match_close(tokens, pos, "[", "]", rel_path) + 1
                else:
                    pos += 1
            continue
        return pos
    return pos


def parse_rt_file(path: Path, rel_path: str) -> dict:
    src = path.read_text(encoding="utf-8")
    tokens = tokenize(src, rel_path)
    n = len(tokens)

    blocks: list[dict] = []
    symbols: dict[str, str] = {}
    symbol_lines: dict[str, int] = {}
    fn_defs: dict[str, str] = {}
    fn_def_lines: dict[str, int] = {}
    exported_fns: dict[str, str] = {}
    exported_fn_lines: dict[str, int] = {}
    structs: dict[str, bool] = {}
    struct_lines: dict[str, int] = {}
    link_libs: dict[str, int] = {}
    effect_terms: dict[str, int] = {}

    def record_effects(effs: list[tuple[str, int]]):
        for term, eline in effs:
            if term not in effect_terms:
                effect_terms[term] = eline

    def record_link(lib: str, lline: int):
        if lib not in link_libs:
            link_libs[lib] = lline

    def record_symbol(name: str, sig: str, line: int):
        if name in symbols:
            raise AuditError(
                "duplicate_extern_symbol",
                f"duplicate extern symbol `{name}` in the same file",
                f"{rel_path}:{line}",
            )
        symbols[name] = sig
        symbol_lines[name] = line

    def record_fn_def(name: str, sig: str, line: int):
        if name in fn_defs:
            raise AuditError(
                "duplicate_extern_symbol",
                f"duplicate C-ABI function definition `{name}`",
                f"{rel_path}:{line}",
            )
        fn_defs[name] = sig
        fn_def_lines[name] = line

    def record_export(name: str, sig: str, line: int):
        if name in exported_fns:
            raise AuditError(
                "duplicate_exported_fn",
                f"duplicate exported function `{name}`",
                f"{rel_path}:{line}",
            )
        exported_fns[name] = sig
        exported_fn_lines[name] = line

    def scan_range(start: int, end: int):
        pending_links: list[tuple[str, int]] = []
        pending_exports: list[tuple[str, int]] = []
        i = start
        while i < end:
            tok = tokens[i]

            # Attributes: `@link("...")`, `@export`, `@wasm`, etc.
            if tok.kind == "punct" and tok.text in ("@", "@!"):
                aname, sargs, aline, nxt = _parse_attr(tokens, i, end, rel_path)
                if aname == "link":
                    for lib in sargs:
                        pending_links.append((lib, aline))
                        record_link(lib, aline)
                elif aname in ("export", "wasm"):
                    pending_exports.append((aname, aline))
                i = nxt
                continue

            # Modifiers that may sit between attributes and `extern` / `fn`
            if tok.kind == "ident" and tok.text == "pub":
                i += 1
                continue

            # `extern` declaration or `extern "C" fn(...)` type
            if tok.kind == "ident" and tok.text == "extern":
                ext_line = tok.line
                abi, tier, library, j = _parse_extern_header(tokens, i, end, rel_path)

                # Case A: C function-pointer type `extern ["C"] fn(...) [-> T]`
                if j + 1 < end and tokens[j].text == "fn" and tokens[j + 1].text == "(":
                    if pending_links or pending_exports:
                        raise AuditError(
                            "unexpected_attr",
                            "@link/@export cannot precede a function pointer type",
                            f"{rel_path}:{ext_line}",
                        )
                    _, nxt = _parse_base_type(tokens, i, end, rel_path)
                    if nxt < end and tokens[nxt].text == "with":
                        effs, nxt = _parse_effect_clause(tokens, nxt, end, rel_path)
                        record_effects(effs)
                    i = nxt
                    continue

                attached_links = [lib for lib, _ in pending_links]
                pending_links = []

                # Case B: `extern ["C"] struct Name ...`
                if j < end and tokens[j].text == "struct":
                    if j + 1 >= end or tokens[j + 1].kind != "ident":
                        raise AuditError("unparsed_extern", "extern struct without identifier", f"{rel_path}:{ext_line}")
                    sname = tokens[j + 1].text
                    if sname in structs:
                        raise AuditError("duplicate_struct", f"duplicate extern struct `{sname}`", f"{rel_path}:{ext_line}")
                    structs[sname] = True
                    struct_lines[sname] = ext_line
                    pending_exports = []
                    i = j + 2
                    continue

                # Case C: `extern ... { fn ... }`
                if j < end and tokens[j].text == "{":
                    if pending_exports:
                        raise AuditError(
                            "unexpected_attr",
                            "@export/@wasm cannot precede an extern block",
                            f"{rel_path}:{ext_line}",
                        )
                    close = match_close(tokens, j, "{", "}", rel_path)
                    k = j + 1
                    inner_links: list[str] = list(attached_links)
                    while k < close:
                        if tokens[k].text == ";":
                            k += 1
                            continue
                        item_exports: list[tuple[str, int]] = []
                        while k < close and tokens[k].kind == "punct" and tokens[k].text in ("@", "@!"):
                            aname, sargs, aline, k = _parse_attr(tokens, k, close, rel_path)
                            if aname == "link":
                                for lib in sargs:
                                    record_link(lib, aline)
                                    inner_links.append(lib)
                            elif aname in ("export", "wasm"):
                                item_exports.append((aname, aline))
                        if k < close and tokens[k].text == "pub":
                            k += 1
                        if k >= close:
                            break
                        if tokens[k].kind != "ident" or tokens[k].text != "fn":
                            raise AuditError(
                                "unparsed_extern",
                                f"unexpected token `{tokens[k].text}` inside extern block",
                                f"{rel_path}:{tokens[k].line}",
                            )
                        sym_line = tokens[k].line
                        fname, sig, effs, k = _parse_fn_header(tokens, k, close, rel_path, is_extern=True)
                        record_symbol(fname, sig, sym_line)
                        record_effects(effs)
                        if item_exports:
                            record_export(fname, sig, sym_line)
                        if k < close and tokens[k].text == ";":
                            k += 1
                    blocks.append(
                        {
                            "abi": abi,
                            "tier": tier,
                            "library": library,
                            "link_libs": sorted(set(inner_links)),
                            "kind": "block",
                        }
                    )
                    i = close + 1
                    continue

                # Case D: `extern ... fn <name>(...) [-> T] [{ ... } | ; | next_item]`
                if j < end and tokens[j].text == "fn":
                    fname, sig, effs, k = _parse_fn_header(tokens, j, end, rel_path, is_extern=True)
                    record_effects(effs)
                    k = _skip_fn_clauses_before_body(tokens, k, end, rel_path)
                    is_def = k < end and tokens[k].text == "{"
                    if is_def:
                        record_fn_def(fname, sig, ext_line)
                        if pending_exports:
                            record_export(fname, sig, ext_line)
                        pending_exports = []
                        blocks.append(
                            {
                                "abi": abi,
                                "tier": tier,
                                "library": library,
                                "link_libs": sorted(set(attached_links)),
                                "kind": "fn_def",
                            }
                        )
                        body_close = match_close(tokens, k, "{", "}", rel_path)
                        scan_range(k + 1, body_close)
                        i = body_close + 1
                    else:
                        record_symbol(fname, sig, ext_line)
                        if pending_exports:
                            record_export(fname, sig, ext_line)
                        pending_exports = []
                        blocks.append(
                            {
                                "abi": abi,
                                "tier": tier,
                                "library": library,
                                "link_libs": sorted(set(attached_links)),
                                "kind": "fn_decl",
                            }
                        )
                        if k < end and tokens[k].text == ";":
                            k += 1
                        i = k
                    continue

                raise AuditError(
                    "unparsed_extern",
                    f"unsupported extern header near `{tokens[j].text if j < end else 'EOF'}`",
                    f"{rel_path}:{ext_line}",
                )

            # Regular `fn <name>(...)` or `fn(...)` type
            if tok.kind == "ident" and tok.text == "fn":
                fn_line = tok.line
                if i + 1 < end and tokens[i + 1].text == "(":
                    # Function type `fn(...) [-> T] [with ...]`
                    pending_links = []
                    pending_exports = []
                    _, nxt = _parse_base_type(tokens, i, end, rel_path)
                    if nxt < end and tokens[nxt].text == "with":
                        effs, nxt = _parse_effect_clause(tokens, nxt, end, rel_path)
                        record_effects(effs)
                    i = nxt
                    continue
                if i + 1 < end and tokens[i + 1].kind == "ident":
                    fname, sig, effs, k = _parse_fn_header(tokens, i, end, rel_path, is_extern=False)
                    record_effects(effs)
                    if pending_exports:
                        record_export(fname, sig, fn_line)
                        pending_exports = []
                    pending_links = []
                    k = _skip_fn_clauses_before_body(tokens, k, end, rel_path)
                    if k < end and tokens[k].text == "{":
                        body_close = match_close(tokens, k, "{", "}", rel_path)
                        scan_range(k + 1, body_close)
                        i = body_close + 1
                    else:
                        if k < end and tokens[k].text == ";":
                            k += 1
                        i = k
                    continue

            # Any other non-modifier token clears pending item attributes (note:
            # `@link` was already recorded in `link_libs`, so stray `@link` still fails closed).
            if pending_exports:
                raise AuditError(
                    "unexpected_attr",
                    f"@{pending_exports[0][0]} must precede a function declaration",
                    f"{rel_path}:{pending_exports[0][1]}",
                )
            pending_links = []
            i += 1

        if pending_exports:
            raise AuditError(
                "unexpected_attr",
                f"dangling @{pending_exports[0][0]} attribute at end of block",
                f"{rel_path}:{pending_exports[0][1]}",
            )

    scan_range(0, n)

    blocks_sorted = sorted(
        blocks,
        key=lambda b: (
            b.get("kind", ""),
            b.get("abi") or "",
            b.get("tier") or "",
            b.get("library") or "",
            tuple(b.get("link_libs") or []),
        ),
    )

    return {
        "extern_blocks": blocks_sorted,
        "extern_c_symbols": dict(sorted(symbols.items())),
        "extern_c_fn_defs": dict(sorted(fn_defs.items())),
        "exported_fns": dict(sorted(exported_fns.items())),
        "extern_structs": sorted(structs.keys()),
        "link_libs": sorted(link_libs.keys()),
        "effect_terms": sorted(effect_terms.keys()),
        "_lines": {
            "extern_c_symbols": symbol_lines,
            "extern_c_fn_defs": fn_def_lines,
            "exported_fns": exported_fn_lines,
            "extern_structs": struct_lines,
            "link_libs": link_libs,
            "effect_terms": effect_terms,
        },
    }


def rt_paths(root: Path) -> list[Path]:
    return sorted((root / RT_DIR).glob(RT_GLOB))


def rel(posix_path: str) -> str:
    return f"{RT_DIR}/{posix_path}"


BASELINE_KEYS = (
    "extern_blocks",
    "extern_c_symbols",
    "extern_c_fn_defs",
    "exported_fns",
    "extern_structs",
    "link_libs",
    "effect_terms",
)


def build_baseline(root: Path) -> dict:
    files: dict[str, dict] = {}
    vocab: set[str] = set()
    for p in rt_paths(root):
        parsed = parse_rt_file(p, rel(p.name))
        files[rel(p.name)] = {k: parsed[k] for k in BASELINE_KEYS}
        vocab.update(parsed["effect_terms"])
    return {
        "schema": SCHEMA,
        "version": SCHEMA_VERSION,
        "allowed_effect_terms": sorted(vocab),
        "files": files,
    }


def validate_baseline(data: object, location: str) -> dict:
    if not isinstance(data, dict):
        raise AuditError("baseline_invalid", "baseline root must be a JSON object", location)
    if data.get("schema") != SCHEMA or data.get("version") != SCHEMA_VERSION:
        raise AuditError("baseline_invalid", "unsupported baseline schema/version", location)
    vocab = data.get("allowed_effect_terms")
    files = data.get("files")
    if not isinstance(vocab, list) or any(not isinstance(t, str) for t in vocab):
        raise AuditError("baseline_invalid", "`allowed_effect_terms` must be a list of strings", location)
    if not isinstance(files, dict):
        raise AuditError("baseline_invalid", "`files` must be an object", location)
    for name, entry in files.items():
        if not re.fullmatch(r"std/rt_[A-Za-z0-9_]+\.grace", name):
            raise AuditError("baseline_invalid", f"unexpected baseline file key `{name}`", location)
        if not isinstance(entry, dict):
            raise AuditError("baseline_invalid", f"entry for `{name}` must be an object", location)
        for key in BASELINE_KEYS:
            if key not in entry:
                raise AuditError("baseline_invalid", f"`{name}.{key}` missing", location)
        for key in ("extern_c_symbols", "extern_c_fn_defs", "exported_fns"):
            if not isinstance(entry[key], dict):
                raise AuditError("baseline_invalid", f"`{name}.{key}` must be a JSON object", location)
            for k, v in entry[key].items():
                if not isinstance(k, str) or not isinstance(v, str) or not v:
                    raise AuditError(
                        "baseline_invalid",
                        f"`{name}.{key}` must map symbol name to non-empty signature string",
                        location,
                    )
        for key in ("extern_structs", "link_libs", "effect_terms"):
            if not isinstance(entry[key], list) or any(not isinstance(x, str) for x in entry[key]):
                raise AuditError("baseline_invalid", f"`{name}.{key}` must be a list of strings", location)
        if not isinstance(entry["extern_blocks"], list):
            raise AuditError("baseline_invalid", f"`{name}.extern_blocks` must be a list", location)
        for b in entry["extern_blocks"]:
            if not isinstance(b, dict):
                raise AuditError("baseline_invalid", f"`{name}.extern_blocks` entries must be objects", location)
            libs = b.get("link_libs", [])
            if not isinstance(libs, list) or any(not isinstance(x, str) for x in libs):
                raise AuditError("baseline_invalid", f"`{name}.extern_blocks[].link_libs` must be a list of strings", location)
    return data


def load_baseline(path: Path) -> dict:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuditError("baseline_missing", f"cannot read baseline: {exc}", str(path)) from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AuditError("baseline_invalid", f"malformed JSON: {exc.msg} at line {exc.lineno}", str(path)) from exc
    return validate_baseline(data, str(path))


def _block_key(b: dict) -> tuple:
    return (
        b.get("abi"),
        b.get("tier"),
        b.get("library"),
        tuple(sorted(b.get("link_libs") or [])),
        b.get("kind", "block"),
    )


def compare(baseline: dict, root: Path) -> list[dict]:
    validate_baseline(baseline, "baseline.json")
    diffs: list[dict] = []

    def add(code: str, loc: str, detail: str):
        diffs.append({"code": code, "location": loc, "detail": detail})

    vocab = set(baseline["allowed_effect_terms"])
    actual_paths = {rel(p.name): p for p in rt_paths(root)}
    base_files = baseline["files"]

    for name in sorted(set(actual_paths) | set(base_files)):
        if name not in actual_paths:
            add("rt_file_removed", f"{name}:0", "baseline entry has no corresponding source file")
            continue
        if name not in base_files:
            add("rt_file_added", f"{name}:1", "source file has no baseline entry (run --update-baseline after review)")
            continue
        cur = parse_rt_file(actual_paths[name], name)
        base = base_files[name]
        lines_map = cur["_lines"]

        # Compare extern block header multisets (ABI / tier / library / @link libs / kind)
        cur_headers = Counter(_block_key(b) for b in cur["extern_blocks"])
        base_headers = Counter(_block_key(b) for b in base["extern_blocks"])
        for h, cnt in sorted((cur_headers - base_headers).items()):
            add(
                "extern_block_added",
                f"{name}:1",
                f"extern header (x{cnt}) abi={h[0]} tier={h[1]} library={h[2]} link_libs={list(h[3])} kind={h[4]}",
            )
        for h, cnt in sorted((base_headers - cur_headers).items()):
            add(
                "extern_block_removed",
                f"{name}:1",
                f"baseline extern header (x{cnt}) abi={h[0]} tier={h[1]} library={h[2]} link_libs={list(h[3])} kind={h[4]}",
            )

        # Compare symbol/export signature maps
        for label, key in (
            ("extern_c_symbol", "extern_c_symbols"),
            ("extern_c_fn_def", "extern_c_fn_defs"),
            ("exported_fn", "exported_fns"),
        ):
            cur_map: dict[str, str] = cur[key]
            base_map: dict[str, str] = base[key]
            lmap: dict[str, int] = lines_map[key]
            for sym in sorted(cur_map):
                ln = lmap.get(sym, 1)
                if sym not in base_map:
                    add(f"{label}_added", f"{name}:{ln}", f"`{sym}: {cur_map[sym]}` is not in the baseline")
                elif cur_map[sym] != base_map[sym]:
                    add(
                        f"{label}_signature_changed",
                        f"{name}:{ln}",
                        f"`{sym}` signature changed: baseline `{base_map[sym]}`, source `{cur_map[sym]}`",
                    )
            for sym in sorted(base_map):
                if sym not in cur_map:
                    add(f"{label}_removed", f"{name}:1", f"baseline `{sym}` is no longer present in source")

        # Compare string lists (extern_structs, link_libs, effect_terms)
        for label, key in (
            ("extern_struct", "extern_structs"),
            ("link_lib", "link_libs"),
            ("effect", "effect_terms"),
        ):
            cur_set = set(cur[key])
            base_set = set(base[key])
            lmap = lines_map[key]
            for item in sorted(cur_set - base_set):
                ln = lmap.get(item, 1)
                code = "unknown_effect" if label == "effect" and item not in vocab else f"{label}_added"
                add(code, f"{name}:{ln}", f"`{item}` is not in the baseline")
            for item in sorted(base_set - cur_set):
                add(f"{label}_removed", f"{name}:1", f"baseline `{item}` is no longer present in source")
        for term in sorted(cur["effect_terms"]):
            if term not in vocab:
                ln = lines_map["effect_terms"].get(term, 1)
                add("unknown_effect", f"{name}:{ln}", f"effect `{term}` is not in `allowed_effect_terms`")

    # Vocabulary must equal union of per-file effects (no stale / hidden terms).
    union_effects: set[str] = set()
    for entry in base_files.values():
        union_effects.update(entry["effect_terms"])
    for term in sorted(vocab - union_effects):
        add("unknown_effect", f"{DEFAULT_BASELINE.name}:0", f"allowed_effect_terms contains unused term `{term}`")
    for term in sorted(union_effects - vocab):
        add("unknown_effect", f"{DEFAULT_BASELINE.name}:0", f"baseline effect `{term}` is missing from allowed_effect_terms")
    return diffs


def render_diffs(diffs: list[dict]) -> str:
    lines = [f"FAIL: {len(diffs)} baseline discrepancy(ies):"]
    for d in diffs:
        lines.append(f"  {d['location']}: {d['code']}: {d['detail']}")
    lines.append("Review and explicitly regenerate with: python3 tools/rt_ffi_audit.py --update-baseline")
    return "\n".join(lines)


def check(root: Path, baseline_path: Path) -> int:
    try:
        baseline = load_baseline(baseline_path)
        diffs = compare(baseline, root)
    except AuditError as exc:
        loc = f" ({exc.location})" if exc.location else ""
        print(f"FAIL: {exc.code}{loc}: {exc.message}", file=sys.stderr)
        return 1
    if diffs:
        print(render_diffs(diffs), file=sys.stderr)
        return 1
    n_files = len(baseline["files"])
    n_syms = sum(len(e["extern_c_symbols"]) for e in baseline["files"].values())
    n_exports = sum(len(e["exported_fns"]) for e in baseline["files"].values())
    n_effects = sum(len(e["effect_terms"]) for e in baseline["files"].values())
    print(
        f"rt_ffi_audit ok: {n_files} rt files, {n_syms} extern C symbols, "
        f"{n_exports} exported fns, {n_effects} file effect term(s), baseline {baseline_path}"
    )
    return 0


def selftest(baseline_path: Path = DEFAULT_BASELINE) -> int:
    """Exercise all parser bypasses, tamper checks, signature pins, and M4 effect rules."""
    base_baseline = load_baseline(baseline_path)

    def _edit(root: Path, rel_file: str, fn):
        p = root / rel_file
        p.write_text(fn(p.read_text(encoding="utf-8")), encoding="utf-8")

    # Standard mutations
    def add_symbol(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            "    fn grace_js_dark() -> i64\n",
            "    fn grace_js_dark() -> i64\n    fn zz_selftest_probe() -> i64\n", 1,
        ))

    def remove_symbol(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace("    fn grace_js_dark() -> i64\n", "", 1))

    def add_unknown_effect(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            "pub fn grace_nui_app_is_ssr(a: NuiApp) -> bool { a.ssr }",
            "pub fn grace_nui_app_is_ssr(a: NuiApp) -> bool with zz.UnknownCap { a.ssr }", 1,
        ))

    def change_header(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            'extern "C" {', 'extern (trusted: native) "C" {', 1,
        ))

    def add_file(root: Path):
        (root / "std" / "rt_selftest_probe.grace").write_text("pub fn probe() {}\n", encoding="utf-8")

    # Adversarial bypass suite (all 9+ bypasses from C3 + M4)
    def bypass_nested_comment_desync(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\n/* outer /* " */ " */\nextern "C" {\n    fn zz_nested_comment_evil() -> i64\n}\n'
        ))

    def benign_nested_comment(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\n/* outer /* inner */ extern "C" { fn not_real() -> i64 } */\n'
        ))

    def bypass_raw_string_desync(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\nfn _probe_r() -> str { let a = r##" " "##; a }\n'
            + 'extern "C" {\n    fn zz_raw_str_evil() -> i64\n}\n'
            + 'fn _probe_r2() -> str { r#" " "# }\n'
        ))

    def bypass_triple_string_desync(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\nfn _probe_t() -> str { """\n"\n""" }\n'
            + 'extern "C" {\n    fn zz_triple_str_evil() -> i64\n}\n'
            + 'fn _probe_t2() -> str { """\n"\n""" }\n'
        ))

    def bypass_byte_c_str_char(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\nfn _probe_bc() { let _a = b"\\""; let _b = c"\\""; let _c = \'\\"\' }\n'
            + 'extern "C" {\n    fn zz_bc_str_evil() -> i64\n}\n'
        ))

    def bypass_interp_quote_desync(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\nfn _probe_i1() -> str { "${\'"\'}' + "'/*\" }\n"
            + 'extern "C" {\n    fn zz_interp_desync_evil() -> i64\n}\n'
            + 'fn _probe_i2() -> str { "*/\'${\'"\'}" }\n'
        ))

    def bypass_non_interp_dollar_brace(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\nfn _probe_ni1() { let _a = b"${"; let _b = c"${"; let _c = re"${"; let _d = "$${" }\n'
            + 'extern "C" {\n    fn zz_non_interp_evil() -> i64\n}\n'
            + 'fn _probe_ni2() { let _e = "}\\"}" }\n'
        ))

    def bypass_of_provenance_hides_with(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + "\nfn _probe_of_with(a: i64) -> i64 of(a) with zz.EvilEffect { a }\n"
        ))

    def bypass_of_opt_provenance_hides_with(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + "\nfn _probe_of_opt_with(a: i64) -> i64? of(a) with zz.EvilEffect { a }\n"
        ))

    def bypass_pub_extern_block(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\npub extern "C" {\n    fn zz_pub_extern_block() -> i64\n}\n'
        ))

    def bypass_pub_extern_fn_decl(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\npub extern "C" fn zz_pub_extern_decl(x: i64) -> i64\n'
        ))

    def bypass_pub_extern_fn_def(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + '\npub extern "C" fn zz_pub_extern_def(x: i64) -> i64 { x }\n'
        ))

    def bypass_same_line_multi_fn(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            "    fn grace_js_dark() -> i64\n",
            "    fn grace_js_dark() -> i64 fn zz_sameline_evil(p: i64) -> i64\n", 1,
        ))

    def bypass_at_link_prev_line(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            'extern "C" {', '@link("libevil.so")\nextern "C" {', 1,
        ))

    def bypass_at_link_same_line(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            'extern "C" {', '@link("libevil.so") extern "C" {', 1,
        ))

    def bypass_at_export_add(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + "\n@export\npub fn zz_evil_export(p: i64) -> i64 { p }\n"
        ))

    def bypass_sig_param_mutation(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            "    fn grace_js_dark() -> i64\n",
            "    fn grace_js_dark(extra: i64) -> i64\n", 1,
        ))

    def bypass_sig_varargs_mutation(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            "    fn grace_js_dark() -> i64\n",
            "    fn grace_js_dark(...) -> i64\n", 1,
        ))

    def bypass_sig_ret_mutation(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: s.replace(
            "    fn grace_js_dark() -> i64\n",
            "    fn grace_js_dark() -> f64\n", 1,
        ))

    def bypass_export_sig_mutation(root: Path):
        _edit(root, "std/rt_windows.grace", lambda s: s.replace(
            "pub fn grace_rt_exit(code: i64) { os_exit(code) }",
            "pub fn grace_rt_exit(code: i64, extra: i64) { os_exit(code + extra) }", 1,
        ))

    def m4_scoped_with_handler_ignored(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + "\nfn _probe_scoped_with() { with Arena.new() { let _ = 1 } }\n"
        ))

    def m4_repeated_effect_deduped(root: Path):
        _edit(root, "std/rt_ui_ssr.grace", lambda s: (
            s + "\nfn _probe_second_write() -> i64 with fs.Write { 0 }\n"
        ))

    def m4_effect_without_return_arrow(root: Path):
        _edit(root, "std/rt_ui_browser.grace", lambda s: (
            s + "\nfn _probe_void_eff() with zz.SecretEff { }\n"
        ))

    # Baseline tamper tests
    def tamper_baseline(baseline: dict):
        del baseline["files"]["std/rt_ui_browser.grace"]["extern_c_symbols"]["grace_js_dark"]

    def inject_baseline_symbol(baseline: dict):
        baseline["files"]["std/rt_ui_browser.grace"]["extern_c_symbols"]["zz_phantom"] = "() -> i64"

    def invalid_baseline(baseline: dict):
        baseline["version"] = 999

    cases = [
        ("clean tree matches baseline", None, None, None, True),
        ("M4: scoped `with Arena.new() { ... }` handler ignored", m4_scoped_with_handler_ignored, None, None, True),
        ("M4: repeated baselined effect deduplicated cleanly", m4_repeated_effect_deduped, None, None, True),
        ("benign nested block comment ignored", benign_nested_comment, None, None, True),
        ("added extern C symbol fails closed", add_symbol, None, "extern_c_symbol_added", False),
        ("removed extern C symbol fails closed", remove_symbol, None, "extern_c_symbol_removed", False),
        ("unknown with effect fails closed", add_unknown_effect, None, "unknown_effect", False),
        ("M4: void fn with unknown effect fails closed", m4_effect_without_return_arrow, None, "unknown_effect", False),
        ("bypass 8a: return provenance of(a) hiding with zz.EvilEffect fails closed", bypass_of_provenance_hides_with, None, "unknown_effect", False),
        ("bypass 8b: optional return provenance ? of(a) hiding with zz.EvilEffect fails closed", bypass_of_opt_provenance_hides_with, None, "unknown_effect", False),
        ("extern header tier drift fails closed", change_header, None, "extern_block_added", False),
        ("unbaselined rt file fails closed", add_file, None, "rt_file_added", False),
        ("bypass 1: nested block comment quote desync fails closed", bypass_nested_comment_desync, None, "extern_c_symbol_added", False),
        ("bypass 2a: raw string r##\"...\"## quote desync fails closed", bypass_raw_string_desync, None, "extern_c_symbol_added", False),
        ("bypass 2b: triple-quoted string desync fails closed", bypass_triple_string_desync, None, "extern_c_symbol_added", False),
        ("bypass 2c: byte/C string + char literal fails closed", bypass_byte_c_str_char, None, "extern_c_symbol_added", False),
        ("bypass 2d: interpolated string ${'\"'} lexer desync fails closed", bypass_interp_quote_desync, None, "extern_c_symbol_added", False),
        ("bypass 2e: non-interpolated b/c/re/${ and $${ fail closed", bypass_non_interp_dollar_brace, None, "extern_c_symbol_added", False),
        ("bypass 3a: pub extern \"C\" { ... } fails closed", bypass_pub_extern_block, None, "extern_c_symbol_added", False),
        ("bypass 3b: pub extern \"C\" fn decl (no ;) fails closed", bypass_pub_extern_fn_decl, None, "extern_c_symbol_added", False),
        ("bypass 3c: pub extern \"C\" fn def fails closed", bypass_pub_extern_fn_def, None, "extern_c_fn_def_added", False),
        ("bypass 4: multiple fn decls on same line fail closed", bypass_same_line_multi_fn, None, "extern_c_symbol_added", False),
        ("bypass 5a: @link(\"libevil.so\") previous line fails closed", bypass_at_link_prev_line, None, "link_lib_added", False),
        ("bypass 5b: @link(\"libevil.so\") same line fails closed", bypass_at_link_same_line, None, "link_lib_added", False),
        ("bypass 6a: @export fn addition fails closed", bypass_at_export_add, None, "exported_fn_added", False),
        ("bypass 6b: @export fn signature mutation fails closed", bypass_export_sig_mutation, None, "exported_fn_signature_changed", False),
        ("bypass 7a: extern param signature mutation fails closed", bypass_sig_param_mutation, None, "extern_c_symbol_signature_changed", False),
        ("bypass 7b: extern varargs (...) mutation fails closed", bypass_sig_varargs_mutation, None, "extern_c_symbol_signature_changed", False),
        ("bypass 7c: extern return type mutation fails closed", bypass_sig_ret_mutation, None, "extern_c_symbol_signature_changed", False),
        ("tampered baseline (missing symbol) fails closed", None, tamper_baseline, "extern_c_symbol_added", False),
        ("tampered baseline (phantom symbol) fails closed", None, inject_baseline_symbol, "extern_c_symbol_removed", False),
        ("tampered baseline (bad schema version) fails closed", None, invalid_baseline, "baseline_invalid", False),
    ]
    print("==> rt_ffi_audit selftest")
    ok = True
    for name, msrc, mbase, code, expect_pass in cases:
        with tempfile.TemporaryDirectory(prefix="grace-rt-ffi-selftest-") as td:
            root = Path(td)
            (root / "std").mkdir()
            for p in rt_paths(DEFAULT_ROOT):
                (root / "std" / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            baseline = json.loads(json.dumps(base_baseline))
            if msrc:
                msrc(root)
            if mbase:
                mbase(baseline)
            bpath = root / "baseline.json"
            bpath.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
            try:
                diffs = compare(baseline, root)
            except AuditError as exc:
                diffs = [{"code": exc.code, "location": exc.location, "detail": exc.message}]
            passed = (not diffs) if expect_pass else (code is not None and any(d["code"] == code for d in diffs))
            if passed:
                print(f"  PASS {name}")
            else:
                print(f"  FAIL {name}: expected {'clean' if expect_pass else code}, got {diffs[:3]}", file=sys.stderr)
                ok = False

    # Verify Arena.new() is NOT in allowed_effect_terms (M4 regression guard).
    if "Arena.new()" in base_baseline["allowed_effect_terms"]:
        print("  FAIL M4: scoped handler `Arena.new()` leaked into allowed_effect_terms", file=sys.stderr)
        ok = False
    else:
        print("  PASS M4: allowed_effect_terms excludes scoped handlers (no Arena.new())")

    # Exercise load_baseline() malformed-JSON detection.
    with tempfile.TemporaryDirectory(prefix="grace-rt-ffi-selftest-") as td:
        bad = Path(td) / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        try:
            load_baseline(bad)
            print("  FAIL malformed baseline JSON accepted", file=sys.stderr)
            ok = False
        except AuditError as exc:
            if exc.code == "baseline_invalid":
                print("  PASS malformed baseline JSON fails closed")
            else:
                print(f"  FAIL malformed baseline JSON: {exc.code}", file=sys.stderr)
                ok = False
    if not ok:
        return 1
    print("rt_ffi_audit selftest ok")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="repository root (default: parent of tools/)")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE, help="baseline JSON path")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify all std/rt_*.grace against baseline (default)")
    mode.add_argument("--update-baseline", action="store_true", help="explicitly regenerate the baseline")
    mode.add_argument("--selftest", action="store_true", help="run built-in adversarial bypass & tamper selftest")
    ap.add_argument("command", nargs="?", choices=("check", "update-baseline", "selftest"),
                    help="optional positional subcommand equivalent to --check/--update-baseline/--selftest")
    args = ap.parse_args(argv)

    if args.selftest or args.command == "selftest":
        global _tokenize_impl
        _tokenize_impl = _tokenize_cached
        try:
            return selftest(args.baseline)
        finally:
            _tokenize_impl = _tokenize_uncached
            _tokenize_cached.cache_clear()
    if args.update_baseline or args.command == "update-baseline":
        try:
            data = build_baseline(args.root)
        except AuditError as exc:
            print(f"FAIL: {exc.code} ({exc.location}): {exc.message}", file=sys.stderr)
            return 1
        args.baseline.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"updated {args.baseline} ({len(data['files'])} files)")
        return 0
    return check(args.root, args.baseline)


if __name__ == "__main__":
    sys.exit(main())
