// compiler/lexer.grace — Zero-Allocation UTF-8 Grace Lexer.
//
// Handles nestable `/* */` comments, `//` comments, raw `r#"..."#`, block `"""..."""`,
// interpolated strings (`$ident`, `${expr}`, `$$`), `b"..."`, `c"..."`, tagged strings
// (`re"..."`, `sql"..."`), char/byte literals, hex/bin/oct/dec/float literals, and
// exact `newline_before` tracking for semicolon-free Grace syntax.
//
// Stores interned `SymId`s in `g_tok_sym`/`g_tok_tag_sym` and only allocates strings
// in `g_lex_lits` for decoded string/float literals (zero per-token `StrVec` dups!).

use std.str
use compiler.tokens.*
use compiler.ast.*

// Fast integer token symbol pools (parallel to `g_tok_kind/start/end/nl/int`)
// `g_tok_sym[i]`: >=0 is interned `SymId`; <0 is `-(lit_idx + 1)` into `g_lex_lits`
pub static mut g_tok_sym: Vec     = 0
pub static mut g_tok_tag_sym: Vec = 0
pub static mut g_lex_lits: StrVec = 0
static mut g_lex_inited: i64      = 0
static mut g_kw_syms: Vec         = 0

static mut g_lex_pos: i64        = 0
static mut g_lex_has_interp: i64 = 0
static mut g_lex_has_nul: i64    = 0
pub static mut g_lex_file_has_nul: i64 = 0
pub static mut g_lex_lut: Bytes  = 0
static mut g_lex_lut_ok: i64     = 0

pub const LEX_LOCAL_SYM_BIT: i64 = 1073741824 // 1 << 30

pub const CC_IDENT_START: i64 = 1
pub const CC_IDENT_CONT:  i64 = 2
pub const CC_DIGIT:       i64 = 4
pub const CC_HEX:         i64 = 8
pub const CC_SPLIT_SPECIAL: i64 = 16

pub fn lex_ensure_tables() {
    if g_lex_inited == 0 {
        lex_init_pools(256)
    }
    if g_lex_lut_ok != 0 { return }
    var lut = Bytes.zeroed(256)
    var c: i64 = 0
    while c < 256 {
        var f: i64 = 0
        if (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c == 95 || c >= 128 {
            f = f | CC_IDENT_START | CC_IDENT_CONT
        }
        if c >= 48 && c <= 57 {
            f = f | CC_IDENT_CONT | CC_DIGIT | CC_HEX
        }
        if (c >= 65 && c <= 70) || (c >= 97 && c <= 102) {
            f = f | CC_HEX
        }
        if c == 10 || c == 34 || c == 39 || c == 40 || c == 41 || c == 47 ||
           c == 91 || c == 93 || c == 114 || c == 123 || c == 125
        {
            f = f | CC_SPLIT_SPECIAL
        }
        lut[c] = f
        c += 1
    }
    g_lex_lut = lut
    g_lex_lut_ok = 1
}

pub fn lex_lit_put(s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    let idx = g_lex_lits.len()
    g_lex_lits.push(s)
    0 - idx - 1
}

pub fn lex_tok_str(idx: i64) -> str {
    let s: i64 = g_tok_sym[idx]
    if s == 0 { return "" }
    if s > 0 { return sym_str(s) }
    g_lex_lits.get(0 - s - 1)
}

pub fn lex_lit_get(sym_or_lit: i64) -> str {
    if sym_or_lit == 0 { return "" }
    if sym_or_lit > 0 { return sym_str(sym_or_lit) }
    g_lex_lits.get(0 - sym_or_lit - 1)
}

fn lex_init_pools(src_len: i64) {
    tok_init()
    let est = src_len / 4 + 64
    if g_lex_inited == 0 {
        g_tok_sym = Vec.with_capacity(8192)
        g_tok_tag_sym = Vec.with_capacity(8192)
        g_lex_lits = StrVec.with_capacity(512)
        g_kw_syms = Vec.with_capacity(136)
        var i: i64 = 0
        while i < 136 { g_kw_syms.push(0); i += 1 }
        g_kw_syms[TK_AS] = sym_intern_str("as")
        g_kw_syms[TK_BECOME] = sym_intern_str("become")
        g_kw_syms[TK_BREAK] = sym_intern_str("break")
        g_kw_syms[TK_CATCH] = sym_intern_str("catch")
        g_kw_syms[TK_CHECK] = sym_intern_str("check")
        g_kw_syms[TK_COMPTIME] = sym_intern_str("comptime")
        g_kw_syms[TK_CONST] = sym_intern_str("const")
        g_kw_syms[TK_CONTINUE] = sym_intern_str("continue")
        g_kw_syms[TK_COPY] = sym_intern_str("copy")
        g_kw_syms[TK_DEFER] = sym_intern_str("defer")
        g_kw_syms[TK_DYN] = sym_intern_str("dyn")
        g_kw_syms[TK_EFFECT] = sym_intern_str("effect")
        g_kw_syms[TK_ELSE] = sym_intern_str("else")
        g_kw_syms[TK_ENUM] = sym_intern_str("enum")
        g_kw_syms[TK_ERRDEFER] = sym_intern_str("errdefer")
        g_kw_syms[TK_EXTERN] = sym_intern_str("extern")
        g_kw_syms[TK_FALSE] = sym_intern_str("false")
        g_kw_syms[TK_FN] = sym_intern_str("fn")
        g_kw_syms[TK_FOR] = sym_intern_str("for")
        g_kw_syms[TK_HANDLE] = sym_intern_str("handle")
        g_kw_syms[TK_HANDLER] = sym_intern_str("handler")
        g_kw_syms[TK_IF] = sym_intern_str("if")
        g_kw_syms[TK_IMPL] = sym_intern_str("impl")
        g_kw_syms[TK_IN] = sym_intern_str("in")
        g_kw_syms[TK_IS] = sym_intern_str("is")
        g_kw_syms[TK_LET] = sym_intern_str("let")
        g_kw_syms[TK_LOOP] = sym_intern_str("loop")
        g_kw_syms[TK_MATCH] = sym_intern_str("match")
        g_kw_syms[TK_MUT] = sym_intern_str("mut")
        g_kw_syms[TK_MUST] = sym_intern_str("must")
        g_kw_syms[TK_NEVER] = sym_intern_str("never")
        g_kw_syms[TK_PUB] = sym_intern_str("pub")
        g_kw_syms[TK_RETURN] = sym_intern_str("return")
        g_kw_syms[TK_SELF_LOWER] = sym_intern_str("self")
        g_kw_syms[TK_SELF_UPPER] = sym_intern_str("Self")
        g_kw_syms[TK_STRUCT] = sym_intern_str("struct")
        g_kw_syms[TK_TAKE] = sym_intern_str("take")
        g_kw_syms[TK_TEST] = sym_intern_str("test")
        g_kw_syms[TK_THROW] = sym_intern_str("throw")
        g_kw_syms[TK_THROWS] = sym_intern_str("throws")
        g_kw_syms[TK_TRAIT] = sym_intern_str("trait")
        g_kw_syms[TK_TRUE] = sym_intern_str("true")
        g_kw_syms[TK_TRY] = sym_intern_str("try")
        g_kw_syms[TK_TYPE] = sym_intern_str("type")
        g_kw_syms[TK_UNION] = sym_intern_str("union")
        g_kw_syms[TK_USE] = sym_intern_str("use")
        g_kw_syms[TK_VAR] = sym_intern_str("var")
        g_kw_syms[TK_WHERE] = sym_intern_str("where")
        g_kw_syms[TK_WHILE] = sym_intern_str("while")
        g_kw_syms[TK_WITH] = sym_intern_str("with")
        g_lex_inited = 1
    } else {
        g_tok_sym.clear()
        g_tok_tag_sym.clear()
        g_lex_lits.clear()
    }
    if est > 8192 {
        g_tok_kind.reserve(est)
        g_tok_start.reserve(est)
        g_tok_end.reserve(est)
        g_tok_nl.reserve(est)
        g_tok_int.reserve(est)
        g_tok_sym.reserve(est)
        g_tok_tag_sym.reserve(est)
    }
}

pub fn lex_push(kind: i64, start: i64, end_pos: i64, nl: i64, iv: i64, sym: i64, tsym: i64) {
    g_tok_kind.push(kind)
    g_tok_start.push(start)
    g_tok_end.push(end_pos)
    g_tok_nl.push(nl)
    g_tok_int.push(iv)
    g_tok_sym.push(sym)
    g_tok_tag_sym.push(tsym)
}

@inline
fn is_ident_start(c: i64) -> bool {
    (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c == 95 || c >= 128
}

@inline
fn is_ident_cont(c: i64) -> bool {
    (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 || (c >= 65 && c <= 90) || c >= 128
}

@inline
fn is_digit(c: i64) -> bool {
    c >= 48 && c <= 57
}

@inline
fn hex_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 65 && c <= 70 { return c - 55 }
    if c >= 97 && c <= 102 { return c - 87 }
    -1
}

@inline
fn lex_peek(src: Bytes, len: i64, pos: i64) -> i64 {
    if pos >= len { return -1 }
    src[pos]
}

// Zero-allocation, zero-call keyword matcher directly on `src[st .. st + n]`.
@hot
fn lex_match_kw(src: Bytes, st: i64, n: i64) -> i64 {
    if n < 2 || n > 8 { return TK_IDENT }
    let c0 = src[st]
    let c1 = src[st + 1]
    if n == 2 {
        if c0 == 105 { // i
            if c1 == 102 { return TK_IF }      // if
            if c1 == 110 { return TK_IN }      // in
            if c1 == 115 { return TK_IS }      // is
            return TK_IDENT
        }
        if c0 == 102 && c1 == 110 { return TK_FN } // fn
        if c0 == 97 && c1 == 115 { return TK_AS }  // as
        return TK_IDENT
    }
    let c2 = src[st + 2]
    if n == 3 {
        if c0 == 108 && c1 == 101 && c2 == 116 { return TK_LET } // let
        if c0 == 118 && c1 == 97 && c2 == 114 { return TK_VAR }  // var
        if c0 == 112 && c1 == 117 && c2 == 98 { return TK_PUB }  // pub
        if c0 == 109 && c1 == 117 && c2 == 116 { return TK_MUT } // mut
        if c0 == 102 && c1 == 111 && c2 == 114 { return TK_FOR } // for
        if c0 == 117 && c1 == 115 && c2 == 101 { return TK_USE } // use
        if c0 == 116 && c1 == 114 && c2 == 121 { return TK_TRY } // try
        if c0 == 100 && c1 == 121 && c2 == 110 { return TK_DYN } // dyn
        return TK_IDENT
    }
    let c3 = src[st + 3]
    if n == 4 {
        if c0 == 101 {
            if c1 == 108 && c2 == 115 && c3 == 101 { return TK_ELSE } // else
            if c1 == 110 && c2 == 117 && c3 == 109 { return TK_ENUM } // enum
        } else if c0 == 116 {
            if c1 == 114 && c2 == 117 && c3 == 101 { return TK_TRUE } // true
            if c1 == 121 && c2 == 112 && c3 == 101 { return TK_TYPE } // type
            if c1 == 97 && c2 == 107 && c3 == 101 { return TK_TAKE }  // take
            if c1 == 101 && c2 == 115 && c3 == 116 { return TK_TEST } // test
        } else if c0 == 115 {
            if c1 == 101 && c2 == 108 && c3 == 102 { return TK_SELF_LOWER } // self
        } else if c0 == 83 {
            if c1 == 101 && c2 == 108 && c3 == 102 { return TK_SELF_UPPER } // Self
        } else if c0 == 119 {
            if c1 == 105 && c2 == 116 && c3 == 104 { return TK_WITH } // with
        } else if c0 == 105 {
            if c1 == 109 && c2 == 112 && c3 == 108 { return TK_IMPL } // impl
        } else if c0 == 108 {
            if c1 == 111 && c2 == 111 && c3 == 112 { return TK_LOOP } // loop
        } else if c0 == 109 {
            if c1 == 117 && c2 == 115 && c3 == 116 { return TK_MUST } // must
        } else if c0 == 99 {
            if c1 == 111 && c2 == 112 && c3 == 121 { return TK_COPY } // copy
        }
        return TK_IDENT
    }
    let c4 = src[st + 4]
    if n == 5 {
        if c0 == 119 {
            if c1 == 104 && c2 == 105 && c3 == 108 && c4 == 101 { return TK_WHILE } // while
            if c1 == 104 && c2 == 101 && c3 == 114 && c4 == 101 { return TK_WHERE } // where
        } else if c0 == 102 {
            if c1 == 97 && c2 == 108 && c3 == 115 && c4 == 101 { return TK_FALSE } // false
        } else if c0 == 99 {
            if c1 == 111 && c2 == 110 && c3 == 115 && c4 == 116 { return TK_CONST } // const
            if c1 == 104 && c2 == 101 && c3 == 99 && c4 == 107 { return TK_CHECK }  // check
            if c1 == 97 && c2 == 116 && c3 == 99 && c4 == 104 { return TK_CATCH }   // catch
        } else if c0 == 98 {
            if c1 == 114 && c2 == 101 && c3 == 97 && c4 == 107 { return TK_BREAK } // break
        } else if c0 == 109 {
            if c1 == 97 && c2 == 116 && c3 == 99 && c4 == 104 { return TK_MATCH } // match
        } else if c0 == 100 {
            if c1 == 101 && c2 == 102 && c3 == 101 && c4 == 114 { return TK_DEFER } // defer
        } else if c0 == 116 {
            if c1 == 104 && c2 == 114 && c3 == 111 && c4 == 119 { return TK_THROW } // throw
            if c1 == 114 && c2 == 97 && c3 == 105 && c4 == 116 { return TK_TRAIT }  // trait
        } else if c0 == 110 {
            if c1 == 101 && c2 == 118 && c3 == 101 && c4 == 114 { return TK_NEVER } // never
        } else if c0 == 117 {
            if c1 == 110 && c2 == 105 && c3 == 111 && c4 == 110 { return TK_UNION } // union
        }
        return TK_IDENT
    }
    let c5 = src[st + 5]
    if n == 6 {
        if c0 == 114 {
            if c1 == 101 && c2 == 116 && c3 == 117 && c4 == 114 && c5 == 110 { return TK_RETURN } // return
        } else if c0 == 115 {
            if c1 == 116 && c2 == 114 && c3 == 117 && c4 == 99 && c5 == 116 { return TK_STRUCT } // struct
        } else if c0 == 116 {
            if c1 == 104 && c2 == 114 && c3 == 111 && c4 == 119 && c5 == 115 { return TK_THROWS } // throws
        } else if c0 == 101 {
            if c1 == 120 && c2 == 116 && c3 == 101 && c4 == 114 && c5 == 110 { return TK_EXTERN } // extern
            if c1 == 102 && c2 == 102 && c3 == 101 && c4 == 99 && c5 == 116 { return TK_EFFECT }  // effect
        } else if c0 == 98 {
            if c1 == 101 && c2 == 99 && c3 == 111 && c4 == 109 && c5 == 101 { return TK_BECOME } // become
        } else if c0 == 104 {
            if c1 == 97 && c2 == 110 && c3 == 100 && c4 == 108 && c5 == 101 { return TK_HANDLE } // handle
        }
        return TK_IDENT
    }
    if n == 7 {
        if c0 == 104 && c1 == 97 && c2 == 110 && c3 == 100 && c4 == 108 && c5 == 101 && src[st + 6] == 114 { return TK_HANDLER }
        return TK_IDENT
    }
    // n == 8
    if c0 == 99 {
        if c1 == 111 && c2 == 110 && c3 == 116 && c4 == 105 && c5 == 110 && src[st + 6] == 117 && src[st + 7] == 101 { return TK_CONTINUE }
        if c1 == 111 && c2 == 109 && c3 == 112 && c4 == 116 && c5 == 105 && src[st + 6] == 109 && src[st + 7] == 101 { return TK_COMPTIME }
    } else if c0 == 101 {
        if c1 == 114 && c2 == 114 && c3 == 100 && c4 == 101 && c5 == 102 && src[st + 6] == 101 && src[st + 7] == 114 { return TK_ERRDEFER }
    }
    TK_IDENT
}

// Decodes a Grace escape sequence starting right AFTER `\`.
// Returns updated pos via `g_lex_pos` and appends decoded byte(s) into `sb`.
fn lex_unescape_into(src: Bytes, len: i64, start_pos: i64, mut sb: StringBuilder) {
    var p = start_pos
    let c = lex_peek(src, len, p)
    if c < 0 {
        g_lex_pos = p
        return
    }
    p += 1
    if c == 110 { sb.push_byte(10) }        // \n
    else if c == 114 { sb.push_byte(13) }   // \r
    else if c == 116 { sb.push_byte(9) }    // \t
    else if c == 92 { sb.push_byte(92) }    // \\
    else if c == 34 { sb.push_byte(34) }    // \"
    else if c == 39 { sb.push_byte(39) }    // \'
    else if c == 48 { g_lex_has_nul = 1; sb.push_byte(0) } // \0
    else if c == 36 { sb.push_byte(36) }    // \$
    else if c == 120 {                      // \xNN
        let h1 = hex_val(lex_peek(src, len, p))
        let h2 = hex_val(lex_peek(src, len, p + 1))
        if h1 >= 0 && h2 >= 0 {
            let bv = (h1 << 4) | h2
            if bv == 0 { g_lex_has_nul = 1 }
            sb.push_byte(bv)
            p += 2
        }
    } else if c == 117 && lex_peek(src, len, p) == 123 { // \u{...}
        p += 1
        var cp: i64 = 0
        while p < len && lex_peek(src, len, p) != 125 {
            let hv = hex_val(lex_peek(src, len, p))
            if hv >= 0 { cp = (cp << 4) | hv }
            p += 1
        }
        if p < len && lex_peek(src, len, p) == 125 { p += 1 }
        if cp == 0 { g_lex_has_nul = 1 }
        if cp < 128 {
            sb.push_byte(cp)
        } else if cp < 2048 {
            sb.push_byte(192 | (cp >> 6))
            sb.push_byte(128 | (cp & 63))
        } else if cp < 65536 {
            sb.push_byte(224 | (cp >> 12))
            sb.push_byte(128 | ((cp >> 6) & 63))
            sb.push_byte(128 | (cp & 63))
        } else {
            sb.push_byte(240 | (cp >> 18))
            sb.push_byte(128 | ((cp >> 12) & 63))
            sb.push_byte(128 | ((cp >> 6) & 63))
            sb.push_byte(128 | (cp & 63))
        }
    } else {
        sb.push_byte(c)
    }
    g_lex_pos = p
}

fn lex_unescape_bytes(src: Bytes, len: i64, start_pos: i64, mut out: Bytes) {
    var p = start_pos
    let c = lex_peek(src, len, p)
    if c < 0 { g_lex_pos = p; return }
    p += 1
    if c == 110 { out.push(10) }
    else if c == 114 { out.push(13) }
    else if c == 116 { out.push(9) }
    else if c == 92 { out.push(92) }
    else if c == 34 { out.push(34) }
    else if c == 39 { out.push(39) }
    else if c == 48 { out.push(0) }
    else if c == 36 { out.push(36) }
    else if c == 120 {
        let h1 = hex_val(lex_peek(src, len, p))
        let h2 = hex_val(lex_peek(src, len, p + 1))
        if h1 >= 0 && h2 >= 0 {
            out.push((h1 << 4) | h2)
            p += 2
        }
    } else if c == 117 && lex_peek(src, len, p) == 123 {
        p += 1
        var cp: i64 = 0
        while p < len && lex_peek(src, len, p) != 125 {
            let hv = hex_val(lex_peek(src, len, p))
            if hv >= 0 { cp = (cp << 4) | hv }
            p += 1
        }
        if p < len && lex_peek(src, len, p) == 125 { p += 1 }
        if cp < 128 { out.push(cp) }
        else if cp < 2048 { out.push(192 | (cp >> 6)); out.push(128 | (cp & 63)) }
        else if cp < 65536 { out.push(224 | (cp >> 12)); out.push(128 | ((cp >> 6) & 63)); out.push(128 | (cp & 63)) }
        else { out.push(240 | (cp >> 18)); out.push(128 | ((cp >> 12) & 63)); out.push(128 | ((cp >> 6) & 63)); out.push(128 | (cp & 63)) }
    } else {
        out.push(c)
    }
    g_lex_pos = p
}

fn lex_bstr(src: Bytes, len: i64, start_pos: i64) -> i64 {
    var out = Bytes.with_capacity(32)
    var p = start_pos
    while p < len {
        let ch = src[p]
        if ch == 34 { p += 1; break }
        if ch == 92 {
            lex_unescape_bytes(src, len, p + 1, mut out)
            p = g_lex_pos
            continue
        }
        out.push(ch)
        p += 1
    }
    g_lex_pos = p
    ast_blit_put(out)
}

// Fast-path string scanner: avoids StringBuilder entirely for plain unescaped strings!
fn lex_string(src: Bytes, len: i64, start_pos: i64, allow_interp: bool) -> str {
    g_lex_has_nul = 0
    var p = start_pos
    var has_interp: i64 = 0
    var needs_decode: i64 = 0
    var q = start_pos
    while q < len {
        let ch = src[q]
        if ch == 34 { break } // "
        if ch == 0 { g_lex_has_nul = 1 }
        if ch == 92 { // \
            needs_decode = 1
            q += 2
            continue
        }
        if allow_interp && ch == 36 { // $
            let nxt = lex_peek(src, len, q + 1)
            if nxt == 36 {
                needs_decode = 1
                q += 2
                continue
            }
            if nxt == 123 || is_ident_start(nxt) {
                has_interp = 1
                break
            }
        }
        q += 1
    }
    g_lex_has_interp = has_interp

    // Fast path: plain literal with no escapes, no $$, and no interpolation!
    if has_interp == 0 && needs_decode == 0 {
        let end_q = q
        g_lex_pos = if q < len { q + 1 } else { q }
        if end_q == start_pos { return "" }
        return src.slice_str(start_pos, end_q - start_pos)
    }

    if has_interp == 1 {
        var sb = StringBuilder.with_capacity(64)
        var brace_depth: i64 = 0
        while p < len {
            let ch = src[p]
            if brace_depth == 0 && ch == 34 {
                p += 1
                break
            }
            if ch == 92 && brace_depth == 0 {
                sb.push_byte(92)
                if p + 1 < len {
                    sb.push_byte(src[p + 1])
                    p += 2
                } else {
                    p += 1
                }
                continue
            }
            if ch == 36 && brace_depth == 0 && lex_peek(src, len, p + 1) == 123 {
                sb.push_byte(36)
                sb.push_byte(123)
                brace_depth = 1
                p += 2
                continue
            }
            if brace_depth > 0 {
                if ch == 123 { brace_depth += 1 }
                else if ch == 125 { brace_depth -= 1 }
            }
            sb.push_byte(ch)
            p += 1
        }
        g_lex_pos = p
        return sb.finish()
    }

    var sb = StringBuilder.with_capacity(64)
    while p < len {
        let ch = src[p]
        if ch == 34 { // "
            p += 1
            break
        }
        if ch == 92 { // \
            lex_unescape_into(src, len, p + 1, sb)
            p = g_lex_pos
            continue
        }
        if allow_interp && ch == 36 && lex_peek(src, len, p + 1) == 36 {
            sb.push_byte(36)
            p += 2
            continue
        }
        sb.push_byte(ch)
        p += 1
    }
    g_lex_pos = p
    sb.finish()
}

// Scans raw string `r#"..."#` starting at `r`, returning decoded string.
fn lex_raw_string(src: Bytes, len: i64, start_pos: i64) -> str {
    g_lex_has_nul = 0
    var p = start_pos + 1 // skip 'r'
    var hashes: i64 = 0
    while p < len && src[p] == 35 {
        hashes += 1
        p += 1
    }
    if p < len && src[p] == 34 { p += 1 }
    let body_start = p
    var body_end = len
    while p < len {
        if src[p] == 0 { g_lex_has_nul = 1 }
        if src[p] == 34 {
            var matched = true
            var h: i64 = 0
            while h < hashes {
                if lex_peek(src, len, p + 1 + h) != 35 {
                    matched = false
                    break
                }
                h += 1
            }
            if matched {
                body_end = p
                p = p + 1 + hashes
                break
            }
        }
        p += 1
    }
    g_lex_pos = p
    src.slice_str(body_start, body_end - body_start)
}

// Scans triple-quoted block string `"""..."""` starting right AFTER opening `"""`.
fn lex_block_string(src: Bytes, len: i64, start_pos: i64) -> str {
    g_lex_has_nul = 0
    var p = start_pos
    if lex_peek(src, len, p) == 13 { p += 1 }
    if lex_peek(src, len, p) == 10 { p += 1 }
    let body_start = p
    var body_end = len
    while p + 2 < len {
        if src[p] == 0 { g_lex_has_nul = 1 }
        if src[p] == 34 && src[p + 1] == 34 && src[p + 2] == 34 {
            body_end = p
            p += 3
            break
        }
        p += 1
    }
    g_lex_pos = p
    src.slice_str(body_start, body_end - body_start)
}

pub fn lex_source(source: str) {
    let src = Bytes.from_str(source)
    let len = src.len()
    lex_init_pools(len)
    g_lex_file_has_nul = 0
    var pos: i64 = 0
    var nl: i64 = 0

    while pos < len {
        let c = src[pos]

        // Whitespace (fast-skip space runs)
        if c == 32 {
            pos += 1
            while pos < len && src[pos] == 32 { pos += 1 }
            continue
        }
        if c == 10 {
            nl = 1
            pos += 1
            continue
        }
        if c == 9 || c == 13 {
            pos += 1
            continue
        }

        // Comments `// ...` and nestable `/* ... */`
        if c == 47 && pos + 1 < len {
            let nc = src[pos + 1]
            if nc == 47 {
                pos += 2
                while pos < len && src[pos] != 10 { pos += 1 }
                continue
            }
            if nc == 42 {
                pos += 2
                var depth: i64 = 1
                while pos < len && depth > 0 {
                    let cc = src[pos]
                    if cc == 10 { nl = 1 }
                    if cc == 47 && pos + 1 < len && src[pos + 1] == 42 {
                        depth += 1
                        pos += 2
                    } else if cc == 42 && pos + 1 < len && src[pos + 1] == 47 {
                        depth -= 1
                        pos += 2
                    } else {
                        pos += 1
                    }
                }
                continue
            }
        }

        let start = pos
        let cur_nl = nl
        nl = 0

        // Identifiers, keywords, raw/byte/c/tagged strings
        if is_ident_start(c) {
            // Raw string `r#"..."#` or `r"..."`
            if c == 114 && pos + 1 < len {
                let n1 = src[pos + 1]
                if n1 == 34 || n1 == 35 {
                    var check_p = pos + 1
                    while check_p < len && src[check_p] == 35 { check_p += 1 }
                    if check_p < len && src[check_p] == 34 {
                        let s = lex_raw_string(src, len, pos)
                        pos = g_lex_pos
                        if g_lex_has_nul != 0 { g_lex_file_has_nul = 1 }
                        lex_push(TK_STR, start, pos, cur_nl, g_lex_has_nul, lex_lit_put(s), 0)
                        continue
                    }
                }
            }
            // Byte literal `b'x'` or byte string `b"..."`
            if c == 98 && pos + 1 < len {
                let n1 = src[pos + 1]
                if n1 == 34 {
                    let bid = lex_bstr(src, len, pos + 2)
                    pos = g_lex_pos
                    lex_push(TK_BSTR, start, pos, cur_nl, bid, 0, 0)
                    continue
                }
                if n1 == 39 {
                    pos += 2
                    var bv: i64 = 0
                    if pos < len && src[pos] == 92 {
                        var sb = StringBuilder.with_capacity(8)
                        lex_unescape_into(src, len, pos + 1, sb)
                        pos = g_lex_pos
                        let dec = sb.finish()
                        if str.len(dec) > 0 { bv = str.byte_at(dec, 0) }
                    } else if pos < len {
                        bv = src[pos]
                        pos += 1
                    }
                    if pos < len && src[pos] == 39 { pos += 1 }
                    lex_push(TK_BYTE, start, pos, cur_nl, bv, 0, 0)
                    continue
                }
            }
            // C-string `c"..."`
            if c == 99 && pos + 1 < len && src[pos + 1] == 34 {
                let s = lex_string(src, len, pos + 2, false)
                pos = g_lex_pos
                if g_lex_has_nul != 0 { g_lex_file_has_nul = 1 }
                lex_push(TK_CSTR, start, pos, cur_nl, g_lex_has_nul, lex_lit_put(s), 0)
                continue
            }

            pos += 1
            while pos < len && is_ident_cont(src[pos]) { pos += 1 }
            let wlen = pos - start
            // Tagged string literal e.g. `re"..."`, `sql"..."` or a user-defined tag.
            // Keywords are excluded so ordinary code cannot be misread as a tag.
            if pos < len && src[pos] == 34 && wlen >= 2 {
                if lex_match_kw(src, start, wlen) == TK_IDENT {
                    let tag_sym = sym_intern_bytes(src, start, wlen)
                    let s = lex_string(src, len, pos + 1, true)
                    pos = g_lex_pos
                    lex_push(TK_TAGSTR, start, pos, cur_nl, g_lex_has_interp, lex_lit_put(s), tag_sym)
                    continue
                }
            }
            let kw = lex_match_kw(src, start, wlen)
            if kw != TK_IDENT {
                lex_push(kw, start, pos, cur_nl, 0, g_kw_syms[kw], 0)
            } else {
                let sym = sym_intern_bytes(src, start, wlen)
                lex_push(TK_IDENT, start, pos, cur_nl, 0, sym, 0)
            }
            continue
        }

        // Numbers: hex 0x, bin 0b, oct 0o, dec int, float
        if is_digit(c) {
            var is_float = false
            var val: i64 = 0
            if c == 48 && pos + 1 < len && (src[pos + 1] == 120 || src[pos + 1] == 88) {
                pos += 2
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    let hv = hex_val(ch)
                    if hv < 0 { break }
                    val = (val << 4) | hv
                    pos += 1
                }
            } else if c == 48 && pos + 1 < len && (src[pos + 1] == 98 || src[pos + 1] == 66) {
                pos += 2
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    if ch != 48 && ch != 49 { break }
                    val = (val << 1) | (ch - 48)
                    pos += 1
                }
            } else if c == 48 && pos + 1 < len && (src[pos + 1] == 111 || src[pos + 1] == 79) {
                pos += 2
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    if ch < 48 || ch > 55 { break }
                    val = (val << 3) | (ch - 48)
                    pos += 1
                }
            } else {
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    if !is_digit(ch) { break }
                    val = val * 10 + (ch - 48)
                    pos += 1
                }
                if pos + 1 < len && src[pos] == 46 && is_digit(src[pos + 1]) {
                    is_float = true
                    pos += 1
                    while pos < len && (is_digit(src[pos]) || src[pos] == 95) {
                        pos += 1
                    }
                }
                if pos < len && (src[pos] == 101 || src[pos] == 69) {
                    let nxt = lex_peek(src, len, pos + 1)
                    if is_digit(nxt) || nxt == 43 || nxt == 45 {
                        is_float = true
                        pos += 1
                        if nxt == 43 || nxt == 45 { pos += 1 }
                        while pos < len && (is_digit(src[pos]) || src[pos] == 95) { pos += 1 }
                    }
                }
            }
            let num_end = pos
            var sf_sym: i64 = 0
            if pos < len && is_ident_start(src[pos]) {
                let sf_st = pos
                while pos < len && is_ident_cont(src[pos]) { pos += 1 }
                sf_sym = sym_intern_bytes(src, sf_st, pos - sf_st)
                if (sym_flags(sf_sym) & SYMF_PRIM_FLOAT) != 0 { is_float = true }
            }
            if is_float {
                let raw = src.slice_str(start, num_end - start)
                let clean = if str.contains(raw, "_") { str.replace_all(raw, "_", "") } else { raw }
                lex_push(TK_FLOAT, start, pos, cur_nl, str.parse_f64_bits(clean), lex_lit_put(raw), sf_sym)
            } else {
                lex_push(TK_INT, start, pos, cur_nl, val, 0, sf_sym)
            }
            continue
        }

        // Triple-quoted string `"""..."""` or regular/interpolated string `"..."`
        if c == 34 {
            if pos + 2 < len && src[pos + 1] == 34 && src[pos + 2] == 34 {
                let s = lex_block_string(src, len, pos + 3)
                pos = g_lex_pos
                if g_lex_has_nul != 0 { g_lex_file_has_nul = 1 }
                lex_push(TK_STR, start, pos, cur_nl, g_lex_has_nul, lex_lit_put(s), 0)
                continue
            }
            let s = lex_string(src, len, pos + 1, true)
            pos = g_lex_pos
            if g_lex_has_interp == 1 {
                lex_push(TK_INTERP, start, pos, cur_nl, 0, lex_lit_put(s), 0)
            } else {
                if g_lex_has_nul != 0 { g_lex_file_has_nul = 1 }
                lex_push(TK_STR, start, pos, cur_nl, g_lex_has_nul, lex_lit_put(s), 0)
            }
            continue
        }

        // Char literal `'a'` or `'\n'`
        if c == 39 {
            pos += 1
            var cv: i64 = 0
            if pos < len && src[pos] == 92 {
                var sb = StringBuilder.with_capacity(8)
                lex_unescape_into(src, len, pos + 1, sb)
                pos = g_lex_pos
                let dec = sb.finish()
                if str.len(dec) > 0 { cv = str.byte_at(dec, 0) }
            } else if pos < len {
                cv = src[pos]
                pos += 1
            }
            if pos < len && src[pos] == 39 { pos += 1 }
            lex_push(TK_CHAR, start, pos, cur_nl, cv, 0, 0)
            continue
        }

        // Punctuation & multi-character operators
        pos += 1
        let n1 = if pos < len { src[pos] } else { -1 }
        var kind = TK_EOF
        if c == 40 { kind = TK_LPAREN }
        else if c == 41 { kind = TK_RPAREN }
        else if c == 44 { kind = TK_COMMA }
        else if c == 46 {
            if n1 == 46 {
                pos += 1
                if pos < len && src[pos] == 61 { pos += 1; kind = TK_DOTDOTEQ }
                else if pos < len && src[pos] == 46 { pos += 1; kind = TK_DOTDOTDOT }
                else { kind = TK_DOTDOT }
            } else { kind = TK_DOT }
        } else if c == 123 { kind = TK_LBRACE }
        else if c == 125 { kind = TK_RBRACE }
        else if c == 91 { kind = TK_LBRACKET }
        else if c == 93 { kind = TK_RBRACKET }
        else if c == 58 { kind = TK_COLON }
        else if c == 59 { kind = TK_SEMI }
        else if c == 61 {
            if n1 == 61 { pos += 1; kind = TK_EQEQ }
            else if n1 == 62 { pos += 1; kind = TK_FATARROW }
            else { kind = TK_EQ }
        } else if c == 43 {
            if n1 == 61 { pos += 1; kind = TK_PLUSEQ } else { kind = TK_PLUS }
        } else if c == 45 {
            if n1 == 62 { pos += 1; kind = TK_ARROW }
            else if n1 == 61 { pos += 1; kind = TK_MINUSEQ }
            else { kind = TK_MINUS }
        } else if c == 42 {
            if n1 == 61 { pos += 1; kind = TK_STAREQ } else { kind = TK_STAR }
        } else if c == 47 {
            if n1 == 61 { pos += 1; kind = TK_SLASHEQ } else { kind = TK_SLASH }
        } else if c == 37 {
            if n1 == 61 { pos += 1; kind = TK_PERCENTEQ } else { kind = TK_PERCENT }
        } else if c == 38 {
            if n1 == 38 { pos += 1; kind = TK_AMPAMP }
            else if n1 == 61 { pos += 1; kind = TK_AMPEQ }
            else { kind = TK_AMP }
        } else if c == 124 {
            if n1 == 124 { pos += 1; kind = TK_PIPEPIPE }
            else if n1 == 61 { pos += 1; kind = TK_PIPEEQ }
            else { kind = TK_PIPE }
        } else if c == 94 {
            if n1 == 61 { pos += 1; kind = TK_CARETEQ } else { kind = TK_CARET }
        } else if c == 33 {
            if n1 == 61 { pos += 1; kind = TK_BANGEQ } else { kind = TK_BANG }
        } else if c == 60 {
            if n1 == 61 { pos += 1; kind = TK_LTEQ }
            else if n1 == 60 {
                pos += 1
                if pos < len && src[pos] == 61 { pos += 1; kind = TK_SHLEQ }
                else { kind = TK_SHL }
            } else { kind = TK_LT }
        } else if c == 62 {
            if n1 == 61 { pos += 1; kind = TK_GTEQ }
            else if n1 == 62 {
                pos += 1
                if pos < len && src[pos] == 61 { pos += 1; kind = TK_SHREQ }
                else { kind = TK_SHR }
            } else { kind = TK_GT }
        } else if c == 63 {
            if n1 == 63 { pos += 1; kind = TK_QUESTQUEST } else { kind = TK_QUESTION }
        } else if c == 64 {
            if n1 == 33 { pos += 1; kind = TK_ATBANG } else { kind = TK_AT }
        } else if c == 126 { kind = TK_TILDE }
        else if c == 35 { kind = TK_HASH }

        if kind != TK_EOF {
            lex_push(kind, start, pos, cur_nl, 0, 0, 0)
        }
    }

    lex_push(TK_EOF, len, len, 1, 0, 0, 0)
}

// ===========================================================================
// Parallel Thread-Safe Lexer (`LexBuf` + Local Symbol Interner + Top-Level Splitter)
// ===========================================================================

pub struct LexBuf {
    pub tok_kind: Vec[i64],
    pub tok_start: Vec[i64],
    pub tok_end: Vec[i64],
    pub tok_nl: Vec[i64],
    pub tok_int: Vec[i64],
    pub tok_sym: Vec[i64],
    pub tok_tag_sym: Vec[i64],
    pub tok_len: i64,
    pub tok_cap: i64,
    pub lits: StrVec,
    pub blits_data: Bytes,
    pub blits_off: Vec[i64],
    pub blits_len: Vec[i64],
    pub file_has_nul: i64,
    // Local per-chunk symbol interner (zero contention with global `g_sym_*`)
    pub lsym_slab: Bytes,
    pub lsym_off: Vec[i64],
    pub lsym_len: Vec[i64],
    pub lsym_hash: Vec[i64],
    pub lsym_ht: Vec[i64],
    pub lsym_ht_mask: i64,
    // Cursor state for string helpers
    pub cur_pos: i64,
    pub has_interp: i64,
    pub has_nul: i64,
    pub has_local_tag_sym: i64,
}

pub fn lex_buf_new(est_toks: i64) -> LexBuf {
    let cap = if est_toks > 64 { est_toks } else { 64 }
    let ht_cap: i64 = 512
    var ht = Vec[i64].with_capacity(ht_cap)
    ht.set_len(ht_cap)
    var i: i64 = 0
    while i < ht_cap { ht[i] = -1; i += 1 }
    var tk = Vec[i64].with_capacity(cap)
    var ts = Vec[i64].with_capacity(cap)
    var te = Vec[i64].with_capacity(cap)
    var tn = Vec[i64].with_capacity(cap)
    var ti = Vec[i64].with_capacity(cap)
    var ty = Vec[i64].with_capacity(cap)
    var tt = Vec[i64].with_capacity(cap)
    tk.set_len(cap); ts.set_len(cap); te.set_len(cap); tn.set_len(cap)
    ti.set_len(cap); ty.set_len(cap); tt.set_len(cap)
    LexBuf {
        tok_kind: tk,
        tok_start: ts,
        tok_end: te,
        tok_nl: tn,
        tok_int: ti,
        tok_sym: ty,
        tok_tag_sym: tt,
        tok_len: 0,
        tok_cap: cap,
        lits: StrVec.with_capacity(cap / 16 + 16),
        blits_data: Bytes.new(),
        blits_off: Vec[i64].new(),
        blits_len: Vec[i64].new(),
        file_has_nul: 0,
        lsym_slab: Bytes.with_capacity(cap * 2 + 256),
        lsym_off: Vec[i64].with_capacity(256),
        lsym_len: Vec[i64].with_capacity(256),
        lsym_hash: Vec[i64].with_capacity(256),
        lsym_ht: ht,
        lsym_ht_mask: ht_cap - 1,
        cur_pos: 0,
        has_interp: 0,
        has_nul: 0,
        has_local_tag_sym: 0,
    }
}

fn lx_sym_grow(mut lx: LexBuf) {
    let new_cap = (lx.lsym_ht_mask + 1) * 2
    let new_mask = new_cap - 1
    var nht = Vec[i64].with_capacity(new_cap)
    var i: i64 = 0
    while i < new_cap { nht.push(-1); i += 1 }
    let n = lx.lsym_off.len()
    i = 0
    while i < n {
        var slot = lx.lsym_hash[i] & new_mask
        while nht[slot] >= 0 { slot = (slot + 1) & new_mask }
        nht[slot] = i
        i += 1
    }
    lx.lsym_ht = take nht
    lx.lsym_ht_mask = new_mask
}

@hot
fn lx_intern_bytes(mut lx: LexBuf, buf: Bytes, off: i64, len: i64) -> i64 {
    if len <= 0 { return 0 }
    let h = buf.slice_hash(off, len)
    let gid = sym_lookup_bytes_ro_hashed(buf, off, len, h)
    if gid > 0 { return gid }
    let mask = lx.lsym_ht_mask
    var slot = h & mask
    while true {
        let id = lx.lsym_ht[slot]
        if id < 0 { break }
        if lx.lsym_hash[id] == h && lx.lsym_len[id] == len && lx.lsym_slab.slice_eq(lx.lsym_off[id], len, buf, off) {
            return LEX_LOCAL_SYM_BIT | id
        }
        slot = (slot + 1) & mask
    }
    let id = lx.lsym_off.len()
    let soff = lx.lsym_slab.len()
    lx.lsym_slab.push_bytes_slice(buf, off, len)
    lx.lsym_off.push(soff)
    lx.lsym_len.push(len)
    lx.lsym_hash.push(h)
    lx.lsym_ht[slot] = id
    if lx.lsym_off.len() * 2 >= lx.lsym_ht_mask + 1 {
        lx_sym_grow(mut lx)
    }
    LEX_LOCAL_SYM_BIT | id
}

@inline
fn lx_lit_put(mut lx: LexBuf, s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    let idx = lx.lits.len()
    lx.lits.push(s)
    0 - idx - 1
}

@cold
fn lx_grow_toks(mut lx: LexBuf) {
    let old_cap = lx.tok_cap
    let new_cap = if old_cap > 0 { old_cap * 2 } else { 256 }
    let extra = new_cap - old_cap
    lx.tok_kind.reserve(extra); lx.tok_kind.set_len(new_cap)
    lx.tok_start.reserve(extra); lx.tok_start.set_len(new_cap)
    lx.tok_end.reserve(extra); lx.tok_end.set_len(new_cap)
    lx.tok_nl.reserve(extra); lx.tok_nl.set_len(new_cap)
    lx.tok_int.reserve(extra); lx.tok_int.set_len(new_cap)
    lx.tok_sym.reserve(extra); lx.tok_sym.set_len(new_cap)
    lx.tok_tag_sym.reserve(extra); lx.tok_tag_sym.set_len(new_cap)
    lx.tok_cap = new_cap
}

@inline
fn lx_push(mut lx: LexBuf, kind: i64, start: i64, end_pos: i64, nl: i64, iv: i64, sym: i64, tsym: i64) {
    let n = lx.tok_len
    if n >= lx.tok_cap { lx_grow_toks(mut lx) }
    lx.tok_kind[n] = kind
    lx.tok_start[n] = start
    lx.tok_end[n] = end_pos
    lx.tok_nl[n] = nl
    lx.tok_int[n] = iv
    lx.tok_sym[n] = sym
    lx.tok_tag_sym[n] = tsym
    lx.tok_len = n + 1
}

fn lx_unescape_into(mut lx: LexBuf, src: Bytes, len: i64, start_pos: i64, mut sb: StringBuilder) {
    var p = start_pos
    let c = lex_peek(src, len, p)
    if c < 0 {
        lx.cur_pos = p
        return
    }
    p += 1
    if c == 110 { sb.push_byte(10) }
    else if c == 114 { sb.push_byte(13) }
    else if c == 116 { sb.push_byte(9) }
    else if c == 92 { sb.push_byte(92) }
    else if c == 34 { sb.push_byte(34) }
    else if c == 39 { sb.push_byte(39) }
    else if c == 48 { lx.has_nul = 1; sb.push_byte(0) }
    else if c == 36 { sb.push_byte(36) }
    else if c == 120 {
        let h1 = hex_val(lex_peek(src, len, p))
        let h2 = hex_val(lex_peek(src, len, p + 1))
        if h1 >= 0 && h2 >= 0 {
            let bv = (h1 << 4) | h2
            if bv == 0 { lx.has_nul = 1 }
            sb.push_byte(bv)
            p += 2
        }
    } else if c == 117 && lex_peek(src, len, p) == 123 {
        p += 1
        var cp: i64 = 0
        while p < len && lex_peek(src, len, p) != 125 {
            let hv = hex_val(lex_peek(src, len, p))
            if hv >= 0 { cp = (cp << 4) | hv }
            p += 1
        }
        if p < len && lex_peek(src, len, p) == 125 { p += 1 }
        if cp == 0 { lx.has_nul = 1 }
        if cp < 128 {
            sb.push_byte(cp)
        } else if cp < 2048 {
            sb.push_byte(192 | (cp >> 6))
            sb.push_byte(128 | (cp & 63))
        } else if cp < 65536 {
            sb.push_byte(224 | (cp >> 12))
            sb.push_byte(128 | ((cp >> 6) & 63))
            sb.push_byte(128 | (cp & 63))
        } else {
            sb.push_byte(240 | (cp >> 18))
            sb.push_byte(128 | ((cp >> 12) & 63))
            sb.push_byte(128 | ((cp >> 6) & 63))
            sb.push_byte(128 | (cp & 63))
        }
    } else {
        sb.push_byte(c)
    }
    lx.cur_pos = p
}

fn lx_unescape_bstr(mut lx: LexBuf, src: Bytes, len: i64, start_pos: i64) {
    var p = start_pos
    let c = lex_peek(src, len, p)
    if c < 0 { lx.cur_pos = p; return }
    p += 1
    if c == 110 { lx.blits_data.push(10) }
    else if c == 114 { lx.blits_data.push(13) }
    else if c == 116 { lx.blits_data.push(9) }
    else if c == 92 { lx.blits_data.push(92) }
    else if c == 34 { lx.blits_data.push(34) }
    else if c == 39 { lx.blits_data.push(39) }
    else if c == 48 { lx.blits_data.push(0) }
    else if c == 36 { lx.blits_data.push(36) }
    else if c == 120 {
        let h1 = hex_val(lex_peek(src, len, p))
        let h2 = hex_val(lex_peek(src, len, p + 1))
        if h1 >= 0 && h2 >= 0 {
            lx.blits_data.push((h1 << 4) | h2)
            p += 2
        }
    } else if c == 117 && lex_peek(src, len, p) == 123 {
        p += 1
        var cp: i64 = 0
        while p < len && lex_peek(src, len, p) != 125 {
            let hv = hex_val(lex_peek(src, len, p))
            if hv >= 0 { cp = (cp << 4) | hv }
            p += 1
        }
        if p < len && lex_peek(src, len, p) == 125 { p += 1 }
        if cp < 128 { lx.blits_data.push(cp) }
        else if cp < 2048 { lx.blits_data.push(192 | (cp >> 6)); lx.blits_data.push(128 | (cp & 63)) }
        else if cp < 65536 { lx.blits_data.push(224 | (cp >> 12)); lx.blits_data.push(128 | ((cp >> 6) & 63)); lx.blits_data.push(128 | (cp & 63)) }
        else { lx.blits_data.push(240 | (cp >> 18)); lx.blits_data.push(128 | ((cp >> 12) & 63)); lx.blits_data.push(128 | ((cp >> 6) & 63)); lx.blits_data.push(128 | (cp & 63)) }
    } else {
        lx.blits_data.push(c)
    }
    lx.cur_pos = p
}

fn lx_bstr(mut lx: LexBuf, src: Bytes, len: i64, start_pos: i64) -> i64 {
    let bid = lx.blits_off.len()
    let off = lx.blits_data.len()
    var p = start_pos
    while p < len {
        let ch = src[p]
        if ch == 34 { p += 1; break }
        if ch == 92 {
            lx_unescape_bstr(mut lx, src, len, p + 1)
            p = lx.cur_pos
            continue
        }
        lx.blits_data.push(ch)
        p += 1
    }
    lx.cur_pos = p
    lx.blits_off.push(off)
    lx.blits_len.push(lx.blits_data.len() - off)
    bid
}

fn lx_string(mut lx: LexBuf, src: Bytes, len: i64, start_pos: i64, allow_interp: bool, lut: Bytes) -> str {
    lx.has_nul = 0
    var p = start_pos
    var has_interp: i64 = 0
    var needs_decode: i64 = 0
    var q = start_pos
    while q < len {
        let ch = src[q]
        if ch == 34 { break }
        if ch == 0 { lx.has_nul = 1 }
        if ch == 92 {
            needs_decode = 1
            q += 2
            continue
        }
        if allow_interp && ch == 36 {
            let nxt = lex_peek(src, len, q + 1)
            if nxt == 36 {
                needs_decode = 1
                q += 2
                continue
            }
            if nxt == 123 || (nxt >= 0 && (lut[nxt] & CC_IDENT_START) != 0) {
                has_interp = 1
                break
            }
        }
        q += 1
    }
    lx.has_interp = has_interp
    if has_interp == 0 && needs_decode == 0 {
        let end_q = q
        lx.cur_pos = if q < len { q + 1 } else { q }
        if end_q == start_pos { return "" }
        return src.slice_str(start_pos, end_q - start_pos)
    }
    if has_interp == 1 {
        var sb = StringBuilder.with_capacity(64)
        var brace_depth: i64 = 0
        while p < len {
            let ch = src[p]
            if brace_depth == 0 && ch == 34 { p += 1; break }
            if ch == 92 && brace_depth == 0 {
                sb.push_byte(92)
                if p + 1 < len { sb.push_byte(src[p + 1]); p += 2 }
                else { p += 1 }
                continue
            }
            if ch == 36 && brace_depth == 0 && lex_peek(src, len, p + 1) == 123 {
                sb.push_byte(36)
                sb.push_byte(123)
                brace_depth = 1
                p += 2
                continue
            }
            if brace_depth > 0 {
                if ch == 123 { brace_depth += 1 }
                else if ch == 125 { brace_depth -= 1 }
            }
            sb.push_byte(ch)
            p += 1
        }
        lx.cur_pos = p
        return sb.finish()
    }
    var sb = StringBuilder.with_capacity(64)
    while p < len {
        let ch = src[p]
        if ch == 34 { p += 1; break }
        if ch == 92 {
            lx_unescape_into(mut lx, src, len, p + 1, mut sb)
            p = lx.cur_pos
            continue
        }
        if allow_interp && ch == 36 && lex_peek(src, len, p + 1) == 36 {
            sb.push_byte(36)
            p += 2
            continue
        }
        sb.push_byte(ch)
        p += 1
    }
    lx.cur_pos = p
    sb.finish()
}

fn lx_raw_string(mut lx: LexBuf, src: Bytes, len: i64, start_pos: i64) -> str {
    lx.has_nul = 0
    var p = start_pos + 1
    var hashes: i64 = 0
    while p < len && src[p] == 35 { hashes += 1; p += 1 }
    if p < len && src[p] == 34 { p += 1 }
    let body_start = p
    var body_end = len
    while p < len {
        if src[p] == 0 { lx.has_nul = 1 }
        if src[p] == 34 {
            var matched = true
            var h: i64 = 0
            while h < hashes {
                if lex_peek(src, len, p + 1 + h) != 35 { matched = false; break }
                h += 1
            }
            if matched {
                body_end = p
                p = p + 1 + hashes
                break
            }
        }
        p += 1
    }
    lx.cur_pos = p
    src.slice_str(body_start, body_end - body_start)
}

fn lx_block_string(mut lx: LexBuf, src: Bytes, len: i64, start_pos: i64) -> str {
    lx.has_nul = 0
    var p = start_pos
    if lex_peek(src, len, p) == 13 { p += 1 }
    if lex_peek(src, len, p) == 10 { p += 1 }
    let body_start = p
    var body_end = len
    while p + 2 < len {
        if src[p] == 0 { lx.has_nul = 1 }
        if src[p] == 34 && src[p + 1] == 34 && src[p + 2] == 34 {
            body_end = p
            p += 3
            break
        }
        p += 1
    }
    lx.cur_pos = p
    src.slice_str(body_start, body_end - body_start)
}

/// Thread-safe lexer over byte range `[r_start .. r_end)` of `src`.
/// Requires `lex_ensure_tables()` to have been called once on the main thread.
/// Produces exact byte offsets relative to `0` of `src`, local interned symbols
/// tagged with `LEX_LOCAL_SYM_BIT`, and chunk-local string literals in `lx.lits`.
pub fn lex_source_range_into(src: Bytes, r_start: i64, r_end: i64, mut lx: LexBuf) {
    let lut = g_lex_lut
    let kw_syms = g_kw_syms
    let len = r_end
    var pos = r_start
    var nl: i64 = if r_start > 0 { 1 } else { 0 }

    while pos < len {
        let c = src[pos]
        if c == 32 {
            pos += 1
            while pos < len && src[pos] == 32 { pos += 1 }
            continue
        }
        if c == 10 {
            nl = 1
            pos += 1
            continue
        }
        if c == 9 || c == 13 {
            pos += 1
            continue
        }
        if c == 47 && pos + 1 < len {
            let nc = src[pos + 1]
            if nc == 47 {
                pos += 2
                while pos < len && src[pos] != 10 { pos += 1 }
                continue
            }
            if nc == 42 {
                pos += 2
                var depth: i64 = 1
                while pos < len && depth > 0 {
                    let cc = src[pos]
                    if cc == 10 { nl = 1 }
                    if cc == 47 && pos + 1 < len && src[pos + 1] == 42 {
                        depth += 1; pos += 2
                    } else if cc == 42 && pos + 1 < len && src[pos + 1] == 47 {
                        depth -= 1; pos += 2
                    } else {
                        pos += 1
                    }
                }
                continue
            }
        }

        let start = pos
        let cur_nl = nl
        nl = 0
        let cf = lut[c]

        if (cf & CC_IDENT_START) != 0 {
            if c == 114 && pos + 1 < len {
                let n1 = src[pos + 1]
                if n1 == 34 || n1 == 35 {
                    var check_p = pos + 1
                    while check_p < len && src[check_p] == 35 { check_p += 1 }
                    if check_p < len && src[check_p] == 34 {
                        let s = lx_raw_string(mut lx, src, len, pos)
                        pos = lx.cur_pos
                        if lx.has_nul != 0 { lx.file_has_nul = 1 }
                        let lit = lx_lit_put(mut lx, s)
                        lx_push(mut lx, TK_STR, start, pos, cur_nl, lx.has_nul, lit, 0)
                        continue
                    }
                }
            }
            if c == 98 && pos + 1 < len {
                let n1 = src[pos + 1]
                if n1 == 34 {
                    let bid = lx_bstr(mut lx, src, len, pos + 2)
                    pos = lx.cur_pos
                    lx_push(mut lx, TK_BSTR, start, pos, cur_nl, bid, 0, 0)
                    continue
                }
                if n1 == 39 {
                    pos += 2
                    var bv: i64 = 0
                    if pos < len && src[pos] == 92 {
                        var sb = StringBuilder.with_capacity(8)
                        lx_unescape_into(mut lx, src, len, pos + 1, mut sb)
                        pos = lx.cur_pos
                        let dec = sb.finish()
                        if str.len(dec) > 0 { bv = str.byte_at(dec, 0) }
                    } else if pos < len {
                        bv = src[pos]
                        pos += 1
                    }
                    if pos < len && src[pos] == 39 { pos += 1 }
                    lx_push(mut lx, TK_BYTE, start, pos, cur_nl, bv, 0, 0)
                    continue
                }
            }
            if c == 99 && pos + 1 < len && src[pos + 1] == 34 {
                let s = lx_string(mut lx, src, len, pos + 2, false, lut)
                pos = lx.cur_pos
                if lx.has_nul != 0 { lx.file_has_nul = 1 }
                let lit = lx_lit_put(mut lx, s)
                lx_push(mut lx, TK_CSTR, start, pos, cur_nl, lx.has_nul, lit, 0)
                continue
            }

            pos += 1
            while pos < len && (lut[src[pos]] & CC_IDENT_CONT) != 0 { pos += 1 }
            let wlen = pos - start
            // Tagged string literal e.g. `re"..."`, `sql"..."` or a user-defined tag.
            // Keywords are excluded so ordinary code cannot be misread as a tag.
            if pos < len && src[pos] == 34 && wlen >= 2 {
                if lex_match_kw(src, start, wlen) == TK_IDENT {
                    let tag_sym = lx_intern_bytes(mut lx, src, start, wlen)
                    if tag_sym >= LEX_LOCAL_SYM_BIT { lx.has_local_tag_sym = 1 }
                    let s = lx_string(mut lx, src, len, pos + 1, true, lut)
                    pos = lx.cur_pos
                    let lit = lx_lit_put(mut lx, s)
                    lx_push(mut lx, TK_TAGSTR, start, pos, cur_nl, lx.has_interp, lit, tag_sym)
                    continue
                }
            }
            let kw = lex_match_kw(src, start, wlen)
            if kw != TK_IDENT {
                lx_push(mut lx, kw, start, pos, cur_nl, 0, kw_syms[kw], 0)
            } else {
                let sym = lx_intern_bytes(mut lx, src, start, wlen)
                lx_push(mut lx, TK_IDENT, start, pos, cur_nl, 0, sym, 0)
            }
            continue
        }

        if (cf & CC_DIGIT) != 0 {
            var is_float = false
            var val: i64 = 0
            if c == 48 && pos + 1 < len && (src[pos + 1] == 120 || src[pos + 1] == 88) {
                pos += 2
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    let hv = hex_val(ch)
                    if hv < 0 { break }
                    val = (val << 4) | hv
                    pos += 1
                }
            } else if c == 48 && pos + 1 < len && (src[pos + 1] == 98 || src[pos + 1] == 66) {
                pos += 2
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    if ch != 48 && ch != 49 { break }
                    val = (val << 1) | (ch - 48)
                    pos += 1
                }
            } else if c == 48 && pos + 1 < len && (src[pos + 1] == 111 || src[pos + 1] == 79) {
                pos += 2
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    if ch < 48 || ch > 55 { break }
                    val = (val << 3) | (ch - 48)
                    pos += 1
                }
            } else {
                while pos < len {
                    let ch = src[pos]
                    if ch == 95 { pos += 1; continue }
                    if (lut[ch] & CC_DIGIT) == 0 { break }
                    val = val * 10 + (ch - 48)
                    pos += 1
                }
                if pos + 1 < len && src[pos] == 46 && (lut[src[pos + 1]] & CC_DIGIT) != 0 {
                    is_float = true
                    pos += 1
                    while pos < len && ((lut[src[pos]] & CC_DIGIT) != 0 || src[pos] == 95) { pos += 1 }
                }
                if pos < len && (src[pos] == 101 || src[pos] == 69) {
                    let nxt = lex_peek(src, len, pos + 1)
                    if (nxt >= 0 && (lut[nxt] & CC_DIGIT) != 0) || nxt == 43 || nxt == 45 {
                        is_float = true
                        pos += 1
                        if nxt == 43 || nxt == 45 { pos += 1 }
                        while pos < len && ((lut[src[pos]] & CC_DIGIT) != 0 || src[pos] == 95) { pos += 1 }
                    }
                }
            }
            let num_end = pos
            var sf_sym: i64 = 0
            if pos < len && (lut[src[pos]] & CC_IDENT_START) != 0 {
                let sf_st = pos
                while pos < len && (lut[src[pos]] & CC_IDENT_CONT) != 0 { pos += 1 }
                let sflen = pos - sf_st
                sf_sym = lx_intern_bytes(mut lx, src, sf_st, sflen)
                if sf_sym >= LEX_LOCAL_SYM_BIT { lx.has_local_tag_sym = 1 }
                if sflen == 3 && src[sf_st] == 102 &&
                   ((src[sf_st + 1] == 54 && src[sf_st + 2] == 52) ||
                    (src[sf_st + 1] == 51 && src[sf_st + 2] == 50) ||
                    (src[sf_st + 1] == 49 && src[sf_st + 2] == 54))
                {
                    is_float = true
                }
            }
            if is_float {
                let raw = src.slice_str(start, num_end - start)
                let clean = if str.contains(raw, "_") { str.replace_all(raw, "_", "") } else { raw }
                let lit = lx_lit_put(mut lx, raw)
                lx_push(mut lx, TK_FLOAT, start, pos, cur_nl, str.parse_f64_bits(clean), lit, sf_sym)
            } else {
                lx_push(mut lx, TK_INT, start, pos, cur_nl, val, 0, sf_sym)
            }
            continue
        }

        if c == 34 {
            if pos + 2 < len && src[pos + 1] == 34 && src[pos + 2] == 34 {
                let s = lx_block_string(mut lx, src, len, pos + 3)
                pos = lx.cur_pos
                if lx.has_nul != 0 { lx.file_has_nul = 1 }
                let lit = lx_lit_put(mut lx, s)
                lx_push(mut lx, TK_STR, start, pos, cur_nl, lx.has_nul, lit, 0)
                continue
            }
            let s = lx_string(mut lx, src, len, pos + 1, true, lut)
            pos = lx.cur_pos
            if lx.has_interp == 1 {
                let lit = lx_lit_put(mut lx, s)
                lx_push(mut lx, TK_INTERP, start, pos, cur_nl, 0, lit, 0)
            } else {
                if lx.has_nul != 0 { lx.file_has_nul = 1 }
                let lit = lx_lit_put(mut lx, s)
                lx_push(mut lx, TK_STR, start, pos, cur_nl, lx.has_nul, lit, 0)
            }
            continue
        }

        if c == 39 {
            pos += 1
            var cv: i64 = 0
            if pos < len && src[pos] == 92 {
                var sb = StringBuilder.with_capacity(8)
                lx_unescape_into(mut lx, src, len, pos + 1, mut sb)
                pos = lx.cur_pos
                let dec = sb.finish()
                if str.len(dec) > 0 { cv = str.byte_at(dec, 0) }
            } else if pos < len {
                cv = src[pos]
                pos += 1
            }
            if pos < len && src[pos] == 39 { pos += 1 }
            lx_push(mut lx, TK_CHAR, start, pos, cur_nl, cv, 0, 0)
            continue
        }

        pos += 1
        let n1 = if pos < len { src[pos] } else { -1 }
        var kind = TK_EOF
        if c == 40 { kind = TK_LPAREN }
        else if c == 41 { kind = TK_RPAREN }
        else if c == 44 { kind = TK_COMMA }
        else if c == 46 {
            if n1 == 46 {
                pos += 1
                if pos < len && src[pos] == 61 { pos += 1; kind = TK_DOTDOTEQ }
                else if pos < len && src[pos] == 46 { pos += 1; kind = TK_DOTDOTDOT }
                else { kind = TK_DOTDOT }
            } else { kind = TK_DOT }
        } else if c == 123 { kind = TK_LBRACE }
        else if c == 125 { kind = TK_RBRACE }
        else if c == 91 { kind = TK_LBRACKET }
        else if c == 93 { kind = TK_RBRACKET }
        else if c == 58 { kind = TK_COLON }
        else if c == 59 { kind = TK_SEMI }
        else if c == 61 {
            if n1 == 61 { pos += 1; kind = TK_EQEQ }
            else if n1 == 62 { pos += 1; kind = TK_FATARROW }
            else { kind = TK_EQ }
        } else if c == 43 {
            if n1 == 61 { pos += 1; kind = TK_PLUSEQ } else { kind = TK_PLUS }
        } else if c == 45 {
            if n1 == 62 { pos += 1; kind = TK_ARROW }
            else if n1 == 61 { pos += 1; kind = TK_MINUSEQ }
            else { kind = TK_MINUS }
        } else if c == 42 {
            if n1 == 61 { pos += 1; kind = TK_STAREQ } else { kind = TK_STAR }
        } else if c == 47 {
            if n1 == 61 { pos += 1; kind = TK_SLASHEQ } else { kind = TK_SLASH }
        } else if c == 37 {
            if n1 == 61 { pos += 1; kind = TK_PERCENTEQ } else { kind = TK_PERCENT }
        } else if c == 38 {
            if n1 == 38 { pos += 1; kind = TK_AMPAMP }
            else if n1 == 61 { pos += 1; kind = TK_AMPEQ }
            else { kind = TK_AMP }
        } else if c == 124 {
            if n1 == 124 { pos += 1; kind = TK_PIPEPIPE }
            else if n1 == 61 { pos += 1; kind = TK_PIPEEQ }
            else { kind = TK_PIPE }
        } else if c == 94 {
            if n1 == 61 { pos += 1; kind = TK_CARETEQ } else { kind = TK_CARET }
        } else if c == 33 {
            if n1 == 61 { pos += 1; kind = TK_BANGEQ } else { kind = TK_BANG }
        } else if c == 60 {
            if n1 == 61 { pos += 1; kind = TK_LTEQ }
            else if n1 == 60 {
                pos += 1
                if pos < len && src[pos] == 61 { pos += 1; kind = TK_SHLEQ }
                else { kind = TK_SHL }
            } else { kind = TK_LT }
        } else if c == 62 {
            if n1 == 61 { pos += 1; kind = TK_GTEQ }
            else if n1 == 62 {
                pos += 1
                if pos < len && src[pos] == 61 { pos += 1; kind = TK_SHREQ }
                else { kind = TK_SHR }
            } else { kind = TK_GT }
        } else if c == 63 {
            if n1 == 63 { pos += 1; kind = TK_QUESTQUEST } else { kind = TK_QUESTION }
        } else if c == 64 {
            if n1 == 33 { pos += 1; kind = TK_ATBANG } else { kind = TK_AT }
        } else if c == 126 { kind = TK_TILDE }
        else if c == 35 { kind = TK_HASH }

        if kind != TK_EOF {
            lx_push(mut lx, kind, start, pos, cur_nl, 0, 0, 0)
        }
    }
    lx_push(mut lx, TK_EOF, len, len, 1, 0, 0, 0)
    let n_toks = lx.tok_len
    lx.tok_kind.set_len(n_toks)
    lx.tok_start.set_len(n_toks)
    lx.tok_end.set_len(n_toks)
    lx.tok_nl.set_len(n_toks)
    lx.tok_int.set_len(n_toks)
    lx.tok_sym.set_len(n_toks)
    lx.tok_tag_sym.set_len(n_toks)
}

/// Merges `lx`'s unique local symbols into global `g_sym_*` (populating `sym_map`)
/// and appends `lx.lits` into global `g_lit_pool`, returning the literal base index.
pub fn lex_merge_syms_and_lits(lx: LexBuf, mut sym_map: Vec[i64]) -> i64 {
    let n_ls = lx.lsym_off.len()
    sym_map.clear()
    sym_map.reserve(n_ls)
    var i: i64 = 0
    while i < n_ls {
        sym_map.push(sym_intern_bytes_hashed(lx.lsym_slab, lx.lsym_off[i], lx.lsym_len[i], lx.lsym_hash[i]))
        i += 1
    }
    let lit_base = ast_lit_pool_append(lx.lits)
    lit_base
}

pub fn lex_merge_blits(lx: LexBuf) -> i64 {
    ast_blit_append(lx.blits_data, lx.blits_off, lx.blits_len)
}

pub fn lex_remap_blits(mut lx: LexBuf, blit_base: i64) {
    if blit_base <= 0 || lx.blits_off.len() == 0 { return }
    let n = lx.tok_kind.len()
    var i: i64 = 0
    while i < n {
        if lx.tok_kind[i] == TK_BSTR {
            lx.tok_int[i] = lx.tok_int[i] + blit_base
        }
        i += 1
    }
}

/// Remaps every token in `lx` in-place to final global `SymId`s and global `g_lit_pool`
/// indices (`-(lit_idx + 1)`). Safe to run in parallel across chunks after `lex_merge_syms_and_lits`.
pub fn lex_remap_buf(mut lx: LexBuf, sym_map: Vec[i64], lit_base: i64) {
    let n = lx.tok_kind.len()
    let has_tag = lx.has_local_tag_sym != 0
    var i: i64 = 0
    if !has_tag {
        if lit_base == 0 {
            while i < n {
                let s = lx.tok_sym[i]
                if s >= LEX_LOCAL_SYM_BIT {
                    lx.tok_sym[i] = sym_map[s & (LEX_LOCAL_SYM_BIT - 1)]
                }
                i += 1
            }
        } else {
            while i < n {
                let s = lx.tok_sym[i]
                if s >= LEX_LOCAL_SYM_BIT {
                    lx.tok_sym[i] = sym_map[s & (LEX_LOCAL_SYM_BIT - 1)]
                } else if s < 0 {
                    lx.tok_sym[i] = s - lit_base
                }
                i += 1
            }
        }
        return
    }
    while i < n {
        let s = lx.tok_sym[i]
        if s >= LEX_LOCAL_SYM_BIT {
            lx.tok_sym[i] = sym_map[s & (LEX_LOCAL_SYM_BIT - 1)]
        } else if s < 0 {
            lx.tok_sym[i] = s - lit_base
        }
        let ts = lx.tok_tag_sym[i]
        if ts >= LEX_LOCAL_SYM_BIT {
            lx.tok_tag_sym[i] = sym_map[ts & (LEX_LOCAL_SYM_BIT - 1)]
        }
        i += 1
    }
}

fn lex_is_top_item_start(src: Bytes, pos: i64, len: i64) -> bool {
    if pos >= len { return false }
    let c = src[pos]
    if c == 64 { return true } // '@' attribute
    if c == 102 && pos + 3 <= len && src[pos + 1] == 110 && (src[pos + 2] == 32 || src[pos + 2] == 9) { return true } // "fn "
    if c == 112 && pos + 4 <= len && src.slice_eq_str(pos, 4, "pub ") { return true }
    if c == 115 && pos + 7 <= len && (src.slice_eq_str(pos, 7, "struct ") || src.slice_eq_str(pos, 7, "static ")) { return true }
    if c == 101 && pos + 5 <= len && (src.slice_eq_str(pos, 5, "enum ") || (pos + 7 <= len && (src.slice_eq_str(pos, 7, "effect ") || src.slice_eq_str(pos, 7, "extern ")))) { return true }
    if c == 105 && pos + 5 <= len && src.slice_eq_str(pos, 5, "impl ") { return true }
    if c == 99 && pos + 6 <= len && (src.slice_eq_str(pos, 6, "const ") || (pos + 5 <= len && src.slice_eq_str(pos, 5, "copy "))) { return true }
    if c == 116 && pos + 5 <= len && (src.slice_eq_str(pos, 5, "type ") || src.slice_eq_str(pos, 5, "test ") || (pos + 6 <= len && src.slice_eq_str(pos, 6, "trait "))) { return true }
    if c == 104 && pos + 8 <= len && src.slice_eq_str(pos, 8, "handler ") { return true }
    false
}

/// Finds exact lexically safe top-level item boundaries in large files (`>= target_chunk * 2`)
/// so a single 900 KB file can be lexed and parsed concurrently across all CPU cores.
/// Always returns `[0, ..., src.len()]` with at least 2 entries.
pub fn lex_find_top_level_splits(src: Bytes, target_chunk: i64) -> Vec[i64] {
    let len = src.len()
    var splits = Vec[i64].with_capacity(16)
    splits.push(0)
    if len < target_chunk * 2 {
        splits.push(len)
        return splits
    }

    let lut = g_lex_lut
    var pos: i64 = 0
    var depth: i64 = 0
    var last_split: i64 = 0
    var at_col0 = true
    var in_attr = false

    while pos < len {
        if !at_col0 {
            while pos < len && (lut[src[pos]] & CC_SPLIT_SPECIAL) == 0 {
                pos += 1
            }
            if pos >= len { break }
        }
        let c = src[pos]
        if at_col0 && depth == 0 {
            if c == 64 {
                if !in_attr && pos - last_split >= target_chunk {
                    splits.push(pos)
                    last_split = pos
                }
                in_attr = true
            } else if c != 10 && c != 13 && c != 32 && c != 9 &&
                !(c == 47 && pos + 1 < len && (src[pos + 1] == 47 || src[pos + 1] == 42))
            {
                if !in_attr && pos - last_split >= target_chunk && lex_is_top_item_start(src, pos, len) {
                    splits.push(pos)
                    last_split = pos
                }
                in_attr = false
            }
        }
        if c == 10 {
            at_col0 = true
            pos += 1
            continue
        }
        at_col0 = false
        if c == 32 || c == 9 || c == 13 {
            pos += 1
            continue
        }
        if c == 123 || c == 40 || c == 91 { depth += 1; pos += 1; continue }
        if c == 125 || c == 41 || c == 93 { if depth > 0 { depth -= 1 }; pos += 1; continue }
        if c == 47 && pos + 1 < len {
            let nc = src[pos + 1]
            if nc == 47 {
                pos += 2
                while pos < len && src[pos] != 10 { pos += 1 }
                continue
            }
            if nc == 42 {
                pos += 2
                var cd: i64 = 1
                while pos < len && cd > 0 {
                    if src[pos] == 47 && pos + 1 < len && src[pos + 1] == 42 { cd += 1; pos += 2 }
                    else if src[pos] == 42 && pos + 1 < len && src[pos + 1] == 47 { cd -= 1; pos += 2 }
                    else { pos += 1 }
                }
                continue
            }
        }
        if c == 34 {
            if pos + 2 < len && src[pos + 1] == 34 && src[pos + 2] == 34 {
                pos += 3
                while pos + 2 < len {
                    if src[pos] == 34 && src[pos + 1] == 34 && src[pos + 2] == 34 { pos += 3; break }
                    pos += 1
                }
                continue
            }
            pos += 1
            var id: i64 = 0
            while pos < len {
                let ch = src[pos]
                if id == 0 && ch == 34 { pos += 1; break }
                if id == 0 && ch == 92 { pos += 2; continue }
                if id == 0 && ch == 36 && pos + 1 < len && src[pos + 1] == 123 { id = 1; pos += 2; continue }
                if id > 0 {
                    if ch == 123 { id += 1 }
                    else if ch == 125 { id -= 1 }
                }
                pos += 1
            }
            continue
        }
        if c == 39 {
            pos += 1
            if pos < len && src[pos] == 92 { pos += 2 }
            while pos < len && src[pos] != 39 && src[pos] != 10 { pos += 1 }
            if pos < len && src[pos] == 39 { pos += 1 }
            continue
        }
        if c == 114 && pos + 1 < len && (src[pos + 1] == 34 || src[pos + 1] == 35) {
            // Check raw string `r"..."` or `r#"..."#` (only if previous byte wasn't ident char!)
            let prev_ok = pos == 0 || (g_lex_lut[src[pos - 1]] & CC_IDENT_CONT) == 0
            if prev_ok {
                var p = pos + 1
                var hashes: i64 = 0
                while p < len && src[p] == 35 { hashes += 1; p += 1 }
                if p < len && src[p] == 34 {
                    p += 1
                    while p < len {
                        if src[p] == 34 {
                            var ok = true
                            var h: i64 = 0
                            while h < hashes {
                                if p + 1 + h >= len || src[p + 1 + h] != 35 { ok = false; break }
                                h += 1
                            }
                            if ok { p = p + 1 + hashes; break }
                        }
                        p += 1
                    }
                    pos = p
                    continue
                }
            }
        }
        pos += 1
    }
    if splits[splits.len() - 1] < len { splits.push(len) }
    splits
}
