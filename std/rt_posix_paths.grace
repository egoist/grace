//! Unix path operations and glob matching.
use std.str

@inline
fn dup_str(s: str) -> str { str.slice(s, 0, str.len(s)) }

/// Returns parent directory of `path` (matches `grace_fs_path_parent`).
pub fn grace_fs_path_parent(path: str) -> str {
    var len = str.len(path)
    if len == 0 { return dup_str("") }
    while len > 1 && str.byte_at(path, len - 1) == 47 {
        len -= 1
    }
    var i = len
    while i > 0 {
        if str.byte_at(path, i - 1) == 47 {
            if i - 1 == 0 { return dup_str("/") }
            return str.slice(path, 0, i - 1)
        }
        i -= 1
    }
    dup_str("")
}

/// Returns filename stem without extension (matches `grace_fs_path_stem`).
pub fn grace_fs_path_stem(path: str) -> str {
    var len = str.len(path)
    if len == 0 { return dup_str("") }
    while len > 1 && str.byte_at(path, len - 1) == 47 {
        len -= 1
    }
    var start: i64 = 0
    var i = len
    while i > 0 {
        if str.byte_at(path, i - 1) == 47 {
            start = i
            break
        }
        i -= 1
    }
    var dot = len
    i = len
    while i > start + 1 {
        if str.byte_at(path, i - 1) == 46 {
            dot = i - 1
            break
        }
        i -= 1
    }
    str.slice(path, start, dot)
}

/// Returns file extension without leading dot (matches `grace_fs_path_ext`).
pub fn grace_fs_path_ext(path: str) -> str {
    let len = str.len(path)
    if len == 0 { return dup_str("") }
    var start: i64 = 0
    var i = len
    while i > 0 {
        if str.byte_at(path, i - 1) == 47 {
            start = i
            break
        }
        i -= 1
    }
    i = len
    while i > start + 1 {
        if str.byte_at(path, i - 1) == 46 {
            return str.slice(path, i, len)
        }
        i -= 1
    }
    dup_str("")
}

/// Joins two POSIX path segments (matches `grace_fs_path_join`).
pub fn grace_fs_path_join(a: str, b: str) -> str {
    let la = str.len(a)
    let lb = str.len(b)
    if la == 0 { return dup_str(b) }
    if lb == 0 { return dup_str(a) }
    if str.byte_at(b, 0) == 47 { return dup_str(b) }
    if str.byte_at(a, la - 1) == 47 {
        return str.concat(a, b)
    }
    var sb = StringBuilder.with_capacity(la + 1 + lb)
    sb.push_str(a)
    sb.push_byte(47)
    sb.push_str(b)
    sb.finish()
}

/// Returns the part of `full`, a path found by walking `dir`, below `dir`, without a leading
/// `/` however `dir` is spelled (`/`, `a`, `a/`, `a//`). A `dir` that is itself the file
/// found has nothing below it and returns `full`.
pub fn grace_fs_walk_rel(dir: str, full: str) -> str {
    let n = str.len(full)
    var start = str.len(dir)
    while start < n && str.byte_at(full, start) == 47 {
        start += 1
    }
    if start >= n { return dup_str(full) }
    str.slice(full, start, n)
}

fn glob_match_rec(pat: str, pi_in: i64, plen: i64, txt: str, ti_in: i64, tlen: i64) -> bool {
    var pi = pi_in
    var ti = ti_in
    while pi < plen {
        let pc = str.byte_at(pat, pi)
        // `**` matches across `/` boundaries (zero or more segments)
        if pc == 42 && pi + 1 < plen && str.byte_at(pat, pi + 1) == 42 {
            while pi < plen && str.byte_at(pat, pi) == 42 {
                pi += 1
            }
            if pi < plen && str.byte_at(pat, pi) == 47 {
                pi += 1
            }
            if pi >= plen { return true }
            var q = ti
            while true {
                if glob_match_rec(pat, pi, plen, txt, q, tlen) { return true }
                if q >= tlen { break }
                q += 1
            }
            return false
        }
        // `*` matches zero or more non-`/` characters
        if pc == 42 {
            pi += 1
            var q = ti
            while true {
                if glob_match_rec(pat, pi, plen, txt, q, tlen) { return true }
                if q >= tlen || str.byte_at(txt, q) == 47 { break }
                q += 1
            }
            return false
        }
        // `?` matches any single non-`/` character
        if pc == 63 {
            if ti >= tlen || str.byte_at(txt, ti) == 47 { return false }
            pi += 1
            ti += 1
            continue
        }
        // `[...]` character class with optional `!`/`^` negation and `a-z` ranges
        if pc == 91 {
            if ti >= tlen { return false }
            let tc = str.byte_at(txt, ti)
            pi += 1
            var neg = false
            if pi < plen && (str.byte_at(pat, pi) == 33 || str.byte_at(pat, pi) == 94) {
                neg = true
                pi += 1
            }
            var matched = false
            while pi < plen && str.byte_at(pat, pi) != 93 {
                let lo = str.byte_at(pat, pi)
                if pi + 2 < plen && str.byte_at(pat, pi + 1) == 45 && str.byte_at(pat, pi + 2) != 93 {
                    let hi = str.byte_at(pat, pi + 2)
                    if tc >= lo && tc <= hi { matched = true }
                    pi += 3
                } else {
                    if tc == lo { matched = true }
                    pi += 1
                }
            }
            if pi < plen && str.byte_at(pat, pi) == 93 {
                pi += 1
            }
            if neg { matched = !matched }
            if !matched { return false }
            ti += 1
            continue
        }
        // Literal byte match
        if ti >= tlen || pc != str.byte_at(txt, ti) { return false }
        pi += 1
        ti += 1
    }
    ti == tlen
}

/// Matches `text` against glob `pattern` (`*`, `**`, `?`, `[a-z]`).
/// Returns `1` on match, `0` otherwise.
pub fn grace_fs_glob_match(pattern: str, text: str) -> i64 {
    if glob_match_rec(pattern, 0, str.len(pattern), text, 0, str.len(text)) {
        return 1
    }
    0
}
