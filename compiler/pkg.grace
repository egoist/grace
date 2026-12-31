// compiler/pkg.grace — Grace Package Manifest (`package.grace`), Lockfile (`grace.lock`),
// Local/Git Third-Party Dependency Fetcher, and `grace add / install / remove / pkg` CLI.

use std.str
use std.io
use std.fs
use std.sys
use std.crypto
use std.collections.{Dict}
use compiler.gmeta.*

// ---------------------------------------------------------------------------
// Manifest Discovery & Parsing (`package.grace`)
// ---------------------------------------------------------------------------
pub fn pkg_find_root(start_path: str) -> str with fs.Read {
    var dir: str = if str.len(start_path) == 0 { sys.cwd() } else { fs.abs_path(start_path) }
    if fs.is_file(dir) { dir = fs.path_parent(dir) }

    var steps: i64 = 0
    while str.len(dir) > 0 && steps < 16 {
        if fs.is_file(fs.path_join(dir, "package.grace")) {
            return dir
        }
        let parent = fs.path_parent(dir)
        if str.len(parent) == 0 || str.eq(parent, dir) { break }
        dir = parent
        steps += 1
    }
    ""
}

fn pkg_extract_quoted_field(line: str, key: str) -> str {
    let needle = str.concat(key, ":")
    let pos = str.find(line, needle)
    if pos < 0 { return "" }
    let rest = str.trim(str.slice(line, pos + str.len(needle), str.len(line)))
    if !str.starts_with(rest, "\"") { return "" }
    let close = str.find_from(rest, "\"", 1)
    if close < 0 { return "" }
    str.slice(rest, 1, close)
}

fn pkg_sanitize_alias(raw: str) -> str {
    var s = raw
    if str.ends_with(s, "/") { s = str.slice(s, 0, str.len(s) - 1) }
    // Keep only final path segment
    var last_sep: i64 = -1
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 47 || c == 92 || c == 58 { last_sep = i }
        i += 1
    }
    if last_sep >= 0 && last_sep + 1 < str.len(s) {
        s = str.slice(s, last_sep + 1, str.len(s))
    }
    if str.ends_with(s, ".git") {
        s = str.slice(s, 0, str.len(s) - 4)
    }
    var sb = StringBuilder.with_capacity(str.len(s))
    i = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 95 {
            sb.push_byte(c)
        } else if c == 45 || c == 46 {
            sb.push_byte(95)
        }
        i += 1
    }
    let out = sb.finish()
    if str.len(out) == 0 { return "pkg" }
    out
}

pub fn pkg_read_entry(pkg_root: str) -> str with fs.Read {
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return "" }
    let lines = fs.read_text(mpath).lines()
    var in_deps = false
    for ln in lines {
        let tr = ln.trim()
        if str.starts_with(tr, "deps:") { in_deps = true }
        else if in_deps && str.eq(tr, "}") { in_deps = false }
        else if !in_deps {
            let e = pkg_extract_quoted_field(tr, "entry")
            if str.len(e) > 0 { return e }
        }
    }
    ""
}

/// Parses top-level `libs: ["wayland-client", "m"]` from `<pkg_root>/package.grace`.
pub fn pkg_read_libs(pkg_root: str) -> StrVec with fs.Read {
    var out = StrVec.new()
    if str.len(pkg_root) == 0 { return out }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return out }
    let lines = fs.read_text(mpath).lines()
    var in_deps = false
    var in_libs = false
    for ln in lines {
        let tr = ln.trim()
        if str.starts_with(tr, "deps:") { in_deps = true; continue }
        if in_deps {
            if str.eq(tr, "}") { in_deps = false }
            continue
        }
        var scan = ""
        if !in_libs && str.starts_with(tr, "libs:") {
            let lb = str.find(tr, "[")
            if lb >= 0 {
                scan = str.slice(tr, lb + 1, str.len(tr))
                in_libs = true
            }
        } else if in_libs {
            scan = tr
        }
        if in_libs && str.len(scan) > 0 {
            let rb = str.find(scan, "]")
            let chunk = if rb >= 0 { str.slice(scan, 0, rb) } else { scan }
            var pos: i64 = 0
            let clen = str.len(chunk)
            while pos < clen {
                let q1 = str.find_from(chunk, "\"", pos)
                if q1 < 0 { break }
                let q2 = str.find_from(chunk, "\"", q1 + 1)
                if q2 < 0 { break }
                let name = str.slice(chunk, q1 + 1, q2)
                if str.len(name) > 0 { out.push(name) }
                pos = q2 + 1
            }
            if rb >= 0 { in_libs = false }
        }
    }
    out
}

pub fn pkg_resolve_default_entry(cwd: str) -> str with fs.Read {
    let root = pkg_find_root(cwd)
    if str.len(root) > 0 {
        let ent = pkg_read_entry(root)
        if str.len(ent) > 0 {
            let p = fs.path_join(root, ent)
            if fs.is_file(p) { return p }
        }
        let main_p = fs.path_join(root, "src/main.grace")
        if fs.is_file(main_p) { return main_p }
    }
    if fs.is_file("src/main.grace") { return "src/main.grace" }
    ""
}

// Parses all `deps: { ... }` entries from `<pkg_root>/package.grace` into parallel vectors:
// `kinds`: "std" | "path" | "git"
// `specs`: "" | local path | git URL
// `refs`:  "" | tag/branch/rev specifier
pub fn pkg_read_deps(
    pkg_root: str,
    mut aliases: StrVec,
    mut kinds: StrVec,
    mut specs: StrVec,
    mut refs: StrVec
) with fs.Read {
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return }
    let lines = fs.read_text(mpath).lines()
    var in_deps = false
    for ln in lines {
        let tr = ln.trim()
        if str.starts_with(tr, "//") || str.len(tr) == 0 { continue }
        if !in_deps {
            if str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
                in_deps = true
            }
            continue
        }
        if str.starts_with(tr, "}") {
            in_deps = false
            continue
        }
        // Match `"alias": Dep { ... }`
        if !str.starts_with(tr, "\"") { continue }
        let q2 = str.find_from(tr, "\"", 1)
        if q2 <= 1 { continue }
        let alias = str.slice(tr, 1, q2)
        let body_pos = str.find_from(tr, "{", q2)
        if body_pos < 0 { continue }
        let body = str.slice(tr, body_pos, str.len(tr))

        if str.find(body, ".Std") >= 0 {
            aliases.push(alias)
            kinds.push("std")
            specs.push("")
            refs.push("")
            continue
        }
        let pval = pkg_extract_quoted_field(body, "path")
        if str.len(pval) > 0 {
            aliases.push(alias)
            kinds.push("path")
            specs.push(pval)
            refs.push("")
            continue
        }
        let gh = pkg_extract_quoted_field(body, "github")
        var gurl = pkg_extract_quoted_field(body, "git")
        if str.len(gh) > 0 && str.len(gurl) == 0 {
            gurl = str.concat("https://github.com/", str.concat(gh, ".git"))
        }
        if str.len(gurl) > 0 {
            var gref = pkg_extract_quoted_field(body, "rev")
            if str.len(gref) == 0 { gref = pkg_extract_quoted_field(body, "tag") }
            if str.len(gref) == 0 { gref = pkg_extract_quoted_field(body, "branch") }
            aliases.push(alias)
            kinds.push("git")
            specs.push(gurl)
            refs.push(gref)
        }
    }
}

// ---------------------------------------------------------------------------
// Lockfile (`grace.lock`) & Cache Path Helpers
// ---------------------------------------------------------------------------
fn pkg_lock_read(pkg_root: str) -> Dict with fs.Read {
    var pinned = Dict.new()
    let lpath = fs.path_join(pkg_root, "grace.lock")
    if !fs.is_file(lpath) { return pinned }
    let lines = fs.read_text(lpath).lines()
    for ln in lines {
        let tr = ln.trim()
        if str.len(tr) == 0 || str.starts_with(tr, "#") { continue }
        let parts = str.split(tr, "\t")
        if parts.len() >= 5 {
            let al = parts.get(0)
            let rev = parts.get(4)
            if str.len(al) > 0 && str.len(rev) > 0 {
                pinned.set(al, rev)
            }
        }
    }
    pinned
}

/// Stable SHA-256 content digest over all `.grace` sources of a dependency.
fn pkg_dir_digest(dir: str) -> str with fs.Read {
    if !fs.is_dir(dir) { return "" }
    let files = fs.walk_dir(dir)
    var sb = StringBuilder.with_capacity(256)
    var i = 0
    while i < files.len() {
        let f = files.get(i)
        if str.ends_with(f, ".grace") {
            let rel = str.slice(f, str.len(dir) + 1, str.len(f))
            sb.push_str(rel)
            sb.push_byte(10)
            sb.push_str(crypto.sha256_str(fs.read_text(f)))
            sb.push_byte(10)
        }
        i += 1
    }
    crypto.sha256_str(sb.finish())
}

/// Verifies every locked dependency's content digest against `grace.lock`.
pub fn pkg_verify_lockfile(pkg_root: str) -> i64 with fs.Read {
    let lpath = fs.path_join(pkg_root, "grace.lock")
    if !fs.is_file(lpath) {
        io.eprintln("error: no grace.lock found; run `grace pkg install` first")
        return 1
    }
    let lines = fs.read_text(lpath).lines()
    var checked: i64 = 0
    for ln in lines {
        let tr = ln.trim()
        if str.len(tr) == 0 || str.starts_with(tr, "#") { continue }
        let parts = str.split(tr, "\t")
        if parts.len() < 6 { continue }
        let raw = parts.get(5)
        let expected = if str.starts_with(raw, "sha256:") { str.slice(raw, 7, str.len(raw)) } else { raw }
        if str.len(expected) == 0 { continue }
        let al = parts.get(0)
        var pinned = Dict.new()
        pinned.set(al, parts.get(4))
        let dir = pkg_dep_dir_ro(pkg_root, al, parts.get(1), parts.get(2), parts.get(3), pinned)
        let got = pkg_dir_digest(dir)
        if !str.eq(got, expected) {
            io.eprintln(str.concat("error: lockfile integrity mismatch for `", str.concat(al, "`")))
            return 1
        }
        checked += 1
    }
    println(str.concat("verified ", str.concat(str.from_i64(checked), " locked dependency(ies)")))
    0
}

fn pkg_git_cache_dir_ro(alias: str, url: str, target_ref: str) -> str {
    let key = str.concat(url, str.concat("@", target_ref))
    let h = str.slice(crypto.sha256_str(key), 0, 12)
    let pdir = fs.path_join(gmeta_cache_root_ro(), "pkgs")
    fs.path_join(pdir, str.concat(alias, str.concat("-", h)))
}

fn pkg_dep_dir_ro(pkg_root: str, alias: str, kind: str, spec: str, gref: str, locked: Dict) -> str with fs.Read {
    if str.eq(kind, "path") {
        if str.starts_with(spec, "/") { return str.concat(spec, "") }
        return fs.abs_path(fs.path_join(pkg_root, spec))
    }
    if str.eq(kind, "git") {
        let pinned_rev = locked.get(alias)
        if str.len(pinned_rev) > 0 {
            let d1 = pkg_git_cache_dir_ro(alias, spec, pinned_rev)
            if fs.is_dir(d1) { return d1 }
        }
        let d2 = pkg_git_cache_dir_ro(alias, spec, gref)
        if fs.is_dir(d2) { return d2 }
        return d2
    }
    ""
}

// Resolves `use <pkg>` or `use <pkg>.<submod>` using the nearest `package.grace` from `from_dir`.
// Returns full `.grace` path if resolved, else `""`.
pub fn pkg_resolve_module_path(use_path: str, from_dir: str) -> str with fs.Read {
    let pkg_root = pkg_find_root(from_dir)
    if str.len(pkg_root) == 0 { return "" }

    let dot = str.find(use_path, ".")
    var head: str = use_path
    var tail: str = ""
    if dot >= 0 {
        head = str.slice(use_path, 0, dot)
        tail = str.slice(use_path, dot + 1, str.len(use_path))
    }

    // 1. Check declared dependencies in `package.grace`
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_read_deps(pkg_root, mut aliases, mut kinds, mut specs, mut refs)

    let locked = pkg_lock_read(pkg_root)
    var i: i64 = 0
    while i < aliases.len() {
        if str.eq(aliases.get(i), head) {
            let kind = kinds.get(i)
            if str.eq(kind, "std") { return "" }
            let dep_dir = pkg_dep_dir_ro(pkg_root, head, kind, specs.get(i), refs.get(i), locked)
            if str.len(dep_dir) == 0 || !fs.is_dir(dep_dir) { return "" }
            if str.len(tail) == 0 {
                let dep_entry = pkg_read_entry(dep_dir)
                if str.len(dep_entry) > 0 {
                    let p0 = fs.path_join(dep_dir, dep_entry)
                    if fs.is_file(p0) { return p0 }
                }
                let p1 = fs.path_join(dep_dir, "src/lib.grace")
                if fs.is_file(p1) { return p1 }
                let p2 = fs.path_join(dep_dir, "lib.grace")
                if fs.is_file(p2) { return p2 }
                let p3 = fs.path_join(dep_dir, str.concat("src/", str.concat(head, ".grace")))
                if fs.is_file(p3) { return p3 }
                let p4 = fs.path_join(dep_dir, str.concat(head, ".grace"))
                if fs.is_file(p4) { return p4 }
                return ""
            }
            let rel_sl = str.replace_all(tail, ".", "/")
            let c1 = fs.path_join(dep_dir, str.concat("src/", str.concat(rel_sl, ".grace")))
            if fs.is_file(c1) { return c1 }
            let c2 = fs.path_join(dep_dir, str.concat("src/", fs.path_join(rel_sl, "mod.grace")))
            if fs.is_file(c2) { return c2 }
            let c3 = fs.path_join(dep_dir, str.concat(rel_sl, ".grace"))
            if fs.is_file(c3) { return c3 }
            let c4 = fs.path_join(dep_dir, fs.path_join(rel_sl, "mod.grace"))
            if fs.is_file(c4) { return c4 }
            return ""
        }
        i += 1
    }

    // 2. Fallback: project-root-relative modules (`<pkg_root>/src/<mod>.grace` or `<pkg_root>/<mod>.grace`)
    let rel = str.replace_all(use_path, ".", "/")
    let s1 = fs.path_join(pkg_root, str.concat("src/", str.concat(rel, ".grace")))
    if fs.is_file(s1) { return s1 }
    let s2 = fs.path_join(pkg_root, str.concat("src/", fs.path_join(rel, "mod.grace")))
    if fs.is_file(s2) { return s2 }
    let s3 = fs.path_join(pkg_root, str.concat(rel, ".grace"))
    if fs.is_file(s3) { return s3 }
    let s4 = fs.path_join(pkg_root, fs.path_join(rel, "mod.grace"))
    if fs.is_file(s4) { return s4 }
    ""
}

// ---------------------------------------------------------------------------
// Fetching Git Dependencies & Writing `grace.lock` / `package.grace`
// ---------------------------------------------------------------------------
fn pkg_fetch_git(alias: str, url: str, target_ref: str, locked_rev: str) -> str with fs.Read + fs.Write {
    let checkout_ref = if str.len(locked_rev) > 0 { locked_rev } else { target_ref }
    let cache_dir = pkg_git_cache_dir_ro(alias, url, checkout_ref)
    let pkgs_parent = fs.path_parent(cache_dir)
    let _ = fs.mkdir_all(pkgs_parent)

    if fs.is_dir(cache_dir) && str.len(checkout_ref) == 40 {
        var rv = StrVec.with_capacity(5)
        rv.push("git")
        rv.push("-C")
        rv.push(cache_dir)
        rv.push("rev-parse")
        rv.push("HEAD")
        if sys.exec_capture(rv) != 0 || !str.starts_with(str.trim(sys.last_stdout()), checkout_ref) {
            let _ = fs.remove_all(cache_dir)
        }
    }

    if !fs.is_dir(cache_dir) {
        var cl = StrVec.with_capacity(6)
        cl.push("git")
        cl.push("clone")
        cl.push("--quiet")
        cl.push(url)
        cl.push(cache_dir)
        let rc = sys.exec_capture(cl)
        if rc != 0 {
            io.eprintln(str.concat("error: git clone failed for `", str.concat(url, str.concat("`:\n", sys.last_stderr()))))
            return ""
        }
    }

    if str.len(checkout_ref) > 0 {
        var co = StrVec.with_capacity(6)
        co.push("git")
        co.push("-C")
        co.push(cache_dir)
        co.push("checkout")
        co.push("--quiet")
        co.push(checkout_ref)
        let rc = sys.exec_capture(co)
        if rc != 0 {
            // Try fetching tags/refs first in case cache pre-existed
            var ft = StrVec.with_capacity(5)
            ft.push("git")
            ft.push("-C")
            ft.push(cache_dir)
            ft.push("fetch")
            ft.push("--all")
            let _ = sys.exec_capture(ft)
            if sys.exec_capture(co) != 0 {
                io.eprintln(str.concat("error: git checkout `", str.concat(checkout_ref, str.concat("` failed for `", str.concat(alias, "`")))))
                return ""
            }
        }
    }

    var rp = StrVec.with_capacity(5)
    rp.push("git")
    rp.push("-C")
    rp.push(cache_dir)
    rp.push("rev-parse")
    rp.push("HEAD")
    if sys.exec_capture(rp) != 0 {
        return ""
    }
    let sha = str.trim(sys.last_stdout())
    // Also link/populate canonical commit-SHA cache dir if different
    if str.len(sha) > 0 && !str.eq(checkout_ref, sha) {
        let sha_dir = pkg_git_cache_dir_ro(alias, url, sha)
        if !fs.is_dir(sha_dir) {
            var cl2 = StrVec.with_capacity(6)
            cl2.push("git")
            cl2.push("clone")
            cl2.push("--quiet")
            cl2.push(cache_dir)
            cl2.push(sha_dir)
            if sys.exec_capture(cl2) == 0 {
                var co2 = StrVec.with_capacity(6)
                co2.push("git")
                co2.push("-C")
                co2.push(sha_dir)
                co2.push("checkout")
                co2.push("--quiet")
                co2.push(sha)
                let _ = sys.exec_capture(co2)
            }
        }
    }
    sha
}

fn pkg_write_lockfile(
    pkg_root: str,
    aliases: StrVec,
    kinds: StrVec,
    specs: StrVec,
    refs: StrVec,
    revs: StrVec,
    integrities: StrVec
) -> bool with fs.Write {
    var sb = StringBuilder.with_capacity(512)
    sb.push_str("# Grace lockfile v2 — auto-generated by `grace install` / `grace add`\n")
    var i: i64 = 0
    while i < aliases.len() {
        let k = kinds.get(i)
        if !str.eq(k, "std") {
            sb.push_str(aliases.get(i))
            sb.push_byte(9)
            sb.push_str(k)
            sb.push_byte(9)
            sb.push_str(specs.get(i))
            sb.push_byte(9)
            sb.push_str(refs.get(i))
            sb.push_byte(9)
            sb.push_str(revs.get(i))
            sb.push_byte(9)
            let dig = integrities.get(i)
            if str.len(dig) > 0 { sb.push_str(str.concat("sha256:", dig)) }
            sb.push_byte(10)
        }
        i += 1
    }
    fs.write_text(fs.path_join(pkg_root, "grace.lock"), sb.finish())
}

fn pkg_upsert_manifest_dep(pkg_root: str, alias: str, dep_line: str) -> bool with fs.Read + fs.Write {
    let mpath = fs.path_join(pkg_root, "package.grace")
    let raw = fs.read_text(mpath)
    let lines = raw.lines()
    let key_prefix = str.concat("\"", str.concat(alias, "\":"))
    var out = StringBuilder.with_capacity(str.len(raw) + 128)
    var in_deps = false
    var had_deps = false
    var replaced = false

    var i: i64 = 0
    while i < lines.len() {
        let ln = lines.get(i)
        let tr = ln.trim()
        if !in_deps && str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
            in_deps = true
            had_deps = true
            // Handle single-line `deps: {}`
            if str.find(tr, "}") > str.find(tr, "{") {
                out.push_str("    deps: {\n")
                out.push_str("        ")
                out.push_str(dep_line)
                out.push_str("\n    }\n")
                in_deps = false
                replaced = true
                i += 1
                continue
            }
            out.push_str(ln)
            out.push_byte(10)
            i += 1
            continue
        }
        if in_deps {
            if str.starts_with(tr, key_prefix) {
                out.push_str("        ")
                out.push_str(dep_line)
                out.push_byte(10)
                replaced = true
                i += 1
                continue
            }
            if str.starts_with(tr, "}") {
                if !replaced {
                    out.push_str("        ")
                    out.push_str(dep_line)
                    out.push_byte(10)
                    replaced = true
                }
                in_deps = false
            }
        }
        out.push_str(ln)
        out.push_byte(10)
        i += 1
    }

    if !had_deps {
        // Insert a `deps: { ... }` block before the final `}`
        let text = out.finish()
        let last_brace = str.rfind(text, "}")
        if last_brace >= 0 {
            var sb = StringBuilder.with_capacity(str.len(text) + 128)
            sb.push_str(str.slice(text, 0, last_brace))
            sb.push_str("    deps: {\n        ")
            sb.push_str(dep_line)
            sb.push_str("\n    }\n}\n")
            return fs.write_text(mpath, sb.finish())
        }
        return false
    }
    fs.write_text(mpath, out.finish())
}

fn pkg_remove_manifest_dep(pkg_root: str, alias: str) -> bool with fs.Read + fs.Write {
    let mpath = fs.path_join(pkg_root, "package.grace")
    let raw = fs.read_text(mpath)
    let lines = raw.lines()
    let key_prefix = str.concat("\"", str.concat(alias, "\":"))
    var out = StringBuilder.with_capacity(str.len(raw))
    var in_deps = false
    var removed = false

    for ln in lines {
        let tr = ln.trim()
        if !in_deps && str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
            in_deps = true
        } else if in_deps && str.starts_with(tr, "}") {
            in_deps = false
        } else if in_deps && str.starts_with(tr, key_prefix) {
            removed = true
            continue
        }
        out.push_str(ln)
        out.push_byte(10)
    }
    if removed {
        let _ = fs.write_text(mpath, out.finish())
    }
    removed
}

// ---------------------------------------------------------------------------
// Public CLI Handlers: `grace new`, `grace add`, `grace install`, `grace remove`, `grace pkg`
// ---------------------------------------------------------------------------
pub fn cmd_pkg_new(argc: i64) -> i64 with fs.Write {
    var name: str = ""
    var is_lib = false
    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--lib") { is_lib = true }
        else if !str.starts_with(a, "-") && str.len(name) == 0 { name = a }
        i += 1
    }
    if str.len(name) == 0 {
        io.eprintln("usage: grace new [--lib] <name>")
        return 1
    }
    let src_dir = fs.path_join(name, "src")
    if !fs.mkdir_all(src_dir) {
        io.eprintln(str.concat("error: cannot create directory ", src_dir))
        return 1
    }
    let pkg_name = pkg_sanitize_alias(name)
    let entry_file = if is_lib { "src/lib.grace" } else { "src/main.grace" }

    var manifest = StringBuilder.with_capacity(256)
    manifest.push_str("Package {\n")
    manifest.push_str("    name: \"")
    manifest.push_str(pkg_name)
    manifest.push_str("\"\n")
    manifest.push_str("    version: \"0.1.0\"\n")
    manifest.push_str("    entry: \"")
    manifest.push_str(entry_file)
    manifest.push_str("\"\n")
    manifest.push_str("    deps: {\n")
    manifest.push_str("        \"std\": Dep { source: .Std, caps: [] }\n")
    manifest.push_str("    }\n")
    manifest.push_str("}\n")
    let _ = fs.write_text(fs.path_join(name, "package.grace"), manifest.finish())

    if is_lib {
        let lib_src = str.concat("//! `", str.concat(pkg_name, "` library package.\n\n/// Returns `a + b`.\npub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n\ntest \"add works\" {\n    assert add(20, 22) == 42\n}\n"))
        let _ = fs.write_text(fs.path_join(src_dir, "lib.grace"), lib_src)
        println(str.concat("created Grace library package `", str.concat(name, "` (package.grace + src/lib.grace)")))
    } else {
        let main_src = "use std.str\n\nfn main() -> i64 {\n    println(\"Hello from Grace!\")\n    0\n}\n"
        let _ = fs.write_text(fs.path_join(src_dir, "main.grace"), main_src)
        println(str.concat("created Grace project `", str.concat(name, "` (package.grace + src/main.grace)")))
    }
    0
}

pub fn cmd_pkg_install(cwd: str) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(cwd)
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found in current or parent directories")
        return 1
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_read_deps(pkg_root, mut aliases, mut kinds, mut specs, mut refs)

    // Refuse to silently re-sign a lockfile when a locked dependency was tampered with.
    if fs.is_file(fs.path_join(pkg_root, "grace.lock")) {
        let rc = pkg_verify_lockfile(pkg_root)
        if rc != 0 { return rc }
    }

    let locked = pkg_lock_read(pkg_root)
    var revs = StrVec.with_capacity(aliases.len())
    var integrities = StrVec.with_capacity(aliases.len())
    var count: i64 = 0
    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        if str.eq(k, "std") {
            revs.push("")
            integrities.push("")
        } else if str.eq(k, "path") {
            let pdir = pkg_dep_dir_ro(pkg_root, al, k, sp, rf, locked)
            if !fs.is_dir(pdir) {
                io.eprintln(str.concat("error: path dependency `", str.concat(al, str.concat("` not found at `", str.concat(pdir, "`")))))
                return 1
            }
            revs.push("")
            integrities.push(pkg_dir_digest(pdir))
            count += 1
            println(str.concat("  path  ", str.concat(al, str.concat(" -> ", sp))))
        } else if str.eq(k, "git") {
            let pinned = locked.get(al)
            let sha = pkg_fetch_git(al, sp, rf, pinned)
            if str.len(sha) == 0 { return 1 }
            revs.push(sha)
            integrities.push(pkg_dir_digest(pkg_git_cache_dir_ro(al, sp, sha)))
            count += 1
            println(str.concat("  git   ", str.concat(al, str.concat(" @ ", str.slice(sha, 0, 10)))))
        } else {
            revs.push("")
            integrities.push("")
        }
        i += 1
    }
    if count > 0 {
        let _ = pkg_write_lockfile(pkg_root, aliases, kinds, specs, refs, revs, integrities)
    } else {
        let lpath = fs.path_join(pkg_root, "grace.lock")
        if fs.is_file(lpath) { let _ = fs.remove(lpath) }
    }
    println(str.concat("installed ", str.concat(str.from_i64(count), " package dependency(ies)")))
    0
}

pub fn cmd_pkg_add(argc: i64, start_idx: i64) -> i64 with fs.Read + fs.Write {
    var spec: str = ""
    var alias: str = ""
    var ref_kind: str = ""
    var ref_val: str = ""

    var i: i64 = start_idx
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--as") {
            if i + 1 < argc { i += 1; alias = sys.arg(i) }
        } else if str.eq(a, "--tag") {
            if i + 1 < argc { i += 1; ref_kind = "tag"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--branch") {
            if i + 1 < argc { i += 1; ref_kind = "branch"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--rev") {
            if i + 1 < argc { i += 1; ref_kind = "rev"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--path") {
            if i + 1 < argc { i += 1; spec = sys.arg(i) }
        } else if !str.starts_with(a, "-") && str.len(spec) == 0 {
            spec = a
        }
        i += 1
    }
    if str.len(spec) == 0 {
        io.eprintln("usage: grace add <path|github:owner/repo|git-url> [--as alias] [--tag v1.0 | --branch main | --rev sha]")
        return 1
    }

    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found (run `grace new <name>` first)")
        return 1
    }
    if str.len(alias) == 0 {
        alias = pkg_sanitize_alias(spec)
    }

    var dep_line: str = ""
    let is_github = str.starts_with(spec, "github:")
    let is_git_url = str.starts_with(spec, "https://") || str.starts_with(spec, "http://") ||
        str.starts_with(spec, "git@") || str.starts_with(spec, "file://") || str.ends_with(spec, ".git")

    if is_github {
        let repo = str.slice(spec, 7, str.len(spec))
        var sb = StringBuilder.with_capacity(96)
        sb.push_str("\""); sb.push_str(alias); sb.push_str("\": Dep { github: \""); sb.push_str(repo); sb.push_str("\"")
        if str.len(ref_kind) > 0 {
            sb.push_str(", "); sb.push_str(ref_kind); sb.push_str(": \""); sb.push_str(ref_val); sb.push_str("\"")
        }
        sb.push_str(" }")
        dep_line = sb.finish()
    } else if is_git_url {
        var sb = StringBuilder.with_capacity(96)
        sb.push_str("\""); sb.push_str(alias); sb.push_str("\": Dep { git: \""); sb.push_str(spec); sb.push_str("\"")
        if str.len(ref_kind) > 0 {
            sb.push_str(", "); sb.push_str(ref_kind); sb.push_str(": \""); sb.push_str(ref_val); sb.push_str("\"")
        }
        sb.push_str(" }")
        dep_line = sb.finish()
    } else {
        let abs_p = if str.starts_with(spec, "/") { spec } else { fs.abs_path(fs.path_join(pkg_root, spec)) }
        if !fs.is_dir(abs_p) {
            io.eprintln(str.concat("error: local package path not found: `", str.concat(abs_p, "`")))
            return 1
        }
        dep_line = str.concat("\"", str.concat(alias, str.concat("\": Dep { path: \"", str.concat(spec, "\" }"))))
    }

    if !pkg_upsert_manifest_dep(pkg_root, alias, dep_line) {
        io.eprintln("error: failed to update `package.grace`")
        return 1
    }
    println(str.concat("added dependency `", str.concat(alias, "` to package.grace")))
    cmd_pkg_install(pkg_root)
}

pub fn cmd_pkg_remove(alias: str) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    if !pkg_remove_manifest_dep(pkg_root, alias) {
        io.eprintln(str.concat("error: dependency `", str.concat(alias, "` not found in package.grace")))
        return 1
    }
    println(str.concat("removed dependency `", str.concat(alias, "` from package.grace")))
    cmd_pkg_install(pkg_root)
}

pub fn cmd_pkg_list() -> i64 with fs.Read {
    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_read_deps(pkg_root, mut aliases, mut kinds, mut specs, mut refs)
    let locked = pkg_lock_read(pkg_root)

    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        if str.eq(k, "std") {
            println(str.concat(al, "  [std]  embedded"))
        } else if str.eq(k, "path") {
            println(str.concat(al, str.concat("  [path]  ", sp)))
        } else if str.eq(k, "git") {
            let rev = locked.get(al)
            var line = str.concat(al, str.concat("  [git]  ", sp))
            if str.len(rf) > 0 { line = str.concat(line, str.concat(" (", str.concat(rf, ")"))) }
            if str.len(rev) > 0 { line = str.concat(line, str.concat(" @ ", str.slice(rev, 0, 10))) }
            println(line)
        }
        i += 1
    }
    0
}

pub fn cmd_pkg(argc: i64) -> i64 with fs.Read + fs.Write {
    if argc < 3 {
        io.eprintln("usage: grace pkg <add|install|remove|list|verify> ...")
        return 1
    }
    let sub = sys.arg(2)
    if str.eq(sub, "add") { return cmd_pkg_add(argc, 3) }
    if str.eq(sub, "install") {
        let dir = if argc >= 4 { sys.arg(3) } else { sys.cwd() }
        return cmd_pkg_install(dir)
    }
    if str.eq(sub, "remove") || str.eq(sub, "rm") {
        if argc < 4 { io.eprintln("usage: grace pkg remove <alias>"); return 1 }
        return cmd_pkg_remove(sys.arg(3))
    }
    if str.eq(sub, "list") || str.eq(sub, "ls") { return cmd_pkg_list() }
    if str.eq(sub, "verify") {
        let dir = if argc >= 4 { sys.arg(3) } else { sys.cwd() }
        let pkg_root = pkg_find_root(dir)
        if str.len(pkg_root) == 0 {
            io.eprintln("error: no `package.grace` found in current or parent directories")
            return 1
        }
        return pkg_verify_lockfile(pkg_root)
    }
    io.eprintln(str.concat("error: unknown pkg subcommand `", str.concat(sub, "`")))
    1
}
