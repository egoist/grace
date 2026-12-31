//! OS process sandboxing (`std.sandbox`): Linux Landlock (ABI v1–v5) and macOS Seatbelt.
//!
//! Designed for self-confining helper subprocesses: call `confine_and_exec` in a
//! dedicated child process (e.g. `<self_exe> __sandbox ... -- cmd...`) so restrictions
//! are inherited by the executed command and all descendants without confining the parent.

use std.str
use std.fs
use std.sys

/// Returns the Linux kernel Landlock ABI version (`1..5+`), or `0` if unavailable / non-Linux.
pub fn landlock_abi() -> i64 {
    __rt.sandbox_landlock_abi()
}

/// Returns `true` if an OS process sandbox is available on this host
/// (Landlock on Linux, `/usr/bin/sandbox-exec` on macOS).
pub fn available() -> bool with fs.Read {
    let os = sys.os()
    if str.eq(os, "linux") { return landlock_abi() >= 1 }
    if str.eq(os, "macos") { return fs.is_executable("/usr/bin/sandbox-exec") }
    false
}

/// Returns a human-readable one-line description of the host sandbox capability.
pub fn describe() -> str with fs.Read {
    let os = sys.os()
    if str.eq(os, "linux") {
        let abi = landlock_abi()
        if abi <= 0 { return "none (Landlock unavailable)" }
        let caps = if abi >= 4 { " (fs + net)" } else { " (fs only)" }
        return str.concat("Landlock ABI v", str.concat(str.from_i64(abi), caps))
    }
    if str.eq(os, "macos") {
        if fs.is_executable("/usr/bin/sandbox-exec") { return "Seatbelt (sandbox-exec)" }
        return "none"
    }
    "none (unsupported OS)"
}

/// Applies Linux Landlock filesystem write restrictions (allowing writes only under
/// `write_roots`, `/dev`, and `/dev/shm`) and optional TCP network denial (ABI >= 4).
/// Returns `""` on success, or an error description on failure.
pub fn apply_landlock(write_roots: StrVec, allow_net: bool) -> str {
    __rt.sandbox_landlock_apply(write_roots, if allow_net { 1 } else { 0 })
}

/// Builds a macOS Seatbelt SBPL profile allowing reads everywhere, restricting writes
/// to `write_roots` + `/dev/null` + `/dev/tty*` + `/dev/fd/*`, and optionally denying network.
pub fn build_seatbelt_profile(write_roots: StrVec, allow_net: bool) -> str {
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("(version 1)\n(allow default)\n(deny file-write*)\n(allow file-write*\n")
    var i: i64 = 0
    while i < write_roots.len() {
        sb.push_str("  (subpath \"")
        sb.push_str(write_roots.get(i))
        sb.push_str("\")\n")
        i += 1
    }
    sb.push_str("  (literal \"/dev/null\") (regex #\"^/dev/tty\") (regex #\"^/dev/fd/\"))\n")
    if !allow_net {
        sb.push_str("(deny network-outbound (remote ip))\n")
    }
    sb.finish()
}

/// Confines the current process with the platform OS sandbox (after calling `setsid()`),
/// then replaces this process image with `argv` via `exec_replace`.
/// Returns an error message only if sandboxing (when `require_sandbox` is `true`) or exec fails.
pub fn confine_and_exec(
    write_roots: StrVec,
    allow_net: bool,
    require_sandbox: bool,
    argv: StrVec,
) -> str with fs.Read {
    if argv.len() == 0 { return "sandbox: missing command" }
    let _ = sys.setsid()
    let os = sys.os()
    if str.eq(os, "linux") {
        let abi = landlock_abi()
        if abi <= 0 {
            if require_sandbox { return "Landlock is unavailable and sandbox is required" }
        } else {
            let err = apply_landlock(write_roots, allow_net)
            if str.len(err) > 0 && require_sandbox { return err }
        }
        let rc = sys.exec_replace(argv)
        return str.concat("exec failed (", str.concat(str.from_i64(rc), ")"))
    }
    if str.eq(os, "macos") {
        if !fs.is_executable("/usr/bin/sandbox-exec") {
            if require_sandbox { return "sandbox-exec not found and sandbox is required" }
            let rc = sys.exec_replace(argv)
            return str.concat("exec failed (", str.concat(str.from_i64(rc), ")"))
        }
        let profile = build_seatbelt_profile(write_roots, allow_net)
        var wrapped = StrVec.with_capacity(argv.len() + 3)
        wrapped.push("/usr/bin/sandbox-exec")
        wrapped.push("-p")
        wrapped.push(profile)
        var i: i64 = 0
        while i < argv.len() { wrapped.push(argv.get(i)); i += 1 }
        let rc = sys.exec_replace(wrapped)
        return str.concat("sandbox-exec failed (", str.concat(str.from_i64(rc), ")"))
    }
    if require_sandbox { return "no OS sandbox on this platform and sandbox is required" }
    let rc = sys.exec_replace(argv)
    str.concat("exec failed (", str.concat(str.from_i64(rc), ")"))
}
