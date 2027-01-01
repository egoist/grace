//! Grace 100% Pure-Grace CLI Argument Parser & ANSI Terminal Styling (`std.cli_pure`).
//!
//! Zero C CLI/ANSI runtime (`__rt.cli_*`, `__rt.ansi_*`) — 100% pure Grace:
//! - Declarative `PureCli` flag, option, repeatable-option (`get_list`), typed getter
//!   (`get_i64`, `get_f64`), positional, and subcommand parser with `--` terminator,
//!   clustered short flags (`-vj`), inline option values (`--port=9090`, `-p9090`),
//!   auto `-h`/`--help` and `-V`/`--version` detection, formatted `help_text()`,
//!   `parse()` wired directly to `std.sys.argc`/`std.sys.arg`, and RAII `__drop`
//! - Full ANSI SGR styling (`style`, `bold`, `dim`, `red`, `green`, `yellow`, `blue`,
//!   `magenta`, `cyan`, `gray`), 24-bit truecolor (`rgb(r, g, b, s)`), and ECMA-48
//!   CSI/OSC `strip_ansi`
//! - Pure-Grace environment-aware terminal helpers (`is_tty`, `term_width`,
//!   `color_enabled` honoring `NO_COLOR`/`FORCE_COLOR`/`CLICOLOR`/`TERM`/`COLUMNS`)
//!   and interactive `prompt` / `confirm` via `std.io` + `std.sys.read_stdin_line`
//!
//! NOTE (staging name): `PureCli` avoids colliding with the active compiler's legacy
//! `LK_CLI` hook while staged in `std/cli_pure.grace`. On cutover to `std/cli.grace`,
//! rename `PureCli` -> `Cli`.

use std.str
use std.bits
use std.sys
use std.io

// ===========================================================================
// 1. Packed Slab String Helpers
// ===========================================================================

const CLI_LEN_MASK: i64 = 0x0FFFFFFF

@inline
fn cli_pack(off: i64, slen: i64) -> i64 {
    (off << 28) | (slen & CLI_LEN_MASK)
}

@inline
fn cli_off(w: i64) -> i64 {
    bits.lshr(w, 28)
}

@inline
fn cli_len(w: i64) -> i64 {
    w & CLI_LEN_MASK
}

fn cli_slab_push(mut slab: Bytes, s: str) -> i64 {
    let n = str.len(s)
    if n <= 0 { return 0 }
    let off = slab.len()
    slab.push_str(s)
    cli_pack(off, n)
}

fn cli_slab_push_slice(mut slab: Bytes, s: str, start: i64, end: i64) -> i64 {
    let slen = str.len(s)
    var i: i64 = if start < 0 { 0 } else { start }
    let lim = if end > slen { slen } else { end }
    if lim <= i { return 0 }
    let off = slab.len()
    while i < lim {
        slab.push(s[i])
        i += 1
    }
    cli_pack(off, slab.len() - off)
}

fn cli_slab_str(slab: Bytes, w: i64) -> str {
    let n = cli_len(w)
    if n <= 0 { return str.concat("", "") }
    slab.slice_str(cli_off(w), n)
}

fn cli_slab_eq_str(slab: Bytes, w: i64, s: str) -> bool {
    let n = cli_len(w)
    if n != str.len(s) { return false }
    if n == 0 { return true }
    slab.slice_eq_str(cli_off(w), n, s)
}

fn cli_slab_eq_seg(slab: Bytes, w: i64, s: str, start: i64, slen: i64) -> bool {
    let n = cli_len(w)
    if n != slen { return false }
    let off = cli_off(w)
    var i: i64 = 0
    while i < n {
        if slab[off + i] != s[start + i] { return false }
        i += 1
    }
    true
}

fn cli_str_eq_seg(s: str, start: i64, slen: i64, lit: str) -> bool {
    if slen != str.len(lit) { return false }
    var i: i64 = 0
    while i < slen {
        if s[start + i] != lit[i] { return false }
        i += 1
    }
    true
}

fn cli_utf8_next(s: str, k: i64, alen: i64) -> i64 {
    if k >= alen { return alen }
    let b0 = s[k]
    var width: i64 = 1
    if b0 >= 0xC2 && b0 <= 0xDF {
        width = 2
    } else if b0 >= 0xE0 && b0 <= 0xEF {
        width = 3
    } else if b0 >= 0xF0 && b0 <= 0xF4 {
        width = 4
    }
    var lim = k + width
    if lim > alen { lim = alen }
    var nk = k + 1
    while nk < lim && (s[nk] & 0xC0) == 0x80 {
        nk += 1
    }
    nk
}

// ===========================================================================
// 2. Declarative CLI Argument, Flag, Option & Subcommand Parser (`PureCli`)
// ===========================================================================

/// Declarative CLI argument, flag, option, repeatable-option, and subcommand parser
/// (RAII-freed at scope exit). Staging name `PureCli` -> cutover name `Cli`.
pub struct PureCli {
    slab: Bytes,
    dyn_slab: Bytes,
    app_name: i64,
    app_ver: i64,
    app_desc: i64,
    // Spec definitions & parse state (parallel Vecs)
    sp_long: Vec,
    sp_short: Vec,
    sp_takes_val: Vec,
    sp_def: Vec,
    sp_help: Vec,
    sp_is_set: Vec,
    sp_val: Vec,        // -1 = unset (use sp_def in slab); >= 0 = packed (off, len) in dyn_slab
    sp_vhead: Vec,      // head in repeatable value list (-1 if none)
    sp_vtail: Vec,      // tail in repeatable value list (-1 if none)
    // Repeatable value linked-list pool (cleared on each parse)
    vl_str: Vec,
    vl_next: Vec,
    // Positionals (cleared on each parse)
    pos_str: Vec,
    error_str: Vec,
    strict_mode: bool,
    wants_help_flag: i64,
    wants_ver_flag: i64,
}

fn cli_add_spec(mut c: PureCli, long_name: str, short_name: str, takes_val: i64, def_val: str, help: str) {
    if str.len(long_name) == 0 { return }
    var sl = c.slab
    let lw = cli_slab_push(mut sl, long_name)
    let sh: i64 = if str.len(short_name) > 0 { short_name[0] } else { 0 }
    let dw = cli_slab_push(mut sl, def_val)
    let hw = cli_slab_push(mut sl, help)
    var spl = c.sp_long
    spl.push(lw)
    var sps = c.sp_short
    sps.push(sh)
    var spt = c.sp_takes_val
    spt.push(takes_val)
    var spd = c.sp_def
    spd.push(dw)
    var sph = c.sp_help
    sph.push(hw)
    var spi = c.sp_is_set
    spi.push(0)
    var spv = c.sp_val
    spv.push(-1)
    var vh = c.sp_vhead
    vh.push(-1)
    var vt = c.sp_vtail
    vt.push(-1)
}

fn cli_find_long(c: PureCli, name: str) -> i64 {
    let n = c.sp_long.len()
    var i: i64 = 0
    while i < n {
        if cli_slab_eq_str(c.slab, c.sp_long[i], name) { return i }
        i += 1
    }
    -1
}

fn cli_find_long_seg(c: PureCli, s: str, start: i64, slen: i64) -> i64 {
    let n = c.sp_long.len()
    var i: i64 = 0
    while i < n {
        if cli_slab_eq_seg(c.slab, c.sp_long[i], s, start, slen) { return i }
        i += 1
    }
    -1
}

fn cli_find_short(c: PureCli, ch: i64) -> i64 {
    if ch == 0 { return -1 }
    let n = c.sp_short.len()
    var i: i64 = 0
    while i < n {
        if c.sp_short[i] == ch { return i }
        i += 1
    }
    -1
}

fn cli_record_val(mut c: PureCli, sp: i64, vw: i64) {
    var spv = c.sp_val
    spv[sp] = vw
    var vls = c.vl_str
    let vidx = vls.len()
    vls.push(vw)
    var vln = c.vl_next
    vln.push(-1)
    var vh = c.sp_vhead
    var vt = c.sp_vtail
    let tail = vt[sp]
    if tail < 0 {
        vh[sp] = vidx
        vt[sp] = vidx
    } else {
        vln[tail] = vidx
        vt[sp] = vidx
    }
}

fn cli_record_error(mut c: PureCli, message: str) {
    var slab = c.dyn_slab
    let entry = cli_slab_push(mut slab, message)
    var errors = c.error_str
    errors.push(entry)
}

fn cli_record_error_seg(mut c: PureCli, prefix: str, s: str, start: i64, end: i64) {
    var slab = c.dyn_slab
    let off = slab.len()
    slab.push_str(prefix)
    let slen = str.len(s)
    var i: i64 = if start < 0 { 0 } else { start }
    let lim = if end > slen { slen } else { end }
    while i < lim {
        slab.push(s[i])
        i += 1
    }
    let entry = cli_pack(off, slab.len() - off)
    var errors = c.error_str
    errors.push(entry)
}

fn cli_reset_parsed(mut c: PureCli) {
    var dsl = c.dyn_slab
    dsl.clear()
    var p = c.pos_str
    p.clear()
    var errors = c.error_str
    errors.clear()
    var vls = c.vl_str
    vls.clear()
    var vln = c.vl_next
    vln.clear()
    c.wants_help_flag = 0
    c.wants_ver_flag = 0
    let n = c.sp_long.len()
    var spi = c.sp_is_set
    var spv = c.sp_val
    var vh = c.sp_vhead
    var vt = c.sp_vtail
    var i: i64 = 0
    while i < n {
        spi[i] = 0
        spv[i] = -1
        vh[i] = -1
        vt[i] = -1
        i += 1
    }
}

fn cli_append_version(c: PureCli, mut sb: StringBuilder) {
    let nlen = cli_len(c.app_name)
    let vlen = cli_len(c.app_ver)
    if nlen > 0 { sb.push_bytes_slice(c.slab, cli_off(c.app_name), nlen) }
    if nlen > 0 && vlen > 0 { sb.push_byte(32) }
    if vlen > 0 { sb.push_bytes_slice(c.slab, cli_off(c.app_ver), vlen) }
}

impl PureCli {
    /// Creates a new CLI parser with application `name`, `version`, and `desc`.
    pub fn new(name: str, version: str, desc: str) -> PureCli {
        var c = PureCli {
            slab: Bytes.with_capacity(256),
            dyn_slab: Bytes.with_capacity(128),
            app_name: 0,
            app_ver: 0,
            app_desc: 0,
            sp_long: Vec.with_capacity(16),
            sp_short: Vec.with_capacity(16),
            sp_takes_val: Vec.with_capacity(16),
            sp_def: Vec.with_capacity(16),
            sp_help: Vec.with_capacity(16),
            sp_is_set: Vec.with_capacity(16),
            sp_val: Vec.with_capacity(16),
            sp_vhead: Vec.with_capacity(16),
            sp_vtail: Vec.with_capacity(16),
            vl_str: Vec.new(),
            vl_next: Vec.new(),
            pos_str: Vec.with_capacity(8),
            error_str: Vec.new(),
            strict_mode: false,
            wants_help_flag: 0,
            wants_ver_flag: 0,
        }
        var sl = c.slab
        c.app_name = cli_slab_push(mut sl, name)
        c.app_ver  = cli_slab_push(mut sl, version)
        c.app_desc = cli_slab_push(mut sl, desc)
        c
    }

    pub fn __drop(mut self) {
        __rt.bytes_free(self.slab)
        __rt.bytes_free(self.dyn_slab)
        __rt.vec_free(self.sp_long)
        __rt.vec_free(self.sp_short)
        __rt.vec_free(self.sp_takes_val)
        __rt.vec_free(self.sp_def)
        __rt.vec_free(self.sp_help)
        __rt.vec_free(self.sp_is_set)
        __rt.vec_free(self.sp_val)
        __rt.vec_free(self.sp_vhead)
        __rt.vec_free(self.sp_vtail)
        __rt.vec_free(self.vl_str)
        __rt.vec_free(self.vl_next)
        __rt.vec_free(self.pos_str)
        __rt.vec_free(self.error_str)
    }

    /// Returns the application name.
    pub fn name(self) -> str {
        cli_slab_str(self.slab, self.app_name)
    }

    /// Returns the version string.
    pub fn version(self) -> str {
        cli_slab_str(self.slab, self.app_ver)
    }

    /// Returns the application description.
    pub fn description(self) -> str {
        cli_slab_str(self.slab, self.app_desc)
    }

    /// Returns the application name and version, separated by a space only when both are non-empty, without a trailing newline.
    pub fn version_text(self) -> str {
        var sb = StringBuilder.with_capacity(cli_len(self.app_name) + cli_len(self.app_ver) + 1)
        cli_append_version(self, mut sb)
        sb.finish()
    }

    /// Registers a boolean flag (`--long_name`, optional `-short_name`).
    pub fn flag(mut self, long_name: str, short_name: str, help: str) {
        cli_add_spec(mut self, long_name, short_name, 0, "", help)
    }

    /// Registers a value-taking option (`--long_name <VAL>`) with `default_val`.
    /// Options can be passed multiple times and inspected via `get_list`.
    pub fn opt(mut self, long_name: str, short_name: str, default_val: str, help: str) {
        cli_add_spec(mut self, long_name, short_name, 1, default_val, help)
    }

    /// Enables strict argument validation for subsequent parses. Off by default.
    pub fn strict(mut self, enabled: bool) {
        self.strict_mode = enabled
    }

    /// Returns newline-separated diagnostics from the last parse, or `""` on success.
    pub fn errors(self) -> str {
        if self.error_str.len() == 0 { return str.concat("", "") }
        var sb = StringBuilder.with_capacity(64)
        var i: i64 = 0
        while i < self.error_str.len() {
            if i > 0 { sb.push_byte(10) }
            let entry = self.error_str[i]
            sb.push_bytes_slice(self.dyn_slab, cli_off(entry), cli_len(entry))
            i += 1
        }
        sb.finish()
    }

    /// Returns the number of diagnostics from the last parse.
    pub fn error_count(self) -> i64 {
        self.error_str.len()
    }

    /// Returns the diagnostic at zero-based index `idx`, or `""` if out of range.
    pub fn error(self, idx: i64) -> str {
        if idx < 0 || idx >= self.error_str.len() { return str.concat("", "") }
        cli_slab_str(self.dyn_slab, self.error_str[idx])
    }

    /// Parses process command-line arguments from `std.sys.argc()` / `std.sys.arg(...)`.
    pub fn parse(mut self) -> bool {
        let argc = sys.argc()
        var args = StrVec.with_capacity(if argc > 1 { argc - 1 } else { 1 })
        var i: i64 = 1
        while i < argc {
            args.push(sys.arg(i))
            i += 1
        }
        self.parse_args(args)
    }

    /// Parses an explicit `StrVec` of arguments (excluding program name).
    pub fn parse_args(mut self, args: StrVec) -> bool {
        cli_reset_parsed(mut self)
        let argc = args.len()
        var end_flags = false
        var i: i64 = 0
        while i < argc {
            let arg = args.get(i)
            let alen = str.len(arg)
            if end_flags {
                var dsl = self.dyn_slab
                let pw = cli_slab_push(mut dsl, arg)
                var pos = self.pos_str
                pos.push(pw)
                i += 1
                continue
            }
            if str.eq(arg, "--") {
                end_flags = true
                i += 1
                continue
            }
            if !self.strict_mode && (str.eq(arg, "-h") || str.eq(arg, "--help")) {
                self.wants_help_flag = 1
                i += 1
                continue
            }
            if !self.strict_mode && (str.eq(arg, "-V") || str.eq(arg, "--version")) {
                self.wants_ver_flag = 1
                i += 1
                continue
            }
            // Long option / flag: `--name` or `--name=val`
            if alen >= 2 && arg[0] == 45 && arg[1] == 45 {
                var eq_pos: i64 = -1
                var j: i64 = 2
                while j < alen {
                    if arg[j] == 61 { // '='
                        eq_pos = j
                        break
                    }
                    j += 1
                }
                let nlen = if eq_pos >= 0 { eq_pos - 2 } else { alen - 2 }
                let sp = cli_find_long_seg(self, arg, 2, nlen)
                if sp >= 0 {
                    var spi = self.sp_is_set
                    spi[sp] = 1
                    if self.sp_takes_val[sp] != 0 {
                        if eq_pos >= 0 {
                            var dsl = self.dyn_slab
                            let vw = cli_slab_push_slice(mut dsl, arg, eq_pos + 1, alen)
                            cli_record_val(mut self, sp, vw)
                        } else if i + 1 < argc {
                            i += 1
                            let next_arg = args.get(i)
                            var dsl = self.dyn_slab
                            let vw = cli_slab_push(mut dsl, next_arg)
                            cli_record_val(mut self, sp, vw)
                        } else if self.strict_mode {
                            cli_record_error_seg(mut self, "missing value for ", arg, 0, alen)
                        }
                    } else if self.strict_mode && eq_pos >= 0 {
                        cli_record_error_seg(mut self, "flag takes no value: ", arg, 0, eq_pos)
                    }
                } else if self.strict_mode {
                    if cli_str_eq_seg(arg, 2, nlen, "help") {
                        if eq_pos < 0 {
                            self.wants_help_flag = 1
                        } else {
                            cli_record_error_seg(mut self, "flag takes no value: ", arg, 0, eq_pos)
                        }
                    } else if cli_str_eq_seg(arg, 2, nlen, "version") {
                        if eq_pos < 0 {
                            self.wants_ver_flag = 1
                        } else {
                            cli_record_error_seg(mut self, "flag takes no value: ", arg, 0, eq_pos)
                        }
                    } else if nlen == 0 {
                        cli_record_error(mut self, "missing option name before '='")
                    } else {
                        cli_record_error_seg(mut self, "unknown option: ", arg, 0, 2 + nlen)
                    }
                }
                i += 1
                continue
            }
            // Short flag / option cluster: `-v`, `-vj`, `-p9090`, `-H 0.0.0.0`
            if alen >= 2 && arg[0] == 45 {
                var k: i64 = 1
                while k < alen {
                    let ch = arg[k]
                    if ch >= 128 {
                        let nk = cli_utf8_next(arg, k, alen)
                        if self.strict_mode {
                            cli_record_error_seg(mut self, "unknown option: -", arg, k, nk)
                        }
                        k = nk
                        continue
                    }
                    let sp = cli_find_short(self, ch)
                    if sp >= 0 {
                        var spi = self.sp_is_set
                        spi[sp] = 1
                        if self.sp_takes_val[sp] != 0 {
                            if k + 1 < alen {
                                var dsl = self.dyn_slab
                                let vw = cli_slab_push_slice(mut dsl, arg, k + 1, alen)
                                cli_record_val(mut self, sp, vw)
                            } else if i + 1 < argc {
                                i += 1
                                let next_arg = args.get(i)
                                var dsl = self.dyn_slab
                                let vw = cli_slab_push(mut dsl, next_arg)
                                cli_record_val(mut self, sp, vw)
                            } else if self.strict_mode {
                                cli_record_error_seg(mut self, "missing value for -", arg, k, k + 1)
                            }
                            break
                        }
                    } else if self.strict_mode {
                        if ch == 104 { // h
                            self.wants_help_flag = 1
                        } else if ch == 86 { // V
                            self.wants_ver_flag = 1
                        } else {
                            cli_record_error_seg(mut self, "unknown option: -", arg, k, k + 1)
                        }
                    }
                    k += 1
                }
                i += 1
                continue
            }
            // Positional argument (including bare `-`)
            var dsl = self.dyn_slab
            let pw = cli_slab_push(mut dsl, arg)
            var pos = self.pos_str
            pos.push(pw)
            i += 1
        }
        self.error_str.len() == 0
    }

    /// Returns `true` if flag or option `name` was supplied on the command line.
    pub fn has(self, name: str) -> bool {
        let sp = cli_find_long(self, name)
        if sp < 0 { return false }
        self.sp_is_set[sp] != 0
    }

    /// Returns the string value of option `name` (latest supplied value, or default).
    pub fn get(self, name: str) -> str {
        let sp = cli_find_long(self, name)
        if sp < 0 { return str.concat("", "") }
        let vw = self.sp_val[sp]
        if vw >= 0 {
            return cli_slab_str(self.dyn_slab, vw)
        }
        cli_slab_str(self.slab, self.sp_def[sp])
    }

    /// Parses option `name` as `i64`, falling back to `default_val`.
    pub fn get_i64(self, name: str, default_val: i64) -> i64 {
        let sp = cli_find_long(self, name)
        if sp < 0 { return default_val }
        let val = self.get(name)
        if str.len(val) == 0 { return default_val }
        str.parse_i64_or(val, default_val)
    }

    /// Parses option `name` as `f64`, falling back to `default_val`.
    pub fn get_f64(self, name: str, default_val: f64) -> f64 {
        let sp = cli_find_long(self, name)
        if sp < 0 { return default_val }
        let val = self.get(name)
        if str.len(val) == 0 { return default_val }
        str.parse_f64_or(val, default_val)
    }

    /// Returns all supplied values for repeatable option `name` in order of appearance.
    pub fn get_list(self, name: str) -> StrVec {
        var out = StrVec.new()
        let sp = cli_find_long(self, name)
        if sp < 0 { return out }
        var cur = self.sp_vhead[sp]
        while cur >= 0 {
            out.push(cli_slab_str(self.dyn_slab, self.vl_str[cur]))
            cur = self.vl_next[cur]
        }
        out
    }

    /// Returns the number of positional arguments parsed.
    pub fn pos_count(self) -> i64 {
        self.pos_str.len()
    }

    /// Returns positional argument at 0-based `idx`, or `""`.
    pub fn pos(self, idx: i64) -> str {
        if idx < 0 || idx >= self.pos_str.len() { return str.concat("", "") }
        cli_slab_str(self.dyn_slab, self.pos_str[idx])
    }

    /// Returns the first positional argument (subcommand), or `""`.
    pub fn subcommand(self) -> str {
        self.pos(0)
    }

    /// Returns `true` if `-h` or `--help` was passed.
    pub fn wants_help(self) -> bool {
        self.wants_help_flag != 0
    }

    /// Returns `true` if `-V` or `--version` was passed.
    pub fn wants_version(self) -> bool {
        self.wants_ver_flag != 0
    }

    /// Renders formatted usage & option help text.
    pub fn help_text(self) -> str {
        var sb = StringBuilder.with_capacity(512)
        cli_append_version(self, mut sb)
        sb.push_byte(10)
        if cli_len(self.app_desc) > 0 {
            sb.push_bytes_slice(self.slab, cli_off(self.app_desc), cli_len(self.app_desc))
            sb.push_byte(10)
        }
        sb.push_str("\nUSAGE:\n  ")
        sb.push_bytes_slice(self.slab, cli_off(self.app_name), cli_len(self.app_name))
        sb.push_str(" [OPTIONS] [ARGS...]\n\nOPTIONS:\n")
        let n = self.sp_long.len()
        var i: i64 = 0
        while i < n {
            sb.push_str("  ")
            let sh = self.sp_short[i]
            if sh != 0 {
                sb.push_byte(45) // '-'
                sb.push_byte(sh)
                sb.push_str(", ")
            } else {
                sb.push_str("    ")
            }
            sb.push_str("--")
            let lw = self.sp_long[i]
            sb.push_bytes_slice(self.slab, cli_off(lw), cli_len(lw))
            let takes = self.sp_takes_val[i] != 0
            if takes { sb.push_str(" <VAL>") }
            sb.push_str("    ")
            let hw = self.sp_help[i]
            sb.push_bytes_slice(self.slab, cli_off(hw), cli_len(hw))
            let dw = self.sp_def[i]
            if takes && cli_len(dw) > 0 {
                sb.push_str(" [default: ")
                sb.push_bytes_slice(self.slab, cli_off(dw), cli_len(dw))
                sb.push_byte(93) // ']'
            }
            sb.push_byte(10)
            i += 1
        }
        sb.push_str("  -h, --help      Print help information\n")
        sb.push_str("  -V, --version   Print version information\n")
        sb.finish()
    }
}

// ===========================================================================
// 3. Environment-Aware Terminal Capabilities & Interactive Prompts
// ===========================================================================

/// Estimates terminal capabilities from environment variables only.
/// For actual descriptor checks, use `std.term.is_tty_fd(fd)`.
pub fn is_tty() -> bool {
    let term = sys.env("TERM")
    if str.len(term) > 0 && !str.eq(term, "dumb") {
        return true
    }
    if str.len(sys.env("WT_SESSION")) > 0 || str.len(sys.env("ANSICON")) > 0 ||
        str.eq(sys.env("ConEmuANSI"), "ON")
    {
        return true
    }
    false
}

/// Returns terminal column width from `COLUMNS` env var, defaulting to `80`.
pub fn term_width() -> i64 {
    let cols = sys.env("COLUMNS")
    if str.len(cols) > 0 {
        let w = str.parse_i64_or(str.trim(cols), 0)
        if w > 0 { return w }
    }
    80
}

/// Returns `true` if ANSI colors should be emitted (honors `NO_COLOR`,
/// `FORCE_COLOR`, `CLICOLOR_FORCE`, `CLICOLOR`, and `TERM`).
pub fn color_enabled() -> bool {
    if sys.has_env("NO_COLOR") {
        let nc = sys.env("NO_COLOR")
        if str.len(nc) > 0 { return false }
    }
    if sys.has_env("FORCE_COLOR") {
        let fc = sys.env("FORCE_COLOR")
        if str.len(fc) > 0 && !str.eq(fc, "0") { return true }
    }
    if sys.has_env("CLICOLOR_FORCE") {
        let cf = sys.env("CLICOLOR_FORCE")
        if str.len(cf) > 0 && !str.eq(cf, "0") { return true }
    }
    if sys.has_env("CLICOLOR") && str.eq(sys.env("CLICOLOR"), "0") {
        return false
    }
    is_tty()
}

/// Displays `label` and reads a single line from stdin.
pub fn prompt(label: str) -> str {
    if str.len(label) > 0 {
        io.print(label)
        io.flush()
    }
    sys.read_stdin_line()
}

/// Displays a yes/no prompt and returns the user's boolean choice.
pub fn confirm(label: str, default_yes: bool) -> bool {
    if str.len(label) > 0 {
        io.print(label)
        if default_yes {
            io.print(" [Y/n] ")
        } else {
            io.print(" [y/N] ")
        }
        io.flush()
    }
    let line = str.trim(sys.read_stdin_line())
    if str.len(line) > 0 {
        let c = line[0]
        if c == 121 || c == 89 { return true }  // 'y' | 'Y'
        if c == 110 || c == 78 { return false } // 'n' | 'N'
    }
    default_yes
}

// ===========================================================================
// 4. ANSI SGR Styling, 24-Bit Truecolor & Escape Stripping
// ===========================================================================

@inline
fn clamp_u8(v: i64) -> i64 {
    if v < 0 { return 0 }
    if v > 255 { return 255 }
    v
}

/// Wraps `s` in ANSI SGR escape `code` when terminal color is enabled.
pub fn style_with(code: str, s: str, enabled: bool) -> str {
    if str.len(code) == 0 || !enabled {
        return str.concat(s, "")
    }
    var sb = StringBuilder.with_capacity(str.len(s) + str.len(code) + 12)
    sb.push_byte(27) // ESC
    sb.push_byte(91) // '['
    sb.push_str(code)
    sb.push_byte(109) // 'm'
    sb.push_str(s)
    sb.push_byte(27) // ESC
    sb.push_str("[0m")
    sb.finish()
}

pub fn style(code: str, s: str) -> str {
    style_with(code, s, color_enabled())
}

/// Formats `s` in bold when terminal color is enabled.
pub fn bold(s: str) -> str { style("1", s) }
/// Formats `s` in dim/faint style when terminal color is enabled.
pub fn dim(s: str) -> str { style("2", s) }
/// Formats `s` in red foreground when terminal color is enabled.
pub fn red(s: str) -> str { style("31", s) }
/// Formats `s` in green foreground when terminal color is enabled.
pub fn green(s: str) -> str { style("32", s) }
/// Formats `s` in yellow foreground when terminal color is enabled.
pub fn yellow(s: str) -> str { style("33", s) }
/// Formats `s` in blue foreground when terminal color is enabled.
pub fn blue(s: str) -> str { style("34", s) }
/// Formats `s` in magenta foreground when terminal color is enabled.
pub fn magenta(s: str) -> str { style("35", s) }
/// Formats `s` in cyan foreground when terminal color is enabled.
pub fn cyan(s: str) -> str { style("36", s) }
/// Formats `s` in gray foreground when terminal color is enabled.
pub fn gray(s: str) -> str { style("90", s) }

/// Formats `s` in 24-bit truecolor foreground (`\x1b[38;2;r;g;bm...\x1b[0m`)
/// when terminal color is enabled (channels clamped to `0..255`).
pub fn rgb(r: i64, g: i64, b: i64, s: str) -> str {
    if !color_enabled() {
        return str.concat(s, "")
    }
    var sb = StringBuilder.with_capacity(str.len(s) + 28)
    sb.push_byte(27) // ESC
    sb.push_str("[38;2;")
    sb.push_i64(clamp_u8(r))
    sb.push_byte(59) // ';'
    sb.push_i64(clamp_u8(g))
    sb.push_byte(59) // ';'
    sb.push_i64(clamp_u8(b))
    sb.push_byte(109) // 'm'
    sb.push_str(s)
    sb.push_byte(27) // ESC
    sb.push_str("[0m")
    sb.finish()
}

/// Strips all ANSI CSI (`ESC[...`) and OSC (`ESC]...`) escape sequences from `s`.
pub fn strip_ansi(s: str) -> str {
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n + 1)
    var seg: i64 = 0
    var i: i64 = 0
    while i < n {
        if s[i] == 27 && i + 1 < n {
            let next_c = s[i + 1]
            if next_c == 91 { // CSI: ESC '[' ... final byte (0x40..0x7E)
                if i > seg { sb.push_slice(s, seg, i) }
                i += 2
                while i < n && !(s[i] >= 64 && s[i] <= 126) {
                    i += 1
                }
                if i < n { i += 1 }
                seg = i
                continue
            } else if next_c == 93 { // OSC: ESC ']' ... (BEL | ESC '\')
                if i > seg { sb.push_slice(s, seg, i) }
                i += 2
                while i < n {
                    if s[i] == 7 { // BEL
                        i += 1
                        break
                    }
                    if s[i] == 27 && i + 1 < n && s[i + 1] == 92 { // ST: ESC '\'
                        i += 2
                        break
                    }
                    i += 1
                }
                seg = i
                continue
            }
        }
        i += 1
    }
    if n > seg { sb.push_slice(s, seg, n) }
    sb.finish()
}
