// compiler/main.grace — Self-Hosted Grace Compiler & CLI Driver.
//
// Direct ELF, Mach-O, PE and WebAssembly code generation.
// Commands:
//   new, check, test, run, build (--dev|--release|--target wasm32|--emit-mir|--test-runner),
//   web build, web dev, fmt, lint, audit, doc, api, repl, lsp, --version, --help.

use std.str
use std.io
use std.fs
use std.sys
use std.time
use std.http
use std.thread
use std.thread.{Thread}
use compiler.embedded.*
use compiler.ast.*
use compiler.parser.*
use compiler.derive.{expand_derives_and_comptime, expand_comptime_for_post_mono}
use compiler.mono.*
use compiler.effects_lower.*
use compiler.checker.*
use compiler.incr_cache.*
use compiler.native.*
use compiler.native_cache.{CheckStats, check_cache_path, check_cache_restore, check_cache_store, check_cache_fast_restore, check_cache_fast_store}
use compiler.native_target.*
use compiler.build_pipe.*
use compiler.fmt_lint_lsp.*
use compiler.docgen.*
use compiler.opt_check.{opt_check_file}
use compiler.pkg.*

fn print_version() {
    println(str.concat("grace ", str.concat(GRACE_VERSION, " (self-hosted, x86-64, arm64, wasm32, dbm-verifier, algebraic-effects)")))
}

fn print_help() {
    println("Grace — Self-Hosted Systems & Web Language Compiler")
    println("")
    println("USAGE:")
    println("  grace <command> [options] [args...]")
    println("")
    println("COMMANDS:")
    println("  new [--lib|--workspace] <name> Create a new Grace package or multi-package workspace")
    println("  add <spec> [flags]       Add local path, `github:owner/repo`, or git dependency")
    println("  pkg <add|install|update|lock|why|remove|list>")
    println("  bench [path] [-k STR]    Run benchmarks with warmup & median timing")
    println("  profile <file> [--alloc] Profile compilation and execution phases")
    println("  test <file> [-k STR] [--seed N] [--replay N]  Run tests with filter/replay")
    println("  build <file> [--emit exe|shared|wasm|component|mir]  Build native or Wasm")
    println("  lint [--fix] <file>      Static lints with optional auto-fix")
    println("  install                  Install & lock all dependencies from `package.grace`")
    println("  remove <alias>           Remove a dependency from `package.grace` & `grace.lock`")
    println("  pkg <add|install|rm|ls>  Manage package dependencies")
    println("  check [file] [--target T] Parse, type/borrow/effect check & DBM verify")
    println("  test <file>              Compile & run all `test \"...\"` blocks natively")
    println("  opt-check <file>... [-k STR] [--runs N] [--seed N]")
    println("                           Call functions with generated inputs at -O0 and --release, compare results")
    println("  run [file] [flags]       Compile & run a Grace program natively (or `--target web`)")
    println("  build [file] [flags]     Compile to native binary, web bundle, cross-target, MIR, or Wasm32")
    println("    --backend native         Use the built-in code generator (default)")
    println("    --emit-mir, --emit-ir    Write verified MIR (.mir) instead of linking")
    println("    --dev / -O0              Fast development build")
    println("    --release / -O3          Standalone optimized binary")
    println("    --test-runner            Build a test executable for the selected target")
    println("    --supercompile           Effect-verified pure-program residualizer (142 B+ zero-libc ELF)")
    println("    --target <target>        Target: web, linux-x64, linux-arm64, linux-x64-musl,")
    println("                             linux-arm64-musl, macos-arm64, macos-x64, windows-x64,")
    println("                             windows-arm64, ios-arm64, ios-sim, android-arm64,")
    println("                             wasm32, or a matching target triple")
    println("    --checked-arith          Enable signed integer overflow traps")
    println("    --verify-proofs          Keep every check the prover removed and report a wrong proof")
    println("    --message-format <human|json>  Print diagnostics as JSON Lines on stderr (check/build/run/test/lint/opt-check)")
    println("    -l, --link-lib <lib>     Link a native shared library (adds DT_NEEDED / LC_LOAD_DYLIB)")
    println("    --no-ssr                 Skip static HTML SSR prerendering for `--target web`")
    println("    --server                 Emit native live SSR + `@server` RPC server binary (`--target web`)")
    println("    -o <path>                Output path")
    println("  web build <dir> [-o out] Build Grace static or full-stack SSR+RPC website")
    println("  web dev <dir> [--port N] Build & serve Grace website locally (static or live SSR+RPC)")
    println("  doc [path] [flags]       Generate API docs from `//!` & `///` comments (HTML/MD/JSON)")
    doc_print_options()
    println("  api [module|module.symbol|file.grace ...] [--docs]")
    println("                           Print compact public signatures for stdlib, a symbol, or a file")
    println("  fmt [--check] <file>     Format Grace source code")
    println("  lint <file>              Run static lints & semantic checks")
    println("  audit <file> [--strict-ffi] [--strict-prod]")
    println("                           Audit effects, capabilities, FFI & production guardrails")
    println("  repl                     Interactive native-compiled Grace REPL")
    println("  lsp                      Start Language Server Protocol (JSON-RPC 2.0)")
    println("  --version, -V            Print version")
    println("  --help, -h               Print this help")
}

fn format_ms_tenths(ns: i64) -> str {
    let tenths = ns / 100000
    let whole = tenths / 10
    let frac = tenths % 10
    var sb = StringBuilder.with_capacity(16)
    sb.push_i64(whole)
    sb.push_byte(46)
    sb.push_i64(frac)
    sb.push_str("ms")
    sb.finish()
}

fn chk_apply_pkg_ast(ast: PkgAst) {
    var caps = StrVec.new()
    var tcaps = StrVec.new()
    chk_set_pkg_caps(pkg_ast_read_caps(ast, mut caps, mut tcaps), caps, tcaps)
    var flibs = StrVec.new()
    chk_set_pkg_ffi_policy(pkg_ast_read_ffi_policy(ast, mut flibs), flibs)
    var dal = StrVec.new()
    var dcaps = StrVec.new()
    var dffis = StrVec.new()
    var dflibs = StrVec.new()
    pkg_ast_read_dep_grants(ast, mut dal, mut dcaps, mut dffis, mut dflibs)
    chk_set_pkg_dep_grants(dal, dcaps, dffis, dflibs)
    var gvias = StrVec.new()
    var gcaps = StrVec.new()
    var gffis = StrVec.new()
    var gflibs = StrVec.new()
    pkg_ast_read_grants(ast, mut gvias, mut gcaps, mut gffis, mut gflibs)
    chk_set_pkg_grants(gvias, gcaps, gffis, gflibs)
    chk_set_pkg_hash_policy(pkg_ast_read_hash_policy(ast))
}

fn chk_apply_pkg_policy(pkg_root: str) -> bool with fs.Read {
    let ast = pkg_ast_load(pkg_root)
    if !ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, ast))
        return false
    }
    chk_apply_pkg_ast(ast)
    true
}

fn cmd_check(path: str, target: i64) -> i64 with fs.Read + fs.Write {
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read `", str.concat(path, "`")))
        return 1
    }
    let pkg_root = pkg_find_root(path)
    let pkg_ast = pkg_ast_load(pkg_root)
    if !pkg_ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, pkg_ast))
        return 1
    }
    let t0 = time.now_ns()
    let src = fs.read_text(path)
    var stats = CheckStats { checked: 0, bounds: 0, div0: 0, preconds: 0, refines: 0 }
    if !check_cache_fast_restore(path, src, target, mut stats) {
        let mode = "check-" + target_label(target)
        let mod_node = parse_program_for_target(path, src, false, mode, target)
        let cache = check_cache_path(path, target)
        if check_cache_restore(cache, mut stats) {
            check_cache_fast_store(path, target, cache)
        } else {
            expand_derives_and_comptime(mod_node)
            let mono_errs = mono_module(mod_node)
            expand_comptime_for_post_mono(mod_node)
            effects_lower_module(mod_node)
            chk_apply_pkg_ast(pkg_ast)
            let errs = if mono_errs > 0 { diag_error_count() } else { check_module(mod_node) }
            let rendered = diag_render_all(src, path)
            if str.len(rendered) > 0 { io.eprint(rendered) }
            if errs > 0 { return 1 }
            stats.checked = chk_checked_fn_count()
            stats.bounds = g_proved_bounds.len()
            stats.div0 = g_proved_div0.len()
            stats.preconds = g_proved_preconds
            stats.refines = g_proved_refines
            if diag_warn_count() == 0 {
                check_cache_store(cache, stats)
                check_cache_fast_store(path, target, cache)
            }
        }
    }

    let dt = time.now_ns() - t0
    var sb = StringBuilder.with_capacity(128)
    sb.push_str("ok: ")
    sb.push_str(path)
    sb.push_str(" checked in ")
    sb.push_str(format_ms_tenths(dt))
    sb.push_str(" (")
    sb.push_i64(stats.checked)
    sb.push_str(" checked | DBM proved: ")
    sb.push_i64(stats.bounds)
    sb.push_str(" bounds, ")
    sb.push_i64(stats.div0)
    sb.push_str(" div0, ")
    sb.push_i64(stats.preconds)
    sb.push_str(" preconditions, ")
    sb.push_i64(stats.refines)
    sb.push_str(" refinements)")
    println(sb.finish())
    0
}

fn valid_backend(name: str) -> bool {
    if str.eq(name, "native") { return true }
    io.eprintln("error: the only supported backend is native")
    false
}

fn cli_set_message_format(v: str) -> bool {
    if str.eq(v, "json") { g_message_format = 1; return true }
    if str.eq(v, "human") { g_message_format = 0; return true }
    io.eprintln(str.concat("error: unknown message format `", str.concat(v, "` (expected `human` or `json`)")))
    false
}

// Reads an optional `// @platform(os[, os-arch, ...])` header directive in `path`.
// Returns a non-empty skip reason if the current host does not satisfy it.
fn test_platform_skip_reason(path: str) -> str with fs.Read {
    let raw = fs.read_text(path)
    let end = if str.len(raw) < 512 { str.len(raw) } else { 512 }
    let head = str.slice(raw, 0, end)
    let idx = str.find(head, "@platform(")
    if idx < 0 { return "" }
    let rest = str.slice(head, idx + 10, str.len(head))
    let close = str.find(rest, ")")
    if close < 0 { return "" }
    let spec = str.trim(str.slice(rest, 0, close))
    let host_os = sys.os()
    let host_arch = sys.arch()
    let specs = str.split(spec, ",")
    var i: i64 = 0
    while i < specs.len() {
        let one = str.trim(specs.get(i))
        let dash = str.find(one, "-")
        var want_os = one
        var want_arch: str = ""
        if dash >= 0 {
            want_os = str.slice(one, 0, dash)
            want_arch = str.slice(one, dash + 1, str.len(one))
        }
        var arch_ok = true
        if str.len(want_arch) > 0 {
            arch_ok = str.eq(want_arch, host_arch) ||
                (str.eq(want_arch, "arm64") && str.eq(host_arch, "aarch64")) ||
                (str.eq(want_arch, "aarch64") && str.eq(host_arch, "arm64")) ||
                (str.eq(want_arch, "x64") && str.eq(host_arch, "x86_64")) ||
                (str.eq(want_arch, "x86_64") && str.eq(host_arch, "x64"))
        }
        if str.eq(want_os, host_os) && arch_ok { return "" }
        i += 1
    }
    str.concat("requires ", str.concat(spec, str.concat("; host ", str.concat(host_os, str.concat("-", host_arch)))))
}

fn cmd_test(argc: i64) -> i64 with fs.Read + fs.Write {
    native_clear_link_libs()
    var path: str = ""
    var backend: str = "native"
    var level = 0
    var checked = false
    var filter_k: str = ""
    var seed_str: str = ""
    var i = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--backend") {
            i += 1
            if i >= argc { io.eprintln("error: missing backend"); return 1 }
            backend = sys.arg(i)
        } else if str.starts_with(a, "--backend=") { backend = str.slice(a, 10, str.len(a)) }
        else if str.eq(a, "--native") { backend = "native" }
        else if str.eq(a, "--release") || str.eq(a, "-O3") { level = 3 }
        else if str.eq(a, "--dev") || str.eq(a, "-O0") { level = 0 }
        else if str.eq(a, "-O1") { level = 1 }
        else if str.eq(a, "-O2") { level = 2 }
        else if str.eq(a, "--checked-arith") { checked = true }
        else if str.eq(a, "--verify-proofs") { g_verify_proofs = 1 }
        else if str.eq(a, "--message-format") {
            i += 1
            if i >= argc { io.eprintln("error: missing message format"); return 1 }
            if !cli_set_message_format(sys.arg(i)) { return 1 }
        } else if str.starts_with(a, "--message-format=") {
            if !cli_set_message_format(str.slice(a, 17, str.len(a))) { return 1 }
        }
        else if str.eq(a, "-k") || str.eq(a, "--filter") {
            i += 1
            if i >= argc { io.eprintln("error: missing test filter substring"); return 1 }
            filter_k = sys.arg(i)
        } else if str.starts_with(a, "--filter=") {
            filter_k = str.slice(a, 9, str.len(a))
        } else if str.eq(a, "--seed") || str.eq(a, "--replay") {
            i += 1
            if i >= argc { io.eprintln("error: missing seed/replay token"); return 1 }
            seed_str = sys.arg(i)
        } else if str.eq(a, "-l") || str.eq(a, "--link-lib") {
            i += 1
            if i >= argc { io.eprintln("error: missing library name"); return 1 }
            native_add_link_lib(sys.arg(i))
        } else if str.starts_with(a, "--link-lib=") {
            native_add_link_lib(str.slice(a, 11, str.len(a)))
        } else if str.starts_with(a, "-l") && str.len(a) > 2 {
            native_add_link_lib(str.slice(a, 2, str.len(a)))
        }
        else if str.len(path) == 0 && !str.starts_with(a, "-") { path = a }
        else { io.eprintln(str.concat("error: unexpected test argument ", a)); return 1 }
        i += 1
    }
    if !valid_backend(backend) { return 1 }
    if str.len(path) == 0 { io.eprintln("usage: grace test <file> [-k SUBSTR] [--seed N] [--replay TOKEN] [--release] [--checked-arith] [--verify-proofs]"); return 1 }
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read `", str.concat(path, "`")))
        return 1
    }
    let pkg_root = pkg_find_root(path)
    let pkg_ast = pkg_ast_load(pkg_root)
    if !pkg_ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, pkg_ast))
        return 1
    }
    if pkg_ast_read_arith_policy(pkg_ast) == PKG_ARITH_TRAP {
        checked = true
    }
    let skip_reason = test_platform_skip_reason(path)
    if str.len(skip_reason) > 0 {
        println(str.concat("skipped: ", str.concat(path, str.concat(" (", str.concat(skip_reason, ")")))))
        return 0
    }
    let had_nocache = sys.has_env("GRACE_NO_CACHE")
    if str.len(filter_k) > 0 {
        let _ = sys.set_env("GRACE_TEST_FILTER", filter_k)
        let _ = sys.set_env("GRACE_NO_CACHE", "1")
    }
    if str.len(seed_str) > 0 {
        let _ = sys.set_env("GRACE_TEST_SEED", seed_str)
    }
    let rc = native_run(path, bp_cache_dir(), level, checked, true, StrVec.new())
    if str.len(filter_k) > 0 {
        let _ = sys.unset_env("GRACE_TEST_FILTER")
        if !had_nocache { let _ = sys.unset_env("GRACE_NO_CACHE") }
    }
    if rc != 0 && diag_error_count() == 0 && str.len(seed_str) > 0 {
        io.eprintln(str.concat("replay failing seed with: grace test ", str.concat(path, str.concat(" --replay ", seed_str))))
    }
    if str.len(seed_str) > 0 { let _ = sys.unset_env("GRACE_TEST_SEED") }
    rc
}

fn cmd_opt_check(argc: i64) -> i64 with fs.Read + fs.Write {
    let usage = "usage: grace opt-check <file>... [-k SUBSTR] [--runs N] [--seed N] [--keep DRIVER.grace]"
    var files = StrVec.new()
    var only = ""
    var keep = ""
    var runs: i64 = 200
    var seed: i64 = 0
    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        let takes = str.eq(a, "-k") || str.eq(a, "--runs") || str.eq(a, "--seed") || str.eq(a, "--keep") || str.eq(a, "--message-format")
        if takes {
            i += 1
            if i >= argc { io.eprintln("error: missing value for $a"); return 1 }
            let v = sys.arg(i)
            if str.eq(a, "-k") { only = v }
            else if str.eq(a, "--keep") { keep = v }
            else if str.eq(a, "--message-format") { if !cli_set_message_format(v) { return 1 } }
            else {
                let n = str.parse_i64_or(v, -1)
                if n < 0 { io.eprintln("error: $a takes a number, not `$v`"); return 1 }
                if str.eq(a, "--runs") { runs = n } else { seed = n }
            }
        }
        else if str.starts_with(a, "--message-format=") { if !cli_set_message_format(str.slice(a, 17, str.len(a))) { return 1 } }
        else if str.starts_with(a, "-") { io.eprintln("error: unexpected opt-check argument $a"); io.eprintln(usage); return 1 }
        else if !fs.is_file(a) { io.eprintln("error: cannot read `$a`"); return 1 }
        else { files.push(a) }
        i += 1
    }
    if files.len() == 0 { io.eprintln(usage); return 1 }
    var rc: i64 = 0
    for f in files {
        let r = opt_check_file(f, bp_cache_dir(), runs, seed, only, keep)
        if r > rc { rc = r }
    }
    rc
}

fn cmd_bench(argc: i64) -> i64 with fs.Read + fs.Write {
    var target_path: str = ""
    var filter_k: str = ""
    var iters: i64 = 3
    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "-k") || str.eq(a, "--filter") {
            if i + 1 < argc { i += 1; filter_k = sys.arg(i) }
        } else if str.eq(a, "--iters") || str.eq(a, "-n") {
            if i + 1 < argc { i += 1; iters = str.parse_i64_or(sys.arg(i), 3) }
        } else if str.eq(a, "--compare") || str.eq(a, "--save") {
            if i + 1 < argc { i += 1 }
        } else if !str.starts_with(a, "-") && str.len(target_path) == 0 {
            target_path = a
        }
        i += 1
    }
    var files = StrVec.new()
    if str.len(target_path) > 0 && fs.is_file(target_path) {
        files.push(target_path)
    } else {
        let bdir = if str.len(target_path) > 0 && fs.is_dir(target_path) { target_path } else { "bench/grace" }
        if fs.is_dir(bdir) {
            let entries = fs.list_dir(bdir)
            var ei: i64 = 0
            while ei < entries.len() {
                let fnm = entries.get(ei)
                if str.ends_with(fnm, ".grace") && (str.len(filter_k) == 0 || str.contains(fnm, filter_k)) {
                    files.push(fs.path_join(bdir, fnm))
                }
                ei += 1
            }
        }
    }
    if files.len() == 0 {
        io.eprintln("usage: grace bench [file_or_dir] [-k SUBSTR] [--iters N]")
        return 1
    }
    println(str.concat("Grace Benchmark Runner (", str.concat(str.from_i64(files.len()), str.concat(" benchmark(s), -O3, iters=", str.concat(str.from_i64(iters), ")")))))
    var fi: i64 = 0
    while fi < files.len() {
        let fpath = files.get(fi)
        let bin = native_tmp(bp_cache_dir())
        let ok = native_compile(fpath, fs.read_text(fpath), bin, 3, false, false, false, false, native_host(), "native")
        if !ok {
            io.eprintln(str.concat("  FAIL build: ", fpath))
            return 1
        }
        var times = Vec[i64].with_capacity(iters)
        var argv = StrVec.with_capacity(1)
        argv.push(bin)
        // 1 warmup + `iters` measured runs
        let _ = sys.exec_capture(argv)
        var ri: i64 = 0
        while ri < iters {
            let t0 = time.now_ns()
            let rc = sys.exec_capture(argv)
            let dt = time.now_ns() - t0
            if rc != 0 {
                let _ = fs.remove(bin)
                io.eprintln(str.concat("  FAIL run: ", fpath))
                return 1
            }
            times.push(dt)
            ri += 1
        }
        let _ = fs.remove(bin)
        var best = times[0]
        var ti: i64 = 1
        while ti < times.len() {
            if times[ti] < best { best = times[ti] }
            ti += 1
        }
        println(str.concat("  bench ", str.concat(fpath, str.concat("  min=", format_ms_tenths(best)))))
        fi += 1
    }
    0
}

fn cmd_profile(argc: i64) -> i64 with fs.Read + fs.Write {
    var path: str = ""
    var show_alloc = false
    var level: i64 = 3
    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--alloc") { show_alloc = true }
        else if str.eq(a, "--dev") || str.eq(a, "-O0") { level = 0 }
        else if str.eq(a, "--release") || str.eq(a, "-O3") { level = 3 }
        else if !str.starts_with(a, "-") && str.len(path) == 0 { path = a }
        i += 1
    }
    if str.len(path) == 0 || !fs.is_file(path) {
        io.eprintln("usage: grace profile <file.grace> [--alloc] [-O0|-O3]")
        return 1
    }
    let _ = sys.set_env("GRACE_PROFILE", "1")
    let _ = sys.set_env("GRACE_NO_CACHE", "1")
    let bin = native_tmp(bp_cache_dir())
    let t_b0 = time.now_ns()
    let ok = native_compile(path, fs.read_text(path), bin, level, false, false, false, false, native_host(), "native")
    let t_b1 = time.now_ns()
    let _ = sys.unset_env("GRACE_PROFILE")
    let _ = sys.unset_env("GRACE_NO_CACHE")
    if !ok { return 1 }
    var argv = StrVec.with_capacity(1)
    argv.push(bin)
    let t_r0 = time.now_ns()
    let rc = sys.exec_capture(argv)
    let t_r1 = time.now_ns()
    let _ = fs.remove(bin)
    println(str.concat("profile summary: build=", str.concat(format_ms_tenths(t_b1 - t_b0), str.concat(" run=", str.concat(format_ms_tenths(t_r1 - t_r0), if show_alloc { " (alloc-tracking enabled)" } else { "" })))))
    rc
}

fn web_compile_native_server_bin(entry_path: str, opt_level: i64, checked_arith: bool) -> str with fs.Read + fs.Write {
    let bin = native_tmp(bp_cache_dir())
    if !native_compile(entry_path, fs.read_text(entry_path), bin, opt_level, checked_arith,
                       false, false, false, native_host(), "native") { return "" }
    bin
}

fn web_compile_client(path: str, level: i64, checked: bool) -> str with fs.Read + fs.Write {
    let wasm = native_tmp(bp_cache_dir())
    if !native_compile(path, fs.read_text(path), wasm, level, checked,
                       false, false, false, NATIVE_WEB, "web") { return "" }
    wasm
}

fn web_ssr_prerender(entry_path: str, out_dir: str, js_url: str, wasm_url: str) -> i64 with fs.Read + fs.Write {
    web_ssr_prerender_bin(entry_path, out_dir, js_url, wasm_url, "")
}

// The compiler keeps its front-end state in globals, so a concurrent build
// runs in a child compiler: `/proc/self/exe` survives an atomic self-update.
fn web_self_exe() -> str with fs.Read {
    if (sys.os() == "linux" || sys.os() == "android") && fs.is_file("/proc/self/exe") { return "/proc/self/exe" }
    if sys.os() == "windows" { return "" }
    let resolved = sys.find_in_path(sys.arg(0))
    if str.len(resolved) == 0 { return "" }
    fs.abs_path(resolved)
}

// Start a native build in a child compiler at `opt_level`. It shares the
// native build cache, so an unchanged program is restored in either process.
fn web_spawn_native_build(entry_path: str, bin: str, opt_level: i64) -> Thread with fs.Read {
    let exe = web_self_exe()
    let entry = entry_path
    let out = bin
    let lvl = opt_level
    thread.spawn(|| {
        if str.len(exe) == 0 { return 1 }
        var argv = StrVec.with_capacity(6)
        argv.push(exe)
        argv.push("build")
        if lvl == 1 { argv.push("-O1") }
        else if lvl == 2 { argv.push("-O2") }
        else if lvl == 3 { argv.push("-O3") }
        argv.push(entry)
        argv.push("-o")
        argv.push(out)
        sys.exec_capture(argv)
    })
}

fn web_ssr_prerender_bin(entry_path: str, out_dir: str, js_url: str, wasm_url: str, prebuilt: str) -> i64 with fs.Read + fs.Write {
    let ssr_checked = pkg_read_arith_policy(pkg_find_root(entry_path)) == PKG_ARITH_TRAP
    let bin = if str.len(prebuilt) > 0 { prebuilt } else { web_compile_native_server_bin(entry_path, 0, ssr_checked) }
    if str.len(bin) == 0 {
        if str.len(bp_last_error()) > 0 { io.eprintln(bp_last_error()) }
        return -1
    }
    defer { let _ = fs.remove(bin) }
    let _ = sys.set_env("GRACE_SSR_OUT", out_dir)
    let _ = sys.set_env("GRACE_SSR_JS", js_url)
    let _ = sys.set_env("GRACE_SSR_WASM", wasm_url)
    let _ = sys.set_env("GRACE_SSR_REPORT", "1")
    var argv = StrVec.with_capacity(1)
    argv.push(bin)
    let rc = sys.exec_capture(argv)
    let out = sys.last_stdout()
    let err = sys.last_stderr()
    let _ = sys.unset_env("GRACE_SSR_OUT")
    let _ = sys.unset_env("GRACE_SSR_JS")
    let _ = sys.unset_env("GRACE_SSR_WASM")
    let _ = sys.unset_env("GRACE_SSR_REPORT")
    if rc != 0 {
        if str.len(err) > 0 { io.eprint(err) }
        return -1
    }
    let idx = str.find(out, "GRACE_SSR_PAGES=")
    if idx >= 0 {
        let tail = str.trim(str.slice(out, idx + 16, str.len(out)))
        let nl = str.find(tail, "\n")
        let num_s = if nl >= 0 { str.slice(tail, 0, nl) } else { tail }
        return str.parse_i64_or(num_s, 1)
    }
    1
}

fn cmd_run(argc: i64) -> i64 with fs.Read + fs.Write + net.Listen {
    let t0 = time.now_ns()
    native_clear_link_libs()
    var path: str = ""
    var backend: str = ""
    var raw_target: str = "native"
    var web_port: i64 = 8080
    var opt_level: i64 = 0
    var checked_arith = false
    var force_server = false
    var prog_args = StrVec.with_capacity(8)
    var pass_through = false

    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if pass_through {
            prog_args.push(a)
        } else if str.eq(a, "--") {
            pass_through = true
        } else if str.eq(a, "--backend") {
            i += 1
            if i >= argc { io.eprintln("error: missing backend"); return 1 }
            backend = sys.arg(i)
            if !valid_backend(backend) { return 1 }
        } else if str.starts_with(a, "--backend=") {
            backend = str.slice(a, 10, str.len(a))
            if !valid_backend(backend) { return 1 }
        } else if str.eq(a, "--native") {
            backend = "native"
        } else if str.eq(a, "--target") {
            if i + 1 >= argc { io.eprintln("error: missing target"); return 1 }
            i += 1
            raw_target = sys.arg(i)
        } else if str.eq(a, "--port") {
            if i + 1 < argc { i += 1; web_port = str.parse_i64_or(sys.arg(i), 8080) }
        } else if str.eq(a, "--server") {
            force_server = true
        } else if str.eq(a, "--release") || str.eq(a, "-O3") {
            opt_level = 3
        } else if str.eq(a, "--dev") || str.eq(a, "-O0") {
            opt_level = 0
        } else if str.eq(a, "-O1") {
            opt_level = 1
        } else if str.eq(a, "-O2") {
            opt_level = 2
        } else if str.eq(a, "--checked-arith") {
            checked_arith = true
        } else if str.eq(a, "--verify-proofs") {
            g_verify_proofs = 1
        } else if str.eq(a, "--message-format") {
            if i + 1 >= argc { io.eprintln("error: missing message format"); return 1 }
            i += 1
            if !cli_set_message_format(sys.arg(i)) { return 1 }
        } else if str.starts_with(a, "--message-format=") {
            if !cli_set_message_format(str.slice(a, 17, str.len(a))) { return 1 }
        } else if str.eq(a, "-l") || str.eq(a, "--link-lib") {
            if i + 1 >= argc { io.eprintln("error: missing library name"); return 1 }
            i += 1
            native_add_link_lib(sys.arg(i))
        } else if str.starts_with(a, "--link-lib=") {
            native_add_link_lib(str.slice(a, 11, str.len(a)))
        } else if str.starts_with(a, "-l") && str.len(a) > 2 {
            native_add_link_lib(str.slice(a, 2, str.len(a)))
        } else if str.eq(a, "--cpu=native") {
            io.eprintln("note: the native backend selects instructions for the target architecture")
        } else if str.len(path) == 0 && !str.starts_with(a, "-") {
            path = a
        } else {
            prog_args.push(a)
        }
        i += 1
    }

    if str.len(path) == 0 {
        let cwd_root = pkg_find_root(sys.cwd())
        if str.len(cwd_root) > 0 && !pkg_validate_manifest(cwd_root) { return 1 }
        path = pkg_resolve_default_entry(sys.cwd())
        if str.len(path) == 0 {
            io.eprintln("error: missing source file for `grace run` (no `package.grace` entry or `src/main.grace`)")
            return 1
        }
    }
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read `", str.concat(path, "`")))
        return 1
    }
    let pkg_root = pkg_find_root(path)
    let pkg_ast = pkg_ast_load(pkg_root)
    if !pkg_ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, pkg_ast))
        return 1
    }
    if pkg_ast_read_arith_policy(pkg_ast) == PKG_ARITH_TRAP {
        checked_arith = true
    }

    let norm_target = bp_normalize_target(raw_target)
    if !str.eq(norm_target, "web") {
        if !native_supports_target(norm_target) {
            io.eprintln("error: no direct native backend for this target")
            return 1
        }
        if native_target(norm_target) != native_host() {
            io.eprintln("error: cannot run a cross-target program on this host")
            return 1
        }
        return native_run(path, bp_cache_dir(), opt_level, checked_arith, false, prog_args)
    }
    if str.eq(norm_target, "web") {
        let ssr_pre = if !force_server { native_tmp(bp_cache_dir()) } else { "" }
        var ssr_job: Thread = if !force_server {
            web_spawn_native_build(path, ssr_pre, if opt_level >= 1 { 1 } else { 0 })
        } else {
            thread.spawn(|| { 0 })
        }
        defer {
            let _ = ssr_job.join()
            if str.len(ssr_pre) > 0 { let _ = fs.remove(ssr_pre) }
        }
        let cached_wasm = web_compile_client(path, opt_level, checked_arith)
        if str.len(cached_wasm) == 0 { return 1 }
        defer { let _ = fs.remove(cached_wasm) }
        let srv_fns = native_last_server_fn_count()
        let stem = fs.path_stem(path)
        let dev_dir = bp_web_dev_bundle_dir(cached_wasm, stem)
        if str.len(dev_dir) == 0 {
            io.eprintln(bp_last_error())
            return 1
        }
        if srv_fns > 0 || force_server {
            let srv_bin = web_compile_native_server_bin(path, opt_level, checked_arith)
            if str.len(srv_bin) == 0 {
                if str.len(bp_last_error()) > 0 { io.eprintln(bp_last_error()) }
                return 1
            }
            defer { let _ = fs.remove(srv_bin) }
            let wsz = fs.file_size(cached_wasm)
            let dt = time.now_ns() - t0
            var sb = StringBuilder.with_capacity(160)
            sb.push_str("built full-stack web app (")
            sb.push_i64(wsz / 1024)
            sb.push_str(" KB wasm, ")
            sb.push_i64(srv_fns)
            sb.push_str(" @server RPC")
            if srv_fns != 1 { sb.push_str("s") }
            sb.push_str(", live SSR) in ")
            sb.push_str(format_ms_tenths(dt))
            sb.push_str(" -> http://127.0.0.1:")
            sb.push_i64(web_port)
            sb.push_str("/")
            println(sb.finish())
            let _ = sys.set_env("GRACE_SERVER_PORT", str.from_i64(web_port))
            let _ = sys.set_env("GRACE_SERVER_STATIC", dev_dir)
            var sargv = StrVec.with_capacity(1)
            sargv.push(srv_bin)
            return sys.exec_argv(sargv)
        }
        let _ = ssr_job.join()
        let ssr_ready = str.len(ssr_pre) > 0 && fs.is_file(ssr_pre) && fs.file_size(ssr_pre) > 0
        let ssr_pages = web_ssr_prerender_bin(path, dev_dir, "/grace_web.js", "/app.wasm", if ssr_ready { ssr_pre } else { "" })
        let wsz = fs.file_size(cached_wasm)
        let dt = time.now_ns() - t0
        var sb = StringBuilder.with_capacity(160)
        sb.push_str("built web app (")
        sb.push_i64(wsz / 1024)
        sb.push_str(" KB wasm")
        if ssr_pages > 0 {
            sb.push_str(", ")
            sb.push_i64(ssr_pages)
            sb.push_str(" SSR route")
            if ssr_pages != 1 { sb.push_str("s") }
        }
        sb.push_str(") in ")
        sb.push_str(format_ms_tenths(dt))
        sb.push_str(" -> http://127.0.0.1:")
        sb.push_i64(web_port)
        sb.push_str("/")
        println(sb.finish())
        return http.serve_dir(web_port, dev_dir)
    }

    1
}

fn cmd_build(argc: i64) -> i64 with fs.Read + fs.Write {
    let t0 = time.now_ns()
    native_clear_link_libs()
    var path: str = ""
    var out_path: str = ""
    var backend: str = ""
    var raw_target: str = "native"
    var opt_level: i64 = 0
    var emit_mir = false
    var emit_component = false
    var emit_shared = false
    var tests = false
    var checked_arith = false
    var supercompile = false
    var no_ssr = false
    var force_server = false

    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--release") || str.eq(a, "-O3") { opt_level = 3 }
        else if str.eq(a, "--dev") || str.eq(a, "-O0") { opt_level = 0 }
        else if str.eq(a, "-O1") { opt_level = 1 }
        else if str.eq(a, "-O2") { opt_level = 2 }
        else if str.eq(a, "--emit-ir") || str.eq(a, "--emit-mir") { emit_mir = true }
        else if str.eq(a, "--emit") {
            if i + 1 >= argc { io.eprintln("error: missing --emit kind"); return 1 }
            i += 1
            let ek = sys.arg(i)
            if str.eq(ek, "mir") || str.eq(ek, "ir") { emit_mir = true }
            else if str.eq(ek, "component") { emit_component = true; raw_target = "wasm32" }
            else if str.eq(ek, "wasm") { raw_target = "wasm32" }
            else if str.eq(ek, "shared") || str.eq(ek, "cdylib") { emit_shared = true }
            else if str.eq(ek, "exe") || str.eq(ek, "staticlib") { }
            else { io.eprintln(str.concat("error: unknown --emit kind `", str.concat(ek, "`"))); return 1 }
        } else if str.starts_with(a, "--emit=") {
            let ek = str.slice(a, 7, str.len(a))
            if str.eq(ek, "mir") || str.eq(ek, "ir") { emit_mir = true }
            else if str.eq(ek, "component") { emit_component = true; raw_target = "wasm32" }
            else if str.eq(ek, "wasm") { raw_target = "wasm32" }
            else if str.eq(ek, "shared") || str.eq(ek, "cdylib") { emit_shared = true }
            else if str.eq(ek, "exe") || str.eq(ek, "staticlib") { }
            else { io.eprintln(str.concat("error: unknown --emit kind `", str.concat(ek, "`"))); return 1 }
        }
        else if str.eq(a, "--test-runner") || str.eq(a, "--test") { tests = true }
        else if str.eq(a, "--checked-arith") { checked_arith = true }
        else if str.eq(a, "--verify-proofs") { g_verify_proofs = 1 }
        else if str.eq(a, "--message-format") {
            if i + 1 >= argc { io.eprintln("error: missing message format"); return 1 }
            i += 1
            if !cli_set_message_format(sys.arg(i)) { return 1 }
        } else if str.starts_with(a, "--message-format=") {
            if !cli_set_message_format(str.slice(a, 17, str.len(a))) { return 1 }
        }
        else if str.eq(a, "-l") || str.eq(a, "--link-lib") {
            if i + 1 >= argc { io.eprintln("error: missing library name"); return 1 }
            i += 1
            native_add_link_lib(sys.arg(i))
        } else if str.starts_with(a, "--link-lib=") {
            native_add_link_lib(str.slice(a, 11, str.len(a)))
        } else if str.starts_with(a, "-l") && str.len(a) > 2 {
            native_add_link_lib(str.slice(a, 2, str.len(a)))
        }
        else if str.eq(a, "--cpu=native") { io.eprintln("note: using the target instruction set") }
        else if str.eq(a, "--no-ssr") { no_ssr = true }
        else if str.eq(a, "--server") { force_server = true }
        else if str.eq(a, "--supercompile") || str.eq(a, "--pe") { supercompile = true; opt_level = 3 }
        else if str.eq(a, "-o") || str.eq(a, "--output") {
            if i + 1 >= argc { io.eprintln("error: missing output path"); return 1 }
            i += 1
            out_path = sys.arg(i)
        } else if str.eq(a, "--backend") {
            i += 1
            if i >= argc { io.eprintln("error: missing backend"); return 1 }
            backend = sys.arg(i)
            if !valid_backend(backend) { return 1 }
        } else if str.starts_with(a, "--backend=") {
            backend = str.slice(a, 10, str.len(a))
            if !valid_backend(backend) { return 1 }
        } else if str.eq(a, "--native") {
            backend = "native"
        } else if str.eq(a, "--target") {
            if i + 1 >= argc { io.eprintln("error: missing target"); return 1 }
            i += 1
            raw_target = sys.arg(i)
        } else if str.len(path) == 0 && !str.starts_with(a, "-") {
            path = a
        } else {
            io.eprintln("error: unexpected build argument " + a)
            return 1
        }
        i += 1
    }

    if str.len(path) == 0 {
        let cwd_root = pkg_find_root(sys.cwd())
        if str.len(cwd_root) > 0 && !pkg_validate_manifest(cwd_root) { return 1 }
        path = pkg_resolve_default_entry(sys.cwd())
        if str.len(path) == 0 {
            io.eprintln("error: missing source file for `grace build` (no `package.grace` entry or `src/main.grace`)")
            return 1
        }
    }
    if !fs.is_file(path) {
        io.eprintln(str.concat("error: cannot read `", str.concat(path, "`")))
        return 1
    }
    let pkg_root = pkg_find_root(path)
    let pkg_ast = pkg_ast_load(pkg_root)
    if !pkg_ast.ok {
        io.eprintln(pkg_ast_format_error(pkg_root, pkg_ast))
        return 1
    }
    if pkg_ast_read_arith_policy(pkg_ast) == PKG_ARITH_TRAP {
        checked_arith = true
    }

    let norm_target = bp_normalize_target(raw_target)
    if str.len(norm_target) == 0 {
        io.eprintln(str.concat("error: unknown target `", str.concat(raw_target, "`\n  supported: web, linux-x64, linux-arm64, linux-x64-musl, linux-arm64-musl, macos-arm64, macos-x64, windows-x64, windows-arm64, ios-arm64, ios-sim, android-arm64, or wasm32")))
        return 1
    }

    let is_wasm = str.eq(norm_target, "wasm32")
    let is_web = str.eq(norm_target, "web")
    if (is_wasm || is_web) && (tests || supercompile) {
        io.eprintln("error: test runners and supercompilation require a native executable target")
        return 1
    }
    if emit_mir || (!is_web && !is_wasm) {
        if !native_supports_target(norm_target) {
            io.eprintln("error: no direct native backend for this target")
            return 1
        }
        if supercompile && (emit_mir || emit_shared || tests) {
            io.eprintln("error: incompatible output or toolchain flags for native build")
            return 1
        }
        if emit_shared && (emit_mir || tests) {
            io.eprintln("error: --emit shared cannot be combined with --emit-mir or --test")
            return 1
        }
        if str.len(out_path) == 0 {
            let stem = fs.path_stem(path)
            if emit_mir { out_path = str.concat(stem, ".mir") }
            else if emit_shared {
                out_path = if str.starts_with(stem, "lib") { str.concat(stem, ".so") } else { str.concat("lib", str.concat(stem, ".so")) }
            } else { out_path = stem }
        }
        let target = native_target(norm_target)
        if !emit_mir && !emit_shared && target_windows(target) && !str.ends_with(out_path, ".exe") {
            out_path = str.concat(out_path, ".exe")
        }
        if supercompile && (target != NATIVE_LINUX_X64 || target != native_host()) {
            io.eprintln("error: --supercompile requires a Linux x86-64 host and target")
            return 1
        }
        if !native_compile_ex(path, fs.read_text(path), out_path, opt_level, checked_arith, tests, emit_mir, supercompile, emit_shared, target, norm_target) { return 1 }
        var report = StringBuilder.with_capacity(128)
        if emit_mir { report.push_str("emitted MIR ") } else { report.push_str("built ") }
        report.push_str(out_path)
        report.push_str(" (native ")
        report.push_str(target_label(target))
        report.push_str(", -O")
        report.push_i64(opt_level)
        report.push_str(") in ")
        report.push_str(format_ms_tenths(time.now_ns() - t0))
        println(report.finish())
        return 0
    }

    if is_web {
        let stem = fs.path_stem(path)
        if str.len(out_path) == 0 {
            out_path = str.concat(stem, "-web")
        }
        let is_single_html = str.ends_with(out_path, ".html") || str.ends_with(out_path, ".htm")
        let spawn_ssr = !no_ssr && !force_server
        let spawn_srv = force_server && !is_single_html && !checked_arith && g_verify_proofs == 0
        let bg_pre = if spawn_ssr || spawn_srv { native_tmp(bp_cache_dir()) } else { "" }
        let bg_opt = if spawn_srv { opt_level } else if opt_level >= 1 { 1 } else { 0 }
        var bg_job: Thread = if spawn_ssr || spawn_srv {
            web_spawn_native_build(path, bg_pre, bg_opt)
        } else {
            thread.spawn(|| { 0 })
        }
        defer {
            let _ = bg_job.join()
            if str.len(bg_pre) > 0 { let _ = fs.remove(bg_pre) }
        }
        let cached_wasm = web_compile_client(path, opt_level, checked_arith)
        if str.len(cached_wasm) == 0 { return 1 }
        defer { let _ = fs.remove(cached_wasm) }
        let srv_fns = native_last_server_fn_count()
        let want_server = (force_server || srv_fns > 0) && !is_single_html
        if want_server {
            let pub_dir = fs.path_join(out_path, "public")
            if !bp_write_web_bundle(cached_wasm, pub_dir, stem) {
                io.eprintln(bp_last_error())
                return 1
            }
            var srv_bin = ""
            if spawn_srv {
                let _ = bg_job.join()
                if fs.is_file(bg_pre) && fs.file_size(bg_pre) > 0 { srv_bin = bg_pre }
            }
            if str.len(srv_bin) == 0 {
                srv_bin = web_compile_native_server_bin(path, opt_level, checked_arith)
            }
            if str.len(srv_bin) == 0 {
                if str.len(bp_last_error()) > 0 { io.eprintln(bp_last_error()) }
                return 1
            }
            defer { let _ = fs.remove(srv_bin) }
            let out_srv = fs.path_join(out_path, "server")
            if !fs.copy_file(srv_bin, out_srv) {
                io.eprintln(str.concat("error: cannot write ", out_srv))
                return 1
            }
            let _ = fs.chmod_exec(out_srv)
            let wsz = fs.file_size(cached_wasm)
            let dt = time.now_ns() - t0
            var sb = StringBuilder.with_capacity(192)
            sb.push_str("built full-stack web app -> ")
            sb.push_str(out_srv)
            sb.push_str(" + ")
            sb.push_str(pub_dir)
            sb.push_str("/ (")
            sb.push_i64(wsz / 1024)
            sb.push_str(" KB wasm, ")
            sb.push_i64(srv_fns)
            sb.push_str(" @server RPC")
            if srv_fns != 1 { sb.push_str("s") }
            sb.push_str(", live SSR in ")
            sb.push_str(format_ms_tenths(dt))
            sb.push_str(")")
            println(sb.finish())
            return 0
        }
        if !bp_write_web_bundle(cached_wasm, out_path, stem) {
            io.eprintln(bp_last_error())
            return 1
        }
        var ssr_pages: i64 = 0
        if !no_ssr {
            var ready_ssr = ""
            if spawn_ssr {
                let _ = bg_job.join()
                if fs.is_file(bg_pre) && fs.file_size(bg_pre) > 0 { ready_ssr = bg_pre }
            }
            if is_single_html {
                let tmp_ssr = fs.make_temp_dir("grace-ssr-")
                if str.len(tmp_ssr) == 0 { io.eprintln("error: unable to create a prerender directory"); return 1 }
                defer { let _ = fs.remove_all(tmp_ssr) }
                let n = web_ssr_prerender_bin(path, tmp_ssr, "", "", ready_ssr)
                if n > 0 {
                    let ssr_idx = fs.path_join(tmp_ssr, "index.html")
                    if fs.is_file(ssr_idx) {
                        let ssr_html = fs.read_text(ssr_idx)
                        if bp_inject_inline_web_into_ssr(ssr_html, cached_wasm, out_path) {
                            ssr_pages = 1
                        }
                    }
                }
            } else {
                let n = web_ssr_prerender_bin(path, out_path, "/grace_web.js", "/app.wasm", ready_ssr)
                if n > 0 { ssr_pages = n }
            }
        }
        let wsz = fs.file_size(cached_wasm)
        let dt = time.now_ns() - t0
        var sb = StringBuilder.with_capacity(160)
        sb.push_str("built web bundle -> ")
        sb.push_str(out_path)
        sb.push_str(" (")
        sb.push_i64(wsz / 1024)
        sb.push_str(" KB wasm")
        if ssr_pages > 0 {
            sb.push_str(", ")
            sb.push_i64(ssr_pages)
            sb.push_str(" SSR route")
            if ssr_pages != 1 { sb.push_str("s") }
        }
        sb.push_str(" in ")
        sb.push_str(format_ms_tenths(dt))
        sb.push_str(")")
        println(sb.finish())
        return 0
    }

    // Standalone Wasm exports have no browser host or UI startup.
    if is_wasm {
        let world = fs.path_stem(path)
        if str.len(out_path) == 0 {
            out_path = str.concat(world, if emit_component { ".component.wasm" } else { ".wasm" })
        }
        if !wasm_compile(path, fs.read_text(path), out_path, opt_level, checked_arith, if emit_component { world } else { "" }) { return 1 }
        let dt = time.now_ns() - t0
        var sb = StringBuilder.with_capacity(96)
        sb.push_str(if emit_component { "built wasm32-component -> " } else { "built wasm32 -> " })
        sb.push_str(out_path)
        sb.push_str(" (")
        sb.push_i64(fs.file_size(out_path))
        sb.push_str(" B in ")
        sb.push_str(format_ms_tenths(dt))
        sb.push_str(")")
        println(sb.finish())
        return 0
    }

    1
}

fn copy_dir_recursive(src_dir: str, dst_dir: str) -> i64 with fs.Read + fs.Write {
    if !fs.is_dir(src_dir) { return 0 }
    let _ = fs.mkdir_all(dst_dir)
    let entries = fs.list_dir(src_dir)
    var count: i64 = 0
    var i: i64 = 0
    while i < entries.len() {
        let name = entries.get(i)
        let sp = fs.path_join(src_dir, name)
        let dp = fs.path_join(dst_dir, name)
        if fs.is_dir(sp) {
            count += copy_dir_recursive(sp, dp)
        } else if fs.is_file(sp) {
            let _ = fs.copy_file(sp, dp)
            count += 1
        }
        i += 1
    }
    count
}

// `GRACE_WEB_PROFILE=1` prints the duration of each `grace web build` phase.
fn web_phase(name: str, t: i64) -> i64 {
    let now = time.now_ns()
    if sys.has_env("GRACE_WEB_PROFILE") {
        io.eprintln(str.concat("  phase   ", str.concat(name, str.concat(" ", format_ms_tenths(now - t)))))
    }
    now
}

// The generated API docs are current when their index is newer than every
// stdlib source and than the compiler which generated them.
fn web_std_docs_fresh(src_dir: str, index: str) -> bool with fs.Read {
    let stamp = fs.mtime_sec(index)
    if stamp <= 0 { return false }
    if sys.os() == "linux" && fs.mtime_sec("/proc/self/exe") >= stamp { return false }
    let files = fs.list_dir(src_dir)
    var i: i64 = 0
    while i < files.len() {
        let name = files.get(i)
        if str.ends_with(name, ".grace") && fs.mtime_sec(fs.path_join(src_dir, name)) >= stamp { return false }
        i += 1
    }
    true
}

fn cmd_web_build(site_dir: str, out_dir: str, force_server: bool) -> i64 with fs.Read + fs.Write {
    let t0 = time.now_ns()
    var tp = t0
    let site_pkg_root = pkg_find_root(site_dir)
    let site_pkg_ast = pkg_ast_load(site_pkg_root)
    if !site_pkg_ast.ok {
        io.eprintln(pkg_ast_format_error(site_pkg_root, site_pkg_ast))
        return 1
    }
    let site_checked_arith = pkg_ast_read_arith_policy(site_pkg_ast) == PKG_ARITH_TRAP
    if !fs.mkdir_all(out_dir) {
        io.eprintln(str.concat("error: cannot create ", out_dir))
        return 1
    }

    // 0. If building the official Grace site, auto-refresh Markdown stdlib API docs (`docs/std/*.md`)
    //    so `site/pages/std_docs.grace` embeds up-to-date API docs directly into the unified `std.ui` app.
    if str.eq(site_dir, "site") && fs.is_dir("std") && !web_std_docs_fresh("std", "docs/std/INDEX.md") {
        let _ = doc_generate_md_dir(
            "std",
            "docs/std",
            "std.",
            "Grace Standard Library",
            "https://github.com/egoist/grace/blob/master/std"
        )
        tp = web_phase("docs", tp)
    }

    // 1. If `<site_dir>/app.grace` exists, build the full `std.ui` WebAssembly app (`--target web --release`)
    //    and either emit a live SSR+RPC server (`<out>/server` + `<out>/public/`) if `@server fn`s / `--server`
    //    are present, or prerender all registered static routes to real HTML (SSG).
    let app_entry = fs.path_join(site_dir, "app.grace")
    let site_entry = fs.path_join(site_dir, "site.grace")
    let has_app = fs.is_file(app_entry)
    let has_site = fs.is_file(site_entry)
    let site_pre = if has_app && has_site { native_tmp(bp_cache_dir()) } else { "" }
    var site_build_job: Thread = if has_app && has_site {
        web_spawn_native_build(site_entry, site_pre, 0)
    } else {
        thread.spawn(|| { 0 })
    }
    defer {
        let _ = site_build_job.join()
        if str.len(site_pre) > 0 { let _ = fs.remove(site_pre) }
    }

    var app_wasm_bytes: i64 = 0
    var ssr_route_count: i64 = 0
    var srv_fn_count: i64 = 0
    var is_fullstack = false
    if has_app {
        let app_pkg_root = pkg_find_root(app_entry)
        let app_pkg_ast = pkg_ast_load(app_pkg_root)
        if !app_pkg_ast.ok {
            io.eprintln(pkg_ast_format_error(app_pkg_root, app_pkg_ast))
            return 1
        }
        let app_checked = pkg_ast_read_arith_policy(app_pkg_ast) == PKG_ARITH_TRAP
        // The static prerender binary compiles concurrently with the client at -O1
        // (finishes before Wasm -O3 on cold builds and speeds up SSR execution).
        let ssr_pre = native_tmp(bp_cache_dir())
        var ssr_job: Thread = web_spawn_native_build(app_entry, ssr_pre, 1)
        // The child publishes its output atomically, so presence means success.
        defer { let _ = ssr_job.join(); let _ = fs.remove(ssr_pre) }
        let cached_wasm = web_compile_client(app_entry, 3, app_checked)
        if str.len(cached_wasm) == 0 { return 1 }
        tp = web_phase("wasm", tp)
        defer { let _ = fs.remove(cached_wasm) }
        srv_fn_count = native_last_server_fn_count()
        is_fullstack = force_server || srv_fn_count > 0
        let app_title = if str.eq(site_dir, "site") {
            "Grace — A systems language that proves its own code"
        } else {
            fs.path_stem(app_entry)
        }
        let bundle_out = if is_fullstack { fs.path_join(out_dir, "public") } else { out_dir }
        if !bp_write_web_bundle(cached_wasm, bundle_out, app_title) {
            io.eprintln(bp_last_error())
            return 1
        }
        app_wasm_bytes = fs.file_size(cached_wasm)
        tp = web_phase("bundle", tp)
        var ln = StringBuilder.with_capacity(96)
        ln.push_str("  ui app  ")
        ln.push_str(app_entry)
        ln.push_str(" -> ")
        ln.push_str(bundle_out)
        ln.push_str("/app.wasm (")
        ln.push_i64(app_wasm_bytes / 1024)
        ln.push_str(" KB)")
        println(ln.finish())

        if is_fullstack {
            let srv_bin = web_compile_native_server_bin(app_entry, 3, app_checked)
            if str.len(srv_bin) == 0 {
                if str.len(bp_last_error()) > 0 { io.eprintln(bp_last_error()) }
                return 1
            }
            defer { let _ = fs.remove(srv_bin) }
            let out_srv = fs.path_join(out_dir, "server")
            if !fs.copy_file(srv_bin, out_srv) {
                io.eprintln(str.concat("error: cannot write ", out_srv))
                return 1
            }
            let _ = fs.chmod_exec(out_srv)
            var fln = StringBuilder.with_capacity(96)
            fln.push_str("  server  ")
            fln.push_str(out_srv)
            fln.push_str(" (")
            fln.push_i64(srv_fn_count)
            fln.push_str(" @server RPC")
            if srv_fn_count != 1 { fln.push_str("s") }
            fln.push_str(", live SSR)")
            println(fln.finish())
        } else {
            // 1b. Static Site Generation (SSR): prerender every route registered on `Router` to real static HTML!
            let _ = ssr_job.join()
            let ready = fs.is_file(ssr_pre) && fs.file_size(ssr_pre) > 0
            tp = web_phase("ssr-build", tp)
            ssr_route_count = web_ssr_prerender_bin(app_entry, out_dir, "/grace_web.js", "/app.wasm", if ready { ssr_pre } else { "" })
            tp = web_phase("ssr", tp)
            if ssr_route_count < 0 {
                io.eprintln("error: static SSR prerendering failed")
                return 1
            }
            var sln = StringBuilder.with_capacity(96)
            sln.push_str("  ssr     ")
            sln.push_i64(ssr_route_count)
            sln.push_str(" static HTML route")
            if ssr_route_count != 1 { sln.push_str("s") }
            sln.push_str(" prerendered -> ")
            sln.push_str(out_dir)
            println(sln.finish())
        }
    }

    // 2. Compile any Wasm32 browser islands with the standalone target
    let islands_src = fs.path_join(site_dir, "islands")
    let islands_out = fs.path_join(out_dir, "islands")
    var island_count: i64 = 0
    var island_bytes: i64 = 0
    if fs.is_dir(islands_src) {
        let _ = fs.mkdir_all(islands_out)
        let files = fs.list_dir(islands_src)
        var i: i64 = 0
        while i < files.len() {
            let fname = files.get(i)
            if str.ends_with(fname, ".grace") {
                let ipath = fs.path_join(islands_src, fname)
                let stem = fs.path_stem(fname)
                let dest = fs.path_join(islands_out, str.concat(stem, ".wasm"))
                if !wasm_compile(ipath, fs.read_text(ipath), dest, 1, false, "") { return 1 }
                let wbytes = fs.file_size(dest)
                var ln = StringBuilder.with_capacity(96)
                ln.push_str("  island  ")
                ln.push_str(ipath)
                ln.push_str(" -> ")
                ln.push_str(dest)
                ln.push_str(" (")
                ln.push_i64(wbytes)
                ln.push_str(" B)")
                println(ln.finish())
                island_count += 1
                island_bytes += wbytes
            }
            i += 1
        }
    }

    // 3. Copy static assets from `<site_dir>/public/`
    let pub_dest = if is_fullstack { fs.path_join(out_dir, "public") } else { out_dir }
    let copied = copy_dir_recursive(fs.path_join(site_dir, "public"), pub_dest)

    // 4. Compile & execute `<site_dir>/site.grace` if present (static companion pages / API docs / sitemap)
    if !has_site {
        if app_wasm_bytes == 0 {
            io.eprintln(str.concat("error: missing `", str.concat(app_entry, str.concat("` or `", str.concat(site_entry, "`")))))
            return 1
        }
    } else {
        var bin = ""
        if str.len(site_pre) > 0 {
            let _ = site_build_job.join()
            if fs.is_file(site_pre) && fs.file_size(site_pre) > 0 { bin = site_pre }
        }
        if str.len(bin) == 0 {
            bin = web_compile_native_server_bin(site_entry, 0, site_checked_arith)
        }
        if str.len(bin) == 0 { return 1 }
        defer { let _ = fs.remove(bin) }
        let _ = sys.set_env("GRACE_WEB_OUT", out_dir)
        let self_bin = sys.arg(0)
        if str.len(self_bin) > 0 {
            let resolved = sys.find_in_path(self_bin)
            if str.len(resolved) > 0 {
                let _ = sys.set_env("GRACE_BIN", fs.abs_path(resolved))
            }
        }
        var argv = StrVec.with_capacity(1)
        argv.push(bin)
        let rc = sys.exec_argv(argv)
        if rc != 0 { return rc }
        tp = web_phase("site", tp)
    }

    let dt = time.now_ns() - t0
    var sum = StringBuilder.with_capacity(160)
    sum.push_str("built Grace site -> ")
    sum.push_str(out_dir)
    sum.push_str(" in ")
    sum.push_str(format_ms_tenths(dt))
    sum.push_str(" (")
    if app_wasm_bytes > 0 {
        sum.push_str("std.ui web app = ")
        sum.push_i64(app_wasm_bytes / 1024)
        sum.push_str(" KB wasm, ")
        if ssr_route_count > 0 {
            sum.push_i64(ssr_route_count)
            sum.push_str(" SSR HTML routes, ")
        }
    }
    if island_count > 0 {
        sum.push_i64(island_count)
        sum.push_str(" wasm islands = ")
        sum.push_i64(island_bytes)
        sum.push_str(" B, ")
    }
    sum.push_i64(copied)
    sum.push_str(" static assets, zero Rust/Node/JS framework)")
    println(sum.finish())
    0
}

fn print_web_usage() {
    println("usage: grace web <build|dev> [dir] [flags]")
    println("")
    println("Build a Grace website, or build and serve it locally with `dev`.")
    println("The directory defaults to `site`.")
    println("")
    println("    -o, --out <dir>          Output directory (default: <dir>/dist)")
    println("    --port, -p <N>           Port for `web dev` (default: 3000)")
    println("    --server                 Emit a live SSR + `@server` RPC server binary")
    println("    --help, -h               Print this help")
}

fn cmd_web(argc: i64) -> i64 with fs.Read + fs.Write + net.Listen {
    if argc < 3 {
        io.eprintln("usage: grace web <build|dev> [dir] [-o out_dir] [--port N] [--server]")
        return 1
    }
    let sub = sys.arg(2)
    if str.eq(sub, "--help") || str.eq(sub, "-h") { print_web_usage(); return 0 }
    var site_dir: str = "site"
    var has_dir = false
    var out_dir: str = ""
    var port: i64 = 3000
    var force_server = false

    var i: i64 = 3
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--help") || str.eq(a, "-h") {
            print_web_usage()
            return 0
        } else if str.eq(a, "-o") || str.eq(a, "--out") {
            if i + 1 < argc { i += 1; out_dir = sys.arg(i) }
        } else if str.eq(a, "--port") || str.eq(a, "-p") {
            if i + 1 < argc { i += 1; port = str.parse_i64_or(sys.arg(i), 3000) }
        } else if str.eq(a, "--server") {
            force_server = true
        } else if !has_dir && !str.starts_with(a, "-") {
            site_dir = a
            has_dir = true
        } else {
            io.eprintln(str.concat("error: unexpected web argument `", str.concat(a, "` (run `grace web --help`)")))
            return 1
        }
        i += 1
    }
    if str.len(out_dir) == 0 { out_dir = fs.path_join(site_dir, "dist") }

    if str.eq(sub, "build") {
        return cmd_web_build(site_dir, out_dir, force_server)
    }
    if str.eq(sub, "dev") {
        let rc = cmd_web_build(site_dir, out_dir, force_server)
        if rc != 0 { return rc }
        let srv_bin = fs.path_join(out_dir, "server")
        let pub_dir = fs.path_join(out_dir, "public")
        if fs.is_file(srv_bin) && fs.is_dir(pub_dir) {
            var msg = StringBuilder.with_capacity(96)
            msg.push_str("serving live SSR+RPC app on http://127.0.0.1:")
            msg.push_i64(port)
            println(msg.finish())
            let _ = sys.set_env("GRACE_SERVER_PORT", str.from_i64(port))
            let _ = sys.set_env("GRACE_SERVER_STATIC", pub_dir)
            var sargv = StrVec.with_capacity(1)
            sargv.push(srv_bin)
            return sys.exec_argv(sargv)
        }
        var msg = StringBuilder.with_capacity(64)
        msg.push_str("serving ")
        msg.push_str(out_dir)
        msg.push_str(" on http://127.0.0.1:")
        msg.push_i64(port)
        println(msg.finish())
        let _ = http.serve_dir(port, out_dir)
        return 0
    }
    io.eprintln(str.concat("error: unknown web subcommand `", str.concat(sub, "`")))
    1
}

fn main() -> i64 with fs.Read + fs.Write + net.Listen {
    let argc = sys.argc()
    if argc < 2 {
        print_help()
        return 0
    }
    let cmd = sys.arg(1)
    if str.eq(cmd, "--version") || str.eq(cmd, "-V") || str.eq(cmd, "version") {
        print_version()
        return 0
    }
    if str.eq(cmd, "--help") || str.eq(cmd, "-h") || str.eq(cmd, "help") {
        print_help()
        return 0
    }
    if str.eq(cmd, "new") {
        return cmd_pkg_new(argc)
    }
    if str.eq(cmd, "add") {
        return cmd_pkg_add(argc, 2)
    }
    if str.eq(cmd, "install") {
        return cmd_pkg_install_cli(argc, 2)
    }
    if str.eq(cmd, "remove") {
        if argc < 3 { io.eprintln("usage: grace remove <alias>"); return 1 }
        return cmd_pkg_remove(sys.arg(2))
    }
    if str.eq(cmd, "pkg") {
        return cmd_pkg(argc)
    }
    if str.eq(cmd, "check") {
        var cpath: str = ""
        var target = native_host()
        var ai = 2
        while ai < argc {
            let arg = sys.arg(ai)
            if str.eq(arg, "--target") {
                ai += 1
                if ai >= argc { io.eprintln("error: missing target"); return 1 }
                target = native_target(bp_normalize_target(sys.arg(ai)))
                if target == NATIVE_NONE { io.eprintln("error: unsupported check target " + sys.arg(ai)); return 1 }
            } else if str.eq(arg, "--message-format") {
                ai += 1
                if ai >= argc { io.eprintln("error: missing message format"); return 1 }
                if !cli_set_message_format(sys.arg(ai)) { return 1 }
            } else if str.starts_with(arg, "--message-format=") {
                if !cli_set_message_format(str.slice(arg, 17, str.len(arg))) { return 1 }
            } else if str.len(cpath) == 0 && !str.starts_with(arg, "-") {
                cpath = arg
            } else {
                io.eprintln("error: unexpected check argument " + arg)
                return 1
            }
            ai += 1
        }
        if str.len(cpath) == 0 {
            let cwd_root = pkg_find_root(sys.cwd())
            if str.len(cwd_root) > 0 && !pkg_validate_manifest(cwd_root) { return 1 }
            cpath = pkg_resolve_default_entry(sys.cwd())
        }
        if str.len(cpath) == 0 { io.eprintln("usage: grace check [file] [--target target]"); return 1 }
        return cmd_check(cpath, target)
    }
    if str.eq(cmd, "test") {
        if argc < 3 { io.eprintln("usage: grace test <file> [-k SUBSTR] [--seed N] [--replay N]"); return 1 }
        return cmd_test(argc)
    }
    if str.eq(cmd, "bench") { return cmd_bench(argc) }
    if str.eq(cmd, "profile") { return cmd_profile(argc) }
    if str.eq(cmd, "run") { return cmd_run(argc) }
    if str.eq(cmd, "build") { return cmd_build(argc) }
    if str.eq(cmd, "web") { return cmd_web(argc) }
    if str.eq(cmd, "doc") { return cmd_doc(argc) }
    if str.eq(cmd, "api") { return cmd_api(argc) }
    if str.eq(cmd, "fmt") {
        var check_only = false
        var fpath: str = ""
        var i: i64 = 2
        while i < argc {
            let a = sys.arg(i)
            if str.eq(a, "--check") { check_only = true }
            else { fpath = a }
            i += 1
        }
        if str.len(fpath) == 0 { io.eprintln("usage: grace fmt [--check] <file>"); return 1 }
        return cmd_fmt(fpath, check_only)
    }
    if str.eq(cmd, "lint") {
        var fix = false
        var lpath: str = ""
        var i: i64 = 2
        while i < argc {
            let a = sys.arg(i)
            if str.eq(a, "--fix") { fix = true }
            else if str.eq(a, "--message-format") {
                i += 1
                if i >= argc { io.eprintln("error: missing message format"); return 1 }
                if !cli_set_message_format(sys.arg(i)) { return 1 }
            } else if str.starts_with(a, "--message-format=") {
                if !cli_set_message_format(str.slice(a, 17, str.len(a))) { return 1 }
            }
            else { lpath = a }
            i += 1
        }
        if str.len(lpath) == 0 { io.eprintln("usage: grace lint [--fix] <file>"); return 1 }
        return cmd_lint(lpath, fix)
    }
    if str.eq(cmd, "audit") {
        var strict = false
        var strict_prod = false
        var fpath: str = ""
        var i: i64 = 2
        while i < argc {
            let a = sys.arg(i)
            if str.eq(a, "--strict-ffi") { strict = true }
            else if str.eq(a, "--strict-prod") { strict_prod = true }
            else if str.len(fpath) == 0 { fpath = a }
            else { io.eprintln(str.concat("error: unexpected audit argument ", a)); return 1 }
            i += 1
        }
        if str.len(fpath) == 0 { io.eprintln("usage: grace audit <file> [--strict-ffi] [--strict-prod]"); return 1 }
        return cmd_audit(fpath, strict, strict_prod)
    }
    if str.eq(cmd, "opt-check") { return cmd_opt_check(argc) }
    if str.eq(cmd, "repl") { return cmd_repl() }
    if str.eq(cmd, "lsp") { return cmd_lsp() }

    io.eprintln(str.concat("error: unknown command `", str.concat(cmd, "` (run `grace --help`)")))
    1
}
