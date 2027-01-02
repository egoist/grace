// tests/pkg_dep_grants_tests.grace — Per-dependency `ffi:` grants are enforced
// by the checker and intersected with the root manifest policy.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct CheckRes {
    exit_code: i64,
    stderr: str,
}

fn run_check(gbin: str, cwd: str, cache: str, entry: str) -> CheckRes with fs.Read + fs.Write {
    let old_cwd = sys.cwd()
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = sys.env("GRACE_CACHE_DIR")
    let _ = sys.chdir(cwd)
    let _ = sys.set_env("GRACE_CACHE_DIR", cache)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("check")
    argv.push(entry)
    let rc = sys.exec_capture(argv)
    let err = sys.last_stderr()
    let _ = sys.chdir(old_cwd)
    if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
    else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    CheckRes { exit_code: rc, stderr: err }
}

fn setup(dir: str, dep_grant: str, root_policy: str, dep_src: str) with fs.Write {
    let dep = fs.path_join(dir, "foreign")
    let app = fs.path_join(dir, "app")
    let _ = fs.mkdir_all(fs.path_join(dep, "src"))
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.write_text(fs.path_join(dep, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"), dep_src)
    let root_ffi = if str.len(root_policy) > 0 { str.concat("    ffi: ", str.concat(root_policy, "\n")) } else { "" }
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        root_ffi +
        "    deps: {\n        \"foreign\": Dep { path: \"../foreign\", " + dep_grant + " }\n    }\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use foreign\nfn main() -> i64 { foreign.ping() }\n")
}

test "per-dep ffi grants enforce Deny, SandboxWasm and TrustedNative allowlists" {
    let dir = fs.path_join(sys.temp_dir(), "grace_dep_grants_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let app = fs.path_join(dir, "app")
    let cache = fs.path_join(dir, "cache")
    let gbin = grace_bin()

    let native_lib = "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\npub fn ping() -> i64 { 7 }\n"

    setup(dir, "ffi: .Deny", "", native_lib)
    let r_deny = run_check(gbin, app, cache, "src/main.grace")
    assert r_deny.exit_code != 0, r_deny.stderr
    assert str.contains(r_deny.stderr, "ffi_policy_denied"), r_deny.stderr

    setup(dir, "ffi: .SandboxWasm", "", native_lib)
    let r_sandbox = run_check(gbin, app, cache, "src/main.grace")
    assert r_sandbox.exit_code != 0, r_sandbox.stderr
    assert str.contains(r_sandbox.stderr, "ffi_policy_denied"), r_sandbox.stderr

    let sandbox_lib = "extern (sandbox: wasm) \"plugin\" {\n    fn calc(x: i64) -> i64\n}\npub fn ping() -> i64 { 7 }\n"
    setup(dir, "ffi: .SandboxWasm", "", sandbox_lib)
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0

    setup(dir, "ffi: .TrustedNative([\"m\"])", "", native_lib)
    let r_lib = run_check(gbin, app, cache, "src/main.grace")
    assert r_lib.exit_code != 0, r_lib.stderr
    assert str.contains(r_lib.stderr, "ffi_policy_denied"), r_lib.stderr

    setup(dir, "ffi: .TrustedNative([\"libc\"])", "", native_lib)
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0

    // Root policy and per-dep grants intersect: root .Deny cannot be escalated.
    setup(dir, "ffi: .TrustedNative([\"libc\"])", ".Deny", native_lib)
    let r_intersect = run_check(gbin, app, cache, "src/main.grace")
    assert r_intersect.exit_code != 0, r_intersect.stderr
    assert str.contains(r_intersect.stderr, "ffi_policy_denied"), r_intersect.stderr

    // Root TrustedNative(["libc", "libssl"]) + dep TrustedNative(["m"]) must
    // intersect and reject dep's `extern (trusted: native) "libc"`.
    setup(dir, "ffi: .TrustedNative([\"m\"])", ".TrustedNative([\"libc\", \"libssl\"])", native_lib)
    let r_tn_inter = run_check(gbin, app, cache, "src/main.grace")
    assert r_tn_inter.exit_code != 0, r_tn_inter.stderr
    assert str.contains(r_tn_inter.stderr, "ffi_policy_denied"), r_tn_inter.stderr
    assert str.contains(r_tn_inter.stderr, "foreign"), r_tn_inter.stderr

    // Empty TrustedNative([]) must reject any native library.
    setup(dir, "ffi: .TrustedNative([])", ".TrustedNative([\"libc\"])", native_lib)
    let r_empty_dep = run_check(gbin, app, cache, "src/main.grace")
    assert r_empty_dep.exit_code != 0, r_empty_dep.stderr
    assert str.contains(r_empty_dep.stderr, "ffi_policy_denied"), r_empty_dep.stderr

    setup(dir, "ffi: .TrustedNative([\"libc\"])", ".TrustedNative([])", native_lib)
    let r_empty_root = run_check(gbin, app, cache, "src/main.grace")
    assert r_empty_root.exit_code != 0, r_empty_root.stderr
    assert str.contains(r_empty_root.stderr, "ffi_policy_denied"), r_empty_root.stderr

    // Unannotated `extern "C"` without a library name must be rejected under TrustedNative(...).
    let unannot_lib = "extern \"C\" {\n    fn getpid() -> i64\n}\npub fn ping() -> i64 { 7 }\n"
    setup(dir, "ffi: .TrustedNative([\"libc\"])", ".TrustedNative([\"libc\"])", unannot_lib)
    let r_unannot = run_check(gbin, app, cache, "src/main.grace")
    assert r_unannot.exit_code != 0, r_unannot.stderr
    assert str.contains(r_unannot.stderr, "ffi_policy_denied"), r_unannot.stderr
}

test "single-line deps manifest enforces Dep.caps and Dep.ffi and deps: {} does not hide root ffi" {
    let dir = fs.path_join(sys.temp_dir(), "grace_singleline_deps_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let dep = fs.path_join(dir, "dep")
    let app = fs.path_join(dir, "app")
    let cache = fs.path_join(dir, "cache")
    let gbin = grace_bin()
    let _ = fs.mkdir_all(fs.path_join(dep, "src"))
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.write_text(fs.path_join(dep, "package.grace"),
        "Package {\n    name: \"dep\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: [.FsRead]\n" +
        "    deps: { \"dep\": Dep { path: \"../dep\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use dep\nfn main() -> i64 { 0 }\n")

    // Single-line dep caps: [] rejects fs.Read in dep.
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"),
        "use std.fs\npub fn r() with fs.Read { let _ = fs.read_text(\"x\") }\n")
    let r_cap = run_check(gbin, app, cache, "src/main.grace")
    assert r_cap.exit_code != 0, r_cap.stderr
    assert str.contains(r_cap.stderr, "undeclared_capability"), r_cap.stderr

    // Single-line dep ffi: .Deny rejects extern in dep.
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"),
        "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\npub fn r() -> i64 { 1 }\n")
    let r_ffi = run_check(gbin, app, cache, "src/main.grace")
    assert r_ffi.exit_code != 0, r_ffi.stderr
    assert str.contains(r_ffi.stderr, "ffi_policy_denied"), r_ffi.stderr

    // Single-line `deps: {}` followed by root `ffi: .Deny` must still enforce root `ffi: .Deny`.
    let app2 = fs.path_join(dir, "app2")
    let _ = fs.mkdir_all(fs.path_join(app2, "src"))
    let _ = fs.write_text(fs.path_join(app2, "package.grace"),
        "Package {\n    name: \"app2\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: {}\n    ffi: .Deny\n}\n")
    let _ = fs.write_text(fs.path_join(app2, "src/main.grace"),
        "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\nfn main() -> i64 { 0 }\n")
    let r_after_empty = run_check(gbin, app2, cache, "src/main.grace")
    assert r_after_empty.exit_code != 0, r_after_empty.stderr
    assert str.contains(r_after_empty.stderr, "ffi_policy_denied"), r_after_empty.stderr
}

fn write_tree(dir: str, app_manifest: str, trans_src: str) with fs.Write {
    let foreign = fs.path_join(dir, "foreign")
    let trans = fs.path_join(dir, "trans")
    let app = fs.path_join(dir, "app")
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))
    let _ = fs.mkdir_all(fs.path_join(trans, "src"))
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    deps: { \"trans\": Dep { path: \"../trans\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"),
        "use trans\npub fn ping() -> i64 { trans.anchor() }\n")
    let _ = fs.write_text(fs.path_join(trans, "package.grace"),
        "Package {\n    name: \"trans\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n}\n")
    let _ = fs.write_text(fs.path_join(trans, "src/lib.grace"), trans_src)
    let _ = fs.write_text(fs.path_join(app, "package.grace"), app_manifest)
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use foreign\nfn main() -> i64 { foreign.ping() }\n")
}

fn dep_manifest(dep_caps: str, grant_caps: str) -> str {
    "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
    "    caps: [.Env, .Process, .NetHttp, .NetTcp]\n" +
    "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: " + dep_caps + ", ffi: .Deny } }\n" +
    "    grants: [Grant { via: [\"foreign\", \"trans\"], caps: " + grant_caps + ", ffi: .Deny }]\n}\n"
}

fn hop_callee(dir: str, gbin: str, app: str, cache: str, trans_caps: str, leaf_caps: str, trans_src: str, leaf_src: str) -> CheckRes with fs.Read + fs.Write {
    let manifest =
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: [.Env, .Process, .NetHttp, .NetTcp]\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [\n" +
        "        Grant { via: [\"foreign\", \"trans\"], caps: " + trans_caps + ", ffi: .Deny },\n" +
        "        Grant { via: [\"foreign\", \"trans\", \"leaf\"], caps: " + leaf_caps + ", ffi: .Deny }\n" +
        "    ]\n}\n"
    write_tree(dir, manifest, "use leaf\n" + trans_src)
    let trans = fs.path_join(dir, "trans")
    let leaf = fs.path_join(dir, "leaf")
    let _ = fs.mkdir_all(fs.path_join(leaf, "src"))
    let _ = fs.write_text(fs.path_join(trans, "package.grace"),
        "Package {\n    name: \"trans\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n" +
        "    deps: { \"leaf\": Dep { path: \"../leaf\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(leaf, "package.grace"),
        "Package {\n    name: \"leaf\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n}\n")
    let _ = fs.write_text(fs.path_join(leaf, "src/lib.grace"), leaf_src)
    run_check(gbin, app, cache, "src/main.grace")
}

fn cell(dir: str, gbin: str, app: str, cache: str, dep_caps: str, grant_caps: str, foreign_src: str, trans_src: str) -> CheckRes with fs.Read + fs.Write {
    write_tree(dir, dep_manifest(dep_caps, grant_caps), trans_src)
    let _ = fs.write_text(fs.path_join(dir, "foreign/src/lib.grace"), foreign_src)
    run_check(gbin, app, cache, "src/main.grace")
}

test "Dep.caps and Grant.caps still bind with attenuation and unmapped handlers" {
    let dir = fs.path_join(sys.temp_dir(), "grace_dep_cap_enf_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let app = fs.path_join(dir, "app")
    let cache = fs.path_join(dir, "cache")
    let gbin = grace_bin()
    let ping = "pub fn ping() -> i64 { 1 }\n"
    let anchor = "pub fn anchor() -> i64 { 1 }\n"
    let quiet =
        "effect Note { fn ping(n: i64) }\n" +
        "handler Quiet for Note { fn ping(n: i64) {} }\n"

    // The attenuation itself is the requirement. No function row can fail first.
    let d_keys = cell(dir, gbin, app, cache, "[]", "[]",
        ping + "test \"deny keys\" { with env.allow_keys([\"X\"]) { let _ = 0 } }\n", anchor)
    assert d_keys.exit_code != 0, d_keys.stderr
    assert str.contains(d_keys.stderr, "undeclared_capability"), d_keys.stderr
    assert str.contains(d_keys.stderr, "env.allow_keys"), d_keys.stderr

    let d_bins = cell(dir, gbin, app, cache, "[]", "[]",
        ping + "test \"deny bins\" { with proc.allow_bins([\"true\"]) { let _ = 0 } }\n", anchor)
    assert d_bins.exit_code != 0, d_bins.stderr
    assert str.contains(d_bins.stderr, "undeclared_capability"), d_bins.stderr
    assert str.contains(d_bins.stderr, "proc.allow_bins"), d_bins.stderr

    let d_hosts = cell(dir, gbin, app, cache, "[]", "[]",
        ping + "test \"deny hosts\" { with net.allow_hosts([\"h\"]) { let _ = 0 } }\n", anchor)
    assert d_hosts.exit_code != 0, d_hosts.stderr
    assert str.contains(d_hosts.stderr, "undeclared_capability"), d_hosts.stderr
    assert str.contains(d_hosts.stderr, "net.allow_hosts"), d_hosts.stderr

    let d_quiet = cell(dir, gbin, app, cache, "[]", "[]",
        quiet + ping + "test \"deny quiet\" { with Quiet { with env.allow_keys([\"X\"]) { let _ = 0 } } }\n", anchor)
    assert d_quiet.exit_code != 0, d_quiet.stderr
    assert str.contains(d_quiet.stderr, "undeclared_capability"), d_quiet.stderr
    assert str.contains(d_quiet.stderr, "env.allow_keys"), d_quiet.stderr

    let a_keys = cell(dir, gbin, app, cache, "[.Env]", "[]",
        ping + "test \"allow keys\" { with env.allow_keys([\"X\"]) { let _ = 0 } }\n", anchor)
    assert a_keys.exit_code == 0, a_keys.stderr

    let a_http = cell(dir, gbin, app, cache, "[.NetHttp]", "[]",
        ping + "test \"allow http\" { with net.allow_hosts([\"h\"]) { let _ = 0 } }\n", anchor)
    assert a_http.exit_code == 0, a_http.stderr

    // Direct dep holds only net.Http. allow_hosts must not satisfy a callee
    // whose own grant includes net.Tcp.
    let d_tcp = cell(dir, gbin, app, cache, "[.NetHttp]", "[.NetTcp]",
        "use trans\n" + ping +
        "test \"deny tcp\" { with net.allow_hosts([\"h\"]) { let _ = trans.need_tcp() } }\n",
        "pub fn need_tcp() -> i64 with net.Tcp { 0 }\n" + anchor)
    assert d_tcp.exit_code != 0, d_tcp.stderr
    assert str.contains(d_tcp.stderr, "undeclared_capability"), d_tcp.stderr
    assert str.contains(d_tcp.stderr, "net.Tcp"), d_tcp.stderr

    let d_http = cell(dir, gbin, app, cache, "[.NetTcp]", "[.NetHttp]",
        "use trans\n" + ping +
        "test \"deny http\" { with net.allow_hosts([\"h\"]) { let _ = trans.need_http() } }\n",
        "pub fn need_http() -> i64 with net.Http { 0 }\n" + anchor)
    assert d_http.exit_code != 0, d_http.stderr
    assert str.contains(d_http.stderr, "undeclared_capability"), d_http.stderr
    assert str.contains(d_http.stderr, "net.Http"), d_http.stderr

    // One hop: the test lives in trans. The Grant, not a function row, decides.
    let g_deny = cell(dir, gbin, app, cache, "[]", "[]",
        "use trans\n" + ping, anchor + "test \"grant deny\" { with env.allow_keys([\"X\"]) { let _ = 0 } }\n")
    assert g_deny.exit_code != 0, g_deny.stderr
    assert str.contains(g_deny.stderr, "undeclared_capability"), g_deny.stderr
    assert str.contains(g_deny.stderr, "env.allow_keys"), g_deny.stderr

    let g_allow = cell(dir, gbin, app, cache, "[]", "[.Env]",
        "use trans\n" + ping, anchor + "test \"grant allow\" { with env.allow_keys([\"X\"]) { let _ = 0 } }\n")
    assert g_allow.exit_code == 0, g_allow.stderr

    let g_hosts = cell(dir, gbin, app, cache, "[]", "[.NetHttp]",
        "use trans\n" + ping, anchor + "test \"grant hosts\" { with net.allow_hosts([\"h\"]) { let _ = 0 } }\n")
    assert g_hosts.exit_code == 0, g_hosts.stderr
    let g_hosts_tcp = cell(dir, gbin, app, cache, "[]", "[.NetTcp]",
        "use trans\n" + ping, anchor + "test \"grant hosts tcp\" { with net.allow_hosts([\"h\"]) { let _ = 0 } }\n")
    assert g_hosts_tcp.exit_code == 0, g_hosts_tcp.stderr

    let g_bins = cell(dir, gbin, app, cache, "[]", "[]",
        "use trans\n" + ping, anchor + "test \"grant deny bins\" { with proc.allow_bins([\"true\"]) { let _ = 0 } }\n")
    assert g_bins.exit_code != 0, g_bins.stderr
    assert str.contains(g_bins.stderr, "undeclared_capability"), g_bins.stderr
    assert str.contains(g_bins.stderr, "proc.allow_bins"), g_bins.stderr

    let g_hosts_deny = cell(dir, gbin, app, cache, "[]", "[]",
        "use trans\n" + ping, anchor + "test \"grant deny hosts\" { with net.allow_hosts([\"h\"]) { let _ = 0 } }\n")
    assert g_hosts_deny.exit_code != 0, g_hosts_deny.stderr
    assert str.contains(g_hosts_deny.stderr, "undeclared_capability"), g_hosts_deny.stderr
    assert str.contains(g_hosts_deny.stderr, "net.allow_hosts"), g_hosts_deny.stderr

    let g_quiet = cell(dir, gbin, app, cache, "[]", "[]",
        "use trans\n" + ping, quiet + anchor + "test \"grant deny quiet\" { with Quiet { with env.allow_keys([\"X\"]) { let _ = 0 } } }\n")
    assert g_quiet.exit_code != 0, g_quiet.stderr
    assert str.contains(g_quiet.stderr, "undeclared_capability"), g_quiet.stderr
    assert str.contains(g_quiet.stderr, "env.allow_keys"), g_quiet.stderr

    // The callee's own grant holds the other net capability. The hop still must not receive it.
    let hop_tcp = hop_callee(dir, gbin, app, cache, "[.NetHttp]", "[.NetTcp]",
        anchor + "test \"hop deny tcp\" { with net.allow_hosts([\"h\"]) { let _ = leaf.need_tcp() } }\n",
        "pub fn need_tcp() -> i64 with net.Tcp { 0 }\n")
    assert hop_tcp.exit_code != 0, hop_tcp.stderr
    assert str.contains(hop_tcp.stderr, "undeclared_capability"), hop_tcp.stderr
    assert str.contains(hop_tcp.stderr, "net.Tcp"), hop_tcp.stderr
    let hop_http = hop_callee(dir, gbin, app, cache, "[.NetTcp]", "[.NetHttp]",
        anchor + "test \"hop deny http\" { with net.allow_hosts([\"h\"]) { let _ = leaf.need_http() } }\n",
        "pub fn need_http() -> i64 with net.Http { 0 }\n")
    assert hop_http.exit_code != 0, hop_http.stderr
    assert str.contains(hop_http.stderr, "undeclared_capability"), hop_http.stderr
    assert str.contains(hop_http.stderr, "net.Http"), hop_http.stderr
}
