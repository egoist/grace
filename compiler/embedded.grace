// compiler/embedded.grace — Embedded standard library and bootstrap runtime sources.
//
// Embedded at compile time via `include_str(...)` directly into `.rodata`, so the
// self-hosted `grace` binary runs standalone from any directory with zero external files.

use std.str

pub const GRACE_VERSION: str = "0.5.6"

pub fn embedded_std_source(name: str) -> str {
    if str.eq(name, "prelude")     { return include_str("std/prelude.grace") }
    if str.eq(name, "ops")         { return include_str("std/ops.grace") }
    if str.eq(name, "iter")        { return include_str("std/iter.grace") }
    if str.eq(name, "effects")     { return include_str("std/effects.grace") }
    if str.eq(name, "effects_rt")  { return include_str("std/effects_rt.grace") }
    if str.eq(name, "memfs")       { return include_str("std/memfs.grace") }
    if str.eq(name, "mem")         { return include_str("std/mem.grace") }
    if str.eq(name, "ffi")         { return include_str("std/ffi.grace") }
    if str.eq(name, "wasm_sandbox") { return include_str("std/wasm_sandbox.grace") }
    if str.eq(name, "hint")        { return include_str("std/hint.grace") }
    if str.eq(name, "simd")        { return include_str("std/simd.grace") }
    if str.eq(name, "math")        { return include_str("std/math.grace") }
    if str.eq(name, "bits")        { return include_str("std/bits.grace") }
    if str.eq(name, "bytes")       { return include_str("std/bytes.grace") }
    if str.eq(name, "str")         { return include_str("std/str.grace") }
    if str.eq(name, "collections") { return include_str("std/collections.grace") }
    if str.eq(name, "sort")        { return include_str("std/sort.grace") }
    if str.eq(name, "hash")        { return include_str("std/hash.grace") }
    if str.eq(name, "crypto")      { return include_str("std/crypto.grace") }
    if str.eq(name, "enc")         { return include_str("std/enc.grace") }
    if str.eq(name, "json")        { return include_str("std/json.grace") }
    if str.eq(name, "toml")        { return include_str("std/toml.grace") }
    if str.eq(name, "yaml")        { return include_str("std/yaml.grace") }
    if str.eq(name, "io")          { return include_str("std/io.grace") }
    if str.eq(name, "fs")          { return include_str("std/fs.grace") }
    if str.eq(name, "time")        { return include_str("std/time.grace") }
    if str.eq(name, "rand")        { return include_str("std/rand.grace") }
    if str.eq(name, "sync")        { return include_str("std/sync.grace") }
    if str.eq(name, "task")        { return include_str("std/task.grace") }
    if str.eq(name, "thread")      { return include_str("std/thread.grace") }
    if str.eq(name, "test")        { return include_str("std/test.grace") }
    if str.eq(name, "prop")        { return include_str("std/prop.grace") }
    if str.eq(name, "verify")      { return include_str("std/verify.grace") }
    if str.eq(name, "web")         { return include_str("std/web.grace") }
    if str.eq(name, "ui")          { return include_str("std/ui.grace") }
    if str.eq(name, "http")        { return include_str("std/http.grace") }
    if str.eq(name, "net")         { return include_str("std/net.grace") }
    if str.eq(name, "tls")         { return include_str("std/tls.grace") }
    if str.eq(name, "ws")          { return include_str("std/ws.grace") }
    if str.eq(name, "sse")         { return include_str("std/sse.grace") }
    if str.eq(name, "h2")          { return include_str("std/h2.grace") }
    if str.eq(name, "sys")         { return include_str("std/sys.grace") }
    if str.eq(name, "term")        { return include_str("std/term.grace") }
    if str.eq(name, "sandbox")     { return include_str("std/sandbox.grace") }
    if str.eq(name, "cli")         { return include_str("std/cli.grace") }
    if str.eq(name, "regex")       { return include_str("std/regex.grace") }
    if str.eq(name, "ann")         { return include_str("std/ann.grace") }
    if str.eq(name, "gguf")        { return include_str("std/gguf.grace") }
    if str.eq(name, "sqlite")      { return include_str("std/sqlite.grace") }
    if str.eq(name, "postgres")    { return include_str("std/postgres.grace") }
    if str.eq(name, "bigint")          { return include_str("std/bigint.grace") }
    if str.eq(name, "cli_pure")        { return include_str("std/cli_pure.grace") }
    if str.eq(name, "collections_ext") { return include_str("std/collections_ext.grace") }
    if str.eq(name, "compress")        { return include_str("std/compress.grace") }
    if str.eq(name, "crypto_pure")     { return include_str("std/crypto_pure.grace") }
    if str.eq(name, "csv")             { return include_str("std/csv.grace") }
    if str.eq(name, "datetime")        { return include_str("std/datetime.grace") }
    if str.eq(name, "json_pure")       { return include_str("std/json_pure.grace") }
    if str.eq(name, "log")             { return include_str("std/log.grace") }
    if str.eq(name, "regex_pure")      { return include_str("std/regex_pure.grace") }
    if str.eq(name, "rt_alloc")        { return include_str("std/rt_alloc.grace") }
    if str.eq(name, "rt_entropy")  { return include_str("std/rt_entropy.grace") }
    if str.eq(name, "ui_router_pure") { return include_str("std/ui_router_pure.grace") }
    if str.eq(name, "rt_core")         { return include_str("std/rt_core.grace") }
    if str.eq(name, "rt_fs_sys_time")  { return include_str("std/rt_fs_sys_time.grace") }
    if str.eq(name, "rt_linux")        { return include_str("std/rt_linux.grace") }
    if str.eq(name, "rt_net_http")     { return include_str("std/rt_net_http.grace") }
    if str.eq(name, "rt_str")          { return include_str("std/rt_str.grace") }
    if str.eq(name, "rt_swisstable")   { return include_str("std/rt_swisstable.grace") }
    if str.eq(name, "ui_pure")         { return include_str("std/ui_pure.grace") }
    if str.eq(name, "url")             { return include_str("std/url.grace") }
    if str.eq(name, "uuid")            { return include_str("std/uuid.grace") }
    if str.eq(name, "web_pure")        { return include_str("std/web_pure.grace") }
    if str.eq(name, "rt_calendar")     { return include_str("std/rt_calendar.grace") }
    if str.eq(name, "rt_common")       { return include_str("std/rt_common.grace") }
    if str.eq(name, "rt_darwin")       { return include_str("std/rt_darwin.grace") }
    if str.eq(name, "rt_darwin_fs")    { return include_str("std/rt_darwin_fs.grace") }
    if str.eq(name, "rt_darwin_abi")   { return include_str("std/rt_darwin_abi.grace") }
    if str.eq(name, "rt_darwin_ios")   { return include_str("std/rt_darwin_ios.grace") }
    if str.eq(name, "rt_android_arm64") { return include_str("std/rt_android_arm64.grace") }
    if str.eq(name, "rt_linux_arm64")  { return include_str("std/rt_linux_arm64.grace") }
    if str.eq(name, "rt_linux_x64")    { return include_str("std/rt_linux_x64.grace") }
    if str.eq(name, "rt_net_darwin")   { return include_str("std/rt_net_darwin.grace") }
    if str.eq(name, "rt_net_linux")    { return include_str("std/rt_net_linux.grace") }
    if str.eq(name, "rt_net_windows")  { return include_str("std/rt_net_windows.grace") }
    if str.eq(name, "rt_net_web")      { return include_str("std/rt_net_web.grace") }
    if str.eq(name, "rt_posix_paths")  { return include_str("std/rt_posix_paths.grace") }
    if str.eq(name, "rt_windows")      { return include_str("std/rt_windows.grace") }
    if str.eq(name, "rt_windows_fs")   { return include_str("std/rt_windows_fs.grace") }
    if str.eq(name, "rt_arch_arm64") { return include_str("std/rt_arch_arm64.grace") }
    if str.eq(name, "rt_arch_x64") { return include_str("std/rt_arch_x64.grace") }
    if str.eq(name, "rt_arch_wasm") { return include_str("std/rt_arch_wasm.grace") }
    if str.eq(name, "rt_ui_appkit") { return include_str("std/rt_ui_appkit.grace") }
    if str.eq(name, "rt_ui_browser") { return include_str("std/rt_ui_browser.grace") }
    if str.eq(name, "rt_ui_core") { return include_str("std/rt_ui_core.grace") }
    if str.eq(name, "rt_ui_gtk") { return include_str("std/rt_ui_gtk.grace") }
    if str.eq(name, "rt_ui_html") { return include_str("std/rt_ui_html.grace") }
    if str.eq(name, "rt_ui_reactive") { return include_str("std/rt_ui_reactive.grace") }
    if str.eq(name, "rt_ui_router") { return include_str("std/rt_ui_router.grace") }
    if str.eq(name, "rt_ui_rpc") { return include_str("std/rt_ui_rpc.grace") }
    if str.eq(name, "rt_ui_ssr") { return include_str("std/rt_ui_ssr.grace") }
    if str.eq(name, "rt_ui_web") { return include_str("std/rt_ui_web.grace") }
    if str.eq(name, "rt_island") { return include_str("std/rt_island.grace") }
    if str.eq(name, "rt_web") { return include_str("std/rt_web.grace") }
    if str.eq(name, "rt_ui_platform") { return include_str("std/rt_ui_platform.grace") }
    if str.eq(name, "rt_json_write") { return include_str("std/rt_json_write.grace") }
    if str.eq(name, "rt_sqlite_wal") { return include_str("std/rt_sqlite_wal.grace") }
    if str.eq(name, "rt_sqlite_pager") { return include_str("std/rt_sqlite_pager.grace") }
    ""
}

pub fn embedded_has_std(name: str) -> bool {
    str.len(embedded_std_source(name)) > 0
}

pub fn embedded_ui_web_host_js() -> str {
    include_str("runtime/ui_web_host.js")
}
