//! Single-threaded wasm32 platform. Grace still uses 64-bit addresses at
//! call boundaries. Only the final linear-memory operation narrows a pointer.

use std.rt_alloc.{grace_alloc, grace_rt_set_args, grace_trap, g_rt_argc, g_rt_argv}
use std.rt_calendar.*
use std.str
use std.collections.{Dict}

extern "C" {
    // Lowered directly to memory.size and memory.grow.
    fn grace_wasm_memory_size() -> i64
    fn grace_wasm_memory_grow(pages: i64) -> i64
    fn grace_js_random(ptr: i64, len: i64) -> i64
    fn grace_js_write(fd: i64, ptr: i64, len: i64) -> i64
    fn grace_js_exit(code: i64)
    fn grace_js_monotonic_ns() -> i64
    fn grace_js_unix_ms() -> i64
    fn grace_js_read(key: str, ptr: i64, capacity: i64) -> i64
}

pub const OS_PAGE_SIZE: i64 = 65536
pub const OS_ENV_CASE_INSENSITIVE: i64 = 0
const WASM_LIMIT: i64 = 4294967296

// Linear memory never shrinks. Keep an address-ordered list of unused
// page runs in the pages themselves. Adjacent releases coalesce, so resizing
// a large Bytes buffer doesn't permanently consume every previous capacity.
static mut g_free_pages: i64 = 0

fn page_bytes(n: i64) -> i64 {
    if n <= 0 || n >= WASM_LIMIT { return 0 }
    (n + OS_PAGE_SIZE - 1) & (~(OS_PAGE_SIZE - 1))
}

fn link_run(prev: i64, next: i64) {
    if prev == 0 { g_free_pages = next }
    else { __mem.store_i64(prev, 0, next) }
}

fn take_run(prev: i64, p: i64, size: i64) -> i64 {
    let next = __mem.load_i64(p, 0)
    let left = __mem.load_i64(p, 8) - size
    if left > 0 {
        __mem.store_i64(p + size, 0, next)
        __mem.store_i64(p + size, 8, left)
        link_run(prev, p + size)
    } else {
        link_run(prev, next)
    }
    __mem.memset(p, 0, size)
    p
}

pub fn os_map(bytes: i64) -> i64 {
    let size = page_bytes(bytes)
    if size == 0 { return 0 }
    var prev = 0
    var p = g_free_pages
    while p != 0 {
        if __mem.load_i64(p, 8) >= size { return take_run(prev, p, size) }
        prev = p
        p = __mem.load_i64(p, 0)
    }
    let old = grace_wasm_memory_grow(size / OS_PAGE_SIZE)
    if old < 0 { return 0 }
    old * OS_PAGE_SIZE
}

pub fn os_map_sparse(bytes: i64) -> i64 { os_map(bytes) }
pub fn os_sparse(base: i64, bytes: i64) { let _ = base; let _ = bytes }

pub fn os_discard(base: i64, bytes: i64) { let _ = base; let _ = bytes }

pub fn os_unmap(base: i64, bytes: i64) -> i64 {
    let size = page_bytes(bytes)
    if size == 0 || base <= 0 || (base & (OS_PAGE_SIZE - 1)) != 0 ||
       base > grace_wasm_memory_size() * OS_PAGE_SIZE - size { return -1 }
    var prev = 0
    var p = g_free_pages
    while p != 0 && p < base {
        prev = p
        p = __mem.load_i64(p, 0)
    }
    if p != 0 && base + size > p { return -1 }
    if prev != 0 && prev + __mem.load_i64(prev, 8) > base { return -1 }
    var start = base
    if prev != 0 && prev + __mem.load_i64(prev, 8) == base {
        start = prev
    } else {
        link_run(prev, base)
    }
    var end = base + size
    if p != 0 && end == p {
        end += __mem.load_i64(p, 8)
        p = __mem.load_i64(p, 0)
    }
    __mem.store_i64(start, 0, p)
    __mem.store_i64(start, 8, end - start)
    0
}

pub fn os_remap(base: i64, old_bytes: i64, new_bytes: i64) -> i64 {
    let old = page_bytes(old_bytes)
    let size = page_bytes(new_bytes)
    if base <= 0 || old == 0 || size == 0 { return 0 }
    if old == size { return base }
    if size < old {
        if os_unmap(base + size, old - size) == 0 { return base }
        return 0
    }
    let end = base + old
    let extra = size - old
    if end == grace_wasm_memory_size() * OS_PAGE_SIZE {
        if grace_wasm_memory_grow(extra / OS_PAGE_SIZE) >= 0 { return base }
        return 0
    }
    var prev = 0
    var p = g_free_pages
    while p != 0 && p < end {
        prev = p
        p = __mem.load_i64(p, 0)
    }
    if p == end && __mem.load_i64(p, 8) >= extra {
        let _ = take_run(prev, p, extra)
        return base
    }
    // rt_alloc copies to a fresh mapping if in-place growth fails.
    0
}

pub fn os_init_args(argc: i64, argv: i64, envp: i64) {
    grace_rt_set_args(argc, argv, envp)
}

pub fn os_set_thread_ptr(base: i64) -> i64 {
    __cpu.set_thread_ptr(base)
    0
}

pub fn os_write_all(fd: i64, ptr: i64, len: i64) -> i64 {
    grace_js_write(fd, ptr, len)
}

pub fn os_getrandom(ptr: i64, len: i64) -> i64 { grace_js_random(ptr, len) }
pub fn os_exit(code: i64) { grace_js_exit(code) }
pub fn os_has_arm64_sha2() -> bool { false }
pub fn os_monotonic_ns() -> i64 { grace_js_monotonic_ns() }
pub fn os_thread_id() -> i64 { 1 }

// No shared memory, OS threads, guard pages or blocking waits on the DOM
// thread. Reject unsupported operations at the same boundaries as a failed
// OS call. In particular, waiting for a lock here would deadlock the app.
pub fn os_guard_page(base: i64) -> i64 { -1 }
pub fn os_thread_spawn(h: i64, entry: i64) -> i64 { 0 }
pub fn os_thread_join(h: i64) {
    grace_trap(__mem.ptr_of("thread"), __mem.ptr_of("cannot join threads on the browser main thread"))
}
pub fn os_fiber_init(top: i64, entry: i64) -> i64 {
    grace_trap(__mem.ptr_of("fiber"), __mem.ptr_of("fiber stack switching is unavailable in wasm32"))
    0
}
pub fn os_yield() { __atomic.pause() }
pub fn os_futex_wait(ptr: i64, expected: i64) -> i64 {
    if __mem.load_u32(ptr) != (expected & 0xffffffff) { return -11 }
    grace_trap(__mem.ptr_of("deadlock"), __mem.ptr_of("cannot block the browser main thread"))
    -1
}
pub fn os_futex_wait_ns(ptr: i64, expected: i64, timeout_ns: i64) -> i64 {
    if __mem.load_u32(ptr) != (expected & 0xffffffff) { return 0 }
    if timeout_ns <= 0 { return 1 }
    grace_trap(__mem.ptr_of("deadlock"), __mem.ptr_of("cannot block the browser main thread"))
    1
}
pub fn os_futex_wake(ptr: i64, count: i64) -> i64 { 0 }
pub fn os_sleep_ns(ns: i64) -> i64 {
    if ns <= 0 { return 0 }
    grace_trap(__mem.ptr_of("sleep"), __mem.ptr_of("use App.after for browser timers"))
    -1
}

pub fn grace_time_now_ns() -> i64 { os_monotonic_ns() }
pub fn grace_time_unix_ms() -> i64 { grace_js_unix_ms() }
pub fn grace_time_unix_sec() -> i64 { grace_js_unix_ms() / 1000 }
pub fn grace_time_sleep_ns(ns: i64) { let _ = os_sleep_ns(ns) }
pub fn grace_time_sleep_ms(ms: i64) { if ms > 0 { let _ = os_sleep_ns(ms * 1000000) } }

pub fn grace_sys_arch() -> str { str.concat("", "wasm32") }
pub fn grace_sys_os() -> str { str.concat("", "web") }
pub fn grace_sys_cpu_count() -> i64 { 1 }
pub fn grace_sys_exit(code: i64) { os_exit(code) }
pub fn grace_sys_argc() -> i64 { g_rt_argc }
pub fn grace_sys_arg(idx: i64) -> str {
    if idx < 0 || idx >= g_rt_argc || g_rt_argv == 0 { return str.concat("", "") }
    let value = __mem.str_from_ptr(__mem.load_i64(g_rt_argv, idx * 8))
    str.slice(value, 0, str.len(value))
}

// Two calls let the guest allocate exactly enough space. No borrowed JS
// pointer or TypedArray survives a potential memory.grow.
pub fn web_read(key: str) -> str {
    let n = grace_js_read(key, 0, 0)
    if n <= 0 { return "" }
    let ptr = grace_alloc(n + 1)
    let written = grace_js_read(key, ptr, n)
    __mem.store_u8(ptr, written, 0)
    __mem.str_from_ptr(ptr)
}

static mut g_web_env: Dict = 0

fn web_env() -> ref mut Dict of(static) {
    if __mem.ptr_of(g_web_env) == 0 {
        g_web_env = Dict.new()
        var url = web_read("url")
        if !str.is_empty(url) {
            g_web_env.set("GRACE_SSR_PATH", url)
            __rt.str_free(url)
        }
    }
    g_web_env
}

pub fn grace_sys_env(name: str) -> str { web_env().get(name) }
pub fn grace_sys_has_env(name: str) -> i64 {
    if web_env().contains(name) { 1 } else { 0 }
}
pub fn grace_sys_set_env(name: str, value: str) -> i64 {
    if str.is_empty(name) || str.contains(name, "=") { return 0 }
    var env = web_env()
    env.set(name, value)
    1
}
pub fn grace_sys_unset_env(name: str) -> i64 {
    if str.is_empty(name) || str.contains(name, "=") { return 0 }
    var env = web_env()
    let _ = env.remove(name)
    1
}

// Browser modules can use in-memory databases and import/export images.
// There is no synchronous filesystem or process-shared file locking here.
// SQLite file operations return SQLITE_CANTOPEN before acquiring a handle.
pub fn fs_read_regular_text(path: str, limit: i64, private_file: bool) -> str { let _ = path; let _ = limit; let _ = private_file; str.concat("", "") }
pub fn pager_path(path: str) -> str { str.concat(path, "") }
pub fn pager_exists(path: str) -> bool { false }
pub fn pager_backup(source: str, path: str, data: Bytes) -> bool { false }
pub fn pager_read(path: str, readonly: bool, ms: i64, previous: Bytes, mut image: Bytes) -> i64 { 14 }
pub fn pager_read_cached(path: str, readonly: bool, ms: i64, previous: Bytes, mut image: Bytes, mut mark: Bytes) -> i64 { 14 }
// There are no files to read page by page
pub struct PageMap {
    pub size: i64,
    pub want: bool,
    pub untried: bool,
    pub failed: i64,
    pub fd: i64,
    pub count: i64,
}
pub fn pages_new(want: bool) -> PageMap { let _ = want; PageMap { size: 0, want: false, untried: false, failed: 0, fd: -1, count: 0 } }
pub fn pages_end(mut map: PageMap) {}
pub fn pages_whole(mut map: PageMap) {}
pub fn pages_resize(mut map: PageMap, pages: i64) {}
pub fn pages_drop(mut map: PageMap, image: Bytes) {}
pub fn pages_drop_unpinned(mut map: PageMap, image: Bytes, pinned: Vec[i64]) {}
pub fn pages_stored(mut map: PageMap) {}
pub fn page_need(path: str, ms: i64, mut map: PageMap, mut image: Bytes, mark: Bytes, pg: i64) -> i64 { 0 }
pub fn pages_hold(path: str, ms: i64, mut map: PageMap, image: Bytes, mark: Bytes) -> bool { true }
pub fn pages_all(path: str, ms: i64, mut map: PageMap, mut image: Bytes, mark: Bytes) -> i64 { 0 }
pub fn pages_dirty(path: str, ms: i64, mut map: PageMap, mut image: Bytes, mark: Bytes) -> i64 { 0 }
pub fn pages_find(path: str, mut map: PageMap, image: Bytes, mark: Bytes) -> bool { false }
pub fn pager_clock() -> i64 { 0 }
pub fn pager_retry(start: i64, ms: i64) -> bool { false }
pub fn pager_log_empty(mark: Bytes) -> bool { false }
pub fn pager_open_pages(path: str, readonly: bool, ms: i64, previous: Bytes, mut image: Bytes, mut mark: Bytes, mut map: PageMap) -> i64 { 14 }
pub fn pager_reserve(path: str, ms: i64) -> i64 { -14 }
pub fn pager_release(fd: i64) {
    grace_trap(__mem.ptr_of("sqlite"), __mem.ptr_of("invalid browser file descriptor"))
}
pub fn pager_wal_status(path: str, mut counts: Vec[i64]) -> i64 { 14 }
pub fn pager_journal_mode_byte(path: str, ms: i64) -> i64 { -14 }
pub fn pager_transact(path: str, reserved: i64, before: Bytes, after: Bytes, ms: i64, checkpoint: bool, normal: bool, threshold: i64, mut mark: Bytes, mut counts: Vec[i64]) -> i64 { 14 }
pub fn pager_transact_ex(path: str, reserved: i64, before: Bytes, after: Bytes, dirty_hint: Bytes, ms: i64, checkpoint: bool, sync_mode: i64, threshold: i64, trusted_before: bool, mut mark: Bytes, mut counts: Vec[i64]) -> i64 { 14 }
pub fn pager_transact_inplace(path: str, reserved: i64, after: Bytes, dirty_hint: Bytes, old_pgs: Vec[i64], old_data: Bytes, old_hdr: Bytes, old_len: i64, old_img_ptr: i64, ms: i64, sync_mode: i64, threshold: i64, mut mark: Bytes, mut wal_buf: Bytes, mut map: PageMap) -> i64 { 14 }
pub fn pager_commit_cached(path: str, reserved: i64, before: Bytes, after: Bytes, ms: i64, checkpoint: bool, mut mark: Bytes) -> i64 { 14 }
pub fn pager_commit(path: str, reserved: i64, before: Bytes, after: Bytes, ms: i64, checkpoint: bool) -> i64 { 14 }

pub fn sql_open(path: str, mode: i64) -> i64 { let _ = path; let _ = mode; -1 }
pub fn sql_close(fd: i64) { let _ = fd }
pub fn sql_size(fd: i64) -> i64 { let _ = fd; -1 }
pub fn sql_read_into(fd: i64, off: i64, n: i64, mut out: Bytes) -> bool { let _ = fd; let _ = off; let _ = n; out.clear(); false }

pub fn grace_fs_open_lock(path: str, exclusive: bool) -> i64 { -1 }
pub fn grace_fs_unlock_lock(fd: i64) {}
pub fn grace_sys_kill(pid: i64, sig: i64) -> bool { false }

// DirCap fd isolation is POSIX-only; Web falls back to lexical path checks.
pub fn grace_fs_dir_open(root: str) -> i64 { -1 }

// Extended POSIX Filesystem, Process, Terminal & Sandbox stubs for Web/Wasm
pub fn grace_fs_chmod(path: str, mode: i64) -> i64 { let _ = path; let _ = mode; 0 }
pub fn grace_fs_write_text_mode(path: str, content: str, mode: i64) -> i64 { let _ = path; let _ = content; let _ = mode; 0 }
pub fn grace_fs_write_bytes_mode(path: str, content: Bytes, mode: i64) -> i64 { let _ = path; let _ = content; let _ = mode; 0 }
pub fn grace_fs_symlink(target: str, link_path: str) -> i64 { let _ = target; let _ = link_path; 0 }
pub fn grace_fs_readlink(path: str) -> str { let _ = path; str.concat("", "") }
pub fn grace_fs_is_symlink(path: str) -> i64 { let _ = path; 0 }
pub fn grace_fs_is_executable(path: str) -> i64 { let _ = path; 0 }
pub fn grace_fs_mtime_ns(path: str) -> i64 { let _ = path; 0 }
pub fn grace_fs_identity(path: str, mut out: Vec[i64]) -> bool { let _ = path; let _ = out; false }
pub fn grace_fs_read_head(path: str, max_bytes: i64) -> Bytes { let _ = path; let _ = max_bytes; Bytes.new() }
pub fn grace_fs_read_dir_typed(path: str, mut names: StrVec, mut kinds: Bytes) -> i64 { let _ = path; names.clear(); kinds.clear(); 0 }
pub fn grace_sys_self_exe() -> str { str.concat("", "") }
pub fn grace_sys_env_entries() -> StrVec { StrVec.new() }
pub fn grace_sys_setsid() -> i64 { -1 }

// WebAssembly has no OS process or rlimit facility; the host controls linear
// memory and CPU. Fail closed for any non-zero quota, never pretend success.
pub fn grace_sys_set_resource_limits(
    max_rss_bytes: i64,
    max_cpu_seconds: i64,
    max_open_files: i64,
) -> i64 {
    if max_rss_bytes < 0 || max_cpu_seconds < 0 || max_open_files < 0 { return 0 }
    if max_rss_bytes == 0 && max_cpu_seconds == 0 && max_open_files == 0 { return 1 }
    0
}

pub fn grace_sys_ignore_sigpipe() {}
pub fn grace_sys_kill_group(pid: i64, sig: i64) -> bool { let _ = pid; let _ = sig; false }
pub fn grace_sys_suspend_self() {}
pub fn grace_sys_sigint_enable() -> i64 { 0 }
pub fn grace_sys_sigint_poll() -> i64 { 0 }
pub fn grace_sys_sigint_disable() {}
pub fn grace_sys_exec_replace(argv: StrVec) -> i64 { let _ = argv; -1 }
pub fn grace_sys_spawn_ex(
    argv: StrVec, cwd: str, env_entries: StrVec, use_custom_env: i64,
    stdin_mode: i64, stdout_mode: i64, stderr_mode: i64, new_session: i64,
    mut out_fds: Vec[i64],
) -> i64 {
    let _ = argv; let _ = cwd; let _ = env_entries; let _ = use_custom_env
    let _ = stdin_mode; let _ = stdout_mode; let _ = stderr_mode; let _ = new_session
    out_fds.clear(); out_fds.push(-1); out_fds.push(-1); out_fds.push(-1)
    -1
}
pub fn grace_sys_fd_write(fd: i64, data: Bytes) -> i64 { let _ = fd; let _ = data; -1 }
pub fn grace_sys_fd_read(fd: i64, max_bytes: i64) -> Bytes { let _ = fd; let _ = max_bytes; Bytes.new() }
pub fn grace_sys_fd_poll_read(fd: i64, timeout_ms: i64) -> i64 { let _ = fd; let _ = timeout_ms; -1 }
pub fn grace_sys_fd_close(fd: i64) { let _ = fd }
pub fn grace_sys_wait_pid(pid: i64, nohang: i64) -> i64 { let _ = pid; let _ = nohang; -1 }
pub fn grace_term_is_tty(fd: i64) -> i64 { let _ = fd; 0 }
pub fn grace_term_color_enabled(fd: i64) -> i64 {
    let _ = fd
    let env = web_env()
    if str.len(env.get("NO_COLOR")) > 0 { return 0 }
    let fc = env.get("FORCE_COLOR")
    if str.len(fc) > 0 && !str.eq(fc, "0") { return 1 }
    let cf = env.get("CLICOLOR_FORCE")
    if str.len(cf) > 0 && !str.eq(cf, "0") { return 1 }
    if str.eq(env.get("CLICOLOR"), "0") { return 0 }
    0
}
pub fn grace_term_size(fd: i64) -> i64 { let _ = fd; (80 << 32) | 24 }
pub fn grace_term_open_tty() -> i64 { -1 }
pub fn grace_term_enter_raw(fd: i64, mut saved: Bytes) -> i64 { let _ = fd; saved.clear(); 0 }
pub fn grace_term_restore(fd: i64, saved: Bytes) -> i64 { let _ = fd; let _ = saved; 0 }
pub fn grace_term_capture_start(mut fds: Vec[i64]) -> i64 { fds.clear(); 0 }
pub fn grace_term_capture_stop(read_fd: i64, saved_out: i64, saved_err: i64) { let _ = read_fd; let _ = saved_out; let _ = saved_err }
pub fn grace_sandbox_landlock_abi() -> i64 { 0 }
pub fn grace_sandbox_landlock_apply(write_roots: StrVec, allow_net: i64) -> str { let _ = write_roots; let _ = allow_net; str.concat("", "sandbox unavailable on web") }
pub fn grace_fs_dir_close(fd: i64) {}
pub fn grace_fs_dir_read_text(fd: i64, rel: str) -> str { let _ = fd; let _ = rel; str.concat("", "") }
pub fn grace_fs_dir_write_text(fd: i64, rel: str, content: str) -> i64 { 0 }
pub fn grace_fs_dir_exists(fd: i64, rel: str) -> i64 { 0 }
pub fn grace_fs_dir_remove(fd: i64, rel: str) -> i64 { 0 }
pub fn grace_fs_dir_mkdir(fd: i64, rel: str) -> i64 { 0 }
pub fn grace_fs_dir_list(fd: i64, rel: str) -> StrVec { StrVec.new() }
pub fn grace_fs_dir_read_bytes(fd: i64, rel: str) -> Bytes { Bytes.new() }
