//! Grace OS, CLI Arguments, Environment, Process & Stdio (`std.sys`).
//!
//! Cross-platform process execution (POSIX & Win32), parallel worker pool (`exec_parallel`),
//! CLI argument access, environment variables, working directory, and raw stdin streaming.

use std.str

/// POSIX signal: interrupt.
pub const SIGINT: i64 = 2
/// POSIX signal: kill (cannot be caught or ignored).
pub const SIGKILL: i64 = 9
/// POSIX signal: termination request.
pub const SIGTERM: i64 = 15

/// Child stdio redirection: inherit parent descriptor.
pub const STDIO_INHERIT: i64 = 0
/// Child stdio redirection: redirect to `/dev/null`.
pub const STDIO_NULL: i64    = 1
/// Child stdio redirection: attach a new pipe.
pub const STDIO_PIPE: i64    = 2
/// Child stderr redirection: merge stderr into child stdout.
pub const STDIO_MERGE: i64   = 3

/// Returns total command-line argument count (including program name at index 0).
pub fn argc() -> i64 {
    __rt.sys_argc()
}

/// Returns command-line argument at 0-based `idx`, or `""` if out of range.
pub fn arg(idx: i64) -> str {
    __rt.sys_arg(idx)
}

/// Returns value of environment variable `name`, or `""` if unset.
pub fn env(name: str) -> str {
    __rt.sys_env(name)
}

/// Returns `true` if environment variable `name` is set.
pub fn has_env(name: str) -> bool {
    __rt.sys_has_env(name)
}

/// Sets environment variable `name` to `value`.
pub fn set_env(name: str, value: str) -> bool {
    __rt.sys_set_env(name, value)
}

/// Removes environment variable `name`.
pub fn unset_env(name: str) -> bool {
    __rt.sys_unset_env(name)
}

/// Returns the current operating system process ID.
pub fn pid() -> i64 {
    __rt.sys_pid()
}

/// Sends POSIX signal `sig` (e.g. `sys.SIGTERM`) to process `pid` (or probes
/// liveness with `sig == 0` / terminates on Windows).
/// Returns `false` on unsupported platforms (Web) or invalid `pid`.
pub fn kill(pid: i64, sig: i64) -> bool {
    __rt.sys_kill(pid, sig)
}

/// Gives memory that was freed back to the operating system. Grace keeps freed blocks for reuse,
/// which is faster. A long-running program can call this after work that needed much memory.
/// Blocks kept by other running threads stay with them.
pub fn release_memory() {
    __rt.sys_release_memory()
}

/// Returns the host CPU architecture (`"x86_64"` or `"aarch64"`).
pub fn arch() -> str {
    __rt.sys_arch()
}

/// Returns the host operating system (`"linux"`, `"macos"`, `"ios"`, `"android"`, `"windows"`, or `"web"`).
pub fn os() -> str {
    __rt.sys_os()
}

/// Returns the current working directory path.
pub fn cwd() -> str {
    __rt.sys_cwd()
}

/// Changes current working directory to `dir`.
pub fn chdir(dir: str) -> bool {
    __rt.sys_chdir(dir)
}

/// Returns the OS temporary directory (`$TMPDIR`, `$TEMP`, or `/tmp`).
pub fn temp_dir() -> str {
    __rt.sys_temp_dir()
}

/// Returns the current user's home directory (`$HOME` or `%USERPROFILE%`).
pub fn home_dir() -> str {
    __rt.sys_home_dir()
}

/// Searches `PATH` for executable `bin` and returns its resolved path, or `""` if not found.
pub fn find_in_path(bin: str) -> str {
    __rt.sys_find_in_path(bin)
}

/// Executes child process `argv` inheriting stdio and returns its exit code.
pub fn exec_argv(argv: StrVec) -> i64 {
    __rt.sys_exec_argv(argv)
}

/// Executes `argv`, captures stdout/stderr (`last_stdout()` / `last_stderr()`), and returns exit code.
pub fn exec_capture(argv: StrVec) -> i64 {
    __rt.sys_exec_capture(argv)
}

/// Executes `argv` feeding `stdin_data` to its stdin, capturing stdout/stderr without pipe deadlock.
pub fn exec_capture_stdin(argv: StrVec, stdin_data: str) -> i64 {
    __rt.sys_exec_capture_stdin(argv, stdin_data)
}

/// Returns captured stdout from the most recent `exec_capture` / `exec_capture_stdin` call.
pub fn last_stdout() -> str {
    __rt.sys_last_stdout()
}

/// Returns captured stderr from the most recent `exec_capture` / `exec_parallel` call.
pub fn last_stderr() -> str {
    __rt.sys_last_stderr()
}

/// Returns the number of online CPU cores available on this host.
pub fn cpu_count() -> i64 {
    __rt.sys_cpu_count()
}

/// Executes newline-delimited argv commands in parallel (up to `max_jobs` workers, 0 = auto).
pub fn exec_parallel(cmds: StrVec, max_jobs: i64) -> i64 {
    __rt.sys_exec_parallel(cmds, max_jobs)
}

/// Reads a single line from stdin (stripping `\r` and `\n`).
pub fn read_stdin_line() -> str {
    __rt.sys_read_stdin_line()
}

/// Reads all remaining bytes from stdin until EOF as a UTF-8 string.
pub fn read_stdin_all() -> str {
    __rt.sys_read_stdin_all()
}

/// Returns `true` if stdin has reached end-of-file.
pub fn stdin_eof() -> bool {
    __rt.sys_stdin_eof()
}

/// Reads up to `n` raw bytes from stdin as a string.
pub fn read_stdin_bytes(n: i64) -> str {
    __rt.sys_read_stdin_bytes(n)
}

/// Terminates the process immediately with exit status `code`.
pub fn exit(code: i64) -> ! {
    __rt.sys_exit(code)
}

/// Returns the canonical path of the currently running executable, or `""` if unavailable.
pub fn self_exe() -> str {
    __rt.sys_self_exe()
}

/// Returns all active `"KEY=VALUE"` environment entries permitted by active capabilities.
pub fn env_entries() -> StrVec {
    __rt.sys_env_entries()
}

/// Creates a new POSIX session (`setsid`) and detaches from the controlling terminal.
pub fn setsid() -> i64 {
    __rt.sys_setsid()
}

/// Configures `SIGPIPE` to be ignored so broken pipes/sockets return I/O errors instead of terminating.
pub fn ignore_sigpipe() {
    __rt.sys_ignore_sigpipe()
}

/// Sends signal `sig` to both the process group `-pid` and process `pid`.
pub fn kill_group(pid: i64, sig: i64) -> bool {
    __rt.sys_kill_group(pid, sig)
}

/// Suspends the current process (`SIGTSTP`, like Ctrl+Z in a shell).
pub fn suspend_self() {
    __rt.sys_suspend_self()
}

/// Enables non-blocking `SIGINT` (Ctrl+C) polling via `sigint_poll()`.
pub fn sigint_enable() -> bool {
    __rt.sys_sigint_enable() != 0
}

/// Returns `true` if a `SIGINT` arrived since the last `sigint_poll()` call.
pub fn sigint_poll() -> bool {
    __rt.sys_sigint_poll() != 0
}

/// Restores default `SIGINT` handling after `sigint_enable()`.
pub fn sigint_disable() {
    __rt.sys_sigint_disable()
}

/// Replaces the current process image with `argv` (PATH lookup via `execve`).
/// Only returns (with a negative error code) if exec fails.
pub fn exec_replace(argv: StrVec) -> i64 {
    __rt.sys_exec_replace(argv)
}

/// Explicit process-level resource quotas (opt-in).
///
/// Every field is `0` by default, meaning "do not touch this OS limit".
/// Only calling `set_resource_limits` with non-zero fields makes any OS
/// resource-limit syscall; this preserves Grace's zero silent cost / zero
/// silent danger default. Non-zero values are upper bounds, not reservations.
pub struct ResourceLimits {
    /// Address-space / data-segment cap in bytes (`RLIMIT_AS` on Linux/Android,
    /// `RLIMIT_DATA` on macOS/iOS). `0` leaves the OS limit untouched.
    pub max_rss_bytes: i64,
    /// Cumulative CPU time cap in seconds (`RLIMIT_CPU`). `0` leaves the OS limit untouched.
    pub max_cpu_seconds: i64,
    /// Maximum number of open file descriptors (`RLIMIT_NOFILE`). `0` leaves the OS limit untouched.
    pub max_open_files: i64,
}

impl ResourceLimits {
    /// Returns limits with every field `0` (no OS limits touched).
    pub fn new() -> ResourceLimits {
        ResourceLimits {
            max_rss_bytes: 0,
            max_cpu_seconds: 0,
            max_open_files: 0,
        }
    }
}

/// Applies explicit process-level resource quotas. Returns `true` only when
/// every requested (non-zero) limit was installed by the OS; returns `false`
/// on negative values, unsupported platforms, or any syscall error.
///
/// POSIX implementations pre-check the current hard limit (`prlimit64` on
/// Linux/Android; `getrlimit`/`setrlimit` on macOS/iOS) and lower both the soft
/// and hard limits to the requested value when permitted; lowered hard limits
/// cannot be raised again without `CAP_SYS_RESOURCE`. All-zero limits make no
/// OS calls and return `true` on every platform.
pub fn set_resource_limits(limits: ResourceLimits) -> bool {
    if limits.max_rss_bytes < 0 || limits.max_cpu_seconds < 0 || limits.max_open_files < 0 {
        return false
    }
    __rt.sys_set_resource_limits(
        limits.max_rss_bytes,
        limits.max_cpu_seconds,
        limits.max_open_files
    ) != 0
}

/// Handle to a live child process spawned by `Command.spawn()`.
pub struct Child {
    pub pid: i64,
    pub stdin_fd: i64,
    pub stdout_fd: i64,
    pub stderr_fd: i64,
    exited: bool,
    exit_code: i64,
}

impl Child {
    /// Returns `true` if the child was spawned successfully (`pid > 0`).
    pub fn is_valid(self) -> bool { self.pid > 0 }

    /// Writes `data` bytes to the child's stdin pipe; returns bytes written or `-1`.
    pub fn write_stdin_bytes(self, data: Bytes) -> i64 {
        if self.stdin_fd < 0 { return -1 }
        __rt.sys_fd_write(self.stdin_fd, data)
    }

    /// Writes UTF-8 string `data` to the child's stdin pipe; returns bytes written or `-1`.
    pub fn write_stdin(self, data: str) -> i64 {
        if self.stdin_fd < 0 { return -1 }
        let bytes = Bytes.from_str(data)
        __rt.sys_fd_write(self.stdin_fd, bytes)
    }

    /// Closes the child's stdin pipe, signaling EOF.
    pub fn close_stdin(mut self) {
        if self.stdin_fd >= 0 {
            __rt.sys_fd_close(self.stdin_fd)
            self.stdin_fd = -1
        }
    }

    /// Returns `true` if stdout has readable bytes or EOF within `timeout_ms` (`< 0` waits forever).
    pub fn poll_stdout(self, timeout_ms: i64) -> bool {
        if self.stdout_fd < 0 { return false }
        __rt.sys_fd_poll_read(self.stdout_fd, timeout_ms) > 0
    }

    /// Returns `true` if stderr has readable bytes or EOF within `timeout_ms`.
    pub fn poll_stderr(self, timeout_ms: i64) -> bool {
        if self.stderr_fd < 0 { return false }
        __rt.sys_fd_poll_read(self.stderr_fd, timeout_ms) > 0
    }

    /// Reads up to `max_bytes` from child stdout (empty `Bytes` on EOF or error).
    pub fn read_stdout(self, max_bytes: i64) -> Bytes {
        if self.stdout_fd < 0 { return Bytes.new() }
        __rt.sys_fd_read(self.stdout_fd, max_bytes)
    }

    /// Reads up to `max_bytes` from child stderr (empty `Bytes` on EOF or error).
    pub fn read_stderr(self, max_bytes: i64) -> Bytes {
        if self.stderr_fd < 0 { return Bytes.new() }
        __rt.sys_fd_read(self.stderr_fd, max_bytes)
    }

    /// Closes child stdout pipe descriptor.
    pub fn close_stdout(mut self) {
        if self.stdout_fd >= 0 {
            __rt.sys_fd_close(self.stdout_fd)
            self.stdout_fd = -1
        }
    }

    /// Closes child stderr pipe descriptor.
    pub fn close_stderr(mut self) {
        if self.stderr_fd >= 0 {
            __rt.sys_fd_close(self.stderr_fd)
            self.stderr_fd = -1
        }
    }

    /// Non-blocking status check: returns exit code (`>= 0`), `-2` if still running, or `-1` on error.
    pub fn try_wait(mut self) -> i64 {
        if self.exited { return self.exit_code }
        let rc = __rt.sys_wait_pid(self.pid, 1)
        if rc >= 0 {
            self.exited = true
            self.exit_code = rc
        }
        rc
    }

    /// Blocks until the child process exits and returns its exit code.
    pub fn wait(mut self) -> i64 {
        if self.exited { return self.exit_code }
        let rc = __rt.sys_wait_pid(self.pid, 0)
        self.exited = true
        self.exit_code = rc
        rc
    }

    /// Sends signal `sig` to the child process.
    pub fn kill(self, sig: i64) -> bool {
        if self.pid <= 0 || self.exited { return false }
        kill(self.pid, sig)
    }

    /// Sends signal `sig` to the child's process group (`-pid`) and `pid`.
    pub fn kill_group(self, sig: i64) -> bool {
        if self.pid <= 0 || self.exited { return false }
        kill_group(self.pid, sig)
    }

    /// Closes all open stdio pipe descriptors on this handle.
    pub fn close_pipes(mut self) {
        self.close_stdin()
        self.close_stdout()
        self.close_stderr()
    }
}

/// Configurable subprocess builder supporting custom `cwd`, environment,
/// merged stderr, session leaders (`setsid`), and streaming pipe handles.
pub struct Command {
    argv: StrVec,
    work_dir: str,
    use_custom_env: bool,
    env_list: StrVec,
    stdin_mode: i64,
    stdout_mode: i64,
    stderr_mode: i64,
    new_session: bool,
}

impl Command {
    /// Creates a new `Command` for executable `program`.
    pub fn new(program: str) -> Command {
        var argv = StrVec.with_capacity(8)
        argv.push(program)
        Command {
            argv: argv,
            work_dir: "",
            use_custom_env: false,
            env_list: StrVec.new(),
            stdin_mode: STDIO_INHERIT,
            stdout_mode: STDIO_INHERIT,
            stderr_mode: STDIO_INHERIT,
            new_session: false,
        }
    }

    /// Creates a new `Command` from an explicit `argv` vector (`argv[0]` is program).
    pub fn from_argv(argv: StrVec) -> Command {
        var cloned = StrVec.with_capacity(argv.len())
        var i: i64 = 0
        while i < argv.len() { cloned.push(argv.get(i)); i += 1 }
        Command {
            argv: cloned,
            work_dir: "",
            use_custom_env: false,
            env_list: StrVec.new(),
            stdin_mode: STDIO_INHERIT,
            stdout_mode: STDIO_INHERIT,
            stderr_mode: STDIO_INHERIT,
            new_session: false,
        }
    }

    /// Appends one CLI argument.
    pub fn arg(mut self, a: str) { self.argv.push(a) }

    /// Appends all arguments from `extra`.
    pub fn args(mut self, extra: StrVec) {
        var i: i64 = 0
        while i < extra.len() { self.argv.push(extra.get(i)); i += 1 }
    }

    /// Sets the child's working directory.
    pub fn cwd(mut self, dir: str) { self.work_dir = str.concat(dir, "") }

    /// Clears the child's environment so only explicitly set variables are passed.
    pub fn env_clear(mut self) {
        self.use_custom_env = true
        self.env_list.clear()
    }

    /// Replaces the child's environment with a full `"KEY=VAL"` list.
    pub fn env_entries(mut self, entries: StrVec) {
        self.use_custom_env = true
        self.env_list.clear()
        var i: i64 = 0
        while i < entries.len() { self.env_list.push(entries.get(i)); i += 1 }
    }

    /// Sets environment variable `key=val` for the child process.
    pub fn env(mut self, key: str, val: str) {
        if !self.use_custom_env {
            self.use_custom_env = true
            self.env_list = env_entries()
        }
        let pfx = str.concat(key, "=")
        let entry = str.concat(pfx, val)
        var i: i64 = 0
        while i < self.env_list.len() {
            if str.starts_with(self.env_list.get(i), pfx) {
                self.env_list.set(i, entry)
                return
            }
            i += 1
        }
        self.env_list.push(entry)
    }

    /// Removes environment variable `key` from the child process.
    pub fn env_remove(mut self, key: str) {
        if !self.use_custom_env {
            self.use_custom_env = true
            self.env_list = env_entries()
        }
        let pfx = str.concat(key, "=")
        var kept = StrVec.with_capacity(self.env_list.len())
        var i: i64 = 0
        while i < self.env_list.len() {
            let e = self.env_list.get(i)
            if !str.starts_with(e, pfx) { kept.push(e) }
            i += 1
        }
        self.env_list = take kept
    }

    /// Sets child stdin redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`).
    pub fn stdin(mut self, mode: i64) { self.stdin_mode = mode }

    /// Sets child stdout redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`).
    pub fn stdout(mut self, mode: i64) { self.stdout_mode = mode }

    /// Sets child stderr redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`, `STDIO_MERGE`).
    pub fn stderr(mut self, mode: i64) { self.stderr_mode = mode }

    /// Starts the child in a new POSIX session (`setsid`), or its own job on Windows, so
    /// `kill_group` terminates its whole tree.
    pub fn new_session(mut self, enable: bool) { self.new_session = enable }

    /// Spawns the configured subprocess and returns a live `Child` handle.
    pub fn spawn(self) -> Child {
        var fds = Vec[i64].with_capacity(3)
        let pid = __rt.sys_spawn_ex(
            self.argv,
            self.work_dir,
            self.env_list,
            if self.use_custom_env { 1 } else { 0 },
            self.stdin_mode,
            self.stdout_mode,
            self.stderr_mode,
            if self.new_session { 1 } else { 0 },
            mut fds,
        )
        let in_fd = if fds.len() > 0 { fds[0] } else { -1 }
        let out_fd = if fds.len() > 1 { fds[1] } else { -1 }
        let err_fd = if fds.len() > 2 { fds[2] } else { -1 }
        Child {
            pid: pid,
            stdin_fd: in_fd,
            stdout_fd: out_fd,
            stderr_fd: err_fd,
            exited: pid <= 0,
            exit_code: if pid <= 0 { -1 } else { 0 },
        }
    }
}
