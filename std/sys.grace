//! Grace OS, CLI Arguments, Environment, Process & Stdio (`std.sys`).
//!
//! Cross-platform process execution (POSIX & Win32), parallel worker pool (`exec_parallel`),
//! CLI argument access, environment variables, working directory, and raw stdin streaming.

/// POSIX signal: interrupt.
pub const SIGINT: i64 = 2
/// POSIX signal: kill (cannot be caught or ignored).
pub const SIGKILL: i64 = 9
/// POSIX signal: termination request.
pub const SIGTERM: i64 = 15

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

/// Sends POSIX signal `sig` (e.g. `sys.SIGTERM`) to process `pid`.
/// Returns `false` on unsupported platforms (Windows/Web) or invalid `pid`.
pub fn kill(pid: i64, sig: i64) -> bool {
    __rt.sys_kill(pid, sig)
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
pub fn exit(code: i64) {
    __rt.sys_exit(code)
}
