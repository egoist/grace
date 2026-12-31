# `std.sys`

```grace
use std.sys
```

Grace OS, CLI Arguments, Environment, Process & Stdio (`std.sys`).

Cross-platform process execution (POSIX & Win32), parallel worker pool (`exec_parallel`),
CLI argument access, environment variables, working directory, and raw stdin streaming.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/sys.grace)

## Types & Structs

### `Child` · [L212](https://github.com/egoist/grace/blob/master/std/sys.grace#L212)

```grace
pub struct Child {
    pub pid: i64,
    pub stdin_fd: i64,
    pub stdout_fd: i64,
    pub stderr_fd: i64,
    exited: bool,
    exit_code: i64,
}
```

Handle to a live child process spawned by `Command.spawn()`.

### `Command` · [L327](https://github.com/egoist/grace/blob/master/std/sys.grace#L327)

```grace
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
```

Configurable subprocess builder supporting custom `cwd`, environment,
merged stderr, session leaders (`setsid`), and streaming pipe handles.

## Constants

### `SIGINT` · [L9](https://github.com/egoist/grace/blob/master/std/sys.grace#L9)

```grace
pub const SIGINT: i64 = 2
```

POSIX signal: interrupt.

### `SIGKILL` · [L11](https://github.com/egoist/grace/blob/master/std/sys.grace#L11)

```grace
pub const SIGKILL: i64 = 9
```

POSIX signal: kill (cannot be caught or ignored).

### `SIGTERM` · [L13](https://github.com/egoist/grace/blob/master/std/sys.grace#L13)

```grace
pub const SIGTERM: i64 = 15
```

POSIX signal: termination request.

### `STDIO_INHERIT` · [L16](https://github.com/egoist/grace/blob/master/std/sys.grace#L16)

```grace
pub const STDIO_INHERIT: i64 = 0
```

Child stdio redirection: inherit parent descriptor.

### `STDIO_NULL` · [L18](https://github.com/egoist/grace/blob/master/std/sys.grace#L18)

```grace
pub const STDIO_NULL: i64    = 1
```

Child stdio redirection: redirect to `/dev/null`.

### `STDIO_PIPE` · [L20](https://github.com/egoist/grace/blob/master/std/sys.grace#L20)

```grace
pub const STDIO_PIPE: i64    = 2
```

Child stdio redirection: attach a new pipe.

### `STDIO_MERGE` · [L22](https://github.com/egoist/grace/blob/master/std/sys.grace#L22)

```grace
pub const STDIO_MERGE: i64   = 3
```

Child stderr redirection: merge stderr into child stdout.

## Functions

### `argc` · [L25](https://github.com/egoist/grace/blob/master/std/sys.grace#L25)

```grace
pub fn argc() -> i64
```

Returns total command-line argument count (including program name at index 0).

### `arg` · [L30](https://github.com/egoist/grace/blob/master/std/sys.grace#L30)

```grace
pub fn arg(idx: i64) -> str
```

Returns command-line argument at 0-based `idx`, or `""` if out of range.

### `env` · [L35](https://github.com/egoist/grace/blob/master/std/sys.grace#L35)

```grace
pub fn env(name: str) -> str
```

Returns value of environment variable `name`, or `""` if unset.

### `has_env` · [L40](https://github.com/egoist/grace/blob/master/std/sys.grace#L40)

```grace
pub fn has_env(name: str) -> bool
```

Returns `true` if environment variable `name` is set.

### `set_env` · [L45](https://github.com/egoist/grace/blob/master/std/sys.grace#L45)

```grace
pub fn set_env(name: str, value: str) -> bool
```

Sets environment variable `name` to `value`.

### `unset_env` · [L50](https://github.com/egoist/grace/blob/master/std/sys.grace#L50)

```grace
pub fn unset_env(name: str) -> bool
```

Removes environment variable `name`.

### `pid` · [L55](https://github.com/egoist/grace/blob/master/std/sys.grace#L55)

```grace
pub fn pid() -> i64
```

Returns the current operating system process ID.

### `kill` · [L61](https://github.com/egoist/grace/blob/master/std/sys.grace#L61)

```grace
pub fn kill(pid: i64, sig: i64) -> bool
```

Sends POSIX signal `sig` (e.g. `sys.SIGTERM`) to process `pid`.
Returns `false` on unsupported platforms (Windows/Web) or invalid `pid`.

### `arch` · [L66](https://github.com/egoist/grace/blob/master/std/sys.grace#L66)

```grace
pub fn arch() -> str
```

Returns the host CPU architecture (`"x86_64"` or `"aarch64"`).

### `os` · [L71](https://github.com/egoist/grace/blob/master/std/sys.grace#L71)

```grace
pub fn os() -> str
```

Returns the host operating system (`"linux"`, `"macos"`, `"ios"`, `"android"`, `"windows"`, or `"web"`).

### `cwd` · [L76](https://github.com/egoist/grace/blob/master/std/sys.grace#L76)

```grace
pub fn cwd() -> str
```

Returns the current working directory path.

### `chdir` · [L81](https://github.com/egoist/grace/blob/master/std/sys.grace#L81)

```grace
pub fn chdir(dir: str) -> bool
```

Changes current working directory to `dir`.

### `temp_dir` · [L86](https://github.com/egoist/grace/blob/master/std/sys.grace#L86)

```grace
pub fn temp_dir() -> str
```

Returns the OS temporary directory (`$TMPDIR`, `$TEMP`, or `/tmp`).

### `home_dir` · [L91](https://github.com/egoist/grace/blob/master/std/sys.grace#L91)

```grace
pub fn home_dir() -> str
```

Returns the current user's home directory (`$HOME` or `%USERPROFILE%`).

### `find_in_path` · [L96](https://github.com/egoist/grace/blob/master/std/sys.grace#L96)

```grace
pub fn find_in_path(bin: str) -> str
```

Searches `PATH` for executable `bin` and returns its resolved path, or `""` if not found.

### `exec_argv` · [L101](https://github.com/egoist/grace/blob/master/std/sys.grace#L101)

```grace
pub fn exec_argv(argv: StrVec) -> i64
```

Executes child process `argv` inheriting stdio and returns its exit code.

### `exec_capture` · [L106](https://github.com/egoist/grace/blob/master/std/sys.grace#L106)

```grace
pub fn exec_capture(argv: StrVec) -> i64
```

Executes `argv`, captures stdout/stderr (`last_stdout()` / `last_stderr()`), and returns exit code.

### `exec_capture_stdin` · [L111](https://github.com/egoist/grace/blob/master/std/sys.grace#L111)

```grace
pub fn exec_capture_stdin(argv: StrVec, stdin_data: str) -> i64
```

Executes `argv` feeding `stdin_data` to its stdin, capturing stdout/stderr without pipe deadlock.

### `last_stdout` · [L116](https://github.com/egoist/grace/blob/master/std/sys.grace#L116)

```grace
pub fn last_stdout() -> str
```

Returns captured stdout from the most recent `exec_capture` / `exec_capture_stdin` call.

### `last_stderr` · [L121](https://github.com/egoist/grace/blob/master/std/sys.grace#L121)

```grace
pub fn last_stderr() -> str
```

Returns captured stderr from the most recent `exec_capture` / `exec_parallel` call.

### `cpu_count` · [L126](https://github.com/egoist/grace/blob/master/std/sys.grace#L126)

```grace
pub fn cpu_count() -> i64
```

Returns the number of online CPU cores available on this host.

### `exec_parallel` · [L131](https://github.com/egoist/grace/blob/master/std/sys.grace#L131)

```grace
pub fn exec_parallel(cmds: StrVec, max_jobs: i64) -> i64
```

Executes newline-delimited argv commands in parallel (up to `max_jobs` workers, 0 = auto).

### `read_stdin_line` · [L136](https://github.com/egoist/grace/blob/master/std/sys.grace#L136)

```grace
pub fn read_stdin_line() -> str
```

Reads a single line from stdin (stripping `\r` and `\n`).

### `read_stdin_all` · [L141](https://github.com/egoist/grace/blob/master/std/sys.grace#L141)

```grace
pub fn read_stdin_all() -> str
```

Reads all remaining bytes from stdin until EOF as a UTF-8 string.

### `stdin_eof` · [L146](https://github.com/egoist/grace/blob/master/std/sys.grace#L146)

```grace
pub fn stdin_eof() -> bool
```

Returns `true` if stdin has reached end-of-file.

### `read_stdin_bytes` · [L151](https://github.com/egoist/grace/blob/master/std/sys.grace#L151)

```grace
pub fn read_stdin_bytes(n: i64) -> str
```

Reads up to `n` raw bytes from stdin as a string.

### `exit` · [L156](https://github.com/egoist/grace/blob/master/std/sys.grace#L156)

```grace
pub fn exit(code: i64)
```

Terminates the process immediately with exit status `code`.

### `self_exe` · [L161](https://github.com/egoist/grace/blob/master/std/sys.grace#L161)

```grace
pub fn self_exe() -> str
```

Returns the canonical path of the currently running executable, or `""` if unavailable.

### `env_entries` · [L166](https://github.com/egoist/grace/blob/master/std/sys.grace#L166)

```grace
pub fn env_entries() -> StrVec
```

Returns all active `"KEY=VALUE"` environment entries permitted by active capabilities.

### `setsid` · [L171](https://github.com/egoist/grace/blob/master/std/sys.grace#L171)

```grace
pub fn setsid() -> i64
```

Creates a new POSIX session (`setsid`) and detaches from the controlling terminal.

### `ignore_sigpipe` · [L176](https://github.com/egoist/grace/blob/master/std/sys.grace#L176)

```grace
pub fn ignore_sigpipe()
```

Configures `SIGPIPE` to be ignored so broken pipes/sockets return I/O errors instead of terminating.

### `kill_group` · [L181](https://github.com/egoist/grace/blob/master/std/sys.grace#L181)

```grace
pub fn kill_group(pid: i64, sig: i64) -> bool
```

Sends signal `sig` to both the process group `-pid` and process `pid`.

### `suspend_self` · [L186](https://github.com/egoist/grace/blob/master/std/sys.grace#L186)

```grace
pub fn suspend_self()
```

Suspends the current process (`SIGTSTP`, like Ctrl+Z in a shell).

### `sigint_enable` · [L191](https://github.com/egoist/grace/blob/master/std/sys.grace#L191)

```grace
pub fn sigint_enable() -> bool
```

Enables non-blocking `SIGINT` (Ctrl+C) polling via `sigint_poll()`.

### `sigint_poll` · [L196](https://github.com/egoist/grace/blob/master/std/sys.grace#L196)

```grace
pub fn sigint_poll() -> bool
```

Returns `true` if a `SIGINT` arrived since the last `sigint_poll()` call.

### `sigint_disable` · [L201](https://github.com/egoist/grace/blob/master/std/sys.grace#L201)

```grace
pub fn sigint_disable()
```

Restores default `SIGINT` handling after `sigint_enable()`.

### `exec_replace` · [L207](https://github.com/egoist/grace/blob/master/std/sys.grace#L207)

```grace
pub fn exec_replace(argv: StrVec) -> i64
```

Replaces the current process image with `argv` (PATH lookup via `execve`).
Only returns (with a negative error code) if exec fails.

## Methods

### `Child.is_valid` · [L223](https://github.com/egoist/grace/blob/master/std/sys.grace#L223)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if the child was spawned successfully (`pid > 0`).

### `Child.write_stdin_bytes` · [L226](https://github.com/egoist/grace/blob/master/std/sys.grace#L226)

```grace
pub fn write_stdin_bytes(self, data: Bytes) -> i64
```

Writes `data` bytes to the child's stdin pipe; returns bytes written or `-1`.

### `Child.write_stdin` · [L232](https://github.com/egoist/grace/blob/master/std/sys.grace#L232)

```grace
pub fn write_stdin(self, data: str) -> i64
```

Writes UTF-8 string `data` to the child's stdin pipe; returns bytes written or `-1`.

### `Child.close_stdin` · [L238](https://github.com/egoist/grace/blob/master/std/sys.grace#L238)

```grace
pub fn close_stdin(mut self)
```

Closes the child's stdin pipe, signaling EOF.

### `Child.poll_stdout` · [L246](https://github.com/egoist/grace/blob/master/std/sys.grace#L246)

```grace
pub fn poll_stdout(self, timeout_ms: i64) -> bool
```

Returns `true` if stdout has readable bytes or EOF within `timeout_ms` (`< 0` waits forever).

### `Child.poll_stderr` · [L252](https://github.com/egoist/grace/blob/master/std/sys.grace#L252)

```grace
pub fn poll_stderr(self, timeout_ms: i64) -> bool
```

Returns `true` if stderr has readable bytes or EOF within `timeout_ms`.

### `Child.read_stdout` · [L258](https://github.com/egoist/grace/blob/master/std/sys.grace#L258)

```grace
pub fn read_stdout(self, max_bytes: i64) -> Bytes
```

Reads up to `max_bytes` from child stdout (empty `Bytes` on EOF or error).

### `Child.read_stderr` · [L264](https://github.com/egoist/grace/blob/master/std/sys.grace#L264)

```grace
pub fn read_stderr(self, max_bytes: i64) -> Bytes
```

Reads up to `max_bytes` from child stderr (empty `Bytes` on EOF or error).

### `Child.close_stdout` · [L270](https://github.com/egoist/grace/blob/master/std/sys.grace#L270)

```grace
pub fn close_stdout(mut self)
```

Closes child stdout pipe descriptor.

### `Child.close_stderr` · [L278](https://github.com/egoist/grace/blob/master/std/sys.grace#L278)

```grace
pub fn close_stderr(mut self)
```

Closes child stderr pipe descriptor.

### `Child.try_wait` · [L286](https://github.com/egoist/grace/blob/master/std/sys.grace#L286)

```grace
pub fn try_wait(mut self) -> i64
```

Non-blocking status check: returns exit code (`>= 0`), `-2` if still running, or `-1` on error.

### `Child.wait` · [L297](https://github.com/egoist/grace/blob/master/std/sys.grace#L297)

```grace
pub fn wait(mut self) -> i64
```

Blocks until the child process exits and returns its exit code.

### `Child.kill` · [L306](https://github.com/egoist/grace/blob/master/std/sys.grace#L306)

```grace
pub fn kill(self, sig: i64) -> bool
```

Sends signal `sig` to the child process.

### `Child.kill_group` · [L312](https://github.com/egoist/grace/blob/master/std/sys.grace#L312)

```grace
pub fn kill_group(self, sig: i64) -> bool
```

Sends signal `sig` to the child's process group (`-pid`) and `pid`.

### `Child.close_pipes` · [L318](https://github.com/egoist/grace/blob/master/std/sys.grace#L318)

```grace
pub fn close_pipes(mut self)
```

Closes all open stdio pipe descriptors on this handle.

### `Command.new` · [L340](https://github.com/egoist/grace/blob/master/std/sys.grace#L340)

```grace
pub fn new(program: str) -> Command
```

Creates a new `Command` for executable `program`.

### `Command.from_argv` · [L356](https://github.com/egoist/grace/blob/master/std/sys.grace#L356)

```grace
pub fn from_argv(argv: StrVec) -> Command
```

Creates a new `Command` from an explicit `argv` vector (`argv[0]` is program).

### `Command.arg` · [L373](https://github.com/egoist/grace/blob/master/std/sys.grace#L373)

```grace
pub fn arg(mut self, a: str)
```

Appends one CLI argument.

### `Command.args` · [L376](https://github.com/egoist/grace/blob/master/std/sys.grace#L376)

```grace
pub fn args(mut self, extra: StrVec)
```

Appends all arguments from `extra`.

### `Command.cwd` · [L382](https://github.com/egoist/grace/blob/master/std/sys.grace#L382)

```grace
pub fn cwd(mut self, dir: str)
```

Sets the child's working directory.

### `Command.env_clear` · [L385](https://github.com/egoist/grace/blob/master/std/sys.grace#L385)

```grace
pub fn env_clear(mut self)
```

Clears the child's environment so only explicitly set variables are passed.

### `Command.env_entries` · [L391](https://github.com/egoist/grace/blob/master/std/sys.grace#L391)

```grace
pub fn env_entries(mut self, entries: StrVec)
```

Replaces the child's environment with a full `"KEY=VAL"` list.

### `Command.env` · [L399](https://github.com/egoist/grace/blob/master/std/sys.grace#L399)

```grace
pub fn env(mut self, key: str, val: str)
```

Sets environment variable `key=val` for the child process.

### `Command.env_remove` · [L418](https://github.com/egoist/grace/blob/master/std/sys.grace#L418)

```grace
pub fn env_remove(mut self, key: str)
```

Removes environment variable `key` from the child process.

### `Command.stdin` · [L435](https://github.com/egoist/grace/blob/master/std/sys.grace#L435)

```grace
pub fn stdin(mut self, mode: i64)
```

Sets child stdin redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`).

### `Command.stdout` · [L438](https://github.com/egoist/grace/blob/master/std/sys.grace#L438)

```grace
pub fn stdout(mut self, mode: i64)
```

Sets child stdout redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`).

### `Command.stderr` · [L441](https://github.com/egoist/grace/blob/master/std/sys.grace#L441)

```grace
pub fn stderr(mut self, mode: i64)
```

Sets child stderr redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`, `STDIO_MERGE`).

### `Command.new_session` · [L444](https://github.com/egoist/grace/blob/master/std/sys.grace#L444)

```grace
pub fn new_session(mut self, enable: bool)
```

Starts the child in a new POSIX session (`setsid`) so `kill_group` terminates its whole tree.

### `Command.spawn` · [L447](https://github.com/egoist/grace/blob/master/std/sys.grace#L447)

```grace
pub fn spawn(self) -> Child
```

Spawns the configured subprocess and returns a live `Child` handle.

