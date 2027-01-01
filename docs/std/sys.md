# `std.sys`

```grace
use std.sys
```

Grace OS, CLI Arguments, Environment, Process & Stdio (`std.sys`).

Cross-platform process execution (POSIX & Win32), parallel worker pool (`exec_parallel`),
CLI argument access, environment variables, working directory, and raw stdin streaming.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/sys.grace)

## Types & Structs

### `Child` · [L213](https://github.com/egoist/grace/blob/master/std/sys.grace#L213)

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

### `Command` · [L328](https://github.com/egoist/grace/blob/master/std/sys.grace#L328)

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

### `kill` · [L62](https://github.com/egoist/grace/blob/master/std/sys.grace#L62)

```grace
pub fn kill(pid: i64, sig: i64) -> bool
```

Sends POSIX signal `sig` (e.g. `sys.SIGTERM`) to process `pid` (or probes
liveness with `sig == 0` / terminates on Windows).
Returns `false` on unsupported platforms (Web) or invalid `pid`.

### `arch` · [L67](https://github.com/egoist/grace/blob/master/std/sys.grace#L67)

```grace
pub fn arch() -> str
```

Returns the host CPU architecture (`"x86_64"` or `"aarch64"`).

### `os` · [L72](https://github.com/egoist/grace/blob/master/std/sys.grace#L72)

```grace
pub fn os() -> str
```

Returns the host operating system (`"linux"`, `"macos"`, `"ios"`, `"android"`, `"windows"`, or `"web"`).

### `cwd` · [L77](https://github.com/egoist/grace/blob/master/std/sys.grace#L77)

```grace
pub fn cwd() -> str
```

Returns the current working directory path.

### `chdir` · [L82](https://github.com/egoist/grace/blob/master/std/sys.grace#L82)

```grace
pub fn chdir(dir: str) -> bool
```

Changes current working directory to `dir`.

### `temp_dir` · [L87](https://github.com/egoist/grace/blob/master/std/sys.grace#L87)

```grace
pub fn temp_dir() -> str
```

Returns the OS temporary directory (`$TMPDIR`, `$TEMP`, or `/tmp`).

### `home_dir` · [L92](https://github.com/egoist/grace/blob/master/std/sys.grace#L92)

```grace
pub fn home_dir() -> str
```

Returns the current user's home directory (`$HOME` or `%USERPROFILE%`).

### `find_in_path` · [L97](https://github.com/egoist/grace/blob/master/std/sys.grace#L97)

```grace
pub fn find_in_path(bin: str) -> str
```

Searches `PATH` for executable `bin` and returns its resolved path, or `""` if not found.

### `exec_argv` · [L102](https://github.com/egoist/grace/blob/master/std/sys.grace#L102)

```grace
pub fn exec_argv(argv: StrVec) -> i64
```

Executes child process `argv` inheriting stdio and returns its exit code.

### `exec_capture` · [L107](https://github.com/egoist/grace/blob/master/std/sys.grace#L107)

```grace
pub fn exec_capture(argv: StrVec) -> i64
```

Executes `argv`, captures stdout/stderr (`last_stdout()` / `last_stderr()`), and returns exit code.

### `exec_capture_stdin` · [L112](https://github.com/egoist/grace/blob/master/std/sys.grace#L112)

```grace
pub fn exec_capture_stdin(argv: StrVec, stdin_data: str) -> i64
```

Executes `argv` feeding `stdin_data` to its stdin, capturing stdout/stderr without pipe deadlock.

### `last_stdout` · [L117](https://github.com/egoist/grace/blob/master/std/sys.grace#L117)

```grace
pub fn last_stdout() -> str
```

Returns captured stdout from the most recent `exec_capture` / `exec_capture_stdin` call.

### `last_stderr` · [L122](https://github.com/egoist/grace/blob/master/std/sys.grace#L122)

```grace
pub fn last_stderr() -> str
```

Returns captured stderr from the most recent `exec_capture` / `exec_parallel` call.

### `cpu_count` · [L127](https://github.com/egoist/grace/blob/master/std/sys.grace#L127)

```grace
pub fn cpu_count() -> i64
```

Returns the number of online CPU cores available on this host.

### `exec_parallel` · [L132](https://github.com/egoist/grace/blob/master/std/sys.grace#L132)

```grace
pub fn exec_parallel(cmds: StrVec, max_jobs: i64) -> i64
```

Executes newline-delimited argv commands in parallel (up to `max_jobs` workers, 0 = auto).

### `read_stdin_line` · [L137](https://github.com/egoist/grace/blob/master/std/sys.grace#L137)

```grace
pub fn read_stdin_line() -> str
```

Reads a single line from stdin (stripping `\r` and `\n`).

### `read_stdin_all` · [L142](https://github.com/egoist/grace/blob/master/std/sys.grace#L142)

```grace
pub fn read_stdin_all() -> str
```

Reads all remaining bytes from stdin until EOF as a UTF-8 string.

### `stdin_eof` · [L147](https://github.com/egoist/grace/blob/master/std/sys.grace#L147)

```grace
pub fn stdin_eof() -> bool
```

Returns `true` if stdin has reached end-of-file.

### `read_stdin_bytes` · [L152](https://github.com/egoist/grace/blob/master/std/sys.grace#L152)

```grace
pub fn read_stdin_bytes(n: i64) -> str
```

Reads up to `n` raw bytes from stdin as a string.

### `exit` · [L157](https://github.com/egoist/grace/blob/master/std/sys.grace#L157)

```grace
pub fn exit(code: i64) -> !
```

Terminates the process immediately with exit status `code`.

### `self_exe` · [L162](https://github.com/egoist/grace/blob/master/std/sys.grace#L162)

```grace
pub fn self_exe() -> str
```

Returns the canonical path of the currently running executable, or `""` if unavailable.

### `env_entries` · [L167](https://github.com/egoist/grace/blob/master/std/sys.grace#L167)

```grace
pub fn env_entries() -> StrVec
```

Returns all active `"KEY=VALUE"` environment entries permitted by active capabilities.

### `setsid` · [L172](https://github.com/egoist/grace/blob/master/std/sys.grace#L172)

```grace
pub fn setsid() -> i64
```

Creates a new POSIX session (`setsid`) and detaches from the controlling terminal.

### `ignore_sigpipe` · [L177](https://github.com/egoist/grace/blob/master/std/sys.grace#L177)

```grace
pub fn ignore_sigpipe()
```

Configures `SIGPIPE` to be ignored so broken pipes/sockets return I/O errors instead of terminating.

### `kill_group` · [L182](https://github.com/egoist/grace/blob/master/std/sys.grace#L182)

```grace
pub fn kill_group(pid: i64, sig: i64) -> bool
```

Sends signal `sig` to both the process group `-pid` and process `pid`.

### `suspend_self` · [L187](https://github.com/egoist/grace/blob/master/std/sys.grace#L187)

```grace
pub fn suspend_self()
```

Suspends the current process (`SIGTSTP`, like Ctrl+Z in a shell).

### `sigint_enable` · [L192](https://github.com/egoist/grace/blob/master/std/sys.grace#L192)

```grace
pub fn sigint_enable() -> bool
```

Enables non-blocking `SIGINT` (Ctrl+C) polling via `sigint_poll()`.

### `sigint_poll` · [L197](https://github.com/egoist/grace/blob/master/std/sys.grace#L197)

```grace
pub fn sigint_poll() -> bool
```

Returns `true` if a `SIGINT` arrived since the last `sigint_poll()` call.

### `sigint_disable` · [L202](https://github.com/egoist/grace/blob/master/std/sys.grace#L202)

```grace
pub fn sigint_disable()
```

Restores default `SIGINT` handling after `sigint_enable()`.

### `exec_replace` · [L208](https://github.com/egoist/grace/blob/master/std/sys.grace#L208)

```grace
pub fn exec_replace(argv: StrVec) -> i64
```

Replaces the current process image with `argv` (PATH lookup via `execve`).
Only returns (with a negative error code) if exec fails.

## Methods

### `Child.is_valid` · [L224](https://github.com/egoist/grace/blob/master/std/sys.grace#L224)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if the child was spawned successfully (`pid > 0`).

### `Child.write_stdin_bytes` · [L227](https://github.com/egoist/grace/blob/master/std/sys.grace#L227)

```grace
pub fn write_stdin_bytes(self, data: Bytes) -> i64
```

Writes `data` bytes to the child's stdin pipe; returns bytes written or `-1`.

### `Child.write_stdin` · [L233](https://github.com/egoist/grace/blob/master/std/sys.grace#L233)

```grace
pub fn write_stdin(self, data: str) -> i64
```

Writes UTF-8 string `data` to the child's stdin pipe; returns bytes written or `-1`.

### `Child.close_stdin` · [L239](https://github.com/egoist/grace/blob/master/std/sys.grace#L239)

```grace
pub fn close_stdin(mut self)
```

Closes the child's stdin pipe, signaling EOF.

### `Child.poll_stdout` · [L247](https://github.com/egoist/grace/blob/master/std/sys.grace#L247)

```grace
pub fn poll_stdout(self, timeout_ms: i64) -> bool
```

Returns `true` if stdout has readable bytes or EOF within `timeout_ms` (`< 0` waits forever).

### `Child.poll_stderr` · [L253](https://github.com/egoist/grace/blob/master/std/sys.grace#L253)

```grace
pub fn poll_stderr(self, timeout_ms: i64) -> bool
```

Returns `true` if stderr has readable bytes or EOF within `timeout_ms`.

### `Child.read_stdout` · [L259](https://github.com/egoist/grace/blob/master/std/sys.grace#L259)

```grace
pub fn read_stdout(self, max_bytes: i64) -> Bytes
```

Reads up to `max_bytes` from child stdout (empty `Bytes` on EOF or error).

### `Child.read_stderr` · [L265](https://github.com/egoist/grace/blob/master/std/sys.grace#L265)

```grace
pub fn read_stderr(self, max_bytes: i64) -> Bytes
```

Reads up to `max_bytes` from child stderr (empty `Bytes` on EOF or error).

### `Child.close_stdout` · [L271](https://github.com/egoist/grace/blob/master/std/sys.grace#L271)

```grace
pub fn close_stdout(mut self)
```

Closes child stdout pipe descriptor.

### `Child.close_stderr` · [L279](https://github.com/egoist/grace/blob/master/std/sys.grace#L279)

```grace
pub fn close_stderr(mut self)
```

Closes child stderr pipe descriptor.

### `Child.try_wait` · [L287](https://github.com/egoist/grace/blob/master/std/sys.grace#L287)

```grace
pub fn try_wait(mut self) -> i64
```

Non-blocking status check: returns exit code (`>= 0`), `-2` if still running, or `-1` on error.

### `Child.wait` · [L298](https://github.com/egoist/grace/blob/master/std/sys.grace#L298)

```grace
pub fn wait(mut self) -> i64
```

Blocks until the child process exits and returns its exit code.

### `Child.kill` · [L307](https://github.com/egoist/grace/blob/master/std/sys.grace#L307)

```grace
pub fn kill(self, sig: i64) -> bool
```

Sends signal `sig` to the child process.

### `Child.kill_group` · [L313](https://github.com/egoist/grace/blob/master/std/sys.grace#L313)

```grace
pub fn kill_group(self, sig: i64) -> bool
```

Sends signal `sig` to the child's process group (`-pid`) and `pid`.

### `Child.close_pipes` · [L319](https://github.com/egoist/grace/blob/master/std/sys.grace#L319)

```grace
pub fn close_pipes(mut self)
```

Closes all open stdio pipe descriptors on this handle.

### `Command.new` · [L341](https://github.com/egoist/grace/blob/master/std/sys.grace#L341)

```grace
pub fn new(program: str) -> Command
```

Creates a new `Command` for executable `program`.

### `Command.from_argv` · [L357](https://github.com/egoist/grace/blob/master/std/sys.grace#L357)

```grace
pub fn from_argv(argv: StrVec) -> Command
```

Creates a new `Command` from an explicit `argv` vector (`argv[0]` is program).

### `Command.arg` · [L374](https://github.com/egoist/grace/blob/master/std/sys.grace#L374)

```grace
pub fn arg(mut self, a: str)
```

Appends one CLI argument.

### `Command.args` · [L377](https://github.com/egoist/grace/blob/master/std/sys.grace#L377)

```grace
pub fn args(mut self, extra: StrVec)
```

Appends all arguments from `extra`.

### `Command.cwd` · [L383](https://github.com/egoist/grace/blob/master/std/sys.grace#L383)

```grace
pub fn cwd(mut self, dir: str)
```

Sets the child's working directory.

### `Command.env_clear` · [L386](https://github.com/egoist/grace/blob/master/std/sys.grace#L386)

```grace
pub fn env_clear(mut self)
```

Clears the child's environment so only explicitly set variables are passed.

### `Command.env_entries` · [L392](https://github.com/egoist/grace/blob/master/std/sys.grace#L392)

```grace
pub fn env_entries(mut self, entries: StrVec)
```

Replaces the child's environment with a full `"KEY=VAL"` list.

### `Command.env` · [L400](https://github.com/egoist/grace/blob/master/std/sys.grace#L400)

```grace
pub fn env(mut self, key: str, val: str)
```

Sets environment variable `key=val` for the child process.

### `Command.env_remove` · [L419](https://github.com/egoist/grace/blob/master/std/sys.grace#L419)

```grace
pub fn env_remove(mut self, key: str)
```

Removes environment variable `key` from the child process.

### `Command.stdin` · [L436](https://github.com/egoist/grace/blob/master/std/sys.grace#L436)

```grace
pub fn stdin(mut self, mode: i64)
```

Sets child stdin redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`).

### `Command.stdout` · [L439](https://github.com/egoist/grace/blob/master/std/sys.grace#L439)

```grace
pub fn stdout(mut self, mode: i64)
```

Sets child stdout redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`).

### `Command.stderr` · [L442](https://github.com/egoist/grace/blob/master/std/sys.grace#L442)

```grace
pub fn stderr(mut self, mode: i64)
```

Sets child stderr redirection mode (`STDIO_INHERIT`, `STDIO_NULL`, `STDIO_PIPE`, `STDIO_MERGE`).

### `Command.new_session` · [L446](https://github.com/egoist/grace/blob/master/std/sys.grace#L446)

```grace
pub fn new_session(mut self, enable: bool)
```

Starts the child in a new POSIX session (`setsid`), or its own job on Windows, so
`kill_group` terminates its whole tree.

### `Command.spawn` · [L449](https://github.com/egoist/grace/blob/master/std/sys.grace#L449)

```grace
pub fn spawn(self) -> Child
```

Spawns the configured subprocess and returns a live `Child` handle.

