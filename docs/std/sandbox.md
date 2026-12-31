# `std.sandbox`

```grace
use std.sandbox
```

OS process sandboxing (`std.sandbox`): Linux Landlock (ABI v1–v5) and macOS Seatbelt.

Designed for self-confining helper subprocesses: call `confine_and_exec` in a
dedicated child process (e.g. `<self_exe> __sandbox ... -- cmd...`) so restrictions
are inherited by the executed command and all descendants without confining the parent.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/sandbox.grace)

## Functions

### `landlock_abi` · [L12](https://github.com/egoist/grace/blob/master/std/sandbox.grace#L12)

```grace
pub fn landlock_abi() -> i64
```

Returns the Linux kernel Landlock ABI version (`1..5+`), or `0` if unavailable / non-Linux.

### `available` · [L18](https://github.com/egoist/grace/blob/master/std/sandbox.grace#L18)

```grace
pub fn available() -> bool with fs.Read
```

**Effects:** `with fs.Read`

Returns `true` if an OS process sandbox is available on this host
(Landlock on Linux, `/usr/bin/sandbox-exec` on macOS).

### `describe` · [L26](https://github.com/egoist/grace/blob/master/std/sandbox.grace#L26)

```grace
pub fn describe() -> str with fs.Read
```

**Effects:** `with fs.Read`

Returns a human-readable one-line description of the host sandbox capability.

### `apply_landlock` · [L44](https://github.com/egoist/grace/blob/master/std/sandbox.grace#L44)

```grace
pub fn apply_landlock(write_roots: StrVec, allow_net: bool) -> str
```

Applies Linux Landlock filesystem write restrictions (allowing writes only under
`write_roots`, `/dev`, and `/dev/shm`) and optional TCP network denial (ABI >= 4).
Returns `""` on success, or an error description on failure.

### `build_seatbelt_profile` · [L50](https://github.com/egoist/grace/blob/master/std/sandbox.grace#L50)

```grace
pub fn build_seatbelt_profile(write_roots: StrVec, allow_net: bool) -> str
```

Builds a macOS Seatbelt SBPL profile allowing reads everywhere, restricting writes
to `write_roots` + `/dev/null` + `/dev/tty*` + `/dev/fd/*`, and optionally denying network.

### `confine_and_exec` · [L70](https://github.com/egoist/grace/blob/master/std/sandbox.grace#L70)

```grace
pub fn confine_and_exec(
    write_roots: StrVec,
    allow_net: bool,
    require_sandbox: bool,
    argv: StrVec,
) -> str with fs.Read
```

**Effects:** `with fs.Read`

Confines the current process with the platform OS sandbox (after calling `setsid()`),
then replaces this process image with `argv` via `exec_replace`.
Returns an error message only if sandboxing (when `require_sandbox` is `true`) or exec fails.

