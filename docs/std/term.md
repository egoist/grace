# `std.term`

```grace
use std.term
```

Terminal raw mode, window dimensions, controlling TTY I/O, and stdio pipe capture (`std.term`).

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/term.grace)

## Types & Structs

### `TermSize` · [L6](https://github.com/egoist/grace/blob/master/std/term.grace#L6)

```grace
pub struct TermSize {
    pub cols: i64,
    pub rows: i64,
}
```

Terminal dimensions in character cells.

### `Tty` · [L28](https://github.com/egoist/grace/blob/master/std/term.grace#L28)

```grace
pub struct Tty {
    pub fd: i64,
    raw_active: bool,
    saved_termios: Bytes,
}
```

Handle to the controlling terminal (`/dev/tty` or the real stdio PTY device).

### `StdioCapture` · [L115](https://github.com/egoist/grace/blob/master/std/term.grace#L115)

```grace
pub struct StdioCapture {
    pub read_fd: i64,
    saved_out: i64,
    saved_err: i64,
    active: bool,
}
```

Redirects process stdout (fd 1) and stderr (fd 2) into an in-process pipe
so full-screen terminal UIs drawing to `/dev/tty` can capture log output cleanly.

## Functions

### `is_tty_fd` · [L12](https://github.com/egoist/grace/blob/master/std/term.grace#L12)

```grace
pub fn is_tty_fd(fd: i64) -> bool
```

Returns `true` if file descriptor `fd` (`0` = stdin, `1` = stdout, `2` = stderr) is a TTY.

### `size` · [L17](https://github.com/egoist/grace/blob/master/std/term.grace#L17)

```grace
pub fn size() -> TermSize
```

Returns the terminal size of stderr (or 80x24 if unknown).

### `size_fd` · [L22](https://github.com/egoist/grace/blob/master/std/term.grace#L22)

```grace
pub fn size_fd(fd: i64) -> TermSize
```

Returns the terminal size of file descriptor `fd` (or 80x24 if unknown).

### `has_tty` · [L106](https://github.com/egoist/grace/blob/master/std/term.grace#L106)

```grace
pub fn has_tty() -> bool
```

Returns `true` if a controlling terminal can be opened.

## Methods

### `Tty.open` · [L36](https://github.com/egoist/grace/blob/master/std/term.grace#L36)

```grace
pub fn open() -> Tty
```

Opens the controlling terminal; returns an unopened handle (`!is_open()`) if none exists.

### `Tty.is_open` · [L42](https://github.com/egoist/grace/blob/master/std/term.grace#L42)

```grace
pub fn is_open(self) -> bool
```

Returns `true` if a controlling terminal is open.

### `Tty.is_raw` · [L45](https://github.com/egoist/grace/blob/master/std/term.grace#L45)

```grace
pub fn is_raw(self) -> bool
```

Returns `true` if raw mode is currently enabled on this handle.

### `Tty.size` · [L48](https://github.com/egoist/grace/blob/master/std/term.grace#L48)

```grace
pub fn size(self) -> TermSize
```

Queries the terminal's current column and row dimensions.

### `Tty.enter_raw` · [L53](https://github.com/egoist/grace/blob/master/std/term.grace#L53)

```grace
pub fn enter_raw(mut self) -> bool
```

Switches the terminal into raw mode (no echo, canonical buffering, or ISIG).

### `Tty.leave_raw` · [L64](https://github.com/egoist/grace/blob/master/std/term.grace#L64)

```grace
pub fn leave_raw(mut self)
```

Restores the terminal attributes saved by `enter_raw()`.

### `Tty.wait` · [L72](https://github.com/egoist/grace/blob/master/std/term.grace#L72)

```grace
pub fn wait(self, timeout_ms: i64) -> bool
```

Waits up to `timeout_ms` (`< 0` waits forever) for readable terminal input.

### `Tty.read` · [L78](https://github.com/egoist/grace/blob/master/std/term.grace#L78)

```grace
pub fn read(self, max_bytes: i64) -> Bytes
```

Reads up to `max_bytes` from the terminal (empty `Bytes` on EOF or error).

### `Tty.write` · [L84](https://github.com/egoist/grace/blob/master/std/term.grace#L84)

```grace
pub fn write(self, s: str)
```

Writes UTF-8 string `s` directly to the terminal.

### `Tty.write_bytes` · [L90](https://github.com/egoist/grace/blob/master/std/term.grace#L90)

```grace
pub fn write_bytes(self, data: Bytes)
```

Writes raw bytes directly to the terminal.

### `Tty.close` · [L96](https://github.com/egoist/grace/blob/master/std/term.grace#L96)

```grace
pub fn close(mut self)
```

Restores terminal state (if raw) and closes the terminal descriptor.

### `StdioCapture.start` · [L124](https://github.com/egoist/grace/blob/master/std/term.grace#L124)

```grace
pub fn start() -> StdioCapture
```

Starts redirecting stdout and stderr into a pipe.

### `StdioCapture.is_active` · [L138](https://github.com/egoist/grace/blob/master/std/term.grace#L138)

```grace
pub fn is_active(self) -> bool
```

Returns `true` if stdout/stderr capture is currently active.

### `StdioCapture.poll` · [L141](https://github.com/egoist/grace/blob/master/std/term.grace#L141)

```grace
pub fn poll(self, timeout_ms: i64) -> bool
```

Polls the capture pipe for readable bytes within `timeout_ms`.

### `StdioCapture.read` · [L147](https://github.com/egoist/grace/blob/master/std/term.grace#L147)

```grace
pub fn read(self, max_bytes: i64) -> Bytes
```

Reads up to `max_bytes` of captured stdout+stderr output.

### `StdioCapture.stop` · [L153](https://github.com/egoist/grace/blob/master/std/term.grace#L153)

```grace
pub fn stop(mut self)
```

Restores original stdout and stderr descriptors and closes the capture pipe.

