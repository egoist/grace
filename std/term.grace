//! Terminal raw mode, window dimensions, controlling TTY I/O, and stdio pipe capture (`std.term`).

use std.str

/// Terminal dimensions in character cells.
pub struct TermSize {
    pub cols: i64,
    pub rows: i64,
}

/// Returns `true` if file descriptor `fd` (`0` = stdin, `1` = stdout, `2` = stderr) is a TTY.
pub fn is_tty_fd(fd: i64) -> bool {
    __rt.term_is_tty(fd) != 0
}

/// Returns the terminal size of stderr (or 80x24 if unknown).
pub fn size() -> TermSize {
    size_fd(2)
}

/// Returns the terminal size of file descriptor `fd` (or 80x24 if unknown).
pub fn size_fd(fd: i64) -> TermSize {
    let packed = __rt.term_size(fd)
    TermSize { cols: packed >> 32, rows: packed & 0xFFFFFFFF }
}

/// Handle to the controlling terminal (`/dev/tty` or the real stdio PTY device).
pub struct Tty {
    pub fd: i64,
    raw_active: bool,
    saved_termios: Bytes,
}

impl Tty {
    /// Opens the controlling terminal; returns an unopened handle (`!is_open()`) if none exists.
    pub fn open() -> Tty {
        let fd = __rt.term_open_tty()
        Tty { fd: fd, raw_active: false, saved_termios: Bytes.new() }
    }

    /// Returns `true` if a controlling terminal is open.
    pub fn is_open(self) -> bool { self.fd >= 0 }

    /// Returns `true` if raw mode is currently enabled on this handle.
    pub fn is_raw(self) -> bool { self.raw_active }

    /// Queries the terminal's current column and row dimensions.
    pub fn size(self) -> TermSize {
        size_fd(self.fd)
    }

    /// Switches the terminal into raw mode (no echo, canonical buffering, or ISIG).
    pub fn enter_raw(mut self) -> bool {
        if self.fd < 0 { return false }
        if self.raw_active { return true }
        if __rt.term_enter_raw(self.fd, mut self.saved_termios) != 0 {
            self.raw_active = true
            return true
        }
        false
    }

    /// Restores the terminal attributes saved by `enter_raw()`.
    pub fn leave_raw(mut self) {
        if self.fd >= 0 && self.raw_active {
            let _ = __rt.term_restore(self.fd, self.saved_termios)
            self.raw_active = false
        }
    }

    /// Waits up to `timeout_ms` (`< 0` waits forever) for readable terminal input.
    pub fn wait(self, timeout_ms: i64) -> bool {
        if self.fd < 0 { return false }
        __rt.sys_fd_poll_read(self.fd, timeout_ms) > 0
    }

    /// Reads up to `max_bytes` from the terminal (empty `Bytes` on EOF or error).
    pub fn read(self, max_bytes: i64) -> Bytes {
        if self.fd < 0 { return Bytes.new() }
        __rt.sys_fd_read(self.fd, max_bytes)
    }

    /// Writes UTF-8 string `s` directly to the terminal.
    pub fn write(self, s: str) {
        if self.fd < 0 || str.len(s) == 0 { return }
        let data = Bytes.from_str(s)
        let _ = __rt.sys_fd_write(self.fd, data)
    }

    /// Writes raw bytes directly to the terminal.
    pub fn write_bytes(self, data: Bytes) {
        if self.fd < 0 || data.len() == 0 { return }
        let _ = __rt.sys_fd_write(self.fd, data)
    }

    /// Restores terminal state (if raw) and closes the terminal descriptor.
    pub fn close(mut self) {
        self.leave_raw()
        if self.fd >= 0 {
            __rt.sys_fd_close(self.fd)
            self.fd = -1
        }
    }
}

/// Returns `true` if a controlling terminal can be opened.
pub fn has_tty() -> bool {
    var t = Tty.open()
    let ok = t.is_open()
    t.close()
    ok
}

/// Redirects process stdout (fd 1) and stderr (fd 2) into an in-process pipe
/// so full-screen terminal UIs drawing to `/dev/tty` can capture log output cleanly.
pub struct StdioCapture {
    pub read_fd: i64,
    saved_out: i64,
    saved_err: i64,
    active: bool,
}

impl StdioCapture {
    /// Starts redirecting stdout and stderr into a pipe.
    pub fn start() -> StdioCapture {
        var fds = Vec[i64].with_capacity(3)
        if __rt.term_capture_start(mut fds) != 0 && fds.len() >= 3 {
            return StdioCapture {
                read_fd: fds[0],
                saved_out: fds[1],
                saved_err: fds[2],
                active: true,
            }
        }
        StdioCapture { read_fd: -1, saved_out: -1, saved_err: -1, active: false }
    }

    /// Returns `true` if stdout/stderr capture is currently active.
    pub fn is_active(self) -> bool { self.active }

    /// Polls the capture pipe for readable bytes within `timeout_ms`.
    pub fn poll(self, timeout_ms: i64) -> bool {
        if self.read_fd < 0 { return false }
        __rt.sys_fd_poll_read(self.read_fd, timeout_ms) > 0
    }

    /// Reads up to `max_bytes` of captured stdout+stderr output.
    pub fn read(self, max_bytes: i64) -> Bytes {
        if self.read_fd < 0 { return Bytes.new() }
        __rt.sys_fd_read(self.read_fd, max_bytes)
    }

    /// Restores original stdout and stderr descriptors and closes the capture pipe.
    pub fn stop(mut self) {
        if !self.active && self.read_fd < 0 { return }
        self.active = false
        __rt.term_capture_stop(self.read_fd, self.saved_out, self.saved_err)
        self.read_fd = -1
        self.saved_out = -1
        self.saved_err = -1
    }
}
