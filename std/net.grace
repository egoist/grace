//! Grace Zero-Dependency Async Networking & OS Event Loop (`std.net`).
//!
//! - `EventLoop`: OS-native async reactor (`io_uring` on Linux with automatic
//!   fallback to edge-triggered `epoll`, `kqueue` on macOS/BSD, `WSAPoll` on Windows)
//! - `TcpStream` & `TcpListener`: Non-blocking & blocking TCP sockets with
//!   `TCP_NODELAY`, `SO_REUSEPORT`, and zero-copy `Bytes` I/O
//! - `system_ca_pem()`: Cross-platform OS Root CA bundle loader

use std.str
use std.rt_net_http.{
    net_fd_local_addr, net_fd_peer_addr, net_is_ipv6_literal, net_parse_ipv4,
    net_dns_lookup_all, net_dns_lookup_type, DNS_QTYPE_AAAA,
    grace_net_fd_set_keepalive, grace_net_fd_peek_status,
}

pub const NET_READABLE: i64 = 1
pub const NET_WRITABLE: i64 = 2
pub const NET_HUP: i64      = 4
pub const NET_ERROR: i64    = 8

/// Return code from non-blocking I/O indicating `EAGAIN` / `EWOULDBLOCK`.
pub const NET_WOULD_BLOCK: i64 = -2

/// Returns true for a dotted-quad IPv4 literal without resolving a hostname.
pub fn is_ipv4_literal(host: str) -> bool { net_parse_ipv4(host) >= 0 }

/// Validate a bare or bracketed IPv6 literal, optionally with a scope.
/// Interface names are resolved when binding or connecting.
pub fn is_ipv6_literal(host: str) -> bool { net_is_ipv6_literal(host) }

/// Resolves `host` to all IPv4 and IPv6 addresses (hosts file + DNS A/AAAA).
pub fn dns_lookup(host: str) -> StrVec { net_dns_lookup_all(host) }

/// Resolves `host` to IPv6 addresses (hosts file + DNS AAAA).
pub fn dns_lookup_v6(host: str) -> StrVec { net_dns_lookup_type(host, DNS_QTYPE_AAAA) }

/// Returns `true` if `ip` is a loopback, private (RFC 1918 / ULA), link-local,
/// CGNAT (`100.64.0.0/10`), unspecified, multicast, or IPv4-mapped private IP address.
/// Useful for SSRF defense after `dns_lookup`.
pub fn is_private_ip(ip: str) -> bool {
    var s = str.trim(ip)
    if str.len(s) == 0 { return true }
    if str.starts_with(s, "[") && str.ends_with(s, "]") && str.len(s) > 2 {
        s = str.slice(s, 1, str.len(s) - 1)
    }
    let pct = str.find(s, "%")
    if pct >= 0 { s = str.slice(s, 0, pct) }

    let v4 = net_parse_ipv4(s)
    if v4 >= 0 {
        let a = v4 & 0xFF
        let b = (v4 >> 8) & 0xFF
        if a == 0 || a == 10 || a == 127 || a >= 224 { return true }
        if a == 100 && b >= 64 && b <= 127 { return true } // CGNAT 100.64.0.0/10
        if a == 169 && b == 254 { return true }            // link-local
        if a == 172 && b >= 16 && b <= 31 { return true }  // RFC 1918
        if a == 192 && b == 168 { return true }            // RFC 1918
        return false
    }

    let low = str.to_lower(s)
    if str.eq(low, "::") || str.eq(low, "::1") || str.eq(low, "0:0:0:0:0:0:0:1") || str.eq(low, "0:0:0:0:0:0:0:0") {
        return true
    }
    if str.starts_with(low, "::ffff:") {
        return is_private_ip(str.slice(low, 7, str.len(low)))
    }
    // IPv6 ULA (fc00::/7 -> fc.. / fd..), link-local (fe80::/10 -> fe8./fe9./fea./feb.), multicast (ff..)
    if str.starts_with(low, "fc") || str.starts_with(low, "fd") || str.starts_with(low, "ff") ||
       str.starts_with(low, "fe8") || str.starts_with(low, "fe9") ||
       str.starts_with(low, "fea") || str.starts_with(low, "feb")
    {
        return true
    }
    false
}

/// OS-native async I/O event reactor (`io_uring` / `epoll` / `kqueue` / `WSAPoll`),
/// automatically closed and reclaimed at scope exit.
pub struct EventLoop

impl EventLoop {
    /// Creates an event loop selecting the fastest OS backend (`io_uring` -> `epoll` / `kqueue` / `WSAPoll`).
    pub fn new() -> EventLoop
    /// Creates an event loop requesting a specific backend (`"auto"`, `"io_uring"`, `"epoll"`).
    pub fn with_backend(backend: str) -> EventLoop
    /// Returns the active backend name (`"io_uring"`, `"epoll"`, `"kqueue"`, `"wsapoll"`).
    pub fn backend(self) -> str
    /// Registers socket/fd `fd` for `events` (`NET_READABLE | NET_WRITABLE`) associated with `token`.
    pub fn add(mut self, fd: i64, events: i64, token: i64) -> bool
    /// Modifies registered interest mask and token for `fd`.
    pub fn mod_fd(mut self, fd: i64, events: i64, token: i64) -> bool
    /// Removes `fd` from the reactor.
    pub fn del(mut self, fd: i64) -> bool
    /// Waits up to `timeout_ms` ms for up to `max_events` ready events, writing parallel
    /// `tokens` and `events` into the caller's `Vec`s, and returns the count of ready events.
    pub fn poll(mut self, mut tokens: Vec, mut events: Vec, max_events: i64, timeout_ms: i64) -> i64
    /// Thread-safely wakes a blocked `poll()` call.
    pub fn wake(self)
}

/// Low-level TCP stream handle with zero-copy `Bytes` I/O.
pub struct TcpStream {
    pub fd: i64,
}

impl TcpStream {
    /// Connects to a hostname, IPv4 or IPv6 literal with a 10-second timeout.
    pub fn connect(host: str, port: i64) -> TcpStream {
        TcpStream { fd: __rt.net_tcp_connect(host, port, 10000) }
    }

    /// Connects to `host:port` with an explicit `timeout_ms` millisecond timeout.
    pub fn connect_timeout(host: str, port: i64, timeout_ms: i64) -> TcpStream {
        TcpStream { fd: __rt.net_tcp_connect(host, port, timeout_ms) }
    }

    /// The local endpoint as IPv4:port or [IPv6]:port, empty on error.
    pub fn local_addr(self) -> str { net_fd_local_addr(self.fd) }

    /// The peer endpoint as IPv4:port or [IPv6]:port, empty on error.
    pub fn peer_addr(self) -> str { net_fd_peer_addr(self.fd) }

    /// Connects to a local POSIX Unix domain stream socket at `path` (e.g. `"/var/run/postgresql/.s.PGSQL.5432"`).
    pub fn connect_unix(path: str, timeout_ms: i64) -> TcpStream {
        TcpStream { fd: __rt.net_unix_connect(path, timeout_ms) }
    }

    /// Polls the socket for readability up to `timeout_ms` ms (`0` = non-blocking check, `< 0` = wait indefinitely).
    pub fn poll_readable(self, timeout_ms: i64) -> bool {
        __rt.net_fd_poll_readable(self.fd, timeout_ms)
    }

    /// Wraps an existing OS socket descriptor.
    pub fn from_fd(fd: i64) -> TcpStream {
        TcpStream { fd: fd }
    }

    /// Returns `true` if the socket is open and valid.
    pub fn is_valid(self) -> bool {
        self.fd >= 0
    }

    /// Switches socket between non-blocking (`true`) and blocking (`false`) mode.
    pub fn set_nonblocking(self, nb: bool) -> bool {
        var flag: i64 = 0
        if nb { flag = 1 }
        __rt.net_fd_set_nonblocking(self.fd, flag)
    }

    /// Enables or disables Nagle's algorithm (`TCP_NODELAY`).
    pub fn set_nodelay(self, on: bool) {
        var flag: i64 = 0
        if on { flag = 1 }
        __rt.net_fd_set_nodelay(self.fd, flag)
    }

    /// Sets blocking read/write timeout in milliseconds.
    pub fn set_timeout_ms(self, ms: i64) {
        __rt.net_fd_set_timeout_ms(self.fd, ms)
    }

    /// Configures TCP keepalive options on the socket.
    pub fn set_keepalive(self, on: bool, idle_sec: i64, interval_sec: i64, count: i64) {
        grace_net_fd_set_keepalive(self.fd, if on { 1 } else { 0 }, idle_sec, interval_sec, count)
    }

    /// Non-blocking liveness check: returns `true` if the peer has closed or errored.
    pub fn is_peer_closed(self) -> bool {
        grace_net_fd_peek_status(self.fd) == 1
    }

    /// Zero-copy reads up to `max_bytes` directly onto the end of `buf`.
    /// Returns bytes read (> 0), `0` on EOF, `-2` (`NET_WOULD_BLOCK`), or `-1` on error.
    pub fn read_into(self, mut buf: Bytes, max_bytes: i64) -> i64 {
        __rt.net_fd_read_into(self.fd, buf, max_bytes)
    }

    /// Zero-copy writes up to `len` bytes from `buf[off..off+len]`.
    /// Returns bytes written (> 0), `-2` (`NET_WOULD_BLOCK`), or `-1` on error.
    pub fn write_slice(self, buf: Bytes, off: i64, len: i64) -> i64 {
        __rt.net_fd_write_slice(self.fd, buf, off, len)
    }

    /// Writes the entire contents of `buf` to the socket. Returns `true` on success.
    pub fn write_all(self, buf: Bytes) -> bool {
        if buf.len() == 0 { return true }
        __rt.net_fd_write_all(self.fd, buf, 0, buf.len()) == buf.len()
    }

    /// Writes a slice `buf[off..off+len]` completely to the socket.
    pub fn write_all_slice(self, buf: Bytes, off: i64, len: i64) -> bool {
        if len <= 0 { return true }
        __rt.net_fd_write_all(self.fd, buf, off, len) == len
    }

    /// Closes the socket descriptor if open.
    pub fn close(mut self) {
        if self.fd >= 0 {
            __rt.net_fd_close(self.fd)
            self.fd = -1
        }
    }
}

/// Low-level TCP listener handle supporting `SO_REUSEPORT` and non-blocking `accept`.
pub struct TcpListener {
    pub fd: i64,
    pub port: i64,
}

impl TcpListener {
    /// Listen on IPv4 or IPv6. Port 0 selects an ephemeral OS port.
    /// IPv6 listeners accept only IPv6 so wildcard binds have consistent scope.
    pub fn bind(host: str, port: i64) -> TcpListener {
        let fd = __rt.net_tcp_listen(host, port, 0)
        var bp: i64 = 0
        if fd >= 0 { bp = __rt.net_sock_bound_port(fd) }
        TcpListener { fd: fd, port: bp }
    }

    /// Binds and listens with `SO_REUSEPORT` enabled for multi-worker scaling.
    pub fn bind_reuseport(host: str, port: i64) -> TcpListener {
        let fd = __rt.net_tcp_listen(host, port, 1)
        var bp: i64 = 0
        if fd >= 0 { bp = __rt.net_sock_bound_port(fd) }
        TcpListener { fd: fd, port: bp }
    }

    /// Returns `true` if the listener socket is bound and open.
    pub fn is_valid(self) -> bool {
        self.fd >= 0
    }

    /// The bound endpoint as IPv4:port or [IPv6]:port, empty on error.
    pub fn local_addr(self) -> str { net_fd_local_addr(self.fd) }

    /// Toggles non-blocking mode on the listening socket.
    pub fn set_nonblocking(self, nb: bool) -> bool {
        var flag: i64 = 0
        if nb { flag = 1 }
        __rt.net_fd_set_nonblocking(self.fd, flag)
    }

    /// Accepts one incoming TCP connection (blocking).
    pub fn accept(self) -> TcpStream {
        TcpStream { fd: __rt.net_tcp_accept(self.fd, 0) }
    }

    /// Accepts one incoming TCP connection in non-blocking mode (`fd == -2` if none queued).
    pub fn try_accept(self) -> TcpStream {
        TcpStream { fd: __rt.net_tcp_accept(self.fd, 1) }
    }

    /// Closes the listening socket.
    pub fn close(mut self) {
        if self.fd >= 0 {
            __rt.net_fd_close(self.fd)
            self.fd = -1
        }
    }
}

/// Loads the operating system's trusted Root CA certificate bundle in PEM format
/// (honoring `GRACE_CA_FILE` and `SSL_CERT_FILE`, plus native Windows ROOT store).
pub fn system_ca_pem() -> str {
    __rt.net_system_ca_pem()
}

/// Low-level direct fd I/O helpers for custom async reactors.
pub fn fd_read_into(fd: i64, mut buf: Bytes, max_bytes: i64) -> i64 {
    __rt.net_fd_read_into(fd, buf, max_bytes)
}

pub fn fd_write_slice(fd: i64, buf: Bytes, off: i64, len: i64) -> i64 {
    __rt.net_fd_write_slice(fd, buf, off, len)
}

pub fn fd_write_all(fd: i64, buf: Bytes, off: i64, len: i64) -> i64 {
    __rt.net_fd_write_all(fd, buf, off, len)
}

pub fn fd_close(fd: i64) {
    __rt.net_fd_close(fd)
}

/// Connects to a POSIX Unix domain socket at `path` and returns the raw socket fd (or `-1`).
pub fn unix_connect(path: str, timeout_ms: i64) -> i64 {
    __rt.net_unix_connect(path, timeout_ms)
}

/// Polls raw socket `fd` for readability up to `timeout_ms` ms.
pub fn fd_poll_readable(fd: i64, timeout_ms: i64) -> bool {
    __rt.net_fd_poll_readable(fd, timeout_ms)
}

/// Non-blocking liveness probe on raw socket `fd`: 0 = alive/idle, 1 = closed/error, 2 = unread data.
pub fn fd_peek_status(fd: i64) -> i64 {
    grace_net_fd_peek_status(fd)
}
