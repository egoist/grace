# `std.net`

```grace
use std.net
```

Grace Zero-Dependency Async Networking & OS Event Loop (`std.net`).

- `EventLoop`: OS-native async reactor (`io_uring` on Linux with automatic
  fallback to edge-triggered `epoll`, `kqueue` on macOS/BSD, `WSAPoll` on Windows)
- `TcpStream` & `TcpListener`: Non-blocking & blocking TCP sockets with
  `TCP_NODELAY`, `SO_REUSEPORT`, and zero-copy `Bytes` I/O
- `system_ca_pem()`: Cross-platform OS Root CA bundle loader

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/net.grace)

## Types & Structs

### `EventLoop` · [L80](https://github.com/egoist/grace/blob/master/std/net.grace#L80)

```grace
pub struct EventLoop
```

OS-native async I/O event reactor (`io_uring` / `epoll` / `kqueue` / `WSAPoll`),
automatically closed and reclaimed at scope exit.

### `TcpStream` · [L103](https://github.com/egoist/grace/blob/master/std/net.grace#L103)

```grace
pub struct TcpStream {
    pub fd: i64,
}
```

Low-level TCP stream handle with zero-copy `Bytes` I/O.

### `TcpListener` · [L207](https://github.com/egoist/grace/blob/master/std/net.grace#L207)

```grace
pub struct TcpListener {
    pub fd: i64,
    pub port: i64,
}
```

Low-level TCP listener handle supporting `SO_REUSEPORT` and non-blocking `accept`.

## Constants

### `NET_READABLE` · [L16](https://github.com/egoist/grace/blob/master/std/net.grace#L16)

```grace
pub const NET_READABLE: i64 = 1
```

### `NET_WRITABLE` · [L17](https://github.com/egoist/grace/blob/master/std/net.grace#L17)

```grace
pub const NET_WRITABLE: i64 = 2
```

### `NET_HUP` · [L18](https://github.com/egoist/grace/blob/master/std/net.grace#L18)

```grace
pub const NET_HUP: i64      = 4
```

### `NET_ERROR` · [L19](https://github.com/egoist/grace/blob/master/std/net.grace#L19)

```grace
pub const NET_ERROR: i64    = 8
```

### `NET_WOULD_BLOCK` · [L22](https://github.com/egoist/grace/blob/master/std/net.grace#L22)

```grace
pub const NET_WOULD_BLOCK: i64 = -2
```

Return code from non-blocking I/O indicating `EAGAIN` / `EWOULDBLOCK`.

## Functions

### `is_ipv4_literal` · [L25](https://github.com/egoist/grace/blob/master/std/net.grace#L25)

```grace
pub fn is_ipv4_literal(host: str) -> bool
```

Returns true for a dotted-quad IPv4 literal without resolving a hostname.

### `is_ipv6_literal` · [L29](https://github.com/egoist/grace/blob/master/std/net.grace#L29)

```grace
pub fn is_ipv6_literal(host: str) -> bool
```

Validate a bare or bracketed IPv6 literal, optionally with a scope.
Interface names are resolved when binding or connecting.

### `dns_lookup` · [L32](https://github.com/egoist/grace/blob/master/std/net.grace#L32)

```grace
pub fn dns_lookup(host: str) -> StrVec
```

Resolves `host` to all IPv4 and IPv6 addresses (hosts file + DNS A/AAAA).

### `dns_lookup_v6` · [L35](https://github.com/egoist/grace/blob/master/std/net.grace#L35)

```grace
pub fn dns_lookup_v6(host: str) -> StrVec
```

Resolves `host` to IPv6 addresses (hosts file + DNS AAAA).

### `is_private_ip` · [L40](https://github.com/egoist/grace/blob/master/std/net.grace#L40)

```grace
pub fn is_private_ip(ip: str) -> bool
```

Returns `true` if `ip` is a loopback, private (RFC 1918 / ULA), link-local,
CGNAT (`100.64.0.0/10`), unspecified, multicast, or IPv4-mapped private IP address.
Useful for SSRF defense after `dns_lookup`.

### `system_ca_pem` · [L266](https://github.com/egoist/grace/blob/master/std/net.grace#L266)

```grace
pub fn system_ca_pem() -> str
```

Loads the operating system's trusted Root CA certificate bundle in PEM format
(honoring `GRACE_CA_FILE` and `SSL_CERT_FILE`, plus native Windows ROOT store).

### `fd_read_into` · [L271](https://github.com/egoist/grace/blob/master/std/net.grace#L271)

```grace
pub fn fd_read_into(fd: i64, mut buf: Bytes, max_bytes: i64) -> i64
```

Low-level direct fd I/O helpers for custom async reactors.

### `fd_write_slice` · [L275](https://github.com/egoist/grace/blob/master/std/net.grace#L275)

```grace
pub fn fd_write_slice(fd: i64, buf: Bytes, off: i64, len: i64) -> i64
```

### `fd_write_all` · [L279](https://github.com/egoist/grace/blob/master/std/net.grace#L279)

```grace
pub fn fd_write_all(fd: i64, buf: Bytes, off: i64, len: i64) -> i64
```

### `fd_close` · [L283](https://github.com/egoist/grace/blob/master/std/net.grace#L283)

```grace
pub fn fd_close(fd: i64)
```

### `unix_connect` · [L288](https://github.com/egoist/grace/blob/master/std/net.grace#L288)

```grace
pub fn unix_connect(path: str, timeout_ms: i64) -> i64
```

Connects to a POSIX Unix domain socket at `path` and returns the raw socket fd (or `-1`).

### `fd_poll_readable` · [L293](https://github.com/egoist/grace/blob/master/std/net.grace#L293)

```grace
pub fn fd_poll_readable(fd: i64, timeout_ms: i64) -> bool
```

Polls raw socket `fd` for readability up to `timeout_ms` ms.

### `fd_peek_status` · [L298](https://github.com/egoist/grace/blob/master/std/net.grace#L298)

```grace
pub fn fd_peek_status(fd: i64) -> i64
```

Non-blocking liveness probe on raw socket `fd`: 0 = alive/idle, 1 = closed/error, 2 = unread data.

## Methods

### `EventLoop.new` · [L84](https://github.com/egoist/grace/blob/master/std/net.grace#L84)

```grace
pub fn new() -> EventLoop
```

Creates an event loop selecting the fastest OS backend (`io_uring` -> `epoll` / `kqueue` / `WSAPoll`).

### `EventLoop.with_backend` · [L86](https://github.com/egoist/grace/blob/master/std/net.grace#L86)

```grace
pub fn with_backend(backend: str) -> EventLoop
```

Creates an event loop requesting a specific backend (`"auto"`, `"io_uring"`, `"epoll"`).

### `EventLoop.backend` · [L88](https://github.com/egoist/grace/blob/master/std/net.grace#L88)

```grace
pub fn backend(self) -> str
```

Returns the active backend name (`"io_uring"`, `"epoll"`, `"kqueue"`, `"wsapoll"`).

### `EventLoop.add` · [L90](https://github.com/egoist/grace/blob/master/std/net.grace#L90)

```grace
pub fn add(mut self, fd: i64, events: i64, token: i64) -> bool
```

Registers socket/fd `fd` for `events` (`NET_READABLE | NET_WRITABLE`) associated with `token`.

### `EventLoop.mod_fd` · [L92](https://github.com/egoist/grace/blob/master/std/net.grace#L92)

```grace
pub fn mod_fd(mut self, fd: i64, events: i64, token: i64) -> bool
```

Modifies registered interest mask and token for `fd`.

### `EventLoop.del` · [L94](https://github.com/egoist/grace/blob/master/std/net.grace#L94)

```grace
pub fn del(mut self, fd: i64) -> bool
```

Removes `fd` from the reactor.

### `EventLoop.poll` · [L97](https://github.com/egoist/grace/blob/master/std/net.grace#L97)

```grace
pub fn poll(mut self, mut tokens: Vec, mut events: Vec, max_events: i64, timeout_ms: i64) -> i64
```

Waits up to `timeout_ms` ms for up to `max_events` ready events, writing parallel
`tokens` and `events` into the caller's `Vec`s, and returns the count of ready events.

### `EventLoop.wake` · [L99](https://github.com/egoist/grace/blob/master/std/net.grace#L99)

```grace
pub fn wake(self)
```

Thread-safely wakes a blocked `poll()` call.

### `TcpStream.connect` · [L109](https://github.com/egoist/grace/blob/master/std/net.grace#L109)

```grace
pub fn connect(host: str, port: i64) -> TcpStream
```

Connects to a hostname, IPv4 or IPv6 literal with a 10-second timeout.

### `TcpStream.connect_timeout` · [L114](https://github.com/egoist/grace/blob/master/std/net.grace#L114)

```grace
pub fn connect_timeout(host: str, port: i64, timeout_ms: i64) -> TcpStream
```

Connects to `host:port` with an explicit `timeout_ms` millisecond timeout.

### `TcpStream.local_addr` · [L119](https://github.com/egoist/grace/blob/master/std/net.grace#L119)

```grace
pub fn local_addr(self) -> str
```

The local endpoint as IPv4:port or [IPv6]:port, empty on error.

### `TcpStream.peer_addr` · [L122](https://github.com/egoist/grace/blob/master/std/net.grace#L122)

```grace
pub fn peer_addr(self) -> str
```

The peer endpoint as IPv4:port or [IPv6]:port, empty on error.

### `TcpStream.connect_unix` · [L125](https://github.com/egoist/grace/blob/master/std/net.grace#L125)

```grace
pub fn connect_unix(path: str, timeout_ms: i64) -> TcpStream
```

Connects to a local POSIX Unix domain stream socket at `path` (e.g. `"/var/run/postgresql/.s.PGSQL.5432"`).

### `TcpStream.poll_readable` · [L130](https://github.com/egoist/grace/blob/master/std/net.grace#L130)

```grace
pub fn poll_readable(self, timeout_ms: i64) -> bool
```

Polls the socket for readability up to `timeout_ms` ms (`0` = non-blocking check, `< 0` = wait indefinitely).

### `TcpStream.from_fd` · [L135](https://github.com/egoist/grace/blob/master/std/net.grace#L135)

```grace
pub fn from_fd(fd: i64) -> TcpStream
```

Wraps an existing OS socket descriptor.

### `TcpStream.is_valid` · [L140](https://github.com/egoist/grace/blob/master/std/net.grace#L140)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if the socket is open and valid.

### `TcpStream.set_nonblocking` · [L145](https://github.com/egoist/grace/blob/master/std/net.grace#L145)

```grace
pub fn set_nonblocking(self, nb: bool) -> bool
```

Switches socket between non-blocking (`true`) and blocking (`false`) mode.

### `TcpStream.set_nodelay` · [L152](https://github.com/egoist/grace/blob/master/std/net.grace#L152)

```grace
pub fn set_nodelay(self, on: bool)
```

Enables or disables Nagle's algorithm (`TCP_NODELAY`).

### `TcpStream.set_timeout_ms` · [L159](https://github.com/egoist/grace/blob/master/std/net.grace#L159)

```grace
pub fn set_timeout_ms(self, ms: i64)
```

Sets blocking read/write timeout in milliseconds.

### `TcpStream.set_keepalive` · [L164](https://github.com/egoist/grace/blob/master/std/net.grace#L164)

```grace
pub fn set_keepalive(self, on: bool, idle_sec: i64, interval_sec: i64, count: i64)
```

Configures TCP keepalive options on the socket.

### `TcpStream.is_peer_closed` · [L169](https://github.com/egoist/grace/blob/master/std/net.grace#L169)

```grace
pub fn is_peer_closed(self) -> bool
```

Non-blocking liveness check: returns `true` if the peer has closed or errored.

### `TcpStream.read_into` · [L175](https://github.com/egoist/grace/blob/master/std/net.grace#L175)

```grace
pub fn read_into(self, mut buf: Bytes, max_bytes: i64) -> i64
```

Zero-copy reads up to `max_bytes` directly onto the end of `buf`.
Returns bytes read (> 0), `0` on EOF, `-2` (`NET_WOULD_BLOCK`), or `-1` on error.

### `TcpStream.write_slice` · [L181](https://github.com/egoist/grace/blob/master/std/net.grace#L181)

```grace
pub fn write_slice(self, buf: Bytes, off: i64, len: i64) -> i64
```

Zero-copy writes up to `len` bytes from `buf[off..off+len]`.
Returns bytes written (> 0), `-2` (`NET_WOULD_BLOCK`), or `-1` on error.

### `TcpStream.write_all` · [L186](https://github.com/egoist/grace/blob/master/std/net.grace#L186)

```grace
pub fn write_all(self, buf: Bytes) -> bool
```

Writes the entire contents of `buf` to the socket. Returns `true` on success.

### `TcpStream.write_all_slice` · [L192](https://github.com/egoist/grace/blob/master/std/net.grace#L192)

```grace
pub fn write_all_slice(self, buf: Bytes, off: i64, len: i64) -> bool
```

Writes a slice `buf[off..off+len]` completely to the socket.

### `TcpStream.close` · [L198](https://github.com/egoist/grace/blob/master/std/net.grace#L198)

```grace
pub fn close(mut self)
```

Closes the socket descriptor if open.

### `TcpListener.bind` · [L215](https://github.com/egoist/grace/blob/master/std/net.grace#L215)

```grace
pub fn bind(host: str, port: i64) -> TcpListener
```

Listen on IPv4 or IPv6. Port 0 selects an ephemeral OS port.
IPv6 listeners accept only IPv6 so wildcard binds have consistent scope.

### `TcpListener.bind_reuseport` · [L223](https://github.com/egoist/grace/blob/master/std/net.grace#L223)

```grace
pub fn bind_reuseport(host: str, port: i64) -> TcpListener
```

Binds and listens with `SO_REUSEPORT` enabled for multi-worker scaling.

### `TcpListener.is_valid` · [L231](https://github.com/egoist/grace/blob/master/std/net.grace#L231)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if the listener socket is bound and open.

### `TcpListener.local_addr` · [L236](https://github.com/egoist/grace/blob/master/std/net.grace#L236)

```grace
pub fn local_addr(self) -> str
```

The bound endpoint as IPv4:port or [IPv6]:port, empty on error.

### `TcpListener.set_nonblocking` · [L239](https://github.com/egoist/grace/blob/master/std/net.grace#L239)

```grace
pub fn set_nonblocking(self, nb: bool) -> bool
```

Toggles non-blocking mode on the listening socket.

### `TcpListener.accept` · [L246](https://github.com/egoist/grace/blob/master/std/net.grace#L246)

```grace
pub fn accept(self) -> TcpStream
```

Accepts one incoming TCP connection (blocking).

### `TcpListener.try_accept` · [L251](https://github.com/egoist/grace/blob/master/std/net.grace#L251)

```grace
pub fn try_accept(self) -> TcpStream
```

Accepts one incoming TCP connection in non-blocking mode (`fd == -2` if none queued).

### `TcpListener.close` · [L256](https://github.com/egoist/grace/blob/master/std/net.grace#L256)

```grace
pub fn close(mut self)
```

Closes the listening socket.

