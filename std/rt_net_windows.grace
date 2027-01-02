//! Native Windows x64 networking and static-file handles.
//! SOCKET and HANDLE are pointer-sized. Winsock int results use only EAX.
use std.str
use std.rt_os.*
// Explicit Win32 ABI helpers in addition to the `std.rt_os` platform alias so
// this file also type-checks when linted on a non-Windows host.
use std.rt_windows.{win_i32, win_u32, win_wcslen, win_utf8_to_utf16, win_utf16_to_utf8}
use std.rt_common.*
use std.rt_alloc.*

extern "C" {
    fn WSAStartup(version: i64, data: i64) -> i64
    fn WSAGetLastError() -> i64
    fn if_nametoindex(name: i64) -> i64
    fn WSASocketW(family: i64, kind: i64, protocol: i64, info: i64, group: i64, flags: i64) -> i64
    fn ioctlsocket(fd: i64, cmd: i64, arg: i64) -> i64
    fn setsockopt(fd: i64, level: i64, key: i64, value: i64, size: i64) -> i64
    fn getsockopt(fd: i64, level: i64, key: i64, value: i64, size: i64) -> i64
    fn closesocket(fd: i64) -> i64
    fn shutdown(fd: i64, how: i64) -> i64
    fn bind(fd: i64, addr: i64, size: i64) -> i64
    fn listen(fd: i64, backlog: i64) -> i64
    fn accept(fd: i64, addr: i64, size: i64) -> i64
    fn connect(fd: i64, addr: i64, size: i64) -> i64
    fn getsockname(fd: i64, addr: i64, size: i64) -> i64
    fn getpeername(fd: i64, addr: i64, size: i64) -> i64
    fn send(fd: i64, buf: i64, len: i64, flags: i64) -> i64
    fn recv(fd: i64, buf: i64, len: i64, flags: i64) -> i64
    fn sendto(fd: i64, buf: i64, len: i64, flags: i64, addr: i64, size: i64) -> i64
    fn recvfrom(fd: i64, buf: i64, len: i64, flags: i64, addr: i64, size: i64) -> i64
    fn WSAPoll(fds: i64, count: i64, timeout: i64) -> i64
    fn select(n: i64, readers: i64, writers: i64, errors: i64, timeout: i64) -> i64
}

// Winsock has no SO_REUSEPORT. HTTP workers poll the same nonblocking listener.
pub const OS_NET_REUSEPORT: i64 = 0
pub const OS_NET_HAS_DNS_FALLBACK: i64 = 0
const AF_UNIX: i64 = 1
const AF_INET: i64 = 2
const AF_INET6: i64 = 23
pub const OS_NET_INET6_HEADER: i64 = AF_INET6
const IPPROTO_IPV6: i64 = 41
const IPV6_V6ONLY: i64 = 27
const LOOPBACK: i64 = 0x0100007F
const SOCK_STREAM: i64 = 1
const SOCK_DGRAM: i64 = 2
const SOL_SOCKET: i64 = 0xFFFF
const SO_EXCLUSIVEADDRUSE: i64 = -5
const SO_SNDTIMEO: i64 = 0x1005
const SO_RCVTIMEO: i64 = 0x1006
const SO_ERROR: i64 = 0x1007
const FIONBIO: i64 = 0x8004667E
const WSAEINTR: i64 = 10004
const WSAEWOULDBLOCK: i64 = 10035
const WSAEINPROGRESS: i64 = 10036
const WSAEALREADY: i64 = 10037
const WSAEMSGSIZE: i64 = 10040

const READABLE: i64 = 1
const WRITABLE: i64 = 2
const HUP: i64 = 4
const ERROR: i64 = 8
const POLLRDNORM: i64 = 0x100
const POLLWRNORM: i64 = 0x10
const POLLERR: i64 = 1
const POLLHUP: i64 = 2
const POLLNVAL: i64 = 4
const POLLFD_SIZE: i64 = 16

@inline
fn data(b: Bytes) -> i64 {
    __mem.load_i64(__mem.ptr_of(b))
}

@inline
fn last_error() -> i64 {
    win_i32(WSAGetLastError())
}

// 0 = not started, 1 = initializing, 2 = ready. Publish only after WSAStartup
// returns. One Winsock reference stays live for the lifetime of the process.
static mut wsa_state: i64 = 0

pub fn os_net_init() {
    let state = __mem.addr_of(wsa_state)
    while __atomic.load(state) != 2 {
        if __atomic.cas(state, 0, 1) != 0 {
            let info = __mem.stack_alloc(408) // WSADATA, Win64
            let rc = win_i32(WSAStartup(0x0202, info))
            __atomic.store(state, if rc == 0 { 2 } else { 0 })
            return
        }
        os_yield()
    }
}

pub fn os_net_nonblocking(fd: i64, nb: i64) -> i64 {
    var flag: i64 = if nb != 0 { 1 } else { 0 }
    if win_i32(ioctlsocket(fd, FIONBIO, __mem.addr_of(flag))) == 0 { 1 } else { 0 }
}

pub fn os_net_close(fd: i64) {
    if fd >= 0 { let _ = closesocket(fd) }
}

fn new_socket(family: i64, kind: i64, nb: i64) -> i64 {
    os_net_init()
    if __atomic.load(__mem.addr_of(wsa_state)) != 2 { return -1 }
    // WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT
    let fd = WSASocketW(family, kind, 0, 0, 0, 0x81)
    if fd == -1 { return -1 }
    if nb != 0 && os_net_nonblocking(fd, 1) == 0 {
        os_net_close(fd)
        return -1
    }
    fd
}

pub fn os_net_socket(udp: i64, nb: i64) -> i64 {
    new_socket(AF_INET, if udp != 0 { SOCK_DGRAM } else { SOCK_STREAM }, nb)
}

pub fn os_net_tcp6_socket(nb: i64) -> i64 { new_socket(AF_INET6, SOCK_STREAM, nb) }

pub fn os_net_udp6_socket(nb: i64) -> i64 { new_socket(AF_INET6, SOCK_DGRAM, nb) }

pub fn os_net_scope(fd: i64, name: str) -> i64 {
    win_u32(if_nametoindex(__mem.ptr_of(name)))
}

fn set_option(fd: i64, level: i64, key: i64, value: i64) -> i64 {
    var v = value
    win_i32(setsockopt(fd, level, key, __mem.addr_of(v), 4))
}

pub fn os_net_nodelay(fd: i64, on: i64) {
    let _ = set_option(fd, 6, 1, if on != 0 { 1 } else { 0 }) // IPPROTO_TCP, TCP_NODELAY
}

// Windows: SO_KEEPALIVE=0x0008, TCP_KEEPIDLE=3, TCP_KEEPCNT=16, TCP_KEEPINTVL=17
pub fn os_net_keepalive(fd: i64, on: i64, idle: i64, interval: i64, count: i64) {
    if fd < 0 { return }
    let _ = set_option(fd, SOL_SOCKET, 0x0008, if on != 0 { 1 } else { 0 })
    if on != 0 {
        if idle > 0 { let _ = set_option(fd, 6, 3, idle) }
        if interval > 0 { let _ = set_option(fd, 6, 17, interval) }
        if count > 0 { let _ = set_option(fd, 6, 16, count) }
    }
}

pub fn os_net_peek_status(fd: i64) -> i64 {
    if fd < 0 { return 1 }
    let rev = os_net_poll(fd, READABLE, 0)
    if rev == 0 { return 0 }
    if rev < 0 || (rev & (HUP | ERROR)) != 0 { return 1 }
    2
}

pub fn os_net_timeout(fd: i64, ms: i64) {
    var timeout = ms
    if timeout < 0 { timeout = 0 }
    if timeout > 0xFFFFFFFF { timeout = 0xFFFFFFFF }
    let _ = set_option(fd, SOL_SOCKET, SO_RCVTIMEO, timeout)
    let _ = set_option(fd, SOL_SOCKET, SO_SNDTIMEO, timeout)
}

pub fn os_net_error(fd: i64) -> i64 {
    var value: i64 = 0
    var size: i64 = 4
    let p = __mem.addr_of(value)
    if win_i32(getsockopt(fd, SOL_SOCKET, SO_ERROR, p, __mem.addr_of(size))) != 0 { return -1 }
    __mem.load_u32(p)
}

pub fn os_net_shutdown(fd: i64, how: i64) -> i64 {
    if how < 0 || how > 2 { return -1 }
    win_i32(shutdown(fd, how))
}

fn sockaddr(p: i64, ip: i64, port: i64) {
    __mem.store_u16(p, 0, AF_INET)
    __mem.store_u8(p, 2, port >> 8)
    __mem.store_u8(p, 3, port)
    __mem.store_u32(p, 4, ip)
    __mem.store_i64(p, 8, 0)
}

pub fn os_net_sockaddr(fd: i64, peer: i64, p: i64) -> i64 {
    __mem.store_u32(p, 28, 28)
    let r = if peer != 0 { getpeername(fd, p, p + 28) } else { getsockname(fd, p, p + 28) }
    if win_i32(r) != 0 { return -1 }
    let n = __mem.load_u32(p, 28)
    if n == 16 && __mem.load_u16(p, 0) == AF_INET { return 4 }
    if n == 28 && __mem.load_u16(p, 0) == AF_INET6 { return 6 }
    -1
}

pub fn os_net_addr(fd: i64, peer: i64) -> i64 {
    let p = __mem.stack_alloc(32)
    if os_net_sockaddr(fd, peer, p) != 4 { return -1 }
    let port = (__mem.load_u8(p, 2) << 8) | __mem.load_u8(p, 3)
    __mem.load_u32(p, 4) | (port << 32)
}

pub fn os_net_bind(fd: i64, ip: i64, port: i64, reuseport: i64) -> i64 {
    // SO_REUSEADDR on Windows allows unrelated listeners to take over a port.
    if set_option(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1) != 0 { return -1 }
    let sa = __mem.stack_alloc(16)
    sockaddr(sa, ip, port)
    win_i32(bind(fd, sa, 16))
}

pub fn os_net_listen(fd: i64, backlog: i64) -> i64 {
    win_i32(listen(fd, backlog))
}

fn connect_addr(fd: i64, sa: i64, size: i64) -> i64 {
    while win_i32(connect(fd, sa, size)) != 0 {
        let e = last_error()
        if e == WSAEINTR { continue }
        if e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEALREADY { return -2 }
        return -1
    }
    0
}

pub fn os_net_connect(fd: i64, ip: i64, port: i64) -> i64 {
    let sa = __mem.stack_alloc(16)
    sockaddr(sa, ip, port)
    connect_addr(fd, sa, 16)
}

pub fn os_net_connect6(fd: i64, sa: i64) -> i64 {
    // Winsock defaults to IPv6-only, but mapped IPv4 peers need dual-stack.
    if __mem.load_i64(sa, 8) == 0 && __mem.load_u32(sa, 16) == 0xFFFF0000 {
        if set_option(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0) != 0 { return -1 }
    }
    connect_addr(fd, sa, 28)
}

pub fn os_net_bind6(fd: i64, sa: i64, reuseport: i64) -> i64 {
    if set_option(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1) != 0 { return -1 }
    if set_option(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1) != 0 { return -1 }
    win_i32(bind(fd, sa, 28))
}

fn poll_mask(events: i64) -> i64 {
    var mask: i64 = 0
    if (events & READABLE) != 0 { mask |= POLLRDNORM }
    if (events & WRITABLE) != 0 { mask |= POLLWRNORM }
    mask
}

fn ready_mask(revents: i64) -> i64 {
    var mask: i64 = 0
    if (revents & POLLRDNORM) != 0 { mask |= READABLE }
    if (revents & POLLWRNORM) != 0 { mask |= WRITABLE }
    if (revents & POLLHUP) != 0 { mask |= HUP }
    if (revents & (POLLERR | POLLNVAL)) != 0 { mask |= ERROR }
    mask
}

fn poll_timeout(ms: i64) -> i64 {
    if ms < 0 { return -1 }
    if ms > 0x7FFFFFFF { return 0x7FFFFFFF }
    ms
}

fn poll_sockets(fds: i64, count: i64, timeout_ms: i64) -> i64 {
    let timeout = poll_timeout(timeout_ms)
    while true {
        let n = win_i32(WSAPoll(fds, count, timeout))
        if n >= 0 || last_error() != WSAEINTR { return n }
    }
    -1
}

// Older Winsock versions omit failed nonblocking connects from WSAPoll.
// select reports success in writefds and failure in exceptfds on all versions.
fn poll_writable(fd: i64, timeout_ms: i64) -> i64 {
    let p = __mem.stack_alloc(40) // two one-SOCKET fd_sets and a timeval
    let limit = poll_timeout(timeout_ms)
    let start = if limit > 0 { os_monotonic_ns() } else { 0 }
    var ms = limit
    while true {
        __mem.store_i64(p, 0, 1)
        __mem.store_i64(p, 8, fd)
        __mem.store_i64(p, 16, 1)
        __mem.store_i64(p, 24, fd)
        __mem.store_u32(p, 32, ms / 1000)
        __mem.store_u32(p, 36, (ms % 1000) * 1000)
        let n = win_i32(select(0, 0, p, p + 16, if ms < 0 { 0 } else { p + 32 }))
        if n < 0 && last_error() == WSAEINTR {
            if limit >= 0 {
                let elapsed = (os_monotonic_ns() - start) / 1000000
                if elapsed >= limit { return 0 }
                ms = limit - elapsed
            }
            continue
        }
        if n <= 0 { return n }
        if __mem.load_u32(p, 16) != 0 { return ERROR }
        return WRITABLE
    }
    -1
}

pub fn os_net_poll(fd: i64, events: i64, timeout_ms: i64) -> i64 {
    if fd < 0 { return -1 }
    if events == WRITABLE { return poll_writable(fd, timeout_ms) }
    let p = __mem.stack_alloc(16)
    __mem.store_i64(p, fd)
    __mem.store_i64(p, 8, poll_mask(events))
    let n = poll_sockets(p, 1, timeout_ms)
    if n <= 0 { return n }
    ready_mask(__mem.load_u16(p, 10))
}

pub fn os_net_accept(listener: i64, nb: i64, addr: i64) -> i64 {
    os_net_accept_addr(listener, nb, addr, 16)
}

pub fn os_net_accept_addr(listener: i64, nb: i64, addr: i64, capacity: i64) -> i64 {
    if listener < 0 { return -1 }
    // try_accept may be called on a blocking listener. Probe its queue without
    // changing its mode. HTTP workers already share a nonblocking listener.
    if nb == 1 {
        let ready = os_net_poll(listener, READABLE, 0)
        if ready == 0 { return -2 }
        if ready < 0 || (ready & READABLE) == 0 { return -1 }
    }
    var size: i64 = 0
    if addr != 0 { size = addr + capacity }
    while true {
        if size != 0 { __mem.store_u32(size, capacity) }
        let fd = accept(listener, addr, size)
        if fd == -1 {
            let e = last_error()
            if e == WSAEINTR { continue }
            if e == WSAEWOULDBLOCK { return -2 }
            return -1
        }
        if os_net_nonblocking(fd, nb) == 0 {
            os_net_close(fd)
            return -1
        }
        return fd
    }
    -1
}

pub fn os_net_send(fd: i64, ptr: i64, len: i64, ip: i64, port: i64) -> i64 {
    if len < 0 || (len > 0 && ptr == 0) { return -1 }
    var size = len
    if size > 0x7FFFFFFF { size = 0x7FFFFFFF }
    let src = if len == 0 { __mem.ptr_of("") } else { ptr }
    if ip == -1 { return send_addr(fd, src, size, 0) }
    let sa = __mem.stack_alloc(16)
    sockaddr(sa, ip, port)
    send_addr(fd, src, size, sa)
}

fn send_addr(fd: i64, src: i64, size: i64, addr: i64) -> i64 {
    while true {
        let raw = if addr == 0 { send(fd, src, size, 0) } else { sendto(fd, src, size, 0, addr, 16) }
        let n = win_i32(raw)
        if n >= 0 { return n }
        let e = last_error()
        if e == WSAEINTR { continue }
        if e == WSAEWOULDBLOCK { return -2 }
        return -1
    }
    -1
}

pub fn os_net_recv(fd: i64, ptr: i64, len: i64, addr: i64, nb: i64) -> i64 {
    if len <= 0 || len > 0x7FFFFFFF || ptr == 0 { return -1 }
    // The private DNS socket needs per-call MSG_DONTWAIT semantics.
    if nb != 0 && os_net_nonblocking(fd, 1) == 0 { return -1 }
    var from = addr
    if addr != 0 {
        // A connected datagram socket can reject recvfrom with WSAEISCONN.
        __mem.store_u32(addr, 16, 16)
        if win_i32(getpeername(fd, addr, addr + 16)) == 0 { from = 0 }
    }
    var result: i64 = -1
    while true {
        var n: i64 = 0
        if from == 0 {
            n = win_i32(recv(fd, ptr, len, 0))
        } else {
            __mem.store_u32(from, 16, 16)
            n = win_i32(recvfrom(fd, ptr, len, 0, from, from + 16))
        }
        if n >= 0 { result = n; break }
        let e = last_error()
        if e == WSAEINTR { continue }
        if e == WSAEWOULDBLOCK { result = -2 }
        // Winsock already copied the first len bytes of a truncated datagram.
        if e == WSAEMSGSIZE && addr != 0 { result = len }
        break
    }
    if nb != 0 { let _ = os_net_nonblocking(fd, 0) }
    result
}

// WSAPoll takes a dense array of { SOCKET, short events, short revents }.
// Keep user tokens in a parallel array, including an unused token at index 0.
// Only wake() runs concurrently with the owner, so its socket and flag live
// in the stable header and never in either growable array.
const EL_FDS: i64 = 0
const EL_TOKENS: i64 = 8
const EL_LEN: i64 = 16
const EL_CAP: i64 = 24
const EL_NEXT: i64 = 32
const EL_WAKE: i64 = 40
const EL_PENDING: i64 = 48
const EL_SIZE: i64 = 56

fn wake_pair(rx: i64, tx: i64) -> bool {
    if rx < 0 || tx < 0 { return false }
    if os_net_bind(rx, LOOPBACK, 0, 0) != 0 || os_net_bind(tx, LOOPBACK, 0, 0) != 0 { return false }
    let a = os_net_addr(rx, 0)
    let b = os_net_addr(tx, 0)
    if a < 0 || b < 0 { return false }
    // Connect both ends so the receiver only accepts our wake datagrams.
    os_net_connect(rx, LOOPBACK, b >> 32) == 0 && os_net_connect(tx, LOOPBACK, a >> 32) == 0
}

pub fn os_evloop_create(backend: str, worker: i64) -> i64 {
    let rx = os_net_socket(1, 1)
    let tx = os_net_socket(1, 1)
    if !wake_pair(rx, tx) {
        os_net_close(rx)
        os_net_close(tx)
        return 0
    }
    let cap = if worker != 0 { 256 } else { 16 }
    let el = grace_calloc(1, EL_SIZE)
    let fds = grace_calloc(cap, POLLFD_SIZE)
    __mem.store_i64(fds, rx)
    __mem.store_u16(fds, 8, POLLRDNORM)
    __mem.store_i64(el, EL_FDS, fds)
    __mem.store_i64(el, EL_TOKENS, grace_calloc(cap, 8))
    __mem.store_i64(el, EL_LEN, 1)
    __mem.store_i64(el, EL_CAP, cap)
    __mem.store_i64(el, EL_NEXT, 1)
    __mem.store_i64(el, EL_WAKE, tx)
    el
}

// WSAPoll has no deferred activation or thread registration step.
pub fn os_evloop_enable(el: i64) {}

pub fn os_evloop_backend(el: i64) -> str {
    if el == 0 { return str.concat("none", "") }
    str.concat("wsapoll", "")
}

fn loop_find(el: i64, fd: i64) -> i64 {
    let fds = __mem.load_i64(el, EL_FDS)
    let n = __mem.load_i64(el, EL_LEN)
    for i in 1..n {
        if __mem.load_i64(fds, i * POLLFD_SIZE) == fd { return i }
    }
    0
}

fn loop_set(el: i64, i: i64, fd: i64, events: i64, token: i64) {
    let p = __mem.load_i64(el, EL_FDS) + i * POLLFD_SIZE
    __mem.store_i64(p, fd)
    __mem.store_i64(p, 8, poll_mask(events))
    __mem.store_i64(__mem.load_i64(el, EL_TOKENS), i * 8, token)
}

pub fn os_evloop_add(el: i64, fd: i64, events: i64, token: i64) -> i64 {
    if el == 0 || fd < 0 || loop_find(el, fd) != 0 { return 0 }
    let n = __mem.load_i64(el, EL_LEN)
    if n >= 0x7FFFFFFF { return 0 }
    if n == __mem.load_i64(el, EL_CAP) {
        let cap = n * 2
        let fds = grace_realloc(__mem.load_i64(el, EL_FDS), cap * POLLFD_SIZE)
        let tokens = grace_realloc(__mem.load_i64(el, EL_TOKENS), cap * 8)
        __mem.store_i64(el, EL_FDS, fds)
        __mem.store_i64(el, EL_TOKENS, tokens)
        __mem.store_i64(el, EL_CAP, cap)
    }
    loop_set(el, n, fd, events, token)
    __mem.store_i64(el, EL_LEN, n + 1)
    1
}

pub fn os_evloop_mod(el: i64, fd: i64, events: i64, token: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    let i = loop_find(el, fd)
    if i == 0 { return 0 }
    loop_set(el, i, fd, events, token)
    1
}

pub fn os_evloop_del(el: i64, fd: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    let i = loop_find(el, fd)
    if i == 0 { return 0 }
    let last = __mem.load_i64(el, EL_LEN) - 1
    if i != last {
        let fds = __mem.load_i64(el, EL_FDS)
        let tokens = __mem.load_i64(el, EL_TOKENS)
        __mem.memcpy(fds + i * POLLFD_SIZE, fds + last * POLLFD_SIZE, POLLFD_SIZE)
        __mem.store_i64(tokens, i * 8, __mem.load_i64(tokens, last * 8))
    }
    __mem.store_i64(el, EL_LEN, last)
    1
}

pub fn os_evloop_wake(el: i64) {
    if el == 0 || __atomic.cas(el + EL_PENDING, 0, 1) == 0 { return }
    if send_addr(__mem.load_i64(el, EL_WAKE), __mem.ptr_of("w"), 1, 0) != 1 {
        __atomic.store(el + EL_PENDING, 0)
    }
}

pub fn os_evloop_poll(
    el: i64, mut tokens: Vec[i64], mut events: Vec[i64], max_events: i64, timeout_ms: i64
) -> i64 {
    if el == 0 || max_events <= 0 { return 0 }
    let fds = __mem.load_i64(el, EL_FDS)
    let n = __mem.load_i64(el, EL_LEN)
    let ready = poll_sockets(fds, n, timeout_ms)
    if ready <= 0 { return 0 }
    if __mem.load_u16(fds, 10) != 0 {
        var byte: i64 = 0
        let _ = os_net_recv(__mem.load_i64(fds), __mem.addr_of(byte), 1, 0, 0)
        __atomic.store(el + EL_PENDING, 0)
        if ready == 1 { return 0 }
    }
    // Rotate the starting slot so a permanently writable peer cannot starve
    // the rest of a batch when the caller supplies a small max_events.
    let tags = __mem.load_i64(el, EL_TOKENS)
    var i = __mem.load_i64(el, EL_NEXT)
    var count = 0
    var seen = 0
    while seen < n - 1 && count < max_events {
        if i >= n { i = 1 }
        let mask = ready_mask(__mem.load_u16(fds + i * POLLFD_SIZE, 10))
        if mask != 0 {
            tokens.push(__mem.load_i64(tags, i * 8))
            events.push(mask)
            count += 1
        }
        i += 1
        seen += 1
    }
    __mem.store_i64(el, EL_NEXT, i)
    count
}

pub fn os_evloop_free(el: i64) {
    if el == 0 { return }
    let fds = __mem.load_i64(el, EL_FDS)
    os_net_close(__mem.load_i64(fds))
    os_net_close(__mem.load_i64(el, EL_WAKE))
    grace_free(fds)
    grace_free(__mem.load_i64(el, EL_TOKENS))
    grace_free(el)
}

// Windows AF_UNIX uses a UTF-8 sun_path[108], even with WSASocketW.
extern "C" {
    fn DeleteFileW(path: i64) -> i64
    fn CreateFileW(path: i64, access: i64, sharing: i64, security: i64, creation: i64, flags: i64, template: i64) -> i64
    fn NtCreateFile(out: i64, access: i64, attrs: i64, status: i64, allocation: i64, attributes: i64,
                    share: i64, disposition: i64, options: i64, ea: i64, ea_len: i64) -> i64
    fn GetFileType(handle: i64) -> i64
    fn GetFileInformationByHandle(handle: i64, info: i64) -> i64
    fn ReadFile(handle: i64, data: i64, size: i64, count: i64, overlapped: i64) -> i64
    fn SetFilePointerEx(handle: i64, distance: i64, pos: i64, origin: i64) -> i64
    fn CloseHandle(handle: i64) -> i64
}

fn unix_addr(path: str) -> Bytes {
    let size = str.len(path)
    if size == 0 || size >= 108 || !str.is_valid_utf8(path) { return Bytes.new() }
    let sa = Bytes.zeroed(110)
    __mem.store_u16(data(sa), AF_UNIX)
    __mem.memcpy(data(sa) + 2, __mem.ptr_of(path), size)
    sa
}

pub fn os_net_unix_connect(path: str, timeout_ms: i64) -> i64 {
    let sa = unix_addr(path)
    if sa.len() == 0 { return -1 }
    let fd = new_socket(AF_UNIX, SOCK_STREAM, 1)
    if fd < 0 { return -1 }
    let rc = connect_addr(fd, data(sa), 110)
    let ms = if timeout_ms > 0 { timeout_ms } else { 30000 }
    if rc == -1 || (rc == -2 && (poll_writable(fd, ms) != WRITABLE || os_net_error(fd) != 0)) ||
        os_net_nonblocking(fd, 0) == 0 {
        os_net_close(fd)
        return -1
    }
    if timeout_ms > 0 { os_net_timeout(fd, timeout_ms) }
    fd
}

pub fn os_net_unix_listen(path: str) -> i64 {
    let sa = unix_addr(path)
    if sa.len() == 0 { return -1 }
    let fd = new_socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return -1 }
    if win_i32(bind(fd, data(sa), 110)) != 0 {
        os_net_close(fd)
        return -1
    }
    if os_net_listen(fd, 1024) != 0 {
        os_net_close(fd)
        os_net_unlink(path)
        return -1
    }
    fd
}

pub fn os_net_unlink(path: str) {
    let wide = win_utf8_to_utf16(__mem.ptr_of(path))
    if wide == 0 { return }
    let _ = DeleteFileW(wide)
    grace_free(wide)
}

// Static files. Pin the configured directory, then open exactly one component
// at a time relative to its parent HANDLE. Never resolve a checked name again.
const GENERIC_READ: i64 = 0x80000000
const FILE_READ_DATA: i64 = 1
const FILE_READ_ATTRIBUTES: i64 = 0x80
const SYNCHRONIZE: i64 = 0x100000
const SHARE_ALL: i64 = 7
const OPEN_EXISTING: i64 = 3
const BACKUP_SEMANTICS: i64 = 0x02000000
const OPEN_REPARSE_POINT: i64 = 0x00200000
const FILE_ATTRIBUTE_DIRECTORY: i64 = 0x10
const FILE_ATTRIBUTE_DEVICE: i64 = 0x40
const FILE_ATTRIBUTE_REPARSE_POINT: i64 = 0x400
const FILE_TYPE_DISK: i64 = 1
const STATUS_NO_SUCH_FILE: i64 = 0xC000000F
const STATUS_OBJECT_NAME_NOT_FOUND: i64 = 0xC0000034
const STATUS_OBJECT_PATH_NOT_FOUND: i64 = 0xC000003A

pub fn os_net_file_close(file: i64) {
    if file != 0 && file != -1 { let _ = CloseHandle(file) }
}

pub fn os_net_file_size(file: i64) -> i64 {
    if win_u32(GetFileType(file)) != FILE_TYPE_DISK { return -1 }
    let p = __mem.stack_alloc(52) // BY_HANDLE_FILE_INFORMATION
    if win_u32(GetFileInformationByHandle(file, p)) == 0 { return -1 }
    let attributes = __mem.load_u32(p)
    if (attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) != 0 { return -1 }
    if (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 { return -2 }
    let size = (__mem.load_u32(p, 32) << 32) | __mem.load_u32(p, 36)
    if size < 0 { return -1 }
    size
}

fn open_path(path: str, flags: i64) -> i64 {
    if str.len(path) == 0 { return -1 }
    let wide = win_utf8_to_utf16(__mem.ptr_of(path))
    if wide == 0 { return -1 }
    let h = CreateFileW(wide, GENERIC_READ, SHARE_ALL, 0, OPEN_EXISTING, flags, 0)
    grace_free(wide)
    h
}

pub fn os_net_root(path: str) -> i64 {
    let root = open_path(path, BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
    if root == -1 { return -1 }
    if os_net_file_size(root) == -2 { return root }
    os_net_file_close(root)
    -1
}

// Block DOS device aliases (including extensions and superscript port digits),
// alternate data streams, separators, wildcards and Win32-normalized suffixes.
fn safe_component(name: str) -> bool {
    let n = str.len(name)
    if n == 0 || n > 255 { return false }
    let last = str.byte_at(name, n - 1)
    if last == 32 || last == 46 { return false }
    var stem = n
    for i in 0..n {
        let c = str.byte_at(name, i)
        if c < 32 || c == 127 || c == 34 || c == 42 || c == 47 || c == 58 ||
            c == 60 || c == 62 || c == 63 || c == 92 || c == 124 { return false }
        if c == 46 && stem == n { stem = i }
    }
    while stem > 0 && str.byte_at(name, stem - 1) == 32 { stem -= 1 }
    if stem < 3 || stem > 7 { return true }
    let base = str.to_lower(str.slice(name, 0, stem))
    if base == "nul" || base == "con" || base == "prn" || base == "aux" ||
        base == "conin$" || base == "conout$" || base == "clock$" { return false }
    if stem > 3 && (str.starts_with(base, "com") || str.starts_with(base, "lpt")) {
        let d = str.byte_at(base, 3)
        if stem == 4 && d >= 48 && d <= 57 { return false }
        if stem == 5 && d == 0xC2 {
            let b = str.byte_at(base, 4)
            if b == 0xB9 || b == 0xB2 || b == 0xB3 { return false }
        }
    }
    true
}

pub fn os_net_open_at(parent: i64, name: str, directory: i64) -> i64 {
    if parent <= 0 || !safe_component(name) { return -1 }
    let wide = win_utf8_to_utf16(__mem.ptr_of(name))
    if wide == 0 { return -1 }
    let len = win_wcslen(wide) * 2
    // OBJECT_ATTRIBUTES (48), UNICODE_STRING (16), IO_STATUS_BLOCK (16).
    let attrs = __mem.stack_alloc(80)
    __mem.memset(attrs, 0, 80)
    __mem.store_u32(attrs, 0, 48)
    __mem.store_i64(attrs, 8, parent)
    __mem.store_i64(attrs, 16, attrs + 48)
    __mem.store_u32(attrs, 24, 0x40) // OBJ_CASE_INSENSITIVE
    __mem.store_u16(attrs, 48, len)
    __mem.store_u16(attrs, 50, len + 2)
    __mem.store_i64(attrs, 56, wide)
    // FILE_OPEN_REPARSE_POINT prevents traversal. Inspect the returned
    // handle before allowing it to serve as a parent for another lookup.
    var options = OPEN_REPARSE_POINT | 0x20 // FILE_SYNCHRONOUS_IO_NONALERT
    if directory != 0 { options |= 1 } // FILE_DIRECTORY_FILE
    var file: i64 = 0
    let access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    let status = win_i32(NtCreateFile(__mem.addr_of(file), access, attrs, attrs + 64,
        0, 0, SHARE_ALL, 1, options, 0, 0))
    grace_free(wide)
    if status < 0 {
        let code = win_u32(status)
        if code == STATUS_OBJECT_NAME_NOT_FOUND || code == STATUS_OBJECT_PATH_NOT_FOUND ||
            code == STATUS_NO_SUCH_FILE { return -2 }
        return -1
    }
    let size = os_net_file_size(file)
    if size == -1 || (directory != 0 && size != -2) {
        os_net_file_close(file)
        return -1
    }
    file
}

pub fn os_net_file_read(file: i64, ptr: i64, len: i64) -> i64 {
    if len < 0 { return -1 }
    let chunk = if len > 0x7FFFF000 { 0x7FFFF000 } else { len }
    var read: i64 = 0
    if win_u32(ReadFile(file, ptr, chunk, __mem.addr_of(read), 0)) == 0 { return -1 }
    win_u32(read)
}

// Return a short transfer like sendfile. Roll back bytes that a nonblocking
// socket did not accept so the next call starts at the first unsent byte.
pub fn os_net_sendfile(out_fd: i64, in_fd: i64, count: i64) -> i64 {
    if count < 0 || out_fd < 0 || in_fd < 0 { return -1 }
    if count == 0 { return 0 }
    let size = if count > 65536 { 65536 } else { count }
    let buf = Bytes.with_capacity(size)
    let n = os_net_file_read(in_fd, data(buf), size)
    if n <= 0 { return n }
    let sent = send_addr(out_fd, data(buf), n, 0)
    let used = if sent > 0 { sent } else { 0 }
    if used < n && win_u32(SetFilePointerEx(in_fd, used - n, 0, 1)) == 0 { return -1 }
    sent
}

pub fn os_net_read_file(path: str) -> Bytes {
    // System configuration and user-supplied CA paths can follow symlinks.
    let file = open_path(path, 0)
    if file == -1 { return Bytes.new() }
    let size = os_net_file_size(file)
    if size <= 0 || size > 67108864 {
        os_net_file_close(file)
        return Bytes.new()
    }
    var out = Bytes.with_capacity(size)
    var off: i64 = 0
    while off < size {
        let n = os_net_file_read(file, data(out) + off, size - off)
        if n <= 0 { break }
        off += n
    }
    os_net_file_close(file)
    if off == size { out.set_len(size) }
    out
}

// Host overrides, DNS server configuration and the Windows ROOT store.
extern "C" {
    fn GetSystemDirectoryW(buf: i64, size: i64) -> i64
    fn GetNetworkParams(info: i64, size: i64) -> i64
    fn CertOpenSystemStoreA(provider: i64, name: i64) -> i64
    fn CertEnumCertificatesInStore(store: i64, previous: i64) -> i64
    fn CertCloseStore(store: i64, flags: i64) -> i64
    fn CryptBinaryToStringA(src: i64, len: i64, flags: i64, dst: i64, size: i64) -> i64
}

pub fn os_net_hosts() -> Bytes {
    let buf = Bytes.zeroed(65536)
    let n = win_u32(GetSystemDirectoryW(data(buf), 32768))
    if n == 0 || n >= 32768 { return Bytes.new() }
    let dir = win_utf16_to_utf8(data(buf))
    if dir == 0 { return Bytes.new() }
    let path = str.concat(__mem.str_from_ptr(dir), "\\drivers\\etc\\hosts")
    grace_free(dir)
    os_net_read_file(path)
}

pub fn os_net_resolvers() -> Bytes {
    var lines = Bytes.new()
    var size: i64 = 0
    if win_u32(GetNetworkParams(0, __mem.addr_of(size))) != 111 { return lines } // ERROR_BUFFER_OVERFLOW
    let info = Bytes.with_capacity(win_u32(size))
    let p = data(info)
    if win_u32(GetNetworkParams(p, __mem.addr_of(size))) != 0 { return lines }
    // FIXED_INFO.DnsServerList is an inline IP_ADDR_STRING on Win64.
    // Its first field is Next, followed by a 16-byte dotted IPv4 address.
    var server = p + 272
    while server != 0 {
        let ip = server + 8
        let end = rt_memchr(ip, 0, 16)
        if end > ip {
            lines.push_str("nameserver ")
            lines.push_str(__mem.str_from_ptr(ip))
            lines.push(10)
        }
        server = __mem.load_i64(server)
    }
    lines
}

pub fn os_net_dns_fallback(host: str, ipv6: i64) -> Bytes {
    let _ = host
    let _ = ipv6
    Bytes.new()
}

fn append_certificate(mut pem: Bytes, ctx: i64) {
    let encoded = __mem.load_i64(ctx, 8)
    let len = __mem.load_u32(ctx, 16)
    if encoded == 0 || len == 0 { return }
    let flags: i64 = 0x80000000 // CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR
    var size: i64 = 0
    let count = __mem.addr_of(size)
    if win_u32(CryptBinaryToStringA(encoded, len, flags, 0, count)) == 0 { return }
    let pos = pem.len()
    // The sizing call includes the NUL. The conversion reports only PEM bytes.
    pem.reserve(__mem.load_u32(count))
    if win_u32(CryptBinaryToStringA(encoded, len, flags, data(pem) + pos, count)) != 0 {
        pem.set_len(pos + __mem.load_u32(count))
    }
}

pub fn os_net_system_ca() -> str {
    let store = CertOpenSystemStoreA(0, __mem.ptr_of("ROOT"))
    if store == 0 { return str.concat("", "") }
    var pem = Bytes.with_capacity(65536)
    var ctx = CertEnumCertificatesInStore(store, 0)
    while ctx != 0 {
        append_certificate(mut pem, ctx)
        // Enumeration consumes the previous context, including on exhaustion.
        ctx = CertEnumCertificatesInStore(store, ctx)
    }
    let _ = CertCloseStore(store, 0)
    pem.to_str()
}
