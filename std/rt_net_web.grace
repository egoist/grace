//! wasm32 platform module for std.rt_net_os. A wasm module has no sockets
//! and no event loop, so every entry point fails the way a host with no
//! network does: socket() and accept() answer -1, poll() 0, evloop_create()
//! 0. Programs that merely link std.net (and the routing groups built on it)
//! still build for wasm32; they just cannot reach the network.

use std.str

pub const OS_NET_REUSEPORT: i64 = 0
pub const OS_NET_INET6_HEADER: i64 = 10
pub const OS_NET_HAS_DNS_FALLBACK: i64 = 0

pub fn os_net_init() {
}

pub fn os_net_socket(udp: i64, nb: i64) -> i64 { -1 }

pub fn os_net_tcp6_socket(nb: i64) -> i64 { -1 }

pub fn os_net_udp6_socket(nb: i64) -> i64 { -1 }

pub fn os_net_scope(fd: i64, name: str) -> i64 { -1 }

pub fn os_net_error(fd: i64) -> i64 { -1 }

pub fn os_net_poll(fd: i64, events: i64, timeout_ms: i64) -> i64 {
    if fd < 0 { return -1 }
    0
}

pub fn os_net_nonblocking(fd: i64, nb: i64) -> i64 { 0 }

pub fn os_net_nodelay(fd: i64, on: i64) {
}

pub fn os_net_keepalive(fd: i64, on: i64, idle: i64, interval: i64, count: i64) {
}

pub fn os_net_peek_status(fd: i64) -> i64 { 1 }

pub fn os_net_timeout(fd: i64, ms: i64) {
}

pub fn os_net_close(fd: i64) {
}

pub fn os_net_connect(fd: i64, ip_net: i64, port: i64) -> i64 { -1 }

pub fn os_net_connect6(fd: i64, sa: i64) -> i64 { -1 }

pub fn os_net_bind6(fd: i64, sa: i64, reuseport: i64) -> i64 { -1 }

pub fn os_net_bind(fd: i64, ip_net: i64, port: i64, reuseport: i64) -> i64 { -1 }

pub fn os_net_listen(fd: i64, backlog: i64) -> i64 { -1 }

pub fn os_net_sockaddr(fd: i64, peer: i64, p: i64) -> i64 { -1 }

pub fn os_net_addr(fd: i64, peer: i64) -> i64 { -1 }

pub fn os_net_accept(listen_fd: i64, nb: i64, addr: i64) -> i64 { -1 }

pub fn os_net_accept_addr(listen_fd: i64, nb: i64, addr: i64, capacity: i64) -> i64 { -1 }

pub fn os_net_send(fd: i64, ptr: i64, len: i64, ip: i64, port: i64) -> i64 { -1 }

pub fn os_net_recv(fd: i64, ptr: i64, len: i64, addr: i64, nb: i64) -> i64 { -1 }

pub fn os_net_shutdown(fd: i64, how: i64) -> i64 { -1 }

pub fn os_net_sendfile(out_fd: i64, in_fd: i64, count: i64) -> i64 { -1 }

pub fn os_net_unix_connect(path: str, timeout_ms: i64) -> i64 { -1 }

pub fn os_net_unix_listen(path: str) -> i64 { -1 }

pub fn os_net_unlink(path: str) {
}

pub fn os_net_read_file(path: str) -> Bytes { Bytes.new() }

pub fn os_net_hosts() -> Bytes { Bytes.new() }

pub fn os_net_resolvers() -> Bytes { Bytes.new() }

pub fn os_net_dns_fallback(host: str, ipv6: i64) -> Bytes { Bytes.new() }

pub fn os_net_system_ca() -> str { "" }

pub fn os_net_root(path: str) -> i64 { -1 }

pub fn os_net_open_at(parent: i64, name: str, directory: i64) -> i64 { -1 }

pub fn os_net_file_size(file: i64) -> i64 { -1 }

pub fn os_net_file_read(file: i64, ptr: i64, len: i64) -> i64 { -1 }

pub fn os_net_file_close(file: i64) {
}

pub fn os_evloop_enable(el: i64) {
}

pub fn os_evloop_create(backend: str, worker: i64) -> i64 { 0 }

pub fn os_evloop_backend(el: i64) -> str { str.concat("none", "") }

pub fn os_evloop_add(el: i64, fd: i64, events: i64, token: i64) -> i64 { 0 }

pub fn os_evloop_mod(el: i64, fd: i64, events: i64, token: i64) -> i64 { 0 }

pub fn os_evloop_del(el: i64, fd: i64) -> i64 { 0 }

pub fn os_evloop_wake(el: i64) {
}

pub fn os_evloop_poll(el: i64, mut tokens: Vec[i64], mut events: Vec[i64], max_events: i64, timeout_ms: i64) -> i64 { 0 }

pub fn os_evloop_free(el: i64) {
}
