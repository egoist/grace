// @platform(linux)
// Linux-only checks for native descriptor flags and the epoll ABI.
use std.rt_net_http.*
use std.rt_linux.{O_CLOEXEC, O_NONBLOCK}
use std.fs
use std.str

fn check_socket_flags(fd: i64, nb: bool) with fs.Read {
    assert fd >= 0
    // Linux fdinfo reports the status and close-on-exec flags in octal.
    let lines = str.lines(fs.read_text("/proc/self/fdinfo/" + str.from_i64(fd)))
    for i in 0..lines.len() {
        let line = lines.get(i)
        if !str.starts_with(line, "flags:") { continue }
        let digits = str.trim(str.slice(line, 6, str.len(line)))
        var flags = 0
        for j in 0..str.len(digits) {
            let digit = str.byte_at(digits, j) - 48
            assert digit >= 0 && digit <= 7
            flags = flags * 8 + digit
        }
        assert ((flags & O_CLOEXEC) != 0)
        assert (((flags & O_NONBLOCK) != 0) == nb)
        return
    }
    assert false
}

test "Linux try_accept restores listener flags, including when the queue is empty" {
    let listener = grace_net_tcp_listen_raw("127.0.0.1", 0, 0)
    check_socket_flags(listener, false)
    assert grace_net_tcp_accept_raw(listener, 1) == NET_WOULD_BLOCK
    check_socket_flags(listener, false)
    let client = grace_net_tcp_connect_raw("localhost", grace_net_sock_bound_port(listener), 1000)
    check_socket_flags(client, false)
    let peer = grace_net_tcp_accept_raw(listener, 1)
    check_socket_flags(peer, true)
    check_socket_flags(listener, false)
    assert grace_net_fd_set_nonblocking(listener, 1) == 1
    assert grace_net_tcp_accept_raw(listener, 1) == NET_WOULD_BLOCK
    check_socket_flags(listener, true)
    grace_net_fd_close(peer)
    grace_net_fd_close(client)
    grace_net_fd_close(listener)
}

test "epoll preserves both 64-bit tokens across a multi-event batch" {
    let listener = grace_net_tcp_listen_raw("127.0.0.1", 0, 0)
    assert listener >= 0
    let client = grace_net_tcp_connect_raw("localhost", grace_net_sock_bound_port(listener), 1000)
    assert client >= 0
    let peer = grace_net_tcp_accept_raw(listener, 1)
    assert peer >= 0
    grace_net_fd_close(listener)
    let el = grace_evloop_with_backend("epoll")
    assert grace_evloop_backend(el) == "epoll"
    let a = 0x123456789ABCDEF
    let b = 0x456789ABCDEF123
    assert grace_evloop_add(el, client, NET_WRITABLE, a) == 1
    assert grace_evloop_add(el, peer, NET_WRITABLE, b) == 1
    var tokens = Vec[i64].new()
    var events = Vec[i64].new()
    assert grace_evloop_poll(el, mut tokens, mut events, 1025, 1000) == 2
    assert ((tokens[0] == a && tokens[1] == b) || (tokens[0] == b && tokens[1] == a))
    assert ((events[0] & NET_WRITABLE) != 0 && (events[1] & NET_WRITABLE) != 0)
    assert grace_evloop_poll(el, mut tokens, mut events, 0, 0) == 0
    assert tokens.len() == 0 && events.len() == 0
    grace_evloop_free(el)
    grace_net_fd_close(peer)
    grace_net_fd_close(client)
}
