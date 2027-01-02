//! Portable network runtime. DNS and HTTP/1.1 framing operate on Grace Bytes.
//! The OS module supplies socket operations, readiness and file handles.
//! This module owns the std.net ABI, HTTP client pool, server and TLS cache.

use std.str
use std.sys
use std.json.{JsonDoc}
use std.rt_common.{RT_I64_MAX, RT_THREAD_ID, rt_memcmp, rt_memchr}
use std.rt_os.{os_monotonic_ns, os_thread_id, os_getrandom, os_write_all}
use std.rt_net_os.*
use std.rt_str.{rt_fmt_i64_buf}
use std.rt_alloc.{grace_calloc, grace_free, grace_realloc, grace_trap}
use std.rt_core.{grace_mutex_lock, grace_mutex_unlock, grace_thread_spawn, grace_thread_join, grace_cap_net_check}

// Socket readiness and DNS constants
pub const NET_READABLE: i64   = 1
pub const NET_WRITABLE: i64   = 2
pub const NET_HUP: i64        = 4
pub const NET_ERROR: i64      = 8
pub const NET_URING_SEND: i64 = 16
pub const NET_URING_RECV: i64 = 32
pub const NET_WOULD_BLOCK: i64 = -2

pub const SHUT_RD: i64   = 0
pub const SHUT_WR: i64   = 1
pub const SHUT_RDWR: i64 = 2

pub const DNS_QTYPE_A: i64    = 1
pub const DNS_QTYPE_TXT: i64  = 16
pub const DNS_QTYPE_AAAA: i64 = 28

// ===========================================================================
// 2. Shared network state and raw buffer helpers
// ===========================================================================

// The locks are inline 8-byte zero-initialized rt_core mutexes.
const GL_TLS_LOCK: i64       = 0
const GL_TLS_ENTRIES: i64    = 8   // 64 pairs of (tid, stream)
const GL_TLS_CAP: i64        = 64
const GL_CPOOL_LOCK: i64     = 1032
const GL_CPOOL_ENTRIES: i64  = 1040 // 16 tuples of (fd, ip, port, last_ms)
const GL_CPOOL_CAP: i64      = 16
const GL_CPOOL_STRIDE: i64   = 32
const GL_SIZE: i64           = 1552

static mut g_net_globals: i64 = 0

fn rt_ensure_globals() -> i64 {
    let slot = __mem.addr_of(g_net_globals)
    let current = __atomic.load(slot)
    if current != 0 { return current }
    let g = grace_calloc(1, GL_SIZE)
    var i: i64 = 0
    while i < GL_CPOOL_CAP {
        __mem.store_i64(g + GL_CPOOL_ENTRIES, i * GL_CPOOL_STRIDE, -1)
        i += 1
    }
    // Publish only after initialization. The losing thread frees its own copy.
    if __atomic.cas(slot, 0, g) != 0 { return g }
    grace_free(g)
    __atomic.load(slot)
}

// GraceBytes is [data, len, cap]. A reserve may relocate data.
@inline
fn net_data(b: Bytes) -> i64 {
    __mem.load_i64(__mem.ptr_of(b), 0)
}

@inline
fn net_u16_be(b: Bytes, off: i64) -> i64 {
    (b[off] << 8) | b[off + 1]
}

fn rt_strndup(src_ptr: i64, len: i64) -> i64 {
    let n = if len > 0 { len } else { 0 }
    let out = grace_calloc(1, n + 1)
    if out == 0 { return 0 }
    if src_ptr != 0 && n > 0 {
        __mem.memcpy(out, src_ptr, n)
    }
    __mem.store_u8(out, n, 0)
    out
}

fn rt_strdup(s: str) -> i64 {
    let n = str.len(s)
    if n <= 0 { return rt_strndup(0, 0) }
    rt_strndup(__mem.ptr_of(s), n)
}

fn rt_raw_to_str(addr: i64, len: i64) -> str {
    if addr == 0 || len <= 0 { return str.concat("", "") }
    var b = Bytes.with_capacity(len)
    b.set_len(len)
    let dst = net_data(b)
    __mem.memcpy(dst, addr, len)
    b.to_str()
}

fn rt_raw_to_bytes(addr: i64, len: i64) -> Bytes {
    if addr == 0 || len <= 0 { return Bytes.new() }
    var b = Bytes.with_capacity(len)
    b.set_len(len)
    let dst = net_data(b)
    __mem.memcpy(dst, addr, len)
    b
}

fn rt_monotonic_ms() -> i64 {
    os_monotonic_ns() / 1000000
}

// Raw byte & ASCII case-insensitive matching helpers
@inline
fn ascii_lower_byte(c: i64) -> i64 {
    if c >= 65 && c <= 90 { return c + 32 }
    c
}

fn raw_memeq(a: i64, b: i64, n: i64) -> bool {
    rt_memcmp(a, b, n) == 0
}

fn raw_memieq(a: i64, b: i64, n: i64) -> bool {
    var i: i64 = 0
    while i < n {
        if ascii_lower_byte(__mem.load_u8(a, i)) != ascii_lower_byte(__mem.load_u8(b, i)) {
            return false
        }
        i += 1
    }
    true
}

fn raw_memchr(p: i64, n: i64, ch: i64) -> i64 {
    let addr = rt_memchr(p, ch, n)
    if addr == 0 { -1 } else { addr - p }
}

fn raw_find_crlfcrlf(p: i64, n: i64) -> i64 {
    var i: i64 = 0
    while i + 3 < n {
        if __mem.load_u8(p, i) == 13 && __mem.load_u8(p, i + 1) == 10 &&
            __mem.load_u8(p, i + 2) == 13 && __mem.load_u8(p, i + 3) == 10
        {
            return i
        }
        i += 1
    }
    -1
}

fn str_ascii_ieq(a: str, b: str) -> bool {
    let la = str.len(a)
    let lb = str.len(b)
    if la != lb { return false }
    if la == 0 { return true }
    raw_memieq(__mem.ptr_of(a), __mem.ptr_of(b), la)
}

fn hex_nibble_val(c: i64) -> i64 {
    if c >= 48 && c <= 57 { return c - 48 }
    if c >= 65 && c <= 70 { return c - 55 }
    if c >= 97 && c <= 102 { return c - 87 }
    -1
}

fn raw_contains_ci(hay: i64, hlen: i64, needle: str) -> bool {
    let nlen = str.len(needle)
    if nlen <= 0 { return true }
    if hlen < nlen { return false }
    let np = __mem.ptr_of(needle)
    var i: i64 = 0
    while i + nlen <= hlen {
        if raw_memieq(hay + i, np, nlen) { return true }
        i += 1
    }
    false
}

// Raw KV list helpers: header layout = [0]=arr_ptr, [8]=len, [16]=cap
// Entry layout (32B): [0]=k_ptr, [8]=k_len, [16]=v_ptr, [24]=v_len
const KV_ENTRY_SZ: i64 = 32

fn kv_push_raw(hdr: i64, kp: i64, kl: i64, vp: i64, vl: i64) {
    var arr = __mem.load_i64(hdr, 0)
    let len = __mem.load_i64(hdr, 8)
    var cap = __mem.load_i64(hdr, 16)
    if len >= cap {
        let ncap = if cap == 0 { 8 } else { cap * 2 }
        arr = grace_realloc(arr, ncap * KV_ENTRY_SZ)
        if arr == 0 { return }
        __mem.store_i64(hdr, 0, arr)
        __mem.store_i64(hdr, 16, ncap)
        cap = ncap
    }
    let e = arr + len * KV_ENTRY_SZ
    __mem.store_i64(e, 0, rt_strndup(kp, kl))
    __mem.store_i64(e, 8, kl)
    __mem.store_i64(e, 16, rt_strndup(vp, vl))
    __mem.store_i64(e, 24, vl)
    __mem.store_i64(hdr, 8, len + 1)
}

fn kv_push_str(hdr: i64, k: str, v: str) {
    let kl = str.len(k)
    let vl = str.len(v)
    let kp = if kl > 0 { __mem.ptr_of(k) } else { 0 }
    let vp = if vl > 0 { __mem.ptr_of(v) } else { 0 }
    kv_push_raw(hdr, kp, kl, vp, vl)
}

fn kv_truncate(hdr: i64, target_len: i64) {
    let arr = __mem.load_i64(hdr, 0)
    var len = __mem.load_i64(hdr, 8)
    while len > target_len {
        len -= 1
        let e = arr + len * KV_ENTRY_SZ
        grace_free(__mem.load_i64(e, 0))
        grace_free(__mem.load_i64(e, 16))
    }
    __mem.store_i64(hdr, 8, len)
}

fn kv_free(hdr: i64) {
    let arr = __mem.load_i64(hdr, 0)
    let len = __mem.load_i64(hdr, 8)
    if arr != 0 {
        var i: i64 = 0
        while i < len {
            let e = arr + i * KV_ENTRY_SZ
            grace_free(__mem.load_i64(e, 0))
            grace_free(__mem.load_i64(e, 16))
            i += 1
        }
        grace_free(arr)
    }
    __mem.store_i64(hdr, 0, 0)
    __mem.store_i64(hdr, 8, 0)
    __mem.store_i64(hdr, 16, 0)
}

fn kv_find_exact(hdr: i64, name: str) -> i64 {
    let arr = __mem.load_i64(hdr, 0)
    let len = __mem.load_i64(hdr, 8)
    let nl = str.len(name)
    let np = if nl > 0 { __mem.ptr_of(name) } else { 0 }
    var i: i64 = 0
    while i < len {
        let e = arr + i * KV_ENTRY_SZ
        let kl = __mem.load_i64(e, 8)
        if kl == nl && (nl == 0 || raw_memeq(__mem.load_i64(e, 0), np, nl)) {
            return e
        }
        i += 1
    }
    0
}

fn kv_find_ci(hdr: i64, name: str) -> i64 {
    let arr = __mem.load_i64(hdr, 0)
    let len = __mem.load_i64(hdr, 8)
    let nl = str.len(name)
    let np = if nl > 0 { __mem.ptr_of(name) } else { 0 }
    var i: i64 = 0
    while i < len {
        let e = arr + i * KV_ENTRY_SZ
        let kl = __mem.load_i64(e, 8)
        if kl == nl && (nl == 0 || raw_memieq(__mem.load_i64(e, 0), np, nl)) {
            return e
        }
        i += 1
    }
    0
}

// ===========================================================================
// 3. RFC 1035 DNS resolver
// ===========================================================================

const IPV4_LOOPBACK: i64 = 0x0100007F // 127.0.0.1 in network byte order (LE u32)
const IPV4_ANY: i64      = 0          // 0.0.0.0

/// Parses an IPv4 dotted-quad literal (`"a.b.c.d"`) into a packed network-order u32
/// (`a | (b<<8) | (c<<16) | (d<<24)`), or returns `-1` if not a valid IPv4 literal.
pub fn net_parse_ipv4(host: str) -> i64 {
    let n = str.len(host)
    if n < 7 || n > 15 { return -1 }
    var parts: i64 = 0
    var cur: i64 = 0
    var digits: i64 = 0
    var packed: i64 = 0
    var i: i64 = 0
    while i <= n {
        let ch = if i < n { str.byte_at(host, i) } else { 46 } // virtual trailing '.'
        if ch == 46 {
            if digits == 0 || cur > 255 || parts >= 4 { return -1 }
            packed = packed | ((cur & 255) << (parts * 8))
            parts += 1
            cur = 0
            digits = 0
        } else if ch >= 48 && ch <= 57 {
            if digits > 0 && cur == 0 { return -1 } // reject leading zeros like 01.2.3.4
            cur = cur * 10 + (ch - 48)
            digits += 1
            if digits > 3 || cur > 255 { return -1 }
        } else {
            return -1
        }
        i += 1
    }
    if parts != 4 { return -1 }
    packed
}

/// Formats a packed network-order IPv4 u32 as `"a.b.c.d"`.
pub fn net_format_ipv4(ip_net: i64) -> str {
    var sb = StringBuilder.with_capacity(16)
    sb.push_i64(ip_net & 255)
    sb.push_byte(46)
    sb.push_i64((ip_net >> 8) & 255)
    sb.push_byte(46)
    sb.push_i64((ip_net >> 16) & 255)
    sb.push_byte(46)
    sb.push_i64((ip_net >> 24) & 255)
    sb.finish()
}

// IPv6 uses 16 network-order address bytes and a host-order scope id.
// A negative fd asks for syntax validation without opening a socket or
// resolving a named interface on the current machine.
fn net_ipv6_scope(host: str, first: i64, end: i64, fd: i64) -> i64 {
    if first >= end || end - first > 255 { return -1 }
    var numeric = true
    var value: i64 = 0
    for i in first..end {
        let ch = host[i]
        if ch >= 48 && ch <= 57 {
            if value <= 0xFFFFFFFF { value = value * 10 + ch - 48 }
        } else {
            if !(ch >= 65 && ch <= 90) && !(ch >= 97 && ch <= 122) &&
               ch != 45 && ch != 46 && ch != 95 && ch != 126 { return -1 }
            numeric = false
        }
    }
    if numeric { return if value <= 0xFFFFFFFF { value } else { -1 } }
    if fd < 0 { return 0 }
    let index = os_net_scope(fd, str.slice(host, first, end))
    if index > 0 { index } else { -1 }
}

// All supported sockaddr_in6 layouts are 28 bytes. The adapter supplies
// the family header (Darwin encodes the length in the first byte).
fn net_ipv6_sockaddr(host: str, port: i64, fd: i64, sa: i64) -> bool {
    var end = str.len(host)
    if end < 2 || end > 303 { return false }
    var i = 0
    if host[0] == 91 {
        if host[end - 1] != 93 { return false }
        i = 1
        end -= 1
    }
    var scope = 0
    let percent = str.find(host, "%")
    if percent >= 0 {
        scope = net_ipv6_scope(host, percent + 1, end, fd)
        if scope < 0 { return false }
        end = percent
    }
    if end - i < 2 || end - i > 45 { return false }
    __mem.store_u16(sa, 0, OS_NET_INET6_HEADER)
    __mem.store_u8(sa, 2, port >> 8)
    __mem.store_u8(sa, 3, port)
    __mem.store_u32(sa, 4, 0)
    __mem.store_u32(sa, 24, scope)
    let out = sa + 8
    var used = 0
    var gap = -1
    if host[i] == 58 {
        if host[i + 1] != 58 { return false }
        gap = 0
        i += 2
    }
    while i < end {
        if used >= 16 { return false }
        let first = i
        var group = 0
        while i < end {
            let digit = hex_nibble_val(host[i])
            if digit < 0 { break }
            if i - first == 4 { return false }
            group = (group << 4) | digit
            i += 1
        }
        if i == first { return false }
        if i < end && host[i] == 46 {
            if used > 12 { return false }
            let tail = net_parse_ipv4(str.slice(host, first, end))
            if tail < 0 { return false }
            __mem.store_u32(out, used, tail)
            used += 4
            break
        }
        __mem.store_u8(out, used, group >> 8)
        __mem.store_u8(out, used + 1, group)
        used += 2
        if i == end { break }
        if host[i] != 58 || i + 1 == end { return false }
        i += 1
        if host[i] == 58 {
            if gap >= 0 { return false }
            gap = used
            i += 1
        }
    }
    if gap < 0 { return used == 16 }
    if used >= 16 { return false }
    // Shift the suffix once, then fill exactly the groups elided by "::".
    if used > gap { __mem.memmove(out + gap + 16 - used, out + gap, used - gap) }
    __mem.memset(out + gap, 0, 16 - used)
    true
}

pub fn net_is_ipv6_literal(host: str) -> bool {
    net_ipv6_sockaddr(host, 0, -1, __mem.stack_alloc(28))
}

fn net_ipv6_group(ip: i64, group: i64) -> i64 {
    (__mem.load_u8(ip, group * 2) << 8) | __mem.load_u8(ip, group * 2 + 1)
}

// Compress the first longest run of at least two zero groups, preserving
// dotted-quad notation for IPv4-mapped addresses.
fn net_format_ipv6(sa: i64) -> str {
    let ip = sa + 8
    var sb = StringBuilder.with_capacity(56)
    if __mem.load_i64(ip, 0) == 0 && __mem.load_u32(ip, 8) == 0xFFFF0000 {
        sb.push_str("::ffff:")
        sb.push_str(net_format_ipv4(__mem.load_u32(ip, 12)))
    } else {
        var best = -1
        var length = 1
        var zeros = 0
        for i in 0..8 {
            if net_ipv6_group(ip, i) == 0 {
                zeros += 1
                if zeros > length { best = i - zeros + 1; length = zeros }
            } else { zeros = 0 }
        }
        var i = 0
        while i < 8 {
            if i == best {
                sb.push_str("::")
                i += length
                continue
            }
            if i > 0 && i != best + length { sb.push_byte(58) }
            let group = net_ipv6_group(ip, i)
            var shift = 12
            while shift > 0 && group >> shift == 0 { shift -= 4 }
            while shift >= 0 {
                let digit = (group >> shift) & 15
                sb.push_byte(if digit < 10 { digit + 48 } else { digit + 87 })
                shift -= 4
            }
            i += 1
        }
    }
    let scope = __mem.load_u32(sa, 24)
    if scope != 0 { sb.push_byte(37); sb.push_i64(scope) }
    sb.finish()
}

fn dns_lookup_hosts_type(host: str, qtype: i64, mut out: StrVec) -> i64 {
    let raw = os_net_hosts()
    if raw.len() == 0 { return -1 }
    let text = raw.to_str()
    let lines = str.lines(text)
    var first_ip: i64 = -1
    var li: i64 = 0
    while li < lines.len() {
        var ln = lines.get(li)
        let hash = str.find(ln, "#")
        if hash >= 0 { ln = str.slice(ln, 0, hash) }
        ln = str.trim(ln)
        let n = str.len(ln)
        if n > 0 {
            // Tokenize on spaces and tabs
            var toks = StrVec.new()
            var p: i64 = 0
            while p < n {
                while p < n && (str.byte_at(ln, p) == 32 || str.byte_at(ln, p) == 9) { p += 1 }
                if p >= n { break }
                let st = p
                while p < n && str.byte_at(ln, p) != 32 && str.byte_at(ln, p) != 9 { p += 1 }
                toks.push(str.slice(ln, st, p))
            }
            if toks.len() >= 2 {
                let addr = toks.get(0)
                let is_v4 = qtype == DNS_QTYPE_A
                let ip = if is_v4 { net_parse_ipv4(addr) } else { -1 }
                let ok_addr = if is_v4 { ip >= 0 } else if qtype == DNS_QTYPE_AAAA { net_is_ipv6_literal(addr) } else { false }
                if ok_addr {
                    var ti: i64 = 1
                    while ti < toks.len() {
                        if str_ascii_ieq(toks.get(ti), host) {
                            if is_v4 {
                                out.push(net_format_ipv4(ip))
                                if first_ip < 0 { first_ip = ip }
                            } else {
                                out.push(addr)
                                if first_ip < 0 { first_ip = 1 }
                            }
                            break
                        }
                        ti += 1
                    }
                }
            }
        }
        li += 1
    }
    first_ip
}

fn dns_lookup_hosts(host: str, mut out: StrVec) -> i64 {
    dns_lookup_hosts_type(host, DNS_QTYPE_A, mut out)
}

fn dns_parse_nameservers(raw: Bytes) -> StrVec {
    var servers = StrVec.with_capacity(4)
    if raw.len() > 0 {
        let lines = str.lines(raw.to_str())
        var i: i64 = 0
        while i < lines.len() {
            var ln = str.trim(lines.get(i))
            if str.starts_with(ln, "nameserver") && str.len(ln) > 10 {
                let c10 = str.byte_at(ln, 10)
                if c10 == 32 || c10 == 9 {
                    var rest = str.trim(str.slice(ln, 11, str.len(ln)))
                    let sp = str.find(rest, " ")
                    if sp > 0 { rest = str.slice(rest, 0, sp) }
                    let tb = str.find(rest, "\t")
                    if tb > 0 { rest = str.slice(rest, 0, tb) }
                    if net_parse_ipv4(rest) >= 0 || net_is_ipv6_literal(rest) {
                        servers.push(rest)
                    }
                }
            }
            i += 1
        }
    }
    if servers.len() == 0 {
        // Do not send local names to an unconfigured public resolver.
        servers.push("127.0.0.1")
    }
    servers
}

/// Builds a wire-format RFC 1035 DNS query packet for `host` and `qtype` (`1=A`, `16=TXT`, `28=AAAA`).
pub fn net_dns_build_query(host: str, qtype: i64, txid: i64) -> Bytes {
    var pkt = Bytes.with_capacity(64)
    var hlen = str.len(host)
    if hlen > 0 && str.byte_at(host, hlen - 1) == 46 {
        hlen -= 1
    }
    if hlen <= 0 || hlen > 253 || str.byte_at(host, hlen - 1) == 46 { return Bytes.new() }

    // RFC 1035 12-byte header
    pkt.push_u16_be(txid & 0xFFFF)
    pkt.push_u16_be(0x0100) // Standard query, RD=1
    pkt.push_u16_be(1)      // QDCOUNT = 1
    pkt.push_u16_be(0)      // ANCOUNT = 0
    pkt.push_u16_be(0)      // NSCOUNT = 0
    pkt.push_u16_be(0)      // ARCOUNT = 0

    // QNAME labels
    var i: i64 = 0
    while i < hlen {
        let start = i
        while i < hlen && str.byte_at(host, i) != 46 { i += 1 }
        let llen = i - start
        if llen <= 0 || llen > 63 { return Bytes.new() }
        pkt.push(llen)
        var j: i64 = start
        while j < i {
            pkt.push(str.byte_at(host, j))
            j += 1
        }
        if i < hlen && str.byte_at(host, i) == 46 { i += 1 }
    }
    pkt.push(0) // root label terminator
    pkt.push_u16_be(qtype & 0xFFFF)
    pkt.push_u16_be(1) // QCLASS = IN
    pkt
}

/// Skips a DNS QNAME (handling RFC 1035 `0xC0` compression pointers) and returns the next offset, or `-1`.
fn dns_skip_name(pkt: Bytes, start_pos: i64) -> i64 {
    let n = pkt.len()
    var pos = start_pos
    var next: i64 = -1
    var expanded: i64 = 1 // terminating zero
    var jumps: i64 = 0
    while pos >= 0 && pos < n {
        let b = pkt[pos]
        if b == 0 {
            if next >= 0 { return next }
            return pos + 1
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 > n || jumps >= 16 { return -1 }
            let target = ((b & 63) << 8) | pkt[pos + 1]
            if target >= pos { return -1 }
            if next < 0 { next = pos + 2 }
            pos = target
            jumps += 1
        } else {
            if b > 63 { return -1 }
            expanded += 1 + b
            if expanded > 255 { return -1 }
            pos += 1 + b
        }
    }
    -1
}

/// Decodes a DNS domain name starting at `start_pos`, following `0xC0` compression pointers safely.
pub fn net_dns_decode_name(pkt: Bytes, start_pos: i64) -> str {
    if dns_skip_name(pkt, start_pos) < 0 { return "" }
    var pos = start_pos
    var sb = StringBuilder.with_capacity(64)
    while pkt[pos] != 0 {
        let b = pkt[pos]
        if (b & 0xC0) == 0xC0 {
            pos = ((b & 63) << 8) | pkt[pos + 1]
        } else {
            if sb.len() > 0 { sb.push_byte(46) }
            var i: i64 = 0
            while i < b { sb.push_byte(pkt[pos + 1 + i]); i += 1 }
            pos += 1 + b
        }
    }
    sb.finish()
}

fn dns_format_hex_u16(mut sb: StringBuilder, v: i64) {
    let digits = "0123456789abcdef"
    var started = false
    var shift: i64 = 12
    while shift >= 0 {
        let nib = (v >> shift) & 15
        if nib != 0 || started || shift == 0 {
            sb.push_byte(str.byte_at(digits, nib))
            started = true
        }
        shift -= 4
    }
}

/// Parses an RFC 1035 DNS response packet, decoding `A`, `AAAA`, or `TXT` answers into `out_records`.
/// Returns first packed network-order IPv4 (`>= 0`) for `qtype == 1` (or `-1`), or record count for other types.
pub fn net_dns_parse_response(pkt: Bytes, expected_txid: i64, qtype: i64, mut out_records: StrVec) -> i64 {
    let n = pkt.len()
    if n < 12 { return -1 }
    let txid = net_u16_be(pkt, 0)
    if txid != (expected_txid & 0xFFFF) { return -1 }
    let flags = net_u16_be(pkt, 2)
    // Accept only complete, successful standard responses with one IN question.
    if (flags & 0xFA0F) != 0x8000 || net_u16_be(pkt, 4) != 1 { return -1 }
    let ancount = net_u16_be(pkt, 6)
    var pos = dns_skip_name(pkt, 12)
    if pos < 0 || pos + 4 > n { return -1 }
    if net_u16_be(pkt, pos) != qtype || net_u16_be(pkt, pos + 2) != 1 { return -1 }
    var owner = net_dns_decode_name(pkt, 12)
    pos += 4

    // Stage results so a truncated later answer never exposes partial data.
    var records = StrVec.new()
    var first_ip: i64 = -1
    var found: i64 = 0
    var ai: i64 = 0
    while ai < ancount {
        let answer_name = net_dns_decode_name(pkt, pos)
        pos = dns_skip_name(pkt, pos)
        if pos < 0 || pos + 10 > n { return -1 }
        let rtype = net_u16_be(pkt, pos)
        let rclass = net_u16_be(pkt, pos + 2)
        let rdlen = net_u16_be(pkt, pos + 8)
        let rdata = pos + 10
        if rdata + rdlen > n { return -1 }

        if rclass == 1 && rtype == 5 && str_ascii_ieq(answer_name, owner) {
            if dns_skip_name(pkt, rdata) != rdata + rdlen { return -1 }
            owner = net_dns_decode_name(pkt, rdata)
        } else if rclass == 1 && rtype == qtype && str_ascii_ieq(answer_name, owner) {
            if qtype == DNS_QTYPE_A && rdlen == 4 {
                let ip_net = pkt[rdata] | (pkt[rdata + 1] << 8) |
                    (pkt[rdata + 2] << 16) | (pkt[rdata + 3] << 24)
                records.push(net_format_ipv4(ip_net))
                if first_ip < 0 { first_ip = ip_net }
                found += 1
            } else if qtype == DNS_QTYPE_AAAA && rdlen == 16 {
                var sb = StringBuilder.with_capacity(40)
                var gi: i64 = 0
                while gi < 8 {
                    if gi > 0 { sb.push_byte(58) }
                    dns_format_hex_u16(mut sb, net_u16_be(pkt, rdata + gi * 2))
                    gi += 1
                }
                records.push(sb.finish())
                found += 1
            } else if qtype == DNS_QTYPE_TXT && rdlen > 0 {
                var sb = StringBuilder.with_capacity(rdlen)
                var tp: i64 = rdata
                let tend = rdata + rdlen
                while tp < tend {
                    let slen = pkt[tp]
                    tp += 1
                    if tp + slen > tend { return -1 }
                    var si: i64 = 0
                    while si < slen {
                        sb.push_byte(pkt[tp + si])
                        si += 1
                    }
                    tp += slen
                }
                records.push(sb.finish())
                found += 1
            }
        }
        pos = rdata + rdlen
        ai += 1
    }

    var i: i64 = 0
    while i < records.len() {
        out_records.push(records.get(i))
        i += 1
    }
    if qtype == DNS_QTYPE_A { return first_ip }
    found
}

fn dns_next_txid() -> i64 {
    let buf = __mem.stack_alloc(2)
    if os_getrandom(buf, 2) != 2 { return -1 }
    (__mem.load_u8(buf, 0) << 8) | __mem.load_u8(buf, 1)
}

fn dns_query_fallback(host: str, qtype: i64, mut out_records: StrVec) -> i64 {
    if qtype != DNS_QTYPE_A && qtype != DNS_QTYPE_AAAA { return 0 }
    let ipv6 = if qtype == DNS_QTYPE_AAAA { 1 } else { 0 }
    let raw = os_net_dns_fallback(host, ipv6)
    let stride = if ipv6 != 0 { 16 } else { 4 }
    let n = raw.len() / stride
    if n <= 0 {
        if qtype == DNS_QTYPE_A { return -1 }
        return 0
    }
    var first_ip: i64 = -1
    var i: i64 = 0
    while i < n {
        let off = i * stride
        if ipv6 == 0 {
            let ip_net = raw[off] | (raw[off + 1] << 8) |
                (raw[off + 2] << 16) | (raw[off + 3] << 24)
            out_records.push(net_format_ipv4(ip_net))
            if first_ip < 0 { first_ip = ip_net }
        } else {
            var sb = StringBuilder.with_capacity(40)
            var gi: i64 = 0
            while gi < 8 {
                if gi > 0 { sb.push_byte(58) }
                dns_format_hex_u16(mut sb, net_u16_be(raw, off + gi * 2))
                gi += 1
            }
            out_records.push(sb.finish())
        }
        i += 1
    }
    if qtype == DNS_QTYPE_A { return first_ip }
    n
}

fn dns_query_servers(query: Bytes, txid: i64, qtype: i64, servers: StrVec, mut out_records: StrVec) -> i64 {
    let q_len = query.len()
    var rx = Bytes.zeroed(1500)
    let sa6 = __mem.stack_alloc(28)

    var si: i64 = 0
    while si < servers.len() {
        let ns = servers.get(si)
        si += 1
        let is_v6 = str.contains(ns, ":")
        let fd = if is_v6 { os_net_udp6_socket(0) } else { os_net_socket(1, 0) }
        if fd < 0 { continue }
        var conn_ok = false
        if is_v6 {
            conn_ok = net_ipv6_sockaddr(ns, 53, fd, sa6) && os_net_connect6(fd, sa6) >= 0
        } else {
            let ip = net_parse_ipv4(ns)
            conn_ok = ip >= 0 && os_net_connect(fd, ip, 53) >= 0
        }
        if !conn_ok { grace_net_fd_close(fd); continue }
        var attempt: i64 = 0
        while attempt < 2 {
            attempt += 1
            let sent = os_net_send(fd, net_data(query), q_len, -1, 0)
            if sent != q_len { continue }
            let ready = os_net_poll(fd, NET_READABLE, 2000)
            if ready <= 0 || (ready & NET_READABLE) == 0 { continue }
            let nr = os_net_recv(fd, net_data(rx), 1500, 0, 1)
            if nr < q_len { continue }
            rx.set_len(nr)
            if net_u16_be(rx, 0) != txid || !rx.slice_eq(12, q_len - 12, query, 12) { continue }
            let res = net_dns_parse_response(rx, txid, qtype, mut out_records)
            if (qtype == DNS_QTYPE_A && res >= 0) || (qtype != DNS_QTYPE_A && res > 0) {
                grace_net_fd_close(fd)
                return res
            }
            break
        }
        grace_net_fd_close(fd)
    }

    if qtype == DNS_QTYPE_A { return -1 }
    0
}

fn dns_query_udp(host: str, qtype: i64, mut out_records: StrVec) -> i64 {
    os_net_init()
    if OS_NET_HAS_DNS_FALLBACK != 0 {
        let raw_conf = os_net_resolvers()
        if raw_conf.len() == 0 {
            let fb = dns_query_fallback(host, qtype, mut out_records)
            if (qtype == DNS_QTYPE_A && fb >= 0) || (qtype != DNS_QTYPE_A && fb > 0) {
                return fb
            }
        }
        let txid = dns_next_txid()
        if txid < 0 { return dns_query_fallback(host, qtype, mut out_records) }
        let query = net_dns_build_query(host, qtype, txid)
        if query.len() == 0 { return if qtype == DNS_QTYPE_A { -1 } else { 0 } }
        let res = dns_query_servers(query, txid, qtype, dns_parse_nameservers(raw_conf), mut out_records)
        if (qtype == DNS_QTYPE_A && res >= 0) || (qtype != DNS_QTYPE_A && res > 0) { return res }
        return dns_query_fallback(host, qtype, mut out_records)
    }
    let txid = dns_next_txid()
    if txid < 0 { return if qtype == DNS_QTYPE_A { -1 } else { 0 } }
    let query = net_dns_build_query(host, qtype, txid)
    if query.len() == 0 { return if qtype == DNS_QTYPE_A { -1 } else { 0 } }
    dns_query_servers(query, txid, qtype, dns_parse_nameservers(os_net_resolvers()), mut out_records)
}

fn net_cap_require(host: str) {
    if str.len(host) == 0 { return }
    if grace_cap_net_check(host as i64) == 0 {
        grace_trap("capability_denied" as i64, "network host blocked by net.allow_hosts" as i64)
    }
}

fn net_cap_require_loopback() {
    net_cap_require("127.0.0.1")
}

/// Resolves `host` to a packed network-order IPv4 `u32` (returns `-1` on failure).
/// Checks literals, localhost and the local hosts file before querying the configured DNS servers.
pub fn net_dns_resolve_v4(host: str) -> i64 {
    if str.len(host) == 0 || str_ascii_ieq(host, "localhost") {
        net_cap_require_loopback()
        return IPV4_LOOPBACK
    }
    net_cap_require(host)
    if str.eq(host, "0.0.0.0") {
        return IPV4_ANY
    }
    let lit = net_parse_ipv4(host)
    if lit >= 0 { return lit }
    var tmp = StrVec.new()
    let hosts_ip = dns_lookup_hosts(host, mut tmp)
    if hosts_ip >= 0 { return hosts_ip }
    dns_query_udp(host, DNS_QTYPE_A, mut tmp)
}

/// Resolves `host` to all IPv4 addresses as dotted-quad strings.
pub fn net_dns_lookup(host: str) -> StrVec {
    var out = StrVec.new()
    if str.len(host) == 0 || str_ascii_ieq(host, "localhost") {
        net_cap_require_loopback()
        out.push("127.0.0.1")
        return out
    }
    net_cap_require(host)
    let lit = net_parse_ipv4(host)
    if lit >= 0 {
        out.push(net_format_ipv4(lit))
        return out
    }
    let _ = dns_lookup_hosts(host, mut out)
    if out.len() > 0 { return out }
    let _ = dns_query_udp(host, DNS_QTYPE_A, mut out)
    out
}

/// Performs an RFC 1035 DNS lookup for `host` with explicit `qtype` (`DNS_QTYPE_A=1`, `DNS_QTYPE_TXT=16`, `DNS_QTYPE_AAAA=28`).
pub fn net_dns_lookup_type(host: str, qtype: i64) -> StrVec {
    if qtype == DNS_QTYPE_A {
        return net_dns_lookup(host)
    }
    net_cap_require(host)
    var out = StrVec.new()
    if str.len(host) == 0 { return out }
    if qtype == DNS_QTYPE_AAAA {
        if net_is_ipv6_literal(host) { out.push(host); return out }
        let _ = dns_lookup_hosts_type(host, DNS_QTYPE_AAAA, mut out)
        if out.len() > 0 { return out }
        if str_ascii_ieq(host, "localhost") {
            net_cap_require("::1")
            out.push("::1")
            return out
        }
    }
    let _ = dns_query_udp(host, qtype, mut out)
    out
}

/// Dual-stack DNS resolution returning both IPv4 and IPv6 addresses (hosts file + DNS A/AAAA).
pub fn net_dns_lookup_all(host: str) -> StrVec {
    var out = StrVec.new()
    if str.len(host) == 0 { return out }
    if str_ascii_ieq(host, "localhost") {
        net_cap_require_loopback()
        net_cap_require("::1")
        out.push("127.0.0.1")
        out.push("::1")
        return out
    }
    net_cap_require(host)
    let lit4 = net_parse_ipv4(host)
    if lit4 >= 0 { out.push(net_format_ipv4(lit4)); return out }
    if net_is_ipv6_literal(host) { out.push(host); return out }
    var v4 = StrVec.new()
    var v6 = StrVec.new()
    let _ = dns_lookup_hosts_type(host, DNS_QTYPE_A, mut v4)
    let _ = dns_lookup_hosts_type(host, DNS_QTYPE_AAAA, mut v6)
    if v4.len() == 0 && v6.len() == 0 {
        if str_ascii_ieq(host, "localhost") {
            net_cap_require_loopback()
            net_cap_require("::1")
            v4.push("127.0.0.1")
            v6.push("::1")
        } else {
            let _ = dns_query_udp(host, DNS_QTYPE_A, mut v4)
            let _ = dns_query_udp(host, DNS_QTYPE_AAAA, mut v6)
        }
    }
    var i: i64 = 0
    while i < v4.len() || i < v6.len() {
        if i < v4.len() { out.push(v4.get(i)) }
        if i < v6.len() { out.push(v6.get(i)) }
        i += 1
    }
    out
}

// ===========================================================================
// 4. TCP, Unix and UDP sockets
// ===========================================================================

/// Sets or clears nonblocking mode on `fd`. Returns `1` on success, `0` on failure.
pub fn grace_net_fd_set_nonblocking(fd: i64, nb: i64) -> i64 {
    if fd < 0 { return 0 }
    os_net_nonblocking(fd, nb)
}

/// Enables or disables `TCP_NODELAY` on `fd`.
pub fn grace_net_fd_set_nodelay(fd: i64, on: i64) {
    if fd < 0 { return }
    os_net_nodelay(fd, on)
}

/// Configures TCP keepalive options on `fd`.
pub fn grace_net_fd_set_keepalive(fd: i64, on: i64, idle: i64, interval: i64, count: i64) {
    if fd < 0 { return }
    os_net_keepalive(fd, on, idle, interval, count)
}

/// Non-blocking liveness probe: 0 = alive/idle, 1 = closed/error, 2 = unread data waiting.
pub fn grace_net_fd_peek_status(fd: i64) -> i64 {
    if fd < 0 { return 1 }
    os_net_peek_status(fd)
}

/// Sets `SO_RCVTIMEO` and `SO_SNDTIMEO` in milliseconds on `fd`.
pub fn grace_net_fd_set_timeout_ms(fd: i64, ms: i64) {
    if fd < 0 { return }
    os_net_timeout(fd, ms)
}

/// Closes socket descriptor `fd` if valid.
pub fn grace_net_fd_close(fd: i64) {
    if fd >= 0 { os_net_close(fd) }
}

fn net_finish_connect(fd: i64, rc: i64, timeout_ms: i64) -> i64 {
    if rc < 0 {
        let tms = if timeout_ms > 0 { timeout_ms } else { 30000 }
        let ready = if rc == NET_WOULD_BLOCK { os_net_poll(fd, NET_WRITABLE, tms) } else { 0 }
        if ready <= 0 || (ready & NET_WRITABLE) == 0 || os_net_error(fd) != 0 {
            grace_net_fd_close(fd)
            return -1
        }
    }

    if grace_net_fd_set_nonblocking(fd, 0) == 0 {
        grace_net_fd_close(fd)
        return -1
    }
    if timeout_ms > 0 {
        grace_net_fd_set_timeout_ms(fd, timeout_ms)
    }
    fd
}

fn net_tcp_connect_ipv4(ip_net: i64, port: i64, timeout_ms: i64) -> i64 {
    if ip_net < 0 || port <= 0 || port > 65535 { return -1 }
    os_net_init()
    let fd = os_net_socket(0, 1)
    if fd < 0 { return -1 }
    grace_net_fd_set_nodelay(fd, 1)
    net_finish_connect(fd, os_net_connect(fd, ip_net, port), timeout_ms)
}

fn net_tcp6(host: str, port: i64, timeout_ms: i64, listen: bool, reuseport: i64) -> i64 {
    os_net_init()
    let fd = os_net_tcp6_socket(if listen { 0 } else { 1 })
    if fd < 0 { return -1 }
    let addr = __mem.stack_alloc(28)
    if !net_ipv6_sockaddr(host, port, fd, addr) {
        os_net_close(fd)
        return -1
    }
    if !listen {
        os_net_nodelay(fd, 1)
        return net_finish_connect(fd, os_net_connect6(fd, addr), timeout_ms)
    }
    if os_net_bind6(fd, addr, reuseport) < 0 || os_net_listen(fd, 4096) < 0 {
        os_net_close(fd)
        return -1
    }
    fd
}

/// Connects to `host:port` with dual-stack IPv4/IPv6 DNS resolution and timeout.
pub fn grace_net_tcp_connect_raw(host: str, port: i64, timeout_ms: i64) -> i64 {
    if str.len(host) == 0 || port <= 0 || port > 65535 { return -1 }
    if str.contains(host, ":") || host[0] == 91 {
        net_cap_require(host)
        return net_tcp6(host, port, timeout_ms, false, 0)
    }
    let lit4 = net_parse_ipv4(host)
    if lit4 >= 0 {
        net_cap_require(host)
        return net_tcp_connect_ipv4(lit4, port, timeout_ms)
    }
    let addrs = net_dns_lookup_all(host)
    let n = addrs.len()
    if n == 0 { return -1 }
    let budget = if timeout_ms > 0 { timeout_ms } else { 30000 }
    let start_ns = os_monotonic_ns()
    for i in 0..n {
        let elapsed_ms = (os_monotonic_ns() - start_ns) / 1000000
        let rem = budget - elapsed_ms
        if rem <= 0 { break }
        let left = n - i
        let slice = if left > 1 && rem / left > 500 { rem / left } else { rem }
        let addr = addrs.get(i)
        let fd = if str.contains(addr, ":") { net_tcp6(addr, port, slice, false, 0) }
            else { net_tcp_connect_ipv4(net_parse_ipv4(addr), port, slice) }
        if fd >= 0 {
            if timeout_ms > 0 { grace_net_fd_set_timeout_ms(fd, timeout_ms) }
            return fd
        }
    }
    -1
}

/// Connects to a POSIX Unix domain stream socket at `path`.
pub fn grace_net_unix_connect_raw(path: str, timeout_ms: i64) -> i64 {
    if str.len(path) == 0 { return -1 }
    os_net_init()
    os_net_unix_connect(path, timeout_ms)
}

/// Polls `fd` for readability up to `timeout_ms` ms (`0` = non-blocking, `< 0` = wait indefinitely).
pub fn grace_net_fd_poll_readable(fd: i64, timeout_ms: i64) -> i64 {
    if fd < 0 { return 0 }
    let rev = os_net_poll(fd, NET_READABLE, timeout_ms)
    if rev > 0 && (rev & (NET_READABLE | NET_HUP | NET_ERROR)) != 0 { return 1 }
    0
}

fn net_bind_ipv4(host: str) -> i64 {
    if str.len(host) == 0 || str_ascii_ieq(host, "localhost") { return IPV4_LOOPBACK }
    net_parse_ipv4(host)
}

/// Binds and listens on `host:port`, optionally sharing the port across listeners.
pub fn grace_net_tcp_listen_raw(host: str, port: i64, reuseport: i64) -> i64 {
    if port < 0 || port > 65535 { return -1 }
    if str.contains(host, ":") { return net_tcp6(host, port, 0, true, reuseport) }
    let ip_net = net_bind_ipv4(host)
    if ip_net < 0 { return -1 }
    os_net_init()
    let fd = os_net_socket(0, 0)
    if fd < 0 { return -1 }
    if os_net_bind(fd, ip_net, port, reuseport) < 0 || os_net_listen(fd, 4096) < 0 {
        grace_net_fd_close(fd)
        return -1
    }
    fd
}

/// Returns the local TCP/UDP port bound to the socket, or 0 on error.
pub fn grace_net_sock_bound_port(fd: i64) -> i64 {
    if fd < 0 { return 0 }
    let addr = __mem.stack_alloc(32)
    if os_net_sockaddr(fd, 0, addr) < 0 { return 0 }
    (__mem.load_u8(addr, 2) << 8) | __mem.load_u8(addr, 3)
}

/// Accepts one TCP connection, returning -2 if the queue would block.
pub fn grace_net_tcp_accept_raw(listen_fd: i64, nonblocking: i64) -> i64 {
    if listen_fd < 0 { return -1 }
    let fd = os_net_accept(listen_fd, if nonblocking != 0 { 1 } else { 0 }, 0)
    if fd >= 0 { grace_net_fd_set_nodelay(fd, 1) }
    fd
}

/// Zero-copy reads up to `max_bytes` from `fd` directly onto the end of `buf`.
/// Returns bytes read (`> 0`), `0` on EOF, `-2` (`NET_WOULD_BLOCK`), or `-1` on error.
pub fn grace_net_fd_read_into(fd: i64, mut buf: Bytes, max_bytes: i64) -> i64 {
    if fd < 0 || max_bytes <= 0 || max_bytes > 0x7FFFF000 { return -1 }
    buf.reserve(max_bytes)
    let old_len = buf.len()
    let n = os_net_recv(fd, net_data(buf) + old_len, max_bytes, 0, 0)
    if n > 0 { buf.set_len(old_len + n) }
    n
}

/// Zero-copy writes up to `len` bytes from `buf[off..off+len]` to `fd`.
/// Returns bytes written (`> 0`), `0`, `-2` (`NET_WOULD_BLOCK`), or `-1` on error.
pub fn grace_net_fd_write_slice(fd: i64, buf: Bytes, off: i64, len: i64) -> i64 {
    if fd < 0 || off < 0 || len < 0 || off > buf.len() || len > buf.len() - off { return -1 }
    if len == 0 { return 0 }
    os_net_send(fd, net_data(buf) + off, len, -1, 0)
}

/// Writes the full slice `buf[off..off+len]` to `fd`, polling `NET_WRITABLE` if non-blocking.
pub fn grace_net_fd_write_all(fd: i64, buf: Bytes, off: i64, len: i64) -> i64 {
    if fd < 0 || off < 0 || len < 0 || off > buf.len() || len > buf.len() - off { return -1 }
    var sent: i64 = 0
    while sent < len {
        let n = grace_net_fd_write_slice(fd, buf, off + sent, len - sent)
        if n > 0 {
            sent += n
            continue
        }
        if n == NET_WOULD_BLOCK {
            if os_net_poll(fd, NET_WRITABLE, 5000) <= 0 { return -1 }
            continue
        }
        return -1
    }
    sent
}

/// Loads the OS trusted Root CA bundle in PEM format via `GRACE_CA_FILE`, `SSL_CERT_FILE`,
/// or the platform trust store, in that order.
pub fn grace_net_system_ca_pem() -> str {
    let env_g = sys.env("GRACE_CA_FILE")
    if str.len(env_g) > 0 {
        let b = os_net_read_file(env_g)
        if b.len() > 0 { return b.to_str() }
    }
    let env_s = sys.env("SSL_CERT_FILE")
    if str.len(env_s) > 0 {
        let b = os_net_read_file(env_s)
        if b.len() > 0 { return b.to_str() }
    }
    os_net_system_ca()
}

/// Half-closes or fully shuts down socket `fd` (`SHUT_RD=0`, `SHUT_WR=1`, `SHUT_RDWR=2`).
pub fn net_fd_shutdown(fd: i64, how: i64) -> bool {
    if fd < 0 { return false }
    os_net_shutdown(fd, how) == 0
}

fn net_format_addr(ip_net: i64, port: i64) -> str {
    var sb = StringBuilder.with_capacity(24)
    sb.push_str(net_format_ipv4(ip_net))
    sb.push_byte(58)
    sb.push_i64(port)
    sb.finish()
}

fn net_socket_addr(fd: i64, peer: i64) -> str {
    if fd < 0 { return "" }
    let addr = __mem.stack_alloc(32)
    let family = os_net_sockaddr(fd, peer, addr)
    if family < 0 { return "" }
    let port = (__mem.load_u8(addr, 2) << 8) | __mem.load_u8(addr, 3)
    if family == 4 { return net_format_addr(__mem.load_u32(addr, 4), port) }
    var sb = StringBuilder.with_capacity(64)
    sb.push_byte(91)
    sb.push_str(net_format_ipv6(addr))
    sb.push_str("]:")
    sb.push_i64(port)
    sb.finish()
}

/// Returns the remote peer address (`"ip:port"`) of connected socket `fd`, or `""` on error.
pub fn net_fd_peer_addr(fd: i64) -> str {
    net_socket_addr(fd, 1)
}

/// Returns the local bound address (`"ip:port"`) of socket `fd`, or `""` on error.
pub fn net_fd_local_addr(fd: i64) -> str {
    net_socket_addr(fd, 0)
}

/// Transfers bytes from a file to a socket.
/// Returns bytes transferred (`>= 0`), `-2` (`NET_WOULD_BLOCK`), or `-1` on error.
pub fn net_fd_sendfile(out_fd: i64, in_fd: i64, count: i64) -> i64 {
    if out_fd < 0 || in_fd < 0 || count < 0 { return -1 }
    if count == 0 { return 0 }
    os_net_sendfile(out_fd, in_fd, count)
}

/// Pure-Grace UDP socket (`SOCK_DGRAM`) with DNS resolution, `send_to`, `recv_from`, timeouts & non-blocking I/O.
pub struct UdpSocket {
    pub fd: i64,
    pub port: i64,
    pub last_peer_ip: i64,
    pub last_peer_port: i64,
}

impl UdpSocket {
    /// Binds a UDP socket to `host:port` (pass `port = 0` for an ephemeral OS port).
    pub fn bind(host: str, port: i64) -> UdpSocket {
        let ip_net = net_bind_ipv4(host)
        if ip_net < 0 || port < 0 || port > 65535 {
            return UdpSocket { fd: -1, port: 0, last_peer_ip: 0, last_peer_port: 0 }
        }
        os_net_init()
        let fd = os_net_socket(1, 0)
        if fd < 0 || os_net_bind(fd, ip_net, port, 0) < 0 {
            grace_net_fd_close(fd)
            return UdpSocket { fd: -1, port: 0, last_peer_ip: 0, last_peer_port: 0 }
        }
        let bp = grace_net_sock_bound_port(fd)
        UdpSocket { fd: fd, port: bp, last_peer_ip: 0, last_peer_port: 0 }
    }

    /// Returns `true` if the UDP socket is open and valid.
    pub fn is_valid(self) -> bool {
        self.fd >= 0
    }

    /// Associates a default remote peer `host:port` with this UDP socket.
    pub fn connect(self, host: str, port: i64) -> bool {
        if self.fd < 0 || port <= 0 || port > 65535 { return false }
        let ip_net = net_dns_resolve_v4(host)
        if ip_net < 0 { return false }
        os_net_connect(self.fd, ip_net, port) == 0
    }

    /// Sends a UDP datagram `buf` to `host:port`. Returns bytes sent, `-2` on `EAGAIN`, or `-1` on error.
    pub fn send_to(self, buf: Bytes, host: str, port: i64) -> i64 {
        if self.fd < 0 || port <= 0 || port > 65535 { return -1 }
        let ip_net = net_dns_resolve_v4(host)
        if ip_net < 0 { return -1 }
        os_net_send(self.fd, net_data(buf), buf.len(), ip_net, port)
    }

    /// Sends a UDP datagram `buf` to the connected peer.
    pub fn send(self, buf: Bytes) -> i64 {
        if self.fd < 0 { return -1 }
        os_net_send(self.fd, net_data(buf), buf.len(), -1, 0)
    }

    /// Receives up to `max_bytes` into the end of `buf`, recording the sender in `last_peer_ip`/`last_peer_port`.
    pub fn recv_from(mut self, mut buf: Bytes, max_bytes: i64) -> i64 {
        if self.fd < 0 || max_bytes <= 0 || max_bytes > 0x7FFFF000 { return -1 }
        buf.reserve(max_bytes)
        let old_len = buf.len()
        let data_ptr = net_data(buf)
        let sa = __mem.stack_alloc(20)
        let n = os_net_recv(self.fd, data_ptr + old_len, max_bytes, sa, 0)
        if n >= 0 {
            buf.set_len(old_len + n)
            self.last_peer_ip = __mem.load_u32(sa, 4)
            self.last_peer_port = (__mem.load_u8(sa, 2) << 8) | __mem.load_u8(sa, 3)
        }
        n
    }

    /// Returns `"ip:port"` of the sender from the most recent `recv_from`.
    pub fn last_peer_addr(self) -> str {
        net_format_addr(self.last_peer_ip, self.last_peer_port)
    }

    /// Sets read/write socket timeouts in milliseconds.
    pub fn set_timeout_ms(self, ms: i64) {
        grace_net_fd_set_timeout_ms(self.fd, ms)
    }

    /// Toggles non-blocking mode on this UDP socket.
    pub fn set_nonblocking(self, nb: bool) -> bool {
        grace_net_fd_set_nonblocking(self.fd, if nb { 1 } else { 0 }) != 0
    }

    /// Returns the local bound UDP port.
    pub fn local_port(self) -> i64 {
        if self.port > 0 { return self.port }
        grace_net_sock_bound_port(self.fd)
    }

    /// Closes the UDP socket descriptor.
    pub fn close(mut self) {
        if self.fd >= 0 {
            grace_net_fd_close(self.fd)
            self.fd = -1
        }
    }
}

/// Pure-Grace POSIX Unix Domain Stream Socket Listener (`AF_UNIX`), cleaning up its socket file on `close()`.
pub struct UnixListener {
    pub fd: i64,
    pub path: str,
}

impl UnixListener {
    /// Binds and listens on Unix domain socket path `path` (fails if the path already exists).
    pub fn bind(path: str) -> UnixListener {
        if str.len(path) == 0 { return UnixListener { fd: -1, path: "" } }
        os_net_init()
        let fd = os_net_unix_listen(path)
        if fd < 0 { return UnixListener { fd: -1, path: "" } }
        UnixListener { fd: fd, path: str.concat(path, "") }
    }

    /// Returns `true` if the Unix domain listener is open and bound.
    pub fn is_valid(self) -> bool {
        self.fd >= 0
    }

    /// Accepts one incoming Unix domain stream connection (blocking). Returns client fd or `-1`.
    pub fn accept(self) -> i64 {
        if self.fd < 0 { return -1 }
        os_net_accept(self.fd, 0, 0)
    }

    /// Accepts one incoming Unix domain stream connection without blocking (`-2` if none queued).
    pub fn try_accept(self) -> i64 {
        if self.fd < 0 { return -1 }
        os_net_accept(self.fd, 1, 0)
    }

    /// Toggles non-blocking mode on the Unix listener socket.
    pub fn set_nonblocking(self, nb: bool) -> bool {
        grace_net_fd_set_nonblocking(self.fd, if nb { 1 } else { 0 }) != 0
    }

    /// Closes the listener socket and unlinks the Unix socket file cleanly.
    pub fn close(mut self) {
        if self.fd >= 0 {
            grace_net_fd_close(self.fd)
            self.fd = -1
            os_net_unlink(self.path)
        }
    }
}

// ===========================================================================
// 5. Event loop API. The selected backend owns registrations and wakeups.
// ===========================================================================

pub fn grace_evloop_with_backend(backend: str) -> i64 {
    os_net_init()
    os_evloop_create(backend, 0)
}

pub fn grace_evloop_new() -> i64 {
    grace_evloop_with_backend("auto")
}

pub fn grace_evloop_backend(el: i64) -> str {
    if el == 0 { return str.concat("none", "") }
    os_evloop_backend(el)
}

/// Registers `fd` for `events` (`NET_READABLE | NET_WRITABLE`) associated with `token`. Returns `1` on success.
pub fn grace_evloop_add(el: i64, fd: i64, events: i64, token: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    os_evloop_add(el, fd, events, token)
}

/// Modifies registered interest mask and `token` for `fd`. Returns `1` on success.
pub fn grace_evloop_mod(el: i64, fd: i64, events: i64, token: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    os_evloop_mod(el, fd, events, token)
}

/// Removes `fd` from the event loop. Returns `1` on success.
pub fn grace_evloop_del(el: i64, fd: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    os_evloop_del(el, fd)
}

/// Interrupts a blocked poll without returning a user event.
pub fn grace_evloop_wake(el: i64) {
    if el != 0 { os_evloop_wake(el) }
}

/// Polls up to `max_events` ready events, writing parallel `tokens` and `events` into the caller's `Vec[i64]`s.
pub fn grace_evloop_poll(
    el: i64, mut tokens: Vec[i64], mut events: Vec[i64], max_events: i64, timeout_ms: i64
) -> i64 {
    tokens.clear()
    events.clear()
    if el == 0 || max_events <= 0 { return 0 }
    os_evloop_poll(el, mut tokens, mut events, max_events, timeout_ms)
}

pub fn grace_evloop_free(el: i64) {
    if el != 0 { os_evloop_free(el) }
}

// ===========================================================================
// 6. URL Percent-Encoding/Decoding & Per-Thread TLS Stream Cache
// ===========================================================================

/// Percent-encodes `s` per RFC 3986 (leaving `A-Za-z0-9-_.~` unescaped).
pub fn grace_url_encode(s: str) -> str {
    let n = str.len(s)
    if n <= 0 { return str.concat("", "") }
    let hex = "0123456789ABCDEF"
    var sb = StringBuilder.with_capacity(n * 3 + 1)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        let unreserved = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
            (c >= 48 && c <= 57) || c == 45 || c == 95 || c == 46 || c == 126
        if unreserved {
            sb.push_byte(c)
        } else {
            sb.push_byte(37) // '%'
            sb.push_byte(str.byte_at(hex, (c >> 4) & 15))
            sb.push_byte(str.byte_at(hex, c & 15))
        }
        i += 1
    }
    sb.finish()
}

fn http_url_decode_raw(src_ptr: i64, len: i64, plus_as_space: bool) -> str {
    if src_ptr == 0 || len <= 0 { return str.concat("", "") }
    var sb = StringBuilder.with_capacity(len)
    var i: i64 = 0
    while i < len {
        let c = __mem.load_u8(src_ptr, i)
        if c == 37 && i + 2 < len {
            let hi = hex_nibble_val(__mem.load_u8(src_ptr, i + 1))
            let lo = hex_nibble_val(__mem.load_u8(src_ptr, i + 2))
            if hi >= 0 && lo >= 0 {
                sb.push_byte((hi << 4) | lo)
                i += 3
                continue
            }
        } else if plus_as_space && c == 43 {
            sb.push_byte(32)
            i += 1
            continue
        }
        sb.push_byte(c)
        i += 1
    }
    sb.finish()
}

/// Decodes percent-encoded URL/query string `s` (decoding `+` as space).
pub fn grace_url_decode(s: str) -> str {
    let n = str.len(s)
    if n <= 0 { return str.concat("", "") }
    http_url_decode_raw(__mem.ptr_of(s), n, true)
}

// Per-thread TLS stream cache keyed by OS thread ID
fn tls_cache_find_slot(g: i64, tid: i64) -> i64 {
    var i: i64 = 0
    while i < GL_TLS_CAP {
        let e = g + GL_TLS_ENTRIES + i * 16
        if __mem.load_i64(e, 0) == tid { return e }
        i += 1
    }
    0
}

/// Returns `1` if the current thread has a recycled TLS stream handle cached, else `0`.
pub fn grace_tls_cache_has() -> i64 {
    let g = rt_ensure_globals()
    let tid = os_thread_id()
    grace_mutex_lock(g + GL_TLS_LOCK)
    let slot = tls_cache_find_slot(g, tid)
    let has = if slot != 0 && __mem.load_i64(slot, 8) != 0 { 1 } else { 0 }
    grace_mutex_unlock(g + GL_TLS_LOCK)
    has
}

/// Removes and returns the current thread's cached TLS stream handle (or `0` if empty).
pub fn grace_tls_cache_take() -> i64 {
    let g = rt_ensure_globals()
    let tid = os_thread_id()
    grace_mutex_lock(g + GL_TLS_LOCK)
    let slot = tls_cache_find_slot(g, tid)
    var val: i64 = 0
    if slot != 0 {
        val = __mem.load_i64(slot, 8)
        __mem.store_i64(slot, 8, 0)
        __mem.store_i64(slot, 0, 0)
    }
    grace_mutex_unlock(g + GL_TLS_LOCK)
    val
}

/// Stores TLS stream handle `p` into the current thread's cache slot if empty. Returns `1` on success.
pub fn grace_tls_cache_put(p: i64) -> i64 {
    if p == 0 { return 0 }
    let g = rt_ensure_globals()
    let tid = os_thread_id()
    grace_mutex_lock(g + GL_TLS_LOCK)
    let existing = tls_cache_find_slot(g, tid)
    if existing != 0 {
        if __mem.load_i64(existing, 8) == 0 {
            __mem.store_i64(existing, 8, p)
            grace_mutex_unlock(g + GL_TLS_LOCK)
            return 1
        }
        grace_mutex_unlock(g + GL_TLS_LOCK)
        return 0
    }
    var i: i64 = 0
    while i < GL_TLS_CAP {
        let e = g + GL_TLS_ENTRIES + i * 16
        if __mem.load_i64(e, 0) == 0 {
            __mem.store_i64(e, 0, tid)
            __mem.store_i64(e, 8, p)
            grace_mutex_unlock(g + GL_TLS_LOCK)
            return 1
        }
        i += 1
    }
    grace_mutex_unlock(g + GL_TLS_LOCK)
    0
}

// ===========================================================================
// 7. HTTP Request (`grace_http_req_*`), Response (`grace_http_resp_*`) & Router Helpers
// ===========================================================================

fn http_status_text(code: i64) -> str {
    if code == 200 { return "OK" }
    if code == 201 { return "Created" }
    if code == 202 { return "Accepted" }
    if code == 204 { return "No Content" }
    if code == 301 { return "Moved Permanently" }
    if code == 302 { return "Found" }
    if code == 304 { return "Not Modified" }
    if code == 307 { return "Temporary Redirect" }
    if code == 308 { return "Permanent Redirect" }
    if code == 400 { return "Bad Request" }
    if code == 401 { return "Unauthorized" }
    if code == 403 { return "Forbidden" }
    if code == 404 { return "Not Found" }
    if code == 405 { return "Method Not Allowed" }
    if code == 409 { return "Conflict" }
    if code == 413 { return "Payload Too Large" }
    if code == 422 { return "Unprocessable Entity" }
    if code == 429 { return "Too Many Requests" }
    if code == 431 { return "Request Header Fields Too Large" }
    if code == 500 { return "Internal Server Error" }
    if code == 502 { return "Bad Gateway" }
    if code == 503 { return "Service Unavailable" }
    if code >= 200 && code < 300 { return "OK" }
    if code >= 400 && code < 500 { return "Client Error" }
    "Server Error"
}

fn http_mime_type(path: str) -> str {
    let dot = str.rfind(path, ".")
    if dot < 0 { return "application/octet-stream" }
    let ext = str.to_lower(str.slice(path, dot, str.len(path)))
    if str.eq(ext, ".html") || str.eq(ext, ".htm") { return "text/html; charset=utf-8" }
    if str.eq(ext, ".css") { return "text/css; charset=utf-8" }
    if str.eq(ext, ".js") || str.eq(ext, ".mjs") { return "application/javascript; charset=utf-8" }
    if str.eq(ext, ".json") { return "application/json; charset=utf-8" }
    if str.eq(ext, ".wasm") { return "application/wasm" }
    if str.eq(ext, ".svg") { return "image/svg+xml" }
    if str.eq(ext, ".png") { return "image/png" }
    if str.eq(ext, ".jpg") || str.eq(ext, ".jpeg") { return "image/jpeg" }
    if str.eq(ext, ".gif") { return "image/gif" }
    if str.eq(ext, ".webp") { return "image/webp" }
    if str.eq(ext, ".ico") { return "image/x-icon" }
    if str.eq(ext, ".xml") { return "application/xml; charset=utf-8" }
    if str.eq(ext, ".txt") { return "text/plain; charset=utf-8" }
    if str.eq(ext, ".woff2") { return "font/woff2" }
    if str.eq(ext, ".woff") { return "font/woff" }
    if str.eq(ext, ".ttf") { return "font/ttf" }
    if str.eq(ext, ".pdf") { return "application/pdf" }
    if str.eq(ext, ".mp4") { return "video/mp4" }
    if str.eq(ext, ".webm") { return "video/webm" }
    if str.eq(ext, ".mp3") { return "audio/mpeg" }
    if str.eq(ext, ".wav") { return "audio/wav" }
    "application/octet-stream"
}

fn http_method_kind_raw(mp: i64, ml: i64) -> i64 {
    if ml == 3 && __mem.load_u8(mp, 0) == 71 && __mem.load_u8(mp, 1) == 69 && __mem.load_u8(mp, 2) == 84 { return 1 } // GET
    if ml == 4 && raw_memeq(mp, __mem.ptr_of("POST"), 4) { return 2 }
    if ml == 3 && raw_memeq(mp, __mem.ptr_of("PUT"), 3) { return 3 }
    if ml == 6 && raw_memeq(mp, __mem.ptr_of("DELETE"), 6) { return 4 }
    if ml == 5 && raw_memeq(mp, __mem.ptr_of("PATCH"), 5) { return 5 }
    if ml == 4 && raw_memeq(mp, __mem.ptr_of("HEAD"), 4) { return 6 }
    if ml == 7 && raw_memeq(mp, __mem.ptr_of("OPTIONS"), 7) { return 7 }
    0
}

// GraceHttpReq raw layout (184 bytes)
const REQ_METHOD_PTR: i64   = 0
const REQ_METHOD_LEN: i64   = 8
const REQ_PATH_PTR: i64     = 16
const REQ_PATH_LEN: i64     = 24
const REQ_QUERY_PTR: i64    = 32
const REQ_QUERY_LEN: i64    = 40
const REQ_BODY_PTR: i64     = 48
const REQ_BODY_LEN: i64     = 56
const REQ_REMOTE_PTR: i64   = 64
const REQ_REMOTE_LEN: i64   = 72
const REQ_REMOTE_IPV4: i64  = 80
const REQ_RAW_HDRS_PTR: i64 = 88
const REQ_RAW_HDRS_LEN: i64 = 96
const REQ_HDRS: i64         = 104 // 24B KV header
const REQ_PARAMS: i64       = 128 // 24B KV header
const REQ_QUERIES: i64      = 152 // 24B KV header
const REQ_METHOD_KIND: i64  = 176
const REQ_STRUCT_SZ: i64    = 184

fn http_parse_query_into(qs_ptr: i64, qs_len: i64, req: i64) {
    if qs_ptr == 0 || qs_len <= 0 { return }
    var pos: i64 = 0
    while pos < qs_len {
        let amp = raw_memchr(qs_ptr + pos, qs_len - pos, 38) // '&'
        let slen = if amp >= 0 { amp } else { qs_len - pos }
        if slen > 0 {
            let eq = raw_memchr(qs_ptr + pos, slen, 61) // '='
            if eq >= 0 {
                let k = http_url_decode_raw(qs_ptr + pos, eq, true)
                let v = http_url_decode_raw(qs_ptr + pos + eq + 1, slen - eq - 1, true)
                kv_push_str(req + REQ_QUERIES, k, v)
            } else {
                let k = http_url_decode_raw(qs_ptr + pos, slen, true)
                kv_push_str(req + REQ_QUERIES, k, "")
            }
        }
        if amp < 0 { break }
        pos += amp + 1
    }
}

// Header names are HTTP tokens. Reject whitespace before the colon and
// embedded line breaks before making any connection reuse decisions.
fn http_token(p: i64, n: i64) -> bool {
    if n <= 0 { return false }
    var i: i64 = 0
    while i < n {
        let c = __mem.load_u8(p, i)
        let letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
        let digit = c >= 48 && c <= 57
        if !letter && !digit && raw_memchr(__mem.ptr_of("!#$%&'*+-.^_`|~"), 15, c) < 0 { return false }
        i += 1
    }
    true
}

fn http_field_value(p: i64, n: i64) -> bool {
    var i: i64 = 0
    while i < n {
        let c = __mem.load_u8(p, i)
        if (c < 32 && c != 9) || c == 127 { return false }
        i += 1
    }
    true
}

fn http_valid_fields(p: i64, n: i64, extra: bool) -> bool {
    var pos: i64 = 0
    while pos < n {
        let line = p + pos
        let nl = raw_memchr(line, n - pos, 10)
        if nl >= 0 && (nl == 0 || __mem.load_u8(line, nl - 1) != 13) { return false }
        let len = if nl < 0 { n - pos } else { nl - 1 }
        let col = raw_memchr(line, len, 58)
        if !http_token(line, col) || !http_field_value(line + col + 1, len - col - 1) { return false }
        if extra && ((col == 14 && raw_memieq(line, __mem.ptr_of("content-length"), col)) ||
            (col == 17 && raw_memieq(line, __mem.ptr_of("transfer-encoding"), col))) { return false }
        if nl < 0 { break }
        pos += nl + 1
    }
    true
}

fn http_parse_headers_into(hdr_ptr: i64, hdr_len: i64, kv_hdr: i64) {
    if hdr_ptr == 0 || hdr_len <= 0 { return }
    var pos: i64 = 0
    while pos < hdr_len {
        let nl = raw_memchr(hdr_ptr + pos, hdr_len - pos, 10) // '\n'
        var llen = if nl >= 0 { nl } else { hdr_len - pos }
        if llen > 0 && __mem.load_u8(hdr_ptr + pos, llen - 1) == 13 {
            llen -= 1
        }
        let col = raw_memchr(hdr_ptr + pos, llen, 58) // ':'
        if col > 0 {
            var vs = col + 1
            while vs < llen && (__mem.load_u8(hdr_ptr + pos, vs) == 32 || __mem.load_u8(hdr_ptr + pos, vs) == 9) {
                vs += 1
            }
            var ve = llen
            while ve > vs && (__mem.load_u8(hdr_ptr + pos, ve - 1) == 32 || __mem.load_u8(hdr_ptr + pos, ve - 1) == 9) {
                ve -= 1
            }
            kv_push_raw(kv_hdr, hdr_ptr + pos, col, hdr_ptr + pos + vs, ve - vs)
        }
        if nl < 0 { break }
        pos += nl + 1
    }
}

fn http_req_create_raw(
    mp: i64, ml: i64, tp: i64, tl: i64,
    hdrs_ptr: i64, hdrs_len: i64, copy_hdrs: bool,
    bp: i64, bl: i64, remote_ipv4: i64, remote_ip: str
) -> i64 {
    let req = grace_calloc(1, REQ_STRUCT_SZ)
    if req == 0 { return 0 }
    if mp != 0 && ml > 0 {
        __mem.store_i64(req, REQ_METHOD_PTR, rt_strndup(mp, ml))
        __mem.store_i64(req, REQ_METHOD_LEN, ml)
        __mem.store_i64(req, REQ_METHOD_KIND, http_method_kind_raw(mp, ml))
    } else {
        __mem.store_i64(req, REQ_METHOD_PTR, rt_strdup("GET"))
        __mem.store_i64(req, REQ_METHOD_LEN, 3)
        __mem.store_i64(req, REQ_METHOD_KIND, 1)
    }

    if tp != 0 && tl > 0 {
        let qm = raw_memchr(tp, tl, 63) // '?'
        let plen = if qm >= 0 { qm } else { tl }
        if raw_memchr(tp, plen, 37) < 0 {
            __mem.store_i64(req, REQ_PATH_PTR, rt_strndup(tp, plen))
            __mem.store_i64(req, REQ_PATH_LEN, plen)
        } else if http_valid_escapes(tp, plen) {
            let decoded = http_url_decode_raw(tp, plen, false)
            __mem.store_i64(req, REQ_PATH_PTR, rt_strdup(decoded))
            __mem.store_i64(req, REQ_PATH_LEN, str.len(decoded))
        }
        if qm >= 0 {
            let ql = tl - plen - 1
            let qp = rt_strndup(tp + plen + 1, ql)
            __mem.store_i64(req, REQ_QUERY_PTR, qp)
            __mem.store_i64(req, REQ_QUERY_LEN, ql)
            http_parse_query_into(qp, ql, req)
        }
    } else {
        __mem.store_i64(req, REQ_PATH_PTR, rt_strdup("/"))
        __mem.store_i64(req, REQ_PATH_LEN, 1)
    }

    if bp != 0 && bl > 0 {
        __mem.store_i64(req, REQ_BODY_PTR, rt_strndup(bp, bl))
        __mem.store_i64(req, REQ_BODY_LEN, bl)
    }

    __mem.store_i64(req, REQ_REMOTE_IPV4, remote_ipv4)
    if str.len(remote_ip) > 0 {
        __mem.store_i64(req, REQ_REMOTE_PTR, rt_strdup(remote_ip))
        __mem.store_i64(req, REQ_REMOTE_LEN, str.len(remote_ip))
    }

    if hdrs_ptr != 0 && hdrs_len > 0 {
        if copy_hdrs {
            http_parse_headers_into(hdrs_ptr, hdrs_len, req + REQ_HDRS)
        } else {
            __mem.store_i64(req, REQ_RAW_HDRS_PTR, hdrs_ptr)
            __mem.store_i64(req, REQ_RAW_HDRS_LEN, hdrs_len)
        }
    }
    req
}

/// Frees a heap-allocated `Request` handle (`req_ptr`).
pub fn grace_http_req_free_raw(req_ptr: i64) {
    if req_ptr == 0 { return }
    grace_free(__mem.load_i64(req_ptr, REQ_METHOD_PTR))
    grace_free(__mem.load_i64(req_ptr, REQ_PATH_PTR))
    grace_free(__mem.load_i64(req_ptr, REQ_QUERY_PTR))
    grace_free(__mem.load_i64(req_ptr, REQ_BODY_PTR))
    grace_free(__mem.load_i64(req_ptr, REQ_REMOTE_PTR))
    kv_free(req_ptr + REQ_HDRS)
    kv_free(req_ptr + REQ_PARAMS)
    kv_free(req_ptr + REQ_QUERIES)
    grace_free(req_ptr)
}

pub fn grace_http_req_method(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(r, REQ_METHOD_PTR), __mem.load_i64(r, REQ_METHOD_LEN))
}

pub fn grace_http_req_path(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(r, REQ_PATH_PTR), __mem.load_i64(r, REQ_PATH_LEN))
}

pub fn grace_http_req_raw_query(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(r, REQ_QUERY_PTR), __mem.load_i64(r, REQ_QUERY_LEN))
}

pub fn grace_http_req_body(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(r, REQ_BODY_PTR), __mem.load_i64(r, REQ_BODY_LEN))
}

pub fn grace_http_req_body_bytes(r: i64) -> Bytes {
    if r == 0 { return Bytes.new() }
    rt_raw_to_bytes(__mem.load_i64(r, REQ_BODY_PTR), __mem.load_i64(r, REQ_BODY_LEN))
}

pub fn grace_http_req_remote_addr(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    let rp = __mem.load_i64(r, REQ_REMOTE_PTR)
    let rl = __mem.load_i64(r, REQ_REMOTE_LEN)
    if rp != 0 && rl > 0 { return rt_raw_to_str(rp, rl) }
    let ipv4 = __mem.load_i64(r, REQ_REMOTE_IPV4)
    if ipv4 == 0 { return str.concat("127.0.0.1", "") }
    net_format_ipv4(ipv4)
}

pub fn grace_http_req_param(r: i64, name: str) -> str {
    if r == 0 || str.len(name) == 0 { return str.concat("", "") }
    let e = kv_find_exact(r + REQ_PARAMS, name)
    if e == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24))
}

pub fn grace_http_req_query(r: i64, name: str) -> str {
    if r == 0 || str.len(name) == 0 { return str.concat("", "") }
    let e = kv_find_exact(r + REQ_QUERIES, name)
    if e == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24))
}

pub fn grace_http_req_query_or(r: i64, name: str, def: str) -> str {
    if r == 0 || str.len(name) == 0 { return str.concat(def, "") }
    let e = kv_find_exact(r + REQ_QUERIES, name)
    if e == 0 { return str.concat(def, "") }
    rt_raw_to_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24))
}

pub fn grace_http_req_query_i64(r: i64, name: str, def: i64) -> i64 {
    if r == 0 || str.len(name) == 0 { return def }
    let e = kv_find_exact(r + REQ_QUERIES, name)
    if e == 0 { return def }
    let s = rt_raw_to_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24))
    if str.len(s) == 0 { return def }
    str.parse_i64_or(s, def)
}

pub fn grace_http_req_header(r: i64, name: str) -> str {
    if r == 0 || str.len(name) == 0 { return str.concat("", "") }
    let e = kv_find_ci(r + REQ_HDRS, name)
    if e != 0 {
        return rt_raw_to_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24))
    }
    let rhp = __mem.load_i64(r, REQ_RAW_HDRS_PTR)
    let rhl = __mem.load_i64(r, REQ_RAW_HDRS_LEN)
    if rhp != 0 && rhl > 0 {
        let nl_name = str.len(name)
        let np = __mem.ptr_of(name)
        var pos: i64 = 0
        while pos < rhl {
            let nl = raw_memchr(rhp + pos, rhl - pos, 10)
            var llen = if nl >= 0 { nl } else { rhl - pos }
            if llen > 0 && __mem.load_u8(rhp + pos, llen - 1) == 13 { llen -= 1 }
            let col = raw_memchr(rhp + pos, llen, 58)
            if col == nl_name && raw_memieq(rhp + pos, np, nl_name) {
                var vs = col + 1
                while vs < llen && (__mem.load_u8(rhp + pos, vs) == 32 || __mem.load_u8(rhp + pos, vs) == 9) { vs += 1 }
                var ve = llen
                while ve > vs && (__mem.load_u8(rhp + pos, ve - 1) == 32 || __mem.load_u8(rhp + pos, ve - 1) == 9) { ve -= 1 }
                return rt_raw_to_str(rhp + pos + vs, ve - vs)
            }
            if nl < 0 { break }
            pos += nl + 1
        }
    }
    str.concat("", "")
}

fn http_extract_cookie_raw(vp: i64, vl: i64, name: str) -> str {
    let nlen = str.len(name)
    let np = __mem.ptr_of(name)
    var pos: i64 = 0
    while pos < vl {
        while pos < vl {
            let c = __mem.load_u8(vp, pos)
            if c == 32 || c == 59 || c == 9 { pos += 1 } else { break }
        }
        if pos >= vl { break }
        let semi = raw_memchr(vp + pos, vl - pos, 59) // ';'
        let end = if semi >= 0 { pos + semi } else { vl }
        let eq = raw_memchr(vp + pos, end - pos, 61) // '='
        if eq >= 0 {
            var kl = eq
            while kl > 0 && (__mem.load_u8(vp + pos, kl - 1) == 32 || __mem.load_u8(vp + pos, kl - 1) == 9) {
                kl -= 1
            }
            if kl == nlen && raw_memeq(vp + pos, np, nlen) {
                var vs = pos + eq + 1
                while vs < end && (__mem.load_u8(vp, vs) == 32 || __mem.load_u8(vp, vs) == 9) { vs += 1 }
                var ve = end
                while ve > vs && (__mem.load_u8(vp, ve - 1) == 32 || __mem.load_u8(vp, ve - 1) == 9) { ve -= 1 }
                return rt_raw_to_str(vp + vs, ve - vs)
            }
        }
        if semi < 0 { break }
        pos = end + 1
    }
    ""
}

pub fn grace_http_req_cookie(r: i64, name: str) -> str {
    if r == 0 || str.len(name) == 0 { return str.concat("", "") }
    // Search parsed headers (all Cookie headers)
    let arr = __mem.load_i64(r + REQ_HDRS, 0)
    let hlen = __mem.load_i64(r + REQ_HDRS, 8)
    let ck_p = __mem.ptr_of("cookie")
    var i: i64 = 0
    while i < hlen {
        let e = arr + i * KV_ENTRY_SZ
        if __mem.load_i64(e, 8) == 6 && raw_memieq(__mem.load_i64(e, 0), ck_p, 6) {
            let hit = http_extract_cookie_raw(__mem.load_i64(e, 16), __mem.load_i64(e, 24), name)
            if str.len(hit) > 0 { return hit }
        }
        i += 1
    }
    // Search lazy raw headers
    let rhp = __mem.load_i64(r, REQ_RAW_HDRS_PTR)
    let rhl = __mem.load_i64(r, REQ_RAW_HDRS_LEN)
    if rhp != 0 && rhl > 0 {
        var pos: i64 = 0
        while pos < rhl {
            let nl = raw_memchr(rhp + pos, rhl - pos, 10)
            var llen = if nl >= 0 { nl } else { rhl - pos }
            if llen > 0 && __mem.load_u8(rhp + pos, llen - 1) == 13 { llen -= 1 }
            let col = raw_memchr(rhp + pos, llen, 58)
            if col == 6 && raw_memieq(rhp + pos, ck_p, 6) {
                var vs = col + 1
                while vs < llen && (__mem.load_u8(rhp + pos, vs) == 32 || __mem.load_u8(rhp + pos, vs) == 9) { vs += 1 }
                let hit = http_extract_cookie_raw(rhp + pos + vs, llen - vs, name)
                if str.len(hit) > 0 { return hit }
            }
            if nl < 0 { break }
            pos += nl + 1
        }
    }
    str.concat("", "")
}

pub fn grace_http_req_json(r: i64) -> JsonDoc {
    JsonDoc.parse(grace_http_req_body(r))
}

// GraceHttpResp raw layout
const RESP_STATUS: i64    = 0
const RESP_CTYPE_PTR: i64 = 8
const RESP_CTYPE_LEN: i64 = 16
const RESP_BODY_PTR: i64  = 24
const RESP_BODY_LEN: i64  = 32
const RESP_HDRS: i64      = 40 // 24B KV header
const RESP_STRUCT_SZ: i64 = 64

fn http_resp_alloc(status: i64, ctype: str, body_ptr: i64, body_len: i64) -> i64 {
    let r = grace_calloc(1, RESP_STRUCT_SZ)
    __mem.store_i64(r, RESP_STATUS, if status > 0 { status } else { 200 })
    let ctl = str.len(ctype)
    if ctl > 0 {
        __mem.store_i64(r, RESP_CTYPE_PTR, rt_strdup(ctype))
        __mem.store_i64(r, RESP_CTYPE_LEN, ctl)
    }
    if body_ptr != 0 && body_len > 0 {
        __mem.store_i64(r, RESP_BODY_PTR, rt_strndup(body_ptr, body_len))
        __mem.store_i64(r, RESP_BODY_LEN, body_len)
    }
    r
}

pub fn grace_http_resp_new(status: i64, ctype: str, body: str) -> i64 {
    let ct = if str.len(ctype) > 0 && http_field_value(__mem.ptr_of(ctype), str.len(ctype)) { ctype } else { "text/plain; charset=utf-8" }
    let bl = str.len(body)
    http_resp_alloc(status, ct, if bl > 0 { __mem.ptr_of(body) } else { 0 }, bl)
}

pub fn grace_http_resp_bytes(status: i64, ctype: str, body: Bytes) -> i64 {
    let ct = if str.len(ctype) > 0 && http_field_value(__mem.ptr_of(ctype), str.len(ctype)) { ctype } else { "application/octet-stream" }
    let bl = body.len()
    http_resp_alloc(status, ct, if bl > 0 { net_data(body) } else { 0 }, bl)
}

pub fn grace_http_resp_html(status: i64, body: str) -> i64 {
    let bl = str.len(body)
    http_resp_alloc(status, "text/html; charset=utf-8", if bl > 0 { __mem.ptr_of(body) } else { 0 }, bl)
}

pub fn grace_http_resp_json(status: i64, body: str) -> i64 {
    let bl = str.len(body)
    http_resp_alloc(status, "application/json; charset=utf-8", if bl > 0 { __mem.ptr_of(body) } else { 0 }, bl)
}

pub fn grace_http_resp_text(status: i64, body: str) -> i64 {
    let bl = str.len(body)
    http_resp_alloc(status, "text/plain; charset=utf-8", if bl > 0 { __mem.ptr_of(body) } else { 0 }, bl)
}

pub fn grace_http_resp_empty(status: i64) -> i64 {
    http_resp_alloc(if status > 0 { status } else { 204 }, "", 0, 0)
}

pub fn grace_http_resp_redirect(location: str, status: i64) -> i64 {
    let r = http_resp_alloc(if status > 0 { status } else { 302 }, "text/plain; charset=utf-8", 0, 0)
    if r != 0 && str.len(location) > 0 {
        let _ = grace_http_resp_header(r, "Location", location)
    }
    r
}

pub fn grace_http_resp_set_status(r: i64, status: i64) -> i64 {
    if r != 0 && status > 0 {
        __mem.store_i64(r, RESP_STATUS, status)
    }
    r
}

pub fn grace_http_resp_header(r: i64, k: str, v: str) -> i64 {
    if r == 0 || !http_token(__mem.ptr_of(k), str.len(k)) || !http_field_value(__mem.ptr_of(v), str.len(v)) { return r }
    if str_ascii_ieq(k, "content-length") || str_ascii_ieq(k, "transfer-encoding") { return r }
    kv_push_str(r + RESP_HDRS, k, v)
    r
}

pub fn grace_http_resp_cookie(r: i64, k: str, v: str) -> i64 {
    if r != 0 && str.len(k) > 0 {
        var sb = StringBuilder.with_capacity(str.len(k) + str.len(v) + 48)
        sb.push_str(k)
        sb.push_byte(61)
        sb.push_str(v)
        sb.push_str("; Path=/; HttpOnly; SameSite=Lax")
        let _ = grace_http_resp_header(r, "Set-Cookie", sb.finish())
    }
    r
}

pub fn grace_http_resp_free(r: i64) {
    if r == 0 { return }
    grace_free(__mem.load_i64(r, RESP_CTYPE_PTR))
    grace_free(__mem.load_i64(r, RESP_BODY_PTR))
    kv_free(r + RESP_HDRS)
    grace_free(r)
}

pub fn grace_http_resp_get_status(r: i64) -> i64 {
    if r == 0 { return 500 }
    __mem.load_i64(r, RESP_STATUS)
}

pub fn grace_http_resp_get_ctype(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(r, RESP_CTYPE_PTR), __mem.load_i64(r, RESP_CTYPE_LEN))
}

pub fn grace_http_resp_get_body_bytes(r: i64) -> Bytes {
    if r == 0 { return Bytes.new() }
    rt_raw_to_bytes(__mem.load_i64(r, RESP_BODY_PTR), __mem.load_i64(r, RESP_BODY_LEN))
}

pub fn grace_http_resp_get_extra_headers(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    let arr = __mem.load_i64(r + RESP_HDRS, 0)
    let hlen = __mem.load_i64(r + RESP_HDRS, 8)
    if hlen == 0 { return str.concat("", "") }
    var sb = StringBuilder.with_capacity(256)
    var i: i64 = 0
    while i < hlen {
        let e = arr + i * KV_ENTRY_SZ
        sb.push_str(rt_raw_to_str(__mem.load_i64(e, 0), __mem.load_i64(e, 8)))
        sb.push_str(": ")
        sb.push_str(rt_raw_to_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24)))
        sb.push_str("\r\n")
        i += 1
    }
    sb.finish()
}

// Route pattern matcher supporting exact segments, `:param`, and trailing `*wildcard`
fn http_match_pattern(pat_ptr: i64, pat_len: i64, path_ptr: i64, path_len: i64, req: i64) -> bool {
    if pat_len == path_len && (pat_len == 0 || raw_memeq(pat_ptr, path_ptr, pat_len)) {
        return true
    }
    var pi: i64 = 0
    var ri: i64 = 0
    if pi < pat_len && __mem.load_u8(pat_ptr, pi) == 47 { pi += 1 }
    if ri < path_len && __mem.load_u8(path_ptr, ri) == 47 { ri += 1 }
    let saved_plen = __mem.load_i64(req + REQ_PARAMS, 8)

    while pi < pat_len || ri < path_len {
        let ps = if pi < pat_len { raw_memchr(pat_ptr + pi, pat_len - pi, 47) } else { -1 }
        let seglen = if ps >= 0 { ps } else { pat_len - pi }
        if seglen > 0 && __mem.load_u8(pat_ptr, pi) == 42 { // '*' wildcard
            let key = rt_raw_to_str(pat_ptr + pi + 1, seglen - 1)
            let val = rt_raw_to_str(path_ptr + ri, path_len - ri)
            kv_push_str(req + REQ_PARAMS, key, val)
            return true
        }
        if pi >= pat_len || ri >= path_len {
            kv_truncate(req + REQ_PARAMS, saved_plen)
            return false
        }
        let rs = raw_memchr(path_ptr + ri, path_len - ri, 47)
        let rlen = if rs >= 0 { rs } else { path_len - ri }
        if seglen > 0 && __mem.load_u8(pat_ptr, pi) == 58 { // ':param'
            let key = rt_raw_to_str(pat_ptr + pi + 1, seglen - 1)
            let val = rt_raw_to_str(path_ptr + ri, rlen)
            kv_push_str(req + REQ_PARAMS, key, val)
        } else if seglen != rlen || !raw_memeq(pat_ptr + pi, path_ptr + ri, seglen) {
            kv_truncate(req + REQ_PARAMS, saved_plen)
            return false
        }
        pi = if ps >= 0 { pi + ps + 1 } else { pat_len }
        ri = if rs >= 0 { ri + rs + 1 } else { path_len }
    }
    true
}

// HTTP server state. Routes own their strings and inline responses. Handler
// closures are borrowed from the app and must outlive the server.
const HS_ROUTES: i64 = 0
const HS_LAST: i64 = 8
const HS_LISTENER: i64 = 16
const HS_STOP: i64 = 24
const HS_WORKERS: i64 = 32
const HS_COUNT: i64 = 40
const HS_BG: i64 = 48
const HS_TLS: i64 = 56
const HS_TLS_CFG: i64 = 64
const HS_ROOT: i64 = 72
const HS_CORS: i64 = 80
const HS_LOG: i64 = 88
const HS_WORKER_COUNT: i64 = 96
const HS_WORKER_LOCK: i64 = 104
const HS_MAX_BODY: i64 = 112
const HS_MAX_HEADER: i64 = 120       // 0 = preserve existing 64 KiB hard cap
const HS_READ_TIMEOUT: i64 = 128     // 0 = preserve existing 5000 ms idle reap
const HS_MAX_CONN: i64 = 136         // 0 = unlimited (existing behavior)
const HS_ACTIVE_CONNS: i64 = 144     // atomic server-wide active connection count
const HS_LIMITS_FLAGS: i64 = 152     // bit 0: max_body_bytes explicitly set via with_limits
const HS_SIZE: i64 = 160

const ROUTE_NEXT: i64 = 0
const ROUTE_METHOD: i64 = 8
const ROUTE_METHOD_LEN: i64 = 16
const ROUTE_PATTERN: i64 = 24
const ROUTE_PATTERN_LEN: i64 = 32
const ROUTE_HANDLER: i64 = 40
const ROUTE_RESPONSE: i64 = 48
const ROUTE_UPGRADE: i64 = 56
const ROUTE_TRAMPOLINE: i64 = 64
const ROUTE_SIZE: i64 = 72

pub fn grace_http_new() -> i64 {
    let s = grace_calloc(1, HS_SIZE)
    __mem.store_i64(s, HS_ROOT, -1)
    __mem.store_i64(s, HS_LISTENER, -1)
    __mem.store_i64(s, HS_MAX_BODY, 16777216)
    s
}

pub fn grace_http_max_body_bytes(s: i64, max_bytes: i64) {
    if s == 0 { return }
    var lim = max_bytes
    if lim < 1024 { lim = 1024 }
    if lim > 268435456 { lim = 268435456 }
    __mem.store_i64(s, HS_MAX_BODY, lim)
}

// Explicit opt-in resource limits. Must be called before binding
// (`listen` / `listen_host` / `start_bg` / `start_bg_host`).
// A `0` field leaves the corresponding existing behavior untouched.
// Non-zero values are clamped fail-closed into documented safe bounds
// (negative values clamp to the minimum bound rather than disabling the limit):
//   - max_body_bytes:   [1024, 268435456]  (1 KiB .. 256 MiB)
//   - max_header_bytes: [256, 1048576]     (256 B .. 1 MiB)
//   - read_timeout_ms:  [50, 600000]       (50 ms .. 10 min)
//   - max_connections:  [1, 1000000]
pub fn grace_http_with_limits(
    s: i64, max_body: i64, max_header: i64, read_timeout_ms: i64, max_connections: i64
) {
    if s == 0 { return }
    if __mem.load_i64(s, HS_LISTENER) >= 0 {
        http_limit_diag(s, "with_limits() ignored after server bind (call before listen/start_bg)")
        return
    }
    if max_body != 0 {
        var lim = max_body
        if lim < 1024 { lim = 1024 }
        if lim > 268435456 { lim = 268435456 }
        __mem.store_i64(s, HS_MAX_BODY, lim)
        __mem.store_i64(s, HS_LIMITS_FLAGS, __mem.load_i64(s, HS_LIMITS_FLAGS) | 1)
    }
    if max_header != 0 {
        var lim = max_header
        if lim < 256 { lim = 256 }
        if lim > 1048576 { lim = 1048576 }
        __mem.store_i64(s, HS_MAX_HEADER, lim)
    }
    if read_timeout_ms != 0 {
        var lim = read_timeout_ms
        if lim < 50 { lim = 50 }
        if lim > 600000 { lim = 600000 }
        __mem.store_i64(s, HS_READ_TIMEOUT, lim)
    }
    if max_connections != 0 {
        var lim = max_connections
        if lim < 1 { lim = 1 }
        if lim > 1000000 { lim = 1000000 }
        __mem.store_i64(s, HS_MAX_CONN, lim)
    }
}

pub fn grace_http_read_timeout_ms(s: i64) -> i64 {
    if s == 0 { return 5000 }
    let t = __mem.load_i64(s, HS_READ_TIMEOUT)
    if t > 0 { return t }
    5000
}

pub fn grace_http_read_timeout_limit_ms(s: i64) -> i64 {
    if s == 0 { return 0 }
    __mem.load_i64(s, HS_READ_TIMEOUT)
}

pub fn grace_http_max_header_bytes_get(s: i64) -> i64 {
    if s == 0 { return 0 }
    __mem.load_i64(s, HS_MAX_HEADER)
}

pub fn grace_http_max_body_bytes_get(s: i64) -> i64 {
    if s == 0 { return 16777216 }
    let b = __mem.load_i64(s, HS_MAX_BODY)
    if b > 0 { return b }
    16777216
}

pub fn grace_http_limits_flags(s: i64) -> i64 {
    if s == 0 { return 0 }
    __mem.load_i64(s, HS_LIMITS_FLAGS)
}

pub fn grace_http_limit_diag(s: i64, msg: str) {
    http_limit_diag(s, msg)
}

fn http_read_timeout(s: i64) -> i64 {
    grace_http_read_timeout_ms(s)
}

// Diagnostic for explicitly configured limits only. Default servers never write
// to stderr on their own; opt-in limits fail closed with a visible reason.
fn http_limit_diag(s: i64, msg: str) {
    var line = StringBuilder.with_capacity(160)
    line.push_str("[HTTP] limit: ")
    line.push_str(msg)
    line.push_byte(10)
    let out = line.finish()
    let _ = os_write_all(2, __mem.ptr_of(out), str.len(out))
}

fn http_conn_reserve(s: i64, max_conn: i64) -> bool {
    if max_conn <= 0 { return true }
    let addr = s + HS_ACTIVE_CONNS
    while true {
        let cur = __atomic.load(addr)
        if cur >= max_conn { return false }
        if __atomic.cas(addr, cur, cur + 1) != 0 { return true }
    }
    return false
}

pub fn grace_http_conn_release(s: i64) {
    if s != 0 && __mem.load_i64(s, HS_MAX_CONN) > 0 {
        let _ = __atomic.fetch_add(s + HS_ACTIVE_CONNS, -1)
    }
}

// Worker configuration is immutable between binding and shutdown.
pub fn grace_http_workers(s: i64, count: i64) {
    if s == 0 || __mem.load_i64(s, HS_LISTENER) >= 0 { return }
    let n = if count < 1 { 1 } else if count > 64 { 64 } else { count }
    __mem.store_i64(s, HS_WORKER_COUNT, n)
}

pub fn grace_http_logger(s: i64, enabled: i64) {
    if s != 0 { __atomic.store(s + HS_LOG, enabled) }
}

pub fn grace_http_cors(s: i64, origin: str) {
    if s == 0 || __mem.load_i64(s, HS_LISTENER) >= 0 { return }
    let len = str.len(origin)
    if !http_field_value(__mem.ptr_of(origin), len) { return }
    let origin_ptr = if len > 0 { rt_strdup(origin) } else { 0 }
    grace_free(__mem.load_i64(s, HS_CORS))
    __mem.store_i64(s, HS_CORS, origin_ptr)
}

fn http_add_route(s: i64, method: str, pattern: str) -> i64 {
    if s == 0 || __mem.load_i64(s, HS_LISTENER) >= 0 { return 0 }
    let r = grace_calloc(1, ROUTE_SIZE)
    __mem.store_i64(r, ROUTE_METHOD, rt_strdup(method))
    __mem.store_i64(r, ROUTE_METHOD_LEN, str.len(method))
    __mem.store_i64(r, ROUTE_PATTERN, rt_strdup(pattern))
    __mem.store_i64(r, ROUTE_PATTERN_LEN, str.len(pattern))
    let last = __mem.load_i64(s, HS_LAST)
    if last == 0 { __mem.store_i64(s, HS_ROUTES, r) }
    else { __mem.store_i64(last, ROUTE_NEXT, r) }
    __mem.store_i64(s, HS_LAST, r)
    r
}

pub fn grace_http_route(s: i64, method: str, pattern: str, callback: i64) {
    let r = http_add_route(s, method, pattern)
    if r != 0 { __mem.store_i64(r, ROUTE_HANDLER, callback) }
}

pub fn grace_http_route_upgrade(s: i64, kind: i64, pattern: str, callback: i64, trampoline: i64) {
    let r = http_add_route(s, if kind == 1 { "GET" } else { "*" }, pattern)
    if r == 0 { return }
    __mem.store_i64(r, ROUTE_HANDLER, callback)
    __mem.store_i64(r, ROUTE_UPGRADE, kind)
    __mem.store_i64(r, ROUTE_TRAMPOLINE, trampoline)
}

pub fn grace_http_set_tls_hook(s: i64, callback: i64, cfg: i64) {
    if s == 0 || __mem.load_i64(s, HS_LISTENER) >= 0 { return }
    __mem.store_i64(s, HS_TLS, callback)
    __mem.store_i64(s, HS_TLS_CFG, cfg)
}

pub fn grace_http_call_2arg(callback: i64, a: i64, b: i64) -> i64 {
    if callback == 0 { return 0 }
    __mem.call_closure2(callback, a, b)
}

fn http_inline_route(s: i64, path: str, response: i64) {
    let r = http_add_route(s, "GET", path)
    if r == 0 { grace_http_resp_free(response); return }
    __mem.store_i64(r, ROUTE_RESPONSE, response)
}

pub fn grace_http_get_html(s: i64, path: str, body: str) {
    http_inline_route(s, path, grace_http_resp_html(200, body))
}

pub fn grace_http_get_json(s: i64, path: str, body: str) {
    http_inline_route(s, path, grace_http_resp_json(200, body))
}

pub fn grace_http_get_text(s: i64, path: str, body: str) {
    http_inline_route(s, path, grace_http_resp_text(200, body))
}

fn http_find_route(s: i64, req: i64, upgrade: bool) -> i64 {
    let method = __mem.load_i64(req, REQ_METHOD_PTR)
    let ml = __mem.load_i64(req, REQ_METHOD_LEN)
    let path = __mem.load_i64(req, REQ_PATH_PTR)
    let pl = __mem.load_i64(req, REQ_PATH_LEN)
    var r = __mem.load_i64(s, HS_ROUTES)
    while r != 0 {
        if (__mem.load_i64(r, ROUTE_UPGRADE) != 0) == upgrade {
            let m = __mem.load_i64(r, ROUTE_METHOD)
            let n = __mem.load_i64(r, ROUTE_METHOD_LEN)
            let ok = n == 0 || (n == 1 && __mem.load_u8(m, 0) == 42) ||
                (n == ml && raw_memeq(m, method, ml)) ||
                (!upgrade && __mem.load_i64(req, REQ_METHOD_KIND) == 6 && n == 3 && raw_memeq(m, __mem.ptr_of("GET"), 3))
            if ok && http_match_pattern(__mem.load_i64(r, ROUTE_PATTERN), __mem.load_i64(r, ROUTE_PATTERN_LEN), path, pl, req) {
                return r
            }
        }
        r = __mem.load_i64(r, ROUTE_NEXT)
    }
    0
}

// Keep a directory descriptor rather than re-resolving a path after bind.
// Each untrusted path component is opened relative to the preceding descriptor.
pub fn grace_http_static_dir(s: i64, dir: str) {
    if s == 0 || __mem.load_i64(s, HS_LISTENER) >= 0 { return }
    let root = os_net_root(dir)
    let previous = __mem.load_i64(s, HS_ROOT)
    if previous >= 0 { os_net_file_close(previous) }
    __mem.store_i64(s, HS_ROOT, root)
}

pub fn grace_http_serve_dir(port: i64, root_dir: str) -> i64 {
    let s = grace_http_new()
    grace_http_static_dir(s, root_dir)
    if __mem.load_i64(s, HS_ROOT) < 0 {
        grace_http_free(s)
        return 1
    }
    let rc = grace_http_listen(s, port)
    grace_http_free(s)
    rc
}

// Reject invalid escapes before converting a decoded path to a C string.
// In particular %00 must never truncate a filename or route.
fn http_valid_escapes(p: i64, len: i64) -> bool {
    var i: i64 = 0
    while i < len {
        let c = __mem.load_u8(p, i)
        if c == 0 { return false }
        if c == 37 {
            if i + 2 >= len { return false }
            let hi = hex_nibble_val(__mem.load_u8(p, i + 1))
            let lo = hex_nibble_val(__mem.load_u8(p, i + 2))
            if hi < 0 || lo < 0 || (hi == 0 && lo == 0) { return false }
            i += 2
        }
        i += 1
    }
    true
}

fn http_static_path_ok(path: str) -> bool {
    let n = str.len(path)
    if n == 0 || n > 4096 || str.byte_at(path, 0) != 47 { return false }
    var start: i64 = 1
    var i: i64 = 1
    while i <= n {
        let c = if i == n { 47 } else { str.byte_at(path, i) }
        if c < 32 || c == 127 || c == 92 { return false }
        if c == 47 {
            let len = i - start
            if len > 255 || (len == 0 && i < n) { return false }
            if len == 1 && str.byte_at(path, start) == 46 { return false }
            if len == 2 && str.byte_at(path, start) == 46 && str.byte_at(path, start + 1) == 46 { return false }
            start = i + 1
        }
        i += 1
    }
    true
}

const STATIC_MISSING: i64 = -2
const STATIC_DIRECTORY: i64 = -2

// Return zero only for a missing file so clean-URL fallback cannot turn
// a denied symlink, device or traversal into a successful response.
fn http_static_file(root: i64, path: str, status: i64) -> i64 {
    http_open_static(root, path, status, true)
}

fn http_open_static(root: i64, path: str, status: i64, allow_index: bool) -> i64 {
    if !http_static_path_ok(path) { return grace_http_resp_text(403, "Forbidden\n") }
    let n = str.len(path)
    var parent = root
    var start: i64 = 1
    while start < n {
        var end = start
        while end < n && str.byte_at(path, end) != 47 { end += 1 }
        let part = str.slice(path, start, end)
        let fd = os_net_open_at(parent, part, if end < n { 1 } else { 0 })
        if parent != root { os_net_file_close(parent) }
        if fd == STATIC_MISSING { return 0 }
        if fd < 0 { return grace_http_resp_text(403, "Forbidden\n") }
        parent = fd
        start = end + 1
    }

    var fd = parent
    var size = if fd == root { STATIC_DIRECTORY } else { os_net_file_size(fd) }
    let directory = size == STATIC_DIRECTORY
    if directory && !allow_index {
        if parent != root { os_net_file_close(parent) }
        return 0
    }
    if directory {
        fd = os_net_open_at(parent, "index.html", 0)
        if parent != root { os_net_file_close(parent) }
        if fd == STATIC_MISSING { return 0 }
        if fd < 0 { return grace_http_resp_text(403, "Forbidden\n") }
        size = os_net_file_size(fd)
    }
    if size < 0 {
        os_net_file_close(fd)
        return grace_http_resp_text(403, "Forbidden\n")
    }
    if size > 67108864 {
        os_net_file_close(fd)
        return grace_http_resp_text(413, "File too large\n")
    }
    let mime = if directory { "text/html; charset=utf-8" } else { http_mime_type(path) }
    let res = http_resp_alloc(status, mime, 0, 0)
    let data = grace_calloc(1, size + 1)
    __mem.store_i64(res, RESP_BODY_PTR, data)
    var off: i64 = 0
    while off < size {
        let nr = os_net_file_read(fd, data + off, size - off)
        if nr <= 0 {
            os_net_file_close(fd)
            grace_http_resp_free(res)
            return grace_http_resp_text(500, "File read failed\n")
        }
        off += nr
    }
    os_net_file_close(fd)
    __mem.store_i64(res, RESP_BODY_LEN, size)
    res
}

fn http_static_response(root: i64, path: str) -> i64 {
    let direct = http_static_file(root, path, 200)
    if direct != 0 { return direct }
    let clean = str.rfind(path, ".") < str.rfind(path, "/")
    if clean && !str.ends_with(path, "/") {
        let page = http_static_file(root, str.concat(path, ".html"), 200)
        if page != 0 { return page }
    }
    let missing = http_static_file(root, "/404.html", 404)
    if missing != 0 { return missing }
    if clean && !str.eq(path, "/") {
        let index = http_static_file(root, "/index.html", 200)
        if index != 0 { return index }
    }
    grace_http_resp_text(404, "Not Found\n")
}

fn http_dispatch_route(s: i64, req: i64) -> i64 {
    if __mem.load_i64(req, REQ_PATH_LEN) == 0 { return grace_http_resp_text(400, "Bad Request\n") }
    let route = http_find_route(s, req, false)
    if route == 0 {
        let root = __mem.load_i64(s, HS_ROOT)
        let method = __mem.load_i64(req, REQ_METHOD_KIND)
        if root >= 0 && (method == 1 || method == 6) {
            return http_static_response(root, grace_http_req_path(req))
        }
        return grace_http_resp_text(404, "Not Found\n")
    }
    // An SSR catch-all can coexist with binary assets under the static root.
    // Explicit routes always win. A directory must still go to the renderer.
    let root = __mem.load_i64(s, HS_ROOT)
    let method = __mem.load_i64(req, REQ_METHOD_KIND)
    let pattern = __mem.load_i64(route, ROUTE_PATTERN)
    if root >= 0 && (method == 1 || method == 6) && __mem.load_i64(route, ROUTE_PATTERN_LEN) >= 2 &&
       __mem.load_u8(pattern, 0) == 47 && __mem.load_u8(pattern, 1) == 42 {
        let path = grace_http_req_path(req)
        if str.len(path) > 1 && !str.ends_with(path, "/") {
            let file = http_open_static(root, path, 200, false)
            if file != 0 { return file }
        }
    }
    let fixed = __mem.load_i64(route, ROUTE_RESPONSE)
    if fixed != 0 {
        return http_resp_alloc(200, __mem.str_from_ptr(__mem.load_i64(fixed, RESP_CTYPE_PTR)),
            __mem.load_i64(fixed, RESP_BODY_PTR), __mem.load_i64(fixed, RESP_BODY_LEN))
    }
    let cb = __mem.load_i64(route, ROUTE_HANDLER)
    if cb != 0 {
        let res = __mem.call_closure1(cb, req)
        if res != 0 { return res }
    }
    grace_http_resp_text(500, "Internal Server Error\n")
}

fn http_dispatch(s: i64, req: i64) -> i64 {
    let start = if __atomic.load(s + HS_LOG) != 0 { os_monotonic_ns() } else { 0 }
    let cors = __mem.load_i64(s, HS_CORS)
    let res = if cors != 0 && __mem.load_i64(req, REQ_METHOD_KIND) == 7 {
        grace_http_resp_empty(204)
    } else {
        http_dispatch_route(s, req)
    }
    if cors != 0 {
        let _ = grace_http_resp_header(res, "Access-Control-Allow-Origin", __mem.str_from_ptr(cors))
        let _ = grace_http_resp_header(res, "Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        let _ = grace_http_resp_header(res, "Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With")
    }
    if start != 0 {
        let elapsed = os_monotonic_ns() - start
        var log = StringBuilder.with_capacity(128)
        log.push_str("[HTTP] ")
        log.push_str(grace_http_req_method(req))
        log.push_byte(32)
        // Decoded paths may contain controls. Keep each request on one line.
        let path = __mem.load_i64(req, REQ_PATH_PTR)
        let len = __mem.load_i64(req, REQ_PATH_LEN)
        for i in 0..len {
            let c = __mem.load_u8(path, i)
            log.push_byte(if c < 32 || c == 127 { 63 } else { c })
        }
        log.push_str(" -> ")
        log.push_i64(grace_http_resp_get_status(res))
        log.push_str(" (")
        log.push_str(str.from_f64((elapsed as f64) / 1000000.0, 2))
        log.push_str(" ms)\n")
        let line = log.finish()
        let _ = os_write_all(2, __mem.ptr_of(line), str.len(line))
    }
    res
}

fn http_request_from_parts(method: str, target: str, headers: str, body: Bytes, remote: str) -> i64 {
    http_req_create_raw(__mem.ptr_of(method), str.len(method), __mem.ptr_of(target), str.len(target),
        __mem.ptr_of(headers), str.len(headers), true, net_data(body), body.len(), 0, remote)
}

pub fn grace_http_eval_raw(s: i64, method: str, target: str, headers: str, body: Bytes, remote: str) -> i64 {
    if s == 0 { return grace_http_resp_text(500, "Internal Server Error\n") }
    let max_header = __mem.load_i64(s, HS_MAX_HEADER)
    let eff_hdr_bytes = str.len(method) + str.len(target) + str.len(headers) + 12
    if max_header > 0 && eff_hdr_bytes > max_header {
        http_limit_diag(s, "max_header_bytes exceeded (HTTP/2)")
        return grace_http_resp_text(431, "Request Header Fields Too Large\n")
    }
    let max_body = __mem.load_i64(s, HS_MAX_BODY)
    let eff_max = if max_body > 0 { max_body } else { 16777216 }
    if body.len() > eff_max {
        if (__mem.load_i64(s, HS_LIMITS_FLAGS) & 1) != 0 || max_body != 16777216 {
            http_limit_diag(s, "max_body_bytes exceeded (HTTP/2)")
        }
        return grace_http_resp_text(413, "Payload Too Large\n")
    }
    let req = http_request_from_parts(method, target, headers, body, remote)
    let res = http_dispatch(s, req)
    if str.eq(method, "HEAD") { __mem.store_i64(res, RESP_BODY_LEN, 0) }
    grace_http_req_free_raw(req)
    res
}

pub fn grace_http_match_upgrade_raw(
    s: i64, method: str, target: str, headers: str, body: Bytes, remote: str, mut meta: Vec[i64]
) -> i64 {
    meta.clear()
    if s == 0 { return 0 }
    let req = http_request_from_parts(method, target, headers, body, remote)
    let route = http_find_route(s, req, true)
    if route == 0 { grace_http_req_free_raw(req); return 0 }
    meta.push(__mem.load_i64(route, ROUTE_UPGRADE))
    meta.push(req)
    meta.push(__mem.load_i64(route, ROUTE_HANDLER))
    1
}

// Append a known-size field or body directly to a wire buffer. Source ranges
// are borrowed from the request, route, or response and never alias the wire.
fn http_append(mut wire: Bytes, ptr: i64, len: i64) {
    if len <= 0 { return }
    let n = wire.len()
    wire.reserve(len)
    __mem.memcpy(net_data(wire) + n, ptr, len)
    wire.set_len(n + len)
}

fn http_append_int(mut wire: Bytes, value: i64) {
    let n = wire.len()
    wire.reserve(24)
    let written = rt_fmt_i64_buf(value, net_data(wire) + n)
    wire.set_len(n + written)
}

// Build a self-contained HTTP/1.1 error response that always closes the socket.
// Returns 2 so the caller tears down the connection after flushing `wire`.
fn http_h1_error_wire(status: i64, body: str, mut wire: Bytes) -> i64 {
    wire.clear()
    wire.push_str("HTTP/1.1 ")
    http_append_int(mut wire, status)
    wire.push_byte(32)
    wire.push_str(http_status_text(status))
    wire.push_str("\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ")
    http_append_int(mut wire, str.len(body))
    wire.push_str("\r\nConnection: close\r\n\r\n")
    wire.push_str(body)
    2
}

// Bounded budgets for immediate rejections on freshly accepted sockets; a peer
// that refuses to read cannot stall the accept loop indefinitely.
const HTTP_REJECT_WRITE_BUDGET_MS: i64 = 250
const HTTP_REJECT_DRAIN_BUDGET_MS: i64 = 50
const HTTP_REJECT_DRAIN_MAX_BYTES: i64 = 4096

fn http_h1_error_wire_fd(fd: i64, status: i64, body: str) {
    var wire = Bytes.with_capacity(256)
    let _ = http_h1_error_wire(status, body, mut wire)
    // `grace_net_fd_write_all` polls with a 5s timeout per retry and no total
    // deadline, so use an overall bounded write loop for rejection responses.
    let start = os_monotonic_ns()
    var sent: i64 = 0
    while sent < wire.len() {
        let n = grace_net_fd_write_slice(fd, wire, sent, wire.len() - sent)
        if n > 0 { sent += n; continue }
        if n != NET_WOULD_BLOCK { break }
        let left = HTTP_REJECT_WRITE_BUDGET_MS - (os_monotonic_ns() - start) / 1000000
        if left <= 0 || os_net_poll(fd, NET_WRITABLE, left) <= 0 { break }
    }
    // Half-close our write side first (FIN) so the client observes EOF after
    // reading the 503 and closes cleanly. Then drain any unread inbound request
    // bytes (capped at 4 KiB / 50 ms) until peer FIN (`n == 0`) so Winsock
    // `closesocket()` never emits an abortive TCP RST that discards the 503.
    let _ = net_fd_shutdown(fd, SHUT_WR)
    let drain_start = os_monotonic_ns()
    let sink = __mem.stack_alloc(256)
    var drained: i64 = 0
    while drained < HTTP_REJECT_DRAIN_MAX_BYTES {
        let n = os_net_recv(fd, sink, 256, 0, 0)
        if n > 0 { drained += n; continue }
        if n != NET_WOULD_BLOCK { break }
        let left = HTTP_REJECT_DRAIN_BUDGET_MS - (os_monotonic_ns() - drain_start) / 1000000
        if left <= 0 { break }
        let ready = os_net_poll(fd, NET_READABLE, left)
        if ready <= 0 || (ready & NET_ERROR) != 0 { break }
    }
}

// The Connection field is a comma-separated token list. Close takes
// precedence even if a second field requests keep-alive.
fn http_persistent(headers: i64, default_keep: bool) -> bool {
    let entries = __mem.load_i64(headers)
    let count = __mem.load_i64(headers, 8)
    var keep = default_keep
    for i in 0..count {
        let e = entries + i * KV_ENTRY_SZ
        if __mem.load_i64(e, 8) != 10 || !raw_memieq(__mem.load_i64(e), __mem.ptr_of("connection"), 10) {
            continue
        }
        let ptr = __mem.load_i64(e, 16)
        let len = __mem.load_i64(e, 24)
        var pos = 0
        while pos < len {
            let comma = raw_memchr(ptr + pos, len - pos, 44)
            var end = if comma < 0 { len } else { pos + comma }
            let next = end + 1
            while pos < end && __mem.load_u8(ptr, pos) <= 32 { pos += 1 }
            while end > pos && __mem.load_u8(ptr, end - 1) <= 32 { end -= 1 }
            if end - pos == 5 && raw_memieq(ptr + pos, __mem.ptr_of("close"), 5) { return false }
            if end - pos == 10 && raw_memieq(ptr + pos, __mem.ptr_of("keep-alive"), 10) { keep = true }
            pos = next
        }
    }
    keep
}

// Process exactly one request. Leave incomplete input and upgrade requests
// untouched for std.http's TLS trampoline. On success preserve pipelined bytes.
pub fn grace_http_eval_h1_wire(s: i64, mut rx: Bytes, remote: str, mut wire: Bytes) -> i64 {
    http_eval_wire(s, mut rx, remote, mut wire, -1, 0)
}

fn http_eval_wire(s: i64, mut rx: Bytes, remote: str, mut wire: Bytes, fd: i64, el: i64) -> i64 {
    if s == 0 { return -1 }
    let max_header = __mem.load_i64(s, HS_MAX_HEADER)
    let p = net_data(rx)
    let end = raw_find_crlfcrlf(p, rx.len())
    if end < 0 {
        if max_header > 0 {
            if rx.len() >= max_header {
                http_limit_diag(s, "max_header_bytes exceeded (incomplete headers)")
                return http_h1_error_wire(431, "Request Header Fields Too Large\n", mut wire)
            }
            return 0
        }
        if rx.len() >= 65536 { return -1 }
        return 0
    }
    if max_header > 0 {
        if end + 4 > max_header {
            http_limit_diag(s, "max_header_bytes exceeded")
            return http_h1_error_wire(431, "Request Header Fields Too Large\n", mut wire)
        }
    } else if end + 4 > 65536 {
        return -1
    }
    let line = raw_memchr(p, end + 2, 10) - 1
    if line < 12 || rx[line] != 13 { return -1 }
    let first = raw_memchr(p, line, 32)
    if !http_token(p, first) { return -1 }
    let path = first + 1
    let len = raw_memchr(p + path, line - path, 32)
    if len <= 0 || path + len + 9 != line { return -1 }
    let ver = p + line - 8
    if !raw_memeq(ver, __mem.ptr_of("HTTP/1."), 7) || (rx[line - 1] != 48 && rx[line - 1] != 49) { return -1 }
    let headers = line + 2
    let hlen = if headers < end { end - headers } else { 0 }
    if !http_valid_fields(p + headers, hlen, false) || !http_field_value(p + path, len) { return -1 }
    let req = http_req_create_raw(p, first, p + path, len, p + headers, hlen, true, 0, 0, 0, remote)
    let framing = http_body_framing(req + REQ_HDRS)
    let max_body = __mem.load_i64(s, HS_MAX_BODY)
    let eff_max = if max_body > 0 { max_body } else { 16777216 }
    if framing > eff_max {
        grace_http_req_free_raw(req)
        if (__mem.load_i64(s, HS_LIMITS_FLAGS) & 1) != 0 || max_body != 16777216 {
            http_limit_diag(s, "max_body_bytes exceeded")
        }
        return http_h1_error_wire(413, "Payload Too Large\n", mut wire)
    }
    // This server accepts fixed-length request bodies only.
    if framing < HTTP_UNSPECIFIED { grace_http_req_free_raw(req); return -1 }
    let bl = if framing > 0 { framing } else { 0 }
    let need = end + 4 + bl
    if rx.len() < need { grace_http_req_free_raw(req); return 0 }
    if bl > 0 {
        __mem.store_i64(req, REQ_BODY_PTR, rt_strndup(p + end + 4, bl))
        __mem.store_i64(req, REQ_BODY_LEN, bl)
    }
    let preflight = __mem.load_i64(s, HS_CORS) != 0 && __mem.load_i64(req, REQ_METHOD_KIND) == 7
    let upgrade = if preflight { 0 } else { http_find_route(s, req, true) }
    if upgrade != 0 {
        if fd >= 0 {
            let trampoline = __mem.load_i64(upgrade, ROUTE_TRAMPOLINE)
            if trampoline == 0 { grace_http_req_free_raw(req); return -1 }
            let _ = grace_evloop_del(el, fd)
            if grace_net_fd_set_nonblocking(fd, 0) == 0 { grace_http_req_free_raw(req); return -1 }
            grace_net_fd_set_timeout_ms(fd, http_read_timeout(s))
            rx.shift_front(need)
            let _ = __mem.call_closure5(trampoline, __mem.load_i64(upgrade, ROUTE_HANDLER), req, fd, __mem.ptr_of(rx), s)
        }
        grace_http_req_free_raw(req)
        return -2
    }
    let keep = http_persistent(req + REQ_HDRS, rx[line - 1] == 49)
    let res = http_dispatch(s, req)
    let status = grace_http_resp_get_status(res)
    let no_body = status < 200 || status == 204 || status == 304
    wire.clear()
    wire.push_str("HTTP/1.1 ")
    http_append_int(mut wire, status)
    wire.push_byte(32)
    wire.push_str(http_status_text(status))
    wire.push_str("\r\n")
    let ct_len = __mem.load_i64(res, RESP_CTYPE_LEN)
    if ct_len > 0 {
        wire.push_str("Content-Type: ")
        http_append(mut wire, __mem.load_i64(res, RESP_CTYPE_PTR), ct_len)
        wire.push_str("\r\n")
    }
    let length = __mem.load_i64(res, RESP_BODY_LEN)
    if !no_body {
        wire.push_str("Content-Length: ")
        http_append_int(mut wire, length)
        wire.push_str("\r\n")
    }
    let entries = __mem.load_i64(res, RESP_HDRS)
    let count = __mem.load_i64(res, RESP_HDRS + 8)
    for i in 0..count {
        let e = entries + i * KV_ENTRY_SZ
        http_append(mut wire, __mem.load_i64(e), __mem.load_i64(e, 8))
        wire.push_str(": ")
        http_append(mut wire, __mem.load_i64(e, 16), __mem.load_i64(e, 24))
        wire.push_str("\r\n")
    }
    wire.push_str(if keep { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" })
    if !no_body && __mem.load_i64(req, REQ_METHOD_KIND) != 6 {
        http_append(mut wire, __mem.load_i64(res, RESP_BODY_PTR), length)
    }
    grace_http_resp_free(res)
    grace_http_req_free_raw(req)
    rx.shift_front(need)
    if keep { 1 } else { 2 }
}

// Each worker owns one event loop. Only incomplete requests and blocked
// writes retain storage when a worker moves on to another ready socket.
const HW_FD: i64 = 0
const HW_SERVER: i64 = 8
const HW_LOOP: i64 = 16
const HW_THREAD: i64 = 24
const HW_ENTRY: i64 = 32 // inline GraceClosure {fn, env}
const HW_HEAD: i64 = 48
const HW_TAIL: i64 = 56
const HW_GENERATION: i64 = 64
const HW_REQ_HEAD: i64 = 72
const HW_REQ_TAIL: i64 = 80
const HW_SIZE: i64 = 88

const HC_FD: i64 = 0
const HC_PREV: i64 = 8
const HC_NEXT: i64 = 16
const HC_EXPIRES: i64 = 24
const HC_RX: i64 = 32 // Bytes header (data, len, capacity)
const HC_TX: i64 = 56
const HC_SENT: i64 = 80
const HC_CLOSE: i64 = 88
const HC_TOKEN: i64 = 96
const HC_ADDR: i64 = 104 // sockaddr_in or sockaddr_in6
const HC_START: i64 = 136 // absolute deadline for the current in-flight request
const HC_COUNTED: i64 = 144 // 1 while this client owns an active connection slot
const HC_REQ_PREV: i64 = 152 // intrusive queue ordered strictly by HC_START
const HC_REQ_NEXT: i64 = 160
const HC_REQ_QUEUED: i64 = 168 // 1 while linked into HW_REQ_HEAD..HW_REQ_TAIL
const HC_SIZE: i64 = 176

// Clients are ordered by deadline, so reaping stale peers never scans the
// client table. Idle deadlines live in HW_HEAD..HW_TAIL and active request
// deadlines live in HW_REQ_HEAD..HW_REQ_TAIL so an active keep-alive peer at
// HW_HEAD can never shield an expired slowloris peer behind it.
fn http_unlink(w: i64, c: i64) {
    let prev = __mem.load_i64(c, HC_PREV)
    let next = __mem.load_i64(c, HC_NEXT)
    if prev == 0 { __mem.store_i64(w, HW_HEAD, next) }
    else { __mem.store_i64(prev, HC_NEXT, next) }
    if next == 0 { __mem.store_i64(w, HW_TAIL, prev) }
    else { __mem.store_i64(next, HC_PREV, prev) }
}

fn http_enqueue(w: i64, c: i64, now: i64) {
    let tail = __mem.load_i64(w, HW_TAIL)
    __mem.store_i64(c, HC_PREV, tail)
    __mem.store_i64(c, HC_NEXT, 0)
    __mem.store_i64(c, HC_EXPIRES, now + http_read_timeout(__mem.load_i64(w, HW_SERVER)))
    if tail == 0 { __mem.store_i64(w, HW_HEAD, c) }
    else { __mem.store_i64(tail, HC_NEXT, c) }
    __mem.store_i64(w, HW_TAIL, c)
}

fn http_req_unlink(w: i64, c: i64) {
    if __mem.load_i64(c, HC_REQ_QUEUED) == 0 { return }
    let prev = __mem.load_i64(c, HC_REQ_PREV)
    let next = __mem.load_i64(c, HC_REQ_NEXT)
    if prev == 0 { __mem.store_i64(w, HW_REQ_HEAD, next) }
    else { __mem.store_i64(prev, HC_REQ_NEXT, next) }
    if next == 0 { __mem.store_i64(w, HW_REQ_TAIL, prev) }
    else { __mem.store_i64(next, HC_REQ_PREV, prev) }
    __mem.store_i64(c, HC_REQ_PREV, 0)
    __mem.store_i64(c, HC_REQ_NEXT, 0)
    __mem.store_i64(c, HC_REQ_QUEUED, 0)
}

fn http_req_enqueue(w: i64, c: i64, deadline: i64) {
    http_req_unlink(w, c)
    let tail = __mem.load_i64(w, HW_REQ_TAIL)
    __mem.store_i64(c, HC_REQ_PREV, tail)
    __mem.store_i64(c, HC_REQ_NEXT, 0)
    __mem.store_i64(c, HC_REQ_QUEUED, 1)
    __mem.store_i64(c, HC_START, deadline)
    if tail == 0 { __mem.store_i64(w, HW_REQ_HEAD, c) }
    else { __mem.store_i64(tail, HC_REQ_NEXT, c) }
    __mem.store_i64(w, HW_REQ_TAIL, c)
}

// A socket can be a sparse 64-bit handle. Allocate dense slots and put a
// generation in each event token to reject late events after slot reuse.
// Slot zero holds the free-list head. Free slots store the negated next
// index, so a nonpositive value always means there is no live client.
fn http_release_client(w: i64, c: i64, mut clients: Vec[i64], close_fd: bool) {
    let fd = __mem.load_i64(c, HC_FD)
    let slot = __mem.load_i64(c, HC_TOKEN) & 0xFFFFFFFF
    clients[slot] = 0 - clients[0]
    clients[0] = slot
    http_unlink(w, c)
    http_req_unlink(w, c)
    if __mem.load_i64(c, HC_COUNTED) != 0 {
        grace_http_conn_release(__mem.load_i64(w, HW_SERVER))
    }
    if close_fd {
        let _ = grace_evloop_del(__mem.load_i64(w, HW_LOOP), fd)
        if __mem.load_i64(c, HC_CLOSE) != 0 {
            let _ = net_fd_shutdown(fd, SHUT_WR)
        }
        grace_net_fd_close(fd)
    }
    grace_free(__mem.load_i64(c, HC_RX))
    grace_free(__mem.load_i64(c, HC_TX))
    grace_free(c)
}

// Move the entire Bytes allocation, never its payload. The source becomes a
// valid empty Bytes header and cannot free the transferred data on scope exit.
fn http_move_buf(dst: i64, src: i64) {
    grace_free(__mem.load_i64(dst))
    __mem.memcpy(dst, src, 24)
    __mem.memset(src, 0, 24)
}

fn http_reset_buf(mut b: Bytes) {
    if b.cap() > 65536 {
        let ptr = __mem.ptr_of(b)
        grace_free(__mem.load_i64(ptr))
        __mem.memset(ptr, 0, 24)
    } else { b.clear() }
}

// Returns the next readiness mask, 0 on close, or -1 when a blocking
// protocol trampoline took ownership of the socket.
fn http_pump(w: i64, c: i64, mut rx: Bytes, mut wire: Bytes) -> i64 {
    let s = __mem.load_i64(w, HW_SERVER)
    let el = __mem.load_i64(w, HW_LOOP)
    let fd = __mem.load_i64(c, HC_FD)
    let remote = http_peer_address(c + HC_ADDR)
    let tls = __mem.load_i64(s, HS_TLS)
    if tls != 0 {
        let _ = grace_evloop_del(el, fd)
        if grace_net_fd_set_nonblocking(fd, 0) == 0 { return 0 }
        __mem.store_i64(c, HC_COUNTED, 0)
        grace_net_fd_set_timeout_ms(fd, http_read_timeout(s))
        let _ = __mem.call_closure4(tls, s, fd, __mem.ptr_of(remote), __mem.load_i64(s, HS_TLS_CFG))
        return -1
    }
    var sent = __mem.load_i64(c, HC_SENT)
    var need_read = rx.len() == 0
    while __atomic.load(s + HS_STOP) == 0 {
        while sent < wire.len() {
            let n = grace_net_fd_write_slice(fd, wire, sent, wire.len() - sent)
            if n == NET_WOULD_BLOCK {
                __mem.store_i64(c, HC_SENT, sent)
                return NET_WRITABLE
            }
            if n <= 0 { return 0 }
            sent += n
        }
        if wire.len() > 0 {
            wire.clear()
            sent = 0
            __mem.store_i64(c, HC_SENT, 0)
            if __mem.load_i64(c, HC_CLOSE) != 0 { return 0 }
        }
        if need_read {
            let n = grace_net_fd_read_into(fd, mut rx, 8192)
            if n == NET_WOULD_BLOCK { return NET_READABLE }
            if n <= 0 { return 0 }
            let rd_lim = __mem.load_i64(s, HS_READ_TIMEOUT)
            if rd_lim > 0 {
                let now_ms = rt_monotonic_ms()
                let cur_start = __mem.load_i64(c, HC_START)
                if cur_start == 0 {
                    http_req_enqueue(w, c, now_ms + rd_lim)
                } else if now_ms >= cur_start {
                    http_limit_diag(s, "read_timeout_ms exceeded (incomplete request)")
                    return 0
                }
            }
        }
        let rc = http_eval_wire(s, mut rx, remote, mut wire, fd, el)
        if rc == -2 { __mem.store_i64(c, HC_COUNTED, 0); return -1 }
        if rc < 0 { return 0 }
        if rc == 2 { __mem.store_i64(c, HC_CLOSE, 1) }
        if rc > 0 {
            let rd_lim = __mem.load_i64(s, HS_READ_TIMEOUT)
            if rx.len() == 0 {
                http_req_unlink(w, c)
                __mem.store_i64(c, HC_START, 0)
            } else if rd_lim > 0 {
                // Pipelined request already buffered: start a fresh per-request deadline.
                http_req_enqueue(w, c, rt_monotonic_ms() + rd_lim)
            }
        }
        need_read = rc == 0 || rx.len() == 0
    }
    0
}

fn http_peer_address(addr: i64) -> str {
    if __mem.load_u16(addr) == OS_NET_INET6_HEADER { return net_format_ipv6(addr) }
    net_format_ipv4(__mem.load_u32(addr, 4))
}

fn http_accept_ready(w: i64, mut clients: Vec[i64], now: i64) {
    let listener = __mem.load_i64(w, HW_FD)
    let el = __mem.load_i64(w, HW_LOOP)
    let s = __mem.load_i64(w, HW_SERVER)
    let max_conn = __mem.load_i64(s, HS_MAX_CONN)
    let addr = __mem.stack_alloc(32)
    // Bound the batch so a hot accept queue cannot starve existing peers.
    var i = 0
    while i < 128 {
        let fd = os_net_accept_addr(listener, 2, addr, 28)
        if fd < 0 { return }
        i += 1
        if !http_conn_reserve(s, max_conn) {
            http_limit_diag(s, "max_connections exceeded")
            // Never write plaintext HTTP/1.1 bytes onto a TLS listener socket.
            if __mem.load_i64(s, HS_TLS) == 0 {
                http_h1_error_wire_fd(fd, 503, "Service Unavailable: connection limit reached\n")
            }
            grace_net_fd_close(fd)
            continue
        }
        grace_net_fd_set_nodelay(fd, 1)
        let slot = if clients[0] == 0 { clients.len() } else { clients[0] }
        let generation = (__mem.load_i64(w, HW_GENERATION) + 1) & 0x7FFFFFFF
        let token = (generation << 32) | slot
        if grace_evloop_add(el, fd, NET_READABLE, token) == 0 {
            grace_net_fd_close(fd)
            grace_http_conn_release(s)
            continue
        }
        __mem.store_i64(w, HW_GENERATION, generation)
        let c = grace_calloc(1, HC_SIZE)
        __mem.store_i64(c, HC_FD, fd)
        __mem.memcpy(c + HC_ADDR, addr, if __mem.load_u32(addr, 28) == 28 { 28 } else { 16 })
        __mem.store_i64(c, HC_TOKEN, token)
        __mem.store_i64(c, HC_COUNTED, 1)
        if slot == clients.len() {
            clients.push(c)
        } else {
            clients[0] = 0 - clients[slot]
            clients[slot] = c
        }
        http_enqueue(w, c, now)
    }
}

fn http_worker_loop(w: i64) -> i64 {
    let s = __mem.load_i64(w, HW_SERVER)
    let el = __mem.load_i64(w, HW_LOOP)
    os_evloop_enable(el)
    var tokens = Vec[i64].with_capacity(256)
    var events = Vec[i64].with_capacity(256)
    var clients = Vec[i64].new()
    clients.push(0)
    var rx = Bytes.new()
    var wire = Bytes.new()
    while __atomic.load(s + HS_STOP) == 0 {
        let rd_lim = __mem.load_i64(s, HS_READ_TIMEOUT)
        var poll_ms: i64 = 1000
        if rd_lim > 0 {
            let half = rd_lim / 2
            let cap = if half < 10 { 10 } else { half }
            if cap < poll_ms { poll_ms = cap }
        }
        let poll_now = rt_monotonic_ms()
        let h_idle = __mem.load_i64(w, HW_HEAD)
        if h_idle != 0 {
            var rem = __mem.load_i64(h_idle, HC_EXPIRES) - poll_now
            if rem < 1 { rem = 1 }
            if rem < poll_ms { poll_ms = rem }
        }
        let h_req = __mem.load_i64(w, HW_REQ_HEAD)
        if h_req != 0 {
            var rem = __mem.load_i64(h_req, HC_START) - poll_now
            if rem < 1 { rem = 1 }
            if rem < poll_ms { poll_ms = rem }
        }
        let n = grace_evloop_poll(el, mut tokens, mut events, 256, poll_ms)
        let now = rt_monotonic_ms()
        for i in 0..n {
            let token = tokens[i]
            if token == 0 {
                http_accept_ready(w, mut clients, now)
                continue
            }
            let slot = token & 0xFFFFFFFF
            if slot == 0 || slot >= clients.len() { continue }
            let c = clients[slot]
            if c <= 0 || __mem.load_i64(c, HC_TOKEN) != token { continue }
            let fd = __mem.load_i64(c, HC_FD)
            let was_writing = __mem.load_i64(c, HC_TX) != 0
            if __mem.load_i64(c, HC_RX) != 0 { http_move_buf(__mem.ptr_of(rx), c + HC_RX) }
            if was_writing { http_move_buf(__mem.ptr_of(wire), c + HC_TX) }
            let want = http_pump(w, c, mut rx, mut wire)
            if want <= 0 {
                http_release_client(w, c, mut clients, want == 0)
            } else if (want == NET_WRITABLE) != was_writing && grace_evloop_mod(el, fd, want, token) == 0 {
                http_release_client(w, c, mut clients, true)
            } else {
                if rx.len() > 0 { http_move_buf(c + HC_RX, __mem.ptr_of(rx)) }
                if wire.len() > 0 { http_move_buf(c + HC_TX, __mem.ptr_of(wire)) }
                http_unlink(w, c)
                http_enqueue(w, c, now)
            }
            http_reset_buf(mut rx)
            http_reset_buf(mut wire)
        }
        let reap_now = rt_monotonic_ms()
        // 1. Reap expired in-flight requests independently of idle queue order.
        while __mem.load_i64(w, HW_REQ_HEAD) != 0 {
            let c = __mem.load_i64(w, HW_REQ_HEAD)
            if __mem.load_i64(c, HC_START) > reap_now { break }
            if rd_lim > 0 {
                http_limit_diag(s, "read_timeout_ms exceeded (incomplete request)")
            }
            http_release_client(w, c, mut clients, true)
        }
        // 2. Reap expired idle connections.
        while __mem.load_i64(w, HW_HEAD) != 0 {
            let c = __mem.load_i64(w, HW_HEAD)
            if __mem.load_i64(c, HC_EXPIRES) > reap_now { break }
            if rd_lim > 0 {
                http_limit_diag(s, "read_timeout_ms exceeded (idle connection)")
            }
            http_release_client(w, c, mut clients, true)
        }
    }
    while __mem.load_i64(w, HW_HEAD) != 0 {
        http_release_client(w, __mem.load_i64(w, HW_HEAD), mut clients, true)
    }
    0
}

fn http_signal_stop(s: i64, workers: i64, count: i64) {
    __atomic.store(s + HS_STOP, 1)
    for i in 0..count {
        grace_evloop_wake(__mem.load_i64(workers + i * HW_SIZE, HW_LOOP))
    }
}

fn http_finish(s: i64, workers: i64, count: i64) {
    for i in 0..count {
        let w = workers + i * HW_SIZE
        let thread = __mem.load_i64(w, HW_THREAD)
        if thread != 0 { let _ = grace_thread_join(thread) }
    }
    for i in 0..count {
        let w = workers + i * HW_SIZE
        grace_evloop_free(__mem.load_i64(w, HW_LOOP))
        if i == 0 || OS_NET_REUSEPORT != 0 {
            grace_net_fd_close(__mem.load_i64(w, HW_FD))
        }
    }
    grace_free(workers)
    __mem.store_i64(s, HS_LISTENER, -1)
}

// Bind all sockets before spawning workers. Where port sharing isn't
// available the workers poll one nonblocking listener, closed only once.
fn http_start(s: i64, host: str, port: i64, background: bool) -> i64 {
    if s == 0 || __mem.load_i64(s, HS_LISTENER) >= 0 { return -1 }
    var count = __mem.load_i64(s, HS_WORKER_COUNT)
    if count <= 0 {
        count = if background { 1 } else { sys.cpu_count() }
        if count < 1 { count = 1 }
        if count > 4 { count = 4 }
    }
    let workers = grace_calloc(count, HW_SIZE)
    var bound = port
    for i in 0..count {
        let w = workers + i * HW_SIZE
        var fd = __mem.load_i64(s, HS_LISTENER)
        if i == 0 || OS_NET_REUSEPORT != 0 {
            fd = grace_net_tcp_listen_raw(host, bound, if count > 1 { OS_NET_REUSEPORT } else { 0 })
        }
        if fd < 0 { http_finish(s, workers, i); return -1 }
        if i == 0 {
            bound = grace_net_sock_bound_port(fd)
            __mem.store_i64(s, HS_LISTENER, fd)
        }
        let el = os_evloop_create("auto", 1)
        __mem.store_i64(w, HW_FD, fd)
        __mem.store_i64(w, HW_SERVER, s)
        __mem.store_i64(w, HW_LOOP, el)
        __mem.store_i64(w, HW_ENTRY, __mem.addr_of(http_worker_loop))
        __mem.store_i64(w, HW_ENTRY + 8, w)
        if bound <= 0 || el == 0 || grace_net_fd_set_nonblocking(fd, 1) == 0 ||
            grace_evloop_add(el, fd, NET_READABLE, 0) == 0 {
            http_finish(s, workers, i + 1)
            return -1
        }
    }
    // Publish all join handles together. A callback may request shutdown
    // immediately, before the parent has recorded its own worker's handle.
    grace_mutex_lock(s + HS_WORKER_LOCK)
    __atomic.store(s + HS_STOP, 0)
    var i = if background { 0 } else { 1 }
    while i < count {
        let w = workers + i * HW_SIZE
        let thread = grace_thread_spawn(w + HW_ENTRY)
        if thread == 0 {
            http_signal_stop(s, workers, count)
            grace_mutex_unlock(s + HS_WORKER_LOCK)
            http_finish(s, workers, count)
            return -1
        }
        __mem.store_i64(w, HW_THREAD, thread)
        i += 1
    }
    __mem.store_i64(s, HS_WORKERS, workers)
    __mem.store_i64(s, HS_COUNT, count)
    __mem.store_i64(s, HS_BG, if background { 1 } else { 0 })
    grace_mutex_unlock(s + HS_WORKER_LOCK)
    bound
}

pub fn grace_http_listen_host(s: i64, host: str, port: i64) -> i64 {
    if http_start(s, host, port, false) < 0 { return 1 }
    let workers = __mem.load_i64(s, HS_WORKERS)
    let rc = http_worker_loop(workers)
    grace_mutex_lock(s + HS_WORKER_LOCK)
    __mem.store_i64(s, HS_WORKERS, 0)
    grace_mutex_unlock(s + HS_WORKER_LOCK)
    http_finish(s, workers, __mem.load_i64(s, HS_COUNT))
    rc
}

pub fn grace_http_listen(s: i64, port: i64) -> i64 {
    grace_http_listen_host(s, "127.0.0.1", port)
}

pub fn grace_http_start_bg(s: i64, port: i64) -> i64 {
    http_start(s, "127.0.0.1", port, true)
}

pub fn grace_http_start_bg_host(s: i64, host: str, port: i64) -> i64 {
    http_start(s, host, port, true)
}

pub fn grace_http_bound_port(s: i64) -> i64 {
    if s == 0 { return 0 }
    grace_net_sock_bound_port(__mem.load_i64(s, HS_LISTENER))
}

pub fn grace_http_stop(s: i64) {
    if s == 0 { return }
    grace_mutex_lock(s + HS_WORKER_LOCK)
    let workers = __mem.load_i64(s, HS_WORKERS)
    if workers == 0 {
        grace_mutex_unlock(s + HS_WORKER_LOCK)
        return
    }
    let count = __mem.load_i64(s, HS_COUNT)
    http_signal_stop(s, workers, count)
    // A foreground listener owns its own teardown. A callback can request
    // shutdown, but must leave joining its thread to the owner.
    var join = __mem.load_i64(s, HS_BG) != 0
    let tid = os_thread_id()
    for i in 0..count {
        let thread = __mem.load_i64(workers + i * HW_SIZE, HW_THREAD)
        if thread != 0 && __mem.load_i64(thread, RT_THREAD_ID) == tid { join = false }
    }
    // Unpublish before joining so a concurrent worker never touches freed
    // thread handles, and never hold the lock while waiting for handlers.
    if join { __mem.store_i64(s, HS_WORKERS, 0) }
    grace_mutex_unlock(s + HS_WORKER_LOCK)
    if join { http_finish(s, workers, count) }
}

pub fn grace_http_free(s: i64) {
    if s == 0 { return }
    grace_http_stop(s)
    grace_free(__mem.load_i64(s, HS_CORS))
    let root = __mem.load_i64(s, HS_ROOT)
    if root >= 0 { os_net_file_close(root) }
    var r = __mem.load_i64(s, HS_ROUTES)
    while r != 0 {
        let next = __mem.load_i64(r, ROUTE_NEXT)
        grace_free(__mem.load_i64(r, ROUTE_METHOD))
        grace_free(__mem.load_i64(r, ROUTE_PATTERN))
        grace_http_resp_free(__mem.load_i64(r, ROUTE_RESPONSE))
        grace_free(r)
        r = next
    }
    grace_free(s)
}

// ===========================================================================
// 8. Pooled Keep-Alive HTTP/1.1 Client & `grace_http_cresp_*`
// ===========================================================================

// GraceHttpClientResp raw layout (48 bytes)
const CRESP_STATUS: i64    = 0
const CRESP_BODY_PTR: i64  = 8
const CRESP_BODY_LEN: i64  = 16
const CRESP_HDRS: i64      = 24 // 24B KV header
const CRESP_STRUCT_SZ: i64 = 48

// Keep-Alive client pool entry offsets (stride 32B)
const CP_FD: i64      = 0
const CP_IP: i64      = 8
const CP_PORT: i64    = 16
const CP_LAST_MS: i64 = 24

fn cpool_take(ip_net: i64, port: i64) -> i64 {
    let g = rt_ensure_globals()
    let now_ms = rt_monotonic_ms()
    grace_mutex_lock(g + GL_CPOOL_LOCK)
    var i: i64 = 0
    while i < GL_CPOOL_CAP {
        let e = g + GL_CPOOL_ENTRIES + i * GL_CPOOL_STRIDE
        let fd = __mem.load_i64(e, CP_FD)
        if fd >= 0 {
            let age = now_ms - __mem.load_i64(e, CP_LAST_MS)
            if age > 30000 {
                // Reap expired idle connection
                __mem.store_i64(e, CP_FD, -1)
                grace_net_fd_close(fd)
            } else if __mem.load_i64(e, CP_IP) == ip_net && __mem.load_i64(e, CP_PORT) == port {
                __mem.store_i64(e, CP_FD, -1)
                grace_mutex_unlock(g + GL_CPOOL_LOCK)
                // Check socket liveness with non-blocking poll (if readable/HUP/ERR while idle -> peer closed!)
                let rev = os_net_poll(fd, NET_READABLE, 0)
                if rev == 0 {
                    return fd
                }
                grace_net_fd_close(fd)
                return cpool_take(ip_net, port)
            }
        }
        i += 1
    }
    grace_mutex_unlock(g + GL_CPOOL_LOCK)
    -1
}

fn cpool_put(fd: i64, ip_net: i64, port: i64) {
    if fd < 0 { return }
    let g = rt_ensure_globals()
    let now_ms = rt_monotonic_ms()
    grace_mutex_lock(g + GL_CPOOL_LOCK)
    var free_idx: i64 = -1
    var oldest_idx: i64 = 0
    var oldest_ms: i64 = now_ms + 1
    var i: i64 = 0
    while i < GL_CPOOL_CAP {
        let e = g + GL_CPOOL_ENTRIES + i * GL_CPOOL_STRIDE
        let efd = __mem.load_i64(e, CP_FD)
        if efd < 0 {
            free_idx = i
            break
        }
        let lm = __mem.load_i64(e, CP_LAST_MS)
        if lm < oldest_ms {
            oldest_ms = lm
            oldest_idx = i
        }
        i += 1
    }
    let idx = if free_idx >= 0 { free_idx } else { oldest_idx }
    let slot = g + GL_CPOOL_ENTRIES + idx * GL_CPOOL_STRIDE
    let prev_fd = __mem.load_i64(slot, CP_FD)
    if prev_fd >= 0 { grace_net_fd_close(prev_fd) }
    __mem.store_i64(slot, CP_FD, fd)
    __mem.store_i64(slot, CP_IP, ip_net)
    __mem.store_i64(slot, CP_PORT, port)
    __mem.store_i64(slot, CP_LAST_MS, now_ms)
    grace_mutex_unlock(g + GL_CPOOL_LOCK)
}

// Advance past complete chunks only. Cursor tracks the next size line across
// socket reads. Return 1 at the end of trailers, 0 for more input, -1 on error.
fn http_read_chunks(src: Bytes, end: i64, mut cursor: Vec[i64], mut out: Bytes) -> i64 {
    while cursor[0] < end {
        let start = cursor[0]
        var nl = start
        while nl + 1 < end && !(src[nl] == 13 && src[nl + 1] == 10) {
            if nl - start >= 8192 { return -1 }
            nl += 1
        }
        if nl + 1 >= end { return 0 }
        var size: i64 = 0
        var i = start
        while i < nl {
            let d = hex_nibble_val(src[i])
            if d < 0 { break }
            if size > (RT_I64_MAX >> 4) { return -1 }
            size = (size << 4) | d
            i += 1
        }
        if i == start { return -1 }
        while i < nl && (src[i] == 32 || src[i] == 9) { i += 1 }
        if i < nl && src[i] != 59 { return -1 }
        let data = nl + 2
        if size == 0 {
            // The CRLF of the zero-size line also starts the empty trailer terminator.
            let trailer = raw_find_crlfcrlf(net_data(src) + nl, end - nl)
            if trailer > 65536 { return -1 }
            if trailer < 0 {
                if end - nl > 65536 { return -1 }
                return 0
            }
            cursor[0] = nl + trailer + 4
            return 1
        }
        if size > end - data - 2 { return 0 }
        if src[data + size] != 13 || src[data + size + 1] != 10 { return -1 }
        out.push_bytes_slice(src, data, size)
        cursor[0] = data + size + 2
    }
    0
}

/// Decode a byte range and set done_flag[0] to 1 (complete), 0 (partial), or -1 (invalid).
pub fn http_dechunk_bytes_checked(src: Bytes, off: i64, len: i64, mut done_flag: Vec[i64]) -> Bytes {
    var out = Bytes.new()
    done_flag.clear()
    if off < 0 || len < 0 || off > src.len() || len > src.len() - off {
        done_flag.push(-1)
        return out
    }
    var cursor = Vec[i64].new()
    cursor.push(off)
    let result = http_read_chunks(src, off + len, mut cursor, mut out)
    done_flag.push(result)
    out
}

// Return a nonnegative length or the sentinel for the selected framing.
const HTTP_UNSPECIFIED: i64 = -1
const HTTP_CHUNKED: i64 = -2
const HTTP_INVALID: i64 = -3

fn http_body_framing(headers: i64) -> i64 {
    let entries = __mem.load_i64(headers, 0)
    let count = __mem.load_i64(headers, 8)
    var framing = HTTP_UNSPECIFIED
    var i: i64 = 0
    while i < count {
        let e = entries + i * KV_ENTRY_SZ
        let kp = __mem.load_i64(e, 0)
        let kl = __mem.load_i64(e, 8)
        let vp = __mem.load_i64(e, 16)
        let vl = __mem.load_i64(e, 24)
        if kl == 14 && raw_memieq(kp, __mem.ptr_of("content-length"), 14) {
            if framing != HTTP_UNSPECIFIED || vl == 0 { return HTTP_INVALID }
            var value: i64 = 0
            var j: i64 = 0
            while j < vl {
                let digit = __mem.load_u8(vp, j) - 48
                if digit < 0 || digit > 9 || value > (RT_I64_MAX - digit) / 10 { return HTTP_INVALID }
                value = value * 10 + digit
                j += 1
            }
            framing = value
        } else if kl == 17 && raw_memieq(kp, __mem.ptr_of("transfer-encoding"), 17) {
            if framing != HTTP_UNSPECIFIED || vl != 7 || !raw_memieq(vp, __mem.ptr_of("chunked"), 7) {
                return HTTP_INVALID
            }
            framing = HTTP_CHUNKED
        }
        i += 1
    }
    framing
}

/// Constructs an `HttpResp` client response handle from explicit status, raw header lines, and body `Bytes`.
pub fn grace_http_cresp_from_parts(status: i64, headers_raw: str, body: Bytes) -> i64 {
    let res = grace_calloc(1, CRESP_STRUCT_SZ)
    if res == 0 { return 0 }
    __mem.store_i64(res, CRESP_STATUS, status)
    let bl = body.len()
    if bl > 0 {
        let bp = net_data(body)
        __mem.store_i64(res, CRESP_BODY_PTR, rt_strndup(bp, bl))
        __mem.store_i64(res, CRESP_BODY_LEN, bl)
    }
    let hl = str.len(headers_raw)
    if hl > 0 {
        http_parse_headers_into(__mem.ptr_of(headers_raw), hl, res + CRESP_HDRS)
    }
    res
}

/// Performs an HTTP/1.1 client request with DNS resolution, keep-alive connection pooling,
/// `Content-Length`, and chunked transfer-encoding decoding.
pub fn grace_http_client_request(
    method: str, url: str, body: str, ctype: str, extra_hdrs: str
) -> i64 {
    if !str.starts_with(url, "http://") || str.contains(url, "\r") || str.contains(url, "\n") ||
        str.contains(url, " ") || str.contains(url, "\t") ||
        (str.len(method) > 0 && !http_token(__mem.ptr_of(method), str.len(method))) ||
        !http_field_value(__mem.ptr_of(ctype), str.len(ctype)) ||
        !http_valid_fields(__mem.ptr_of(extra_hdrs), str.len(extra_hdrs), true)
    {
        return 0
    }
    os_net_init()

    // Keep URL components as spans of the original string. Only the resolver
    // needs a separate NUL-terminated hostname.
    let raw_url = __mem.ptr_of(url)
    let fragment = str.find(url, "#")
    let end = if fragment < 0 { str.len(url) } else { fragment }
    var path = 7
    var colon = -1
    while path < end {
        let c = __mem.load_u8(raw_url, path)
        if c == 47 || c == 63 { break }
        if c == 64 || c < 32 || c == 127 { return 0 }
        if c == 58 {
            if colon >= 0 { return 0 }
            colon = path
        }
        path += 1
    }
    let host_end = if colon < 0 { path } else { colon }
    if host_end <= 7 { return 0 }
    var port = 80
    if colon >= 0 {
        port = 0
        for i in colon + 1..path {
            let d = __mem.load_u8(raw_url, i) - 48
            if d < 0 || d > 9 { return 0 }
            port = port * 10 + d
            if port > 65535 { return 0 }
        }
        if port == 0 { return 0 }
    }
    let host_ptr = rt_strndup(raw_url + 7, host_end - 7)
    let ip_net = net_dns_resolve_v4(__mem.str_from_ptr(host_ptr))
    grace_free(host_ptr)
    if ip_net < 0 { return 0 }

    let eff_method = if str.len(method) > 0 { method } else { "GET" }
    let retry_safe = str.eq(eff_method, "GET") || str.eq(eff_method, "HEAD")
    let blen = str.len(body)
    let caller_conn = raw_contains_ci(__mem.ptr_of(extra_hdrs), str.len(extra_hdrs), "connection:")
    let caller_close = caller_conn && raw_contains_ci(__mem.ptr_of(extra_hdrs), str.len(extra_hdrs), "close")

    var req_bytes = Bytes.with_capacity(blen + 320)
    req_bytes.push_str(eff_method)
    req_bytes.push_byte(32)
    if path == end || __mem.load_u8(raw_url, path) == 63 { req_bytes.push_byte(47) }
    http_append(mut req_bytes, raw_url + path, end - path)
    req_bytes.push_str(" HTTP/1.1\r\nHost: ")
    http_append(mut req_bytes, raw_url + 7, path - 7)
    req_bytes.push_str("\r\nUser-Agent: Grace/0.3.1\r\nAccept: */*\r\n")
    if !caller_conn {
        req_bytes.push_str("Connection: keep-alive\r\n")
    }
    if str.len(ctype) > 0 {
        req_bytes.push_str("Content-Type: ")
        req_bytes.push_str(ctype)
        req_bytes.push_str("\r\n")
    }
    if blen > 0 || str.eq(eff_method, "POST") || str.eq(eff_method, "PUT") || str.eq(eff_method, "PATCH") {
        req_bytes.push_str("Content-Length: ")
        http_append_int(mut req_bytes, blen)
        req_bytes.push_str("\r\n")
    }
    if str.len(extra_hdrs) > 0 {
        req_bytes.push_str(extra_hdrs)
        if !str.ends_with(extra_hdrs, "\r\n") { req_bytes.push_str("\r\n") }
    }
    req_bytes.push_str("\r\n")
    http_append(mut req_bytes, __mem.ptr_of(body), blen)

    // Up to 2 attempts: first may reuse a pooled keep-alive socket; retry fresh if peer closed idle conn
    var attempt: i64 = 0
    while attempt < 2 {
        var from_pool = false
        var fd = if attempt == 0 { cpool_take(ip_net, port) } else { -1 }
        if fd >= 0 {
            from_pool = true
            grace_net_fd_set_timeout_ms(fd, 10000)
        } else {
            fd = net_tcp_connect_ipv4(ip_net, port, 10000)
            if fd < 0 {
                return 0
            }
        }

        if grace_net_fd_write_all(fd, req_bytes, 0, req_bytes.len()) != req_bytes.len() {
            grace_net_fd_close(fd)
            if from_pool && retry_safe { attempt += 1; continue }
            return 0
        }

        var reuse = Vec[i64].new()
        let resp = net_http_read_response(fd, eff_method, mut reuse)
        if !caller_close && reuse[0] == 1 {
            cpool_put(fd, ip_net, port)
        } else {
            grace_net_fd_close(fd)
        }
        if from_pool && retry_safe && reuse[0] == -1 {
            grace_http_cresp_free(resp)
            attempt += 1
            continue
        }
        return resp
    }
    0
}

/// Read one HTTP/1.x response on an already connected fd. The caller owns fd.
/// reuse[0] is 1 for a reusable connection, 0 for close, -1 for an empty socket.
pub fn net_http_read_response(fd: i64, method: str, mut reuse: Vec[i64]) -> i64 {
    reuse.clear()
    reuse.push(0)
    var raw = Bytes.with_capacity(8192)
    var interim: i64 = 0
    while true {
        var hdr_end = raw_find_crlfcrlf(net_data(raw), raw.len())
        while hdr_end < 0 && raw.len() < 65536 {
            let nr = grace_net_fd_read_into(fd, mut raw, 8192)
            if nr <= 0 {
                if raw.len() == 0 && interim == 0 { reuse[0] = -1 }
                return 0
            }
            hdr_end = raw_find_crlfcrlf(net_data(raw), raw.len())
        }
        if hdr_end < 12 || hdr_end + 4 > 65536 { return 0 }
        let hdr = net_data(raw)
        let is_http10 = raw_memeq(hdr, __mem.ptr_of("HTTP/1.0 "), 9)
        if !is_http10 && !raw_memeq(hdr, __mem.ptr_of("HTTP/1.1 "), 9) { return 0 }
        if raw[12] != 32 && raw[12] != 13 { return 0 }
        var code = 0
        for i in 9..12 {
            let d = raw[i] - 48
            if d < 0 || d > 9 { return 0 }
            code = code * 10 + d
        }
        if code < 100 || code > 599 { return 0 }
        let body_off = hdr_end + 4
        if code < 200 && code != 101 {
            interim += 1
            if interim > 16 { return 0 }
            raw.shift_front(body_off)
            continue
        }

        let res = grace_calloc(1, CRESP_STRUCT_SZ)
        __mem.store_i64(res, CRESP_STATUS, code)
        let first_nl = raw_memchr(hdr, hdr_end, 10)
        if first_nl >= 0 {
            if first_nl == 0 || raw[first_nl - 1] != 13 { grace_http_cresp_free(res); return 0 }
            let start = first_nl + 1
            if !http_valid_fields(net_data(raw) + start, hdr_end - start, false) {
                grace_http_cresp_free(res)
                return 0
            }
            http_parse_headers_into(net_data(raw) + start, hdr_end - start, res + CRESP_HDRS)
        }
        let framing = http_body_framing(res + CRESP_HDRS)
        if framing == HTTP_INVALID {
            grace_http_cresp_free(res)
            return 0
        }
        var can_reuse = http_persistent(res + CRESP_HDRS, !is_http10) && code != 101
        if str.eq(method, "HEAD") || code == 204 || code == 304 || code == 101 {
            if raw.len() != body_off { can_reuse = false }
        } else if framing == HTTP_CHUNKED {
            var cursor = Vec[i64].new()
            cursor.push(body_off)
            var decoded = Bytes.new()
            while true {
                let done = http_read_chunks(raw, raw.len(), mut cursor, mut decoded)
                if done == 1 { break }
                if done < 0 || grace_net_fd_read_into(fd, mut raw, 16384) <= 0 {
                    grace_http_cresp_free(res)
                    return 0
                }
            }
            if cursor[0] != raw.len() { can_reuse = false }
            __mem.store_i64(res, CRESP_BODY_PTR, rt_strndup(net_data(decoded), decoded.len()))
            __mem.store_i64(res, CRESP_BODY_LEN, decoded.len())
        } else {
            if framing == HTTP_UNSPECIFIED {
                can_reuse = false
                while true {
                    let nr = grace_net_fd_read_into(fd, mut raw, 16384)
                    if nr == 0 { break }
                    if nr < 0 { grace_http_cresp_free(res); return 0 }
                }
            } else {
                while raw.len() - body_off < framing {
                    let need = framing - (raw.len() - body_off)
                    let chunk = if need < 16384 { need } else { 16384 }
                    if grace_net_fd_read_into(fd, mut raw, chunk) <= 0 {
                        grace_http_cresp_free(res)
                        return 0
                    }
                }
            }
            let avail = raw.len() - body_off
            let len = if framing >= 0 { framing } else { avail }
            if avail != len { can_reuse = false }
            __mem.store_i64(res, CRESP_BODY_PTR, rt_strndup(net_data(raw) + body_off, len))
            __mem.store_i64(res, CRESP_BODY_LEN, len)
        }
        if can_reuse { reuse[0] = 1 }
        return res
    }
    0
}

pub fn grace_http_cresp_status(r: i64) -> i64 {
    if r == 0 { return 0 }
    __mem.load_i64(r, CRESP_STATUS)
}

pub fn grace_http_cresp_ok(r: i64) -> i64 {
    if r == 0 { return 0 }
    let st = __mem.load_i64(r, CRESP_STATUS)
    if st >= 200 && st < 300 { 1 } else { 0 }
}

pub fn grace_http_cresp_body(r: i64) -> str {
    if r == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(r, CRESP_BODY_PTR), __mem.load_i64(r, CRESP_BODY_LEN))
}

pub fn grace_http_cresp_body_bytes(r: i64) -> Bytes {
    if r == 0 { return Bytes.new() }
    rt_raw_to_bytes(__mem.load_i64(r, CRESP_BODY_PTR), __mem.load_i64(r, CRESP_BODY_LEN))
}

pub fn grace_http_cresp_set_body(r: i64, body: Bytes) {
    if r == 0 { return }
    grace_free(__mem.load_i64(r, CRESP_BODY_PTR))
    let n = body.len()
    if n > 0 {
        __mem.store_i64(r, CRESP_BODY_PTR, rt_strndup(net_data(body), n))
        __mem.store_i64(r, CRESP_BODY_LEN, n)
    } else {
        __mem.store_i64(r, CRESP_BODY_PTR, 0)
        __mem.store_i64(r, CRESP_BODY_LEN, 0)
    }
}

pub fn grace_http_cresp_header(r: i64, name: str) -> str {
    if r == 0 || str.len(name) == 0 { return str.concat("", "") }
    let e = kv_find_ci(r + CRESP_HDRS, name)
    if e == 0 { return str.concat("", "") }
    rt_raw_to_str(__mem.load_i64(e, 16), __mem.load_i64(e, 24))
}

pub fn grace_http_cresp_json(r: i64) -> JsonDoc {
    JsonDoc.parse(grace_http_cresp_body(r))
}

pub fn grace_http_cresp_free(r: i64) {
    if r == 0 { return }
    grace_free(__mem.load_i64(r, CRESP_BODY_PTR))
    kv_free(r + CRESP_HDRS)
    grace_free(r)
}
