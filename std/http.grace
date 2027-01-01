//! Grace Zero-Dependency Async HTTP/1.1, HTTPS (TLS 1.3), HTTP/2, WebSockets & SSE (`std.http`).
//!
//! - High-concurrency multi-worker slab-allocated `io_uring` / `epoll` / `kqueue` / `WSAPoll` `HttpServer`
//!   (compact ~96B idle connection slots, zero heap buffers while idle -> 100k+ concurrent connections
//!   in ~10 MiB RAM with zero GC pauses)
//! - Native pure-Grace TLS 1.3 (`app.tls`, `app.tls_pem`, `app.listen_tls`) with automatic ALPN `h2` & `http/1.1`
//! - First-class WebSockets (`app.ws(pattern, |req, ws| ...)`) over `ws://` & `wss://`
//! - First-class Server-Sent Events (`app.sse(pattern, |req, sse| ...)`) over `http://` & `https://`
//! - Dynamic routing (`:param`, `*wild`), query strings, headers, cookies, JSON bodies, CORS, static files
//! - Transparent `http://` & `https://` client (`http.get`, `http.post`, `http.post_json`, `http.request`)
//!   powered by pure-Grace TLS 1.3 + HTTP/2 (ALPN `h2`) + OS Root CAs (zero OpenSSL / libcurl)
//! - Ergonomic `HttpClient` builder (Bearer auth, custom headers, custom CA, redirects, SSE & WebSockets)

use std.str
use std.fs
use std.compress
use std.json.{JsonDoc}
use std.net.{TcpStream}
use std.tls.{TlsConfig, TlsServerConfig, TlsStream}
use std.ws
use std.ws.{WsConn}
use std.sse
use std.sse.{SseStream, SseWriter}
use std.url.{Url}
use std.h2
use std.h2.{H2Client, H2ServerConn}

/// Multi-route high-concurrency async HTTP/1.1, HTTPS (TLS 1.3), HTTP/2, WebSocket & SSE server.
pub struct HttpServer

impl HttpServer {
    /// Creates a new `HttpServer` instance.
    pub fn new() -> HttpServer
    /// Registers a dynamic route for HTTP `method` (`"*"` matches any) and `pattern` (`:param`, `*wild`).
    pub fn route(mut self, method: str, pattern: str, handler: fn(Request) -> Response)
    /// Registers a `GET` route handler.
    pub fn get(mut self, pattern: str, handler: fn(Request) -> Response)
    /// Registers a `POST` route handler.
    pub fn post(mut self, pattern: str, handler: fn(Request) -> Response)
    /// Registers a `PUT` route handler.
    pub fn put(mut self, pattern: str, handler: fn(Request) -> Response)
    /// Registers a `PATCH` route handler.
    pub fn patch(mut self, pattern: str, handler: fn(Request) -> Response)
    /// Registers a `DELETE` route handler.
    pub fn delete(mut self, pattern: str, handler: fn(Request) -> Response)
    /// Registers a route handler matching any HTTP method.
    pub fn any(mut self, pattern: str, handler: fn(Request) -> Response)
    /// Registers a static inline HTML `GET` route (pre-baked zero-copy wire response).
    pub fn get_html(mut self, path: str, body: str)
    /// Registers a static inline JSON `GET` route (pre-baked zero-copy wire response).
    pub fn get_json(mut self, path: str, body: str)
    /// Registers a static inline plain-text `GET` route (pre-baked zero-copy wire response).
    pub fn get_text(mut self, path: str, body: str)
    /// Configures a fallback directory for serving static assets (with `index.html` & `404.html`).
    pub fn static_dir(mut self, dir: str)
    /// Enables CORS headers allowing `allow_origin` (e.g. `"*"`).
    pub fn cors(mut self, allow_origin: str)
    /// Enables or disables per-request stderr access logging.
    pub fn logger(mut self, enabled: bool)
    /// Configures the number of shared-nothing `SO_REUSEPORT` async event-loop worker threads (1..64).
    pub fn workers(mut self, count: i64)
    /// Binds to `host:port` and blocks serving requests until stopped.
    pub fn listen_host(mut self, host: str, port: i64) -> i64 with net.Listen
    /// Binds to `127.0.0.1:port` and blocks serving requests until stopped.
    pub fn listen(mut self, port: i64) -> i64 with net.Listen
    /// Starts the server on a background async event-loop thread (`port = 0` picks an ephemeral port) and returns the bound port.
    pub fn start_bg(mut self, port: i64) -> i64 with net.Listen
    /// Starts the server on a background async event-loop thread bound to `host:port` and returns the bound port.
    pub fn start_bg_host(mut self, host: str, port: i64) -> i64 with net.Listen
    /// Sets the maximum allowed request body size in bytes (default 16 MiB; returns `413 Payload Too Large` when exceeded).
    pub fn max_body_bytes(mut self, max_bytes: i64)
    /// Returns the TCP port currently bound by this server.
    pub fn bound_port(self) -> i64
    /// Gracefully stops all async event-loop workers and waits for active connections to drain.
    pub fn stop(mut self)

    /// Registers a WebSocket route (`ws://` & `wss://`) with automatic RFC 6455 handshake and SIMD frame masking.
    pub fn ws(mut self, pattern: str, cb: fn(Request, mut WsConn)) {
        __rt.http_route_upgrade(self, 1, pattern, cb, __http_ws_trampoline)
    }

    /// Registers a Server-Sent Events route (`http://` & `https://`) delivering an auto-flushed `SseWriter`.
    pub fn sse(mut self, pattern: str, cb: fn(Request, mut SseWriter)) {
        __rt.http_route_upgrade(self, 2, pattern, cb, __http_sse_trampoline)
    }

    /// Enables pure-Grace TLS 1.3 + automatic ALPN HTTP/2 (`h2`) & HTTP/1.1 using in-memory PEM certificate chain and private key (Ed25519 or ECDSA P-256).
    pub fn tls_pem(mut self, cert_pem: str, key_pem: str) -> bool {
        h2.warmup()
        let scfg = TlsServerConfig.from_pem(cert_pem, key_pem, "h2,http/1.1")
        if !scfg.is_valid() { return false }
        // The server keeps it: a type that addresses are cast to has no destructor
        __rt.http_set_tls_hook(self, __http_tls_conn_entry, __mem.ptr_of(scfg) as TlsServerConfig)
        true
    }

    /// Enables pure-Grace TLS 1.3 + automatic ALPN HTTP/2 (`h2`) & HTTP/1.1 from PEM files on disk.
    pub fn tls(mut self, cert_path: str, key_path: str) -> bool with fs.Read {
        let cpem = fs.read_text(cert_path)
        let kpem = fs.read_text(key_path)
        self.tls_pem(cpem, kpem)
    }

    /// Loads TLS 1.3 certificate + key from PEM files and blocks serving HTTPS + HTTP/2 on `127.0.0.1:port`.
    pub fn listen_tls(mut self, port: i64, cert_path: str, key_path: str) -> i64 with net.Listen + fs.Read {
        if !self.tls(cert_path, key_path) { return 1 }
        self.listen(port)
    }
}

/// Incoming HTTP/1.1 or HTTP/2 request passed to route handlers.
pub struct Request

impl Request {
    /// Returns HTTP method (`"GET"`, `"POST"`, …).
    pub fn method(self) -> str
    /// Returns URL-decoded request path.
    pub fn path(self) -> str
    /// Returns raw query string (without leading `?`).
    pub fn raw_query(self) -> str
    /// Returns request body as UTF-8 string.
    pub fn body(self) -> str
    /// Returns raw binary request body bytes (NUL-safe).
    pub fn body_bytes(self) -> Bytes
    /// Returns client remote IP address.
    pub fn remote_addr(self) -> str
    /// Returns named route parameter `:name` or wildcard `*name`.
    pub fn param(self, name: str) -> str
    /// Returns query parameter `name`, or `""` if absent.
    pub fn query(self, name: str) -> str
    /// Returns query parameter `name`, or `default_val` if absent.
    pub fn query_or(self, name: str, default_val: str) -> str
    /// Parses query parameter `name` as `i64`, falling back to `default_val`.
    pub fn query_i64(self, name: str, default_val: i64) -> i64
    /// Returns request header `name` (case-insensitive), or `""`.
    pub fn header(self, name: str) -> str
    /// Returns cookie value `name` from the `Cookie` header, or `""`.
    pub fn cookie(self, name: str) -> str
    /// Parses the request body into a `JsonDoc`.
    pub fn json(self) -> JsonDoc
}

/// Fluent HTTP response builder returned from route handlers.
pub struct Response

impl Response {
    /// Creates a response with HTTP `status`, `content_type`, and `body`.
    pub fn new(status: i64, content_type: str, body: str) -> Response
    /// Creates a binary-safe response with HTTP `status`, `content_type`, and raw `Bytes` body.
    pub fn bytes(status: i64, content_type: str, body: Bytes) -> Response
    /// Creates an HTML response (`Response.html(body)` defaults to 200, or `Response.html(status, body)`).
    pub fn html(status: i64, body: str) -> Response
    /// Creates a JSON response (`Response.json(body)` defaults to 200, or `Response.json(status, body)`).
    pub fn json(status: i64, body: str) -> Response
    /// Creates a plain-text response (`Response.text(body)` defaults to 200, or `Response.text(status, body)`).
    pub fn text(status: i64, body: str) -> Response
    /// Creates an empty response (`Response.empty()` defaults to 204, or `Response.empty(status)`).
    pub fn empty(status: i64) -> Response
    /// Creates an HTTP redirect (`Response.redirect(location)` defaults to 302, or `Response.redirect(location, status)`).
    pub fn redirect(location: str, status: i64) -> Response
    /// Overrides the HTTP status code and returns `self` for chaining.
    pub fn status(mut self, code: i64) -> Response
    /// Adds response header `name: value` and returns `self` for chaining.
    pub fn header(mut self, name: str, value: str) -> Response
    /// Adds a `Set-Cookie: name=value` header and returns `self` for chaining.
    pub fn cookie(mut self, name: str, value: str) -> Response
}

/// Response returned by HTTP/HTTPS/HTTP2 clients (`http.get`, `http.post`, `http.request`, `HttpClient`).
pub struct HttpResp

impl HttpResp {
    /// Returns HTTP status code (e.g. `200`, `404`), or `0` on connection/TLS error.
    pub fn status(self) -> i64
    /// Returns `true` if `200 <= status() < 300`.
    pub fn ok(self) -> bool
    /// Returns decoded response body (handles HTTP/2 & HTTP/1.1 chunked transfer encoding automatically).
    pub fn body(self) -> str
    /// Returns raw decoded response body bytes (NUL-safe).
    pub fn body_bytes(self) -> Bytes
    /// Returns response header `name` (case-insensitive), or `""`.
    pub fn header(self, name: str) -> str
    /// Parses the response body into a `JsonDoc`.
    pub fn json(self) -> JsonDoc
}

// ===========================================================================
// Internal Pure-Grace Server Trampolines (WS, SSE, TLS 1.3 + HTTP/2 & HTTP/1.1)
// ===========================================================================

fn __http_ws_trampoline(user_cl: i64, req: Request, fd: i64, rx_bytes: Bytes) -> i64 {
    let ws_key = req.header("Sec-WebSocket-Key")
    var wsc = ws.accept_tcp(TcpStream.from_fd(fd), ws_key, rx_bytes)
    if wsc.is_open() {
        let _ = __rt.http_call_2arg(user_cl, req, wsc)
    }
    wsc.close()
    0
}

fn __http_sse_trampoline(user_cl: i64, req: Request, fd: i64, unused: i64) -> i64 {
    var ssew = SseWriter.from_raw_fd(fd)
    if ssew.is_open() {
        let _ = __rt.http_call_2arg(user_cl, req, ssew)
    }
    ssew.close()
    0
}

fn http_find_crlfcrlf(buf: Bytes) -> i64 {
    let n = buf.len()
    var i: i64 = 0
    while i + 3 < n {
        if buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 { return i }
        i += 1
    }
    -1
}

fn http_find_hdr_ci(hdrs: str, target_lower: str) -> str {
    let lines = str.split(hdrs, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let ln = str.trim(lines.get(i))
        let col = str.find(ln, ":")
        if col > 0 {
            let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
            if str.eq(k, target_lower) {
                return str.trim(str.slice(ln, col + 1, str.len(ln)))
            }
        }
        i += 1
    }
    ""
}

fn http_status_reason(code: i64) -> str {
    if code == 200 { return "OK" }
    if code == 201 { return "Created" }
    if code == 204 { return "No Content" }
    if code == 301 { return "Moved Permanently" }
    if code == 302 { return "Found" }
    if code == 304 { return "Not Modified" }
    if code == 400 { return "Bad Request" }
    if code == 401 { return "Unauthorized" }
    if code == 403 { return "Forbidden" }
    if code == 404 { return "Not Found" }
    if code == 405 { return "Method Not Allowed" }
    if code == 413 { return "Payload Too Large" }
    if code == 429 { return "Too Many Requests" }
    if code == 500 { return "Internal Server Error" }
    if code == 502 { return "Bad Gateway" }
    if code == 503 { return "Service Unavailable" }
    "OK"
}

fn __http_tls_conn_entry(app: HttpServer, fd: i64, remote_ip: str, scfg: TlsServerConfig) -> i64 {
    var conn = TlsStream.accept_fd(fd, scfg)
    if !conn.is_valid() {
        conn.close_and_recycle()
        return 0
    }

    // 1. Multiplexed HTTP/2 over TLS 1.3 (ALPN "h2")
    if str.eq(conn.alpn(), "h2") {
        var h2s = H2ServerConn.accept_tls(conn)
        if !h2s.is_valid() { h2s.close(); return 0 }
        while h2s.is_valid() {
            let hreq = h2s.read_request()
            if !hreq.ok { break }
            let resp = __rt.http_eval_raw(app, hreq.method, hreq.path, hreq.headers_raw, hreq.body, remote_ip)
            let st = __rt.http_resp_get_status(resp)
            let ct = __rt.http_resp_get_ctype(resp)
            let ex = __rt.http_resp_get_extra_headers(resp)
            let bd = __rt.http_resp_get_body_bytes(resp)
            if !h2s.send_response(hreq.stream_id, st, ct, ex, bd) { break }
        }
        h2s.close()
        return 0
    }

    // 2. HTTP/1.1 Keep-Alive (+ wss:// WebSockets & HTTPS SSE) over TLS 1.3
    var rx = Bytes.with_capacity(8192)
    var out_wire = Bytes.with_capacity(8192)
    while true {
        let rc = __rt.http_eval_h1_wire(app, rx, remote_ip, out_wire)
        if rc == 0 {
            let nr = conn.read_into(mut rx, 8192)
            if nr <= 0 { break }
            continue
        }
        if rc == 1 {
            if !conn.write_all(out_wire) { break }
            continue
        }
        if rc == 2 {
            let _ = conn.write_all(out_wire)
            break
        }
        if rc == -2 {
            // Matched WebSocket (wss://) or HTTPS SSE upgrade route
            let hdr_end = http_find_crlfcrlf(rx)
            if hdr_end < 0 { break }
            let raw_hdr = rx.slice_str(0, hdr_end)
            let first_nl = str.find(raw_hdr, "\r\n")
            let req_line = if first_nl > 0 { str.slice(raw_hdr, 0, first_nl) } else { raw_hdr }
            let hdrs_only = if first_nl > 0 && first_nl + 2 <= str.len(raw_hdr) {
                str.slice(raw_hdr, first_nl + 2, str.len(raw_hdr))
            } else { "" }
            let sp1 = str.find(req_line, " ")
            if sp1 <= 0 { break }
            let method = str.slice(req_line, 0, sp1)
            let after_m = str.slice(req_line, sp1 + 1, str.len(req_line))
            let sp2 = str.find(after_m, " ")
            let target = if sp2 > 0 { str.slice(after_m, 0, sp2) } else { after_m }
            let cl_str = http_find_hdr_ci(hdrs_only, "content-length")
            let content_len = if str.len(cl_str) > 0 { str.parse_i64_or(cl_str, 0) } else { 0 }
            let body_off = hdr_end + 4
            var body = Bytes.new()
            if content_len > 0 && rx.len() >= body_off + content_len {
                body.push_bytes_slice(rx, body_off, content_len)
            }
            rx.shift_front(body_off + content_len)

            var meta = Vec.with_capacity(4)
            if __rt.http_match_upgrade_raw(app, method, target, hdrs_only, body, remote_ip, mut meta) != 0 {
                let ukind = meta[0]
                let ureq = meta[1]
                let ucl = meta[2]
                if ukind == 1 {
                    let ws_key = http_find_hdr_ci(hdrs_only, "sec-websocket-key")
                    var wsc = ws.accept_tls(mut conn, ws_key, rx)
                    if wsc.is_open() { let _ = __rt.http_call_2arg(ucl, ureq, wsc) }
                    wsc.close()
                } else {
                    var ssew = SseWriter.from_tls(conn)
                    if ssew.is_open() { let _ = __rt.http_call_2arg(ucl, ureq, ssew) }
                    ssew.close()
                }
                __rt.http_req_free_raw(ureq)
                return 0
            }
        }
        break
    }
    conn.close_and_recycle()
    0
}

// ===========================================================================
// Pure-Grace HTTPS (TLS 1.3 + HTTP/2 ALPN "h2" / HTTP/1.1) Client Engine
// ===========================================================================

struct ParsedHttpUrl {
    pub ok: bool,
    pub is_tls: bool,
    pub host: str,
    pub port: i64,
    pub path: str,
    pub host_hdr: str,
}

fn http_parse_url(url: str) -> ParsedHttpUrl {
    var is_tls = false
    var rest = url
    if str.starts_with(url, "https://") {
        is_tls = true
        rest = str.slice(url, 8, str.len(url))
    } else if str.starts_with(url, "http://") {
        is_tls = false
        rest = str.slice(url, 7, str.len(url))
    } else {
        return ParsedHttpUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
    }
    var slash = str.find(rest, "/")
    let qm = str.find(rest, "?")
    if qm >= 0 && (slash < 0 || qm < slash) { slash = qm }

    var authority = rest
    var path: str = "/"
    if slash >= 0 {
        authority = str.slice(rest, 0, slash)
        path = str.slice(rest, slash, str.len(rest))
        if str.starts_with(path, "?") { path = str.concat("/", path) }
    }
    if str.len(authority) == 0 {
        return ParsedHttpUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
    }
    var host = authority
    var port: i64 = if is_tls { 443 } else { 80 }
    if str.starts_with(authority, "[") {
        let rb = str.find(authority, "]")
        if rb > 1 {
            host = str.slice(authority, 1, rb)
            if rb + 1 < str.len(authority) && str.byte_at(authority, rb + 1) == 58 {
                port = str.parse_i64_or(str.slice(authority, rb + 2, str.len(authority)), 0)
            }
        }
    } else {
        let colon = str.rfind(authority, ":")
        if colon > 0 {
            host = str.slice(authority, 0, colon)
            port = str.parse_i64_or(str.slice(authority, colon + 1, str.len(authority)), 0)
        }
    }
    if port <= 0 || port > 65535 {
        return ParsedHttpUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
    }
    var host_hdr = host
    if (is_tls && port != 443) || (!is_tls && port != 80) {
        host_hdr = str.concat(host, str.concat(":", str.from_i64(port)))
    }
    ParsedHttpUrl {
        ok: true,
        is_tls: is_tls,
        host: str.concat(host, ""),
        port: port,
        path: str.concat(path, ""),
        host_hdr: str.concat(host_hdr, ""),
    }
}

fn http_dechunk_bytes(src: Bytes, off: i64, len: i64) -> Bytes {
    var out = Bytes.with_capacity(len)
    var p = off
    let end = off + len
    while p < end {
        var nl = p
        while nl + 1 < end && !(src[nl] == 13 && src[nl + 1] == 10) { nl += 1 }
        if nl + 1 >= end { break }
        var csz: i64 = 0
        var i = p
        while i < nl {
            let c = src[i]
            var d: i64 = -1
            if c >= 48 && c <= 57 { d = c - 48 }
            else if c >= 65 && c <= 70 { d = c - 55 }
            else if c >= 97 && c <= 102 { d = c - 87 }
            else { break }
            csz = (csz << 4) | d
            i += 1
        }
        p = nl + 2
        if csz <= 0 { break }
        if p + csz > end { csz = end - p }
        out.push_bytes_slice(src, p, csz)
        p += csz
        if p + 2 <= end && src[p] == 13 && src[p + 1] == 10 { p += 2 }
    }
    out
}

fn http_do_https_once(
    method: str, url: str, body: str, ctype: str, extra_hdrs: str, tls_cfg: TlsConfig
) -> HttpResp {
    let u = http_parse_url(url)
    if !u.ok { return __rt.http_cresp_from_parts(0, "", Bytes.new()) }

    var ts = TlsStream.connect_config(u.host, u.port, tls_cfg)
    if !ts.is_valid() {
        return __rt.http_cresp_from_parts(0, "", Bytes.new())
    }

    // 1. Negotiated HTTP/2 (ALPN "h2") -> multiplexed pure-Grace H2Client!
    if str.eq(ts.alpn(), "h2") {
        var h2c = H2Client.from_tls(ts)
        if !h2c.is_valid() { h2c.close(); return __rt.http_cresp_from_parts(0, "", Bytes.new()) }
        var hdr_sb = StringBuilder.with_capacity(256)
        if str.len(ctype) > 0 {
            hdr_sb.push_str("content-type: "); hdr_sb.push_str(ctype); hdr_sb.push_str("\r\n")
        }
        if str.len(extra_hdrs) > 0 {
            hdr_sb.push_str(extra_hdrs)
            if !str.ends_with(extra_hdrs, "\r\n") { hdr_sb.push_str("\r\n") }
        }
        let r = h2c.request(method, u.path, u.host_hdr, hdr_sb.finish(), Bytes.from_str(body))
        h2c.close()
        if !r.ok { return __rt.http_cresp_from_parts(0, "", Bytes.new()) }
        return __rt.http_cresp_from_parts(r.status, r.headers_raw, r.body)
    }

    // 2. HTTP/1.1 over TLS 1.3
    var req_sb = StringBuilder.with_capacity(384 + str.len(body))
    req_sb.push_str(method); req_sb.push_str(" "); req_sb.push_str(u.path); req_sb.push_str(" HTTP/1.1\r\n")
    req_sb.push_str("Host: "); req_sb.push_str(u.host_hdr); req_sb.push_str("\r\n")
    req_sb.push_str("User-Agent: Grace/0.3.1\r\n")
    req_sb.push_str("Accept: */*\r\n")
    req_sb.push_str("Connection: close\r\n")
    if str.len(ctype) > 0 {
        req_sb.push_str("Content-Type: "); req_sb.push_str(ctype); req_sb.push_str("\r\n")
    }
    if str.len(body) > 0 || str.eq(method, "POST") || str.eq(method, "PUT") || str.eq(method, "PATCH") {
        req_sb.push_str("Content-Length: "); req_sb.push_i64(str.len(body)); req_sb.push_str("\r\n")
    }
    if str.len(extra_hdrs) > 0 {
        req_sb.push_str(extra_hdrs)
        if !str.ends_with(extra_hdrs, "\r\n") { req_sb.push_str("\r\n") }
    }
    req_sb.push_str("\r\n")
    if str.len(body) > 0 { req_sb.push_str(body) }

    if !ts.write_str(req_sb.finish()) {
        ts.close()
        return __rt.http_cresp_from_parts(0, "", Bytes.new())
    }

    var raw = Bytes.with_capacity(4096)
    var hdr_end: i64 = -1
    while hdr_end < 0 {
        if raw.len() > 65536 { ts.close(); return __rt.http_cresp_from_parts(0, "", Bytes.new()) }
        let nr = ts.read_into(mut raw, 8192)
        if nr <= 0 { break }
        hdr_end = http_find_crlfcrlf(raw)
    }
    if hdr_end < 0 {
        ts.close()
        return __rt.http_cresp_from_parts(0, "", Bytes.new())
    }

    let hdr_block = raw.slice_str(0, hdr_end)
    let first_nl = str.find(hdr_block, "\r\n")
    let status_line = if first_nl > 0 { str.slice(hdr_block, 0, first_nl) } else { hdr_block }
    let hdrs_only = if first_nl > 0 && first_nl + 2 <= str.len(hdr_block) {
        str.slice(hdr_block, first_nl + 2, str.len(hdr_block))
    } else { "" }

    var code: i64 = 0
    let sp1 = str.find(status_line, " ")
    if sp1 > 0 && sp1 + 4 <= str.len(status_line) {
        code = str.parse_i64_or(str.slice(status_line, sp1 + 1, sp1 + 4), 0)
    }

    let te = str.to_lower(http_find_hdr_ci(hdrs_only, "transfer-encoding"))
    let is_chunked = str.contains(te, "chunked")
    let cl_str = http_find_hdr_ci(hdrs_only, "content-length")
    let has_cl = str.len(cl_str) > 0
    let content_len = if has_cl { str.parse_i64_or(cl_str, 0) } else { -1 }

    let body_off = hdr_end + 4
    if !str.eq(method, "HEAD") && code != 204 && code != 304 {
        if has_cl && content_len >= 0 {
            while raw.len() < body_off + content_len {
                let nr = ts.read_into(mut raw, 16384)
                if nr <= 0 { break }
            }
        } else {
            while true {
                let nr = ts.read_into(mut raw, 16384)
                if nr <= 0 { break }
            }
        }
    }
    ts.close()

    var resp_body = Bytes.new()
    if raw.len() > body_off {
        let avail = raw.len() - body_off
        if is_chunked {
            resp_body = http_dechunk_bytes(raw, body_off, avail)
        } else if has_cl && content_len >= 0 && content_len < avail {
            resp_body.push_bytes_slice(raw, body_off, content_len)
        } else {
            resp_body.push_bytes_slice(raw, body_off, avail)
        }
    }
    __rt.http_cresp_from_parts(code, hdrs_only, resp_body)
}

// Where a redirect from `from` to `location` leads, or an invalid `Url` if it must not be followed:
// to anything but http(s), or from https to http, where the request could be read and changed.
fn http_redirect_target(from: Url, location: str) -> Url {
    let to = from.resolve(location)
    let secure = str.eq(to.scheme, "https")
    if !secure && (!str.eq(to.scheme, "http") || str.eq(from.scheme, "https")) { return Url.parse("") }
    if str.len(to.host) == 0 { return Url.parse("") }
    to.with_fragment("")
}

fn http_same_origin(a: Url, b: Url) -> bool {
    str.eq(a.scheme, b.scheme) && str.eq(a.host, b.host) && a.port_or_default() == b.port_or_default()
}

// The headers that another origin may see. Any name can carry a credential (`X-Api-Key`), so this
// keeps the ones that describe the request and drops the rest.
fn http_cross_origin_headers(hdrs: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(hdrs))
    let lines = str.split(hdrs, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let ln = str.trim(lines.get(i))
        i += 1
        let col = str.find(ln, ":")
        if col <= 0 { continue }
        let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
        if str.eq(k, "accept") || str.starts_with(k, "accept-") || str.starts_with(k, "content-") ||
            str.starts_with(k, "if-") || str.eq(k, "range") || str.eq(k, "user-agent") ||
            str.eq(k, "cache-control") || str.eq(k, "pragma") || str.eq(k, "connection")
        {
            sb.push_str(ln); sb.push_str("\r\n")
        }
    }
    sb.finish()
}

// ===========================================================================
// Ergonomic Modern `HttpClient` Builder (HTTPS, HTTP/2, Auth, SSE, WebSockets)
// ===========================================================================

/// Reusable HTTP/HTTPS/HTTP2 client with configurable TLS, default headers, auth, timeouts, SSE & WebSockets.
pub struct HttpClient {
    pub tls_cfg: TlsConfig,
    pub default_headers: str,
    pub max_redirects: i64,
    pub use_http2: bool,
    pub decompress: bool,
}

impl HttpClient {
    /// Creates an `HttpClient` with OS Root CA verification, TLS 1.3 + HTTP/2 ALPN (`h2,http/1.1`), auto gzip/deflate decompression, and 15s timeout.
    pub fn new() -> HttpClient {
        HttpClient {
            tls_cfg: TlsConfig.with_alpn("h2,http/1.1"),
            default_headers: "",
            max_redirects: 0,
            use_http2: true,
            decompress: true,
        }
    }

    /// Enables or disables automatic `Content-Encoding: gzip` / `deflate` response decompression.
    pub fn with_decompress(take self, enabled: bool) -> HttpClient {
        self.decompress = enabled
        self
    }

    /// Sets connect/read timeout in milliseconds.
    pub fn with_timeout(take self, timeout_ms: i64) -> HttpClient {
        self.tls_cfg.timeout_ms = timeout_ms
        self
    }

    /// Appends a default request header sent on every HTTP, SSE, and WebSocket call.
    pub fn with_header(take self, name: str, value: str) -> HttpClient {
        var sb = StringBuilder.with_capacity(str.len(self.default_headers) + str.len(name) + str.len(value) + 8)
        sb.push_str(self.default_headers)
        sb.push_str(name); sb.push_str(": "); sb.push_str(value); sb.push_str("\r\n")
        self.default_headers = sb.finish()
        self
    }

    /// Sets `Authorization: Bearer <token>` on every request.
    pub fn with_bearer(take self, token: str) -> HttpClient {
        self.with_header("Authorization", str.concat("Bearer ", token))
    }

    /// Pins TLS verification to a custom PEM Root CA bundle.
    pub fn with_ca_pem(take self, ca_pem: str) -> HttpClient {
        self.tls_cfg.ca_pem = str.concat(ca_pem, "")
        self.tls_cfg.verify_peer = true
        self
    }

    /// Disables or re-enables peer certificate verification (local dev/tests only).
    pub fn with_insecure_tls(take self, skip_verify: bool) -> HttpClient {
        self.tls_cfg.verify_peer = !skip_verify
        self
    }

    /// Enables (`"h2,http/1.1"`) or disables (`"http/1.1"`) HTTP/2 ALPN negotiation.
    pub fn with_http2(take self, enabled: bool) -> HttpClient {
        self.use_http2 = enabled
        self.tls_cfg.alpn_csv = if enabled { "h2,http/1.1" } else { "http/1.1" }
        self
    }

    /// Follows up to `max_hops` redirects (e.g. `5`; `0`, the default, follows none).
    ///
    /// At another scheme, host or port, only headers that describe the request are sent on (`Accept*`,
    /// `Content-*`, `If-*`, `Range`, `User-Agent`, caching): not `Authorization`, `Cookie` or custom ones.
    /// A redirect from https to http, to another scheme, or past `max_hops` is returned as the response.
    pub fn with_redirects(take self, max_hops: i64) -> HttpClient {
        self.max_redirects = max_hops
        self
    }

    fn merge_headers(self, extra: str) -> str {
        if str.len(self.default_headers) == 0 { return str.concat(extra, "") }
        if str.len(extra) == 0 { return str.concat(self.default_headers, "") }
        str.concat(self.default_headers, extra)
    }

    /// Sends an HTTP/HTTPS/HTTP2 request with custom method, body, content-type, and extra headers.
    pub fn request(self, method: str, url: str, body: str, content_type: str, extra_headers: str) -> HttpResp {
        var hdrs = self.merge_headers(extra_headers)
        var cur_url = url
        var cur_method = method
        var cur_body = body
        var hops: i64 = 0
        while true {
            let resp = if str.starts_with(cur_url, "https://") {
                http_do_https_once(cur_method, cur_url, cur_body, content_type, hdrs, self.tls_cfg)
            } else {
                __rt.http_request(cur_method, cur_url, cur_body, content_type, hdrs)
            }
            let st = resp.status()
            if hops < self.max_redirects && (st == 301 || st == 302 || st == 303 || st == 307 || st == 308) {
                let loc = resp.header("Location")
                let from = Url.parse(cur_url)
                let to = http_redirect_target(from, loc)
                if str.len(loc) > 0 && to.valid {
                    if !http_same_origin(from, to) { hdrs = http_cross_origin_headers(hdrs) }
                    cur_url = to.to_str()
                    if st == 303 || ((st == 301 || st == 302) && str.eq(cur_method, "POST")) {
                        cur_method = "GET"
                        cur_body = ""
                    }
                    hops += 1
                    continue
                }
            }
            if self.decompress {
                let enc = str.to_lower(str.trim(resp.header("Content-Encoding")))
                if str.eq(enc, "gzip") || str.eq(enc, "x-gzip") {
                    let raw_b = resp.body_bytes()
                    let dec = compress.gzip_decompress_checked(raw_b)
                    if dec.ok { __rt.http_cresp_set_body(resp, dec.data) }
                } else if str.eq(enc, "deflate") {
                    let raw_b = resp.body_bytes()
                    let dec = compress.zlib_decompress_checked(raw_b)
                    if dec.ok {
                        __rt.http_cresp_set_body(resp, dec.data)
                    } else {
                        let dec2 = compress.deflate_decompress_checked(raw_b)
                        if dec2.ok { __rt.http_cresp_set_body(resp, dec2.data) }
                    }
                }
            }
            return resp
        }
        __rt.http_cresp_from_parts(0, "", Bytes.new())
    }

    pub fn get(self, url: str) -> HttpResp {
        self.request("GET", url, "", "", "")
    }

    pub fn post(self, url: str, body: str, content_type: str) -> HttpResp {
        self.request("POST", url, body, content_type, "")
    }

    pub fn post_json(self, url: str, json_body: str) -> HttpResp {
        self.request("POST", url, json_body, "application/json", "")
    }

    /// Opens a streaming GET Server-Sent Events connection using this client's headers and TLS config.
    pub fn get_sse(self, url: str) -> SseStream {
        sse.request("GET", url, "", self.default_headers, self.tls_cfg)
    }

    /// Sends a POST JSON request and returns an incremental SSE token stream (ideal for OpenAI/Anthropic APIs).
    pub fn post_sse(self, url: str, json_body: str) -> SseStream {
        sse.request("POST", url, json_body, self.default_headers, self.tls_cfg)
    }

    /// Connects a WebSocket (`ws://` or `wss://`) using this client's headers and TLS config.
    pub fn ws(self, url: str) -> WsConn {
        ws.connect_config(url, self.default_headers, self.tls_cfg)
    }

    /// Opens a dedicated multiplexed HTTP/2 client connection over TLS 1.3 ALPN `"h2"`.
    pub fn open_h2(self, host: str, port: i64) -> H2Client {
        H2Client.connect_config(host, port, self.tls_cfg)
    }
}

// ===========================================================================
// Top-Level Ergonomic Functions (`http.get`, `http.post_json`, `http.get_sse`, ...)
// ===========================================================================

/// Serves static directory `root_dir` on `127.0.0.1:port`.
pub fn serve_dir(port: i64, root_dir: str) -> i64 with net.Listen + fs.Read {
    __rt.http_serve_dir(port, root_dir)
}

/// Performs an HTTP/HTTPS/HTTP2 GET request (`http://` or pure-Grace TLS 1.3 `https://`).
pub fn get(url: str) -> HttpResp {
    if str.starts_with(url, "https://") {
        return http_do_https_once("GET", url, "", "", "", TlsConfig.with_alpn("h2,http/1.1"))
    }
    __rt.http_request("GET", url, "", "", "")
}

/// Performs an HTTP/HTTPS/HTTP2 POST request with `body` and `content_type`.
pub fn post(url: str, body: str, content_type: str) -> HttpResp {
    if str.starts_with(url, "https://") {
        return http_do_https_once("POST", url, body, content_type, "", TlsConfig.with_alpn("h2,http/1.1"))
    }
    __rt.http_request("POST", url, body, content_type, "")
}

/// Performs an HTTP/HTTPS/HTTP2 POST request with `application/json` content type.
pub fn post_json(url: str, body: str) -> HttpResp {
    if str.starts_with(url, "https://") {
        return http_do_https_once("POST", url, body, "application/json", "", TlsConfig.with_alpn("h2,http/1.1"))
    }
    __rt.http_request("POST", url, body, "application/json", "")
}

/// Performs an HTTP/HTTPS/HTTP2 request with custom `method`, `body`, `content_type`, and optional extra `headers`.
pub fn request(method: str, url: str, body: str, content_type: str, headers: str) -> HttpResp {
    if str.starts_with(url, "https://") {
        return http_do_https_once(method, url, body, content_type, headers, TlsConfig.with_alpn("h2,http/1.1"))
    }
    __rt.http_request(method, url, body, content_type, headers)
}

/// Opens a streaming GET Server-Sent Events connection (`http://` or `https://`).
pub fn get_sse(url: str) -> SseStream {
    sse.connect(url)
}

/// Opens a streaming POST JSON Server-Sent Events connection (`http://` or `https://`, ideal for LLM token streaming).
pub fn post_sse(url: str, json_body: str, headers: str) -> SseStream {
    sse.post_json(url, json_body, headers)
}

/// Connects to a WebSocket endpoint (`ws://` or `wss://`).
pub fn ws_connect(url: str) -> WsConn {
    ws.connect(url)
}

/// Percent-encodes `s` per RFC 3986.
pub fn url_encode(s: str) -> str {
    __rt.http_url_encode(s)
}

/// Decodes percent-encoded URL/query string `s` (including `+` as space).
pub fn url_decode(s: str) -> str {
    __rt.http_url_decode(s)
}
