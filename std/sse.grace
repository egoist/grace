//! Pure-Grace WHATWG Server-Sent Events (`std.sse`) — Streaming Client & Server.
//!
//! Designed for zero-latency LLM token streaming (OpenAI, Anthropic, Gemini) and
//! live real-time feeds over both `http://` and pure-Grace TLS 1.3 `https://`:
//! - Spec-compliant incremental WHATWG `SseParser` (multi-line `data:`, `event:`,
//!   persistent `id:`, `retry:`, comments `: ...`, `\r\n`/`\n`/`\r`, UTF-8 BOM)
//! - Incremental HTTP/1.1 `Transfer-Encoding: chunked` streaming decoder (delivers
//!   each token as soon as its TCP/TLS packet arrives without buffering the body)
//! - Ergonomic `sse.connect`, `sse.post_json`, `sse.request` clients
//! - Zero-buffering `SseWriter` server emitter over `TcpStream` or `TlsStream`

use std.str
use std.net.{TcpStream}
use std.tls.{TlsConfig, TlsStream}

/// A single decoded Server-Sent Event.
pub struct SseEvent {
    pub event: str,
    pub data: str,
    pub id: str,
    pub retry_ms: i64,
    pub ok: bool,
}

impl SseEvent {
    /// Returns `true` if this is a real event (not stream EOF / error).
    pub fn is_valid(self) -> bool { self.ok }

    /// Convenience helper for OpenAI/Anthropic-style LLM streams (`data: [DONE]`).
    pub fn is_done(self) -> bool {
        !self.ok || str.eq(str.trim(self.data), "[DONE]")
    }
}

fn sse_eof_event() -> SseEvent {
    SseEvent { event: "", data: "", id: "", retry_ms: -1, ok: false }
}

/// Incremental WHATWG EventSource parser. Feed arbitrary byte chunks and pop events.
pub struct SseParser {
    pub buf: Bytes,
    pub cur_event: str,
    pub cur_data: StringBuilder,
    pub has_data: bool,
    pub last_id: str,
    pub retry_ms: i64,
    pub bom_checked: bool,
}

impl SseParser {
    pub fn new() -> SseParser {
        SseParser {
            buf: Bytes.with_capacity(4096),
            cur_event: "",
            cur_data: StringBuilder.with_capacity(256),
            has_data: false,
            last_id: "",
            retry_ms: -1,
            bom_checked: false,
        }
    }

    pub fn feed(mut self, chunk: Bytes) {
        if chunk.len() > 0 { self.buf.push_bytes(chunk) }
    }

    pub fn feed_slice(mut self, chunk: Bytes, off: i64, len: i64) {
        if len > 0 { self.buf.push_bytes_slice(chunk, off, len) }
    }

    pub fn feed_str(mut self, s: str) {
        if str.len(s) > 0 { self.buf.push_str(s) }
    }

    /// Parses and returns the next complete `SseEvent`, or an invalid (`!ev.ok`)
    /// event when more bytes must be fed.
    pub fn next_event(mut self) -> SseEvent {
        // Strip optional UTF-8 BOM (EF BB BF) once at start of stream
        if !self.bom_checked && self.buf.len() >= 3 {
            self.bom_checked = true
            if self.buf[0] == 0xEF && self.buf[1] == 0xBB && self.buf[2] == 0xBF {
                self.buf.shift_front(3)
            }
        }

        while true {
            // Find next line ending (\r\n, \n, or \r)
            let n = self.buf.len()
            var eol: i64 = -1
            var eol_len: i64 = 0
            var i: i64 = 0
            while i < n {
                let b = self.buf[i]
                if b == 10 { // \n
                    eol = i; eol_len = 1; break
                }
                if b == 13 { // \r or \r\n
                    if i + 1 < n {
                        eol = i
                        eol_len = if self.buf[i + 1] == 10 { 2 } else { 1 }
                        break
                    }
                    // Wait for next byte to distinguish standalone \r from \r\n
                    return sse_eof_event()
                }
                i += 1
            }
            if eol < 0 { return sse_eof_event() }

            let nul_pos = self.buf.find_byte(0, 0)
            let line_has_nul = nul_pos >= 0 && nul_pos < eol
            let line = self.buf.slice_str(0, eol)
            self.buf.shift_front(eol + eol_len)

            // Blank line dispatches accumulated event (WHATWG §9.2.6)
            if str.len(line) == 0 {
                if self.has_data {
                    let ev_name = if str.len(self.cur_event) > 0 {
                        str.concat(self.cur_event, "")
                    } else {
                        "message"
                    }
                    let ev_data = self.cur_data.finish()
                    self.cur_event = ""
                    self.cur_data.clear()
                    self.has_data = false
                    return SseEvent {
                        event: ev_name,
                        data: ev_data,
                        id: str.concat(self.last_id, ""),
                        retry_ms: self.retry_ms,
                        ok: true,
                    }
                }
                self.cur_event = ""
                continue
            }

            // Comment line starting with ':'
            if str.byte_at(line, 0) == 58 { continue }

            let colon = str.find(line, ":")
            var field = line
            var val: str = ""
            if colon >= 0 {
                field = str.slice(line, 0, colon)
                var vstart = colon + 1
                if vstart < str.len(line) && str.byte_at(line, vstart) == 32 {
                    vstart += 1 // strip at most ONE leading space per spec
                }
                val = str.slice(line, vstart, str.len(line))
            }

            if str.eq(field, "data") {
                if self.has_data { self.cur_data.push_byte(10) }
                self.cur_data.push_str(val)
                self.has_data = true
            } else if str.eq(field, "event") {
                self.cur_event = str.concat(val, "")
            } else if str.eq(field, "id") {
                // Ignore id field if the raw line contained a NUL byte (U+0000) per WHATWG spec
                if !line_has_nul {
                    self.last_id = str.concat(val, "")
                }
            } else if str.eq(field, "retry") {
                // Accept only ASCII digits
                let vn = str.len(val)
                if vn > 0 {
                    var all_d = true
                    var di: i64 = 0
                    while di < vn {
                        let c = str.byte_at(val, di)
                        if c < 48 || c > 57 { all_d = false; break }
                        di += 1
                    }
                    if all_d { self.retry_ms = str.parse_i64_or(val, -1) }
                }
            }
        }
        sse_eof_event()
    }
}

// ===========================================================================
// Streaming HTTP/HTTPS SSE Client (`SseStream`)
// ===========================================================================

struct SseUrl {
    pub ok: bool,
    pub is_tls: bool,
    pub host: str,
    pub port: i64,
    pub path: str,
    pub host_hdr: str,
}

fn sse_parse_url(url: str) -> SseUrl {
    var is_tls = false
    var rest = url
    if str.starts_with(url, "https://") {
        is_tls = true
        rest = str.slice(url, 8, str.len(url))
    } else if str.starts_with(url, "http://") {
        is_tls = false
        rest = str.slice(url, 7, str.len(url))
    } else {
        return SseUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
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
        return SseUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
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
        return SseUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
    }
    var host_hdr = host
    if (is_tls && port != 443) || (!is_tls && port != 80) {
        host_hdr = str.concat(host, str.concat(":", str.from_i64(port)))
    }
    SseUrl {
        ok: true,
        is_tls: is_tls,
        host: str.concat(host, ""),
        port: port,
        path: str.concat(path, ""),
        host_hdr: str.concat(host_hdr, ""),
    }
}

fn sse_empty_tls() -> TlsStream {
    TlsStream {
        sock: TcpStream.from_fd(-1),
        ok: false,
        eof: true,
        cipher: 0,
        alpn_proto: "",
        peer_cn: "",
        err: "",
        rx_wire: Bytes.new(),
        rx_app: Bytes.new(),
        hs_buf: Bytes.new(),
        tx_inner: Bytes.new(),
        tx_hdr: Bytes.new(),
        tx_ct: Bytes.new(),
        tx_wire: Bytes.new(),
        rx_aad: Bytes.new(),
        rx_ct: Bytes.new(),
        rx_inner: Bytes.new(),
        nonce_buf: Bytes.new(),
        r_secret: Bytes.new(),
        w_secret: Bytes.new(),
        r_key: Bytes.new(),
        r_iv: Bytes.new(),
        w_key: Bytes.new(),
        w_iv: Bytes.new(),
        r_seq: 0,
        w_seq: 0,
        encrypted_r: false,
        encrypted_w: false,
    }
}

fn sse_find_crlfcrlf(buf: Bytes) -> i64 {
    let n = buf.len()
    var i: i64 = 0
    while i + 3 < n {
        if buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 { return i }
        i += 1
    }
    -1
}

fn sse_find_crlf(buf: Bytes) -> i64 {
    let n = buf.len()
    var i: i64 = 0
    while i + 1 < n {
        if buf[i] == 13 && buf[i + 1] == 10 { return i }
        i += 1
    }
    -1
}

fn sse_parse_hex_size(s: str) -> i64 {
    var v: i64 = 0
    let n = str.len(s)
    var i: i64 = 0
    var saw = false
    while i < n {
        let c = str.byte_at(s, i)
        if c == 59 || c == 32 || c == 9 { break } // ';' chunk extension
        var d: i64 = -1
        if c >= 48 && c <= 57 { d = c - 48 }
        else if c >= 65 && c <= 70 { d = c - 55 }
        else if c >= 97 && c <= 102 { d = c - 87 }
        else { return -1 }
        v = (v << 4) | d
        saw = true
        i += 1
    }
    if saw { v } else { -1 }
}

/// Live streaming SSE client over `http://` or pure-Grace TLS 1.3 `https://`.
pub struct SseStream {
    pub is_tls: bool,
    pub tcp: TcpStream,
    pub tls: TlsStream,
    pub raw_rx: Bytes,
    pub parser: SseParser,
    pub status_code: i64,
    pub resp_headers: str,
    pub chunked: bool,
    pub chunk_rem: i64,      // -1 = expecting chunk size line, -2 = expecting trailing \r\n after chunk
    pub content_rem: i64,    // >= 0 if Content-Length bounded, -1 if unbounded
    pub ok: bool,
    pub eof: bool,
    pub err: str,
}

fn sse_failed(status: i64, err: str) -> SseStream {
    SseStream {
        is_tls: false,
        tcp: TcpStream.from_fd(-1),
        tls: sse_empty_tls(),
        raw_rx: Bytes.new(),
        parser: SseParser.new(),
        status_code: status,
        resp_headers: "",
        chunked: false,
        chunk_rem: -1,
        content_rem: -1,
        ok: false,
        eof: true,
        err: str.concat(err, ""),
    }
}

fn sse_read_raw(mut s: SseStream, max_n: i64) -> i64 {
    if s.is_tls { return s.tls.read_into(mut s.raw_rx, max_n) }
    s.tcp.read_into(mut s.raw_rx, max_n)
}

fn sse_drain_wire_to_parser(mut s: SseStream) {
    if !s.chunked {
        if s.raw_rx.len() > 0 {
            var take_n = s.raw_rx.len()
            if s.content_rem >= 0 && take_n > s.content_rem { take_n = s.content_rem }
            if take_n > 0 {
                s.parser.feed_slice(s.raw_rx, 0, take_n)
                s.raw_rx.shift_front(take_n)
                if s.content_rem >= 0 {
                    s.content_rem -= take_n
                    if s.content_rem == 0 { s.eof = true }
                }
            }
        }
        return
    }

    // Incremental RFC 9112 chunked transfer decoder
    while !s.eof && s.raw_rx.len() > 0 {
        if s.chunk_rem == -1 {
            let nl = sse_find_crlf(s.raw_rx)
            if nl < 0 { break }
            let sz_str = s.raw_rx.slice_str(0, nl)
            s.raw_rx.shift_front(nl + 2)
            let sz = sse_parse_hex_size(sz_str)
            if sz < 0 { s.eof = true; s.err = "sse_bad_chunk_size"; break }
            if sz == 0 { s.eof = true; break }
            s.chunk_rem = sz
        } else if s.chunk_rem == -2 {
            if s.raw_rx.len() < 2 { break }
            s.raw_rx.shift_front(2) // consume trailing \r\n
            s.chunk_rem = -1
        } else {
            var take_n = s.raw_rx.len()
            if take_n > s.chunk_rem { take_n = s.chunk_rem }
            if take_n > 0 {
                s.parser.feed_slice(s.raw_rx, 0, take_n)
                s.raw_rx.shift_front(take_n)
                s.chunk_rem -= take_n
            }
            if s.chunk_rem == 0 { s.chunk_rem = -2 }
        }
    }
}

impl SseStream {
    pub fn is_valid(self) -> bool { self.ok }
    pub fn status(self) -> i64 { self.status_code }
    pub fn last_event_id(self) -> str { str.concat(self.parser.last_id, "") }
    pub fn last_error(self) -> str { str.concat(self.err, "") }

    /// Case-insensitive HTTP response header lookup (e.g. `"Content-Type"`, `"Mcp-Session-Id"`, `"Retry-After"`).
    pub fn header(self, name: str) -> str {
        if str.len(name) == 0 || str.len(self.resp_headers) == 0 { return "" }
        let want = str.to_lower(name)
        let lines = str.split(self.resp_headers, "\n")
        var i: i64 = 1
        while i < lines.len() {
            let ln = str.trim(lines.get(i))
            let col = str.find(ln, ":")
            if col > 0 {
                let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
                if str.eq(k, want) {
                    return str.trim(str.slice(ln, col + 1, str.len(ln)))
                }
            }
            i += 1
        }
        ""
    }

    /// Returns `true` if buffered bytes or socket data are ready within `timeout_ms` (enables cancellable SSE loops).
    pub fn poll_readable(self, timeout_ms: i64) -> bool {
        if self.raw_rx.len() > 0 || self.parser.buf.len() > 0 || self.eof { return true }
        if self.is_tls {
            if self.tls.rx_app.len() > 0 || self.tls.rx_wire.len() > 0 || self.tls.eof { return true }
            return self.tls.sock.poll_readable(timeout_ms)
        }
        self.tcp.poll_readable(timeout_ms)
    }

    /// Drains the decoded HTTP response body (chunked or content-length) up to `max_bytes`.
    /// Works for both non-2xx error bodies and non-SSE responses (e.g. JSON replies).
    pub fn read_body(mut self, max_bytes: i64) -> Bytes {
        let lim = if max_bytes > 0 { max_bytes } else { 1048576 }
        var out = Bytes.with_capacity(if lim < 4096 { lim } else { 4096 })
        while out.len() < lim {
            sse_drain_wire_to_parser(mut self)
            if self.parser.buf.len() > 0 {
                var take_n = self.parser.buf.len()
                if out.len() + take_n > lim { take_n = lim - out.len() }
                if take_n > 0 {
                    out.push_bytes_slice(self.parser.buf, 0, take_n)
                    self.parser.buf.shift_front(take_n)
                }
                if out.len() >= lim { break }
            }
            if self.eof { break }
            let n = sse_read_raw(mut self, 4096)
            if n <= 0 { self.eof = true; break }
        }
        out
    }

    /// Drains the decoded HTTP response body as a UTF-8 string (up to `max_bytes`).
    pub fn read_body_str(mut self, max_bytes: i64) -> str {
        self.read_body(max_bytes).to_str()
    }

    /// Blocks until the next Server-Sent Event arrives (or returns `!ev.ok` on stream EOF).
    pub fn next(mut self) -> SseEvent {
        if !self.ok { return sse_eof_event() }
        while true {
            sse_drain_wire_to_parser(mut self)
            let ev = self.parser.next_event()
            if ev.ok { return ev }
            if self.eof { return sse_eof_event() }

            let n = sse_read_raw(mut self, 4096)
            if n <= 0 {
                self.eof = true
                // Flush any trailing line without terminating newline
                if self.parser.buf.len() > 0 {
                    self.parser.feed_str("\n\n")
                    let final_ev = self.parser.next_event()
                    if final_ev.ok { return final_ev }
                }
                return sse_eof_event()
            }
        }
        sse_eof_event()
    }

    pub fn close(mut self) {
        self.ok = false
        self.eof = true
        if self.is_tls { self.tls.close() } else { self.tcp.close() }
    }
}

/// Opens an SSE stream with arbitrary HTTP method, body, custom headers, and `TlsConfig`.
pub fn request(method: str, url: str, body: str, headers_raw: str, tls_cfg: TlsConfig) -> SseStream {
    let u = sse_parse_url(url)
    if !u.ok { return sse_failed(0, "sse_invalid_url") }

    var st = sse_failed(0, "")
    st.is_tls = u.is_tls
    st.ok = false
    st.eof = false

    if u.is_tls {
        var cfg = tls_cfg
        cfg.alpn_csv = "http/1.1"
        let ts = TlsStream.connect_config(u.host, u.port, cfg)
        if !ts.is_valid() { return sse_failed(0, str.concat("sse_tls_failed:", ts.last_error())) }
        st.tls = ts
    } else {
        let sock = TcpStream.connect_timeout(u.host, u.port, tls_cfg.timeout_ms)
        if !sock.is_valid() { return sse_failed(0, "sse_tcp_connect_failed") }
        st.tcp = sock
    }

    var sb = StringBuilder.with_capacity(512 + str.len(body))
    sb.push_str(method); sb.push_str(" "); sb.push_str(u.path); sb.push_str(" HTTP/1.1\r\n")
    sb.push_str("Host: "); sb.push_str(u.host_hdr); sb.push_str("\r\n")
    let lower_hdrs = str.to_lower(headers_raw)
    if !str.contains(lower_hdrs, "accept:") {
        sb.push_str("Accept: text/event-stream\r\n")
    }
    sb.push_str("Cache-Control: no-cache\r\n")
    if !str.contains(lower_hdrs, "user-agent:") {
        sb.push_str("User-Agent: Grace/0.5.2\r\n")
    }
    sb.push_str("Connection: close\r\n")
    if str.len(body) > 0 {
        if !str.contains(lower_hdrs, "content-type:") {
            sb.push_str("Content-Type: application/json\r\n")
        }
        sb.push_str("Content-Length: "); sb.push_i64(str.len(body)); sb.push_str("\r\n")
    }
    if str.len(headers_raw) > 0 {
        sb.push_str(headers_raw)
        if !str.ends_with(headers_raw, "\r\n") { sb.push_str("\r\n") }
    }
    sb.push_str("\r\n")
    if str.len(body) > 0 { sb.push_str(body) }

    let req_bytes = Bytes.from_str(sb.finish())
    let wrote = if st.is_tls { st.tls.write_all(req_bytes) } else { st.tcp.write_all(req_bytes) }
    if !wrote {
        st.close()
        return sse_failed(0, "sse_write_failed")
    }

    // Read HTTP response headers
    var hdr_end: i64 = -1
    while hdr_end < 0 {
        if st.raw_rx.len() > 65536 { st.close(); return sse_failed(0, "sse_headers_too_large") }
        let n = sse_read_raw(mut st, 4096)
        if n <= 0 { st.close(); return sse_failed(0, "sse_header_eof") }
        hdr_end = sse_find_crlfcrlf(st.raw_rx)
    }

    let hdrs = st.raw_rx.slice_str(0, hdr_end)
    st.raw_rx.shift_front(hdr_end + 4)
    st.resp_headers = str.concat(hdrs, "")

    // Parse status code from `HTTP/1.1 200 OK`
    let sp1 = str.find(hdrs, " ")
    var code: i64 = 0
    if sp1 > 0 && sp1 + 4 <= str.len(hdrs) {
        code = str.parse_i64_or(str.slice(hdrs, sp1 + 1, sp1 + 4), 0)
    }
    st.status_code = code

    let lines = str.split(hdrs, "\n")
    var li: i64 = 1
    while li < lines.len() {
        let ln = str.trim(lines.get(li))
        let col = str.find(ln, ":")
        if col > 0 {
            let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
            let v = str.to_lower(str.trim(str.slice(ln, col + 1, str.len(ln))))
            if str.eq(k, "transfer-encoding") && str.contains(v, "chunked") {
                st.chunked = true
            } else if str.eq(k, "content-length") {
                st.content_rem = str.parse_i64_or(v, -1)
            }
        }
        li += 1
    }

    st.ok = code >= 200 && code < 300
    if !st.ok {
        st.err = str.concat("sse_http_status_", str.from_i64(code))
    }
    st
}

/// Connects to a GET SSE endpoint (`http://` or `https://`).
pub fn connect(url: str) -> SseStream {
    request("GET", url, "", "", TlsConfig.with_alpn("http/1.1"))
}

/// Connects to a GET SSE endpoint with custom request headers.
pub fn connect_with_headers(url: str, headers_raw: str) -> SseStream {
    request("GET", url, "", headers_raw, TlsConfig.with_alpn("http/1.1"))
}

/// Sends a POST JSON request and returns an incremental SSE token stream (ideal for OpenAI/Anthropic APIs).
pub fn post_json(url: str, json_body: str, headers_raw: str) -> SseStream {
    request("POST", url, json_body, headers_raw, TlsConfig.with_alpn("http/1.1"))
}

// ===========================================================================
// Server-Side SSE Emitter (`SseWriter`)
// ===========================================================================

/// Server-side Server-Sent Events writer (flushes every event immediately over TCP or TLS).
pub struct SseWriter {
    pub is_tls: bool,
    pub tcp: TcpStream,
    pub tls: TlsStream,
    pub open: bool,
}

const SSE_RESPONSE_HEADERS: str = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache, no-transform\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n"

fn sse_writer_write(mut w: SseWriter, s: str) -> bool {
    if !w.open { return false }
    let ok = if w.is_tls {
        w.tls.write_str(s)
    } else {
        w.tcp.write_all(Bytes.from_str(s))
    }
    if !ok { w.open = false }
    ok
}

fn sse_append_data_lines(mut sb: StringBuilder, data: str) {
    if str.len(data) == 0 {
        sb.push_str("data: \n")
        return
    }
    let lines = str.split(data, "\n")
    var i: i64 = 0
    while i < lines.len() {
        var ln = lines.get(i)
        if str.ends_with(ln, "\r") { ln = str.slice(ln, 0, str.len(ln) - 1) }
        sb.push_str("data: "); sb.push_str(ln); sb.push_byte(10)
        i += 1
    }
}

impl SseWriter {
    /// Creates an `SseWriter` on a raw TCP fd and immediately emits the SSE HTTP response headers.
    pub fn from_raw_fd(fd: i64) -> SseWriter {
        var w = SseWriter {
            is_tls: false,
            tcp: TcpStream.from_fd(fd),
            tls: sse_empty_tls(),
            open: fd >= 0,
        }
        if w.open { let _ = sse_writer_write(mut w, SSE_RESPONSE_HEADERS) }
        w
    }

    /// Creates an `SseWriter` on a `TcpStream` (emitting headers immediately).
    pub fn from_tcp(sock: TcpStream) -> SseWriter {
        SseWriter.from_raw_fd(sock.fd)
    }

    /// Creates an `SseWriter` on an encrypted `TlsStream` (emitting headers immediately).
    pub fn from_tls(take stream: TlsStream) -> SseWriter {
        let ok = stream.is_valid()
        var w = SseWriter {
            is_tls: true,
            tcp: TcpStream.from_fd(-1),
            tls: stream,
            open: ok,
        }
        if w.open { let _ = sse_writer_write(mut w, SSE_RESPONSE_HEADERS) }
        w
    }

    pub fn is_open(self) -> bool { self.open }

    /// Emits a default `message` event with `data`.
    pub fn send(mut self, data: str) -> bool {
        var sb = StringBuilder.with_capacity(str.len(data) + 16)
        sse_append_data_lines(mut sb, data)
        sb.push_byte(10)
        sse_writer_write(mut self, sb.finish())
    }

    /// Emits a named event (`event: <name>\ndata: <data>\n\n`).
    pub fn send_event(mut self, event: str, data: str) -> bool {
        var sb = StringBuilder.with_capacity(str.len(event) + str.len(data) + 32)
        if str.len(event) > 0 { sb.push_str("event: "); sb.push_str(event); sb.push_byte(10) }
        sse_append_data_lines(mut sb, data)
        sb.push_byte(10)
        sse_writer_write(mut self, sb.finish())
    }

    /// Emits a full SSE frame with event name, event id, and data payload.
    pub fn send_full(mut self, event: str, id: str, data: str) -> bool {
        var sb = StringBuilder.with_capacity(str.len(event) + str.len(id) + str.len(data) + 48)
        if str.len(event) > 0 { sb.push_str("event: "); sb.push_str(event); sb.push_byte(10) }
        if str.len(id) > 0 { sb.push_str("id: "); sb.push_str(id); sb.push_byte(10) }
        sse_append_data_lines(mut sb, data)
        sb.push_byte(10)
        sse_writer_write(mut self, sb.finish())
    }

    /// Sends a reconnect interval hint (`retry: <ms>\n\n`).
    pub fn send_retry(mut self, ms: i64) -> bool {
        var sb = StringBuilder.with_capacity(32)
        sb.push_str("retry: "); sb.push_i64(ms); sb.push_str("\n\n")
        sse_writer_write(mut self, sb.finish())
    }

    /// Sends an SSE keep-alive comment (`: <text>\n\n`).
    pub fn comment(mut self, text: str) -> bool {
        var sb = StringBuilder.with_capacity(str.len(text) + 8)
        sb.push_str(": "); sb.push_str(text); sb.push_str("\n\n")
        sse_writer_write(mut self, sb.finish())
    }

    /// Closes the SSE stream cleanly.
    pub fn close(mut self) {
        self.open = false
        if self.is_tls { self.tls.close() } else { self.tcp.close() }
    }
}
