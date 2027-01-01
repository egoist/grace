// tests/std_http_sse_sqlite_tests.grace — Tests for:
//   1. std.http: Response.bytes (NUL-safe), Request.body_bytes, HttpResp.body_bytes,
//      HttpServer.max_body_bytes (413 Payload Too Large), start_bg_host, and HttpClient
//      automatic gzip/deflate decompression
//   2. std.sse: SseStream.header(), poll_readable(), read_body()/read_body_str() on
//      both non-200 error bodies and JSON dual-mode responses
//   3. std.net: is_private_ip() IPv4 & IPv6 SSRF classification
//   4. std.sqlite: PRAGMA temp_store, cache_size, journal_size_limit

use std.str
use std.http
use std.http.{HttpServer, Request, Response, HttpClient}
use std.sse
use std.net
use std.compress
use std.sqlite
use std.tls.{TlsConfig}

test "std.net.is_private_ip classifies IPv4 and IPv6 SSRF ranges accurately" {
    // Private / loopback / link-local / CGNAT / multicast / unspecified
    assert net.is_private_ip("127.0.0.1")
    assert net.is_private_ip("127.255.0.1")
    assert net.is_private_ip("10.0.0.1")
    assert net.is_private_ip("172.16.0.1")
    assert net.is_private_ip("172.31.255.254")
    assert net.is_private_ip("192.168.1.1")
    assert net.is_private_ip("169.254.169.254")
    assert net.is_private_ip("100.64.0.1")
    assert net.is_private_ip("0.0.0.0")
    assert net.is_private_ip("224.0.0.1")
    assert net.is_private_ip("::1")
    assert net.is_private_ip("[::1]")
    assert net.is_private_ip("::")
    assert net.is_private_ip("fc00::1")
    assert net.is_private_ip("fd12:3456::1")
    assert net.is_private_ip("fe80::1%eth0")
    assert net.is_private_ip("::ffff:127.0.0.1")
    assert net.is_private_ip("::ffff:169.254.169.254")

    // Public IPs
    assert !net.is_private_ip("1.1.1.1")
    assert !net.is_private_ip("8.8.8.8")
    assert !net.is_private_ip("172.32.0.1")
    assert !net.is_private_ip("100.128.0.1")
    assert !net.is_private_ip("2606:4700:4700::1111")
    assert !net.is_private_ip("::ffff:8.8.8.8")
}

test "std.http binary bodies, 413 max_body_bytes, start_bg_host, and auto gzip decompression" {
    var srv = HttpServer.new()
    srv.max_body_bytes(4096)

    srv.get("/bin", |_req: Request| -> Response {
        var b = Bytes.new()
        b.push(0x89); b.push(0x50); b.push(0x00); b.push(0x4E); b.push(0x00); b.push(0xFF)
        Response.bytes(200, "application/octet-stream", b)
    })

    srv.post("/echo-bytes", |req: Request| -> Response {
        let raw = req.body_bytes()
        Response.bytes(200, "application/octet-stream", raw)
    })

    srv.get("/gzipped", |_req: Request| -> Response {
        let gz = compress.gzip_compress_str("hello compressed world from grace!")
        Response.bytes(200, "text/plain; charset=utf-8", gz).header("Content-Encoding", "gzip")
    })

    srv.get("/deflated", |_req: Request| -> Response {
        let df = compress.zlib_compress_str("hello deflate world!")
        Response.bytes(200, "text/plain; charset=utf-8", df).header("Content-Encoding", "deflate")
    })

    let port = srv.start_bg_host("127.0.0.1", 0)
    assert port > 0
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    // 1. NUL-safe binary Response.bytes + HttpResp.body_bytes
    let client = HttpClient.new()
    let rbin = client.get(base + "/bin")
    assert rbin.status() == 200
    let bb = rbin.body_bytes()
    assert bb.len() == 6
    assert bb[0] == 0x89 && bb[2] == 0x00 && bb[4] == 0x00 && bb[5] == 0xFF

    // 2. Auto gzip & deflate decompression
    let rgz = client.get(base + "/gzipped")
    assert rgz.status() == 200
    assert str.eq(rgz.body(), "hello compressed world from grace!")

    let rdf = client.get(base + "/deflated")
    assert rdf.status() == 200
    assert str.eq(rdf.body(), "hello deflate world!")

    // 3. Opt-out raw compressed bytes
    let raw_client = HttpClient.new().with_decompress(false)
    let rraw = raw_client.get(base + "/gzipped")
    let raw_b = rraw.body_bytes()
    assert raw_b.len() > 10 && raw_b[0] == 0x1F && raw_b[1] == 0x8B

    // 4. Exceeding max_body_bytes returns 413 Payload Too Large cleanly
    var big = StringBuilder.with_capacity(5000)
    var i: i64 = 0
    while i < 5000 { big.push_byte(65); i += 1 }
    let r413 = client.post(base + "/echo-bytes", big.finish(), "text/plain")
    assert r413.status() == 413
}

fn seen_headers(req: Request) -> Response {
    Response.text(200, req.path() + "|" + req.header("Authorization") + "|" + req.header("Cookie") + "|" +
        req.header("X-Api-Key") + "|" + req.header("Accept-Language"))
}

test "HttpClient redirects keep credentials at their origin and resolve relative locations" {
    var other = HttpServer.new()
    other.get("/seen", |req: Request| -> Response { seen_headers(req) })
    other.get("/back", |req: Request| -> Response { Response.redirect(req.query("loc"), 302) })
    let other_port = other.start_bg_host("127.0.0.1", 0)
    assert other_port > 0
    defer { other.stop() }
    let other_host = "127.0.0.1:" + str.from_i64(other_port)

    var srv = HttpServer.new()
    srv.get("/a/seen", |req: Request| -> Response { seen_headers(req) })
    srv.get("/seen", |req: Request| -> Response { seen_headers(req) })
    srv.get("/a/loop", |_req: Request| -> Response { Response.redirect("loop", 302) })
    srv.get("/a/to", |req: Request| -> Response { Response.redirect(req.query("loc"), 302) })
    let port = srv.start_bg_host("127.0.0.1", 0)
    assert port > 0
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)
    let to = base + "/a/to?loc="

    let client = HttpClient.new().with_redirects(3).with_bearer("tok").with_header("Cookie", "c=1")
        .with_header("X-Api-Key", "key").with_header("Accept-Language", "fr")
    let all = "|Bearer tok|c=1|key|fr"

    // Relative to the directory, the root and the parent; fragments stay here
    assert str.eq(client.get(to + "seen").body(), "/a/seen" + all)
    assert str.eq(client.get(to + "/seen").body(), "/seen" + all)
    assert str.eq(client.get(to + "../seen%23part").body(), "/seen" + all)
    assert str.eq(client.get(to + base + "/seen").body(), "/seen" + all)

    // Another port is another origin, however the location names it
    assert str.eq(client.get(to + "http://" + other_host + "/seen").body(), "/seen||||fr")
    assert str.eq(client.get(to + "//" + other_host + "/seen").body(), "/seen||||fr")
    assert str.eq(client.request("GET", to + "//" + other_host + "/seen", "", "", "authorization: x\r\n").body(), "/seen||||fr")
    // What was dropped stays dropped when the other origin redirects back
    assert str.eq(client.get(to + "http://" + other_host + "/back%3Floc=" + base + "/seen").body(), "/seen||||fr")

    // What is not followed is the response
    assert client.get(to + "file:///etc/hostname").status() == 302
    assert client.get(to + "http:seen").status() == 302
    assert HttpClient.new().get(to + "/seen").status() == 302
    assert client.get(base + "/a/loop").status() == 302
}

test "std.sse SseStream exposes response headers, poll_readable, and error/JSON read_body" {
    var srv = HttpServer.new()
    srv.post("/err429", |_req: Request| -> Response {
        Response.json(429, "{\"error\":\"rate_limited\"}").header("Retry-After", "3")
    })
    srv.post("/mcp-json", |_req: Request| -> Response {
        Response.json(200, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}").header("Mcp-Session-Id", "sess-abc-123")
    })
    srv.sse("/events", |_req: Request, mut w: sse.SseWriter| {
        let _ = w.send_event("delta", "hello")
        let _ = w.send("[DONE]")
    })

    let port = srv.start_bg_host("127.0.0.1", 0)
    assert port > 0
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    // 1. Non-200 error response: read status, Retry-After header, and JSON error body
    var s_err = sse.post_json(base + "/err429", "{}", "")
    assert !s_err.is_valid()
    assert s_err.status() == 429
    assert str.eq(s_err.header("Retry-After"), "3")
    let err_body = s_err.read_body_str(4096)
    assert str.contains(err_body, "rate_limited")
    s_err.close()

    // 2. Dual-mode JSON/SSE response (MCP Streamable HTTP): custom Accept, Mcp-Session-Id header, read_body_str
    var s_mcp = sse.request(
        "POST",
        base + "/mcp-json",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}",
        "Accept: application/json, text/event-stream\r\n",
        TlsConfig.with_alpn("http/1.1"),
    )
    assert s_mcp.is_valid()
    assert s_mcp.status() == 200
    assert str.eq(s_mcp.header("Mcp-Session-Id"), "sess-abc-123")
    assert str.contains(s_mcp.header("Content-Type"), "application/json")
    let mcp_body = s_mcp.read_body_str(65536)
    assert str.contains(mcp_body, "\"ok\":true")
    s_mcp.close()

    // 3. Normal SSE stream with poll_readable
    var s_ev = sse.connect(base + "/events")
    assert s_ev.is_valid()
    assert s_ev.poll_readable(2000)
    let ev1 = s_ev.next()
    assert ev1.is_valid() && str.eq(ev1.event, "delta") && str.eq(ev1.data, "hello")
    let ev2 = s_ev.next()
    assert ev2.is_done()
    s_ev.close()
}

test "std.sqlite supports PRAGMA temp_store, cache_size, and journal_size_limit" {
    var db = sqlite.open_memory()
    assert db.exec("PRAGMA temp_store = MEMORY")
    let r1 = db.query("PRAGMA temp_store")
    assert r1.len() == 1 && r1.i64(0, 0) == 2

    assert db.exec("PRAGMA temp_store = FILE")
    assert db.query("PRAGMA temp_store").i64(0, 0) == 1

    assert db.exec("PRAGMA cache_size = -16000")
    let r2 = db.query("PRAGMA cache_size")
    assert r2.len() == 1 && r2.i64(0, 0) == -16000

    assert db.exec("PRAGMA journal_size_limit = 67108864")
    let r3 = db.query("PRAGMA journal_size_limit")
    assert r3.len() == 1 && r3.i64(0, 0) == 67108864

    // Invalid temp_store reports an error cleanly
    assert !db.exec("PRAGMA temp_store = BOGUS")

    // PRAGMA journal_mode = WAL / DELETE / MEMORY on :memory: succeeds and stays "memory" (matching SQLite)
    assert db.exec("PRAGMA journal_mode = WAL")
    assert db.query("PRAGMA journal_mode").str(0, 0) == "memory"
    assert db.exec("PRAGMA journal_mode = DELETE")
    assert db.query("PRAGMA journal_mode").str(0, 0) == "memory"
    assert !db.exec("PRAGMA journal_mode = BOGUS")
    db.close()
}
