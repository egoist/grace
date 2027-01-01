# Guide: Async HTTP/1.1, HTTPS (TLS 1.3), HTTP/2, WebSockets & SSE

Grace implements HTTP and TLS in the standard library. The native backend compiles these modules alongside your program and uses the target operating system’s networking facilities.

- [std.http](../std/http.html) provides HTTP clients, route handlers and a multi-worker server. [std.net](../std/net.html) uses `io_uring` with an `epoll` fallback on Linux, `kqueue` on macOS and `WSAPoll` on Windows.
- [std.tls](../std/tls.html) implements TLS 1.3 and X.509 certificate handling in Grace. [std.h2](../std/h2.html) supports HTTP/2 over TLS with ALPN and cleartext HTTP/2 with prior knowledge.
- [std.ws](../std/ws.html) handles WebSocket framing and masking for `ws://` and `wss://`. [std.sse](../std/sse.html) provides streaming server-sent events.

## Building a REST JSON + SSR Server

Import `HttpServer`, `Request`, and `Response` from `std.http` and `JsonDoc` / `JsonBuilder` from `std.json`. Route handlers can be either named functions or capturing closures:

```grace
use std.str
use std.json.{JsonBuilder}
use std.http.{HttpServer, Request, Response}
use std.sync.{AtomicI64}

fn handle_user(req: Request) -> Response {
    let id = req.param("id")
    let role = req.query_or("role", "member")
    let limit = req.query_i64("limit", 20)

    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("id", id)
    jb.kv_str("role", role)
    jb.kv_i64("limit", limit)
    jb.end_obj()

    Response.json(200, jb.finish())
        .header("X-Service", "grace-api")
        .cookie("seen", id)
}

fn handle_echo(req: Request) -> Response {
    let doc = req.json()
    if !doc.is_valid() {
        return Response.json(400, "{\"error\":\"invalid json\"}")
    }
    let name = doc.get_str("name")
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", true)
    jb.kv_str("greeting", "hello, $name")
    jb.end_obj()
    Response.json(201, jb.finish())
}

fn main() -> i64 {
    let hits = AtomicI64.new(0)
    var app = HttpServer.new()
    app.cors("*")
    app.logger(true)

    // Capturing closure route sharing thread-safe AtomicI64 state
    app.get("/health", |req| {
        let n = hits.fetch_add(1) + 1
        Response.json(200, "{\"ok\":true,\"hits\":$n}")
    })

    // Named params (`:id`), wildcard tails (`*rest`), and SSR HTML
    app.get("/users/:id", handle_user)
    app.post("/echo", handle_echo)
    app.get("/files/*rest", |req| Response.text(req.param("rest")))
    app.get("/", |req| {
        let page = html {
            main#app {
                h1 { "Grace API" }
                p { "Zero dependencies. Native HTTP/1.1." }
            }
        }
        Response.html(page)
    })

    let _ = app.listen_host("127.0.0.1", 8080)
    0
}
```

## Request & Response Cheatsheet

### Reading Incoming `Request`s

- `req.method()`, `req.path()`, `req.raw_query()`, `req.body()`, `req.remote_addr()`
- `req.param("id")` — extracts `:id` or `*rest` route parameters
- `req.query("k")`, `req.query_or("k", "default")`, `req.query_i64("limit", 20)`
- `req.header("Authorization")` — case-insensitive header lookup
- `req.cookie("sid")` — parsed cookie value
- `req.json()` — parses request body into a `JsonDoc`

### Building `Response`s Fluently

- `Response.json(200, body)` or `Response.json(body)` (defaults to `200`)
- `Response.html(body)` / `Response.html(200, body)`
- `Response.text(body)` / `Response.text(200, body)`
- `Response.empty(204)` / `Response.redirect("/login", 302)`
- Chain `.status(code)`, `.header("Name", "Value")`, and `.cookie("k", "v; Path=/; HttpOnly")`

## Working With JSON (`std.json`)

- **Parsing**: `let doc = JsonDoc.parse(raw)` builds a flat structural tape. Query keys with `doc.is_valid()`, `doc.has_key("k")`, `doc.get_str("k")`, `doc.get_i64("k")`, `doc.get_bool("k")`, or nested dotted paths with `doc.get_path("user.profile.name")` and `doc.get_path_i64("items.0.id")`.
- **Building**: `JsonBuilder.new()` auto-escapes all strings and tracks commas cleanly across nested `begin_obj()`/`end_obj()` and `begin_arr()`/`end_arr()`.

## Integration-Testing Your Server Over Loopback TCP

Use `app.start_bg(0)` (ephemeral OS port) + `defer { app.stop() }` + `http.get` / `http.post_json` / `http.request` to write fast, reliable end-to-end HTTP tests that never collide on ports:

```grace
use std.str
use std.http
use std.http.{HttpServer, Request, Response}

test "loopback HTTP server and client round-trip" {
    var app = HttpServer.new()
    app.get("/hello/:name", |req| Response.json(200, "{\"hi\":\"${req.param("name")}\"}"))

    let port = app.start_bg(0)
    assert port > 0
    defer { app.stop() }

    let res = http.get("http://127.0.0.1:" + str.from_i64(port) + "/hello/Grace")
    assert res.ok()
    assert res.status() == 200
    assert res.json().get_str("hi") == "Grace"
}
```

See the full production-style examples in [examples/web_api_server.grace](https://github.com/egoist/grace/blob/master/examples/web_api_server.grace) and [examples/https_ai_stream_and_ws.grace](https://github.com/egoist/grace/blob/master/examples/https_ai_stream_and_ws.grace).

## Calling Real `https://` APIs (TLS 1.3 + HTTP/2)

`http.get`, `http.post`, `http.post_json` and `http.request` support both `http://` and `https://`. HTTPS requests offer `h2` and `http/1.1` through ALPN. For certificate verification, Grace looks for a PEM bundle in `GRACE_CA_FILE`, then `SSL_CERT_FILE`, then the platform’s trust store.

```grace
use std.http
use std.http.{HttpClient}

// HTTPS request with HTTP/2 negotiation
let zen = http.get("https://api.github.com/zen")
if zen.ok() { println(zen.body()) }

// Reusable HttpClient with Bearer auth, redirects, and custom timeout
let api = HttpClient.new()
    .with_bearer(token)
    .with_timeout(10000)
    .with_redirects(5)
let resp = api.post_json("https://api.openai.com/v1/chat/completions", payload)
```

Redirects are followed only with `.with_redirects(n)`; otherwise a `3xx` is the response. When a redirect leads to another scheme, host or port, `Authorization`, `Cookie` and custom headers are dropped, and only those that describe the request (`Accept*`, `Content-*`, `If-*`, `Range`, `User-Agent`, caching) are sent. A redirect from `https://` to `http://` is not followed.

## Streaming Server-Sent Events (LLM Tokens & Live Feeds)

Read complete events incrementally with `HttpClient.post_sse`, `http.get_sse` or `std.sse`. Register a server endpoint with `app.sse`.

```grace
// Server sends each event as it becomes available.
app.sse("/v1/chat/completions", |req, sse| {
    let _ = sse.send_event("token", "{\"delta\":\"Hello \"}")
    let _ = sse.send_event("token", "{\"delta\":\"Grace!\"}")
    let _ = sse.send("[DONE]")
})

// Client: incremental WHATWG EventSource over http:// or https://
var stream = api.post_sse("https://api.openai.com/v1/chat/completions", body)
defer { stream.close() }
while true {
    let ev = stream.next()
    if ev.is_done() { break }
    print(ev.data)
}
```

## Native WebSockets (`ws://` & `wss://`) with `u8x32` SIMD Masking

Register WebSocket handlers with `app.ws(pattern, |req, ws| ...)` (no parameter annotations required) and connect with `http.ws_connect` or `client.ws`:

```grace
app.ws("/ws/chat/:room", |req, ws| {
    let room = req.param("room")
    while ws.is_open() {
        let msg = ws.recv()
        if !msg.is_valid() { break }
        if msg.is_text() { let _ = ws.send_text("[$room] " + msg.text) }
    }
})

var sock = http.ws_connect("wss://example.com/ws/chat/general")
defer { sock.close() }
let _ = sock.send_text("hello")
let reply = sock.recv()
```

## Pure-Grace TLS 1.3 + HTTP/2 HTTPS Server & Multi-Worker Tuning

Configure workers and TLS before binding the listener. `app.tls` reads PEM files and returns a boolean. Check it before serving. `app.tls_pem` accepts the same inputs as strings. The server supports Ed25519 and ECDSA P-256 private keys.

Ordinary HTTP routes can use either negotiated protocol. WebSocket upgrades and streaming SSE handlers use the HTTP/1.1 connection path.

```grace
var app = HttpServer.new()
app.workers(4)
assert app.tls("cert.pem", "key.pem")
let _ = app.listen_host("0.0.0.0", 8443)
```

By default, a foreground server uses up to four workers based on the CPU count. `app.start_bg(...)` defaults to one. `app.workers(n)` clamps the requested count to 1–64. Workers use separate listeners where port sharing is available and otherwise share a nonblocking listener. Measure throughput and latency with your own routes and client concurrency before changing the worker count.
