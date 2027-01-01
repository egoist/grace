# `std.http`

```grace
use std.http
```

Grace Zero-Dependency Async HTTP/1.1, HTTPS (TLS 1.3), HTTP/2, WebSockets & SSE (`std.http`).

- High-concurrency multi-worker slab-allocated `io_uring` / `epoll` / `kqueue` / `WSAPoll` `HttpServer`
  (compact ~96B idle connection slots, zero heap buffers while idle -> 100k+ concurrent connections
  in ~10 MiB RAM with zero GC pauses)
- Native pure-Grace TLS 1.3 (`app.tls`, `app.tls_pem`, `app.listen_tls`) with automatic ALPN `h2` & `http/1.1`
- First-class WebSockets (`app.ws(pattern, |req, ws| ...)`) over `ws://` & `wss://`
- First-class Server-Sent Events (`app.sse(pattern, |req, sse| ...)`) over `http://` & `https://`
- Dynamic routing (`:param`, `*wild`), query strings, headers, cookies, JSON bodies, CORS, static files
- Transparent `http://` & `https://` client (`http.get`, `http.post`, `http.post_json`, `http.request`)
  powered by pure-Grace TLS 1.3 + HTTP/2 (ALPN `h2`) + OS Root CAs (zero OpenSSL / libcurl)
- Ergonomic `HttpClient` builder (Bearer auth, custom headers, custom CA, redirects, SSE & WebSockets)

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/http.grace)

## Types & Structs

### `HttpServer` · [L29](https://github.com/egoist/grace/blob/master/std/http.grace#L29)

```grace
pub struct HttpServer
```

Multi-route high-concurrency async HTTP/1.1, HTTPS (TLS 1.3), HTTP/2, WebSocket & SSE server.

### `Request` · [L112](https://github.com/egoist/grace/blob/master/std/http.grace#L112)

```grace
pub struct Request
```

Incoming HTTP/1.1 or HTTP/2 request passed to route handlers.

### `Response` · [L144](https://github.com/egoist/grace/blob/master/std/http.grace#L144)

```grace
pub struct Response
```

Fluent HTTP response builder returned from route handlers.

### `HttpResp` · [L170](https://github.com/egoist/grace/blob/master/std/http.grace#L170)

```grace
pub struct HttpResp
```

Response returned by HTTP/HTTPS/HTTP2 clients (`http.get`, `http.post`, `http.request`, `HttpClient`).

### `HttpClient` · [L610](https://github.com/egoist/grace/blob/master/std/http.grace#L610)

```grace
pub struct HttpClient {
    pub tls_cfg: TlsConfig,
    pub default_headers: str,
    pub max_redirects: i64,
    pub use_http2: bool,
    pub decompress: bool,
}
```

Reusable HTTP/HTTPS/HTTP2 client with configurable TLS, default headers, auth, timeouts, SSE & WebSockets.

## Functions

### `serve_dir` · [L781](https://github.com/egoist/grace/blob/master/std/http.grace#L781)

```grace
pub fn serve_dir(port: i64, root_dir: str) -> i64 with net.Listen + fs.Read
```

**Effects:** `with net.Listen + fs.Read`

Serves static directory `root_dir` on `127.0.0.1:port`.

### `get` · [L786](https://github.com/egoist/grace/blob/master/std/http.grace#L786)

```grace
pub fn get(url: str) -> HttpResp
```

Performs an HTTP/HTTPS/HTTP2 GET request (`http://` or pure-Grace TLS 1.3 `https://`).

### `post` · [L794](https://github.com/egoist/grace/blob/master/std/http.grace#L794)

```grace
pub fn post(url: str, body: str, content_type: str) -> HttpResp
```

Performs an HTTP/HTTPS/HTTP2 POST request with `body` and `content_type`.

### `post_json` · [L802](https://github.com/egoist/grace/blob/master/std/http.grace#L802)

```grace
pub fn post_json(url: str, body: str) -> HttpResp
```

Performs an HTTP/HTTPS/HTTP2 POST request with `application/json` content type.

### `request` · [L810](https://github.com/egoist/grace/blob/master/std/http.grace#L810)

```grace
pub fn request(method: str, url: str, body: str, content_type: str, headers: str) -> HttpResp
```

Performs an HTTP/HTTPS/HTTP2 request with custom `method`, `body`, `content_type`, and optional extra `headers`.

### `get_sse` · [L818](https://github.com/egoist/grace/blob/master/std/http.grace#L818)

```grace
pub fn get_sse(url: str) -> SseStream
```

Opens a streaming GET Server-Sent Events connection (`http://` or `https://`).

### `post_sse` · [L823](https://github.com/egoist/grace/blob/master/std/http.grace#L823)

```grace
pub fn post_sse(url: str, json_body: str, headers: str) -> SseStream
```

Opens a streaming POST JSON Server-Sent Events connection (`http://` or `https://`, ideal for LLM token streaming).

### `ws_connect` · [L828](https://github.com/egoist/grace/blob/master/std/http.grace#L828)

```grace
pub fn ws_connect(url: str) -> WsConn
```

Connects to a WebSocket endpoint (`ws://` or `wss://`).

### `url_encode` · [L833](https://github.com/egoist/grace/blob/master/std/http.grace#L833)

```grace
pub fn url_encode(s: str) -> str
```

Percent-encodes `s` per RFC 3986.

### `url_decode` · [L838](https://github.com/egoist/grace/blob/master/std/http.grace#L838)

```grace
pub fn url_decode(s: str) -> str
```

Decodes percent-encoded URL/query string `s` (including `+` as space).

## Methods

### `HttpServer.new` · [L33](https://github.com/egoist/grace/blob/master/std/http.grace#L33)

```grace
pub fn new() -> HttpServer
```

Creates a new `HttpServer` instance.

### `HttpServer.route` · [L35](https://github.com/egoist/grace/blob/master/std/http.grace#L35)

```grace
pub fn route(mut self, method: str, pattern: str, handler: fn(Request) -> Response)
```

Registers a dynamic route for HTTP `method` (`"*"` matches any) and `pattern` (`:param`, `*wild`).

### `HttpServer.get` · [L37](https://github.com/egoist/grace/blob/master/std/http.grace#L37)

```grace
pub fn get(mut self, pattern: str, handler: fn(Request) -> Response)
```

Registers a `GET` route handler.

### `HttpServer.post` · [L39](https://github.com/egoist/grace/blob/master/std/http.grace#L39)

```grace
pub fn post(mut self, pattern: str, handler: fn(Request) -> Response)
```

Registers a `POST` route handler.

### `HttpServer.put` · [L41](https://github.com/egoist/grace/blob/master/std/http.grace#L41)

```grace
pub fn put(mut self, pattern: str, handler: fn(Request) -> Response)
```

Registers a `PUT` route handler.

### `HttpServer.patch` · [L43](https://github.com/egoist/grace/blob/master/std/http.grace#L43)

```grace
pub fn patch(mut self, pattern: str, handler: fn(Request) -> Response)
```

Registers a `PATCH` route handler.

### `HttpServer.delete` · [L45](https://github.com/egoist/grace/blob/master/std/http.grace#L45)

```grace
pub fn delete(mut self, pattern: str, handler: fn(Request) -> Response)
```

Registers a `DELETE` route handler.

### `HttpServer.any` · [L47](https://github.com/egoist/grace/blob/master/std/http.grace#L47)

```grace
pub fn any(mut self, pattern: str, handler: fn(Request) -> Response)
```

Registers a route handler matching any HTTP method.

### `HttpServer.get_html` · [L49](https://github.com/egoist/grace/blob/master/std/http.grace#L49)

```grace
pub fn get_html(mut self, path: str, body: str)
```

Registers a static inline HTML `GET` route (pre-baked zero-copy wire response).

### `HttpServer.get_json` · [L51](https://github.com/egoist/grace/blob/master/std/http.grace#L51)

```grace
pub fn get_json(mut self, path: str, body: str)
```

Registers a static inline JSON `GET` route (pre-baked zero-copy wire response).

### `HttpServer.get_text` · [L53](https://github.com/egoist/grace/blob/master/std/http.grace#L53)

```grace
pub fn get_text(mut self, path: str, body: str)
```

Registers a static inline plain-text `GET` route (pre-baked zero-copy wire response).

### `HttpServer.static_dir` · [L55](https://github.com/egoist/grace/blob/master/std/http.grace#L55)

```grace
pub fn static_dir(mut self, dir: str)
```

Configures a fallback directory for serving static assets (with `index.html` & `404.html`).

### `HttpServer.cors` · [L57](https://github.com/egoist/grace/blob/master/std/http.grace#L57)

```grace
pub fn cors(mut self, allow_origin: str)
```

Enables CORS headers allowing `allow_origin` (e.g. `"*"`).

### `HttpServer.logger` · [L59](https://github.com/egoist/grace/blob/master/std/http.grace#L59)

```grace
pub fn logger(mut self, enabled: bool)
```

Enables or disables per-request stderr access logging.

### `HttpServer.workers` · [L61](https://github.com/egoist/grace/blob/master/std/http.grace#L61)

```grace
pub fn workers(mut self, count: i64)
```

Configures the number of shared-nothing `SO_REUSEPORT` async event-loop worker threads (1..64).

### `HttpServer.listen_host` · [L63](https://github.com/egoist/grace/blob/master/std/http.grace#L63)

```grace
pub fn listen_host(mut self, host: str, port: i64) -> i64 with net.Listen
```

**Effects:** `with net.Listen`

Binds to `host:port` and blocks serving requests until stopped.

### `HttpServer.listen` · [L65](https://github.com/egoist/grace/blob/master/std/http.grace#L65)

```grace
pub fn listen(mut self, port: i64) -> i64 with net.Listen
```

**Effects:** `with net.Listen`

Binds to `127.0.0.1:port` and blocks serving requests until stopped.

### `HttpServer.start_bg` · [L67](https://github.com/egoist/grace/blob/master/std/http.grace#L67)

```grace
pub fn start_bg(mut self, port: i64) -> i64 with net.Listen
```

**Effects:** `with net.Listen`

Starts the server on a background async event-loop thread (`port = 0` picks an ephemeral port) and returns the bound port.

### `HttpServer.start_bg_host` · [L69](https://github.com/egoist/grace/blob/master/std/http.grace#L69)

```grace
pub fn start_bg_host(mut self, host: str, port: i64) -> i64 with net.Listen
```

**Effects:** `with net.Listen`

Starts the server on a background async event-loop thread bound to `host:port` and returns the bound port.

### `HttpServer.max_body_bytes` · [L71](https://github.com/egoist/grace/blob/master/std/http.grace#L71)

```grace
pub fn max_body_bytes(mut self, max_bytes: i64)
```

Sets the maximum allowed request body size in bytes (default 16 MiB; returns `413 Payload Too Large` when exceeded).

### `HttpServer.bound_port` · [L73](https://github.com/egoist/grace/blob/master/std/http.grace#L73)

```grace
pub fn bound_port(self) -> i64
```

Returns the TCP port currently bound by this server.

### `HttpServer.stop` · [L75](https://github.com/egoist/grace/blob/master/std/http.grace#L75)

```grace
pub fn stop(mut self)
```

Gracefully stops all async event-loop workers and waits for active connections to drain.

### `HttpServer.ws` · [L78](https://github.com/egoist/grace/blob/master/std/http.grace#L78)

```grace
pub fn ws(mut self, pattern: str, cb: fn(Request, mut WsConn))
```

Registers a WebSocket route (`ws://` & `wss://`) with automatic RFC 6455 handshake and SIMD frame masking.

### `HttpServer.sse` · [L83](https://github.com/egoist/grace/blob/master/std/http.grace#L83)

```grace
pub fn sse(mut self, pattern: str, cb: fn(Request, mut SseWriter))
```

Registers a Server-Sent Events route (`http://` & `https://`) delivering an auto-flushed `SseWriter`.

### `HttpServer.tls_pem` · [L88](https://github.com/egoist/grace/blob/master/std/http.grace#L88)

```grace
pub fn tls_pem(mut self, cert_pem: str, key_pem: str) -> bool
```

Enables pure-Grace TLS 1.3 + automatic ALPN HTTP/2 (`h2`) & HTTP/1.1 using in-memory PEM certificate chain and private key (Ed25519 or ECDSA P-256).

### `HttpServer.tls` · [L98](https://github.com/egoist/grace/blob/master/std/http.grace#L98)

```grace
pub fn tls(mut self, cert_path: str, key_path: str) -> bool with fs.Read
```

**Effects:** `with fs.Read`

Enables pure-Grace TLS 1.3 + automatic ALPN HTTP/2 (`h2`) & HTTP/1.1 from PEM files on disk.

### `HttpServer.listen_tls` · [L105](https://github.com/egoist/grace/blob/master/std/http.grace#L105)

```grace
pub fn listen_tls(mut self, port: i64, cert_path: str, key_path: str) -> i64 with net.Listen + fs.Read
```

**Effects:** `with net.Listen + fs.Read`

Loads TLS 1.3 certificate + key from PEM files and blocks serving HTTPS + HTTP/2 on `127.0.0.1:port`.

### `Request.method` · [L116](https://github.com/egoist/grace/blob/master/std/http.grace#L116)

```grace
pub fn method(self) -> str
```

Returns HTTP method (`"GET"`, `"POST"`, …).

### `Request.path` · [L118](https://github.com/egoist/grace/blob/master/std/http.grace#L118)

```grace
pub fn path(self) -> str
```

Returns URL-decoded request path.

### `Request.raw_query` · [L120](https://github.com/egoist/grace/blob/master/std/http.grace#L120)

```grace
pub fn raw_query(self) -> str
```

Returns raw query string (without leading `?`).

### `Request.body` · [L122](https://github.com/egoist/grace/blob/master/std/http.grace#L122)

```grace
pub fn body(self) -> str
```

Returns request body as UTF-8 string.

### `Request.body_bytes` · [L124](https://github.com/egoist/grace/blob/master/std/http.grace#L124)

```grace
pub fn body_bytes(self) -> Bytes
```

Returns raw binary request body bytes (NUL-safe).

### `Request.remote_addr` · [L126](https://github.com/egoist/grace/blob/master/std/http.grace#L126)

```grace
pub fn remote_addr(self) -> str
```

Returns client remote IP address.

### `Request.param` · [L128](https://github.com/egoist/grace/blob/master/std/http.grace#L128)

```grace
pub fn param(self, name: str) -> str
```

Returns named route parameter `:name` or wildcard `*name`.

### `Request.query` · [L130](https://github.com/egoist/grace/blob/master/std/http.grace#L130)

```grace
pub fn query(self, name: str) -> str
```

Returns query parameter `name`, or `""` if absent.

### `Request.query_or` · [L132](https://github.com/egoist/grace/blob/master/std/http.grace#L132)

```grace
pub fn query_or(self, name: str, default_val: str) -> str
```

Returns query parameter `name`, or `default_val` if absent.

### `Request.query_i64` · [L134](https://github.com/egoist/grace/blob/master/std/http.grace#L134)

```grace
pub fn query_i64(self, name: str, default_val: i64) -> i64
```

Parses query parameter `name` as `i64`, falling back to `default_val`.

### `Request.header` · [L136](https://github.com/egoist/grace/blob/master/std/http.grace#L136)

```grace
pub fn header(self, name: str) -> str
```

Returns request header `name` (case-insensitive), or `""`.

### `Request.cookie` · [L138](https://github.com/egoist/grace/blob/master/std/http.grace#L138)

```grace
pub fn cookie(self, name: str) -> str
```

Returns cookie value `name` from the `Cookie` header, or `""`.

### `Request.json` · [L140](https://github.com/egoist/grace/blob/master/std/http.grace#L140)

```grace
pub fn json(self) -> JsonDoc
```

Parses the request body into a `JsonDoc`.

### `Response.new` · [L148](https://github.com/egoist/grace/blob/master/std/http.grace#L148)

```grace
pub fn new(status: i64, content_type: str, body: str) -> Response
```

Creates a response with HTTP `status`, `content_type`, and `body`.

### `Response.bytes` · [L150](https://github.com/egoist/grace/blob/master/std/http.grace#L150)

```grace
pub fn bytes(status: i64, content_type: str, body: Bytes) -> Response
```

Creates a binary-safe response with HTTP `status`, `content_type`, and raw `Bytes` body.

### `Response.html` · [L152](https://github.com/egoist/grace/blob/master/std/http.grace#L152)

```grace
pub fn html(status: i64, body: str) -> Response
```

Creates an HTML response (`Response.html(body)` defaults to 200, or `Response.html(status, body)`).

### `Response.json` · [L154](https://github.com/egoist/grace/blob/master/std/http.grace#L154)

```grace
pub fn json(status: i64, body: str) -> Response
```

Creates a JSON response (`Response.json(body)` defaults to 200, or `Response.json(status, body)`).

### `Response.text` · [L156](https://github.com/egoist/grace/blob/master/std/http.grace#L156)

```grace
pub fn text(status: i64, body: str) -> Response
```

Creates a plain-text response (`Response.text(body)` defaults to 200, or `Response.text(status, body)`).

### `Response.empty` · [L158](https://github.com/egoist/grace/blob/master/std/http.grace#L158)

```grace
pub fn empty(status: i64) -> Response
```

Creates an empty response (`Response.empty()` defaults to 204, or `Response.empty(status)`).

### `Response.redirect` · [L160](https://github.com/egoist/grace/blob/master/std/http.grace#L160)

```grace
pub fn redirect(location: str, status: i64) -> Response
```

Creates an HTTP redirect (`Response.redirect(location)` defaults to 302, or `Response.redirect(location, status)`).

### `Response.status` · [L162](https://github.com/egoist/grace/blob/master/std/http.grace#L162)

```grace
pub fn status(mut self, code: i64) -> Response
```

Overrides the HTTP status code and returns `self` for chaining.

### `Response.header` · [L164](https://github.com/egoist/grace/blob/master/std/http.grace#L164)

```grace
pub fn header(mut self, name: str, value: str) -> Response
```

Adds response header `name: value` and returns `self` for chaining.

### `Response.cookie` · [L166](https://github.com/egoist/grace/blob/master/std/http.grace#L166)

```grace
pub fn cookie(mut self, name: str, value: str) -> Response
```

Adds a `Set-Cookie: name=value` header and returns `self` for chaining.

### `HttpResp.status` · [L174](https://github.com/egoist/grace/blob/master/std/http.grace#L174)

```grace
pub fn status(self) -> i64
```

Returns HTTP status code (e.g. `200`, `404`), or `0` on connection/TLS error.

### `HttpResp.ok` · [L176](https://github.com/egoist/grace/blob/master/std/http.grace#L176)

```grace
pub fn ok(self) -> bool
```

Returns `true` if `200 <= status() < 300`.

### `HttpResp.body` · [L178](https://github.com/egoist/grace/blob/master/std/http.grace#L178)

```grace
pub fn body(self) -> str
```

Returns decoded response body (handles HTTP/2 & HTTP/1.1 chunked transfer encoding automatically).

### `HttpResp.body_bytes` · [L180](https://github.com/egoist/grace/blob/master/std/http.grace#L180)

```grace
pub fn body_bytes(self) -> Bytes
```

Returns raw decoded response body bytes (NUL-safe).

### `HttpResp.header` · [L182](https://github.com/egoist/grace/blob/master/std/http.grace#L182)

```grace
pub fn header(self, name: str) -> str
```

Returns response header `name` (case-insensitive), or `""`.

### `HttpResp.json` · [L184](https://github.com/egoist/grace/blob/master/std/http.grace#L184)

```grace
pub fn json(self) -> JsonDoc
```

Parses the response body into a `JsonDoc`.

### `HttpClient.new` · [L620](https://github.com/egoist/grace/blob/master/std/http.grace#L620)

```grace
pub fn new() -> HttpClient
```

Creates an `HttpClient` with OS Root CA verification, TLS 1.3 + HTTP/2 ALPN (`h2,http/1.1`), auto gzip/deflate decompression, and 15s timeout.

### `HttpClient.with_decompress` · [L631](https://github.com/egoist/grace/blob/master/std/http.grace#L631)

```grace
pub fn with_decompress(take self, enabled: bool) -> HttpClient
```

Enables or disables automatic `Content-Encoding: gzip` / `deflate` response decompression.

### `HttpClient.with_timeout` · [L637](https://github.com/egoist/grace/blob/master/std/http.grace#L637)

```grace
pub fn with_timeout(take self, timeout_ms: i64) -> HttpClient
```

Sets connect/read timeout in milliseconds.

### `HttpClient.with_header` · [L643](https://github.com/egoist/grace/blob/master/std/http.grace#L643)

```grace
pub fn with_header(take self, name: str, value: str) -> HttpClient
```

Appends a default request header sent on every HTTP, SSE, and WebSocket call.

### `HttpClient.with_bearer` · [L652](https://github.com/egoist/grace/blob/master/std/http.grace#L652)

```grace
pub fn with_bearer(take self, token: str) -> HttpClient
```

Sets `Authorization: Bearer <token>` on every request.

### `HttpClient.with_ca_pem` · [L657](https://github.com/egoist/grace/blob/master/std/http.grace#L657)

```grace
pub fn with_ca_pem(take self, ca_pem: str) -> HttpClient
```

Pins TLS verification to a custom PEM Root CA bundle.

### `HttpClient.with_insecure_tls` · [L664](https://github.com/egoist/grace/blob/master/std/http.grace#L664)

```grace
pub fn with_insecure_tls(take self, skip_verify: bool) -> HttpClient
```

Disables or re-enables peer certificate verification (local dev/tests only).

### `HttpClient.with_http2` · [L670](https://github.com/egoist/grace/blob/master/std/http.grace#L670)

```grace
pub fn with_http2(take self, enabled: bool) -> HttpClient
```

Enables (`"h2,http/1.1"`) or disables (`"http/1.1"`) HTTP/2 ALPN negotiation.

### `HttpClient.with_redirects` · [L681](https://github.com/egoist/grace/blob/master/std/http.grace#L681)

```grace
pub fn with_redirects(take self, max_hops: i64) -> HttpClient
```

Follows up to `max_hops` redirects (e.g. `5`; `0`, the default, follows none).

At another scheme, host or port, only headers that describe the request are sent on (`Accept*`,
`Content-*`, `If-*`, `Range`, `User-Agent`, caching): not `Authorization`, `Cookie` or custom ones.
A redirect from https to http, to another scheme, or past `max_hops` is returned as the response.

### `HttpClient.request` · [L693](https://github.com/egoist/grace/blob/master/std/http.grace#L693)

```grace
pub fn request(self, method: str, url: str, body: str, content_type: str, extra_headers: str) -> HttpResp
```

Sends an HTTP/HTTPS/HTTP2 request with custom method, body, content-type, and extra headers.

### `HttpClient.get` · [L743](https://github.com/egoist/grace/blob/master/std/http.grace#L743)

```grace
pub fn get(self, url: str) -> HttpResp
```

### `HttpClient.post` · [L747](https://github.com/egoist/grace/blob/master/std/http.grace#L747)

```grace
pub fn post(self, url: str, body: str, content_type: str) -> HttpResp
```

### `HttpClient.post_json` · [L751](https://github.com/egoist/grace/blob/master/std/http.grace#L751)

```grace
pub fn post_json(self, url: str, json_body: str) -> HttpResp
```

### `HttpClient.get_sse` · [L756](https://github.com/egoist/grace/blob/master/std/http.grace#L756)

```grace
pub fn get_sse(self, url: str) -> SseStream
```

Opens a streaming GET Server-Sent Events connection using this client's headers and TLS config.

### `HttpClient.post_sse` · [L761](https://github.com/egoist/grace/blob/master/std/http.grace#L761)

```grace
pub fn post_sse(self, url: str, json_body: str) -> SseStream
```

Sends a POST JSON request and returns an incremental SSE token stream (ideal for OpenAI/Anthropic APIs).

### `HttpClient.ws` · [L766](https://github.com/egoist/grace/blob/master/std/http.grace#L766)

```grace
pub fn ws(self, url: str) -> WsConn
```

Connects a WebSocket (`ws://` or `wss://`) using this client's headers and TLS config.

### `HttpClient.open_h2` · [L771](https://github.com/egoist/grace/blob/master/std/http.grace#L771)

```grace
pub fn open_h2(self, host: str, port: i64) -> H2Client
```

Opens a dedicated multiplexed HTTP/2 client connection over TLS 1.3 ALPN `"h2"`.

