// tests/day_to_day_tests.grace — Exhaustive Day-to-Day Language & Stdlib Integration Tests.
//
// Verifies every ergonomic feature needed for real CLI tools and web servers:
// - Native `str` operators & rich methods, `??` coalesce
// - First-class `f64` arithmetic, comparisons, casts, interpolation & formatting
// - String `match`, OR patterns, range patterns, `is` operator
// - `for item in collection` (`Vec`, `StrVec`, `Bytes`, `str`) + inside `html {}` & `ui {}`
// - Real `defer` and `errdefer` LIFO execution across exit, return, break, and throw
// - First-class function pointers & inline closures (`|x| ...` and `{ x => ... }`)
// - `Dict`, `JsonBuilder`, `JsonDoc.get_path`, `std.time`, `Regex`, `std.fs`, `std.sys`, `Cli`, ANSI
// - Live multi-route POSIX HTTP/1.1 Server + Client integration test over loopback TCP

use std.str
use std.fs
use std.sys
use std.time
use std.collections
use std.collections.{Dict, HashMap, StrMap}
use std.json
use std.json.{JsonDoc, JsonBuilder}
use std.http
use std.http.{HttpServer, Request, Response}
use std.cli
use std.cli.{Cli}
use std.regex
use std.regex.{Regex}
use std.sync.{AtomicI64}
use std.crypto
use std.web

// ---------- Helper functions for defer/errdefer, fn pointers, and HTTP handlers ----------

static mut g_log: str = ""
static mut g_coal_calls: i64 = 0

fn bump_coal_fallback() -> str {
    g_coal_calls += 1
    "fallback"
}

fn defer_normal_return(early: bool) -> i64 {
    g_log = ""
    defer { g_log += "1" }
    defer { g_log += "2" }
    errdefer { g_log += "E" }
    if early {
        defer { g_log += "I" }
        return 77
    }
    defer { g_log += "3" }
    42
}

fn defer_throwing(should_fail: bool) -> i64 throws i64 {
    g_log = ""
    defer { g_log += "A" }
    errdefer { g_log += "E1" }
    defer { g_log += "B" }
    errdefer { g_log += "E2" }
    if should_fail {
        throw 99
    }
    10
}

fn triple(x: i64) -> i64 { x * 3 }

fn apply_twice(f: fn(i64) -> i64, x: i64) -> i64 {
    f(f(x))
}

fn apply_bin(f: fn(i64, i64) -> i64, a: i64, b: i64) -> i64 {
    f(a, b)
}

fn handle_user(req: Request) -> Response {
    let uid = req.param("id")
    let role = req.query_or("role", "guest")
    let limit = req.query_i64("limit", 10)
    let tok = req.header("x-token")
    let sid = req.cookie("sid")

    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("id", uid)
    jb.kv_str("role", role)
    jb.kv_i64("limit", limit)
    jb.kv_str("token", tok)
    jb.kv_str("sid", sid)
    jb.kv_str("method", req.method())
    jb.kv_str("path", req.path())
    jb.end_obj()

    Response.json(200, jb.finish())
        .header("X-Handler", "handle_user")
        .cookie("seen", uid)
}

fn handle_echo(req: Request) -> Response {
    let doc = req.json()
    if !doc.is_valid() {
        return Response.json(400, "{\"error\":\"invalid json\"}")
    }
    let name = doc.get_str("name")
    let count = doc.get_i64("count")
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_bool("ok", true)
    jb.kv_str("echo", "hello, " + name)
    jb.kv_i64("doubled", count * 2)
    jb.end_obj()
    Response.json(201, jb.finish())
}

// ---------- Tests ----------

test "native str operators, rich str methods, and coalesce ??" {
    let a = "grace"
    let b = "lang"
    let joined = a + "-" + b
    assert(joined == "grace-lang")
    assert(joined != "rust-lang")
    assert("apple" < "banana")
    assert("apple" <= "apple")
    assert("zebra" > "alpha")
    assert("zebra" >= "zebra")

    var acc: str = "hi"
    acc += " "
    acc += "world"
    assert(acc == "hi world")

    // Rich direct str methods
    assert("  Grace Lang \n".trim() == "Grace Lang")
    assert("Grace".to_lower() == "grace")
    assert("Grace".to_upper() == "GRACE")
    assert("hello world".contains("world"))
    assert(!"hello world".contains("xyz"))
    assert("foo-bar-baz".replace("-", "_") == "foo_bar_baz")
    assert("prefix_value_suffix".strip_prefix("prefix_").strip_suffix("_suffix") == "value")
    assert("ab".repeat(3) == "ababab")
    assert("abcdef".slice(1, 4) == "bcd")
    assert("abcabc".find("bc") == 1)
    assert("abcabc".rfind("bc") == 4)
    assert("42".parse_i64() == 42)
    assert("bad".parse_i64_or(99) == 99)

    let parts = "one,two,three".split(",")
    assert(parts.len() == 3)
    assert(parts.get(0) == "one")
    assert(parts.get(1) == "two")
    assert(parts.get(2) == "three")
    assert(parts.join("|") == "one|two|three")

    let ls = "line1\r\nline2\nline3\n".lines()
    assert(ls.len() == 3)
    assert(ls.get(0) == "line1")
    assert(ls.get(2) == "line3")

    assert(str.pad_left("7", 3, "0") == "007")
    assert(str.pad_right("ok", 5, ".") == "ok...")
    assert(str.is_empty(""))
    assert(!str.is_empty("x"))

    // Coalesce `??` (short-circuits RHS when LHS is non-empty / non-zero)
    g_coal_calls = 0
    let s1 = "present" ?? bump_coal_fallback()
    assert(s1 == "present")
    assert(g_coal_calls == 0)

    let empty: str = ""
    let s2 = empty ?? bump_coal_fallback()
    assert(s2 == "fallback")
    assert(g_coal_calls == 1)

    let n1 = 0 ?? 42
    let n2 = 7 ?? 42
    assert(n1 == 42)
    assert(n2 == 7)
}

test "first-class f64 arithmetic, comparisons, casts, interpolation, and parsing" {
    let pi: f64 = 3.14159
    let r: f64 = 2.0
    let area = pi * r * r
    assert(area > 12.56 && area < 12.57)
    assert(str.from_f64(area, 2) == "12.57")

    let neg = -r
    assert(neg < 0.0)
    assert(neg + 2.0 == 0.0)
    assert(10.0 / 4.0 == 2.5)
    assert(2.5 * 4 == 10.0)

    var total: f64 = 1.5
    total += 2.25
    total -= 0.75
    assert(total == 3.0)

    // Casts i64 <-> f64
    let i_val: i64 = 7
    let f_val = (i_val as f64) / 2.0
    assert(f_val == 3.5)
    assert((f_val as i64) == 3)

    // String interpolation & parsing
    let msg = "half=$f_val ok=${true}"
    assert(msg == "half=3.5 ok=true")
    let parsed = str.parse_f64_or("6.25", 0.0)
    assert(parsed == 6.25)
    assert("1.5".parse_f64() == 1.5)
    assert(str.parse_f64_or("nope", -1.5) == -1.5)
}

test "string match, OR patterns, range patterns, and `is` operator" {
    let verb = "HEAD"
    let kind = match verb {
        "GET" | "HEAD" => "read",
        "POST" | "PUT" | "PATCH" => "write",
        "DELETE" => "delete",
        _ => "other",
    }
    assert(kind == "read")

    let status: i64 = 201
    let bucket = match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
    assert(bucket == "2xx")

    assert(status is 200..=299)
    assert(!(status is 400..=499))
    assert(verb is "GET" | "HEAD")
    assert(!(verb is "POST" | "DELETE"))
}

test "for item in collection (Vec, StrVec, Bytes, str) and inside html/ui View DSL" {
    var nums = Vec.new()
    nums.push(10)
    nums.push(20)
    nums.push(30)
    var sum: i64 = 0
    for x in nums {
        sum += x
    }
    assert(sum == 60)

    var words = StrVec.new()
    words.push("alpha")
    words.push("beta")
    words.push("gamma")
    var csv: str = ""
    for w in words {
        if !csv.is_empty() { csv += "," }
        csv += w
    }
    assert(csv == "alpha,beta,gamma")

    // Temporary collection expression (`s.split(",")`) with break & continue
    var picked: str = ""
    for p in "a,skip,b,stop,c".split(",") {
        if p == "skip" { continue }
        if p == "stop" { break }
        picked += p
    }
    assert(picked == "ab")

    // Bytes & str byte iteration
    var bs = Bytes.new()
    bs.push_str("ABC")
    var bsum: i64 = 0
    for b in bs { bsum += b }
    assert(bsum == 65 + 66 + 67)

    var ssum: i64 = 0
    for ch in "123" { ssum += ch - 48 }
    assert(ssum == 6)

    // `for item in collection` inside `html { ... }` AND `ui { ... }`
    let page = html {
        ul.items {
            for w in words {
                li { { w } }
            }
        }
    }
    assert(page == "<ul class=\"items\"><li>alpha</li><li>beta</li><li>gamma</li></ul>")

    let tree = ui {
        VStack {
            for w in words {
                Text { { w } }
            }
        }
    }
    assert(tree.child_count() == 3)
    assert(tree.child(1).text() == "beta")
}

test "real defer and errdefer LIFO execution on exit, return, break, and throw" {
    let r1 = defer_normal_return(false)
    assert(r1 == 42)
    assert(g_log == "321")

    let r2 = defer_normal_return(true)
    assert(r2 == 77)
    assert(g_log == "I21")

    let r3 = defer_throwing(false) catch e { e }
    assert(r3 == 10)
    assert(g_log == "BA")

    let r4 = defer_throwing(true) catch e { e }
    assert(r4 == 99)
    assert(g_log == "E2BE1A")

    // Defer inside loop with break
    var trace: str = ""
    for i in 0..5 {
        defer { trace += str.from_i64(i) }
        if i == 2 { break }
    }
    assert(trace == "012")
}

test "first-class function pointers and inline non-capturing closures" {
    let f = triple
    assert(f(7) == 21)
    assert(apply_twice(triple, 2) == 18)
    assert(apply_twice(|x: i64| x + 5, 10) == 20)
    assert(apply_twice({ x: i64 => x * 2 }, 3) == 12)
    assert(apply_bin(|a: i64, b: i64| a * 10 + b, 4, 2) == 42)
}

test "Dict, JsonBuilder, JsonDoc.get_path, and std.time" {
    var d = Dict.new()
    d.set("host", "127.0.0.1")
    d.set("port", "8080")
    d.set("env", "prod")
    assert(d.len() == 3)
    assert(d.contains("host"))
    assert(d.get("host") == "127.0.0.1")
    assert(d.get_or("missing", "def") == "def")
    let ks = d.keys()
    assert(ks.len() == 3)
    assert(ks.get(0) == "env")
    assert(d.remove("env"))
    assert(d.len() == 2)

    // JsonBuilder with nested objects, arrays, escapes, floats, bools, nulls
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("msg", "hello \"grace\"\nline2")
    jb.kv_i64("code", 200)
    jb.kv_f64("score", 9.5)
    jb.kv_bool("active", true)
    jb.kv_null("err")
    jb.key("user")
    jb.begin_obj()
    jb.kv_str("name", "Ashcroft")
    jb.key("tags")
    jb.begin_arr()
    jb.push_str("fast")
    jb.push_str("safe")
    jb.end_arr()
    jb.end_obj()
    jb.end_obj()

    let payload = jb.finish()
    assert(json.validate(payload))
    let doc = json.parse(payload)
    assert(doc.is_valid())
    assert(doc.has_key("user"))
    assert(!doc.has_key("nope"))
    assert(doc.get_str("msg") == "hello \"grace\"\nline2")
    assert(doc.get_path("user.name") == "Ashcroft")
    assert(doc.get_path("user.tags.1") == "safe")
    assert(doc.get_path_i64("code") == 200)

    // Wall-clock time & formatting
    let now_s = time.unix_sec()
    let now_ms = time.unix_ms()
    assert(now_s > 1_700_000_000)
    assert(now_ms >= now_s * 1000)
    assert(time.format_iso8601(0) == "1970-01-01T00:00:00Z")
    assert(time.format_http_date(0) == "Thu, 01 Jan 1970 00:00:00 GMT")
    time.sleep_ms(1)
}

test "Regex, extended std.fs (walk/glob/lines/append), and std.sys" {
    let re = Regex.compile("([a-z]+)=([0-9]+)")
    assert(re.is_valid())
    assert(re.is_match("port=8080"))
    assert(!re.is_match("port=abc"))
    assert(re.find("x=1 y=22") == "x=1")
    assert(re.find_start("  k=99") == 2)
    assert(re.find_end("  k=99") == 6)
    assert(re.group("port=8080", 1) == "port")
    assert(re.group("port=8080", 2) == "8080")
    let all = re.find_all("a=1 b=22 c=333")
    assert(all.len() == 3)
    assert(all.get(2) == "c=333")
    assert(re.replace_all("a=1 b=2", "X") == "X X")
    assert(regex.is_match("^grace-[0-9]+$", "grace-42"))
    assert(regex.replace_all("[0-9]+", "v1.2.3", "#") == "v#.#.#")

    // Glob matching
    assert(fs.glob_match("*.grace", "main.grace"))
    assert(!fs.glob_match("*.grace", "dir/main.grace"))
    assert(fs.glob_match("**/*.grace", "compiler/ast.grace"))
    assert(fs.glob_match("test_?.txt", "test_1.txt"))
    assert(fs.glob_match("file[0-9].log", "file7.log"))

    // Temp directory walk, append, read_lines, abs_path
    let base = fs.path_join(sys.temp_dir(), "grace_d2d_test_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(fs.path_join(base, "sub")))
    let f1 = fs.path_join(base, "a.txt")
    let f2 = fs.path_join(fs.path_join(base, "sub"), "b.grace")
    assert(fs.write_text(f1, "line1\n"))
    assert(fs.append_text(f1, "line2\n"))
    assert(fs.write_text(f2, "fn main() {}\n"))

    let lines = fs.read_lines(f1)
    assert(lines.len() == 2)
    assert(lines.get(0) == "line1")
    assert(lines.get(1) == "line2")

    let walked = fs.walk_dir(base)
    assert(walked.len() == 2)
    assert(walked.get(0) == f1)
    assert(walked.get(1) == f2)
    let absolute = fs.abs_path(f1)
    assert(absolute == fs.path_join(fs.abs_path(base), "a.txt"))
    if sys.os() == "windows" {
        assert(absolute.starts_with("\\\\") || (absolute.len() >= 3 && absolute.slice(1, 3) == ":\\"))
    } else {
        assert(absolute.starts_with("/"))
    }

    // Env mutation
    assert(sys.set_env("GRACE_TEST_KEY", "ok123"))
    assert(sys.env("GRACE_TEST_KEY") == "ok123")
    assert(sys.unset_env("GRACE_TEST_KEY"))
    assert(!sys.has_env("GRACE_TEST_KEY"))
}

test "Cli argument parser and ANSI terminal helpers" {
    var cmd = Cli.new("demo", "0.2.2", "Demo CLI utility")
    cmd.flag("verbose", "v", "Enable verbose logs")
    cmd.flag("json", "j", "Output JSON")
    cmd.opt("port", "p", "3000", "Listen port")
    cmd.opt("host", "H", "127.0.0.1", "Bind address")

    var args = StrVec.new()
    args.push("serve")
    args.push("-vj")
    args.push("--port=9090")
    args.push("-H")
    args.push("0.0.0.0")
    args.push("--")
    args.push("--literal-file")

    assert(cmd.parse_args(args))
    assert(cmd.subcommand() == "serve")
    assert(cmd.has("verbose"))
    assert(cmd.has("json"))
    assert(cmd.get("port") == "9090")
    assert(cmd.get_i64("port", 0) == 9090)
    assert(cmd.get("host") == "0.0.0.0")
    assert(cmd.pos_count() == 2)
    assert(cmd.pos(1) == "--literal-file")
    assert(!cmd.wants_help())
    assert(!cmd.wants_version())
    assert(cmd.help_text().contains("--port <VAL>"))

    // ANSI strip & NO_COLOR / FORCE_COLOR
    assert(sys.set_env("FORCE_COLOR", "1"))
    let _ = sys.unset_env("NO_COLOR")
    let colored = cli.red("boom")
    assert(colored.contains("boom"))
    assert(cli.strip_ansi(colored) == "boom")
    assert(sys.set_env("NO_COLOR", "1"))
    assert(cli.bold("plain") == "plain")
    let _ = sys.unset_env("NO_COLOR")
    let _ = sys.unset_env("FORCE_COLOR")
}

test "live POSIX HTTP/1.1 multi-route server + client over loopback TCP" {
    assert(http.url_encode("hello world&a=1") == "hello%20world%26a%3D1")
    assert(http.url_decode("hello+world%26a%3D1") == "hello world&a=1")

    var app = HttpServer.new()
    app.cors("*")
    app.get("/health", |req| Response.json("{\"status\":\"ok\"}"))
    app.get("/users/:id", handle_user)
    app.post("/echo", handle_echo)
    app.get("/files/*rest", |req| Response.text(req.param("rest")))
    app.delete("/items/:id", |req| Response.empty(204).header("X-Deleted", req.param("id")))
    app.get("/go", |req| Response.redirect("/health", 302))
    app.get("/ssr", |req| {
        let who = req.query_or("who", "Grace")
        let page = html {
            main#app {
                h1 { "Hello, $who" }
                ul {
                    for x in "one,two".split(",") {
                        li { { x } }
                    }
                }
            }
        }
        Response.html(page)
    })

    let port = app.start_bg(0)
    assert(port > 0)
    defer { app.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    // 1. GET /health (inline closure)
    let r1 = http.get(base + "/health")
    assert(r1.ok())
    assert(r1.status() == 200)
    assert(r1.body() == "{\"status\":\"ok\"}")
    assert(r1.header("Access-Control-Allow-Origin") == "*")

    // 2. GET /users/:id with query, custom header, and Cookie
    let r2 = http.request(
        "GET",
        base + "/users/42?role=admin&limit=25",
        "",
        "",
        "X-Token: secret-xyz\r\nCookie: foo=1; sid=abc999"
    )
    assert(r2.status() == 200)
    assert(r2.header("X-Handler") == "handle_user")
    assert(r2.header("Set-Cookie").contains("seen=42"))
    let udoc = r2.json()
    assert(udoc.is_valid())
    assert(udoc.get_str("id") == "42")
    assert(udoc.get_str("role") == "admin")
    assert(udoc.get_i64("limit") == 25)
    assert(udoc.get_str("token") == "secret-xyz")
    assert(udoc.get_str("sid") == "abc999")

    // 3. POST /echo with JSON body
    let r3 = http.post_json(base + "/echo", "{\"name\":\"Grace\",\"count\":21}")
    assert(r3.status() == 201)
    let edoc = r3.json()
    assert(edoc.get_bool("ok"))
    assert(edoc.get_str("echo") == "hello, Grace")
    assert(edoc.get_i64("doubled") == 42)

    // 4. Wildcard route /files/*rest
    let r4 = http.get(base + "/files/docs/2026/readme.md")
    assert(r4.status() == 200)
    assert(r4.body() == "docs/2026/readme.md")

    // 5. SSR View DSL route
    let r5 = http.get(base + "/ssr?who=Ashcroft")
    assert(r5.status() == 200)
    assert(r5.header("Content-Type").contains("text/html"))
    assert(r5.body() == "<main id=\"app\"><h1>Hello, Ashcroft</h1><ul><li>one</li><li>two</li></ul></main>")

    // 6. DELETE -> 204 No Content + custom header
    let r6 = http.request("DELETE", base + "/items/7", "", "", "")
    assert(r6.status() == 204)
    assert(r6.header("X-Deleted") == "7")

    // 7. Redirect 302
    let r7 = http.get(base + "/go")
    assert(r7.status() == 302)
    assert(r7.header("Location") == "/health")

    // 8. OPTIONS CORS preflight
    let r8 = http.request("OPTIONS", base + "/echo", "", "", "")
    assert(r8.status() == 204)
    assert(r8.header("Access-Control-Allow-Origin") == "*")

    // 9. 404 Not Found
    let r9 = http.get(base + "/does-not-exist")
    assert(r9.status() == 404)
}

test "multi-file error diagnostics report exact imported filename and line" {
    let base = fs.path_join(sys.temp_dir(), "grace_mf_diag_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let lib_f = fs.path_join(base, "bad_mod.grace")
    let main_f = fs.path_join(base, "entry.grace")
    assert(fs.write_text(lib_f, "pub fn bad() -> i64 {\n    let x: i64 = 1\n    x = 2\n    x\n}\n"))
    assert(fs.write_text(main_f, "use bad_mod\nfn main() -> i64 { bad_mod.bad() }\n"))

    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("check")
    argv.push(main_f)
    let rc = sys.exec_capture(argv)
    assert(rc != 0)
    let err = sys.last_stderr()
    assert(err.contains("cannot_mutate_immutable"))
    assert(err.contains("bad_mod.grace:3:"))
}

test "grace check --message-format=json emits grace-diagnostic-v1 JSON Lines on stderr" {
    let base = fs.path_join(sys.temp_dir(), "grace_json_diag_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let bad_f = fs.path_join(base, "bad.grace")
    let warn_f = fs.path_join(base, "warn.grace")
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    // 1. Type error: exit 1, stdout stays clean, stderr carries one JSON record with
    //    exact 1-based line/col, exclusive end_col, UTF-8 byte offsets and snippet.
    assert(fs.write_text(bad_f, "fn main() {\n    let x: str = 1\n    println(x)\n}\n"))
    var a1 = StrVec.new()
    a1.push(grace_bin); a1.push("check"); a1.push(bad_f); a1.push("--message-format=json")
    assert(sys.exec_capture(a1) == 1)
    let ok_out = sys.last_stdout()
    assert(str.len(ok_out) == 0)
    let err1 = sys.last_stderr()
    assert(json.validate(err1))
    assert(err1.contains("\"schema\":\"grace-diagnostic-v1\",\"severity\":\"error\",\"code\":\"type_mismatch\""))
    assert(err1.contains("\"message\":\"type mismatch: expected `str`, found `i64`\""))
    assert(err1.contains("\"line\":2,\"col\":5,\"end_line\":2,\"end_col\":19,\"byte_start\":16,\"byte_end\":30"))
    assert(err1.contains("\"snippet\":\"    let x: str = 1\",\"help\":\"\""))
    assert(str.ends_with(err1, "}\n"))

    // 2. Warning without error: exit 0, the `ok:` summary stays on stdout, and the
    //    JSON record carries the `help` text.
    assert(fs.write_text(warn_f, "@deprecated(\"use new_fn instead\")\nfn old_fn() -> i64 { 1 }\n\nfn main() {\n    println(old_fn())\n}\n"))
    var a2 = StrVec.new()
    a2.push(grace_bin); a2.push("check"); a2.push(warn_f); a2.push("--message-format"); a2.push("json")
    assert(sys.exec_capture(a2) == 0)
    assert(sys.last_stdout().contains("ok: "))
    let err2 = sys.last_stderr()
    assert(err2.contains("\"severity\":\"warning\",\"code\":\"deprecated\",\"message\":\"old_fn is deprecated\""))
    assert(err2.contains("\"help\":\"use new_fn instead\""))

    // 3. Multi-line span: end_line/end_col point past the final brace.
    let ml_f = fs.path_join(base, "ml.grace")
    assert(fs.write_text(ml_f, "fn main() {\n    let y: str = {\n        let a = 1\n        a\n    }\n    println(y)\n}\n"))
    var a3 = StrVec.new()
    a3.push(grace_bin); a3.push("check"); a3.push(ml_f); a3.push("--message-format=json")
    assert(sys.exec_capture(a3) == 1)
    assert(sys.last_stderr().contains("\"line\":2,\"col\":5,\"end_line\":5,\"end_col\":6,\"byte_start\":16,\"byte_end\":64"))

    // 4. `grace lint` and `grace build` honour the flag too.
    var a4 = StrVec.new()
    a4.push(grace_bin); a4.push("lint"); a4.push(warn_f); a4.push("--message-format=json")
    assert(sys.exec_capture(a4) == 0)
    assert(sys.last_stderr().contains("\"code\":\"deprecated\""))
    var a5 = StrVec.new()
    a5.push(grace_bin); a5.push("build"); a5.push(bad_f); a5.push("--message-format=json")
    assert(sys.exec_capture(a5) == 1)
    assert(sys.last_stderr().contains("\"schema\":\"grace-diagnostic-v1\""))

    // 5. Invalid values fail closed; the default stays human-readable.
    var a6 = StrVec.new()
    a6.push(grace_bin); a6.push("check"); a6.push(bad_f); a6.push("--message-format=yaml")
    assert(sys.exec_capture(a6) == 1)
    assert(sys.last_stderr().contains("error: unknown message format `yaml` (expected `human` or `json`)"))
    var a7 = StrVec.new()
    a7.push(grace_bin); a7.push("check"); a7.push(bad_f); a7.push("--message-format=human")
    assert(sys.exec_capture(a7) == 1)
    assert(sys.last_stderr().contains("error[type_mismatch]: type mismatch"))
    assert(!sys.last_stderr().contains("grace-diagnostic-v1"))

    // 6. Multi-file JSON spans point `file` to the imported `sub.grace` for both warning and error.
    let mf_dir = fs.path_join(base, "mf")
    assert(fs.mkdir_all(mf_dir))
    let sub_f = fs.path_join(mf_dir, "sub.grace")
    let entry_f = fs.path_join(mf_dir, "entry.grace")
    assert(fs.write_text(sub_f, "@deprecated(\"avoid sub_old\")\npub fn sub_old() -> i64 { 1 }\npub fn sub_run() -> i64 {\n    let v = sub_old()\n    let bad: str = v\n    v\n}\n"))
    assert(fs.write_text(entry_f, "use sub\nfn main() { println(sub.sub_run()) }\n"))
    var a8 = StrVec.new()
    a8.push(grace_bin); a8.push("check"); a8.push(entry_f); a8.push("--message-format=json")
    assert(sys.exec_capture(a8) == 1)
    let err_mf = sys.last_stderr()
    assert(str.is_valid_utf8(err_mf))
    let mf_lines = str.split(str.trim(err_mf), "\n")
    assert(mf_lines.len() >= 2)
    var saw_sub_warn = false
    var saw_sub_err = false
    var mfi: i64 = 0
    while mfi < mf_lines.len() {
        let ln = mf_lines.get(mfi)
        assert(json.validate(ln))
        if ln.contains("\"severity\":\"warning\"") && ln.contains("\"code\":\"deprecated\"") && ln.contains("sub.grace\"") && ln.contains("\"line\":4") {
            saw_sub_warn = true
        }
        if ln.contains("\"severity\":\"error\"") && ln.contains("\"code\":\"type_mismatch\"") && ln.contains("sub.grace\"") && ln.contains("\"line\":5") {
            saw_sub_err = true
        }
        mfi += 1
    }
    assert(saw_sub_warn)
    assert(saw_sub_err)

    // 7. JSON escaping of `"`, `\`, `\t`, control chars < 0x20, valid 2/3/4-byte UTF-8,
    //    raw invalid UTF-8 bytes (0xFF 0xFE 0x80, overlong, surrogate, >U+10FFFF),
    //    and 200-byte UTF-8 boundary snippet truncation all yield strictly valid UTF-8 JSON.
    let esc_f = fs.path_join(base, "esc.grace")
    var esc_b = Bytes.from_str("fn main() {\n\tlet x: str = 1 // quote \" slash \\ ctrl ")
    esc_b.push(1)
    esc_b.push(27)
    esc_b.push_str(" utf8 caf\xC3\xA9 \xE4\xB8\xAD \xF0\x9F\x9A\x80 raw ")
    esc_b.push(0xFF); esc_b.push(0xFE); esc_b.push(0x80)
    esc_b.push(0xC0); esc_b.push(0xAF)
    esc_b.push(0xED); esc_b.push(0xA0); esc_b.push(0x80)
    esc_b.push(0xF4); esc_b.push(0x90); esc_b.push(0x80); esc_b.push(0x80)
    esc_b.push_str("\n    println(x)\n}\n")
    assert(fs.write_bytes(esc_f, esc_b))
    var a9 = StrVec.new()
    a9.push(grace_bin); a9.push("check"); a9.push(esc_f); a9.push("--message-format=json")
    assert(sys.exec_capture(a9) == 1)
    let err_esc = sys.last_stderr()
    assert(str.is_valid_utf8(err_esc))
    assert(json.validate(err_esc))
    assert(err_esc.contains("\"snippet\":\"\\tlet x: str = 1 // quote \\\" slash \\\\ ctrl \\u0001\\u001b utf8 caf\xC3\xA9 \xE4\xB8\xAD \xF0\x9F\x9A\x80 raw \xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\""))

    // 200-byte snippet cap with a 4-byte UTF-8 sequence straddling byte 200 (198..202).
    let long_f = fs.path_join(base, "long_utf8.grace")
    var long_sb = StringBuilder.with_capacity(280)
    long_sb.push_str("fn main() {\n    let x: str = 1 // ")
    var pad: i64 = 0
    while pad < 176 { long_sb.push_byte(97); pad += 1 }
    long_sb.push_str("\xF0\x9F\x9A\x80tail\n    println(x)\n}\n")
    assert(fs.write_text(long_f, long_sb.finish()))
    var a9b = StrVec.new()
    a9b.push(grace_bin); a9b.push("check"); a9b.push(long_f); a9b.push("--message-format=json")
    assert(sys.exec_capture(a9b) == 1)
    let err_long = sys.last_stderr()
    assert(str.is_valid_utf8(err_long))
    assert(json.validate(err_long))
    assert(!err_long.contains("tail"))
    assert(!err_long.contains("\xF0\x9F\x9A\x80"))
    assert(!err_long.contains("\xEF\xBF\xBD"))
    assert(err_long.contains("aaaa\",\"help\":\"\""))

    // 8. Repeated cached warning runs produce identical JSON Lines.
    let cache_dir = fs.path_join(base, "cache")
    assert(fs.mkdir_all(cache_dir))
    let had_cache_dir = sys.has_env("GRACE_CACHE_DIR")
    let prev_cache_dir = sys.env("GRACE_CACHE_DIR") ?? ""
    let had_no_cache = sys.has_env("GRACE_NO_CACHE")
    let prev_no_cache = sys.env("GRACE_NO_CACHE") ?? ""
    defer {
        if had_cache_dir { let _ = sys.set_env("GRACE_CACHE_DIR", prev_cache_dir) }
        else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
        if had_no_cache { let _ = sys.set_env("GRACE_NO_CACHE", prev_no_cache) }
        else { let _ = sys.unset_env("GRACE_NO_CACHE") }
    }
    let _ = sys.set_env("GRACE_CACHE_DIR", cache_dir)
    let _ = sys.unset_env("GRACE_NO_CACHE")
    var a10 = StrVec.new()
    a10.push(grace_bin); a10.push("check"); a10.push(warn_f); a10.push("--message-format=json")
    assert(sys.exec_capture(a10) == 0)
    let warn_run1 = sys.last_stderr()
    assert(str.is_valid_utf8(warn_run1))
    assert(json.validate(warn_run1))
    assert(sys.exec_capture(a10) == 0)
    let warn_run2 = sys.last_stderr()
    assert(str.eq(warn_run1, warn_run2))

    // 9. `grace test err.grace --seed 42 --message-format=json` emits pure JSON Lines
    //    without a trailing `replay failing seed` line on compile errors.
    var a11 = StrVec.new()
    a11.push(grace_bin); a11.push("test"); a11.push(bad_f); a11.push("--seed"); a11.push("42"); a11.push("--message-format=json")
    assert(sys.exec_capture(a11) == 1)
    let err_t = sys.last_stderr()
    assert(str.is_valid_utf8(err_t))
    assert(json.validate(err_t))
    assert(err_t.contains("\"schema\":\"grace-diagnostic-v1\""))
    assert(!err_t.contains("replay failing seed"))
}

struct Author {
    pub name: str,
    pub score: i64,
}

impl Author {
    pub fn new(name: str, score: i64) -> Author {
        Author { name: str.concat(name, ""), score: score }
    }
    pub fn badge(self) -> str {
        self.name + ":" + str.from_i64(self.score)
    }
}

struct Article {
    pub title: str,
    pub author: Author,
}

fn make_article(title: str, who: str) -> Article {
    Article { title: str.concat(title, ""), author: Author.new(who, 99) }
}

fn pair_result(x: i64) -> (i64, str, bool) {
    (x * 2, "val=" + str.from_i64(x), x > 0)
}

fn apply_i64(f: fn(i64) -> i64, x: i64) -> i64 {
    f(x)
}

test "capturing closures, tuples, destructuring, chained structs, and smart [] indexing" {
    // 1. Capturing closures (i64, str, AtomicI64) + live HttpServer route capture!
    let bias: i64 = 100
    let scale: i64 = 3
    let affine = |x: i64| x * scale + bias
    assert(apply_i64(affine, 7) == 121)

    let counter = AtomicI64.new(0)
    let banner = "GraceClosure"
    var app = HttpServer.new()
    app.get("/ping/:id", |req| {
        let hit = counter.fetch_add(1) + 1
        let id = req.param("id")
        Response.text("$banner:$id#$hit")
    })
    let port = app.start_bg(0)
    assert(port > 0)
    defer { app.stop() }
    let r1 = http.get("http://127.0.0.1:" + str.from_i64(port) + "/ping/a")
    assert(r1.status() == 200)
    assert(r1.body() == "GraceClosure:a#1")
    let r2 = http.get("http://127.0.0.1:" + str.from_i64(port) + "/ping/b")
    assert(r2.status() == 200)
    assert(r2.body() == "GraceClosure:b#2")

    // 2. Tuples & destructuring
    let tup = pair_result(21)
    assert(tup.0 == 42)
    assert(tup.1 == "val=21")
    assert(tup.2)
    let (n, label, ok) = pair_result(5)
    assert(n == 10)
    assert(label == "val=5")
    assert(ok)

    // 3. Exact chained struct field & method calls
    assert(Author.new("Ada", 42).badge() == "Ada:42")
    assert(make_article("Grace", "Ashcroft").author.name == "Ashcroft")
    assert(make_article("Grace", "Ashcroft").author.badge() == "Ashcroft:99")

    // 4. String array literals & smart [] read/write indexing
    var tags = ["fast", "safe", "modular"]
    assert(tags.len() == 3)
    assert(tags[0] == "fast")
    tags[1] = "verified"
    assert(tags[1] == "verified")
    var out: str = ""
    for t in ["x", "y", "z"] { out += t }
    assert(out == "xyz")

    let rendered = html {
        ul {
            for item in ["alpha", "beta"] {
                li { { item } }
            }
        }
    }
    assert(rendered == "<ul><li>alpha</li><li>beta</li></ul>")

    var d = Dict.new()
    d["k1"] = "v1"
    d["k2"] = "v2"
    assert(d["k1"] == "v1")
    assert(d["k2"] == "v2")

    var hm = HashMap.new()
    hm[10] = 5
    hm[10] += 7
    assert(hm[10] == 12)

    var sm = StrMap.new()
    sm["count"] = 1
    sm["count"] += 41
    assert(sm["count"] == 42)

    assert("GRACE"[0] == 71)
    assert("GRACE"[4] == 69)
}

test "real namespaced multi-file module isolation and pub visibility enforcement" {
    let base = fs.path_join(sys.temp_dir(), "grace_mod_iso_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))

    let a_f = fs.path_join(base, "alpha.grace")
    let b_f = fs.path_join(base, "beta.grace")
    let ok_f = fs.path_join(base, "ok_main.grace")
    let priv_f = fs.path_join(base, "priv_main.grace")

    assert(fs.write_text(a_f, "fn secret() -> i64 { 100 }\nstatic mut g_val: i64 = 10\npub struct Box { pub x: i64 }\nimpl Box { pub fn new(x: i64) -> Box { Box { x: x } }\npub fn get(self) -> i64 { self.x } }\npub fn next() -> i64 { g_val += 1; secret() + g_val }\n"))
    assert(fs.write_text(b_f, "fn secret() -> i64 { 200 }\nstatic mut g_val: i64 = 20\npub fn next() -> i64 { g_val += 1; secret() + g_val }\n"))
    assert(fs.write_text(ok_f, "use alpha\nuse beta as b\nuse std.math.{gcd, abs as my_abs}\nfn main() -> i64 {\n    assert alpha.next() == 111\n    assert b.next() == 221\n    assert alpha.Box.new(7).get() == 7\n    let bx = alpha.Box { x: 9 }\n    assert bx.x == 9\n    assert gcd(18, 24) == 6\n    assert my_abs(-5) == 5\n    0\n}\n"))
    assert(fs.write_text(priv_f, "use alpha\nfn main() -> i64 { alpha.secret() }\n"))

    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    var run_argv = StrVec.new()
    run_argv.push(grace_bin)
    run_argv.push("run")
    run_argv.push(ok_f)
    assert(sys.exec_capture(run_argv) == 0)

    var chk_argv = StrVec.new()
    chk_argv.push(grace_bin)
    chk_argv.push("check")
    chk_argv.push(priv_f)
    assert(sys.exec_capture(chk_argv) != 0)
    assert(sys.last_stderr().contains("private_item"))
}

// Isolate the compiler and all its child processes from the user's cache.
// Only fixed CLI flags are split. Source and output paths remain single args.
fn run_with_cache(cache: str, compiler: str, cmd: str, file: str, out: str) -> i64 {
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = sys.env("GRACE_CACHE_DIR")
    let had_trace = sys.has_env("GRACE_CACHE_TRACE")
    let old_trace = sys.env("GRACE_CACHE_TRACE")
    let disabled = sys.has_env("GRACE_NO_CACHE")
    let old_disabled = sys.env("GRACE_NO_CACHE")
    defer {
        if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
        else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
        if had_trace { let _ = sys.set_env("GRACE_CACHE_TRACE", old_trace) }
        else { let _ = sys.unset_env("GRACE_CACHE_TRACE") }
        if disabled { let _ = sys.set_env("GRACE_NO_CACHE", old_disabled) }
    }
    assert sys.set_env("GRACE_CACHE_DIR", cache)
    assert sys.set_env("GRACE_CACHE_TRACE", "1")
    let _ = sys.unset_env("GRACE_NO_CACHE")
    var argv = StrVec.new()
    argv.push(compiler)
    for arg in cmd.split(" ") { argv.push(arg) }
    argv.push(file)
    if out.len() > 0 {
        argv.push("-o")
        argv.push(out)
    }
    sys.exec_capture(argv)
}

fn cache_hit() -> bool {
    sys.last_stderr().contains("native cache hit ")
}

test "native builds reuse exact inputs and invalidate transitive dependencies and include_str" {
    let base = fs.path_join(sys.temp_dir(), "grace native cache " + str.from_i64(time.now_ns()))
    defer { let _ = fs.remove_all(base) }
    let cache = fs.path_join(base, "cache")
    let entries = fs.path_join(cache, "native")
    assert fs.mkdir_all(base)
    let compiler = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    let data = fs.path_join(base, "message.txt")
    let leaf = fs.path_join(base, "leaf.grace")
    let mid = fs.path_join(base, "mid.grace")
    let main = fs.path_join(base, "main.grace")
    let out = fs.path_join(base, "app.exe")
    let other = fs.path_join(fs.path_join(base, "other"), "app.exe")
    let source = "fn hidden() -> str { \"a\" }\npub fn msg() -> str { hidden() + include_str(\"message.txt\") }\n"
    let entry = "use mid\nfn main() { println(mid.summary()) }\n"
    assert fs.write_text(data, "hello")
    assert fs.write_text(leaf, source)
    assert fs.write_text(mid, "use leaf\npub fn summary() -> str { leaf.msg() }\n")
    assert fs.write_text(main, entry)
    var run = StrVec.new()
    run.push(out)

    assert run_with_cache(cache, compiler, "build", main, out) == 0
    assert !cache_hit()
    assert fs.list_dir(entries).len() == 1
    assert sys.exec_capture(run) == 0 && sys.last_stdout().trim() == "ahello"
    let binary = fs.read_bytes(out)
    assert run_with_cache(cache, compiler, "build", main, other) == 0
    assert cache_hit() && fs.read_bytes(other).eq(binary)
    // Modifying a restored executable must leave the cache intact.
    assert fs.write_text(other, "modified")
    assert fs.remove(out)
    assert run_with_cache(cache, compiler, "build", main, out) == 0
    assert cache_hit() && fs.read_bytes(out).eq(binary)
    assert sys.exec_capture(run) == 0 && sys.last_stdout().trim() == "ahello"

    // Same byte counts, with no timestamp delay between edits.
    assert fs.write_text(leaf, source.replace_all("\"a\"", "\"b\""))
    assert run_with_cache(cache, compiler, "build", main, out) == 0
    assert !cache_hit()
    assert sys.exec_capture(run) == 0 && sys.last_stdout().trim() == "bhello"
    assert fs.write_text(data, "world")
    assert run_with_cache(cache, compiler, "build", main, out) == 0
    assert !cache_hit()
    assert sys.exec_capture(run) == 0 && sys.last_stdout().trim() == "bworld"
    assert fs.write_text(main, entry.replace_all("println", "print"))
    assert run_with_cache(cache, compiler, "build", main, out) == 0
    assert !cache_hit()
    assert sys.exec_capture(run) == 0 && sys.last_stdout() == "bworld"
    assert fs.list_dir(entries).len() == 4

    assert fs.remove(data)
    assert run_with_cache(cache, compiler, "build", main, out) != 0
    assert sys.last_stderr().contains("include_str_missing")
    assert fs.write_text(data, "hello")
    assert fs.write_text(leaf, source)
    assert fs.write_text(main, "use leaf\nfn main() { println(leaf.hidden()) }\n")
    assert run_with_cache(cache, compiler, "build", main, out) != 0
    assert sys.last_stderr().contains("private_item")
    assert run_with_cache(cache, compiler, "check", main, "") != 0
    assert sys.last_stderr().contains("private_item")
    assert fs.list_dir(entries).len() == 4
    assert fs.write_text(main, entry)
    assert run_with_cache(cache, compiler, "build", main, out) == 0
    assert cache_hit() && fs.read_bytes(out).eq(binary)
}

test "native cache separates compiler images, targets, test runners and codegen options" {
    let base = fs.path_join(sys.temp_dir(), "grace_cross_cache_" + str.from_i64(time.now_ns()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let compiler = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    let main = fs.path_join(base, "main.grace")
    let out = fs.path_join(base, "app.exe")
    let cache = fs.path_join(base, "cache")
    let entries = fs.path_join(cache, "native")
    assert fs.write_text(main, "fn main() { println(42) }\ntest \"cached test\" { assert 6 * 7 == 42 }\n")

    assert run_with_cache(cache, compiler, "build --dev", main, out) == 0
    assert !cache_hit()
    assert run_with_cache(cache, compiler, "build --release", main, out) == 0
    assert !cache_hit()
    assert run_with_cache(cache, compiler, "build -O3", main, out) == 0
    assert cache_hit()
    assert run_with_cache(cache, compiler, "build --checked-arith", main, out) == 0
    assert !cache_hit()
    assert run_with_cache(cache, compiler, "test", main, "") == 0
    assert !cache_hit() && sys.last_stdout().contains("cached test")
    assert run_with_cache(cache, compiler, "test", main, "") == 0
    assert cache_hit() && sys.last_stdout().contains("cached test")
    assert run_with_cache(cache, compiler, "build --test-runner", main, out) == 0
    assert cache_hit()
    assert fs.list_dir(entries).len() == 4
    assert run_with_cache(cache, compiler, "build --emit-mir", main, out) == 0
    assert !cache_hit() && fs.read_text(out).contains("main")
    if sys.os() == "linux" && sys.arch() == "x86_64" {
        assert run_with_cache(cache, compiler, "build --supercompile", main, out) == 0
        assert !cache_hit()
    }
    assert fs.list_dir(entries).len() == 4
    assert run_with_cache(cache, compiler, "build --target windows-x64", main, out) == 0
    let win = fs.read_bytes(out)
    assert win.len() > 4096 && win[0] == 77 && win[1] == 90
    assert win.read_u16_le(win.read_u32_le(60) + 4) == 0x8664
    assert run_with_cache(cache, compiler, "build --target windows-arm64", main, out) == 0
    let win_arm = fs.read_bytes(out)
    assert win_arm.read_u16_le(win_arm.read_u32_le(60) + 4) == 0xaa64
    assert run_with_cache(cache, compiler, "build --target linux-arm64", main, out) == 0
    let arm = fs.read_bytes(out)
    assert arm.len() > 256 && arm[0] == 127 && arm[1] == 69 && arm[18] == 183
    assert run_with_cache(cache, compiler, "build --target linux-arm64-musl", main, out) == 0
    assert !cache_hit()
    assert run_with_cache(cache, compiler, "build --target macos-arm64", main, out) == 0
    let mac = fs.read_bytes(out)
    assert mac.len() > 4096 && mac[0] == 207 && mac[1] == 250
    assert mac.read_u32_le(4) == 0x0100000c
    assert run_with_cache(cache, compiler, "build --target macos-x64", main, out) == 0
    assert fs.read_bytes(out).read_u32_le(4) == 0x01000007
    assert run_with_cache(cache, compiler, "build --target windows-x64", main, out) == 0
    assert cache_hit() && fs.read_bytes(out).eq(win)
    assert run_with_cache(cache, compiler, "build --target bogustarget", main, out) != 0
    assert sys.last_stderr().contains("unknown target")
    assert run_with_cache(fs.path_join(base, "isolated"), compiler, "build", main, out) == 0
    assert !cache_hit()

    // Linux accepts trailing bytes on ELF files. Give two compiler images
    // the same path, version and length but different content.
    if sys.os() == "linux" {
        let clone = fs.path_join(base, "grace")
        let update = fs.path_join(base, "grace.update")
        assert fs.copy_file(compiler, clone) && fs.chmod_exec(clone)
        assert run_with_cache(cache, clone, "build --dev", main, out) == 0
        assert cache_hit()
        for marker in "1,2".split(",") {
            assert fs.copy_file(compiler, update) && fs.append_text(update, marker)
            assert fs.chmod_exec(update) && fs.rename(update, clone)
            assert run_with_cache(cache, clone, "build --dev", main, out) == 0
            assert !cache_hit()
        }
        assert run_with_cache(cache, clone, "build --dev", main, out) == 0
        assert cache_hit()
    }
}

test "grace doc prints help and rejects unknown arguments without writing docs" {
    let base = fs.path_join(sys.temp_dir(), "grace_doc_help_test_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let src_dir = fs.path_join(base, "pkg")
    let out = fs.path_join(base, "out")
    assert(fs.mkdir_all(src_dir))
    assert(fs.write_text(fs.path_join(src_dir, "store.grace"), "/// Loads.\npub fn load() -> i64 { 1 }\n"))
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    for extra in ["--help", "-h", "--fromat", "second_path"] {
        var argv = StrVec.new()
        argv.push(grace_bin)
        argv.push("doc")
        argv.push(src_dir)
        argv.push("-o")
        argv.push(out)
        argv.push(extra)
        let rc = sys.exec_capture(argv)
        if extra == "--help" || extra == "-h" {
            assert(rc == 0)
            assert(sys.last_stdout().contains("usage: grace doc [path] [flags]"))
            assert(sys.last_stdout().contains("--format <html|md|json>"))
        } else {
            assert(rc == 1)
            assert(sys.last_stderr().contains("error: unexpected doc argument `" + extra + "`"))
        }
        assert(!fs.exists(out))
    }
}

test "grace doc extracts //! and /// docs into HTML, Markdown, and JSON with effect badges" {
    let base = fs.path_join(sys.temp_dir(), "grace_doc_test_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let src_dir = fs.path_join(base, "pkg")
    let html_out = fs.path_join(base, "docs_html")
    let md_out = fs.path_join(base, "docs_md")
    let json_out = fs.path_join(base, "docs_json")
    assert(fs.mkdir_all(src_dir))

    let sample_f = fs.path_join(src_dir, "store.grace")
    assert(fs.write_text(sample_f,
        "//! Key-value storage engine.\n" +
        "//!\n" +
        "//! Provides capability-gated disk persistence.\n\n" +
        "/// Storage failure effect.\n" +
        "pub effect StoreErr {\n    abort fn fail(msg: str) -> never\n}\n\n" +
        "/// Configuration record.\n" +
        "pub struct Config {\n    pub path: str,\n}\n\n" +
        "impl Config {\n" +
        "    /// Creates a new `Config` pointing at `path`.\n" +
        "    pub fn new(path: str) -> Config { Config { path: path } }\n" +
        "}\n\n" +
        "/// Private helper that should be hidden by default.\n" +
        "fn secret_helper() -> i64 { 1 }\n\n" +
        "/// Reads a value from disk.\n" +
        "pub fn load(cfg: Config) -> str with fs.Read {\n" +
        "    cfg.path\n" +
        "}\n"
    ))

    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    // 1. HTML output
    var h_argv = StrVec.new()
    h_argv.push(grace_bin)
    h_argv.push("doc")
    h_argv.push(src_dir)
    h_argv.push("-o")
    h_argv.push(html_out)
    h_argv.push("--prefix")
    h_argv.push("pkg.")
    h_argv.push("--title")
    h_argv.push("Pkg API")
    assert(sys.exec_capture(h_argv) == 0)

    let mod_html = fs.read_text(fs.path_join(html_out, "store.html"))
    assert(mod_html.contains("pkg.store"))
    assert(mod_html.contains("Key-value storage engine"))
    assert(mod_html.contains("with fs.Read"))
    assert(mod_html.contains("Config.new"))
    assert(mod_html.contains("Reads a value from disk"))
    assert(!mod_html.contains("id=\"fn-secret_helper\""))
    assert(fs.is_file(fs.path_join(html_out, "store.grace")))
    assert(fs.is_file(fs.path_join(html_out, "index.html")))

    // Search index JSON is strict valid RFC 8259 JSON
    let sjson = fs.read_text(fs.path_join(html_out, "search-index.json"))
    assert(json.validate(sjson))
    let sdoc = JsonDoc.parse(sjson)
    assert(sdoc.is_valid())
    assert(sdoc.get_str("title") == "Pkg API")

    // 2. Markdown output with --private includes private helper
    var m_argv = StrVec.new()
    m_argv.push(grace_bin)
    m_argv.push("doc")
    m_argv.push(src_dir)
    m_argv.push("-o")
    m_argv.push(md_out)
    m_argv.push("--format")
    m_argv.push("md")
    m_argv.push("--private")
    assert(sys.exec_capture(m_argv) == 0)
    let mod_md = fs.read_text(fs.path_join(md_out, "store.md"))
    assert(mod_md.contains("pub fn load(cfg: Config) -> str with fs.Read"))
    assert(mod_md.contains("secret_helper"))
    assert(fs.is_file(fs.path_join(md_out, "INDEX.md")))

    // 3. JSON output
    var j_argv = StrVec.new()
    j_argv.push(grace_bin)
    j_argv.push("doc")
    j_argv.push(src_dir)
    j_argv.push("-o")
    j_argv.push(json_out)
    j_argv.push("--format")
    j_argv.push("json")
    assert(sys.exec_capture(j_argv) == 0)
    assert(json.validate(fs.read_text(fs.path_join(json_out, "docs.json"))))
}

test "grace api prints compact signatures, filters symbols, and reports errors" {
    let base = fs.path_join(sys.temp_dir(), "grace_api_test_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let sample = fs.path_join(base, "store.grace")
    assert(fs.write_text(sample,
        "//! Storage helpers.\n\n" +
        "/// Holds a path.\n" +
        "pub struct Config {\n" +
        "    /// Field docs must not leak into compact signatures.\n" +
        "    pub path: str,\n" +
        "}\n\n" +
        "impl Config {\n" +
        "    /// Creates a config.\n" +
        "    pub fn new(path: str) -> Config { Config { path: path } }\n" +
        "}\n\n" +
        "fn private_helper() -> i64 { 1 }\n\n" +
        "/// Reads a config path.\n" +
        "pub fn load(cfg: Config) -> str with fs.Read {\n" +
        "    cfg.path\n" +
        "}\n"
    ))
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    // 1. Standard library module: signatures collapse to one line without doc comments.
    var m_argv = StrVec.new()
    m_argv.push(grace_bin)
    m_argv.push("api")
    m_argv.push("std.fs")
    assert(sys.exec_capture(m_argv) == 0)
    let m_out = sys.last_stdout()
    assert(m_out.contains("std.fs — "))
    assert(m_out.contains("std/fs.grace · "))
    assert(m_out.contains("pub fn read_text(path: str) -> str with fs.Read"))
    assert(!m_out.contains("///"))

    // 2. Symbol lookup with --docs appends the first doc line for fns and methods.
    var s_argv = StrVec.new()
    s_argv.push(grace_bin)
    s_argv.push("api")
    s_argv.push("std.fs.read_text")
    s_argv.push("--docs")
    assert(sys.exec_capture(s_argv) == 0)
    let s_out = sys.last_stdout()
    assert(s_out.contains("pub fn read_text(path: str) -> str with fs.Read  — "))
    assert(s_out.contains("### DirCap"))

    // 3. Type symbol shows the struct and its methods.
    var t_argv = StrVec.new()
    t_argv.push(grace_bin)
    t_argv.push("api")
    t_argv.push("std.http.HttpServer")
    assert(sys.exec_capture(t_argv) == 0)
    let t_out = sys.last_stdout()
    assert(t_out.contains("pub struct HttpServer"))
    assert(t_out.contains("### HttpServer"))
    assert(t_out.contains("pub fn new() -> HttpServer"))

    // 4. Local file: private items are hidden and struct bodies collapse to one line.
    var f_argv = StrVec.new()
    f_argv.push(grace_bin)
    f_argv.push("api")
    f_argv.push(sample)
    f_argv.push("-d")
    assert(sys.exec_capture(f_argv) == 0)
    let f_out = sys.last_stdout()
    assert(f_out.contains("store — Storage helpers."))
    assert(f_out.contains("pub struct Config { pub path: str }  — Holds a path."))
    assert(f_out.contains("pub fn load(cfg: Config) -> str with fs.Read  — Reads a config path."))
    assert(f_out.contains("### Config"))
    assert(f_out.contains("pub fn new(path: str) -> Config  — Creates a config."))
    assert(!f_out.contains("private_helper"))
    assert(!f_out.contains("Field docs must not leak"))

    // 5. No-argument list covers public modules and omits runtime-only modules.
    var l_argv = StrVec.new()
    l_argv.push(grace_bin)
    l_argv.push("api")
    assert(sys.exec_capture(l_argv) == 0)
    let l_out = sys.last_stdout()
    assert(l_out.contains("standard library modules"))
    assert(l_out.contains("std.fs ("))
    assert(!l_out.contains("std.rt_"))
    assert(!l_out.contains("_pure"))

    // 6. Unknown modules, unknown items and unknown flags fail closed.
    var e1 = StrVec.new()
    e1.push(grace_bin)
    e1.push("api")
    e1.push("std.nope")
    assert(sys.exec_capture(e1) == 1)
    assert(sys.last_stderr().contains("error: unknown module `std.nope`"))
    var e2 = StrVec.new()
    e2.push(grace_bin)
    e2.push("api")
    e2.push("std.fs.nope")
    assert(sys.exec_capture(e2) == 1)
    assert(sys.last_stderr().contains("error: no public item `nope` in std/fs.grace"))
    var e3 = StrVec.new()
    e3.push(grace_bin)
    e3.push("api")
    e3.push("--bogus")
    assert(sys.exec_capture(e3) == 1)
    assert(sys.last_stderr().contains("error: unexpected api argument `--bogus`"))

    // 7. Help succeeds and documents both flags.
    var h_argv = StrVec.new()
    h_argv.push(grace_bin)
    h_argv.push("api")
    h_argv.push("--help")
    assert(sys.exec_capture(h_argv) == 0)
    let h_out = sys.last_stdout()
    assert(h_out.contains("usage: grace api "))
    assert(h_out.contains("--docs"))

    // 8. Top-level grace --help documents multi-target api syntax.
    var gh_argv = StrVec.new()
    gh_argv.push(grace_bin)
    gh_argv.push("--help")
    assert(sys.exec_capture(gh_argv) == 0)
    assert(sys.last_stdout().contains("api [module|module.symbol|file.grace ...] [--docs]"))
}

fn api_line_has_unquoted_comment(line: str) -> bool {
    let buf = Bytes.from_str(line)
    let n = buf.len()
    var i: i64 = 0
    while i < n {
        let b = buf[i]
        if b == 34 {
            i += 1
            while i < n {
                let c = buf[i]
                i += 1
                if c == 92 && i < n { i += 1 }
                else if c == 34 { break }
            }
            continue
        }
        if b == 39 {
            i += 1
            while i < n {
                let c = buf[i]
                i += 1
                if c == 92 && i < n { i += 1 }
                else if c == 39 { break }
            }
            continue
        }
        if b == 47 && i + 1 < n && (buf[i + 1] == 47 || buf[i + 1] == 42) {
            return true
        }
        i += 1
    }
    false
}

test "grace api strips inline comments, preserves literals, validates paths/syntax/dots, and works from temp dir" {
    let base = fs.path_join(sys.temp_dir(), "grace_api_edge_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let grace_bin = fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")

    // 1. Inline // comments, nested /* */ comments, preserved string/char literals, and empty-summary doc (`/// ---`).
    let edge_f = fs.path_join(base, "edge.grace")
    assert(fs.write_text(edge_f,
        "//! Edge cases.\n\n" +
        "/// ---\n" +
        "pub fn separator_doc() -> i64 { 0 }\n\n" +
        "/// Multi-line struct with comments.\n" +
        "pub struct Record {\n" +
        "    pub id: i64, // trailing line comment\n" +
        "    pub tag: str, /* inline /* nested */ block comment */\n" +
        "}\n\n" +
        "/// URL constant.\n" +
        "pub const ENDPOINT: str = \"https://example.com/a  b, }\" // strip trailing comment\n\n" +
        "/// Escaped quotes.\n" +
        "pub const ESCAPED: str = \"keep \\\" // inside\" // strip me\n\n" +
        "/// Char literal.\n" +
        "pub const SLASH_CH: i64 = '/' // strip char comment\n"
    ))
    var a1 = StrVec.new()
    a1.push(grace_bin); a1.push("api"); a1.push(edge_f); a1.push("--docs")
    assert(sys.exec_capture(a1) == 0)
    let o1 = sys.last_stdout()
    assert(o1.contains("pub struct Record { pub id: i64, pub tag: str }  — Multi-line struct with comments."))
    assert(o1.contains("pub const ENDPOINT: str = \"https://example.com/a  b, }\"  — URL constant."))
    assert(o1.contains("pub const ESCAPED: str = \"keep \\\" // inside\"  — Escaped quotes."))
    assert(o1.contains("pub const SLASH_CH: i64 = '/'  — Char literal."))
    assert(!o1.contains("trailing line comment"))
    assert(!o1.contains("nested"))
    assert(!o1.contains("strip trailing comment"))
    assert(!o1.contains("strip me"))
    assert(!o1.contains("strip char comment"))
    assert(o1.contains("pub fn separator_doc() -> i64\n"))
    assert(!o1.contains("pub fn separator_doc() -> i64  —"))

    // 2. Nonexistent .grace or slash paths fail strictly with `file not found` (no stdlib fallback).
    let missing = fs.path_join(base, "does_not_exist.grace")
    var p1 = StrVec.new()
    p1.push(grace_bin); p1.push("api"); p1.push(missing)
    assert(sys.exec_capture(p1) == 1)
    assert(sys.last_stderr().contains("error: file not found: " + missing))
    assert(!sys.last_stderr().contains("unknown module"))

    var p2 = StrVec.new()
    p2.push(grace_bin); p2.push("api"); p2.push("no_such_dir/fs")
    assert(sys.exec_capture(p2) == 1)
    assert(sys.last_stderr().contains("error: file not found: no_such_dir/fs"))

    var p3 = StrVec.new()
    p3.push(grace_bin); p3.push("api"); p3.push("no_such_dir\\fs")
    assert(sys.exec_capture(p3) == 1)
    assert(sys.last_stderr().contains("error: file not found: no_such_dir\\fs"))

    // 3. Empty and private-only .grace files report `error: no public items in <path>`.
    let empty_f = fs.path_join(base, "empty.grace")
    assert(fs.write_text(empty_f, ""))
    var em1 = StrVec.new()
    em1.push(grace_bin); em1.push("api"); em1.push(empty_f)
    assert(sys.exec_capture(em1) == 1)
    assert(sys.last_stderr().contains("error: no public items in " + empty_f))
    assert(!sys.last_stderr().contains("no public item ``"))

    let priv_f = fs.path_join(base, "private_only.grace")
    assert(fs.write_text(priv_f, "fn secret() -> i64 { 42 }\n"))
    var em2 = StrVec.new()
    em2.push(grace_bin); em2.push("api"); em2.push(priv_f)
    assert(sys.exec_capture(em2) == 1)
    assert(sys.last_stderr().contains("error: no public items in " + priv_f))
    assert(!sys.last_stderr().contains("no public item ``"))

    // 4. Trailing, leading, and empty dot segments fail with exit 1 instead of dumping whole modules.
    var bad_dots = StrVec.new()
    bad_dots.push("std.fs.")
    bad_dots.push("fs.")
    bad_dots.push(".fs")
    bad_dots.push("std..fs")
    bad_dots.push("std.fs..read_text")
    bad_dots.push("std.fs.DirCap.")
    var di: i64 = 0
    while di < bad_dots.len() {
        var da = StrVec.new()
        da.push(grace_bin); da.push("api"); da.push(bad_dots.get(di))
        assert(sys.exec_capture(da) == 1)
        assert(str.len(sys.last_stdout()) == 0)
        assert(sys.last_stderr().contains("error: unknown module"))
        di += 1
    }

    // 5. Malformed .grace file fails with rendered parse diagnostics and exit 1.
    let broken_f = fs.path_join(base, "broken.grace")
    assert(fs.write_text(broken_f, "pub fn ok() -> i64 { 1 }\npub fn broken( {\n"))
    var br = StrVec.new()
    br.push(grace_bin); br.push("api"); br.push(broken_f)
    assert(sys.exec_capture(br) == 1)
    assert(str.len(sys.last_stdout()) == 0)
    assert(sys.last_stderr().contains("error["))

    // 6. Mixed failing/succeeding targets have no leading or trailing blank lines.
    var mx1 = StrVec.new()
    mx1.push(grace_bin); mx1.push("api"); mx1.push("std.fs.nope"); mx1.push("std.io.println")
    assert(sys.exec_capture(mx1) == 1)
    let mo1 = sys.last_stdout()
    assert(str.starts_with(mo1, "std.io"))
    assert(!str.starts_with(mo1, "\n"))

    var mx2 = StrVec.new()
    mx2.push(grace_bin); mx2.push("api"); mx2.push("std.io.println"); mx2.push("std.fs.nope")
    assert(sys.exec_capture(mx2) == 1)
    let mo2 = sys.last_stdout()
    assert(str.starts_with(mo2, "std.io"))
    assert(!str.ends_with(mo2, "\n\n"))

    var mx3 = StrVec.new()
    mx3.push(grace_bin); mx3.push("api"); mx3.push("std.io.println"); mx3.push("std.fs.nope"); mx3.push("std.str.len")
    assert(sys.exec_capture(mx3) == 1)
    let mo3 = sys.last_stdout()
    assert(str.starts_with(mo3, "std.io"))
    assert(mo3.contains("\n\nstd.str"))
    assert(!str.ends_with(mo3, "\n\n"))

    // 7. Standalone execution from temp dir (`/tmp`): std.tls.OcspResult, std.cli.Cli, and every public module.
    let orig_cwd = sys.cwd()
    defer { let _ = sys.chdir(orig_cwd) }
    assert(sys.chdir(sys.temp_dir()))

    var ocsp = StrVec.new()
    ocsp.push(grace_bin); ocsp.push("api"); ocsp.push("std.tls.OcspResult")
    assert(sys.exec_capture(ocsp) == 0)
    let ocsp_out = sys.last_stdout()
    assert(ocsp_out.contains("pub struct OcspResult { pub valid: bool, pub status: i64, pub err: str, pub this_update: i64, pub next_update: i64, pub produced_at: i64 }"))
    assert(!ocsp_out.contains("//"))

    var cli_q = StrVec.new()
    cli_q.push(grace_bin); cli_q.push("api"); cli_q.push("std.cli.Cli")
    assert(sys.exec_capture(cli_q) == 0)
    let cli_out = sys.last_stdout()
    assert(cli_out.contains("pub struct Cli {"))
    assert(!cli_out.contains("//"))

    var list_cmd = StrVec.new()
    list_cmd.push(grace_bin); list_cmd.push("api")
    assert(sys.exec_capture(list_cmd) == 0)
    let list_lines = str.split(sys.last_stdout(), "\n")
    var all_cmd = StrVec.new()
    all_cmd.push(grace_bin); all_cmd.push("api")
    var mod_count: i64 = 0
    var li: i64 = 0
    while li < list_lines.len() {
        let ln = list_lines.get(li)
        if str.starts_with(ln, "std.") {
            let sp = str.split(ln, " ")
            if sp.len() > 0 {
                all_cmd.push(sp.get(0))
                mod_count += 1
            }
        }
        li += 1
    }
    assert(mod_count >= 50)
    assert(sys.exec_capture(all_cmd) == 0)
    assert(str.len(sys.last_stderr()) == 0)
    let all_out = sys.last_stdout()
    let sig_lines = str.split(all_out, "\n")
    var si: i64 = 0
    while si < sig_lines.len() {
        let sl = sig_lines.get(si)
        if str.starts_with(sl, "pub ") || str.starts_with(sl, "must ") || str.starts_with(sl, "@") {
            assert(!api_line_has_unquoted_comment(sl))
        }
        si += 1
    }
}

test "module-owned stdlib types support selective, aliased, and module-qualified access" {
    // Module-qualified static constructors & type annotations
    var d: collections.Dict = collections.Dict.new()
    d.set("lang", "Grace")
    assert(d.get("lang") == "Grace")

    var c: cli.Cli = cli.Cli.new("qual", "0.2.6", "qualified cli")
    c.flag("ok", "o", "flag")
    var av = StrVec.new()
    av.push("-o")
    assert(c.parse_args(av))
    assert(c.has("ok"))

    // Aliased import (`use std.cli.{Cli as MyCli}` + `use std.collections.{HashMap as Map}`)
    let base = fs.path_join(sys.temp_dir(), "grace_std_scope_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let ok_f = fs.path_join(base, "ok_alias.grace")
    assert(fs.write_text(ok_f,
        "use std.cli.{Cli as MyCli}\n" +
        "use std.collections.{HashMap as Map}\n" +
        "use std.regex\n" +
        "fn count_pos(c: MyCli) -> i64 { c.pos_count() }\n" +
        "fn main() -> i64 {\n" +
        "    var c = MyCli.new(\"alias\", \"1.0\", \"desc\")\n" +
        "    var args = StrVec.new()\n" +
        "    args.push(\"sub\")\n" +
        "    assert c.parse_args(args)\n" +
        "    assert count_pos(c) == 1\n" +
        "    var m: Map = Map.new()\n" +
        "    m.insert(7, 42)\n" +
        "    assert m.get_or(7, 0) == 42\n" +
        "    let re: regex.Regex = regex.Regex.compile(\"[0-9]+\")\n" +
        "    assert re.is_match(\"v026\")\n" +
        "    0\n" +
        "}\n"
    ))
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var run_argv = StrVec.new()
    run_argv.push(grace_bin)
    run_argv.push("run")
    run_argv.push(ok_f)
    assert(sys.exec_capture(run_argv) == 0)
}

struct RefPair {
    pub x: i64,
    pub y: i64,
}

fn ref_swap(mut a: i64, mut b: i64) {
    let t = a
    a = b
    b = t
}

fn ref_pick(a: ref i64, b: ref i64, first: bool) -> ref i64 of(a, b) {
    if first { a } else { b }
}

fn ref_pick_mut(mut a: i64, mut b: i64, first: bool) -> ref mut i64 of(a, b) {
    if first { a } else { b }
}

test "true references, mutable aliases, scalar mut pass-by-ref, and provenance returns" {
    var x: i64 = 10
    let &ro = x
    assert(ro == 10)
    var &rw = mut x
    rw += 5
    assert(x == 15 && rw == 15)

    var p = RefPair { x: 1, y: 2 }
    var &fx = mut p.x
    fx = 99
    assert(p.x == 99 && p.y == 2)

    var v = Vec.new()
    v.push(10)
    v.push(20)
    var &e1 = mut v[1]
    e1 += 7
    assert(v[1] == 27)

    var a: i64 = 3
    var b: i64 = 9
    ref_swap(mut a, mut b)
    assert(a == 9 && b == 3)
    ref_swap(mut p.x, mut p.y)
    assert(p.x == 2 && p.y == 99)

    let &chosen = ref_pick(a, b, true)
    assert(chosen == 9)
    assert(ref_pick(a, b, false) == 3)

    var &slot = mut ref_pick_mut(mut a, mut b, false)
    slot = 77
    assert(b == 77 && a == 9)
}

test "package.grace manifest, local path deps, git third-party deps, and grace.lock" {
    let base = fs.path_join(sys.temp_dir(), "grace_pkg_e2e_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let cdir = fs.path_join(base, "cache")
    let grace_bin = fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
    let old_cwd = sys.cwd()
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = sys.env("GRACE_CACHE_DIR")
    let _ = sys.set_env("GRACE_CACHE_DIR", cdir)
    defer {
        let _ = sys.chdir(old_cwd)
        if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
        else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    }

    assert(sys.chdir(base))

    // 1. Local path library package `mathkit` with root + submodule
    var v_new_lib = StrVec.new()
    v_new_lib.push(grace_bin); v_new_lib.push("new"); v_new_lib.push("--lib"); v_new_lib.push("mathkit")
    assert(sys.exec_capture(v_new_lib) == 0)
    assert(fs.write_text(fs.path_join(base, "mathkit/src/stats.grace"), "pub fn dbl(x: i64) -> i64 { x * 2 }\n"))

    // 2. Local bare-like git third-party package `greeter` tagged v1.0.0
    var v_new_git = StrVec.new()
    v_new_git.push(grace_bin); v_new_git.push("new"); v_new_git.push("--lib"); v_new_git.push("greeter")
    assert(sys.exec_capture(v_new_git) == 0)
    let g_dir = fs.path_join(base, "greeter")
    assert(fs.write_text(fs.path_join(g_dir, "src/lib.grace"), "use std.str\npub fn hi(s: str) -> str { \"HI:\" + str.to_upper(s) }\n"))
    assert(sys.chdir(g_dir))
    var g1 = StrVec.new(); g1.push("git"); g1.push("init"); g1.push("-q"); assert(sys.exec_capture(g1) == 0)
    var g2 = StrVec.new(); g2.push("git"); g2.push("config"); g2.push("user.email"); g2.push("t@g.dev"); assert(sys.exec_capture(g2) == 0)
    var g3 = StrVec.new(); g3.push("git"); g3.push("config"); g3.push("user.name"); g3.push("Grace"); assert(sys.exec_capture(g3) == 0)
    var g3a = StrVec.new(); g3a.push("git"); g3a.push("config"); g3a.push("commit.gpgsign"); g3a.push("false"); assert(sys.exec_capture(g3a) == 0)
    var g3b = StrVec.new(); g3b.push("git"); g3b.push("config"); g3b.push("tag.gpgsign"); g3b.push("false"); assert(sys.exec_capture(g3b) == 0)
    var g4 = StrVec.new(); g4.push("git"); g4.push("add"); g4.push("."); assert(sys.exec_capture(g4) == 0)
    var g5 = StrVec.new(); g5.push("git"); g5.push("commit"); g5.push("-q"); g5.push("-m"); g5.push("v1"); assert(sys.exec_capture(g5) == 0)
    var g6 = StrVec.new(); g6.push("git"); g6.push("tag"); g6.push("v1.0.0"); assert(sys.exec_capture(g6) == 0)

    // 3. Consumer app `my_app` adding both deps & running with default package.grace entry
    assert(sys.chdir(base))
    var v_new_app = StrVec.new()
    v_new_app.push(grace_bin); v_new_app.push("new"); v_new_app.push("my_app")
    assert(sys.exec_capture(v_new_app) == 0)
    let app_dir = fs.path_join(base, "my_app")
    assert(sys.chdir(app_dir))

    var v_add1 = StrVec.new()
    v_add1.push(grace_bin); v_add1.push("add"); v_add1.push("../mathkit")
    assert(sys.exec_capture(v_add1) == 0)

    // Git file URLs use forward slashes, including /C:/ on Windows.
    let repo_path = if sys.os() == "windows" { g_dir.replace_all("\\", "/") } else { g_dir }
    let repo_url = if repo_path.starts_with("//") { "file:" + repo_path }
        else if repo_path.starts_with("/") { "file://" + repo_path }
        else { "file:///" + repo_path }
    var v_add2 = StrVec.new()
    v_add2.push(grace_bin); v_add2.push("add"); v_add2.push(repo_url); v_add2.push("--as"); v_add2.push("greeter"); v_add2.push("--tag"); v_add2.push("v1.0.0")
    assert(sys.exec_capture(v_add2) == 0)

    assert(fs.is_file(fs.path_join(app_dir, "grace.lock")))
    assert(fs.read_text(fs.path_join(app_dir, "grace.lock")).contains("greeter\tgit\t"))

    assert(fs.write_text(fs.path_join(app_dir, "src/main.grace"),
        "use mathkit\nuse mathkit.stats\nuse greeter.{hi}\n" +
        "fn main() -> i64 {\n" +
        "    assert mathkit.add(20, 22) == 42\n" +
        "    assert stats.dbl(21) == 42\n" +
        "    println(hi(\"grace\"))\n" +
        "    0\n" +
        "}\n"
    ))

    var v_run = StrVec.new()
    v_run.push(grace_bin); v_run.push("run")
    assert(sys.exec_capture(v_run) == 0)
    assert(sys.last_stdout().trim() == "HI:GRACE")

    // 4. `grace remove` cleanly removes dep from package.grace
    var v_rm = StrVec.new()
    v_rm.push(grace_bin); v_rm.push("remove"); v_rm.push("mathkit")
    assert(sys.exec_capture(v_rm) == 0)
    assert(!fs.read_text(fs.path_join(app_dir, "package.grace")).contains("\"mathkit\""))
}

fn custom_lcg_step(n: i64, state: i64) -> i64 {
    if n <= 0 { return state }
    let next = (state * 1103515245 + 12347) & 2147483647
    become custom_lcg_step(n - 1, next)
}

fn custom_tri(n: i64, acc: i64) -> i64 {
    if n <= 0 { return acc }
    become custom_tri(n - 1, acc + n)
}

fn hoisted_while_sum(v: [i64], passes: i64) -> i64 {
    var acc: i64 = 10
    var p: i64 = 0
    while p < passes {
        for i in 0..v.len() { acc += v[i] }
        p += 1
    }
    acc
}

fn hoisted_for_sum(v: [i64], passes: i64) -> i64 {
    var acc: i64 = 5
    for _ in 0..passes {
        for i in 0..v.len() { acc += v[i] }
    }
    acc
}

fn race_dyn(d0: i64, d1: i64) -> i64 with task.Async + Clock {
    task.race(
        { task.sleep(d0); 11 },
        { task.sleep(d1); 22 },
    )
}

test "general affine tail-call recurrence, loop-invariant hoisting, and pure task.race lowering" {
    // 1. Arbitrary function name + non-standard constant C = 12347
    assert(custom_lcg_step(50_000_000, 42) == 699025578)
    assert(custom_lcg_step(0, 9999999999) == 9999999999)
    assert(custom_lcg_step(-5, 77) == 77)
    assert(custom_tri(50_000_000, 7) == 1250000025000007)
    assert(custom_tri(0, 7) == 7)

    // 2. General loop-invariant nested reduction hoisting (zero, positive, negative passes)
    var v = Vec.new()
    for i in 1..=10 { v.push(i) }
    assert(hoisted_while_sum(v, 0) == 10)
    assert(hoisted_while_sum(v, -3) == 10)
    assert(hoisted_while_sum(v, 1000) == 55010)
    assert(hoisted_for_sum(v, 0) == 5)
    assert(hoisted_for_sum(v, 1000) == 55005)

    // 3. Pure task.race fast lowering preserves exact virtual Clock & runtime tie-breaking
    with task.deterministic(seed: 0) {
        assert(race_dyn(40.ms, 10.ms) == 22)
        assert(Clock.now() == 10.ms)
        assert(race_dyn(5.ms, 5.ms) == 11)
        assert(Clock.now() == 15.ms)
        assert(race_dyn(3.ms, 9.ms) == 11)
        assert(Clock.now() == 18.ms)
    }
}

test "effect-verified --supercompile emits tiny zero-libc ELF for pure structs/SHA-256 and refuses impure code" {
    if !str.eq(sys.os(), "linux") || !str.eq(sys.arch(), "x86_64") { return }

    let base = fs.path_join(sys.temp_dir(), "grace_sc_test_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let grace_bin = fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")

    // 1. Complex pure program with struct + impl + HashMap + SHA-256
    let pure_src = fs.path_join(base, "pure_sha.grace")
    let pure_bin = fs.path_join(base, "pure_sha")
    assert(fs.write_text(pure_src,
        "use std.str\n" +
        "use std.collections.HashMap\n" +
        "use std.crypto\n" +
        "struct Pair { a: i64, b: i64 }\n" +
        "impl Pair { fn sum(self) -> i64 { self.a + self.b } }\n" +
        "pub fn main() -> i64 {\n" +
        "    var m = HashMap.new()\n" +
        "    m[1] = 40\n" +
        "    let p = Pair { a: m[1], b: 2 }\n" +
        "    let h = crypto.sha256_str(\"grace\")\n" +
        "    println(str.from_i64(p.sum()) + \":\" + str.slice(h, 0, 8))\n" +
        "    0\n" +
        "}\n"
    ))
    var b1 = StrVec.new()
    b1.push(grace_bin); b1.push("build"); b1.push(pure_src); b1.push("--supercompile"); b1.push("-o"); b1.push(pure_bin)
    assert(sys.exec_capture(b1) == 0)
    let sz1 = fs.file_size(pure_bin)
    assert(sz1 > 120 && sz1 < 180)
    var r1 = StrVec.new()
    r1.push(pure_bin)
    assert(sys.exec_capture(r1) == 0)
    let expected_sha = str.slice(crypto.sha256_str("grace"), 0, 8)
    assert(sys.last_stdout().trim() == "42:" + expected_sha)

    // 2. Impure program reading sys.argc() MUST NOT be residualized into a static constant ELF!
    let imp_src = fs.path_join(base, "impure_args.grace")
    let imp_bin = fs.path_join(base, "impure_args")
    assert(fs.write_text(imp_src,
        "use std.sys\n" +
        "pub fn main() -> i64 {\n" +
        "    println(sys.argc())\n" +
        "    0\n" +
        "}\n"
    ))
    var b2 = StrVec.new()
    b2.push(grace_bin); b2.push("build"); b2.push(imp_src); b2.push("--supercompile"); b2.push("-o"); b2.push(imp_bin)
    assert(sys.exec_capture(b2) == 0)
    assert(sys.last_stderr().contains("impure/open program"))
    assert(fs.file_size(imp_bin) > 512)

    var r2 = StrVec.new()
    r2.push(imp_bin); r2.push("a"); r2.push("b"); r2.push("c")
    assert(sys.exec_capture(r2) == 0)
    assert(sys.last_stdout().trim() == "4")
}

fn assert_traps_with(grace_bin: str, dir: str, tag: str, src: str, expected_trap: str) with fs.Read + fs.Write {
    let sp = fs.path_join(dir, tag + ".grace")
    let bp = fs.path_join(dir, tag + ".exe")
    assert(fs.write_text(sp, src))
    var b = StrVec.new()
    b.push(grace_bin); b.push("build"); b.push(sp); b.push("--release"); b.push("-o"); b.push(bp)
    assert(sys.exec_capture(b) == 0)
    var r = StrVec.new()
    r.push(bp)
    assert(sys.exec_capture(r) != 0)
    assert(sys.last_stderr().contains(expected_trap))
}

test "soundness: DBM bounds and div0 proofs are invalidated on mutation, branches, loops, and aliases" {
    let base = fs.path_join(sys.temp_dir(), "grace_dbm_sound_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let grace_bin = fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")

    // Issue #1.2: v.clear() invalidates `i < v.len()`
    assert_traps_with(grace_bin, base, "clear_bounds",
        "fn main() -> i64 {\n" +
        "    var v = Vec.new()\n" +
        "    v.push(11); v.push(22); v.push(33)\n" +
        "    let i: i64 = 2\n" +
        "    if i >= 0 && i < v.len() { v.clear(); println(v[i]) }\n" +
        "    0\n" +
        "}\n",
        "index_oob"
    )

    // Loop back-edge: v.clear() after v[i] inside `for i in 0..v.len()`
    assert_traps_with(grace_bin, base, "for_clear",
        "fn main() -> i64 {\n" +
        "    var v = Vec.new()\n" +
        "    v.push(11); v.push(22); v.push(33)\n" +
        "    for i in 0..v.len() { let x = v[i]; v.clear(); println(x) }\n" +
        "    0\n" +
        "}\n",
        "index_oob"
    )

    // Branch join: v.clear() inside nested `if` must not be resurrected after the `if`
    assert_traps_with(grace_bin, base, "if_clear",
        "fn main() -> i64 {\n" +
        "    var v = Vec.new()\n" +
        "    v.push(11); v.push(22); v.push(33)\n" +
        "    let i: i64 = 2\n" +
        "    let flag = true\n" +
        "    if i >= 0 && i < v.len() { if flag { v.clear() }; println(v[i]) }\n" +
        "    0\n" +
        "}\n",
        "index_oob"
    )

    // Issue #1.3: reassigning `d = 0` after `if d != 0` invalidates LF_NONZERO
    assert_traps_with(grace_bin, base, "div_reassign",
        "fn main() -> i64 {\n" +
        "    var d: i64 = 5\n" +
        "    if d != 0 { d = 0; println(10 / d) }\n" +
        "    0\n" +
        "}\n",
        "div_by_zero"
    )

    // Compound assignment & branch join & mutable alias mutation all invalidate LF_NONZERO
    assert_traps_with(grace_bin, base, "div_sub",
        "fn main() -> i64 { var d: i64 = 5; if d != 0 { d -= 5; println(10 / d) }; 0 }\n",
        "div_by_zero"
    )
    assert_traps_with(grace_bin, base, "div_alias",
        "fn main() -> i64 { var d: i64 = 5; if d != 0 { var &r = mut d; r = 0; println(10 / d) }; 0 }\n",
        "div_by_zero"
    )
    assert_traps_with(grace_bin, base, "div_branch",
        "fn main() -> i64 { var d: i64 = 5; let flag = true; if d != 0 { if flag { d = 0 }; println(10 / d) }; 0 }\n",
        "div_by_zero"
    )
}


test "assert reads a condition that starts with parentheses" {
    let a = 3
    assert (a + 1) == 4
    assert (a * 2) == 6, "with a message"
    assert (a == 3) && a != 4
    assert (a == 3), "only parentheses"
    assert(a == 3, "call form")
    assert(a == 3)
}
