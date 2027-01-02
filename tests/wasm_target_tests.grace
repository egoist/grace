// `--target wasm32`: the whole language in a module without a browser host.
// Builds run through the CLI. The modules run in Node and in std.wasm_sandbox.
use std.enc
use std.fs
use std.math
use std.str
use std.sys
use std.wasm_sandbox.{WasmSandbox}

fn grace_bin() -> str {
    let b = sys.env("GRACE_TEST_BIN")
    if str.len(b) > 0 { b } else { "./build/grace" }
}

fn scratch(name: str) -> str with fs.Read + fs.Write {
    let dir = fs.path_join(sys.temp_dir(), "grace_wasm32_" + name + "_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(dir)
    dir
}

// Returns the exit code. Output is in sys.last_stdout() and sys.last_stderr().
fn grace(args: str) -> i64 {
    var argv = StrVec.new()
    argv.push(grace_bin())
    for a in str.split(args, " ") { argv.push(a) }
    sys.exec_capture(argv)
}

fn build(src: str, flags: str, out: str) -> Bytes with fs.Read {
    let rc = grace("build " + src + " " + flags + " -o " + out)
    assert(rc == 0, sys.last_stderr())
    fs.read_bytes(out)
}

fn build_source(dir: str, name: str, text: str, flags: str) -> Bytes with fs.Read + fs.Write {
    let src = fs.path_join(dir, name + ".grace")
    assert fs.write_text(src, text)
    build(src, flags, fs.path_join(dir, name + ".wasm"))
}

// Runs `script` with `mod`, the module in `path`, and `assert` in scope.
fn node(path: str, script: str) {
    var engine = sys.find_in_path("node")
    if engine == "" { engine = sys.find_in_path("bun") }
    if engine == "" { println("  skipping execution (Node/Bun unavailable)"); return }
    var args = StrVec.new()
    args.push(engine)
    args.push("-e")
    args.push("const bytes=require('fs').readFileSync(process.argv[1]),assert=require('assert').strict;const mod=new WebAssembly.Module(bytes);" + script)
    args.push(path)
    let rc = sys.exec_capture(args)
    assert(rc == 0, sys.last_stderr())
}

test "wasm32 runs Vec, strings, enums, closures, destructors and growing memory at every level" {
    let dir = scratch("language")
    defer { let _ = fs.remove_all(dir) }
    let out = fs.path_join(dir, "language.wasm")
    for flags in ["-O0", "-O1", "-O2", "-O3", "-O3 --checked-arith"] {
        let _ = build("tests/wasm_target.grace", "--target wasm32 " + flags, out)
        node(out, include_str("tests/wasm_target.js"))
    }
}

test "wasm32 capability allow check and pop stays single-threaded" {
    let dir = scratch("caps")
    defer { let _ = fs.remove_all(dir) }
    let src = "use __mem\nuse std.rt_core.{grace_cap_env_push, grace_cap_env_pop, grace_cap_env_check}\n" +
        "pub fn cap_round() -> i64 {\n" +
        "    grace_cap_env_push(__mem.ptr_of(\"only\"))\n" +
        "    let denied = grace_cap_env_check(__mem.ptr_of(\"other\"))\n" +
        "    let allowed = grace_cap_env_check(__mem.ptr_of(\"only\"))\n" +
        "    grace_cap_env_pop()\n" +
        "    let after = grace_cap_env_check(__mem.ptr_of(\"other\"))\n" +
        "    if denied != 0 || allowed != 1 || after != 1 { return 1 }\n" +
        "    0\n}\n"
    let wasm = build_source(dir, "caps", src, "--target wasm32")
    var sb = WasmSandbox.load(wasm)
    assert(!sb.trapped(), sb.last_trap())
    assert sb.call("cap_round", []) == 0
    assert(!sb.trapped(), sb.last_trap())

    // Fail closed when TLS thread_ptr == 0 on push and on non-zero snapshot swap.
    let src_fail = "use __cpu\nuse __mem\n" +
        "use std.rt_core.{grace_cap_env_push, grace_cap_env_pop, grace_cap_snapshot, grace_cap_swap}\n" +
        "pub fn touch_io() { println(\"\") }\n" +
        "pub fn push_no_tls() -> i64 {\n" +
        "    __cpu.set_thread_ptr(0)\n" +
        "    grace_cap_env_push(__mem.ptr_of(\"only\"))\n" +
        "    0\n}\n" +
        "pub fn swap_no_tls() -> i64 {\n" +
        "    grace_cap_env_push(__mem.ptr_of(\"only\"))\n" +
        "    let snap = grace_cap_snapshot()\n" +
        "    grace_cap_env_pop()\n" +
        "    __cpu.set_thread_ptr(0)\n" +
        "    let _ = grace_cap_swap(snap)\n" +
        "    0\n}\n"
    let wasm_fail = build_source(dir, "caps_fail", src_fail, "--target wasm32")
    var sb1 = WasmSandbox.load(wasm_fail)
    assert(!sb1.trapped(), sb1.last_trap())
    let _ = sb1.call("push_no_tls", [])
    assert sb1.trapped()
    let out1 = sb1.output()
    assert str.contains(out1, "capability_denied")
    assert str.contains(out1, "initialized thread-local storage")
    var sb2 = WasmSandbox.load(wasm_fail)
    assert(!sb2.trapped(), sb2.last_trap())
    let _ = sb2.call("swap_no_tls", [])
    assert sb2.trapped()
    let out2 = sb2.output()
    assert str.contains(out2, "capability_denied")
    assert str.contains(out2, "initialized thread-local storage")
}

test "wasm32 keeps scalar modules small and free of imports, runtime and messages" {
    let dir = scratch("scalar")
    defer { let _ = fs.remove_all(dir) }
    let out = fs.path_join(dir, "math.wasm")
    for flags in ["-O0", "-O3"] {
        let image = build("examples/wasm_math.grace", "--target wasm32 " + flags, out)
        assert(image.len() < 320, str.from_i64(image.len()))
        node(out, "const e=new WebAssembly.Instance(mod).exports;" +
            "assert.deepEqual(Object.keys(e).sort(),['factorial','fib','gcd','memory']);" +
            "assert.equal(e.memory.buffer.byteLength,65536);" +
            "assert.equal(e.fib(50n),12586269025n);assert.equal(e.gcd(48n,18n),6n);assert.equal(e.factorial(20n),2432902008176640000n)")
    }
    // Failed checks need neither text nor a host, in code with and without a runtime
    let traps = build_source(dir, "traps",
        "pub fn div(a: i64, b: i64) -> i64 { a / b }\npub fn pos(a: i64) -> i64 { assert a > 0, \"must be positive\"; a }\n", "--target wasm32")
    assert(traps.len() < 200, str.from_i64(traps.len()))
    assert !str.contains(enc.hex_encode_bytes(traps), enc.hex_encode_str("positive"))
    node(fs.path_join(dir, "traps.wasm"), "const e=new WebAssembly.Instance(mod).exports;" +
        "assert.equal(e.div(9n,2n),4n);assert.equal(e.pos(2n),2n);" +
        "assert.throws(()=>e.div(1n,0n),WebAssembly.RuntimeError);assert.throws(()=>e.pos(0n),WebAssembly.RuntimeError)")
    let _ = build_source(dir, "vec", "pub fn at(i: i64) -> i64 { var v = Vec[i64].new(); v.push(4); v[i] }\n", "--target wasm32")
    node(fs.path_join(dir, "vec.wasm"), "assert.deepEqual(WebAssembly.Module.imports(mod),[]);" +
        "const e=new WebAssembly.Instance(mod).exports;assert.equal(e.at(0n),4n);assert.throws(()=>e.at(1n),WebAssembly.RuntimeError)")
}

test "wasm32 imports the host functions a program uses and prints why it traps if it prints at all" {
    let dir = scratch("host")
    defer { let _ = fs.remove_all(dir) }
    let src = "use std.sys\nfn main() -> i64 { println(\"hello\"); 7 }\n" +
        "pub fn at(i: i64) -> i64 { let v = [1, 2, 3]; v[i] }\npub fn leave(code: i64) { sys.exit(code) }\n"
    for flags in ["-O0", "-O3"] {
        let _ = build_source(dir, "host", src, "--target wasm32 " + flags)
        node(fs.path_join(dir, "host.wasm"),
            "assert.deepEqual(WebAssembly.Module.imports(mod).map(i=>i.module+'.'+i.name).sort(),['grace.grace_js_exit','grace.grace_js_write']);" +
            "const out=['','',''];let code;const e=new WebAssembly.Instance(mod,{grace:{" +
            "grace_js_write(fd,p,n){out[fd]+=Buffer.from(e.memory.buffer,Number(p),Number(n));return n},grace_js_exit(c){code=c}}}).exports;" +
            "assert.equal(e.main(),7n);assert.equal(e.main(),7n);assert.equal(out[1],'hello\\nhello\\n');" +
            "assert.equal(e.at(2n),3n);assert.throws(()=>e.at(3n),WebAssembly.RuntimeError);" +
            "assert(/^grace trap \\[index_oob\\]: index out of bounds.*\\n$/.test(out[2]),out[2]);" +
            // The host may return from an exit. The program does not go on.
            "assert.throws(()=>e.leave(3n),WebAssembly.RuntimeError);assert.equal(code,3n);assert.equal(e.at(0n),1n)")
    }
}

test "wasm32 islands import env functions with i32 strings and keep their state" {
    let dir = scratch("island")
    defer { let _ = fs.remove_all(dir) }
    let src = "pub fn mount() { wasm.state_set(1023, 7); dom.set_class(\"#a\", \"on\", true); dom.set_class(\"#a\", \"on\", 0); canvas.text(1, 2, 3, \"red\", \"hi\") }\n" +
        "pub fn step(n: i64) -> i64 { wasm.state_set(0, wasm.state_get(0) + n); mem.store(0, n); mem.store(12287, mem.load(0) + 1)\n" +
        "    wasm.state_get(0) * 100 + wasm.state_get(1023) * 10 + mem.load(12287) }\n" +
        "pub fn slot(i: i64) -> i64 { wasm.state_get(i) }\n" +
        // A name that the program defines itself is not the host's
        "pub fn local(n: i64) -> i64 { let canvas = [n, n + 1]; canvas.len() + canvas[1] }\n"
    for flags in ["-O0", "-O3"] {
        let _ = build_source(dir, "island", src, "--target wasm32 " + flags)
        node(fs.path_join(dir, "island.wasm"),
            "const log=[];let e;const text=(p,n)=>Buffer.from(e.memory.buffer,p,n).toString();" +
            "assert.deepEqual(WebAssembly.Module.imports(mod).map(i=>i.module+'.'+i.name).sort(),['env.canvas_text','env.dom_set_class']);" +
            "e=new WebAssembly.Instance(mod,{env:{dom_set_class(a,b,c,d,on){log.push(text(a,b),text(c,d),on)}," +
            "canvas_text(x,y,size,a,b,c,d){log.push(x,y,size,text(a,b),text(c,d))}}}).exports;" +
            "e.mount();assert.deepEqual(log,['#a','on',1n,'#a','on',0n,1n,2n,3n,'red','hi']);" +
            "assert.equal(e.step(2n),273n);assert.equal(e.step(3n),574n);assert.equal(e.local(4n),7n);" +
            "assert.throws(()=>e.slot(1024n),WebAssembly.RuntimeError);assert.throws(()=>e.slot(-1n),WebAssembly.RuntimeError)")
    }
}

test "wasm32 component wraps the same module and lists only the public functions" {
    let dir = scratch("component")
    defer { let _ = fs.remove_all(dir) }
    let src = fs.path_join(dir, "shop.grace")
    assert fs.write_text(src, "use std.str\ntrait Price { fn price(self) -> i64 }\nstruct Tea { n: i64 }\nimpl Price for Tea { fn price(self) -> i64 { self.n * 3 } }\n" +
        "fn hidden(p: dyn Price) -> i64 { p.price() }\npub fn total(n: i64, vat: f64) -> f64 { hidden(Tea { n: n }) as f64 * vat }\n" +
        "pub fn pick[T](take a: T) -> T { a }\npub fn label(n: i64) -> str { pick(\"tea\") + str.from_i64(n) }\nfn main() { let _ = total(1, 1.0) }\n")
    let core = build(src, "--target wasm32", fs.path_join(dir, "core.wasm"))
    // The second round comes from the build cache
    for _ in 0..2 {
        let wrapped = build(src, "--emit component", fs.path_join(dir, "shop.component.wasm"))
        assert wrapped.read_u32_le(0) == 0x6d736100 && wrapped.read_u32_le(4) == 0x1000d && wrapped[8] == 1
        assert str.contains(enc.hex_encode_bytes(wrapped), enc.hex_encode_bytes(core))
        let hex = enc.hex_encode_bytes(wrapped)
        let wit = "world shop {\n    export total: func(n: s64, vat: f64) -> f64;\n    export label: func(n: s64) -> string;\n}\n"
        assert str.contains(hex, enc.hex_encode_str(wit))
        let again = build(src, "--emit wasm", fs.path_join(dir, "core.wasm"))
        assert enc.hex_encode_bytes(again) == enc.hex_encode_bytes(core)
    }
}

test "wasm32 is known to check and --emit-mir, and std.ui points to --target web" {
    let dir = scratch("cli")
    defer { let _ = fs.remove_all(dir) }
    assert grace("check tests/wasm_target.grace --target wasm32") == 0
    let mir = fs.path_join(dir, "math.mir")
    assert grace("build examples/wasm_math.grace --target wasm32 --emit-mir -o " + mir) == 0
    assert str.contains(fs.read_text(mir), "fib")
    let ui = fs.path_join(dir, "ui.grace")
    assert fs.write_text(ui, "use std.ui.*\nfn main() { }\n")
    assert grace("build " + ui + " --target wasm32 -o " + fs.path_join(dir, "ui.wasm")) != 0
    assert str.contains(sys.last_stderr(), "--target web")
}

test "std.wasm_sandbox runs what wasm32 emits, and reports output, exits and missing imports" {
    let dir = scratch("sandbox")
    defer { let _ = fs.remove_all(dir) }
    for flags in ["-O0", "-O3"] {
        var sb = WasmSandbox.load(build("tests/wasm_target.grace", "--target wasm32 " + flags, fs.path_join(dir, "language.wasm")))
        assert(!sb.trapped(), sb.last_trap())
        for _ in 0..2 {
            assert sb.call("sum_vec", [1000]) == 499500
            assert math.f64_from_bits(sb.call("floats", [100])) == 2475.0
            assert math.f64_from_bits(sb.call("structs", [100])) == 4975.0
            assert sb.call("bytes", [1000]) == 124716
            assert sb.call("nested", [50]) == 1225
            assert sb.call("text", [3]) == 10
            assert math.f64_from_bits(sb.call("enums", [])) == 30.0
            assert sb.call("closures", [3]) == 28
            assert sb.call("drops", [40]) == 41
            assert sb.call("consts", [2]) == 7259
            assert sb.call("map", [100]) == 9801
            assert sb.call("tail", [100000]) == 1
            assert(!sb.trapped(), sb.last_trap())
            let _ = sb.call("oob", [1])
            assert str.contains(sb.last_trap(), "unreachable")
        }
        let simd = build("tests/native_arm64_simd.grace", "--target wasm32 " + flags, fs.path_join(dir, "simd.wasm"))
        var lanes = WasmSandbox.load(simd)
        assert lanes.call("main", []) == 0
        assert(!lanes.trapped(), lanes.last_trap())
    }
    let host = build_source(dir, "host",
        "use std.sys\nuse std.time\nfn main() { println(\"hi\") }\npub fn leave() { sys.exit(4) }\npub fn now() -> i64 { time.now_ns() }\n" +
        "pub fn deep(n: i64) -> i64 { if n == 0 { return 0 }; var v = [n]; 1 + deep(n - 1) + v[0] - n }\n", "--target wasm32")
    var sb = WasmSandbox.load(host)
    let _ = sb.call("main", [])
    assert !sb.trapped() && sb.output() == "hi\n" && sb.output() == ""
    let _ = sb.call("leave", [])
    assert str.contains(sb.last_trap(), "exit_4")
    let _ = sb.call("now", [])
    assert str.contains(sb.last_trap(), "unresolved_import `grace.grace_js_monotonic_ns`")
    assert sb.call("deep", [300]) == 300
    let _ = sb.call("deep", [100000])
    assert str.contains(sb.last_trap(), "call_stack_exhausted")
}

test "std.wasm_sandbox runs tuple destructuring and enum pattern matching at every level" {
    let dir = scratch("patterns")
    defer { let _ = fs.remove_all(dir) }
    for flags in ["-O0", "-O1", "-O2", "-O3", "-O3 --checked-arith"] {
        var sb = WasmSandbox.load(build("tests/wasm_target.grace", "--target wasm32 " + flags, fs.path_join(dir, "language.wasm")))
        assert(!sb.trapped(), sb.last_trap())
        for _ in 0..2 {
            assert sb.call("tuple_str_bool", [0]) == 112466
            assert sb.call("tuple_str_bool", [1]) == 221565
            assert sb.call("tuple_str_bool", [12]) == 211576
            assert sb.call("tuple_bind", [0]) == 12122
            assert sb.call("tuple_bind", [3]) == 12158
            assert sb.call("tuple_var_mut", [3]) == 11387
            assert sb.call("tuple_var_mut", [4]) == 1507
            assert sb.call("tuple_nested_wild", [3]) == 2660
            assert sb.call("tuple_nested_wild", [4]) == 12871
            assert math.f64_from_bits(sb.call("tuple_mixed", [3])) == 23.0
            assert math.f64_from_bits(sb.call("tuple_mixed", [4])) == 40.5
            assert sb.call("tuple_match_repro", [0]) == 410626
            assert sb.call("tuple_match_repro", [1]) == 1500605
            assert sb.call("tuple_match_repro", [2]) == 1510605
            assert sb.call("tuple_match_patterns", [0, 0]) == 2001
            assert sb.call("tuple_match_patterns", [0, 7]) == 2017
            assert sb.call("tuple_match_patterns", [5, 0]) == 1025
            assert sb.call("tuple_match_patterns", [4, 4]) == 1104
            assert sb.call("tuple_match_patterns", [9, 3]) == 1206
            assert sb.call("tuple_match_patterns", [2, 8]) == 1308
            assert sb.call("tuple_for", [0]) == 0
            assert sb.call("tuple_for", [1]) == 115
            assert sb.call("tuple_for", [4]) == 546
            assert sb.call("enum_unit_payload_match", [0]) == -1
            assert sb.call("enum_unit_payload_match", [1]) == 10
            assert sb.call("enum_unit_payload_match", [2]) == 20
            assert sb.call("enum_nested_match", [0]) == -1
            assert sb.call("enum_nested_match", [1]) == 11
            assert sb.call("enum_nested_match", [2]) == 27
            assert sb.call("enum_nested_match", [3]) == 23
            assert sb.call("enum_nested_match", [4]) == 105
            assert sb.call("enum_deep_match", [0]) == 0
            assert sb.call("enum_deep_match", [1]) == 1
            assert sb.call("enum_deep_match", [2]) == 17
            assert sb.call("enum_deep_match", [3]) == 23
            assert sb.call("enum_deep_match", [4]) == 35
            assert sb.call("enum_in_tuple_match", [0, 1]) == 4000
            assert sb.call("enum_in_tuple_match", [0, 0]) == 5000
            assert sb.call("enum_in_tuple_match", [1, 1]) == 1111
            assert sb.call("enum_in_tuple_match", [1, 0]) == 11
            assert sb.call("enum_in_tuple_match", [2, 1]) == 1027
            assert sb.call("enum_in_tuple_match", [2, 0]) == 27
            assert sb.call("enum_in_tuple_match", [3, 1]) == 1023
            assert sb.call("enum_in_tuple_match", [3, 0]) == 23
            assert sb.call("enum_in_tuple_match", [4, 1]) == 1105
            assert sb.call("enum_in_tuple_match", [4, 0]) == 105
            assert(!sb.trapped(), sb.last_trap())
        }
    }
}

test "std.wasm_sandbox survives corrupted modules" {
    let dir = scratch("corrupt")
    defer { let _ = fs.remove_all(dir) }
    let image = build("tests/wasm_target.grace", "--target wasm32 -O3", fs.path_join(dir, "language.wasm"))
    let small = build("examples/wasm_math.grace", "--target wasm32 -O3", fs.path_join(dir, "math.wasm"))
    var seed = 1
    for round in 0..600 {
        var bad = if round % 10 == 0 { image.slice_copy(0, image.len()) } else { small.slice_copy(0, small.len()) }
        for _ in 0..1 + round % 5 {
            seed = (seed * 1103515245 + 12345) & 0x7fffffff
            bad[8 + (seed >> 4) % (bad.len() - 8)] = (seed >> 12) & 255
        }
        var sb = WasmSandbox.load(bad)
        for name in ["gcd", "fib", "sum_vec", "text"] { let _ = sb.call(name, [7, 3]) }
    }
}

// A program that links std.net still builds for wasm32: std.rt_net_os is
// mapped to std.rt_net_web there, whose socket/connect/bind/poll stubs fail
// closed (-1), event loop reports "none", and system_ca_pem() returns a
// heap-owned empty string that drops cleanly without trapping.
test "wasm32 compiles and runs std.net stubs cleanly at -O0 and --release" {
    let dir = scratch("net")
    defer { let _ = fs.remove_all(dir) }
    let _ = build_source(dir, "net_unix",
        "use std.net.TcpStream\n\npub fn main() -> i64 {\n    let s = TcpStream.connect_unix(\"/tmp/nonexistent-grace-wasm.sock\", 50)\n    if s.is_valid() { return 0 }\n    1\n}\n",
        "--target wasm32")
    node(fs.path_join(dir, "net_unix.wasm"),
        "assert.deepEqual(WebAssembly.Module.imports(mod),[]);" +
        "const e=new WebAssembly.Instance(mod).exports;assert.equal(e.main(),1n)")
    let src = "use std.net\n" +
        "use std.net.{EventLoop, TcpListener, TcpStream}\n" +
        "use std.rt_net_os.{os_net_poll, os_net_system_ca}\n" +
        "use std.str\n\n" +
        "pub fn ca_pem() -> i64 {\n" +
        "    let ca = net.system_ca_pem()\n" +
        "    str.len(ca)\n" +
        "}\n\n" +
        "pub fn os_ca() -> i64 {\n" +
        "    let ca = os_net_system_ca()\n" +
        "    str.len(ca)\n" +
        "}\n\n" +
        "pub fn connect_unix() -> i64 {\n" +
        "    let s = TcpStream.connect_unix(\"/tmp/nonexistent-grace-wasm.sock\", 50)\n" +
        "    if s.is_valid() { return 0 }\n" +
        "    if s.fd != -1 { return 2 }\n" +
        "    1\n" +
        "}\n\n" +
        "pub fn connect_tcp() -> i64 {\n" +
        "    let s4 = TcpStream.connect(\"127.0.0.1\", 80)\n" +
        "    let s6 = TcpStream.connect(\"::1\", 80)\n" +
        "    let sh = TcpStream.connect(\"example.invalid\", 80)\n" +
        "    if s4.is_valid() || s6.is_valid() || sh.is_valid() { return 0 }\n" +
        "    1\n" +
        "}\n\n" +
        "pub fn bind_listener() -> i64 {\n" +
        "    let l4 = TcpListener.bind(\"127.0.0.1\", 0)\n" +
        "    let l6 = TcpListener.bind(\"::1\", 0)\n" +
        "    if l4.is_valid() || l6.is_valid() { return 0 }\n" +
        "    if l4.fd != -1 || l4.port != 0 || l6.fd != -1 || l6.port != 0 { return 2 }\n" +
        "    1\n" +
        "}\n\n" +
        "pub fn evloop() -> i64 {\n" +
        "    var el = EventLoop.new()\n" +
        "    let backend = el.backend()\n" +
        "    if !str.eq(backend, \"none\") { return 2 }\n" +
        "    if el.add(0, net.NET_READABLE, 1) { return 3 }\n" +
        "    if el.mod_fd(0, net.NET_WRITABLE, 2) { return 4 }\n" +
        "    if el.del(0) { return 5 }\n" +
        "    var tokens = Vec[i64].new()\n" +
        "    var events = Vec[i64].new()\n" +
        "    let n = el.poll(mut tokens, mut events, 8, 0)\n" +
        "    el.wake()\n" +
        "    if n != 0 || tokens.len() != 0 || events.len() != 0 { return 6 }\n" +
        "    1\n" +
        "}\n\n" +
        "pub fn dns() -> i64 {\n" +
        "    let local = net.dns_lookup(\"localhost\")\n" +
        "    let lit = net.dns_lookup(\"127.0.0.1\")\n" +
        "    let missing = net.dns_lookup(\"example.invalid\")\n" +
        "    if local.len() != 2 || lit.len() != 1 || missing.len() != 0 { return 0 }\n" +
        "    if !str.eq(lit.get(0), \"127.0.0.1\") { return 2 }\n" +
        "    1\n" +
        "}\n\n" +
        "pub fn poll_fail_closed() -> i64 {\n" +
        "    if os_net_poll(0, net.NET_READABLE, 0) != -1 { return 2 }\n" +
        "    if os_net_poll(42, net.NET_WRITABLE, 10) != -1 { return 3 }\n" +
        "    if os_net_poll(-1, net.NET_READABLE, 0) != -1 { return 4 }\n" +
        "    if net.fd_poll_readable(0, 0) { return 5 }\n" +
        "    1\n" +
        "}\n\n" +
        "pub fn sandbox_all() -> i64 {\n" +
        "    if os_ca() != 0 { return 10 }\n" +
        "    if connect_unix() != 1 { return 11 }\n" +
        "    if connect_tcp() != 1 { return 12 }\n" +
        "    if bind_listener() != 1 { return 13 }\n" +
        "    if evloop() != 1 { return 14 }\n" +
        "    if dns() != 1 { return 15 }\n" +
        "    if poll_fail_closed() != 1 { return 16 }\n" +
        "    1\n" +
        "}\n\n" +
        "pub fn main() -> i64 {\n" +
        "    if ca_pem() != 0 { return 9 }\n" +
        "    sandbox_all()\n" +
        "}\n"
    for flags in ["-O0", "--release"] {
        let wasm = build_source(dir, "net", src, "--target wasm32 " + flags)
        var sb = WasmSandbox.load(wasm)
        assert(!sb.trapped(), sb.last_trap())
        for _ in 0..2 {
            assert sb.call("os_ca", []) == 0
            assert(!sb.trapped(), sb.last_trap())
            assert sb.call("connect_unix", []) == 1
            assert(!sb.trapped(), sb.last_trap())
            assert sb.call("connect_tcp", []) == 1
            assert(!sb.trapped(), sb.last_trap())
            assert sb.call("bind_listener", []) == 1
            assert(!sb.trapped(), sb.last_trap())
            assert sb.call("evloop", []) == 1
            assert(!sb.trapped(), sb.last_trap())
            assert sb.call("dns", []) == 1
            assert(!sb.trapped(), sb.last_trap())
            assert sb.call("poll_fail_closed", []) == 1
            assert(!sb.trapped(), sb.last_trap())
            assert sb.call("sandbox_all", []) == 1
            assert(!sb.trapped(), sb.last_trap())
        }
        node(fs.path_join(dir, "net.wasm"),
            "let e;e=new WebAssembly.Instance(mod,{grace:{" +
            "grace_js_read(){return 0n}," +
            "grace_js_random(p,n){new Uint8Array(e.memory.buffer,Number(p),Number(n)).fill(90);return n}," +
            "grace_js_monotonic_ns(){return 0n}," +
            "grace_js_write(fd,p,n){return n}," +
            "grace_js_exit(c){throw new Error('exit '+c)}}}).exports;" +
            "for(let i=0;i<2;i++){assert.equal(e.ca_pem(),0n);assert.equal(e.os_ca(),0n);" +
            "assert.equal(e.connect_unix(),1n);assert.equal(e.connect_tcp(),1n);" +
            "assert.equal(e.bind_listener(),1n);assert.equal(e.evloop(),1n);" +
            "assert.equal(e.dns(),1n);assert.equal(e.poll_fail_closed(),1n);" +
            "assert.equal(e.sandbox_all(),1n);assert.equal(e.main(),1n)}")
    }
}
