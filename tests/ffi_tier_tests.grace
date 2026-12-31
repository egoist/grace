// Tests for explicit FFI trust tiers and `grace audit --strict-ffi`.

use std.fs
use std.sys
use std.str

extern (trusted: native) "C" {
    fn abs(x: i32) -> i32
}

test "extern (trusted: native) calls native C ABI" {
    assert abs(-42) == 42
    assert abs(7) == 7
}

test "audit --strict-ffi accepts annotated extern and rejects unannotated" {
    let base = fs.path_join(sys.temp_dir(), "grace_ffi_tier_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"

    let ok_f = fs.path_join(base, "trusted.grace")
    assert fs.write_text(ok_f, "extern (trusted: native) \"C\" {\n    fn abs(x: i32) -> i32\n}\nfn main() { let _ = abs(-1) }\n")
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("audit")
    argv.push(ok_f)
    argv.push("--strict-ffi")
    assert sys.exec_capture(argv) == 0
    assert sys.last_stdout().contains("(trusted: native)")
    assert !sys.last_stdout().contains("unannotated")

    let plain_f = fs.path_join(base, "plain.grace")
    assert fs.write_text(plain_f, "extern \"C\" {\n    fn abs(x: i32) -> i32\n}\nfn main() { let _ = abs(-1) }\n")
    var argv2 = StrVec.new()
    argv2.push(grace_bin)
    argv2.push("audit")
    argv2.push(plain_f)
    argv2.push("--strict-ffi")
    assert sys.exec_capture(argv2) != 0
    assert sys.last_stdout().contains("unannotated")
    assert sys.last_stderr().contains("unannotated extern block")
}

test "extern (sandbox: wasm) is rejected explicitly" {
    let base = fs.path_join(sys.temp_dir(), "grace_ffi_sbx_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let f = fs.path_join(base, "sandbox.grace")
    assert fs.write_text(f, "extern (sandbox: wasm) \"C\" {\n    fn abs(x: i32) -> i32\n}\nfn main() { let _ = abs(-1) }\n")

    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("check")
    argv.push(f)
    assert sys.exec_capture(argv) != 0
    assert sys.last_stderr().contains("unsupported_ffi_sandbox")
}
