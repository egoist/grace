// @platform(macos-arm64)
// Verifies the Apple ARM64 variadic C ABI: fixed arguments use x0..x7 / v0..v7
// while every variadic argument is passed on the stack in an 8-byte-aligned slot.
// Built with --release because the upstream -O0 Darwin frame layout misloads
// stack_alloc pointers passed to external C functions (unrelated to varargs).

use std.fs
use std.str
use std.sys

test "Apple ARM64 variadic C call passes int, str and f64 varargs on the stack" {
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    let base = fs.path_join(sys.temp_dir(), "grace_darwin_varargs_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    let src = fs.path_join(base, "varargs.grace")
    assert fs.write_text(src,
        "use __mem\n" +
        "extern \"C\" {\n" +
        "    fn snprintf(buf: i64, size: i64, fmt: str, ...) -> i64\n" +
        "    fn strlen(s: i64) -> i64\n" +
        "}\n" +
        "fn main() {\n" +
        "    let buf = __mem.stack_alloc(128)\n" +
        "    let n = snprintf(buf, 128, \"n=%d s=%s f=%.1f\", 7, \"ok\", 3.5)\n" +
        "    assert n == 14\n" +
        "    assert strlen(buf) == 14\n" +
        "    assert __mem.load_u8(buf) == 110\n" +
        "    assert __mem.load_u8(buf + 2) == 55\n" +
        "    assert __mem.load_u8(buf + 6) == 111\n" +
        "    assert __mem.load_u8(buf + 11) == 51\n" +
        "}\n")

    let bin = fs.path_join(base, "varargs_bin")
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("build")
    argv.push(src)
    argv.push("--release")
    argv.push("-o")
    argv.push(bin)
    assert sys.exec_capture(argv) == 0

    var run_argv = StrVec.new()
    run_argv.push(bin)
    assert sys.exec_capture(run_argv) == 0
}
