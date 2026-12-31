// @platform(macos-arm64)
// Verifies the Apple ARM64 variadic C ABI: fixed arguments use x0..x7 / v0..v7
// while every variadic argument is passed on the stack in an 8-byte-aligned slot.
// Both -O0 and --release (-O3) are exercised.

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

    var modes = StrVec.new()
    modes.push("")           // default -O0
    modes.push("--release")  // -O3
    var mi = 0
    while mi < modes.len() {
        let bin = fs.path_join(base, "varargs_bin_" + str.from_i64(mi))
        var argv = StrVec.new()
        argv.push(grace_bin)
        argv.push("build")
        argv.push(src)
        if str.len(modes.get(mi)) > 0 { argv.push(modes.get(mi)) }
        argv.push("-o")
        argv.push(bin)
        assert sys.exec_capture(argv) == 0

        var run_argv = StrVec.new()
        run_argv.push(bin)
        assert sys.exec_capture(run_argv) == 0
        mi += 1
    }
}
