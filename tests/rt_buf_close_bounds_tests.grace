// grace_buf_close / grace_buf_swap_close validate the handle, stride and index before touching memory.
use std.fs
use std.str
use std.sys

fn program(call: str) -> str {
    "use std.rt_core.{grace_buf_close, grace_buf_swap_close}\n" +
    "use __mem\n" +
    "fn main() -> i64 {\n" +
    "    var v = Vec[i64].new()\n" +
    "    v.push(10); v.push(20); v.push(30)\n" +
    "    let vp: i64 = __mem.ptr_of(v)\n" +
    "    let empty: i64 = 0\n" +
    call + "\n" +
    "    println(\"survived\")\n" +
    "    0\n" +
    "}\n"
}

fn build_and_run(grace_bin: str, dir: str, tag: str, src: str) -> i64 with fs.Read + fs.Write {
    let sp = fs.path_join(dir, tag + ".grace")
    let bp = fs.path_join(dir, tag + ".exe")
    assert(fs.write_text(sp, src))
    var b = StrVec.new()
    b.push(grace_bin); b.push("build"); b.push(sp); b.push("--release"); b.push("-o"); b.push(bp)
    assert(sys.exec_capture(b) == 0)
    var r = StrVec.new()
    r.push(bp)
    sys.exec_capture(r)
}

fn assert_traps(grace_bin: str, dir: str, tag: str, call: str) with fs.Read + fs.Write {
    assert(build_and_run(grace_bin, dir, tag, program(call)) != 0)
    assert(sys.last_stderr().contains("bounds_check"))
    assert(!sys.last_stdout().contains("survived"))
}

test "grace_buf_close helpers: valid removals and invalid inputs that trap" {
    let base = fs.path_join(sys.temp_dir(), "grace_buf_close_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert(fs.mkdir_all(base))
    let grace_bin = fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")

    // Every in-range index of lengths 1..5 removes exactly one element with the expected order.
    let valid =
        "use std.rt_core.{grace_buf_close, grace_buf_swap_close}\n" +
        "use __mem\n" +
        "fn main() -> i64 {\n" +
        "    var n: i64 = 1\n" +
        "    while n <= 5 {\n" +
        "        var i: i64 = 0\n" +
        "        while i < n {\n" +
        "            var a = Vec[i64].new()\n" +
        "            var b = Vec[i64].new()\n" +
        "            var k: i64 = 0\n" +
        "            while k < n { a.push(k); b.push(k); k += 1 }\n" +
        "            grace_buf_close(__mem.ptr_of(a), i, 8)\n" +
        "            grace_buf_swap_close(__mem.ptr_of(b), i, 8)\n" +
        "            if a.len() != n - 1 || b.len() != n - 1 { return 1 }\n" +
        "            var j: i64 = 0\n" +
        "            while j < n - 1 {\n" +
        "                let ea = if j < i { j } else { j + 1 }\n" +
        "                let eb = if j == i { n - 1 } else { j }\n" +
        "                if a[j] != ea || b[j] != eb { return 2 }\n" +
        "                j += 1\n" +
        "            }\n" +
        "            i += 1\n" +
        "        }\n" +
        "        n += 1\n" +
        "    }\n" +
        "    0\n" +
        "}\n"
    assert(build_and_run(grace_bin, base, "valid", valid) == 0)

    assert_traps(grace_bin, base, "close_null", "grace_buf_close(empty, 0, 8)")
    assert_traps(grace_bin, base, "swap_null", "grace_buf_swap_close(empty, 0, 8)")
    assert_traps(grace_bin, base, "close_stride0", "grace_buf_close(vp, 0, 0)")
    assert_traps(grace_bin, base, "swap_stride_neg", "grace_buf_swap_close(vp, 0, -8)")
    assert_traps(grace_bin, base, "close_idx_neg", "grace_buf_close(vp, -1, 8)")
    assert_traps(grace_bin, base, "close_idx_len", "grace_buf_close(vp, 3, 8)")
    assert_traps(grace_bin, base, "swap_idx_neg", "grace_buf_swap_close(vp, -1, 8)")
    assert_traps(grace_bin, base, "swap_idx_len", "grace_buf_swap_close(vp, 3, 8)")
}
