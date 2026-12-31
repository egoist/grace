// @platform(linux-x64)
// tests/native_x64_elf_tests.grace — Live Execution Test Suite for
// `compiler/x64_enc.grace` and `compiler/elf_linker.grace`.
//
// Assembles real standalone static zero-libc AND dynamic Linux x86_64 ELF-64
// binaries directly from pure Grace, writes them to temporary files,
// executes them via `sys.exec_capture`, and verifies exact exit codes & stdout.

use std.str
use std.fs
use std.sys
use std.time
use std.math
use compiler.x64_enc.*
use compiler.elf_linker.*

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

fn fixture_path() -> str {
    fs.path_join(sys.temp_dir(), "grace_elf_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()))
}

fn run_bin(path: str) -> i64 with fs.Write {
    var argv = StrVec.new()
    argv.push(path)
    let status = sys.exec_capture(argv)
    let _ = fs.remove(path)
    status
}

fn run_bin_args(path: str, a1: str, a2: str) -> i64 with fs.Write {
    var argv = StrVec.new()
    argv.push(path)
    argv.push(a1)
    argv.push(a2)
    let status = sys.exec_capture(argv)
    let _ = fs.remove(path)
    status
}

// Emits an x86_64 function `print_i64(rdi = val, rsi = newline_flag)` that
// formats a signed 64-bit integer as ASCII decimal followed by `' '` or `'\n'`
// and writes it to stdout via raw Linux `SYS_write` (syscall 1).
// Exercises: prologue/epilogue, stack frame, `div_r`, `mov_m8_r`, backward &
// forward `jcc_lbl`, `neg_r`, `lea_rm`, `syscall`.
fn emit_fn_print_i64(mut a: X64Asm, fid: i64) {
    x64_align(mut a, 16)
    x64_mark_fn(mut a, fid)
    push_r(mut a, RBP)
    mov_rr(mut a, RBP, RSP)
    push_r(mut a, RBX)
    push_r(mut a, R12)
    sub_ri(mut a, RSP, 48) // 32-byte ASCII buffer at [rsp..rsp+31], keeps 16-byte align

    // Save delimiter choice: r12 = (rsi != 0 ? '\n' : ' ')
    mov_ri64(mut a, R12, 32) // ' '
    test_rr(mut a, RSI, RSI)
    let lbl_space = x64_new_label(mut a)
    jcc_lbl(mut a, XCC_E, lbl_space)
    mov_ri64(mut a, R12, 10) // '\n'
    x64_bind_label(mut a, lbl_space)

    // rbx = pointer to end of buffer (rsp + 31)
    lea_rm(mut a, RBX, RSP, 31)
    mov_m8_r(mut a, RBX, 0, R12)

    // r10 = is_neg (0 or 1), rax = val
    mov_ri64(mut a, R10, 0)
    mov_rr(mut a, RAX, RDI)
    test_rr(mut a, RAX, RAX)
    let lbl_nonneg = x64_new_label(mut a)
    jcc_lbl(mut a, XCC_GE, lbl_nonneg)
    mov_ri64(mut a, R10, 1)
    neg_r(mut a, RAX)
    x64_bind_label(mut a, lbl_nonneg)

    // rcx = 10 (divisor)
    mov_ri64(mut a, RCX, 10)
    let lbl_digit = x64_new_label(mut a)
    x64_bind_label(mut a, lbl_digit)
    sub_ri(mut a, RBX, 1)
    mov_ri64(mut a, RDX, 0)
    div_r(mut a, RCX)        // rax = q, rdx = rem
    add_ri(mut a, RDX, 48)   // '0' + rem
    mov_m8_r(mut a, RBX, 0, RDX)
    test_rr(mut a, RAX, RAX)
    jcc_lbl(mut a, XCC_NE, lbl_digit)

    // Prepend '-' if negative
    test_rr(mut a, R10, R10)
    let lbl_done_sign = x64_new_label(mut a)
    jcc_lbl(mut a, XCC_E, lbl_done_sign)
    sub_ri(mut a, RBX, 1)
    mov_ri64(mut a, RDX, 45) // '-'
    mov_m8_r(mut a, RBX, 0, RDX)
    x64_bind_label(mut a, lbl_done_sign)

    // SYS_write(fd=1, buf=rbx, len=(rsp+32) - rbx)
    lea_rm(mut a, RDX, RSP, 32)
    sub_rr(mut a, RDX, RBX)
    mov_rr(mut a, RSI, RBX)
    mov_ri64(mut a, RDI, 1)
    mov_ri64(mut a, RAX, 1)
    syscall(mut a)

    add_ri(mut a, RSP, 48)
    pop_r(mut a, R12)
    pop_r(mut a, RBX)
    pop_r(mut a, RBP)
    ret(mut a)
    x64_patch_labels(mut a)
}

fn push_f32_le(mut buf: Bytes, val: f64) {
    buf.push_u32_le(math.f32_to_bits(val))
}

fn push_f64_le(mut buf: Bytes, val: f64) {
    buf.push_u64_le(math.f64_to_bits(val))
}

// ---------------------------------------------------------------------------
// Test 1: Minimal Static Zero-Libc ELF-64 Exit Code
// ---------------------------------------------------------------------------

test "static zero-libc ELF-64 minimal exit code 42" {
    var inp = elf_input_new(0, -1)
    x64_mark_fn(mut inp.asm, 0)
    mov_ri64(mut inp.asm, RAX, 42)
    ret(mut inp.asm)

    let path = fixture_path()
    let sz = elf_link_with_exit(inp, path)
    assert sz > 128 && sz < 512

    // Verify ELF-64 header magic bytes
    let raw = fs.read_bytes(path)
    assert raw[0] == 0x7F && raw[1] == 0x45 && raw[2] == 0x4C && raw[3] == 0x46
    assert raw[4] == 2 // ELFCLASS64

    let ec = run_bin(path)
    assert ec == 42
    assert str.len(sys.last_stdout()) == 0
}

// ---------------------------------------------------------------------------
// Test 2: Hello World from `.rodata` + `init_fn(argc, argv, envp)` + `REL_ABS64_RO`
// ---------------------------------------------------------------------------

test "static ELF-64 rodata Hello World via SYS_write, lea_rip_ro, init_fn, REL_ABS64_RO" {
    var inp = elf_input_new(1, 0)

    let msg_main = "Hello from pure Grace x86_64 ELF!\n"
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str(msg_main)
    inp.rodata.push(0)

    let msg_init = "[init argc=3 ok]\n"
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str(msg_init)
    inp.rodata.push(0)

    // fn 0: init_fn(rdi=argc, rsi=argv, rdx=envp)
    x64_mark_fn(mut inp.asm, 0)
    cmp_ri(mut inp.asm, RDI, 3)
    let lbl_skip = x64_new_label(mut inp.asm)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_skip)
    // Verify argv[0] != NULL
    mov_rm(mut inp.asm, R8, RSI, 0)
    test_rr(mut inp.asm, R8, R8)
    jcc_lbl(mut inp.asm, XCC_E, lbl_skip)
    // Load msg_init via 64-bit absolute relocation (REL_ABS64_RO)
    mov_ri64_ro(mut inp.asm, RSI, 1, 0)
    mov_ri64(mut inp.asm, RDX, str.len(msg_init))
    mov_ri64(mut inp.asm, RDI, 1)
    mov_ri64(mut inp.asm, RAX, 1) // SYS_write
    syscall(mut inp.asm)
    x64_bind_label(mut inp.asm, lbl_skip)
    ret(mut inp.asm)
    x64_patch_labels(mut inp.asm)

    // Multi-byte NOP alignment between functions
    x64_align(mut inp.asm, 16)

    // fn 1: main()
    x64_mark_fn(mut inp.asm, 1)
    lea_rip_ro(mut inp.asm, RSI, 0, 0)
    mov_ri64(mut inp.asm, RDX, str.len(msg_main))
    mov_ri64(mut inp.asm, RDI, 1)
    mov_ri64(mut inp.asm, RAX, 1) // SYS_write
    syscall(mut inp.asm)
    ret(mut inp.asm)

    let path = fixture_path()
    let sz = elf_link(inp, path)
    assert sz > 0

    let ec = run_bin_args(path, "foo", "bar")
    assert ec == 0
    assert str.eq(sys.last_stdout(), "[init argc=3 ok]\nHello from pure Grace x86_64 ELF!\n")
}

// ---------------------------------------------------------------------------
// Test 3: Multi-Function Recursive Fibonacci(20) == 6765, TCO (`jmp_fn`),
//         Indirect Calls (`lea_rip_fn`/`REL_ABS64_FN`), SIB & Edge-Case Encodings
// ---------------------------------------------------------------------------

test "recursive fib(20) == 6765, TCO jmp_fn, indirect call_r, SIB & RBP/R12/R13/SIL/DIL edge cases" {
    var inp = elf_input_new(5, -1)

    // fn 0: print_i64
    emit_fn_print_i64(mut inp.asm, 0)

    // fn 1: fib(rdi = n) -> rax
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 1)
    cmp_ri(mut inp.asm, RDI, 1)
    let lbl_base = x64_new_label(mut inp.asm)
    jcc_lbl(mut inp.asm, XCC_LE, lbl_base)

    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)
    push_r(mut inp.asm, RBX)
    push_r(mut inp.asm, R12)
    mov_rr(mut inp.asm, RBX, RDI)       // rbx = n
    sub_ri(mut inp.asm, RDI, 1)
    call_fn(mut inp.asm, 1)             // rax = fib(n - 1)
    mov_rr(mut inp.asm, R12, RAX)       // r12 = fib(n - 1)
    lea_rm(mut inp.asm, RDI, RBX, -2)   // rdi = n - 2
    call_fn(mut inp.asm, 1)             // rax = fib(n - 2)
    add_rr(mut inp.asm, RAX, R12)
    pop_r(mut inp.asm, R12)
    pop_r(mut inp.asm, RBX)
    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)

    x64_bind_label(mut inp.asm, lbl_base)
    mov_rr(mut inp.asm, RAX, RDI)
    ret(mut inp.asm)
    x64_patch_labels(mut inp.asm)

    // fn 2: tail_sum(rdi = n, rsi = acc) -> rax (uses `jmp_fn` self tail-call!)
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 2)
    test_rr(mut inp.asm, RDI, RDI)
    let lbl_done = x64_new_label(mut inp.asm)
    jcc_lbl(mut inp.asm, XCC_LE, lbl_done)
    add_rr(mut inp.asm, RSI, RDI)
    sub_ri(mut inp.asm, RDI, 1)
    jmp_fn(mut inp.asm, 2)
    x64_bind_label(mut inp.asm, lbl_done)
    mov_rr(mut inp.asm, RAX, RSI)
    ret(mut inp.asm)
    x64_patch_labels(mut inp.asm)

    // fn 3: add_scaled(rdi = x, rsi = y) -> x*3 + y (called via lea_rip_fn & mov_ri64_fn)
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 3)
    imul_rri(mut inp.asm, RAX, RDI, 3)
    add_rr(mut inp.asm, RAX, RSI)
    ret(mut inp.asm)

    // fn 4: edge_cases() -> returns 1 if all SIB/disp/sub-width/shift/mul/cmov/setcc checks pass
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 4)
    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)
    push_r(mut inp.asm, R12)
    push_r(mut inp.asm, R13)
    sub_ri(mut inp.asm, RSP, 64)

    // Test R13 base disp=0 (mod=1, disp8=0) & R12 base disp=0 (SIB 0x24) & [r13 + r12*8 + 0]
    mov_rr(mut inp.asm, R13, RSP)
    mov_ri64(mut inp.asm, RAX, 0x1122334455667788)
    mov_mr(mut inp.asm, R13, 0, RAX)
    lea_rm(mut inp.asm, R12, RSP, 8)
    mov_ri64(mut inp.asm, RAX, -123456789)
    mov_mr(mut inp.asm, R12, 0, RAX)

    // Read back via SIB with R12 as index!
    mov_ri64(mut inp.asm, R12, 1)
    mov_rm_sib(mut inp.asm, RCX, R13, R12, 8, 0)
    mov_ri64(mut inp.asm, RDX, -123456789)
    cmp_rr(mut inp.asm, RCX, RDX)
    let lbl_fail = x64_new_label(mut inp.asm)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)

    // Test byte store with SIL(6) & DIL(7) (requires forced REX 0x40!) + movzx/movsx 8/16/32
    mov_ri64(mut inp.asm, RSI, 0xFE)
    mov_ri64(mut inp.asm, RDI, 0x7F)
    mov_m8_r(mut inp.asm, RSP, 32, RSI)
    mov_m8_r_sib(mut inp.asm, RSP, R12, 1, 32, RDI)
    movzx_r64_m8(mut inp.asm, R8, RSP, 32)   // 254
    movsx_r64_m8(mut inp.asm, R9, RSP, 32)   // -2
    add_rr(mut inp.asm, R8, R9)              // 252
    cmp_ri(mut inp.asm, R8, 252)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)

    // Test 16-bit & 32-bit SIB store/load + sign/zero extension
    mov_ri64(mut inp.asm, RAX, 0x8001)
    mov_m16_r_sib(mut inp.asm, RSP, R12, 2, 38, RAX) // [rsp + 40]
    movzx_r64_m16(mut inp.asm, R8, RSP, 40)          // 32769
    movsx_r64_m16(mut inp.asm, R9, RSP, 40)          // -32767
    add_rr(mut inp.asm, R8, R9)                      // 2
    cmp_ri(mut inp.asm, R8, 2)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)

    mov_ri64(mut inp.asm, RAX, 0xFFFFFFFC)
    mov_m32_r(mut inp.asm, RSP, 48, RAX)
    movsx_r64_m32(mut inp.asm, R8, RSP, 48)          // -4
    mov_r32_m32(mut inp.asm, R9, RSP, 48)            // 4294967292
    add_rr(mut inp.asm, R8, R9)                      // 4294967288
    mov_ri64(mut inp.asm, RDX, 4294967288)
    cmp_rr(mut inp.asm, R8, RDX)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)

    // Test setcc with SIL (dst=6 >= 4) & cmovcc_rr (both use flags from cmp rax, rcx)
    mov_ri64(mut inp.asm, RSI, 0)
    mov_ri64(mut inp.asm, RAX, 10)
    mov_ri64(mut inp.asm, RCX, 20)
    cmp_rr(mut inp.asm, RAX, RCX)
    setcc(mut inp.asm, XCC_L, RSI)
    cmovcc_rr(mut inp.asm, XCC_L, RAX, RCX)
    cmp_ri(mut inp.asm, RSI, 1)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)
    cmp_ri(mut inp.asm, RAX, 20)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)

    // Test unsigned 128-bit mul_r: (1 << 40) * (1 << 40) -> RDX = 1 << 16 = 65536
    mov_ri64(mut inp.asm, RAX, 1)
    shl_ri(mut inp.asm, RAX, 40)
    mov_rr(mut inp.asm, RCX, RAX)
    mul_r(mut inp.asm, RCX)
    cmp_ri(mut inp.asm, RDX, 65536)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)

    // Test ror/sar/shl_cl
    mov_ri64(mut inp.asm, RAX, 1)
    ror_ri(mut inp.asm, RAX, 1)
    sar_ri(mut inp.asm, RAX, 63)
    mov_ri64(mut inp.asm, RCX, 3)
    shl_cl(mut inp.asm, RAX)
    cmp_ri(mut inp.asm, RAX, -8)
    jcc_lbl(mut inp.asm, XCC_NE, lbl_fail)

    mov_ri64(mut inp.asm, RAX, 1)
    let lbl_ret = x64_new_label(mut inp.asm)
    jmp_lbl(mut inp.asm, lbl_ret)

    x64_bind_label(mut inp.asm, lbl_fail)
    mov_ri64(mut inp.asm, RAX, 0)

    x64_bind_label(mut inp.asm, lbl_ret)
    add_ri(mut inp.asm, RSP, 64)
    pop_r(mut inp.asm, R13)
    pop_r(mut inp.asm, R12)
    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)
    x64_patch_labels(mut inp.asm)

    // fn 5: main()
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 5)
    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)

    // 1. fib(20) == 6765
    mov_ri64(mut inp.asm, RDI, 20)
    call_fn(mut inp.asm, 1)
    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 2. tail_sum(100, 0) == 5050
    mov_ri64(mut inp.asm, RDI, 100)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 2)
    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 3. indirect calls via lea_rip_fn + mov_ri64_fn: add_scaled(10,5)+add_scaled(20,4) = 35+64 = 99
    lea_rip_fn(mut inp.asm, R10, 3)
    mov_ri64(mut inp.asm, RDI, 10)
    mov_ri64(mut inp.asm, RSI, 5)
    call_r(mut inp.asm, R10)
    push_r(mut inp.asm, RAX)
    sub_ri(mut inp.asm, RSP, 8)
    mov_ri64_fn(mut inp.asm, R11, 3, 0)
    mov_ri64(mut inp.asm, RDI, 20)
    mov_ri64(mut inp.asm, RSI, 4)
    call_r(mut inp.asm, R11)
    add_ri(mut inp.asm, RSP, 8)
    pop_r(mut inp.asm, RCX)
    add_rr(mut inp.asm, RAX, RCX)
    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 4. edge_cases() == 1
    call_fn(mut inp.asm, 4)
    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 1)
    call_fn(mut inp.asm, 0)

    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)

    let path = fixture_path()
    assert elf_link(inp, path) > 0
    assert run_bin(path) == 0
    assert str.eq(sys.last_stdout(), "6765 5050 99 1\n")
}

// ---------------------------------------------------------------------------
// Test 4: Mutable Globals in `.data` (i64 + rodata ptr) & `.bss` (zero-init)
// ---------------------------------------------------------------------------

test "mutable globals across calls (.data init, .bss zero-init, glob_ro_id pointer)" {
    var inp = elf_input_new(2, -1)

    let tag_str = "RO_PTR_OK\n"
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str(tag_str)
    inp.rodata.push(0)

    // Globals:
    //   glob 0: .data i64 = 1000
    //   glob 1: .bss  64 bytes (zero-initialized by Linux kernel via p_memsz > p_filesz)
    //   glob 2: .data pointer initialized to rodata[0] ("RO_PTR_OK\n")
    inp.glob_sizes.push(8);  inp.glob_init_i64.push(1000); inp.glob_ro_id.push(-1)
    inp.glob_sizes.push(64); inp.glob_init_i64.push(0);    inp.glob_ro_id.push(-1)
    inp.glob_sizes.push(8);  inp.glob_init_i64.push(0);    inp.glob_ro_id.push(0)

    emit_fn_print_i64(mut inp.asm, 0)

    // fn 1: bump_glob0(rdi = delta)
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 1)
    lea_rip_glob(mut inp.asm, RAX, 0, 0)
    mov_rm(mut inp.asm, RCX, RAX, 0)
    add_rr(mut inp.asm, RCX, RDI)
    mov_mr(mut inp.asm, RAX, 0, RCX)
    ret(mut inp.asm)

    // fn 2: main()
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 2)
    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)

    // Bump global 0 twice: 1000 + 200 + 34 = 1234
    mov_ri64(mut inp.asm, RDI, 200)
    call_fn(mut inp.asm, 1)
    mov_ri64(mut inp.asm, RDI, 34)
    call_fn(mut inp.asm, 1)
    lea_rip_glob(mut inp.asm, RAX, 0, 0)
    mov_rm(mut inp.asm, RDI, RAX, 0)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // Read .bss global 1 at offset +16 (must be 0), add 77, store & read back
    lea_rip_glob(mut inp.asm, RAX, 1, 16)
    mov_rm(mut inp.asm, RDX, RAX, 0)
    add_ri(mut inp.asm, RDX, 77)
    mov_mr(mut inp.asm, RAX, 0, RDX)
    mov_rm(mut inp.asm, RDI, RAX, 0)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // Read rodata pointer from global 2 and print via SYS_write
    lea_rip_glob(mut inp.asm, RAX, 2, 0)
    mov_rm(mut inp.asm, RSI, RAX, 0)
    mov_ri64(mut inp.asm, RDX, str.len(tag_str))
    mov_ri64(mut inp.asm, RDI, 1)
    mov_ri64(mut inp.asm, RAX, 1)
    syscall(mut inp.asm)

    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)

    let path = fixture_path()
    assert elf_link(inp, path) > 0
    assert run_bin(path) == 0
    assert str.eq(sys.last_stdout(), "1234 77 RO_PTR_OK\n")
}

// ---------------------------------------------------------------------------
// Test 5: Hardware CRC32C, POPCNT, LZCNT, TZCNT, BSWAP, LOCK Atomics &
//         Scalar SSE2 / SSE4.1 / FMA3 (`f64`)
// ---------------------------------------------------------------------------

test "hardware crc32, popcnt, lzcnt, tzcnt, bswap, lock xadd/cmpxchg, scalar SSE2/SSE4.1/FMA3 f64" {
    var inp = elf_input_new(1, -1)

    // ro 0: "123456789" (RFC 3720 CRC32C vector -> 0xE3069283 = 3808858755)
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str("123456789")
    while inp.rodata.len() % 8 != 0 { inp.rodata.push(0) }

    // ro 1: f64 constants [144.0, 3.7, 3.2, 10.0, 3.0, 7.0]
    inp.ro_offs.push(inp.rodata.len())
    push_f64_le(mut inp.rodata, 144.0) // +0
    push_f64_le(mut inp.rodata, 3.7)   // +8
    push_f64_le(mut inp.rodata, 3.2)   // +16
    push_f64_le(mut inp.rodata, 10.0)  // +24
    push_f64_le(mut inp.rodata, 3.0)   // +32
    push_f64_le(mut inp.rodata, 7.0)   // +40

    inp.glob_sizes.push(8); inp.glob_init_i64.push(100); inp.glob_ro_id.push(-1)

    emit_fn_print_i64(mut inp.asm, 0)

    // fn 1: main()
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 1)
    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)
    push_r(mut inp.asm, RBX)
    sub_ri(mut inp.asm, RSP, 8)

    // 1. Hardware CRC32C of "123456789": 8 bytes via crc32_r64_r64 + 1 byte via crc32_r64_r8
    lea_rip_ro(mut inp.asm, RBX, 0, 0)
    mov_ri64(mut inp.asm, RAX, 0xFFFFFFFF)
    mov_rm(mut inp.asm, RCX, RBX, 0)
    crc32_r64_r64(mut inp.asm, RAX, RCX)
    movzx_r64_m8(mut inp.asm, RCX, RBX, 8)
    crc32_r64_r8(mut inp.asm, RAX, RCX)
    mov_ri64(mut inp.asm, RDX, 0xFFFFFFFF)
    xor_rr(mut inp.asm, RAX, RDX)
    and_rr(mut inp.asm, RAX, RDX)             // 3808858755 (0xE3069283)
    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 2. popcnt + lzcnt + tzcnt on (1 << 48) -> popcnt=1, lzcnt=15, tzcnt=48 -> 11548
    mov_ri64(mut inp.asm, RCX, 1)
    shl_ri(mut inp.asm, RCX, 48)
    popcnt_rr(mut inp.asm, R8, RCX)
    lzcnt_rr(mut inp.asm, R9, RCX)
    tzcnt_rr(mut inp.asm, R10, RCX)
    imul_rri(mut inp.asm, R8, R8, 10000)
    imul_rri(mut inp.asm, R9, R9, 100)
    add_rr(mut inp.asm, R8, R9)
    add_rr(mut inp.asm, R8, R10)
    mov_rr(mut inp.asm, RDI, R8)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 3. bswap_r64 & bswap_r32
    mov_ri64(mut inp.asm, RAX, 0x12345678)
    bswap_r32(mut inp.asm, RAX)               // 0x78563412 = 2018915346
    mov_ri64(mut inp.asm, RCX, 0x0102030405060708)
    bswap_r64(mut inp.asm, RCX)
    bswap_r64(mut inp.asm, RCX)
    mov_ri64(mut inp.asm, RDX, 0x0102030405060708)
    cmp_rr(mut inp.asm, RCX, RDX)
    mov_ri64(mut inp.asm, R8, 0)
    cmovcc_rr(mut inp.asm, XCC_E, R8, RAX)
    mov_rr(mut inp.asm, RDI, R8)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 4. Hardware atomics: lock_xadd_mr + lock_cmpxchg_mr + lock_or_mr on global 0 (init=100)
    lea_rip_glob(mut inp.asm, RBX, 0, 0)
    mov_ri64(mut inp.asm, RDX, 25)
    lock_xadd_mr(mut inp.asm, RBX, 0, RDX)    // glob0 = 125, old rdx = 100
    mov_ri64(mut inp.asm, RAX, 125)
    mov_ri64(mut inp.asm, RCX, 200)
    lock_cmpxchg_mr(mut inp.asm, RBX, 0, RCX) // glob0 == 125 -> glob0 = 200
    mov_ri64(mut inp.asm, RCX, 7)
    lock_or_mr(mut inp.asm, RBX, 0, RCX)      // glob0 = 207
    mov_rm(mut inp.asm, RDI, RBX, 0)
    add_rr(mut inp.asm, RDI, RDX)             // 207 + 100 = 307
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 5. Scalar f64 SSE2 + SSE4.1 + FMA3:
    //    (sqrt(144) + floor(3.7) + ceil(3.2) + fma(3, 7, 10)) * 2 = (12+3+4+31)*2 = 100
    lea_rip_ro(mut inp.asm, RBX, 1, 0)
    movsd_xm(mut inp.asm, XMM0, RBX, 0)
    sqrtsd(mut inp.asm, XMM0, XMM0)
    movsd_xm(mut inp.asm, XMM1, RBX, 8)
    roundsd(mut inp.asm, XMM1, XMM1, ROUND_FLOOR)
    addsd(mut inp.asm, XMM0, XMM1)
    movsd_xm(mut inp.asm, XMM2, RBX, 16)
    roundsd(mut inp.asm, XMM2, XMM2, ROUND_CEIL)
    addsd(mut inp.asm, XMM0, XMM2)
    movsd_xm(mut inp.asm, XMM8, RBX, 24)      // high XMM8..XMM10
    movsd_xm(mut inp.asm, XMM9, RBX, 32)
    movsd_xm(mut inp.asm, XMM10, RBX, 40)
    vfmadd231sd(mut inp.asm, XMM8, XMM9, XMM10)
    addsd(mut inp.asm, XMM0, XMM8)
    mov_ri64(mut inp.asm, RAX, 2)
    cvtsi2sd_xr(mut inp.asm, XMM3, RAX)
    mulsd(mut inp.asm, XMM0, XMM3)
    minsd(mut inp.asm, XMM0, XMM0)
    maxsd(mut inp.asm, XMM0, XMM3)
    movq_rx(mut inp.asm, RAX, XMM0)
    movq_xr(mut inp.asm, XMM4, RAX)
    cvttsd2si_rx(mut inp.asm, RDI, XMM4)      // 100
    mov_ri64(mut inp.asm, RSI, 1)
    call_fn(mut inp.asm, 0)

    add_ri(mut inp.asm, RSP, 8)
    pop_r(mut inp.asm, RBX)
    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)

    let path = fixture_path()
    assert elf_link(inp, path) > 0
    assert run_bin(path) == 0
    assert str.eq(sys.last_stdout(), "3808858755 11548 2018915346 307 100\n")
}

// ---------------------------------------------------------------------------
// Test 6: 256-bit AVX2 SIMD Dot Product + Integer AVX2 + F16C + AES-NI / PCLMULQDQ / SHA-NI
// ---------------------------------------------------------------------------

test "256-bit AVX2 f32 dot product, vpaddd/vpmovmskb, F16C, PCLMULQDQ, AES-NI & SHA-NI" {
    var inp = elf_input_new(1, -1)

    // ro 0 (offset 0, 32-byte aligned): vec_a = [1, 2, 3, 4, 5, 6, 7, 8] (f32x8)
    inp.ro_offs.push(inp.rodata.len())
    var k: i64 = 1
    while k <= 8 { push_f32_le(mut inp.rodata, k as f64); k += 1 }

    // ro 1 (offset 32): vec_b = [8, 7, 6, 5, 4, 3, 2, 1] (f32x8)
    inp.ro_offs.push(inp.rodata.len())
    k = 8
    while k >= 1 { push_f32_le(mut inp.rodata, k as f64); k -= 1 }

    // ro 2 (offset 64): vec_c = [1, 1, 1, 1, 1, 1, 1, 1] (f32x8)
    inp.ro_offs.push(inp.rodata.len())
    k = 0
    while k < 8 { push_f32_le(mut inp.rodata, 1.0); k += 1 }

    // ro 3 (offset 96): int_a = [10, 20, 30, 40, 50, 60, 70, 80] (i32x8)
    inp.ro_offs.push(inp.rodata.len())
    k = 1
    while k <= 8 { inp.rodata.push_u32_le(k * 10); k += 1 }

    // ro 4 (offset 128): int_b = [1, 2, 3, 4, 5, 6, 7, 8] (i32x8)
    inp.ro_offs.push(inp.rodata.len())
    k = 1
    while k <= 8 { inp.rodata.push_u32_le(k); k += 1 }

    // ro 5 (offset 160): 32 bytes 'A'
    inp.ro_offs.push(inp.rodata.len())
    k = 0
    while k < 32 { inp.rodata.push(65); k += 1 }

    // ro 6 (offset 192): 4 'A's + 28 'B's -> vpmovmskb == 0xF (15)
    inp.ro_offs.push(inp.rodata.len())
    k = 0
    while k < 32 {
        if k < 4 { inp.rodata.push(65) } else { inp.rodata.push(66) }
        k += 1
    }

    emit_fn_print_i64(mut inp.asm, 0)

    // fn 1: main()
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 1)
    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)
    sub_ri(mut inp.asm, RSP, 64)

    // 1. 256-bit AVX2 8-lane dot product using vaddps, vmulps, vfmadd231ps:
    //    sum((a + c) * b + a * b) = 156 + 120 = 276
    lea_rip_ro(mut inp.asm, RAX, 0, 0)
    vmovups_ym(mut inp.asm, YMM0, RAX, 0)
    vmovups_ym(mut inp.asm, YMM1, RAX, 32)
    vmovups_ym(mut inp.asm, YMM2, RAX, 64)
    vaddps(mut inp.asm, YMM3, YMM0, YMM2)
    vmulps(mut inp.asm, YMM4, YMM3, YMM1)
    vfmadd231ps(mut inp.asm, YMM4, YMM0, YMM1)
    vextractf128(mut inp.asm, XMM5, YMM4, 1)
    vaddps_128(mut inp.asm, XMM4, XMM4, XMM5)
    vhaddps_128(mut inp.asm, XMM4, XMM4, XMM4)
    vhaddps_128(mut inp.asm, XMM4, XMM4, XMM4)
    cvttss2si_rx(mut inp.asm, RDI, XMM4)
    mov_ri64(mut inp.asm, RSI, 0)
    vzeroupper(mut inp.asm)
    call_fn(mut inp.asm, 0)

    // 2. 256-bit AVX2 vpaddd + vmovdqu on high YMM8..YMM10 -> lane0(11) + lane7(88) = 99
    lea_rip_ro(mut inp.asm, RAX, 3, 0)
    vmovdqu_ym(mut inp.asm, YMM8, RAX, 0)
    vmovdqu_ym(mut inp.asm, YMM9, RAX, 32)
    vpaddd(mut inp.asm, YMM10, YMM8, YMM9)
    vmovdqu_my(mut inp.asm, RSP, 0, YMM10)
    mov_r32_m32(mut inp.asm, RDI, RSP, 0)
    mov_r32_m32(mut inp.asm, RCX, RSP, 28)
    add_rr(mut inp.asm, RDI, RCX)
    mov_ri64(mut inp.asm, RSI, 0)
    vzeroupper(mut inp.asm)
    call_fn(mut inp.asm, 0)

    // 3. 256-bit AVX2 vpcmpeqb + vpmovmskb == 15
    lea_rip_ro(mut inp.asm, RAX, 5, 0)
    vmovdqu_ym(mut inp.asm, YMM0, RAX, 0)
    vmovdqu_ym(mut inp.asm, YMM1, RAX, 32)
    vpcmpeqb(mut inp.asm, YMM2, YMM0, YMM1)
    vpmovmskb(mut inp.asm, RDI, YMM2)
    mov_ri64(mut inp.asm, RSI, 0)
    vzeroupper(mut inp.asm)
    call_fn(mut inp.asm, 0)

    // 4. F16C round-trip: vcvtps2ph + vcvtph2ps -> lane 3 == 4
    lea_rip_ro(mut inp.asm, RAX, 0, 0)
    vmovups_ym(mut inp.asm, YMM0, RAX, 0)
    vcvtps2ph(mut inp.asm, XMM1, YMM0, 0)
    vcvtph2ps(mut inp.asm, YMM2, XMM1)
    vmovups_my(mut inp.asm, RSP, 0, YMM2)
    movss_xm(mut inp.asm, XMM3, RSP, 12)
    cvttss2si_rx(mut inp.asm, RDI, XMM3)
    mov_ri64(mut inp.asm, RSI, 0)
    vzeroupper(mut inp.asm)
    call_fn(mut inp.asm, 0)

    // 5. Hardware Crypto: PCLMULQDQ (GF(2) 0x5 * 0x3 = 0xF = 15) + AES-NI + SHA-NI
    mov_ri64(mut inp.asm, RAX, 5)
    mov_ri64(mut inp.asm, RCX, 3)
    movq_xr(mut inp.asm, XMM0, RAX)
    movq_xr(mut inp.asm, XMM1, RCX)
    pclmulqdq(mut inp.asm, XMM0, XMM1, 0)
    movq_rx(mut inp.asm, RDI, XMM0)

    aesenc(mut inp.asm, XMM2, XMM1)
    aesenclast(mut inp.asm, XMM2, XMM1)
    aeskeygenassist(mut inp.asm, XMM3, XMM1, 1)
    sha256msg1(mut inp.asm, XMM4, XMM1)
    sha256msg2(mut inp.asm, XMM4, XMM1)
    sha256rnds2(mut inp.asm, XMM4, XMM1)

    mov_ri64(mut inp.asm, RSI, 1)
    call_fn(mut inp.asm, 0)

    add_ri(mut inp.asm, RSP, 64)
    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)

    let path = fixture_path()
    assert elf_link(inp, path) > 0
    assert run_bin(path) == 0
    assert str.eq(sys.last_stdout(), "276 99 15 4 15\n")
}

// ---------------------------------------------------------------------------
// Test 7: Dynamic Linux x86_64 ELF-64 Linking (`strlen`, `dlopen`, `dlsym` via PLT/GOT)
// ---------------------------------------------------------------------------

test "dynamic Linux x86_64 ELF-64 calling strlen, dlopen, dlsym through PLT/GOT" {
    var inp = elf_input_new(1, -1)

    // ro 0: 27-byte string for strlen
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str("Hello Dynamic ELF-64 World!")
    inp.rodata.push(0)

    // ro 1: "libc.so.6"
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str("libc.so.6")
    inp.rodata.push(0)

    // ro 2: "abs"
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str("abs")
    inp.rodata.push(0)

    inp.ext_syms.push("strlen")  // ext_id 0
    inp.ext_syms.push("dlopen")  // ext_id 1
    inp.ext_syms.push("dlsym")   // ext_id 2

    emit_fn_print_i64(mut inp.asm, 0)

    // fn 1: main() -> returns 27 + 27 + 99 = 153
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 1)
    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)
    push_r(mut inp.asm, RBX)
    push_r(mut inp.asm, R12)

    // 1st call to strlen (lazy PLT resolution via _dl_runtime_resolve!) -> 27
    lea_rip_ro(mut inp.asm, RDI, 0, 0)
    call_ext(mut inp.asm, 0)
    mov_rr(mut inp.asm, RBX, RAX)
    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // 2nd call to strlen (direct GOT jump!) -> 27
    lea_rip_ro(mut inp.asm, RDI, 0, 0)
    call_ext(mut inp.asm, 0)
    add_rr(mut inp.asm, RBX, RAX)
    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 0)
    call_fn(mut inp.asm, 0)

    // dlopen("libc.so.6", RTLD_LAZY=1)
    lea_rip_ro(mut inp.asm, RDI, 1, 0)
    mov_ri64(mut inp.asm, RSI, 1)
    call_ext(mut inp.asm, 1)
    mov_rr(mut inp.asm, R12, RAX)

    // dlsym(handle, "abs") -> fn ptr in RAX
    mov_rr(mut inp.asm, RDI, R12)
    lea_rip_ro(mut inp.asm, RSI, 2, 0)
    call_ext(mut inp.asm, 2)

    // Call resolved abs(-99) -> 99
    mov_ri64(mut inp.asm, RDI, -99)
    call_r(mut inp.asm, RAX)
    add_rr(mut inp.asm, RBX, RAX)

    mov_rr(mut inp.asm, RDI, RAX)
    mov_ri64(mut inp.asm, RSI, 1)
    call_fn(mut inp.asm, 0)

    mov_rr(mut inp.asm, RAX, RBX)
    pop_r(mut inp.asm, R12)
    pop_r(mut inp.asm, RBX)
    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)

    let path = fixture_path()
    let sz = elf_link_with_exit(inp, path)
    assert sz > 0

    let ec = run_bin(path)
    assert ec == 153
    assert str.eq(sys.last_stdout(), "27 27 99\n")
}

// ---------------------------------------------------------------------------
// Test 8: Exhaustive Verification of Remaining AVX2/PD/Integer/System/String/Atomic Encoders
// ---------------------------------------------------------------------------

test "exhaustive live execution of AVX2 pd/int/blend/broadcast/pmadd, rep movsb/stosb, cqo/idiv, atomics & system ops" {
    var inp = elf_input_new(1, -1)

    // ro 0 (offset 0, 32-byte aligned): pd_a = [16.0, 25.0, 36.0, 49.0] (f64x4)
    inp.ro_offs.push(inp.rodata.len())
    push_f64_le(mut inp.rodata, 16.0)
    push_f64_le(mut inp.rodata, 25.0)
    push_f64_le(mut inp.rodata, 36.0)
    push_f64_le(mut inp.rodata, 49.0)

    // ro 1 (offset 32): pd_b = [2.0, 2.0, 2.0, 2.0] (f64x4)
    inp.ro_offs.push(inp.rodata.len())
    push_f64_le(mut inp.rodata, 2.0)
    push_f64_le(mut inp.rodata, 2.0)
    push_f64_le(mut inp.rodata, 2.0)
    push_f64_le(mut inp.rodata, 2.0)

    // ro 2 (offset 64): ps_a = [1, 5, 2, 6, 3, 7, 4, 8] (f32x8)
    inp.ro_offs.push(inp.rodata.len())
    push_f32_le(mut inp.rodata, 1.0); push_f32_le(mut inp.rodata, 5.0)
    push_f32_le(mut inp.rodata, 2.0); push_f32_le(mut inp.rodata, 6.0)
    push_f32_le(mut inp.rodata, 3.0); push_f32_le(mut inp.rodata, 7.0)
    push_f32_le(mut inp.rodata, 4.0); push_f32_le(mut inp.rodata, 8.0)

    // ro 3 (offset 96): ps_b = [4, 4, 4, 4, 4, 4, 4, 4] (f32x8)
    inp.ro_offs.push(inp.rodata.len())
    var k: i64 = 0
    while k < 8 { push_f32_le(mut inp.rodata, 4.0); k += 1 }

    // ro 4 (offset 128): 16-byte source for rep_movsb
    inp.ro_offs.push(inp.rodata.len())
    inp.rodata.push_str("GRACE_NATIVE_X64")

    emit_fn_print_i64(mut inp.asm, 0)

    // fn 1: main()
    x64_align(mut inp.asm, 16)
    x64_mark_fn(mut inp.asm, 1)
    push_r(mut inp.asm, RBP)
    mov_rr(mut inp.asm, RBP, RSP)
    push_r(mut inp.asm, RBX)
    sub_ri(mut inp.asm, RSP, 136) // scratch stack + 16-byte alignment

    // 1. AVX2 Packed f64: sqrt([16,25,36,49])=[4,5,6,7], fma(sqrt, 2, [2,2,2,2])=[10,12,14,16]
    //    sub [2,2,2,2]=[8,10,12,14], div [2,2,2,2]=[4,5,6,7], lane 3 == 7
    lea_rip_ro(mut inp.asm, RAX, 0, 0)
    prefetcht0_m(mut inp.asm, RAX, 0)
    vmovups_ym(mut inp.asm, YMM0, RAX, 0)
    vmovups_ym(mut inp.asm, YMM1, RAX, 32)
    vsqrtpd(mut inp.asm, YMM2, YMM0)           // [4, 5, 6, 7]
    vmovups_yy(mut inp.asm, YMM3, YMM1)        // [2, 2, 2, 2]
    vfmadd231pd(mut inp.asm, YMM3, YMM2, YMM1) // [10, 12, 14, 16]
    vsubpd(mut inp.asm, YMM3, YMM3, YMM1)      // [8, 10, 12, 14]
    vdivpd(mut inp.asm, YMM3, YMM3, YMM1)      // [4, 5, 6, 7]
    vaddpd(mut inp.asm, YMM4, YMM3, YMM1)      // [6, 7, 8, 9]
    vminpd(mut inp.asm, YMM4, YMM4, YMM3)      // [4, 5, 6, 7]
    vmaxpd(mut inp.asm, YMM4, YMM4, YMM1)      // [4, 5, 6, 7]
    vmovups_my(mut inp.asm, RSP, 0, YMM4)
    movsd_xm(mut inp.asm, XMM0, RSP, 24)       // lane 3 = 7.0
    cvttsd2si_rx(mut inp.asm, RDI, XMM0)       // 7
    mov_ri64(mut inp.asm, RSI, 0)
    vzeroupper(mut inp.asm)
    call_fn(mut inp.asm, 0)

    // 2. vcmpps + vblendvps + vmovmskps: ps_a > 4.0 -> lanes 1,3,5,7 -> mask = 0b10101010 = 170
    lea_rip_ro(mut inp.asm, RAX, 2, 0)
    vmovups_ym(mut inp.asm, YMM0, RAX, 0)
    vmovups_ym(mut inp.asm, YMM1, RAX, 32)
    vcmpps(mut inp.asm, YMM2, YMM0, YMM1, VCMP_GT_OS)
    vmovmskps(mut inp.asm, RBX, YMM2)          // 170
    vblendvps(mut inp.asm, YMM3, YMM1, YMM0, YMM2) // max(ps_a, 4.0) -> lane 7 = 8.0
    vmovups_my(mut inp.asm, RSP, 0, YMM3)
    movss_xm(mut inp.asm, XMM0, RSP, 28)       // 8.0
    cvttss2si_rx(mut inp.asm, RAX, XMM0)       // 8
    add_rr(mut inp.asm, RBX, RAX)              // 170 + 8 = 178
    mov_rr(mut inp.asm, RDI, RBX)
    mov_ri64(mut inp.asm, RSI, 0)
    vzeroupper(mut inp.asm)
    call_fn(mut inp.asm, 0)

    // 3. AVX2 broadcast, vpmulld, vpaddq, vpsubd, vpcmpgtd, vpminsd/vpmaxsd,
    //    vpmaddubsw, vpmaddwd, vpshufb, vpblendvb, vpmovsxbd, vpmovzxbd, vextracti128
    mov_ri64(mut inp.asm, RAX, 7)
    movd_xr(mut inp.asm, XMM0, RAX)
    vpbroadcastd(mut inp.asm, YMM1, XMM0)      // [7,7,7,7,7,7,7,7]
    mov_ri64(mut inp.asm, RAX, 6)
    movd_xr(mut inp.asm, XMM2, RAX)
    vpbroadcastd(mut inp.asm, YMM3, XMM2)      // [6,6,6,6,6,6,6,6]
    vpmulld(mut inp.asm, YMM4, YMM1, YMM3)     // [42 x 8]
    vpsubd(mut inp.asm, YMM5, YMM4, YMM3)      // [36 x 8]
    vpmaxsd(mut inp.asm, YMM5, YMM5, YMM4)     // [42 x 8]
    vpminsd(mut inp.asm, YMM5, YMM5, YMM4)     // [42 x 8]
    vpcmpgtd(mut inp.asm, YMM6, YMM4, YMM3)    // all 1s
    vpblendvb(mut inp.asm, YMM7, YMM3, YMM4, YMM6) // picks YMM4 = 42
    // Exercise remaining AVX2 integer instructions on live silicon:
    vpaddb(mut inp.asm, YMM8, YMM1, YMM3)
    vpsubb(mut inp.asm, YMM8, YMM8, YMM3)
    vpaddq(mut inp.asm, YMM8, YMM8, YMM3)
    vpsubq(mut inp.asm, YMM8, YMM8, YMM3)
    vpand(mut inp.asm, YMM8, YMM8, YMM1)
    vpor(mut inp.asm, YMM8, YMM8, YMM3)
    vpxor(mut inp.asm, YMM8, YMM8, YMM8)
    vpcmpeqd(mut inp.asm, YMM8, YMM1, YMM1)
    vpminub(mut inp.asm, YMM8, YMM1, YMM3)
    vpmaxub(mut inp.asm, YMM8, YMM1, YMM3)
    vpmaddubsw(mut inp.asm, YMM8, YMM1, YMM3)
    vpmaddwd(mut inp.asm, YMM8, YMM1, YMM3)
    vpshufb(mut inp.asm, YMM8, YMM1, YMM8)
    vpbroadcastb(mut inp.asm, YMM8, XMM0)
    vpbroadcastq(mut inp.asm, YMM8, XMM0)
    vbroadcastss(mut inp.asm, YMM8, XMM0)
    vpmovsxbd(mut inp.asm, YMM8, XMM0)
    vpmovzxbd(mut inp.asm, YMM8, XMM0)
    vextracti128(mut inp.asm, XMM0, YMM7, 1)   // upper 128 bits = [42,42,42,42]
    movd_rx(mut inp.asm, RDI, XMM0)            // 42
    mov_ri64(mut inp.asm, RSI, 0)
    vzeroupper(mut inp.asm)
    call_fn(mut inp.asm, 0)

    // 4. Signed division (`cqo` + `idiv_r`), `rep_stosb`, `rep_movsb`, `xchg_mr`,
    //    `lock_and_mr`, `lock_xor_mr`, `pause`, `mfence`, `rdtsc`, `cpuid`
    mov_ri64(mut inp.asm, RAX, -100)
    cqo(mut inp.asm)
    mov_ri64(mut inp.asm, RCX, 7)
    idiv_r(mut inp.asm, RCX)                   // RAX = -14, RDX = -2
    mov_rr(mut inp.asm, RBX, RAX)              // -14

    // rep_stosb + rep_movsb into [rsp+64..rsp+79]
    lea_rm(mut inp.asm, RDI, RSP, 64)
    mov_ri64(mut inp.asm, RAX, 0)
    mov_ri64(mut inp.asm, RCX, 16)
    rep_stosb(mut inp.asm)
    lea_rip_ro(mut inp.asm, RSI, 4, 0)         // "GRACE_NATIVE_X64"
    lea_rm(mut inp.asm, RDI, RSP, 64)
    mov_ri64(mut inp.asm, RCX, 16)
    rep_movsb(mut inp.asm)
    movzx_r64_m8(mut inp.asm, RAX, RSP, 64)    // 'G' == 71
    add_rr(mut inp.asm, RBX, RAX)              // -14 + 71 = 57

    // xchg_mr, lock_and_mr, lock_xor_mr on [rsp+96]
    mov_ri64(mut inp.asm, RAX, 0xFF)
    mov_mr(mut inp.asm, RSP, 96, RAX)
    mov_ri64(mut inp.asm, RCX, 0x0F)
    lock_and_mr(mut inp.asm, RSP, 96, RCX)     // 0x0F (15)
    mov_ri64(mut inp.asm, RCX, 0x05)
    lock_xor_mr(mut inp.asm, RSP, 96, RCX)     // 0x0A (10)
    mov_ri64(mut inp.asm, RDX, 99)
    xchg_mr(mut inp.asm, RSP, 96, RDX)         // RDX = old (10), mem = 99
    add_rr(mut inp.asm, RBX, RDX)              // 57 + 10 = 67

    mov_mr(mut inp.asm, RSP, 104, RBX)         // save 67 before cpuid clobbers RBX
    pause(mut inp.asm)
    mfence(mut inp.asm)
    rdtsc(mut inp.asm)
    mov_ri64(mut inp.asm, RAX, 0)
    cpuid(mut inp.asm)

    // Sum saved 67 + [rsp+96] (99) == 166
    mov_rm(mut inp.asm, RDI, RSP, 104)
    mov_rm(mut inp.asm, RAX, RSP, 96)
    add_rr(mut inp.asm, RDI, RAX)              // 166
    mov_ri64(mut inp.asm, RSI, 1)
    call_fn(mut inp.asm, 0)

    add_ri(mut inp.asm, RSP, 136)
    pop_r(mut inp.asm, RBX)
    pop_r(mut inp.asm, RBP)
    ret(mut inp.asm)

    let path = fixture_path()
    assert elf_link(inp, path) > 0
    assert run_bin(path) == 0
    assert str.eq(sys.last_stdout(), "7 178 42 166\n")
}


test "ELF linker rejects invalid or out-of-range fixups instead of truncating targets" {
    var inp = elf_input_new(0, -1)
    x64_mark_fn(mut inp.asm, 0)
    call_fn(mut inp.asm, 0)
    ret(mut inp.asm)
    assert elf_link_bytes(inp, false).len() > 0
    inp.asm.rel_addend[0] = 0x100000000
    assert elf_link_bytes(inp, false).len() == 0
    inp.asm.rel_addend[0] = 0
    inp.asm.rel_pos[0] = -1
    assert elf_link_bytes(inp, false).len() == 0
    inp.asm.rel_pos[0] = 3
    assert elf_link_bytes(inp, false).len() == 0
    inp.asm.rel_pos[0] = 1
    inp.asm.rel_sym[0] = 1
    assert elf_link_bytes(inp, false).len() == 0
    inp.asm.rel_sym[0] = 0
    inp.asm.rel_kind.clear()
    assert elf_link_bytes(inp, false).len() == 0
}

test "ELF linker refuses unresolved and out-of-range local branch targets" {
    var inp = elf_input_new(0, -1)
    x64_mark_fn(mut inp.asm, 0)
    let target = x64_new_label(mut inp.asm)
    jmp_lbl_rel8(mut inp.asm, target)
    x64_patch_labels(mut inp.asm)
    assert elf_link_bytes(inp, false).len() == 0
    var i = 0
    while i < 128 { inp.asm.code.push(0x90); i += 1 }
    x64_bind_label(mut inp.asm, target)
    ret(mut inp.asm)
    x64_patch_labels(mut inp.asm)
    assert elf_link_bytes(inp, false).len() == 0
}
