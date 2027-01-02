//! Native memory allocator, scoped arenas, startup and fatal traps.
//! Small allocations use 19 size classes and 256 KiB slabs. Larger blocks
//! use page mappings from the OS. Each block has a 16-byte header storing
//! its allocation kind and slab class or full mapping size.

use std.rt_common.*
use std.simd.{u8x32}
use std.rt_core.{grace_cap_env_check}
use std.rt_os.{OS_PAGE_SIZE, OS_ENV_CASE_INSENSITIVE, os_init_args, os_set_thread_ptr, os_write_all, os_exit,
    os_map, os_map_sparse, os_discard, os_unmap, os_remap, os_futex_wait, os_futex_wake}

// ===========================================================================
// 1. Runtime Startup Globals (`argc`, `argv`, `envp`) & Arena Fast-Path Cursors
// ===========================================================================

pub static mut g_rt_argc:   i64 = 0
pub static mut g_rt_argv:   i64 = 0
pub static mut g_rt_envp:   i64 = 0

// Runtime ABI shared with MIR lowering and each native startup stub.
// The first word points to this record; __cpu.thread_ptr() reads its base.
pub const RT_TLS_SIZE: i64       = 64
pub const RT_ARENA_CUR: i64      = 8
pub const RT_ARENA_END: i64      = 16
pub const RT_ERROR_FLAG: i64     = 24
pub const RT_ARENA_TOP: i64      = 32
pub const RT_SIM_NOW: i64        = 40
pub const RT_SIM_ACTIVE: i64     = 48
pub const RT_CUR_FIBER: i64      = 56

pub fn rt_tls_init(base: i64) {
    __mem.memset(base, 0, RT_TLS_SIZE)
    __mem.store_i64(base, base)
    if os_set_thread_ptr(base) != 0 {
        grace_trap(__mem.ptr_of("startup"), __mem.ptr_of("failed to initialize thread-local storage"))
    }
}

pub fn grace_rt_set_args(argc: i64, argv: i64, envp: i64) {
    g_rt_argc = argc
    g_rt_argv = argv
    g_rt_envp = envp
}

/// The startup stub reserves a record above the main thread's call frames.
pub fn grace_rt_init(argc: i64, argv: i64, envp: i64, tls: i64) {
    rt_tls_init(tls)
    os_init_args(argc, argv, envp)
}

// ===========================================================================
// 2. Zero-Allocation Fatal Trap & Assertion Failure
// ===========================================================================

/// Prints `"grace trap [kind]: msg\n"` to stderr (fd 2) via os_write_all
/// and terminates the process group with exit code 101. Never allocates heap
/// memory and never reads the environment or frame pointers.
pub fn grace_trap(kind_ptr: i64, msg_ptr: i64) {
    grace_trap_at(kind_ptr, msg_ptr, 0)
}

/// Trap with an optional `file:line` source location emitted by the compiler.
pub fn grace_trap_at(kind_ptr: i64, msg_ptr: i64, loc_ptr: i64) {
    let pfx = __mem.ptr_of("grace trap [")
    let _ = os_write_all(2, pfx, 12)
    var kp: i64 = kind_ptr
    if kp == 0 { kp = __mem.ptr_of("trap") }
    let klen = rt_cstr_len(kp)
    if klen > 0 {
        let _ = os_write_all(2, kp, klen)
    }
    let mid = __mem.ptr_of("]: ")
    let _ = os_write_all(2, mid, 3)
    if msg_ptr != 0 {
        let mlen = rt_cstr_len(msg_ptr)
        if mlen > 0 {
            let _ = os_write_all(2, msg_ptr, mlen)
        }
    }
    if loc_ptr != 0 {
        let llen = rt_cstr_len(loc_ptr)
        if llen > 0 {
            let _ = os_write_all(2, __mem.ptr_of(" (at "), 5)
            let _ = os_write_all(2, loc_ptr, llen)
            let _ = os_write_all(2, __mem.ptr_of(")"), 1)
        }
    }
    let nl = __mem.ptr_of("\n")
    let _ = os_write_all(2, nl, 1)
    os_exit(101)
}

// Compile-time opt-in trap diagnostics (`backtrace: .OnTrap` in package.grace).
// Only these entry points reference the backtrace helpers and strings, so
// default builds (`.None`) link zero backtrace code or string data. At runtime,
// the chain is emitted only when `GRACE_BACKTRACE=1` (exact value `"1"`) and
// allowed by `env.allow_keys` / `grace_cap_env_check`.
// Under `backtrace: .OnTrap`, both ARM64 (x29/x30) and x86-64 (RBP/RIP) keep
// standard frame pointers across all compiled functions so the chain is exact
// without heuristic stack scanning. wasm32 has no frame pointer and prints no
// frames.
const BT_MAX_FRAMES: i64      = 32
const BT_MAX_STACK_BYTES: i64 = 65536
const BT_MAX_FRAME_BYTES: i64 = 32768
const BT_MAX_ENV_SCAN: i64    = 65536

fn rt_write_cstr(s: i64) {
    let n = rt_cstr_len(s)
    if n > 0 { let _ = os_write_all(2, s, n) }
}

fn rt_write_small_dec(v: i64) {
    let buf = __mem.stack_alloc(12)
    var n = v
    var end: i64 = 12
    while end > 0 {
        end -= 1
        __mem.store_u8(buf, end, 48 + (n % 10))
        n = n / 10
        if n == 0 { break }
    }
    let _ = os_write_all(2, buf + end, 12 - end)
}

fn rt_write_hex_i64(v: i64) {
    let buf = __mem.stack_alloc(16)
    let hex = __mem.ptr_of("0123456789abcdef")
    var i: i64 = 0
    while i < 16 {
        let nib = (v >> ((15 - i) * 4)) & 15
        __mem.store_u8(buf, i, __mem.load_u8(hex + nib))
        i += 1
    }
    let _ = os_write_all(2, buf, 16)
}

/// Reads `GRACE_BACKTRACE=1` (exact `"1"`) from the startup environment without
/// allocating. Respects `env.allow_keys` attenuation via the capability stack
/// and matches case-insensitively on Windows.
fn rt_backtrace_enabled() -> bool {
    if grace_cap_env_check(__mem.ptr_of("GRACE_BACKTRACE")) == 0 { return false }
    let envp = g_rt_envp
    if envp == 0 { return false }
    let key = __mem.ptr_of("GRACE_BACKTRACE=")
    var idx: i64 = 0
    while idx < BT_MAX_ENV_SCAN {
        let entry = __mem.load_i64(envp + idx * 8)
        if entry == 0 { break }
        var k: i64 = 0
        var matched = true
        while k < 16 {
            var b = __mem.load_u8(entry + k)
            if b == 0 { matched = false; break }
            if OS_ENV_CASE_INSENSITIVE != 0 && b >= 97 && b <= 122 { b -= 32 }
            if b != __mem.load_u8(key + k) { matched = false; break }
            k += 1
        }
        if matched {
            return __mem.load_u8(entry + 16) == 49 && __mem.load_u8(entry + 17) == 0
        }
        idx += 1
    }
    false
}

// Compact read-only symbol table emitted by the linkers only under
// `backtrace: .OnTrap`. The anchor string embeds a link-time relative offset
// to a sorted `fn_vaddr -> module.fn` table appended to `.rodata`; the runtime
// computes `slide = anchor_addr - anchor_vaddr` so PIE/slid images work too.
// No name is ever invented: any address that does not match a real entry
// stays a plain hex return address.
// The raw \x01\x02 bytes cannot appear in Grace source text, so `include_str`
// copies of this file in compiler rodata never match the anchor.
const BT_ANCHOR_STR: str = "GRACE_BT_ANCHOR_V1\x01\x02ZZZZZZZZZZZZZZZZZZZZ"
const BT_ANCHOR_W0: i64 = 0x54425F4543415247   // "GRACE_BT"
const BT_ANCHOR_W1: i64 = 0x5F524F48434E415F   // "_ANCHOR_"
const BT_SYM_MAGIC: i64 = 0x3154424543415247   // "GRACEBT1"
const BT_HEADER_SIZE: i64 = 56
const BT_ENTRY_SIZE: i64 = 16
const BT_ANCHOR_PATCH_OFF: i64 = 24
const BT_MAX_SYM_COUNT: i64 = 100000
const BT_MAX_SYM_STR: i64 = 8388608
const BT_MAX_SYM_DELTA: i64 = 16777216

fn rt_bt_symtab(anchor: i64) -> i64 {
    if __mem.load_i64(anchor, 0) != BT_ANCHOR_W0 { return 0 }
    if __mem.load_i64(anchor, 8) != BT_ANCHOR_W1 { return 0 }
    if __mem.load_u8(anchor, 16) != 86 || __mem.load_u8(anchor, 17) != 49 { return 0 }
    if __mem.load_u8(anchor, 18) != 1 || __mem.load_u8(anchor, 19) != 2 { return 0 }
    let rel = __mem.load_i64(anchor, BT_ANCHOR_PATCH_OFF)
    if rel <= 0 || rel > 268435456 { return 0 }
    let hdr = anchor + rel
    if __mem.load_i64(hdr, 0) != BT_SYM_MAGIC { return 0 }
    if __mem.load_i64(hdr, 8) == 0 { return 0 }
    let count = __mem.load_i64(hdr, 16) & 0xFFFFFFFF
    let esz = __mem.load_i64(hdr, 20) & 0xFFFFFFFF
    let eoff = __mem.load_i64(hdr, 24)
    let soff = __mem.load_i64(hdr, 32)
    let ssize = __mem.load_i64(hdr, 40) & 0xFFFFFFFF
    let text_end = __mem.load_i64(hdr, 48)
    if count <= 0 || count > BT_MAX_SYM_COUNT || esz != BT_ENTRY_SIZE { return 0 }
    if eoff != BT_HEADER_SIZE || soff < eoff + count * BT_ENTRY_SIZE || soff > 268435456 { return 0 }
    if ssize <= 0 || ssize > BT_MAX_SYM_STR { return 0 }
    if text_end <= __mem.load_i64(hdr, eoff) { return 0 }
    // Validate the first name offset is inside the string table.
    if __mem.load_i64(hdr, eoff + 8) < 0 || __mem.load_i64(hdr, eoff + 8) >= ssize { return 0 }
    hdr
}

fn rt_bt_resolve(hdr: i64, anchor: i64, pc: i64, out: i64) -> bool {
    let slide = anchor - __mem.load_i64(hdr, 8)
    let count = __mem.load_i64(hdr, 16) & 0xFFFFFFFF
    let eoff = __mem.load_i64(hdr, 24)
    let soff = __mem.load_i64(hdr, 32)
    let ssize = __mem.load_i64(hdr, 40) & 0xFFFFFFFF
    let text_start = __mem.load_i64(hdr, eoff) + slide
    let text_end = __mem.load_i64(hdr, 48) + slide
    if pc < text_start || pc >= text_end { return false }
    let strtab = hdr + soff
    var lo: i64 = 0
    var hi: i64 = count - 1
    var best: i64 = -1
    while lo <= hi {
        let mid = (lo + hi) / 2
        let ent = hdr + eoff + mid * BT_ENTRY_SIZE
        let addr = __mem.load_i64(ent, 0) + slide
        if addr <= pc { best = mid; lo = mid + 1 } else { hi = mid - 1 }
    }
    if best < 0 { return false }
    let ent = hdr + eoff + best * BT_ENTRY_SIZE
    let delta = pc - (__mem.load_i64(ent, 0) + slide)
    if delta < 0 || delta > BT_MAX_SYM_DELTA { return false }
    let noff = __mem.load_i64(ent, 8)
    if noff < 0 || noff >= ssize { return false }
    var k = noff
    while k < ssize {
        if __mem.load_u8(strtab, k) == 0 {
            __mem.store_i64(out, 0, strtab + noff)
            __mem.store_i64(out, 8, delta)
            return true
        }
        k += 1
    }
    false
}

fn rt_write_hex_compact(v: i64) {
    let buf = __mem.stack_alloc(16)
    var n = v
    var end = 16
    while end > 0 {
        end -= 1
        let nib = n & 15
        var c = 48 + nib
        if nib > 9 { c += 39 }
        __mem.store_u8(buf, end, c)
        n = n >> 4
        if n == 0 { break }
    }
    let _ = os_write_all(2, buf + end, 16 - end)
}

fn rt_write_bt_frame(n: i64, ret: i64, hdr: i64, anchor: i64) {
    rt_write_cstr(__mem.ptr_of("  #"))
    rt_write_small_dec(n)
    rt_write_cstr(__mem.ptr_of(" 0x"))
    rt_write_hex_i64(ret)
    let sym_out = __mem.stack_alloc(16)
    if hdr != 0 && rt_bt_resolve(hdr, anchor, ret - 1, sym_out) {
        rt_write_cstr(__mem.ptr_of(" "))
        rt_write_cstr(__mem.load_i64(sym_out, 0))
        rt_write_cstr(__mem.ptr_of(" (+0x"))
        rt_write_hex_compact(__mem.load_i64(sym_out, 8))
        rt_write_cstr(__mem.ptr_of(")"))
    }
    rt_write_cstr(__mem.ptr_of("\n"))
}

/// Bounded frame-pointer chain unwind activated only under `backtrace: .OnTrap`
/// + `GRACE_BACKTRACE=1`. Prints validated return addresses (symbolized when
/// the image carries a real read-only symbol table) from `[fp + 8]`, next frame
/// `[fp]`, enforcing alignment, strict monotonicity, bounded per-frame step
/// (`<= 32 KiB`), total span (`<= 64 KiB`), and exact fiber stack bounds
/// whenever running on a 64 KiB Grace fiber stack.
fn rt_write_backtrace() {
    let sp = __cpu.stack_ptr()
    var fp = __cpu.frame_ptr()
    if fp == 0 || sp == 0 { return }
    let tls = __cpu.thread_ptr()
    var stack_lo: i64 = 0
    var stack_hi: i64 = 0
    if tls != 0 {
        let fiber = __mem.load_i64(tls, RT_CUR_FIBER)
        if fiber != 0 {
            let fstack = __mem.load_i64(fiber, 64)
            if fstack != 0 {
                stack_lo = fstack + OS_PAGE_SIZE
                stack_hi = stack_lo + 65536
            }
        }
    }
    let anchor = __mem.ptr_of(BT_ANCHOR_STR)
    let hdr = rt_bt_symtab(anchor)
    if hdr != 0 {
        rt_write_cstr(__mem.ptr_of("grace backtrace (GRACE_BACKTRACE=1, symbolized):\n"))
    } else {
        rt_write_cstr(__mem.ptr_of("grace backtrace (GRACE_BACKTRACE=1, unsymbolized return addresses):\n"))
    }
    var prev: i64 = 0
    var n: i64 = 0
    var truncated = false
    while n < BT_MAX_FRAMES {
        if fp < sp || (fp & 7) != 0 { break }
        if prev == 0 {
            if fp - sp > BT_MAX_FRAME_BYTES { break }
        } else {
            if fp <= prev || fp - prev > BT_MAX_FRAME_BYTES { break }
        }
        if fp - sp > BT_MAX_STACK_BYTES { break }
        if stack_hi != 0 && (fp < stack_lo || fp + 16 > stack_hi) { break }
        let ret = __mem.load_i64(fp, 8)
        let next = __mem.load_i64(fp, 0)
        if ret == 0 { break }
        rt_write_bt_frame(n, ret, hdr, anchor)
        n += 1
        if next == 0 || next <= fp || (next & 7) != 0 { break }
        if next - fp > BT_MAX_FRAME_BYTES || next - sp > BT_MAX_STACK_BYTES { break }
        if stack_hi != 0 && (next < stack_lo || next + 16 > stack_hi) { break }
        prev = fp
        fp = next
        if n == BT_MAX_FRAMES { truncated = true }
    }
    if truncated {
        rt_write_cstr(__mem.ptr_of("  ... (truncated at 32 frames)\n"))
    } else if n == 0 {
        rt_write_cstr(__mem.ptr_of("  <no valid frame-pointer chain>\n"))
    }
}

pub fn grace_trap_bt(kind_ptr: i64, msg_ptr: i64) {
    grace_trap_bt_at(kind_ptr, msg_ptr, 0)
}

pub fn grace_trap_bt_at(kind_ptr: i64, msg_ptr: i64, loc_ptr: i64) {
    let pfx = __mem.ptr_of("grace trap [")
    let _ = os_write_all(2, pfx, 12)
    var kp: i64 = kind_ptr
    if kp == 0 { kp = __mem.ptr_of("trap") }
    let klen = rt_cstr_len(kp)
    if klen > 0 {
        let _ = os_write_all(2, kp, klen)
    }
    let mid = __mem.ptr_of("]: ")
    let _ = os_write_all(2, mid, 3)
    if msg_ptr != 0 {
        let mlen = rt_cstr_len(msg_ptr)
        if mlen > 0 {
            let _ = os_write_all(2, msg_ptr, mlen)
        }
    }
    if loc_ptr != 0 {
        let llen = rt_cstr_len(loc_ptr)
        if llen > 0 {
            let _ = os_write_all(2, __mem.ptr_of(" (at "), 5)
            let _ = os_write_all(2, loc_ptr, llen)
            let _ = os_write_all(2, __mem.ptr_of(")"), 1)
        }
    }
    let nl = __mem.ptr_of("\n")
    let _ = os_write_all(2, nl, 1)
    if rt_backtrace_enabled() { rt_write_backtrace() }
    os_exit(101)
}

/// Assertion failure entry point.
pub fn grace_assert_fail(msg_ptr: i64) {
    var mp: i64 = msg_ptr
    if mp == 0 { mp = __mem.ptr_of("assertion failed") }
    grace_trap(__mem.ptr_of("assertion_failed"), mp)
}

// ===========================================================================
// 3. Segregated slabs and page mappings (19 Classes: 16B..16384B)
// ===========================================================================

const ALLOC_NUM_CLASSES: i64 = 19
const ALLOC_MAX_SMALL:   i64 = 16384
const ALLOC_HDR_SIZE:    i64 = 16
const ALLOC_SLAB_BYTES:  i64 = 262144 // 256 KiB per slab

// Block header magic tags at `[ptr - 16]`
const ALLOC_MAGIC_SLAB:  i64 = 0x4752414345534C42 // "GRACESLB"
const ALLOC_MAGIC_MED:   i64 = 0x47524143454D4544 // "GRACEMED"
const ALLOC_MAGIC_MMAP:  i64 = 0x47524143454D4D50 // "GRACEMMP"
const ALLOC_MAGIC_FREE:  i64 = 0x4752414345465245 // "GRACEFRE"

// 12 medium size classes (32 KiB .. 1.5 MiB) carved from per-thread 4 MiB hugepage chunks:
//   g_alloc_meta + 1216..1983: 12 * 64B global medium class freelists ([0]=lock, [8]=free_head)
//   tc + 1536: med_cur, tc + 1544: med_end, tc + 1552: med_cnt
//   tc + 1600..1791: 12 * 16B per-thread lock-free medium freelists ([0]=head, [8]=cnt)
const ALLOC_MED_CLASSES: i64 = 11
const ALLOC_MED_MAX_RAW: i64 = 1048576 // 1 MiB including 16B header
const ALLOC_MED_CHUNK:   i64 = 2097152 // 2 MiB hugepage chunk
// A thread's first chunks are below the size from which `os_map` asks for huge pages: with those, the
// first byte used would take all of it
const ALLOC_MED_FIRST:   i64 = 2031616
const META_MED_OFF:      i64 = 1216
const TC_MED_CUR_OFF:    i64 = 1536
const TC_MED_END_OFF:    i64 = 1544
const TC_MED_CNT_OFF:    i64 = 1552
const TC_MED_TBL_OFF:    i64 = 1600
// 4-slot per-thread immutable string length cache (inside tc's zeroed 0..2048 region).
// TC_STR_EPOCH_OFF holds, for each slot, the epoch its length was stored under.
const TC_STR_CACHE_OFF:  i64 = 1856
const TC_STR_IDX_OFF:    i64 = 1920
const TC_STR_ACT_OFF:    i64 = 1928
const TC_STR_EPOCH_OFF:  i64 = 1936

// String cache epochs at `g_alloc_meta + META_STR_OFF`: 64 counters, one per cache line, for
// lengths below STR_BIG_LEN, then 512 packed ones for longer lengths, where a shared counter costs
// a long rescan. An address picks its counter.
//   odd:  a thread may hold a length stored under this value
//   even: no slot can match it, so a free has nothing to do
// Storing a length makes the counter odd. Freeing or reallocating a block advances an odd counter
// before the address can be reused, so a length another thread stored for it stops matching.
const META_STR_OFF:      i64 = 4096
const META_STR_BIG_OFF:  i64 = 8192
const META_BYTES:        i64 = 12288
const STR_BIG_LEN:       i64 = 4096

// Lazily mapped metadata page: 19 cache-line-aligned (64B) class descriptors.
// Class `c` descriptor at `g_alloc_meta + c * 64`:
//   [0]  lock       (3-state futex mutex: 0=free, 1=locked, 2=contended)
//   [8]  free_head  (intrusive singly-linked list of freed user pointers)
//   [16] slab_cur   (bump cursor inside active 256 KiB slab)
//   [24] slab_end   (end address of active 256 KiB slab)
//   [32] slab_count (number of 256 KiB slabs mapped for this class)
static mut g_alloc_meta: i64 = 0

// Validate layout arithmetic before changing a collection's capacity. A wrapped
// byte count must never turn a large logical capacity into a short allocation.
@inline
pub fn rt_size_add(a: i64, b: i64) -> i64 {
    if a < 0 || b < 0 || a > RT_I64_MAX - b {
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("allocation size overflow"))
    }
    a + b
}

@inline
pub fn rt_size_mul(count: i64, stride: i64) -> i64 {
    if count < 0 || stride < 0 || (stride > 0 && count > RT_I64_MAX / stride) {
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("allocation size overflow"))
    }
    count * stride
}

pub fn rt_grow_capacity(cap: i64, need: i64, initial: i64) -> i64 {
    var n = if cap > 0 { cap } else { initial }
    while n < need {
        if n > RT_I64_MAX / 2 { return need }
        n *= 2
    }
    n
}

/// Maps requested payload `bytes > 0` to slab size class `0..18`, or `-1` if `> 16384`.
fn rt_size_to_class(bytes: i64) -> i64 {
    if bytes <= 256 {
        if bytes <= 64 {
            if bytes <= 16 { return 0 }
            return (bytes - 1) >> 4
        }
        if bytes <= 128 {
            if bytes <= 96 { return 4 }
            return 5
        }
        if bytes <= 192 { return 6 }
        return 7
    }
    if bytes <= 2048 {
        if bytes <= 512 {
            if bytes <= 384 { return 8 }
            return 9
        }
        if bytes <= 1024 {
            if bytes <= 768 { return 10 }
            return 11
        }
        if bytes <= 1536 { return 12 }
        return 13
    }
    if bytes <= 4096 {
        if bytes <= 3072 { return 14 }
        return 15
    }
    if bytes <= 8192 {
        if bytes <= 6144 { return 16 }
        return 17
    }
    if bytes <= 16384 { return 18 }
    -1
}

/// Returns the user payload capacity in bytes for slab class `0..18`.
fn rt_class_size(cls: i64) -> i64 {
    if cls <= 7 {
        if cls == 0 { return 16 }
        if cls == 1 { return 32 }
        if cls == 2 { return 48 }
        if cls == 3 { return 64 }
        if cls == 4 { return 96 }
        if cls == 5 { return 128 }
        if cls == 6 { return 192 }
        return 256
    }
    if cls <= 13 {
        if cls == 8  { return 384 }
        if cls == 9  { return 512 }
        if cls == 10 { return 768 }
        if cls == 11 { return 1024 }
        if cls == 12 { return 1536 }
        return 2048
    }
    if cls == 14 { return 3072 }
    if cls == 15 { return 4096 }
    if cls == 16 { return 6144 }
    if cls == 17 { return 8192 }
    16384
}

@inline
fn rt_med_to_class(raw: i64) -> i64 {
    if raw <= 131072 {
        if raw <= 49152 {
            if raw <= 32768 { return 0 }
            return 1
        }
        if raw <= 65536 { return 2 }
        if raw <= 98304 { return 3 }
        return 4
    }
    if raw <= 524288 {
        if raw <= 196608 { return 5 }
        if raw <= 262144 { return 6 }
        if raw <= 393216 { return 7 }
        return 8
    }
    if raw <= 786432 { return 9 }
    10
}

@inline
fn rt_med_class_size(mcls: i64) -> i64 {
    if mcls <= 5 {
        if mcls == 0 { return 32768 }
        if mcls == 1 { return 49152 }
        if mcls == 2 { return 65536 }
        if mcls == 3 { return 98304 }
        if mcls == 4 { return 131072 }
        return 196608
    }
    if mcls == 6 { return 262144 }
    if mcls == 7 { return 393216 }
    if mcls == 8 { return 524288 }
    if mcls == 9 { return 786432 }
    1048576
}

@inline
fn rt_med_tc_max(mcls: i64) -> i64 {
    if mcls <= 4 { return 8 }
    if mcls <= 7 { return 4 }
    2
}

fn rt_med_spill_half(tc: i64, mcls: i64) {
    let cell = tc + TC_MED_TBL_OFF + (mcls << 4)
    let cnt = __mem.load_i64(cell, 8)
    let spill_n = cnt >> 1
    if spill_n <= 0 { return }
    let head = __mem.load_i64(cell, 0)
    var tail = head
    var i: i64 = 1
    while i < spill_n && tail != 0 {
        tail = __mem.load_i64(tail, 0)
        i += 1
    }
    if tail == 0 { return }
    let keep = __mem.load_i64(tail, 0)
    __mem.store_i64(cell, 0, keep)
    __mem.store_i64(cell, 8, cnt - spill_n)

    let meta = rt_alloc_ensure_meta()
    let desc = meta + META_MED_OFF + (mcls << 6)
    rt_alloc_lock(desc)
    let ghead = __mem.load_i64(desc, 8)
    __mem.store_i64(tail, 0, ghead)
    __mem.store_i64(desc, 8, head)
    rt_alloc_unlock(desc)
}

fn rt_med_recycle_tail(tc: i64, cur0: i64, end: i64) {
    var cur = cur0
    var mcls: i64 = ALLOC_MED_CLASSES - 1
    while mcls >= 0 && end - cur >= 32768 {
        let sz = rt_med_class_size(mcls)
        while end - cur >= sz {
            let p = cur + ALLOC_HDR_SIZE
            __mem.store_i64(p, -16, ALLOC_MAGIC_FREE)
            __mem.store_i64(p, -8, mcls)
            let cell = tc + TC_MED_TBL_OFF + (mcls << 4)
            let hd = __mem.load_i64(cell, 0)
            let cnt = __mem.load_i64(cell, 8) + 1
            __mem.store_i64(p, 0, hd)
            __mem.store_i64(cell, 0, p)
            __mem.store_i64(cell, 8, cnt)
            if cnt >= rt_med_tc_max(mcls) {
                rt_med_spill_half(tc, mcls)
            }
            cur += sz
        }
        mcls -= 1
    }
}

// Unused ends of 4 MiB chunks, left by threads that have exited. The next
// thread carries on with one instead of mapping a chunk of its own, so a
// program that starts many short threads does not grow by a chunk for each.
// An end keeps its link and limit in its first 16 bytes; the rest is still
// zero, as the kernel supplied it.
static mut g_med_spare:      i64 = 0
static mut g_med_spare_lock: i64 = 0
const MED_SPARE_MIN: i64 = 262144

fn rt_med_spare_put(cur: i64, end: i64) {
    rt_alloc_lock(__mem.addr_of(g_med_spare_lock))
    __mem.store_i64(cur, 0, g_med_spare)
    __mem.store_i64(cur, 8, end)
    __atomic.store(__mem.addr_of(g_med_spare), cur)
    rt_alloc_unlock(__mem.addr_of(g_med_spare_lock))
}

fn rt_med_spare_take() -> i64 {
    if __atomic.load(__mem.addr_of(g_med_spare)) == 0 { return 0 }
    rt_alloc_lock(__mem.addr_of(g_med_spare_lock))
    let cur = g_med_spare
    if cur != 0 { __atomic.store(__mem.addr_of(g_med_spare), __mem.load_i64(cur, 0)) }
    rt_alloc_unlock(__mem.addr_of(g_med_spare_lock))
    cur
}

fn rt_alloc_med(bytes: i64, need_zero: bool) -> i64 {
    let raw = bytes + ALLOC_HDR_SIZE
    let mcls = rt_med_to_class(raw)
    let stride = rt_med_class_size(mcls)
    let tls = __cpu.thread_ptr()
    var tc = rt_tcache_lookup(tls)
    if tc == 0 && tls != 0 { tc = rt_tcache_register(tls) }

    // 1. O(1) lock-free per-thread medium freelist hit
    if tc != 0 {
        let cell = tc + TC_MED_TBL_OFF + (mcls << 4)
        let head = __mem.load_i64(cell, 0)
        if head != 0 {
            __mem.store_i64(cell, 0, __mem.load_i64(head, 0))
            __mem.store_i64(cell, 8, __mem.load_i64(cell, 8) - 1)
            __mem.store_i64(head, -16, ALLOC_MAGIC_MED)
            __mem.store_i64(head, -8, mcls)
            if need_zero { __mem.memset(head, 0, bytes) }
            return head
        }
    }

    // 2. Global medium freelist (fast atomic empty check avoids lock on cold start)
    let meta = __atomic.load(__mem.addr_of(g_alloc_meta))
    if meta != 0 {
        let desc = meta + META_MED_OFF + (mcls << 6)
        if __atomic.load(desc + 8) != 0 {
            rt_alloc_lock(desc)
            let ghead = __mem.load_i64(desc, 8)
            if ghead != 0 {
                __mem.store_i64(desc, 8, __mem.load_i64(ghead, 0))
                rt_alloc_unlock(desc)
                __mem.store_i64(ghead, -16, ALLOC_MAGIC_MED)
                __mem.store_i64(ghead, -8, mcls)
                if need_zero { __mem.memset(ghead, 0, bytes) }
                return ghead
            }
            rt_alloc_unlock(desc)
        }
    }

    // 3. Per-thread 4 MiB hugepage chunk bump (zero locks, zero syscalls, already zero-filled!)
    //    Skip on the very first medium alloc of a thread so tiny single-alloc CLIs stay lean.
    if tc != 0 {
        let mcnt = __mem.load_i64(tc, TC_MED_CNT_OFF)
        if mcnt >= 1 {
            var cur = __mem.load_i64(tc, TC_MED_CUR_OFF)
            var end = __mem.load_i64(tc, TC_MED_END_OFF)
            if cur == 0 || cur + stride > end {
                if cur != 0 && end - cur >= 32768 {
                    rt_med_recycle_tail(tc, cur, end)
                }
                cur = rt_med_spare_take()
                if cur != 0 {
                    end = __mem.load_i64(cur, 8)
                    __mem.store_i64(cur, 0, 0)
                    __mem.store_i64(cur, 8, 0)
                    if cur + stride > end {
                        rt_med_recycle_tail(tc, cur, end)
                        cur = 0
                    }
                }
                if cur == 0 {
                    let chunk = if mcnt < 24 { ALLOC_MED_FIRST } else { ALLOC_MED_CHUNK }
                    cur = os_map(chunk)
                    if cur == 0 {
                        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("failed to map hugepage medium chunk"))
                    }
                    end = cur + chunk
                }
                __mem.store_i64(tc, TC_MED_END_OFF, end)
            }
            __mem.store_i64(tc, TC_MED_CUR_OFF, cur + stride)
            __mem.store_i64(tc, TC_MED_CNT_OFF, mcnt + 1)
            __mem.store_i64(cur, 0, ALLOC_MAGIC_MED)
            __mem.store_i64(cur, 8, mcls)
            // Fresh os_map chunk is already demand-zeroed by the kernel!
            return cur + ALLOC_HDR_SIZE
        }
        __mem.store_i64(tc, TC_MED_CNT_OFF, mcnt + 1)
    }
    0
}

fn rt_alloc_ensure_meta() -> i64 {
    let m = __atomic.load(__mem.addr_of(g_alloc_meta))
    if m != 0 { return m }
    let size = (META_BYTES + OS_PAGE_SIZE - 1) & (~(OS_PAGE_SIZE - 1))
    let page = os_map(size)
    if page == 0 {
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("failed to map allocator metadata"))
    }
    if __atomic.cas(__mem.addr_of(g_alloc_meta), 0, page) != 0 {
        return page
    }
    let _ = os_unmap(page, size)
    __atomic.load(__mem.addr_of(g_alloc_meta))
}

fn rt_alloc_lock(lock_ptr: i64) {
    if __atomic.cas(lock_ptr, 0, 1) != 0 { return }
    var spin: i64 = 0
    while spin < 32 {
        __atomic.pause()
        if __atomic.load(lock_ptr, 1) == 0 && __atomic.cas(lock_ptr, 0, 1) != 0 {
            return
        }
        spin += 1
    }
    while __atomic.xchg(lock_ptr, 2) != 0 {
        let _ = os_futex_wait(lock_ptr, 2)
    }
}

fn rt_alloc_unlock(lock_ptr: i64) {
    let old = __atomic.xchg(lock_ptr, 0)
    if old == 2 {
        let _ = os_futex_wake(lock_ptr, 1)
    }
}

// 64-slot lock-protected global cache for recently freed large mmap blocks (<= 32 MiB + 4 KiB)
// stored in the upper half of `g_alloc_meta` (offset 2048..3071: 64 * 16B pairs).
// Acts as overflow behind each thread's lock-free 64-slot large cache in `tc`.
const LARGE_CACHE_MAX:     i64 = 8388608 // 8 MiB
const LARGE_CACHE_SLOTS:   i64 = 64
const LARGE_CACHE_OFF:     i64 = 2048
const LARGE_CACHE_MAX_MEM: i64 = 16777216 // 16 MiB global cap

static mut g_large_rec_lock:  i64 = 0
static mut g_large_rec_cnt:   i64 = 0
static mut g_large_rec_bytes: i64 = 0

fn rt_large_cache_take(map_size: i64) -> i64 {
    if map_size > LARGE_CACHE_MAX { return 0 }
    if __atomic.load(__mem.addr_of(g_large_rec_cnt)) == 0 { return 0 }
    let meta = __atomic.load(__mem.addr_of(g_alloc_meta))
    if meta == 0 { return 0 }
    if __atomic.xchg(__mem.addr_of(g_large_rec_lock), 1) != 0 { return 0 }
    let max_ok = map_size << 1
    let base_tbl = meta + LARGE_CACHE_OFF
    var hit: i64 = 0
    var best_i: i64 = -1
    var best_s: i64 = max_ok + 1
    var i: i64 = 0
    while i < LARGE_CACHE_SLOTS {
        let off = i << 4
        let p = __mem.load_i64(base_tbl, off)
        if p != 0 {
            let s = __mem.load_i64(base_tbl, off + 8)
            if s >= map_size && s < best_s {
                best_s = s
                best_i = i
                if s == map_size { break }
            }
        }
        i += 1
    }
    if best_i >= 0 {
        let off = best_i << 4
        hit = __mem.load_i64(base_tbl, off)
        let hs = __mem.load_i64(base_tbl, off + 8)
        __mem.store_i64(base_tbl, off, 0)
        __mem.store_i64(base_tbl, off + 8, 0)
        g_large_rec_cnt -= 1
        g_large_rec_bytes -= hs
    }
    __atomic.store(__mem.addr_of(g_large_rec_lock), 0)
    hit
}

fn rt_large_cache_put(base: i64, map_size: i64) -> bool {
    if map_size > LARGE_CACHE_MAX { return false }
    let meta = rt_alloc_ensure_meta()
    if __atomic.xchg(__mem.addr_of(g_large_rec_lock), 1) != 0 { return false }
    if g_large_rec_bytes + map_size > LARGE_CACHE_MAX_MEM {
        __atomic.store(__mem.addr_of(g_large_rec_lock), 0)
        return false
    }
    let base_tbl = meta + LARGE_CACHE_OFF
    var slot: i64 = -1
    var i: i64 = 0
    while i < LARGE_CACHE_SLOTS {
        if __mem.load_i64(base_tbl, i << 4) == 0 {
            slot = i
            break
        }
        i += 1
    }
    var evict_p: i64 = 0
    var evict_s: i64 = 0
    if slot < 0 {
        slot = LARGE_CACHE_SLOTS - 1
        evict_p = __mem.load_i64(base_tbl, slot << 4)
        evict_s = __mem.load_i64(base_tbl, (slot << 4) + 8)
        g_large_rec_bytes -= evict_s
    } else {
        g_large_rec_cnt += 1
    }
    __mem.store_i64(base_tbl, slot << 4, base)
    __mem.store_i64(base_tbl, (slot << 4) + 8, map_size)
    g_large_rec_bytes += map_size
    __atomic.store(__mem.addr_of(g_large_rec_lock), 0)
    if evict_p != 0 {
        let _ = os_unmap(evict_p, evict_s)
    }
    true
}

// Per-thread lock-free large-block cache inside each thread's 4 KiB `tc` page:
//   tc + 480: total cached large bytes on this thread (capped at 16 MiB)
//   tc + 512..1535: 16 size buckets * 4 slots * 16B = 1024B (1 cache line per bucket)
const TC_LARGE_BYTES_OFF: i64 = 480
const TC_LARGE_TBL_OFF:   i64 = 512
const TC_LARGE_MAX_BLOCK: i64 = 8388608  // 8 MiB
const TC_LARGE_MAX_TOTAL: i64 = 8388608  // 8 MiB per thread

@inline
fn rt_large_bucket(map_size: i64) -> i64 {
    let pg = map_size >> 12
    if pg <= 64 {
        if pg <= 16 {
            if pg <= 8 { return 0 }
            if pg <= 12 { return 1 }
            return 2
        }
        if pg <= 32 {
            if pg <= 24 { return 3 }
            return 4
        }
        if pg <= 48 { return 5 }
        return 6
    }
    if pg <= 512 {
        if pg <= 128 {
            if pg <= 96 { return 7 }
            return 8
        }
        if pg <= 256 {
            if pg <= 192 { return 9 }
            return 10
        }
        if pg <= 384 { return 11 }
        return 12
    }
    if pg <= 768 { return 13 }
    if pg <= 1024 { return 14 }
    15
}

@inline
fn rt_tc_large_take(tc: i64, map_size: i64) -> i64 {
    if tc == 0 || map_size > TC_LARGE_MAX_BLOCK { return 0 }
    if __mem.load_i64(tc, TC_LARGE_BYTES_OFF) < map_size { return 0 }
    let b0 = rt_large_bucket(map_size)
    let b_end = if b0 + 2 <= 15 { b0 + 2 } else { 15 }
    let max_ok = map_size << 1
    var best_row: i64 = 0
    var best_k: i64 = -1
    var best_s: i64 = max_ok + 1
    var b = b0
    while b <= b_end {
        let row = tc + TC_LARGE_TBL_OFF + (b << 6)
        var k: i64 = 0
        while k < 4 {
            let off = k << 4
            let p = __mem.load_i64(row, off)
            if p != 0 {
                let s = __mem.load_i64(row, off + 8)
                if s >= map_size && s < best_s {
                    best_row = row
                    best_k = k
                    best_s = s
                    if s == map_size { break }
                }
            }
            k += 1
        }
        if best_k >= 0 { break }
        b += 1
    }
    if best_k < 0 { return 0 }
    let off = best_k << 4
    let hit = __mem.load_i64(best_row, off)
    __mem.store_i64(best_row, off, 0)
    __mem.store_i64(best_row, off + 8, 0)
    __mem.store_i64(tc, TC_LARGE_BYTES_OFF, __mem.load_i64(tc, TC_LARGE_BYTES_OFF) - best_s)
    hit
}

@inline
fn rt_tc_large_put(tc: i64, base: i64, map_size: i64) -> bool {
    if tc == 0 || map_size > TC_LARGE_MAX_BLOCK { return false }
    let cur_b = __mem.load_i64(tc, TC_LARGE_BYTES_OFF)
    if cur_b + map_size > TC_LARGE_MAX_TOTAL { return false }
    let b = rt_large_bucket(map_size)
    let row = tc + TC_LARGE_TBL_OFF + (b << 6)
    var k: i64 = 0
    while k < 4 {
        let off = k << 4
        if __mem.load_i64(row, off) == 0 {
            __mem.store_i64(row, off, base)
            __mem.store_i64(row, off + 8, map_size)
            __mem.store_i64(tc, TC_LARGE_BYTES_OFF, cur_b + map_size)
            return true
        }
        k += 1
    }
    false
}

fn rt_large_cache_flush() {
    if __atomic.load(__mem.addr_of(g_large_rec_cnt)) == 0 { return }
    let meta = __atomic.load(__mem.addr_of(g_alloc_meta))
    if meta == 0 { return }
    if __atomic.xchg(__mem.addr_of(g_large_rec_lock), 1) != 0 { return }
    let base_tbl = meta + LARGE_CACHE_OFF
    var ps = __mem.stack_alloc(LARGE_CACHE_SLOTS * 16)
    var n: i64 = 0
    var i: i64 = 0
    while i < LARGE_CACHE_SLOTS {
        let off = i << 4
        let p = __mem.load_i64(base_tbl, off)
        if p != 0 {
            let s = __mem.load_i64(base_tbl, off + 8)
            __mem.store_i64(base_tbl, off, 0)
            __mem.store_i64(base_tbl, off + 8, 0)
            __mem.store_i64(ps, n << 4, p)
            __mem.store_i64(ps, (n << 4) + 8, s)
            n += 1
        }
        i += 1
    }
    g_large_rec_cnt = 0
    g_large_rec_bytes = 0
    __atomic.store(__mem.addr_of(g_large_rec_lock), 0)
    i = 0
    while i < n {
        let _ = os_unmap(__mem.load_i64(ps, i << 4), __mem.load_i64(ps, (i << 4) + 8))
        i += 1
    }
}

// Free blocks of a medium class keep their first page, which has the link to the next one
fn rt_med_discard(head: i64, mcls: i64) {
    let size = rt_med_class_size(mcls)
    var p = head
    while p != 0 {
        let from = (p + 8 + OS_PAGE_SIZE - 1) & ~(OS_PAGE_SIZE - 1)
        let end = (p - ALLOC_HDR_SIZE + size) & ~(OS_PAGE_SIZE - 1)
        if end > from { os_discard(from, end - from) }
        p = __mem.load_i64(p, 0)
    }
}

fn rt_tc_large_flush(tc: i64) {
    if __mem.load_i64(tc, TC_LARGE_BYTES_OFF) == 0 { return }
    let tbl = tc + TC_LARGE_TBL_OFF
    var i: i64 = 0
    while i < 64 {
        let off = i << 4
        let p = __mem.load_i64(tbl, off)
        if p != 0 {
            let _ = os_unmap(p, __mem.load_i64(tbl, off + 8))
            __mem.store_i64(tbl, off, 0)
            __mem.store_i64(tbl, off + 8, 0)
        }
        i += 1
    }
    __mem.store_i64(tc, TC_LARGE_BYTES_OFF, 0)
}

/// Gives the memory of freed blocks back to the system: what this thread and the whole
/// program keep for reuse, but not what other running threads keep.
pub fn grace_sys_release_memory() {
    let tc = rt_tcache_lookup(__cpu.thread_ptr())
    if tc != 0 { rt_tc_large_flush(tc) }
    rt_large_cache_flush()
    let meta = __atomic.load(__mem.addr_of(g_alloc_meta))
    var mcls: i64 = 0
    while mcls < ALLOC_MED_CLASSES {
        if tc != 0 { rt_med_discard(__mem.load_i64(tc + TC_MED_TBL_OFF + (mcls << 4), 0), mcls) }
        if meta != 0 {
            let desc = meta + META_MED_OFF + (mcls << 6)
            if __atomic.load(desc + 8) != 0 {
                rt_alloc_lock(desc)
                rt_med_discard(__mem.load_i64(desc, 8), mcls)
                rt_alloc_unlock(desc)
            }
        }
        mcls += 1
    }
}

// ===========================================================================
// 3b. Lock-Free Per-Thread Slab Cache (`tcache`)
// ===========================================================================
// Direct-mapped 128-slot directory (1 page: 128 * 16B = 2048B) mapping each
// live thread's unique `__cpu.thread_ptr()` to a private 4 KiB per-thread
// cache of 19 size-class free-lists (`cls * 16`: `[0]=head, [8]=count`).
// Fast path (`grace_alloc`/`grace_free`): zero locks, and zero atomic writes
// unless a string length may be cached under the freed address's epoch.

static mut g_tcache_dir:  i64 = 0
static mut g_tcache_lock: i64 = 0
static mut g_tcache_free: i64 = 0

@inline
fn rt_tcache_batch(cls: i64) -> i64 {
    if cls <= 7 { return 48 }
    if cls <= 13 { return 24 }
    8
}

@inline
fn rt_tcache_max(cls: i64) -> i64 {
    if cls <= 7 { return 128 }
    if cls <= 13 { return 64 }
    24
}

@inline
fn rt_tcache_lookup(tls: i64) -> i64 {
    if tls == 0 { return 0 }
    let dir = __atomic.load(__mem.addr_of(g_tcache_dir))
    if dir == 0 { return 0 }
    let idx = ((tls >> 6) ^ (tls >> 13)) & 127
    let s0 = dir + (idx << 4)
    if __mem.load_i64(s0, 0) == tls { return __mem.load_i64(s0, 8) }
    let s1 = dir + (((idx + 1) & 127) << 4)
    if __mem.load_i64(s1, 0) == tls { return __mem.load_i64(s1, 8) }
    let s2 = dir + (((idx + 2) & 127) << 4)
    if __mem.load_i64(s2, 0) == tls { return __mem.load_i64(s2, 8) }
    let s3 = dir + (((idx + 3) & 127) << 4)
    if __mem.load_i64(s3, 0) == tls { return __mem.load_i64(s3, 8) }
    0
}

fn rt_tcache_register(tls: i64) -> i64 {
    if tls == 0 { return 0 }
    rt_alloc_lock(__mem.addr_of(g_tcache_lock))
    var dir = __atomic.load(__mem.addr_of(g_tcache_dir))
    if dir == 0 {
        dir = os_map(OS_PAGE_SIZE)
        if dir == 0 {
            rt_alloc_unlock(__mem.addr_of(g_tcache_lock))
            return 0
        }
        __atomic.store(__mem.addr_of(g_tcache_dir), dir)
    }
    let idx = ((tls >> 6) ^ (tls >> 13)) & 127
    var free_slot: i64 = 0
    var k: i64 = 0
    while k < 4 {
        let s = dir + (((idx + k) & 127) << 4)
        let cur = __mem.load_i64(s, 0)
        if cur == tls {
            let tc = __mem.load_i64(s, 8)
            rt_alloc_unlock(__mem.addr_of(g_tcache_lock))
            return tc
        }
        if cur == 0 && free_slot == 0 { free_slot = s }
        k += 1
    }
    if free_slot == 0 {
        rt_alloc_unlock(__mem.addr_of(g_tcache_lock))
        return 0
    }
    var tc = g_tcache_free
    if tc != 0 {
        g_tcache_free = __mem.load_i64(tc, 4088)
        __mem.memset(tc, 0, 2048)
        __mem.store_i64(tc, 4088, 0)
    } else {
        tc = os_map(OS_PAGE_SIZE)
        if tc == 0 {
            rt_alloc_unlock(__mem.addr_of(g_tcache_lock))
            return 0
        }
    }
    __mem.store_i64(free_slot, 8, tc)
    __atomic.store(free_slot, tls)
    rt_alloc_unlock(__mem.addr_of(g_tcache_lock))
    tc
}

/// Returns all cached blocks of a terminating thread to the global slab free-lists.
pub fn rt_alloc_thread_exit(tls: i64) {
    if tls == 0 { return }
    let dir = __atomic.load(__mem.addr_of(g_tcache_dir))
    if dir == 0 { return }
    rt_alloc_lock(__mem.addr_of(g_tcache_lock))
    let idx = ((tls >> 6) ^ (tls >> 13)) & 127
    var tc: i64 = 0
    var k: i64 = 0
    while k < 4 {
        let s = dir + (((idx + k) & 127) << 4)
        if __mem.load_i64(s, 0) == tls {
            tc = __mem.load_i64(s, 8)
            __atomic.store(s, 0)
            __mem.store_i64(s, 8, 0)
            break
        }
        k += 1
    }
    rt_alloc_unlock(__mem.addr_of(g_tcache_lock))
    if tc == 0 { return }

    let meta = __atomic.load(__mem.addr_of(g_alloc_meta))
    if meta != 0 {
        var cls: i64 = 0
        while cls < ALLOC_NUM_CLASSES {
            let cell = tc + (cls << 4)
            let head = __mem.load_i64(cell, 0)
            if head != 0 {
                // Find tail of local free list to splice in O(1) under lock
                var tail = head
                var nxt = __mem.load_i64(tail, 0)
                while nxt != 0 {
                    tail = nxt
                    nxt = __mem.load_i64(tail, 0)
                }
                let desc = meta + (cls << 6)
                rt_alloc_lock(desc)
                let ghead = __mem.load_i64(desc, 8)
                __mem.store_i64(tail, 0, ghead)
                __mem.store_i64(desc, 8, head)
                rt_alloc_unlock(desc)
                __mem.store_i64(cell, 0, 0)
                __mem.store_i64(cell, 8, 0)
            }
            cls += 1
        }
        // Hand on the unused end of this thread's medium chunk & spill medium freelists
        let mcur = __mem.load_i64(tc, TC_MED_CUR_OFF)
        let mend = __mem.load_i64(tc, TC_MED_END_OFF)
        if mcur != 0 && mend - mcur >= MED_SPARE_MIN {
            rt_med_spare_put(mcur, mend)
        } else if mcur != 0 && mend - mcur >= 32768 {
            rt_med_recycle_tail(tc, mcur, mend)
        }
        __mem.store_i64(tc, TC_MED_CUR_OFF, 0)
        __mem.store_i64(tc, TC_MED_END_OFF, 0)
        __mem.store_i64(tc, TC_MED_CNT_OFF, 0)
        var mcls: i64 = 0
        while mcls < ALLOC_MED_CLASSES {
            let cell = tc + TC_MED_TBL_OFF + (mcls << 4)
            let head = __mem.load_i64(cell, 0)
            if head != 0 {
                var tail = head
                var nxt = __mem.load_i64(tail, 0)
                while nxt != 0 {
                    tail = nxt
                    nxt = __mem.load_i64(tail, 0)
                }
                let desc = meta + META_MED_OFF + (mcls << 6)
                rt_alloc_lock(desc)
                let ghead = __mem.load_i64(desc, 8)
                __mem.store_i64(tail, 0, ghead)
                __mem.store_i64(desc, 8, head)
                rt_alloc_unlock(desc)
                __mem.store_i64(cell, 0, 0)
                __mem.store_i64(cell, 8, 0)
            }
            mcls += 1
        }
    }
    // Release any per-thread cached large blocks to prevent leaks on thread exit
    if __mem.load_i64(tc, TC_LARGE_BYTES_OFF) > 0 {
        let tbl = tc + TC_LARGE_TBL_OFF
        var li: i64 = 0
        while li < 64 {
            let off = li << 4
            let lp = __mem.load_i64(tbl, off)
            if lp != 0 {
                let ls = __mem.load_i64(tbl, off + 8)
                __mem.store_i64(tbl, off, 0)
                __mem.store_i64(tbl, off + 8, 0)
                if !rt_large_cache_put(lp, ls) {
                    let _ = os_unmap(lp, ls)
                }
            }
            li += 1
        }
        __mem.store_i64(tc, TC_LARGE_BYTES_OFF, 0)
    }
    rt_alloc_lock(__mem.addr_of(g_tcache_lock))
    __mem.store_i64(tc, 4088, g_tcache_free)
    g_tcache_free = tc
    rt_alloc_unlock(__mem.addr_of(g_tcache_lock))
}

fn rt_tcache_refill(tc: i64, cls: i64) -> i64 {
    let meta = rt_alloc_ensure_meta()
    let desc = meta + (cls << 6)
    let want = rt_tcache_batch(cls)
    rt_alloc_lock(desc)

    var ret_ptr: i64 = 0
    var local_head: i64 = 0
    var local_cnt: i64 = 0
    var got: i64 = 0

    // 1. Pop up to `want` blocks from the global per-class free list
    var ghead = __mem.load_i64(desc, 8)
    while ghead != 0 && got < want {
        let nxt = __mem.load_i64(ghead, 0)
        if ret_ptr == 0 {
            ret_ptr = ghead
        } else {
            __mem.store_i64(ghead, 0, local_head)
            local_head = ghead
            local_cnt += 1
        }
        ghead = nxt
        got += 1
    }
    __mem.store_i64(desc, 8, ghead)

    // 2. Bump remaining blocks from active 256 KiB slab in one lock acquisition
    if got < want {
        let stride = rt_class_size(cls) + ALLOC_HDR_SIZE
        var cur: i64 = __mem.load_i64(desc, 16)
        var end: i64 = __mem.load_i64(desc, 24)
        while got < want {
            if cur == 0 || cur + stride > end {
                if ret_ptr != 0 { break }
                let slab = os_map(ALLOC_SLAB_BYTES)
                if slab == 0 {
                    rt_alloc_unlock(desc)
                    grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("failed to map allocator slab"))
                }
                cur = slab
                end = slab + ALLOC_SLAB_BYTES
                __mem.store_i64(desc, 24, end)
                __mem.store_i64(desc, 32, __mem.load_i64(desc, 32) + 1)
            }
            let p = cur + ALLOC_HDR_SIZE
            cur += stride
            if ret_ptr == 0 {
                ret_ptr = p
            } else {
                __mem.store_i64(p, -16, ALLOC_MAGIC_FREE)
                __mem.store_i64(p, -8, cls)
                __mem.store_i64(p, 0, local_head)
                local_head = p
                local_cnt += 1
            }
            got += 1
        }
        __mem.store_i64(desc, 16, cur)
    }

    rt_alloc_unlock(desc)
    if local_cnt > 0 {
        let cell = tc + (cls << 4)
        __mem.store_i64(cell, 0, local_head)
        __mem.store_i64(cell, 8, local_cnt)
    }
    __mem.store_i64(ret_ptr, -16, ALLOC_MAGIC_SLAB)
    __mem.store_i64(ret_ptr, -8, cls)
    ret_ptr
}

fn rt_tcache_spill(tc: i64, cls: i64) {
    let cell = tc + (cls << 4)
    let cnt = __mem.load_i64(cell, 8)
    let spill_n = cnt >> 1
    if spill_n <= 0 { return }
    let head = __mem.load_i64(cell, 0)
    var tail = head
    var i: i64 = 1
    while i < spill_n && tail != 0 {
        tail = __mem.load_i64(tail, 0)
        i += 1
    }
    if tail == 0 { return }
    let keep = __mem.load_i64(tail, 0)
    __mem.store_i64(cell, 0, keep)
    __mem.store_i64(cell, 8, cnt - spill_n)

    let meta = rt_alloc_ensure_meta()
    let desc = meta + (cls << 6)
    rt_alloc_lock(desc)
    let ghead = __mem.load_i64(desc, 8)
    __mem.store_i64(tail, 0, ghead)
    __mem.store_i64(desc, 8, head)
    rt_alloc_unlock(desc)
}

/// The epoch counter for the length of a string at `ptr`; `big` is for lengths from `STR_BIG_LEN`.
@inline
fn rt_str_epoch_at(meta: i64, ptr: i64, big: bool) -> i64 {
    // Multiplying spreads blocks at a fixed distance. A 47-bit address keeps the product below 2^63.
    let h = (((ptr >> 4) & 0x7FFFFFFFFFF) * 0x9E379) >> 20
    if big { return meta + META_STR_BIG_OFF + ((h & 511) << 3) }
    meta + META_STR_OFF + ((h & 63) << 6)
}

@inline
fn rt_str_epoch_advance(cell: i64) {
    if (__atomic.load(cell) & 1) != 0 {
        let _ = __atomic.xadd(cell, 1)
    }
}

/// Makes every cached length for `ptr` stop matching, on all threads. Call it before `ptr` can be
/// reused. `big` says whether the block can hold a string of `STR_BIG_LEN` bytes.
@inline
fn rt_str_epoch_retire(ptr: i64, big: bool) {
    // Without metadata no length was ever stored.
    let meta = __atomic.load(__mem.addr_of(g_alloc_meta))
    if meta == 0 { return }
    rt_str_epoch_advance(rt_str_epoch_at(meta, ptr, false))
    if big { rt_str_epoch_advance(rt_str_epoch_at(meta, ptr, true)) }
}

/// Returns an odd epoch to store a length under.
fn rt_str_epoch_arm(cell: i64) -> i64 {
    var e = __atomic.load(cell)
    while (e & 1) == 0 {
        if __atomic.cas(cell, e, e + 1) != 0 { return e + 1 }
        e = __atomic.load(cell)
    }
    e
}

@inline
fn rt_str_cache_invalidate_tc(tc: i64, ptr: i64) {
    if tc != 0 && __mem.load_i64(tc, TC_STR_ACT_OFF) != 0 {
        let base = tc + TC_STR_CACHE_OFF
        if __mem.load_i64(base, 0) == ptr { __mem.store_i64(base, 0, 0) }
        if __mem.load_i64(base, 16) == ptr { __mem.store_i64(base, 16, 0) }
        if __mem.load_i64(base, 32) == ptr { __mem.store_i64(base, 32, 0) }
        if __mem.load_i64(base, 48) == ptr { __mem.store_i64(base, 48, 0) }
    }
}

/// Records the exact NUL-terminated length of a freshly allocated immutable Grace string (> 32 B).
/// Slots 0..1 hold medium strings (33..4095 B); slots 2..3 are dedicated to large strings (>= 4096 B)
/// so short line/token allocations never evict a multi-megabyte buffer.
pub fn rt_str_cache_put(ptr: i64, len: i64) {
    if ptr == 0 || len <= 32 { return }
    let tls = __cpu.thread_ptr()
    var tc = rt_tcache_lookup(tls)
    if tc == 0 && tls != 0 { tc = rt_tcache_register(tls) }
    if tc == 0 { return }
    let base = tc + TC_STR_CACHE_OFF
    let state = __mem.load_i64(tc, TC_STR_IDX_OFF)
    var slot_idx: i64 = 0
    if __mem.load_i64(base, 0) == ptr { slot_idx = 0 }
    else if __mem.load_i64(base, 16) == ptr { slot_idx = 1 }
    else if __mem.load_i64(base, 32) == ptr { slot_idx = 2 }
    else if __mem.load_i64(base, 48) == ptr { slot_idx = 3 }
    else if len >= STR_BIG_LEN {
        let hi = (state >> 1) & 1
        __mem.store_i64(tc, TC_STR_IDX_OFF, (state & 1) | (((hi ^ 1) & 1) << 1))
        slot_idx = 2 + hi
    } else {
        let lo = state & 1
        __mem.store_i64(tc, TC_STR_IDX_OFF, (state & 2) | ((lo ^ 1) & 1))
        slot_idx = lo
    }
    let cell = rt_str_epoch_at(rt_alloc_ensure_meta(), ptr, len >= STR_BIG_LEN)
    let slot = base + (slot_idx << 4)
    __mem.store_i64(slot, 0, ptr)
    __mem.store_i64(slot, 8, len)
    __mem.store_i64(tc + TC_STR_EPOCH_OFF + (slot_idx << 3), 0, rt_str_epoch_arm(cell))
    __mem.store_i64(tc, TC_STR_ACT_OFF, 1)
}

/// Records length of a freshly allocated immutable string whose source may contain NUL bytes.
pub fn rt_str_cache_put_checked(ptr: i64, len: i64) {
    if ptr == 0 || len <= 32 { return }
    let nul = rt_memchr(ptr, 0, len)
    let exact = if nul != 0 { nul - ptr } else { len }
    if exact > 32 { rt_str_cache_put(ptr, exact) }
}

@noinline
pub fn rt_str_len_long(s: i64) -> i64 {
    let tls = __cpu.thread_ptr()
    let tc = rt_tcache_lookup(tls)
    if tc != 0 && __mem.load_i64(tc, TC_STR_ACT_OFF) != 0 {
        let base = tc + TC_STR_CACHE_OFF
        var idx: i64 = -1
        if __mem.load_i64(base, 0) == s { idx = 0 }
        else if __mem.load_i64(base, 16) == s { idx = 1 }
        else if __mem.load_i64(base, 32) == s { idx = 2 }
        else if __mem.load_i64(base, 48) == s { idx = 3 }
        if idx >= 0 && s != 0 {
            let hit = __mem.load_i64(base + (idx << 4), 8)
            let cell = rt_str_epoch_at(__atomic.load(__mem.addr_of(g_alloc_meta)), s, hit >= STR_BIG_LEN)
            // Another thread may have freed the block since: the epoch check comes last.
            if __atomic.load(cell) == __mem.load_i64(tc + TC_STR_EPOCH_OFF + (idx << 3), 0) {
                return hit
            }
            __mem.store_i64(base + (idx << 4), 0, 0)
        }
    }
    rt_cstr_len(s)
}

/// Fast NUL-terminated string length: 32-byte inline SIMD fast path for short strings,
/// O(1) per-thread cache hit for large immutable strings, AVX2 fallback otherwise.
@inline
pub fn rt_str_len(s: i64) -> i64 {
    if s == 0 { return 0 }
    if (s & 4095) <= 4064 {
        let m0 = __mem.load_u8x32(s, 0).eq(u8x32.zero()).bitmask()
        if m0 != 0 { return __cpu.ctz(m0) }
    }
    rt_str_len_long(s)
}

fn rt_alloc_large(bytes: i64, need_zero: bool) -> i64 {
    if bytes > RT_I64_MAX - ALLOC_HDR_SIZE - OS_PAGE_SIZE {
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("allocation size overflow"))
    }
    let raw = bytes + ALLOC_HDR_SIZE
    let tls_l = __cpu.thread_ptr()
    let tc_l = rt_tcache_lookup(tls_l)
    if raw <= ALLOC_MED_MAX_RAW {
        let mp = rt_alloc_med(bytes, need_zero)
        if mp != 0 {
            rt_str_cache_invalidate_tc(tc_l, mp)
            return mp
        }
    }
    let map_size = (raw + OS_PAGE_SIZE - 1) & (~(OS_PAGE_SIZE - 1))
    // 1. Thread-local lock-free large cache (zero locks, zero syscalls, zero TLB shootdowns!)
    if !need_zero || map_size <= 2097152 {
        var hit = rt_tc_large_take(tc_l, map_size)
        if hit == 0 {
            hit = rt_large_cache_take(map_size)
        }
        if hit != 0 {
            __mem.store_i64(hit, 0, ALLOC_MAGIC_MMAP)
            let p = hit + ALLOC_HDR_SIZE
            rt_str_cache_invalidate_tc(tc_l, p)
            if need_zero {
                __mem.memset(p, 0, bytes)
            }
            return p
        }
    }
    let base = os_map(map_size)
    if base == 0 {
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("failed to allocate memory"))
    }
    __mem.store_i64(base, 0, ALLOC_MAGIC_MMAP)
    __mem.store_i64(base, 8, map_size)
    let p = base + ALLOC_HDR_SIZE
    rt_str_cache_invalidate_tc(tc_l, p)
    p
}

/// Allocates a page-backed sparse buffer without transparent huge pages, so
/// touching its header or individual pages never faults a 2 MiB huge page.
pub fn grace_alloc_sparse(bytes: i64) -> i64 {
    if bytes <= 0 { return grace_alloc(1) }
    if bytes > RT_I64_MAX - ALLOC_HDR_SIZE - OS_PAGE_SIZE {
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("allocation size overflow"))
    }
    let raw = bytes + ALLOC_HDR_SIZE
    let map_size = (raw + OS_PAGE_SIZE - 1) & (~(OS_PAGE_SIZE - 1))
    let base = os_map_sparse(map_size)
    if base == 0 {
        grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("failed to allocate memory"))
    }
    __mem.store_i64(base, 0, ALLOC_MAGIC_MMAP)
    __mem.store_i64(base, 8, map_size)
    base + ALLOC_HDR_SIZE
}

/// Allocates at least `bytes` bytes of 16-byte aligned memory. Traps on OOM.
pub fn grace_alloc(bytes: i64) -> i64 {
    var sz: i64 = bytes
    if sz <= 0 { sz = 1 }
    if sz > ALLOC_MAX_SMALL {
        return rt_alloc_large(sz, false)
    }
    let cls = rt_size_to_class(sz)
    let tls = __cpu.thread_ptr()
    var tc = rt_tcache_lookup(tls)
    if tc == 0 && tls != 0 { tc = rt_tcache_register(tls) }
    if tc != 0 {
        let cell = tc + (cls << 4)
        let head = __mem.load_i64(cell, 0)
        if head != 0 {
            __mem.store_i64(cell, 0, __mem.load_i64(head, 0))
            __mem.store_i64(cell, 8, __mem.load_i64(cell, 8) - 1)
            __mem.store_i64(head, -16, ALLOC_MAGIC_SLAB)
            __mem.store_i64(head, -8, cls)
            if cls >= 2 { rt_str_cache_invalidate_tc(tc, head) }
            return head
        }
        let rp = rt_tcache_refill(tc, cls)
        if cls >= 2 { rt_str_cache_invalidate_tc(tc, rp) }
        return rp
    }

    let meta = rt_alloc_ensure_meta()
    let desc = meta + (cls << 6)
    rt_alloc_lock(desc)

    // 1. O(1) pop from per-class intrusive free-list
    let head = __mem.load_i64(desc, 8)
    if head != 0 {
        let nxt = __mem.load_i64(head, 0)
        __mem.store_i64(desc, 8, nxt)
        __mem.store_i64(head, -16, ALLOC_MAGIC_SLAB)
        __mem.store_i64(head, -8, cls)
        rt_alloc_unlock(desc)
        return head
    }

    // 2. O(1) bump from current 256 KiB slab
    let stride = rt_class_size(cls) + ALLOC_HDR_SIZE
    var cur: i64 = __mem.load_i64(desc, 16)
    var end: i64 = __mem.load_i64(desc, 24)
    if cur == 0 || cur + stride > end {
        let slab = os_map(ALLOC_SLAB_BYTES)
        if slab == 0 {
            rt_alloc_unlock(desc)
            grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("failed to map allocator slab"))
        }
        cur = slab
        end = slab + ALLOC_SLAB_BYTES
        __mem.store_i64(desc, 24, end)
        __mem.store_i64(desc, 32, __mem.load_i64(desc, 32) + 1)
    }
    __mem.store_i64(desc, 16, cur + stride)
    __mem.store_i64(cur, 0, ALLOC_MAGIC_SLAB)
    __mem.store_i64(cur, 8, cls)
    rt_alloc_unlock(desc)
    cur + ALLOC_HDR_SIZE
}

/// Allocates zero-initialized memory for `count * size` bytes.
/// Large allocations (`> 16 KiB`) use demand-zeroed pages directly.
pub fn grace_calloc(count: i64, size: i64) -> i64 {
    if count <= 0 || size <= 0 {
        let p = grace_alloc(1)
        __mem.store_u8(p, 0, 0)
        return p
    }
    let total = rt_size_mul(count, size)
    if total > ALLOC_MAX_SMALL {
        // os_map always returns zero-initialized storage.
        return rt_alloc_large(total, true)
    }
    let p = grace_alloc(total)
    __mem.memset(p, 0, total)
    p
}

/// Whether `ptr` was returned by `grace_alloc` and is still in use.
pub fn rt_is_alloc(ptr: i64) -> bool {
    let magic = if ptr == 0 { 0 } else { __mem.load_i64(ptr, -16) }
    magic == ALLOC_MAGIC_SLAB || magic == ALLOC_MAGIC_MED || magic == ALLOC_MAGIC_MMAP
}

/// Releases a block previously returned by `grace_alloc`, `grace_calloc`, or `grace_realloc`.
pub fn grace_free(ptr: i64) {
    if ptr == 0 { return }
    let magic = __mem.load_i64(ptr, -16)
    let tag = __mem.load_i64(ptr, -8)
    if magic == ALLOC_MAGIC_SLAB && tag >= 0 && tag < ALLOC_NUM_CLASSES {
        let tls = __cpu.thread_ptr()
        let tc = rt_tcache_lookup(tls)
        if tc != 0 {
            if tag >= 2 {
                rt_str_epoch_retire(ptr, rt_class_size(tag) > STR_BIG_LEN)
                rt_str_cache_invalidate_tc(tc, ptr)
            }
            __mem.store_i64(ptr, -16, ALLOC_MAGIC_FREE)
            let cell = tc + (tag << 4)
            let head = __mem.load_i64(cell, 0)
            let cnt = __mem.load_i64(cell, 8) + 1
            __mem.store_i64(ptr, 0, head)
            __mem.store_i64(cell, 0, ptr)
            __mem.store_i64(cell, 8, cnt)
            if cnt >= rt_tcache_max(tag) {
                rt_tcache_spill(tc, tag)
            }
            return
        }
        if tag >= 2 { rt_str_epoch_retire(ptr, rt_class_size(tag) > STR_BIG_LEN) }
        let meta = rt_alloc_ensure_meta()
        let desc = meta + (tag << 6)
        rt_alloc_lock(desc)
        __mem.store_i64(ptr, -16, ALLOC_MAGIC_FREE)
        let head = __mem.load_i64(desc, 8)
        __mem.store_i64(ptr, 0, head)
        __mem.store_i64(desc, 8, ptr)
        rt_alloc_unlock(desc)
        return
    }
    if magic == ALLOC_MAGIC_MED && tag >= 0 && tag < ALLOC_MED_CLASSES {
        let tls = __cpu.thread_ptr()
        let tc = rt_tcache_lookup(tls)
        rt_str_epoch_retire(ptr, true)
        if tc != 0 {
            rt_str_cache_invalidate_tc(tc, ptr)
            __mem.store_i64(ptr, -16, ALLOC_MAGIC_FREE)
            let cell = tc + TC_MED_TBL_OFF + (tag << 4)
            let head = __mem.load_i64(cell, 0)
            let cnt = __mem.load_i64(cell, 8) + 1
            __mem.store_i64(ptr, 0, head)
            __mem.store_i64(cell, 0, ptr)
            __mem.store_i64(cell, 8, cnt)
            if cnt >= rt_med_tc_max(tag) {
                rt_med_spill_half(tc, tag)
            }
            return
        }
        let meta = rt_alloc_ensure_meta()
        let desc = meta + META_MED_OFF + (tag << 6)
        rt_alloc_lock(desc)
        __mem.store_i64(ptr, -16, ALLOC_MAGIC_FREE)
        let ghead = __mem.load_i64(desc, 8)
        __mem.store_i64(ptr, 0, ghead)
        __mem.store_i64(desc, 8, ptr)
        rt_alloc_unlock(desc)
        return
    }
    if magic == ALLOC_MAGIC_MMAP && tag >= OS_PAGE_SIZE {
        rt_str_epoch_retire(ptr, true)
        __mem.store_i64(ptr, -16, ALLOC_MAGIC_FREE)
        let base = ptr - ALLOC_HDR_SIZE
        let tls = __cpu.thread_ptr()
        var tc = rt_tcache_lookup(tls)
        if tc != 0 { rt_str_cache_invalidate_tc(tc, ptr) }
        if tc == 0 && tls != 0 { tc = rt_tcache_register(tls) }
        if !rt_tc_large_put(tc, base, tag) && !rt_large_cache_put(base, tag) {
            let _ = os_unmap(base, tag)
        }
        return
    }
    grace_trap(__mem.ptr_of("alloc"), __mem.ptr_of("invalid pointer or double free in grace_free"))
}

/// A new block with the `n` bytes at `p`, or 0 when there is nothing to copy
pub fn rt_clone_mem(p: i64, n: i64) -> i64 {
    if p == 0 || n <= 0 { return 0 }
    let out = grace_alloc(n)
    __mem.memcpy(out, p, n)
    out
}

/// Resizes an existing allocation to `new_bytes`, preserving `min(old_cap, new_bytes)` bytes.
/// Uses O(1) in-place retention for same-class resizes and `os_remap` for large blocks.
pub fn grace_realloc(ptr: i64, new_bytes: i64) -> i64 {
    if ptr == 0 {
        return grace_alloc(new_bytes)
    }
    rt_str_epoch_retire(ptr, true)
    if new_bytes <= 0 {
        grace_free(ptr)
        return 0
    }
    let tc_r = rt_tcache_lookup(__cpu.thread_ptr())
    rt_str_cache_invalidate_tc(tc_r, ptr)
    let magic = __mem.load_i64(ptr, -16)
    let tag = __mem.load_i64(ptr, -8)
    var old_cap: i64 = 0

    if magic == ALLOC_MAGIC_SLAB && tag >= 0 && tag < ALLOC_NUM_CLASSES {
        old_cap = rt_class_size(tag)
        if new_bytes <= old_cap {
            if tag == 0 || new_bytes > rt_class_size(tag - 1) {
                return ptr
            }
        }
    } else if magic == ALLOC_MAGIC_MED && tag >= 0 && tag < ALLOC_MED_CLASSES {
        old_cap = rt_med_class_size(tag) - ALLOC_HDR_SIZE
        if new_bytes <= old_cap && new_bytes > ALLOC_MAX_SMALL && new_bytes >= (old_cap >> 1) {
            return ptr
        }
    } else if magic == ALLOC_MAGIC_MMAP && tag >= OS_PAGE_SIZE {
        old_cap = tag - ALLOC_HDR_SIZE
        if new_bytes <= old_cap && new_bytes > ALLOC_MAX_SMALL && new_bytes >= (old_cap >> 1) {
            return ptr
        }
        if new_bytes > ALLOC_MAX_SMALL {
            if new_bytes > RT_I64_MAX - ALLOC_HDR_SIZE - OS_PAGE_SIZE {
                grace_trap(__mem.ptr_of("oom"), __mem.ptr_of("realloc size overflow"))
            }
            let new_raw = new_bytes + ALLOC_HDR_SIZE
            let new_map_size = (new_raw + OS_PAGE_SIZE - 1) & (~(OS_PAGE_SIZE - 1))
            if new_map_size == tag {
                return ptr
            }
            let remapped = os_remap(ptr - ALLOC_HDR_SIZE, tag, new_map_size)
            if remapped != 0 {
                __mem.store_i64(remapped, 0, ALLOC_MAGIC_MMAP)
                __mem.store_i64(remapped, 8, new_map_size)
                return remapped + ALLOC_HDR_SIZE
            }
        }
    } else {
        grace_trap(__mem.ptr_of("alloc"), __mem.ptr_of("invalid pointer in grace_realloc"))
    }

    let np = grace_alloc(new_bytes)
    var copy_len: i64 = old_cap
    if new_bytes < copy_len { copy_len = new_bytes }
    if copy_len > 0 {
        __mem.memcpy(np, ptr, copy_len)
    }
    grace_free(ptr)
    np
}

// ===========================================================================
// 4. Chained-slab bump arenas
// ===========================================================================
//
//   GraceArenaSlab (24B): [0]=next, [8]=buf, [16]=cap
//   GraceArena (56B): [0]=parent, [8]=slabs, [16]=saved_cur, [24]=saved_end,
//                     [32]=next_slab_cap, [40]=own_cur, [48]=own_end

const ARENA_SLAB_SZ:      i64 = 24
const ARENA_HDR_SZ:       i64 = 56
const ARENA_INIT_CAP:     i64 = 4096
const ARENA_MAX_SLAB_CAP: i64 = 4194304 // 4 MiB

/// Allocates a fresh chained-slab bump arena.
pub fn grace_arena_new() -> i64 {
    let a = grace_calloc(1, ARENA_HDR_SZ)
    __mem.store_i64(a, 32, ARENA_INIT_CAP)
    a
}

/// Allocates a fresh chained-slab bump arena with an initial slab capacity hint.
pub fn grace_arena_with_capacity(cap: i64) -> i64 {
    let a = grace_calloc(1, ARENA_HDR_SZ)
    var init_cap = cap
    if init_cap < 256 { init_cap = 256 }
    if init_cap > ARENA_MAX_SLAB_CAP { init_cap = ARENA_MAX_SLAB_CAP }
    __mem.store_i64(a, 32, init_cap)
    a
}

/// Resets an explicit arena handle in O(1), keeping its first slab warm for reuse
/// and releasing any secondary chained slabs back to the slab recycler.
pub fn grace_arena_reset(a: i64) {
    if a == 0 { return }
    let head = __mem.load_i64(a, 8)
    if head == 0 {
        __mem.store_i64(a, 40, 0)
        __mem.store_i64(a, 48, 0)
        return
    }
    var s: i64 = __mem.load_i64(head, 0)
    while s != 0 {
        let nxt = __mem.load_i64(s, 0)
        let buf = __mem.load_i64(s, 8)
        let cap = __mem.load_i64(s, 16)
        if buf != 0 { rt_arena_put_slab(buf, cap) }
        grace_free(s)
        s = nxt
    }
    __mem.store_i64(head, 0, 0)
    let hbuf = __mem.load_i64(head, 8)
    let hcap = __mem.load_i64(head, 16)
    __mem.store_i64(a, 40, hbuf)
    __mem.store_i64(a, 48, hbuf + hcap)
}

/// Returns total bytes currently allocated across slabs of arena `a`.
pub fn grace_arena_bytes_used(a: i64) -> i64 {
    if a == 0 { return 0 }
    let head = __mem.load_i64(a, 8)
    if head == 0 { return 0 }
    let hbuf = __mem.load_i64(head, 8)
    let cur = __mem.load_i64(a, 40)
    var total: i64 = if cur >= hbuf { cur - hbuf } else { 0 }
    var s: i64 = __mem.load_i64(head, 0)
    while s != 0 {
        total += __mem.load_i64(s, 16)
        s = __mem.load_i64(s, 0)
    }
    total
}

// Tiny lock-protected recycling cache for large arena slabs (32 KiB .. 4 MiB)
// so scoped bump arenas (`arena { ... }`) avoid repeated mmap/munmap page faults.
static mut g_arena_rec_lock: i64 = 0
static mut g_arena_rec_p0: i64   = 0
static mut g_arena_rec_c0: i64   = 0
static mut g_arena_rec_p1: i64   = 0
static mut g_arena_rec_c1: i64   = 0
static mut g_arena_rec_p2: i64   = 0
static mut g_arena_rec_c2: i64   = 0
static mut g_arena_rec_p3: i64   = 0
static mut g_arena_rec_c3: i64   = 0

fn rt_arena_take_slab(cap: i64) -> i64 {
    if cap <= ALLOC_MAX_SMALL || cap > ARENA_MAX_SLAB_CAP { return 0 }
    if __atomic.xchg(__mem.addr_of(g_arena_rec_lock), 1) != 0 { return 0 }
    var hit: i64 = 0
    if g_arena_rec_p0 != 0 && g_arena_rec_c0 == cap {
        hit = g_arena_rec_p0; g_arena_rec_p0 = 0; g_arena_rec_c0 = 0
    } else if g_arena_rec_p1 != 0 && g_arena_rec_c1 == cap {
        hit = g_arena_rec_p1; g_arena_rec_p1 = 0; g_arena_rec_c1 = 0
    } else if g_arena_rec_p2 != 0 && g_arena_rec_c2 == cap {
        hit = g_arena_rec_p2; g_arena_rec_p2 = 0; g_arena_rec_c2 = 0
    } else if g_arena_rec_p3 != 0 && g_arena_rec_c3 == cap {
        hit = g_arena_rec_p3; g_arena_rec_p3 = 0; g_arena_rec_c3 = 0
    }
    __atomic.store(__mem.addr_of(g_arena_rec_lock), 0)
    hit
}

fn rt_arena_put_slab(buf: i64, cap: i64) {
    if buf == 0 { return }
    if cap > ALLOC_MAX_SMALL && cap <= ARENA_MAX_SLAB_CAP &&
        __atomic.xchg(__mem.addr_of(g_arena_rec_lock), 1) == 0
    {
        var evict: i64 = 0
        if g_arena_rec_p0 == 0 {
            g_arena_rec_p0 = buf; g_arena_rec_c0 = cap
        } else if g_arena_rec_p1 == 0 {
            g_arena_rec_p1 = buf; g_arena_rec_c1 = cap
        } else if g_arena_rec_p2 == 0 {
            g_arena_rec_p2 = buf; g_arena_rec_c2 = cap
        } else if g_arena_rec_p3 == 0 {
            g_arena_rec_p3 = buf; g_arena_rec_c3 = cap
        } else {
            evict = g_arena_rec_p3
            g_arena_rec_p3 = buf; g_arena_rec_c3 = cap
        }
        __atomic.store(__mem.addr_of(g_arena_rec_lock), 0)
        if evict != 0 { grace_free(evict) }
        return
    }
    grace_free(buf)
}

fn rt_arena_add_slab(tls: i64, a: i64, min_bytes: i64) {
    var cap: i64 = __mem.load_i64(a, 32)
    if cap < min_bytes { cap = min_bytes }
    let s = grace_alloc(ARENA_SLAB_SZ)
    var buf = rt_arena_take_slab(cap)
    if buf == 0 { buf = grace_alloc(cap) }
    __mem.store_i64(s, 0, __mem.load_i64(a, 8))
    __mem.store_i64(s, 8, buf)
    __mem.store_i64(s, 16, cap)
    __mem.store_i64(a, 8, s)
    if a == __mem.load_i64(tls, RT_ARENA_TOP) {
        __mem.store_i64(tls, RT_ARENA_CUR, buf)
        __mem.store_i64(tls, RT_ARENA_END, buf + cap)
    } else {
        __mem.store_i64(a, 40, buf)
        __mem.store_i64(a, 48, buf + cap)
    }
    let next_cap = __mem.load_i64(a, 32)
    if next_cap < ARENA_MAX_SLAB_CAP {
        __mem.store_i64(a, 32, next_cap * 2)
    }
}

/// Pushes a scope on the calling thread's arena stack.
pub fn grace_arena_push() {
    let tls = __cpu.thread_ptr()
    let a = grace_arena_new()
    __mem.store_i64(a, 0, __mem.load_i64(tls, RT_ARENA_TOP))
    __mem.store_i64(a, 16, __mem.load_i64(tls, RT_ARENA_CUR))
    __mem.store_i64(a, 24, __mem.load_i64(tls, RT_ARENA_END))
    __mem.store_i64(tls, RT_ARENA_TOP, a)
    __mem.store_i64(tls, RT_ARENA_CUR, 0)
    __mem.store_i64(tls, RT_ARENA_END, 0)
}

/// Frees an arena and every slab linked to it.
pub fn grace_arena_free(a: i64) {
    if a == 0 { return }
    var s: i64 = __mem.load_i64(a, 8)
    while s != 0 {
        let nxt = __mem.load_i64(s, 0)
        let buf = __mem.load_i64(s, 8)
        let cap = __mem.load_i64(s, 16)
        if buf != 0 { rt_arena_put_slab(buf, cap) }
        grace_free(s)
        s = nxt
    }
    grace_free(a)
}

/// Pops the active scope arena, restoring the enclosing arena's cursors and freeing all slabs.
pub fn grace_arena_pop() {
    let tls = __cpu.thread_ptr()
    let a = __mem.load_i64(tls, RT_ARENA_TOP)
    if a == 0 { return }
    __mem.store_i64(tls, RT_ARENA_TOP, __mem.load_i64(a, 0))
    __mem.store_i64(tls, RT_ARENA_CUR, __mem.load_i64(a, 16))
    __mem.store_i64(tls, RT_ARENA_END, __mem.load_i64(a, 24))
    grace_arena_free(a)
}

fn rt_arena_alloc(tls: i64, a: i64, bytes: i64) -> i64 {
    var sz: i64 = bytes
    if sz <= 0 { sz = 8 }
    let aligned = rt_size_add(sz, 7) & (~7)
    if a == 0 { return grace_alloc(aligned) }
    if a == __mem.load_i64(tls, RT_ARENA_TOP) {
        var cur = __mem.load_i64(tls, RT_ARENA_CUR)
        if aligned > __mem.load_i64(tls, RT_ARENA_END) - cur {
            rt_arena_add_slab(tls, a, aligned)
            cur = __mem.load_i64(tls, RT_ARENA_CUR)
        }
        __mem.store_i64(tls, RT_ARENA_CUR, cur + aligned)
        return cur
    }
    // Standalone Arena.alloc must not change the compiler's scoped bump cursor.
    var cur = __mem.load_i64(a, 40)
    if aligned > __mem.load_i64(a, 48) - cur {
        rt_arena_add_slab(tls, a, aligned)
        cur = __mem.load_i64(a, 40)
    }
    __mem.store_i64(a, 40, cur + aligned)
    cur
}

/// Allocates an 8-byte aligned block in arena `a`.
pub fn grace_arena_alloc(a: i64, bytes: i64) -> i64 {
    rt_arena_alloc(__cpu.thread_ptr(), a, bytes)
}

/// Frees a struct of `bytes` bytes that `grace_alloc_struct_slow` or its inline version just made. Inside an arena
/// only the last one can be taken back.
pub fn grace_free_struct(p: i64, bytes: i64) {
    let tls = __cpu.thread_ptr()
    if __mem.load_i64(tls, RT_ARENA_TOP) == 0 { grace_free(p); return }
    if __mem.load_i64(tls, RT_ARENA_CUR) == p + bytes { __mem.store_i64(tls, RT_ARENA_CUR, p) }
}

/// Slow path for the compiler's inline bump pointer allocation.
pub fn grace_alloc_struct_slow(bytes: i64) -> i64 {
    let tls = __cpu.thread_ptr()
    rt_arena_alloc(tls, __mem.load_i64(tls, RT_ARENA_TOP), bytes)
}
