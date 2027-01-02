// Cross-thread string length cache: a length recorded on one thread must not
// be returned after another thread frees or reallocates that block and the
// address is allocated again.
use __mem
use std.rt_alloc.{grace_alloc, grace_free, grace_realloc, rt_str_cache_put, rt_str_len}
use std.str
use std.sync.{AtomicI64, Barrier}
use std.thread
use std.verify
use std.verify.{ModelResult, NextStates}

fn write_cstr(p: i64, n: i64, byte: i64) {
    var i: i64 = 0
    while i < n {
        __mem.store_u8(p, i, byte)
        i += 1
    }
    __mem.store_u8(p, n, 0)
}

// Model of one address P and the epoch it shares with other addresses, for two threads.
//   lane 0: epoch, plus 128 once a read returned the length from before the reuse
//   lane 1: block P: 0 first string, 1 being freed, 2 free, 3 holds the second string
//   lanes 2 and 4: each thread's cached length (0 none, 1 first string, 2 second string)
//   lanes 3 and 5: the epoch that length was stored under
//   lanes 6 and 7: each thread's unfinished step: kind * 16 + the epoch it loaded
const READ:       i64 = 1
const PUT_ARM:    i64 = 2
const PUT_STORE:  i64 = 3
const FREE:       i64 = 4
const OTHER_FREE: i64 = 5

// Rules for the protocol, and for three weaker ones the model must reject.
const AS_BUILT:         i64 = 0
const LOCAL_ONLY:       i64 = 1 // a free clears only its own thread's slot
const NEVER_ARMED:      i64 = 2 // storing a length leaves an even epoch even
const CHECKED_TOO_SOON: i64 = 3 // the epoch is compared before the read, not when it returns

fn cache_lane(aid: i64) -> i64 { 2 + aid * 2 }
fn local_lane(aid: i64) -> i64 { 3 + aid * 2 }
fn step_lane(aid: i64) -> i64 { 6 + aid }

fn scan_len(block: i64) -> i64 {
    if block == 3 { 2 } else { 1 }
}

fn finish_read(s: i64, aid: i64, len: i64) -> i64 {
    var ns = verify.set_lane8(s, step_lane(aid), 0)
    if verify.unpack8(s, 1) == 3 && len == 1 {
        ns = verify.set_lane8(ns, 0, verify.unpack8(s, 0) | 128)
    }
    ns
}

fn step(s: i64, aid: i64, rule: i64, mut out: NextStates) {
    let epoch = verify.unpack8(s, 0)
    if epoch >= 128 { return }
    let block = verify.unpack8(s, 1)
    let cache = verify.unpack8(s, cache_lane(aid))
    let local = verify.unpack8(s, local_lane(aid))
    let kind = verify.unpack8(s, step_lane(aid)) >> 4
    let seen = verify.unpack8(s, step_lane(aid)) & 15
    let other = verify.unpack8(s, step_lane(1 - aid)) >> 4
    let idle = verify.set_lane8(s, step_lane(aid), 0)
    let odd = (epoch & 1) == 1
    if kind == 0 {
        out.add("read_begin", verify.set_lane8(s, step_lane(aid), (READ << 4) | (if local == epoch { 1 } else { 0 })))
        if block == 0 || block == 3 {
            let next = if odd || rule == NEVER_ARMED { PUT_STORE } else { PUT_ARM }
            out.add("put_load", verify.set_lane8(s, step_lane(aid), (next << 4) | epoch))
        }
        // A thread frees a string only when no other thread is storing its length.
        if block == 0 && other != PUT_ARM && other != PUT_STORE {
            let cleared = verify.set_lane8(verify.set_lane8(s, 1, 1), cache_lane(aid), 0)
            if odd && rule != LOCAL_ONLY {
                out.add("free_load_odd", verify.set_lane8(cleared, step_lane(aid), (FREE << 4) | epoch))
            } else {
                out.add("free_skip", verify.set_lane8(cleared, 1, 2))
            }
        }
        if block == 2 { out.add("reuse", verify.set_lane8(s, 1, 3)) }
        // Other addresses that share the epoch; the limit keeps the model finite.
        if epoch < 8 {
            if odd {
                out.add("other_free_load", verify.set_lane8(s, step_lane(aid), (OTHER_FREE << 4) | epoch))
            } else if rule != NEVER_ARMED {
                out.add("other_put", verify.set_lane8(s, 0, epoch + 1))
            }
        }
    } else if kind == READ {
        let valid = if rule == CHECKED_TOO_SOON { seen == 1 } else { local == epoch }
        out.add("read_return", finish_read(s, aid, if cache != 0 && valid { cache } else { scan_len(block) }))
    } else if kind == PUT_ARM {
        if epoch == seen {
            let armed = verify.set_lane8(s, 0, epoch + 1)
            out.add("put_arm", verify.set_lane8(armed, step_lane(aid), (PUT_STORE << 4) | (epoch + 1)))
        } else {
            out.add("put_retry", idle)
        }
    } else if kind == PUT_STORE {
        let stored = verify.set_lane8(idle, cache_lane(aid), scan_len(block))
        out.add("put_store", verify.set_lane8(stored, local_lane(aid), seen))
    } else if kind == FREE {
        out.add("free_advance", verify.set_lane8(verify.set_lane8(idle, 0, epoch + 1), 1, 2))
    } else {
        out.add("other_free_advance", verify.set_lane8(idle, 0, epoch + 1))
    }
}

fn as_built(s: i64, aid: i64, mut out: NextStates) { step(s, aid, AS_BUILT, mut out) }
fn local_only(s: i64, aid: i64, mut out: NextStates) { step(s, aid, LOCAL_ONLY, mut out) }
fn never_armed(s: i64, aid: i64, mut out: NextStates) { step(s, aid, NEVER_ARMED, mut out) }
fn checked_too_soon(s: i64, aid: i64, mut out: NextStates) { step(s, aid, CHECKED_TOO_SOON, mut out) }

fn stale_inv(s: i64) -> str {
    if verify.unpack8(s, 0) >= 128 { return "stale_pre_free_length" }
    ""
}

fn expect_violation(name: str, res: ModelResult) {
    assert !res.ok, res.format_report(name)
    assert str.eq(res.violated_invariant, "stale_pre_free_length"), res.format_report(name)
    assert !res.truncated, res.format_report(name)
}

// Reached only when a thread still holds the first string's length after the reuse, under an old
// epoch: the case the check at the return exists for.
fn old_slot_reached(s: i64) -> str {
    let epoch = verify.unpack8(s, 0)
    if epoch >= 128 || verify.unpack8(s, 1) != 3 { return "" }
    if verify.unpack8(s, cache_lane(1)) != 1 { return "" }
    if verify.unpack8(s, step_lane(1)) >> 4 != READ { return "" }
    "old_slot_reached"
}

fn alloc_filled(bytes: i64, n: i64, byte: i64) -> i64 {
    // The first medium request is satisfied by a page mapping. A second request
    // is a medium block, and freeing that block makes the next request reuse it.
    if bytes > 16384 && bytes <= 1048560 {
        let warm = grace_alloc(bytes)
        let p = grace_alloc(bytes)
        grace_free(warm)
        write_cstr(p, n, byte)
        return p
    }
    let p = grace_alloc(bytes)
    write_cstr(p, n, byte)
    p
}

fn reuse_same(addr: i64, bytes: i64, new_len: i64, byte: i64) -> i64 {
    let again = grace_alloc(bytes)
    assert again == addr
    write_cstr(again, new_len, byte)
    again
}

fn cross_free(bytes: i64, old_len: i64, new_len: i64) {
    let p = alloc_filled(bytes, old_len, 65)
    let slot = AtomicI64.new(p)
    let ready = Barrier.new(2)
    let released = Barrier.new(2)
    let observed = AtomicI64.new(-1)
    var reader = thread.spawn(|| {
        let q = slot.load()
        rt_str_cache_put(q, old_len)
        assert rt_str_len(q) == old_len
        let _ = ready.wait()
        let _ = released.wait()
        observed.store(rt_str_len(q))
        0
    })
    let _ = ready.wait()
    let addr = slot.load()
    grace_free(p)
    let again = reuse_same(addr, bytes, new_len, 66)
    let _ = released.wait()
    let _ = reader.join()
    assert observed.load() == new_len
    grace_free(again)
}

fn cross_realloc(bytes: i64, old_len: i64, new_len: i64, bigger: i64) {
    let p = alloc_filled(bytes, old_len, 67)
    let slot = AtomicI64.new(p)
    let ready = Barrier.new(2)
    let released = Barrier.new(2)
    let observed = AtomicI64.new(-1)
    var reader = thread.spawn(|| {
        let q = slot.load()
        rt_str_cache_put(q, old_len)
        assert rt_str_len(q) == old_len
        let _ = ready.wait()
        let _ = released.wait()
        observed.store(rt_str_len(q))
        0
    })
    let _ = ready.wait()
    let addr = slot.load()
    let moved = grace_realloc(p, bigger)
    assert moved != 0 && moved != addr
    let again = reuse_same(addr, bytes, new_len, 68)
    let _ = released.wait()
    let _ = reader.join()
    assert observed.load() == new_len
    grace_free(again)
    grace_free(moved)
}

fn other_thread_frees(p: i64) {
    let slot = AtomicI64.new(p)
    let go = Barrier.new(2)
    var worker = thread.spawn(|| {
        let _ = go.wait()
        grace_free(slot.load())
        0
    })
    let _ = go.wait()
    let _ = worker.join()
}

test "spec: a reused address never returns the pre-free length" {
    let bound: i64 = 200000
    let built = verify.check_interleaving(0, 2, bound, as_built, stale_inv)
    assert built.ok, built.format_report("as-built")
    assert !built.truncated, built.format_report("as-built")
    let reached = verify.check_interleaving(0, 2, bound, as_built, old_slot_reached)
    assert str.eq(reached.violated_invariant, "old_slot_reached"), reached.format_report("old-slot")
    expect_violation("local-only", verify.check_interleaving(0, 2, bound, local_only, stale_inv))
    expect_violation("never-armed", verify.check_interleaving(0, 2, bound, never_armed, stale_inv))
    expect_violation("checked-too-soon", verify.check_interleaving(0, 2, bound, checked_too_soon, stale_inv))
}

test "single thread still reads a recorded length twice" {
    let p = grace_alloc(64)
    write_cstr(p, 40, 69)
    rt_str_cache_put(p, 40)
    // Bytes 0..31 stay non-NUL, so a cache miss scans to the new terminator.
    __mem.store_u8(p, 35, 0)
    assert rt_str_len(p) == 40
    assert rt_str_len(p) == 40
    grace_free(p)
}

// Counts how often a cached length of `len` survives frees of `bytes`-sized blocks. A scan would
// find the earlier terminator instead. Some frees share the string's epoch, so not all survive.
fn kept_after_frees(len: i64, bytes: i64) -> i64 {
    let p = grace_alloc(len + 1)
    write_cstr(p, len, 69)
    __mem.store_u8(p, 35, 0)
    var held: Vec[i64] = []
    var i: i64 = 0
    while i < 200 { held.push(grace_alloc(bytes)); i += 1 }
    var kept: i64 = 0
    for h in held {
        rt_str_cache_put(p, len)
        grace_free(h)
        if rt_str_len(p) == len { kept += 1 }
    }
    grace_free(p)
    kept
}

// Blocks over 1 MiB are mapped one by one, often side by side at this distance. Counts, over 39
// pairs, how often freeing one keeps the length cached for the next.
fn kept_after_neighbor_free() -> i64 {
    let len: i64 = 1064943
    var held: Vec[i64] = []
    var i: i64 = 0
    while i < 40 { held.push(grace_alloc(len + 1)); i += 1 }
    var kept: i64 = 0
    i = 1
    while i < 40 {
        write_cstr(held[i], 35, 69)
        rt_str_cache_put(held[i], len)
        grace_free(held[i - 1])
        if rt_str_len(held[i]) == len { kept += 1 }
        i += 1
    }
    grace_free(held[39])
    kept
}

test "freeing other blocks keeps most cached lengths" {
    assert kept_after_neighbor_free() >= 36
    assert kept_after_frees(40, 64) > 150
    assert kept_after_frees(5000, 5000) > 150
    // Blocks too small for a long string never drop a long string's length.
    assert kept_after_frees(5000, 64) == 200
}

test "strings of 32 bytes or fewer ignore the cache" {
    let short = grace_alloc(32)
    write_cstr(short, 10, 70)
    assert rt_str_len(short) == 10
    let edge = grace_alloc(32)
    write_cstr(edge, 31, 71)
    assert rt_str_len(edge) == 31
    let big = grace_alloc(64)
    write_cstr(big, 40, 72)
    other_thread_frees(big)
    assert rt_str_len(short) == 10
    assert rt_str_len(edge) == 31
    grace_free(short)
    grace_free(edge)
}

test "cross-thread free and realloc do not leave a stale length" {
    cross_free(48, 40, 47)
    cross_free(4096, 100, 180)
    cross_free(20000, 100, 180)
    cross_free(1048561, 100, 180)
    cross_free(6000, 5000, 5900)
    cross_free(20000, 5000, 9000)
    cross_free(1048561, 5000, 9000)
    cross_realloc(48, 40, 47, 20000)
    cross_realloc(6000, 5000, 5900, 20000)
    cross_realloc(4096, 100, 180, 20000)

    let p = alloc_filled(64, 40, 72)
    let slot = AtomicI64.new(p)
    let ready = Barrier.new(2)
    let released = Barrier.new(2)
    let observed = AtomicI64.new(-1)
    var reader = thread.spawn(|| {
        let q = slot.load()
        rt_str_cache_put(q, 40)
        assert rt_str_len(q) == 40
        let _ = ready.wait()
        let _ = released.wait()
        observed.store(rt_str_len(q))
        0
    })
    let _ = ready.wait()
    let addr = slot.load()
    let same = grace_realloc(p, 60)
    assert same == addr
    write_cstr(same, 55, 73)
    let _ = released.wait()
    let _ = reader.join()
    assert observed.load() == 55
    grace_free(same)
}
