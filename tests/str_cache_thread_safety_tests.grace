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

fn cache_lane(aid: i64) -> i64 { 2 + aid * 2 }
fn local_lane(aid: i64) -> i64 { 3 + aid * 2 }
fn phase_lane(aid: i64) -> i64 { 6 + aid }

fn mark_stale(s: i64, block: i64, ret: i64) -> i64 {
    if block == 2 && ret == 1 { return verify.set_lane8(s, 0, verify.unpack8(s, 0) | 128) }
    s
}

fn scan_len(block: i64) -> i64 {
    if block == 2 { 2 } else { 1 }
}

// Fixed protocol: free or realloc bumps the epoch before the address can carry
// a new length, and a length read does not trust a slot if the epoch moved
// after the read began.
fn fixed_actor(s: i64, aid: i64, mut out: NextStates) {
    let epoch = verify.unpack8(s, 0)
    if epoch >= 128 { return }
    let block = verify.unpack8(s, 1)
    let cache = verify.unpack8(s, cache_lane(aid))
    let local = verify.unpack8(s, local_lane(aid))
    let phase = verify.unpack8(s, phase_lane(aid))
    if phase == 0 {
        if block == 0 {
            var ns = verify.set_lane8(s, cache_lane(aid), 1)
            ns = verify.set_lane8(ns, local_lane(aid), epoch)
            out.add("cache_put", ns)
            var freed = verify.set_lane8(s, 0, epoch + 1)
            freed = verify.set_lane8(freed, 1, 1)
            out.add("free_or_realloc", freed)
        } else if block == 1 {
            out.add("reuse", verify.set_lane8(s, 1, 2))
        } else if block == 2 {
            var ns = verify.set_lane8(s, cache_lane(aid), 2)
            ns = verify.set_lane8(ns, local_lane(aid), epoch)
            out.add("cache_put", ns)
        }
        var seen = epoch
        var loaded = s
        if local != epoch {
            loaded = verify.set_lane8(loaded, cache_lane(aid), 0)
            loaded = verify.set_lane8(loaded, local_lane(aid), epoch)
        }
        loaded = verify.set_lane8(loaded, phase_lane(aid), 1 + seen)
        out.add("len_load", loaded)
    } else {
        let seen = phase - 1
        var ret = scan_len(block)
        var ns = s
        if epoch != seen {
            ns = verify.set_lane8(ns, cache_lane(aid), 0)
            ns = verify.set_lane8(ns, local_lane(aid), epoch)
            ret = scan_len(block)
        } else if cache != 0 {
            ret = cache
        }
        ns = mark_stale(ns, block, ret)
        ns = verify.set_lane8(ns, phase_lane(aid), 0)
        out.add("len_return", ns)
    }
}

// The old protocol: a free clears only the freeing thread's slot.
fn local_only_actor(s: i64, aid: i64, mut out: NextStates) {
    let epoch = verify.unpack8(s, 0)
    if epoch >= 128 { return }
    let block = verify.unpack8(s, 1)
    let cache = verify.unpack8(s, cache_lane(aid))
    let phase = verify.unpack8(s, phase_lane(aid))
    if phase == 0 {
        if block == 0 {
            out.add("cache_put", verify.set_lane8(s, cache_lane(aid), 1))
            var freed = verify.set_lane8(s, cache_lane(aid), 0)
            freed = verify.set_lane8(freed, 1, 1)
            out.add("free_or_realloc", freed)
        } else if block == 1 {
            out.add("reuse", verify.set_lane8(s, 1, 2))
        }
        out.add("len_load", verify.set_lane8(s, phase_lane(aid), 1))
    } else {
        var ret = scan_len(block)
        if cache != 0 { ret = cache }
        var ns = mark_stale(s, block, ret)
        ns = verify.set_lane8(ns, phase_lane(aid), 0)
        out.add("len_return", ns)
    }
}

// Epoch bump without a second check before the return.
fn no_recheck_actor(s: i64, aid: i64, mut out: NextStates) {
    let epoch = verify.unpack8(s, 0)
    if epoch >= 128 { return }
    let block = verify.unpack8(s, 1)
    let cache = verify.unpack8(s, cache_lane(aid))
    let local = verify.unpack8(s, local_lane(aid))
    let phase = verify.unpack8(s, phase_lane(aid))
    if phase == 0 {
        if block == 0 {
            var ns = verify.set_lane8(s, cache_lane(aid), 1)
            ns = verify.set_lane8(ns, local_lane(aid), epoch)
            out.add("cache_put", ns)
            var freed = verify.set_lane8(s, 0, epoch + 1)
            freed = verify.set_lane8(freed, 1, 1)
            out.add("free_or_realloc", freed)
        } else if block == 1 {
            out.add("reuse", verify.set_lane8(s, 1, 2))
        }
        var loaded = s
        if local != epoch {
            loaded = verify.set_lane8(loaded, cache_lane(aid), 0)
            loaded = verify.set_lane8(loaded, local_lane(aid), epoch)
        }
        loaded = verify.set_lane8(loaded, phase_lane(aid), 1 + epoch)
        out.add("len_load", loaded)
    } else {
        var ret = scan_len(block)
        if cache != 0 { ret = cache }
        var ns = mark_stale(s, block, ret)
        ns = verify.set_lane8(ns, phase_lane(aid), 0)
        out.add("len_return", ns)
    }
}

fn stale_inv(s: i64) -> str {
    if verify.unpack8(s, 0) >= 128 { return "stale_pre_free_length" }
    ""
}

fn expect_violation(name: str, res: ModelResult) {
    assert !res.ok, res.format_report(name)
    assert str.eq(res.violated_invariant, "stale_pre_free_length"), res.format_report(name)
    assert !res.truncated, res.format_report(name)
}

// Reached only after fixed_actor frees, reuses, and finishes a length read that
// dropped the reader's slot. An actor that emits no transitions never gets here.
fn fresh_read_reached(s: i64) -> str {
    let epoch = verify.unpack8(s, 0)
    if epoch == 0 || epoch >= 128 { return "" }
    if verify.unpack8(s, 1) != 2 { return "" }
    if verify.unpack8(s, phase_lane(1)) != 0 { return "" }
    if verify.unpack8(s, cache_lane(1)) != 0 { return "" }
    if verify.unpack8(s, local_lane(1)) != epoch { return "" }
    "fresh_read_reached"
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
    let bound: i64 = 50000
    let fixed = verify.check_interleaving(0, 2, bound, fixed_actor, stale_inv)
    assert fixed.ok, fixed.format_report("fixed")
    assert !fixed.truncated, fixed.format_report("fixed")
    let reached = verify.check_interleaving(0, 2, bound, fixed_actor, fresh_read_reached)
    assert !reached.ok, reached.format_report("fresh-read")
    assert str.eq(reached.violated_invariant, "fresh_read_reached"), reached.format_report("fresh-read")
    assert !reached.truncated, reached.format_report("fresh-read")
    let trace = reached.format_trace()
    assert str.contains(trace, "reuse"), reached.format_report("fresh-read")
    assert str.contains(trace, "len_return"), reached.format_report("fresh-read")
    expect_violation("local-only", verify.check_interleaving(0, 2, bound, local_only_actor, stale_inv))
    expect_violation("no-recheck", verify.check_interleaving(0, 2, bound, no_recheck_actor, stale_inv))
}

test "single thread still reads a recorded length twice" {
    let p = grace_alloc(64)
    write_cstr(p, 40, 69)
    rt_str_cache_put(p, 40)
    // Bytes 0..31 stay non-NUL, so a cache miss scans to the new terminator.
    __mem.store_u8(p, 35, 0)
    assert rt_str_len(p) == 40
    assert rt_str_len(p) == 40
    let other = grace_alloc(64)
    grace_free(other)
    assert rt_str_len(p) == 35
    grace_free(p)
}

test "strings of 32 bytes or fewer ignore the large-string epoch" {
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
    cross_realloc(48, 40, 47, 20000)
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
