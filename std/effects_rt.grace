//! Thread-Safe Scoped Algebraic Effect Runtime (`std.effects_rt`).
//!
//! Stores per-thread active handler frame stacks, abort unwinding state, and
//! in-memory filesystem (`MemFs`) override stacks keyed by `__cpu.thread_ptr()`.
//! Uses a single-comparison lock-free fast path for the main thread.

use std.str

/// Marker constant referenced by lowered handler scope wrappers during type checking.
pub const eff_rt_scope_marker: i64 = 0

struct EffThreadState {
    tls: i64,
    abort_target: i64,
    abort_val: i64,
    abort_str: str,
    token_seq: i64,
    memfs_head: i64,
    slots: Vec,
}

static mut g_eff_lock: i64     = 0
static mut g_eff_inited: i64   = 0
static mut g_eff_t0_tls: i64   = 0
static mut g_eff_t0_st: i64    = 0
static mut g_eff_all_tls: Vec  = 0
static mut g_eff_all_st: Vec   = 0

fn eff_lock_acquire() {
    while __atomic.xchg(__mem.addr_of(g_eff_lock), 1) != 0 {
        __atomic.pause()
    }
}

fn eff_lock_release() {
    __atomic.store(__mem.addr_of(g_eff_lock), 0, 3)
}

fn eff_get_state_slow(tls: i64) -> EffThreadState {
    eff_lock_acquire()
    if g_eff_inited == 0 {
        g_eff_all_tls = Vec.with_capacity(16)
        g_eff_all_st = Vec.with_capacity(16)
        g_eff_inited = 1
    }
    let n = g_eff_all_tls.len()
    var i: i64 = 0
    while i < n {
        if g_eff_all_tls[i] == tls {
            let found: i64 = g_eff_all_st[i]
            eff_lock_release()
            return found as EffThreadState
        }
        i += 1
    }
    let st = EffThreadState {
        tls: tls,
        abort_target: 0,
        abort_val: 0,
        abort_str: "",
        token_seq: (n + 1) << 40,
        memfs_head: 0,
        slots: Vec.zeroed(16),
    }
    let st_raw: i64 = st as i64
    g_eff_all_tls.push(tls)
    g_eff_all_st.push(st_raw)
    if g_eff_t0_st == 0 {
        g_eff_t0_tls = tls
        g_eff_t0_st = st_raw
    }
    eff_lock_release()
    st
}

@inline
fn eff_get_state() -> EffThreadState {
    let tls = __cpu.thread_ptr()
    if g_eff_t0_st != 0 && tls == g_eff_t0_tls {
        return g_eff_t0_st as EffThreadState
    }
    eff_get_state_slow(tls)
}

/// Pushes handler frame pointer `frame` for `eff_id` and returns the previous frame pointer.
pub fn eff_rt_push(eff_id: i64, frame: i64) -> i64 {
    let st = eff_get_state()
    var slots = st.slots
    while slots.len() <= eff_id {
        slots.push(0)
    }
    let prev: i64 = slots[eff_id]
    slots[eff_id] = frame
    prev
}

/// Restores previous handler frame pointer `prev` for `eff_id`.
pub fn eff_rt_pop(eff_id: i64, prev: i64) {
    let st = eff_get_state()
    var slots = st.slots
    if eff_id >= 0 && eff_id < slots.len() {
        slots[eff_id] = prev
    }
}

/// Returns the active handler frame pointer for `eff_id`, or `0` if none is installed.
pub fn eff_rt_get(eff_id: i64) -> i64 {
    let st = eff_get_state()
    let slots = st.slots
    if eff_id >= 0 && eff_id < slots.len() {
        return slots[eff_id]
    }
    0
}

/// Allocates a unique per-thread handle-scope token for targeted `abort` unwinding.
pub fn eff_rt_next_token() -> i64 {
    var st = eff_get_state()
    let tok = st.token_seq + 1
    st.token_seq = tok
    tok
}

/// Records an active `abort` targeting handle token `tok` with 64-bit integer payload `val`.
pub fn eff_rt_set_abort(tok: i64, val: i64) {
    var st = eff_get_state()
    st.abort_target = tok
    st.abort_val = val
}

/// Records an active `abort` targeting handle token `tok` with `str` payload `val`.
pub fn eff_rt_set_abort_str(tok: i64, val: str) {
    var st = eff_get_state()
    st.abort_target = tok
    st.abort_val = 0
    st.abort_str = str.slice(val, 0, str.len(val))
}

/// Records an active `abort` targeting handle token `tok` with `bool` payload `val`.
pub fn eff_rt_set_abort_bool(tok: i64, val: bool) {
    eff_rt_set_abort(tok, if val { 1 } else { 0 })
}

/// Records an active `abort` targeting handle token `tok` with `f64` payload `val`.
pub fn eff_rt_set_abort_f64(tok: i64, val: f64) {
    let buf = __mem.stack_alloc(8)
    __mem.store_f64(buf, 0, val)
    eff_rt_set_abort(tok, __mem.load_i64(buf, 0))
}

/// Returns `1` if the current thread is actively unwinding an `abort`, else `0`.
pub fn eff_rt_is_aborting() -> i64 {
    let st = eff_get_state()
    if st.abort_target != 0 { return 1 }
    0
}

/// Returns the target handle token of an active `abort`, or `0` if not aborting.
pub fn eff_rt_abort_target() -> i64 {
    let st = eff_get_state()
    st.abort_target
}

/// Clears active `abort` state and returns the 64-bit payload.
pub fn eff_rt_take_abort_val() -> i64 {
    var st = eff_get_state()
    let v = st.abort_val
    st.abort_target = 0
    st.abort_val = 0
    v
}

/// Clears active `abort` state and returns the `str` payload.
pub fn eff_rt_take_abort_val_str() -> str {
    var st = eff_get_state()
    let s = st.abort_str
    st.abort_target = 0
    st.abort_val = 0
    st.abort_str = ""
    s
}

/// Clears active `abort` state and returns the `bool` payload.
pub fn eff_rt_take_abort_val_bool() -> bool {
    eff_rt_take_abort_val() != 0
}

/// Clears active `abort` state and returns the `f64` payload.
pub fn eff_rt_take_abort_val_f64() -> f64 {
    let bits = eff_rt_take_abort_val()
    let buf = __mem.stack_alloc(8)
    __mem.store_i64(buf, 0, bits)
    __mem.load_f64(buf, 0)
}

/// Pushes an active `MemFs` pointer for the current thread and returns the previous pointer.
pub fn eff_rt_memfs_push(mfs_ptr: i64) -> i64 {
    var st = eff_get_state()
    let prev = st.memfs_head
    st.memfs_head = mfs_ptr
    prev
}

/// Restores the previous `MemFs` pointer for the current thread.
pub fn eff_rt_memfs_pop(prev: i64) {
    var st = eff_get_state()
    st.memfs_head = prev
}

/// Returns the active `MemFs` pointer for the current thread, or `0` if none is active.
pub fn eff_rt_memfs_get() -> i64 {
    let st = eff_get_state()
    st.memfs_head
}

/// Traps cleanly when an effect operation is invoked with no installed handler.
pub fn eff_rt_unhandled(op_name: str) -> ! {
    let _ = op_name
    assert(false, "unhandled algebraic effect operation")
}

/// One-shot delimited continuation (`ctl` / `resume`) runtime bridge.
pub fn eff_rt_ctl_start(eff_id: i64, body: fn() -> i64) -> i64 {
    __rt.ctl_start(eff_id, body as i64)
}

pub fn eff_rt_ctl_perform(eff_id: i64, op_tag: i64, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    __rt.ctl_perform(eff_id, op_tag, a0, a1, a2, a3)
}

pub fn eff_rt_ctl_resume(fr: i64, val: i64) -> i64 {
    __rt.ctl_resume(fr, val)
}

pub fn eff_rt_ctl_finish(fr: i64) {
    __rt.ctl_finish(fr)
}

pub fn eff_rt_ctl_state(fr: i64) -> i64 { __rt.ctl_state(fr) }
pub fn eff_rt_ctl_op(fr: i64) -> i64 { __rt.ctl_op(fr) }
pub fn eff_rt_ctl_arg(fr: i64, idx: i64) -> i64 { __rt.ctl_arg(fr, idx) }
pub fn eff_rt_ctl_val(fr: i64) -> i64 { __rt.ctl_val(fr) }
pub fn eff_rt_ctl_resumed(fr: i64) -> i64 { __rt.ctl_resumed(fr) }
