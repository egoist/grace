//! Native threads and a bounded worker pool.
//!
//!     use std.thread
//!     var worker = thread.spawn(|| { 6 * 7 })
//!     assert worker.is_valid()
//!     assert worker.join() == 42
//!
//! A dropped handle waits for its thread. `thread.spawn(...).detach()` does not.
//!
//! Each asynchronous submission takes a snapshot of the callback's captured
//! values. Handles and other references still point to shared data. Keep that
//! data alive until `join()` or `wait()` returns and synchronize mutable access
//! using locks, atomics or channels.

use std.rt_alloc
use std.rt_core
use std.rt_os
use std.sys

/// Returns the calling thread's OS identifier.
pub fn current_id() -> i64 {
    rt_os.os_thread_id()
}

/// Yields the calling thread's time slice to the OS scheduler.
pub fn yield_now() {
    rt_os.os_yield()
}

/// Sleeps for at least `ns` nanoseconds, retrying interruptions.
/// Nonpositive durations return immediately.
pub fn sleep_ns(ns: i64) {
    let _ = rt_os.os_sleep_ns(ns)
}

// The compiler emits {entry, env} for static functions and a payload size
// followed by captured data for closures. Copy only managed callbacks, never
// the hand-built worker entry record in ThreadPool. The first two words of
// each copy are the standard call ABI. Its payload is owned by the job.
fn snapshot_callback(ptr: i64) -> i64 {
    if ptr == 0 || __mem.load_i64(ptr, 8) == 0 { return ptr }
    let n = __mem.closure_size(ptr)
    let dst = rt_alloc.grace_alloc(rt_alloc.rt_size_add(n, 24))
    __mem.store_i64(dst, 0, __mem.load_i64(ptr, 0))
    __mem.store_i64(dst, 8, dst + 24)
    __mem.store_i64(dst, 16, n)
    __mem.memcpy(dst + 24, __mem.load_i64(ptr, 8), n)
    dst
}

fn release_callback(ptr: i64) {
    if ptr != 0 && __mem.load_i64(ptr, 8) != 0 { rt_alloc.grace_free(ptr) }
}

/// A single-owner join handle. Dropping the handle joins a live child.
pub struct Thread {
    raw: i64,
    result: i64,
    callback: i64,
}

/// Starts `body` on a new OS thread. Check `is_valid()` for creation failure.
pub fn spawn(body: fn() -> i64) -> Thread {
    let callback = snapshot_callback(__mem.ptr_of(body))
    let raw = rt_core.grace_thread_spawn(callback)
    if raw == 0 { release_callback(callback) }
    Thread { raw: raw, result: 0, callback: if raw == 0 { 0 } else { callback } }
}

impl Thread {
    /// True if creation succeeded and the thread has yet to be joined.
    pub fn is_valid(self) -> bool {
        self.raw != 0
    }

    /// Waits for completion and releases the stack. Repeated calls return the
    /// cached result. An unsuccessful spawn returns zero.
    pub fn join(mut self) -> i64 {
        if self.raw != 0 {
            self.result = rt_core.grace_thread_join(self.raw)
            release_callback(self.callback)
            self.callback = 0
            self.raw = 0
        }
        self.result
    }

    /// Lets the thread run on by itself: nothing waits for it, and what it used is freed after
    /// it ends. A program that exits stops it. Without this, dropping the handle waits, and so
    /// does `let _ = thread.spawn(...)`.
    pub fn detach(take self) {
        let owned = self.callback != 0 && __mem.load_i64(self.callback, 8) != 0
        rt_core.grace_thread_detach(self.raw, if owned { self.callback } else { 0 })
        self.raw = 0
        self.callback = 0
    }

    fn __drop(mut self) {
        let _ = self.join()
    }
}

/// Scoped thread spawner created by `thread.scope`. Every thread spawned on a
/// `Scope` is guaranteed to be joined before `thread.scope` returns, making it
/// safe to share stack-allocated `Mutex[T]`, `RwLock[T]`, or borrowed data.
pub struct Scope {
    lock: i64,
    handles: Vec[i64],
    callbacks: Vec[i64],
}

impl Scope {
    /// Spawns a scoped thread running `body` that is automatically joined when
    /// the enclosing `thread.scope` exits. Returns `true` if started.
    pub fn spawn(self, body: fn()) -> bool {
        let cb = snapshot_callback(__mem.ptr_of(body))
        let raw = rt_core.grace_thread_spawn(cb)
        if raw == 0 {
            release_callback(cb)
            return false
        }
        var s = __mem.ptr_of(self) as Scope
        let lp = __mem.addr_of(s.lock)
        rt_core.grace_mutex_lock(lp)
        s.handles.push(raw)
        s.callbacks.push(cb)
        rt_core.grace_mutex_unlock(lp)
        true
    }

    fn join_all(mut self) {
        let lp = __mem.addr_of(self.lock)
        while true {
            rt_core.grace_mutex_lock(lp)
            if self.handles.len() == 0 {
                rt_core.grace_mutex_unlock(lp)
                break
            }
            let h = self.handles.pop()
            let cb = self.callbacks.pop()
            rt_core.grace_mutex_unlock(lp)
            let _ = rt_core.grace_thread_join(h)
            release_callback(cb)
        }
    }

    fn __drop(mut self) {
        __rt.vec_free(self.handles)
        __rt.vec_free(self.callbacks)
    }
}

/// Executes `body` with a thread `Scope` and joins all threads spawned on it
/// before returning (including on early exit / throw).
pub fn scope(body: fn(Scope)) {
    var s = Scope {
        lock: 0,
        handles: Vec[i64].with_capacity(8),
        callbacks: Vec[i64].with_capacity(8),
    }
    defer s.join_all()
    body(s)
}

// Count queued and running jobs together. Publish each increment before
// enqueueing so even a job that completes inside send() is accounted for.
fn job_finished(pending: i64) {
    if rt_core.grace_atomic_fetch_sub(pending, 1) == 1 {
        let _ = rt_os.os_futex_wake(pending, 0x7FFFFFFF)
    }
}

// Queued worker job: [0]=callback pointer, [8]=caller capability snapshot (or 0).
fn alloc_pool_job(cb: i64, cap_snap: i64) -> i64 {
    let rec = rt_alloc.grace_alloc(16)
    __mem.store_i64(rec, 0, cb)
    __mem.store_i64(rec, 8, cap_snap)
    rec
}

fn release_pool_job(rec: i64) {
    if rec == 0 { return }
    let cb = __mem.load_i64(rec, 0)
    let cap_snap = __mem.load_i64(rec, 8)
    rt_core.grace_cap_free(cap_snap)
    release_callback(cb)
    rt_alloc.grace_free(rec)
}

fn worker_loop(pool: ThreadPool) -> i64 {
    let queue = pool.queue
    let pending = pool.pending
    while true {
        // Only non-null job records are queued. Zero means closed and drained.
        let rec = rt_core.grace_channel_recv(queue)
        if rec == 0 { break }
        let cb = __mem.load_i64(rec, 0)
        let cap_snap = __mem.load_i64(rec, 8)
        rt_alloc.grace_free(rec)
        let prev_cap = rt_core.grace_cap_swap(cap_snap)
        let _ = __mem.call_closure0(cb)
        let job_cap = rt_core.grace_cap_swap(prev_cap)
        rt_core.grace_cap_free(job_cap)
        release_callback(cb)
        job_finished(pending)
    }
    0
}

/// Fixed workers with a bounded queue. Scope exit drains all accepted jobs
/// and joins the workers. Call `wait` and `shutdown` from outside the pool.
pub struct ThreadPool {
    // Inline GraceClosure { fn, env } shared by the workers. Its lifetime
    // ends with the pool, after __drop has joined every thread.
    entry: i64,
    env: i64,
    queue: i64,
    pending: i64,
    workers: Vec[i64],
}

impl ThreadPool {
    /// Starts a pool with room for 64 queued jobs. Nonpositive `workers`
    /// selects the available CPU count.
    pub fn new(workers: i64) -> ThreadPool {
        ThreadPool.with_capacity(workers, 64)
    }

    /// Starts up to `workers` threads. If none can start, submissions fail
    /// immediately. Use `size()` to check the actual number started.
    pub fn with_capacity(workers: i64, capacity: i64) -> ThreadPool {
        let n = if workers > 0 { workers } else { sys.cpu_count() }
        var pool = ThreadPool {
            entry: __mem.addr_of(worker_loop),
            env: 0,
            queue: rt_core.grace_channel_new(capacity),
            pending: rt_core.grace_atomic_new(0),
            workers: Vec[i64].new(),
        }
        pool.env = __mem.ptr_of(pool)
        let run = __mem.addr_of(pool.entry)
        while pool.workers.len() < n {
            let child = rt_core.grace_thread_spawn(run)
            if child == 0 { break }
            pool.workers.push(child)
        }
        if pool.workers.len() == 0 { rt_core.grace_channel_close(pool.queue) }
        pool
    }

    pub fn size(self) -> i64 {
        self.workers.len()
    }

    fn enqueue(self, job: fn(), block: bool) -> bool {
        let cb = snapshot_callback(__mem.ptr_of(job))
        if cb == 0 { return false }
        let cap_snap = rt_core.grace_cap_snapshot()
        let rec = alloc_pool_job(cb, cap_snap)
        let _ = rt_core.grace_atomic_fetch_add(self.pending, 1)
        let sent = if block {
            rt_core.grace_channel_send(self.queue, rec)
        } else {
            rt_core.grace_channel_try_send(self.queue, rec)
        }
        if sent == 0 {
            release_pool_job(rec)
            job_finished(self.pending)
        }
        sent != 0
    }

    /// Waits for queue space. Returns false after shutdown.
    pub fn submit(self, job: fn()) -> bool {
        self.enqueue(job, true)
    }

    /// Returns false if full or closed. Use this for nested submissions so
    /// workers never all block on a full queue.
    pub fn try_submit(self, job: fn()) -> bool {
        self.enqueue(job, false)
    }

    /// Waits until no queued or running jobs remain. Workers stay available.
    pub fn wait(self) {
        var spin: i64 = 0
        while true {
            let remaining = rt_core.grace_atomic_load(self.pending)
            if remaining == 0 { return }
            if spin < 500 {
                __atomic.pause()
                spin += 1
            } else {
                let _ = rt_os.os_futex_wait(self.pending, remaining)
                spin = 0
            }
        }
    }

    /// Stops accepting jobs, drains the queue and joins every worker.
    /// Calling shutdown again is harmless.
    pub fn shutdown(mut self) {
        rt_core.grace_channel_close(self.queue)
        while self.workers.len() > 0 {
            let _ = rt_core.grace_thread_join(self.workers.pop())
        }
        var rem: i64 = 0
        while rt_core.grace_channel_try_recv(self.queue, __mem.addr_of(rem)) != 0 {
            release_pool_job(rem)
            job_finished(self.pending)
        }
    }

    fn __drop(mut self) {
        self.shutdown()
        rt_core.grace_channel_free(self.queue)
        rt_core.grace_atomic_free(self.pending)
        __rt.vec_free(self.workers)
    }
}
