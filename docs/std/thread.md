# `std.thread`

```grace
use std.thread
```

Native threads and a bounded worker pool.

    use std.thread
    var worker = thread.spawn(|| { 6 * 7 })
    assert worker.is_valid()
    assert worker.join() == 42

A dropped handle waits for its thread. `thread.spawn(...).detach()` does not.

Each asynchronous submission takes a snapshot of the callback's captured
values. Handles and other references still point to shared data. Keep that
data alive until `join()` or `wait()` returns and synchronize mutable access
using locks, atomics or channels.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/thread.grace)

## Types & Structs

### `Thread` · [L56](https://github.com/egoist/grace/blob/master/std/thread.grace#L56)

```grace
pub struct Thread {
    raw: i64,
    result: i64,
    callback: i64,
}
```

A single-owner join handle. Dropping the handle joins a live child.

### `Scope` · [L106](https://github.com/egoist/grace/blob/master/std/thread.grace#L106)

```grace
pub struct Scope {
    lock: i64,
    handles: Vec[i64],
    callbacks: Vec[i64],
}
```

Scoped thread spawner created by `thread.scope`. Every thread spawned on a
`Scope` is guaranteed to be joined before `thread.scope` returns, making it
safe to share stack-allocated `Mutex[T]`, `RwLock[T]`, or borrowed data.

### `ThreadPool` · [L189](https://github.com/egoist/grace/blob/master/std/thread.grace#L189)

```grace
pub struct ThreadPool {
    // Inline GraceClosure { fn, env } shared by the workers. Its lifetime
    // ends with the pool, after __drop has joined every thread.
    entry: i64,
    env: i64,
    queue: i64,
    pending: i64,
    workers: Vec[i64],
}
```

Fixed workers with a bounded queue. Scope exit drains all accepted jobs
and joins the workers. Call `wait` and `shutdown` from outside the pool.

## Functions

### `current_id` · [L21](https://github.com/egoist/grace/blob/master/std/thread.grace#L21)

```grace
pub fn current_id() -> i64
```

Returns the calling thread's OS identifier.

### `yield_now` · [L26](https://github.com/egoist/grace/blob/master/std/thread.grace#L26)

```grace
pub fn yield_now()
```

Yields the calling thread's time slice to the OS scheduler.

### `sleep_ns` · [L32](https://github.com/egoist/grace/blob/master/std/thread.grace#L32)

```grace
pub fn sleep_ns(ns: i64)
```

Sleeps for at least `ns` nanoseconds, retrying interruptions.
Nonpositive durations return immediately.

### `spawn` · [L63](https://github.com/egoist/grace/blob/master/std/thread.grace#L63)

```grace
pub fn spawn(body: fn() -> i64) -> Thread
```

Starts `body` on a new OS thread. Check `is_valid()` for creation failure.

### `scope` · [L155](https://github.com/egoist/grace/blob/master/std/thread.grace#L155)

```grace
pub fn scope(body: fn(Scope))
```

Executes `body` with a thread `Scope` and joins all threads spawned on it
before returning (including on early exit / throw).

## Methods

### `Thread.is_valid` · [L72](https://github.com/egoist/grace/blob/master/std/thread.grace#L72)

```grace
pub fn is_valid(self) -> bool
```

True if creation succeeded and the thread has yet to be joined.

### `Thread.join` · [L78](https://github.com/egoist/grace/blob/master/std/thread.grace#L78)

```grace
pub fn join(mut self) -> i64
```

Waits for completion and releases the stack. Repeated calls return the
cached result. An unsuccessful spawn returns zero.

### `Thread.detach` · [L91](https://github.com/egoist/grace/blob/master/std/thread.grace#L91)

```grace
pub fn detach(take self)
```

Lets the thread run on by itself: nothing waits for it, and what it used is freed after
it ends. A program that exits stops it. Without this, dropping the handle waits, and so
does `let _ = thread.spawn(...)`.

### `Scope.spawn` · [L115](https://github.com/egoist/grace/blob/master/std/thread.grace#L115)

```grace
pub fn spawn(self, body: fn()) -> bool
```

Spawns a scoped thread running `body` that is automatically joined when
the enclosing `thread.scope` exits. Returns `true` if started.

### `ThreadPool.new` · [L202](https://github.com/egoist/grace/blob/master/std/thread.grace#L202)

```grace
pub fn new(workers: i64) -> ThreadPool
```

Starts a pool with room for 64 queued jobs. Nonpositive `workers`
selects the available CPU count.

### `ThreadPool.with_capacity` · [L208](https://github.com/egoist/grace/blob/master/std/thread.grace#L208)

```grace
pub fn with_capacity(workers: i64, capacity: i64) -> ThreadPool
```

Starts up to `workers` threads. If none can start, submissions fail
immediately. Use `size()` to check the actual number started.

### `ThreadPool.size` · [L228](https://github.com/egoist/grace/blob/master/std/thread.grace#L228)

```grace
pub fn size(self) -> i64
```

### `ThreadPool.submit` · [L249](https://github.com/egoist/grace/blob/master/std/thread.grace#L249)

```grace
pub fn submit(self, job: fn()) -> bool
```

Waits for queue space. Returns false after shutdown.

### `ThreadPool.try_submit` · [L255](https://github.com/egoist/grace/blob/master/std/thread.grace#L255)

```grace
pub fn try_submit(self, job: fn()) -> bool
```

Returns false if full or closed. Use this for nested submissions so
workers never all block on a full queue.

### `ThreadPool.wait` · [L260](https://github.com/egoist/grace/blob/master/std/thread.grace#L260)

```grace
pub fn wait(self)
```

Waits until no queued or running jobs remain. Workers stay available.

### `ThreadPool.shutdown` · [L277](https://github.com/egoist/grace/blob/master/std/thread.grace#L277)

```grace
pub fn shutdown(mut self)
```

Stops accepting jobs, drains the queue and joins every worker.
Calling shutdown again is harmless.

