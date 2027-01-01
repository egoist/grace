# `std.effects_rt`

```grace
use std.effects_rt
```

Thread-Safe Scoped Algebraic Effect Runtime (`std.effects_rt`).

Stores per-thread active handler frame stacks, abort unwinding state, and
in-memory filesystem (`MemFs`) override stacks keyed by `__cpu.thread_ptr()`.
Uses a single-comparison lock-free fast path for the main thread.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/effects_rt.grace)

## Constants

### `eff_rt_scope_marker` · [L10](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L10)

```grace
pub const eff_rt_scope_marker: i64 = 0
```

Marker constant referenced by lowered handler scope wrappers during type checking.

## Functions

### `eff_rt_push` · [L86](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L86)

```grace
pub fn eff_rt_push(eff_id: i64, frame: i64) -> i64
```

Pushes handler frame pointer `frame` for `eff_id` and returns the previous frame pointer.

### `eff_rt_pop` · [L98](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L98)

```grace
pub fn eff_rt_pop(eff_id: i64, prev: i64)
```

Restores previous handler frame pointer `prev` for `eff_id`.

### `eff_rt_get` · [L107](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L107)

```grace
pub fn eff_rt_get(eff_id: i64) -> i64
```

Returns the active handler frame pointer for `eff_id`, or `0` if none is installed.

### `eff_rt_next_token` · [L117](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L117)

```grace
pub fn eff_rt_next_token() -> i64
```

Allocates a unique per-thread handle-scope token for targeted `abort` unwinding.

### `eff_rt_set_abort` · [L125](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L125)

```grace
pub fn eff_rt_set_abort(tok: i64, val: i64)
```

Records an active `abort` targeting handle token `tok` with 64-bit integer payload `val`.

### `eff_rt_set_abort_str` · [L132](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L132)

```grace
pub fn eff_rt_set_abort_str(tok: i64, val: str)
```

Records an active `abort` targeting handle token `tok` with `str` payload `val`.

### `eff_rt_set_abort_bool` · [L140](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L140)

```grace
pub fn eff_rt_set_abort_bool(tok: i64, val: bool)
```

Records an active `abort` targeting handle token `tok` with `bool` payload `val`.

### `eff_rt_set_abort_f64` · [L145](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L145)

```grace
pub fn eff_rt_set_abort_f64(tok: i64, val: f64)
```

Records an active `abort` targeting handle token `tok` with `f64` payload `val`.

### `eff_rt_is_aborting` · [L152](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L152)

```grace
pub fn eff_rt_is_aborting() -> i64
```

Returns `1` if the current thread is actively unwinding an `abort`, else `0`.

### `eff_rt_abort_target` · [L159](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L159)

```grace
pub fn eff_rt_abort_target() -> i64
```

Returns the target handle token of an active `abort`, or `0` if not aborting.

### `eff_rt_take_abort_val` · [L165](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L165)

```grace
pub fn eff_rt_take_abort_val() -> i64
```

Clears active `abort` state and returns the 64-bit payload.

### `eff_rt_take_abort_val_str` · [L174](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L174)

```grace
pub fn eff_rt_take_abort_val_str() -> str
```

Clears active `abort` state and returns the `str` payload.

### `eff_rt_take_abort_val_bool` · [L184](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L184)

```grace
pub fn eff_rt_take_abort_val_bool() -> bool
```

Clears active `abort` state and returns the `bool` payload.

### `eff_rt_take_abort_val_f64` · [L189](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L189)

```grace
pub fn eff_rt_take_abort_val_f64() -> f64
```

Clears active `abort` state and returns the `f64` payload.

### `eff_rt_memfs_push` · [L197](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L197)

```grace
pub fn eff_rt_memfs_push(mfs_ptr: i64) -> i64
```

Pushes an active `MemFs` pointer for the current thread and returns the previous pointer.

### `eff_rt_memfs_pop` · [L205](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L205)

```grace
pub fn eff_rt_memfs_pop(prev: i64)
```

Restores the previous `MemFs` pointer for the current thread.

### `eff_rt_memfs_get` · [L211](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L211)

```grace
pub fn eff_rt_memfs_get() -> i64
```

Returns the active `MemFs` pointer for the current thread, or `0` if none is active.

### `eff_rt_unhandled` · [L217](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L217)

```grace
pub fn eff_rt_unhandled(op_name: str) -> !
```

Traps cleanly when an effect operation is invoked with no installed handler.

### `eff_rt_ctl_start` · [L223](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L223)

```grace
pub fn eff_rt_ctl_start(eff_id: i64, body: fn() -> i64) -> i64
```

One-shot delimited continuation (`ctl` / `resume`) runtime bridge.

### `eff_rt_ctl_perform` · [L227](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L227)

```grace
pub fn eff_rt_ctl_perform(eff_id: i64, op_tag: i64, a0: i64, a1: i64, a2: i64, a3: i64) -> i64
```

### `eff_rt_ctl_resume` · [L231](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L231)

```grace
pub fn eff_rt_ctl_resume(fr: i64, val: i64) -> i64
```

### `eff_rt_ctl_finish` · [L235](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L235)

```grace
pub fn eff_rt_ctl_finish(fr: i64)
```

### `eff_rt_ctl_state` · [L239](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L239)

```grace
pub fn eff_rt_ctl_state(fr: i64) -> i64
```

### `eff_rt_ctl_op` · [L240](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L240)

```grace
pub fn eff_rt_ctl_op(fr: i64) -> i64
```

### `eff_rt_ctl_arg` · [L241](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L241)

```grace
pub fn eff_rt_ctl_arg(fr: i64, idx: i64) -> i64
```

### `eff_rt_ctl_val` · [L242](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L242)

```grace
pub fn eff_rt_ctl_val(fr: i64) -> i64
```

### `eff_rt_ctl_resumed` · [L243](https://github.com/egoist/grace/blob/master/std/effects_rt.grace#L243)

```grace
pub fn eff_rt_ctl_resumed(fr: i64) -> i64
```

