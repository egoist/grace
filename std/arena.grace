//! Explicit byte-budgeted arena capability (`std.arena`).
//!
//! Grace's first-class `Arena` is an ordinary value released by RAII at scope
//! exit. `Budget` layers an explicit cumulative byte cap on top of it without
//! adding a hidden allocator parameter to containers or changing the global
//! allocator: exceeding the cap traps with `arena_budget_exceeded`.

use __mem
use std.rt_alloc

/// A byte-budgeted arena handle. The underlying `Arena` is dropped by RAII
/// when this value leaves scope.
pub struct Budget {
    inner: Arena,
    used: i64,
    limit: i64
}

/// Creates a budgeted arena capped at `limit` cumulative allocated bytes.
/// A negative `limit` means unlimited.
pub fn with_capacity(limit: i64) -> Budget {
    Budget { inner: Arena.new(), used: 0, limit: limit }
}

impl Budget {
    /// Returns cumulative bytes allocated through this budget.
    pub fn used(self) -> i64 { self.used }

    /// Returns the configured byte limit (-1 = unlimited).
    pub fn budget(self) -> i64 { self.limit }

    /// Allocates an 8-byte aligned block of `bytes` bytes, trapping with
    /// `arena_budget_exceeded` if the cumulative total would exceed `limit`.
    pub fn alloc(mut self, bytes: i64) -> i64 {
        var sz = bytes
        if sz <= 0 { sz = 8 }
        let aligned = (sz + 7) & (~7)
        if self.limit >= 0 && self.used + aligned > self.limit {
            rt_alloc.grace_trap(__mem.ptr_of("arena_budget_exceeded"),
                                __mem.ptr_of("arena budget exceeded"))
        }
        let p = self.inner.alloc(sz)
        self.used += aligned
        p
    }
}
