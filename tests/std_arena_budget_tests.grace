use std.arena
use __mem

struct Marker { value: i64 }

test "std.arena budgets enforce independent cumulative caps" {
    var small = arena.with_capacity(64)
    var large = arena.with_capacity(256)
    var unlimited = arena.with_capacity(-1)

    assert small.budget() == 64
    assert large.budget() == 256
    assert unlimited.budget() == -1
    assert small.used() == 0

    let p = small.alloc(13)
    assert small.used() == 16
    let _ = __mem.store_i64(p, 0, 42)
    assert __mem.load_i64(p, 0) == 42

    let q = large.alloc(100)
    assert large.used() == 104
    assert small.used() == 16

    let _ = unlimited.alloc(1024)
    assert unlimited.used() == 1024

    let _ = small.alloc(48)
    assert small.used() == 64
}

test "std.arena budgets do not redirect scoped bump arenas" {
    var b = arena.with_capacity(64)
    let _ = b.alloc(16)
    with Arena.new() {
        let marker = Marker { value: 17 }
        assert marker.value == 17
        let _ = b.alloc(8)
        assert b.used() == 24
    }
    assert b.used() == 24
}
