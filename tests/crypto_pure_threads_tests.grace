// Four threads reach the first use of each std.crypto_pure lookup table at once.
//
// A table has one first use per process, so keep this file separate from the other
// crypto tests: each test owns one table, and the order warms no later table early.
use std.str
use std.crypto_pure
use std.sync.{AtomicI64}
use std.thread

const THREADS: i64 = 4
// Repeats keep early threads reading while a late one could still rebuild a table.
const ROUNDS: i64 = 200

fn to_hex(b: Bytes) -> str {
    let digits = "0123456789abcdef"
    var out = Bytes.with_capacity(b.len() << 1)
    var i: i64 = 0
    while i < b.len() {
        out.push(digits[(b[i] >> 4) & 15])
        out.push(digits[b[i] & 15])
        i += 1
    }
    out.to_str()
}

// Releases all threads from one spin gate and expects `want` every time.
fn race(digest: fn() -> str, want: str) {
    let gate = AtomicI64.new(0)
    let good = AtomicI64.new(0)
    thread.scope(|s| {
        var t: i64 = 0
        while t < THREADS {
            assert s.spawn(|| {
                let _ = gate.fetch_add(1)
                var spins: i64 = 0
                while gate.load_acquire() < THREADS {
                    spins += 1
                    if spins > 10000 { thread.yield_now() }
                }
                var round: i64 = 0
                while round < ROUNDS {
                    if str.eq(digest(), want) { let _ = good.fetch_add(1) }
                    round += 1
                }
            })
            t += 1
        }
    })
    assert good.load() == THREADS * ROUNDS
}

fn sha256_abc() -> str { to_hex(crypto_pure.sha256_raw(Bytes.from_str("abc"))) }

fn sha256_abc_hex() -> str { crypto_pure.sha256_str("abc") }

fn blake2b_abc() -> str { to_hex(crypto_pure.blake2b_raw(Bytes.from_str("abc"), 32)) }

fn aes_gcm_zero_block() -> str {
    to_hex(crypto_pure.aes_gcm_seal(Bytes.zeroed(16), Bytes.zeroed(12), Bytes.new(), Bytes.zeroed(16)))
}

test "first SHA-256 digest is correct on four threads at once" {
    race(sha256_abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
}

test "first hex encoding is correct on four threads at once" {
    race(sha256_abc_hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
}

test "first BLAKE2b digest is correct on four threads at once" {
    race(blake2b_abc, "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319")
}

test "first AES-GCM seal is correct on four threads at once" {
    race(aes_gcm_zero_block, "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
}
