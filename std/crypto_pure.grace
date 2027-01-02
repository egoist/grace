//! Grace 100% Pure-Grace, Zero-C-Runtime Cryptographic Primitives (`std.crypto_pure`).
//!
//! Random bytes come from the platform entropy source through `std.rt_entropy`.
//! - **Hash Functions & Streaming Hashers**:
//!   - SHA-1 (FIPS 180-4): `sha1_raw`, `sha1_bytes`, `sha1_str`
//!   - SHA-256 (FIPS 180-4): streaming `Sha256` + `sha256_raw`, `sha256_bytes`, `sha256_str`
//!   - SHA-384 & SHA-512 (FIPS 180-4): streaming `Sha512` + `sha384_raw/bytes/str`, `sha512_raw/bytes/str`
//!   - BLAKE3 (Official Spec): streaming `Blake3` (single-chunk & multi-chunk Merkle tree, XOF,
//!     keyed, derive-key) + `blake3_raw`, `blake3_bytes`, `blake3_str`, `blake3_keyed`, `blake3_derive_key`
//!   - BLAKE2b (RFC 7693): `blake2b_raw`
//!   - HMAC-SHA256 / HMAC-SHA384 / HMAC-SHA512 (RFC 2104 / RFC 4231)
//!   - Argon2id (RFC 9106): `argon2id_raw`, `argon2id_raw_full`, `argon2id_hash_password`, `argon2id_verify`
//! - **Symmetric AEAD Ciphers**:
//!   - AES-128-GCM & AES-256-GCM (NIST SP 800-38D, hardware AES-NI + PCLMULQDQ 8-way
//!     stitched CTR + aggregated Karatsuba GHASH on x86-64, 32-bit T-tables + 4-bit Shoup fallback):
//!     `aes_gcm_seal`, `aes_gcm_seal_into`, `aes_gcm_open_into`
//!   - ChaCha20 + Poly1305 AEAD (RFC 8439):
//!     `chacha20_block`, `chacha20_xor`, `poly1305_mac`,
//!     `chacha20_poly1305_seal`, `chacha20_poly1305_seal_into`, `chacha20_poly1305_open_into`
//! - **Constant-Time Elliptic Curves & Utilities**:
//!   - X25519 Curve25519 ECDH (RFC 7748, 5x51-bit constant-time Montgomery ladder):
//!     `x25519`, `x25519_public_key`
//!   - Ed25519 Sign & Verify (RFC 8032, extended twisted Edwards coordinates, constant-time scalar mul):
//!     `ed25519_public_key`, `ed25519_sign`, `ed25519_verify`
//!   - Constant-time comparison: `ct_eq_bytes`, `ct_eq_str`

use std.bits
use std.str
use std.crypto
use std.simd.{u8x16, i32x4}
use std.rt_arch.{ARCH_X64, ARCH_ARM64, rt_sha256_has_hw, rt_sha256_compress_blocks_hw, rt_x64_has_aes_gcm}
use std.rt_os.{os_has_arm64_sha2, os_futex_wait, os_futex_wake}

// ===========================================================================
// 0. OS Entropy Hook, Constant-Time Comparison & Internal Codec Helpers
// ===========================================================================

/// Returns `n` cryptographically secure random bytes from the OS CSPRNG.
/// Hook ready for direct Linux `SYS_getrandom` / BSD `arc4random_buf` syscall wiring.
pub fn random_bytes(n: i64) -> Bytes {
    crypto.random_bytes(n)
}

/// Fills `b` in place with cryptographically secure random bytes.
pub fn fill_random(mut b: Bytes) {
    crypto.fill_random(mut b)
}

/// Constant-time equality comparison over two `Bytes` buffers (zero early exit on content).
pub fn ct_eq_bytes(a: Bytes, b: Bytes) -> bool {
    let na = a.len()
    let nb = b.len()
    if na != nb { return false }
    var diff: i64 = 0
    var i: i64 = 0
    while i < na {
        diff = diff | (a[i] ^ b[i])
        i += 1
    }
    diff == 0
}

/// Constant-time equality comparison over two UTF-8 strings (zero early exit on content).
pub fn ct_eq_str(a: str, b: str) -> bool {
    let na = str.len(a)
    let nb = str.len(b)
    if na != nb { return false }
    var diff: i64 = 0
    var i: i64 = 0
    while i < na {
        diff = diff | (a[i] ^ b[i])
        i += 1
    }
    diff == 0
}

const CP_HEX_LOWER: str = "0123456789abcdef"
const CP_B64_STD: str   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// Lookup tables are built on first use, possibly by several threads at once. Each
// `*_once` static is 0=unbuilt, 1=building, 2=ready: one thread builds, the rest wait,
// and 2 is release-stored only after every table is complete. A builder never
// suspends, so only another OS thread can find state 1; waiting on the OS futex
// instead of `std.sync.Once` also keeps fiber code out of WebAssembly builds.
fn build_tables_once(once: i64, build: fn()) {
    if __atomic.cas(once, 0, 1) != 0 {
        build()
        __atomic.store(once, 2, 3)
        let _ = os_futex_wake(once, 0x7FFFFFFF)
        return
    }
    while __atomic.load(once, 2) != 2 {
        let _ = os_futex_wait(once, 1)
    }
}

static mut g_cp_codec_once: i64 = 0
static mut g_cp_hex_u16: Vec[i64] = 0
static mut g_cp_b64_dec: Bytes = 0

fn build_codec_tables() {
    g_cp_hex_u16 = Vec[i64].zeroed(256)
    var b: i64 = 0
    while b < 256 {
        let hi = CP_HEX_LOWER[(b >> 4) & 15]
        let lo = CP_HEX_LOWER[b & 15]
        g_cp_hex_u16[b] = hi | (lo << 8)
        b += 1
    }
    g_cp_b64_dec = Bytes.zeroed(256)
    g_cp_b64_dec.fill(255)
    var i: i64 = 0
    while i < 64 {
        g_cp_b64_dec[CP_B64_STD[i]] = i
        i += 1
    }
}

@inline
fn ensure_codec_tables() {
    let once = __mem.addr_of(g_cp_codec_once)
    if __atomic.load(once, 2) == 2 { return }
    let build: fn() = build_codec_tables
    build_tables_once(once, build)
}

fn cp_hex_encode(b: Bytes) -> str {
    let n = b.len()
    if n <= 0 { return str.slice("", 0, 0) }
    ensure_codec_tables()
    var out = Bytes.zeroed(n << 1)
    var i: i64 = 0
    var o: i64 = 0
    while i + 4 <= n {
        let p0 = g_cp_hex_u16[b[i]]
        let p1 = g_cp_hex_u16[b[i + 1]]
        let p2 = g_cp_hex_u16[b[i + 2]]
        let p3 = g_cp_hex_u16[b[i + 3]]
        out.write_u64_le(o, p0 | (p1 << 16) | (p2 << 32) | (p3 << 48))
        i += 4
        o += 8
    }
    while i < n {
        out.write_u16_le(o, g_cp_hex_u16[b[i]])
        i += 1
        o += 2
    }
    out.to_str()
}

fn cp_b64_nopad_encode(b: Bytes) -> str {
    let n = b.len()
    if n <= 0 { return str.slice("", 0, 0) }
    var out = Bytes.with_capacity(((n + 2) / 3) * 4)
    var i: i64 = 0
    while i + 3 <= n {
        let v = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2]
        out.push(CP_B64_STD[(v >> 18) & 63])
        out.push(CP_B64_STD[(v >> 12) & 63])
        out.push(CP_B64_STD[(v >> 6) & 63])
        out.push(CP_B64_STD[v & 63])
        i += 3
    }
    let rem = n - i
    if rem == 1 {
        let v = b[i] << 16
        out.push(CP_B64_STD[(v >> 18) & 63])
        out.push(CP_B64_STD[(v >> 12) & 63])
    } else if rem == 2 {
        let v = (b[i] << 16) | (b[i + 1] << 8)
        out.push(CP_B64_STD[(v >> 18) & 63])
        out.push(CP_B64_STD[(v >> 12) & 63])
        out.push(CP_B64_STD[(v >> 6) & 63])
    }
    out.to_str()
}

fn cp_b64_nopad_decode_into(s: str, mut out: Bytes) -> bool {
    ensure_codec_tables()
    out.clear()
    let n = str.len(s)
    if n == 0 { return true }
    let rem = n & 3
    if rem == 1 { return false }
    var i: i64 = 0
    while i + 4 <= n {
        let c0 = g_cp_b64_dec[s[i]]
        let c1 = g_cp_b64_dec[s[i + 1]]
        let c2 = g_cp_b64_dec[s[i + 2]]
        let c3 = g_cp_b64_dec[s[i + 3]]
        if (c0 | c1 | c2 | c3) >= 64 { return false }
        let v = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3
        out.push((v >> 16) & 255)
        out.push((v >> 8) & 255)
        out.push(v & 255)
        i += 4
    }
    if rem == 2 {
        let c0 = g_cp_b64_dec[s[i]]
        let c1 = g_cp_b64_dec[s[i + 1]]
        if (c0 | c1) >= 64 { return false }
        if (c1 & 15) != 0 { return false }
        let v = (c0 << 18) | (c1 << 12)
        out.push((v >> 16) & 255)
    } else if rem == 3 {
        let c0 = g_cp_b64_dec[s[i]]
        let c1 = g_cp_b64_dec[s[i + 1]]
        let c2 = g_cp_b64_dec[s[i + 2]]
        if (c0 | c1 | c2) >= 64 { return false }
        if (c2 & 3) != 0 { return false }
        let v = (c0 << 18) | (c1 << 12) | (c2 << 6)
        out.push((v >> 16) & 255)
        out.push((v >> 8) & 255)
    }
    true
}

fn cp_bytes_resize(mut b: Bytes, n: i64) {
    let cur = b.len()
    if cur == n { return }
    if cur > n {
        b.truncate(n)
        return
    }
    b.reserve(n - cur)
    b.set_len(n)
}

// ===========================================================================
// 1. SHA-1 (FIPS 180-4)
// ===========================================================================

@hot
fn sha1_compress_block(mut st: Vec[i64], data: Bytes, off: i64, mut w: Vec[i64]) {
    var i: i64 = 0
    while i < 16 {
        w[i] = data.read_u32_be(off + (i << 2))
        i += 1
    }
    while i < 80 {
        w[i] = bits.rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1)
        i += 1
    }

    var a = st[0]
    var b = st[1]
    var c = st[2]
    var d = st[3]
    var e = st[4]

    i = 0
    while i < 20 {
        let f = (b & c) | ((b ^ 0xffffffff) & d)
        let temp = (bits.rotl32(a, 5) + f + e + 0x5a827999 + w[i]) & 0xffffffff
        e = d
        d = c
        c = bits.rotl32(b, 30)
        b = a
        a = temp
        i += 1
    }
    while i < 40 {
        let f = b ^ c ^ d
        let temp = (bits.rotl32(a, 5) + f + e + 0x6ed9eba1 + w[i]) & 0xffffffff
        e = d
        d = c
        c = bits.rotl32(b, 30)
        b = a
        a = temp
        i += 1
    }
    while i < 60 {
        let f = (b & c) | (b & d) | (c & d)
        let temp = (bits.rotl32(a, 5) + f + e + 0x8f1bbcdc + w[i]) & 0xffffffff
        e = d
        d = c
        c = bits.rotl32(b, 30)
        b = a
        a = temp
        i += 1
    }
    while i < 80 {
        let f = b ^ c ^ d
        let temp = (bits.rotl32(a, 5) + f + e + 0xca62c1d6 + w[i]) & 0xffffffff
        e = d
        d = c
        c = bits.rotl32(b, 30)
        b = a
        a = temp
        i += 1
    }

    st[0] = (st[0] + a) & 0xffffffff
    st[1] = (st[1] + b) & 0xffffffff
    st[2] = (st[2] + c) & 0xffffffff
    st[3] = (st[3] + d) & 0xffffffff
    st[4] = (st[4] + e) & 0xffffffff
}

/// Computes the 20-byte raw SHA-1 digest of `b` (FIPS 180-4).
pub fn sha1_raw(b: Bytes) -> Bytes {
    var st = Vec[i64].zeroed(5)
    st[0] = 0x67452301
    st[1] = 0xefcdab89
    st[2] = 0x98badcfe
    st[3] = 0x10325476
    st[4] = 0xc3d2e1f0
    var w = Vec[i64].zeroed(80)

    let n = b.len()
    var off: i64 = 0
    while off + 64 <= n {
        sha1_compress_block(mut st, b, off, mut w)
        off += 64
    }

    let rem = n - off
    let pad_len = if rem < 56 { 64 } else { 128 }
    var pad = Bytes.zeroed(pad_len)
    var i: i64 = 0
    while i < rem {
        pad[i] = b[off + i]
        i += 1
    }
    pad[rem] = 0x80
    pad.write_u64_be(pad_len - 8, n << 3)
    sha1_compress_block(mut st, pad, 0, mut w)
    if pad_len == 128 {
        sha1_compress_block(mut st, pad, 64, mut w)
    }

    var out = Bytes.with_capacity(20)
    out.push_u32_be(st[0])
    out.push_u32_be(st[1])
    out.push_u32_be(st[2])
    out.push_u32_be(st[3])
    out.push_u32_be(st[4])
    out
}

/// Computes the 40-character lowercase hex SHA-1 digest of `b`.
pub fn sha1_bytes(b: Bytes) -> str {
    cp_hex_encode(sha1_raw(b))
}

/// Computes the 40-character lowercase hex SHA-1 digest of `s`.
pub fn sha1_str(s: str) -> str {
    cp_hex_encode(sha1_raw(Bytes.from_str(s)))
}

// ===========================================================================
// 2. SHA-256 & Streaming Sha256 (FIPS 180-4)
// ===========================================================================

static mut g_sha256_once: i64 = 0
static mut g_sha256_k: Vec[i64] = 0
static mut g_sha256_k32: Bytes = 0
static mut g_sha256_shuf: Bytes = 0

fn build_sha256_k() {
    g_sha256_k = Vec[i64].zeroed(64)
    g_sha256_k[0]  = 0x428a2f98; g_sha256_k[1]  = 0x71374491; g_sha256_k[2]  = 0xb5c0fbcf; g_sha256_k[3]  = 0xe9b5dba5
    g_sha256_k[4]  = 0x3956c25b; g_sha256_k[5]  = 0x59f111f1; g_sha256_k[6]  = 0x923f82a4; g_sha256_k[7]  = 0xab1c5ed5
    g_sha256_k[8]  = 0xd807aa98; g_sha256_k[9]  = 0x12835b01; g_sha256_k[10] = 0x243185be; g_sha256_k[11] = 0x550c7dc3
    g_sha256_k[12] = 0x72be5d74; g_sha256_k[13] = 0x80deb1fe; g_sha256_k[14] = 0x9bdc06a7; g_sha256_k[15] = 0xc19bf174
    g_sha256_k[16] = 0xe49b69c1; g_sha256_k[17] = 0xefbe4786; g_sha256_k[18] = 0x0fc19dc6; g_sha256_k[19] = 0x240ca1cc
    g_sha256_k[20] = 0x2de92c6f; g_sha256_k[21] = 0x4a7484aa; g_sha256_k[22] = 0x5cb0a9dc; g_sha256_k[23] = 0x76f988da
    g_sha256_k[24] = 0x983e5152; g_sha256_k[25] = 0xa831c66d; g_sha256_k[26] = 0xb00327c8; g_sha256_k[27] = 0xbf597fc7
    g_sha256_k[28] = 0xc6e00bf3; g_sha256_k[29] = 0xd5a79147; g_sha256_k[30] = 0x06ca6351; g_sha256_k[31] = 0x14292967
    g_sha256_k[32] = 0x27b70a85; g_sha256_k[33] = 0x2e1b2138; g_sha256_k[34] = 0x4d2c6dfc; g_sha256_k[35] = 0x53380d13
    g_sha256_k[36] = 0x650a7354; g_sha256_k[37] = 0x766a0abb; g_sha256_k[38] = 0x81c2c92e; g_sha256_k[39] = 0x92722c85
    g_sha256_k[40] = 0xa2bfe8a1; g_sha256_k[41] = 0xa81a664b; g_sha256_k[42] = 0xc24b8b70; g_sha256_k[43] = 0xc76c51a3
    g_sha256_k[44] = 0xd192e819; g_sha256_k[45] = 0xd6990624; g_sha256_k[46] = 0xf40e3585; g_sha256_k[47] = 0x106aa070
    g_sha256_k[48] = 0x19a4c116; g_sha256_k[49] = 0x1e376c08; g_sha256_k[50] = 0x2748774c; g_sha256_k[51] = 0x34b0bcb5
    g_sha256_k[52] = 0x391c0cb3; g_sha256_k[53] = 0x4ed8aa4a; g_sha256_k[54] = 0x5b9cca4f; g_sha256_k[55] = 0x682e6ff3
    g_sha256_k[56] = 0x748f82ee; g_sha256_k[57] = 0x78a5636f; g_sha256_k[58] = 0x84c87814; g_sha256_k[59] = 0x8cc70208
    g_sha256_k[60] = 0x90befffa; g_sha256_k[61] = 0xa4506ceb; g_sha256_k[62] = 0xbef9a3f7; g_sha256_k[63] = 0xc67178f2

    g_sha256_k32 = Bytes.zeroed(256)
    let k32p = __mem.load_i64(__mem.ptr_of(g_sha256_k32), 0)
    var ki: i64 = 0
    while ki < 64 {
        __mem.store_u32(k32p, ki << 2, g_sha256_k[ki])
        ki += 1
    }

    g_sha256_shuf = Bytes.zeroed(64)
    // +0: bswap32
    g_sha256_shuf[0] = 3;  g_sha256_shuf[1] = 2;  g_sha256_shuf[2] = 1;  g_sha256_shuf[3] = 0
    g_sha256_shuf[4] = 7;  g_sha256_shuf[5] = 6;  g_sha256_shuf[6] = 5;  g_sha256_shuf[7] = 4
    g_sha256_shuf[8] = 11; g_sha256_shuf[9] = 10; g_sha256_shuf[10] = 9; g_sha256_shuf[11] = 8
    g_sha256_shuf[12] = 15; g_sha256_shuf[13] = 14; g_sha256_shuf[14] = 13; g_sha256_shuf[15] = 12
    // +16: hi64 -> lo64
    g_sha256_shuf[16] = 8;  g_sha256_shuf[17] = 9;  g_sha256_shuf[18] = 10; g_sha256_shuf[19] = 11
    g_sha256_shuf[20] = 12; g_sha256_shuf[21] = 13; g_sha256_shuf[22] = 14; g_sha256_shuf[23] = 15
    var sj: i64 = 24
    while sj < 32 { g_sha256_shuf[sj] = 0x80; sj += 1 }
    // +32: palignr4 lo (lanes 1,2,3 -> 0,1,2)
    sj = 0
    while sj < 12 { g_sha256_shuf[32 + sj] = sj + 4; sj += 1 }
    while sj < 16 { g_sha256_shuf[32 + sj] = 0x80; sj += 1 }
    // +48: palignr4 hi (lane 0 -> lane 3)
    sj = 0
    while sj < 12 { g_sha256_shuf[48 + sj] = 0x80; sj += 1 }
    g_sha256_shuf[60] = 0; g_sha256_shuf[61] = 1; g_sha256_shuf[62] = 2; g_sha256_shuf[63] = 3
}

@inline
fn ensure_sha256_k() {
    let once = __mem.addr_of(g_sha256_once)
    if __atomic.load(once, 2) == 2 { return }
    let build: fn() = build_sha256_k
    build_tables_once(once, build)
}

@hot
fn sha256_compress_blocks_scalar(st_ptr: i64, data_ptr: i64, nblocks: i64, k32_ptr: i64, w_ptr: i64) {
    var h0 = __mem.load_u32(st_ptr, 0)
    var h1 = __mem.load_u32(st_ptr, 4)
    var h2 = __mem.load_u32(st_ptr, 8)
    var h3 = __mem.load_u32(st_ptr, 12)
    var h4 = __mem.load_u32(st_ptr, 16)
    var h5 = __mem.load_u32(st_ptr, 20)
    var h6 = __mem.load_u32(st_ptr, 24)
    var h7 = __mem.load_u32(st_ptr, 28)

    var p = data_ptr
    let end_p = data_ptr + (nblocks << 6)
    while p < end_p {
        var i: i64 = 0
        while i < 16 {
            __mem.store_u32(w_ptr, i << 2, __cpu.bswap32(__mem.load_u32(p, i << 2)) & 0xffffffff)
            i += 1
        }
        while i < 64 {
            let w15 = __mem.load_u32(w_ptr, (i - 15) << 2)
            let w2 = __mem.load_u32(w_ptr, (i - 2) << 2)
            let s0 = bits.rotr32(w15, 7) ^ bits.rotr32(w15, 18) ^ (w15 >> 3)
            let s1 = bits.rotr32(w2, 17) ^ bits.rotr32(w2, 19) ^ (w2 >> 10)
            let wi = (__mem.load_u32(w_ptr, (i - 16) << 2) + s0 + __mem.load_u32(w_ptr, (i - 7) << 2) + s1) & 0xffffffff
            __mem.store_u32(w_ptr, i << 2, wi)
            i += 1
        }

        var a = h0; var b = h1; var c = h2; var d = h3
        var e = h4; var f = h5; var g = h6; var h = h7
        i = 0
        while i < 64 {
            let s1 = bits.rotr32(e, 6) ^ bits.rotr32(e, 11) ^ bits.rotr32(e, 25)
            let ch = (e & f) ^ ((e ^ 0xffffffff) & g)
            let t1 = (h + s1 + ch + __mem.load_u32(k32_ptr, i << 2) + __mem.load_u32(w_ptr, i << 2)) & 0xffffffff
            let s0 = bits.rotr32(a, 2) ^ bits.rotr32(a, 13) ^ bits.rotr32(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = (s0 + maj) & 0xffffffff
            h = g; g = f; f = e; e = (d + t1) & 0xffffffff
            d = c; c = b; b = a; a = (t1 + t2) & 0xffffffff
            i += 1
        }

        h0 = (h0 + a) & 0xffffffff; h1 = (h1 + b) & 0xffffffff
        h2 = (h2 + c) & 0xffffffff; h3 = (h3 + d) & 0xffffffff
        h4 = (h4 + e) & 0xffffffff; h5 = (h5 + f) & 0xffffffff
        h6 = (h6 + g) & 0xffffffff; h7 = (h7 + h) & 0xffffffff
        p += 64
    }

    __mem.store_u32(st_ptr, 0, h0);  __mem.store_u32(st_ptr, 4, h1)
    __mem.store_u32(st_ptr, 8, h2);  __mem.store_u32(st_ptr, 12, h3)
    __mem.store_u32(st_ptr, 16, h4); __mem.store_u32(st_ptr, 20, h5)
    __mem.store_u32(st_ptr, 24, h6); __mem.store_u32(st_ptr, 28, h7)
}

static mut g_sha256_hw_state: i64 = 0 // 0=unchecked, 1=sw, 2=hw

fn sha256_compress_blocks(st_ptr: i64, data_ptr: i64, nblocks: i64) {
    if nblocks <= 0 { return }
    let k32p = __mem.load_i64(__mem.ptr_of(g_sha256_k32), 0)
    let sp = __mem.stack_alloc(256)
    var hw_st = g_sha256_hw_state
    if hw_st == 0 {
        let has_hw = if ARCH_X64 != 0 { rt_sha256_has_hw(sp) }
                     else if ARCH_ARM64 != 0 { os_has_arm64_sha2() }
                     else { false }
        hw_st = if has_hw { 2 } else { 1 }
        g_sha256_hw_state = hw_st
    }
    if hw_st == 2 {
        let shufp = __mem.load_i64(__mem.ptr_of(g_sha256_shuf), 0)
        rt_sha256_compress_blocks_hw(st_ptr, data_ptr, nblocks, k32p, shufp, sp)
    } else {
        sha256_compress_blocks_scalar(st_ptr, data_ptr, nblocks, k32p, sp)
    }
}

@hot
fn sha256_compress_vec(mut st: Vec[i64], data: Bytes, off: i64, mut w: Vec[i64]) {
    var i: i64 = 0
    while i < 16 {
        w[i] = data.read_u32_be(off + (i << 2))
        i += 1
    }
    while i < 64 {
        let w15 = w[i - 15]
        let w2 = w[i - 2]
        let s0 = bits.rotr32(w15, 7) ^ bits.rotr32(w15, 18) ^ (w15 >> 3)
        let s1 = bits.rotr32(w2, 17) ^ bits.rotr32(w2, 19) ^ (w2 >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
        i += 1
    }

    var a = st[0]; var b = st[1]; var c = st[2]; var d = st[3]
    var e = st[4]; var f = st[5]; var g = st[6]; var h = st[7]

    i = 0
    while i < 64 {
        let s1 = bits.rotr32(e, 6) ^ bits.rotr32(e, 11) ^ bits.rotr32(e, 25)
        let ch = (e & f) ^ ((e ^ 0xffffffff) & g)
        let t1 = (h + s1 + ch + g_sha256_k[i] + w[i]) & 0xffffffff
        let s0 = bits.rotr32(a, 2) ^ bits.rotr32(a, 13) ^ bits.rotr32(a, 22)
        let maj = (a & b) ^ (a & c) ^ (b & c)
        let t2 = (s0 + maj) & 0xffffffff

        h = g
        g = f
        f = e
        e = (d + t1) & 0xffffffff
        d = c
        c = b
        b = a
        a = (t1 + t2) & 0xffffffff
        i += 1
    }

    st[0] = (st[0] + a) & 0xffffffff
    st[1] = (st[1] + b) & 0xffffffff
    st[2] = (st[2] + c) & 0xffffffff
    st[3] = (st[3] + d) & 0xffffffff
    st[4] = (st[4] + e) & 0xffffffff
    st[5] = (st[5] + f) & 0xffffffff
    st[6] = (st[6] + g) & 0xffffffff
    st[7] = (st[7] + h) & 0xffffffff
}

/// Incremental streaming SHA-256 hasher (FIPS 180-4).
pub struct Sha256 {
    pub h0: i64, pub h1: i64, pub h2: i64, pub h3: i64,
    pub h4: i64, pub h5: i64, pub h6: i64, pub h7: i64,
    pub buf: Bytes,
    pub buf_len: i64,
    pub total_len: i64,
}

impl Sha256 {
    /// Creates a new SHA-256 streaming hasher initialized with the FIPS 180-4 IV.
    pub fn new() -> Sha256 {
        ensure_sha256_k()
        Sha256 {
            h0: 0x6a09e667, h1: 0xbb67ae85, h2: 0x3c6ef372, h3: 0xa54ff53a,
            h4: 0x510e527f, h5: 0x9b05688c, h6: 0x1f83d9ab, h7: 0x5be0cd19,
            buf: Bytes.zeroed(64),
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Resets the hasher back to its initial state.
    pub fn reset(mut self) {
        self.h0 = 0x6a09e667; self.h1 = 0xbb67ae85; self.h2 = 0x3c6ef372; self.h3 = 0xa54ff53a
        self.h4 = 0x510e527f; self.h5 = 0x9b05688c; self.h6 = 0x1f83d9ab; self.h7 = 0x5be0cd19
        self.buf_len = 0
        self.total_len = 0
    }

    @hot
    fn compress_block(mut self, data: Bytes, off: i64, mut w: Vec[i64]) {
        var i: i64 = 0
        while i < 16 {
            w[i] = data.read_u32_be(off + (i << 2))
            i += 1
        }
        while i < 64 {
            let w15 = w[i - 15]
            let w2 = w[i - 2]
            let s0 = bits.rotr32(w15, 7) ^ bits.rotr32(w15, 18) ^ (w15 >> 3)
            let s1 = bits.rotr32(w2, 17) ^ bits.rotr32(w2, 19) ^ (w2 >> 10)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
            i += 1
        }

        var a = self.h0; var b = self.h1; var c = self.h2; var d = self.h3
        var e = self.h4; var f = self.h5; var g = self.h6; var h = self.h7

        i = 0
        while i < 64 {
            let s1 = bits.rotr32(e, 6) ^ bits.rotr32(e, 11) ^ bits.rotr32(e, 25)
            let ch = (e & f) ^ ((e ^ 0xffffffff) & g)
            let t1 = (h + s1 + ch + g_sha256_k[i] + w[i]) & 0xffffffff
            let s0 = bits.rotr32(a, 2) ^ bits.rotr32(a, 13) ^ bits.rotr32(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = (s0 + maj) & 0xffffffff

            h = g; g = f; f = e; e = (d + t1) & 0xffffffff
            d = c; c = b; b = a; a = (t1 + t2) & 0xffffffff
            i += 1
        }

        self.h0 = (self.h0 + a) & 0xffffffff
        self.h1 = (self.h1 + b) & 0xffffffff
        self.h2 = (self.h2 + c) & 0xffffffff
        self.h3 = (self.h3 + d) & 0xffffffff
        self.h4 = (self.h4 + e) & 0xffffffff
        self.h5 = (self.h5 + f) & 0xffffffff
        self.h6 = (self.h6 + g) & 0xffffffff
        self.h7 = (self.h7 + h) & 0xffffffff
    }

    /// Feeds `len` bytes from `data[off..off+len]` into the SHA-256 state.
    pub fn update_slice(mut self, data: Bytes, off: i64, len: i64) {
        if len <= 0 { return }
        ensure_sha256_k()
        self.total_len += len
        var pos = off
        let end = off + len

        let stp = __mem.stack_alloc(32)
        __mem.store_u32(stp, 0, self.h0);  __mem.store_u32(stp, 4, self.h1)
        __mem.store_u32(stp, 8, self.h2);  __mem.store_u32(stp, 12, self.h3)
        __mem.store_u32(stp, 16, self.h4); __mem.store_u32(stp, 20, self.h5)
        __mem.store_u32(stp, 24, self.h6); __mem.store_u32(stp, 28, self.h7)
        let dp = __mem.load_i64(__mem.ptr_of(data), 0)
        let bufp = __mem.load_i64(__mem.ptr_of(self.buf), 0)

        if self.buf_len > 0 {
            let need = 64 - self.buf_len
            let avail = end - pos
            let ncopy = if avail < need { avail } else { need }
            __mem.memcpy(bufp + self.buf_len, dp + pos, ncopy)
            self.buf_len += ncopy
            pos += ncopy
            if self.buf_len == 64 {
                sha256_compress_blocks(stp, bufp, 1)
                self.buf_len = 0
            }
        }

        let nblocks = (end - pos) >> 6
        if nblocks > 0 {
            sha256_compress_blocks(stp, dp + pos, nblocks)
            pos += nblocks << 6
        }

        if pos < end {
            let tail = end - pos
            __mem.memcpy(bufp + self.buf_len, dp + pos, tail)
            self.buf_len += tail
        }

        self.h0 = __mem.load_u32(stp, 0);  self.h1 = __mem.load_u32(stp, 4)
        self.h2 = __mem.load_u32(stp, 8);  self.h3 = __mem.load_u32(stp, 12)
        self.h4 = __mem.load_u32(stp, 16); self.h5 = __mem.load_u32(stp, 20)
        self.h6 = __mem.load_u32(stp, 24); self.h7 = __mem.load_u32(stp, 28)
    }

    /// Feeds all bytes of `data` into the SHA-256 state.
    pub fn update(mut self, data: Bytes) {
        self.update_slice(data, 0, data.len())
    }

    /// Feeds all UTF-8 bytes of `s` into the SHA-256 state.
    pub fn update_str(mut self, s: str) {
        if str.len(s) == 0 { return }
        let b = Bytes.from_str(s)
        self.update_slice(b, 0, b.len())
    }

    /// Computes and returns the 32-byte raw SHA-256 digest without mutating `self`.
    pub fn finalize(self) -> Bytes {
        ensure_sha256_k()
        let stp = __mem.stack_alloc(32)
        __mem.store_u32(stp, 0, self.h0);  __mem.store_u32(stp, 4, self.h1)
        __mem.store_u32(stp, 8, self.h2);  __mem.store_u32(stp, 12, self.h3)
        __mem.store_u32(stp, 16, self.h4); __mem.store_u32(stp, 20, self.h5)
        __mem.store_u32(stp, 24, self.h6); __mem.store_u32(stp, 28, self.h7)

        let rem = self.buf_len
        let pad_len = if rem < 56 { 64 } else { 128 }
        let padp = __mem.stack_alloc(128)
        __mem.memset(padp, 0, pad_len)
        if rem > 0 {
            let bufp = __mem.load_i64(__mem.ptr_of(self.buf), 0)
            __mem.memcpy(padp, bufp, rem)
        }
        __mem.store_u8(padp, rem, 0x80)
        __mem.store_i64(padp, pad_len - 8, __cpu.bswap64(self.total_len << 3))
        sha256_compress_blocks(stp, padp, pad_len >> 6)

        var out = Bytes.with_capacity(32)
        let op = __mem.load_i64(__mem.ptr_of(out), 0)
        var i: i64 = 0
        while i < 8 {
            __mem.store_u32(op, i << 2, __cpu.bswap32(__mem.load_u32(stp, i << 2)))
            i += 1
        }
        __mem.store_i64(__mem.ptr_of(out), 8, 32)
        out
    }

    /// Computes and returns the 64-character lowercase hex SHA-256 digest without mutating `self`.
    pub fn finalize_hex(self) -> str {
        cp_hex_encode(self.finalize())
    }
}

/// Computes the 32-byte raw SHA-256 digest of `[dp .. dp + n)` (FIPS 180-4) using
/// hardware SHA-NI / ARMv8 SHA2 when available, with zero temporary heap buffers.
pub fn sha256_raw_ptr(dp: i64, n: i64) -> Bytes {
    ensure_sha256_k()
    let stp = __mem.stack_alloc(32)
    __mem.store_u32(stp, 0, 0x6a09e667);  __mem.store_u32(stp, 4, 0xbb67ae85)
    __mem.store_u32(stp, 8, 0x3c6ef372);  __mem.store_u32(stp, 12, 0xa54ff53a)
    __mem.store_u32(stp, 16, 0x510e527f); __mem.store_u32(stp, 20, 0x9b05688c)
    __mem.store_u32(stp, 24, 0x1f83d9ab); __mem.store_u32(stp, 28, 0x5be0cd19)

    let nblocks = n >> 6
    if nblocks > 0 {
        sha256_compress_blocks(stp, dp, nblocks)
    }

    let off = nblocks << 6
    let rem = n - off
    let pad_len = if rem < 56 { 64 } else { 128 }
    let padp = __mem.stack_alloc(128)
    __mem.memset(padp, 0, pad_len)
    if rem > 0 {
        __mem.memcpy(padp, dp + off, rem)
    }
    __mem.store_u8(padp, rem, 0x80)
    let bits_len = n << 3
    __mem.store_i64(padp, pad_len - 8, __cpu.bswap64(bits_len))
    sha256_compress_blocks(stp, padp, pad_len >> 6)

    var out = Bytes.with_capacity(32)
    let op = __mem.load_i64(__mem.ptr_of(out), 0)
    var i: i64 = 0
    while i < 8 {
        __mem.store_u32(op, i << 2, __cpu.bswap32(__mem.load_u32(stp, i << 2)))
        i += 1
    }
    __mem.store_i64(__mem.ptr_of(out), 8, 32)
    out
}

/// Computes the 32-byte raw SHA-256 digest of `b` (FIPS 180-4) using hardware
/// SHA-NI when available on x86-64, with raw-pointer scalar fallback.
pub fn sha256_raw(b: Bytes) -> Bytes {
    sha256_raw_ptr(__mem.load_i64(__mem.ptr_of(b), 0), b.len())
}

/// Computes the 64-character lowercase hex SHA-256 digest of `b`.
pub fn sha256_bytes(b: Bytes) -> str {
    cp_hex_encode(sha256_raw(b))
}

/// Computes the 64-character lowercase hex SHA-256 digest of `s`.
pub fn sha256_str(s: str) -> str {
    cp_hex_encode(sha256_raw(Bytes.from_str(s)))
}

// ===========================================================================
// 3. SHA-384 & SHA-512 & Streaming Sha512 (FIPS 180-4)
// ===========================================================================

@hot
fn sha512_compress_blocks_ptr(st_ptr: i64, data_ptr: i64, nblocks: i64, w_ptr: i64) {
    // Fully unrolled FIPS 180-4 rounds: state in locals, K as immediates, message
    // schedule fused into the rounds over a 16-word stack ring buffer.
    if nblocks <= 0 { return }
    var p = data_ptr
    let end_p = data_ptr + (nblocks << 7)
    while p < end_p {
        var a = __mem.load_i64(st_ptr, 0)
        var b = __mem.load_i64(st_ptr, 8)
        var c = __mem.load_i64(st_ptr, 16)
        var d = __mem.load_i64(st_ptr, 24)
        var e = __mem.load_i64(st_ptr, 32)
        var f = __mem.load_i64(st_ptr, 40)
        var g = __mem.load_i64(st_ptr, 48)
        var h = __mem.load_i64(st_ptr, 56)
        var bc = b ^ c
        var t: i64 = 0
        var wv: i64 = 0
        wv = __cpu.bswap64(__mem.load_i64(p, 0))
        __mem.store_i64(w_ptr, 0, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0x428a2f98d728ae22), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 8))
        __mem.store_i64(w_ptr, 8, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0x7137449123ef65cd), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 16))
        __mem.store_i64(w_ptr, 16, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0xb5c0fbcfec4d3b2f), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 24))
        __mem.store_i64(w_ptr, 24, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0xe9b5dba58189dbbc), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 32))
        __mem.store_i64(w_ptr, 32, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x3956c25bf348b538), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 40))
        __mem.store_i64(w_ptr, 40, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0x59f111f1b605d019), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 48))
        __mem.store_i64(w_ptr, 48, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x923f82a4af194f9b), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 56))
        __mem.store_i64(w_ptr, 56, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0xab1c5ed5da6d8118), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 64))
        __mem.store_i64(w_ptr, 64, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0xd807aa98a3030242), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 72))
        __mem.store_i64(w_ptr, 72, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0x12835b0145706fbe), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 80))
        __mem.store_i64(w_ptr, 80, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0x243185be4ee4b28c), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 88))
        __mem.store_i64(w_ptr, 88, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0x550c7dc3d5ffb4e2), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 96))
        __mem.store_i64(w_ptr, 96, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x72be5d74f27b896f), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 104))
        __mem.store_i64(w_ptr, 104, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0x80deb1fe3b1696b1), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 112))
        __mem.store_i64(w_ptr, 112, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x9bdc06a725c71235), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        wv = __cpu.bswap64(__mem.load_i64(p, 120))
        __mem.store_i64(w_ptr, 120, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0xc19bf174cf692694), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 0), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 72))
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 0, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0xe49b69c19ef14ad2), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 8), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 80))
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 8, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0xefbe4786384f25e3), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 16), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 88))
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 16, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0x0fc19dc68b8cd5b5), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 24), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 96))
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 24, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0x240ca1cc77ac9c65), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 32), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 104))
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 32, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x2de92c6f592b0275), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 40), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 112))
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 40, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0x4a7484aa6ea6e483), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 48), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 120))
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 48, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x5cb0a9dcbd41fbd4), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 56), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 0))
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 56, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0x76f988da831153b5), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 64), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 8))
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 64, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0x983e5152ee66dfab), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 72), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 16))
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 72, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0xa831c66d2db43210), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 80), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 24))
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 80, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0xb00327c898fb213f), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 88), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 32))
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 88, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0xbf597fc7beef0ee4), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 96), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 40))
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 96, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0xc6e00bf33da88fc2), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 104), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 48))
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 104, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0xd5a79147930aa725), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 112), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 56))
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 112, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x06ca6351e003826f), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 120), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 64))
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 120, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0x142929670a0e6e70), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 0), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 72))
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 0, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0x27b70a8546d22ffc), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 8), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 80))
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 8, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0x2e1b21385c26c926), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 16), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 88))
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 16, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0x4d2c6dfc5ac42aed), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 24), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 96))
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 24, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0x53380d139d95b3df), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 32), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 104))
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 32, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x650a73548baf63de), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 40), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 112))
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 40, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0x766a0abb3c77b2a8), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 48), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 120))
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 48, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x81c2c92e47edaee6), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 56), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 0))
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 56, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0x92722c851482353b), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 64), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 8))
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 64, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0xa2bfe8a14cf10364), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 72), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 16))
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 72, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0xa81a664bbc423001), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 80), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 24))
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 80, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0xc24b8b70d0f89791), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 88), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 32))
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 88, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0xc76c51a30654be30), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 96), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 40))
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 96, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0xd192e819d6ef5218), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 104), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 48))
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 104, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0xd69906245565a910), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 112), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 56))
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 112, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0xf40e35855771202a), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 120), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 64))
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 120, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0x106aa07032bbd1b8), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 0), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 72))
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 0, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0x19a4c116b8d2d0c8), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 8), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 80))
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 8, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0x1e376c085141ab53), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 16), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 88))
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 16, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0x2748774cdf8eeb99), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 24), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 96))
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 24, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0x34b0bcb5e19b48a8), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 32), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 104))
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 32, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x391c0cb3c5c95a63), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 40), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 112))
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 40, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0x4ed8aa4ae3418acb), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 48), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 120))
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 48, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x5b9cca4f7763e373), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 56), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 0))
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 56, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0x682e6ff3d6b2b8a3), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 64), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 8))
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 64, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0x748f82ee5defb2fc), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 72), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 16))
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 72, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0x78a5636f43172f60), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 80), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 24))
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 80, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0x84c87814a1f0ab72), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 88), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 32))
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 88, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0x8cc702081a6439ec), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 96), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 40))
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 96, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x90befffa23631e28), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 104), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 48))
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 104, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0xa4506cebde82bde9), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 112), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 56))
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 112, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0xbef9a3f7b2c67915), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 120), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 64))
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 120, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0xc67178f2e372532b), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 0), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 72))
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 0, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0xca273eceea26619c), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 8), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 80))
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 8, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0xd186b8c721c0c207), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 16), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 88))
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 16, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0xeada7dd6cde0eb1e), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 24), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 96))
        t = __mem.load_i64(w_ptr, 8)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 24, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0xf57d4f7fee6ed178), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 32), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 104))
        t = __mem.load_i64(w_ptr, 16)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 32, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x06f067aa72176fba), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 40), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 112))
        t = __mem.load_i64(w_ptr, 24)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 40, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0x0a637dc5a2c898a6), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 48), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 120))
        t = __mem.load_i64(w_ptr, 32)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 48, wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x113f9804bef90dae), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 56), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 0))
        t = __mem.load_i64(w_ptr, 40)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 56, wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0x1b710b35131c471b), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 64), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 8))
        t = __mem.load_i64(w_ptr, 48)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 64, wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, 0x28db77f523047d84), wv)
        h = __rt.bits_add_wrap(__rt.bits_add_wrap(h, ((f ^ g) & e) ^ g), __cpu.rotr(e, 14) ^ __cpu.rotr(e, 18) ^ __cpu.rotr(e, 41))
        d = __rt.bits_add_wrap(d, h)
        t = a ^ b
        h = __rt.bits_add_wrap(h, __rt.bits_add_wrap(__cpu.rotr(a, 28) ^ __cpu.rotr(a, 34) ^ __cpu.rotr(a, 39), (t & bc) ^ b))
        bc = t
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 72), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 16))
        t = __mem.load_i64(w_ptr, 56)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 72, wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, 0x32caab7b40c72493), wv)
        g = __rt.bits_add_wrap(__rt.bits_add_wrap(g, ((e ^ f) & d) ^ f), __cpu.rotr(d, 14) ^ __cpu.rotr(d, 18) ^ __cpu.rotr(d, 41))
        c = __rt.bits_add_wrap(c, g)
        t = h ^ a
        g = __rt.bits_add_wrap(g, __rt.bits_add_wrap(__cpu.rotr(h, 28) ^ __cpu.rotr(h, 34) ^ __cpu.rotr(h, 39), (t & bc) ^ a))
        bc = t
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 80), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 24))
        t = __mem.load_i64(w_ptr, 64)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 80, wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, 0x3c9ebe0a15c9bebc), wv)
        f = __rt.bits_add_wrap(__rt.bits_add_wrap(f, ((d ^ e) & c) ^ e), __cpu.rotr(c, 14) ^ __cpu.rotr(c, 18) ^ __cpu.rotr(c, 41))
        b = __rt.bits_add_wrap(b, f)
        t = g ^ h
        f = __rt.bits_add_wrap(f, __rt.bits_add_wrap(__cpu.rotr(g, 28) ^ __cpu.rotr(g, 34) ^ __cpu.rotr(g, 39), (t & bc) ^ h))
        bc = t
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 88), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 32))
        t = __mem.load_i64(w_ptr, 72)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 88, wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, 0x431d67c49c100d4c), wv)
        e = __rt.bits_add_wrap(__rt.bits_add_wrap(e, ((c ^ d) & b) ^ d), __cpu.rotr(b, 14) ^ __cpu.rotr(b, 18) ^ __cpu.rotr(b, 41))
        a = __rt.bits_add_wrap(a, e)
        t = f ^ g
        e = __rt.bits_add_wrap(e, __rt.bits_add_wrap(__cpu.rotr(f, 28) ^ __cpu.rotr(f, 34) ^ __cpu.rotr(f, 39), (t & bc) ^ g))
        bc = t
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 96), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 40))
        t = __mem.load_i64(w_ptr, 80)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 96, wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, 0x4cc5d4becb3e42b6), wv)
        d = __rt.bits_add_wrap(__rt.bits_add_wrap(d, ((b ^ c) & a) ^ c), __cpu.rotr(a, 14) ^ __cpu.rotr(a, 18) ^ __cpu.rotr(a, 41))
        h = __rt.bits_add_wrap(h, d)
        t = e ^ f
        d = __rt.bits_add_wrap(d, __rt.bits_add_wrap(__cpu.rotr(e, 28) ^ __cpu.rotr(e, 34) ^ __cpu.rotr(e, 39), (t & bc) ^ f))
        bc = t
        t = __mem.load_i64(w_ptr, 112)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 104), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 48))
        t = __mem.load_i64(w_ptr, 88)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        __mem.store_i64(w_ptr, 104, wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, 0x597f299cfc657e2a), wv)
        c = __rt.bits_add_wrap(__rt.bits_add_wrap(c, ((a ^ b) & h) ^ b), __cpu.rotr(h, 14) ^ __cpu.rotr(h, 18) ^ __cpu.rotr(h, 41))
        g = __rt.bits_add_wrap(g, c)
        t = d ^ e
        c = __rt.bits_add_wrap(c, __rt.bits_add_wrap(__cpu.rotr(d, 28) ^ __cpu.rotr(d, 34) ^ __cpu.rotr(d, 39), (t & bc) ^ e))
        bc = t
        t = __mem.load_i64(w_ptr, 120)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 112), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 56))
        t = __mem.load_i64(w_ptr, 96)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, 0x5fcb6fab3ad6faec), wv)
        b = __rt.bits_add_wrap(__rt.bits_add_wrap(b, ((h ^ a) & g) ^ a), __cpu.rotr(g, 14) ^ __cpu.rotr(g, 18) ^ __cpu.rotr(g, 41))
        f = __rt.bits_add_wrap(f, b)
        t = c ^ d
        b = __rt.bits_add_wrap(b, __rt.bits_add_wrap(__cpu.rotr(c, 28) ^ __cpu.rotr(c, 34) ^ __cpu.rotr(c, 39), (t & bc) ^ d))
        bc = t
        t = __mem.load_i64(w_ptr, 0)
        wv = __rt.bits_add_wrap(__mem.load_i64(w_ptr, 120), __cpu.rotr(__cpu.rotr(t, 7) ^ t, 1) ^ __rt.bits_lshr(t, 7))
        wv = __rt.bits_add_wrap(wv, __mem.load_i64(w_ptr, 64))
        t = __mem.load_i64(w_ptr, 104)
        wv = __rt.bits_add_wrap(wv, __cpu.rotr(__cpu.rotr(t, 42) ^ t, 19) ^ __rt.bits_lshr(t, 6))
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, 0x6c44198c4a475817), wv)
        a = __rt.bits_add_wrap(__rt.bits_add_wrap(a, ((g ^ h) & f) ^ h), __cpu.rotr(f, 14) ^ __cpu.rotr(f, 18) ^ __cpu.rotr(f, 41))
        e = __rt.bits_add_wrap(e, a)
        t = b ^ c
        a = __rt.bits_add_wrap(a, __rt.bits_add_wrap(__cpu.rotr(b, 28) ^ __cpu.rotr(b, 34) ^ __cpu.rotr(b, 39), (t & bc) ^ c))
        bc = t
        __mem.store_i64(st_ptr, 0,  __rt.bits_add_wrap(__mem.load_i64(st_ptr, 0),  a))
        __mem.store_i64(st_ptr, 8,  __rt.bits_add_wrap(__mem.load_i64(st_ptr, 8),  b))
        __mem.store_i64(st_ptr, 16, __rt.bits_add_wrap(__mem.load_i64(st_ptr, 16), c))
        __mem.store_i64(st_ptr, 24, __rt.bits_add_wrap(__mem.load_i64(st_ptr, 24), d))
        __mem.store_i64(st_ptr, 32, __rt.bits_add_wrap(__mem.load_i64(st_ptr, 32), e))
        __mem.store_i64(st_ptr, 40, __rt.bits_add_wrap(__mem.load_i64(st_ptr, 40), f))
        __mem.store_i64(st_ptr, 48, __rt.bits_add_wrap(__mem.load_i64(st_ptr, 48), g))
        __mem.store_i64(st_ptr, 56, __rt.bits_add_wrap(__mem.load_i64(st_ptr, 56), h))
        p += 128
    }
}

fn sha512_compress_blocks(st_ptr: i64, data_ptr: i64, nblocks: i64) {
    if nblocks <= 0 { return }
    let w_ptr = __mem.stack_alloc(128)
    sha512_compress_blocks_ptr(st_ptr, data_ptr, nblocks, w_ptr)
}

/// Incremental streaming SHA-512 / SHA-384 hasher (FIPS 180-4).
pub struct Sha512 {
    pub h0: i64, pub h1: i64, pub h2: i64, pub h3: i64,
    pub h4: i64, pub h5: i64, pub h6: i64, pub h7: i64,
    pub buf: Bytes,
    pub buf_len: i64,
    pub total_len: i64,
    pub is_384: bool,
}

impl Sha512 {
    /// Creates a new SHA-512 streaming hasher (64-byte digest).
    pub fn new() -> Sha512 {
        Sha512 {
            h0: 0x6a09e667f3bcc908, h1: 0xbb67ae8584caa73b,
            h2: 0x3c6ef372fe94f82b, h3: 0xa54ff53a5f1d36f1,
            h4: 0x510e527fade682d1, h5: 0x9b05688c2b3e6c1f,
            h6: 0x1f83d9abfb41bd6b, h7: 0x5be0cd19137e2179,
            buf: Bytes.zeroed(128),
            buf_len: 0,
            total_len: 0,
            is_384: false,
        }
    }

    /// Creates a new SHA-384 streaming hasher (48-byte digest).
    pub fn new_384() -> Sha512 {
        Sha512 {
            h0: 0xcbbb9d5dc1059ed8, h1: 0x629a292a367cd507,
            h2: 0x9159015a3070dd17, h3: 0x152fecd8f70e5939,
            h4: 0x67332667ffc00b31, h5: 0x8eb44a8768581511,
            h6: 0xdb0c2e0d64f98fa7, h7: 0x47b5481dbefa4fa4,
            buf: Bytes.zeroed(128),
            buf_len: 0,
            total_len: 0,
            is_384: true,
        }
    }

    /// Resets the hasher back to its initial SHA-512 or SHA-384 IV.
    pub fn reset(mut self) {
        if self.is_384 {
            self.h0 = 0xcbbb9d5dc1059ed8; self.h1 = 0x629a292a367cd507
            self.h2 = 0x9159015a3070dd17; self.h3 = 0x152fecd8f70e5939
            self.h4 = 0x67332667ffc00b31; self.h5 = 0x8eb44a8768581511
            self.h6 = 0xdb0c2e0d64f98fa7; self.h7 = 0x47b5481dbefa4fa4
        } else {
            self.h0 = 0x6a09e667f3bcc908; self.h1 = 0xbb67ae8584caa73b
            self.h2 = 0x3c6ef372fe94f82b; self.h3 = 0xa54ff53a5f1d36f1
            self.h4 = 0x510e527fade682d1; self.h5 = 0x9b05688c2b3e6c1f
            self.h6 = 0x1f83d9abfb41bd6b; self.h7 = 0x5be0cd19137e2179
        }
        self.buf_len = 0
        self.total_len = 0
    }

    /// Feeds `len` bytes from `data[off..off+len]` into the SHA-512/384 state.
    pub fn update_slice(mut self, data: Bytes, off: i64, len: i64) {
        if len <= 0 { return }
        self.total_len += len
        var pos = off
        let end = off + len

        let stp = __mem.stack_alloc(64)
        __mem.store_i64(stp, 0,  self.h0); __mem.store_i64(stp, 8,  self.h1)
        __mem.store_i64(stp, 16, self.h2); __mem.store_i64(stp, 24, self.h3)
        __mem.store_i64(stp, 32, self.h4); __mem.store_i64(stp, 40, self.h5)
        __mem.store_i64(stp, 48, self.h6); __mem.store_i64(stp, 56, self.h7)
        let dp = __mem.load_i64(__mem.ptr_of(data), 0)
        let bufp = __mem.load_i64(__mem.ptr_of(self.buf), 0)

        if self.buf_len > 0 {
            let need = 128 - self.buf_len
            let avail = end - pos
            let ncopy = if avail < need { avail } else { need }
            __mem.memcpy(bufp + self.buf_len, dp + pos, ncopy)
            self.buf_len += ncopy
            pos += ncopy
            if self.buf_len == 128 {
                sha512_compress_blocks(stp, bufp, 1)
                self.buf_len = 0
            }
        }

        let nblocks = (end - pos) >> 7
        if nblocks > 0 {
            sha512_compress_blocks(stp, dp + pos, nblocks)
            pos += nblocks << 7
        }

        if pos < end {
            let tail = end - pos
            __mem.memcpy(bufp + self.buf_len, dp + pos, tail)
            self.buf_len += tail
        }

        self.h0 = __mem.load_i64(stp, 0);  self.h1 = __mem.load_i64(stp, 8)
        self.h2 = __mem.load_i64(stp, 16); self.h3 = __mem.load_i64(stp, 24)
        self.h4 = __mem.load_i64(stp, 32); self.h5 = __mem.load_i64(stp, 40)
        self.h6 = __mem.load_i64(stp, 48); self.h7 = __mem.load_i64(stp, 56)
    }

    /// Feeds all bytes of `data` into the SHA-512/384 state.
    pub fn update(mut self, data: Bytes) {
        self.update_slice(data, 0, data.len())
    }

    /// Feeds all UTF-8 bytes of `s` into the SHA-512/384 state.
    pub fn update_str(mut self, s: str) {
        if str.len(s) == 0 { return }
        let b = Bytes.from_str(s)
        self.update_slice(b, 0, b.len())
    }

    /// Computes and returns the raw digest (48 bytes for SHA-384, 64 bytes for SHA-512) without mutating `self`.
    pub fn finalize(self) -> Bytes {
        let stp = __mem.stack_alloc(64)
        __mem.store_i64(stp, 0,  self.h0); __mem.store_i64(stp, 8,  self.h1)
        __mem.store_i64(stp, 16, self.h2); __mem.store_i64(stp, 24, self.h3)
        __mem.store_i64(stp, 32, self.h4); __mem.store_i64(stp, 40, self.h5)
        __mem.store_i64(stp, 48, self.h6); __mem.store_i64(stp, 56, self.h7)

        let rem = self.buf_len
        let pad_len = if rem < 112 { 128 } else { 256 }
        let padp = __mem.stack_alloc(256)
        __mem.memset(padp, 0, pad_len)
        if rem > 0 {
            let bufp = __mem.load_i64(__mem.ptr_of(self.buf), 0)
            __mem.memcpy(padp, bufp, rem)
        }
        __mem.store_u8(padp, rem, 0x80)
        __mem.store_i64(padp, pad_len - 16, bits.bswap64(bits.lshr(self.total_len, 61)))
        __mem.store_i64(padp, pad_len - 8,  bits.bswap64(self.total_len << 3))
        sha512_compress_blocks(stp, padp, pad_len >> 7)

        let words = if self.is_384 { 6 } else { 8 }
        var out = Bytes.with_capacity(words << 3)
        var i: i64 = 0
        while i < words {
            out.push_u64_be(__mem.load_i64(stp, i << 3))
            i += 1
        }
        out
    }

    /// Computes and returns the lowercase hex digest without mutating `self`.
    pub fn finalize_hex(self) -> str {
        cp_hex_encode(self.finalize())
    }
}

fn sha512_family_raw(b: Bytes, is_384: bool) -> Bytes {
    let stp = __mem.stack_alloc(64)
    if is_384 {
        __mem.store_i64(stp, 0,  0xcbbb9d5dc1059ed8); __mem.store_i64(stp, 8,  0x629a292a367cd507)
        __mem.store_i64(stp, 16, 0x9159015a3070dd17); __mem.store_i64(stp, 24, 0x152fecd8f70e5939)
        __mem.store_i64(stp, 32, 0x67332667ffc00b31); __mem.store_i64(stp, 40, 0x8eb44a8768581511)
        __mem.store_i64(stp, 48, 0xdb0c2e0d64f98fa7); __mem.store_i64(stp, 56, 0x47b5481dbefa4fa4)
    } else {
        __mem.store_i64(stp, 0,  0x6a09e667f3bcc908); __mem.store_i64(stp, 8,  0xbb67ae8584caa73b)
        __mem.store_i64(stp, 16, 0x3c6ef372fe94f82b); __mem.store_i64(stp, 24, 0xa54ff53a5f1d36f1)
        __mem.store_i64(stp, 32, 0x510e527fade682d1); __mem.store_i64(stp, 40, 0x9b05688c2b3e6c1f)
        __mem.store_i64(stp, 48, 0x1f83d9abfb41bd6b); __mem.store_i64(stp, 56, 0x5be0cd19137e2179)
    }

    let n = b.len()
    let dp = __mem.load_i64(__mem.ptr_of(b), 0)
    let nblocks = n >> 7
    if nblocks > 0 {
        sha512_compress_blocks(stp, dp, nblocks)
    }

    let off = nblocks << 7
    let rem = n - off
    let pad_len = if rem < 112 { 128 } else { 256 }
    let padp = __mem.stack_alloc(256)
    __mem.memset(padp, 0, pad_len)
    if rem > 0 {
        __mem.memcpy(padp, dp + off, rem)
    }
    __mem.store_u8(padp, rem, 0x80)
    __mem.store_i64(padp, pad_len - 16, bits.bswap64(bits.lshr(n, 61)))
    __mem.store_i64(padp, pad_len - 8,  bits.bswap64(n << 3))
    sha512_compress_blocks(stp, padp, pad_len >> 7)

    let words = if is_384 { 6 } else { 8 }
    var out = Bytes.with_capacity(words << 3)
    var i: i64 = 0
    while i < words {
        out.push_u64_be(__mem.load_i64(stp, i << 3))
        i += 1
    }
    out
}

/// Computes the 48-byte raw SHA-384 digest of `b` (FIPS 180-4).
pub fn sha384_raw(b: Bytes) -> Bytes {
    sha512_family_raw(b, true)
}

/// Computes the 96-character lowercase hex SHA-384 digest of `b`.
pub fn sha384_bytes(b: Bytes) -> str {
    cp_hex_encode(sha384_raw(b))
}

/// Computes the 96-character lowercase hex SHA-384 digest of `s`.
pub fn sha384_str(s: str) -> str {
    cp_hex_encode(sha384_raw(Bytes.from_str(s)))
}

/// Computes the 64-byte raw SHA-512 digest of `b` (FIPS 180-4).
pub fn sha512_raw(b: Bytes) -> Bytes {
    sha512_family_raw(b, false)
}

/// Computes the 128-character lowercase hex SHA-512 digest of `b`.
pub fn sha512_bytes(b: Bytes) -> str {
    cp_hex_encode(sha512_raw(b))
}

/// Computes the 128-character lowercase hex SHA-512 digest of `s`.
pub fn sha512_str(s: str) -> str {
    cp_hex_encode(sha512_raw(Bytes.from_str(s)))
}

// ===========================================================================
// 4. BLAKE3 (Official Specification — Streaming, Multi-Chunk Merkle Tree, XOF)
// ===========================================================================

const B3_IV0: i64 = 0x6a09e667
const B3_IV1: i64 = 0xbb67ae85
const B3_IV2: i64 = 0x3c6ef372
const B3_IV3: i64 = 0xa54ff53a
const B3_IV4: i64 = 0x510e527f
const B3_IV5: i64 = 0x9b05688c
const B3_IV6: i64 = 0x1f83d9ab
const B3_IV7: i64 = 0x5be0cd19

const B3_CHUNK_START: i64         = 1
const B3_CHUNK_END: i64           = 2
const B3_PARENT: i64              = 4
const B3_ROOT: i64                = 8
const B3_KEYED_HASH: i64          = 16
const B3_DERIVE_KEY_CONTEXT: i64  = 32
const B3_DERIVE_KEY_MATERIAL: i64 = 64

@inline
fn b3_g(mut s: Vec[i64], a: i64, b: i64, c: i64, d: i64, mx: i64, my: i64) {
    s[a] = (s[a] + s[b] + mx) & 0xffffffff
    s[d] = bits.rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff
    s[b] = bits.rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xffffffff
    s[d] = bits.rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff
    s[b] = bits.rotr32(s[b] ^ s[c], 7)
}

@hot
fn b3_compress(cv: Vec[i64], m_in: Vec[i64], counter: i64, block_len: i64, flags: i64, mut out: Vec[i64]) {
    var m = Vec[i64].zeroed(16)
    var i: i64 = 0
    while i < 16 {
        m[i] = m_in[i]
        i += 1
    }

    out[0] = cv[0]; out[1] = cv[1]; out[2] = cv[2]; out[3] = cv[3]
    out[4] = cv[4]; out[5] = cv[5]; out[6] = cv[6]; out[7] = cv[7]
    out[8]  = B3_IV0
    out[9]  = B3_IV1
    out[10] = B3_IV2
    out[11] = B3_IV3
    out[12] = counter & 0xffffffff
    out[13] = bits.lshr(counter, 32) & 0xffffffff
    out[14] = block_len & 0xffffffff
    out[15] = flags & 0xffffffff

    var r: i64 = 0
    while r < 7 {
        // Column quarter-rounds
        b3_g(mut out, 0, 4, 8,  12, m[0],  m[1])
        b3_g(mut out, 1, 5, 9,  13, m[2],  m[3])
        b3_g(mut out, 2, 6, 10, 14, m[4],  m[5])
        b3_g(mut out, 3, 7, 11, 15, m[6],  m[7])
        // Diagonal quarter-rounds
        b3_g(mut out, 0, 5, 10, 15, m[8],  m[9])
        b3_g(mut out, 1, 6, 11, 12, m[10], m[11])
        b3_g(mut out, 2, 7, 8,  13, m[12], m[13])
        b3_g(mut out, 3, 4, 9,  14, m[14], m[15])

        if r < 6 {
            // Official message word permutation: [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
            let p0  = m[2];  let p1  = m[6];  let p2  = m[3];  let p3  = m[10]
            let p4  = m[7];  let p5  = m[0];  let p6  = m[4];  let p7  = m[13]
            let p8  = m[1];  let p9  = m[11]; let p10 = m[12]; let p11 = m[5]
            let p12 = m[9];  let p13 = m[14]; let p14 = m[15]; let p15 = m[8]
            m[0]  = p0;  m[1]  = p1;  m[2]  = p2;  m[3]  = p3
            m[4]  = p4;  m[5]  = p5;  m[6]  = p6;  m[7]  = p7
            m[8]  = p8;  m[9]  = p9;  m[10] = p10; m[11] = p11
            m[12] = p12; m[13] = p13; m[14] = p14; m[15] = p15
        }
        r += 1
    }

    i = 0
    while i < 8 {
        out[i] = out[i] ^ out[i + 8]
        out[i + 8] = out[i + 8] ^ cv[i]
        i += 1
    }
}

fn b3_load_block_words(buf: Bytes, buf_len: i64, mut words: Vec[i64]) {
    var padded = Bytes.zeroed(64)
    var i: i64 = 0
    while i < buf_len {
        padded[i] = buf[i]
        i += 1
    }
    i = 0
    while i < 16 {
        words[i] = padded.read_u32_le(i << 2)
        i += 1
    }
}

/// Incremental streaming BLAKE3 hasher supporting default hash, keyed MAC,
/// key derivation (`derive_key`), multi-chunk Merkle tree hashing, and arbitrary-length XOF output.
pub struct Blake3 {
    pub k0: i64, pub k1: i64, pub k2: i64, pub k3: i64,
    pub k4: i64, pub k5: i64, pub k6: i64, pub k7: i64,
    pub cv0: i64, pub cv1: i64, pub cv2: i64, pub cv3: i64,
    pub cv4: i64, pub cv5: i64, pub cv6: i64, pub cv7: i64,
    pub chunk_counter: i64,
    pub blocks_compressed: i64,
    pub buf_len: i64,
    pub flags: i64,
    pub cv_stack_len: i64,
    pub buf: Bytes,
    pub cv_stack: Vec[i64],
}

impl Blake3 {
    /// Creates a new default BLAKE3 streaming hasher.
    pub fn new() -> Blake3 {
        Blake3 {
            k0: B3_IV0, k1: B3_IV1, k2: B3_IV2, k3: B3_IV3,
            k4: B3_IV4, k5: B3_IV5, k6: B3_IV6, k7: B3_IV7,
            cv0: B3_IV0, cv1: B3_IV1, cv2: B3_IV2, cv3: B3_IV3,
            cv4: B3_IV4, cv5: B3_IV5, cv6: B3_IV6, cv7: B3_IV7,
            chunk_counter: 0,
            blocks_compressed: 0,
            buf_len: 0,
            flags: 0,
            cv_stack_len: 0,
            buf: Bytes.zeroed(64),
            cv_stack: Vec[i64].zeroed(432),
        }
    }

    /// Creates a new keyed BLAKE3 streaming hasher using 32-byte `key32`.
    pub fn new_keyed(key32: Bytes) -> Blake3 {
        assert key32.len() == 32
        let w0 = key32.read_u32_le(0);  let w1 = key32.read_u32_le(4)
        let w2 = key32.read_u32_le(8);  let w3 = key32.read_u32_le(12)
        let w4 = key32.read_u32_le(16); let w5 = key32.read_u32_le(20)
        let w6 = key32.read_u32_le(24); let w7 = key32.read_u32_le(28)
        Blake3 {
            k0: w0, k1: w1, k2: w2, k3: w3,
            k4: w4, k5: w5, k6: w6, k7: w7,
            cv0: w0, cv1: w1, cv2: w2, cv3: w3,
            cv4: w4, cv5: w5, cv6: w6, cv7: w7,
            chunk_counter: 0,
            blocks_compressed: 0,
            buf_len: 0,
            flags: B3_KEYED_HASH,
            cv_stack_len: 0,
            buf: Bytes.zeroed(64),
            cv_stack: Vec[i64].zeroed(432),
        }
    }

    /// Creates a new BLAKE3 key-derivation streaming hasher for domain-separation `context`.
    pub fn new_derive_key(context: str) -> Blake3 {
        var ctx_hasher = Blake3 {
            k0: B3_IV0, k1: B3_IV1, k2: B3_IV2, k3: B3_IV3,
            k4: B3_IV4, k5: B3_IV5, k6: B3_IV6, k7: B3_IV7,
            cv0: B3_IV0, cv1: B3_IV1, cv2: B3_IV2, cv3: B3_IV3,
            cv4: B3_IV4, cv5: B3_IV5, cv6: B3_IV6, cv7: B3_IV7,
            chunk_counter: 0,
            blocks_compressed: 0,
            buf_len: 0,
            flags: B3_DERIVE_KEY_CONTEXT,
            cv_stack_len: 0,
            buf: Bytes.zeroed(64),
            cv_stack: Vec[i64].zeroed(432),
        }
        ctx_hasher.update_str(context)
        let ctx_key = ctx_hasher.finalize()
        let w0 = ctx_key.read_u32_le(0);  let w1 = ctx_key.read_u32_le(4)
        let w2 = ctx_key.read_u32_le(8);  let w3 = ctx_key.read_u32_le(12)
        let w4 = ctx_key.read_u32_le(16); let w5 = ctx_key.read_u32_le(20)
        let w6 = ctx_key.read_u32_le(24); let w7 = ctx_key.read_u32_le(28)
        Blake3 {
            k0: w0, k1: w1, k2: w2, k3: w3,
            k4: w4, k5: w5, k6: w6, k7: w7,
            cv0: w0, cv1: w1, cv2: w2, cv3: w3,
            cv4: w4, cv5: w5, cv6: w6, cv7: w7,
            chunk_counter: 0,
            blocks_compressed: 0,
            buf_len: 0,
            flags: B3_DERIVE_KEY_MATERIAL,
            cv_stack_len: 0,
            buf: Bytes.zeroed(64),
            cv_stack: Vec[i64].zeroed(432),
        }
    }

    @inline
    fn chunk_len(self) -> i64 {
        (self.blocks_compressed << 6) + self.buf_len
    }

    @inline
    fn start_flag(self) -> i64 {
        if self.blocks_compressed == 0 { B3_CHUNK_START } else { 0 }
    }

    fn finish_chunk_and_merge(mut self) {
        var cv = Vec[i64].zeroed(8)
        cv[0] = self.cv0; cv[1] = self.cv1; cv[2] = self.cv2; cv[3] = self.cv3
        cv[4] = self.cv4; cv[5] = self.cv5; cv[6] = self.cv6; cv[7] = self.cv7

        var m = Vec[i64].zeroed(16)
        b3_load_block_words(self.buf, self.buf_len, mut m)

        var st = Vec[i64].zeroed(16)
        let fl = self.flags | self.start_flag() | B3_CHUNK_END
        b3_compress(cv, m, self.chunk_counter, self.buf_len, fl, mut st)

        var new_cv = Vec[i64].zeroed(8)
        var i: i64 = 0
        while i < 8 {
            new_cv[i] = st[i]
            i += 1
        }

        var key_w = Vec[i64].zeroed(8)
        key_w[0] = self.k0; key_w[1] = self.k1; key_w[2] = self.k2; key_w[3] = self.k3
        key_w[4] = self.k4; key_w[5] = self.k5; key_w[6] = self.k6; key_w[7] = self.k7

        let total_chunks = self.chunk_counter + 1
        var tc = total_chunks
        while (tc & 1) == 0 {
            self.cv_stack_len -= 1
            let base = self.cv_stack_len << 3
            i = 0
            while i < 8 {
                m[i] = self.cv_stack[base + i]
                m[i + 8] = new_cv[i]
                i += 1
            }
            b3_compress(key_w, m, 0, 64, B3_PARENT | self.flags, mut st)
            i = 0
            while i < 8 {
                new_cv[i] = st[i]
                i += 1
            }
            tc = bits.lshr(tc, 1)
        }

        let push_base = self.cv_stack_len << 3
        i = 0
        while i < 8 {
            self.cv_stack[push_base + i] = new_cv[i]
            i += 1
        }
        self.cv_stack_len += 1

        // Reset chunk state for the next chunk
        self.cv0 = self.k0; self.cv1 = self.k1; self.cv2 = self.k2; self.cv3 = self.k3
        self.cv4 = self.k4; self.cv5 = self.k5; self.cv6 = self.k6; self.cv7 = self.k7
        self.chunk_counter = total_chunks
        self.blocks_compressed = 0
        self.buf_len = 0
    }

    fn compress_full_buf_in_chunk(mut self) {
        var cv = Vec[i64].zeroed(8)
        cv[0] = self.cv0; cv[1] = self.cv1; cv[2] = self.cv2; cv[3] = self.cv3
        cv[4] = self.cv4; cv[5] = self.cv5; cv[6] = self.cv6; cv[7] = self.cv7

        var m = Vec[i64].zeroed(16)
        var i: i64 = 0
        while i < 16 {
            m[i] = self.buf.read_u32_le(i << 2)
            i += 1
        }

        var st = Vec[i64].zeroed(16)
        let fl = self.flags | self.start_flag()
        b3_compress(cv, m, self.chunk_counter, 64, fl, mut st)

        self.cv0 = st[0]; self.cv1 = st[1]; self.cv2 = st[2]; self.cv3 = st[3]
        self.cv4 = st[4]; self.cv5 = st[5]; self.cv6 = st[6]; self.cv7 = st[7]
        self.blocks_compressed += 1
        self.buf_len = 0
    }

    /// Feeds `len` bytes from `data[off..off+len]` into the BLAKE3 Merkle tree.
    pub fn update_slice(mut self, data: Bytes, off: i64, len: i64) {
        if len <= 0 { return }
        var pos = off
        let end = off + len
        while pos < end {
            if self.chunk_len() == 1024 {
                self.finish_chunk_and_merge()
            }
            let chunk_space = 1024 - self.chunk_len()
            let rem = end - pos
            let ctake = if rem < chunk_space { rem } else { chunk_space }
            let sub_end = pos + ctake
            while pos < sub_end {
                if self.buf_len == 64 {
                    self.compress_full_buf_in_chunk()
                }
                let want = 64 - self.buf_len
                let avail = sub_end - pos
                let ncopy = if avail < want { avail } else { want }
                var i: i64 = 0
                while i < ncopy {
                    self.buf[self.buf_len + i] = data[pos + i]
                    i += 1
                }
                self.buf_len += ncopy
                pos += ncopy
            }
        }
    }

    /// Feeds all bytes of `data` into the BLAKE3 hasher.
    pub fn update(mut self, data: Bytes) {
        self.update_slice(data, 0, data.len())
    }

    /// Feeds all UTF-8 bytes of `s` into the BLAKE3 hasher.
    pub fn update_str(mut self, s: str) {
        if str.len(s) == 0 { return }
        let b = Bytes.from_str(s)
        self.update_slice(b, 0, b.len())
    }

    /// Extracts `out_len` XOF output bytes without mutating `self`.
    pub fn finalize_xof(self, out_len: i64) -> Bytes {
        if out_len <= 0 { return Bytes.new() }

        var out_cv = Vec[i64].zeroed(8)
        out_cv[0] = self.cv0; out_cv[1] = self.cv1; out_cv[2] = self.cv2; out_cv[3] = self.cv3
        out_cv[4] = self.cv4; out_cv[5] = self.cv5; out_cv[6] = self.cv6; out_cv[7] = self.cv7

        var out_m = Vec[i64].zeroed(16)
        b3_load_block_words(self.buf, self.buf_len, mut out_m)
        var out_ctr = self.chunk_counter
        var out_blen = self.buf_len
        var out_flags = self.flags | self.start_flag() | B3_CHUNK_END

        var key_w = Vec[i64].zeroed(8)
        key_w[0] = self.k0; key_w[1] = self.k1; key_w[2] = self.k2; key_w[3] = self.k3
        key_w[4] = self.k4; key_w[5] = self.k5; key_w[6] = self.k6; key_w[7] = self.k7

        var st = Vec[i64].zeroed(16)
        var remaining = self.cv_stack_len
        while remaining > 0 {
            remaining -= 1
            b3_compress(out_cv, out_m, out_ctr, out_blen, out_flags, mut st)
            let base = remaining << 3
            var i: i64 = 0
            while i < 8 {
                out_m[i] = self.cv_stack[base + i]
                out_m[i + 8] = st[i]
                out_cv[i] = key_w[i]
                i += 1
            }
            out_ctr = 0
            out_blen = 64
            out_flags = B3_PARENT | self.flags
        }

        var result = Bytes.with_capacity(out_len)
        var blk_ctr: i64 = 0
        while result.len() < out_len {
            b3_compress(out_cv, out_m, blk_ctr, out_blen, out_flags | B3_ROOT, mut st)
            var i: i64 = 0
            while i < 16 && result.len() < out_len {
                let w = st[i]
                let need = out_len - result.len()
                if need >= 4 {
                    result.push_u32_le(w)
                } else {
                    if need >= 1 { result.push(w & 255) }
                    if need >= 2 { result.push((w >> 8) & 255) }
                    if need >= 3 { result.push((w >> 16) & 255) }
                }
                i += 1
            }
            blk_ctr += 1
        }
        result
    }

    /// Returns the standard 32-byte raw BLAKE3 digest without mutating `self`.
    pub fn finalize(self) -> Bytes {
        self.finalize_xof(32)
    }

    /// Returns the 64-character lowercase hex BLAKE3 digest without mutating `self`.
    pub fn finalize_hex(self) -> str {
        cp_hex_encode(self.finalize_xof(32))
    }
}

/// Computes the 32-byte raw BLAKE3 digest of `b`.
pub fn blake3_raw(b: Bytes) -> Bytes {
    var h = Blake3.new()
    h.update(b)
    h.finalize()
}

/// Computes the 64-character lowercase hex BLAKE3 digest of `b`.
pub fn blake3_bytes(b: Bytes) -> str {
    cp_hex_encode(blake3_raw(b))
}

/// Computes the 64-character lowercase hex BLAKE3 digest of `s`.
pub fn blake3_str(s: str) -> str {
    var h = Blake3.new()
    h.update_str(s)
    h.finalize_hex()
}

/// Computes the 32-byte keyed BLAKE3 MAC of `b` with 32-byte `key32`.
pub fn blake3_keyed(key32: Bytes, b: Bytes) -> Bytes {
    var h = Blake3.new_keyed(key32)
    h.update(b)
    h.finalize()
}

/// Derives a 32-byte key from domain-separation `ctx` and `material` using BLAKE3 `derive_key`.
pub fn blake3_derive_key(ctx: str, material: Bytes) -> Bytes {
    var h = Blake3.new_derive_key(ctx)
    h.update(material)
    h.finalize()
}

// ===========================================================================
// 5. HMAC-SHA256 / HMAC-SHA384 / HMAC-SHA512 (RFC 2104 / RFC 4231)
// ===========================================================================

/// Computes the 32-byte raw HMAC-SHA256 of `msg` with `key`.
pub fn hmac_sha256_raw(key: Bytes, msg: Bytes) -> Bytes {
    var kblock = Bytes.zeroed(64)
    if key.len() > 64 {
        let kh = sha256_raw(key)
        var i: i64 = 0
        while i < 32 { kblock[i] = kh[i]; i += 1 }
    } else {
        var i: i64 = 0
        let kl = key.len()
        while i < kl { kblock[i] = key[i]; i += 1 }
    }

    var ipad = Bytes.zeroed(64)
    var opad = Bytes.zeroed(64)
    var i: i64 = 0
    while i < 64 {
        ipad[i] = kblock[i] ^ 0x36
        opad[i] = kblock[i] ^ 0x5c
        i += 1
    }

    var inner = Sha256.new()
    inner.update(ipad)
    inner.update(msg)
    let idig = inner.finalize()

    var outer = Sha256.new()
    outer.update(opad)
    outer.update(idig)
    outer.finalize()
}

/// Computes the 64-character lowercase hex HMAC-SHA256 of `msg` with `key`.
pub fn hmac_sha256_str(key: str, msg: str) -> str {
    cp_hex_encode(hmac_sha256_raw(Bytes.from_str(key), Bytes.from_str(msg)))
}

fn hmac_sha512_family_raw(key: Bytes, msg: Bytes, is_384: bool) -> Bytes {
    var kblock = Bytes.zeroed(128)
    if key.len() > 128 {
        let kh = sha512_family_raw(key, is_384)
        let khl = kh.len()
        var i: i64 = 0
        while i < khl { kblock[i] = kh[i]; i += 1 }
    } else {
        let kl = key.len()
        var i: i64 = 0
        while i < kl { kblock[i] = key[i]; i += 1 }
    }

    var ipad = Bytes.zeroed(128)
    var opad = Bytes.zeroed(128)
    var i: i64 = 0
    while i < 128 {
        ipad[i] = kblock[i] ^ 0x36
        opad[i] = kblock[i] ^ 0x5c
        i += 1
    }

    var inner = if is_384 { Sha512.new_384() } else { Sha512.new() }
    inner.update(ipad)
    inner.update(msg)
    let idig = inner.finalize()

    var outer = if is_384 { Sha512.new_384() } else { Sha512.new() }
    outer.update(opad)
    outer.update(idig)
    outer.finalize()
}

/// Computes the 48-byte raw HMAC-SHA384 of `msg` with `key`.
pub fn hmac_sha384_raw(key: Bytes, msg: Bytes) -> Bytes {
    hmac_sha512_family_raw(key, msg, true)
}

/// Computes the 64-byte raw HMAC-SHA512 of `msg` with `key`.
pub fn hmac_sha512_raw(key: Bytes, msg: Bytes) -> Bytes {
    hmac_sha512_family_raw(key, msg, false)
}

// ===========================================================================
// 6. BLAKE2b (RFC 7693) & Argon2id Password Hashing (RFC 9106)
// ===========================================================================

static mut g_b2b_once: i64 = 0
static mut g_b2b_iv: Vec[i64] = 0
static mut g_b2b_sigma: Vec[i64] = 0

fn build_blake2b_tables() {
    g_b2b_iv = Vec[i64].zeroed(8)
    g_b2b_iv[0] = 0x6a09e667f3bcc908; g_b2b_iv[1] = 0xbb67ae8584caa73b
    g_b2b_iv[2] = 0x3c6ef372fe94f82b; g_b2b_iv[3] = 0xa54ff53a5f1d36f1
    g_b2b_iv[4] = 0x510e527fade682d1; g_b2b_iv[5] = 0x9b05688c2b3e6c1f
    g_b2b_iv[6] = 0x1f83d9abfb41bd6b; g_b2b_iv[7] = 0x5be0cd19137e2179

    g_b2b_sigma = Vec[i64].zeroed(192)
    // 12 rows of 16 indices (rows 10 and 11 repeat rows 0 and 1)
    let r0  = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    let r1  = [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]
    let r2  = [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4]
    let r3  = [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8]
    let r4  = [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13]
    let r5  = [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9]
    let r6  = [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11]
    let r7  = [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10]
    let r8  = [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5]
    let r9  = [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
    var j: i64 = 0
    while j < 16 {
        g_b2b_sigma[0   + j] = r0[j]
        g_b2b_sigma[16  + j] = r1[j]
        g_b2b_sigma[32  + j] = r2[j]
        g_b2b_sigma[48  + j] = r3[j]
        g_b2b_sigma[64  + j] = r4[j]
        g_b2b_sigma[80  + j] = r5[j]
        g_b2b_sigma[96  + j] = r6[j]
        g_b2b_sigma[112 + j] = r7[j]
        g_b2b_sigma[128 + j] = r8[j]
        g_b2b_sigma[144 + j] = r9[j]
        g_b2b_sigma[160 + j] = r0[j]
        g_b2b_sigma[176 + j] = r1[j]
        j += 1
    }
}

@inline
fn ensure_blake2b_tables() {
    let once = __mem.addr_of(g_b2b_once)
    if __atomic.load(once, 2) == 2 { return }
    let build: fn() = build_blake2b_tables
    build_tables_once(once, build)
}

@inline
fn b2b_g(mut v: Vec[i64], a: i64, b: i64, c: i64, d: i64, x: i64, y: i64) {
    v[a] = bits.add_wrap(bits.add_wrap(v[a], v[b]), x)
    v[d] = bits.rotr(v[d] ^ v[a], 32)
    v[c] = bits.add_wrap(v[c], v[d])
    v[b] = bits.rotr(v[b] ^ v[c], 24)
    v[a] = bits.add_wrap(bits.add_wrap(v[a], v[b]), y)
    v[d] = bits.rotr(v[d] ^ v[a], 16)
    v[c] = bits.add_wrap(v[c], v[d])
    v[b] = bits.rotr(v[b] ^ v[c], 63)
}

@hot
fn b2b_compress(mut h: Vec[i64], blk: Bytes, off: i64, t_lo: i64, is_last: bool, mut m: Vec[i64], mut v: Vec[i64]) {
    var i: i64 = 0
    while i < 16 {
        m[i] = blk.read_u64_le(off + (i << 3))
        i += 1
    }
    i = 0
    while i < 8 {
        v[i] = h[i]
        v[i + 8] = g_b2b_iv[i]
        i += 1
    }
    v[12] = v[12] ^ t_lo
    if is_last {
        v[14] = v[14] ^ -1
    }

    var r: i64 = 0
    while r < 12 {
        let s = r << 4
        b2b_g(mut v, 0, 4, 8,  12, m[g_b2b_sigma[s]],      m[g_b2b_sigma[s + 1]])
        b2b_g(mut v, 1, 5, 9,  13, m[g_b2b_sigma[s + 2]],  m[g_b2b_sigma[s + 3]])
        b2b_g(mut v, 2, 6, 10, 14, m[g_b2b_sigma[s + 4]],  m[g_b2b_sigma[s + 5]])
        b2b_g(mut v, 3, 7, 11, 15, m[g_b2b_sigma[s + 6]],  m[g_b2b_sigma[s + 7]])
        b2b_g(mut v, 0, 5, 10, 15, m[g_b2b_sigma[s + 8]],  m[g_b2b_sigma[s + 9]])
        b2b_g(mut v, 1, 6, 11, 12, m[g_b2b_sigma[s + 10]], m[g_b2b_sigma[s + 11]])
        b2b_g(mut v, 2, 7, 8,  13, m[g_b2b_sigma[s + 12]], m[g_b2b_sigma[s + 13]])
        b2b_g(mut v, 3, 4, 9,  14, m[g_b2b_sigma[s + 14]], m[g_b2b_sigma[s + 15]])
        r += 1
    }

    i = 0
    while i < 8 {
        h[i] = h[i] ^ v[i] ^ v[i + 8]
        i += 1
    }
}

/// Computes unkeyed RFC 7693 BLAKE2b digest of `data` with output length `out_len` (1..64 bytes).
pub fn blake2b_raw(data: Bytes, out_len: i64) -> Bytes {
    assert out_len >= 1 && out_len <= 64
    ensure_blake2b_tables()
    var h = Vec[i64].zeroed(8)
    var i: i64 = 0
    while i < 8 {
        h[i] = g_b2b_iv[i]
        i += 1
    }
    h[0] = h[0] ^ 0x01010000 ^ out_len

    var m = Vec[i64].zeroed(16)
    var v = Vec[i64].zeroed(16)
    let n = data.len()
    var off: i64 = 0
    while n - off > 128 {
        b2b_compress(mut h, data, off, off + 128, false, mut m, mut v)
        off += 128
    }

    var last = Bytes.zeroed(128)
    let rem = n - off
    i = 0
    while i < rem {
        last[i] = data[off + i]
        i += 1
    }
    b2b_compress(mut h, last, 0, n, true, mut m, mut v)

    var out = Bytes.with_capacity(out_len)
    i = 0
    while i < 8 && out.len() < out_len {
        let w = h[i]
        let need = out_len - out.len()
        if need >= 8 {
            out.push_u64_le(w)
        } else {
            var j: i64 = 0
            while j < need {
                out.push(bits.lshr(w, j << 3) & 255)
                j += 1
            }
        }
        i += 1
    }
    out
}

// RFC 9106 §3.3 variable-length hash H'(tau, data)
fn argon2_h_prime(tau: i64, data: Bytes) -> Bytes {
    var msg = Bytes.with_capacity(4 + data.len())
    msg.push_u32_le(tau)
    msg.push_bytes(data)
    if tau <= 64 {
        return blake2b_raw(msg, tau)
    }
    let r = ((tau + 31) / 32) - 2
    var out = Bytes.with_capacity(tau)
    var cur = blake2b_raw(msg, 64)
    out.push_bytes_slice(cur, 0, 32)
    var k: i64 = 2
    while k <= r {
        let nxt = blake2b_raw(cur, 64)
        out.push_bytes_slice(nxt, 0, 32)
        cur.clear()
        cur.push_bytes(nxt)
        k += 1
    }
    let last_len = tau - (r * 32)
    let fin = blake2b_raw(cur, last_len)
    out.push_bytes(fin)
    out
}

@inline
fn argon2_fblamka(x: i64, y: i64) -> i64 {
    let xy = bits.mul_wrap(x & 0xffffffff, y & 0xffffffff)
    bits.add_wrap(bits.add_wrap(x, y), xy << 1)
}

@inline
fn argon2_gb(mut b: Vec[i64], ia: i64, ib: i64, ic: i64, id: i64) {
    var a = b[ia]; var bv = b[ib]; var c = b[ic]; var d = b[id]
    a = argon2_fblamka(a, bv); d = bits.rotr(d ^ a, 32)
    c = argon2_fblamka(c, d);  bv = bits.rotr(bv ^ c, 24)
    a = argon2_fblamka(a, bv); d = bits.rotr(d ^ a, 16)
    c = argon2_fblamka(c, d);  bv = bits.rotr(bv ^ c, 63)
    b[ia] = a; b[ib] = bv; b[ic] = c; b[id] = d
}

@inline
fn argon2_perm16(mut b: Vec[i64],
    i0: i64, i1: i64, i2: i64, i3: i64,
    i4: i64, i5: i64, i6: i64, i7: i64,
    i8: i64, i9: i64, i10: i64, i11: i64,
    i12: i64, i13: i64, i14: i64, i15: i64) {
    argon2_gb(mut b, i0, i4, i8,  i12)
    argon2_gb(mut b, i1, i5, i9,  i13)
    argon2_gb(mut b, i2, i6, i10, i14)
    argon2_gb(mut b, i3, i7, i11, i15)
    argon2_gb(mut b, i0, i5, i10, i15)
    argon2_gb(mut b, i1, i6, i11, i12)
    argon2_gb(mut b, i2, i7, i8,  i13)
    argon2_gb(mut b, i3, i4, i9,  i14)
}

// Argon2 block compression G(X, Y) -> Z (all 128-word blocks in flat Vec[i64]).
// If `do_xor` is true (pass > 0 in v1.3), XORs result into dst_off; else overwrites.
@hot
fn argon2_compress_block(
    mut mem: Vec[i64], dst_off: i64,
    x_src: Vec[i64], x_off: i64,
    y_src: Vec[i64], y_off: i64,
    do_xor: bool,
    mut rbuf: Vec[i64], mut zbuf: Vec[i64]) {
    var i: i64 = 0
    while i < 128 {
        let r = x_src[x_off + i] ^ y_src[y_off + i]
        rbuf[i] = r
        zbuf[i] = r
        i += 1
    }

    // Apply P to each of the 8 rows (16 u64 words per row)
    var row: i64 = 0
    while row < 8 {
        let o = row << 4
        argon2_perm16(mut zbuf,
            o,      o + 1,  o + 2,  o + 3,
            o + 4,  o + 5,  o + 6,  o + 7,
            o + 8,  o + 9,  o + 10, o + 11,
            o + 12, o + 13, o + 14, o + 15)
        row += 1
    }

    // Apply P to each of the 8 columns (pairs of 2 u64 words per row)
    var col: i64 = 0
    while col < 8 {
        let c = col << 1
        argon2_perm16(mut zbuf,
            c,       c + 1,   c + 16,  c + 17,
            c + 32,  c + 33,  c + 48,  c + 49,
            c + 64,  c + 65,  c + 80,  c + 81,
            c + 96,  c + 97,  c + 112, c + 113)
        col += 1
    }

    if do_xor {
        i = 0
        while i < 128 {
            mem[dst_off + i] = mem[dst_off + i] ^ zbuf[i] ^ rbuf[i]
            i += 1
        }
    } else {
        i = 0
        while i < 128 {
            mem[dst_off + i] = zbuf[i] ^ rbuf[i]
            i += 1
        }
    }
}

fn argon2_next_addresses(
    mut addr_in: Vec[i64],
    mut addr_tmp: Vec[i64],
    mut addr_out: Vec[i64],
    zero_blk: Vec[i64],
    mut rbuf: Vec[i64],
    mut zbuf: Vec[i64]) {
    addr_in[6] += 1
    argon2_compress_block(mut addr_tmp, 0, zero_blk, 0, addr_in, 0, false, mut rbuf, mut zbuf)
    argon2_compress_block(mut addr_out, 0, zero_blk, 0, addr_tmp, 0, false, mut rbuf, mut zbuf)
}

/// Full RFC 9106 Argon2id (v=0x13) KDF supporting optional `secret` (K) and `assoc_data` (X).
pub fn argon2id_raw_full(
    password: Bytes, salt: Bytes, secret: Bytes, assoc_data: Bytes,
    mem_kib: i64, iterations: i64, parallelism: i64, out_len: i64) -> Bytes {
    if parallelism < 1 || out_len < 4 || iterations < 1 || mem_kib < 8 * parallelism {
        return Bytes.new()
    }
    ensure_blake2b_tables()

    // 1. Compute H_0 (64 bytes)
    var h0_in = Bytes.with_capacity(40 + password.len() + salt.len() + secret.len() + assoc_data.len())
    h0_in.push_u32_le(parallelism)
    h0_in.push_u32_le(out_len)
    h0_in.push_u32_le(mem_kib)
    h0_in.push_u32_le(iterations)
    h0_in.push_u32_le(0x13) // version 19
    h0_in.push_u32_le(2)    // Argon2id
    h0_in.push_u32_le(password.len())
    h0_in.push_bytes(password)
    h0_in.push_u32_le(salt.len())
    h0_in.push_bytes(salt)
    h0_in.push_u32_le(secret.len())
    h0_in.push_bytes(secret)
    h0_in.push_u32_le(assoc_data.len())
    h0_in.push_bytes(assoc_data)
    let h0 = blake2b_raw(h0_in, 64)

    // 2. Allocate m' blocks (each 1024 bytes = 128 u64 words)
    let m_prime = 4 * parallelism * (mem_kib / (4 * parallelism))
    let q = m_prime / parallelism
    let sl = q / 4
    var mem = Vec[i64].zeroed(m_prime * 128)

    // Initialize B[lane][0] and B[lane][1]
    var init_in = Bytes.with_capacity(72)
    var lane: i64 = 0
    while lane < parallelism {
        var col: i64 = 0
        while col < 2 {
            init_in.clear()
            init_in.push_bytes(h0)
            init_in.push_u32_le(col)
            init_in.push_u32_le(lane)
            let blk = argon2_h_prime(1024, init_in)
            let base = (lane * q + col) * 128
            var w: i64 = 0
            while w < 128 {
                mem[base + w] = blk.read_u64_le(w << 3)
                w += 1
            }
            col += 1
        }
        lane += 1
    }

    // Scratch buffers for compression and data-independent address generation
    var rbuf = Vec[i64].zeroed(128)
    var zbuf = Vec[i64].zeroed(128)
    var zero_blk = Vec[i64].zeroed(128)
    var addr_in = Vec[i64].zeroed(128)
    var addr_tmp = Vec[i64].zeroed(128)
    var addr_out = Vec[i64].zeroed(128)
    var prev_blk = Vec[i64].zeroed(128)
    var ref_blk = Vec[i64].zeroed(128)

    // 3. Fill segments across passes and slices
    var pass: i64 = 0
    while pass < iterations {
        var slice: i64 = 0
        while slice < 4 {
            lane = 0
            while lane < parallelism {
                let data_indep = (pass == 0) && (slice < 2)
                let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 }
                if data_indep {
                    addr_in[0] = pass
                    addr_in[1] = lane
                    addr_in[2] = slice
                    addr_in[3] = m_prime
                    addr_in[4] = iterations
                    addr_in[5] = 2
                    addr_in[6] = 0
                    if pass == 0 && slice == 0 {
                        argon2_next_addresses(mut addr_in, mut addr_tmp, mut addr_out, zero_blk, mut rbuf, mut zbuf)
                    }
                }

                var idx = start_idx
                while idx < sl {
                    if data_indep && (idx & 127) == 0 {
                        argon2_next_addresses(mut addr_in, mut addr_tmp, mut addr_out, zero_blk, mut rbuf, mut zbuf)
                    }

                    let curr_col = slice * sl + idx
                    let prev_col = if curr_col == 0 { q - 1 } else { curr_col - 1 }
                    let prev_off = (lane * q + prev_col) * 128

                    let prand = if data_indep { addr_out[idx & 127] } else { mem[prev_off] }
                    let j1 = prand & 0xffffffff
                    let j2 = bits.lshr(prand, 32) & 0xffffffff

                    let ref_lane = if pass == 0 && slice == 0 { lane } else { bits.urem(j2, parallelism) }

                    var ref_area: i64 = 0
                    if pass == 0 {
                        if slice == 0 {
                            ref_area = idx - 1
                        } else if ref_lane == lane {
                            ref_area = slice * sl + idx - 1
                        } else {
                            ref_area = slice * sl - (if idx == 0 { 1 } else { 0 })
                        }
                    } else {
                        if ref_lane == lane {
                            ref_area = q - sl + idx - 1
                        } else {
                            ref_area = q - sl - (if idx == 0 { 1 } else { 0 })
                        }
                    }

                    let x = bits.lshr(bits.mul_wrap(j1, j1), 32)
                    let y = bits.lshr(bits.mul_wrap(ref_area, x), 32)
                    let rel_pos = ref_area - 1 - y
                    let start_pos = if pass == 0 || slice == 3 { 0 } else { (slice + 1) * sl }
                    let ref_col = (start_pos + rel_pos) % q
                    let ref_off = (ref_lane * q + ref_col) * 128
                    let dst_off = (lane * q + curr_col) * 128

                    // Copy prev and ref blocks out so `mut mem` has no overlapping borrow
                    var k: i64 = 0
                    while k < 128 {
                        prev_blk[k] = mem[prev_off + k]
                        ref_blk[k] = mem[ref_off + k]
                        k += 1
                    }
                    argon2_compress_block(mut mem, dst_off, prev_blk, 0, ref_blk, 0, pass > 0, mut rbuf, mut zbuf)

                    idx += 1
                }
                lane += 1
            }
            slice += 1
        }
        pass += 1
    }

    // 4. Finalize: XOR last block of every lane, then H'(out_len, C)
    var final_words = Vec[i64].zeroed(128)
    lane = 0
    while lane < parallelism {
        let off = (lane * q + (q - 1)) * 128
        var w: i64 = 0
        while w < 128 {
            final_words[w] = final_words[w] ^ mem[off + w]
            w += 1
        }
        lane += 1
    }

    var final_bytes = Bytes.with_capacity(1024)
    var w: i64 = 0
    while w < 128 {
        final_bytes.push_u64_le(final_words[w])
        w += 1
    }
    argon2_h_prime(out_len, final_bytes)
}

/// RFC 9106 Argon2id key derivation (`password`, `salt`, `mem_kib`, `iterations`, `parallelism`, `out_len`).
pub fn argon2id_raw(
    password: Bytes, salt: Bytes,
    mem_kib: i64, iterations: i64, parallelism: i64, out_len: i64) -> Bytes {
    let empty = Bytes.new()
    argon2id_raw_full(password, salt, empty, empty, mem_kib, iterations, parallelism, out_len)
}

/// Hashes `password` with Argon2id (`p=1`, `out_len=32`) and returns a standard PHC string:
/// `$argon2id$v=19$m=<mem_kib>,t=<iterations>,p=1$<salt_b64>$<hash_b64>`.
pub fn argon2id_hash_password(password: str, salt: Bytes, mem_kib: i64, iterations: i64) -> str {
    let tag = argon2id_raw(Bytes.from_str(password), salt, mem_kib, iterations, 1, 32)
    if tag.len() != 32 { return str.slice("", 0, 0) }
    var sb = StringBuilder.with_capacity(128)
    sb.push_byte(36)
    sb.push_str("argon2id")
    sb.push_byte(36)
    sb.push_str("v=19")
    sb.push_byte(36)
    sb.push_str("m=")
    sb.push_i64(mem_kib)
    sb.push_str(",t=")
    sb.push_i64(iterations)
    sb.push_str(",p=1")
    sb.push_byte(36)
    sb.push_str(cp_b64_nopad_encode(salt))
    sb.push_byte(36)
    sb.push_str(cp_b64_nopad_encode(tag))
    sb.finish()
}

fn parse_pos_u64_strict(s: str) -> i64 {
    let n = str.len(s)
    if n <= 0 || n > 12 { return -1 }
    var v: i64 = 0
    var i: i64 = 0
    while i < n {
        let ch = s[i]
        if ch < 48 || ch > 57 { return -1 }
        v = v * 10 + (ch - 48)
        i += 1
    }
    v
}

/// Verifies `password` against an Argon2id PHC string (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`)
/// in constant time.
pub fn argon2id_verify(password: str, phc_hash: str) -> bool {
    let parts = str.split(phc_hash, str.from_byte(36))
    // Expected: ["", "argon2id", "v=19", "m=...,t=...,p=...", "<salt>", "<tag>"]
    if parts.len() != 6 { return false }
    if !str.eq(parts[0], "") { return false }
    if !str.eq(parts[1], "argon2id") { return false }
    if !str.eq(parts[2], "v=19") { return false }

    let params = str.split(parts[3], ",")
    if params.len() != 3 { return false }
    if !str.starts_with(params[0], "m=") { return false }
    if !str.starts_with(params[1], "t=") { return false }
    if !str.starts_with(params[2], "p=") { return false }

    let mem_kib = parse_pos_u64_strict(str.slice(params[0], 2, str.len(params[0])))
    let iters   = parse_pos_u64_strict(str.slice(params[1], 2, str.len(params[1])))
    let lanes   = parse_pos_u64_strict(str.slice(params[2], 2, str.len(params[2])))
    if lanes < 1 || iters < 1 || mem_kib < 8 * lanes { return false }

    var salt = Bytes.new()
    if !cp_b64_nopad_decode_into(parts[4], mut salt) { return false }
    var expected = Bytes.new()
    if !cp_b64_nopad_decode_into(parts[5], mut expected) { return false }
    if expected.len() < 4 { return false }

    let computed = argon2id_raw(Bytes.from_str(password), salt, mem_kib, iters, lanes, expected.len())
    ct_eq_bytes(computed, expected)
}

// ===========================================================================
// 7. AES-128 & AES-256 GCM (NIST SP 800-38D — 32-Bit T-Tables + 4-Bit Shoup GHASH)
// ===========================================================================

static mut g_aes_once: i64 = 0
static mut g_aes_sbox: Bytes = 0
static mut g_aes_te0: Vec[i64] = 0
static mut g_aes_te1: Vec[i64] = 0
static mut g_aes_te2: Vec[i64] = 0
static mut g_aes_te3: Vec[i64] = 0
static mut g_aes_rcon: Vec[i64] = 0
static mut g_ghash_red: Vec[i64] = 0

fn aes_gf_mul(a0: i64, b0: i64) -> i64 {
    var a = a0 & 255
    var b = b0 & 255
    var p: i64 = 0
    var i: i64 = 0
    while i < 8 {
        if (b & 1) != 0 { p = p ^ a }
        let hi = a & 0x80
        a = (a << 1) & 255
        if hi != 0 { a = a ^ 0x1b }
        b = b >> 1
        i += 1
    }
    p
}

fn aes_gf_inv(a: i64) -> i64 {
    if (a & 255) == 0 { return 0 }
    var r: i64 = 1
    var base = a & 255
    var e: i64 = 254
    while e > 0 {
        if (e & 1) != 0 { r = aes_gf_mul(r, base) }
        base = aes_gf_mul(base, base)
        e = e >> 1
    }
    r
}

@inline
fn aes_rotl8(x: i64, k: i64) -> i64 {
    ((x << k) | (x >> (8 - k))) & 255
}

@inline
fn aes_xtime(x: i64) -> i64 {
    let s = (x << 1) & 255
    if (x & 0x80) != 0 { s ^ 0x1b } else { s }
}

fn build_aes_tables() {
    g_aes_sbox = Bytes.zeroed(256)
    g_aes_te0 = Vec[i64].zeroed(256)
    g_aes_te1 = Vec[i64].zeroed(256)
    g_aes_te2 = Vec[i64].zeroed(256)
    g_aes_te3 = Vec[i64].zeroed(256)

    var x: i64 = 0
    while x < 256 {
        let inv = aes_gf_inv(x)
        let s = inv ^ aes_rotl8(inv, 1) ^ aes_rotl8(inv, 2) ^ aes_rotl8(inv, 3) ^ aes_rotl8(inv, 4) ^ 0x63
        g_aes_sbox[x] = s
        let s2 = aes_xtime(s)
        let s3 = s2 ^ s
        let t0 = (s2 << 24) | (s << 16) | (s << 8) | s3
        g_aes_te0[x] = t0
        g_aes_te1[x] = bits.rotr32(t0, 8)
        g_aes_te2[x] = bits.rotr32(t0, 16)
        g_aes_te3[x] = bits.rotr32(t0, 24)
        x += 1
    }

    g_aes_rcon = Vec[i64].zeroed(10)
    var rc: i64 = 1
    var i: i64 = 0
    while i < 10 {
        g_aes_rcon[i] = rc << 24
        rc = aes_xtime(rc)
        i += 1
    }

    // 4-bit Shoup GHASH reduction table in GF(2^128) (polynomial 1 + x + x^2 + x^7 + x^128)
    g_ghash_red = Vec[i64].zeroed(16)
    var rem: i64 = 0
    while rem < 16 {
        var r: i64 = 0
        if (rem & 8) != 0 { r = r ^ 0xe100000000000000 }
        if (rem & 4) != 0 { r = r ^ 0x7080000000000000 }
        if (rem & 2) != 0 { r = r ^ 0x3840000000000000 }
        if (rem & 1) != 0 { r = r ^ 0x1c20000000000000 }
        g_ghash_red[rem] = r
        rem += 1
    }
}

@inline
fn ensure_aes_tables() {
    let once = __mem.addr_of(g_aes_once)
    if __atomic.load(once, 2) == 2 { return }
    let build: fn() = build_aes_tables
    build_tables_once(once, build)
}

@inline
fn aes_sub_word(w: i64) -> i64 {
    (g_aes_sbox[(w >> 24) & 255] << 24) |
    (g_aes_sbox[(w >> 16) & 255] << 16) |
    (g_aes_sbox[(w >> 8) & 255] << 8) |
    g_aes_sbox[w & 255]
}

fn aes_key_expand(key: Bytes) -> Vec[i64] {
    ensure_aes_tables()
    let nk = key.len() >> 2       // 4 for AES-128, 8 for AES-256
    let nr = nk + 6               // 10 or 14
    let nwords = (nr + 1) << 2    // 44 or 60
    var rk = Vec[i64].zeroed(nwords)
    var i: i64 = 0
    while i < nk {
        rk[i] = key.read_u32_be(i << 2)
        i += 1
    }
    while i < nwords {
        var tmp = rk[i - 1]
        if (i % nk) == 0 {
            tmp = aes_sub_word(bits.rotl32(tmp, 8)) ^ g_aes_rcon[(i / nk) - 1]
        } else if nk == 8 && (i % 8) == 4 {
            tmp = aes_sub_word(tmp)
        }
        rk[i] = (rk[i - nk] ^ tmp) & 0xffffffff
        i += 1
    }
    rk
}

@hot
fn aes_encrypt_block(rk: Vec[i64], nr: i64, src: Bytes, soff: i64, mut dst: Bytes, doff: i64) {
    var s0 = src.read_u32_be(soff)      ^ rk[0]
    var s1 = src.read_u32_be(soff + 4)  ^ rk[1]
    var s2 = src.read_u32_be(soff + 8)  ^ rk[2]
    var s3 = src.read_u32_be(soff + 12) ^ rk[3]

    var r: i64 = 1
    while r < nr {
        let ro = r << 2
        let t0 = g_aes_te0[(s0 >> 24) & 255] ^ g_aes_te1[(s1 >> 16) & 255] ^
                 g_aes_te2[(s2 >> 8) & 255]  ^ g_aes_te3[s3 & 255] ^ rk[ro]
        let t1 = g_aes_te0[(s1 >> 24) & 255] ^ g_aes_te1[(s2 >> 16) & 255] ^
                 g_aes_te2[(s3 >> 8) & 255]  ^ g_aes_te3[s0 & 255] ^ rk[ro + 1]
        let t2 = g_aes_te0[(s2 >> 24) & 255] ^ g_aes_te1[(s3 >> 16) & 255] ^
                 g_aes_te2[(s0 >> 8) & 255]  ^ g_aes_te3[s1 & 255] ^ rk[ro + 2]
        let t3 = g_aes_te0[(s3 >> 24) & 255] ^ g_aes_te1[(s0 >> 16) & 255] ^
                 g_aes_te2[(s1 >> 8) & 255]  ^ g_aes_te3[s2 & 255] ^ rk[ro + 3]
        s0 = t0; s1 = t1; s2 = t2; s3 = t3
        r += 1
    }

    let fo = nr << 2
    let f0 = ((g_aes_sbox[(s0 >> 24) & 255] << 24) | (g_aes_sbox[(s1 >> 16) & 255] << 16) |
              (g_aes_sbox[(s2 >> 8) & 255] << 8)   | g_aes_sbox[s3 & 255]) ^ rk[fo]
    let f1 = ((g_aes_sbox[(s1 >> 24) & 255] << 24) | (g_aes_sbox[(s2 >> 16) & 255] << 16) |
              (g_aes_sbox[(s3 >> 8) & 255] << 8)   | g_aes_sbox[s0 & 255]) ^ rk[fo + 1]
    let f2 = ((g_aes_sbox[(s2 >> 24) & 255] << 24) | (g_aes_sbox[(s3 >> 16) & 255] << 16) |
              (g_aes_sbox[(s0 >> 8) & 255] << 8)   | g_aes_sbox[s1 & 255]) ^ rk[fo + 2]
    let f3 = ((g_aes_sbox[(s3 >> 24) & 255] << 24) | (g_aes_sbox[(s0 >> 16) & 255] << 16) |
              (g_aes_sbox[(s1 >> 8) & 255] << 8)   | g_aes_sbox[s2 & 255]) ^ rk[fo + 3]

    dst.write_u32_be(doff,      f0)
    dst.write_u32_be(doff + 4,  f1)
    dst.write_u32_be(doff + 8,  f2)
    dst.write_u32_be(doff + 12, f3)
}

// Builds 4-bit Shoup table M[0..15] for hash subkey H (16 bytes) stored as (m_hi[16], m_lo[16]).
fn ghash_build_shoup(h_blk: Bytes, mut m_hi: Vec[i64], mut m_lo: Vec[i64]) {
    m_hi[0] = 0; m_lo[0] = 0
    m_hi[8] = h_blk.read_u64_be(0)
    m_lo[8] = h_blk.read_u64_be(8)

    // M[4] = M[8]*x, M[2] = M[4]*x, M[1] = M[2]*x
    var idx: i64 = 4
    while idx >= 1 {
        let ph = m_hi[idx << 1]
        let pl = m_lo[idx << 1]
        let lsb = pl & 1
        var nh = bits.lshr(ph, 1)
        let nl = bits.lshr(pl, 1) | (ph << 63)
        if lsb != 0 { nh = nh ^ 0xe100000000000000 }
        m_hi[idx] = nh
        m_lo[idx] = nl
        idx = idx >> 1
    }

    // Linear combinations for all 16 4-bit nibbles
    var i: i64 = 2
    while i < 16 {
        var j: i64 = 1
        while j < i {
            m_hi[i + j] = m_hi[i] ^ m_hi[j]
            m_lo[i + j] = m_lo[i] ^ m_lo[j]
            j += 1
        }
        i = i << 1
    }
}

// Multiplies GHASH accumulator (acc[0]=hi, acc[1]=lo) by H in GF(2^128) using 4-bit Shoup table.
@hot
fn ghash_mul_acc(mut acc: Vec[i64], m_hi: Vec[i64], m_lo: Vec[i64]) {
    let x_hi = acc[0]
    let x_lo = acc[1]
    var z_hi: i64 = 0
    var z_lo: i64 = 0

    // Process low 64 bits from LSB nibble to MSB nibble (16 nibbles)
    var sh: i64 = 0
    while sh < 64 {
        let nib = bits.lshr(x_lo, sh) & 15
        let rem = z_lo & 15
        z_lo = bits.lshr(z_lo, 4) | (z_hi << 60)
        z_hi = bits.lshr(z_hi, 4) ^ g_ghash_red[rem]
        z_hi = z_hi ^ m_hi[nib]
        z_lo = z_lo ^ m_lo[nib]
        sh += 4
    }
    // Process high 64 bits from LSB nibble to MSB nibble (16 nibbles)
    sh = 0
    while sh < 64 {
        let nib = bits.lshr(x_hi, sh) & 15
        let rem = z_lo & 15
        z_lo = bits.lshr(z_lo, 4) | (z_hi << 60)
        z_hi = bits.lshr(z_hi, 4) ^ g_ghash_red[rem]
        z_hi = z_hi ^ m_hi[nib]
        z_lo = z_lo ^ m_lo[nib]
        sh += 4
    }

    acc[0] = z_hi
    acc[1] = z_lo
}

fn ghash_update_slice(mut acc: Vec[i64], m_hi: Vec[i64], m_lo: Vec[i64], data: Bytes, off: i64, len: i64) {
    var pos = off
    let end = off + len
    while pos + 16 <= end {
        acc[0] = acc[0] ^ data.read_u64_be(pos)
        acc[1] = acc[1] ^ data.read_u64_be(pos + 8)
        ghash_mul_acc(mut acc, m_hi, m_lo)
        pos += 16
    }
    if pos < end {
        var tail = Bytes.zeroed(16)
        let rem = end - pos
        var i: i64 = 0
        while i < rem {
            tail[i] = data[pos + i]
            i += 1
        }
        acc[0] = acc[0] ^ tail.read_u64_be(0)
        acc[1] = acc[1] ^ tail.read_u64_be(8)
        ghash_mul_acc(mut acc, m_hi, m_lo)
    }
}

fn aes_gcm_gctr(rk: Vec[i64], nr: i64, nonce: Bytes, src: Bytes, src_len: i64, mut dst: Bytes) {
    var ctr_blk = Bytes.zeroed(16)
    var i: i64 = 0
    while i < 12 {
        ctr_blk[i] = nonce[i]
        i += 1
    }
    var ctr: i64 = 2
    var ks = Bytes.zeroed(16)
    var pos: i64 = 0
    while pos + 16 <= src_len {
        ctr_blk.write_u32_be(12, ctr)
        aes_encrypt_block(rk, nr, ctr_blk, 0, mut ks, 0)
        dst.write_u64_le(pos,     src.read_u64_le(pos)     ^ ks.read_u64_le(0))
        dst.write_u64_le(pos + 8, src.read_u64_le(pos + 8) ^ ks.read_u64_le(8))
        ctr = (ctr + 1) & 0xffffffff
        pos += 16
    }
    if pos < src_len {
        ctr_blk.write_u32_be(12, ctr)
        aes_encrypt_block(rk, nr, ctr_blk, 0, mut ks, 0)
        let rem = src_len - pos
        i = 0
        while i < rem {
            dst[pos + i] = src[pos + i] ^ ks[i]
            i += 1
        }
    }
}

fn aes_gcm_compute_tag(
    rk: Vec[i64], nr: i64, nonce: Bytes,
    aad: Bytes, ct: Bytes, ct_len: i64,
    mut tag_out: Bytes, tag_off: i64) {
    var zeros = Bytes.zeroed(16)
    var h_blk = Bytes.zeroed(16)
    aes_encrypt_block(rk, nr, zeros, 0, mut h_blk, 0)

    var m_hi = Vec[i64].zeroed(16)
    var m_lo = Vec[i64].zeroed(16)
    ghash_build_shoup(h_blk, mut m_hi, mut m_lo)

    var acc = Vec[i64].zeroed(2)
    ghash_update_slice(mut acc, m_hi, m_lo, aad, 0, aad.len())
    ghash_update_slice(mut acc, m_hi, m_lo, ct, 0, ct_len)
    acc[0] = acc[0] ^ (aad.len() << 3)
    acc[1] = acc[1] ^ (ct_len << 3)
    ghash_mul_acc(mut acc, m_hi, m_lo)

    var j0 = Bytes.zeroed(16)
    var i: i64 = 0
    while i < 12 { j0[i] = nonce[i]; i += 1 }
    j0.write_u32_be(12, 1)

    var mask = Bytes.zeroed(16)
    aes_encrypt_block(rk, nr, j0, 0, mut mask, 0)

    tag_out.write_u64_be(tag_off,     acc[0] ^ mask.read_u64_be(0))
    tag_out.write_u64_be(tag_off + 8, acc[1] ^ mask.read_u64_be(8))
}

// ===========================================================================
// 7b. Hardware x86-64 AES-NI + PCLMULQDQ Stitched AES-128/256-GCM
// ===========================================================================

static mut g_aes_hw_once: i64 = 0
static mut g_aes_hw: i64 = 0        // 1=sw, 2=aesni+pclmul+ssse3
static mut g_gcm_consts: Bytes = 0  // 64B: +0 bswap16, +16 shuf_ctr, +32 poly, +48 inc1

fn build_aes_gcm_hw() {
    var st: i64 = 1
    if rt_x64_has_aes_gcm() {
        g_gcm_consts = Bytes.zeroed(64)
        let gc = __mem.load_i64(__mem.ptr_of(g_gcm_consts), 0)
        // +0: bswap16 [15,14,...,1,0]
        __mem.store_i64(gc, 0,  0x08090a0b0c0d0e0f)
        __mem.store_i64(gc, 8,  0x0001020304050607)
        // +16: shuf_ctr [0..11, 15,14,13,12]
        __mem.store_i64(gc, 16, 0x0706050403020100)
        __mem.store_i64(gc, 24, 0x0c0d0e0f0b0a0908)
        // +32: Montgomery GHASH reduction poly q(y) = 0xc200000000000000
        __mem.store_i64(gc, 32, 0xc200000000000000)
        __mem.store_i64(gc, 40, 0)
        // +48: inc1 = [0, 0, 0, 1] as 4x u32 LE
        __mem.store_i64(gc, 48, 0)
        __mem.store_i64(gc, 56, 0x0000000100000000)
        st = 2
    }
    g_aes_hw = st
}

fn aes_gcm_has_hw() -> bool {
    if ARCH_X64 == 0 { return false }
    let once = __mem.addr_of(g_aes_hw_once)
    if __atomic.load(once, 2) != 2 {
        let build: fn() = build_aes_gcm_hw
        build_tables_once(once, build)
    }
    g_aes_hw == 2
}

@inline
fn aes_kg_xor_hw(k: u8x16, z: i32x4) -> u8x16 {
    let t = k ^ __cpu.x64_palignr(k.as_i32x4(), z, 12).as_u8x16()
    t ^ __cpu.x64_palignr(t.as_i32x4(), z, 8).as_u8x16()
}

fn aes_key_expand_hw(key_ptr: i64, klen: i64, rk_ptr: i64) {
    let z = i32x4.zero()
    var k0 = __mem.load_u8x16(key_ptr, 0)
    __mem.store_u8x16(rk_ptr, 0, k0)
    if klen == 16 {
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x01).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 16,  k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x02).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 32,  k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x04).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 48,  k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x08).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 64,  k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x10).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 80,  k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x20).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 96,  k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x40).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 112, k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x80).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 128, k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x1b).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 144, k0)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x36).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 160, k0)
    } else {
        var k1 = __mem.load_u8x16(key_ptr, 16)
        __mem.store_u8x16(rk_ptr, 16, k1)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k1, 0x01).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 32,  k0)
        k1 = aes_kg_xor_hw(k1, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x00).as_i32x4(), 0xAA).as_u8x16(); __mem.store_u8x16(rk_ptr, 48,  k1)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k1, 0x02).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 64,  k0)
        k1 = aes_kg_xor_hw(k1, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x00).as_i32x4(), 0xAA).as_u8x16(); __mem.store_u8x16(rk_ptr, 80,  k1)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k1, 0x04).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 96,  k0)
        k1 = aes_kg_xor_hw(k1, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x00).as_i32x4(), 0xAA).as_u8x16(); __mem.store_u8x16(rk_ptr, 112, k1)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k1, 0x08).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 128, k0)
        k1 = aes_kg_xor_hw(k1, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x00).as_i32x4(), 0xAA).as_u8x16(); __mem.store_u8x16(rk_ptr, 144, k1)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k1, 0x10).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 160, k0)
        k1 = aes_kg_xor_hw(k1, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x00).as_i32x4(), 0xAA).as_u8x16(); __mem.store_u8x16(rk_ptr, 176, k1)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k1, 0x20).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 192, k0)
        k1 = aes_kg_xor_hw(k1, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k0, 0x00).as_i32x4(), 0xAA).as_u8x16(); __mem.store_u8x16(rk_ptr, 208, k1)
        k0 = aes_kg_xor_hw(k0, z) ^ __cpu.x64_pshufd(__cpu.aeskeygen(k1, 0x40).as_i32x4(), 0xFF).as_u8x16(); __mem.store_u8x16(rk_ptr, 224, k0)
    }
}

@inline
fn aes_enc_block_hw(rk_ptr: i64, nr: i64, blk: u8x16) -> u8x16 {
    var s = blk ^ __mem.load_u8x16(rk_ptr, 0)
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 16))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 32))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 48))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 64))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 80))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 96))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 112))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 128))
    s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 144))
    if nr == 14 {
        s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 160))
        s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 176))
        s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 192))
        s = __cpu.aesenc(s, __mem.load_u8x16(rk_ptr, 208))
        return __cpu.aesenclast(s, __mem.load_u8x16(rk_ptr, 224))
    }
    __cpu.aesenclast(s, __mem.load_u8x16(rk_ptr, 160))
}

@inline
fn ghash_reduce_hw(p_hi: u8x16, p_lo: u8x16, poly: u8x16) -> u8x16 {
    let t1 = __cpu.pclmul(p_lo, poly, 0x00)
    let v1 = __cpu.x64_pshufd(p_lo.as_i32x4(), 0x4E).as_u8x16() ^ t1
    let t2 = __cpu.pclmul(v1, poly, 0x00)
    p_hi ^ __cpu.x64_pshufd(v1.as_i32x4(), 0x4E).as_u8x16() ^ t2
}

@inline
fn ghash_mul_hw(a: u8x16, h_s: u8x16, poly: u8x16, zero: i32x4) -> u8x16 {
    let lo = __cpu.pclmul(a, h_s, 0x00)
    let hi = __cpu.pclmul(a, h_s, 0x11)
    let ax = a ^ __cpu.x64_pshufd(a.as_i32x4(), 0x4E).as_u8x16()
    let hx = h_s ^ __cpu.x64_pshufd(h_s.as_i32x4(), 0x4E).as_u8x16()
    let mid = __cpu.pclmul(ax, hx, 0x00) ^ lo ^ hi
    let p_lo = lo ^ __cpu.x64_palignr(mid.as_i32x4(), zero, 8).as_u8x16()
    let p_hi = hi ^ __cpu.x64_palignr(zero, mid.as_i32x4(), 8).as_u8x16()
    ghash_reduce_hw(p_hi, p_lo, poly)
}

fn ghash_scale_h1_hw(h_raw: u8x16, bswap: u8x16) -> u8x16 {
    let tmp = __mem.stack_alloc(16)
    __mem.store_u8x16(tmp, 0, h_raw.shuffle(bswap))
    let lo = __mem.load_i64(tmp, 0)
    let hi = __mem.load_i64(tmp, 8)
    let carry = bits.lshr(hi, 63)
    var s_hi = (hi << 1) | bits.lshr(lo, 63)
    var s_lo = lo << 1
    if carry != 0 {
        s_hi = s_hi ^ 0xc200000000000000
        s_lo = s_lo ^ 1
    }
    __mem.store_i64(tmp, 0, s_lo)
    __mem.store_i64(tmp, 8, s_hi)
    __mem.load_u8x16(tmp, 0)
}

// Populates 256-byte table htbl with interleaved [H^8_s, H^8_x, H^7_s, H^7_x, ..., H^1_s, H^1_x]
fn ghash_build_powers8_hw(h1_s: u8x16, poly: u8x16, htbl: i64) {
    let zero = i32x4.zero()
    let h1_x = h1_s ^ __cpu.x64_pshufd(h1_s.as_i32x4(), 0x4E).as_u8x16()
    __mem.store_u8x16(htbl, 224, h1_s); __mem.store_u8x16(htbl, 240, h1_x)
    var hk = h1_s
    var k: i64 = 2
    while k <= 8 {
        hk = ghash_mul_hw(hk, h1_s, poly, zero)
        let hkx = hk ^ __cpu.x64_pshufd(hk.as_i32x4(), 0x4E).as_u8x16()
        let off = (8 - k) << 5
        __mem.store_u8x16(htbl, off, hk)
        __mem.store_u8x16(htbl, off + 16, hkx)
        k += 1
    }
}

@hot
fn ghash_update_ptr_hw(
    y0: u8x16, ptr: i64, len: i64,
    h1_s: u8x16, htbl: i64, has_h8: bool, gc: i64
) -> u8x16 {
    if len <= 0 { return y0 }
    let bswap = __mem.load_u8x16(gc, 0)
    let poly  = __mem.load_u8x16(gc, 32)
    let zero  = i32x4.zero()
    var y = y0
    var pos: i64 = 0
    if has_h8 {
        while pos + 128 <= len {
            let p = ptr + pos
            let x0 = __mem.load_u8x16(p, 0).shuffle(bswap) ^ y
            let h8 = __mem.load_u8x16(htbl, 0)
            var lo  = __cpu.pclmul(x0, h8, 0x00)
            var hi  = __cpu.pclmul(x0, h8, 0x11)
            var mid = __cpu.pclmul(x0 ^ __cpu.x64_pshufd(x0.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 16), 0x00)

            let x1 = __mem.load_u8x16(p, 16).shuffle(bswap)
            let h7 = __mem.load_u8x16(htbl, 32)
            lo  = lo  ^ __cpu.pclmul(x1, h7, 0x00)
            hi  = hi  ^ __cpu.pclmul(x1, h7, 0x11)
            mid = mid ^ __cpu.pclmul(x1 ^ __cpu.x64_pshufd(x1.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 48), 0x00)

            let x2 = __mem.load_u8x16(p, 32).shuffle(bswap)
            let h6 = __mem.load_u8x16(htbl, 64)
            lo  = lo  ^ __cpu.pclmul(x2, h6, 0x00)
            hi  = hi  ^ __cpu.pclmul(x2, h6, 0x11)
            mid = mid ^ __cpu.pclmul(x2 ^ __cpu.x64_pshufd(x2.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 80), 0x00)

            let x3 = __mem.load_u8x16(p, 48).shuffle(bswap)
            let h5 = __mem.load_u8x16(htbl, 96)
            lo  = lo  ^ __cpu.pclmul(x3, h5, 0x00)
            hi  = hi  ^ __cpu.pclmul(x3, h5, 0x11)
            mid = mid ^ __cpu.pclmul(x3 ^ __cpu.x64_pshufd(x3.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 112), 0x00)

            let x4 = __mem.load_u8x16(p, 64).shuffle(bswap)
            let h4 = __mem.load_u8x16(htbl, 128)
            lo  = lo  ^ __cpu.pclmul(x4, h4, 0x00)
            hi  = hi  ^ __cpu.pclmul(x4, h4, 0x11)
            mid = mid ^ __cpu.pclmul(x4 ^ __cpu.x64_pshufd(x4.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 144), 0x00)

            let x5 = __mem.load_u8x16(p, 80).shuffle(bswap)
            let h3 = __mem.load_u8x16(htbl, 160)
            lo  = lo  ^ __cpu.pclmul(x5, h3, 0x00)
            hi  = hi  ^ __cpu.pclmul(x5, h3, 0x11)
            mid = mid ^ __cpu.pclmul(x5 ^ __cpu.x64_pshufd(x5.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 176), 0x00)

            let x6 = __mem.load_u8x16(p, 96).shuffle(bswap)
            let h2 = __mem.load_u8x16(htbl, 192)
            lo  = lo  ^ __cpu.pclmul(x6, h2, 0x00)
            hi  = hi  ^ __cpu.pclmul(x6, h2, 0x11)
            mid = mid ^ __cpu.pclmul(x6 ^ __cpu.x64_pshufd(x6.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 208), 0x00)

            let x7 = __mem.load_u8x16(p, 112).shuffle(bswap)
            lo  = lo  ^ __cpu.pclmul(x7, h1_s, 0x00)
            hi  = hi  ^ __cpu.pclmul(x7, h1_s, 0x11)
            mid = mid ^ __cpu.pclmul(x7 ^ __cpu.x64_pshufd(x7.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 240), 0x00)

            mid = mid ^ lo ^ hi
            let p_lo = lo ^ __cpu.x64_palignr(mid.as_i32x4(), zero, 8).as_u8x16()
            let p_hi = hi ^ __cpu.x64_palignr(zero, mid.as_i32x4(), 8).as_u8x16()
            y = ghash_reduce_hw(p_hi, p_lo, poly)
            pos += 128
        }
    }
    while pos + 16 <= len {
        y = ghash_mul_hw(y ^ __mem.load_u8x16(ptr + pos, 0).shuffle(bswap), h1_s, poly, zero)
        pos += 16
    }
    if pos < len {
        let tail = __mem.stack_alloc(16)
        __mem.store_i64(tail, 0, 0)
        __mem.store_i64(tail, 8, 0)
        __mem.memcpy(tail, ptr + pos, len - pos)
        y = ghash_mul_hw(y ^ __mem.load_u8x16(tail, 0).shuffle(bswap), h1_s, poly, zero)
    }
    y
}

// Tail handler (< 128 bytes remaining after 8-way loop) for hardware AES-GCM.
fn aes_gcm_tail_hw(
    rk_ptr: i64, nr: i64, ctr_ptr: i64,
    src_ptr: i64, dst_ptr: i64, pos0: i64, len: i64,
    y0: u8x16, h1_s: u8x16, gc: i64, is_dec: bool
) -> u8x16 {
    var y = y0
    var pos = pos0
    if pos >= len { return y }
    var ctr_le = __mem.load_i32x4(ctr_ptr, 0)
    let bswap    = __mem.load_u8x16(gc, 0)
    let shuf_ctr = __mem.load_u8x16(gc, 16)
    let poly     = __mem.load_u8x16(gc, 32)
    let inc1     = __mem.load_i32x4(gc, 48)
    let zero     = i32x4.zero()
    while pos + 16 <= len {
        let ks = aes_enc_block_hw(rk_ptr, nr, ctr_le.as_u8x16().shuffle(shuf_ctr))
        ctr_le = ctr_le + inc1
        let s = __mem.load_u8x16(src_ptr + pos, 0)
        let o = s ^ ks
        __mem.store_u8x16(dst_ptr + pos, 0, o)
        let ct = if is_dec { s } else { o }
        y = ghash_mul_hw(y ^ ct.shuffle(bswap), h1_s, poly, zero)
        pos += 16
    }
    if pos < len {
        let ks = aes_enc_block_hw(rk_ptr, nr, ctr_le.as_u8x16().shuffle(shuf_ctr))
        let rem = len - pos
        let tmp_ks = __mem.stack_alloc(16)
        let tmp_ct = __mem.stack_alloc(16)
        __mem.store_u8x16(tmp_ks, 0, ks)
        __mem.store_i64(tmp_ct, 0, 0)
        __mem.store_i64(tmp_ct, 8, 0)
        var i: i64 = 0
        while i < rem {
            let sb = __mem.load_u8(src_ptr + pos, i)
            let ob = sb ^ __mem.load_u8(tmp_ks, i)
            __mem.store_u8(dst_ptr + pos, i, ob)
            __mem.store_u8(tmp_ct, i, if is_dec { sb } else { ob })
            i += 1
        }
        y = ghash_mul_hw(y ^ __mem.load_u8x16(tmp_ct, 0).shuffle(bswap), h1_s, poly, zero)
    }
    y
}

// Single-pass stitched 8-way AES-256-CTR + 8-way Karatsuba GHASH (seal, 128B blocks).
@hot
fn aes_gcm_seal_256_hw(
    rk_ptr: i64, ctr_ptr: i64, src_ptr: i64, dst_ptr: i64, n128_end: i64,
    y0: u8x16, htbl: i64, gc: i64
) -> u8x16 {
    var y = y0
    var pos: i64 = 0
    while pos < n128_end {
        var ctr_le = __mem.load_i32x4(ctr_ptr, 0)
        let shuf_ctr = __mem.load_u8x16(gc, 16)
        let inc1 = __mem.load_i32x4(gc, 48)
        let rk0 = __mem.load_u8x16(rk_ptr, 0)
        var b0 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b1 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b2 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b3 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b4 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b5 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b6 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b7 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        __mem.store_i32x4(ctr_ptr, 0, ctr_le)

        var rk = __mem.load_u8x16(rk_ptr, 16)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 32)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 48)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 64)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 80)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 96)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 112)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 128)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 144)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 160)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 176)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 192)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 208)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 224)
        b0 = __cpu.aesenclast(b0, rk); b1 = __cpu.aesenclast(b1, rk); b2 = __cpu.aesenclast(b2, rk); b3 = __cpu.aesenclast(b3, rk)
        b4 = __cpu.aesenclast(b4, rk); b5 = __cpu.aesenclast(b5, rk); b6 = __cpu.aesenclast(b6, rk); b7 = __cpu.aesenclast(b7, rk)

        let sp = src_ptr + pos
        let dp = dst_ptr + pos
        let bswap = __mem.load_u8x16(gc, 0)

        let c0 = b0 ^ __mem.load_u8x16(sp, 0)
        __mem.store_u8x16(dp, 0, c0)
        let x0 = c0.shuffle(bswap) ^ y
        var hk = __mem.load_u8x16(htbl, 0)
        var lo  = __cpu.pclmul(x0, hk, 0x00)
        var hi  = __cpu.pclmul(hk, x0, 0x11)
        var mid = __cpu.pclmul(x0 ^ __cpu.x64_pshufd(x0.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 16), 0x00)

        let c1 = b1 ^ __mem.load_u8x16(sp, 16)
        __mem.store_u8x16(dp, 16, c1)
        let x1 = c1.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 32)
        lo  = lo  ^ __cpu.pclmul(x1, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x1, 0x11)
        mid = mid ^ __cpu.pclmul(x1 ^ __cpu.x64_pshufd(x1.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 48), 0x00)

        let c2 = b2 ^ __mem.load_u8x16(sp, 32)
        __mem.store_u8x16(dp, 32, c2)
        let x2 = c2.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 64)
        lo  = lo  ^ __cpu.pclmul(x2, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x2, 0x11)
        mid = mid ^ __cpu.pclmul(x2 ^ __cpu.x64_pshufd(x2.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 80), 0x00)

        let c3 = b3 ^ __mem.load_u8x16(sp, 48)
        __mem.store_u8x16(dp, 48, c3)
        let x3 = c3.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 96)
        lo  = lo  ^ __cpu.pclmul(x3, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x3, 0x11)
        mid = mid ^ __cpu.pclmul(x3 ^ __cpu.x64_pshufd(x3.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 112), 0x00)

        let c4 = b4 ^ __mem.load_u8x16(sp, 64)
        __mem.store_u8x16(dp, 64, c4)
        let x4 = c4.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 128)
        lo  = lo  ^ __cpu.pclmul(x4, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x4, 0x11)
        mid = mid ^ __cpu.pclmul(x4 ^ __cpu.x64_pshufd(x4.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 144), 0x00)

        let c5 = b5 ^ __mem.load_u8x16(sp, 80)
        __mem.store_u8x16(dp, 80, c5)
        let x5 = c5.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 160)
        lo  = lo  ^ __cpu.pclmul(x5, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x5, 0x11)
        mid = mid ^ __cpu.pclmul(x5 ^ __cpu.x64_pshufd(x5.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 176), 0x00)

        let c6 = b6 ^ __mem.load_u8x16(sp, 96)
        __mem.store_u8x16(dp, 96, c6)
        let x6 = c6.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 192)
        lo  = lo  ^ __cpu.pclmul(x6, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x6, 0x11)
        mid = mid ^ __cpu.pclmul(x6 ^ __cpu.x64_pshufd(x6.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 208), 0x00)

        let c7 = b7 ^ __mem.load_u8x16(sp, 112)
        __mem.store_u8x16(dp, 112, c7)
        let x7 = c7.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 224)
        lo  = lo  ^ __cpu.pclmul(x7, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x7, 0x11)
        mid = mid ^ __cpu.pclmul(x7 ^ __cpu.x64_pshufd(x7.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 240), 0x00)

        let zero = i32x4.zero()
        mid = mid ^ lo ^ hi
        let p_lo = lo ^ __cpu.x64_palignr(mid.as_i32x4(), zero, 8).as_u8x16()
        let p_hi = hi ^ __cpu.x64_palignr(zero, mid.as_i32x4(), 8).as_u8x16()
        y = ghash_reduce_hw(p_hi, p_lo, __mem.load_u8x16(gc, 32))
        pos += 128
    }
    y
}

// Single-pass stitched 8-way AES-256-CTR + 8-way Karatsuba GHASH (open, 128B blocks).
@hot
fn aes_gcm_open_256_hw(
    rk_ptr: i64, ctr_ptr: i64, src_ptr: i64, dst_ptr: i64, n128_end: i64,
    y0: u8x16, htbl: i64, gc: i64
) -> u8x16 {
    var y = y0
    var pos: i64 = 0
    while pos < n128_end {
        var ctr_le = __mem.load_i32x4(ctr_ptr, 0)
        let shuf_ctr = __mem.load_u8x16(gc, 16)
        let inc1 = __mem.load_i32x4(gc, 48)
        let rk0 = __mem.load_u8x16(rk_ptr, 0)
        var b0 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b1 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b2 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b3 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b4 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b5 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b6 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b7 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        __mem.store_i32x4(ctr_ptr, 0, ctr_le)

        var rk = __mem.load_u8x16(rk_ptr, 16)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 32)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 48)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 64)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 80)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 96)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 112)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 128)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 144)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 160)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 176)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 192)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 208)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 224)
        b0 = __cpu.aesenclast(b0, rk); b1 = __cpu.aesenclast(b1, rk); b2 = __cpu.aesenclast(b2, rk); b3 = __cpu.aesenclast(b3, rk)
        b4 = __cpu.aesenclast(b4, rk); b5 = __cpu.aesenclast(b5, rk); b6 = __cpu.aesenclast(b6, rk); b7 = __cpu.aesenclast(b7, rk)

        let sp = src_ptr + pos
        let dp = dst_ptr + pos
        let bswap = __mem.load_u8x16(gc, 0)

        let s0 = __mem.load_u8x16(sp, 0)
        __mem.store_u8x16(dp, 0, s0 ^ b0)
        let x0 = s0.shuffle(bswap) ^ y
        var hk = __mem.load_u8x16(htbl, 0)
        var lo  = __cpu.pclmul(x0, hk, 0x00)
        var hi  = __cpu.pclmul(hk, x0, 0x11)
        var mid = __cpu.pclmul(x0 ^ __cpu.x64_pshufd(x0.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 16), 0x00)

        let s1 = __mem.load_u8x16(sp, 16)
        __mem.store_u8x16(dp, 16, s1 ^ b1)
        let x1 = s1.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 32)
        lo  = lo  ^ __cpu.pclmul(x1, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x1, 0x11)
        mid = mid ^ __cpu.pclmul(x1 ^ __cpu.x64_pshufd(x1.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 48), 0x00)

        let s2 = __mem.load_u8x16(sp, 32)
        __mem.store_u8x16(dp, 32, s2 ^ b2)
        let x2 = s2.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 64)
        lo  = lo  ^ __cpu.pclmul(x2, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x2, 0x11)
        mid = mid ^ __cpu.pclmul(x2 ^ __cpu.x64_pshufd(x2.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 80), 0x00)

        let s3 = __mem.load_u8x16(sp, 48)
        __mem.store_u8x16(dp, 48, s3 ^ b3)
        let x3 = s3.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 96)
        lo  = lo  ^ __cpu.pclmul(x3, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x3, 0x11)
        mid = mid ^ __cpu.pclmul(x3 ^ __cpu.x64_pshufd(x3.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 112), 0x00)

        let s4 = __mem.load_u8x16(sp, 64)
        __mem.store_u8x16(dp, 64, s4 ^ b4)
        let x4 = s4.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 128)
        lo  = lo  ^ __cpu.pclmul(x4, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x4, 0x11)
        mid = mid ^ __cpu.pclmul(x4 ^ __cpu.x64_pshufd(x4.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 144), 0x00)

        let s5 = __mem.load_u8x16(sp, 80)
        __mem.store_u8x16(dp, 80, s5 ^ b5)
        let x5 = s5.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 160)
        lo  = lo  ^ __cpu.pclmul(x5, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x5, 0x11)
        mid = mid ^ __cpu.pclmul(x5 ^ __cpu.x64_pshufd(x5.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 176), 0x00)

        let s6 = __mem.load_u8x16(sp, 96)
        __mem.store_u8x16(dp, 96, s6 ^ b6)
        let x6 = s6.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 192)
        lo  = lo  ^ __cpu.pclmul(x6, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x6, 0x11)
        mid = mid ^ __cpu.pclmul(x6 ^ __cpu.x64_pshufd(x6.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 208), 0x00)

        let s7 = __mem.load_u8x16(sp, 112)
        __mem.store_u8x16(dp, 112, s7 ^ b7)
        let x7 = s7.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 224)
        lo  = lo  ^ __cpu.pclmul(x7, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x7, 0x11)
        mid = mid ^ __cpu.pclmul(x7 ^ __cpu.x64_pshufd(x7.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 240), 0x00)

        let zero = i32x4.zero()
        mid = mid ^ lo ^ hi
        let p_lo = lo ^ __cpu.x64_palignr(mid.as_i32x4(), zero, 8).as_u8x16()
        let p_hi = hi ^ __cpu.x64_palignr(zero, mid.as_i32x4(), 8).as_u8x16()
        y = ghash_reduce_hw(p_hi, p_lo, __mem.load_u8x16(gc, 32))
        pos += 128
    }
    y
}

// Single-pass stitched 8-way AES-128-CTR + 8-way Karatsuba GHASH (seal, 128B blocks).
@hot
fn aes_gcm_seal_128_hw(
    rk_ptr: i64, ctr_ptr: i64, src_ptr: i64, dst_ptr: i64, n128_end: i64,
    y0: u8x16, htbl: i64, gc: i64
) -> u8x16 {
    var y = y0
    var pos: i64 = 0
    while pos < n128_end {
        var ctr_le = __mem.load_i32x4(ctr_ptr, 0)
        let shuf_ctr = __mem.load_u8x16(gc, 16)
        let inc1 = __mem.load_i32x4(gc, 48)
        let rk0 = __mem.load_u8x16(rk_ptr, 0)
        var b0 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b1 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b2 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b3 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b4 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b5 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b6 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b7 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        __mem.store_i32x4(ctr_ptr, 0, ctr_le)

        var rk = __mem.load_u8x16(rk_ptr, 16)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 32)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 48)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 64)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 80)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 96)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 112)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 128)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 144)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 160)
        b0 = __cpu.aesenclast(b0, rk); b1 = __cpu.aesenclast(b1, rk); b2 = __cpu.aesenclast(b2, rk); b3 = __cpu.aesenclast(b3, rk)
        b4 = __cpu.aesenclast(b4, rk); b5 = __cpu.aesenclast(b5, rk); b6 = __cpu.aesenclast(b6, rk); b7 = __cpu.aesenclast(b7, rk)

        let sp = src_ptr + pos
        let dp = dst_ptr + pos
        let bswap = __mem.load_u8x16(gc, 0)

        let c0 = b0 ^ __mem.load_u8x16(sp, 0)
        __mem.store_u8x16(dp, 0, c0)
        let x0 = c0.shuffle(bswap) ^ y
        var hk = __mem.load_u8x16(htbl, 0)
        var lo  = __cpu.pclmul(x0, hk, 0x00)
        var hi  = __cpu.pclmul(hk, x0, 0x11)
        var mid = __cpu.pclmul(x0 ^ __cpu.x64_pshufd(x0.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 16), 0x00)

        let c1 = b1 ^ __mem.load_u8x16(sp, 16)
        __mem.store_u8x16(dp, 16, c1)
        let x1 = c1.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 32)
        lo  = lo  ^ __cpu.pclmul(x1, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x1, 0x11)
        mid = mid ^ __cpu.pclmul(x1 ^ __cpu.x64_pshufd(x1.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 48), 0x00)

        let c2 = b2 ^ __mem.load_u8x16(sp, 32)
        __mem.store_u8x16(dp, 32, c2)
        let x2 = c2.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 64)
        lo  = lo  ^ __cpu.pclmul(x2, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x2, 0x11)
        mid = mid ^ __cpu.pclmul(x2 ^ __cpu.x64_pshufd(x2.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 80), 0x00)

        let c3 = b3 ^ __mem.load_u8x16(sp, 48)
        __mem.store_u8x16(dp, 48, c3)
        let x3 = c3.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 96)
        lo  = lo  ^ __cpu.pclmul(x3, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x3, 0x11)
        mid = mid ^ __cpu.pclmul(x3 ^ __cpu.x64_pshufd(x3.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 112), 0x00)

        let c4 = b4 ^ __mem.load_u8x16(sp, 64)
        __mem.store_u8x16(dp, 64, c4)
        let x4 = c4.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 128)
        lo  = lo  ^ __cpu.pclmul(x4, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x4, 0x11)
        mid = mid ^ __cpu.pclmul(x4 ^ __cpu.x64_pshufd(x4.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 144), 0x00)

        let c5 = b5 ^ __mem.load_u8x16(sp, 80)
        __mem.store_u8x16(dp, 80, c5)
        let x5 = c5.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 160)
        lo  = lo  ^ __cpu.pclmul(x5, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x5, 0x11)
        mid = mid ^ __cpu.pclmul(x5 ^ __cpu.x64_pshufd(x5.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 176), 0x00)

        let c6 = b6 ^ __mem.load_u8x16(sp, 96)
        __mem.store_u8x16(dp, 96, c6)
        let x6 = c6.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 192)
        lo  = lo  ^ __cpu.pclmul(x6, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x6, 0x11)
        mid = mid ^ __cpu.pclmul(x6 ^ __cpu.x64_pshufd(x6.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 208), 0x00)

        let c7 = b7 ^ __mem.load_u8x16(sp, 112)
        __mem.store_u8x16(dp, 112, c7)
        let x7 = c7.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 224)
        lo  = lo  ^ __cpu.pclmul(x7, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x7, 0x11)
        mid = mid ^ __cpu.pclmul(x7 ^ __cpu.x64_pshufd(x7.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 240), 0x00)

        let zero = i32x4.zero()
        mid = mid ^ lo ^ hi
        let p_lo = lo ^ __cpu.x64_palignr(mid.as_i32x4(), zero, 8).as_u8x16()
        let p_hi = hi ^ __cpu.x64_palignr(zero, mid.as_i32x4(), 8).as_u8x16()
        y = ghash_reduce_hw(p_hi, p_lo, __mem.load_u8x16(gc, 32))
        pos += 128
    }
    y
}

// Single-pass stitched 8-way AES-128-CTR + 8-way Karatsuba GHASH (open, 128B blocks).
@hot
fn aes_gcm_open_128_hw(
    rk_ptr: i64, ctr_ptr: i64, src_ptr: i64, dst_ptr: i64, n128_end: i64,
    y0: u8x16, htbl: i64, gc: i64
) -> u8x16 {
    var y = y0
    var pos: i64 = 0
    while pos < n128_end {
        var ctr_le = __mem.load_i32x4(ctr_ptr, 0)
        let shuf_ctr = __mem.load_u8x16(gc, 16)
        let inc1 = __mem.load_i32x4(gc, 48)
        let rk0 = __mem.load_u8x16(rk_ptr, 0)
        var b0 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b1 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b2 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b3 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b4 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b5 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b6 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        var b7 = ctr_le.as_u8x16().shuffle(shuf_ctr) ^ rk0; ctr_le = ctr_le + inc1
        __mem.store_i32x4(ctr_ptr, 0, ctr_le)

        var rk = __mem.load_u8x16(rk_ptr, 16)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 32)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 48)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 64)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 80)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 96)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 112)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 128)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 144)
        b0 = __cpu.aesenc(b0, rk); b1 = __cpu.aesenc(b1, rk); b2 = __cpu.aesenc(b2, rk); b3 = __cpu.aesenc(b3, rk)
        b4 = __cpu.aesenc(b4, rk); b5 = __cpu.aesenc(b5, rk); b6 = __cpu.aesenc(b6, rk); b7 = __cpu.aesenc(b7, rk)
        rk = __mem.load_u8x16(rk_ptr, 160)
        b0 = __cpu.aesenclast(b0, rk); b1 = __cpu.aesenclast(b1, rk); b2 = __cpu.aesenclast(b2, rk); b3 = __cpu.aesenclast(b3, rk)
        b4 = __cpu.aesenclast(b4, rk); b5 = __cpu.aesenclast(b5, rk); b6 = __cpu.aesenclast(b6, rk); b7 = __cpu.aesenclast(b7, rk)

        let sp = src_ptr + pos
        let dp = dst_ptr + pos
        let bswap = __mem.load_u8x16(gc, 0)

        let s0 = __mem.load_u8x16(sp, 0)
        __mem.store_u8x16(dp, 0, s0 ^ b0)
        let x0 = s0.shuffle(bswap) ^ y
        var hk = __mem.load_u8x16(htbl, 0)
        var lo  = __cpu.pclmul(x0, hk, 0x00)
        var hi  = __cpu.pclmul(hk, x0, 0x11)
        var mid = __cpu.pclmul(x0 ^ __cpu.x64_pshufd(x0.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 16), 0x00)

        let s1 = __mem.load_u8x16(sp, 16)
        __mem.store_u8x16(dp, 16, s1 ^ b1)
        let x1 = s1.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 32)
        lo  = lo  ^ __cpu.pclmul(x1, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x1, 0x11)
        mid = mid ^ __cpu.pclmul(x1 ^ __cpu.x64_pshufd(x1.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 48), 0x00)

        let s2 = __mem.load_u8x16(sp, 32)
        __mem.store_u8x16(dp, 32, s2 ^ b2)
        let x2 = s2.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 64)
        lo  = lo  ^ __cpu.pclmul(x2, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x2, 0x11)
        mid = mid ^ __cpu.pclmul(x2 ^ __cpu.x64_pshufd(x2.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 80), 0x00)

        let s3 = __mem.load_u8x16(sp, 48)
        __mem.store_u8x16(dp, 48, s3 ^ b3)
        let x3 = s3.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 96)
        lo  = lo  ^ __cpu.pclmul(x3, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x3, 0x11)
        mid = mid ^ __cpu.pclmul(x3 ^ __cpu.x64_pshufd(x3.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 112), 0x00)

        let s4 = __mem.load_u8x16(sp, 64)
        __mem.store_u8x16(dp, 64, s4 ^ b4)
        let x4 = s4.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 128)
        lo  = lo  ^ __cpu.pclmul(x4, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x4, 0x11)
        mid = mid ^ __cpu.pclmul(x4 ^ __cpu.x64_pshufd(x4.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 144), 0x00)

        let s5 = __mem.load_u8x16(sp, 80)
        __mem.store_u8x16(dp, 80, s5 ^ b5)
        let x5 = s5.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 160)
        lo  = lo  ^ __cpu.pclmul(x5, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x5, 0x11)
        mid = mid ^ __cpu.pclmul(x5 ^ __cpu.x64_pshufd(x5.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 176), 0x00)

        let s6 = __mem.load_u8x16(sp, 96)
        __mem.store_u8x16(dp, 96, s6 ^ b6)
        let x6 = s6.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 192)
        lo  = lo  ^ __cpu.pclmul(x6, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x6, 0x11)
        mid = mid ^ __cpu.pclmul(x6 ^ __cpu.x64_pshufd(x6.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 208), 0x00)

        let s7 = __mem.load_u8x16(sp, 112)
        __mem.store_u8x16(dp, 112, s7 ^ b7)
        let x7 = s7.shuffle(bswap)
        hk = __mem.load_u8x16(htbl, 224)
        lo  = lo  ^ __cpu.pclmul(x7, hk, 0x00)
        hi  = hi  ^ __cpu.pclmul(hk, x7, 0x11)
        mid = mid ^ __cpu.pclmul(x7 ^ __cpu.x64_pshufd(x7.as_i32x4(), 0x4E).as_u8x16(), __mem.load_u8x16(htbl, 240), 0x00)

        let zero = i32x4.zero()
        mid = mid ^ lo ^ hi
        let p_lo = lo ^ __cpu.x64_palignr(mid.as_i32x4(), zero, 8).as_u8x16()
        let p_hi = hi ^ __cpu.x64_palignr(zero, mid.as_i32x4(), 8).as_u8x16()
        y = ghash_reduce_hw(p_hi, p_lo, __mem.load_u8x16(gc, 32))
        pos += 128
    }
    y
}

fn aes_gcm_seal_into_hw(key: Bytes, nonce: Bytes, aad: Bytes, pt: Bytes, mut out: Bytes) {
    let klen = key.len()
    let nr = (klen >> 2) + 6
    let plen = pt.len()
    let alen = aad.len()
    let gc = __mem.load_i64(__mem.ptr_of(g_gcm_consts), 0)
    let bswap = __mem.load_u8x16(gc, 0)
    let shuf_ctr = __mem.load_u8x16(gc, 16)
    let poly = __mem.load_u8x16(gc, 32)
    let zero = i32x4.zero()

    let rk_ptr = __mem.stack_alloc(240)
    aes_key_expand_hw(__mem.load_i64(__mem.ptr_of(key), 0), klen, rk_ptr)

    let h_raw = aes_enc_block_hw(rk_ptr, nr, u8x16.zero())
    let h1_s = ghash_scale_h1_hw(h_raw, bswap)
    let htbl = __mem.stack_alloc(256)
    let need_h8 = plen >= 128 || alen >= 128
    if need_h8 {
        ghash_build_powers8_hw(h1_s, poly, htbl)
    }

    let ctr_ptr = __mem.stack_alloc(16)
    let np = __mem.load_i64(__mem.ptr_of(nonce), 0)
    __mem.store_i64(ctr_ptr, 0, __mem.load_i64(np, 0))
    __mem.store_u32(ctr_ptr, 8, __mem.load_u32(np, 8))
    __mem.store_u32(ctr_ptr, 12, 1)
    let j0_mask = aes_enc_block_hw(rk_ptr, nr, __mem.load_u8x16(ctr_ptr, 0).shuffle(shuf_ctr))
    __mem.store_u32(ctr_ptr, 12, 2)

    cp_bytes_resize(mut out, plen + 16)
    let dst_ptr = __mem.load_i64(__mem.ptr_of(out), 0)
    let src_ptr = if plen > 0 { __mem.load_i64(__mem.ptr_of(pt), 0) } else { 0 }
    let aad_ptr = if alen > 0 { __mem.load_i64(__mem.ptr_of(aad), 0) } else { 0 }

    var y = ghash_update_ptr_hw(u8x16.zero(), aad_ptr, alen, h1_s, htbl, need_h8, gc)
    let n128_end = plen & -128
    if n128_end > 0 {
        if nr == 14 {
            y = aes_gcm_seal_256_hw(rk_ptr, ctr_ptr, src_ptr, dst_ptr, n128_end, y, htbl, gc)
        } else {
            y = aes_gcm_seal_128_hw(rk_ptr, ctr_ptr, src_ptr, dst_ptr, n128_end, y, htbl, gc)
        }
    }
    if n128_end < plen {
        y = aes_gcm_tail_hw(rk_ptr, nr, ctr_ptr, src_ptr, dst_ptr, n128_end, plen, y, h1_s, gc, false)
    }

    let len_blk = __mem.stack_alloc(16)
    __mem.store_i64(len_blk, 0, plen << 3)
    __mem.store_i64(len_blk, 8, alen << 3)
    y = ghash_mul_hw(y ^ __mem.load_u8x16(len_blk, 0), h1_s, poly, zero)

    let tag = y.shuffle(bswap) ^ j0_mask
    __mem.store_u8x16(dst_ptr + plen, 0, tag)
}

fn aes_gcm_open_into_hw(key: Bytes, nonce: Bytes, aad: Bytes, ct_and_tag: Bytes, mut out: Bytes) -> bool {
    let klen = key.len()
    let nr = (klen >> 2) + 6
    let clen = ct_and_tag.len() - 16
    let alen = aad.len()
    let gc = __mem.load_i64(__mem.ptr_of(g_gcm_consts), 0)
    let bswap = __mem.load_u8x16(gc, 0)
    let shuf_ctr = __mem.load_u8x16(gc, 16)
    let poly = __mem.load_u8x16(gc, 32)
    let zero = i32x4.zero()

    let rk_ptr = __mem.stack_alloc(240)
    aes_key_expand_hw(__mem.load_i64(__mem.ptr_of(key), 0), klen, rk_ptr)

    let h_raw = aes_enc_block_hw(rk_ptr, nr, u8x16.zero())
    let h1_s = ghash_scale_h1_hw(h_raw, bswap)
    let htbl = __mem.stack_alloc(256)
    let need_h8 = clen >= 128 || alen >= 128
    if need_h8 {
        ghash_build_powers8_hw(h1_s, poly, htbl)
    }

    let ctr_ptr = __mem.stack_alloc(16)
    let np = __mem.load_i64(__mem.ptr_of(nonce), 0)
    __mem.store_i64(ctr_ptr, 0, __mem.load_i64(np, 0))
    __mem.store_u32(ctr_ptr, 8, __mem.load_u32(np, 8))
    __mem.store_u32(ctr_ptr, 12, 1)
    let j0_mask = aes_enc_block_hw(rk_ptr, nr, __mem.load_u8x16(ctr_ptr, 0).shuffle(shuf_ctr))
    __mem.store_u32(ctr_ptr, 12, 2)

    cp_bytes_resize(mut out, clen)
    let dst_ptr = if clen > 0 { __mem.load_i64(__mem.ptr_of(out), 0) } else { 0 }
    let src_ptr = __mem.load_i64(__mem.ptr_of(ct_and_tag), 0)
    let aad_ptr = if alen > 0 { __mem.load_i64(__mem.ptr_of(aad), 0) } else { 0 }

    var y = ghash_update_ptr_hw(u8x16.zero(), aad_ptr, alen, h1_s, htbl, need_h8, gc)
    let n128_end = clen & -128
    if n128_end > 0 {
        if nr == 14 {
            y = aes_gcm_open_256_hw(rk_ptr, ctr_ptr, src_ptr, dst_ptr, n128_end, y, htbl, gc)
        } else {
            y = aes_gcm_open_128_hw(rk_ptr, ctr_ptr, src_ptr, dst_ptr, n128_end, y, htbl, gc)
        }
    }
    if n128_end < clen {
        y = aes_gcm_tail_hw(rk_ptr, nr, ctr_ptr, src_ptr, dst_ptr, n128_end, clen, y, h1_s, gc, true)
    }

    let len_blk = __mem.stack_alloc(16)
    __mem.store_i64(len_blk, 0, clen << 3)
    __mem.store_i64(len_blk, 8, alen << 3)
    y = ghash_mul_hw(y ^ __mem.load_u8x16(len_blk, 0), h1_s, poly, zero)

    let tag = y.shuffle(bswap) ^ j0_mask
    let tag_buf = __mem.stack_alloc(16)
    __mem.store_u8x16(tag_buf, 0, tag)
    let d0 = __mem.load_i64(tag_buf, 0) ^ __mem.load_i64(src_ptr + clen, 0)
    let d1 = __mem.load_i64(tag_buf, 8) ^ __mem.load_i64(src_ptr + clen, 8)
    if (d0 | d1) != 0 {
        if clen > 0 { __mem.memset(dst_ptr, 0, clen) }
        out.clear()
        return false
    }
    true
}

/// Zero-allocation AES-128/256-GCM seal into `out` (`ciphertext || tag(16)`).
pub fn aes_gcm_seal_into(key: Bytes, nonce: Bytes, aad: Bytes, pt: Bytes, mut out: Bytes) {
    let valid_key = key.len() == 16 || key.len() == 32
    assert valid_key && nonce.len() == 12
    if ARCH_X64 != 0 && aes_gcm_has_hw() {
        aes_gcm_seal_into_hw(key, nonce, aad, pt, mut out)
        return
    }
    let rk = aes_key_expand(key)
    let nr = (key.len() >> 2) + 6
    let plen = pt.len()
    cp_bytes_resize(mut out, plen + 16)
    aes_gcm_gctr(rk, nr, nonce, pt, plen, mut out)
    var tag = Bytes.zeroed(16)
    aes_gcm_compute_tag(rk, nr, nonce, aad, out, plen, mut tag, 0)
    out.write_u64_le(plen,     tag.read_u64_le(0))
    out.write_u64_le(plen + 8, tag.read_u64_le(8))
}

/// Encrypts `pt` with AES-128-GCM (16B key) or AES-256-GCM (32B key) and 12B `nonce`,
/// returning `ciphertext || tag(16)` (NIST SP 800-38D).
pub fn aes_gcm_seal(key: Bytes, nonce: Bytes, aad: Bytes, pt: Bytes) -> Bytes {
    var out = Bytes.with_capacity(pt.len() + 16)
    aes_gcm_seal_into(key, nonce, aad, pt, mut out)
    out
}

/// Decrypts & verifies `ct_and_tag` with AES-128/256-GCM into `out`.
/// Verifies authentication tag in constant time before exposing plaintext. Returns `true` iff valid.
pub fn aes_gcm_open_into(key: Bytes, nonce: Bytes, aad: Bytes, ct_and_tag: Bytes, mut out: Bytes) -> bool {
    if out.len() > 0 { out.fill(0) }
    out.clear()
    if (key.len() != 16 && key.len() != 32) || nonce.len() != 12 { return false }
    if ct_and_tag.len() < 16 { return false }
    if ARCH_X64 != 0 && aes_gcm_has_hw() {
        return aes_gcm_open_into_hw(key, nonce, aad, ct_and_tag, mut out)
    }
    let clen = ct_and_tag.len() - 16
    let rk = aes_key_expand(key)
    let nr = (key.len() >> 2) + 6

    var expected_tag = Bytes.zeroed(16)
    aes_gcm_compute_tag(rk, nr, nonce, aad, ct_and_tag, clen, mut expected_tag, 0)

    var diff: i64 = 0
    var i: i64 = 0
    while i < 16 {
        diff = diff | (expected_tag[i] ^ ct_and_tag[clen + i])
        i += 1
    }
    if diff != 0 {
        out.clear()
        return false
    }

    cp_bytes_resize(mut out, clen)
    aes_gcm_gctr(rk, nr, nonce, ct_and_tag, clen, mut out)
    true
}

// ===========================================================================
// 8. ChaCha20 & Poly1305 AEAD (RFC 8439)
// ===========================================================================

@inline
fn cc_qr(mut x: Vec[i64], a: i64, b: i64, c: i64, d: i64) {
    var va = x[a]; var vb = x[b]; var vc = x[c]; var vd = x[d]
    va = (va + vb) & 0xffffffff; vd = bits.rotl32(vd ^ va, 16)
    vc = (vc + vd) & 0xffffffff; vb = bits.rotl32(vb ^ vc, 12)
    va = (va + vb) & 0xffffffff; vd = bits.rotl32(vd ^ va, 8)
    vc = (vc + vd) & 0xffffffff; vb = bits.rotl32(vb ^ vc, 7)
    x[a] = va; x[b] = vb; x[c] = vc; x[d] = vd
}

@hot
fn chacha20_core(init: Vec[i64], mut x: Vec[i64], mut out: Bytes) {
    var i: i64 = 0
    while i < 16 {
        x[i] = init[i]
        i += 1
    }
    var r: i64 = 0
    while r < 10 {
        cc_qr(mut x, 0, 4, 8,  12)
        cc_qr(mut x, 1, 5, 9,  13)
        cc_qr(mut x, 2, 6, 10, 14)
        cc_qr(mut x, 3, 7, 11, 15)
        cc_qr(mut x, 0, 5, 10, 15)
        cc_qr(mut x, 1, 6, 11, 12)
        cc_qr(mut x, 2, 7, 8,  13)
        cc_qr(mut x, 3, 4, 9,  14)
        r += 1
    }
    i = 0
    while i < 16 {
        out.write_u32_le(i << 2, (x[i] + init[i]) & 0xffffffff)
        i += 1
    }
}

fn chacha20_init_state(key: Bytes, nonce: Bytes, counter: i64) -> Vec[i64] {
    var st = Vec[i64].zeroed(16)
    st[0] = 0x61707865
    st[1] = 0x3320646e
    st[2] = 0x79622d32
    st[3] = 0x6b206574
    var i: i64 = 0
    while i < 8 {
        st[4 + i] = key.read_u32_le(i << 2)
        i += 1
    }
    st[12] = counter & 0xffffffff
    st[13] = nonce.read_u32_le(0)
    st[14] = nonce.read_u32_le(4)
    st[15] = nonce.read_u32_le(8)
    st
}

/// Computes a single 64-byte RFC 8439 ChaCha20 keystream block.
pub fn chacha20_block(key: Bytes, nonce: Bytes, counter: i64) -> Bytes {
    assert key.len() >= 32 && nonce.len() >= 12
    let init = chacha20_init_state(key, nonce, counter)
    var x = Vec[i64].zeroed(16)
    var out = Bytes.zeroed(64)
    chacha20_core(init, mut x, mut out)
    out
}

/// Applies RFC 8439 ChaCha20 XOR stream cipher to `data` in place.
pub fn chacha20_xor(mut data: Bytes, key: Bytes, nonce: Bytes, counter: i64) {
    assert key.len() >= 32 && nonce.len() >= 12
    let n = data.len()
    if n <= 0 { return }
    var init = chacha20_init_state(key, nonce, counter)
    var x = Vec[i64].zeroed(16)
    var ks = Bytes.zeroed(64)
    var off: i64 = 0
    while off + 64 <= n {
        chacha20_core(init, mut x, mut ks)
        var k: i64 = 0
        while k < 64 {
            data.write_u64_le(off + k, data.read_u64_le(off + k) ^ ks.read_u64_le(k))
            k += 8
        }
        init[12] = (init[12] + 1) & 0xffffffff
        off += 64
    }
    if off < n {
        chacha20_core(init, mut x, mut ks)
        let rem = n - off
        var i: i64 = 0
        while i < rem {
            data[off + i] = data[off + i] ^ ks[i]
            i += 1
        }
    }
}

fn chacha20_xor_copy(src: Bytes, src_len: i64, mut dst: Bytes, key: Bytes, nonce: Bytes, counter: i64) {
    if src_len <= 0 { return }
    var init = chacha20_init_state(key, nonce, counter)
    var x = Vec[i64].zeroed(16)
    var ks = Bytes.zeroed(64)
    var off: i64 = 0
    while off + 64 <= src_len {
        chacha20_core(init, mut x, mut ks)
        var k: i64 = 0
        while k < 64 {
            dst.write_u64_le(off + k, src.read_u64_le(off + k) ^ ks.read_u64_le(k))
            k += 8
        }
        init[12] = (init[12] + 1) & 0xffffffff
        off += 64
    }
    if off < src_len {
        chacha20_core(init, mut x, mut ks)
        let rem = src_len - off
        var i: i64 = 0
        while i < rem {
            dst[off + i] = src[off + i] ^ ks[i]
            i += 1
        }
    }
}

// 5x26-bit Poly1305 state packed into flat Vec[i64] (14 words: h[0..4], r[5..9], s[10..13])
fn poly1305_init_state(key: Bytes) -> Vec[i64] {
    var st = Vec[i64].zeroed(14)
    let t0 = key.read_u32_le(0) & 0x0fffffff
    let t1 = key.read_u32_le(4) & 0x0ffffffc
    let t2 = key.read_u32_le(8) & 0x0ffffffc
    let t3 = key.read_u32_le(12) & 0x0ffffffc

    let r0 = t0 & 0x3ffffff
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffffff
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffffff
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3ffffff
    let r4 = (t3 >> 8) & 0x3ffffff

    st[5]  = r0; st[6]  = r1; st[7]  = r2; st[8]  = r3; st[9]  = r4
    st[10] = r1 * 5; st[11] = r2 * 5; st[12] = r3 * 5; st[13] = r4 * 5
    st
}

@hot
fn poly1305_absorb_block(mut st: Vec[i64], m0: i64, m1: i64, m2: i64, m3: i64, hib: i64) {
    let r0 = st[5];  let r1 = st[6];  let r2 = st[7];  let r3 = st[8];  let r4 = st[9]
    let s1 = st[10]; let s2 = st[11]; let s3 = st[12]; let s4 = st[13]

    let h0 = st[0] + (m0 & 0x3ffffff)
    let h1 = st[1] + (((m0 >> 26) | (m1 << 6)) & 0x3ffffff)
    let h2 = st[2] + (((m1 >> 20) | (m2 << 12)) & 0x3ffffff)
    let h3 = st[3] + (((m2 >> 14) | (m3 << 18)) & 0x3ffffff)
    let h4 = st[4] + ((m3 >> 8) | hib)

    var d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
    var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
    var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
    var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
    var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

    var c = bits.lshr(d0, 26); var nh0 = d0 & 0x3ffffff
    d1 += c; c = bits.lshr(d1, 26); var nh1 = d1 & 0x3ffffff
    d2 += c; c = bits.lshr(d2, 26); let nh2 = d2 & 0x3ffffff
    d3 += c; c = bits.lshr(d3, 26); let nh3 = d3 & 0x3ffffff
    d4 += c; c = bits.lshr(d4, 26); let nh4 = d4 & 0x3ffffff
    nh0 += c * 5
    c = bits.lshr(nh0, 26); nh0 = nh0 & 0x3ffffff
    nh1 += c

    st[0] = nh0; st[1] = nh1; st[2] = nh2; st[3] = nh3; st[4] = nh4
}

fn poly1305_absorb_padded16(mut st: Vec[i64], data: Bytes, len: i64) {
    var off: i64 = 0
    while off + 16 <= len {
        poly1305_absorb_block(mut st,
            data.read_u32_le(off), data.read_u32_le(off + 4),
            data.read_u32_le(off + 8), data.read_u32_le(off + 12),
            16777216)
        off += 16
    }
    if off < len {
        var tail = Bytes.zeroed(16)
        let rem = len - off
        var j: i64 = 0
        while j < rem { tail[j] = data[off + j]; j += 1 }
        poly1305_absorb_block(mut st,
            tail.read_u32_le(0), tail.read_u32_le(4),
            tail.read_u32_le(8), tail.read_u32_le(12),
            16777216)
    }
}

fn poly1305_finish_state(st: Vec[i64], key: Bytes) -> Bytes {
    var h0 = st[0]; var h1 = st[1]; var h2 = st[2]; var h3 = st[3]; var h4 = st[4]
    var c = bits.lshr(h1, 26); h1 &= 0x3ffffff; h2 += c
    c = bits.lshr(h2, 26); h2 &= 0x3ffffff; h3 += c
    c = bits.lshr(h3, 26); h3 &= 0x3ffffff; h4 += c
    c = bits.lshr(h4, 26); h4 &= 0x3ffffff; h0 += c * 5
    c = bits.lshr(h0, 26); h0 &= 0x3ffffff; h1 += c

    var g0 = h0 + 5; c = bits.lshr(g0, 26); g0 &= 0x3ffffff
    var g1 = h1 + c; c = bits.lshr(g1, 26); g1 &= 0x3ffffff
    var g2 = h2 + c; c = bits.lshr(g2, 26); g2 &= 0x3ffffff
    var g3 = h3 + c; c = bits.lshr(g3, 26); g3 &= 0x3ffffff
    var g4 = h4 + c - 67108864 // -(1 << 26)

    let mask = g4 >> 63
    let nmask = mask ^ -1
    h0 = (h0 & mask) | (g0 & nmask)
    h1 = (h1 & mask) | (g1 & nmask)
    h2 = (h2 & mask) | (g2 & nmask)
    h3 = (h3 & mask) | (g3 & nmask)
    h4 = (h4 & mask) | (g4 & nmask)

    let p0 = (h0 | (h1 << 26)) & 0xffffffff
    let p1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff
    let p2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff
    let p3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff

    let f0 = p0 + key.read_u32_le(16)
    let f1 = p1 + key.read_u32_le(20) + (f0 >> 32)
    let f2 = p2 + key.read_u32_le(24) + (f1 >> 32)
    let f3 = p3 + key.read_u32_le(28) + (f2 >> 32)

    var tag = Bytes.with_capacity(16)
    tag.push_u32_le(f0 & 0xffffffff)
    tag.push_u32_le(f1 & 0xffffffff)
    tag.push_u32_le(f2 & 0xffffffff)
    tag.push_u32_le(f3 & 0xffffffff)
    tag
}

/// Computes the 16-byte RFC 8439 Poly1305 MAC over `msg` using 32-byte one-time `key`.
pub fn poly1305_mac(key: Bytes, msg: Bytes) -> Bytes {
    assert key.len() >= 32
    var st = poly1305_init_state(key)
    let n = msg.len()
    var off: i64 = 0
    while off + 16 <= n {
        poly1305_absorb_block(mut st,
            msg.read_u32_le(off), msg.read_u32_le(off + 4),
            msg.read_u32_le(off + 8), msg.read_u32_le(off + 12),
            16777216)
        off += 16
    }
    if off < n {
        var tail = Bytes.zeroed(16)
        let rem = n - off
        var j: i64 = 0
        while j < rem { tail[j] = msg[off + j]; j += 1 }
        tail[rem] = 1
        poly1305_absorb_block(mut st,
            tail.read_u32_le(0), tail.read_u32_le(4),
            tail.read_u32_le(8), tail.read_u32_le(12),
            0)
    }
    poly1305_finish_state(st, key)
}

fn poly1305_aead_tag(otk: Bytes, aad: Bytes, ct: Bytes, ct_len: i64) -> Bytes {
    var st = poly1305_init_state(otk)
    poly1305_absorb_padded16(mut st, aad, aad.len())
    poly1305_absorb_padded16(mut st, ct, ct_len)
    let alen = aad.len()
    poly1305_absorb_block(mut st,
        alen & 0xffffffff, bits.lshr(alen, 32) & 0xffffffff,
        ct_len & 0xffffffff, bits.lshr(ct_len, 32) & 0xffffffff,
        16777216)
    poly1305_finish_state(st, otk)
}

/// Zero-allocation RFC 8439 ChaCha20-Poly1305 seal into `out` (`ciphertext || tag(16)`).
pub fn chacha20_poly1305_seal_into(key: Bytes, nonce: Bytes, aad: Bytes, pt: Bytes, mut out: Bytes) {
    assert key.len() >= 32 && nonce.len() >= 12
    let plen = pt.len()
    cp_bytes_resize(mut out, plen + 16)
    let otk = chacha20_block(key, nonce, 0)
    chacha20_xor_copy(pt, plen, mut out, key, nonce, 1)
    let tag = poly1305_aead_tag(otk, aad, out, plen)
    out.write_u64_le(plen,     tag.read_u64_le(0))
    out.write_u64_le(plen + 8, tag.read_u64_le(8))
}

/// Encrypts `pt` using RFC 8439 ChaCha20-Poly1305 AEAD, returning `ciphertext || tag(16)`.
pub fn chacha20_poly1305_seal(key: Bytes, nonce: Bytes, aad: Bytes, pt: Bytes) -> Bytes {
    var out = Bytes.with_capacity(pt.len() + 16)
    chacha20_poly1305_seal_into(key, nonce, aad, pt, mut out)
    out
}

/// Decrypts & verifies `ct_and_tag` using RFC 8439 ChaCha20-Poly1305 AEAD into `out`.
/// Verifies authentication tag in constant time before exposing plaintext. Returns `true` iff valid.
pub fn chacha20_poly1305_open_into(key: Bytes, nonce: Bytes, aad: Bytes, ct_and_tag: Bytes, mut out: Bytes) -> bool {
    if out.len() > 0 { out.fill(0) }
    out.clear()
    if key.len() < 32 || nonce.len() < 12 || ct_and_tag.len() < 16 { return false }
    let clen = ct_and_tag.len() - 16
    let otk = chacha20_block(key, nonce, 0)
    let expected = poly1305_aead_tag(otk, aad, ct_and_tag, clen)

    var diff: i64 = 0
    var i: i64 = 0
    while i < 16 {
        diff = diff | (expected[i] ^ ct_and_tag[clen + i])
        i += 1
    }
    if diff != 0 {
        out.clear()
        return false
    }

    cp_bytes_resize(mut out, clen)
    chacha20_xor_copy(ct_and_tag, clen, mut out, key, nonce, 1)
    true
}

// ===========================================================================
// 9. Constant-Time Fp(2^255 - 19), X25519 (RFC 7748) & Ed25519 (RFC 8032)
// ===========================================================================

const CP_M51: i64 = 0x7FFFFFFFFFFFF // (1 << 51) - 1

@inline
fn fe_copy(mut w: Vec[i64], dst: i64, src: i64) {
    w[dst]     = w[src]
    w[dst + 1] = w[src + 1]
    w[dst + 2] = w[src + 2]
    w[dst + 3] = w[src + 3]
    w[dst + 4] = w[src + 4]
}

@inline
fn fe_set_u64(mut w: Vec[i64], dst: i64, v: i64) {
    w[dst]     = v & CP_M51
    w[dst + 1] = bits.lshr(v, 51)
    w[dst + 2] = 0
    w[dst + 3] = 0
    w[dst + 4] = 0
}

@inline
fn fe_set5(mut w: Vec[i64], dst: i64, l0: i64, l1: i64, l2: i64, l3: i64, l4: i64) {
    w[dst] = l0; w[dst + 1] = l1; w[dst + 2] = l2; w[dst + 3] = l3; w[dst + 4] = l4
}

@inline
fn fe_reduce_limbs(mut w: Vec[i64], dst: i64) {
    var r0 = w[dst]; var r1 = w[dst + 1]; var r2 = w[dst + 2]; var r3 = w[dst + 3]; var r4 = w[dst + 4]
    var c = bits.lshr(r0, 51); r0 &= CP_M51; r1 += c
    c = bits.lshr(r1, 51); r1 &= CP_M51; r2 += c
    c = bits.lshr(r2, 51); r2 &= CP_M51; r3 += c
    c = bits.lshr(r3, 51); r3 &= CP_M51; r4 += c
    c = bits.lshr(r4, 51); r4 &= CP_M51; r0 += c * 19
    c = bits.lshr(r0, 51); r0 &= CP_M51; r1 += c
    w[dst] = r0; w[dst + 1] = r1; w[dst + 2] = r2; w[dst + 3] = r3; w[dst + 4] = r4
}

@inline
fn fe_add(mut w: Vec[i64], dst: i64, a: i64, b: i64) {
    w[dst]     = w[a]     + w[b]
    w[dst + 1] = w[a + 1] + w[b + 1]
    w[dst + 2] = w[a + 2] + w[b + 2]
    w[dst + 3] = w[a + 3] + w[b + 3]
    w[dst + 4] = w[a + 4] + w[b + 4]
}

@inline
fn fe_sub(mut w: Vec[i64], dst: i64, a: i64, b: i64) {
    fe_reduce_limbs(mut w, b)
    let p0: i64 = 0x1FFFFFFFFFFFB4 // 4 * (2^51 - 19)
    let p1: i64 = 0x1FFFFFFFFFFFFC // 4 * (2^51 - 1)
    let s0 = (w[a]     + p0) - w[b]
    let s1 = (w[a + 1] + p1) - w[b + 1]
    let s2 = (w[a + 2] + p1) - w[b + 2]
    let s3 = (w[a + 3] + p1) - w[b + 3]
    let s4 = (w[a + 4] + p1) - w[b + 4]
    let c0 = bits.lshr(s0, 51); var r0 = s0 & CP_M51
    let x1 = s1 + c0; let c1 = bits.lshr(x1, 51); var r1 = x1 & CP_M51
    let x2 = s2 + c1; let c2 = bits.lshr(x2, 51); let r2 = x2 & CP_M51
    let x3 = s3 + c2; let c3 = bits.lshr(x3, 51); let r3 = x3 & CP_M51
    let x4 = s4 + c3; let c4 = bits.lshr(x4, 51); let r4 = x4 & CP_M51
    r0 += c4 * 19
    let c5 = bits.lshr(r0, 51); r0 &= CP_M51; r1 += c5
    w[dst] = r0; w[dst + 1] = r1; w[dst + 2] = r2; w[dst + 3] = r3; w[dst + 4] = r4
}

@inline
fn fe_neg(mut w: Vec[i64], dst: i64, a: i64) {
    fe_reduce_limbs(mut w, a)
    let p0: i64 = 0x1FFFFFFFFFFFB4
    let p1: i64 = 0x1FFFFFFFFFFFFC
    let s0 = p0 - w[a]
    let s1 = p1 - w[a + 1]
    let s2 = p1 - w[a + 2]
    let s3 = p1 - w[a + 3]
    let s4 = p1 - w[a + 4]
    let c0 = bits.lshr(s0, 51); var r0 = s0 & CP_M51
    let x1 = s1 + c0; let c1 = bits.lshr(x1, 51); var r1 = x1 & CP_M51
    let x2 = s2 + c1; let c2 = bits.lshr(x2, 51); let r2 = x2 & CP_M51
    let x3 = s3 + c2; let c3 = bits.lshr(x3, 51); let r3 = x3 & CP_M51
    let x4 = s4 + c3; let c4 = bits.lshr(x4, 51); let r4 = x4 & CP_M51
    r0 += c4 * 19
    let c5 = bits.lshr(r0, 51); r0 &= CP_M51; r1 += c5
    w[dst] = r0; w[dst + 1] = r1; w[dst + 2] = r2; w[dst + 3] = r3; w[dst + 4] = r4
}

@inline
fn fe_cswap(mut w: Vec[i64], a: i64, b: i64, swap: i64) {
    let mask = 0 - swap
    var i: i64 = 0
    while i < 5 {
        let d = (w[a + i] ^ w[b + i]) & mask
        w[a + i] = w[a + i] ^ d
        w[b + i] = w[b + i] ^ d
        i += 1
    }
}

@inline
fn fe_cmov(mut w: Vec[i64], dst: i64, src: i64, cond: i64) {
    let mask = 0 - cond
    var i: i64 = 0
    while i < 5 {
        w[dst + i] = w[dst + i] ^ ((w[dst + i] ^ w[src + i]) & mask)
        i += 1
    }
}

@hot
fn fe_mul(mut w: Vec[i64], dst: i64, a: i64, b: i64) {
    fe_reduce_limbs(mut w, a)
    fe_reduce_limbs(mut w, b)
    let a0 = w[a]; let a1 = w[a + 1]; let a2 = w[a + 2]; let a3 = w[a + 3]; let a4 = w[a + 4]
    let b0 = w[b]; let b1 = w[b + 1]; let b2 = w[b + 2]; let b3 = w[b + 3]; let b4 = w[b + 4]
    let b1_19 = b1 * 19
    let b2_19 = b2 * 19
    let b3_19 = b3 * 19
    let b4_19 = b4 * 19

    var lo = bits.mul_wrap(a0, b0); var hi = bits.mul_u128_hi(a0, b0)
    var pl = bits.mul_wrap(a1, b4_19); var ph = bits.mul_u128_hi(a1, b4_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a2, b3_19); ph = bits.mul_u128_hi(a2, b3_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a3, b2_19); ph = bits.mul_u128_hi(a3, b2_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a4, b1_19); ph = bits.mul_u128_hi(a4, b1_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    var r0 = lo & CP_M51
    var c = bits.lshr(lo, 51) | (hi << 13)

    lo = c; hi = 0
    pl = bits.mul_wrap(a0, b1); ph = bits.mul_u128_hi(a0, b1)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a1, b0); ph = bits.mul_u128_hi(a1, b0)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a2, b4_19); ph = bits.mul_u128_hi(a2, b4_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a3, b3_19); ph = bits.mul_u128_hi(a3, b3_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a4, b2_19); ph = bits.mul_u128_hi(a4, b2_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    var r1 = lo & CP_M51
    c = bits.lshr(lo, 51) | (hi << 13)

    lo = c; hi = 0
    pl = bits.mul_wrap(a0, b2); ph = bits.mul_u128_hi(a0, b2)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a1, b1); ph = bits.mul_u128_hi(a1, b1)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a2, b0); ph = bits.mul_u128_hi(a2, b0)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a3, b4_19); ph = bits.mul_u128_hi(a3, b4_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a4, b3_19); ph = bits.mul_u128_hi(a4, b3_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    let r2 = lo & CP_M51
    c = bits.lshr(lo, 51) | (hi << 13)

    lo = c; hi = 0
    pl = bits.mul_wrap(a0, b3); ph = bits.mul_u128_hi(a0, b3)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a1, b2); ph = bits.mul_u128_hi(a1, b2)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a2, b1); ph = bits.mul_u128_hi(a2, b1)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a3, b0); ph = bits.mul_u128_hi(a3, b0)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a4, b4_19); ph = bits.mul_u128_hi(a4, b4_19)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    let r3 = lo & CP_M51
    c = bits.lshr(lo, 51) | (hi << 13)

    lo = c; hi = 0
    pl = bits.mul_wrap(a0, b4); ph = bits.mul_u128_hi(a0, b4)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a1, b3); ph = bits.mul_u128_hi(a1, b3)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a2, b2); ph = bits.mul_u128_hi(a2, b2)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a3, b1); ph = bits.mul_u128_hi(a3, b1)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    pl = bits.mul_wrap(a4, b0); ph = bits.mul_u128_hi(a4, b0)
    lo = bits.add_wrap(lo, pl); hi = bits.add_wrap(hi, bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 }))
    let r4 = lo & CP_M51
    c = bits.lshr(lo, 51) | (hi << 13)

    r0 += c * 19
    let c0 = bits.lshr(r0, 51)
    r0 &= CP_M51
    r1 += c0
    w[dst] = r0; w[dst + 1] = r1; w[dst + 2] = r2; w[dst + 3] = r3; w[dst + 4] = r4
}

@inline
fn fe_sq(mut w: Vec[i64], dst: i64, a: i64) {
    fe_mul(mut w, dst, a, a)
}

fn fe_mul_small(mut w: Vec[i64], dst: i64, a: i64, k: i64) {
    fe_reduce_limbs(mut w, a)
    var lo = bits.mul_wrap(w[a], k); var hi = bits.mul_u128_hi(w[a], k)
    var r0 = lo & CP_M51; var c = bits.lshr(lo, 51) | (hi << 13)

    var pl = bits.mul_wrap(w[a + 1], k); var ph = bits.mul_u128_hi(w[a + 1], k)
    lo = bits.add_wrap(pl, c); hi = bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 })
    var r1 = lo & CP_M51; c = bits.lshr(lo, 51) | (hi << 13)

    pl = bits.mul_wrap(w[a + 2], k); ph = bits.mul_u128_hi(w[a + 2], k)
    lo = bits.add_wrap(pl, c); hi = bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 })
    let r2 = lo & CP_M51; c = bits.lshr(lo, 51) | (hi << 13)

    pl = bits.mul_wrap(w[a + 3], k); ph = bits.mul_u128_hi(w[a + 3], k)
    lo = bits.add_wrap(pl, c); hi = bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 })
    let r3 = lo & CP_M51; c = bits.lshr(lo, 51) | (hi << 13)

    pl = bits.mul_wrap(w[a + 4], k); ph = bits.mul_u128_hi(w[a + 4], k)
    lo = bits.add_wrap(pl, c); hi = bits.add_wrap(ph, if bits.ult(lo, pl) { 1 } else { 0 })
    let r4 = lo & CP_M51; c = bits.lshr(lo, 51) | (hi << 13)

    r0 += c * 19
    let c0 = bits.lshr(r0, 51); r0 &= CP_M51; r1 += c0
    w[dst] = r0; w[dst + 1] = r1; w[dst + 2] = r2; w[dst + 3] = r3; w[dst + 4] = r4
}

fn fe_from_bytes(mut w: Vec[i64], dst: i64, src: Bytes) {
    let w0 = src.read_u64_le(0)
    let w1 = src.read_u64_le(8)
    let w2 = src.read_u64_le(16)
    let w3 = src.read_u64_le(24)
    w[dst]     = w0 & CP_M51
    w[dst + 1] = (bits.lshr(w0, 51) | (w1 << 13)) & CP_M51
    w[dst + 2] = (bits.lshr(w1, 38) | (w2 << 26)) & CP_M51
    w[dst + 3] = (bits.lshr(w2, 25) | (w3 << 39)) & CP_M51
    w[dst + 4] = bits.lshr(w3, 12) & CP_M51
}

fn fe_to_bytes(mut w: Vec[i64], src: i64) -> Bytes {
    fe_reduce_limbs(mut w, src)
    fe_reduce_limbs(mut w, src)
    var h0 = w[src]; var h1 = w[src + 1]; var h2 = w[src + 2]; var h3 = w[src + 3]; var h4 = w[src + 4]
    var q = bits.lshr(h0 + 19, 51)
    q = bits.lshr(h1 + q, 51)
    q = bits.lshr(h2 + q, 51)
    q = bits.lshr(h3 + q, 51)
    q = bits.lshr(h4 + q, 51)
    h0 += 19 * q
    var c = bits.lshr(h0, 51); h0 &= CP_M51
    h1 += c; c = bits.lshr(h1, 51); h1 &= CP_M51
    h2 += c; c = bits.lshr(h2, 51); h2 &= CP_M51
    h3 += c; c = bits.lshr(h3, 51); h3 &= CP_M51
    h4 += c; h4 &= CP_M51

    var out = Bytes.with_capacity(32)
    out.push_u64_le(h0 | (h1 << 51))
    out.push_u64_le(bits.lshr(h1, 13) | (h2 << 38))
    out.push_u64_le(bits.lshr(h2, 26) | (h3 << 25))
    out.push_u64_le(bits.lshr(h3, 39) | (h4 << 12))
    out
}

fn fe_inv(mut w: Vec[i64], dst: i64, z: i64, tmp: i64) {
    let t0 = tmp
    let t1 = tmp + 5
    let t2 = tmp + 10
    let t3 = tmp + 15
    fe_sq(mut w, t0, z)
    fe_sq(mut w, t1, t0)
    fe_sq(mut w, t1, t1)
    fe_mul(mut w, t1, z, t1)
    fe_mul(mut w, t0, t0, t1)
    fe_sq(mut w, t2, t0)
    fe_mul(mut w, t1, t1, t2)
    fe_sq(mut w, t2, t1)
    var i: i64 = 1
    while i < 5 { fe_sq(mut w, t2, t2); i += 1 }
    fe_mul(mut w, t1, t2, t1)
    fe_sq(mut w, t2, t1)
    i = 1; while i < 10 { fe_sq(mut w, t2, t2); i += 1 }
    fe_mul(mut w, t2, t2, t1)
    fe_sq(mut w, t3, t2)
    i = 1; while i < 20 { fe_sq(mut w, t3, t3); i += 1 }
    fe_mul(mut w, t2, t3, t2)
    fe_sq(mut w, t2, t2)
    i = 1; while i < 10 { fe_sq(mut w, t2, t2); i += 1 }
    fe_mul(mut w, t1, t2, t1)
    fe_sq(mut w, t2, t1)
    i = 1; while i < 50 { fe_sq(mut w, t2, t2); i += 1 }
    fe_mul(mut w, t2, t2, t1)
    fe_sq(mut w, t3, t2)
    i = 1; while i < 100 { fe_sq(mut w, t3, t3); i += 1 }
    fe_mul(mut w, t2, t3, t2)
    fe_sq(mut w, t2, t2)
    i = 1; while i < 50 { fe_sq(mut w, t2, t2); i += 1 }
    fe_mul(mut w, t1, t2, t1)
    fe_sq(mut w, t1, t1)
    i = 1; while i < 5 { fe_sq(mut w, t1, t1); i += 1 }
    fe_mul(mut w, dst, t1, t0)
}

fn fe_pow22523(mut w: Vec[i64], dst: i64, z: i64, tmp: i64) {
    let t0 = tmp
    let t1 = tmp + 5
    let t2 = tmp + 10
    fe_sq(mut w, t0, z)
    fe_sq(mut w, t1, t0)
    fe_sq(mut w, t1, t1)
    fe_mul(mut w, t1, z, t1)
    fe_mul(mut w, t0, t0, t1)
    fe_sq(mut w, t0, t0)
    fe_mul(mut w, t0, t1, t0)
    fe_sq(mut w, t1, t0)
    var i: i64 = 1; while i < 5 { fe_sq(mut w, t1, t1); i += 1 }
    fe_mul(mut w, t0, t1, t0)
    fe_sq(mut w, t1, t0)
    i = 1; while i < 10 { fe_sq(mut w, t1, t1); i += 1 }
    fe_mul(mut w, t1, t1, t0)
    fe_sq(mut w, t2, t1)
    i = 1; while i < 20 { fe_sq(mut w, t2, t2); i += 1 }
    fe_mul(mut w, t1, t2, t1)
    fe_sq(mut w, t1, t1)
    i = 1; while i < 10 { fe_sq(mut w, t1, t1); i += 1 }
    fe_mul(mut w, t0, t1, t0)
    fe_sq(mut w, t1, t0)
    i = 1; while i < 50 { fe_sq(mut w, t1, t1); i += 1 }
    fe_mul(mut w, t1, t1, t0)
    fe_sq(mut w, t2, t1)
    i = 1; while i < 100 { fe_sq(mut w, t2, t2); i += 1 }
    fe_mul(mut w, t1, t2, t1)
    fe_sq(mut w, t1, t1)
    i = 1; while i < 50 { fe_sq(mut w, t1, t1); i += 1 }
    fe_mul(mut w, t0, t1, t0)
    fe_sq(mut w, t0, t0)
    fe_sq(mut w, t0, t0)
    fe_mul(mut w, dst, t0, z)
}

/// Computes RFC 7748 X25519 scalar multiplication `priv32 * pub32` in constant time
/// using a 5x51-bit Montgomery ladder with branchless `cswap`.
pub fn x25519(priv32: Bytes, pub32: Bytes) -> Bytes {
    if priv32.len() != 32 || pub32.len() != 32 { return Bytes.new() }

    // Clamp copy of scalar per RFC 7748 §5
    var e = priv32.slice_copy(0, 32)
    e[0] = e[0] & 248
    e[31] = (e[31] & 127) | 64

    // Flat workspace of 5-limb field elements (offsets in multiples of 5)
    var w = Vec[i64].zeroed(105)
    let x1  = 0;  let x2  = 5;  let z2  = 10; let x3  = 15; let z3 = 20
    let a   = 25; let aa  = 30; let b   = 35; let bb  = 40; let fe_e = 45
    let c   = 50; let d   = 55; let da  = 60; let cb  = 65; let t0 = 70
    let inv_tmp = 80 // uses 20 slots (80..99)

    fe_from_bytes(mut w, x1, pub32)
    fe_set_u64(mut w, x2, 1)
    fe_set_u64(mut w, z2, 0)
    fe_copy(mut w, x3, x1)
    fe_set_u64(mut w, z3, 1)

    var swap: i64 = 0
    var t: i64 = 254
    while t >= 0 {
        let kt = (e[t >> 3] >> (t & 7)) & 1
        swap = swap ^ kt
        fe_cswap(mut w, x2, x3, swap)
        fe_cswap(mut w, z2, z3, swap)
        swap = kt

        fe_add(mut w, a, x2, z2)
        fe_sq(mut w, aa, a)
        fe_sub(mut w, b, x2, z2)
        fe_sq(mut w, bb, b)
        fe_sub(mut w, fe_e, aa, bb)
        fe_add(mut w, c, x3, z3)
        fe_sub(mut w, d, x3, z3)
        fe_mul(mut w, da, d, a)
        fe_mul(mut w, cb, c, b)

        fe_add(mut w, t0, da, cb)
        fe_sq(mut w, x3, t0)
        fe_sub(mut w, t0, da, cb)
        fe_sq(mut w, t0, t0)
        fe_mul(mut w, z3, x1, t0)

        fe_mul(mut w, x2, aa, bb)
        fe_mul_small(mut w, t0, fe_e, 121665)
        fe_add(mut w, t0, aa, t0)
        fe_mul(mut w, z2, fe_e, t0)
        t -= 1
    }

    fe_cswap(mut w, x2, x3, swap)
    fe_cswap(mut w, z2, z3, swap)

    fe_inv(mut w, t0, z2, inv_tmp)
    fe_mul(mut w, x2, x2, t0)
    fe_to_bytes(mut w, x2)
}

/// Derives the 32-byte X25519 public key for 32-byte private scalar `priv32`.
pub fn x25519_public_key(priv32: Bytes) -> Bytes {
    var base = Bytes.zeroed(32)
    base[0] = 9
    x25519(priv32, base)
}

// ---------------------------------------------------------------------------
// Ed25519 (RFC 8032): Extended Twisted Edwards Coordinates + Constant-Time Scalar Mod L
// ---------------------------------------------------------------------------

// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493
const ED_L0: i64 = 0x5812631a5cf5d3ed
const ED_L1: i64 = 0x14def9dea2f79cd6
const ED_L2: i64 = 0x0000000000000000
const ED_L3: i64 = 0x1000000000000000

// Constant-time reduction of 512-bit unsigned LE integer `x[0..7]` modulo 253-bit L.
fn ed_sc_mod_l_512(x: Vec[i64]) -> Bytes {
    var r0: i64 = 0; var r1: i64 = 0; var r2: i64 = 0; var r3: i64 = 0; var r4: i64 = 0
    var bit: i64 = 511
    while bit >= 0 {
        let b_in = bits.lshr(x[bit >> 6], bit & 63) & 1
        // Shift 5-limb remainder left by 1 and bring in b_in
        r4 = (r4 << 1) | bits.lshr(r3, 63)
        r3 = (r3 << 1) | bits.lshr(r2, 63)
        r2 = (r2 << 1) | bits.lshr(r1, 63)
        r1 = (r1 << 1) | bits.lshr(r0, 63)
        r0 = (r0 << 1) | b_in

        // Compute diff = rem - L with borrow propagation
        let d0 = bits.sub_wrap(r0, ED_L0)
        let b0 = if bits.ult(r0, ED_L0) { 1 } else { 0 }

        let t1 = bits.sub_wrap(r1, ED_L1)
        let b1a = if bits.ult(r1, ED_L1) { 1 } else { 0 }
        let d1 = bits.sub_wrap(t1, b0)
        let b1 = b1a | (if bits.ult(t1, b0) { 1 } else { 0 })

        // ED_L2 == 0
        let d2 = bits.sub_wrap(r2, b1)
        let b2 = if bits.ult(r2, b1) { 1 } else { 0 }

        let t3 = bits.sub_wrap(r3, ED_L3)
        let b3a = if bits.ult(r3, ED_L3) { 1 } else { 0 }
        let d3 = bits.sub_wrap(t3, b2)
        let b3 = b3a | (if bits.ult(t3, b2) { 1 } else { 0 })

        let d4 = bits.sub_wrap(r4, b3)
        let borrow = if bits.ult(r4, b3) { 1 } else { 0 }

        // Branchless constant-time select: keep r if borrow == 1, else take d
        let mask = 0 - borrow
        let nmask = mask ^ -1
        r0 = (r0 & mask) | (d0 & nmask)
        r1 = (r1 & mask) | (d1 & nmask)
        r2 = (r2 & mask) | (d2 & nmask)
        r3 = (r3 & mask) | (d3 & nmask)
        r4 = (r4 & mask) | (d4 & nmask)
        bit -= 1
    }

    var out = Bytes.with_capacity(32)
    out.push_u64_le(r0)
    out.push_u64_le(r1)
    out.push_u64_le(r2)
    out.push_u64_le(r3)
    out
}

fn ed_sc_reduce64(hash64: Bytes) -> Bytes {
    var x = Vec[i64].zeroed(8)
    var i: i64 = 0
    while i < 8 {
        x[i] = hash64.read_u64_le(i << 3)
        i += 1
    }
    ed_sc_mod_l_512(x)
}

// Computes (a * b + c) mod L where a, b, c are 32-byte LE scalars (a < L, b < 2^255, c < L).
fn ed_sc_muladd(a_bytes: Bytes, b_bytes: Bytes, c_bytes: Bytes) -> Bytes {
    var a = Vec[i64].zeroed(4)
    var b = Vec[i64].zeroed(4)
    var acc = Vec[i64].zeroed(8)
    var i: i64 = 0
    while i < 4 {
        a[i] = a_bytes.read_u64_le(i << 3)
        b[i] = b_bytes.read_u64_le(i << 3)
        acc[i] = c_bytes.read_u64_le(i << 3)
        i += 1
    }

    i = 0
    while i < 4 {
        var carry: i64 = 0
        var j: i64 = 0
        while j < 4 {
            let pl = bits.mul_wrap(a[i], b[j])
            let ph = bits.mul_u128_hi(a[i], b[j])
            let s1 = bits.add_wrap(acc[i + j], pl)
            let c1 = if bits.ult(s1, pl) { 1 } else { 0 }
            let s2 = bits.add_wrap(s1, carry)
            let c2 = if bits.ult(s2, carry) { 1 } else { 0 }
            acc[i + j] = s2
            carry = bits.add_wrap(ph, c1 + c2)
            j += 1
        }
        acc[i + 4] = bits.add_wrap(acc[i + 4], carry)
        i += 1
    }
    ed_sc_mod_l_512(acc)
}

fn ed_sc_is_canonical(s_bytes: Bytes) -> bool {
    let s0 = s_bytes.read_u64_le(0)
    let s1 = s_bytes.read_u64_le(8)
    let s2 = s_bytes.read_u64_le(16)
    let s3 = s_bytes.read_u64_le(24)
    if bits.ult(s3, ED_L3) { return true }
    if s3 != ED_L3 { return false }
    if s2 != 0 { return false }
    if bits.ult(s1, ED_L1) { return true }
    if s1 != ED_L1 { return false }
    bits.ult(s0, ED_L0)
}

// Extended point (X, Y, Z, T) occupies 20 i64 slots: X=+0, Y=+5, Z=+10, T=+15.
fn ge_set_identity(mut w: Vec[i64], p: i64) {
    fe_set_u64(mut w, p,      0)
    fe_set_u64(mut w, p + 5,  1)
    fe_set_u64(mut w, p + 10, 1)
    fe_set_u64(mut w, p + 15, 0)
}

fn ge_set_basepoint(mut w: Vec[i64], p: i64) {
    fe_set5(mut w, p,      0x62d608f25d51a, 0x412a4b4f6592a, 0x75b7171a4b31d, 0x1ff60527118fe, 0x216936d3cd6e5)
    fe_set5(mut w, p + 5,  0x6666666666658, 0x4cccccccccccc, 0x1999999999999, 0x3333333333333, 0x6666666666666)
    fe_set_u64(mut w, p + 10, 1)
    fe_set5(mut w, p + 15, 0x68ab3a5b7dda3, 0x00eea2a5eadbb, 0x2af8df483c27e, 0x332b375274732, 0x67875f0fd78b7)
}

fn ge_set_consts(mut w: Vec[i64], c_d: i64, c_d2: i64, c_sqrtm1: i64) {
    fe_set5(mut w, c_d,      0x34dca135978a3, 0x1a8283b156ebd, 0x5e7a26001c029, 0x739c663a03cbb, 0x52036cee2b6ff)
    fe_set5(mut w, c_d2,     0x69b9426b2f159, 0x35050762add7a, 0x3cf44c0038052, 0x6738cc7407977, 0x2406d9dc56dff)
    fe_set5(mut w, c_sqrtm1, 0x61b274a0ea0b0, 0x0d5a5fc8f189d, 0x7ef5e9cbd0c60, 0x78595a6804c9e, 0x2b8324804fc1d)
}

fn ge_cmov(mut w: Vec[i64], dst: i64, src: i64, cond: i64) {
    fe_cmov(mut w, dst,      src,      cond)
    fe_cmov(mut w, dst + 5,  src + 5,  cond)
    fe_cmov(mut w, dst + 10, src + 10, cond)
    fe_cmov(mut w, dst + 15, src + 15, cond)
}

// Complete unified extended Edwards point addition: dst = p1 + p2 (tmp needs 45 slots).
@hot
fn ge_add(mut w: Vec[i64], dst: i64, p1: i64, p2: i64, c_d2: i64, tmp: i64) {
    let t0 = tmp;      let t1 = tmp + 5;  let fa = tmp + 10; let fb = tmp + 15
    let fc = tmp + 20; let fd = tmp + 25; let fe = tmp + 30; let ff = tmp + 35
    let fg = tmp + 40; let fh = tmp + 45

    fe_sub(mut w, t0, p1 + 5, p1)         // Y1 - X1
    fe_sub(mut w, t1, p2 + 5, p2)         // Y2 - X2
    fe_mul(mut w, fa, t0, t1)             // A = (Y1 - X1)(Y2 - X2)

    fe_add(mut w, t0, p1 + 5, p1)         // Y1 + X1
    fe_add(mut w, t1, p2 + 5, p2)         // Y2 + X2
    fe_mul(mut w, fb, t0, t1)             // B = (Y1 + X1)(Y2 + X2)

    fe_mul(mut w, t0, p1 + 15, c_d2)      // T1 * 2d
    fe_mul(mut w, fc, t0, p2 + 15)        // C = T1 * 2d * T2

    fe_mul(mut w, t0, p1 + 10, p2 + 10)   // Z1 * Z2
    fe_add(mut w, fd, t0, t0)             // D = 2 * Z1 * Z2

    fe_sub(mut w, fe, fb, fa)             // E = B - A
    fe_sub(mut w, ff, fd, fc)             // F = D - C
    fe_add(mut w, fg, fd, fc)             // G = D + C
    fe_add(mut w, fh, fb, fa)             // H = B + A

    fe_mul(mut w, dst,      fe, ff)       // X3 = E * F
    fe_mul(mut w, dst + 5,  fg, fh)       // Y3 = G * H
    fe_mul(mut w, dst + 10, ff, fg)       // Z3 = F * G
    fe_mul(mut w, dst + 15, fe, fh)       // T3 = E * H
}

// RFC 8032 §5.1.4 dedicated extended Edwards point doubling: dst = 2 * p1 (tmp needs 40 slots).
@hot
fn ge_double(mut w: Vec[i64], dst: i64, p1: i64, tmp: i64) {
    let fa = tmp;      let fb = tmp + 5;  let fc = tmp + 10; let fh = tmp + 15
    let fe = tmp + 20; let fg = tmp + 25; let ff = tmp + 30; let t0 = tmp + 35

    fe_sq(mut w, fa, p1)                  // A = X1^2
    fe_sq(mut w, fb, p1 + 5)              // B = Y1^2
    fe_sq(mut w, t0, p1 + 10)             // Z1^2
    fe_add(mut w, fc, t0, t0)             // C = 2 * Z1^2
    fe_add(mut w, fh, fa, fb)             // H = A + B
    fe_add(mut w, t0, p1, p1 + 5)         // X1 + Y1
    fe_sq(mut w, t0, t0)                  // (X1 + Y1)^2
    fe_sub(mut w, fe, fh, t0)             // E = H - (X1 + Y1)^2
    fe_sub(mut w, fg, fa, fb)             // G = A - B
    fe_add(mut w, ff, fc, fg)             // F = C + G

    fe_mul(mut w, dst,      fe, ff)       // X3 = E * F
    fe_mul(mut w, dst + 5,  fg, fh)       // Y3 = G * H
    fe_mul(mut w, dst + 10, ff, fg)       // Z3 = F * G
    fe_mul(mut w, dst + 15, fe, fh)       // T3 = E * H
}

// Constant-time scalar multiplication: dst = scalar32 * base_p
// `add_buf` (20 slots) and `tmp` (50 slots) are scratch slices in `w`.
fn ge_scalarmult_ct(mut w: Vec[i64], dst: i64, scalar32: Bytes, base_p: i64, c_d2: i64, add_buf: i64, tmp: i64) {
    ge_set_identity(mut w, dst)
    var bit: i64 = 255
    while bit >= 0 {
        let kb = (scalar32[bit >> 3] >> (bit & 7)) & 1
        ge_double(mut w, dst, dst, tmp)
        ge_add(mut w, add_buf, dst, base_p, c_d2, tmp)
        ge_cmov(mut w, dst, add_buf, kb)
        bit -= 1
    }
}

fn ge_to_bytes(mut w: Vec[i64], p: i64, tmp: i64) -> Bytes {
    let zi = tmp
    let ax = tmp + 5
    let ay = tmp + 10
    let inv_tmp = tmp + 15 // 20 slots
    fe_inv(mut w, zi, p + 10, inv_tmp)
    fe_mul(mut w, ax, p, zi)
    fe_mul(mut w, ay, p + 5, zi)
    let x_bytes = fe_to_bytes(mut w, ax)
    var out = fe_to_bytes(mut w, ay)
    out[31] = out[31] | ((x_bytes[0] & 1) << 7)
    out
}

// RFC 8032 §5.1.3 strict point decoding (rejects y >= p, non-curve points, and negative zero x).
fn ge_from_bytes(mut w: Vec[i64], dst: i64, src: Bytes, c_d: i64, c_sqrtm1: i64, tmp: i64) -> bool {
    let sign = (src[31] >> 7) & 1

    // Strict canonical check: y < 2^255 - 19
    let y0 = src.read_u64_le(0)
    let y1 = src.read_u64_le(8)
    let y2 = src.read_u64_le(16)
    let y3 = src.read_u64_le(24) & 0x7fffffffffffffff
    if y3 == 0x7fffffffffffffff && y2 == 0xffffffffffffffff &&
       y1 == 0xffffffffffffffff && bits.uge(y0, 0xffffffffffffffed) {
        return false
    }

    let fy  = dst + 5
    let fx  = dst
    let fz  = dst + 10
    let ft  = dst + 15
    let u   = tmp;      let v   = tmp + 5;  let v3  = tmp + 10
    let uv7 = tmp + 15; let chk = tmp + 20; let t0  = tmp + 25
    let pow_tmp = tmp + 30 // 15 slots

    fe_from_bytes(mut w, fy, src)
    fe_set_u64(mut w, fz, 1)

    fe_sq(mut w, t0, fy)          // y^2
    fe_sub(mut w, u, t0, fz)      // u = y^2 - 1
    fe_mul(mut w, v, t0, c_d)     // d * y^2
    fe_add(mut w, v, v, fz)       // v = d * y^2 + 1

    fe_sq(mut w, t0, v)           // v^2
    fe_mul(mut w, v3, t0, v)      // v^3
    fe_sq(mut w, t0, v3)          // v^6
    fe_mul(mut w, t0, t0, v)      // v^7
    fe_mul(mut w, uv7, u, t0)     // u * v^7
    fe_pow22523(mut w, fx, uv7, pow_tmp)
    fe_mul(mut w, fx, fx, u)
    fe_mul(mut w, fx, fx, v3)     // x = u * v^3 * (u * v^7)^((p-5)/8)

    fe_sq(mut w, chk, fx)
    fe_mul(mut w, chk, chk, v)    // v * x^2
    let chk_b = fe_to_bytes(mut w, chk)
    let u_b = fe_to_bytes(mut w, u)
    if !ct_eq_bytes(chk_b, u_b) {
        fe_neg(mut w, t0, u)
        let nu_b = fe_to_bytes(mut w, t0)
        if !ct_eq_bytes(chk_b, nu_b) {
            return false
        }
        fe_mul(mut w, fx, fx, c_sqrtm1)
    }

    let x_b = fe_to_bytes(mut w, fx)
    var x_or: i64 = 0
    var i: i64 = 0
    while i < 32 { x_or = x_or | x_b[i]; i += 1 }
    if x_or == 0 && sign == 1 { return false }

    if (x_b[0] & 1) != sign {
        fe_neg(mut w, fx, fx)
    }
    fe_mul(mut w, ft, fx, fy)
    true
}

/// Derives the 32-byte Ed25519 public key from a 32-byte private `seed32` (RFC 8032).
pub fn ed25519_public_key(seed32: Bytes) -> Bytes {
    if seed32.len() != 32 { return Bytes.new() }
    let h = sha512_raw(seed32)
    var a_sc = h.slice_copy(0, 32)
    a_sc[0] = a_sc[0] & 248
    a_sc[31] = (a_sc[31] & 127) | 64

    var w = Vec[i64].zeroed(130)
    let c_d = 0; let c_d2 = 5; let c_sqrtm1 = 10
    let p_base = 15; let p_res = 35; let p_add = 55; let tmp = 75
    ge_set_consts(mut w, c_d, c_d2, c_sqrtm1)
    ge_set_basepoint(mut w, p_base)
    ge_scalarmult_ct(mut w, p_res, a_sc, p_base, c_d2, p_add, tmp)
    ge_to_bytes(mut w, p_res, tmp)
}

/// Signs `msg` with 32-byte Ed25519 private `seed32` (RFC 8032), returning the 64-byte signature.
pub fn ed25519_sign(seed32: Bytes, msg: Bytes) -> Bytes {
    if seed32.len() != 32 { return Bytes.new() }
    let h = sha512_raw(seed32)
    var a_sc = h.slice_copy(0, 32)
    a_sc[0] = a_sc[0] & 248
    a_sc[31] = (a_sc[31] & 127) | 64
    let prefix = h.slice_copy(32, 32)

    var w = Vec[i64].zeroed(130)
    let c_d = 0; let c_d2 = 5; let c_sqrtm1 = 10
    let p_base = 15; let p_res = 35; let p_add = 55; let tmp = 75
    ge_set_consts(mut w, c_d, c_d2, c_sqrtm1)
    ge_set_basepoint(mut w, p_base)

    // Public key A = a * B
    ge_scalarmult_ct(mut w, p_res, a_sc, p_base, c_d2, p_add, tmp)
    let pub32 = ge_to_bytes(mut w, p_res, tmp)

    // r = SHA512(prefix || msg) mod L
    var r_hasher = Sha512.new()
    r_hasher.update(prefix)
    r_hasher.update(msg)
    let r_sc = ed_sc_reduce64(r_hasher.finalize())

    // R = r * B
    ge_scalarmult_ct(mut w, p_res, r_sc, p_base, c_d2, p_add, tmp)
    let r_enc = ge_to_bytes(mut w, p_res, tmp)

    // k = SHA512(R || pub32 || msg) mod L
    var k_hasher = Sha512.new()
    k_hasher.update(r_enc)
    k_hasher.update(pub32)
    k_hasher.update(msg)
    let k_sc = ed_sc_reduce64(k_hasher.finalize())

    // S = (k * a + r) mod L
    let s_sc = ed_sc_muladd(k_sc, a_sc, r_sc)

    var sig = Bytes.with_capacity(64)
    sig.push_bytes(r_enc)
    sig.push_bytes(s_sc)
    sig
}

/// Verifies a 64-byte Ed25519 signature `sig64` over `msg` against 32-byte `pub32` (RFC 8032).
pub fn ed25519_verify(pub32: Bytes, msg: Bytes, sig64: Bytes) -> bool {
    if pub32.len() != 32 || sig64.len() != 64 { return false }
    let r_enc = sig64.slice_copy(0, 32)
    let s_sc = sig64.slice_copy(32, 32)

    // Strictly reject malleable signatures with S >= L
    if !ed_sc_is_canonical(s_sc) { return false }

    var w = Vec[i64].zeroed(170)
    let c_d = 0; let c_d2 = 5; let c_sqrtm1 = 10
    let p_base = 15; let p_negA = 35; let p_sb = 55; let p_ka = 75; let p_add = 95; let tmp = 115
    ge_set_consts(mut w, c_d, c_d2, c_sqrtm1)
    ge_set_basepoint(mut w, p_base)

    if !ge_from_bytes(mut w, p_negA, pub32, c_d, c_sqrtm1, tmp) { return false }
    // Negate A: (-X, Y, Z, -T)
    fe_neg(mut w, p_negA, p_negA)
    fe_neg(mut w, p_negA + 15, p_negA + 15)

    // k = SHA512(R || pub32 || msg) mod L
    var k_hasher = Sha512.new()
    k_hasher.update(r_enc)
    k_hasher.update(pub32)
    k_hasher.update(msg)
    let k_sc = ed_sc_reduce64(k_hasher.finalize())

    // Compute R_check = S * B + k * (-A) and compare canonical encoding against R
    ge_scalarmult_ct(mut w, p_sb, s_sc, p_base, c_d2, p_add, tmp)
    ge_scalarmult_ct(mut w, p_ka, k_sc, p_negA, c_d2, p_add, tmp)
    ge_add(mut w, p_add, p_sb, p_ka, c_d2, tmp)
    let r_check = ge_to_bytes(mut w, p_add, tmp)
    ct_eq_bytes(r_check, r_enc)
}
