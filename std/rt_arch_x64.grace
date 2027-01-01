use std.simd.{u8x16, u8x32, i32x4, i32x8}

pub const ARCH_ARM64: i64 = 0
pub const ARCH_X64: i64 = 1

static mut g_x64_cpu_caps: i64 = 0

// Bitmask cached in `g_x64_cpu_caps`:
//   bit 0 (1):  initialized
//   bit 1 (2):  SHA-NI
//   bit 2 (4):  AVX-512F (with OSXSAVE + XCR0[1,2,5,6,7])
//   bit 3 (8):  AVX-512F + VPCLMULQDQ
//   bit 4 (16): AVX-512F + AVX-512BW + AVX-512VBMI
//   bit 5 (32): PCLMULQDQ
//   bit 6 (64): AES-NI + PCLMULQDQ + SSSE3
fn rt_x64_detect_caps(regs_ptr: i64) -> i64 {
    var caps: i64 = 1
    let max_leaf = __cpu.cpuid(0, 0, regs_ptr)
    if max_leaf >= 1 {
        let _ = __cpu.cpuid(1, 0, regs_ptr)
        let ecx1 = __mem.load_u32(regs_ptr, 8)
        let has_osxsave = ((ecx1 >> 27) & 1) != 0
        if ((ecx1 >> 1) & 1) != 0 { caps = caps | 32 }
        if (ecx1 & 0x02000202) == 0x02000202 { caps = caps | 64 }
        if max_leaf >= 7 {
            let _ = __cpu.cpuid(7, 0, regs_ptr)
            let ebx7 = __mem.load_u32(regs_ptr, 4)
            let ecx7 = __mem.load_u32(regs_ptr, 8)
            if ((ebx7 >> 29) & 1) != 0 { caps = caps | 2 }
            if has_osxsave {
                let xcr0 = __cpu.x64_xgetbv(0)
                // Require XMM(1), YMM(2), OPMASK(5), ZMM_Hi256(6), Hi16_ZMM(7) -> 0xE6
                if (xcr0 & 0xE6) == 0xE6 && ((ebx7 >> 16) & 1) != 0 {
                    caps = caps | 4
                    if ((ecx7 >> 10) & 1) != 0 { caps = caps | 8 }
                    if ((ebx7 >> 30) & 1) != 0 && ((ecx7 >> 1) & 1) != 0 { caps = caps | 16 }
                }
            }
        }
    }
    g_x64_cpu_caps = caps
    caps
}

@inline
fn rt_x64_caps() -> i64 {
    let c = g_x64_cpu_caps
    if c != 0 { return c }
    let regs = __mem.stack_alloc(16)
    rt_x64_detect_caps(regs)
}

/// Returns `true` if this x86-64 CPU supports hardware SHA-NI (CPUID leaf 7 EBX bit 29).
/// `regs_ptr` must point to a 16-byte writable scratch buffer.
pub fn rt_sha256_has_hw(regs_ptr: i64) -> bool {
    let c = g_x64_cpu_caps
    if c != 0 { return (c & 2) != 0 }
    (rt_x64_detect_caps(regs_ptr) & 2) != 0
}

pub fn rt_crc32c_has_vpclmul() -> bool {
    (rt_x64_caps() & 8) != 0
}

pub fn rt_x64_has_pclmul() -> bool {
    (rt_x64_caps() & 32) != 0
}

pub fn rt_x64_has_aes_gcm() -> bool {
    (rt_x64_caps() & 64) != 0
}

@hot
pub fn rt_crc32c_vpclmul(crc: i64, ptr: i64, len: i64) -> i64 {
    __cpu.x64_crc32c_vpclmul(crc, ptr, len)
}

/// Hardware x86-64 SHA-NI SHA-256 multi-block compression (`nblocks` x 64-byte blocks).
/// - `st_ptr`: 32-byte buffer holding 8 little-endian `u32` words `[h0..h7]`
/// - `data_ptr`: input bytes (`nblocks * 64` bytes)
/// - `k32_ptr`: 256-byte table of 64 little-endian `u32` round constants `K[0..63]`
/// - `shuf_ptr`: 64-byte table of 4 16-byte `pshufb` masks:
///     `+0`: bswap32, `+16`: hi64->lo64, `+32`: palignr4 lo (m2), `+48`: palignr4 hi (m3)
/// - `tmp_ptr`: 32-byte scratch buffer for initial/final state packing
@hot
pub fn rt_sha256_compress_blocks_hw(
    st_ptr: i64,
    data_ptr: i64,
    nblocks: i64,
    k32_ptr: i64,
    shuf_ptr: i64,
    tmp_ptr: i64,
) {
    if nblocks <= 0 { return }

    // Pack [h0..h7] into SHA-NI state registers:
    //   state0 (ABEF) = [h5, h4, h1, h0]
    //   state1 (CDGH) = [h7, h6, h3, h2]
    __mem.store_u32(tmp_ptr, 0,  __mem.load_u32(st_ptr, 20))
    __mem.store_u32(tmp_ptr, 4,  __mem.load_u32(st_ptr, 16))
    __mem.store_u32(tmp_ptr, 8,  __mem.load_u32(st_ptr, 4))
    __mem.store_u32(tmp_ptr, 12, __mem.load_u32(st_ptr, 0))
    __mem.store_u32(tmp_ptr, 16, __mem.load_u32(st_ptr, 28))
    __mem.store_u32(tmp_ptr, 20, __mem.load_u32(st_ptr, 24))
    __mem.store_u32(tmp_ptr, 24, __mem.load_u32(st_ptr, 12))
    __mem.store_u32(tmp_ptr, 28, __mem.load_u32(st_ptr, 8))

    var state0 = __mem.load_i32x4(tmp_ptr, 0)
    var state1 = __mem.load_i32x4(tmp_ptr, 16)

    let shuf_bswap = __mem.load_u8x16(shuf_ptr, 0)

    var p = data_ptr
    let end_p = data_ptr + (nblocks << 6)
    while p < end_p {
        __mem.prefetch(p + 512)
        let abef_save = state0
        let cdgh_save = state1

        var m0 = __mem.load_u8x16(p, 0).shuffle(shuf_bswap).as_i32x4()
        var m1 = __mem.load_u8x16(p, 16).shuffle(shuf_bswap).as_i32x4()
        var m2 = __mem.load_u8x16(p, 32).shuffle(shuf_bswap).as_i32x4()
        var m3 = __mem.load_u8x16(p, 48).shuffle(shuf_bswap).as_i32x4()

        // Rounds 0..3
        var msg = m0 + __mem.load_i32x4(k32_ptr, 0)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi0 = __cpu.x64_pshufd(msg, 0x0E)
        m0 = __cpu.sha256msg1(m0, m1).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi0).as_i32x4()

        // Rounds 4..7
        msg = m1 + __mem.load_i32x4(k32_ptr, 16)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi1 = __cpu.x64_pshufd(msg, 0x0E)
        m1 = __cpu.sha256msg1(m1, m2).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi1).as_i32x4()

        // Rounds 8..11
        msg = m2 + __mem.load_i32x4(k32_ptr, 32)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi2 = __cpu.x64_pshufd(msg, 0x0E)
        m0 = __cpu.sha256msg2(m0 + __cpu.x64_palignr(m3, m2, 4), m3).as_i32x4()
        m2 = __cpu.sha256msg1(m2, m3).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi2).as_i32x4()

        // Rounds 12..15
        msg = m3 + __mem.load_i32x4(k32_ptr, 48)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi3 = __cpu.x64_pshufd(msg, 0x0E)
        m1 = __cpu.sha256msg2(m1 + __cpu.x64_palignr(m0, m3, 4), m0).as_i32x4()
        m3 = __cpu.sha256msg1(m3, m0).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi3).as_i32x4()

        // Rounds 16..19
        msg = m0 + __mem.load_i32x4(k32_ptr, 64)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi4 = __cpu.x64_pshufd(msg, 0x0E)
        m2 = __cpu.sha256msg2(m2 + __cpu.x64_palignr(m1, m0, 4), m1).as_i32x4()
        m0 = __cpu.sha256msg1(m0, m1).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi4).as_i32x4()

        // Rounds 20..23
        msg = m1 + __mem.load_i32x4(k32_ptr, 80)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi5 = __cpu.x64_pshufd(msg, 0x0E)
        m3 = __cpu.sha256msg2(m3 + __cpu.x64_palignr(m2, m1, 4), m2).as_i32x4()
        m1 = __cpu.sha256msg1(m1, m2).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi5).as_i32x4()

        // Rounds 24..27
        msg = m2 + __mem.load_i32x4(k32_ptr, 96)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi6 = __cpu.x64_pshufd(msg, 0x0E)
        m0 = __cpu.sha256msg2(m0 + __cpu.x64_palignr(m3, m2, 4), m3).as_i32x4()
        m2 = __cpu.sha256msg1(m2, m3).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi6).as_i32x4()

        // Rounds 28..31
        msg = m3 + __mem.load_i32x4(k32_ptr, 112)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi7 = __cpu.x64_pshufd(msg, 0x0E)
        m1 = __cpu.sha256msg2(m1 + __cpu.x64_palignr(m0, m3, 4), m0).as_i32x4()
        m3 = __cpu.sha256msg1(m3, m0).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi7).as_i32x4()

        // Rounds 32..35
        msg = m0 + __mem.load_i32x4(k32_ptr, 128)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi8 = __cpu.x64_pshufd(msg, 0x0E)
        m2 = __cpu.sha256msg2(m2 + __cpu.x64_palignr(m1, m0, 4), m1).as_i32x4()
        m0 = __cpu.sha256msg1(m0, m1).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi8).as_i32x4()

        // Rounds 36..39
        msg = m1 + __mem.load_i32x4(k32_ptr, 144)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi9 = __cpu.x64_pshufd(msg, 0x0E)
        m3 = __cpu.sha256msg2(m3 + __cpu.x64_palignr(m2, m1, 4), m2).as_i32x4()
        m1 = __cpu.sha256msg1(m1, m2).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi9).as_i32x4()

        // Rounds 40..43
        msg = m2 + __mem.load_i32x4(k32_ptr, 160)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi10 = __cpu.x64_pshufd(msg, 0x0E)
        m0 = __cpu.sha256msg2(m0 + __cpu.x64_palignr(m3, m2, 4), m3).as_i32x4()
        m2 = __cpu.sha256msg1(m2, m3).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi10).as_i32x4()

        // Rounds 44..47
        msg = m3 + __mem.load_i32x4(k32_ptr, 176)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi11 = __cpu.x64_pshufd(msg, 0x0E)
        m1 = __cpu.sha256msg2(m1 + __cpu.x64_palignr(m0, m3, 4), m0).as_i32x4()
        m3 = __cpu.sha256msg1(m3, m0).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi11).as_i32x4()

        // Rounds 48..51
        msg = m0 + __mem.load_i32x4(k32_ptr, 192)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi12 = __cpu.x64_pshufd(msg, 0x0E)
        m2 = __cpu.sha256msg2(m2 + __cpu.x64_palignr(m1, m0, 4), m1).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi12).as_i32x4()

        // Rounds 52..55
        msg = m1 + __mem.load_i32x4(k32_ptr, 208)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        let msg_hi13 = __cpu.x64_pshufd(msg, 0x0E)
        m3 = __cpu.sha256msg2(m3 + __cpu.x64_palignr(m2, m1, 4), m2).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, msg_hi13).as_i32x4()

        // Rounds 56..59
        msg = m2 + __mem.load_i32x4(k32_ptr, 224)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, __cpu.x64_pshufd(msg, 0x0E)).as_i32x4()

        // Rounds 60..63
        msg = m3 + __mem.load_i32x4(k32_ptr, 240)
        state1 = __cpu.sha256rnds2(state1, state0, msg).as_i32x4()
        state0 = __cpu.sha256rnds2(state0, state1, __cpu.x64_pshufd(msg, 0x0E)).as_i32x4()

        state0 = state0 + abef_save
        state1 = state1 + cdgh_save
        p += 64
    }

    // Unpack state0 = [F, E, B, A], state1 = [H, G, D, C] back into st_ptr[0..8]
    __mem.store_i32x4(tmp_ptr, 0, state0)
    __mem.store_i32x4(tmp_ptr, 16, state1)
    __mem.store_u32(st_ptr, 0,  __mem.load_u32(tmp_ptr, 12))
    __mem.store_u32(st_ptr, 4,  __mem.load_u32(tmp_ptr, 8))
    __mem.store_u32(st_ptr, 8,  __mem.load_u32(tmp_ptr, 28))
    __mem.store_u32(st_ptr, 12, __mem.load_u32(tmp_ptr, 24))
    __mem.store_u32(st_ptr, 16, __mem.load_u32(tmp_ptr, 4))
    __mem.store_u32(st_ptr, 20, __mem.load_u32(tmp_ptr, 0))
    __mem.store_u32(st_ptr, 24, __mem.load_u32(tmp_ptr, 20))
    __mem.store_u32(st_ptr, 28, __mem.load_u32(tmp_ptr, 16))
}

/// Hardware AVX2 Muła-Lemire 24B -> 32B Base64 encoder using `vpmulhuw` + `vpmullw`.
/// `stbl`: +32 off_lut_std, +64 off_lut_url, +96 shuf_avx2 ([1,0,2,1, ...]).
@hot
pub fn rt_b64_encode_avx2(src_ptr: i64, dst_ptr: i64, simd_end: i64, stbl: i64, is_url: bool) -> i64 {
    let shuf    = __mem.load_u8x32(stbl, 96)
    let off_lut = __mem.load_u8x32(stbl, if is_url { 64 } else { 32 })
    let t0_mask = i32x8.splat(0x0fc0fc00).as_u8x32()
    let t1_mul  = i32x8.splat(0x04000040).as_u8x32()
    let t2_mask = i32x8.splat(0x003f03f0).as_u8x32()
    let t3_mul  = i32x8.splat(0x01000010).as_u8x32()
    let v51     = u8x32.splat(51)
    let v26     = u8x32.splat(26)
    let v13     = u8x32.splat(13)
    let v0      = u8x32.zero()

    var i: i64 = 0
    var o: i64 = 0
    while i <= simd_end {
        let lo16 = __mem.load_u8x16(src_ptr + i, 0)
        let hi16 = __mem.load_u8x16(src_ptr + i, 12)
        let v    = lo16.concat(hi16).shuffle(shuf)
        let t1   = __cpu.x64_mulhuw(v & t0_mask, t1_mul)
        let t3   = __cpu.x64_mullw(v & t2_mask, t3_mul)
        let idx  = t1 | t3
        let r    = idx.sat_sub(v51) + idx.lt(v26).select(v13, v0)
        let enc  = idx + off_lut.shuffle(r)
        __mem.store_u8x32(dst_ptr + o, enc)
        i += 24
        o += 32
    }
    i
}

/// Hardware AVX2 Muła-Lemire 32B -> 24B Base64 decoder using `vpmaddubsw` + `vpmaddwd`.
/// `dtbl`: +0 lo_lut, +32 hi_lut_std, +64 hi_lut_url, +96 hi_off_std, +128 hi_off_url, +160 pack_shuf.
@hot
pub fn rt_b64_decode_avx2(src_ptr: i64, dst_ptr: i64, simd_end: i64, dtbl: i64, is_url: bool) -> i64 {
    let lo_lut     = __mem.load_u8x32(dtbl, 0)
    let hi_lut     = __mem.load_u8x32(dtbl, if is_url { 64 } else { 32 })
    let hi_off_lut = __mem.load_u8x32(dtbl, if is_url { 128 } else { 96 })
    let pack_shuf  = __mem.load_u8x32(dtbl, 160)
    let v0f        = u8x32.splat(15)
    let v0         = u8x32.zero()
    let v_spec     = u8x32.splat(if is_url { 95 } else { 47 })
    let v_spec_adj = u8x32.splat(if is_url { 33 } else { 253 })
    let mul_64_1   = i32x8.splat(0x01400140).as_u8x32()
    let mul_4096   = i32x8.splat(0x00011000).as_u8x32()

    var i: i64 = 0
    var o: i64 = 0
    while i <= simd_end {
        let inp = __mem.load_u8x32(src_ptr + i, 0)
        let hi  = inp.as_i32x8().shr(4).as_u8x32() & v0f
        let ok  = lo_lut.shuffle(inp & v0f) & hi_lut.shuffle(hi)
        if ok.eq(v0).any() {
            return i
        }
        let idx = inp + hi_off_lut.shuffle(hi) + inp.eq(v_spec).select(v_spec_adj, v0)
        let m1  = __cpu.x64_maddubsw(idx, mul_64_1)
        let m2  = __cpu.x64_maddwd(m1, mul_4096)
        let pk  = m2.shuffle(pack_shuf)
        __mem.store_u8x16(dst_ptr + o, __cpu.x64_lo128(pk))
        __mem.store_u8x16(dst_ptr + o + 12, __cpu.x64_hi128(pk))
        i += 32
        o += 24
    }
    i
}

@hot
pub fn rt_b64_encode_fast(src_ptr: i64, dst_ptr: i64, n: i64, stbl: i64, is_url: bool) -> i64 {
    var i: i64 = 0
    if n >= 64 && (rt_x64_caps() & 16) != 0 {
        i = if is_url {
            __cpu.x64_b64_encode_vbmi(src_ptr, dst_ptr, n, 1)
        } else {
            __cpu.x64_b64_encode_vbmi(src_ptr, dst_ptr, n, 0)
        }
    }
    let rem = n - i
    if rem >= 28 {
        let o = (i / 3) * 4
        i += rt_b64_encode_avx2(src_ptr + i, dst_ptr + o, rem - 28, stbl, is_url)
    }
    i
}

@hot
pub fn rt_b64_decode_fast(src_ptr: i64, dst_ptr: i64, n: i64, dtbl: i64, is_url: bool) -> i64 {
    if n >= 64 && (rt_x64_caps() & 16) != 0 {
        return if is_url {
            __cpu.x64_b64_decode_vbmi(src_ptr, dst_ptr, n, 1)
        } else {
            __cpu.x64_b64_decode_vbmi(src_ptr, dst_ptr, n, 0)
        }
    }
    if n >= 36 {
        return rt_b64_decode_avx2(src_ptr, dst_ptr, n - 36, dtbl, is_url)
    }
    0
}
