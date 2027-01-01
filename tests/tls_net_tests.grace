// tests/tls_net_tests.grace — Exhaustive Verification of Grace's Pure-Grace Crypto,
// TLS 1.3, X.509, Async epoll/io_uring/kqueue Networking, WebSockets, SSE, and HTTP/2.

use std.str
use std.bits
use std.enc
use std.crypto
use std.net
use std.net.{EventLoop, TcpListener, TcpStream}
use std.tls
use std.tls.{TlsConfig, TlsServerConfig, TlsStream}
use std.ws
use std.ws.{WsConn, WsMessage}
use std.sse
use std.sse.{SseParser, SseEvent, SseStream, SseWriter}
use std.h2
use std.h2.{HpackCtx, H2Client, H2ServerConn}
use std.http
use std.http.{HttpServer, Request, Response, HttpClient}
use std.fs
use std.sys
use std.thread

test "std.bits unsigned & 128-bit hardware intrinsics" {
    assert(bits.lshr(-1, 63) == 1, "lshr unsigned top bit")
    assert(bits.lshr(-1, 1) == 0x7fffffffffffffff, "lshr unsigned -1 >> 1")
    assert(bits.add_wrap(0x7fffffffffffffff, 1) == -9223372036854775808, "add_wrap no trap")
    assert(bits.sub_wrap(-9223372036854775808, 1) == 0x7fffffffffffffff, "sub_wrap no trap")
    assert(bits.mul_wrap(-1, -1) == 1, "mul_wrap (-1)*(-1) mod 2^64 == 1")
    assert(bits.mul_u128_hi(-1, -1) == -2, "mul_u128_hi (2^64-1)^2 >> 64 == 2^64-2")
    assert(bits.mul_u128_hi(0x100000000, 0x100000000) == 1, "mul_u128_hi 2^32 * 2^32")
    assert(bits.ult(5, -1), "ult 5 < u64::MAX")
    assert(!bits.ult(-1, 5), "ult u64::MAX < 5 is false")
    assert(bits.udiv(-2, 2) == 0x7fffffffffffffff, "udiv unsigned")
    assert(bits.urem(-1, 10) == 5, "urem (2^64-1) % 10 == 5")
    assert(bits.rotl32(0x12345678, 8) == 0x34567812, "rotl32")
    assert(bits.rotr32(0x12345678, 8) == 0x78123456, "rotr32")
}

test "SHA-384, SHA-512, SHA-1, HMAC-SHA256/384, HKDF & CSPRNG (FIPS 180-4 & RFC 5869)" {
    let abc = Bytes.from_str("abc")
    assert(
        crypto.sha384_bytes(abc) == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        "FIPS 180-4 SHA-384('abc')"
    )
    assert(
        crypto.sha512_bytes(abc) == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "FIPS 180-4 SHA-512('abc')"
    )
    // RFC 6455 §1.3 WebSocket Sec-WebSocket-Accept SHA-1 vector
    let ws_in = Bytes.from_str("dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    assert(
        enc.base64_encode_bytes(crypto.sha1_raw(ws_in)) == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "RFC 6455 Sec-WebSocket-Accept SHA-1 + Base64"
    )

    // RFC 5869 Appendix A.1 HKDF-SHA256 test vector
    let ikm = enc.hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    let salt = enc.hex_decode("000102030405060708090a0b0c")
    let info = enc.hex_decode("f0f1f2f3f4f5f6f7f8f9")
    let prk = crypto.hkdf_extract(32, salt, ikm)
    assert(
        enc.hex_encode_bytes(prk) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "RFC 5869 A.1 PRK"
    )
    let okm = crypto.hkdf_expand(32, prk, info, 42)
    assert(
        enc.hex_encode_bytes(okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        "RFC 5869 A.1 OKM"
    )

    // CSPRNG sanity
    let r1 = crypto.random_bytes(32)
    let r2 = crypto.random_bytes(32)
    assert(r1.len() == 32 && r2.len() == 32 && !crypto.ct_eq_bytes(r1, r2), "CSPRNG unique 32B")
}

test "RFC 8439 Poly1305 & ChaCha20-Poly1305 AEAD (pure Grace)" {
    // RFC 8439 §2.5.2 Poly1305 test vector
    let pkey = enc.hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    let pmsg = Bytes.from_str("Cryptographic Forum Research Group")
    let pmac = crypto.poly1305_mac(pkey, pmsg)
    assert(
        enc.hex_encode_bytes(pmac) == "a8061dc1305136c6c22b8baf0c0127a9",
        "RFC 8439 §2.5.2 Poly1305 exact tag"
    )

    // RFC 8439 §2.8.2 AEAD ChaCha20-Poly1305 test vector
    let key = enc.hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    let nonce = enc.hex_decode("070000004041424344454647")
    let aad = enc.hex_decode("50515253c0c1c2c3c4c5c6c7")
    let pt = Bytes.from_str("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
    let sealed = crypto.chacha20_poly1305_seal(key, nonce, aad, pt)
    let want_ct = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
    let want_tag = "1ae10b594f09e26a7e902ecbd0600691"
    assert(enc.hex_encode_bytes(sealed) == want_ct + want_tag, "RFC 8439 §2.8.2 ChaCha20-Poly1305 seal")

    var opened = Bytes.new()
    assert(crypto.chacha20_poly1305_open_into(key, nonce, aad, sealed, mut opened), "ChaCha20-Poly1305 open valid")
    assert(crypto.ct_eq_bytes(opened, pt), "ChaCha20-Poly1305 plaintext matches")

    // Tampered tag must fail
    var bad = sealed.slice_copy(0, sealed.len())
    bad[bad.len() - 1] = bad[bad.len() - 1] ^ 1
    assert(!crypto.chacha20_poly1305_open_into(key, nonce, aad, bad, mut opened), "ChaCha20-Poly1305 rejects tampered tag")

    // Large payload (> 512B to exercise AVX2 8-block ChaCha20 path!)
    let big_pt = crypto.random_bytes(2048)
    let big_ct = crypto.chacha20_poly1305_seal(key, nonce, aad, big_pt)
    var big_out = Bytes.new()
    assert(crypto.chacha20_poly1305_open_into(key, nonce, aad, big_ct, mut big_out), "AVX2 ChaCha20-Poly1305 2KB roundtrip")
    assert(crypto.ct_eq_bytes(big_out, big_pt), "AVX2 ChaCha20-Poly1305 2KB exact")
}

test "NIST SP 800-38D AES-128-GCM & AES-256-GCM (hardware AES-NI + PCLMULQDQ)" {
    // Test Case 1: AES-128-GCM empty plaintext, empty AAD
    let k1 = enc.hex_decode("00000000000000000000000000000000")
    let iv1 = enc.hex_decode("000000000000000000000000")
    let empty = Bytes.new()
    let s1 = crypto.aes_gcm_seal(k1, iv1, empty, empty)
    assert(enc.hex_encode_bytes(s1) == "58e2fccefa7e3061367f1d57a4e7455a", "NIST AES-128-GCM TC1 tag")

    // Test Case 4: AES-128-GCM with AAD + 60B plaintext
    let k4 = enc.hex_decode("feffe9928665731c6d6a8f9467308308")
    let iv4 = enc.hex_decode("cafebabefacedbaddecaf888")
    let aad4 = enc.hex_decode("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    let pt4 = enc.hex_decode("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    let s4 = crypto.aes_gcm_seal(k4, iv4, aad4, pt4)
    let want4 = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47"
    assert(enc.hex_encode_bytes(s4) == want4, "NIST AES-128-GCM TC4 ct+tag")
    var out4 = Bytes.new()
    assert(crypto.aes_gcm_open_into(k4, iv4, aad4, s4, mut out4), "AES-128-GCM open TC4")
    assert(crypto.ct_eq_bytes(out4, pt4), "AES-128-GCM TC4 plaintext match")

    // Test Case 16: AES-256-GCM with AAD + 60B plaintext
    let k16 = enc.hex_decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    let s16 = crypto.aes_gcm_seal(k16, iv4, aad4, pt4)
    let want16 = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b"
    assert(enc.hex_encode_bytes(s16) == want16, "NIST AES-256-GCM TC16 ct+tag")
    var out16 = Bytes.new()
    assert(crypto.aes_gcm_open_into(k16, iv4, aad4, s16, mut out16), "AES-256-GCM open TC16")
    assert(crypto.ct_eq_bytes(out16, pt4), "AES-256-GCM TC16 plaintext match")

    // Multi-block 4-way pipelined AES-256-GCM roundtrip (> 512B) + tamper check
    let big_pt = crypto.random_bytes(1337)
    let big_s = crypto.aes_gcm_seal(k16, iv4, aad4, big_pt)
    var big_o = Bytes.new()
    assert(crypto.aes_gcm_open_into(k16, iv4, aad4, big_s, mut big_o), "AES-256-GCM 1337B open")
    assert(crypto.ct_eq_bytes(big_o, big_pt), "AES-256-GCM 1337B match")
    var tampered = big_s.slice_copy(0, big_s.len())
    tampered[0] = tampered[0] ^ 0x80
    assert(!crypto.aes_gcm_open_into(k16, iv4, aad4, tampered, mut big_o), "AES-256-GCM rejects tampered ct")
}

test "RFC 7748 X25519 Curve25519 ECDH (100% pure Grace)" {
    // RFC 7748 §5.2 Test Vector 1
    let sk1 = enc.hex_decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    let u1  = enc.hex_decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    let out1 = crypto.x25519(sk1, u1)
    assert(
        enc.hex_encode_bytes(out1) == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        "RFC 7748 §5.2 vector 1"
    )

    // RFC 7748 §6.1 Alice & Bob Diffie-Hellman key exchange
    let alice_priv = enc.hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    let alice_pub = crypto.x25519_public_key(alice_priv)
    assert(
        enc.hex_encode_bytes(alice_pub) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        "RFC 7748 §6.1 Alice pubkey"
    )
    let bob_priv = enc.hex_decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    let bob_pub = crypto.x25519_public_key(bob_priv)
    assert(
        enc.hex_encode_bytes(bob_pub) == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        "RFC 7748 §6.1 Bob pubkey"
    )
    let sh_a = crypto.x25519(alice_priv, bob_pub)
    let sh_b = crypto.x25519(bob_priv, alice_pub)
    assert(
        enc.hex_encode_bytes(sh_a) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        "RFC 7748 §6.1 shared secret"
    )
    assert(crypto.ct_eq_bytes(sh_a, sh_b), "Alice == Bob X25519 shared secret")
}

test "RFC 8032 Ed25519 Sign & Verify (100% pure Grace)" {
    // RFC 8032 §7.1 Test 1 (empty message)
    let seed1 = enc.hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    let pub1 = crypto.ed25519_public_key(seed1)
    assert(
        enc.hex_encode_bytes(pub1) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "RFC 8032 Test 1 pubkey"
    )
    let empty = Bytes.new()
    let sig1 = crypto.ed25519_sign(seed1, empty)
    assert(
        enc.hex_encode_bytes(sig1) == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        "RFC 8032 Test 1 exact deterministic signature"
    )
    assert(crypto.ed25519_verify(pub1, empty, sig1), "RFC 8032 Test 1 verify valid")
    assert(!crypto.ed25519_verify(pub1, Bytes.from_str("x"), sig1), "RFC 8032 Test 1 rejects wrong msg")

    // RFC 8032 §7.1 Test 3 (2-byte message 0xaf82)
    let seed3 = enc.hex_decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    let msg3 = enc.hex_decode("af82")
    let pub3 = crypto.ed25519_public_key(seed3)
    assert(enc.hex_encode_bytes(pub3) == "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "RFC 8032 Test 3 pubkey")
    let sig3 = crypto.ed25519_sign(seed3, msg3)
    assert(
        enc.hex_encode_bytes(sig3) == "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        "RFC 8032 Test 3 exact signature"
    )
    assert(crypto.ed25519_verify(pub3, msg3, sig3), "RFC 8032 Test 3 verify")
}

test "NIST P-256 ECDHE & ECDSA-SHA256 + NIST P-384 ECDSA-SHA384 (100% pure Grace)" {
    // P-256 ECDHE key agreement
    let sk_a = enc.hex_decode("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433")
    let sk_b = enc.hex_decode("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53")
    let pk_a = crypto.p256_public_key(sk_a)
    let pk_b = crypto.p256_public_key(sk_b)
    assert(
        enc.hex_encode_bytes(pk_a) == "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3",
        "NIST P-256 CAVS Alice pubkey"
    )
    let sh_ab = crypto.p256_ecdhe(sk_a, pk_b)
    let sh_ba = crypto.p256_ecdhe(sk_b, pk_a)
    assert(
        enc.hex_encode_bytes(sh_ab) == "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de",
        "NIST P-256 CAVS ECDHE shared secret"
    )
    assert(crypto.ct_eq_bytes(sh_ab, sh_ba), "P-256 ECDHE symmetry")

    // RFC 6979 Appendix A.2.5 ECDSA P-256 SHA-256 ("sample")
    let p256_priv = enc.hex_decode("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
    let p256_pub = crypto.p256_public_key(p256_priv)
    let h_sample = crypto.sha256_raw(Bytes.from_str("sample"))
    let r_vec = enc.hex_decode("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
    let s_vec = enc.hex_decode("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
    assert(crypto.p256_ecdsa_verify(p256_pub, h_sample, r_vec, s_vec), "RFC 6979 P-256 ECDSA verify")
    assert(!crypto.p256_ecdsa_verify(p256_pub, crypto.sha256_raw(Bytes.from_str("wrong")), r_vec, s_vec), "P-256 rejects wrong hash")

    // Pure-Grace P-256 sign DER -> parse -> verify roundtrip
    let der_sig = crypto.p256_ecdsa_sign_der(p256_priv, h_sample)
    assert(der_sig.len() >= 68 && der_sig[0] == 0x30 && der_sig[2] == 0x02, "P-256 DER sig structure")
    let r_len = der_sig[3]
    var r_off: i64 = 4
    var r_clen = r_len
    if der_sig[r_off] == 0 { r_off += 1; r_clen -= 1 }
    let s_pos = 4 + r_len
    assert(der_sig[s_pos] == 0x02, "P-256 DER S integer tag")
    let s_len = der_sig[s_pos + 1]
    var s_off = s_pos + 2
    var s_clen = s_len
    if der_sig[s_off] == 0 { s_off += 1; s_clen -= 1 }
    assert(
        crypto.p256_ecdsa_verify(p256_pub, h_sample, der_sig.slice_copy(r_off, r_clen), der_sig.slice_copy(s_off, s_clen)),
        "P-256 sign + verify roundtrip"
    )

    // OpenSSL-signed ECDSA P-384 SHA-384 ("sample")
    let p384_pub = enc.hex_decode(
        "043a38f79f97a71bb3bab63c95fa77faa15c0d9ffe538423f5466cb52d16cab4484eb117f997fc6b4a3400b23824406474" +
        "f224b69085cb0b8bd7374abb9814116a5fd8105d8da5fa7a0472e4fdd22e5c68d1d2ab96d02650cb1b84a5e71324e438"
    )
    let h384 = crypto.sha384_raw(Bytes.from_str("sample"))
    let r384 = enc.hex_decode("bd6871dca45dba66478841bc4ba15c608f9b323ab6f2a408dc2e2e7aa254b0119ab8f71f99b7060cfa71bfc255828225")
    let s384 = enc.hex_decode("f82b53dd3d36c5cfcf628cb6cc655ff433b8384821d381449ded12ce31f916257f0f8226675fd638ac75899d4e6e9257")
    assert(crypto.p384_ecdsa_verify(p384_pub, h384, r384, s384), "OpenSSL P-384 ECDSA-SHA384 verify")
    assert(!crypto.p384_ecdsa_verify(p384_pub, crypto.sha384_raw(Bytes.from_str("bad")), r384, s384), "P-384 rejects wrong hash")
}

test "RFC 8017 RSA-2048 PKCS#1 v1.5 & RSA-PSS SHA-256 verify vs OpenSSL (100% pure Grace)" {
    let n = enc.hex_decode(
        "b7b1b8398d4c3cd65201a2af2f3571a657e0240918014b5bec5bcbff7ab9564c69ebcb5ac7c6dbcb261025362bda2746ed386da89f62d8bd2db54a3ea27063b5" +
        "6d14eba59130545223fe3c7339257c70cc3b1588ec42204f56acd0a04779c99a70816efad7c6c03d19d07029f328fc97255a427ebbacd070d883dcbd004621c8" +
        "2b8a2ff8b6b376e04730707fc70c3c8e9754d8b767fef7c88fed055ee338d02424595c48d7c6cbf1d92145141f4d844f735037b7625b516fc9ab3d7d1f9356c9" +
        "6294c6bc864b16194a1a54f272b2083762c94c14bf249b56df1832b5c96130464f17e89a888fb2a3412e22283c0003ae561121a9b21cd1141b5e4dadfb03ab2b"
    )
    let e = enc.hex_decode("010001")
    let sig15 = enc.hex_decode(
        "af8d6626fb95348207082b484aab78d0514d70b8176d92af901d040b0f776927d52e55514a6aaf26ba2268c83ddaffdd178d1e5072a27ee01ae2767113bffa90" +
        "5cb8b62cc1b4019bee17b84bb92a4319db9a410db586f2b2e0fcb835daaf1e03b91ed0d337fee936496464f236c680a972d6e33017c74dd7ae6018ca7e6ac620" +
        "eca1b0490299be40630f5ca7bd6dcfe5e25599c8b85d31c2d180ecc6a2ca2cf6937d7e4f4b20c248c557e51934524a9d8c2bd971dc054c2ed03e8ee59f70fe0e" +
        "6f49c52f0bef7828b84ffe2c094f18b639ddc722e0ea34da2b5bdd2cf96cfbe0c543dde67feb3474dfea8ea9679e0ef23d0bcd587ef4516e1332ba6fe80d664f"
    )
    let sigpss = enc.hex_decode(
        "504bfad44d09da0abfc4a66df436ce769ff1179dbf269ba45011a1ba946c6bf8d74a18fdf8a92776614045817703027dceec6f5a4844468711f52f5194d6b56d" +
        "5ae7ddef85d5bcd8089f14cd1f3ce6c803f0ae49b30d4fe30d415f3018b3bdca580180ea9c087e00b0c8bc6c7736ba442ea508bc5b69a20d12bdf4f7f489bdd8" +
        "5c2dd2aaef71e2027e13073bade4c18c48f839a31461cbe19743ffddaec145fdf7d59c07b8dd17d1993ddff14023564d6664f016e647e38eed346b45618f334e" +
        "d8a08fd95146aa56c94cd2fe206847dc9382ab1ca35cc090c13ddb6698b75ee62c9fd6ebb5c4a922beb63a67ecc9aea5dd14888ed69ddb994f9d4d540886a0c2"
    )
    let digest = crypto.sha256_raw(Bytes.from_str("Grace TLS 1.3 Pure-Grace RSA Verification Test"))
    let bad_digest = crypto.sha256_raw(Bytes.from_str("Tampered message"))
    assert(crypto.rsa_verify_pkcs1(n, e, 32, digest, sig15), "RSA-2048 PKCS#1 v1.5 valid")
    assert(!crypto.rsa_verify_pkcs1(n, e, 32, bad_digest, sig15), "RSA-2048 PKCS#1 v1.5 rejects bad digest")
    assert(crypto.rsa_verify_pss(n, e, 32, digest, sigpss), "RSA-2048 PSS valid")
    assert(!crypto.rsa_verify_pss(n, e, 32, bad_digest, sigpss), "RSA-2048 PSS rejects bad digest")
}

fn test_evloop_roundtrip(backend_req: str) {
    var ev = EventLoop.with_backend(backend_req)
    let bname = ev.backend()
    assert(str.len(bname) > 0, "EventLoop backend name non-empty")

    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid() && lst.port > 0, "TcpListener bound ephemeral port")
    assert(lst.set_nonblocking(true), "TcpListener set_nonblocking")
    defer { lst.close() }

    assert(ev.add(lst.fd, net.NET_READABLE, 100), "EventLoop.add listener")

    var cli = TcpStream.connect("127.0.0.1", lst.port)
    assert(cli.is_valid(), "TcpStream connected")
    defer { cli.close() }

    var tokens = Vec.with_capacity(16)
    var events = Vec.with_capacity(16)
    let n1 = ev.poll(mut tokens, mut events, 16, 1000)
    assert(n1 >= 1 && tokens[0] == 100 && (events[0] & net.NET_READABLE) != 0, "EventLoop signaled accept readable")

    var srv = lst.try_accept()
    assert(srv.is_valid(), "TcpListener non-blocking accept")
    defer { srv.close() }

    assert(ev.add(srv.fd, net.NET_READABLE, 200), "EventLoop.add accepted conn")
    assert(cli.write_all(Bytes.from_str("hello-async-grace")), "client write_all")

    let n2 = ev.poll(mut tokens, mut events, 16, 1000)
    assert(n2 >= 1, "EventLoop signaled client data readable")
    var saw_200 = false
    var i: i64 = 0
    while i < n2 {
        if tokens[i] == 200 && (events[i] & net.NET_READABLE) != 0 { saw_200 = true }
        i += 1
    }
    assert(saw_200, "EventLoop delivered token 200")

    var rbuf = Bytes.with_capacity(64)
    let nr = srv.read_into(mut rbuf, 64)
    assert(nr == 17 && rbuf.to_str() == "hello-async-grace", "zero-copy read_into matches")

    assert(srv.write_all(Bytes.from_str("pong-grace")), "server echo write")
    var cbuf = Bytes.with_capacity(64)
    let nc = cli.read_into(mut cbuf, 64)
    assert(nc == 10 && cbuf.to_str() == "pong-grace", "client read echo")

    assert(ev.del(srv.fd), "EventLoop.del conn")
    assert(ev.del(lst.fd), "EventLoop.del listener")
}

test "std.net async EventLoop (io_uring & epoll/kqueue/WSAPoll) + non-blocking TCP + system CA bundle" {
    test_evloop_roundtrip("auto")
    test_evloop_roundtrip("epoll")
    let ca = net.system_ca_pem()
    assert(ca.contains("BEGIN CERTIFICATE"), "OS system Root CA bundle loaded")
}

test "nested Bytes[Vec[i]] and Vec[Bytes[i]] indexing codegen regression" {
    var b = Bytes.from_str("ABCDEFGH")
    var v = Vec.new()
    v.push(3); v.push(7); v.push(0); v.push(5)
    assert(b[v[0]] == 68 && b[v[1]] == 72 && b[v[2]] == 65 && b[v[3]] == 70, "Bytes[Vec[i]] reads single bytes")
    b[v[0]] = 90
    assert(b[3] == 90 && b[4] == 69, "Bytes[Vec[i]] = x writes single byte without corrupting neighbor")
    var idx_b = Bytes.new()
    idx_b.push(2); idx_b.push(1)
    assert(v[idx_b[0]] == 0 && v[idx_b[1]] == 7, "Vec[Bytes[i]] reads 64-bit i64 elements")
}

test "std.tls X.509 DER/PEM parser, wildcard SAN matching, chain signature verify & TlsServerConfig" {
    // Self-signed 100-year Ed25519 CA cert (CN=localhost, SAN=DNS:localhost,DNS:*.example.test,IP:127.0.0.1)
    let cert_pem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBSTCB/KADAgECAhRWgX0UYJ0w3LzThheyj8FR1QErkzAFBgMrZXAwFDESMBAG\n" +
        "A1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyOTExMzMxNloYDzIxMjYxMjA1MTEzMzE2\n" +
        "WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwKjAFBgMrZXADIQDEBhcutipO432F+Yrk\n" +
        "rjIELkc+Da7GodV4J+UeRmZp1qNeMFwwHQYDVR0OBBYEFOiaR2pf9yNlKoAyA52u\n" +
        "HjWvQjEKMCoGA1UdEQQjMCGCCWxvY2FsaG9zdIIOKi5leGFtcGxlLnRlc3SHBH8A\n" +
        "AAEwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQBnaUQZLrxVe8g59BT+ZoFEqk6Y\n" +
        "zXvTYTZyuWBbicEiemimArXOzSICrID1MxB5VCTyU2/15SINPMfZ0RysUhoL\n" +
        "-----END CERTIFICATE-----\n"
    let key_pem =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIIb++6SAQwPrBv2IxPLMh8bR1kr+7XDS5cIeRly9Aev1\n" +
        "-----END PRIVATE KEY-----\n"

    let cert = tls.parse_x509_pem(cert_pem)
    assert(cert.valid, "X.509 PEM parsed")
    assert(cert.common_name == "localhost", "X.509 CN == localhost")
    assert(cert.is_ca, "X.509 BasicConstraints CA:TRUE")
    assert(cert.san_dns.len() == 2, "X.509 2 DNS SANs")
    assert(cert.san_ips.len() == 1 && cert.san_ips.get(0) == "127.0.0.1", "X.509 IPv4 SAN == 127.0.0.1")

    // Hostname & wildcard matching (RFC 6125)
    assert(tls.verify_hostname("*.example.test", "api.example.test"), "wildcard matches single label")
    assert(!tls.verify_hostname("*.example.test", "a.b.example.test"), "wildcard rejects multi-label")
    assert(!tls.verify_hostname("*.example.test", "example.test"), "wildcard rejects apex")
    assert(!tls.verify_hostname("*.com", "foo.com"), "wildcard rejects single-label TLD")

    // Full chain + Ed25519 signature verification
    assert(tls.verify_pem_chain(cert_pem, "localhost", cert_pem), "verify exact DNS SAN")
    assert(tls.verify_pem_chain(cert_pem, "api.example.test", cert_pem), "verify wildcard DNS SAN")
    assert(tls.verify_pem_chain(cert_pem, "127.0.0.1", cert_pem), "verify IPv4 SAN")
    assert(!tls.verify_pem_chain(cert_pem, "evil.other.com", cert_pem), "reject wrong hostname")
    assert(!tls.verify_pem_chain(cert_pem, "localhost", ""), "reject untrusted self-signed cert against system CAs")

    // TlsServerConfig & dynamic owned-string TlsConfig ownership
    let dyn_alpn = str.concat("h2,", "http/1.1")
    let cfg = TlsConfig.with_alpn(dyn_alpn)
    assert(cfg.alpn_csv == "h2,http/1.1", "TlsConfig owns cloned ALPN string")
    let scfg = TlsServerConfig.from_pem(cert_pem, key_pem, dyn_alpn)
    assert(scfg.is_valid() && scfg.alpn_csv == "h2,http/1.1", "TlsServerConfig parses Ed25519 cert+key")
}

test "std.ws RFC 6455 WebSockets: SHA-1 accept key, u8x32 SIMD masking, framing & fragmentation" {
    // RFC 6455 §1.3 official test vector
    assert(
        ws.compute_accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "RFC 6455 §1.3 Sec-WebSocket-Accept exact match"
    )

    // SIMD u8x32 masking exactness across unaligned/tail/multi-vector lengths
    var lens = Vec.new()
    lens.push(0); lens.push(1); lens.push(3); lens.push(31); lens.push(32); lens.push(33); lens.push(100); lens.push(1027)
    var li: i64 = 0
    while li < lens.len() {
        let n = lens[li]
        var orig = Bytes.with_capacity(n)
        var i: i64 = 0
        while i < n { orig.push((i * 73 + 19) & 255); i += 1 }
        var buf = orig.slice_copy(0, n)
        ws.mask_bytes(mut buf, 0, n, 0x37, 0xfa, 0x21, 0x3d)
        // Verify against scalar reference byte-by-byte
        i = 0
        while i < n {
            let r = i & 3
            var mk: i64 = 0x37
            if r == 1 { mk = 0xfa } else if r == 2 { mk = 0x21 } else if r == 3 { mk = 0x3d }
            assert(buf[i] == (orig[i] ^ mk), "SIMD mask matches scalar byte")
            i += 1
        }
        // Involution: masking again restores original
        ws.mask_bytes(mut buf, 0, n, 0x37, 0xfa, 0x21, 0x3d)
        assert(buf.slice_eq(0, n, orig, 0), "SIMD unmask restores original")
        li += 1
    }

    // Loopback framed WebSocket client <-> server roundtrip (text, 4KiB binary, fragmented+interleaved ping, close)
    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid(), "ws loopback bind")
    defer { lst.close() }
    let cli_tcp = TcpStream.connect("127.0.0.1", lst.port)
    let srv_tcp = lst.accept()
    assert(cli_tcp.is_valid() && srv_tcp.is_valid(), "ws loopback connect/accept")

    var cli = WsConn.from_raw_fd(cli_tcp.fd, true, Bytes.new())
    var srv = WsConn.from_raw_fd(srv_tcp.fd, false, Bytes.new())
    defer { cli.close(); srv.close() }

    // 1. Client -> Server masked text
    assert(cli.send_text("Hello Grace WebSockets!"), "ws cli send_text")
    let m1 = srv.recv()
    assert(m1.is_text() && m1.text == "Hello Grace WebSockets!", "ws srv recv text")

    // 2. Server -> Client 4096-byte binary (16-bit extended length 126)
    var big = Bytes.with_capacity(4096)
    var bi: i64 = 0
    while bi < 4096 { big.push((bi * 31 + 7) & 255); bi += 1 }
    assert(srv.send_binary(big), "ws srv send 4KiB binary")
    let m2 = cli.recv()
    assert(m2.is_binary() && m2.data.len() == 4096 && m2.data.slice_eq(0, 4096, big, 0), "ws cli recv 4KiB binary")

    // 3. Fragmented message with interleaved Ping control frame (RFC 6455 §5.4)
    var frag = Bytes.with_capacity(64)
    // Frame 1: FIN=0, TEXT, MASK=1, len=6, mask=0, payload="Grace "
    frag.push(0x01); frag.push(0x86); frag.push(0); frag.push(0); frag.push(0); frag.push(0); frag.push_str("Grace ")
    // Interleaved Ping: FIN=1, PING, MASK=1, len=2, mask=0, payload="hi"
    frag.push(0x89); frag.push(0x82); frag.push(0); frag.push(0); frag.push(0); frag.push(0); frag.push_str("hi")
    // Frame 2: FIN=1, CONT, MASK=1, len=4, mask=0, payload="SIMD"
    frag.push(0x80); frag.push(0x84); frag.push(0); frag.push(0); frag.push(0); frag.push(0); frag.push_str("SIMD")
    assert(cli.tcp.write_all(frag), "write fragmented + ping frames")
    let m3 = srv.recv()
    assert(m3.is_text() && m3.text == "Grace SIMD", "ws reassembled fragmented text + auto-pong")
}

test "std.sse WHATWG EventSource parser, chunked streaming & SseWriter loopback" {
    // 1. Spec-compliant incremental SseParser (1-byte-at-a-time streaming + BOM + comments + multiline + retry + id)
    var raw_b = Bytes.with_capacity(256)
    raw_b.push(0xef); raw_b.push(0xbb); raw_b.push(0xbf)
    raw_b.push_str(
        ": keepalive comment\r\n" +
        "event: token\r\n" +
        "id: 42\r\n" +
        "retry: 2500\r\n" +
        "data: hello\r\n" +
        "data:  world\r\n\r\n" +
        "data: [DONE]\n\n"
    )
    var p = SseParser.new()
    var evs_data = StrVec.new()
    var evs_name = StrVec.new()
    var evs_id = StrVec.new()
    var got_retry: i64 = -1
    var saw_done = false
    var i: i64 = 0
    while i < raw_b.len() {
        p.feed_slice(raw_b, i, 1)
        let ev = p.next_event()
        if ev.is_valid() {
            evs_name.push(ev.event)
            evs_data.push(ev.data)
            evs_id.push(ev.id)
            got_retry = ev.retry_ms
            if ev.is_done() { saw_done = true }
        }
        i += 1
    }
    assert(evs_data.len() == 2, "SSE parsed 2 events byte-by-byte")
    assert(evs_name.get(0) == "token" && evs_id.get(0) == "42" && got_retry == 2500, "SSE event/id/retry exact")
    assert(evs_data.get(0) == "hello\n world", "SSE multiline data + single leading space strip")
    assert(evs_name.get(1) == "message" && evs_id.get(1) == "42" && saw_done, "SSE persistent id + [DONE]")

    // 2. SseWriter loopback roundtrip (HTTP headers + comment + named + multiline events)
    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid(), "sse loopback bind")
    defer { lst.close() }
    var cli_tcp = TcpStream.connect("127.0.0.1", lst.port)
    let srv_tcp = lst.accept()
    assert(cli_tcp.is_valid() && srv_tcp.is_valid(), "sse loopback connect")
    defer { cli_tcp.close() }

    var w = SseWriter.from_tcp(srv_tcp)
    assert(w.is_open(), "SseWriter open")
    assert(w.comment("ping"), "SseWriter comment")
    assert(w.send("tok1"), "SseWriter send")
    assert(w.send_full("delta", "99", "lineA\nlineB"), "SseWriter send_full multiline")
    w.close()

    var wire = Bytes.with_capacity(1024)
    while true {
        let nr = cli_tcp.read_into(mut wire, 1024)
        if nr <= 0 { break }
    }
    let s = wire.to_str()
    assert(s.contains("text/event-stream"), "SseWriter sent text/event-stream header")
    let sep = s.find("\r\n\r\n")
    assert(sep > 0, "SseWriter sent header terminator")
    var p2 = SseParser.new()
    p2.feed_str(s.slice(sep + 4, s.len()))
    let e1 = p2.next_event()
    let e2 = p2.next_event()
    assert(e1.is_valid() && e1.event == "message" && e1.data == "tok1", "SseWriter event 1 exact")
    assert(e2.is_valid() && e2.event == "delta" && e2.id == "99" && e2.data == "lineA\nlineB", "SseWriter event 2 exact")
}

test "std.h2 RFC 7541 HPACK + Appendix B Huffman + dynamic eviction & RFC 9113 multiplexed h2c" {
    // 1. RFC 7541 Appendix C.4 / C.6 Huffman encode & decode vectors
    let h1 = h2.huffman_encode(Bytes.from_str("www.example.com"))
    assert(enc.hex_encode_bytes(h1) == "f1e3c2e5f23a6ba0ab90f4ff", "RFC 7541 Huffman www.example.com")
    var dec = Bytes.new()
    assert(h2.huffman_decode_into(h1, 0, h1.len(), mut dec) && dec.to_str() == "www.example.com", "Huffman decode www.example.com")

    let h2v = h2.huffman_encode(Bytes.from_str("Mon, 21 Oct 2013 20:13:21 GMT"))
    assert(enc.hex_encode_bytes(h2v) == "d07abe941054d444a8200595040b8166e082a62d1bff", "RFC 7541 Huffman Date header")
    dec.clear()
    assert(h2.huffman_decode_into(h2v, 0, h2v.len(), mut dec) && dec.to_str() == "Mon, 21 Oct 2013 20:13:21 GMT", "Huffman decode Date")

    // 2. RFC 7541 Appendix C.4.1 -> C.4.2 -> C.4.3 stateful dynamic table decoding (with Huffman)
    var hdec = HpackCtx.new(4096)
    var ks = StrVec.new(); var vs = StrVec.new()
    // C.4.1: GET / http www.example.com
    let blk1 = enc.hex_decode("828684418cf1e3c2e5f23a6ba0ab90f4ff")
    assert(h2.hpack_decode_block(mut hdec, blk1, mut ks, mut vs), "RFC 7541 C.4.1 decode")
    assert(ks.len() == 4 && ks.get(0) == ":method" && vs.get(0) == "GET", "C.4.1 :method")
    assert(ks.get(3) == ":authority" && vs.get(3) == "www.example.com", "C.4.1 :authority")
    assert(hdec.dyn_size == 57, "C.4.1 dynamic table size == 57")

    // C.4.2: reuses index 62 (:authority) + adds cache-control: no-cache
    ks.clear(); vs.clear()
    let blk2 = enc.hex_decode("828684be5886a8eb10649cbf")
    assert(h2.hpack_decode_block(mut hdec, blk2, mut ks, mut vs), "RFC 7541 C.4.2 decode")
    assert(ks.get(3) == ":authority" && vs.get(3) == "www.example.com", "C.4.2 dynamic index 62")
    assert(ks.get(4) == "cache-control" && vs.get(4) == "no-cache", "C.4.2 cache-control")
    assert(hdec.dyn_size == 110, "C.4.2 dynamic table size == 110")

    // C.4.3: dynamic table eviction when max_size shrinks to 64
    hdec.set_max_size(64)
    assert(hdec.dyn_size == 53 && hdec.dyn_k.len() == 1, "HPACK dynamic eviction keeps newest entry")

    // 3. RFC 9113 multiplexed h2c loopback (two concurrent streams answered out-of-order!)
    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid(), "h2c loopback bind")
    defer { lst.close() }
    let cli_tcp = TcpStream.connect("127.0.0.1", lst.port)
    let srv_tcp = lst.accept()
    assert(cli_tcp.is_valid() && srv_tcp.is_valid(), "h2c loopback connect")

    var hcli = H2Client.from_tcp(cli_tcp)
    var hsrv = H2ServerConn.accept_tcp(srv_tcp, Bytes.new())
    assert(hcli.is_valid() && hsrv.is_valid(), "H2Client + H2ServerConn preface ok")
    defer { hcli.close(); hsrv.close() }

    // Pipeline TWO concurrent requests on stream 1 and stream 3 before reading either response!
    let s1 = hcli.send_request("GET", "/alpha", "localhost", "x-req: one\r\n", Bytes.new())
    let s3 = hcli.send_request("POST", "/beta", "localhost", "content-type: text/plain\r\n", Bytes.from_str("hello-h2-body"))
    assert(s1 == 1 && s3 == 3, "H2 assigned odd stream IDs 1 & 3")

    let r1 = hsrv.read_request()
    let r3 = hsrv.read_request()
    assert(r1.ok && r1.stream_id == 1 && r1.method == "GET" && r1.path == "/alpha", "H2 server decoded stream 1")
    assert(r3.ok && r3.stream_id == 3 && r3.method == "POST" && r3.path == "/beta" && r3.body.to_str() == "hello-h2-body", "H2 server decoded stream 3")

    // Answer OUT OF ORDER (stream 3 FIRST, then stream 1!) to prove true multiplexing!
    assert(hsrv.send_response(3, 201, "application/json", "x-order: first\r\n", Bytes.from_str("{\"stream\":3}")), "H2 send resp 3")
    assert(hsrv.send_response(1, 200, "text/plain", "x-order: second\r\n", Bytes.from_str("alpha-ok")), "H2 send resp 1")

    let resp1 = hcli.recv_response(1)
    let resp3 = hcli.recv_response(3)
    assert(resp1.ok && resp1.status == 200 && resp1.body_str() == "alpha-ok" && resp1.header("x-order") == "second", "H2 client demuxed stream 1")
    assert(resp3.ok && resp3.status == 201 && resp3.body_str() == "{\"stream\":3}" && resp3.header("x-order") == "first", "H2 client demuxed stream 3")
}

test "std.http high-concurrency async HttpServer: HTTP/1.1 + app.ws (ws://) + app.sse (SSE)" {
    var app = HttpServer.new()
    app.workers(2)
    app.get_text("/static", "prebaked-zero-copy")
    app.get("/api/ping/:id", |req| Response.json("{\"id\":\"" + req.param("id") + "\"}"))
    app.ws("/ws/echo/:room", |req, ws| {
        let room = req.param("room")
        while ws.is_open() {
            let msg = ws.recv()
            if !msg.is_valid() { break }
            if msg.is_text() {
                if msg.text == "quit" { break }
                let _ = ws.send_text(room + ":" + msg.text)
            } else if msg.is_binary() {
                let _ = ws.send_binary(msg.data)
            }
        }
    })
    app.sse("/sse/tokens", |req, sse| {
        let topic = req.query_or("topic", "ai")
        let _ = sse.send_event("start", topic)
        let _ = sse.send_full("token", "1", "Hello")
        let _ = sse.send_full("token", "2", " Grace")
        let _ = sse.send("[DONE]")
    })

    let port = app.start_bg(0)
    assert(port > 0, "async HttpServer bound ephemeral port")
    defer { app.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    // 1. Pre-baked static + dynamic HTTP/1.1 routes
    let r0 = http.get(base + "/static")
    assert(r0.ok() && r0.body() == "prebaked-zero-copy", "pre-baked static route")
    let r1 = http.get(base + "/api/ping/99")
    assert(r1.ok() && r1.json().get_str("id") == "99", "dynamic route param")

    // 2. Live WebSocket client <-> app.ws server
    var wsc = http.ws_connect("ws://127.0.0.1:" + str.from_i64(port) + "/ws/echo/lobby")
    assert(wsc.is_open(), "ws:// connected to app.ws")
    assert(wsc.send_text("hello"), "ws send_text")
    let wm1 = wsc.recv()
    assert(wm1.is_text() && wm1.text == "lobby:hello", "ws echo with route param")
    assert(wsc.send_binary(Bytes.from_str("BIN12345")), "ws send_binary")
    let wm2 = wsc.recv()
    assert(wm2.is_binary() && wm2.data.to_str() == "BIN12345", "ws binary echo")
    let _ = wsc.send_text("quit")
    wsc.close()

    // 3. Live SSE streaming client <-> app.sse server
    var stream = http.get_sse(base + "/sse/tokens?topic=llm")
    assert(stream.is_valid() && stream.status() == 200, "SSE connected to app.sse")
    let se1 = stream.next()
    let se2 = stream.next()
    let se3 = stream.next()
    let se4 = stream.next()
    assert(se1.is_valid() && se1.event == "start" && se1.data == "llm", "SSE event 1")
    assert(se2.is_valid() && se2.event == "token" && se2.id == "1" && se2.data == "Hello", "SSE event 2")
    assert(se3.is_valid() && se3.event == "token" && se3.id == "2" && se3.data == " Grace", "SSE event 3")
    assert(se4.is_valid() && se4.is_done(), "SSE [DONE] terminator")
    stream.close()
}

test "std.http pure-Grace TLS 1.3 HTTPS server + ALPN HTTP/2 + HTTP/1.1 + wss:// + HTTPS SSE" {
    let cert_pem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBSTCB/KADAgECAhRWgX0UYJ0w3LzThheyj8FR1QErkzAFBgMrZXAwFDESMBAG\n" +
        "A1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyOTExMzMxNloYDzIxMjYxMjA1MTEzMzE2\n" +
        "WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwKjAFBgMrZXADIQDEBhcutipO432F+Yrk\n" +
        "rjIELkc+Da7GodV4J+UeRmZp1qNeMFwwHQYDVR0OBBYEFOiaR2pf9yNlKoAyA52u\n" +
        "HjWvQjEKMCoGA1UdEQQjMCGCCWxvY2FsaG9zdIIOKi5leGFtcGxlLnRlc3SHBH8A\n" +
        "AAEwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQBnaUQZLrxVe8g59BT+ZoFEqk6Y\n" +
        "zXvTYTZyuWBbicEiemimArXOzSICrID1MxB5VCTyU2/15SINPMfZ0RysUhoL\n" +
        "-----END CERTIFICATE-----\n"
    let key_pem =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIIb++6SAQwPrBv2IxPLMh8bR1kr+7XDS5cIeRly9Aev1\n" +
        "-----END PRIVATE KEY-----\n"

    var app = HttpServer.new()
    app.cors("*")
    app.get("/api/hello/:who", |req| {
        Response.json("{\"hello\":\"" + req.param("who") + "\",\"auth\":\"" + req.header("Authorization") + "\"}")
    })
    app.post("/api/sum", |req| {
        let d = req.json()
        let total = d.get_i64("a") + d.get_i64("b")
        Response.json(201, "{\"sum\":" + str.from_i64(total) + "}")
    })
    app.get("/to", |req| { Response.redirect(req.query("loc"), 302) })
    app.ws("/ws/secure", |req, ws| {
        let msg = ws.recv()
        if msg.is_text() { let _ = ws.send_text("tls:" + msg.text) }
    })
    app.sse("/sse/secure", |req, sse| {
        let _ = sse.send_event("delta", "encrypted-token-1")
        let _ = sse.send("[DONE]")
    })
    assert(app.tls_pem(cert_pem, key_pem), "app.tls_pem valid")

    let port = app.start_bg(0)
    assert(port > 0, "HTTPS server bound ephemeral port")
    defer { app.stop() }
    let host_port = "localhost:" + str.from_i64(port)

    // 1. HTTPS over HTTP/2 (ALPN "h2") with HttpClient + Bearer token + custom Root CA
    let cli_h2 = HttpClient.new().with_ca_pem(cert_pem).with_bearer("tok-secret").with_http2(true)
    let r_h2 = cli_h2.get("https://" + host_port + "/api/hello/http2")
    assert(r_h2.ok() && r_h2.status() == 200, "HTTPS HTTP/2 GET 200 OK")
    assert(r_h2.json().get_str("hello") == "http2", "HTTPS HTTP/2 route param")
    assert(r_h2.json().get_str("auth") == "Bearer tok-secret", "HTTPS HTTP/2 Bearer header")
    assert(r_h2.header("Access-Control-Allow-Origin") == "*", "HTTPS HTTP/2 CORS header")

    let r_post = cli_h2.post_json("https://" + host_port + "/api/sum", "{\"a\":19,\"b\":23}")
    assert(r_post.status() == 201 && r_post.json().get_i64("sum") == 42, "HTTPS HTTP/2 POST JSON")

    // 2. HTTPS over HTTP/1.1 (ALPN "http/1.1")
    let cli_h1 = HttpClient.new().with_ca_pem(cert_pem).with_http2(false)
    let r_h1 = cli_h1.get("https://" + host_port + "/api/hello/tls13")
    assert(r_h1.ok() && r_h1.json().get_str("hello") == "tls13", "HTTPS HTTP/1.1 GET 200 OK")

    // Redirects stay on https: one to plain http is returned, not followed
    let cli_rd = HttpClient.new().with_ca_pem(cert_pem).with_bearer("tok").with_redirects(3)
    let r_rel = cli_rd.get("https://" + host_port + "/to?loc=api/hello/rel")
    assert(r_rel.status() == 200 && r_rel.json().get_str("hello") == "rel", "HTTPS relative redirect")
    assert(r_rel.json().get_str("auth") == "Bearer tok", "HTTPS redirect at one origin keeps Bearer")
    let r_down = cli_rd.get("https://" + host_port + "/to?loc=http://" + host_port + "/api/hello/plain")
    assert(r_down.status() == 302, "redirect from https to http is not followed")

    // 3. Encrypted WebSockets (wss://) over pure-Grace TLS 1.3
    var wsc = cli_h2.ws("wss://" + host_port + "/ws/secure")
    assert(wsc.is_open(), "wss:// connected over TLS 1.3")
    assert(wsc.send_text("secret-frame"), "wss:// send_text")
    let wm = wsc.recv()
    assert(wm.is_text() && wm.text == "tls:secret-frame", "wss:// encrypted echo")
    wsc.close()

    // 4. Encrypted SSE (https://) over pure-Grace TLS 1.3
    var sses = cli_h2.get_sse("https://" + host_port + "/sse/secure")
    assert(sses.is_valid() && sses.status() == 200, "https:// SSE connected")
    let e1 = sses.next()
    let e2 = sses.next()
    assert(e1.is_valid() && e1.event == "delta" && e1.data == "encrypted-token-1", "https:// SSE event 1")
    assert(e2.is_valid() && e2.is_done(), "https:// SSE [DONE]")
    sses.close()

    // 5. Security: untrusted client rejects self-signed cert
    let r_untrusted = http.get("https://" + host_port + "/api/hello/fail")
    assert(r_untrusted.status() == 0, "default system CA rejects self-signed cert")
}

fn mtls_run_echo(scfg: TlsServerConfig, ccfg: TlsConfig, expect_cn: str, expect_ok: bool) {
    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid(), "mtls listener bind")
    defer { lst.close() }
    var got_cn = StrVec.new()
    var srv_rc = Vec[i64].zeroed(1)
    srv_rc[0] = -99
    thread.scope(|s| {
        let _ = s.spawn(|| {
            let sock = lst.accept()
            sock.set_timeout_ms(3000)
            var srv = TlsStream.accept(sock, scfg)
            defer { srv.close() }
            if !srv.is_valid() { srv_rc[0] = -1; return }
            got_cn.push(srv.peer_cn())
            var req = Bytes.new()
            let n = srv.read_into(mut req, 128)
            if n <= 0 { srv_rc[0] = -2; return }
            if !srv.write_all(Bytes.from_str("ack:" + srv.peer_cn() + ":" + req.to_str())) { srv_rc[0] = -3; return }
            srv_rc[0] = 0
        })
        var cli = TlsStream.connect_config("localhost", lst.port, ccfg)
        defer { cli.close() }
        if expect_ok {
            assert(cli.is_valid(), "mtls client handshake failed: " + cli.last_error())
            assert(cli.write_str("ping"), "mtls client write")
            var resp = Bytes.new()
            let nr = cli.read_into(mut resp, 256)
            assert(nr > 0 && resp.to_str() == "ack:" + expect_cn + ":ping", "mtls response: " + resp.to_str())
        } else {
            if cli.is_valid() {
                let _ = cli.write_str("ping")
                var resp = Bytes.new()
                let nr = cli.read_into(mut resp, 256)
                assert(nr <= 0, "rejected mTLS peer must not receive application data")
            }
        }
    })
    if expect_ok {
        assert(srv_rc[0] == 0, "mtls server accepted cleanly")
        assert(got_cn.len() == 1 && got_cn.get(0) == expect_cn, "mtls server peer CN")
    } else {
        assert(srv_rc[0] != 0, "mtls server rejected client")
    }
}

test "std.tls TLS 1.3 mutual TLS (ECDSA P-256 PKCS#8/SEC1, Ed25519, chain, context, sig_algs & rejections)" {
    let ca_pem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBgDCCASagAwIBAgIUDz96QU4fok6bJ4K5jLVFQ9f0rUQwCgYIKoZIzj0EAwIw\n" +
        "HTEbMBkGA1UEAwwSR3JhY2UgVGVzdCBSb290IENBMCAXDTI2MTIzMDAwMTEzN1oY\n" +
        "DzIxMjYxMjA2MDAxMTM3WjAdMRswGQYDVQQDDBJHcmFjZSBUZXN0IFJvb3QgQ0Ew\n" +
        "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARC5eKKpGp1jvNeCoBPvMuGtiTdVLl9\n" +
        "Ssm2zsexJ83QdBHKyib4yZb7TRsAcvM1DAtuRCwj5BDdL3CoZWp64hK9o0IwQDAd\n" +
        "BgNVHQ4EFgQUIWNqsRXoFe8I30hak+9zeziOpZwwDwYDVR0TAQH/BAUwAwEB/zAO\n" +
        "BgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgFfvSKt5Gy+1VBQQ6hBMG\n" +
        "9EvjR8KLWGPvr4ey18YsJmUCIQD7HJalfovCfHCh8OdUUJ41RKUJx1v+DaWDK3nX\n" +
        "MXMySA==\n" +
        "-----END CERTIFICATE-----\n"
    let srv_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBczCCARmgAwIBAgIUFclcsruI686DXvkYK+PBo3dtbMowCgYIKoZIzj0EAwIw\n" +
        "HTEbMBkGA1UEAwwSR3JhY2UgVGVzdCBSb290IENBMCAXDTI2MTIzMDAwMTEzN1oY\n" +
        "DzIxMjYxMjA2MDAxMTM3WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjO\n" +
        "PQIBBggqhkjOPQMBBwNCAAReMUSlKnyTQ8xy4yK8BH2zoSMsyrk76MD4vB7+X6Ey\n" +
        "RCPxFkpzIcfqrja4R3sWaxXmK0NuX709l5bNBGlv08jNoz4wPDAJBgNVHRMEAjAA\n" +
        "MBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEFBQcD\n" +
        "ATAKBggqhkjOPQQDAgNIADBFAiEA2WYB4fcCjB7DbWCqfpxRbGltukJybhWJ3IuF\n" +
        "6yJ0n34CIDtUCEm1BMqbg3f1wTWCffccEKIKk1VEZLvIteJ3G/aI\n" +
        "-----END CERTIFICATE-----\n"
    let srv_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgu13Zcb0E7GZnaGpu\n" +
        "K8Y0xtkIaoQabivtEPbRQb0iWUahRANCAAReMUSlKnyTQ8xy4yK8BH2zoSMsyrk7\n" +
        "6MD4vB7+X6EyRCPxFkpzIcfqrja4R3sWaxXmK0NuX709l5bNBGlv08jN\n" +
        "-----END PRIVATE KEY-----\n"
    let ec_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBVDCB/KADAgECAhQVyVyyu4jrzoNe+Rgr48Gjd21syzAKBggqhkjOPQQDAjAd\n" +
        "MRswGQYDVQQDDBJHcmFjZSBUZXN0IFJvb3QgQ0EwIBcNMjYxMjMwMDAxMTM3WhgP\n" +
        "MjEyNjEyMDYwMDExMzdaMBMxETAPBgNVBAMMCGdyYWNlX2VjMFkwEwYHKoZIzj0C\n" +
        "AQYIKoZIzj0DAQcDQgAEcZgfMAV9clHjBtlCY8UvLeFS2nFoo6OC2MfrjAMOAu7d\n" +
        "epVE3Cp+v1FPelUSpuQViv9AKBCAnWYWx4SzFfsN4aMiMCAwCQYDVR0TBAIwADAT\n" +
        "BgNVHSUEDDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBEAiBmzYjbZ3I8Xh0l\n" +
        "1PVeKQKJaz9+/KNidFrNiMoVOD4CWQIgaI5/xp0QWxNubmwghI6NY7eANGOil5Ef\n" +
        "ccKEoK0+VsE=\n" +
        "-----END CERTIFICATE-----\n"
    let ec_key_pkcs8 =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQguo06DAndLYI9foZk\n" +
        "4RXDUahbDGda9f1aQjDobEszbaChRANCAARxmB8wBX1yUeMG2UJjxS8t4VLacWij\n" +
        "o4LYx+uMAw4C7t16lUTcKn6/UU96VRKm5BWK/0AoEICdZhbHhLMV+w3h\n" +
        "-----END PRIVATE KEY-----\n"
    let ec_key_sec1 =
        "-----BEGIN EC PRIVATE KEY-----\n" +
        "MHcCAQEEILqNOgwJ3S2CPX6GZOEVw1GoWwxnWvX9WkIw6GxLM22goAoGCCqGSM49\n" +
        "AwEHoUQDQgAEcZgfMAV9clHjBtlCY8UvLeFS2nFoo6OC2MfrjAMOAu7depVE3Cp+\n" +
        "v1FPelUSpuQViv9AKBCAnWYWx4SzFfsN4Q==\n" +
        "-----END EC PRIVATE KEY-----\n"
    let ed_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBJTCBzaADAgECAhQVyVyyu4jrzoNe+Rgr48Gjd21szDAKBggqhkjOPQQDAjAd\n" +
        "MRswGQYDVQQDDBJHcmFjZSBUZXN0IFJvb3QgQ0EwIBcNMjYxMjMwMDAxMTM3WhgP\n" +
        "MjEyNjEyMDYwMDExMzdaMBMxETAPBgNVBAMMCGdyYWNlX2VkMCowBQYDK2VwAyEA\n" +
        "o4M8hwXp3ePUU5sXOqIKOayJyWv+0bjFpPqCtYEO/bCjIjAgMAkGA1UdEwQCMAAw\n" +
        "EwYDVR0lBAwwCgYIKwYBBQUHAwIwCgYIKoZIzj0EAwIDRwAwRAIgHA1arKIqEQgF\n" +
        "AhFcU1CDPJNiZwBRRGPKlD4feWllJZ0CIEZdGuOk90NPFjmgMsgnMGIxUpT6tMOj\n" +
        "c0jG9wxvuCL7\n" +
        "-----END CERTIFICATE-----\n"
    let ed_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIO1zofNqUKKUAlGWFfx302SL3OaPSytIcmDvRIZKBecM\n" +
        "-----END PRIVATE KEY-----\n"
    let chain_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBYDCCAQegAwIBAgIUJaikCWsZI2ZFuOv5FmllDswcQJkwCgYIKoZIzj0EAwIw\n" +
        "JTEjMCEGA1UEAwwaR3JhY2UgVGVzdCBJbnRlcm1lZGlhdGUgQ0EwIBcNMjYxMjMw\n" +
        "MDAxMTM3WhgPMjEyNjEyMDYwMDExMzdaMBYxFDASBgNVBAMMC2dyYWNlX2NoYWlu\n" +
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEzedhTSlI+6bHYmyhQzjdCNPBqJbw\n" +
        "m/U/7ZCLUeH52EhbHaheipKd8EkSQfuOh4kPWxSNvRUlC0Xcc1JY4ezGxaMiMCAw\n" +
        "CQYDVR0TBAIwADATBgNVHSUEDDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBE\n" +
        "AiBmFxHpIRewx4TIVJ6Qpu9zF5PgIchptmfYZ18pUfN/kAIgbD5OQ4EUpJvJvtEM\n" +
        "h7D56QOXwjaM20sqJ3keyrnjea0=\n" +
        "-----END CERTIFICATE-----\n" +
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBaTCCAQ+gAwIBAgIUFclcsruI686DXvkYK+PBo3dtbM0wCgYIKoZIzj0EAwIw\n" +
        "HTEbMBkGA1UEAwwSR3JhY2UgVGVzdCBSb290IENBMCAXDTI2MTIzMDAwMTEzN1oY\n" +
        "DzIxMjYxMjA2MDAxMTM3WjAlMSMwIQYDVQQDDBpHcmFjZSBUZXN0IEludGVybWVk\n" +
        "aWF0ZSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBAQxDfaO7UcACffWSOd\n" +
        "ENfaKQRAAG7hEUKMD90H4aKPhR8ix72Ct5D0t60IdtB9A20qZ3nsZWapOKb24EHo\n" +
        "Nc2jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49\n" +
        "BAMCA0gAMEUCIQDZjUCsoV1fUfGB7jKghTx9OLTio/6MmNnUQ5dtwalf1wIgTy+a\n" +
        "yS2u6TtMM3lfsS4pOMIb0Igp58CH7s9yTyLewTw=\n" +
        "-----END CERTIFICATE-----\n"
    let chain_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgLHCFd7T43LNfHOcX\n" +
        "Pr+ZofyZG7dPyjgzwBPRB8Ixs0ChRANCAATN52FNKUj7psdibKFDON0I08GolvCb\n" +
        "9T/tkItR4fnYSFsdqF6Kkp3wSRJB+46HiQ9bFI29FSULRdxzUljh7MbF\n" +
        "-----END PRIVATE KEY-----\n"
    let evil_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBEzCBxqADAgECAhRb/NI5IMpuQw65p+fF/RibKSLGSTAFBgMrZXAwDzENMAsG\n" +
        "A1UEAwwEZXZpbDAgFw0yNjEyMzAwMDExMzdaGA8yMTI2MTIwNjAwMTEzN1owDzEN\n" +
        "MAsGA1UEAwwEZXZpbDAqMAUGAytlcAMhAIZbEmZ9trW0q4WVSVWpz/T4VwWUBoG/\n" +
        "aqauhd34XvY5ozIwMDAdBgNVHQ4EFgQU5qKMCPNeHghbUb6H4Y9yvEFPvEAwDwYD\n" +
        "VR0TAQH/BAUwAwEB/zAFBgMrZXADQQA7OYKkS93RjzYVJlcsBZcacWRIbCy85e3/\n" +
        "aJC9efZkvHb7Rk55jX5fMCayEndUtZUH7BnZKVcy8DIYs3cXsR4K\n" +
        "-----END CERTIFICATE-----\n"
    let evil_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIBAEKQ0QijDcbrEBtd59SmtsHN5V2vmlK0gjY1IAsg58\n" +
        "-----END PRIVATE KEY-----\n"
    let p384_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDA5OauEHoCZTp+SZNm9\n" +
        "yqJ0/FBKd3HD5h05ERANVYyEqxs2PdWzEWz/0TgLLfY2Un2hZANiAASFg55JYWn9\n" +
        "Wm6zPNqakMb0c+BWIvO7G5/p02pCtachxWlo8efcwoyqsZW54HgFp+0wkHa/9fCn\n" +
        "DoMA8d+FOjbrKukDw0ZPJvkDULfS3GWRqlLhDbM46KyQiv1PSJg+yX4=\n" +
        "-----END PRIVATE KEY-----\n"

    // 1. Key / cert validation checks (fail closed on mismatch, malformed, encrypted, unsupported)
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, ec_key_pkcs8)) == "", "valid P-256 PKCS#8")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, ec_key_sec1)) == "", "valid P-256 SEC1")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ed_cert, ed_key)) == "", "valid Ed25519 PKCS#8")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(chain_cert, chain_key)) == "", "valid P-256 chain")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, ed_key)) == "tls_client_key_mismatch", "mismatch EC cert + Ed25519 key")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, chain_key)) == "tls_client_key_mismatch", "mismatch EC cert + wrong EC key")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, "")) == "tls_incomplete_client_cert", "incomplete cert only")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem("", ed_key)) == "tls_incomplete_client_cert", "incomplete key only")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, p384_key)) == "tls_unsupported_client_key_type", "unsupported P-384 key")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")) == "tls_encrypted_client_key_unsupported", "encrypted key rejected")
    assert(tls.validate_client_cert(TlsConfig.with_ca(ca_pem, "").with_client_cert_pem("not a cert", ed_key)) == "tls_invalid_client_cert", "malformed cert rejected")
    assert(!TlsServerConfig.from_pem(srv_cert, ec_key_pkcs8, "").is_valid(), "server rejects mismatched cert/key")

    // 2. Full loopback mTLS handshakes: P-256 PKCS#8, P-256 SEC1, Ed25519, and intermediate chain
    let scfg_req = TlsServerConfig.from_pem(srv_cert, srv_key, "").with_client_ca(ca_pem, true)
    assert(scfg_req.is_valid(), "P-256 server mTLS config valid")

    mtls_run_echo(scfg_req, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, ec_key_pkcs8), "grace_ec", true)
    mtls_run_echo(scfg_req, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, ec_key_sec1), "grace_ec", true)
    mtls_run_echo(scfg_req, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ed_cert, ed_key), "grace_ed", true)
    mtls_run_echo(scfg_req, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(chain_cert, chain_key), "grace_chain", true)

    // 3. Non-empty certificate_request_context echoed accurately for authenticated and empty-cert clients
    var scfg_ctx = TlsServerConfig.from_pem(srv_cert, srv_key, "").with_client_ca(ca_pem, false)
    scfg_ctx.client_req_ctx = Bytes.from_str("req-ctx-42")
    mtls_run_echo(scfg_ctx, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ed_cert, ed_key), "grace_ed", true)
    mtls_run_echo(scfg_ctx, TlsConfig.with_ca(ca_pem, ""), "", true)

    // 4. Server CertificateRequest signature_algorithms negotiation: Ed25519-only accepts Ed25519 and rejects P-256
    var scfg_ed_only = TlsServerConfig.from_pem(srv_cert, srv_key, "").with_client_ca(ca_pem, true)
    scfg_ed_only.client_sig_algs.push(0x0807)
    mtls_run_echo(scfg_ed_only, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ed_cert, ed_key), "grace_ed", true)
    mtls_run_echo(scfg_ed_only, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, ec_key_pkcs8), "", false)

    // 5. Rejections: missing required client cert, untrusted client cert, and mismatched client key
    mtls_run_echo(scfg_req, TlsConfig.with_ca(ca_pem, ""), "", false)
    mtls_run_echo(scfg_req, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(evil_cert, evil_key), "", false)
    mtls_run_echo(scfg_req, TlsConfig.with_ca(ca_pem, "").with_client_cert_pem(ec_cert, ed_key), "", false)

    // 6. TlsConfig.with_client_cert_files enforces regular file & Unix 0600 private-key permissions
    let tmp = fs.make_temp_dir("grace_tls_mtls_")
    assert(str.len(tmp) > 0, "tls mtls temp dir")
    defer { let _ = fs.remove_all(tmp) }
    let f_cert = fs.path_join(tmp, "client.crt")
    let f_key = fs.path_join(tmp, "client.key")
    assert(fs.write_text(f_cert, ed_cert) && fs.write_text(f_key, ed_key), "write client cert/key")
    let missing = TlsConfig.with_ca(ca_pem, "").with_client_cert_files(fs.path_join(tmp, "none.crt"), f_key)
    assert(tls.validate_client_cert(missing) == "tls_client_cert_read_failed", "missing cert file fails closed")
    if sys.os() != "windows" {
        var ch644 = StrVec.new(); ch644.push("chmod"); ch644.push("644"); ch644.push(f_key)
        assert(sys.exec_argv(ch644) == 0, "chmod 644")
        let unsafe_k = TlsConfig.with_ca(ca_pem, "").with_client_cert_files(f_cert, f_key)
        assert(tls.validate_client_cert(unsafe_k) == "tls_client_key_read_failed", "0644 key rejected")
        var ch600 = StrVec.new(); ch600.push("chmod"); ch600.push("600"); ch600.push(f_key)
        assert(sys.exec_argv(ch600) == 0, "chmod 600")
    }
    let from_files = TlsConfig.with_ca(ca_pem, "").with_client_cert_files(f_cert, f_key)
    assert(tls.validate_client_cert(from_files) == "", "0600 key accepted")
    mtls_run_echo(scfg_req, from_files, "grace_ed", true)
}
