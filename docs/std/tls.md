# `std.tls`

```grace
use std.tls
```

Grace 100% Pure-Grace TLS 1.3 (RFC 8446) & X.509 v3 PKI (`std.tls`).

Zero OpenSSL, zero BoringSSL, zero external C TLS libraries — works out of
the box across statically linked musl and all 8 cross-compiled targets!
- Full TLS 1.3 client & server state machines (RFC 8446)
- Cipher suites: `TLS_AES_128_GCM_SHA256` (0x1301), `TLS_AES_256_GCM_SHA384` (0x1302),
  and `TLS_CHACHA20_POLY1305_SHA256` (0x1303)
- Key exchange: `x25519` (1-RTT default) & `secp256r1` (with `HelloRetryRequest`)
- Full ASN.1 DER/PEM + X.509 v3 certificate chain, validity, BasicConstraints,
  SAN/CN wildcard hostname matching, and Ed25519 / ECDSA P-256 / ECDSA P-384 /
  RSA-PKCS1v15 / RSA-PSS signature verification
- Native SNI, ALPN (`h2`, `http/1.1`), `KeyUpdate`, `NewSessionTicket`, `close_notify`
- Explicit, zero-default-cost TLS 1.3 revocation policy (`RevocationPolicy`): `.None` (default,
  no revocation work or network I/O), `.OCSPStapling` (RFC 6960 response stapled in the
  Certificate entry via RFC 6066 `status_request`), and `.OCSPStaplingCRL` (stapled OCSP plus
  caller-provided RFC 5280 CRL DER). All modes verify fail-closed with explicit clock-skew
  tolerance (default 0) and **no implicit live OCSP/CRL lookup or global cache**; caching,
  refresh and transport of OCSP/CRL DER are entirely the caller's responsibility.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/tls.grace)

## Types & Structs

### `X509Cert` · [L289](https://github.com/egoist/grace/blob/master/std/tls.grace#L289)

```grace
pub struct X509Cert {
    pub valid: bool,
    pub tbs_raw: Bytes,
    pub issuer_raw: Bytes,
    pub subject_raw: Bytes,
    pub subject_hash: str,
    pub issuer_hash: str,
    pub serial_raw: Bytes,   // normalized big-endian serialNumber INTEGER contents
    pub common_name: str,
    pub san_dns: StrVec,
    pub san_ips: StrVec,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub ocsp_signing: bool,  // EKU contains id-kp-OCSPSigning (RFC 6960 §4.2.2.2)
    pub subject_key_id: Bytes, // SubjectKeyIdentifier (2.5.29.14) for RFC 5280 CRL AKI
    pub key_usage_present: bool, // KeyUsage (2.5.29.15) extension present
    pub key_usage_bits: i64,     // RFC 5280 KeyUsage bitmask (byte 0 in bits 0..7, bit 8 in bit 8)
    pub pubkey_kind: i64,
    pub pubkey_a: Bytes, // RSA modulus `n`, or EC uncompressed point, or Ed25519 32B pub
    pub pubkey_b: Bytes, // RSA exponent `e`
    pub pubkey_bits: Bytes, // subjectPublicKey BIT STRING value (for OCSP issuerKeyHash / KeyHash)
    pub sig_alg: i64,
    pub sig_bytes: Bytes,
}
```

### `OcspResult` · [L1110](https://github.com/egoist/grace/blob/master/std/tls.grace#L1110)

```grace
pub struct OcspResult {
    pub valid: bool,
    pub status: i64, // OCSP_CERT_GOOD / OCSP_CERT_REVOKED / OCSP_CERT_UNKNOWN / OCSP_CERT_NONE
    pub err: str,
    pub this_update: i64,
    pub next_update: i64,
    pub produced_at: i64,
}
```

Result of verifying a stapled RFC 6960 OCSP response. `valid` is true only for
`good`, fresh, signed responses from an authorized responder matching the leaf.

### `CrlResult` · [L1457](https://github.com/egoist/grace/blob/master/std/tls.grace#L1457)

```grace
pub struct CrlResult {
    pub valid: bool,
    pub revoked: bool,
    pub err: str,
    pub this_update: i64,
    pub next_update: i64,
}
```

Result of verifying an RFC 5280 `CertificateList` (CRL) DER.
`valid` is true only when signature, issuer binding, validity window and serial status
all verify; `revoked` is true iff `subject.serial_raw` appears in `revokedCertificates`.

### `TlsConfig` · [L1843](https://github.com/egoist/grace/blob/master/std/tls.grace#L1843)

```grace
pub struct TlsConfig {
    pub verify_peer: bool,
    pub verify_hostname: bool,
    pub ca_pem: str,
    pub alpn_csv: str,
    pub timeout_ms: i64,
    pub client_cert_pem: str,
    pub client_key_pem: str,
    pub revocation: RevocationPolicy,
    pub revocation_skew_secs: i64,
    pub crl_der: Bytes,
    pub ocsp_der: Bytes,
    client_cert_err: str,
}
```

Client TLS 1.3 configuration (CA verification, hostname verification, client certificates, ALPN, timeouts, revocation).
`revocation` defaults to `RevocationPolicy.None` and `revocation_skew_secs` to `0`: zero
revocation work and zero extra network I/O. `crl_der` / `ocsp_der` hold only explicit
caller-supplied DER snapshots; `std.tls` never fetches, shares or caches revocation data.

### `TlsServerConfig` · [L2020](https://github.com/egoist/grace/blob/master/std/tls.grace#L2020)

```grace
pub struct TlsServerConfig {
    pub valid: bool,
    pub cert_der: Bytes,
    pub cert_offs: Vec,
    pub cert_lens: Vec,
    pub cert_hs_msg: Bytes,
    pub empty_hash_256: Bytes,
    pub derived_early_256: Bytes,
    pub empty_hash_384: Bytes,
    pub derived_early_384: Bytes,
    pub alpn_protos: StrVec,
    pub alpn_has_h1: bool,
    pub key_kind: i64,    // PUBKEY_ED25519 or PUBKEY_P256
    pub priv_key: Bytes,  // 32-byte Ed25519 seed or 32-byte P-256 scalar
    pub alpn_csv: str,
    pub client_ca_pem: str,
    pub request_client_cert: bool,
    pub require_client_cert: bool,
    pub client_req_ctx: Bytes,
    pub client_sig_algs: Vec,
    pub ocsp_staple: Bytes, // optional DER OCSPResponse (RFC 6960), stapled only if client requests status_request
}
```

Server TLS 1.3 configuration holding parsed PEM certificate chain and private key (Ed25519 or ECDSA P-256).

### `TlsStream` · [L2436](https://github.com/egoist/grace/blob/master/std/tls.grace#L2436)

```grace
pub struct TlsStream {
    pub sock: TcpStream,
    pub ok: bool,
    pub err: str,
    pub cipher: i64,
    pub alpn_proto: str,
    pub peer_cn: str,
    pub eof: bool,
    // Traffic keys & sequence counters
    pub r_secret: Bytes,
    pub r_key: Bytes,
    pub r_iv: Bytes,
    pub r_seq: i64,
    pub w_secret: Bytes,
    pub w_key: Bytes,
    pub w_iv: Bytes,
    pub w_seq: i64,
    pub encrypted_r: bool,
    pub encrypted_w: bool,
    // Reusable wire / plaintext & AEAD scratch buffers (zero per-record heap churn!)
    pub rx_wire: Bytes,
    pub rx_app: Bytes,
    pub hs_buf: Bytes,
    pub tx_inner: Bytes,
    pub tx_hdr: Bytes,
    pub tx_ct: Bytes,
    pub tx_wire: Bytes,
    pub rx_aad: Bytes,
    pub rx_ct: Bytes,
    pub rx_inner: Bytes,
    pub nonce_buf: Bytes,
    pub read_deadline_ms: i64,
}
```

Active TLS 1.3 encrypted connection (client or server) with reusable record buffers.

## Enums

### `RevocationPolicy` · [L128](https://github.com/egoist/grace/blob/master/std/tls.grace#L128)

```grace
pub enum RevocationPolicy {
    None,
    OCSPStapling,
    OCSPStaplingCRL,
}
```

Explicit TLS certificate revocation policy.
`.None` (default) performs zero revocation work and adds zero network I/O.
`.OCSPStapling` accepts only a valid, fresh RFC 6960 OCSP response stapled by the
server in the TLS 1.3 Certificate entry; it fails closed and never falls back to
an implicit live OCSP/CRL lookup.
`.OCSPStaplingCRL` requires both a valid stapled OCSP response and a valid
caller-provided RFC 5280 CRL DER (`TlsConfig.with_crl_der`); no CRL is fetched or
cached implicitly. Caller-provided prefetched OCSP DER (`TlsConfig.with_prefetched_ocsp_der`,
explicit caller-owned caching only) is fallback-only: any server-stapled OCSP response
is always verified first, the prefetched response is used only when the server sends no
staple, and if both are present either revocation fails closed.

## Constants

### `CIPHER_AES_128_GCM_SHA256` · [L36](https://github.com/egoist/grace/blob/master/std/tls.grace#L36)

```grace
pub const CIPHER_AES_128_GCM_SHA256: i64       = 0x1301
```

### `CIPHER_AES_256_GCM_SHA384` · [L37](https://github.com/egoist/grace/blob/master/std/tls.grace#L37)

```grace
pub const CIPHER_AES_256_GCM_SHA384: i64       = 0x1302
```

### `CIPHER_CHACHA20_POLY1305_SHA256` · [L38](https://github.com/egoist/grace/blob/master/std/tls.grace#L38)

```grace
pub const CIPHER_CHACHA20_POLY1305_SHA256: i64 = 0x1303
```

## Functions

### `parse_x509` · [L514](https://github.com/egoist/grace/blob/master/std/tls.grace#L514)

```grace
pub fn parse_x509(der: Bytes) -> X509Cert
```

Parses an X.509 v3 DER certificate into `X509Cert`.

### `verify_hostname` · [L758](https://github.com/egoist/grace/blob/master/std/tls.grace#L758)

```grace
pub fn verify_hostname(pattern: str, host: str) -> bool
```

RFC 6125 / RFC 9525 hostname matching (exact case-insensitive or single-label left-most wildcard `*.example.com`).

### `parse_x509_pem` · [L944](https://github.com/egoist/grace/blob/master/std/tls.grace#L944)

```grace
pub fn parse_x509_pem(pem: str) -> X509Cert
```

Parses the first `CERTIFICATE` block in a PEM string into an `X509Cert`.

### `has_valid_pem_cert` · [L955](https://github.com/egoist/grace/blob/master/std/tls.grace#L955)

```grace
pub fn has_valid_pem_cert(pem: str) -> bool
```

Returns `true` iff `pem` contains at least one valid X.509 `CERTIFICATE` block and no malformed blocks.

### `verify_pem_chain` · [L971](https://github.com/egoist/grace/blob/master/std/tls.grace#L971)

```grace
pub fn verify_pem_chain(chain_pem: str, host: str, ca_pem: str) -> bool
```

Verifies a PEM certificate chain against `host` and `ca_pem` (or OS system Root CAs if `ca_pem` is empty).

### `cipher_suite_name` · [L1005](https://github.com/egoist/grace/blob/master/std/tls.grace#L1005)

```grace
pub fn cipher_suite_name(cipher: i64) -> str
```

### `verify_ocsp_response` · [L1196](https://github.com/egoist/grace/blob/master/std/tls.grace#L1196)

```grace
pub fn verify_ocsp_response(ocsp_der: Bytes, issuer: X509Cert, subject: X509Cert, now: i64) -> OcspResult
```

Verifies an RFC 6960 `OCSPResponse` DER for `subject` issued by `issuer` at `now` (Unix seconds)
with zero clock-skew tolerance (identical to `verify_ocsp_response_with_skew(..., 0)`).

### `verify_ocsp_response_with_skew` · [L1207](https://github.com/egoist/grace/blob/master/std/tls.grace#L1207)

```grace
pub fn verify_ocsp_response_with_skew(ocsp_der: Bytes, issuer: X509Cert, subject: X509Cert, now: i64, skew_secs: i64) -> OcspResult
```

Verifies an RFC 6960 `OCSPResponse` DER with an explicit clock-skew tolerance `skew_secs`
(0 = strict, must be in `0..=REVOCATION_MAX_SKEW_SECS`; negative or excessive skew fails closed).
Skew applies to OCSP `thisUpdate` / `nextUpdate` / `producedAt` only, never to certificate
validity windows. Rejects (never silently accepts) malformed DER, non-successful status,
unknown responseType, unsupported hash/signature algorithms, untrusted responders, invalid
signatures, mismatched CertIDs, unrecognized critical extensions, missing `nextUpdate`,
out-of-window times, `revoked` and `unknown` statuses.

### `verify_crl` · [L1572](https://github.com/egoist/grace/blob/master/std/tls.grace#L1572)

```grace
pub fn verify_crl(crl_der: Bytes, issuer: X509Cert, subject: X509Cert, now: i64, skew_secs: i64) -> CrlResult
```

Verifies an RFC 5280 `CertificateList` (CRL) DER against `issuer` and checks whether
`subject.serial_raw` is revoked at `now` (Unix seconds), with explicit `skew_secs`
tolerance applied to `thisUpdate` and `nextUpdate` (0 = strict; negative or >
`REVOCATION_MAX_SKEW_SECS` fails closed). The CRL DER must be supplied by the caller
(e.g. from a caller-held cache): this function performs zero network I/O and no caching.
Enforces CRL signature, TBSCertList/CertificateList algorithm agreement, issuer Name
match, AuthorityKeyIdentifier binding when present, required `nextUpdate`, validity
window, revoked serial lookup, and rejection of unsupported critical extensions.

### `validate_client_cert` · [L2308](https://github.com/egoist/grace/blob/master/std/tls.grace#L2308)

```grace
pub fn validate_client_cert(cfg: TlsConfig) -> str
```

Validates any client certificate & private key configured on `cfg`.
Returns `""` if no client certificate is configured or if the certificate chain and private key are valid and match.

### `connect` · [L4232](https://github.com/egoist/grace/blob/master/std/tls.grace#L4232)

```grace
pub fn connect(host: str, port: i64) -> TlsStream
```

Convenience helper: connects to `host:port` over TLS 1.3 with system CA verification.

### `connect_config` · [L4237](https://github.com/egoist/grace/blob/master/std/tls.grace#L4237)

```grace
pub fn connect_config(host: str, port: i64, cfg: TlsConfig) -> TlsStream
```

Convenience helper: connects to `host:port` over TLS 1.3 with explicit `TlsConfig`.

## Methods

### `TlsConfig.default` · [L1860](https://github.com/egoist/grace/blob/master/std/tls.grace#L1860)

```grace
pub fn default() -> TlsConfig
```

Standard secure TLS 1.3 client config (verifies system Root CAs & hostname; revocation `.None`).

### `TlsConfig.with_alpn` · [L1878](https://github.com/egoist/grace/blob/master/std/tls.grace#L1878)

```grace
pub fn with_alpn(alpn_csv: str) -> TlsConfig
```

Creates a secure TLS 1.3 client config offering ALPN protocols (e.g. `"h2,http/1.1"`).

### `TlsConfig.with_ca` · [L1896](https://github.com/egoist/grace/blob/master/std/tls.grace#L1896)

```grace
pub fn with_ca(ca_pem: str, alpn_csv: str) -> TlsConfig
```

Creates a secure TLS 1.3 client config pinned to a custom PEM CA bundle.

### `TlsConfig.insecure` · [L1914](https://github.com/egoist/grace/blob/master/std/tls.grace#L1914)

```grace
pub fn insecure() -> TlsConfig
```

Creates an insecure config skipping peer certificate verification (for local dev/tests only).

### `TlsConfig.copy` · [L1932](https://github.com/egoist/grace/blob/master/std/tls.grace#L1932)

```grace
pub fn copy(self) -> TlsConfig
```

Returns a fresh independent copy of this `TlsConfig`.

### `TlsConfig.with_revocation` · [L1952](https://github.com/egoist/grace/blob/master/std/tls.grace#L1952)

```grace
pub fn with_revocation(take self, policy: RevocationPolicy) -> TlsConfig
```

Sets the explicit revocation policy with zero clock-skew tolerance (equivalent to
`with_revocation_skew(policy, 0)`). Enabling revocation on an insecure config is
rejected (no verification to bind to).

### `TlsConfig.with_revocation_skew` · [L1961](https://github.com/egoist/grace/blob/master/std/tls.grace#L1961)

```grace
pub fn with_revocation_skew(take self, policy: RevocationPolicy, skew_secs: i64) -> TlsConfig
```

Sets the explicit revocation policy and clock-skew tolerance `skew_secs` in seconds
(`0` = strict/zero tolerance; must be within `0..=REVOCATION_MAX_SKEW_SECS` or the
handshake fails closed with `revocation_bad_skew`). Skew applies only to OCSP
`thisUpdate`/`nextUpdate`/`producedAt` and CRL `thisUpdate`/`nextUpdate`.
`.OCSPStaplingCRL` additionally requires `with_crl_der(...)`; no CRL is fetched implicitly.

### `TlsConfig.with_crl_der` · [L1970](https://github.com/egoist/grace/blob/master/std/tls.grace#L1970)

```grace
pub fn with_crl_der(take self, der: Bytes) -> TlsConfig
```

Supplies prefetched RFC 5280 CRL DER owned/fetched by the caller (e.g. from a
caller-owned TTL cache). No implicit fetch or global cache is ever performed;
refreshing and validating CRL freshness remain the caller's responsibility.

### `TlsConfig.with_prefetched_ocsp_der` · [L1981](https://github.com/egoist/grace/blob/master/std/tls.grace#L1981)

```grace
pub fn with_prefetched_ocsp_der(take self, der: Bytes) -> TlsConfig
```

Supplies prefetched RFC 6960 OCSPResponse DER owned/fetched by the caller as an
explicit fallback when the server does not staple a `status_request` extension.
Whenever the server staples an OCSP response, the server staple is always verified
first (a prefetched response can never mask a server-stapled revocation), and if
both are present a prefetched revocation still fails closed. No implicit fetch or
global cache is used.

### `TlsConfig.with_client_cert_pem` · [L1987](https://github.com/egoist/grace/blob/master/std/tls.grace#L1987)

```grace
pub fn with_client_cert_pem(take self, cert_pem: str, key_pem: str) -> TlsConfig
```

Configures a client certificate chain and matching private key in PEM format (Ed25519 or ECDSA P-256).

### `TlsConfig.with_client_cert_files` · [L1996](https://github.com/egoist/grace/blob/master/std/tls.grace#L1996)

```grace
pub fn with_client_cert_files(take self, cert_path: str, key_path: str) -> TlsConfig with fs.Read
```

**Effects:** `with fs.Read`

Loads a client certificate chain and private key from regular PEM files on disk.
On Unix, the private key must be owned by the current effective UID (or root with at most `0640`) and have no group/world permissions (`0600`).

### `TlsConfig.client_cert_error` · [L2016](https://github.com/egoist/grace/blob/master/std/tls.grace#L2016)

```grace
pub fn client_cert_error(self) -> str
```

Returns any file-load error captured by `with_client_cert_files`, or `""`.

### `TlsServerConfig.from_pem` · [L2315](https://github.com/egoist/grace/blob/master/std/tls.grace#L2315)

```grace
pub fn from_pem(cert_pem: str, key_pem: str, alpn_csv: str) -> TlsServerConfig
```

Creates a TLS 1.3 server config from PEM certificate chain and PEM private key (Ed25519 or ECDSA P-256).

### `TlsServerConfig.from_pem_files` · [L2398](https://github.com/egoist/grace/blob/master/std/tls.grace#L2398)

```grace
pub fn from_pem_files(cert_path: str, key_path: str, alpn_csv: str) -> TlsServerConfig with fs.Read
```

**Effects:** `with fs.Read`

Loads a TLS 1.3 server config directly from PEM files on disk.

### `TlsServerConfig.with_client_ca` · [L2405](https://github.com/egoist/grace/blob/master/std/tls.grace#L2405)

```grace
pub fn with_client_ca(take self, ca_pem: str, required: bool) -> TlsServerConfig
```

Requests (and optionally requires) a client certificate verified against `ca_pem`.

### `TlsServerConfig.with_ocsp_staple` · [L2416](https://github.com/egoist/grace/blob/master/std/tls.grace#L2416)

```grace
pub fn with_ocsp_staple(take self, response_der: Bytes) -> TlsServerConfig
```

Configures a DER-encoded RFC 6960 `OCSPResponse` to staple in the leaf CertificateEntry
when the client sends `status_request`. Empty `response_der` clears any staple.
Responses larger than 65527 bytes exceed the TLS 1.3 CertificateEntry u16 extension limit
and invalidate the server config.

### `TlsServerConfig.is_valid` · [L2428](https://github.com/egoist/grace/blob/master/std/tls.grace#L2428)

```grace
pub fn is_valid(self) -> bool
```

### `TlsStream.empty` · [L3964](https://github.com/egoist/grace/blob/master/std/tls.grace#L3964)

```grace
pub fn empty() -> TlsStream
```

Creates an inert, closed `TlsStream` placeholder with zero buffer pre-allocations and no handshake.

### `TlsStream.connect` · [L3999](https://github.com/egoist/grace/blob/master/std/tls.grace#L3999)

```grace
pub fn connect(host: str, port: i64) -> TlsStream
```

Connects to `host:port` using TLS 1.3 with default OS Root CA verification.

### `TlsStream.connect_config` · [L4004](https://github.com/egoist/grace/blob/master/std/tls.grace#L4004)

```grace
pub fn connect_config(host: str, port: i64, cfg: TlsConfig) -> TlsStream
```

Connects to `host:port` using TLS 1.3 with custom `TlsConfig` (ALPN, custom CA, timeout).

### `TlsStream.wrap_client` · [L4013](https://github.com/egoist/grace/blob/master/std/tls.grace#L4013)

```grace
pub fn wrap_client(take sock: TcpStream, host: str, cfg: TlsConfig) -> TlsStream
```

Performs a TLS 1.3 client handshake over an already-connected `TcpStream`.

### `TlsStream.wrap_client_bound` · [L4024](https://github.com/egoist/grace/blob/master/std/tls.grace#L4024)

```grace
pub fn wrap_client_bound(take sock: TcpStream, host: str, cfg: TlsConfig, mut endpoint: Bytes) -> TlsStream
```

Like wrap_client, with the raw RFC 5929 tls-server-end-point digest
in endpoint. The buffer is empty on failure or an unsupported signature.

### `TlsStream.accept` · [L4034](https://github.com/egoist/grace/blob/master/std/tls.grace#L4034)

```grace
pub fn accept(take sock: TcpStream, cfg: TlsServerConfig) -> TlsStream
```

Performs a TLS 1.3 server handshake over an accepted `TcpStream`.

### `TlsStream.accept_fd` · [L4043](https://github.com/egoist/grace/blob/master/std/tls.grace#L4043)

```grace
pub fn accept_fd(fd: i64, cfg: TlsServerConfig) -> TlsStream
```

High-speed server accept over raw socket `fd`, reusing thread-local recycled `TlsStream` buffers.

### `TlsStream.accept_fd_timeout` · [L4048](https://github.com/egoist/grace/blob/master/std/tls.grace#L4048)

```grace
pub fn accept_fd_timeout(fd: i64, cfg: TlsServerConfig, timeout_ms: i64) -> TlsStream
```

Server accept over raw socket `fd` with a total monotonic handshake deadline in milliseconds (`0` = no deadline).

### `TlsStream.set_read_deadline_ms` · [L4061](https://github.com/egoist/grace/blob/master/std/tls.grace#L4061)

```grace
pub fn set_read_deadline_ms(mut self, deadline_ms: i64)
```

Sets an absolute monotonic read deadline in milliseconds (`0` clears the deadline).

### `TlsStream.is_valid` · [L4065](https://github.com/egoist/grace/blob/master/std/tls.grace#L4065)

```grace
pub fn is_valid(self) -> bool
```

### `TlsStream.fd` · [L4066](https://github.com/egoist/grace/blob/master/std/tls.grace#L4066)

```grace
pub fn fd(self) -> i64
```

### `TlsStream.has_buffered` · [L4067](https://github.com/egoist/grace/blob/master/std/tls.grace#L4067)

```grace
pub fn has_buffered(self) -> bool
```

### `TlsStream.last_error` · [L4068](https://github.com/egoist/grace/blob/master/std/tls.grace#L4068)

```grace
pub fn last_error(self) -> str
```

### `TlsStream.alpn` · [L4069](https://github.com/egoist/grace/blob/master/std/tls.grace#L4069)

```grace
pub fn alpn(self) -> str
```

### `TlsStream.cipher_name` · [L4070](https://github.com/egoist/grace/blob/master/std/tls.grace#L4070)

```grace
pub fn cipher_name(self) -> str
```

### `TlsStream.peer_cn` · [L4071](https://github.com/egoist/grace/blob/master/std/tls.grace#L4071)

```grace
pub fn peer_cn(self) -> str
```

### `TlsStream.read_into` · [L4076](https://github.com/egoist/grace/blob/master/std/tls.grace#L4076)

```grace
pub fn read_into(mut self, mut buf: Bytes, max_bytes: i64) -> i64
```

Reads decrypted application bytes onto the end of `buf` (up to `max_bytes`).
Transparently handles post-handshake `NewSessionTicket` and `KeyUpdate` messages.
Returns bytes appended (> 0), `0` on clean EOF / `close_notify`, or `-1` on error.

### `TlsStream.write_all` · [L4148](https://github.com/egoist/grace/blob/master/std/tls.grace#L4148)

```grace
pub fn write_all(mut self, buf: Bytes) -> bool
```

Encrypts and writes all bytes of `buf` over the TLS 1.3 connection.

### `TlsStream.write_all_slice` · [L4155](https://github.com/egoist/grace/blob/master/std/tls.grace#L4155)

```grace
pub fn write_all_slice(mut self, buf: Bytes, off: i64, len: i64) -> bool
```

Encrypts and writes `buf[off..off+len]` over the TLS 1.3 connection.

### `TlsStream.write_str` · [L4162](https://github.com/egoist/grace/blob/master/std/tls.grace#L4162)

```grace
pub fn write_str(mut self, s: str) -> bool
```

Encrypts and writes string `s` over the TLS 1.3 connection.

### `TlsStream.close` · [L4167](https://github.com/egoist/grace/blob/master/std/tls.grace#L4167)

```grace
pub fn close(mut self)
```

Sends a TLS 1.3 `close_notify` alert (when peer hasn't closed), closes TCP, and releases record buffers.

### `TlsStream.close_and_recycle` · [L4198](https://github.com/egoist/grace/blob/master/std/tls.grace#L4198)

```grace
pub fn close_and_recycle(mut self)
```

Closes the TLS stream and returns it to the thread-local buffer recycler (for zero-alloc server loops).

