# Supported versions and features

*Kind: reference.* State on 2026-12-28.

## Protocol versions

| Version | Client | Server | Notes |
|---|---|---|---|
| TLS 1.2 | yes | yes | as upstream; the default and the minimum of the profile functions |
| TLS 1.0, 1.1 | if asked for | if asked for | deprecated (RFC 8996). The profile functions do not allow them (upstream's full profiles do); `br_ssl_engine_set_versions()` does. `brssl` too: it needs `-vmin TLS-1.0` or `TLS-1.1` |
| TLS 1.3 (RFC 8446; [not all of RFC 9846](rfc9846.md)) | yes | yes | off until the program asks for it |
| SSL 3.0 and older | no | no | as upstream |
| 3DES suites (`*_WITH_3DES_EDE_CBC_SHA`, TLS 1.2 and older) | if asked for | if asked for | 64-bit blocks (Sweet32, CVE-2016-2183). Not in the profile functions since 2026-12-07 (upstream's full profiles have them); a program adds them with `br_ssl_engine_set_suites()` and `br_ssl_engine_set_default_des_cbc()`. `brssl` uses them only when `-cs` names them |

## TLS 1.3 features

| Feature | State |
|---|---|
| Cipher suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` | yes |
| `TLS_AES_128_CCM_*` suites | no |
| Key exchange groups | X25519 (the first share), then HelloRetryRequest to P-256, P-384 or P-521 (the groups that the EC implementation has). The post-quantum hybrid X25519MLKEM768 (`0x11EC`) when the program turns it on: then the client sends it and X25519, and the server prefers it ([howto](howto-post-quantum.md)). Not SecP256r1MLKEM768, SecP384r1MLKEM1024, or ML-KEM alone |
| Signatures, verified and made | ECDSA P-256 (SHA-256), P-384 (SHA-384), P-521 (SHA-512) and RSA-PSS `rsae` with SHA-256, SHA-384 and SHA-512, each run against OpenSSL (all roles), GnuTLS and Go (P-521 and PSS-SHA512 as far as their configuration allows) ([conformance.md](conformance.md)). Not Ed25519, not Ed448, not `rsa_pkcs1` in TLS 1.3 |
| HelloRetryRequest, cookie | yes (client and server) |
| Client authentication (mutual TLS) during the handshake | yes |
| Post-handshake client authentication | no |
| ALPN, SNI, `record_size_limit` (RFC 8449), maximum fragment length | yes |
| `signature_algorithms_cert` | sent and read; the program can ask for the peer's list, the engine does not use it to choose a chain |
| KeyUpdate | the peer's KeyUpdate is applied and answered; the engine starts one before the limit of the cipher for one key (2^24 records with AES-GCM), at most 2^48-1 in a connection |
| Session resumption with tickets and `psk_dhe_ke` | yes, tickets are identifiers in the server's session cache (no stateless tickets). A session is resumed only under the same policy identifier, and, if the server asks for client certificates, only if the client used one. With a clock a ticket lives at most 7 days (`br_ssl_engine_set_tls13_time()`); without one it does not expire by itself |
| `psk_ke` only, external PSK | no |
| 0-RTT (early data) | no |
| Downgrade protection (`DOWNGRD` in the server random) | yes (server sets it, client checks it) |
| TLS 1.2 renegotiation | as upstream; there is none in TLS 1.3 |
| Certificate compression, OCSP stapling, SCT | not processed (ignored if the peer sends them) |

## Tested peers

OpenSSL 3.0.13, GnuTLS (`gnutls-cli`, `gnutls-serv`), Go 1.24 `crypto/tls`, grpc-go 1.75.1 and nim-grpc 0.7.0. Details and what was not run: [testing](testing.md).

## Platforms

| Platform | What runs there |
|---|---|
| Linux x86-64, gcc and clang | everything: unit tests, sanitizers, interop, tlsfuzzer, fuzzing |
| Linux aarch64, x86 32 bit | build and unit tests (CI job `portability`, a condition of a merge and of a release) |
| macOS on Apple silicon | build and unit tests (workflow `macos.yml`): on pull requests and `master` for information, and every hour on the latest release until one run passes (commit status "macOS build" on the release's commit). Not a condition of a release: GitHub often has no macOS runner. A failure opens an issue |
| s390x (big-endian, in an emulator) | build and a part of the unit tests (the same job) |

Not run: Windows, 32-bit ARM, bare metal and other microcontrollers. The new code uses fixed-size buffers, no heap and no OS calls.

## Releases of this fork

| Release | Based on upstream | State |
|---|---|---|
| `v0.6.1-tls13.5` (2026-12-28) | `7bea48e` | latest, supported ([SECURITY.md](../SECURITY.md)) |
| `v0.6.1-tls13.4` (2026-12-09) | `7bea48e` | supported until 2027-01-27, for fixes of high and critical problems only; **upgrade: ECDSA signing timing, ALPN on a resumed TLS 1.2 session, clang masks (see the changelog)** |
| `v0.6.1-tls13.3` (2026-12-09) | `7bea48e` | supported until 2027-01-08, for fixes of high and critical problems only; **upgrade: a TLS 1.3 client stops when a record holds two handshake messages (two tickets of grpc-java)** |
| `v0.6.1-tls13.2` (2026-12-08) | `7bea48e` | supported until 2027-01-08, for fixes of high and critical problems only |
| `v0.6.1-tls13.1` (2026-11-22) | `7bea48e` | supported until 2027-01-07, for fixes of high and critical problems only; **upgrade: a client or a server that allows only TLS 1.3 does not work** |
| `v0.6.1-tls13.0` (2026-11-20) | `7bea48e` | supported until 2026-12-22, for fixes of high and critical problems only; **upgrade: it accepts an X25519 key share of small order** |

## Upstream base

Upstream BearSSL commit `7bea48e`. Fixes upstream makes later are merged by hand; there is no promise of how fast.
