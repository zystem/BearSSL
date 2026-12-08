# Security status

*Kind: explanation.*

## Not audited

**No one outside this project has reviewed or audited the TLS 1.3 code.** It is protocol logic that was written in 2026 (transcript handling, key schedule use, Finished and CertificateVerify checks, HelloRetryRequest, tickets). The primitives (AES, ChaCha20, Poly1305, SHA-2, HKDF through HMAC, EC, RSA) are upstream's and keep upstream's constant-time design; upstream has been read by many more people than this fork.

## What was done instead

- Test vectors: the key schedule and record protection against RFC 8448; the client handshake replayed against RFC 8448's trace, including the HelloRetryRequest trace.
- Interop: OpenSSL, GnuTLS, Go, grpc-go, nim-grpc, both roles, with mutual TLS, HelloRetryRequest, KeyUpdate and resumption.
- Mutation checks: wrong labels and wrong contexts were put in on purpose to see that a test fails.
- Sanitizers: AddressSanitizer and UndefinedBehaviorSanitizer on the unit tests and the interop runs, with leak detection since 2026-12-05 and with the alignment and function-type checks since 2026-12-07.
- Fuzzing: libFuzzer on the client and server engines with a build in which the cryptographic checks are off (so the fuzzer reaches the parser). 24 hour runs found nothing, the last one, of commit `0302fe3`, finished on 2026-11-30 ([testing](testing.md)).

## What is known to be missing

- No ticket age check or replay protection beyond the server cache; no 0-RTT (so replay does not matter for early data, which does not exist).
- Conformance: `tlsfuzzer` against the server only, with many probes that fail, grouped by cause ([conformance.md](conformance.md)); not all of RFC 9846 is met ([rfc9846.md](rfc9846.md)). No other conformance suite.
- No timing or cache-leak measurement of the new C code. The new code handles secrets only through the upstream HMAC and AEAD code and compares MACs and tags in constant time by design; this was reviewed by us, not measured.
- Alignment sanitizer not run (upstream deliberately loads unaligned words).
- Interop was run on Linux x86-64 only.
- The optional checks of a server that `tlsfuzzer` expects are not made ([conformance.md](conformance.md)).

## Reporting a problem

Open an issue on https://github.com/zystem/BearSSL. For a security problem, do not put the details in the issue: use GitHub's private vulnerability reporting, as [SECURITY.md](../SECURITY.md) says. Problems in code that this fork did not change belong to upstream.
