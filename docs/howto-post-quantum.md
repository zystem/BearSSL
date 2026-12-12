# How to turn on post-quantum key exchange (X25519MLKEM768)

*Kind: how-to.* One task: make a TLS 1.3 client or server use the hybrid group X25519MLKEM768, so that traffic recorded today cannot be decrypted later with a quantum computer.

## What it is

X25519MLKEM768 (group `0x11EC`, RFC 10024) mixes two key exchanges: ML-KEM-768 (FIPS 203) and X25519. The connection is safe while either of them is unbroken. Only the key exchange changes: the certificates and signatures stay ECDSA or RSA, which a quantum computer could forge later, but not use to decrypt what was recorded.

It is **off by default**. It costs, per connection, a work area of `BR_SSL_TLS13_MLKEM768_WORK_LEN` bytes (18976) that you give, about 0.5 kB more stack in the handshake, about 14 kB of code (gcc `-Os`, x86-64), and a ClientHello that is 1.2 kB longer. A program that does not turn it on does not link the ML-KEM code (`test/pq_check.py` checks this).

## Steps

1. Enable TLS 1.3 first ([howto-enable-tls13.md](howto-enable-tls13.md)). The EC implementation must have X25519 (the full profiles have it).
2. After the profile function and before `br_ssl_client_reset()` or `br_ssl_server_reset()`, give the engine a work area:

   ```c
   static unsigned char pq_work[BR_SSL_TLS13_MLKEM768_WORK_LEN];

   if (!br_ssl_engine_set_tls13_mlkem768(eng, pq_work, sizeof pq_work)) {
       /* NULL or too small: the group is off */
   }
   ```

   The work area belongs to that connection (one per connection; any alignment) until the engine is reset or freed. It holds secret values during the handshake and is cleared after it, also after a failure. A reset keeps the setting; `br_ssl_engine_set_tls13_mlkem768(eng, NULL, 0)` turns it off.
3. Check what was chosen after the handshake: `br_ssl_engine_get_ecdhe_curve(eng)` returns `0x11EC` (4588) for the hybrid group.

With `brssl`, add `-mlkem` to `client` or `server` (with `-vmax tls13`):

```sh
build/brssl server -cert c.pem -key k.pem -vmax tls13 -mlkem
build/brssl client 127.0.0.1:4433 -sni localhost -CA c.pem -vmax tls13 -mlkem
```

Both print, among the other lines (cut here):

```text
   version:               TLS 1.3
   ECDHE curve:           X25519MLKEM768
```

## What each side does

- **Client**: sends two key shares, X25519MLKEM768 and X25519 (the same X25519 key in both), and lists X25519MLKEM768 first in `supported_groups`. A server without the group picks X25519 without an extra round trip. If the server asks for the group with a HelloRetryRequest, the second ClientHello has only that share.
- **Server**: prefers the group to any other share. A client that lists it but sent no share for it gets a HelloRetryRequest for it (one round trip more; a client that wants post-quantum protection lists it). A client that does not list it gets X25519 or another curve, as before.
- **Errors**: a server sends `illegal_parameter` (47) for a client's ML-KEM key that fails the check of FIPS 203, section 7.2, and for a share of the wrong length. A client refuses a share of the wrong length, and the group from a server when it did not offer it, with `BR_ERR_BAD_PARAM`.
- **Resumption** with a ticket (`psk_dhe_ke`) uses the group too.

## Where the code comes from

ML-KEM-768 is [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.1.0, portable C only (no assembly), copied without change into `src/pq/mlkem-native/` (`src/pq/VERSION` says from where; `test/pq_check.py` compares the files with their checksums). Its settings are in `src/pq/mlkem_config.h`; the functions are in `inc/bearssl_kem.h` (`br_mlkem768_keygen()`, `br_mlkem768_encaps()`, `br_mlkem768_decaps()`, `br_mlkem768_check_public()`).

## What was and was not checked

Run on 2026-12-08 (Linux x86-64, gcc 13.3, clang 18, Go 1.24.2):

- `testcrypto MLKEM768`: the key pair from a seed, a ciphertext of Go's `crypto/mlkem` and the reverse match Go; a changed ciphertext gives another secret; a key with a coefficient ≥ q is refused; a small work area fails; the work area is cleared.
- `testcrypto TLS13_HYBRID`: both sides, one side only, a HelloRetryRequest for the group, a resumption, a key that is not valid (alert 47); the work areas are cleared.
- `test/interop_mlkem.py`: Go's `crypto/tls` in both roles, 8 cases (Go set to the hybrid group only, so a handshake that works used it; our side without it is refused).

Run on 2026-12-10 (Linux x86-64, OpenSSL 3.5.10, `build/brssl` of `master` 49c79d9):

- `test/interop_openssl35_mlkem.py`: OpenSSL 3.5's `s_client` and `s_server` in both roles, 9 cases, 5 runs in a row, all pass: a client with the hybrid group only, with the default groups, and with an X25519 share that lists both (a HelloRetryRequest for the hybrid group); a client that offers only `SecP256r1MLKEM768` (a hybrid group that we do not have) and our side without the group are refused; our client gets a 200 000-byte file from `s_server` with the hybrid group, with the default groups, and falls back to X25519 when the server has only that.

Run on 2026-12-11 (Linux x86-64, OpenSSL 3.5.10, `build/brssl` of `master` b6113b2), 11 cases, 5 runs in a row, all pass: the 9 above and two for resumption with the hybrid group. An OpenSSL client connects twice to our server with only `X25519MLKEM768`: the first connection is a full handshake, the second reuses the session (`Reused, TLSv1.3`) and the server reports the hybrid group both times. Our client (`test/resume_client.c -mlkem`) connects twice to `s_server` with only the hybrid group: the second connection is resumed and uses the group again. The first case was seen to fail when the second connection did not reuse the ticket.

Run on 2026-12-10 (Linux x86-64, valgrind 3.22.0, gcc 13 and clang 18):

- `test/mlkem_ct.py`: constant time of the ML-KEM code under Valgrind's memcheck (the method of ctgrind: the seed, the coins and the secret key are marked as undefined, so memcheck reports a branch or an address that depends on them; the public outputs are marked as defined; mlkem-native's own marks are on, `MLK_CONFIG_CT_TESTING_ENABLED`). `br_mlkem768_keygen()`, `_encaps()`, `_decaps()` and `_decaps()` with a changed ciphertext, built from `src/pq/mlkem768.c` with gcc and clang 18 at `-O0`, `-O1`, `-O2`, `-O3` and `-Os`: 50 cases pass, none reported. Each build also runs a control that branches on a byte of the shared secret on purpose, and Valgrind reports it every time (a try with MemorySanitizer did not, and was dropped: it does not follow a secret through carries and shifts). The result is of one seed, one set of coins and one ciphertext, not of all inputs; Valgrind sees branches and addresses, not the speed of an instruction.

Run on 2026-12-10 (Linux x86-64, gcc 13):

- `test/mlkem_acvp.py --fetch`: the NIST ACVP vectors for ML-KEM-768 (`usnistgov/ACVP-Server`, commit `c719d09`, the files are fetched and their SHA-256 checked): 80 tests, all pass: key generation from d and z (25), encapsulation (25), decapsulation with the implicit rejection (10), the check of an encapsulation key (10) and of a decapsulation key (10). A control that changes one expected value is reported (checked by hand: two altered values gave two failures). Only the ML-KEM-768 groups are run; the vectors are not kept in the repository.
- `test/spdx_check.py`: the SBOMs of `v0.6.1-tls13.2`, `.3` and `.4` pass the validator of the SPDX project (`pyspdxtools` of spdx-tools 0.8.5, SPDX 2.3, made by syft 1.57.2); two altered copies (an invalid SPDXID, a relationship to an element that is not there) are refused.

**Not run:**
- The OpenSSL 3.5 interop test, the Valgrind check and the ACVP vectors run in CI (job `pq-checks`; first run 2026-12-11, all pass), but they are not required checks of `master`.
- Constant time of the ML-KEM code, beyond what Valgrind can see: a secret-dependent instruction that is slow on some CPUs (a division, a variable-time multiplication), other inputs than the fixed ones, other CPUs and compilers than x86-64 with gcc and clang 18, the code of a release build with other flags. The portable C of mlkem-native has no proof of constant time here.
- 32-bit, ARM, Windows; other peers than Go and OpenSSL 3.5; tlsfuzzer's ML-KEM scripts with the other hybrid groups (`secp256r1mlkem768`, `secp384r1mlkem1024`: not implemented).

**Run since:** a 24 hour fuzz run with the hybrid group (2026-12-11 to 12, no artifact; [testing.md](testing.md)), and tlsfuzzer's `test-tls13-mlkem.py` (777 probes) and `test-no-mlkem-in-old-tls.py` (12 probes) against a server with `X25519MLKEM768`, 2026-12-12, all passed ([conformance.md](conformance.md)).
