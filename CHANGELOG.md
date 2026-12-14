# Changelog

Changes against upstream BearSSL `7bea48e`. Dates 2026. Versions are `X.Y.Z-tls13.N` ([docs/releasing.md](docs/releasing.md)).

## Unreleased

### Tests (2026-12-09): several handshake messages in one record
- `TLS13_MULTIMSG` also checks a ticket and a KeyUpdate in one record (nothing asked, and an answer asked) and that a message after a KeyUpdate is refused.
- The fuzzers: `seedgen` makes seeds with a ticket (the server has a cache) written twice in one record, or split across two records, and `fuzz_tls13.c` aborts when the engine stops taking input without an error. The check fails on the code before the fix of 0.6.1-tls13.4 and passes with it. Run on 2026-12-09: seeds and 150 s of both targets, no artifact. **Not run:** a long fuzz run with the check.

### Tests (2026-12-10): X25519MLKEM768 against OpenSSL 3.5
- `test/interop_openssl35_mlkem.py` (Python, JUnit XML): OpenSSL 3.5's `s_client` and `s_server` in both roles, 9 cases. Run on 2026-12-10 with OpenSSL 3.5.10: all pass, 5 runs in a row. **Not run:** it is not in CI (the runners have OpenSSL 3.0); resumption with the hybrid group. A constant-time check of ML-KEM with MemorySanitizer was tried and dropped (its control case was not caught); see [howto-post-quantum.md](docs/howto-post-quantum.md).

### Tests (2026-12-10): constant time of ML-KEM under Valgrind
- `test/mlkem_ct.c` and `test/mlkem_ct.py` (JUnit XML): the secret inputs of `br_mlkem768_keygen()`, `_encaps()` and `_decaps()` are marked undefined and memcheck reports a branch or an address that depends on them; gcc and clang 18, `-O0` to `-O3` and `-Os`. Run on 2026-12-10 (valgrind 3.22.0): 50 cases pass, none reported; the control (a branch on a secret byte) is reported in every build. **Not run:** other inputs, CPUs and compilers; the speed of single instructions; not in CI.

### Tests (2026-12-10): NIST ACVP vectors for ML-KEM-768, SPDX validation
- `test/mlkem_acvp.c` and `test/mlkem_acvp.py` (`--fetch` gets the vectors of `usnistgov/ACVP-Server` at a fixed commit and checks their SHA-256; JUnit XML): key generation, encapsulation, decapsulation and the two key checks of ML-KEM-768. Run on 2026-12-10: 80 of 80 pass. **Not run:** ML-KEM-512 and -1024 (the library has only 768); in CI.
- `test/spdx_check.py` (JUnit XML): the SBOM of a release against the SPDX project's `pyspdxtools`, with two controls that must be refused. Run on 2026-12-10: the SBOMs of `0.6.1-tls13.2`, `.3` and `.4` pass. **Not run:** in the release workflow.

### Scripts (2026-12-11): shell to Python
- `test/docs_check.sh`, `test/style_check.sh` and `test/fuzz/mkseeds.sh` are gone: use `python3 -I test/docs_check.py`, `python3 -I test/style_check.py` and `python3 -I test/fuzz/mkseeds.py` (the first two write JUnit XML with `-o FILE`; `docs_check.py` no longer starts a shell to stop processes; the commands of the documents are still run by bash, as they are written for people). Same results as before: 274 checks, the same style findings (three injected faults and a binary file were caught), the same 34 seeds per target (the files are equal). Run on 2026-12-11 (Linux x86-64). **Not run:** on a GitHub runner (CI steps changed here), the weekly `fuzz.yml`.
- `test/fuzz/build.sh` and `test/fuzz/run.sh` are gone: use `python3 -I test/fuzz/build.py [outdir]` and `python3 -I test/fuzz/run.py [seconds] [workers] [workdir] [-o fuzz.xml]` (same arguments, `BUILD`, `SEEDS` and `CC` as before; `run.py` also writes JUnit XML with `-o` and reports a fuzzer that did not start). Run on 2026-12-11 on Linux x86-64 with clang 18: a fresh build, then a 20 second run with 2 workers for each target (0 artifacts, 2 of 2 jobs finished each, exit 0, XML written), and a run with a missing build directory (exit 2). Not run: a 24 hour run with the new scripts (r9 on 192.168.100.4 uses the old `run.sh`); the CI job `fuzz.yml` (it runs on a schedule).
- `test/coverage.sh`, `test/interop_openssl13.sh` and `test/tlsfuzzer/run.sh` are gone: use `python3 -I test/coverage.py`, `python3 -I test/interop_openssl13.py` and `python3 -I test/tlsfuzzer/run.py` (same arguments and environment: `MIN`, `MIN13`, `MINB13`, `PORT`, `ALL`, `KEEP`; each takes `-o FILE.xml` for JUnit XML). The port probe now also accepts a port with connections in TIME_WAIT, as a listener does. Run on 2026-12-11 on Linux x86-64 (gcc, OpenSSL 3.x, the pinned tlsfuzzer and tlslite-ng): interop_openssl13 14 of 14 (all 14 fail with a wrong `brssl`); tlsfuzzer 24 of 24 gate scripts pass (a missing script fails the gate: 1 failure of 25); coverage gives the same percentages as the shell version (89.9 % of `src/`, 91.7 % of the lines and 70.3 % of the branches of the TLS 1.3 C files; the old and new runs differ by one line in the count of lines run, 20292 and 20291). Not run: the CI jobs `interop`, `tlsfuzzer` and `coverage` with the new scripts, `ALL=1` for tlsfuzzer, the macOS and aarch64 jobs.
- `test/interop_server13.sh` is gone: use `python3 -I test/interop_server13.py [-o FILE.xml] [brssl]` (same `REQUIRE`, `EXPECT`, `PORT`, `FAILDIR`; no `ss`, `grep` or shell: listening ports are read from `/proc/net/tcp*`). It needs `openssl` to make the certificates (exit 2 without it; the shell version failed every case then). Run on 2026-12-11 on Linux x86-64 (OpenSSL 3.0.13, GnuTLS, Go, `REQUIRE="openssl gnutls go" EXPECT=46`): 46 of 46 cases passed, the same 46 names as the shell version. With a broken `brssl` (`/bin/true`) 43 cases fail (the 3 cases of `resume_client` do not use `brssl`) and `EXPECT=45` fails the run. `coverage.py` with this script (not `sh`) gives the same numbers as before: 91.7 % of the lines and 70.3 % of the branches of the TLS 1.3 C files. Not run: the CI jobs `interop` and `coverage` with this script, a run under ASan + UBSan, the failure logs of a real failure (only the copy of the logs of the control run was seen).

### Tests (2026-12-11): resumption with the hybrid group against OpenSSL 3.5
- `test/interop_openssl35_mlkem.py` has 2 more cases (11 in all): an OpenSSL client resumes a session of our server, and our client resumes a session of `s_server`, both with only `X25519MLKEM768` (the group is used again in the second connection). `test/resume_client.c` takes `-mlkem` and prints the group. Run on 2026-12-11 with OpenSSL 3.5.10: all pass, 5 runs in a row. The CI job `pq-checks` runs it; on GitHub on 2026-12-11 (pull request 43) it ran the 11 cases and none failed.

### CI (2026-12-11): jobs for the ML-KEM checks
- `ci.yml`: job `pq-checks` (OpenSSL 3.5 built by `test/openssl35_build.py` from the source release with its SHA-256 checked; the interop test, the constant-time check under Valgrind and the ACVP vectors) and job `sbom` (the release's SBOM against `pyspdxtools`). Run on GitHub on 2026-12-11: both pass (9, 50 and 80 cases, and the SBOM check). **Not run:** the archive's SHA-256 against the OpenSSL release page; see [docs/testing.md](docs/testing.md).

### Tests (2026-12-12): tlsfuzzer's ML-KEM scripts
- `test/tlsfuzzer/server.c` takes `-DWITH_MLKEM768=1` (the hybrid group on); `test/tlsfuzzer/run.py` builds a second server with it, on `PORT+1`, and runs `test-tls13-mlkem.py --kems x25519mlkem768 -n 0` and `test-no-mlkem-in-old-tls.py -d -C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` of the pinned tlsfuzzer (`51aad6e`; they were already in it), 26 gate cases in all. They need `kyber-py==1.2.0` (installed into the venv; pinned by version, not by hash). Run on 2026-12-12 on Linux x86-64 (gcc, fresh work directory with new clones and a new venv): 26 of 26 pass, `mlkem` 777 of 777 and `no-mlkem-in-old-tls` 12 of 12; against the server without the hybrid group `mlkem` fails. Not run: the CI job `tlsfuzzer` with this change; the other two hybrid groups (the server has none).

### Changed (2026-12-12): macOS run every hour
- `macos.yml` builds the latest release every hour (cron `17 * * * *`, was every 6 hours at minute 23; a minute of its own, other than :00 and other than the 41 of nim-bearssl, so the projects do not ask for runners together) until one run passes, and only one scheduled release build runs at a time (`concurrency` group, `cancel-in-progress: false`). Decided by the owner on 2026-12-10; like nim-bearssl, with another minute.
- Run on 2026-12-12: the workflow parses (YAML). **Not run:** `macos.yml` on GitHub with this change (the first scheduled run is after the merge).

### Added (2026-12-14): Ed25519 signatures (the primitive only)
- `br_ed25519_i31_pubkey()`, `br_ed25519_i31_sign()` and `br_ed25519_i31_verify()` (`inc/bearssl_ec.h`, `src/ec/ed25519_i31.c`): pure Ed25519 of RFC 8032 on the `i31` big integer code, in constant time for the seed. Verification refuses a scalar `S >= L`, a key or `R` that is not the canonical encoding of a point, and `x = 0` with the sign bit set; it does not use the cofactor (`S*B = R + k*A`, like OpenSSL). About 1.1 ms to sign and 1.2 ms to verify on one x86-64 machine (gcc `-O2`, not an average). **Not used by X.509 or TLS yet:** certificates and the handshake still do not support Ed25519 (the next changes).
- Tests: `testcrypto ED25519` (the four vectors of RFC 8032 section 7.1, every bit of the signature and of the key flipped, `S + L`, keys with `y >= p`, off the curve, and `x = 0` with a sign); `test/ed25519_cross.py` (500 random inputs against OpenSSL through the python package `cryptography`: keys, signatures, and the answers on valid and altered signatures; JUnit XML); `test/ed25519_ct.c` and `test/ed25519_ct.py` (the seed marked undefined under Valgrind, gcc and clang-18 at `-O0` to `-Os`, with a control that must be reported; JUnit XML). CI: the last two run in the job `pq-checks`.
- Run on 2026-12-14 (Linux x86-64, gcc 13.3, clang 18, OpenSSL 3.0.13 inside `cryptography` 41.0.7, valgrind 3.22.0): `testcrypto ED25519` passes, also built with AddressSanitizer and UBSan; `ed25519_cross.py` 500 inputs, 0 differences; `ed25519_ct.py` 30 cases, 0 failed. `docs_check.py` 275 checks, `style_check.py` 16 checks. **Not run:** the two new CI steps on GitHub, other platforms (32-bit, big-endian), the Wycheproof vectors, a constant-time check of the `i31` functions at other optimisation levels (the library is built with `-Os`).

### Added (2026-12-14): Ed25519 keys in X.509 (part 2 of Ed25519)
- New key type `BR_KEYTYPE_ED25519` (4; not 3, because the key type is also tested as a set of bits against `BR_KEYTYPE_RSA` and `BR_KEYTYPE_EC`), and `br_ed25519_public_key` and `br_ed25519_private_key` (`inc/bearssl_ec.h`). The union of `br_x509_pkey` has a member `ed25519`; `br_skey_decoder_get_ed25519()` returns the 32-byte seed of an Ed25519 key in PKCS#8 (RFC 8410: the AlgorithmIdentifier has no parameters, the private key is an OCTET STRING in the OCTET STRING). `br_x509_decoder` and `br_x509_minimal` take an Ed25519 public key in an end-entity certificate (a trust anchor with an Ed25519 key counts for direct trust). The T0 files `asn1.t0`, `x509_decoder.t0`, `x509_minimal.t0` and `skey_decoder.t0` changed, and the C files made from them.
- **Not supported, refused cleanly:** a certificate signed by an Ed25519 issuer (a CA in the chain or a trust anchor) gives `BR_ERR_X509_UNSUPPORTED`; the signature follows the signed data, so the minimal engine would have to keep the data. An Ed25519 key in an intermediate CA is refused the same way. **TLS does not use Ed25519 yet:** a server or a client whose certificate has an Ed25519 key gets an error (TLS 1.2: `BR_ERR_BAD_SIGNATURE` on the server, `BR_ERR_WRONG_KEY_USAGE` on the client; TLS 1.3: `BR_ERR_INVALID_ALGORITHM`). As a second guard the signature check of the server in TLS 1.2 and of the client now test the key type before they use the EC part of the key.
- `brssl skey` prints an Ed25519 key (the seed with `-text`, `ED25519_SEED` with `-C`; it does not write one), `brssl verify -text` prints the Ed25519 key of a certificate, and a trust anchor with an Ed25519 key is refused with a clear message.
- Tests: `testcrypto ED25519_X509` (the key pair of a PKCS#8 file and of a certificate, five PKCS#8 objects of which four are refused, an Ed25519 leaf under an ECDSA CA: accepted, with a signature bit changed: refused, direct trust of an Ed25519 key, another key refused, an Ed25519 issuer as anchor and in the chain: `BR_ERR_X509_UNSUPPORTED`), and `ED25519_CLIENT_CERT` (a client certificate whose Ed25519 key looks like an EC key structure, with the curve 23, a pointer and a point length, in TLS 1.2 and TLS 1.3: the server stops with an error).
- Run on 2026-12-14 (Linux x86-64, gcc 13.3; the certificates and keys of the tests were made by OpenSSL 3.0.13): `testcrypto all` (with `ED25519_X509` and `ED25519_CLIENT_CERT`, and a check that a PKCS#8 EC and RSA key are still decoded), `testx509`, `docs_check.py` (276 checks), `style_check.py` (16 checks) pass. `docs_check.py` found a mistake of the first version of this change (the flag of the key decoder for Ed25519 was not set to 0 for EC and RSA keys, and `brssl` could not read an EC key in PKCS#8); the test with the key of the README now fails without the fix. `interop_server13.py` passes (46 cases; with `GOFLAGS=-buildvcs=false` in a git worktree). The tests `ED25519`, `ED25519_X509`, `ED25519_CLIENT_CERT` and `TLS13_ALERTS` and `brssl skey`/`verify` also pass with the whole library built with AddressSanitizer and UBSan. **Not run:** an Ed25519 certificate from a public CA; CI; other platforms.

### Docs (2026-12-12)
- [testing.md](docs/testing.md): the result of the 24 hour fuzz run of `66483aa` (the code of `0.6.1-tls13.4`, the first long run with the hybrid group and the ticket seeds): 73 487 339 client runs and 49 163 560 server runs, no artifact, no sanitizer or leak line. Read on 2026-12-12; the exit status of `run.sh` and the coverage of `src/pq/` were not looked at.

### Docs (2026-12-10)
- [testing.md](docs/testing.md): the result of the 24 hour fuzz run of `9e06e87` (the code of `0.6.1-tls13.2`): no artifact.
- [verifying-releases.md](docs/verifying-releases.md): the verification of `0.6.1-tls13.2`, `.3` and `.4`.

## 0.6.1-tls13.4 — 2026-12-09

Fix for the TLS 1.3 engine: a record that holds two handshake messages after the handshake (grpc-java sends two NewSessionTicket in one record) made it stop taking records for ever. **Upgrade if a TLS 1.3 client talks to such a server** (no error is shown: the connection only hangs). Nothing else in the library changed; the group X25519MLKEM768 is still off by default. **Not run before the release:** the items of 0.6.1-tls13.3 that are listed there as not run, and a KeyUpdate after a ticket in one record.

**Support:** `v0.6.1-tls13.3` and `v0.6.1-tls13.2` are supported until 2027-01-08, `v0.6.1-tls13.1` until 2027-01-07 and `v0.6.1-tls13.0` until 2026-12-22, for fixes of High and Critical problems only ([SECURITY.md](SECURITY.md)).

### Fixed (2026-12-09): the TLS 1.3 engine stopped when a record held two handshake messages
- After the handshake the engine took one handshake message for each wake-up. A server that sends two NewSessionTicket in one record (grpc-java, found by the nim-grpc project) left the second message in the input buffer; nothing woke the engine for bytes that were already there, and it accepted no more records for ever (state `SENDAPP` only, no error). `main13` now looks at the input first and reads on while a record has bytes left (client and server). A message split across records worked before and still does. A KeyUpdate still must be the last message of its record.
- New test `TLS13_MULTIMSG` (records made with the sending keys of the server engine). Run on 2026-12-09: it fails without the change (the second ticket is not read) and passes with it; the other `TLS13_*` tests pass; `brssl` against the grpc-java 1.85.1 `TestServiceServer` reads data after its tickets. **Not run:** a KeyUpdate after a ticket in one record, the fuzz targets with several messages in a record, the Go and OpenSSL interop matrix on this change.

### Changed (2026-12-09): macOS is no longer a condition of a release
- GitHub had no macOS runner for the job `portability (macos-arm64)` five times in two days (pull requests 27, 29, 30 and the release runs of both tags), and a release waited each time for a hand-made rerun. The job left `ci.yml` (which the release workflow runs) for the new workflow `macos.yml`: the same build and tests on pull requests and `master`, for information, and every 6 hours on the latest release until one run passes. A pass sets the commit status "macOS build" on the release's commit and that release is not built again; a failure that is not a missing runner opens an issue. Decided by the owner on 2026-12-09.
- Run on 2026-12-09: the workflows parse. **Not run:** `macos.yml` on GitHub (it runs on this pull request and then every 6 hours), the status and the issue it writes.

## 0.6.1-tls13.3 — 2026-12-09

Post-quantum key exchange: the TLS 1.3 hybrid group X25519MLKEM768 (ML-KEM-768 from mlkem-native v2.1.0 and X25519), **off by default**; a program turns it on with `br_ssl_engine_set_tls13_mlkem768()` ([docs/howto-post-quantum.md](docs/howto-post-quantum.md)). Without that call nothing changes and the ML-KEM code is not linked. The fuzzers know the group, and their build, broken by the copy of ML-KEM, is fixed. The step of CI that measures memory and speed must build and run. **Not run before the release:** a long fuzz run with the group (none has run yet; the 24 hour run of `9e06e87`, the code of 0.6.1-tls13.2 without the group, was not finished either); the NIST ACVP vectors; a check of constant time of the ML-KEM code; OpenSSL 3.5 as a peer. Interoperability with Go's `crypto/tls` (both roles) was run.

**Support:** `v0.6.1-tls13.2` is supported until 2027-01-08, `v0.6.1-tls13.1` until 2027-01-07 and `v0.6.1-tls13.0` until 2026-12-22, for fixes of High and Critical problems only ([SECURITY.md](SECURITY.md)).

### Changed (2026-12-09): CI
- The step "Memory and speed of this machine" of the job `portability` no longer has `continue-on-error`: `test/bench_resources.c` must build and run on every machine (the figures are still not compared with a limit).
- The SBOM of a release lists the copied mlkem-native (name, version, source archive and its SHA-256, license): syft does not find code that has no package manifest, so `.github/sbom_vendored.py` adds it before the SBOM is signed. `test/pq_check.py` checks the script on every pull request. Run on 2026-12-09 on the SBOM of 0.6.1-tls13.2: 20 packages, then 21, the same after a second run. **Not run:** a check of the result with an SPDX validator.
- New weekly workflow `vendored.yml` (`.github/vendored_check.py`, JUnit XML): Dependabot does not see the copy of mlkem-native (no manifest), so this asks for a newer release of its repository, the advisories it published, and OSV entries for the copied commit; a finding, or a check that did not run, fails the run and is written to an open issue. Run on 2026-12-09 on this machine (without a token): no finding (latest v2.1.0, 0 advisories, 0 OSV entries); with the version changed to 2.0.0 the newer release is found; with a repository that does not exist the two GitHub checks fail as "did not run". **Not run:** the workflow on GitHub (it runs after the merge), the writing of the issue.
- The documents said that the library has no third-party code (`README.md`, `SECURITY.md`, `docs/building.md`, `docs/security-policies.md`, `docs/assurance-case.md`, `docs/threat-model.md`); they now name the copy of mlkem-native and how it is watched.

### Tests (2026-12-08): the fuzzers know X25519MLKEM768
- `test/fuzz`: the hybrid group is turned on by a bit of the configuration byte (`0x04` client, `0x40` server), and the seed generator makes 6 seeds per target with it, a HelloRetryRequest for it included ([docs/testing.md](docs/testing.md)).
- `test/fuzz/build.sh` no longer compiles the files of `src/pq/mlkem-native/` one by one (they do not build alone): the fuzz build of `master` failed since the merge of the group. Run on 2026-12-08: seeds, fuzz build, both targets 3 minutes, no artifact. **Not run:** a long run.

### Added (2026-12-08): post-quantum key exchange X25519MLKEM768 (off by default)
- TLS 1.3 group X25519MLKEM768 (`0x11EC`, RFC 10024): ML-KEM-768 and X25519. New `br_ssl_engine_set_tls13_mlkem768()` turns it on with a work area of `BR_SSL_TLS13_MLKEM768_WORK_LEN` bytes (18976) per connection; without the call nothing changes and the ML-KEM code is not linked. A client sends two shares (the hybrid one and X25519, same X25519 key); a server prefers the group and asks for it with a HelloRetryRequest when a client lists it without a share. `br_ssl_engine_get_ecdhe_curve()` returns `0x11EC` after such a handshake. `brssl client` and `server` have `-mlkem`. See [docs/howto-post-quantum.md](docs/howto-post-quantum.md).
- ML-KEM-768 is mlkem-native v2.1.0 (portable C, `Apache-2.0 OR ISC OR MIT`), copied without change into `src/pq/mlkem-native/` (`src/pq/VERSION`); new header `bearssl_kem.h` (`br_mlkem768_*`). The structure `br_ssl_engine_context` is 40 bytes larger (new fields at its end); the handshake stack is 12416 bytes with the group (11904 without), measured with `test/bench_resources.c`.
- Tests: `testcrypto MLKEM768` and `TLS13_HYBRID`; `test/interop_mlkem.py` (Go's `crypto/tls` both roles, 8 cases); `test/pq_check.py` (the copy against its checksums; linking). Run on 2026-12-08 (Linux x86-64, gcc 13.3, clang 18, Go 1.24.2): all pass. **Not run:** the NIST ACVP vectors; constant time of the ML-KEM code (no valgrind; mlkem-native's portable C has no proof of constant time); 32-bit, ARM, Windows; OpenSSL 3.5; a long fuzz run with the group; tlsfuzzer's ML-KEM scripts.

## 0.6.1-tls13.2 — 2026-12-08

The rest of RFC 9846, TLS 1.3 alerts in both roles, a client or a server that allows only TLS 1.3, exact function types and aligned access (clang, WebAssembly), 3DES out of the default profiles, and every check of UndefinedBehaviorSanitizer in CI. **Changed behaviour:** the profile functions no longer offer 3DES ([docs/upgrading.md](docs/upgrading.md)). **Fuzzing:** the last 24 hour run is of `a100900` (no finding, [docs/testing.md](docs/testing.md)); a 24 hour run of the released code was not finished when the release was made.

**Support:** `v0.6.1-tls13.1` is supported until 2027-01-07 and `v0.6.1-tls13.0` until 2026-12-22, for fixes of High and Critical problems only ([SECURITY.md](SECURITY.md)).

### Fixed (2026-12-08): a client or a server that allows only TLS 1.3
- A client with `br_ssl_engine_set_versions(eng, BR_TLS13, BR_TLS13)` could not connect to any server, the fork's own included: it refused the ServerHello, whose legacy version field says 0x0303 for TLS 1.3 too (`BR_ERR_UNSUPPORTED_VERSION`), and it sent its ClientHello in a record that said 0x0304, which RFC 9846 (section 5.1) does not allow. The client now checks its minimum once the supported_versions extension tells which version was chosen (a TLS 1.2 answer gets a `protocol_version` alert), and its first record says at most 0x0303. Reported by the nim-bearssl tests.
- A server that allows only TLS 1.3 sent its `protocol_version` alert to a TLS 1.2 client in a record with the version 0x0000, which the client could not read (it ended with `BR_ERR_UNSUPPORTED_VERSION` instead of the alert). The record now has the version that the server would have chosen.
- `docs/howto-enable-tls13.md` said the setting worked; it now says which error each side gets.
- New test `testcrypto TLS13_VERSIONS`: seven pairs of version ranges, and the record version of the ClientHello. Each of the three changes taken out makes it fail (tried).
- Run on 2026-12-08 (Linux x86-64, gcc 13.3, clang 18): `brssl` client and server in six pairs of version ranges; `brssl -vmin tls13` against OpenSSL 3.0.13 `s_server -tls1_3` (TLS 1.3) and `-tls1_2` (`protocol_version` alert), and OpenSSL `s_client -tls1_3`/`-tls1_2` against a `brssl` server with only TLS 1.3 (TLS 1.3; alert 70). The build with `-W -Wall -Werror` (gcc, clang), `testcrypto all`, `testx509`, `interop_server13.sh` (46 cases), `interop_openssl13.sh`, the same under the sanitizers (gcc; clang with `-fsanitize=function`; `cfi-icall`), `make T0`, `docs_check.py`, `style_check.sh` and `tlsfuzzer/run.sh`: all passed. **Not run:** GnuTLS and Go with a client or server that has only TLS 1.3; a long fuzz run.

### Tests (2026-12-07): every check of UndefinedBehaviorSanitizer is on
- The CI job `sanitizers` no longer turns off the alignment check (gcc), and builds and runs the unit tests a second time with clang and `-fsanitize=function` (a call through a pointer to another function type). The fuzz build (`test/fuzz/build.sh`) no longer turns off the alignment and function-type checks. Both were off because of the faults mended in the change before.
- `test/fuzz/run.sh` fails when a seed directory is empty; it started the fuzzers from nothing and passed (seen when the seed generator could not link).
- **Run on 2026-12-07** (Linux x86-64, gcc 13.3, clang 18, `vm.mmap_rnd_bits` checked first): the two builds and the unit tests of the job as written: exit 0, no report; the seeds, the fuzz build and both targets for 3 minutes with 4 workers each: no artifact, no sanitizer line in the logs. **Not run:** a long fuzz run with these checks.

### Changed (2026-12-07): 3DES is out of the default profiles
- `br_ssl_client_init_full()`, `br_ssl_server_init_full_rsa()` and `br_ssl_server_init_full_ec()` no longer list the `*_WITH_3DES_EDE_CBC_SHA` suites and no longer install the DES code (64-bit blocks, Sweet32, CVE-2016-2183; upstream's full profiles have them, at the end of the list). A peer that offers nothing else is refused with a `handshake_failure` alert. A program that needs 3DES adds the suites with `br_ssl_engine_set_suites()` and calls `br_ssl_engine_set_default_des_cbc()` after the profile function ([docs/upgrading.md](docs/upgrading.md)). The DES code stays in the library.
- `brssl client`, `server` and `twrch` use the 3DES suites only when `-cs` names them.
- A test (`testcrypto TLS13_ALERTS`) checks that the three profiles have no 3DES suite and no DES code; it fails when the DES code is put back in the client profile (tried).
- Run on 2026-12-07: `brssl` client and server with `-cs RSA_WITH_3DES_EDE_CBC_SHA` on both sides connect with that suite; a default client against a server that names only 3DES gets `handshake_failure` (alert 40), and so does a 3DES-only client against a default server; default against default chooses `ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`. The build with `-W -Wall -Werror` (gcc, clang), `testcrypto all`, `testx509`, `interop_server13.sh` (46 cases), `interop_openssl13.sh`, the same under the sanitizers (gcc; clang with `-fsanitize=function`; `cfi-icall`), `make T0`, `docs_check.py`, `style_check.sh` and `tlsfuzzer/run.sh`: all passed (Linux x86-64, gcc 13.3, clang 18). **Not run:** other peers that might still need 3DES.

### Fixed (2026-12-07): two kinds of undefined behaviour that clang and WebAssembly report
- Calls through the vtables (`br_*_vtable`: hashes, AEAD, block ciphers, PRNG, TLS 1.3 record layers, ...) went through a pointer cast to a function type that is not the type of the function: undefined behaviour, reported by `clang -fsanitize=function` and `-fsanitize=cfi-icall`, and a trap on WebAssembly. Every such slot now holds a `static` wrapper with the exact type (`name_wrapper`) that calls the function. `tools/names.c` and the fake PRNG of `test/test_crypto.c` had the same fault and are mended the same way.
- Reads and writes of 16, 32 and 64 bit values through a pointer to `br_union_uNN` (`inner.h` and the codec functions) were misaligned accesses where the buffer is not aligned: now `memcpy` of a local variable.
- No change of behaviour or of any structure; the code of the T0 files is unchanged. These are the same two changes that nim-bearssl applies as a patch to the sources. Made once by a script and committed as plain source.
- **Run on 2026-12-07** (Linux x86-64, gcc 13.3 and clang 18, `vm.mmap_rnd_bits` checked first): 27 checks, all passed: the build with `-W -Wall -Werror -Os` with both compilers; `testcrypto all` and `testx509` (also under AddressSanitizer with leak detection and UndefinedBehaviorSanitizer **with the alignment check on**, gcc and clang, and clang also with `-fsanitize=function`; with `-flto -fsanitize=cfi-icall`): 0 reports; `interop_server13.sh` (46 cases) and `interop_openssl13.sh` with `brssl` of the gcc build and of each sanitizer build: 0 reports; `make T0`: no change in `src`; `docs_check.py`; `style_check.sh`; `tlsfuzzer/run.sh`. The same checks on `master` `8d25a76` under clang: 272 reports of a call through a wrong type and 22 of a misaligned access in `testcrypto all` and `testx509`, and a failure of the cfi check.
- **Run by CI on this pull request (2026-12-07):** the build with `-W -Wall -Werror -Os`, `testcrypto all` and `testx509` on aarch64, macOS arm64, x86 32 bit (`gcc -m32`) and s390x big-endian (under qemu), all passed; the checks `build`, `sanitizers`, `t0`, `interop`, `tlsfuzzer`, `coverage`, `dco` and `dependency-review` passed. The CodeQL check failed on four alerts of `cpp/weak-cryptographic-algorithm` (DES) in the four `des_*_cbc*.c` files that this change touches; the same alerts are open on `master`, so they are not new, and CodeQL is not a required check.
- **Not run:** WebAssembly (the target that traps), Windows; a long fuzz run of this code; a measurement of the speed and size (a wrapper is one more call, which the compiler may inline); a byte-for-byte comparison of outputs beyond the known-answer tests of `testcrypto` and the interop runs. The CI job `sanitizers` still has `-fno-sanitize=alignment`; the run above shows that gcc has no report without it, but the workflow is not changed here.

### Changed (2026-12-05): the rest of the requirements of RFC 9846 ([docs/rfc9846.md](docs/rfc9846.md))
- TLS 1.3: an extension of the RFC in a message where it does not belong is `illegal_parameter` in every message, one that was not asked for `unsupported_extension`. Extensions in the entries of a Certificate message were skipped before; they are now refused (neither role asks for any). A NewSessionTicket or CertificateRequest with a known extension that does not belong there is refused.
- `signature_algorithms_cert` is sent and read in both roles; new `br_ssl_engine_get_tls13_peer_cert_sig_algs()`. The ClientHello and the CertificateRequest are longer.
- At most 2^48-1 KeyUpdate messages are sent in a connection.
- An empty record of application data inside a handshake is refused (`unexpected_message`); it was dropped.
- Needs a rebuild of dependent code: `br_ssl_engine_context` has new fields.

### Tests (2026-12-05)
- Leak detection is on in the sanitizer job of CI and in the fuzz runs (both had `detect_leaks=0`).
- `test/fuzz/run.sh` failed to notice a fuzzer that did not start (it reported no artifact and exit 0, for example with an absolute work directory). It now fails unless every job ran to its end. Earlier recorded runs state their run counts and are not affected.
- The fuzz targets have TLS 1.2 seeds and a configuration for a TLS 1.2 engine.
- Clocks that are set back or wrap around (resumption); tlsfuzzer `zero-length-data` is in the gate.

### Fixed (2026-11-28, found with tlsfuzzer: [docs/conformance.md](docs/conformance.md))
- TLS 1.3: a ChangeCipherSpec after the peer's handshake, or a protected one, is refused (`unexpected_message`); it was ignored.
- TLS 1.3: the version of an unprotected record is ignored. A peer that sent ChangeCipherSpec right after its ClientHello, with the version of that record, was refused with `protocol_version`.
- A server answers an empty list of signature algorithms with `decode_error`.
- `br_ssl_engine_hs_reset()` clears the TLS 1.3 role mark of the connection before.

### Changed (2026-11-28): TLS 1.0 and 1.1 are off by default
- `br_ssl_client_init_full()`, `br_ssl_server_init_full_rsa()` and `br_ssl_server_init_full_ec()` set a minimum of TLS 1.2 (before, TLS 1.0, as upstream; RFC 8996 deprecates 1.0 and 1.1). A program that needs an older peer calls `br_ssl_engine_set_versions()` ([docs/upgrading.md](docs/upgrading.md)).
- `brssl client`, `server` and `twrch` have `-vmin TLS-1.2` as the default; scripts that talk to older peers add `-vmin TLS-1.0`, also when they give only `-vmax`.

### Changed (2026-11-28): requirements of RFC 9846 and RFC 8446 that were not met ([docs/rfc9846.md](docs/rfc9846.md))
- TLS 1.3: an alert of level warning ends the connection like a fatal one; `user_canceled` is ignored at either level. A peer that sends warnings it expects to be ignored is now cut off.
- Both roles refuse a message after a Finished in the same record, and the client one after a ServerHello (`unexpected_message`); the first was accepted before.
- A server refuses a TLS 1.3 ClientHello with a `legacy_version` other than 0x0303, or without `supported_groups`, `signature_algorithms`, `key_share` or `psk_key_exchange_modes` where they are required; some of these were accepted before. Compression is `illegal_parameter`.
- A client refuses an extension of TLS 1.2 in a TLS 1.3 ServerHello, which it accepted before.

### Changed (2026-11-27): TLS 1.3 errors are told to the peer
- In both roles a TLS 1.3 connection that fails because of what the peer sent now sends a fatal alert (before, most failures closed the transport in silence). The error is set while the state is still `BR_SSL_SENDREC`; the engine is closed once the alert has been taken ([docs/reference-api.md](docs/reference-api.md), "Alerts on errors"). A program that treats a set error as "closed" keeps working and sends no alert. TLS 1.2 and older are not changed. The context has four more bytes of state: rebuild dependent code.
- A server and a client now refuse (`unexpected_message`) application data in the middle of a message sent after the handshake, and data after a KeyUpdate in the same record (RFC 8446 section 5.1); both were accepted before.

### Fixed (2026-11-22, the reassessment of that day: [docs/conformance.md](docs/conformance.md))
- A server refuses a ticket at exactly 7 days, like a client; `br_ssl_engine_set_tls13_clock_required()` skips tickets when there is no clock; `test/resume_client.c` sets the clock.
- The SHA-256 of the client's certificate is kept with a TLS 1.3 session (`br_ssl_engine_tls13_client_cert_hash()`), so a program that needs the identity of the client has it after a resumption.
- `br_ssl_session_cache_lru_forget()` overwrites the secret of the entry; new `br_ssl_session_cache_lru_wipe()`.
- One exit that wipes the shared secret on every path of the handshake-key function.
- The interop script keeps the logs of a failed case and waits for a port to listen.
- Tests: the seed generator of the fuzz targets works again (broken since `0.6.1-tls13.1`: it read secrets that the engine had wiped), and CI runs it on each pull request.

### Changed (needs a rebuild of dependent code)
- `br_ssl_session_parameters` has `cert_hash`; `br_ssl_engine_context` has the clock flag, the hash of the client certificate and a SHA-256 context; the entries of `br_ssl_session_cache_lru` are 144 bytes (112 before): size the cache again.

## 0.6.1-tls13.1 — 2026-11-22

Security and conformance fixes found with tlsfuzzer, with other TLS implementations as peers, in their closed issues and in the review of 2026-11-21 (all in [docs/conformance.md](docs/conformance.md)). **Upgrade from `0.6.1-tls13.0`**: that release accepts an X25519 key share of small order (an all-zero shared secret, RFC 8446 section 7.4.2), resumes a session under another client-authentication policy, and has no limit of records for one key. No CVE was assigned: there was no report from outside the project. This release needs a **rebuild of everything that includes the headers** (the structures grew, the cache entries are 112 bytes). Still not independently audited. The 24 hour fuzz run of this code (192.168.100.4, 8 workers per target, started 2026-11-21 16:03) was **not finished** when this release was made; the 24 hour runs of the earlier code and a 10 minute run of this code found nothing ([docs/testing.md](docs/testing.md)). The tag of this release is the first one that is signed. *Correction of 2026-11-26: those two runs were of commit `0fa53ee`, which does not have the last change of this release (`8af7ae2`, wiping of secrets), and the seed generator of the fuzz targets does not work in this release.*

### Fixed (2026-11-22, the rest of the review of 2026-11-21: [docs/conformance.md](docs/conformance.md))
- The TLS 1.3 secrets are wiped: the handshake secrets, the master secret, the PSK and the key exchange values when the handshake is over, all secrets and the record keys when the engine fails or is closed.

### Added (tests)
- `TLS13_WIPE`, `TLS13_TAMPER` (a production build refuses a changed record, a wrong Finished, a signature that does not verify); coverage of the TLS 1.3 C files with floors in CI; `test/bench_resources.c` (memory and speed; printed by the CI job `portability`).

### Fixed (2026-11-21, found with tlsfuzzer and the issue trackers of other TLS projects: [docs/conformance.md](docs/conformance.md))
- The server accepted an X25519 key share of small order (all-zero shared secret) and, late, a key share with an invalid point or a wrong length. It now computes and checks the shared secret before its ServerHello and answers `illegal_parameter`; the client checks the zero X25519 secret too.
- After a HelloRetryRequest the server sent its compatibility ChangeCipherSpec after the ServerHello; it follows the HelloRetryRequest now (RFC 8446 appendix D.4).
- A bad or too long Finished, or a wrong message type in the client's flight, is answered with `decrypt_error`, `decode_error` or `unexpected_message`. A TLS 1.3 Handshake or Alert record with no content is an error (`BR_ERR_UNEXPECTED`) and no longer skipped.

- A security review of 2026-11-21 ([docs/conformance.md](docs/conformance.md), "Fixed because of the review"): a TLS 1.3 session is bound to the server's policy identifier and to client authentication; tickets expire with a clock; the engine changes its sending key before the AEAD limit; the inner plaintext of a record is at most 2^14 + 1 bytes; ECDSA P-521 and RSA-PSS with SHA-512 are verified; the secrets of the TLS 1.3 code are wiped in a way the optimiser cannot remove; the padding is removed in constant time; `br_tls13_expand_label_checked()`.

### Changed (needs a rebuild of dependent code)
- `br_ssl_engine_context` grew (6024 bytes now; `tls13_ecdh_done`, the clock, the counters for the key limit, `tls13_cauth`, `tls13_obf_age`); `br_ssl_server_context` has `tls13_policy_id`; `br_ssl_session_parameters` has `ticket_issued`, `issued_valid`, `policy_id`, `cert_authed`.
- The entries of `br_ssl_session_cache_lru` are 112 bytes (100 before): size the cache again.
- New API: `br_ssl_engine_set_tls13_time()`, `br_ssl_engine_set_tls13_key_update_interval()`, `br_ssl_server_set_tls13_policy_id()`, `br_tls13_expand_label_checked()`; new status `BR_ERR_KEY_LIMIT`; `brssl` has `-ku`.
- A server that asks for client certificates no longer resumes a session of a client that did not use one.

### Added (tests)
- `test/tlsfuzzer/run.sh` and the CI job `tlsfuzzer`: scripts of tlsfuzzer against the TLS 1.3 server; the CI job `portability` (aarch64, macOS arm64, x86 32 bit, s390x big-endian in an emulator).

### Changed (tests)
- The X.509 test vectors in `test/x509` are text (a PEM-like block with Base64) instead of binary DER; `test/test_x509.c` decodes them and the test output is identical. No binary file is tracked any more; `test/style_check.sh` fails if one is.

### Added (project)
- `test/coverage.sh` and the CI job `coverage` (line coverage of `src/`, floor 80 %); `test/style_check.sh`; `docs/roadmap.md`, `docs/assurance-case.md`, `docs/upgrading.md`.
- Release tags are signed from the next release on ([docs/verifying-releases.md](docs/verifying-releases.md)).

## 0.6.1-tls13.0 — 2026-11-20

The first release of the fork. Not independently audited ([docs/explanation-security-status.md](docs/explanation-security-status.md)); no known vulnerability was fixed in it (nothing was released before it). The 24 hour fuzz runs of the TLS 1.3 handshake were not finished when it was made; the trial runs so far found nothing ([docs/testing.md](docs/testing.md)).

### Added
- TLS 1.3 client and server (RFC 8446): suites `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`; X25519 and P-256/384/521; ECDSA and RSA-PSS; HelloRetryRequest and cookies; ALPN, SNI, `record_size_limit`; mutual TLS; KeyUpdate received; downgrade protection. (2026-11-17 to 11-19)
- Resumption with session tickets (`psk_dhe_ke`), tickets are entries of the server's session cache. (2026-11-20)
- `BR_TLS13` and `BR_TLS13_*` suite constants; `br_ssl_engine_set_rsapssvrfy()`; `br_ssl_engine_tls13_resumed()`, `br_ssl_engine_tls13_ticket_count()`; `choose13` and `do_sign13` in the policy and client certificate classes; `inc/bearssl_tls13.h`.
- `brssl` knows `tls13` and the three TLS 1.3 suites.
- Fuzz targets and seeds (`test/fuzz`), handshake benchmark (`test/bench_handshake.c`), interop scripts (`test/interop_*.sh`), Nim patches (`contrib/nim`).
- Documentation (`README.md`, `docs/`).
- Project files, CI and release workflows (`CONTRIBUTING.md`, `SECURITY.md`, `GOVERNANCE.md`, `.github/`, `vex/`); `test/docs_check.sh` and `test/fuzz/mkseeds.sh`.

### Changed (needs a rebuild of dependent code)
- `br_ssl_engine_context` is 1584 bytes larger; `rp_stack` has 48 entries.
- `br_ssl_session_parameters` has four new fields (a ticket of up to 512 bytes).
- `br_ssl_server_policy_class` and `br_ssl_client_certificate_class` have two new methods at the end; the single-RSA client certificate handler now also keeps an RSA-PSS signer.
- `br_ssl_engine_set_default_rsavrfy()` also installs the RSA-PSS verifier.

### Removed
- `T0Comp.exe`, `srv.pid` and the binary fuzz seeds are no longer in the repository (`make T0` builds the compiler; `test/fuzz/mkseeds.sh` makes the seeds).

### Fixed
- A second ClientHello after a HelloRetryRequest that carried `renegotiation_info` was read as a renegotiation (found by the fuzz seed generator; only in the new code).

### Not changed
- TLS 1.0 to 1.2 behaviour and speed.
