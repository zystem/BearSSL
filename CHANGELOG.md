# Changelog

Changes against upstream BearSSL `7bea48e`. Dates 2026. Versions are `X.Y.Z` from 0.7.0 on, and were `X.Y.Z-tls13.N` before ([docs/releasing.md](docs/releasing.md)).

## Unreleased

### Changed (2026-12-29): the sums file of a release has the version in its name

- `release.yml` pins zystem/ci `v0.1.4` (`3a8d3bd`, was `v0.1.3`) and passes `sums-name: SHA256SUMS-${{ github.ref_name }}`: the next release has `SHA256SUMS-vX.Y.Z` and `SHA256SUMS-vX.Y.Z.sigstore.json` ([docs/verifying-releases.md](docs/verifying-releases.md)). `v0.7.0` keeps `SHA256SUMS` and is not changed. With the VEX name below every asset this repository names carries the release (OpenSSF baseline `OSPS-BR-02.02`). **Not run:** a real release with the custom name (zystem/ci ran unit tests of the name only; the next tag is the first run); `actionlint`.

### Changed (2026-12-28): the VEX document of a release has the version in its name

- `release.yml` publishes `bearssl-tls13-X.Y.Z.openvex.json` (it was `bearssl-tls13.openvex.json`), so that every asset that this repository names carries the release (OpenSSF baseline `OSPS-BR-02.02`). `SHA256SUMS` and its bundle are covered by the entry above. **Not run:** `release.yml` with the new name (the next tag is its first run; `v0.7.0` keeps the old names and is not changed); `actionlint`.

## 0.7.0 — 2026-12-28

**Versions are no longer tied to upstream.** Upstream BearSSL has no release after 0.6 (its last commit this fork has is `7bea48e` of 2026-04-06), and its maintainer did not answer the report of the ECDSA timing fault below: it was emailed to the address on bearssl.org on 2026-11-28 and again on 2026-12-03, with the date of publication, and there was no reply by 2026-12-28 (a message through another channel was prepared; it is not known here whether it was sent). The fork's maintainer therefore judges upstream no longer able to take fixes, and this fork has its own numbers: plain `X.Y.Z`, the next one is `0.7.0`. The code is still upstream commit `7bea48e` plus this fork's changes, and upstream fixes are still merged by hand if any come. `0.6.1-tls13.5` was the name of this release while it was prepared; it was never tagged, and no tag or file has that name. The tags `v0.6.1-tls13.0` to `v0.6.1-tls13.4` stay as they are.

Three security fixes in code that comes from upstream BearSSL, and changes to CI and tests. **Upgrade** if a program signs with ECDSA (TLS 1.2 or 1.3), if a TLS 1.2 server uses ALPN and resumes sessions, or if the library is built with clang (the release is a source archive: the compiler is yours). The three fixes are described below; each says what was run and what was not. No attack was tried on any of them. **Not run before the release:** the cost of the clang barrier (4 to 5 % RSA, 8 % elliptic curves was measured on 2026-12-19 and not repeated), the ASan and UBSan builds of the three fixes, the ALPN case in TLS 1.3, and `release.yml` itself with `release-program.yml` (this is its first run on a real tag, see [docs/verifying-releases.md](docs/verifying-releases.md)).

**Support:** `v0.6.1-tls13.4` is supported until 2027-01-27, `v0.6.1-tls13.3` and `v0.6.1-tls13.2` until 2027-01-08, `v0.6.1-tls13.1` until 2027-01-07, for fixes of High and Critical problems only ([SECURITY.md](SECURITY.md)). The earlier releases (`v0.6.1-tls13.0` ended on 2026-12-22) are not supported.

### Security (fixed 2026-11-28, published 2026-12-28; found while nim-grpc was written)
- Advisory [GHSA-r4r2-qhvq-86jv](https://github.com/zystem/BearSSL/security/advisories/GHSA-r4r2-qhvq-86jv) (published 2026-12-28, CWE-208, severity Low, an estimate of the maintainer without a CVSS vector). A CVE was requested through GitHub on 2026-12-28; none was assigned yet when this was written.
- ECDSA signing: the number of loop turns in `br_ecdsa_i15_bits2int()` and `br_ecdsa_i31_bits2int()` depended on the secret nonce (one turn less when its top bits are zero: 8 bits for P-256 with i31). This is code of upstream BearSSL and concerns every ECDSA signature made with it, in TLS 1.2 and 1.3, by a server or by a client with a certificate; RSA keys are not concerned. A leak of this kind can, in principle, give away the private key to someone who times many signatures. No attack was tried, and the difference measured is a few cycles.
- The check is `python3 -I test/ct_bits2int_check.py` (MemorySanitizer, clang 18, `-O1`, `-O2`, `-Os`; JUnit XML; CI job `ct-check`): it fails on the code before the change and passes after it. The value barrier of `src/inner.h` (the clang fix below) is left out for this build (`BR_NO_CTBARRIER`), because MemorySanitizer reports a secret input of an asm statement; so the check sees the plain code of the two functions.

### Security (published 2026-12-28): ALPN on a resumed TLS 1.2 session

- Advisory [GHSA-2m8f-rhfq-4wqj](https://github.com/zystem/BearSSL/security/advisories/GHSA-2m8f-rhfq-4wqj) (published 2026-12-28, CWE-129, severity Moderate, an estimate of the maintainer without a CVSS vector). A CVE was requested through GitHub on 2026-12-28; none was assigned yet when this was written.
- A TLS 1.2 server with a list of protocol names (ALPN), resuming a session for a client whose list had no name of the server's list: the result of the ALPN match (0xFFFF, "no common name") was not checked on a resumption, as it is in a full handshake, and 0xFFFF was taken as the index of a name. The session was not refused with the alert 120 when `BR_OPT_FAIL_ON_ALPN_MISMATCH` was set, and without the flag the server did not report "no protocol". This is code of upstream BearSSL. The new test `ALPN_RESUME` of `test/test_crypto.c` ends with a segmentation fault (exit code 139) on the code before the change.
- Fix: `check-ALPN` in `src/ssl/ssl_hs_server.t0` is called for a resumed session as well; `src/ssl/ssl_hs_server.c` is regenerated by `make T0`. Run on 2026-12-28 (Linux x86-64, gcc): `ALPN_RESUME` passes; `testcrypto all` and `testx509` exit 0. **Not run:** the CI `t0` job's comparison (the file was regenerated here by `make T0` with mono), TLS 1.3, under the sanitizers, with an application that sets the flag. No attack was tried; the effect of the stray index beyond the crash was not studied.

### Security (found 2026-12-19, published 2026-12-28): clang turned masks into branches on secrets

- Advisory [GHSA-qqgm-pwjm-9g82](https://github.com/zystem/BearSSL/security/advisories/GHSA-qqgm-pwjm-9g82) (published 2026-12-28, CWE-208, severity Low, an estimate of the maintainer without a CVSS vector). A CVE was requested through GitHub on 2026-12-28; none was assigned yet when this was written.
- clang at `-O1` and above compiled `mask & value`, where the mask comes from a comparison, into a conditional jump and load. Proven in the disassembly for the window lookup of `br_i31_modpow_opt` (`src/int/i31_modpow2.c`, RSA private operations, a branch and a load that depend on the secret exponent window); Valgrind also flags the same idiom in the `i15` and `i62` variants, `lookup_Gwin` (`ec_p256_m15`, `m31`), `check_scalar` (`m62`, `m64`) and `divrem16`: for these the disassembly was not read one by one. This is code of upstream BearSSL; gcc was not seen to do it. A program built with clang is concerned (the release of this fork is a source archive, so the compiler is the user's). No attack was tried.
- Fix: the comparison functions of `src/inner.h` (`EQ`, `NEQ`, `GT`, `EQ0`, `GT0`, `GE0`, `LT0`, `LE0`) and the mask of `MUX` return their result through an empty asm barrier (`CTBARRIER`), and `br_ccopy` puts the barrier on `x ^ y` so that the loop is not vectorised into a blend that Valgrind cannot read. The job `ct-check` runs clang 18 again (it was gcc only).
- Cost (measured 2026-12-19, clang -O3, one machine, not repeated): RSA private operations about 4 to 5 % slower, elliptic curves about 8 %.

### Changed (2026-12-27): the weekly fuzz run is on CiNim; zystem/ci v0.1.3

- `fuzz.yml` lost its `schedule:` (`17 3 * * 0`); it runs by hand only (`workflow_dispatch`). The weekly run is the CiNim trigger `fuzz-bearssl-weekly` (3600 s, a stored corpus). Condition met first: its first weekly run passed (numbers in `docs/testing.md`, told by the CiNim session). The Buildbot shared project's weekly run for BearSSL was removed by the Buildbot session on 2026-12-24; the old project `bearssl` (8 hours) is not touched here.
- The four callers of zystem/ci (`dco.yml`, `fuzz_pr.yml`, `release.yml`, `scorecard.yml`) pin v0.1.3 (`65abc5d0d9ff159c28c8cafa42d6d30c6a44d706`, the tag object of `v0.1.3` resolves to it). The new inputs are off by default; the new workflows (`nph`, `nim-analyzer`, `packages`) are not used. **Not run:** the four workflows with v0.1.3 on GitHub (the checks of this pull request are the first run); `release.yml` needs a real tag.

### Changed (2026-12-24): `fuzz / tools/fuzz.py` is a required check

- Added to the required checks of the ruleset of `master` (now nine; the list is in the ruleset, not in this repository) after its first green run on GitHub (PR 79, which also had the fix of the `--junit` folder). `fuzz_pr.yml` lost its `paths-ignore` (`docs/**`, `*.md`): a required check that never starts blocks a pull request that touches only documents. Cost: a run of about 5 minutes on such a pull request.
- **Not run:** a documents-only pull request with the new rule (the first one will show it).

### Changed (2026-12-22): the short fuzz run and the release call the shared workflows of zystem/ci v0.1.2

- `dco.yml` and `scorecard.yml` now pin zystem/ci v0.1.2 (`39804df978e2027b9e4b13363166f47f346b7f17`). The artifact of the scorecard run is `scorecard-results` (nothing here reads the old name).
- New `.github/workflows/fuzz_pr.yml` (job `fuzz`; the check is `fuzz / tools/fuzz.py`) calls `fuzz-pr-libfuzzer.yml` with 300 seconds and `cache: false`: it runs `tools/fuzz.py`, as the long run on Buildbot does. Removed: `cflite_pr.yml`, `.clusterfuzzlite/`, `test/fuzz/cflite_build.py` (ClusterFuzzLite cannot call `tools/fuzz.py`). The old check was never in the required checks; the new one is not either (to be proposed once it has passed).
- `release.yml`: the job `build` makes the archive and copies the VEX document to the artifact `dist`; the job `release` calls `release-program.yml` with `sbom-post: .github/sbom_vendored.py` (the copied mlkem-native stays in the SBOM) and `notes: generate`. New assets: `<file>.intoto.jsonl`, `SHA256SUMS`, `SHA256SUMS.sigstore.json`; the old `.sha256` and per-file `.sigstore.json` are gone. See `docs/verifying-releases.md`.
- Found by the first run of `fuzz_pr.yml` on GitHub (2026-12-22): `tools/fuzz.py` did not create the folder of `--junit`, so after 300 s of fuzzing (client 426974 and server 589320 execs, no crash) it stopped with `FileNotFoundError` and the check failed for lack of a result file. Fixed: the folder is made; the new case `case_junit_folder` of `test/fuzz_entry_test.py` fails without the fix (checked) and passes with it. The `vm.mmap_rnd_bits` file is readable by root only, so on a runner the script says "could not be read, not checked"; the workflow sets the value to 28 with `sudo sysctl` before it.
- **Not run:** `fuzz_pr.yml` with the fix and `release.yml` on GitHub (the second needs a real tag); `actionlint`. Run: `check_pins.py` of zystem/ci on the workflows (28 `uses:`, 0 not pinned); `tools/fuzz.py --seconds 40 --cache` on x86-64 (two targets, 21 s each, 0 failures).

### Changed (2026-12-21): `scorecard.yml` and `dco.yml` call the shared workflows of zystem/ci

- `.github/workflows/scorecard.yml` and `dco.yml` keep their triggers, the minute of the schedule and the permissions, and call `zystem/ci/.github/workflows/scorecard.yml` and `dco.yml` at commit `cb5dca8982178801a4f1a679f706a5150badbf60` (v0.1.1); Dependabot (`github-actions`) updates the hash. The required check `dco` is now named `dco / Signed-off-by` (the job of the caller and the job of the called workflow): the ruleset of `master` has to name it.
- The short fuzz run and the release were moved on 2026-12-22 (next entry), when v0.1.2 added `vm.mmap_rnd_bits` and `sbom-post`.
- Run on 2026-12-21: `check_pins.py` of zystem/ci on the workflows (30 `uses:`, 0 not pinned). **Not run:** on GitHub.

### Tests (2026-12-21): refusals of a saved session and of bad arguments (branch coverage)

- `test_TLS13_SESSION_PARAMS`: a client whose saved session is not good (no ticket, a ticket too long, a suite outside 0x1301 to 0x1303, another version, no issue time, a lifetime over 7 days or 0, an issue time in the future, a client limited to TLS 1.2) offers none, and the handshake is a full one with no error on both sides; a server whose cache hands back a changed copy (another version, a suite below or above the TLS 1.3 range, another policy, no issue time, older than 7 days) does not resume; an unchanged cache does (control). `test_TLS13_ARGS`: a record whose inner plaintext is all zero (AES-GCM and ChaCha20) is refused with no content type; the free area of a ChaCha20 record; ten bad arguments of `br_tls13_expand_label_checked` and the zeroed output of `br_tls13_expand_label`; `br_ssl_engine_set_tls13_mlkem768` with no area and a short one.
- Run on 2026-12-21 (Linux x86-64, gcc 13.3), `test/coverage.py` with the Go peer: branches of `src/` 81.0 % to 81.4 % (4313 to 4333 of 5325), branches of the TLS 1.3 files 71.1 % to 75.6 %, lines 95.7 % to 95.8 %. Without the vendored `src/pq/mlkem-native` 81.6 % (5035 branches). A mutation (the upper bound of the suite check of the server raised by one) makes the new test fail. The build with `-W -Wall -Werror -Os -fPIC` with clang and the two new tests with it: passed; `docs_check.py` 280 of 280, `style_check.py` 16 of 16, `license_check.py` 8 of 8. **Not run:** on a GitHub runner; under the sanitizers.
- Correction to a figure told on 2026-12-20: a local run without the Go peer (the build of the Go programs failed, `error obtaining VCS status` in a worktree; `GOFLAGS=-buildvcs=false` cures it) gave 79.45 % of the branches without the vendored code. That was a run with fewer peers, not the state of `master`: the CI figure of 81.0 % stands, and the floor of 80 % was met before these tests.

### Documents (2026-12-20): a copyright line and a licence statement in every source file

- 38 files of this fork (tests, `tools/fuzz.py`, `samples/tls13.h`, the Go test programs) got `SPDX-License-Identifier: MIT` and `Copyright (c) 2026 BearSSL TLS 1.3 fork contributors`. The T0 compiler writes the same two lines and the copyright of Thomas Pornin into the six generated files (`T0/T0Comp.cs`; `make T0` gave no other change in `src/`). New `test/license_check.py` (JUnit XML, CI step) fails when a source file has none; two upstream files without a header (`T0/SType.cs`, `T0/kern.t0`) are named in it with the reason. This closes the OpenSSF criteria `copyright_per_file` and `license_per_file`.
- Run on 2026-12-20 (Linux x86-64): `test/license_check.py` 8 of 8; `make T0` (Mono) changed only the headers of the six files; the build with `-W -Wall -Werror -Os -fPIC` (gcc, clang); `testcrypto all`, `testx509`, `docs_check.py` 280 of 280, `style_check.py` 16 of 16. **Not run:** on a GitHub runner.

### Tests (2026-12-20): `--cache` for `tools/fuzz.py`

- `tools/fuzz.py --cache DIR`: the build of the targets (`DIR/build-fuzz`) and of the library and the generator for the seeds (`DIR/lib`) go under `DIR`, a folder that may be wiped at any time, and nothing is built in the repository; `BUILD` does not move them then. Without `--cache` nothing changes. `test/fuzz/mkseeds.py` reads `BUILD` for the folder of `libbearssl.a` and `seedgen` (default `build`). New case `case_locations` in `test/fuzz_entry_test.py` (7 of 7).
- Run on 2026-12-20 (Linux x86-64, clang 18): one run of 40 s with 2 jobs from an empty corpus and an empty cache, exit 0, 21 s measured for each target; the cache held `build-fuzz` and `lib`, and the repository had no new file (`git status` clean). Then a second run on the filled cache and a third on a wiped one (the cache removed before it): both exit 0. `test/docs_check.py` 277 of 277, `test/style_check.py` 16 of 16. **Not run:** the Buildbot worker.

### Documents (2026-12-20): two maintainers in GOVERNANCE.md

- `GOVERNANCE.md` says that Juliesergienko is a collaborator with write access (checked with `gh api repos/zystem/BearSSL/collaborators` on 2026-12-20; it still said the invitation was pending) and has the table "If one maintainer cannot go on" in the form of hsmgate: each task, what it needs, and who can do it. `SECURITY.md` and `docs/roadmap.md` say the same. Nothing about the code or the settings changed. **Not run:** the badge form (answers follow after this change is merged).

### Changed (2026-12-20): `tools/fuzz.py` runs at most 4 jobs for each target by default

- The default of `--jobs` is the number of CPUs, at most 4 (it was 8): the Buildbot runner passes no `--jobs`, and up to two builds can run on one 8-CPU node. `--jobs` still sets any number. Run on 2026-12-20: `python3 -I test/fuzz_entry_test.py` (6 of 6 cases). **Not run:** a fuzz run with the new default.

### Tests (2026-12-20): one entry point for the long fuzz run

- New `tools/fuzz.py`: `python3 -I tools/fuzz.py --seconds N --corpus DIR --crashes DIR --junit FILE [--jobs J]`. It builds the two targets (`test/fuzz/build.py`), fuzzes the client and the server engine for N/2 seconds each, keeps the corpus in `DIR/<target>/` (seeded when empty, merged with `-merge=1` at the end), writes each failing input to `DIR/<target>/` of `--crashes` and replays the saved ones first, and writes JUnit XML with one case for each target and the properties `seconds_requested`, `seconds_measured`, `execs` and `corpus_files`. Exit 0 only if no target failed and each one measured at least 90 % of its seconds. It stops when `vm.mmap_rnd_bits` is above 28. The weekly `fuzz.yml` and `test/fuzz/run.py` are not changed.
- New `test/fuzz_entry_test.py` (JUnit XML, in the job `build`): six cases against fake fuzzers: a pass, a crash, a run that ends too early, a saved crash that still fails, one that was fixed, and the JUnit file. Seen to fail with each of two changes taken out (the check of the 90 %, and the line that tells a saved crash from a new one).
- Run on 2026-12-20 (Linux x86-64, clang 18): four runs of 40 s with 2 jobs from an empty corpus or an existing one, exit 0, each target 21 s measured of 20 s, 22 000 to 51 000 executions, 174 to 273 files in the merged corpus. **One earlier run failed** (the client was ended by SIGTERM after 10 s, then its merge exited with 72) and was not seen again in five more runs; the cause is not known. **Not run:** a long run, a run on the Buildbot worker, and the CI job of this change.

### Tests (2026-12-19): constant time of the secret-dependent code under Valgrind

- New `test/ct_check.c` and `test/ct_check.py` (JUnit XML) and a job `ct-check` of `ci.yml` that runs on every pull request: the secret inputs are marked undefined and memcheck reports a branch or an address that depends on them (the method of ctgrind). 50 modes: AES `ct` and `ct64`, 3DES `ct`, ChaCha20, Poly1305, GCM with the three GHASH, CCM, HMAC, the HMAC-DRBG, the RSA private operations (`i15`, `i31`, `i32`, `i62`) and PKCS#1 signing, `br_rsa_ssl_decrypt`, and the elliptic curves P-256, P-384, P-521 and Curve25519; four controls (a branch on a secret byte, the table-based AES and 3DES) that must be reported.
- Run on 2026-12-19 on x86-64 (Valgrind 3.22.0): gcc 13 at `-O0` to `-Os`: 0 reports in the 50 modes, the controls reported. Seen to fail when a lookup indexed by a key byte is put into `br_chacha20_ct_run`. No fault of the code found.
- Not run: clang 18. At `-O1` and above Valgrind reports 63 of 250 cases (RSA and the elliptic curves, see `docs/testing.md`); they are not classified yet, and the job says so in its result. The RSA test treats the length of the key's factors as public, as the code does. Not covered: the signing of ECDSA, PSS and OAEP, the CBC record layer, the TLS 1.3 handshake. Not run: arm64.

### Tests (2026-12-19): the vectors of Wycheproof for ECDH with keys in DER and PEM

- `test/wycheproof/run.py` runs `ecdh_secp{256,384,521}r1_test.json` (the public key as a DER SubjectPublicKeyInfo) and `ecdh_secp{256,384,521}r1_pem_test.json` (both keys as PEM, the private one as PKCS#8): 612, 1047 and 916 vectors per file, on every ECDH implementation that has the curve. The public key goes through the X.509 decoder (inside a minimal certificate: the library has no decoder of a lone SubjectPublicKeyInfo), the private key through the key decoder and the PEM decoder. A key that does not decode, is on another curve than the vector's, or fails the ECDH is refused.
- All valid vectors pass and every invalid one is refused (explicit curve parameters, other curves, points not on the curve, compressed points, a modified structure). Of the Wycheproof vectors with the result `acceptable` the library refuses all but 10 per file (8 for P-521): the ASN.1 length reader of the X.509 decoder (`read-length` in `src/x509/asn1.t0`) does not check that a length is minimal, so a long form for a short length or a leading 0 byte in a length of the key's sequence, OID or bit string is accepted. This is the reader that decodes certificates; it is recorded as a decision in `decisions.json`, not changed.
- The files of curves that are not implemented (brainpool, secp224r1, secp256k1, the binary curves) and the JSON Web Key files are counted as not run, with the reason (19 files).
- Run on 2026-12-19 on x86-64: 483 cases (416 before), 0 failed. Seen to fail when the base64 character `+` is decoded as `/` in `src/codec/pemdec.c` (305 vectors per implementation in each PEM file). Not run: arm64.

### Tests (2026-12-17): the vectors of Wycheproof for AES-GMAC and ChaCha20 with a counter

- `test/wycheproof/run.py` runs `aes_gmac_test.json` (414 vectors: keys of 128, 192 and 256 bits, IVs of 12 and 16 bytes, 324 modified tags) as AES-GCM with the message as additional data and no text, on every GCM implementation of the build; valid tags must verify and modified ones must be refused.
- It also runs the 14 ChaCha20-IETF vectors of `chacha20_counter_test.json` (initial counters near 2^32) on `ct` and, where present, `sse2`: the output and the counter that comes back must be right. The API cannot refuse a message that needs more blocks than are left: it wraps and returns the new counter, so the three invalid vectors count as refused when that wrap shows in the returned value. The 28 XChaCha20 vectors (24-byte nonce, 64-bit counter) are counted as skipped, with the reason: not implemented.
- Run on 2026-12-17 on x86-64: 416 cases (409 before), 0 failed. No new fault found. Seen to fail when the first byte of the tag is left out of the comparison in `br_gcm_check_tag_trunc` (36 vectors of the GMAC file for each implementation) and when the counter returned by `br_chacha20_ct_run` is changed (14 vectors). Not run: arm64.

### Tests (2026-12-17): the vectors of Wycheproof for ML-KEM-768

- `test/wycheproof/run.py` runs the four ML-KEM-768 files (575 vectors): key generation from a seed (100), encapsulation (265, with the modulus check of FIPS 203 section 7.2), decapsulation with a secret key (9, `semi_expanded_decaps`) and the full test with a seed (201, with implicit rejection, `Strcmp` and malleable ciphertexts). In the encaps file `br_mlkem768_encaps` and `br_mlkem768_check_public` must also agree.
- All valid vectors pass, and every invalid one that fits the fixed sizes is refused (the 12 `ModulusOverflow` keys, the 2 secret keys with a corrupted hash or embedded key). 64 invalid vectors have a key, ciphertext or seed of a length that the API cannot express (it takes fixed sizes): they are counted as refused by the API. The ML-KEM-512 and ML-KEM-1024 files (8 files, 1150 vectors) are counted as not run: only 768 is implemented. The HPKE ML-KEM files are not covered (no HPKE in the library).
- Run on 2026-12-17 on x86-64: 409 cases in all, 0 failed. Seen to fail when one byte of the shared secret of `br_mlkem768_encaps` is changed (133 vectors). No new fault found. Not run: arm64.

### Tests (2026-12-17): the vectors of Wycheproof for AES-CBC

- `test/wycheproof/run.py` runs `aes_cbc_pkcs5_test.json` (216 vectors) against every AES-CBC implementation of this build (`ct`, `ct64`, `big`, `small`, and `x86ni` where the CPU has it). BearSSL's CBC is raw and has no PKCS#5 padding, so the helper pads the message itself: for the 72 valid vectors the encryption must give the ciphertext and the decryption must give the padded message. For all vectors the raw round trip (decrypt, then encrypt again) must give the ciphertext back.
- 141 vectors with a bad padding are counted as skipped, with the reason: the library has no PKCS#5 unpadding, so there is nothing that could refuse them (TLS CBC records use their own padding and MAC check). The 3 vectors with an empty ciphertext are refused by the API (a length of 0 is not a multiple of 16).
- Run on 2026-12-17 on x86-64: 397 cases in all, 0 failed. Seen to fail when the first XOR of one byte is taken out of `br_aes_big_cbcenc` (213 vectors). Not run: arm64, `pwr8`.

### Tests (2026-12-17): the vectors of Wycheproof for RSA
- `test/wycheproof/run.py` also runs the RSA vectors against the i15, i31, i32, i62 and default code: PKCS#1 v1.5 signature verification (`rsa_signature_*`, SHA-224 to SHA-512, 2048 to 8192 bits), PKCS#1 v1.5 signing (`rsa_pkcs1_*_sig_gen`), RSASSA-PSS verification (the files with the key parameters too) and RSAES-OAEP decryption. 392 cases now, all pass.
- What is not run is counted in the report, with the reason (28 files, 5 groups of reasons): RSAES-PKCS1-v1_5 decryption (no such function; only `br_rsa_ssl_decrypt` for a pre-master secret), keys with three primes, SHA-3, SHAKE and SHA-512/t, and, inside the files that run, the vectors whose MGF1 hash differs from the OAEP hash (the API has one hash for both: 300 of the 395 of `rsa_oaep_misc_test`) and moduli longer than 4096 bits (`BR_MAX_RSA_SIZE`: a valid vector is skipped, an invalid one is counted as refused by the API). The report now says how many refusals are only the API that cannot take the input.
- Decisions recorded for what Wycheproof calls acceptable (`decisions.json`, now with file name patterns): a DigestInfo without the NULL parameter is accepted by the PKCS#1 verifier (both forms are accepted by design, see `br_rsa_pkcs1_sig_unpad`); signing a weak hash or a short signature gives the expected value; a ciphertext that is a small integer is decrypted.
- The runner was seen to fail with the check of the DigestInfo in `br_rsa_pkcs1_sig_unpad` taken out (57 failures in the first file). Run 2026-12-17 on x86-64. Not run: arm64.

### Fixed (2026-12-17): `br_ec_c25519_m62` gave a wrong X25519 result for some inputs
- Found by the vectors of Wycheproof (`x25519_test`, tcId 115 and 116: twist points whose shared secret is tiny). The final reduction (`f255_final_reduce()`) assumed that every limb but the first is below 2^51 and left a value below 2^255-19 as it was; the first limb can be 2^51 or more (a partial reduction adds 19 times a carry to it), and the encoding that follows ORs the limbs together, so the result came out as another value (2^249 as `...ff01`). The limbs are now carried first (two passes, no branch). The default build never uses m62 (`br_ec_get_default()` picks m64 or m31), and for a random input the chance to hit this is about 10^-14.
- The two vectors are in the KAT of `testcrypto` for every X25519 implementation (seen to fail on m62 without the fix); `run.py` of Wycheproof: 89 cases, 0 failed, 0 known failures. Run on 2026-12-17: `testcrypto all`, `testx509`, 60000 random inputs of m62 against m31 (no difference). Not run: the sanitizers, arm64, MSVC (`BR_UMUL128`).

### Tests (2026-12-17): the vectors of Wycheproof
- New runner `test/wycheproof/run.py` (with `wp_helper.c`, `SHA256SUMS`, `decisions.json`) and CI job `wycheproof`: the JSON vectors of C2SP/wycheproof (`testvectors_v1`, commit `cb2308fa`, each file checked by SHA-256) against every implementation of AES-GCM (5 combinations), AES-CCM (4), ChaCha20-Poly1305 (8), HMAC (SHA-1 to SHA-512), HKDF, X25519 (6), ECDH (P-256/384/521, uncompressed points, 8 implementations) and ECDSA (P-256/384/521, DER and P1363, i31, i15 and the default). `valid` must work, `invalid` must be refused, `acceptable` must have a recorded outcome; a vector that an implementation cannot take is counted as skipped, with the reason. JUnit XML with `-o`. Not covered yet: RSA (PKCS#1 v1.5, PSS, OAEP), AES-CBC, ML-KEM, DES, Ed25519 (removed).
- First run 2026-12-17 on x86-64 (after the fixes of 2026-12-16): all valid vectors work and all invalid ones are refused, except two vectors of `br_ec_c25519_m62` (see the fix below). `decisions.json` can list known failures (each must still fail); none is left.

### Fixed (2026-12-16): inputs that were accepted and must be refused (Wycheproof vectors, found by the nim-bearssl session)
- `br_gcm_reset()` with an IV of length 0 (not valid, NIST SP 800-38D) used to give a working context. It cannot report an error, so the context now never accepts a tag (`br_gcm_check_tag()` returns 0) and `br_gcm_get_tag()` gives zeros. `br_gcm_context` has one more field (`no_iv`), in what was padding on 64-bit machines. The TLS code always uses 12 bytes.
- `br_ecdsa_i31_vrfy_raw()` and `br_ecdsa_i15_vrfy_raw()` (so also the default ones) accepted a raw signature of any even length; they now need exactly twice the length of the curve order. The "asn1" verifiers still accept a short DER integer (they call an inner function with no length check). A caller that passed r and s with leading zeros removed to the raw verifier must pad them.
- `br_ecdsa_asn1_to_raw()` (and so the "asn1" verifiers) accepted DER with deviations: a length in the long form where the short form is enough, an integer with a useless leading 0 or with no 0 where the top bit needs one (a negative integer), and an integer of length 0. It now accepts only exact DER. A signature made by this library's signers is DER and is not affected; a peer that sends a non-minimal signature is now refused.
- Documented (no code change): the X25519 `mul()` functions return 1 and an all-zero result for a point of small order; the caller must test for zero (`inc/bearssl_ec.h`, `docs/faq.md`). The TLS engine does.
- New test `STRICT_INPUTS` in `testcrypto all` (seen to fail with the fixes taken out). Run on 2026-12-16 on x86-64: `testcrypto all`, `testx509`, `interop_openssl13.py` ok; the new test and the GCM, ECDSA and TLS tests under AddressSanitizer and UndefinedBehaviorSanitizer clean. Not run: the Wycheproof vectors themselves (the runner is not written yet), arm64, the other ECDSA curves in the new test.

### Tests (2026-12-16): the fuzz targets on every pull request (ClusterFuzzLite)
- New workflow `.github/workflows/cflite_pr.yml` and `.clusterfuzzlite/` (image pinned by digest, `build.sh` of one line, `project.yaml`): on every pull request that changes more than documents, ClusterFuzzLite builds `fuzz_client` and `fuzz_server` and runs them for 300 seconds with the seed corpus, once with AddressSanitizer and once with UndefinedBehaviorSanitizer (its build check refuses both in one binary). A crash fails the check. `test/fuzz/cflite_build.py` makes the targets and the seed zips; `test/fuzz/build.py` takes `FUZZ_SANITIZERS`. Run by hand on 2026-12-16 on x86-64: image built, `compile` and `bad_build_check` of both targets with both sanitizers ok, 16 s of `fuzz_client` ok. Not run: the workflow on GitHub, arm64.
- Not done yet: a regression corpus in the repository, targets for PEM, ASN.1 and the TLS 1.2 handshake, invariant and differential (OpenSSL) targets, a long run that reports its hours.

### Tests (2026-12-14): 90 % of the lines and 80 % of the branches of `src/`
- New tests in `test/test_crypto.c` (all in `testcrypto all`): `TLS12_LOOPBACK` (every TLS 1.2 suite of the full profile that the sample EC and RSA certificates allow, 43 suites, with and without resumption: CBC, GCM, CCM, ChaCha20-Poly1305, 3DES, ECDHE, RSA and static ECDH key exchanges), `TLS12_MTLS` and `MTLS_EC_USAGES` (client certificates, an EC key that may sign, agree on a key or both), `TLS13_RSA` (RSA-PSS, with and without a client certificate, and a key that cannot sign), `TLS12_TAMPER` (a changed byte in the first, middle and last position of a record, both directions, 11 suites), `TLS12_RENEGOTIATE` (renegotiation by either side, its refusals, and a client with a small buffer that gets a smaller fragment length), `SSLIO` (`br_sslio_*` over two engines, in TLS 1.2 and TLS 1.3, with a transport that fails), `KEY_ENCODE` (raw and PKCS#8 encoders of EC and RSA keys, and PEM with `BR_PEM_LINE64` and `BR_PEM_CRLF`), `LRU_CACHE`, `EC_ALL_M15` (against `br_ec_all_m31`), `RSA_COMPUTE` and `RSA_EXPONENTS` (public exponents 3, 5, 17, 257 and 65537, with keys made for the test), `ECDSA_ASN1` and `SYSRNG`.
- `test/coverage.py` has a floor for the branches of the whole of `src/` (`MINB`, 80) and the floor for the lines of `src/` is 90 (`MIN`; it was 80). CI passes both. Run on 2026-12-14 on Linux x86-64 (gcc 13.3, OpenSSL, GnuTLS and Go as peers): **95.7 % of the 22563 lines and 80.9 % of the 5289 branches** of `src/` (before: 89.9 % and 73.6 %; the numbers include the copy of mlkem-native; without it 95.6 % and 81.1 %). The generated handshake code (T0) is still invisible to gcov. Also run: `testcrypto all` and `testx509` under AddressSanitizer and UndefinedBehaviorSanitizer with leak detection (no report), and `testcrypto all` with gcc and clang-18 at `-Werror -Os`. **Not run:** the CI jobs on the pull request, the s390x run, the macOS run.
- The tests found two faults, fixed below, and one thing that is left as it is: the documentation of `br_sslio_close()` says that it returns 0 on success and -1 on error, but the code (upstream's) returns 1 on success and 0 on error. A program that follows the code works; changing the value would break it, so only `SSLIO` checks what the code does.

### Fixed (2026-12-14): the PEM decoder and a PEM object with CRLF line ends
- `br_pem_decoder_name()` returned `PRIVATE KEY-----` instead of `PRIVATE KEY` for an object whose banner line ends with CR LF: the carriage return was skipped but its place in the name buffer was left empty (`read-bytes` in `src/codec/pemdec.t0`), so the dashes were not removed. A program that compares the name (`brssl` does) did not recognise the object in a file with Windows line ends. Found by `KEY_ENCODE` (`br_pem_encode()` with `BR_PEM_CRLF`, then decode). Fixed and `pemdec.c` regenerated with `make T0`; the same test passes. Not run: a corpus of real PEM files with CR LF.
- `br_asn1_encode_uint()` (`src/x509/asn1enc.c`) called `memcpy()` with a NULL source and length 0 for the integer 0, which is undefined behaviour (UndefinedBehaviorSanitizer: "null pointer passed as argument 2"); it is reached when an RSA key is encoded with `br_encode_rsa_raw_der()` or `br_encode_rsa_pkcs8_der()`. The copy is skipped when the length is 0. Found by `KEY_ENCODE` under the sanitizers.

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
