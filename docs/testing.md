# What was run

*Kind: record.* What was run on what, and what was not. Dates are 2026; "not run" means exactly that. Details per step are in [TLS13-PLAN.md](../TLS13-PLAN.md).

## Environment

Linux 6.8 x86-64, gcc 13.3 and clang 18, OpenSSL 3.0.13, GnuTLS (`gnutls-cli`/`gnutls-serv`), Go 1.24, grpc-go v1.75.1, nim-grpc 0.7.0, nim-bearssl 0.3.1.

## Unit tests (`build/testcrypto`, `build/testx509`)

| Test | Checks | Run |
|---|---|---|
| `TLS13_KS` | key schedule against the RFC 8448 simple trace (SHA-256 only: the RFC has no SHA-384 trace) | 2026-11-17 and with every later change |
| `TLS13_REC` | record protection: AES-128-GCM against RFC 8448; AES-256-GCM and ChaCha20-Poly1305 against an independent Python implementation | same |
| `TLS13_HS`, `TLS13_REPLAY` | client handshake against RFC 8448 (client side replayed byte for byte) | same |
| `TLS13_HRR` | RFC 8448 HelloRetryRequest trace, refusals, downgrade sentinels | same |
| `TLS13_LOOPBACK` | client against server in one process: 3 suites, with and without client authentication, with HelloRetryRequest, resumption (full, resumed, resumed again, forgotten ticket, wrong PSK) | same |
| `TLS13_ALERTS` | the alert that an engine sends for an error, in both roles, before and after the keys; none without TLS 1.3; the state while the alert waits; a KeyUpdate in pieces, with data in the middle, twice in one record, with a bad value; since 2026-11-28 also the level of a received alert, ClientHello messages that must be refused, messages after a ServerHello or a Finished in the same record, extensions out of place, the minimum version of the full profiles, ChangeCipherSpec records (when they are dropped and refused, also after a reset) and an empty list of signature algorithms | 2026-11-27 |
| `TLS13_VERSIONS` | client against server in one process for seven pairs of version ranges (1.3 only, 1.2 only, both): the version chosen, or the errors of both sides when they have none in common; the record of the ClientHello says at most 0x0303 | 2026-12-08 |
| `MLKEM768` | ML-KEM-768 against Go's `crypto/mlkem` (vectors made by `test/mlkem/govectors.go`): the key pair from a seed, a ciphertext of Go, ours decapsulated by Go; a changed ciphertext, a key with a coefficient >= q, a small work area; the work area is cleared | 2026-12-08 |
| `TLS13_HYBRID` | X25519MLKEM768 client against server in one process: both sides (and a resumption), one side only (X25519), a HelloRetryRequest for the group, an ML-KEM key that is not valid (alert 47); the work areas are cleared | 2026-12-08 |
| `TLS13_MULTIMSG` | several handshake messages in one record after the handshake (RFC 8446 section 5.1): the records are made with the sending keys of the server engine and given to the client; two NewSessionTicket in one record, one split across two records, three with the last split, one per record as the control; a ticket and a KeyUpdate in one record (nothing asked, and an answer asked); a message after a KeyUpdate is refused (`BR_ERR_UNEXPECTED`); the client reads every ticket, still takes records, and data goes both ways after them | 2026-12-09 |

A test of the client against the server cannot find a label that both sides get wrong; the independent peers below did that job.

## Interoperability (scripts in `test/`)

| Script | Cases | Result (2026-11-20) |
|---|---|---|
| `python3 -I test/interop_openssl13.py` (our client, OpenSSL server) | 14 | all pass |
| `python3 -I test/interop_server13.py` (our server and our client, against OpenSSL, GnuTLS and Go, including mutual TLS, HelloRetryRequest and resumption) | 31 | all pass, also under ASan + UBSan |
| `python3 -I test/interop_mlkem.py` (X25519MLKEM768 against Go's `crypto/tls` 1.24, both roles, JUnit XML) | 8 | all pass (2026-12-08) |
| `python3 -I test/interop_openssl35_mlkem.py` (X25519MLKEM768 against OpenSSL 3.5.10 `s_client` and `s_server`, both roles, a 200 000-byte file, a hybrid group that we do not have, resumption of a session in both roles with the hybrid group, JUnit XML; the binary is `OPENSSL35`, default `/opt/openssl-3.5/bin/openssl`) | 11 | all pass, 5 runs in a row (2026-12-10: 9 cases; 2026-12-11: 11 cases) |
| `python3 -I test/mlkem_ct.py` (constant time of ML-KEM-768 under Valgrind: keygen, encaps, decaps, decaps of a changed ciphertext, gcc and clang 18 at five optimisation levels, each with a control that must be reported, JUnit XML) | 50 | all pass (2026-12-10) |
| `python3 -I test/ct_check.py --cc gcc` (constant time of the secret-dependent code under Valgrind, the method of ctgrind: AES `ct` and `ct64` (CBC, CTR), 3DES `ct`, ChaCha20, Poly1305, GCM with the three GHASH, CCM, HMAC (SHA-1, 256, 384, 512), HMAC-DRBG, RSA private operations and PKCS#1 signing (`i15`, `i31`, `i32`, `i62`), `br_rsa_ssl_decrypt`, and the elliptic curves P-256, P-384, P-521 and Curve25519 with every implementation that has them; gcc and clang 18 at five optimisation levels; 4 controls that must be reported; JUnit XML) | 500 (50 modes, 5 levels, 2 compilers) | all pass (2026-12-27, Valgrind 3.22.0, with the value barrier of `src/inner.h`; before it, 63 of the 250 clang cases were reported, see below) |
| `python3 -I test/mlkem_acvp.py --fetch` (ML-KEM-768 against the NIST ACVP vectors: key generation, encapsulation, decapsulation, key checks; JUnit XML) | 80 | all pass (2026-12-10) |
| `python3 -I test/wycheproof/run.py` (the vectors of Wycheproof, commit `cb2308fa`, against every implementation of AES-GCM, AES-GMAC, AES-CCM, AES-CBC (raw, padded by the helper), ChaCha20-Poly1305, ChaCha20 with a counter, HMAC, HKDF, X25519, ECDH (raw points, DER and PEM keys), ECDSA, RSA (PKCS#1 v1.5 verify and sign, PSS, OAEP) and ML-KEM-768; needs the network; JUnit XML with `-o`) | 483 (55 files counted as not run, with the reason; the bad-padding vectors of AES-CBC are skipped: the library has no unpadding) | all pass (2026-12-17; two vectors found a fault in `br_ec_c25519_m62`, fixed the same day) |
| `python3 -I test/spdx_check.py SBOM...` (the SBOM of a release against `pyspdxtools`, with two controls that must be refused; JUnit XML) | 3 + 2 | all pass for `tls13.2`, `.3`, `.4` (2026-12-10) |
| `python3 -I test/pq_check.py` (the copy of mlkem-native against its checksums; no ML-KEM code linked without `br_ssl_engine_set_tls13_mlkem768()`, JUnit XML) | 3 | all pass (2026-12-08) |

grpc-go v1.75.1 and nim-grpc, over TLS and mutual TLS: 21 cases (grpc-go client against nim-grpc server) and 18 cases (nim-grpc client against grpc-go server, with `--lenient-compression`) pass. nim-grpc's own 23 test programs pass on a scratch copy, and `tests/ttls.nim` 29 of 29 including resumption.

## Coverage and style

`python3 -I test/coverage.py` builds with `--coverage`, runs `testcrypto all`, `testx509` and the interoperability scripts (the peers that are installed), and adds up the lines and branches of `src/` that gcov reports, and the lines and branches of the TLS 1.3 C files (`ssl_tls13_*.c`, `ssl_rec13_*.c`); a branch counts when it was taken at least once. The CI job `coverage` fails below 90 % of the lines of `src/` (`MIN`), 80 % of the branches of `src/` (`MINB`), 90 % of the lines of the TLS 1.3 C files (`MIN13`) and 65 % of their branches (`MINB13`). Run on 2026-12-14 (gcc 13.3, Linux x86-64, with OpenSSL, GnuTLS and Go): **95.7 % of the 22563 lines and 80.9 % of the 5289 branches of `src/`**, 92.0 % of the 847 lines and 71.1 % of the 401 branches of the TLS 1.3 C files. These numbers include the copy of mlkem-native (`src/pq/mlkem-native/`); without it 95.6 % of the lines and 81.1 % of the branches. Most of the branches that are left are refusals of impossible arguments and of rare errors in `ssl_engine.c` and in the handshake files. The handshake is written in T0 and gcov cannot see into the table that the T0 compiler makes: those paths are covered by the loopback, tamper, session, renegotiation and HelloRetryRequest tests and by the interop scripts, not by a number. The tests that were added to reach the floors (all in `testcrypto all`, listed in the [changelog](../CHANGELOG.md) under 2026-12-14) run every TLS 1.2 suite of the full profile that the sample certificates in `samples/` allow, in both roles, with client certificates, resumption, renegotiation and changed records. Before them (2026-12-14, the same machine) the numbers were 89.9 % of the lines and 73.6 % of the branches. The interoperability script with GnuTLS and Go (`test/interop_server13.py`) is part of this number when its peers are installed (they are in CI); on 2026-12-14 the count of lines run was the same, 20291, with and without it.

The X.509 test vectors of `test/x509` are text (a PEM-like block with Base64; `read_file` in `test/test_x509.c` decodes them); `build/testx509` printed the same 55 lines with the text vectors as with the binary ones (checked 2026-11-20).

`python3 -I test/style_check.py` checks that no binary file is tracked in the repository, and tabs, trailing white space and the line length of the C files the fork added (CI step "Coding standard"); run on 2026-11-20: ok.

`python3 -I test/license_check.py [-o FILE]` checks that each tracked C, header, Python, Go, T0 and C# file under `inc/`, `src/`, `test/`, `tools/`, `samples/` and `T0/` has a copyright line and a licence statement (the MIT text or an `SPDX-License-Identifier:` line) in its first 40 lines, and that a file without them is refused (a control case). Two upstream files have no header in upstream either and are named in the script with the reason (`T0/SType.cs`, `T0/kern.t0`); the run prints how many files it let pass. CI step "Copyright and licence line"; run on 2026-12-20: 8 of 8 cases, 459 files checked.

## After the fixes of 2026-11-21

Run on 2026-11-21 after the fixes in [conformance.md](conformance.md): `testcrypto all` and `testx509` also under AddressSanitizer + UndefinedBehaviorSanitizer (exit 0); both fuzz targets for 10 minutes with 4 workers each (no artifact); `python3 -I test/interop_server13.py`, 46 cases with OpenSSL, GnuTLS and Go; `sh test/tlsfuzzer/run.sh`.

## Memory and speed

`test/bench_resources.c` prints the sizes of the contexts, the stack of the deepest call of a handshake, and the speed of the record layer (the CI job `portability` prints the same on the other machines of GitHub; the figures are not compared with a limit, but the job fails if the program does not build or run). Run on 2026-11-22 on the laptop (Linux x86-64, 13th Gen Intel Core i9, gcc 13.3, library at `-Os`, the program at `-O2`, one core, no other load):

```bash
cc -O2 -Isrc -Iinc -Itest/fuzz test/bench_resources.c build/libbearssl.a -pthread -o bench_resources && taskset -c 3 ./bench_resources
```

```text
Sizes (bytes)
  br_ssl_engine_context              6024
  br_ssl_client_context              6128
  br_ssl_server_context              6536
  br_x509_minimal_context            3176
  br_ssl_session_parameters           620
  BR_SSL_BUFSIZE_BIDI (two buffers) 33178   BR_SSL_BUFSIZE_MONO 16709
  a client: context + X.509 + both buffers: 42482
Stack of the deepest call of a handshake (one engine)
  TLS 1.2 ECDHE-ECDSA AES-128-GCM     11760 bytes of stack
  TLS 1.3 AES-128-GCM                 11888 bytes of stack
  TLS 1.3 AES-256-GCM                 11888 bytes of stack
  TLS 1.3 ChaCha20-Poly1305           11888 bytes of stack
  TLS 1.3, client authentication      11888 bytes of stack
Records
  AES-128-GCM (ct64)      1024 byte records:    39.4 MB/s (protect + unprotect)
  AES-128-GCM (ct64)     16384 byte records:    47.7 MB/s (protect + unprotect)
  AES-256-GCM (ct64)     16384 byte records:    39.8 MB/s (protect + unprotect)
  ChaCha20-Poly1305       1024 byte records:   139.2 MB/s (protect + unprotect)
  ChaCha20-Poly1305      16384 byte records:   159.5 MB/s (protect + unprotect)
```

The figures above are of the revision of that day; the contexts have grown since (6208, 6312 and 6720 bytes for the engine, client and server contexts: the hash of the client certificate and a SHA-256 context were added). What it shows: TLS 1.3 needs about 130 bytes more stack than TLS 1.2 for the deepest call (the figure includes the frames of the test program, under 1 KiB), and the engine context is larger by the TLS 1.3 state (the resumption ticket, the secrets, the counters). The record speed is that of the constant-time software AES (`aes_ct64`, the portable default) and of the portable ChaCha20; AES-NI and the CLMUL hash would be faster and are not used here (the program selects the portable code on purpose, so that the figures can be compared with other machines). The text sizes of the TLS 1.3 files at `-Os`: `ssl_tls13_hs.o` 8857 bytes, `ssl_tls13_ks.o` 1981, `ssl_rec13_gcm.o` 1554, `ssl_rec13_chapol.o` 983, and the generated handshake `ssl_hs_client.o` 13 526 and `ssl_hs_server.o` 14 198 (both include TLS 1.2). **Not measured**: the stack with RSA keys or with the whole chain validation of a long chain, the memory of a server with many connections, a gRPC stream with key updates, speed on an ARM or embedded core (only printed by CI), and the time of a resumption handshake.

## Sanitizers

AddressSanitizer + UndefinedBehaviorSanitizer on the unit tests and on the interop scripts: clean. Until 2026-12-07 the alignment and function-type checks were off, because upstream loads unaligned words and fills its vtables with casts of function pointers; both were mended then (`CHANGELOG.md`) and the checks are on in CI (gcc; clang with `-fsanitize=function`) and in the fuzz build. An ASan binary built with an old libasan crashes at start now and then when `/proc/sys/vm/mmap_rnd_bits` is above 28; the runs here had it at 28 or checked it first.

Run on 2026-11-27 after the alerts for TLS 1.3 errors ([conformance.md](conformance.md)), Linux x86-64: `testcrypto all` and `testx509`, also under AddressSanitizer + UndefinedBehaviorSanitizer (clang 18, exit 0); `interop_openssl13.sh`; `interop_server13.sh`, 46 cases; `tlsfuzzer/run.sh` three times (ok); both fuzz targets for 2 minutes with 4 workers each (no artifact).

Run on 2026-11-28 after the changes for [RFC 9846](rfc9846.md), Linux x86-64: `testcrypto all` and `testx509`, also under AddressSanitizer + UndefinedBehaviorSanitizer (clang 18, exit 0); the new checks of `TLS13_ALERTS` were seen to fail with each of five changes taken out; `interop_openssl13.sh`; `interop_server13.sh`, 46 cases; `tlsfuzzer/run.sh` three times (ok); all 57 tlsfuzzer scripts, 2162 probes passed and 765 failed (2149 and 778 on `master` the same day; the totals vary between runs, see [conformance.md](conformance.md)); both fuzz targets for 2 minutes with 4 workers each (no artifact). Not run: the client against tlsfuzzer; a long fuzz run of this code.

Run on 2026-11-28 after the changes to ChangeCipherSpec, record versions and the empty list ([conformance.md](conformance.md)), Linux x86-64: `testcrypto all` and `testx509`, also under AddressSanitizer + UndefinedBehaviorSanitizer (clang 18, exit 0); the new checks were seen to fail with each of five changes taken out; `interop_openssl13.sh`; `interop_server13.sh`, 46 cases; `tlsfuzzer/run.sh` three times (ok); both fuzz targets for 2 minutes with 4 workers each (no artifact).

Run on 2026-11-28 after the change to the tlsfuzzer test server ([conformance.md](conformance.md)), Linux x86-64: all 714 probes of `finished` 8 times, and 3 times on one core; the gate (ok, 109 s); every probe of every script of the gate once (ok, 530 s). The library was not changed.

Run on 2026-11-28 after the change to `br_ecdsa_i*_bits2int()`, Linux x86-64, one machine:

- `sh test/ct_check.sh` (now `python3 -I test/ct_bits2int_check.py`) (clang 18, `-O1`, `-O2`, `-Os`): MemorySanitizer with the input marked as secret. It fails on the code before the change, and with either of the two changes taken out; it passes now. Since 2026-12-27 a CI step of the job `ct-check` runs the Python version.
- Time of `br_ecdsa_i31_bits2int()` for inputs with and without zero top bits (P-256: 8, P-384: 12; 2 000 000 calls with the class drawn at random, mean of the lowest 90 %, three runs): before, 1.3 to 3.2 cycles apart; after, 0.0. `i15` and P-521 were not timed.
- Same result as before for 729 000 inputs of 0 to 80 bytes, both variants, three curves; `testcrypto all` (its ECDSA vectors included) and `testx509`, also under AddressSanitizer + UndefinedBehaviorSanitizer; `interop_openssl13.sh`; `interop_server13.sh`, 46 cases; a build with `-Werror`.
- The whole of `br_ecdsa_i15_sign_raw()` and `br_ecdsa_i31_sign_raw()` under the same MemorySanitizer, private key marked as secret: before the change (the default EC implementation) it reports the shift; after it (every EC implementation of this machine), nothing but the check that the private key is valid. **This does not show that nothing else leaks**: MemorySanitizer does not follow carries, so it can lose a secret in the constant-time expressions BearSSL uses. It is also not a test of the machine code.

## Fuzzing

**On every pull request** (since 2026-12-22; a required check of the ruleset of `master` since 2026-12-24, so it also runs on a pull request that changes only documents; first green run on GitHub 2026-12-24, PR 79): `.github/workflows/fuzz_pr.yml` calls the shared workflow `fuzz-pr-libfuzzer.yml` of zystem/ci, which runs `python3 -I tools/fuzz.py --seconds 300 ...` on the runner (it sets `vm.mmap_rnd_bits` to 28 first), the same entry point as the long run on Buildbot. Both targets are built with clang, libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer together, the seeds are replayed, and each target is fuzzed for 150 seconds; a crash, a missing JUnit file or a target that measured under 90 % of its seconds fails the check, named `fuzz / tools/fuzz.py`. This replaces the ClusterFuzzLite run of 2026-12-16 (`cflite_pr.yml`, `.clusterfuzzlite/`, removed): ClusterFuzzLite cannot call `tools/fuzz.py`. By hand: `python3 -I tools/fuzz.py --seconds 60 --corpus c --crashes x --junit r.xml`. The weekly run moved to CiNim on 2026-12-27 (next paragraph); `fuzz.yml` has no schedule now and runs only by hand.

**One entry point (2026-12-20).** `python3 -I tools/fuzz.py --seconds N --corpus DIR --crashes DIR [--cache DIR] --junit FILE [--jobs J]` builds the two targets, fuzzes the client and the server for N/2 seconds each, keeps the corpus in `DIR/<target>/` (seeds when it is empty; merged at the end), writes a failing input to `--crashes`/`<target>/` and replays the saved ones first, and writes JUnit XML (one case for each target: `seconds_requested`, `seconds_measured`, `execs`, `corpus_files`). Exit 0 only if nothing failed and each target measured at least 90 % of its seconds. With `--cache DIR` (a folder that may be wiped at any time) the build of the targets and of the library for the seeds go to `DIR/build-fuzz` and `DIR/lib`, and nothing is built in the repository. `test/fuzz_entry_test.py` tests it against fake fuzzers (in CI). Run on 2026-12-20: four short runs of 40 s, see `CHANGELOG.md`. `fuzz.yml` (by hand only) still uses `test/fuzz/run.py`.

**The weekly run on CiNim (since 2026-12-27).** The trigger `fuzz-bearssl-weekly` of CiNim (Saturday 06:17 UTC, 3600 s, image `fuzz-nim` with clang 18, profile `sanitize`, one run at a time under the lock `fuzz`, the corpus kept in the cache `fuzz-bearssl-corpus-*`) runs `tools/fuzz.py`. First weekly run, id `s1_1k3gdj6rwj2` (told by the CiNim session on 2026-12-27, JUnit read with an XML parser there; not read by this repository's session): it waited for the lock from 06:17 and fuzzed from about 12:16 to 13:17 UTC; client 1801 s of 1800, 2 339 633 execs, 522 corpus files; server 1802 s of 1800, 1 675 532 execs, 512 files; 0 failures, no crash file; corpus restored 985 files, saved 1034. Earlier: a 600 s trial on 2026-12-25 (client 407 288 and server 306 628 execs, restored the 977 files imported from the Buildbot backup), and a 90 s trial on 2026-12-24. **Not run:** a second weekly run (growth of the corpus over weeks); the old Buildbot project `bearssl` (8 hours) is not part of this and is the owner's to keep or drop.

libFuzzer (clang 18, ASan + UBSan), client and server engines, build flag `BR_TLS13_FUZZ` (cryptographic checks off), seeds made by running a client and a server against each other (`test/fuzz`). A 10-minute trial run of about 4.5 million executions found no crash. The seed generator found a real bug (HelloRetryRequest with `renegotiation_info`), now fixed. **The 24 hour runs of 2026-11-20 and what they were** (read on 2026-11-21 16:00 from the machines; code of commit `e7a3fe6` for the first two and `f08786e` for the third, both before the fixes of [conformance.md](conformance.md)):

| Machine | Target | Run | Result |
|---|---|---|---|
| 192.168.100.77 | server, 2 workers | finished: 86 401 s | 15 530 581 runs in one worker's log; **no artifact** |
| 192.168.100.4 (hypervisor, `nice 19`) | client and server, 8 workers each | both finished: 86 401 s | all 8 jobs of each exited with code 0; **no artifact**. The two targets ran in one directory and wrote the same worker log files, so the numbers of runs cannot be given per target (a figure per target that this table had until 2026-11-26 was taken from those files and is withdrawn) |
| 192.168.100.85 | client, 2 workers | **stopped after about 18.8 hours**: the machine restarted (boot at 21:41 on 2026-11-20; the logs end at 19:02 and 19:08, the cause was not found) | about 10.3 and 12.5 million runs in the two workers' last lines; **no artifact**; the 24 hours were not reached |

So the gate "24 h without a finding" is met for the server (two machines) and for the client on the hypervisor (code `f08786e`); the client run of the first machine is short of 24 hours. These runs are of code that is older than the fixes of 2026-11-21.

**The 24 hour run of commit `0fa53ee`** (read on 2026-11-26; it finished after release `v0.6.1-tls13.1` was made): 192.168.100.4 (Xeon E5-2673 v3, 24 threads), both targets at the same time, 8 workers each, `nice 19`, binaries built with clang 18, from 2026-11-21 16:03 to 2026-11-22 16:03 (+02:00). All 8 jobs of each target exited with code 0 after 86 401 s, **no artifact** (no crash, timeout or out-of-memory file); the corpora ended with 16 388 (client) and 20 788 (server) files. As in the run before, the two targets wrote the same worker log files, so there is no number of runs per target (the surviving worker logs end between 9.5 and 13.5 million runs each). `test/fuzz/run.sh` gives each target its own log directory; these two runs were started with another script that did not.

**This is not the code of release `v0.6.1-tls13.1`.** The release also has commit `8af7ae2`, made after `0fa53ee`: it wipes the secrets when the handshake is over (`src/ssl/ssl_tls13_hs.c`, `src/ssl/ssl_engine.c`, `src/inner.h`). Neither this run nor the 10 minute run covered that change, and the fixes of the reassessment of 2026-11-22 ([conformance.md](conformance.md)) are newer still. (Until 2026-11-26 this page said that `0fa53ee` was the code of the release; that was wrong.)

The same commit `8af7ae2` broke the seed generator (`test/fuzz/mkseeds.sh` stopped with "cannot open a record", because it read the handshake secrets after the engine had wiped them), so the weekly `fuzz.yml` run of 2026-11-22 failed before it fuzzed. Fixed on 2026-11-26; the CI job `build` now makes the seeds, so a pull request that breaks them fails.

**Several handshake messages in a record, in the fuzzers (2026-12-09).** The seeds had no NewSessionTicket (the server in `seedgen` had no session cache), so no fuzz run could have found the stall of the engine on a record with two tickets (fixed in 0.6.1-tls13.4). `seedgen` now makes seeds with a cache, so the server sends a ticket, and writes the ticket twice in one record (`-nst2`), or the second copy split across two records (`-nstsplit`): 8 seeds per target (three suites, and the hybrid group). The target `fuzz_tls13.c` aborts when the engine has nothing to send, nothing to read, no room for a record, no error, is not closed, and bytes are left (in the input or in the record being read): the engine has stopped taking input. Run on 2026-12-09 (Linux x86-64, clang 18): with the code before the fix, the seeds `-nst2`, `-nstsplit` and the hybrid one abort; with the fix all seeds pass, and both targets ran 150 s from the seeds (about 68 000 and 97 000 runs): no artifact. **Not run:** a long run with the check (the weekly runs and the next 24 hour run take it from `master`).

**The hybrid group X25519MLKEM768 in the fuzzers (2026-12-08).** The configuration byte turns it on with bit `0x04` for the client and `0x40` for the server (`test/fuzz/fuzz_tls13.c`); ML-KEM keeps its cryptography, so the server needs a valid key from the input. `seedgen` makes 6 more seeds per target (three suites, mutual TLS, a resumption, a HelloRetryRequest for the group) and stops if a seed did not use the group. With them the seeds alone reach 1372 edges of the client (1097 without) and 1396 of the server (1189 without). The merge of the group (PR 30) had broken `test/fuzz/build.sh`, which compiled every file under `src/` one by one, the copy of mlkem-native included; it now leaves that copy out (it is built as one unit by `src/pq/mlkem768.c`). Run on 2026-12-08 (Linux x86-64, clang 18): the seeds, the fuzz build, and both targets for 3 minutes with 4 workers each (about 138 000 and 148 000 runs): no artifact. **Not run:** a long run with the group (the cluster's weekly runs and the next 24 hour run take it from `master`).

**The two 24 hour runs of 2026-11-26 to 28** (read on 2026-11-28), 192.168.100.4 (24 threads, a hypervisor with virtual machines running), `test/fuzz/run.sh` (each target has its own logs), both targets at the same time, `nice 19`, 86 400 s each:

| Code of `src`, `inc` | Workers per target | From, to (+02:00) | Target | Runs, all workers | Corpus at the end | Coverage (`cov` / `ft`) | Artifacts |
|---|---|---|---|---|---|---|---|
| `23a719e` (without the alerts) | 8 | 2026-11-26 23:32 to 11-27 23:32 | client | 61 633 090 | 17 755 | 1259 / 4138 | **none** |
| | | | server | 77 989 659 | 23 279 | 1251 / 4084 | **none** |
| `beea7d3` (with the alerts) | 4 | 2026-11-27 02:03 to 11-28 02:03 | client | 38 857 648 | 17 615 | 1301 / 4186 | **none** |
| | | | server | 37 483 359 | 22 381 | 1286 / 4143 | **none** |

All workers of both runs ran their full time; no line of a sanitizer error is in their logs. The first run began with 16 new seeds per target and the corpus of the run of `0fa53ee`; the second with 16 new seeds and a copy of the first one's corpus, taken while it ran. From 02:03 to 23:32 on 2026-11-27 the two runs shared the machine (24 workers on 24 threads, beside the virtual machines). The coverage figures are of different code and do not compare.

Neither of these two runs covers the changes of 2026-11-28; the next one covers part of them.

**The 24 hour run of commit `35dc0b2`** (read on 2026-11-29), `master` after the changes for [RFC 9846](rfc9846.md): 192.168.100.4, `test/fuzz/run.sh`, both targets at the same time, 8 workers each, `nice 19`, 86 400 s each, binaries built with clang 18, from 2026-11-28 13:38 to 11-29 13:38 (+02:00). It began with 16 new seeds per target and the corpus of the run of `beea7d3`.

| Target | Runs, all workers | Corpus at the end | Coverage (`cov` / `ft`) | Artifacts |
|---|---|---|---|---|
| client | 98 319 307 | 19 432 | 1311 / 4240 | **none** |
| server | 114 741 862 | 24 099 | 1272 / 4101 | **none** |

All 16 workers ran their full time; no line of a sanitizer error is in their logs.

This run does not cover the changes to ChangeCipherSpec, record versions and the empty list (commit `015ff1b`, `src/ssl/ssl_engine.c` and the server handshake; [conformance.md](conformance.md)): they were made on 2026-11-28 after it began. The next run covers them.

**The 24 hour run of commit `0302fe3`** (read on 2026-12-03), `master` with those changes: the same machine, script and settings as the run of `35dc0b2`, binaries built with clang 18, from 2026-11-29 15:25 to 11-30 15:25 (+02:00). It began with 16 new seeds per target and the corpus of the run of `35dc0b2`.

| Target | Runs, all workers | Corpus at the end | Coverage (`cov` / `ft`) | Artifacts |
|---|---|---|---|---|
| client | 90 990 635 | 20 176 | 1323 / 4282 | **none** |
| server | 112 029 546 | 24 960 | 1284 / 4147 | **none** |

All 16 workers ran their full time; no line of a sanitizer error is in their logs.

**The 24 hour run of commit `a100900`** (read on 2026-12-07), `master` after the pull request that added the checks of RFC 9846 (placement of extensions, `signature_algorithms_cert`, the limit on key updates, empty `application_data` inside a handshake): 192.168.100.4, `test/fuzz/run.sh` of that commit, both targets at the same time, 8 workers each, `nice 19`, 86 400 s each, binaries built with clang 18 on the workstation and copied, from 2026-12-05 14:43 to 12-06 14:44 (+02:00). It began with 21 new seeds per target (those of TLS 1.2 included) and the corpus of the run before it. It is the first long run with leak detection **on** (`detect_leaks=1`) and the first with seeds of the TLS 1.2 handshake.

| Target | Runs, all workers | Per worker | Corpus at the end | Coverage (`cov` / `ft`, last line of worker 0) | Artifacts |
|---|---|---|---|---|---|
| client | 93 285 430 | 11 134 008 to 12 460 074 | 26 098 | 1389 / 4457 | **none** |
| server | 91 863 807 | 7 487 389 to 13 408 398 | 32 320 | 1452 / 4626 | **none** |

The summary of `run.sh` (`run.out`) says for each target: 0 artifacts and 8 of 8 jobs finished. All 16 workers ran their full time (86 401 s); no line of a sanitizer error or of LeakSanitizer is in their logs. Not recorded: the exit status of `run.sh` itself. The server's slowest worker made 7.5 million runs and the fastest 13.4 million; the cause was not looked for. The sums are made of the "Done ... runs" line of each worker.

**The 24 hour run of commit `9e06e87`** (read on 2026-12-10 at 01:06 +02:00), `master` after pull request 28, the code of release `v0.6.1-tls13.2`: 192.168.100.4, `test/fuzz/run.sh` of that commit (leak detection on), both targets at the same time, 8 workers each, `nice 19`, 86 400 s each, binaries built with clang 18 on the workstation and copied, from 2026-12-08 20:37 to 12-09 20:37 (+02:00). It began with 20 new seeds per target (the seed of 3DES is gone) and the corpus of the run of `a100900`. It is **not** a run of the code of `0.6.1-tls13.3` (the group X25519MLKEM768, no seeds for it) or of `0.6.1-tls13.4` (the fix for several messages in a record, no seeds with tickets): those are not fuzzed for long yet.

| Target | Runs, all workers | Per worker | Corpus at the end | Coverage (`cov` / `ft`, last line of worker 0) | Artifacts |
|---|---|---|---|---|---|
| client | 76 546 792 | 8 355 421 to 11 371 892 | 28 033 | 1491 / 4826 | **none** |
| server | 80 446 439 | 7 934 434 to 11 960 347 | 33 874 | 1581 / 5019 | **none** |

`run.out` says for each target: 0 artifacts and 8 of 8 jobs finished. All 16 workers ran their full time (86 401 s); the 16 logs hold no line of a sanitizer error or of LeakSanitizer (searched for `ERROR`, `runtime error` and `LeakSanitizer`), and `artifacts-client` and `artifacts-server` are empty. The sums are made of the "Done ... runs" line of each worker. Not recorded: the exit status of `run.sh` itself.

**The 24 hour run of commit `66483aa`** (read on 2026-12-12 at 02:03 +02:00), `master` after pull request 41, the code of release `v0.6.1-tls13.4` (the same `src/` and `inc/`; the group X25519MLKEM768 and the fix for several messages in a record are in it): 192.168.100.4, `test/fuzz/run.sh` of that commit (leak detection on), both targets at the same time, 8 workers each, `nice 19`, 86 400 s each, binaries built with clang 18 on the workstation and copied, from 2026-12-11 01:50:58 to 12-12 about 01:51 (+02:00). It began with 34 seeds per target (made by `seedgen`, with the hybrid group, tickets in one record and tickets split across two records) and the corpus of the run of `9e06e87`. It is the first long run of the code of `0.6.1-tls13.3` and `0.6.1-tls13.4`.

| Target | Runs, all workers | Per worker | Corpus at the end | Coverage (`cov` / `ft`, last line of worker 0) | Artifacts |
|---|---|---|---|---|---|
| client | 73 487 339 | 8 055 648 to 10 138 670 | 29 766 | 1772 / 5333 | **none** |
| server | 49 163 560 | 5 072 112 to 7 501 941 | 35 267 | 1814 / 5388 | **none** |

`run.out` says for each target: 0 artifacts and 8 of 8 jobs finished. All 16 workers ran their full time (86 401 s); no log of the 16 holds a line with `ERROR`, `runtime error` or `LeakSanitizer`, and `artifacts-client` and `artifacts-server` are empty. The sums are made of the "Done ... runs" line of each worker. The server made fewer runs than the run of `9e06e87` (80 million before); the cause was not looked for (the machine runs other virtual machines, and the hybrid group makes a handshake slower). Not recorded: the exit status of `run.sh` itself, and which lines of `src/pq/` the corpus reached.

## Size and speed (2026-11-20, one machine)

| | upstream `7bea48e` | this fork |
|---|---|---|
| `libbearssl.a` | 1 027 992 B | 1 075 300 B |
| `client_basic` text (`-Os`, `--gc-sections`) | 116 625 B | 130 859 B (+12.2 %) |
| `server_basic` text | 111 839 B | 125 647 B (+12.3 %) |
| engine context | 3616 B | 6208 B (6024 B in `0.6.1-tls13.1`) |
| TLS 1.2 handshake, ECDHE-ECDSA-AES-128-GCM, 1000 runs | 1.334 ms | 1.334 ms |
| TLS 1.3 handshake, AES-128-GCM | not available | 1.086 ms (client 0.736, server 0.339) |
| TLS 1.2 with client authentication | 2.07 ms | 2.07 ms |
| TLS 1.3 with client authentication | not available | 1.833 ms |

Program: `test/bench_handshake.c`. Not measured: RSA keys, other machines, record throughput, memory use other than the context.

## RFC 9846 requirements, empty records, leak detection (2026-12-05)

Linux x86-64, gcc 13 and clang 18, the code of the pull request that adds this section, before its merge: the build with `-W -Wall -Werror`; `testcrypto all` and `testx509`, also under AddressSanitizer + UndefinedBehaviorSanitizer with leak detection **on** (gcc, alignment check off; `vm.mmap_rnd_bits` checked first); `interop_openssl13.sh` and `interop_server13.sh` (46 cases), also with that sanitizer build of `brssl` (no report); `tlsfuzzer/run.sh` (ok); all 57 tlsfuzzer scripts, 2168 probes passed and 759 failed; both fuzz targets for 5 minutes with 4 workers each, with leak detection (no artifact). Not run: a long fuzz run of this code; `test/ct_check.sh`.

## nim-grpc on the fork: size, memory, handshake time (2026-11-28)

Measured on 2026-11-28 on one machine: 13th Gen Intel Core i9-13900HX, Linux 6.8, gcc 13.3, Nim 2.4.0, `-d:release`, a desktop with other programs running (load average 3 to 7), nghttp2 linked statically. The fork's code is `master` `0302fe3`; it was **not repeated** on later commits.

| Name | nim-grpc | BearSSL |
|---|---|---|
| now | `origin/main` `a147b7f` (0.9.0) | nim-bearssl 0.3.1 as installed (upstream, TLS 1.2) |
| fork, 1.2 | the same | the same package with `src/` and `inc/` of the fork and `contrib/nim/nim-bearssl-tls13-sources.patch` |
| fork, 1.3 | the same plus `contrib/nim/nim-grpc-gtls-tls13.patch`, one hunk ported by hand | as "fork, 1.2" |

Replacing `src/` also drops the changes that nim-bearssl makes to upstream's C files (`csources.patch`).

**Size of the executable** (`tools/hsbench.nim`, client and server, stripped): as nim-grpc builds it 1 064 344 B now and 1 097 112 B with the fork (32 768 B, 3.1 % more; the same for 1.2 and 1.3); with `-ffunction-sections -Wl,--gc-sections` 687 384 B and 724 248 B (36 864 B, 5.4 % more).

**Memory**, resident per pair of established connections (client and server in one process), 2000 pairs, the same in three runs; one side is about half:

| | now | fork, 1.2 | fork, 1.3 |
|---|---|---|---|
| after the handshake | 70.4 KiB | 73.7 KiB | 73.7 KiB |
| after 16 000 bytes each way | 80.5 KiB | 85.5 KiB | 85.5 KiB |

Structures, in bytes: client context 3720 to 6312, server context 4128 to 6720, `br_ssl_session_parameters` 86 to 652; the I/O buffer (33 178) is unchanged.

**Time of a handshake**, client and server together, in memory (no sockets, no HTTP/2, no threads), pinned to one core. Each figure is the median of 7 runs, each the median of 300 handshakes; in brackets the lowest and highest run; microseconds. Negotiated: TLS 1.2 `0xC02B` or `0xC02F` (ECDHE, AES-128-GCM), TLS 1.3 `0x1301`. All resumed rows resumed 300 of 300, all full rows none.

| Case | now | fork, 1.2 | fork, 1.3 |
|---|---|---|---|
| EC P-256, full | 1026 (967-1162) | 1025 (993-1153) | 935 (906-1000) |
| EC P-256, resumed | 96 (88-115) | 106 (100-116) | 390 (366-533) |
| EC, mutual, full | 1640 (1532-1839) | 1604 (1555-1736) | 1475 (1426-1626) |
| EC, mutual, resumed | 98 (91-118) | 105 (98-119) | 407 (375-438) |
| RSA-2048, full | 1938 (1905-2423) | 1960 (1875-2119) | 1931 (1784-2040) |
| RSA, resumed | 101 (90-130) | 106 (100-136) | 392 (358-459) |
| RSA, mutual, full | 2571 (2435-2960) | 2608 (2393-2809) | 2510 (2266-2672) |
| RSA, mutual, resumed | 96 (92-107) | 108 (103-131) | 412 (356-447) |

- Full handshakes: no difference that stands out of the spread.
- Resumption with TLS 1.3 costs about 4 times that of TLS 1.2 (about 0.3 ms more for both ends). Expected: the fork resumes only with a new ECDHE exchange (`psk_dhe_ke`), which gives forward secrecy; resumption in TLS 1.2 has no public-key work.
- The ten or so microseconds more of "fork, 1.2" in the resumed rows are within or near the spread; the cause was not looked for.

**Tests of nim-grpc** (`tests/ttls.nim` only, the other test programs were not run): 54 pass with "now", 54 with "fork, 1.2", 51 with "fork, 1.3" and 3 fail. The three are a server certificate that must be refused (unknown CA, wrong name, wrong address): it **is refused**, but the caller gets "connection closed by peer" instead of the reason. In memory the client does record "certificate not signed by a trusted CA" and sends the alert `unknown_ca`; with TLS 1.2 it sends no alert. Probable cause, not confirmed: the adapter of nim-grpc reads the closed socket before it looks at the engine's error. Resumption, mutual too, passes.

Not measured: software AES against hardware AES; throughput; latency over a network, with HTTP/2 and a gRPC call; other CPUs; peak memory under concurrent handshakes; ChaCha20-Poly1305.

## Not run

`tlsfuzzer` against the client and conformance suites other than `tlsfuzzer`; non-OpenSSL HelloRetryRequest cookie; fuzzing of the TLS 1.2 handshake beyond its unprotected messages; servers other than OpenSSL, GnuTLS, Go and grpc-go; timing-leak measurements; interop on platforms other than Linux x86-64; a byte-for-byte replay of the server side of RFC 8448 (the signature salt and the server random are random, so only the client side can be replayed).

## Documentation checks

`python3 -I test/docs_check.py` (2026-11-20): runs the README try-it and compares its output, compares the usage blocks of [reference-brssl.md](reference-brssl.md) with the program, compiles and runs the sample client and server with TLS 1.3, and checks that every link between the documents points to a file that exists.

## Continuous integration

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (jobs `build` with gcc and clang and `-Werror`, `sanitizers`, `interop`, `t0`), `codeql.yml`, `dco.yml`, `dependency-review.yml`, `scorecard.yml`, `fuzz.yml` and `release.yml` were written on 2026-11-20. They have run on GitHub since 2026-11-20: `build` (gcc, clang), `sanitizers`, `t0`, CodeQL (`Analyze (c-cpp)`), `dco` and `dependency-review` passed on the pull requests that are now merged, and the release workflow passed on the tag `v0.6.1-tls13.0`. What was run by hand, with the same commands, on a copy of the tree (2026-11-20, Linux x86-64, gcc 13, clang 18): the build with `-W -Wall -Werror` with both compilers (no warning); `testcrypto all` and `testx509` normal and under AddressSanitizer + UndefinedBehaviorSanitizer (exit 0); `python3 -I test/docs_check.py` (205 checks, 0 failures); `sh test/interop_openssl13.sh`; `make T0` with no change in `src`; seeds, fuzz build and a 20 s run of both targets (0 artifacts). Not seen yet: a Scorecard result and a run of the weekly `fuzz.yml`.

**Jobs for ML-KEM (2026-12-11).** `ci.yml` has two more jobs. `pq-checks` installs Valgrind, builds OpenSSL 3.5.10 from its source release with `test/openssl35_build.py` (the SHA-256 of the archive is checked; the runner's own OpenSSL is 3.0, which has no ML-KEM), and runs `interop_openssl35_mlkem.py`, `mlkem_ct.py` and `mlkem_acvp.py --fetch`, each writing JUnit XML. `sbom` makes the SBOM the way `release.yml` does (syft and `.github/sbom_vendored.py`) and runs `spdx_check.py` on it with `pyspdxtools` 0.8.5. Since a release runs `ci.yml` first, a broken SBOM stops the release before it is signed. Run on 2026-12-11 (Linux x86-64, by hand): `openssl35_build.py` built OpenSSL 3.5.10 from the archive on the workstation in 28 s and refused another file with a wrong SHA-256; the interop test with that build, 9 of 9 pass without `LD_LIBRARY_PATH`. Run on GitHub on 2026-12-11 (the checks of pull request 42, run 48679307646, `ubuntu-24.04`): `pq-checks` passed in 3 min 21 s (the archive fetched from GitHub had the SHA-256 in the script; OpenSSL 3.5.10 built from it; 9 cases of the interop test, 50 of Valgrind, 80 of ACVP, none failed or skipped) and `sbom` passed in 22 s (3 cases: the SBOM of that tree and the two controls). **Not run:** the SHA-256 of the archive was taken from the copy that the maintainer downloaded and not compared with the checksum on the OpenSSL release page; `actionlint`; the two jobs are not among the required checks of `master`.

**Constant time under Valgrind (2026-12-19).** `test/ct_check.c` marks the secret inputs as undefined (a key, a seed, the plaintext) and calls the code; Valgrind's memcheck reports a branch or a memory address that depends on them (the method of ctgrind, or TIMECOP). `test/ct_check.py` builds the library and the harness for each compiler and optimisation level, runs each mode under Valgrind, reads the reports from its XML output (kind and frames), and writes JUnit XML. A mode must have no report. The four modes named `leak_` are the controls and must be reported: a branch on a secret byte, and the table-based `aes_big`, `aes_small` and `des_tab`, which are not constant-time on purpose; without them a clean result would mean nothing. Seen to fail (2026-12-19, gcc `-O2`): a table lookup indexed by the first key byte put into `br_chacha20_ct_run` is reported in `chacha20_ct` and `poly1305_ctmul`.

- **Run on 2026-12-19 (Linux x86-64, Valgrind 3.22.0):** gcc 13, `-O0`, `-O1`, `-O2`, `-O3` and `-Os`: 50 modes at each level, 0 reports, the 4 controls reported (251 cases with the one skipped; 43 seconds on a 32-thread machine).
- **Clang 18 (run 2026-12-27).** Before the value barrier (`CTBARRIER`, `src/inner.h`) clang at `-O1` and above had 63 of the 250 cases reported by Valgrind in the RSA private operations and the elliptic curve code; part were real branches on a secret made from masks (`CHANGELOG.md`, Security), part false reports of memcheck on the vectorised `br_ccopy`. With the barrier: 500 cases (gcc and clang 18, five levels), 0 reports, 0 skipped, JUnit read with an XML parser. The barrier costs about 4 to 5 % (RSA) and 8 % (EC) with clang -O3 (measured 2026-12-19, not repeated). This does not show the machine code of other compilers or versions is clean.
- **The length of a private key is public:** the RSA code skips the leading zero bytes of `p` and `q` with a branch, and takes the bit length of the factors from their value (`src/rsa/rsa_i31_priv.c`: "These lengths are not considered secret"). The harness therefore marks the first 4 bytes of `p` and `q` and the first byte of the other components as defined; it cannot see a branch on the value of those bytes.
- **Not covered:** the table-based AES and DES (`aes_big`, `aes_small`, `des_tab`: not constant-time by design, they are the controls), the key generation, the verification of public data, the record layer of TLS 1.2 with CBC (the padding check), the code of the TLS 1.3 handshake, and the signing of ECDSA, PSS and OAEP. The CI job runs on every pull request (job `ct-check`, JUnit `ct_check.xml`).
