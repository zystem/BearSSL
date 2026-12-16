# Building, and where the dependencies come from

*Kind: how-to and reference.*

## Build

Needs a C99 compiler (gcc or clang) and `make`. No other library: BearSSL uses only the C library. On Linux:

```bash
make
```

This builds `build/libbearssl.a`, `build/libbearssl.so`, the tool `build/brssl` and the test programs `build/testcrypto`, `build/testx509` and `build/testspeed`. `make clean` removes `build/`. Other platforms: the files in `conf/` (see the upstream notes in [README.txt](../README.txt)). The compiler flags are in `conf/Unix.mk` (`-W -Wall -Os -fPIC`); CI builds with `-Werror` as well.

Optional, only if you change the handshake: the files `src/ssl/ssl_hs_*.c` are generated from `src/ssl/*.t0` by the T0 compiler (`make T0`), which needs Mono (`mono-devel`, for `mono-csc`). The generated C is committed, so a normal build does not need Mono, and CI checks that the committed C equals what the sources give. `T0Comp.exe` is built by the Makefile and is not stored in the repository.

Tests and checks, each with its prerequisites: [CONTRIBUTING.md](../CONTRIBUTING.md) and [testing.md](testing.md).

## Dependencies: how they are chosen, obtained and tracked

| Dependency | Needed for | How it is chosen and tracked |
|---|---|---|
| a C compiler and `make` | build | any compiler that supports C99; CI builds with gcc and clang of the GitHub runner image |
| the C library | build and run | no BearSSL code beyond `memcpy`, `memset`, `memcmp`, `strlen`; no `malloc` in the library |
| Mono (`mono-devel`) | regenerating the handshake (`make T0`) | not shipped, not needed to build; a maintainer's tool; CI installs the runner's package |
| OpenSSL, GnuTLS, Go | interoperability tests only | not linked; the test scripts call the programs found on the machine; CI uses the runner's packages |
| clang with libFuzzer | fuzzing only | not needed to build |
| mlkem-native v2.1.0 (ML-KEM-768) | X25519MLKEM768 only (`src/pq/`); not linked unless a program calls `br_ssl_engine_set_tls13_mlkem768()` | copied without change from its release archive (`src/pq/VERSION`, `SHA256SUMS`, checked by `test/pq_check.py`); license Apache-2.0 OR ISC OR MIT; a newer release or an advisory is found by the weekly workflow `vendored.yml`; listed in the SBOM of a release; updated by hand |
| GitHub Actions | CI and releases | every action is pinned by commit SHA; Dependabot (`.github/dependabot.yml`) proposes updates weekly; Dependency Review checks each pull request |

The library has **one piece of third-party code**, mlkem-native, in the table above; the other primitives (hashes, AES, ChaCha20, Poly1305, EC, RSA) are part of the repository. New dependencies of the library are not accepted unless there is no alternative; a change that adds one says why in the pull request, and updates this table. Upstream's changes to the code that this fork shares are merged by hand ([explanation-security-status.md](explanation-security-status.md)). There is no package manifest (`go.mod`, `package.json`): the list above is the dependency list.

## Build variables, debug information, repeatable builds

- `CC`, `CFLAGS`, `LDFLAGS` and `BUILD` (the output directory, default `build`) are ordinary `make` variables: `make CC=clang CFLAGS="-W -Wall -g -O1 -fPIC"` builds with them, and the CI uses this for the warning, sanitizer and coverage builds. What you pass replaces the default `-W -Wall -Os -fPIC`, so add `-g` if you want debug information; the default build has none, and nothing in the Makefile strips a binary.
- One `make` builds the whole tree; there are no recursive makefiles.
- **Repeatable**: on 2026-12-14 two builds of the tree at commit `3ebdd09`, in two different directories (one with a longer name), with gcc 13.3.0 (Ubuntu 24.04) and the default flags, gave a `build/libbearssl.a`, a `build/brssl` and a `build/libbearssl.so` with the same SHA-256 each. The same check on 2026-11-20 covered the first two files. Not run: other compilers or machines, and the generated handshake code needs Mono only for `make T0`, which is not part of this check.
- There is no `make install`: you copy `inc/` and the library, or compile the sources into your project ([../README.md](../README.md), "Ways to install"). To get a build for development in a minute, follow the try-it there.
