#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Checks with MemorySanitizer that no branch and no memory index of
br_ecdsa_i15_bits2int() and br_ecdsa_i31_bits2int() depends on their input,
which is the secret nonce when they are used for a signature
(test/ct_bits2int.c marks the input as uninitialized; MemorySanitizer stops at
any branch or index that depends on it).

For each optimisation level the harness is built with clang and run twice:
`ct_bits2int leak` branches on the input on purpose and must be reported (a
control: without it a clean result would mean nothing); `ct_bits2int` must run
with no report. Passing or returning a secret is not a leak, hence
-fno-sanitize-memory-param-retval. The value barrier of src/inner.h is left out
(-DBR_NO_CTBARRIER): MemorySanitizer reports a secret input of its asm statement.
So this checks the plain code of the two functions, not the barrier.

    python3 -I test/ct_bits2int_check.py [-o ct_bits2int.xml] [--cc clang]
                                         [--opt O1,O2,Os]

Results are JUnit XML. The exit code is 0 only when every case passed. Without
clang (or MemorySanitizer) the cases are written as skipped and the exit code
is 1 (ALLOW_MISSING=1: 0). Checks what clang does before code generation: not
the machine code of a release build, and not the time taken. MemorySanitizer
does not follow carries, so a secret that reaches a bit only through a carry or
a borrow can be missed.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from junit_util import write_junit  # noqa: E402

SOURCES = [
    "test/ct_bits2int.c",
    "src/ec/ec_secp256r1.c", "src/ec/ec_secp384r1.c", "src/ec/ec_secp521r1.c",
    "src/ec/ecdsa_i15_bits.c", "src/ec/ecdsa_i31_bits.c",
    "src/int/i15_bitlen.c", "src/int/i15_decode.c", "src/int/i15_rshift.c",
    "src/int/i31_bitlen.c", "src/int/i31_decode.c", "src/int/i31_rshift.c",
]


def run(argv, **kw):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, check=False, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default="ct_bits2int.xml", help="JUnit file")
    ap.add_argument("--cc", default="clang")
    ap.add_argument("--opt", default="O1,O2,Os")
    args = ap.parse_args()
    opts = [o for o in args.opt.split(",") if o]
    cc = shutil.which(args.cc)
    cases = []
    if cc is None:
        for o in opts:
            cases.append(("bits2int -" + o, None, "%s not found" % args.cc))
    else:
        with tempfile.TemporaryDirectory() as work:
            exe = os.path.join(work, "ct")
            for o in opts:
                argv = [cc, "-" + o, "-g", "-fsanitize=memory",
                        "-fno-sanitize-memory-param-retval", "-DBR_NO_CTBARRIER",
                        "-I" + os.path.join(ROOT, "src"),
                        "-I" + os.path.join(ROOT, "inc"), "-o", exe]
                argv += [os.path.join(ROOT, s) for s in SOURCES]
                built = run(argv)
                if built.returncode != 0:
                    cases.append(("bits2int -" + o, False,
                                  "build failed:\n" + built.stdout[-2000:]))
                    continue
                control = run([exe, "leak"])
                if control.returncode == 0:
                    cases.append(("bits2int -" + o, False,
                                  "the control (a branch on the input) was not "
                                  "reported: the tool does not see a branch on a secret"))
                    continue
                result = run([exe])
                ok = result.returncode == 0 and "ct_bits2int: ok" in result.stdout
                cases.append(("bits2int -" + o, ok,
                              "" if ok else result.stdout[-2000:]))
    failures, skipped = write_junit(args.o, "ct_bits2int_check", cases)
    for name, ok, text in cases:
        if ok is False:
            print("FAIL  %s\n%s" % (name, text))
    print("%d checks, %d failed, %d skipped (results: %s)"
          % (len(cases), failures, skipped, args.o))
    if failures:
        return 1
    if skipped and os.environ.get("ALLOW_MISSING") != "1":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
