#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Make the seed corpus of the fuzzing targets: a client engine and a server
engine run against each other and the records they exchange are written to
OUTDIR/client/seed-* and OUTDIR/server/seed-* (see seedgen.c). The seeds are
generated, not stored in the repository. Needs a built tree (make).

    python3 -I test/fuzz/mkseeds.py [outdir]      (default: build/seeds)

CC names the compiler (default cc); BUILD names the folder of the library
libbearssl.a (default build; the generator is built there too). Exit 0 if the
seeds were made.
"""

import os
import shlex
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def main():
    if len(sys.argv) > 2:
        sys.exit(__doc__)
    out = os.path.abspath(sys.argv[1] if len(sys.argv) == 2
                          else os.path.join(ROOT, "build", "seeds"))
    cc = shlex.split(os.environ.get("CC") or "cc")
    bdir = os.path.abspath(os.environ.get("BUILD") or os.path.join(ROOT, "build"))
    lib = os.path.join(bdir, "libbearssl.a")
    if not os.path.isfile(lib):
        print("FAIL  %s is missing (run make first)" % lib)
        return 2
    for t in ("client", "server"):
        os.makedirs(os.path.join(out, t), exist_ok=True)
    exe = os.path.join(bdir, "seedgen")
    r = subprocess.run(
        cc + ["-O1", "-I" + os.path.join(ROOT, "inc"),
              "-I" + os.path.join(ROOT, "src"),
              "-I" + os.path.join(ROOT, "test", "fuzz"),
              os.path.join(ROOT, "test", "fuzz", "seedgen.c"), lib, "-o", exe])
    if r.returncode != 0:
        print("FAIL  seedgen did not build")
        return 1
    r = subprocess.run([exe, out], cwd=ROOT)
    if r.returncode != 0:
        print("FAIL  seedgen exit %d" % r.returncode)
        return 1
    for t in ("client", "server"):
        if not os.listdir(os.path.join(out, t)):
            print("FAIL  no seeds in %s/%s" % (out, t))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
