#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Build the fuzzing targets for ClusterFuzzLite. From the root of the
repository, with the environment of the ClusterFuzzLite builder:

    python3 -I test/fuzz/cflite_build.py OUTDIR

Writes OUTDIR/fuzz_client and OUTDIR/fuzz_server (built by build.py with clang,
libFuzzer and the sanitizer named by SANITIZER, "address" or "undefined"; the
other flags of the builder's environment are not used, build.py sets its own) and the seed corpus
of each as OUTDIR/fuzz_<name>_seed_corpus.zip (made by mkseeds.py).
Exit 0 if all was made.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def run(args, env):
    r = subprocess.run([sys.executable, "-I"] + args, cwd=ROOT, env=env)
    return r.returncode


def main():
    if len(sys.argv) != 2 or not sys.argv[1] or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    out = os.path.abspath(sys.argv[1])
    os.makedirs(out, exist_ok=True)
    env = dict(os.environ)
    for k in ("CFLAGS", "CXXFLAGS", "LDFLAGS", "LIB_FUZZING_ENGINE"):
        env.pop(k, None)
    env["CC"] = "clang"
    san = env.get("SANITIZER", "address")
    if san not in ("address", "undefined"):
        print("FAIL  SANITIZER must be address or undefined, not " + san)
        return 1
    env["FUZZ_SANITIZERS"] = san
    # the library the seed generator links with is built without sanitizers
    r = subprocess.run(["make", "-j%d" % (os.cpu_count() or 1), "CC=clang",
                        "build/libbearssl.a"], cwd=ROOT, env=env)
    if r.returncode:
        print("FAIL  make of the library")
        return 1
    with tempfile.TemporaryDirectory() as seeds:
        if run(["test/fuzz/mkseeds.py", seeds], env):
            return 1
        if run(["test/fuzz/build.py", os.path.join(ROOT, "build-fuzz")], env):
            return 1
        for t in ("client", "server"):
            shutil.copy2(os.path.join(ROOT, "build-fuzz", "fuzz_" + t),
                         os.path.join(out, "fuzz_" + t))
            z = os.path.join(out, "fuzz_%s_seed_corpus.zip" % t)
            with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
                for n in sorted(os.listdir(os.path.join(seeds, t))):
                    zf.write(os.path.join(seeds, t, n), n)
    print("made fuzz_client, fuzz_server and their seed corpora in " + out)
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main())
