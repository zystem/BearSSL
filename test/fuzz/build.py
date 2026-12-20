#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Build the fuzzing targets with clang and libFuzzer (AddressSanitizer and
UndefinedBehaviorSanitizer with all its checks, alignment and function type
included, which aborts on a finding). From the root of the repository:

    python3 -I test/fuzz/build.py [outdir]

Produces outdir/fuzz_client and outdir/fuzz_server (default: build-fuzz).
CC selects the compiler (default: clang, or clang-18 if that is all there is).
FUZZ_SANITIZERS selects the sanitizers (default address,undefined; ClusterFuzzLite
builds each of "address" and "undefined" alone: its build check refuses both).
Objects that are up to date are not built again. Exit 0 if all was built.
"""

import concurrent.futures
import os
import shlex
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SANITIZERS = os.environ.get("FUZZ_SANITIZERS") or "address,undefined"
if SANITIZERS not in ("address,undefined", "address", "undefined"):
    sys.exit("FUZZ_SANITIZERS must be address,undefined, address or undefined")
FLAGS = ["-g", "-O1", "-fno-omit-frame-pointer",
         "-fsanitize=" + SANITIZERS + ",fuzzer-no-link",
         "-fno-sanitize-recover=undefined", "-DBR_TLS13_FUZZ",
         "-Isrc", "-Iinc"]


def files(top, suffix):
    for d, _, names in os.walk(top):
        for n in sorted(names):
            if n.endswith(suffix):
                yield os.path.join(d, n)


def main():
    if len(sys.argv) > 2 or sys.argv[1:] in (["-h"], ["--help"]):
        sys.exit(__doc__)
    out = sys.argv[1] if len(sys.argv) == 2 else "build-fuzz"
    if not out or out.startswith("-"):
        sys.exit("the output directory must not be empty or start with '-'")
    cc = shlex.split(os.environ.get("CC") or "")
    if not cc:
        cc = ["clang"] if shutil.which("clang") else ["clang-18"]
    out = os.path.abspath(out)
    os.chdir(ROOT)
    objdir = os.path.join(out, "obj")
    os.makedirs(objdir, exist_ok=True)
    newest_header = max(os.path.getmtime(h)
                        for top in ("inc", "src") for h in files(top, ".h"))
    # the copy of mlkem-native is built as one unit by src/pq/mlkem768.c
    sources = [f for f in files("src", ".c")
               if not f.startswith(os.path.join("src", "pq", "mlkem-native") + os.sep)]

    def compile_one(src):
        obj = os.path.join(objdir, src.replace(os.sep, "_")[:-2] + ".o")
        if (os.path.exists(obj) and os.path.getmtime(obj) >= os.path.getmtime(src)
                and os.path.getmtime(obj) >= newest_header):
            return None
        r = subprocess.run(cc + FLAGS + ["-c", src, "-o", obj])
        return src if r.returncode else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        failed = [s for s in ex.map(compile_one, sources) if s]
    if failed:
        print("FAIL  not built: " + " ".join(failed))
        return 1
    objs = sorted(os.path.join(objdir, n) for n in os.listdir(objdir)
                  if n.endswith(".o"))
    for t in ("client", "server"):
        r = subprocess.run(cc + FLAGS + ["-fsanitize=fuzzer", "-DFUZZ_" + t.upper(),
                           "-Itest/fuzz", "test/fuzz/fuzz_tls13.c"] + objs +
                           ["-static-libstdc++", "-static-libgcc",
                            "-o", os.path.join(out, "fuzz_" + t)])
        if r.returncode:
            print("FAIL  fuzz_%s was not linked" % t)
            return 1
    print("built %s/fuzz_client and %s/fuzz_server" % (out, out))
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main())
