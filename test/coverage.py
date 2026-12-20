#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Coverage of src/ (gcov) by testcrypto, testx509 and the interoperability
scripts (the peers that are installed: openssl, and gnutls and go if there).

    python3 -I test/coverage.py [-o FILE.xml]

  MIN=90      lowest accepted percentage of the lines of the whole of src/
  MINB=80     lowest accepted percentage of the branches of the whole of src/
  MIN13=90    lowest accepted percentage of the lines of the TLS 1.3 C files
  MINB13=65   lowest accepted percentage of the branches of the TLS 1.3 C files
(environment variables). The TLS 1.3 C code is src/ssl/ssl_tls13_*.c and
src/ssl/ssl_rec13_*.c; a branch counts when it was taken at least once. The
handshake itself is written in T0 and compiled to a table that gcov cannot
see into: the handshake paths are covered by the tests (loopback, tamper,
session, HRR) and by the interop scripts, not by a number.
Builds in build-cov/ (ignored by git), prints the numbers, exits 1 below a
floor, 2 if a test or the build failed. -o writes the floors as JUnit XML.
"""

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
from junit_util import write_junit  # noqa: E402

T13 = re.compile(r"ssl_tls13_|ssl_rec13_")


def parse(text):
    """The totals from the output of gcov -b -n: the same sums as before."""
    tot = ex = l13 = e13 = bt = be = bta = bea = 0.0
    c13, n13, b13 = {}, {}, {}
    f = ""
    for line in text.splitlines():
        if line.startswith("File"):
            f = line.split()[1].replace("'", "")
        elif line.startswith("Lines executed"):
            m = re.match(r"Lines executed:([0-9.]+)% of (\d+)", line)
            p, n = float(m.group(1)), int(m.group(2))
            if f.startswith("src/"):
                tot += n
                ex += n * p / 100
            if T13.search(f):
                l13 += n
                e13 += n * p / 100
                c13[f], n13[f] = p, n
        elif line.startswith("Taken at least once"):
            m = re.match(r"Taken at least once:([0-9.]+)% of (\d+)", line)
            p, n = float(m.group(1)), int(m.group(2))
            if f.startswith("src/"):
                bta += n
                bea += n * p / 100
            if T13.search(f):
                bt += n
                be += n * p / 100
                b13[f] = p
    return tot, ex, l13, e13, bt, be, c13, n13, b13, bta, bea


def run(cmd, env, cwd=ROOT, quiet=True):
    out = subprocess.DEVNULL if quiet else None
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=out).returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", dest="xml")
    a = ap.parse_args()
    mn = float(os.environ.get("MIN", "90"))
    mnb = float(os.environ.get("MINB", "80"))
    mn13 = float(os.environ.get("MIN13", "90"))
    mnb13 = float(os.environ.get("MINB13", "65"))
    env = dict(os.environ, LC_ALL="C")
    shutil.rmtree(os.path.join(ROOT, "build-cov"), ignore_errors=True)
    steps = [
        ["make", "BUILD=build-cov", "CFLAGS=-W -Wall -O0 -fPIC --coverage",
         "LDFLAGS=--coverage"],
        ["build-cov/testcrypto", "all"],
        ["build-cov/testx509"],
        [sys.executable, "-I", "test/interop_openssl13.py", "build-cov/brssl"],
        [sys.executable, "-I", "test/interop_server13.py", "build-cov/brssl"],
    ]
    for s in steps:
        if run(s, env):
            print("FAIL  %s" % " ".join(s))
            return 2
    objs = sorted(glob.glob(os.path.join(ROOT, "build-cov", "obj", "*.gcda")))
    r = subprocess.run(["gcov", "-b", "-n"] + [os.path.basename(o) for o in objs],
                       cwd=os.path.join(ROOT, "build-cov", "obj"), env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    (tot, ex, l13, e13, bt, be, c13, n13, b13, bta,
     bea) = parse(r.stdout.decode("latin-1"))
    if not tot or not l13 or not bt:
        print("FAIL  gcov gave no numbers")
        return 2
    pc, p13, pb = 100 * ex / tot, 100 * e13 / l13, 100 * be / bt
    pba = 100 * bea / bta if bta else 0.0
    print("src/: %d lines, %.0f run, %.1f%%" % (tot, ex, pc))
    print("src/: %.1f%% of %d branches taken at least once" % (pba, bta))
    for f in sorted(c13):
        print("  %-28s lines %5.1f%% of %d, branches %5.1f%%"
              % (f, c13[f], n13[f], b13.get(f, 0.0)))
    print("TLS 1.3 C files: %d lines, %.1f%%" % (l13, p13))
    print("TLS 1.3 C files: %.1f%% of %d branches taken at least once" % (pb, bt))
    checks = [("lines of src/", pc, mn), ("branches of src/", pba, mnb),
              ("lines of the TLS 1.3 code", p13, mn13),
              ("branches of the TLS 1.3 C files", pb, mnb13)]
    cases = []
    for name, v, floor in checks:
        ok = v >= floor
        if not ok:
            print("FAIL: %s below %g%%" % (name, floor))
        cases.append((name, ok, "%.1f%% (floor %g%%)" % (v, floor)))
    if a.xml:
        write_junit(a.xml, "coverage", cases)
    return 0 if all(c[1] for c in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
