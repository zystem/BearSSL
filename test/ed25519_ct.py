#!/usr/bin/env python3
"""Constant-time check of Ed25519 under Valgrind (memcheck, the method of
ctgrind): test/ed25519_ct.c marks the seed (the private key) as undefined,
and memcheck reports a branch or an address that depends on it.

For each compiler and optimisation level the harness is built from
src/ec/ed25519_i31.c (the i31 functions, SHA-512 and the rest come from
build/libbearssl.a, as built by make) and run in three modes: pubkey and
sign must run without a report; "leak" branches on a byte of the seed on
purpose and must be reported (the control that shows the check can see a
leak: without it a clean result means nothing). Results are written as
JUnit XML (-o FILE).

    python3 -I test/ed25519_ct.py [-o ed25519_ct.xml] [--cc gcc,clang-18]
                                  [--opt O0,O1,O2,O3,Os]

Needs valgrind, the headers valgrind/memcheck.h and a built tree (make).
Without them the cases are written as skipped and the exit code is 1
(ALLOW_MISSING=1: 0).
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXIT_CODE = 99
MODES = ("pubkey", "sign")


def build(cc, opt, out):
    cmd = [cc, "-" + opt, "-g",
           "-I" + os.path.join(ROOT, "inc"), "-I" + os.path.join(ROOT, "src"),
           os.path.join(ROOT, "test", "ed25519_ct.c"),
           os.path.join(ROOT, "src", "ec", "ed25519_i31.c"),
           os.path.join(ROOT, "build", "libbearssl.a"), "-o", out]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode == 0, r.stderr[-1500:]


def run(binary, mode):
    r = subprocess.run(
        ["valgrind", "-q", "--error-exitcode=%d" % EXIT_CODE,
         "--track-origins=yes", binary, mode],
        capture_output=True, text=True, timeout=900)
    return r.returncode, r.stdout + r.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default="ed25519_ct.xml", help="JUnit file")
    ap.add_argument("--cc", default="gcc,clang-18")
    ap.add_argument("--opt", default="O0,O1,O2,O3,Os")
    args = ap.parse_args()

    cases = []   # (name, ok (True/False/None = skipped), text)
    have = (shutil.which("valgrind") is not None and os.path.exists(
        "/usr/include/valgrind/memcheck.h") and os.path.exists(
        os.path.join(ROOT, "build", "libbearssl.a")))
    if not have:
        cases.append(("all cases", None,
                      "valgrind, valgrind/memcheck.h or build/libbearssl.a is missing"))
    else:
        work = tempfile.mkdtemp(prefix="ed25519_ct.")
        try:
            for cc in args.cc.split(","):
                if shutil.which(cc) is None:
                    cases.append(("%s: all cases" % cc, None,
                                  "%s is not installed" % cc))
                    continue
                for opt in args.opt.split(","):
                    b = os.path.join(work, "%s-%s" % (cc, opt))
                    ok, err = build(cc, opt, b)
                    if not ok:
                        cases.append(("%s -%s: build" % (cc, opt), False, err))
                        continue
                    for mode in MODES:
                        rc, out = run(b, mode)
                        good = rc == 0 and (mode + " ok") in out
                        cases.append(("%s -%s: %s, no report" % (cc, opt, mode),
                                      good, "exit %d\n%s" % (rc, out[-1500:])))
                    rc, out = run(b, "leak")
                    seen = (rc == EXIT_CODE and "depends on uninitialised"
                            in out)
                    cases.append(("%s -%s: control (a branch on a secret byte "
                                  "is reported)" % (cc, opt), seen,
                                  "exit %d\n%s" % (rc, out[-1500:])))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    suite = ET.Element("testsuite", name="ed25519_ct")
    failures = skipped = 0
    for name, ok, text in cases:
        tc = ET.SubElement(suite, "testcase", classname="ed25519_ct", name=name)
        if ok is None:
            ET.SubElement(tc, "skipped", message=text)
            skipped += 1
        elif not ok:
            ET.SubElement(tc, "failure", message="wrong result").text = text
            failures += 1
        else:
            ET.SubElement(tc, "system-out").text = text
    suite.set("tests", str(len(cases)))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    ET.ElementTree(suite).write(args.o, encoding="utf-8",
                                xml_declaration=True)
    for name, ok, text in cases:
        print("%-4s %s" % ({None: "SKIP", True: "ok"}.get(ok, "FAIL"), name))
        if ok is False:
            print(text)
    if have:
        v = subprocess.run(["valgrind", "--version"], capture_output=True,
                           text=True).stdout.strip()
        print("tool: %s" % v)
    print("%d cases, %d failed, %d skipped (results: %s)" % (
        len(cases), failures, skipped, args.o))
    if failures:
        return 1
    if skipped and os.environ.get("ALLOW_MISSING") != "1":
        print("FAIL  a tool is missing (ALLOW_MISSING=1 to allow it)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
