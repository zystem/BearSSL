#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Constant-time check of the secret-dependent code of BearSSL under Valgrind
(memcheck, the method of ctgrind, also called TIMECOP): test/ct_check.c marks
the secret inputs (keys, seeds, plaintext) as undefined, and memcheck reports a
branch or a memory address that depends on them.

For each compiler and optimisation level the whole library and the harness
are built, and each mode of the harness (an algorithm and its
implementation) is run under Valgrind. A mode must run with no report. The
modes named leak_* are the controls and must be reported: they branch on a
secret byte, or use the table-based AES and DES, which are not constant-time
on purpose; without them a clean result would mean nothing.

The report is read from Valgrind's XML output (kind and frames of each
error), never from its text. Results are written as JUnit XML (-o FILE).

    python3 -I test/ct_check.py [-o ct_check.xml] [--cc gcc,clang-18]
                                [--opt O0,O1,O2,O3,Os] [--modes a,b]

Needs valgrind and the headers valgrind/memcheck.h. Without them the cases
are written as skipped and the exit code is 1 (ALLOW_MISSING=1: 0).

Not covered: the code that is not constant-time by design (the table-based
AES and DES, the "small" and "big" variants), the verification of public
data, the key generation, and the record layer of TLS 1.2 with CBC.
"""

import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
from junit_util import write_junit  # noqa: E402

CONTROL_PREFIX = "leak_"


def build(cc, opt, work):
    """Build the library and the harness; return (ok, text, harness path)."""
    bdir = os.path.join(work, "%s-%s" % (cc, opt))
    lib = os.path.join(bdir, "libbearssl.a")
    r = subprocess.run(
        ["make", "-C", ROOT, "-j%d" % (os.cpu_count() or 2), "BUILD=" + bdir,
         "CC=" + cc, "CFLAGS=-W -Wall -g -" + opt, lib],
        capture_output=True, text=True)
    if r.returncode:
        return False, (r.stdout + r.stderr)[-1500:], None
    exe = os.path.join(bdir, "ct_check")
    r = subprocess.run(
        [cc, "-" + opt, "-g", "-W", "-Wall", "-I" + os.path.join(ROOT, "inc"),
         "-I" + os.path.join(ROOT, "src"),
         os.path.join(ROOT, "test", "ct_check.c"), lib, "-o", exe],
        capture_output=True, text=True)
    if r.returncode:
        return False, r.stderr[-1500:], None
    return True, "", exe


def list_modes(exe):
    r = subprocess.run([exe, "list"], capture_output=True, text=True)
    return r.stdout.split()


def run_mode(exe, mode, xml_path):
    """Run one mode under Valgrind; return (exit code, [errors]) where an
    error is (kind, what, [frames])."""
    r = subprocess.run(
        ["valgrind", "-q", "--track-origins=yes",
         "--expensive-definedness-checks=yes", "--xml=yes",
         "--xml-file=" + xml_path, exe, mode],
        capture_output=True, text=True, timeout=1800)
    errors = []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        # a Valgrind that died leaves no complete file: that is a failure
        return r.returncode, None
    for e in root.iter("error"):
        kind = (e.findtext("kind") or "?")
        what = (e.findtext("what") or e.findtext("xwhat/text") or "")
        frames = []
        stack = e.find("stack")
        if stack is not None:
            for fr in stack.findall("frame")[:4]:
                frames.append("%s (%s:%s)" % (
                    fr.findtext("fn") or "?", fr.findtext("file") or "?",
                    fr.findtext("line") or "?"))
        errors.append((kind, what, frames))
    return r.returncode, errors


def judge(mode, rc, errors):
    """(ok, text) for one mode."""
    if errors is None:
        return False, "Valgrind left no complete XML result (exit %d)" % rc
    control = mode.startswith(CONTROL_PREFIX)
    if rc != 0:
        return False, "the harness exited with %d" % rc
    if control:
        return (len(errors) > 0,
                "%d reports (the control must be reported)" % len(errors))
    if errors:
        k, what, frames = errors[0]
        return False, ("%d reports; the first: %s: %s\n  %s" % (
            len(errors), k, what, "\n  ".join(frames)))
    return True, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default="ct_check.xml", help="JUnit file")
    ap.add_argument("--cc", default="gcc,clang-18")
    ap.add_argument("--opt", default="O0,O1,O2,O3,Os")
    ap.add_argument("--modes", default="", help="only these modes")
    ap.add_argument("--not-run", action="append", default=[],
                    metavar="CC=REASON",
                    help="a compiler that is not run on purpose, and why: it "
                    "is written into the result as skipped, and the exit "
                    "code is not changed (a missing tool still fails it)")
    args = ap.parse_args()

    cases = []   # (name, ok (True/False/None = skipped), text)
    by_choice = 0
    have = (shutil.which("valgrind") is not None and os.path.exists(
        "/usr/include/valgrind/memcheck.h"))
    if not have:
        cases.append(("all cases", None,
                      "valgrind or valgrind/memcheck.h is not installed"))
    else:
        work = tempfile.mkdtemp(prefix="ct_check.")
        try:
            for cc in args.cc.split(","):
                if shutil.which(cc) is None:
                    cases.append(("%s: all cases" % cc, None,
                                  "%s is not installed" % cc))
                    continue
                for opt in args.opt.split(","):
                    ok, err, exe = build(cc, opt, work)
                    if not ok:
                        cases.append(("%s -%s: build" % (cc, opt), False, err))
                        continue
                    modes = list_modes(exe)
                    if args.modes:
                        modes = [m for m in modes if m in args.modes.split(",")]
                    if not modes:
                        cases.append(("%s -%s: modes" % (cc, opt), False,
                                      "the harness lists no mode"))
                        continue
                    with concurrent.futures.ThreadPoolExecutor(
                            max_workers=min(8, os.cpu_count() or 2)) as pool:
                        futs = {
                            m: pool.submit(run_mode, exe, m, os.path.join(
                                work, "%s-%s-%s.xml" % (cc, opt, m)))
                            for m in modes}
                        for m in modes:
                            rc, errors = futs[m].result()
                            good, text = judge(m, rc, errors)
                            cases.append(("%s -%s: %s" % (cc, opt, m), good, text))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    for item in args.not_run:
        cc, _, reason = item.partition("=")
        cases.append(("%s: all cases (not run)" % cc, None, reason or "not run"))
        by_choice += 1

    failures, skipped = write_junit(args.o, "ct_check", cases)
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
    if skipped - by_choice and os.environ.get("ALLOW_MISSING") != "1":
        print("FAIL  a tool is missing (ALLOW_MISSING=1 to allow it)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
