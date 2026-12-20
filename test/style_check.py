#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""The coding standard (CONTRIBUTING.md) for the C files this fork added: tabs
for indentation (a space is allowed only before the "*" of a comment), no
trailing white space, no line over 100 columns once a tab counts 8. The files
taken from upstream are not checked: they have 326 files with trailing white
space and upstream never enforced it.

Also: no binary file is tracked in git, and the test-only bypass of the
cryptographic checks (BR_TLS13_FUZZ) is not switched on by the build files or by
the workflows that build the release.

    python3 -I test/style_check.py [-o style_check.xml]

One case of the JUnit XML file for each C file and one for each of the two other
checks. Exit 0 if all is well.
"""

import argparse
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from junit_util import write_junit  # noqa: E402

PATTERNS = [
    "inc/bearssl_tls13.h", "inc/bearssl_kem.h", "src/pq/mlkem768.c",
    "src/pq/mlkem_config.h", "src/ssl/ssl_engine_mlkem.c",
    "src/ssl/ssl_rec13_*.c", "src/ssl/ssl_tls13_*.c", "test/fuzz/*.c",
    "test/resume_client.c", "test/bench_handshake.c", "test/bench_resources.c",
]
# a file named here must exist even if no pattern matches (a glob with no match
# is an error too: a renamed file must not drop out of the check)
RELEASE_BUILD_FILES = ["Makefile", "mk", "conf", ".github/workflows/ci.yml",
                       ".github/workflows/release.yml"]


def git_files(*paths):
    r = subprocess.run(["git", "-C", ROOT, "ls-files", "-z", "--", *paths],
                       capture_output=True, check=True)
    return [f.decode() for f in r.stdout.split(b"\0") if f]


def check_c_file(path):
    problems = []
    with open(os.path.join(ROOT, path), "rb") as f:
        data = f.read().decode("utf-8", errors="replace")
    spaces, trailing, long_ = [], [], []
    for n, line in enumerate(data.split("\n"), 1):
        if re.match(r" +[^ *]", line):
            spaces.append(n)
        if re.search(r"[ \t]+$", line):
            trailing.append(n)
        if len(line.expandtabs(8)) > 100:
            long_.append(n)
    for what, lines in (("indented with spaces", spaces),
                        ("trailing white space", trailing),
                        ("line longer than 100 columns", long_)):
        if lines:
            problems.append("%s: %s (lines %s%s)" % (
                path, what, ", ".join(map(str, lines[:3])),
                ", ..." if len(lines) > 3 else ""))
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default="style_check.xml", help="JUnit file")
    args = ap.parse_args()
    cases = []
    for pat in PATTERNS:
        files = sorted(glob.glob(os.path.join(ROOT, pat)))
        if not files:
            cases.append(("missing: " + pat, False, "no file matches " + pat))
            continue
        for f in files:
            rel = os.path.relpath(f, ROOT)
            problems = check_c_file(rel)
            cases.append(("C style: " + rel, not problems, "\n".join(problems)))
    binary = []
    for f in git_files():
        p = os.path.join(ROOT, f)
        if not os.path.isfile(p) or os.path.islink(p) or os.path.getsize(p) == 0:
            continue
        with open(p, "rb") as fh:
            if b"\0" in fh.read(8000):          # the test that git uses
                binary.append(f)
    cases.append(("no binary file tracked", not binary,
                  "\n".join("%s: binary file tracked" % f for f in binary)))
    hits = []
    for f in git_files(*RELEASE_BUILD_FILES):
        with open(os.path.join(ROOT, f), "rb") as fh:
            for n, line in enumerate(fh.read().decode("utf-8", "replace").split("\n"), 1):
                if "BR_TLS13_FUZZ" in line:
                    hits.append("%s:%d: %s" % (f, n, line.strip()))
    cases.append(("BR_TLS13_FUZZ is not set in a build file of the release",
                  not hits, "\n".join(hits)))
    failures, _ = write_junit(args.o, "style_check", cases)
    for name, ok, text in cases:
        if not ok:
            print("FAIL  %s\n%s" % (name, text))
    if failures == 0:
        print("style: ok")
    print("%d checks, %d failed (results: %s)" % (len(cases), failures, args.o))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
