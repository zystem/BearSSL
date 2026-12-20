#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Every source file has a copyright line and a licence statement in its first
40 lines (the OpenSSF criteria copyright_per_file and license_per_file).

    python3 -I test/license_check.py [-o license_check.xml]

Checked: the tracked C, header, Python, Go and T0 files under inc/, src/,
test/, tools/ and samples/ and the C# files of T0/. A licence statement is the
MIT text of upstream BearSSL or an "SPDX-License-Identifier:" line.

The files that came from upstream BearSSL without a header are named in
UPSTREAM_WITHOUT_HEADER, with the reason; the licence of the whole tree is in
LICENSE.txt. The run says how many files it checked and how many it let pass
for that reason. A control case shows that a file without a header is refused.

One case of the JUnit XML file for each folder, one for the exceptions and one
for the control. Exit 0 if all is well.
"""

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from junit_util import write_junit  # noqa: E402

FOLDERS = ["inc", "src", "test", "tools", "samples", "T0"]
EXTENSIONS = (".c", ".h", ".py", ".go", ".t0", ".cs")
HEAD_LINES = 40
# upstream files (Thomas Pornin's BearSSL) that have no header there either;
# changing them would make this fork differ from upstream for no gain
UPSTREAM_WITHOUT_HEADER = {
    "T0/SType.cs": "upstream file without a header",
    "T0/kern.t0": "upstream file without a header",
}
COPYRIGHT = re.compile(r"copyright", re.I)
LICENCE = re.compile(r"permission is hereby granted|SPDX-License-Identifier:",
                     re.I)


def has_header(text):
    head = "".join(text.splitlines(True)[:HEAD_LINES])
    return bool(COPYRIGHT.search(head) and LICENCE.search(head))


def tracked():
    r = subprocess.run(["git", "-C", ROOT, "ls-files", "-z", "--", *FOLDERS],
                       capture_output=True, check=True)
    return sorted(f.decode() for f in r.stdout.split(b"\0")
                  if f and f.decode().endswith(EXTENSIONS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default="license_check.xml")
    args = ap.parse_args()
    files = tracked()
    by_folder = {d: [] for d in FOLDERS}
    allowed = []
    for f in files:
        with open(os.path.join(ROOT, f), encoding="utf-8",
                  errors="replace") as fh:
            ok = has_header(fh.read())
        if f in UPSTREAM_WITHOUT_HEADER:
            allowed.append((f, ok))
        else:
            by_folder[f.split("/")[0]].append((f, ok))
    cases = []
    for d in FOLDERS:
        bad = [f for f, ok in by_folder[d] if not ok]
        cases.append(("headers in %s/" % d, not bad and bool(by_folder[d]),
                      "%d files checked, %d without a copyright line and a "
                      "licence statement%s" % (
                          len(by_folder[d]), len(bad),
                          ": " + ", ".join(bad) if bad else "")))
    # an exception that has a header now, or that no longer exists, is stale
    stale = [f for f in UPSTREAM_WITHOUT_HEADER
             if f not in files or dict(allowed).get(f)]
    cases.append(("exceptions: upstream files without a header",
                  not stale and len(allowed) == len(UPSTREAM_WITHOUT_HEADER),
                  "%d files let pass (%s); stale: %s" % (
                      len(allowed), "; ".join(
                          "%s: %s" % (f, UPSTREAM_WITHOUT_HEADER[f])
                          for f, _ in allowed), stale or "none")))
    cases.append(("control: a file without a header is refused",
                  not has_header("int main(void) { return 0; }\n")
                  and not has_header("/* Copyright (c) 2026 X */\n")
                  and not has_header("# SPDX-License-Identifier: MIT\n")
                  and has_header("# SPDX-License-Identifier: MIT\n"
                                 "# Copyright (c) 2026 X\n"),
                  "no licence, no copyright, or one of the two is refused"))
    failures, _ = write_junit(args.o, "license_check", cases)
    for name, ok, text in cases:
        print("%-5s %s: %s" % ("ok" if ok else "FAIL", name, text))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
