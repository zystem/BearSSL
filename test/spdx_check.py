#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Validate SPDX documents with the SPDX project's own validator
(`pyspdxtools` of the PyPI package spdx-tools) and show that it can fail.

    python3 -I test/spdx_check.py [-o spdx_check.xml] [-t pyspdxtools] SBOM...

For each SBOM (an SPDX 2.x JSON file, for example the bearssl-tls13.spdx.json
of a release) one case: the validator must accept it (exit code 0). For the
first SBOM two controls are made from a copy, and the validator must refuse
each: a package with an invalid SPDXID, and a relationship that names an
element that is not in the document (without them "valid" would say little).
The results are written as JUnit XML. The validator is not part of the
repository: `python3 -m venv V; V/bin/pip install spdx-tools` gives
V/bin/pyspdxtools (the version used is printed).
"""

import argparse
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


def validate(tool, path):
    r = subprocess.run([tool, "--infile", path], capture_output=True,
                       text=True)
    return r.returncode, (r.stdout + r.stderr)[-1200:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default="spdx_check.xml")
    ap.add_argument("-t", default="pyspdxtools", help="the validator")
    ap.add_argument("sbom", nargs="+")
    args = ap.parse_args()
    tool = shutil.which(args.t) or (args.t if os.access(args.t, os.X_OK)
                                    else None)
    cases = []
    if tool is None:
        cases.append(("all cases", None, "%s is not installed" % args.t))
    else:
        for path in args.sbom:
            rc, out = validate(tool, path)
            cases.append(("valid: " + path, rc == 0,
                          "exit %d\n%s" % (rc, out)))
        doc = json.load(open(args.sbom[0]))
        work = tempfile.mkdtemp(prefix="spdx_check.")
        try:
            bad1 = copy.deepcopy(doc)
            bad1["packages"][-1]["SPDXID"] = "not a valid id"
            bad2 = copy.deepcopy(doc)
            bad2["relationships"].append({
                "spdxElementId": "SPDXRef-Nope",
                "relatedSpdxElement": bad2["packages"][-1]["SPDXID"],
                "relationshipType": "CONTAINS"})
            for name, bad in (("control: an invalid SPDXID is refused", bad1),
                              ("control: a relationship to an element that "
                               "is not there is refused", bad2)):
                p = os.path.join(work, "bad.spdx.json")
                json.dump(bad, open(p, "w"))
                rc, out = validate(tool, p)
                cases.append((name, rc != 0, "exit %d\n%s" % (rc, out)))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    suite = ET.Element("testsuite", name="spdx_check")
    failures = skipped = 0
    for name, ok, text in cases:
        tc = ET.SubElement(suite, "testcase", classname="spdx_check",
                           name=name)
        if ok is None:
            ET.SubElement(tc, "skipped", message=text)
            skipped += 1
        elif not ok:
            ET.SubElement(tc, "failure", message="wrong result").text = text
            failures += 1
    suite.set("tests", str(len(cases)))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    ET.ElementTree(suite).write(args.o, encoding="utf-8",
                                xml_declaration=True)
    for name, ok, text in cases:
        print("%-4s %s" % ({None: "SKIP", True: "ok"}.get(ok, "FAIL"), name))
        if ok is False:
            print(text)
    print("%d cases, %d failed, %d skipped (results: %s)" % (
        len(cases), failures, skipped, args.o))
    if failures:
        return 1
    if skipped and os.environ.get("ALLOW_MISSING") != "1":
        print("FAIL  the validator is missing (ALLOW_MISSING=1 to allow it)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
