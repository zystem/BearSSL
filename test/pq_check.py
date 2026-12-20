#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Checks of the copy of mlkem-native and of the linking of ML-KEM.

1. Each file of src/pq/mlkem-native has the SHA-256 of SHA256SUMS (the
   copy of release v2.1.0, see src/pq/VERSION), and no other file is there.
2. A TLS program that does not call br_ssl_engine_set_tls13_mlkem768()
   does not link the ML-KEM code; one that calls it does.
3. .github/sbom_vendored.py adds mlkem-native to an SPDX document, once,
   with the version and the archive checksum of src/pq/VERSION.

    python3 -I test/pq_check.py [-l build/libbearssl.a] [-o pq_check.xml]

The results are written as JUnit XML.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPY = os.path.join(ROOT, "src", "pq", "mlkem-native")

PROGRAM = r"""
#include "bearssl.h"
static br_ssl_client_context cc;
static br_x509_minimal_context xc;
%s
int main(void)
{
	br_ssl_client_init_full(&cc, &xc, 0, 0);
	%s
	return br_ssl_client_reset(&cc, "x", 0);
}
"""


def check_copy():
    sums = {}
    with open(os.path.join(COPY, "SHA256SUMS")) as f:
        for line in f:
            h, name = line.split(None, 1)
            sums[os.path.normpath(name.strip())] = h
    found = set()
    bad = []
    for d, _, files in os.walk(COPY):
        for n in files:
            rel = os.path.normpath(os.path.relpath(os.path.join(d, n), COPY))
            if rel == "SHA256SUMS":
                continue
            found.add(rel)
            with open(os.path.join(d, n), "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            if sums.get(rel) != h:
                bad.append("changed or unknown: " + rel)
    for rel in sorted(set(sums) - found):
        bad.append("missing: " + rel)
    return bad, "%d files" % len(found)


def symbols(lib, use):
    d = tempfile.mkdtemp(prefix="pq_check.")
    try:
        src = os.path.join(d, "p.c")
        exe = os.path.join(d, "p")
        decl = "static unsigned char w[BR_SSL_TLS13_MLKEM768_WORK_LEN];" \
            if use else ""
        call = "br_ssl_engine_set_tls13_mlkem768(&cc.eng, w, sizeof w);" \
            if use else ""
        with open(src, "w") as f:
            f.write(PROGRAM % (decl, call))
        cc = os.environ.get("CC", "cc")
        subprocess.run([cc, "-Os", "-I" + os.path.join(ROOT, "inc"), src,
                        lib, "-o", exe], check=True, capture_output=True)
        out = subprocess.run(["nm", exe], check=True, capture_output=True,
                             text=True).stdout
        return [l.split()[-1] for l in out.splitlines()
                if "br_mlk" in l]
    finally:
        shutil.rmtree(d, ignore_errors=True)


def check_sbom():
    d = tempfile.mkdtemp(prefix="pq_check.")
    try:
        sbom = os.path.join(d, "s.json")
        with open(sbom, "w") as f:
            json.dump({"spdxVersion": "SPDX-2.3", "packages": [
                {"name": ".", "SPDXID": "SPDXRef-DocumentRoot-Directory-."}],
                "relationships": []}, f)
        for _ in range(2):
            subprocess.run([sys.executable, "-I", os.path.join(
                ROOT, ".github", "sbom_vendored.py"), sbom], check=True,
                capture_output=True)
        doc = json.load(open(sbom))
        with open(os.path.join(ROOT, "src", "pq", "VERSION")) as f:
            ver = f.read()
        bad = []
        pk = [p for p in doc["packages"] if p["name"] == "mlkem-native"]
        if len(pk) != 1:
            bad.append("%d mlkem-native packages, want 1" % len(pk))
        else:
            if pk[0]["checksums"][0]["checksumValue"] not in ver:
                bad.append("checksum not the one of src/pq/VERSION")
            if "v" + pk[0]["versionInfo"] not in ver:
                bad.append("version not the one of src/pq/VERSION")
        if len(doc["relationships"]) != 1:
            bad.append("%d relationships, want 1" % len(doc["relationships"]))
        return bad
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-l", default=os.path.join(ROOT, "build", "libbearssl.a"))
    ap.add_argument("-o", default="pq_check.xml")
    args = ap.parse_args()

    results = []
    bad, info = check_copy()
    results.append(("the copy of mlkem-native matches SHA256SUMS", bad,
                    info))
    without = symbols(args.l, False)
    results.append(("no ML-KEM code without the call",
                    ["linked: " + s for s in without], "%d symbols" %
                    len(without)))
    with_it = symbols(args.l, True)
    results.append(("ML-KEM code with the call",
                    [] if any("br_mlkem768_keygen" == s for s in with_it)
                    else ["br_mlkem768_keygen is not linked"],
                    "%d symbols" % len(with_it)))

    bad = check_sbom()
    results.append(("the SBOM step adds mlkem-native once", bad, ""))

    suite = ET.Element("testsuite", name="pq_check",
                       tests=str(len(results)))
    failures = 0
    for name, errs, info in results:
        tc = ET.SubElement(suite, "testcase", classname="pq_check", name=name)
        ET.SubElement(tc, "system-out").text = info
        if errs:
            failures += 1
            f = ET.SubElement(tc, "failure", message="%d problems" % len(errs))
            f.text = "\n".join(errs)
        print("%-4s %s (%s)" % ("FAIL" if errs else "ok", name, info))
        for e in errs:
            print("     " + e)
    suite.set("failures", str(failures))
    ET.ElementTree(suite).write(args.o, encoding="utf-8",
                                xml_declaration=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
