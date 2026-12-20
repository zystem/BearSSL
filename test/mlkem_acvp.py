#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""ML-KEM-768 against the NIST ACVP vectors (usnistgov/ACVP-Server, the
files ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203, prompt.json and
expectedResults.json, only the groups of ML-KEM-768).

The vectors are not part of this repository. They are fetched, with
--fetch, from a fixed commit of ACVP-Server and compared with the SHA-256
below (kept in --vectors DIR, default a folder in the temporary directory):

    python3 -I test/mlkem_acvp.py --fetch [-o mlkem_acvp.xml]
    python3 -I test/mlkem_acvp.py --vectors DIR [-o mlkem_acvp.xml]

Each test of a group is a case of the JUnit XML file: key generation from d
and z (the public and the secret key), encapsulation (the ciphertext and the
shared secret), decapsulation (the shared secret, with the implicit rejection
of the "VAL" tests), the check of an encapsulation key and the check of a
decapsulation key. The C program test/mlkem_acvp.c is built with cc (CC) and
fed on its standard input.

Without vectors the cases are skipped and the exit code is 1 (ALLOW_MISSING=1:
0).
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/"
        "gen-val/json-files/" % COMMIT)
FILES = {
    "ML-KEM-keyGen-FIPS203/prompt.json":
        "41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec",
    "ML-KEM-keyGen-FIPS203/expectedResults.json":
        "f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f",
    "ML-KEM-encapDecap-FIPS203/prompt.json":
        "ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d",
    "ML-KEM-encapDecap-FIPS203/expectedResults.json":
        "47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122",
}
PARAM = "ML-KEM-768"


def fetch(dest):
    for rel, want in FILES.items():
        path = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = urllib.request.urlopen(BASE + rel, timeout=60).read()
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            raise SystemExit("%s: SHA-256 %s, wanted %s" % (rel, got, want))
        with open(path, "wb") as f:
            f.write(data)


def load(dest, rel):
    path = os.path.join(dest, rel)
    data = open(path, "rb").read()
    if hashlib.sha256(data).hexdigest() != FILES[rel]:
        raise SystemExit("%s: the SHA-256 is not the expected one" % path)
    return json.loads(data)


def tests(dest):
    """Yield (name, input line, expected output line)."""
    kp = load(dest, "ML-KEM-keyGen-FIPS203/prompt.json")
    ke = load(dest, "ML-KEM-keyGen-FIPS203/expectedResults.json")
    exp = {g["tgId"]: {t["tcId"]: t for t in g["tests"]}
           for g in ke["testGroups"]}
    for g in kp["testGroups"]:
        if g["parameterSet"] != PARAM:
            continue
        for t in g["tests"]:
            e = exp[g["tgId"]][t["tcId"]]
            yield ("keyGen tc%d" % t["tcId"],
                   "keygen %s %s" % (t["d"], t["z"]),
                   "%s %s" % (e["ek"], e["dk"]))
    ep = load(dest, "ML-KEM-encapDecap-FIPS203/prompt.json")
    ee = load(dest, "ML-KEM-encapDecap-FIPS203/expectedResults.json")
    exp = {g["tgId"]: {t["tcId"]: t for t in g["tests"]}
           for g in ee["testGroups"]}
    for g in ep["testGroups"]:
        if g["parameterSet"] != PARAM:
            continue
        fn = g["function"]
        for t in g["tests"]:
            e = exp[g["tgId"]][t["tcId"]]
            name = "%s tc%d" % (fn, t["tcId"])
            if fn == "encapsulation":
                yield (name, "encaps %s %s" % (t["ek"], t["m"]),
                       "%s %s" % (e["c"], e["k"]))
            elif fn == "decapsulation":
                yield (name, "decaps %s %s" % (t["dk"], t["c"]), e["k"])
            elif fn == "encapsulationKeyCheck":
                yield (name, "ekcheck %s" % t["ek"],
                       "1" if e["testPassed"] else "0")
            elif fn == "decapsulationKeyCheck":
                yield (name, "dkcheck %s" % t["dk"],
                       "1" if e["testPassed"] else "0")
            else:
                raise SystemExit("unknown function " + fn)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", help="folder with the ACVP files")
    ap.add_argument("--fetch", action="store_true",
                    help="download the files (fixed commit, SHA-256 checked)")
    ap.add_argument("-o", default="mlkem_acvp.xml", help="JUnit file")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="mlkem_acvp.")
    cases = []
    dest = args.vectors or os.path.join(work, "vectors")
    try:
        if args.fetch:
            fetch(dest)
        have = all(os.path.exists(os.path.join(dest, r)) for r in FILES)
        if not have:
            cases.append(("all cases", None, "no vectors in %s (use --fetch "
                          "or --vectors)" % dest))
        else:
            exe = os.path.join(work, "mlkem_acvp")
            cc = os.environ.get("CC", "cc")
            subprocess.run(
                [cc, "-O2", "-I" + os.path.join(ROOT, "inc"),
                 "-I" + os.path.join(ROOT, "src"),
                 os.path.join(ROOT, "test", "mlkem_acvp.c"),
                 os.path.join(ROOT, "src", "pq", "mlkem768.c"), "-o", exe],
                check=True)
            plan = list(tests(dest))
            r = subprocess.run([exe], input="".join(
                p[1] + "\n" for p in plan).encode(), capture_output=True,
                timeout=600)
            lines = r.stdout.decode().split("\n")[:-1]
            if r.returncode != 0 or len(lines) != len(plan):
                cases.append(("run", False, "exit %d, %d lines for %d tests\n%s"
                              % (r.returncode, len(lines), len(plan),
                                 r.stderr.decode()[-500:])))
            else:
                for (name, _, want), got in zip(plan, lines):
                    ok = got.upper() == want.upper()
                    cases.append((name, ok, "" if ok else
                                  "got %s\nwant %s" % (got[:200], want[:200])))
    finally:
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    suite = ET.Element("testsuite", name="mlkem_acvp")
    failures = skipped = 0
    for name, ok, text in cases:
        tc = ET.SubElement(suite, "testcase", classname="mlkem_acvp",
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
    kinds = {}
    for name, ok, _ in cases:
        k = name.split(" ")[0]
        kinds.setdefault(k, [0, 0])[0 if ok else 1] += 1
    for k, (good, bad) in sorted(kinds.items()):
        print("%-24s %3d pass %3d fail" % (k, good, bad))
    for name, ok, text in cases:
        if ok is False:
            print("FAIL", name, text)
        elif ok is None:
            print("SKIP", name, text)
    print("%d cases, %d failed, %d skipped (results: %s)" % (
        len(cases), failures, skipped, args.o))
    if failures:
        return 1
    if skipped and os.environ.get("ALLOW_MISSING") != "1":
        print("FAIL  no vectors (ALLOW_MISSING=1 to allow it)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
