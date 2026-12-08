#!/usr/bin/env python3
"""Add the code copied into the repository to the SPDX SBOM of a release.

The SBOM is made by syft (anchore/sbom-action), which finds packages by
their manifests; the copy of mlkem-native in src/pq/mlkem-native has none,
so it is added here from src/pq/VERSION: name, version, source archive and
its SHA-256, license, and a CONTAINS relationship from the root of the
document. The release workflow runs this before it signs the SBOM.

    python3 -I .github/sbom_vendored.py SBOM.spdx.json [src/pq/VERSION]

The file is changed in place. Exit 1 if VERSION lacks a field or the SBOM
has no root directory package.
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_version(path):
    text = open(path).read()
    fields = {
        "name_version": r"^mlkem-native v(\S+)$",
        "source": r"^source: (\S+)$",
        "sha256": r"^archive SHA-256: ([0-9a-f]{64})$",
        "license": r"^license: (.+?) \(",
    }
    out = {}
    for k, rx in fields.items():
        m = re.search(rx, text, re.M)
        if m is None:
            sys.exit("%s: no %s" % (path, k))
        out[k] = m.group(1)
    return out


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    sbom = sys.argv[1]
    vpath = sys.argv[2] if len(sys.argv) == 3 else os.path.join(
        ROOT, "src", "pq", "VERSION")
    v = read_version(vpath)
    doc = json.load(open(sbom))
    roots = [p["SPDXID"] for p in doc.get("packages", [])
             if p["SPDXID"].startswith("SPDXRef-DocumentRoot-")]
    if len(roots) != 1:
        sys.exit("%s: %d root packages, want 1" % (sbom, len(roots)))
    spdxid = "SPDXRef-Package-vendored-mlkem-native"
    doc["packages"] = [p for p in doc["packages"] if p["SPDXID"] != spdxid]
    doc["packages"].append({
        "name": "mlkem-native",
        "SPDXID": spdxid,
        "versionInfo": v["name_version"],
        "supplier": "Organization: pq-code-package",
        "downloadLocation": v["source"],
        "filesAnalyzed": False,
        "checksums": [{"algorithm": "SHA256", "checksumValue": v["sha256"]}],
        "licenseConcluded": v["license"],
        "licenseDeclared": v["license"],
        "copyrightText": "NOASSERTION",
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": "pkg:github/pq-code-package/mlkem-native@v%s"
                                % v["name_version"],
        }],
        "primaryPackagePurpose": "SOURCE",
        "comment": "Portable C of the source archive, copied without change "
                   "into src/pq/mlkem-native (checksums in SHA256SUMS there, "
                   "checked by test/pq_check.py); built as one unit by "
                   "src/pq/mlkem768.c.",
    })
    rels = [r for r in doc.get("relationships", [])
            if r.get("relatedSpdxElement") != spdxid]
    rels.append({"spdxElementId": roots[0], "relatedSpdxElement": spdxid,
                 "relationshipType": "CONTAINS"})
    doc["relationships"] = rels
    with open(sbom, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print("%s: added mlkem-native %s" % (sbom, v["name_version"]))


if __name__ == "__main__":
    main()
