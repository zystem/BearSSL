#!/usr/bin/env python3
"""Watch the code copied into the repository (Dependabot cannot: it has no
manifest). For the copy of mlkem-native described by src/pq/VERSION:

1. the latest release of its GitHub repository against the copied version;
2. the security advisories that the repository published;
3. the OSV database, asked for the copied commit.

Each is a test case of a JUnit XML file (-o). A newer release, an advisory or
an OSV entry is a failure, and so is an answer that cannot be read (a check
that did not run is not a pass). With --issue REPO and a token in GH_TOKEN,
the findings are written to an open issue of REPO (made, or updated if one
with the same title is open).

    python3 -I .github/vendored_check.py [-v src/pq/VERSION] [-o FILE]
                                         [--issue OWNER/NAME]

Exit 0 when all is well, 1 when there is a finding or a check failed.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TITLE = "Copied code: mlkem-native needs attention"


def read_version(path):
    text = open(path).read()
    out = {}
    for k, rx in (("version", r"^mlkem-native v(\S+)$"),
                  ("source", r"^source: (\S+)$"),
                  ("commit", r"^commit in the archive: ([0-9a-f]{40})$")):
        m = re.search(rx, text, re.M)
        if m is None:
            raise SystemExit("%s: no %s" % (path, k))
        out[k] = m.group(1)
    m = re.match(r"https://github\.com/([^/]+/[^/]+)/", out["source"])
    if m is None:
        raise SystemExit("%s: the source is not a GitHub archive" % path)
    out["repo"] = m.group(1)
    return out


def request(url, data=None, method=None):
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "bearssl-tls13-vendored-check"}
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method=method)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode() or "null")


def vtuple(s):
    return tuple(int(x) for x in re.findall(r"\d+", s))


def check_release(v):
    rel = request("https://api.github.com/repos/%s/releases/latest"
                  % v["repo"])
    tag = rel["tag_name"]
    if vtuple(tag) > vtuple(v["version"]):
        return ["release %s of %s (%s) is newer than the copy (v%s): %s"
                % (tag, v["repo"], rel.get("published_at", "?")[:10],
                   v["version"], rel.get("html_url", ""))], "latest " + tag
    return [], "latest " + tag


def check_advisories(v):
    adv = request("https://api.github.com/repos/%s/security-advisories"
                  "?state=published&per_page=100" % v["repo"])
    out = ["advisory %s (%s): %s %s" % (a.get("ghsa_id"), a.get("severity"),
                                       a.get("summary"), a.get("html_url"))
           for a in adv]
    return out, "%d published" % len(adv)


def check_osv(v):
    res = request("https://api.osv.dev/v1/query", {"commit": v["commit"]})
    vulns = (res or {}).get("vulns", [])
    out = ["OSV %s: %s" % (x.get("id"), x.get("summary", "")) for x in vulns]
    return out, "%d for commit %s" % (len(vulns), v["commit"][:12])


def write_issue(repo, findings):
    body = ("The weekly check of the copied code (`.github/vendored_check.py`, "
            "workflow `vendored.yml`) found:\n\n"
            + "\n".join("- " + f for f in findings)
            + "\n\nUpdate the copy by hand: the files of the new archive, "
            "`src/pq/VERSION`, `SHA256SUMS`, then `test/pq_check.py`, "
            "`testcrypto MLKEM768` and `test/interop_mlkem.py`.\n")
    issues = request("https://api.github.com/repos/%s/issues?state=open"
                     "&per_page=100" % repo)
    same = [i for i in issues if i.get("title") == TITLE
            and "pull_request" not in i]
    if same:
        request(same[0]["url"], {"body": body}, method="PATCH")
        return "updated " + same[0]["html_url"]
    made = request("https://api.github.com/repos/%s/issues" % repo,
                   {"title": TITLE, "body": body})
    return "opened " + made["html_url"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-v", default=os.path.join(ROOT, "src", "pq", "VERSION"))
    ap.add_argument("-o", default="vendored_check.xml")
    ap.add_argument("--issue", help="OWNER/NAME to write the findings to")
    args = ap.parse_args()
    v = read_version(args.v)

    suite = ET.Element("testsuite", name="vendored_check")
    findings, failed = [], 0
    for name, fn in (("newer release", check_release),
                     ("published advisories", check_advisories),
                     ("OSV, the copied commit", check_osv)):
        tc = ET.SubElement(suite, "testcase", classname="vendored_check",
                           name="mlkem-native: " + name)
        try:
            found, info = fn(v)
        except (urllib.error.URLError, OSError, ValueError, KeyError,
                TypeError) as e:
            found, info = None, "the check did not run: %s" % e
        ET.SubElement(tc, "system-out").text = info
        if found is None:
            ET.SubElement(tc, "error", message=info)
            failed += 1
            print("ERROR %s: %s" % (name, info))
        elif found:
            f = ET.SubElement(tc, "failure", message="%d found" % len(found))
            f.text = "\n".join(found)
            findings += found
            failed += 1
            print("FOUND %s: %s" % (name, "; ".join(found)))
        else:
            print("ok    %s (%s)" % (name, info))
    suite.set("tests", "3")
    suite.set("failures", str(failed))
    ET.ElementTree(suite).write(args.o, encoding="utf-8",
                                xml_declaration=True)
    if findings and args.issue:
        print(write_issue(args.issue, findings))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
