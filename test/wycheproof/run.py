#!/usr/bin/env python3
"""Run the vectors of Wycheproof (https://github.com/C2SP/wycheproof, JSON
files of testvectors_v1) against this library.

    python3 -I test/wycheproof/run.py [-o wycheproof.xml] [--vectors DIR]
                                      [--update-sums]

The vectors are not stored here: they are fetched from the pinned commit
(COMMIT below) and each file is checked against its SHA-256 in
test/wycheproof/SHA256SUMS before it is used; a file that does not match is
refused. DIR (default build/wycheproof) keeps the downloaded files.
--update-sums downloads the files of FILES and writes SHA256SUMS (done by
hand when the pin is moved).

test/wycheproof/wp_helper.c does the work with the library for every
implementation of an algorithm that this build has, and prints facts; this
script compares them with the expected result of each vector:

  valid       must work (the same output, or the tag accepted)
  invalid     must be refused (also by an API that cannot take the
              parameters: that is counted as "refused by the API")
  acceptable  either is allowed by Wycheproof; the outcome must be one that
              test/wycheproof/decisions.json records for the file, with its
              reason, so that a change of behaviour is noticed

A vector that an implementation cannot take and that is not invalid is
counted as skipped, with its reason. Results: one JUnit case for each file
and implementation (-o FILE); the exit code is 0 only if every case passed
and nothing needed was missing.
"""

import hashlib
import json
import os
import subprocess
import sys
import urllib.request

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
from junit_util import write_junit  # noqa: E402

COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
URL = ("https://raw.githubusercontent.com/C2SP/wycheproof/%s/testvectors_v1/%s"
       % (COMMIT, "%s"))

HASHES = {"sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
          "sha384": "SHA-384", "sha512": "SHA-512"}

FILES = (
    ["aes_gcm_test.json", "aes_ccm_test.json", "chacha20_poly1305_test.json",
     "x25519_test.json"]
    + ["hmac_%s_test.json" % h for h in HASHES]
    + ["hkdf_%s_test.json" % h for h in ("sha1", "sha256", "sha384", "sha512")]
    + ["ecdh_secp%dr1_ecpoint_test.json" % n for n in (256, 384, 521)]
    + ["ecdsa_secp256r1_sha256_test.json", "ecdsa_secp256r1_sha256_p1363_test.json",
       "ecdsa_secp256r1_sha512_test.json", "ecdsa_secp256r1_sha512_p1363_test.json",
       "ecdsa_secp384r1_sha256_test.json", "ecdsa_secp384r1_sha384_test.json",
       "ecdsa_secp384r1_sha384_p1363_test.json", "ecdsa_secp384r1_sha512_test.json",
       "ecdsa_secp384r1_sha512_p1363_test.json", "ecdsa_secp521r1_sha512_test.json",
       "ecdsa_secp521r1_sha512_p1363_test.json"]
)


def sums_path():
    return os.path.join(HERE, "SHA256SUMS")


def fetch(name, vdir):
    path = os.path.join(vdir, name)
    if not os.path.exists(path):
        os.makedirs(vdir, exist_ok=True)
        with urllib.request.urlopen(URL % name, timeout=120) as r:
            data = r.read()
        with open(path, "wb") as f:
            f.write(data)
    with open(path, "rb") as f:
        return path, f.read()


def read_sums():
    out = {}
    with open(sums_path()) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                h, n = line.split(None, 1)
                out[n.strip()] = h
    return out


def hx(s):
    """A hex string of Wycheproof for the helper ('-' is empty)."""
    return s if s else "-"


def hexint(s):
    """A big integer written in hex (Wycheproof pads a private key with a
    0 byte when its top bit is set, or writes an odd number of digits): the
    bytes of the integer without leading zeros, but at least one."""
    s = s.lstrip("0") or "0"
    return ("0" + s) if len(s) % 2 else s


def commands(name, j):
    """Yield (group, test, command line) for each vector of a file."""
    algo = j["algorithm"]
    for g in j["testGroups"]:
        for t in g["tests"]:
            if name in ("aes_gcm_test.json", "aes_ccm_test.json",
                        "chacha20_poly1305_test.json"):
                cmd = {"aes_gcm_test.json": "gcm", "aes_ccm_test.json": "ccm",
                       "chacha20_poly1305_test.json": "chapoly"}[name]
                line = " ".join([cmd] + [hx(t[k]) for k in
                                         ("key", "iv", "aad", "msg", "ct", "tag")])
            elif name.startswith("hmac_"):
                h = HASHES[name.split("_")[1]]
                line = " ".join(["hmac", h, hx(t["key"]), hx(t["msg"]), hx(t["tag"])])
            elif name.startswith("hkdf_"):
                h = HASHES[name.split("_")[1]]
                line = " ".join(["hkdf", h, hx(t["ikm"]), hx(t["salt"]),
                                 hx(t["info"]), str(t["size"]), hx(t["okm"])])
            elif name == "x25519_test.json":
                line = " ".join(["x25519", hx(t["public"]), hx(t["private"]),
                                 hx(t["shared"])])
            elif name.startswith("ecdh_"):
                line = " ".join(["ecdh", g["curve"], hx(t["public"]),
                                 hx(hexint(t["private"])), hx(t["shared"])])
            elif name.startswith("ecdsa_"):
                fmt = "raw" if "_p1363_" in name else "asn1"
                sha = g["sha"].replace("-", "").lower()
                digest = hashlib.new(sha, bytes.fromhex(t["msg"])).hexdigest()
                pk = g["publicKey"]
                line = " ".join(["ecdsa", fmt, pk["curve"], digest,
                                 hx(pk["uncompressed"]), hx(t["sig"])])
            else:
                raise SystemExit("no rule for " + name)
            yield g, t, line


def judge(name, t, facts):
    """facts: dict of one implementation. Returns (kind, detail) where kind
    is 'ok', 'refused', 'value', 'skip' or 'FAIL'."""
    res = t["result"]
    if all(v == "-" for v in facts.values()):
        if res == "invalid":
            return "refused", "refused by the API"
        return "skip", "this implementation cannot take the curve or the sizes"
    if name in ("aes_gcm_test.json", "aes_ccm_test.json",
                "chacha20_poly1305_test.json"):
        good = facts.get("enc") == "1" and facts.get("dec") == "1" \
            and facts.get("pt") == "1"
        if res == "valid":
            return ("ok", "") if good else ("FAIL", "valid but %s" % facts)
        if res == "invalid":
            return (("refused", "") if facts.get("dec") == "0"
                    else ("FAIL", "invalid but accepted: %s" % facts))
    elif name.startswith("hmac_"):
        if res == "valid":
            return ("ok", "") if facts["mac"] == "1" else ("FAIL", "valid but %s" % facts)
        return (("refused", "") if facts["mac"] == "0"
                else ("FAIL", "invalid but accepted"))
    elif name.startswith("hkdf_"):
        good = facts["eq"] == "1"
        if res == "valid":
            return ("ok", "") if good else ("FAIL", "valid but %s" % facts)
        return (("refused", "") if not good
                else ("FAIL", "invalid but accepted"))
    elif name == "x25519_test.json" or name.startswith("ecdh_"):
        ok = facts["rc"] == "1" and facts["eq"] == "1"
        if res == "valid":
            return ("ok", "") if ok else ("FAIL", "valid but %s" % facts)
        if res == "invalid":
            return (("refused", "") if facts["rc"] == "0"
                    else ("FAIL", "invalid but accepted: %s" % facts))
        if ok:
            return "value", ""
        if facts["rc"] == "0":
            return "refused", ""
        return "FAIL", "acceptable, accepted with another value: %s" % facts
    elif name.startswith("ecdsa_"):
        v = facts["v"]
        if res == "valid":
            return ("ok", "") if v == "1" else ("FAIL", "valid but refused")
        if res == "invalid":
            return (("refused", "") if v == "0"
                    else ("FAIL", "invalid but accepted"))
        return ("value", "") if v == "1" else ("refused", "")
    return "FAIL", "no rule"


def parse_output(text):
    """The helper's lines, grouped by '.' lines: list of {impl: facts}."""
    groups, cur = [], {}
    for line in text.splitlines():
        if line == ".":
            groups.append(cur)
            cur = {}
            continue
        parts = line.split()
        cur[parts[0]] = dict(p.split("=", 1) for p in parts[1:])
    return groups


def main():
    args = sys.argv[1:]
    xml = None
    vdir = os.path.join(ROOT, "build", "wycheproof")
    update = False
    while args:
        a = args.pop(0)
        if a == "-o" and args:
            xml = args.pop(0)
        elif a == "--vectors" and args:
            vdir = args.pop(0)
        elif a == "--update-sums":
            update = True
        else:
            sys.exit(__doc__)
    if update:
        lines = ["# SHA-256 of the files of C2SP/wycheproof testvectors_v1 at",
                 "# commit " + COMMIT + " (made by run.py --update-sums)"]
        for n in FILES:
            _, data = fetch(n, vdir)
            lines.append("%s  %s" % (hashlib.sha256(data).hexdigest(), n))
        with open(sums_path(), "w") as f:
            f.write("\n".join(lines) + "\n")
        print("wrote", sums_path())
        return 0

    sums = read_sums()
    cases = []
    problems = 0
    with open(os.path.join(HERE, "decisions.json")) as f:
        decisions = json.load(f)

    lib = os.path.join(ROOT, "build", "libbearssl.a")
    helper = os.path.join(ROOT, "build", "wp_helper")
    if not os.path.exists(lib):
        sys.exit("FAIL  %s is missing (run make first)" % lib)
    r = subprocess.run([os.environ.get("CC") or "cc", "-std=gnu11", "-W", "-Wall",
                        "-O1", "-I" + os.path.join(ROOT, "inc"),
                        os.path.join(HERE, "wp_helper.c"), lib, "-o", helper])
    if r.returncode:
        sys.exit("FAIL  the helper did not build")

    for name in FILES:
        try:
            _, data = fetch(name, vdir)
        except OSError as e:
            cases.append((name, False, "not fetched: %s (not run)" % e))
            problems += 1
            print("NOT RUN  %s: %s" % (name, e))
            continue
        if hashlib.sha256(data).hexdigest() != sums.get(name):
            cases.append((name, False, "SHA-256 differs from SHA256SUMS"))
            problems += 1
            print("FAIL  %s: SHA-256 differs from SHA256SUMS" % name)
            continue
        j = json.loads(data)
        items = list(commands(name, j))
        inp = "".join(line + "\n" for _, _, line in items)
        r = subprocess.run([helper], input=inp, capture_output=True, text=True)
        if r.returncode:
            cases.append((name, False, "helper failed: " + r.stderr[-300:]))
            problems += 1
            continue
        out = parse_output(r.stdout)
        if len(out) != len(items):
            cases.append((name, False, "helper gave %d answers for %d vectors"
                          % (len(out), len(items))))
            problems += 1
            continue
        impls = sorted({k for o in out for k in o})
        allowed = decisions.get("outcomes", {}).get(name, {})
        for impl in impls:
            known = decisions.get("known_failures", {}).get(name, {}).get(impl, {})
            known_ids = set(known.get("tcIds", []))
            known_seen = set()
            cnt = {"ok": 0, "refused": 0, "value": 0, "skip": 0, "FAIL": 0,
                   "known": 0}
            fails, skips, unrec = [], {}, []
            for (g, t, _), o in zip(items, out):
                if impl not in o:
                    continue
                kind, detail = judge(name, t, o[impl])
                if kind == "skip":
                    skips[detail] = skips.get(detail, 0) + 1
                if kind in ("value", "refused") and t["result"] == "acceptable":
                    if kind not in allowed:
                        unrec.append((t["tcId"], kind))
                        detail = "acceptable outcome '%s' has no decision" % kind
                        kind = "FAIL"
                if kind == "FAIL" and t["tcId"] in known_ids:
                    kind = "known"
                    known_seen.add(t["tcId"])
                cnt[kind] += 1
                if kind == "FAIL":
                    fails.append("tcId %d: %s (%s)" % (t["tcId"], detail,
                                                      t.get("comment", "")))
            for tc in sorted(known_ids - known_seen):
                cnt["FAIL"] += 1
                fails.append("tcId %d is listed as a known failure of %s but "
                             "does not fail: remove it from decisions.json"
                             % (tc, impl))
            ran = sum(cnt.values())
            text = ("%s %s: %d vectors, %d valid ok, %d invalid refused or "
                    "acceptable refused, %d acceptable computed, %d skipped, "
                    "%d failed" % (name, impl, ran, cnt["ok"], cnt["refused"],
                                   cnt["value"], cnt["skip"], cnt["FAIL"]))
            if cnt["known"]:
                text += "; %d known failures (%s)" % (
                    cnt["known"], known.get("reason", ""))
            if skips:
                text += "; skipped because: " + "; ".join(
                    "%s (%d)" % kv for kv in sorted(skips.items()))
            if fails:
                text += "\n" + "\n".join(fails[:40])
                if len(fails) > 40:
                    text += "\n... %d more" % (len(fails) - 40)
            print(("FAIL  " if fails else "ok    ") + text.split("\n")[0])
            cases.append(("%s [%s]" % (name, impl), not fails, text))
            problems += bool(fails)
    n = len(cases)
    if xml:
        write_junit(xml, "wycheproof", cases)
    print("%d cases, %d failed" % (n, problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main())
