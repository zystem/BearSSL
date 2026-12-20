#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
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

import fnmatch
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

RSA_HASHES = ("sha224", "sha256", "sha384", "sha512")
RSA_FILES = (
    ["rsa_signature_%d_%s_test.json" % (n, h)
     for n in (2048, 3072, 4096, 8192) for h in RSA_HASHES
     if not (n == 3072 and h == "sha224") and not (n == 4096 and h == "sha224")
     and not (n == 8192 and h == "sha224")]
    + ["rsa_pkcs1_%d_sig_gen_test.json" % n for n in (1024, 1536, 2048, 3072, 4096)]
    + ["rsa_pss_misc_test.json", "rsa_pss_misc_params_test.json",
       "rsa_pss_2048_sha1_mgf1_20_test.json", "rsa_pss_2048_sha1_mgf1_20_params_test.json",
       "rsa_pss_2048_sha256_mgf1_0_test.json", "rsa_pss_2048_sha256_mgf1_0_params_test.json",
       "rsa_pss_2048_sha256_mgf1_32_test.json", "rsa_pss_2048_sha256_mgf1_32_params_test.json",
       "rsa_pss_2048_sha256_mgf1sha1_20_test.json", "rsa_pss_2048_sha384_mgf1_48_test.json",
       "rsa_pss_2048_sha512_mgf1sha256_32_params_test.json",
       "rsa_pss_3072_sha256_mgf1_32_test.json", "rsa_pss_3072_sha256_mgf1_32_params_test.json",
       "rsa_pss_4096_sha256_mgf1_32_test.json", "rsa_pss_4096_sha384_mgf1_48_test.json",
       "rsa_pss_4096_sha512_mgf1_32_test.json", "rsa_pss_4096_sha512_mgf1_32_params_test.json",
       "rsa_pss_4096_sha512_mgf1_64_test.json", "rsa_pss_4096_sha512_mgf1_64_params_test.json",
       "rsa_oaep_misc_test.json"]
    + ["rsa_oaep_%d_%s_test.json" % (n, v) for n, v in (
        (2048, "sha1_mgf1sha1"), (2048, "sha224_mgf1sha1"), (2048, "sha224_mgf1sha224"),
        (2048, "sha256_mgf1sha1"), (2048, "sha256_mgf1sha256"), (2048, "sha384_mgf1sha1"),
        (2048, "sha384_mgf1sha384"), (2048, "sha512_mgf1sha1"), (2048, "sha512_mgf1sha512"),
        (3072, "sha256_mgf1sha1"), (3072, "sha256_mgf1sha256"), (3072, "sha512_mgf1sha1"),
        (3072, "sha512_mgf1sha512"), (4096, "sha256_mgf1sha1"), (4096, "sha256_mgf1sha256"),
        (4096, "sha512_mgf1sha1"), (4096, "sha512_mgf1sha512"))]
)

# Files that are fetched and counted but cannot be run: the reason is the
# whole answer, and the number of vectors goes into the report.
NOT_RUN = {
    "rsa_pkcs1_2048_test.json": "no RSAES-PKCS1-v1_5 decryption in the API (only br_rsa_ssl_decrypt, for a 48-byte pre-master secret)",
    "rsa_pkcs1_3072_test.json": "no RSAES-PKCS1-v1_5 decryption in the API (only br_rsa_ssl_decrypt, for a 48-byte pre-master secret)",
    "rsa_pkcs1_4096_test.json": "no RSAES-PKCS1-v1_5 decryption in the API (only br_rsa_ssl_decrypt, for a 48-byte pre-master secret)",
    "rsa_three_primes_oaep_2048_sha1_mgf1sha1_test.json": "keys with three primes are not supported (the private key has p and q)",
    "rsa_three_primes_oaep_3072_sha224_mgf1sha224_test.json": "keys with three primes are not supported (the private key has p and q)",
    "rsa_three_primes_oaep_4096_sha256_mgf1sha256_test.json": "keys with three primes are not supported (the private key has p and q)",
}
for _k, _n in ((2048, "sha3_224"), (2048, "sha3_256"), (2048, "sha3_384"),
               (2048, "sha3_512"), (2048, "sha512_224"), (2048, "sha512_256"),
               (3072, "sha3_256"), (3072, "sha3_384"), (3072, "sha3_512"),
               (3072, "sha512_256"), (4096, "sha512_256")):
    NOT_RUN["rsa_signature_%d_%s_test.json" % (_k, _n)] = "the hash is not supported by the PKCS#1 verifier (SHA-1 and SHA-2 only: no SHA-3, no SHA-512/t)"
for _f in ("rsa_pss_2048_sha512_224_mgf1_28_test.json", "rsa_pss_2048_sha512_256_mgf1_32_test.json",
           "rsa_pss_2048_shake128_test.json", "rsa_pss_2048_shake256_test.json",
           "rsa_pss_3072_shake128_test.json", "rsa_pss_3072_shake256_test.json",
           "rsa_pss_4096_shake256_test.json"):
    NOT_RUN[_f] = "the hash is not supported (no SHAKE, no SHA-512/t)"
for _f in ("rsa_oaep_2048_sha512_224_mgf1sha1_test.json", "rsa_oaep_2048_sha512_224_mgf1sha512_224_test.json",
           "rsa_oaep_3072_sha512_256_mgf1sha1_test.json", "rsa_oaep_3072_sha512_256_mgf1sha512_256_test.json"):
    NOT_RUN[_f] = "the hash is not supported (no SHA-512/t)"

for _n in (512, 1024):
    for _f in ("encaps", "keygen_seed", "semi_expanded_decaps"):
        NOT_RUN["mlkem_%d_%s_test.json" % (_n, _f)] = "only ML-KEM-768 is implemented"
    NOT_RUN["mlkem_%d_test.json" % _n] = "only ML-KEM-768 is implemented"

ECDH_KEY_FILES = ["ecdh_secp%dr1_test.json" % n for n in (256, 384, 521)] + [
    "ecdh_secp%dr1_pem_test.json" % n for n in (256, 384, 521)]
for _f in ["ecdh_brainpoolP%dr1_test.json" % n for n in (224, 256, 320, 384, 512)] + [
        "ecdh_secp224r1_test.json", "ecdh_secp224r1_pem_test.json",
        "ecdh_secp224r1_ecpoint_test.json", "ecdh_secp256k1_test.json"]:
    NOT_RUN[_f] = "the curve is not implemented (BearSSL has P-256, P-384, P-521, Curve25519 and Curve448)"
for _f in ["ecdh_sect%d%s1_test.json" % (n, t) for n, t in
           ((283, "k"), (283, "r"), (409, "k"), (409, "r"), (571, "k"), (571, "r"))]:
    NOT_RUN[_f] = "the curve is not implemented (binary curves)"
for _f in ["ecdh_secp256k1_webcrypto_test.json"] + [
        "ecdh_secp%dr1_webcrypto_test.json" % n for n in (256, 384, 521)]:
    NOT_RUN[_f] = "keys as JSON Web Keys: the library has no JWK decoder"

MLKEM_FILES = ["mlkem_768_keygen_seed_test.json", "mlkem_768_encaps_test.json",
               "mlkem_768_semi_expanded_decaps_test.json", "mlkem_768_test.json"]

FILES = (
    ["aes_gcm_test.json", "aes_ccm_test.json", "aes_cbc_pkcs5_test.json",
     "aes_gmac_test.json", "chacha20_counter_test.json", "chacha20_poly1305_test.json",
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
    + ECDH_KEY_FILES + RSA_FILES + MLKEM_FILES + sorted(NOT_RUN)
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


def strip(h):
    """Hex of an integer without leading zero bytes (at least one byte)."""
    h = h.lstrip("0") or "0"
    return ("0" + h) if len(h) % 2 else h


def crt(n, e, d):
    """p, q, dp, dq, iq of an RSA key given by n, e and d (integers); p > q."""
    k = d * e - 1
    t = k
    while t % 2 == 0:
        t //= 2
    for g in range(2, 100):
        x = pow(g, t, n)
        if x in (1, n - 1):
            continue
        while x != 1:
            y = pow(x, 2, n)
            if y == 1:
                from math import gcd
                p = gcd(x - 1, n)
                if 1 < p < n:
                    q = n // p
                    if p < q:
                        p, q = q, p
                    return (p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))
                break
            if y == n - 1:
                break
            x = y
    raise SystemExit("cannot factor the key of a vector")


def hexn(v):
    return strip("%x" % v)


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
            elif name == "aes_gmac_test.json":
                # GMAC is GCM with the message as additional data and no text
                line = " ".join(["gcm", hx(t["key"]), hx(t["iv"]), hx(t["msg"]),
                                 "-", "-", hx(t["tag"])])
            elif name == "chacha20_counter_test.json":
                line = " ".join(["chactr", hx(t["key"]), hx(t["iv"]),
                                 hx(t["initialCounter"]), hx(t["msg"]), hx(t.get("ct", ""))])
            elif name == "aes_cbc_pkcs5_test.json":
                line = " ".join(["cbc"] + [hx(t[k]) for k in
                                           ("key", "iv", "msg", "ct")])
            elif name == "mlkem_768_keygen_seed_test.json":
                line = " ".join(["mlkgen", hx(t["seed"]), hx(t["ek"]), hx(t["dk"])])
            elif name == "mlkem_768_encaps_test.json":
                line = " ".join(["mlkenc", hx(t["m"]), hx(t["ek"]), hx(t["c"]),
                                 hx(t["K"])])
            elif name == "mlkem_768_semi_expanded_decaps_test.json":
                line = " ".join(["mlkdec", hx(t["dk"]), hx(t["c"]), hx(t.get("K", ""))])
            elif name == "mlkem_768_test.json":
                line = " ".join(["mlkseed", hx(t["seed"]), hx(t.get("ek", "")),
                                 hx(t["c"]), hx(t.get("K", ""))])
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
            elif name.endswith("r1_test.json") and name.startswith("ecdh_"):
                line = " ".join(["ecdhspki", g["curve"], hx(t["public"]),
                                 hx(hexint(t["private"])), hx(t["shared"])])
            elif name.endswith("r1_pem_test.json") and name.startswith("ecdh_"):
                line = " ".join(["ecdhpem", g["curve"], hx(t["public"].encode().hex()),
                                 hx(t["private"].encode().hex()), hx(t["shared"])])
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
            elif name.startswith("rsa_signature_"):
                pk = g["publicKey"]
                digest = hashlib.new(g["sha"].replace("-", "").lower(),
                                     bytes.fromhex(t["msg"])).hexdigest()
                line = " ".join(["rsavrfy", g["sha"], hx(strip(pk["modulus"])),
                                 hx(strip(pk["publicExponent"])), digest, hx(t["sig"])])
            elif name.startswith("rsa_pss_"):
                pk = g["publicKey"]
                digest = hashlib.new(g["sha"].replace("-", "").lower(),
                                     bytes.fromhex(t["msg"])).hexdigest()
                line = " ".join(["rsapss", g["sha"], g["mgfSha"], str(g["sLen"]),
                                 hx(strip(pk["modulus"])), hx(strip(pk["publicExponent"])),
                                 digest, hx(t["sig"])])
            elif name.startswith("rsa_oaep_"):
                k = g["privateKey"]
                line = " ".join(["rsaoaep", g["sha"], g["mgfSha"]]
                                + [hx(strip(k[f])) for f in
                                   ("modulus", "prime1", "prime2", "exponent1",
                                    "exponent2", "coefficient")]
                                + [hx(t["label"]), hx(t["ct"]), hx(t["msg"])])
            elif name.startswith("rsa_pkcs1_") and "sig_gen" in name:
                k = g["privateKey"]
                n = int(k["modulus"], 16)
                p, q, dp, dq, iq = crt(n, int(k["publicExponent"], 16),
                                       int(k["privateExponent"], 16))
                digest = hashlib.new(g["sha"].replace("-", "").lower(),
                                     bytes.fromhex(t["msg"])).hexdigest()
                line = " ".join(["rsasign", g["sha"], hexn(n), hexn(p), hexn(q),
                                 hexn(dp), hexn(dq), hexn(iq), digest, hx(t["sig"])])
            else:
                raise SystemExit("no rule for " + name)
            yield g, t, line


def api_reason(name, g):
    """Why an API cannot take the parameters of a group (for the report)."""
    if name.startswith("rsa_oaep_") and g.get("sha") != g.get("mgfSha"):
        return "the MGF1 hash differs from the OAEP hash (the API has one hash for both)"
    if g.get("keySize", 0) > 4096:
        return "the modulus is longer than 4096 bits (BR_MAX_RSA_SIZE)"
    if name.startswith("rsa_"):
        return "the hash or the key size is not supported"
    if name.startswith("mlkem_"):
        return "a length is not the fixed one of ML-KEM-768 (key, ciphertext, seed)"
    return "this API cannot take these parameters (curve, sizes)"


def judge(name, t, facts, g=None):
    """facts: dict of one implementation. Returns (kind, detail) where kind
    is 'ok', 'refused', 'value', 'skip' or 'FAIL'."""
    res = t["result"]
    if name == "chacha20_counter_test.json" and (g or {}).get("algorithm") != "ChaCha20-IETF":
        return "skip", "XChaCha20 (a 24-byte nonce, a 64-bit counter) is not implemented"
    if all(v == "-" for v in facts.values()):
        if res == "invalid":
            return "apiref", "refused by the API"
        return "skip", api_reason(name, g or {})
    if name == "chacha20_counter_test.json":
        # The API cannot refuse: it returns the next counter, and a counter
        # that wrapped (the data needs more blocks than are left) is seen
        # by the caller from the value that comes back.
        if res == "valid":
            good = facts["ct"] == "1" and facts["cnt"] == "1"
            return ("ok", "") if good else ("FAIL", "valid but %s" % facts)
        return (("refused", "") if facts["wrap"] == "1" and facts["cnt"] == "1"
                else ("FAIL", "invalid and the wrap of the counter is not seen: %s" % facts))
    if name in ("aes_gcm_test.json", "aes_ccm_test.json", "aes_gmac_test.json",
                "chacha20_poly1305_test.json"):
        good = facts.get("enc") == "1" and facts.get("dec") == "1" \
            and facts.get("pt") == "1"
        if res == "valid":
            return ("ok", "") if good else ("FAIL", "valid but %s" % facts)
        if res == "invalid":
            return (("refused", "") if facts.get("dec") == "0"
                    else ("FAIL", "invalid but accepted: %s" % facts))
    elif name == "aes_cbc_pkcs5_test.json":
        # CBC is raw in BearSSL; the padding is made by the helper. A vector
        # with a bad padding cannot be refused by the library (it has no
        # PKCS#5 unpadding): only the raw round trip is checked for it.
        if facts.get("rt") != "1":
            return "FAIL", "the raw decrypt then encrypt does not give the ciphertext back: %s" % facts
        if res == "valid":
            good = facts["enc"] == "1" and facts["pt"] == "1"
            return ("ok", "") if good else ("FAIL", "valid but %s" % facts)
        return "skip", ("the library has no PKCS#5 unpadding, so a bad padding "
                        "cannot be refused (the raw round trip was checked)")
    elif name.startswith("mlkem_768_"):
        if name == "mlkem_768_keygen_seed_test.json":
            ok = (facts["rc"], facts["ek"], facts["dk"]) == ("1", "1", "1")
        elif name == "mlkem_768_encaps_test.json":
            ok = (facts["rc"], facts["c"], facts["k"]) == ("1", "1", "1")
            if facts["rc"] != facts["chk"]:
                return "FAIL", "encaps and check_public disagree: %s" % facts
        elif name == "mlkem_768_semi_expanded_decaps_test.json":
            ok = (facts["rc"], facts["k"]) == ("1", "1")
        else:
            ok = (facts["rc"], facts["ek"], facts["k"]) == ("1", "1", "1")
        if res == "valid":
            return ("ok", "") if ok else ("FAIL", "valid but %s" % facts)
        return (("refused", "") if facts["rc"] == "0"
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
    elif name.startswith("ecdh_") and (name.endswith("r1_test.json")
                                       or name.endswith("r1_pem_test.json")):
        # the keys are decoded by the library; refused when a key does not
        # decode, is on another curve than the vector's, or the ECDH fails
        ok = all(facts[k] == "1" for k in ("dec", "cv", "rc", "eq"))
        taken = all(facts[k] == "1" for k in ("dec", "cv", "rc"))
        if res == "valid":
            return ("ok", "") if ok else ("FAIL", "valid but %s" % facts)
        if res == "invalid":
            return (("refused", "") if not taken
                    else ("FAIL", "invalid but accepted: %s" % facts))
        if ok:
            return "value", ""
        if not taken:
            return "refused", ""
        return "FAIL", "acceptable, accepted with another value: %s" % facts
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
    elif name.startswith("rsa_signature_") or name.startswith("rsa_pss_"):
        ok = facts["v"] == "1" and facts.get("eq", "1") == "1"
        if res == "valid":
            return ("ok", "") if ok else ("FAIL", "valid but %s" % facts)
        if res == "invalid":
            return (("refused", "") if not ok
                    else ("FAIL", "invalid but accepted"))
        return ("value", "") if ok else ("refused", "")
    elif name.startswith("rsa_oaep_"):
        ok = facts["dec"] == "1" and facts["pt"] == "1"
        if res == "valid":
            return ("ok", "") if ok else ("FAIL", "valid but %s" % facts)
        if res == "invalid":
            return (("refused", "") if facts["dec"] == "0"
                    else ("FAIL", "invalid but accepted"))
        if ok:
            return "value", ""
        if facts["dec"] == "0":
            return "refused", ""
        return "FAIL", "acceptable, accepted with another message: %s" % facts
    elif name.startswith("rsa_pkcs1_") and "sig_gen" in name:
        ok = facts["rc"] == "1" and facts["eq"] == "1"
        if res == "valid":
            return ("ok", "") if ok else ("FAIL", "valid but %s" % facts)
        if ok:
            return "value", ""
        if facts["rc"] == "0":
            return "refused", ""
        return "FAIL", "acceptable, another signature: %s" % facts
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
        if name in NOT_RUN:
            n = sum(len(g["tests"]) for g in j["testGroups"])
            text = "%s: %d vectors not run: %s" % (name, n, NOT_RUN[name])
            print("skip  " + text)
            cases.append((name, None, text))
            continue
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
        allowed = {}
        for pat, kinds in decisions.get("outcomes", {}).items():
            if fnmatch.fnmatchcase(name, pat):
                allowed.update(kinds)
        for impl in impls:
            known = decisions.get("known_failures", {}).get(name, {}).get(impl, {})
            known_ids = set(known.get("tcIds", []))
            known_seen = set()
            cnt = {"ok": 0, "refused": 0, "apiref": 0, "value": 0, "skip": 0,
                   "FAIL": 0, "known": 0}
            fails, skips, unrec = [], {}, []
            for (g, t, _), o in zip(items, out):
                if impl not in o:
                    continue
                kind, detail = judge(name, t, o[impl], g)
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
            text = ("%s %s: %d vectors, %d valid ok, %d invalid refused (%d of "
                    "them because the API cannot take them), %d acceptable "
                    "computed or refused, %d skipped, %d failed"
                    % (name, impl, ran, cnt["ok"], cnt["refused"] + cnt["apiref"],
                       cnt["apiref"], cnt["value"], cnt["skip"], cnt["FAIL"]))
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
