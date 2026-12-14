#!/usr/bin/env python3
"""Compares Ed25519 of this tree (build/libbearssl.so, through ctypes) with
OpenSSL (through the python package `cryptography`) on random inputs: the
public key, the signature, and the answer to a valid and to four altered
signatures (a flipped bit in the signature, in the key, a longer message,
and S + L, which must be refused).

    python3 -I test/ed25519_cross.py [-o ed25519_cross.xml] [-n 500]

Needs a built tree (make) and the package `cryptography` (pip install
cryptography). Without them it says so and exits with 2: nothing is skipped
quietly. Results are written as JUnit XML (-o FILE).
"""

import argparse
import ctypes
import os
import random
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
from junit_util import write_junit  # noqa: E402

L = 2**252 + 27742317777372353535851937790883648493


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", dest="xml")
    ap.add_argument("-n", type=int, default=500)
    a = ap.parse_args()
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization as S
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey)
    except ImportError:
        print("the python package `cryptography` is not installed (pip install cryptography)")
        return 2
    so = os.path.join(ROOT, "build", "libbearssl.so")
    if not os.path.exists(so):
        print("build the library first (make)")
        return 2
    lib = ctypes.CDLL(so)
    lib.br_ed25519_i31_verify.restype = ctypes.c_uint32

    def pub(seed):
        out = ctypes.create_string_buffer(32)
        lib.br_ed25519_i31_pubkey(out, seed)
        return out.raw

    def sign(seed, msg):
        out = ctypes.create_string_buffer(64)
        lib.br_ed25519_i31_sign(out, seed, msg, len(msg))
        return out.raw

    def verify(pk, msg, sig):
        return lib.br_ed25519_i31_verify(pk, msg, len(msg), sig)

    def ossl_verify(pk, msg, sig):
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return 1
        except (InvalidSignature, ValueError):
            return 0

    rnd = random.Random(20261214)
    problems = []
    for i in range(a.n):
        seed = bytes(rnd.getrandbits(8) for _ in range(32))
        msg = bytes(rnd.getrandbits(8) for _ in range(
            rnd.choice([0, 1, 5, 31, 32, 33, 64, 100, 1000])))
        k = Ed25519PrivateKey.from_private_bytes(seed)
        want_pub = k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
        want_sig = k.sign(msg)
        if pub(seed) != want_pub:
            problems.append("public key differs: seed %s" % seed.hex())
        if sign(seed, msg) != want_sig:
            problems.append("signature differs: seed %s msg %s" % (seed.hex(), msg.hex()))
        if verify(want_pub, msg, want_sig) != 1:
            problems.append("valid signature refused: seed %s" % seed.hex())
        alt = []
        b = bytearray(want_sig)
        b[rnd.randrange(64)] ^= 1 << rnd.randrange(8)
        alt.append((want_pub, msg, bytes(b)))
        alt.append((want_pub, msg + b"x", want_sig))
        s = int.from_bytes(want_sig[32:], "little")
        alt.append((want_pub, msg,
                    want_sig[:32] + ((s + L) % 2**256).to_bytes(32, "little")))
        b = bytearray(want_pub)
        b[rnd.randrange(32)] ^= 1 << rnd.randrange(8)
        alt.append((bytes(b), msg, want_sig))
        for (p, m, sg) in alt:
            ours, theirs = verify(p, m, sg), ossl_verify(p, m, sg)
            if ours != theirs:
                problems.append("answers differ (ours %d, OpenSSL %d): key %s msg %s sig %s"
                                % (ours, theirs, p.hex(), m.hex(), sg.hex()))
    text = "%d inputs, %d problems" % (a.n, len(problems))
    print(text)
    for p in problems[:10]:
        print(p)
    if a.xml:
        write_junit(a.xml, "ed25519_cross",
                    [("ed25519 against OpenSSL", not problems,
                      text + "\n" + "\n".join(problems[:10]))])
    return 1 if problems else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(1)
