#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Build OpenSSL 3.5 from its source release, for the interop test of
X25519MLKEM768 (test/interop_openssl35_mlkem.py).

    python3 -I test/openssl35_build.py PREFIX [--tarball FILE]

The source archive is fetched from the OpenSSL release page on GitHub (or
taken from --tarball), its SHA-256 is compared with the one below (a
different archive stops the build), it is unpacked in a temporary folder,
built with its own `Configure` and `make`, and installed in PREFIX
(PREFIX/bin/openssl; the library is found by an rpath, no LD_LIBRARY_PATH).
The runners of GitHub have OpenSSL 3.0, which has no ML-KEM.

To take a newer release, change VERSION and SHA256 (the checksum is on the
release page of OpenSSL).
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

VERSION = "3.5.10"
SHA256 = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
URL = ("https://github.com/openssl/openssl/releases/download/"
       "openssl-%s/openssl-%s.tar.gz" % (VERSION, VERSION))


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(args, cwd):
    print("+ %s (in %s)" % (" ".join(args), cwd), flush=True)
    subprocess.run(args, cwd=cwd, check=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("prefix")
    ap.add_argument("--tarball", help="use this archive instead of fetching it")
    ap.add_argument("-j", type=int, default=os.cpu_count() or 2)
    args = ap.parse_args()
    prefix = os.path.abspath(args.prefix)
    work = tempfile.mkdtemp(prefix="openssl35_build.")
    try:
        tarball = args.tarball
        if tarball is None:
            tarball = os.path.join(work, "openssl.tar.gz")
            with urllib.request.urlopen(URL, timeout=120) as r, \
                    open(tarball, "wb") as f:
                shutil.copyfileobj(r, f)
        got = sha256_of(tarball)
        if got != SHA256:
            print("FAIL  SHA-256 of the archive is %s, wanted %s" % (got, SHA256))
            return 1
        print("archive ok: %s" % got)
        src = os.path.join(work, "src")
        with tarfile.open(tarball) as t:
            t.extractall(src, filter="data")
        tree = os.path.join(src, "openssl-%s" % VERSION)
        if not os.path.isdir(tree):
            print("FAIL  no openssl-%s in the archive" % VERSION)
            return 1
        run(["perl", "Configure", "--prefix=" + prefix,
             "--openssldir=" + os.path.join(prefix, "ssl"), "--libdir=lib",
             "no-docs", "no-tests", "shared",
             "-Wl,-rpath," + os.path.join(prefix, "lib")], tree)
        run(["make", "-j%d" % args.j], tree)
        run(["make", "install_sw"], tree)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    exe = os.path.join(prefix, "bin", "openssl")
    env = dict(os.environ, OPENSSL_CONF="/dev/null")
    out = subprocess.run([exe, "version"], capture_output=True, text=True,
                         env=env, check=True).stdout.strip()
    print(out)
    if not out.startswith("OpenSSL " + VERSION):
        print("FAIL  the built version is not %s" % VERSION)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
