#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Interoperability check of the TLS 1.3 client (build/brssl) against
"openssl s_server". Needs openssl (3.x) and a built tree.

    python3 -I test/interop_openssl13.py [-o FILE.xml] [path/to/brssl]

Prints one line per case and exits with 0 if all pass; -o writes JUnit XML.
PORT (default 14443) must be below 32768, outside the ephemeral range (see
the notes in TLS13-PLAN.md). KEEP=1 keeps the work directory.
"""

import argparse
import base64
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
from junit_util import write_junit  # noqa: E402

EC256 = ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
EC384 = ["ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"]
RSA = ["rsa:2048"]
KEYS = [("ec", EC256), ("p384", EC384), ("rsa", RSA),
        ("cec", EC256), ("c384", EC384), ("crsa", RSA)]

# name, server certificate, client suite, client ALPN, server groups, client certificate
CASES = [
    ("ecdsa-p256 aes128", "ec", "TLS13_AES_128_GCM_SHA256", "", "", ""),
    ("ecdsa-p256 aes256", "ec", "TLS13_AES_256_GCM_SHA384", "", "", ""),
    ("ecdsa-p256 chacha", "ec", "TLS13_CHACHA20_POLY1305_SHA256", "", "", ""),
    ("ecdsa-p384 aes128", "p384", "TLS13_AES_128_GCM_SHA256", "", "", ""),
    ("rsa-pss aes128", "rsa", "TLS13_AES_128_GCM_SHA256", "", "", ""),
    ("rsa-pss aes256", "rsa", "TLS13_AES_256_GCM_SHA384", "", "", ""),
    ("alpn h2", "ec", "", "h2", "", ""),
    # HelloRetryRequest: the server accepts neither of our first share (X25519)
    ("hello retry P-256", "ec", "", "", "P-256", ""),
    ("hello retry P-384", "ec", "", "", "P-384", ""),
    ("hello retry P-521", "ec", "", "", "P-521", ""),
    # client authentication (the server requires a certificate)
    ("mTLS ecdsa-p256", "ec", "", "", "", "cec"),
    ("mTLS ecdsa-p384", "ec", "", "", "", "c384"),
    ("mTLS rsa-pss", "ec", "", "", "", "crsa"),
    ("mTLS rsa-pss, HelloRetryRequest", "rsa", "TLS13_AES_256_GCM_SHA384", "", "P-384", "crsa"),
]


def run_case(brssl, d, port, big, case):
    name, cert, suite, alpn, groups, ccert = case
    cmd = ["openssl", "s_server", "-accept", str(port), "-cert", cert + ".crt",
           "-key", cert + ".key", "-WWW", "-quiet", "-alpn", "h2,http/1.1"]
    if groups:
        cmd += ["-groups", groups]
    if ccert:
        cmd += ["-Verify", "1", "-verify_return_error",
                "-CAfile", os.path.join(d, ccert + ".crt")]
    with open(os.path.join(d, "srv.log"), "wb") as log:
        srv = subprocess.Popen(cmd, cwd=d, stdout=log, stderr=subprocess.STDOUT)
    try:
        time.sleep(1)
        opts = ["-vmax", "tls13", "-sni", "localhost",
                "-CA", os.path.join(d, cert + ".crt")]
        if suite:
            opts += ["-cs", suite]
        if alpn:
            opts += ["-alpn", alpn]
        if ccert:
            opts += ["-cert", os.path.join(d, ccert + ".crt"),
                     "-key", os.path.join(d, ccert + ".key")]
        outfile = os.path.join(d, "out.txt")
        with open(outfile, "wb") as fo:
            # the output goes to a file: a pipe that nobody reads would fill
            cli = subprocess.Popen([brssl, "client", "127.0.0.1:%d" % port] + opts,
                                   stdin=subprocess.PIPE, stdout=fo,
                                   stderr=subprocess.STDOUT)
            try:
                cli.stdin.write(b"GET /big.txt HTTP/1.0\r\n\r\n")
                cli.stdin.flush()
                time.sleep(2)
                cli.stdin.close()
                cli.wait(timeout=30)
            except (subprocess.TimeoutExpired, BrokenPipeError):
                cli.kill()
                cli.wait()
        with open(outfile, "rb") as fi:
            out = fi.read()
    finally:
        srv.kill()
        srv.wait()
        time.sleep(1)
    text = out.decode("latin-1")
    problems = []
    if not re.search(r"version: +TLS 1\.3", text):
        problems.append("the version is not TLS 1.3")
    if big not in out:
        problems.append("the file served by s_server did not arrive whole")
    if alpn and not re.search(r"ALPN\): *" + re.escape(alpn), text):
        problems.append("ALPN %s was not chosen" % alpn)
    return problems, text


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("brssl", nargs="?", default="build/brssl")
    ap.add_argument("-o", dest="xml")
    a = ap.parse_args()
    brssl = os.path.abspath(a.brssl)
    port = int(os.environ.get("PORT", "14443"))
    if port >= 32768:
        sys.exit("PORT must be below 32768")
    probe = socket.socket()
    # like a listener: a connection of an earlier run in TIME_WAIT is no reason to stop
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind(("127.0.0.1", port))
    except OSError:
        print("port %d is in use" % port)
        return 2
    finally:
        probe.close()
    d = tempfile.mkdtemp()
    cases = []
    try:
        for n, spec in KEYS:
            r = subprocess.run(
                ["openssl", "req", "-x509", "-newkey"] + spec +
                ["-nodes", "-keyout", os.path.join(d, n + ".key"),
                 "-out", os.path.join(d, n + ".crt"), "-days", "2",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r.returncode:
                print("FAIL  openssl could not make the certificate %s" % n)
                return 2
        big = base64.b64encode(os.urandom(150000))[:200000]
        with open(os.path.join(d, "big.txt"), "wb") as f:
            f.write(big)
        for case in CASES:
            problems, text = run_case(brssl, d, port, big, case)
            print(("FAIL  " if problems else "ok    ") + case[0])
            cases.append((case[0], not problems,
                          "\n".join(problems) + ("\n" + text[-1500:] if problems else "")))
    finally:
        if os.environ.get("KEEP"):
            print("kept " + d)
        else:
            shutil.rmtree(d, ignore_errors=True)
    if a.xml:
        write_junit(a.xml, "interop_openssl13", cases)
    return 0 if all(c[1] for c in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
