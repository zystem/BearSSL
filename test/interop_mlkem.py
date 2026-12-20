#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""X25519MLKEM768 against Go's crypto/tls (Go 1.24 or later), both roles.

The Go peer (test/interop_go) is set to X25519MLKEM768 only, so a handshake
that works can only have used the hybrid group, and our side without it must
be refused. The verdict of each case is an exit code; the results are written
as JUnit XML (-o FILE, default interop_mlkem.xml).

    python3 -I test/interop_mlkem.py [-b build/brssl] [-o FILE]

Go must be installed: without it the script fails (with ALLOW_MISSING=1 the
cases are written as skipped and the exit code is 0).
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))


def free_port():
    """A port that the kernel chose (below the ephemeral range: it is
    given by bind(0), then released and used at once)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc, secs=10.0):
    end = time.time() + secs
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def make_cert(d):
    key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", crt,
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-days", "2"],
        check=True, capture_output=True)
    return crt, key


def run_case(name, server_cmd, client_cmd, port, want_ok, log):
    """Start the server, run the client; the case passes when the client's
    exit code says what is wanted (0, or not 0)."""
    srv = subprocess.Popen(server_cmd, stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        if not wait_port(port, srv):
            out = srv.communicate(timeout=5)[0].decode(errors="replace")
            return False, "server did not start:\n" + out
        cli = subprocess.run(client_cmd, input=b"ping-from-peer\n",
                             capture_output=True, timeout=30)
        out = (cli.stdout + cli.stderr).decode(errors="replace")
    finally:
        srv.kill()
        sout = srv.communicate()[0].decode(errors="replace")
    ok = (cli.returncode == 0) == want_ok
    text = "client exit %d (want %s)\n--- client\n%s--- server\n%s" % (
        cli.returncode, "0" if want_ok else "not 0", out, sout)
    log.write("== %s: %s\n%s\n" % (name, "ok" if ok else "FAIL", text))
    return ok, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", default="build/brssl", help="brssl to test")
    ap.add_argument("-o", default="interop_mlkem.xml", help="JUnit file")
    args = ap.parse_args()
    brssl = os.path.abspath(args.b)

    suite = ET.Element("testsuite", name="interop_mlkem")
    cases = []

    work = tempfile.mkdtemp(prefix="interop_mlkem.")
    try:
        go = shutil.which("go")
        if go is None:
            for n in ("all cases",):
                cases.append((n, None, "go is not installed"))
        else:
            env = dict(os.environ, GOFLAGS="-buildvcs=false")
            for prog in ("goclient", "goserver"):
                subprocess.run([go, "build", "-o", os.path.join(work, prog),
                                "./" + prog],
                               cwd=os.path.join(HERE, "interop_go"),
                               env=env, check=True)
            gocli = os.path.join(work, "goclient")
            gosrv = os.path.join(work, "goserver")
            crt, key = make_cert(work)
            log = open(os.path.join(work, "log.txt"), "w")

            def bear_server(port, mlkem):
                return [brssl, "server", "-p", str(port), "-cert", crt,
                        "-key", key, "-vmax", "tls13"] + (
                            ["-mlkem"] if mlkem else [])

            def bear_client(port, mlkem):
                return [brssl, "client", "127.0.0.1:%d" % port, "-sni",
                        "localhost", "-vmax", "tls13", "-CA", crt] + (
                            ["-mlkem"] if mlkem else [])

            def go_client(port, curve, resume=False):
                return [gocli, "-addr", "127.0.0.1:%d" % port, "-ca", crt] + (
                    ["-curve", curve] if curve else []) + (
                        ["-resume"] if resume else [])

            def go_server(port, curve):
                return [gosrv, "-addr", "127.0.0.1:%d" % port, "-cert", crt,
                        "-key", key] + (["-curve", curve] if curve else [])

            plan = [
                ("go client (X25519MLKEM768 only) -> bear server -mlkem",
                 lambda p: (bear_server(p, True), go_client(p, "mlkem")), True),
                ("go client (X25519MLKEM768 only) -> bear server without it",
                 lambda p: (bear_server(p, False), go_client(p, "mlkem")), False),
                ("go client (default: both shares) -> bear server -mlkem",
                 lambda p: (bear_server(p, True), go_client(p, None)), True),
                ("go client (X25519 share, lists both) -> bear server -mlkem"
                 " (HelloRetryRequest for the hybrid group)",
                 lambda p: (bear_server(p, True), go_client(p, "x25519,mlkem")),
                 True),
                ("go client (X25519MLKEM768 only) resumes -> bear server -mlkem",
                 lambda p: (bear_server(p, True), go_client(p, "mlkem", True)),
                 True),
                ("bear client -mlkem -> go server (X25519MLKEM768 only)",
                 lambda p: (go_server(p, "mlkem"), bear_client(p, True)), True),
                ("bear client without it -> go server (X25519MLKEM768 only)",
                 lambda p: (go_server(p, "mlkem"), bear_client(p, False)), False),
                ("bear client -mlkem -> go server (default)",
                 lambda p: (go_server(p, None), bear_client(p, True)), True),
            ]
            for name, mk, want in plan:
                port = free_port()
                scmd, ccmd = mk(port)
                ok, text = run_case(name, scmd, ccmd, port, want, log)
                cases.append((name, ok, text))
            log.close()
    finally:
        shutil.rmtree(work, ignore_errors=True)

    failures = skipped = 0
    for name, ok, text in cases:
        tc = ET.SubElement(suite, "testcase", classname="interop_mlkem",
                           name=name)
        if ok is None:
            ET.SubElement(tc, "skipped", message=text)
            skipped += 1
        elif not ok:
            f = ET.SubElement(tc, "failure", message="wrong result")
            f.text = text
            failures += 1
    suite.set("tests", str(len(cases)))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    ET.ElementTree(suite).write(args.o, encoding="utf-8",
                                xml_declaration=True)
    for name, ok, _ in cases:
        print("%-4s %s" % ({None: "SKIP", True: "ok"}.get(ok, "FAIL"), name))
    print("%d cases, %d failed, %d skipped (results: %s)" % (
        len(cases), failures, skipped, args.o))
    if failures:
        return 1
    if skipped and os.environ.get("ALLOW_MISSING") != "1":
        print("FAIL  a peer is missing (ALLOW_MISSING=1 to allow it)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
