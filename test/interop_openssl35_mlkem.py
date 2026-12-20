#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""X25519MLKEM768 against OpenSSL 3.5 or later (s_client, s_server), both roles.

The OpenSSL binary is OPENSSL35 (default /opt/openssl-3.5/bin/openssl, then
"openssl" on the PATH); it must be 3.5 or later and list the group X25519MLKEM768
in `list -tls-groups`. A case passes when the exit code is what is wanted and,
for a handshake that must work, the negotiated group is the one wanted: the
group is read from `brssl` ("ECDHE curve") or from `s_client`
("Negotiated TLS1.3 group"). Results are written as JUnit XML (-o FILE).

    python3 -I test/interop_openssl35_mlkem.py [-b build/brssl] [-o FILE]

Without a usable OpenSSL the script fails (with ALLOW_MISSING=1 the case is
written as skipped and the exit code is 0). The certificate is made by the
`openssl` of the PATH (the build of /opt has no openssl.cnf).
"""

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

HYBRID = "X25519MLKEM768"
BIG = 200000


def free_port():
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


def find_openssl():
    cands = [os.environ.get("OPENSSL35"), "/opt/openssl-3.5/bin/openssl",
             shutil.which("openssl")]
    for c in cands:
        if not c or not os.access(c, os.X_OK):
            continue
        env = dict(os.environ, OPENSSL_CONF="/dev/null")
        r = subprocess.run([c, "list", "-tls-groups", "-tls1_3"], env=env,
                           capture_output=True, text=True)
        if HYBRID in r.stdout.replace(":", "\n").split():
            return c
    return None


def run_client(cmd, payload, env, cwd, wait):
    """Run the client: write the payload, keep stdin open for `wait` seconds
    (the answer of a web server comes after the request), then close it.
    The output is read at once by threads, else a full pipe (64 KiB) stops
    the client."""
    cli = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=env, cwd=cwd)
    got = {}

    def drain(name, f):
        got[name] = f.read()

    th = [threading.Thread(target=drain, args=(n, f), daemon=True)
          for n, f in (("out", cli.stdout), ("err", cli.stderr))]
    for x in th:
        x.start()
    try:
        cli.stdin.write(payload)
        cli.stdin.flush()
        time.sleep(wait)
        cli.stdin.close()
        cli.wait(timeout=30)
    except (subprocess.TimeoutExpired, BrokenPipeError):
        cli.kill()
        cli.wait()
        for x in th:
            x.join(5)
        return -1, got.get("out", b""), got.get("err", b"")
    for x in th:
        x.join(10)
    return cli.returncode, got.get("out", b""), got.get("err", b"")


def run_case(name, server_cmd, client_cmd, port, want_ok, want_group, env,
             payload, check_body, cwd):
    """Start the server, run the client, judge the result."""
    srv = subprocess.Popen(server_cmd, stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           env=env, cwd=cwd)
    try:
        if not wait_port(port, srv):
            out = srv.communicate(timeout=5)[0].decode(errors="replace")
            return False, "server did not start:\n" + out
        rc, cout, cerr = run_client(client_cmd, payload, env, cwd,
                                    3 if check_body else 0.5)
    finally:
        srv.kill()
        sout = srv.communicate()[0]
    text_c = (cout + cerr).decode(errors="replace")
    text_s = sout.decode(errors="replace")
    ok = (rc == 0) == want_ok
    why = []
    if not ok:
        why.append("exit %d, wanted %s" % (rc, "0" if want_ok else "not 0"))
    if want_ok and want_group:
        both = text_c + text_s
        if ("ECDHE curve:           %s" % want_group not in both
                and "Negotiated TLS1.3 group: %s" % want_group not in both):
            ok = False
            why.append("group %s not seen" % want_group)
    if want_ok and check_body and check_body not in cout:
        ok = False
        why.append("the %d bytes of the file did not arrive (%d bytes of output)" % (BIG, len(cout)))
    if want_ok and payload.strip() and not check_body \
            and payload.strip() not in sout:
        ok = False
        why.append("the server did not get the payload")
    if not want_ok and want_group is None and rc == 0:
        ok = False
    return ok, ("; ".join(why) or "ok") + "\n--- client\n" + text_c[-1500:] \
        + "\n--- server\n" + text_s[-1500:]


def resume_openssl_client(ossl, brssl, crt, key, env, work):
    """An OpenSSL client connects twice to our server with the hybrid group:
    the second connection must use the ticket of the first (s_client says
    "Reused") and the group again."""
    port = free_port()
    srv = subprocess.Popen(
        [brssl, "server", "-p", str(port), "-cert", crt, "-key", key,
         "-vmax", "tls13", "-v", "-mlkem"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, env=env, cwd=work)
    sess = os.path.join(work, "sess.pem")
    outs = []
    try:
        if not wait_port(port, srv):
            return False, "server did not start"
        for opt in ("-sess_out", "-sess_in"):
            cmd = [ossl, "s_client", "-connect", "127.0.0.1:%d" % port,
                   "-servername", "localhost", "-tls1_3", "-CAfile", crt,
                   "-groups", HYBRID, opt, sess]
            rc, cout, cerr = run_client(cmd, b"hi\n", env, work, 1.0)
            outs.append((rc, (cout + cerr).decode(errors="replace")))
    finally:
        srv.kill()
        sout = srv.communicate()[0].decode(errors="replace")
    why = []
    if outs[0][0] != 0 or "New, TLSv1.3" not in outs[0][1]:
        why.append("the first connection is not a full TLS 1.3 handshake")
    if outs[1][0] != 0 or "Reused, TLSv1.3" not in outs[1][1]:
        why.append("the second connection did not reuse the session")
    if sout.count("ECDHE curve:           " + HYBRID) != 2:
        why.append("the server did not use %s twice" % HYBRID)
    return not why, ("; ".join(why) or "ok") + "\n--- client 2\n" \
        + outs[-1][1][-1200:] + "\n--- server\n" + sout[-1200:]


def resume_bear_client(ossl, brssl, crt, key, env, work):
    """Our client connects twice to OpenSSL's server (the hybrid group
    only): the second connection must be resumed, with the group again."""
    exe = os.path.join(work, "resume_client")
    lib = os.path.join(os.path.dirname(brssl), "libbearssl.a")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = subprocess.run(
        [os.environ.get("CC", "cc"), "-O1", "-I" + os.path.join(root, "src"),
         "-I" + os.path.join(root, "inc"),
         os.path.join(root, "test", "resume_client.c"), lib, "-o", exe],
        capture_output=True, text=True)
    if r.returncode != 0:
        return False, "resume_client did not build:\n" + r.stderr[-1500:]
    port = free_port()
    srv = subprocess.Popen(
        [ossl, "s_server", "-accept", str(port), "-cert", crt, "-key", key,
         "-tls1_3", "-www", "-quiet", "-groups", HYBRID],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, env=env, cwd=work)
    try:
        if not wait_port(port, srv):
            return False, "server did not start"
        c = subprocess.run([exe, "127.0.0.1", str(port), "-mlkem"],
                           capture_output=True, text=True, timeout=30)
    finally:
        srv.kill()
        srv.communicate()
    out = c.stdout + c.stderr
    why = []
    if c.returncode != 0:
        why.append("exit %d (the second connection was not resumed)"
                   % c.returncode)
    for n in ("1", "2"):
        if "connection %s: group %s" % (n, HYBRID) not in out:
            why.append("connection %s did not use %s" % (n, HYBRID))
    if "connection 2: TLS 1.3, suite 1301, RESUMED" not in out \
            and "RESUMED" not in out:
        why.append("no RESUMED line")
    return not why, ("; ".join(why) or "ok") + "\n" + out[-1500:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-b", default="build/brssl", help="brssl to test")
    ap.add_argument("-o", default="interop_openssl35_mlkem.xml",
                    help="JUnit file")
    args = ap.parse_args()
    brssl = os.path.abspath(args.b)
    cases = []
    ossl = find_openssl()
    if ossl is None:
        cases.append(("all cases", None,
                      "no OpenSSL 3.5 with %s (set OPENSSL35)" % HYBRID))
    else:
        env = dict(os.environ, OPENSSL_CONF="/dev/null")
        work = tempfile.mkdtemp(prefix="interop_ossl35.")
        try:
            key, crt = os.path.join(work, "k.pem"), os.path.join(work, "c.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                 "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out",
                 crt, "-subj", "/CN=localhost", "-addext",
                 "subjectAltName=DNS:localhost", "-days", "2"],
                check=True, capture_output=True)
            big = os.path.join(work, "big.txt")
            with open(big, "wb") as f:
                f.write(os.urandom(BIG // 2).hex().encode())
            bigdata = open(big, "rb").read()

            def bear_server(p, mlkem):
                return [brssl, "server", "-p", str(p), "-cert", crt, "-key",
                        key, "-vmax", "tls13", "-v"] + (
                            ["-mlkem"] if mlkem else [])

            def bear_client(p, mlkem):
                return [brssl, "client", "127.0.0.1:%d" % p, "-sni",
                        "localhost", "-vmax", "tls13", "-CA", crt] + (
                            ["-mlkem"] if mlkem else [])

            def o_client(p, groups):
                return [ossl, "s_client", "-connect", "127.0.0.1:%d" % p,
                        "-servername", "localhost", "-tls1_3", "-CAfile",
                        crt] + (["-groups", groups] if groups else [])

            def o_server(p, groups):
                return [ossl, "s_server", "-accept", str(p), "-cert", crt,
                        "-key", key, "-tls1_3", "-WWW", "-quiet"] + (
                            ["-groups", groups] if groups else [])

            hello = b"ping-from-openssl\n"
            get = b"GET /big.txt HTTP/1.0\r\n\r\n"
            # name, server, client, want ok, wanted group, payload, body
            plan = [
                ("openssl client (X25519MLKEM768 only) -> bear server -mlkem",
                 bear_server(0, True), o_client(0, HYBRID), True, HYBRID,
                 hello, None),
                ("openssl client (X25519MLKEM768 only) -> bear server without it",
                 bear_server(0, False), o_client(0, HYBRID), False, None,
                 hello, None),
                ("openssl client (default groups) -> bear server -mlkem",
                 bear_server(0, True), o_client(0, None), True, HYBRID,
                 hello, None),
                ("openssl client (X25519 share, lists both) -> bear server"
                 " -mlkem (HelloRetryRequest for the hybrid group)",
                 bear_server(0, True), o_client(0, "X25519:" + HYBRID), True,
                 HYBRID, hello, None),
                ("openssl client (SecP256r1MLKEM768 only) -> bear server"
                 " -mlkem (a hybrid group that we do not have)",
                 bear_server(0, True), o_client(0, "SecP256r1MLKEM768"),
                 False, None, hello, None),
                ("bear client -mlkem -> openssl server (X25519MLKEM768 only)",
                 o_server(0, HYBRID), bear_client(0, True), True, HYBRID, get,
                 bigdata),
                ("bear client without it -> openssl server (X25519MLKEM768 only)",
                 o_server(0, HYBRID), bear_client(0, False), False, None, get,
                 None),
                ("bear client -mlkem -> openssl server (default groups)",
                 o_server(0, None), bear_client(0, True), True, HYBRID, get,
                 bigdata),
                ("bear client -mlkem -> openssl server (X25519 only: the"
                 " hybrid share is ignored, no HelloRetryRequest needed)",
                 o_server(0, "X25519"), bear_client(0, True), True, "Curve25519",
                 get, bigdata),
            ]
            for name, srv, cli, want, grp, payload, body in plan:
                port = free_port()
                srv = [a if a != "0" else str(port) for a in srv]
                cli = [a if a != "127.0.0.1:0" else "127.0.0.1:%d" % port
                       for a in cli]
                if "-p" in srv:
                    srv[srv.index("-p") + 1] = str(port)
                if "-accept" in srv:
                    srv[srv.index("-accept") + 1] = str(port)
                if "-connect" in cli:
                    cli[cli.index("-connect") + 1] = "127.0.0.1:%d" % port
                ok, text = run_case(name, srv, cli, port, want, grp, env,
                                    payload, body, work)
                cases.append((name, ok, text))
            for name, fn in (
                    ("openssl client (X25519MLKEM768 only) resumes a session"
                     " of the bear server -mlkem", resume_openssl_client),
                    ("bear client -mlkem resumes a session of the openssl"
                     " server (X25519MLKEM768 only)", resume_bear_client)):
                ok, text = fn(ossl, brssl, crt, key, env, work)
                cases.append((name, ok, text))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    suite = ET.Element("testsuite", name="interop_openssl35_mlkem")
    failures = skipped = 0
    for name, ok, text in cases:
        tc = ET.SubElement(suite, "testcase",
                           classname="interop_openssl35_mlkem", name=name)
        if ok is None:
            ET.SubElement(tc, "skipped", message=text)
            skipped += 1
        elif not ok:
            ET.SubElement(tc, "failure", message="wrong result").text = text
            failures += 1
        else:
            ET.SubElement(tc, "system-out").text = text
    suite.set("tests", str(len(cases)))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    ET.ElementTree(suite).write(args.o, encoding="utf-8",
                                xml_declaration=True)
    for name, ok, text in cases:
        print("%-4s %s" % ({None: "SKIP", True: "ok"}.get(ok, "FAIL"), name))
        if ok is False:
            print(text)
    if ossl:
        v = subprocess.run([ossl, "version"], capture_output=True, text=True,
                           env=env).stdout.strip()
        print("peer: %s (%s)" % (v, ossl))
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
