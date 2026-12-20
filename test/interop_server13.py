#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Interoperability of the TLS 1.3 server and client (build/brssl) with other
implementations: OpenSSL (s_client, s_server), GnuTLS (gnutls-cli,
gnutls-serv) and Go (programs in test/interop_go).

    python3 -I test/interop_server13.py [-o FILE.xml] [path/to/brssl]

A peer that is not installed is skipped (and the script says so), unless it
is named in REQUIRE (for example REQUIRE="openssl gnutls go"): then it is a
failure. A Go program that is installed but does not build is always a
failure. EXPECT=n makes the script fail if it did not run exactly n cases.
openssl is also needed to make the certificates (exit 2 without it).
PORT (default 14445) and PORT+1 are below 32768 (outside the ephemeral
range). FAILDIR (default interop-failed-logs) receives the logs of a case
that failed. The script stops only the processes that it started.
-o writes JUnit XML. Exit 0 if every case passed.
"""

import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
from junit_util import write_junit  # noqa: E402

PRI = "NORMAL:-VERS-ALL:+VERS-TLS1.3"
PING = b"ping-from-peer\n"


class Run:
    def __init__(self, brssl, d, port, faildir):
        self.brssl, self.d, self.port, self.port2 = brssl, d, port, port + 1
        self.faildir = faildir
        self.cases = []          # (name, ok, text)
        self.procs = []          # started and not yet stopped
        self.skipped = []
        self.failed_setup = False
        self.have = {}

    def p(self, name):
        return os.path.join(self.d, name)

    # ---- processes ----
    def spawn(self, cmd, log, script=None, cwd=None):
        """Starts a program; script (a list of seconds to wait and bytes to
        write) feeds its stdin, which is then closed."""
        with open(self.p(log), "wb") as fo:
            proc = subprocess.Popen(
                cmd, cwd=cwd, stdout=fo, stderr=subprocess.STDOUT,
                stdin=subprocess.PIPE if script is not None else subprocess.DEVNULL)
        if script is not None:
            def feed():
                try:
                    for item in script:
                        if isinstance(item, (int, float)):
                            time.sleep(item)
                        else:
                            proc.stdin.write(item)
                            proc.stdin.flush()
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass
            threading.Thread(target=feed, daemon=True).start()
        self.procs.append(proc)
        return proc

    def finish(self, cmd, log, script=None, timeout=15):
        """Runs a client to its end (or kills it after the timeout); returns its exit code."""
        proc = self.spawn(cmd, log, script)
        try:
            return proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124
        finally:
            self.stop(proc, pause=0)

    def stop(self, proc, pause=1):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if proc in self.procs:
            self.procs.remove(proc)
        if pause:
            time.sleep(pause)

    def stop_all(self):
        for proc in list(self.procs):
            self.stop(proc, pause=0)

    @staticmethod
    def listening(port):
        for f in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(f) as fh:
                    next(fh)
                    for line in fh:
                        cols = line.split()
                        if cols[3] == "0A" and int(cols[1].split(":")[1], 16) == port:
                            return True
            except OSError:
                pass
        return False

    def wait_port(self, port, proc):
        for _ in range(150):
            if self.listening(port):
                return True
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        print("      nothing listens on port %d after 15 s" % port)
        return False

    # ---- reporting ----
    def text(self, name):
        try:
            with open(self.p(name), errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def has(self, log, regex):
        return re.search(regex, self.text(log), re.M) is not None

    def report(self, name, ok):
        detail = ""
        if ok:
            print("ok    " + name)
        else:
            print("FAIL  " + name)
            dest = os.path.join(self.faildir, re.sub(r"[^A-Za-z0-9]", "_", name))
            os.makedirs(dest, exist_ok=True)
            for f in os.listdir(self.d):
                if f.endswith(".log"):
                    shutil.copy(self.p(f), dest)
            print("      logs kept in " + dest)
            for log in ("bs.log", "p.log", "gs.log", "gu.log"):
                t = self.text(log)
                if t.strip():
                    tail = "\n".join(t.splitlines()[-8:])
                    print("      --- %s (last lines)" % log)
                    print("\n".join("      " + l for l in tail.splitlines()))
                    detail += "--- %s\n%s\n" % (log, tail)
        self.cases.append((name, ok, detail))

    # ---- our server and the checks of a peer client ----
    def start_server(self, *args, script=None, extra_first=()):
        cmd = [self.brssl, "server", "-p", str(self.port), "-vmax", "tls13"] + list(args)
        srv = self.spawn(cmd, "bs.log",
                         script if script is not None else [2, b"pong-from-bear\n"])
        self.wait_port(self.port, srv)
        return srv

    def server_case(self, name, srv, client_cmd, client_log="p.log"):
        """A client of another implementation against our server: it sends
        "ping" and must receive "pong-from-bear"; the server must print the ping."""
        self.finish(client_cmd, client_log, [0.4, PING, 3.3])
        ok = (self.has("bs.log", "ping-from-peer") and
              self.has(client_log, "pong-from-bear"))
        self.report(name, ok)
        self.stop(srv)

    def bear_client(self, port, ca, extra=()):
        return self.finish(
            [self.brssl, "client", "127.0.0.1:%d" % port, "-sni", "localhost",
             "-vmax", "tls13", "-CA", ca] + list(extra),
            "p.log", [b"ping-from-bear\n", 1.5])


def make_certs(d):
    specs = [("ec", "ec", "prime256v1"), ("p384", "ec", "secp384r1"),
             ("rsa", "rsa:2048", None), ("p521", "ec", "secp521r1"),
             ("cp521", "ec", "secp521r1"), ("cec", "ec", "prime256v1"),
             ("crsa", "rsa:2048", None)]
    for n, kind, curve in specs:
        spec = [kind] + (["-pkeyopt", "ec_paramgen_curve:" + curve] if curve else [])
        r = subprocess.run(
            ["openssl", "req", "-x509", "-newkey"] + spec +
            ["-nodes", "-keyout", os.path.join(d, n + ".key"),
             "-out", os.path.join(d, n + ".crt"), "-days", "2",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode:
            print("FAIL  openssl could not make the certificate " + n)
            return False
    return True


# the client certificate of the mTLS cases: name, server certificate, client certificate
MTLS = [("mTLS ecdsa", "ec", "cec"), ("mTLS rsa-pss", "ec", "crsa")]


def openssl_client(r, cert, extra=(), groups=None):
    cmd = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % r.port,
           "-tls1_3", "-brief", "-CAfile", r.p(cert + ".crt")] + list(extra)
    return cmd


def run_all(r):
    d = r.p
    if r.have["openssl"]:
        for name, cert, ccert in (
                [("ecdsa-p256", "ec", None), ("ecdsa-p384", "p384", None),
                 ("rsa-pss", "rsa", None)] + MTLS):
            args = ["-cert", d(cert + ".crt"), "-key", d(cert + ".key")]
            extra = []
            if ccert:
                args += ["-CA", d(ccert + ".crt")]
                extra = ["-cert", d(ccert + ".crt"), "-key", d(ccert + ".key")]
            srv = r.start_server(*args)
            r.server_case("openssl client -> bear server, " + name, srv,
                          openssl_client(r, cert, extra))
        # HelloRetryRequest from our server: the client offers X448 first
        srv = r.start_server("-cert", d("ec.crt"), "-key", d("ec.key"))
        r.server_case("openssl client -> bear server, HelloRetryRequest", srv,
                      openssl_client(r, "ec", ["-groups", "X448:P-256"]))

    if r.have["gnutls"]:
        for name, cert, ccert in (
                [("ecdsa-p256", "ec", None), ("rsa-pss", "rsa", None)] + MTLS):
            args = ["-cert", d(cert + ".crt"), "-key", d(cert + ".key")]
            extra = []
            if ccert:
                args += ["-CA", d(ccert + ".crt")]
                extra = ["--x509certfile", d(ccert + ".crt"),
                         "--x509keyfile", d(ccert + ".key")]
            srv = r.start_server(*args)
            r.server_case("gnutls client -> bear server, " + name, srv,
                          ["gnutls-cli", "--priority", PRI, "-p", str(r.port), "localhost",
                           "--x509cafile", d(cert + ".crt")] + extra)

    goclient = goserver = None
    if r.have["go"]:
        goclient, goserver = r.p("goclient"), r.p("goserver")
        for prog in ("goclient", "goserver"):
            rc = subprocess.run(["go", "build", "-o", r.p(prog), "./" + prog],
                                cwd=os.path.join(HERE, "interop_go")).returncode
            if rc:
                print("FAIL  go is installed and the programs do not build")
                r.failed_setup = True
                goclient = goserver = None
                break
    if goclient:
        for name, cert, ccert in (
                [("ecdsa-p256", "ec", None), ("ecdsa-p384", "p384", None),
                 ("rsa-pss", "rsa", None)] + MTLS):
            args = ["-cert", d(cert + ".crt"), "-key", d(cert + ".key")]
            extra = []
            if ccert:
                args += ["-CA", d(ccert + ".crt")]
                extra = ["-cert", d(ccert + ".crt"), "-key", d(ccert + ".key")]
            srv = r.start_server(*args)
            r.finish([goclient, "-addr", "127.0.0.1:%d" % r.port,
                      "-ca", d(cert + ".crt")] + extra, "p.log")
            ok = (r.has("p.log", "version=304") and
                  r.has("p.log", 'received "pong-from-bear') and
                  r.has("bs.log", "ping-from-go"))
            r.report("go client -> bear server, " + name, ok)
            r.stop(srv)
        # our client against the Go server
        for name, cert, extra, ccert in [
                ("ecdsa-p256", "ec", [], ""), ("rsa-pss cert", "rsa", [], ""),
                ("HelloRetryRequest to P-384", "ec", ["-curve", "p384"], ""),
                ("mTLS ecdsa", "ec", [], "cec"), ("mTLS rsa-pss", "ec", [], "crsa"),
                ("mTLS after HelloRetryRequest", "ec", ["-curve", "p384"], "cec")]:
            sa, ca = [], []
            if ccert:
                sa = ["-ca", d(ccert + ".crt")]
                ca = ["-cert", d(ccert + ".crt"), "-key", d(ccert + ".key")]
            bg = r.spawn([goserver, "-addr", "127.0.0.1:%d" % r.port2,
                          "-cert", d(cert + ".crt"), "-key", d(cert + ".key")]
                         + extra + sa, "gs.log")
            r.wait_port(r.port2, bg)
            r.bear_client(r.port2, d(cert + ".crt"), ca)
            r.report("bear client -> go server, " + name,
                     r.has("p.log", "TLS 1.3") and r.has("p.log", "ping-from-bear"))
            r.stop(bg, pause=0.5)

    if r.have["gnutls"]:
        for name, cert, ccert in [("ecdsa-p256", "ec", ""), ("rsa-pss cert", "rsa", ""),
                                  ("mTLS ecdsa", "ec", "cec"), ("mTLS rsa-pss", "ec", "crsa")]:
            sa, ca = [], []
            if ccert:
                sa = ["--require-client-cert", "--x509cafile", d(ccert + ".crt")]
                ca = ["-cert", d(ccert + ".crt"), "-key", d(ccert + ".key")]
            bg = r.spawn(["gnutls-serv", "--port", str(r.port2), "--priority", PRI,
                          "--x509certfile", d(cert + ".crt"),
                          "--x509keyfile", d(cert + ".key")] + sa, "gu.log")
            r.wait_port(r.port2, bg)
            r.bear_client(r.port2, d(cert + ".crt"), ca)
            r.report("bear client -> gnutls server, " + name, r.has("p.log", "TLS 1.3"))
            r.stop(bg)

    # session resumption (TLS 1.3 tickets): the client connects twice
    if r.have["openssl"]:
        srv = r.start_server("-cert", d("ec.crt"), "-key", d("ec.key"), "-cache", "8192")
        base = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % r.port,
                "-tls1_3", "-CAfile", d("ec.crt")]
        r.finish(base + ["-sess_out", d("sess.pem")], "p1.log", [0.4, b"hi\n", 1])
        r.finish(base + ["-sess_in", d("sess.pem")], "p2.log", [0.4, b"hi\n", 1])
        r.report("openssl client resumes a session of the bear server",
                 r.has("p1.log", r"^New, TLSv1\.3") and r.has("p2.log", r"^Reused, TLSv1\.3"))
        r.stop(srv)
    if goclient:
        srv = r.start_server("-cert", d("ec.crt"), "-key", d("ec.key"), "-cache", "8192")
        r.finish([goclient, "-addr", "127.0.0.1:%d" % r.port, "-ca", d("ec.crt"),
                  "-resume"], "p.log")
        r.report("go client resumes a session of the bear server",
                 r.has("p.log", r"connection 2: .*resumed=true"))
        r.stop(srv)
    if r.have["gnutls"]:
        srv = r.start_server("-cert", d("ec.crt"), "-key", d("ec.key"), "-cache", "8192")
        r.finish(["gnutls-cli", "--priority", PRI, "-p", str(r.port), "localhost",
                  "--x509cafile", d("ec.crt"), "--resume"], "p.log", [0.4, b"hi\n", 3])
        r.report("gnutls client resumes a session of the bear server",
                 r.has("p.log", "Resume Handshake was completed"))
        r.stop(srv)

    # KeyUpdate: our engine changes its sending key every 2 records (-ku 2);
    # the peer must read all the lines that follow the updates
    lines = list(range(1, 9))
    ku_script = [1]
    for i in lines:
        ku_script += [b"ku-line-%d\n" % i, 0.3]
    ku_script += [2]
    if r.have["openssl"]:
        srv = r.start_server("-ku", "2", "-cert", d("ec.crt"), "-key", d("ec.key"),
                             script=ku_script)
        r.finish(["openssl", "s_client", "-connect", "127.0.0.1:%d" % r.port,
                  "-tls1_3", "-CAfile", d("ec.crt")], "p.log", [6])
        r.report("bear server changes its key every 2 records, openssl client reads on",
                 all(r.has("p.log", "^ku-line-%d" % i) for i in lines))
        r.stop(srv)
        bg = r.spawn(["openssl", "s_server", "-accept", str(r.port2), "-cert", "ec.crt",
                      "-key", "ec.key", "-quiet", "-rev"], "srv.log", cwd=r.d)
        r.wait_port(r.port2, bg)
        cscript = [0.5]
        for i in lines:
            cscript += [b"ku-line-%d\n" % i, 0.3]
        cscript += [1]
        r.finish([r.brssl, "client", "127.0.0.1:%d" % r.port2, "-sni", "localhost",
                  "-vmax", "tls13", "-ku", "2", "-CA", d("ec.crt")], "p.log", cscript)
        # s_server -rev sends each line back, reversed
        r.report("bear client changes its key every 2 records, openssl server reads on",
                 all(r.has("p.log", "%d-enil-uk" % i) for i in lines))
        r.stop(bg, pause=0)
    if r.have["gnutls"]:
        srv = r.start_server("-ku", "2", "-cert", d("ec.crt"), "-key", d("ec.key"),
                             script=ku_script)
        r.finish(["gnutls-cli", "--priority", PRI, "-p", str(r.port), "localhost",
                  "--x509cafile", d("ec.crt")], "p.log", [6])
        r.report("bear server changes its key every 2 records, gnutls client reads on",
                 all(r.has("p.log", "ku-line-%d" % i) for i in lines))
        r.stop(srv)

    # the schemes with SHA-512 (ECDSA P-521, RSA-PSS), in the three roles that
    # verify or make a signature: our server signs, our client verifies the
    # server, our server verifies a client certificate
    if r.have["openssl"]:
        for name, cert, alg in [("ecdsa-p521 (sha512)", "p521", "ecdsa_secp521r1_sha512"),
                                ("rsa-pss sha512", "rsa", "rsa_pss_rsae_sha512")]:
            srv = r.start_server("-cert", d(cert + ".crt"), "-key", d(cert + ".key"))
            r.server_case("openssl client -> bear server, " + name, srv,
                          openssl_client(r, cert, ["-sigalgs", alg]))
        srv = r.start_server("-cert", d("ec.crt"), "-key", d("ec.key"), "-CA", d("cp521.crt"))
        r.server_case("openssl client -> bear server, client ecdsa-p521 (sha512)", srv,
                      openssl_client(r, "ec", ["-cert", d("cp521.crt"), "-key", d("cp521.key"),
                                               "-client_sigalgs", "ecdsa_secp521r1_sha512"]))
        bg = r.spawn(["openssl", "s_server", "-accept", str(r.port2), "-cert", "ec.crt",
                      "-key", "ec.key", "-www", "-quiet", "-Verify", "1",
                      "-CAfile", "cp521.crt", "-verify_return_error"], "srv.log", cwd=r.d)
        r.wait_port(r.port2, bg)
        r.bear_client(r.port2, d("ec.crt"), ["-cert", d("cp521.crt"), "-key", d("cp521.key")])
        r.report("bear client -> openssl server, client ecdsa-p521 (sha512)",
                 r.has("p.log", "TLS 1.3"))
        r.stop(bg, pause=0)
        for name, cert, alg in [("ecdsa-p521", "p521", "ecdsa_secp521r1_sha512"),
                                ("rsa-pss sha512", "rsa", "rsa_pss_rsae_sha512")]:
            bg = r.spawn(["openssl", "s_server", "-accept", str(r.port2),
                          "-cert", cert + ".crt", "-key", cert + ".key", "-www", "-quiet",
                          "-sigalgs", alg], "srv.log", cwd=r.d)
            r.wait_port(r.port2, bg)
            r.bear_client(r.port2, d(cert + ".crt"))
            r.report("bear client -> openssl server, " + name, r.has("p.log", "TLS 1.3"))
            r.stop(bg, pause=0)

    # the same schemes with GnuTLS and Go
    if r.have["gnutls"]:
        for name, cert, sig in [("ecdsa-p521", "p521", "+SIGN-ECDSA-SECP521R1-SHA512"),
                                ("rsa-pss sha512", "rsa", "+SIGN-RSA-PSS-RSAE-SHA512")]:
            pri = PRI + ":-SIGN-ALL:" + sig
            srv = r.start_server("-cert", d(cert + ".crt"), "-key", d(cert + ".key"))
            r.server_case("gnutls client -> bear server, " + name, srv,
                          ["gnutls-cli", "--priority", pri, "-p", str(r.port), "localhost",
                           "--x509cafile", d(cert + ".crt")])
            bg = r.spawn(["gnutls-serv", "--port", str(r.port2), "--priority", pri,
                          "--x509certfile", d(cert + ".crt"),
                          "--x509keyfile", d(cert + ".key")], "gu.log")
            r.wait_port(r.port2, bg)
            r.bear_client(r.port2, d(cert + ".crt"))
            r.report("bear client -> gnutls server, " + name, r.has("p.log", "TLS 1.3"))
            r.stop(bg)
    if goclient:
        # a P-521 certificate can only be used with ecdsa_secp521r1_sha512
        srv = r.start_server("-cert", d("p521.crt"), "-key", d("p521.key"))
        r.finish([goclient, "-addr", "127.0.0.1:%d" % r.port, "-ca", d("p521.crt")], "p.log")
        r.report("go client -> bear server, ecdsa-p521 (sha512)",
                 r.has("p.log", "version=304") and r.has("p.log", 'received "pong-from-bear'))
        r.stop(srv)
        bg = r.spawn([goserver, "-addr", "127.0.0.1:%d" % r.port2, "-cert", d("p521.crt"),
                      "-key", d("p521.key")], "gs.log")
        r.wait_port(r.port2, bg)
        r.bear_client(r.port2, d("p521.crt"))
        r.report("bear client -> go server, ecdsa-p521 (sha512)",
                 r.has("p.log", "TLS 1.3") and r.has("p.log", "ping-from-bear"))
        r.stop(bg, pause=0)

    # our client resumes a session of other servers
    lib = os.path.join(ROOT, "build", "libbearssl.a")
    rc = None
    if os.path.isfile(lib):
        rc = subprocess.run(
            [os.environ.get("CC") or "cc", "-O1", "-I" + os.path.join(ROOT, "src"),
             "-I" + os.path.join(ROOT, "inc"), os.path.join(HERE, "resume_client.c"),
             lib, "-o", d("resume_client")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    if rc == 0:
        def resume(name, cmd, log, cwd=None):
            bg = r.spawn(cmd, log, cwd=cwd)
            r.wait_port(r.port2, bg)
            code = r.finish([d("resume_client"), "127.0.0.1", str(r.port2)], "p.log")
            r.report("bear client resumes a session of the %s server" % name, code == 0)
            r.stop(bg, pause=0)
        if r.have["openssl"]:
            resume("openssl", ["openssl", "s_server", "-accept", str(r.port2), "-cert",
                               "ec.crt", "-key", "ec.key", "-www", "-quiet"], "srv.log", r.d)
        if goclient:
            resume("go", [goserver, "-addr", "127.0.0.1:%d" % r.port2,
                          "-cert", d("ec.crt"), "-key", d("ec.key")], "gs.log")
        if r.have["gnutls"]:
            resume("gnutls", ["gnutls-serv", "--port", str(r.port2), "--priority", PRI,
                              "--x509certfile", d("ec.crt"), "--x509keyfile", d("ec.key")],
                   "gu.log")
    else:
        print("note: resume_client was not built; the 3 cases of our client resuming "
              "a session are not run")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("brssl", nargs="?", default="build/brssl")
    ap.add_argument("-o", dest="xml")
    a = ap.parse_args()
    port = int(os.environ.get("PORT", "14445"))
    if port + 1 >= 32768:
        sys.exit("PORT and PORT+1 must be below 32768")
    for p in (port, port + 1):
        probe = socket.socket()
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", p))
        except OSError:
            print("port %d is in use" % p)
            return 2
        finally:
            probe.close()
    if not shutil.which("openssl"):
        print("FAIL  openssl is needed to make the certificates")
        return 2
    faildir = os.path.abspath(os.environ.get("FAILDIR") or "interop-failed-logs")
    d = tempfile.mkdtemp()
    r = Run(os.path.abspath(a.brssl), d, port, faildir)
    required = os.environ.get("REQUIRE", "").split()
    r.have = {"openssl": True,
              "gnutls": bool(shutil.which("gnutls-cli") and shutil.which("gnutls-serv")),
              "go": bool(shutil.which("go"))}
    setup_fail = False
    for peer, ok in r.have.items():
        if not ok:
            if peer in required:
                print("FAIL  %s is required and not installed" % peer)
                setup_fail = True
            else:
                r.skipped.append(peer)
    try:
        if not make_certs(d):
            return 2
        run_all(r)
    finally:
        r.stop_all()
        shutil.rmtree(d, ignore_errors=True)
    n = len(r.cases)
    print("cases run: %d%s" % (n, "; peers not installed: " + " ".join(r.skipped)
                               if r.skipped else ""))
    fail = setup_fail or r.failed_setup or any(not c[1] for c in r.cases)
    expect = os.environ.get("EXPECT")
    if expect and str(n) != expect:
        print("FAIL  expected %s cases" % expect)
        fail = True
        r.cases.append(("expected number of cases", False, "expected %s, ran %d" % (expect, n)))
    if a.xml:
        write_junit(a.xml, "interop_server13", r.cases)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
