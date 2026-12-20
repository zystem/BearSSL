#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Runs scripts of tlsfuzzer (https://github.com/tlsfuzzer/tlsfuzzer) against
the TLS 1.3 server of this tree. Needs git, python3 (with venv), a C compiler,
network access (it fetches tlsfuzzer, tlslite-ng and the python package
ecdsa) and a built tree (make).

    python3 -I test/tlsfuzzer/run.py [-o FILE.xml] [workdir]    the scripts that must pass
    ALL=1 python3 -I test/tlsfuzzer/run.py [workdir]            every TLS 1.3 script, a table

The first form exits with 0 if every script in GATE passes (apart from the
probes listed as expected failures: they test X448, which is not
implemented). The second form only prints the table; most of what fails
there is a feature that is not implemented, or a connection that is closed
without the alert that tlsfuzzer expects (docs/conformance.md).
The hybrid group X25519MLKEM768 is tested with a second server (built with
-DWITH_MLKEM768=1) on PORT+1: the scripts of PQ_GATE, which need the python
package kyber-py. PORT (default 14433) and PORT+1 are below 32768, outside the
ephemeral range.
"""

import argparse
import glob
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
sys.dont_write_bytecode = True
from junit_util import write_junit  # noqa: E402

TLSFUZZER = "51aad6e9ae42f5b045fa9b76129fe0746631784d"
TLSLITE = "7e95ea1a86c0d42d8d931ff14134d31f01ce1d76"
GATE = ("conversation count-tickets finished hrr invalid-ciphers "
        "large-number-of-extensions lengths nociphers pkcs-signature "
        "record-padding rsa-signatures unencrypted-alert ecdhe-curves "
        "keyupdate record-layer-limits empty-alert finished-plaintext "
        "legacy-version keyshare-omitted ccs zero-content-type "
        "signature-algorithms multiple-ccs-messages zero-length-data").split()

# scripts against the server with X25519MLKEM768: case name, script, arguments
# (X25519MLKEM768 is the only hybrid group of the server; -n 0 runs every probe)
PQ_GATE = [
    ("mlkem", "test-tls13-mlkem.py", ["--kems", "x25519mlkem768", "-n", "0"]),
    ("no-mlkem-in-old-tls", "test-no-mlkem-in-old-tls.py",
     ["-d", "-C", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]),
]
PIP_PACKAGES = ["ecdsa==0.19.2", "kyber-py==1.2.0"]

# extra arguments of the scripts that need them
EXTRA = {
    "ecdhe-curves": ["-x", "sanity - x448", "-x", "x448 - key share from other curve",
                     "-x", "x448 - point at infinity",
                     "-x", "x448 - right 0-padded key_share",
                     "-x", "x448 - right-truncated key_share"],
    # -n 0 runs every probe; without it the script draws 40 at random, and
    # the large paddings are not tried in every run
    "finished": ["-n", "0"],
    # These probes want an alert for a second ChangeCipherSpec before the
    # Finished. RFC 9846, section 5, says to drop every one of them, which is
    # what the server does.
    "multiple-ccs-messages": ["-x", "second CCS before client finished",
                              "-x", "multiple CCS Messages in one TCP packet",
                              "-x", "CH and multiple CCS Messages in one TCP packet"],
}


def run(cmd, **kw):
    return subprocess.run(cmd, **kw).returncode  # the exit code


def fetch(url, commit, dest):
    if os.path.isdir(dest):
        return True
    return (run(["git", "clone", "-q", url, dest]) == 0 and
            run(["git", "-C", dest, "checkout", "-q", commit]) == 0)


def run_script(w, port, n, script=None, extra=None):
    """Returns (rc, summary line, output)."""
    out = os.path.join(w, n + ".out")
    env = dict(os.environ, PYTHONPATH=".:../tlslite-ng")
    with open(out, "wb") as fo:
        try:
            rc = subprocess.run(
                ["../venv/bin/python", "scripts/" + (script or "test-tls13-%s.py" % n),
                 "-h", "localhost", "-p", str(port)]
                + (EXTRA.get(n, []) if extra is None else extra),
                cwd=os.path.join(w, "tlsfuzzer"), env=env, stdout=fo,
                stderr=subprocess.STDOUT, timeout=900).returncode
        except subprocess.TimeoutExpired:
            rc = 124
    with open(out, errors="replace") as f:
        text = f.read()
    counts = " ".join(l for l in text.splitlines()
                      if re.match(r"(TOTAL|PASS|FAIL):", l))
    line = "%s rc=%d %s" % (n, rc, counts)
    print(line)
    if rc:
        i = text.find("\nFAILED")
        tail = "\n".join(text[i + 1:].splitlines()[:12]) if i >= 0 else ""
        if tail:
            print(tail)
        return rc, line, line + "\n" + tail
    return rc, line, line


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("workdir", nargs="?")
    ap.add_argument("-o", dest="xml")
    a = ap.parse_args()
    port = int(os.environ.get("PORT", "14433"))
    if port + 1 >= 32768:
        sys.exit("PORT and PORT+1 must be below 32768")
    if not os.path.isfile(os.path.join(ROOT, "build", "libbearssl.a")):
        print("build the library first (make)")
        return 2
    for p in (port, port + 1):
        probe = socket.socket()
        # like a listener: a connection of an earlier run in TIME_WAIT is no reason to stop
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", p))
        except OSError:
            print("port %d is in use" % p)
            return 2
        finally:
            probe.close()
    w = os.path.abspath(a.workdir) if a.workdir else tempfile.mkdtemp()
    os.makedirs(w, exist_ok=True)
    if not (fetch("https://github.com/tlsfuzzer/tlsfuzzer.git", TLSFUZZER,
                  os.path.join(w, "tlsfuzzer")) and
            fetch("https://github.com/tlsfuzzer/tlslite-ng.git", TLSLITE,
                  os.path.join(w, "tlslite-ng"))):
        return 2
    venv = os.path.join(w, "venv")
    if not os.path.isdir(venv) and run([sys.executable, "-m", "venv", venv]):
        return 2
    # a work directory made by an older version of this script lacks kyber-py
    if run([os.path.join(venv, "bin", "python"), "-c", "import ecdsa, kyber_py"],
           stderr=subprocess.DEVNULL):
        if run([os.path.join(venv, "bin", "pip"), "-q", "install"] + PIP_PACKAGES):
            return 2
    cc = os.environ.get("CC") or "cc"
    if run([cc, "-DWITH_TLS13", "-DSERVER_RSA=1", "-I" + os.path.join(ROOT, "inc"),
            "-I" + os.path.join(ROOT, "samples"), "-o", os.path.join(w, "server"),
            os.path.join(HERE, "server.c"),
            os.path.join(ROOT, "build", "libbearssl.a")]):
        return 2
    if run([cc, "-DWITH_TLS13", "-DWITH_MLKEM768=1", "-DSERVER_RSA=1",
            "-I" + os.path.join(ROOT, "inc"), "-I" + os.path.join(ROOT, "samples"),
            "-o", os.path.join(w, "server_pq"), os.path.join(HERE, "server.c"),
            os.path.join(ROOT, "build", "libbearssl.a")]):
        return 2
    srvs = []
    for prog, pt in (("server", port), ("server_pq", port + 1)):
        with open(os.path.join(w, prog + ".log"), "wb") as log:
            srvs.append(subprocess.Popen([os.path.join(w, prog), str(pt)],
                                         stdout=log, stderr=subprocess.STDOUT))
    try:
        time.sleep(1)
        if os.environ.get("ALL"):
            for f in sorted(glob.glob(os.path.join(w, "tlsfuzzer", "scripts",
                                                   "test-tls13-*.py"))):
                run_script(w, port, os.path.basename(f)[len("test-tls13-"):-3])
            return 0
        cases = []
        for n in GATE:
            rc, _, text = run_script(w, port, n)
            cases.append((n, rc == 0, text))
        for n, script, extra in PQ_GATE:
            rc, _, text = run_script(w, port + 1, n, script, extra)
            cases.append((n, rc == 0, text))
    finally:
        for srv in srvs:
            srv.terminate()
            srv.wait()
    if a.xml:
        write_junit(a.xml, "tlsfuzzer", cases)
    if all(c[1] for c in cases):
        print("tlsfuzzer: ok")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
