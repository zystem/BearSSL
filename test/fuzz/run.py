#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Run both fuzzing targets in parallel for a given time and report.

    python3 -I test/fuzz/run.py [seconds] [workers-per-target] [workdir]

Defaults: 86400 seconds (24 hours), 12 workers per target, build-fuzz-run.
Needs build-fuzz made by test/fuzz/build.py (BUILD names another place). The
corpus grows in WORKDIR/client and WORKDIR/server (seeded from build/seeds,
made by test/fuzz/mkseeds.py; SEEDS names another place); a crash, an
out-of-memory or a timeout leaves a file in WORKDIR/artifacts-*.
-o FILE writes the result as JUnit XML (one case for each target).
Exit status 0 if every job of both targets ran to its end and there is no
artifact; a run that did not start is a failure.
"""

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.dont_write_bytecode = True
from junit_util import write_junit  # noqa: E402

TARGETS = ("client", "server")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("seconds", nargs="?", type=int, default=86400)
    ap.add_argument("workers", nargs="?", type=int, default=12)
    ap.add_argument("workdir", nargs="?", default="build-fuzz-run")
    ap.add_argument("-o", dest="xml", help="write JUnit XML to this file")
    a = ap.parse_args()
    if a.seconds < 1 or a.workers < 1:
        sys.exit("seconds and workers must be at least 1")
    root = os.path.dirname(os.path.dirname(HERE))
    seeds = os.path.abspath(os.environ.get("SEEDS") or "build/seeds")
    build = os.path.abspath(os.environ.get("BUILD") or "build-fuzz")
    work = os.path.abspath(a.workdir)
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1")

    if not os.path.isdir(os.path.join(seeds, "client")):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "mkseeds.py"), seeds])
        if r.returncode:
            return 2
    # an empty seed directory (a seed generator that failed half way) would
    # start the fuzzers from nothing and still pass
    for t in TARGETS:
        d = os.path.join(seeds, t)
        if not os.path.isdir(d) or not os.listdir(d):
            print("no seeds in %s" % d)
            return 2

    procs = {}
    for t in TARGETS:
        corpus = os.path.join(work, t)
        logdir = os.path.join(work, "log-" + t)
        art = os.path.join(work, "artifacts-" + t)
        for d in (corpus, art, logdir):
            os.makedirs(d, exist_ok=True)
        for f in glob.glob(os.path.join(logdir, "fuzz-*.log")):
            os.remove(f)
        for s in os.listdir(os.path.join(seeds, t)):  # like cp -n: keep the corpus
            dst = os.path.join(corpus, s)
            if not os.path.exists(dst):
                shutil.copyfile(os.path.join(seeds, t, s), dst)
        log = open(os.path.join(logdir, "run.log"), "wb")
        # the fuzzers run in their log directories (they write fuzz-N.log there)
        try:
            procs[t] = subprocess.Popen(
                [os.path.join(build, "fuzz_" + t), corpus,
                 "-jobs=%d" % a.workers, "-workers=%d" % a.workers,
                 "-max_total_time=%d" % a.seconds, "-timeout=10",
                 "-rss_limit_mb=2048", "-artifact_prefix=" + art + "/"],
                cwd=logdir, env=env, stdout=log, stderr=subprocess.STDOUT)
        except OSError as e:
            print("FAIL  %s: the fuzzer did not start: %s" % (t, e))
            for p in procs.values():
                p.kill()
            return 2

    cases = []
    bad = False
    done_re = re.compile(r"^Done [1-9][0-9]* runs", re.M)
    for t in TARGETS:
        rc = procs[t].wait()
        problems = []
        if rc:
            problems.append("the fuzzer failed (exit %d, see %s)"
                            % (rc, os.path.join(work, "log-" + t)))
        n = len(os.listdir(os.path.join(work, "artifacts-" + t)))
        logs = sorted(glob.glob(os.path.join(work, "log-" + t, "fuzz-*.log")))
        done = 0
        last = ""
        for lf in logs:
            with open(lf, errors="replace") as f:
                text = f.read()
            if done_re.search(text):
                done += 1
            for line in text.splitlines():
                if "DONE" in line:
                    last = line[:100]
        if n:
            problems.append("%d artifact(s)" % n)
        if done != a.workers:
            problems.append("%d of %d jobs finished" % (done, a.workers))
        line = "%s: %d artifact(s); %d of %d jobs finished; corpus %d files; %s" % (
            t, n, done, a.workers, len(os.listdir(os.path.join(work, t))), last)
        print(line)
        for p in problems:
            print("FAIL  %s: %s" % (t, p))
        bad = bad or bool(problems)
        cases.append((t, not problems, line + "\n" + "\n".join(problems)))
    if a.xml:
        write_junit(a.xml, "fuzz", cases)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
