#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""The one entry point of the long fuzz run of this repository.

    python3 -I tools/fuzz.py --seconds N --corpus DIR --crashes DIR --junit FILE [--jobs J]

It builds the two targets (client and server engine, clang with libFuzzer,
AddressSanitizer and UndefinedBehaviorSanitizer: test/fuzz/build.py) and
fuzzes each for N/2 seconds, one after the other.

  --corpus DIR   a folder that outlives the run: DIR/client/ and DIR/server/.
                 A folder that is empty gets the seeds (test/fuzz/mkseeds.py).
                 At the end the corpus is merged (libFuzzer -merge=1) so that
                 it does not grow without end.
  --crashes DIR  DIR/client/ and DIR/server/ get each failing input. The
                 inputs that are already there are replayed first: one that
                 still fails is a failure of the run, and its target is not
                 fuzzed.
  --junit FILE   one test case for each target, with the properties
                 seconds_requested, seconds_measured, execs, corpus_files.
  --jobs J       parallel jobs for each target (default: the CPUs, at most 4).
  --cache DIR    a folder that outlives the run but may be wiped at any time:
                 the build of the targets (DIR/build-fuzz) and of the library
                 for the seeds (DIR/lib) go there and nowhere else. Without it
                 they go to build-fuzz and build in the repository (BUILD names
                 another place for the targets). A wiped cache only makes the
                 next run slower.

Exit status 0 only when no target failed and each one measured at least 90 %
of its seconds. The run uses no network and no secret; the logs go to a
temporary folder that is removed. It stops when vm.mmap_rnd_bits is above 28: an
AddressSanitizer binary of an old libasan then crashes at start now and then.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = ("client", "server")
MIN_SHARE = 0.9
FUZZ_FLAGS = ["-timeout=10", "-rss_limit_mb=2048"]


def mmap_rnd_bits():
    try:
        with open("/proc/sys/vm/mmap_rnd_bits") as f:
            return int(f.read())
    except (OSError, ValueError):
        return None


def tail(path, n=15):
    try:
        with open(path, errors="replace") as f:
            return "".join(f.readlines()[-n:])
    except OSError:
        return "(no log)"


def locations(cache, build_env):
    """Where the targets and the library for the seeds are built."""
    if cache:
        return os.path.join(cache, "build-fuzz"), os.path.join(cache, "lib")
    return (os.path.abspath(build_env or os.path.join(ROOT, "build-fuzz")),
            os.path.join(ROOT, "build"))


def listing(d):
    return sorted(os.path.join(d, n) for n in os.listdir(d))


def run_target(t, a, build, work, env):
    """Fuzz one target; returns (properties, problems)."""
    exe = os.path.join(build, "fuzz_" + t)
    corpus = os.path.join(a.corpus, t)
    crashes = os.path.join(a.crashes, t)
    seconds = a.seconds // len(TARGETS)
    props = {"seconds_requested": seconds, "seconds_measured": 0,
             "execs": 0, "corpus_files": 0}
    problems = []
    for d in (corpus, crashes):
        os.makedirs(d, exist_ok=True)

    saved = listing(crashes)
    if saved:
        r = subprocess.run([exe, "-runs=0"] + FUZZ_FLAGS + saved, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode:
            problems.append("a saved crash still fails (exit %d, %d file(s) in %s)"
                            % (r.returncode, len(saved), crashes))
            return props, problems

    if not os.listdir(corpus):
        seeds = os.path.join(work, "seeds")
        r = subprocess.run([sys.executable, "-I",
                            os.path.join(ROOT, "test", "fuzz", "mkseeds.py"), seeds],
                           env=dict(env, BUILD=a.libdir))
        if r.returncode or not os.path.isdir(os.path.join(seeds, t)) \
                or not os.listdir(os.path.join(seeds, t)):
            problems.append("no seeds could be made")
            return props, problems
        for n in os.listdir(os.path.join(seeds, t)):
            shutil.copyfile(os.path.join(seeds, t, n), os.path.join(corpus, n))

    logdir = os.path.join(work, "log-" + t)
    os.makedirs(logdir)
    start = time.monotonic()
    try:
        with open(os.path.join(logdir, "run.log"), "wb") as log:
            r = subprocess.run(
                [exe, corpus, "-jobs=%d" % a.jobs, "-workers=%d" % a.jobs,
                 "-max_total_time=%d" % seconds, "-artifact_prefix=" + crashes + os.sep]
                + FUZZ_FLAGS, cwd=logdir, env=env, stdout=log, stderr=subprocess.STDOUT)
    except OSError as e:
        problems.append("the fuzzer did not start: %s" % e)
        return props, problems
    props["seconds_measured"] = round(time.monotonic() - start)
    if r.returncode:
        problems.append("the fuzzer failed (exit %d); the end of its log:\n%s"
                        % (r.returncode, tail(os.path.join(logdir, "run.log"))))
    new = [f for f in listing(crashes) if f not in saved]
    if new:
        problems.append("%d new failing input(s) in %s" % (len(new), crashes))
    done = 0
    for n in os.listdir(logdir):
        if n.startswith("fuzz-") and n.endswith(".log"):
            with open(os.path.join(logdir, n), errors="replace") as f:
                m = re.search(r"^Done ([0-9]+) runs", f.read(), re.M)
            if m:
                done += 1
                props["execs"] += int(m.group(1))
    if done != a.jobs:
        problems.append("%d of %d jobs finished" % (done, a.jobs))
    if props["seconds_measured"] < MIN_SHARE * seconds:
        problems.append("measured %d s of %d s requested (under 90 %%)"
                        % (props["seconds_measured"], seconds))

    # keep the corpus small: only the inputs that add coverage
    merged = os.path.join(work, "merged-" + t)
    os.makedirs(merged)
    r = subprocess.run([exe, "-merge=1", merged, corpus] + FUZZ_FLAGS, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode or not os.listdir(merged):
        problems.append("the corpus could not be merged (exit %d)" % r.returncode)
    else:
        tmp = corpus + ".new"
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.copytree(merged, tmp)
        shutil.rmtree(corpus)
        os.rename(tmp, corpus)
    props["corpus_files"] = len(os.listdir(corpus))
    return props, problems


def write_junit(path, cases):
    suite = ET.Element("testsuite", name="fuzz")
    failures = 0
    for t, props, problems in cases:
        tc = ET.SubElement(suite, "testcase", classname="fuzz", name=t)
        p = ET.SubElement(tc, "properties")
        for k, v in props.items():
            ET.SubElement(p, "property", name=k, value=str(v))
        if problems:
            failures += 1
            ET.SubElement(tc, "failure", message="check failed").text = "\n".join(problems)
    suite.set("tests", str(len(cases)))
    suite.set("failures", str(failures))
    # the folder of the file may not exist yet (a runner gives only a path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=int, required=True)
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--crashes", required=True)
    ap.add_argument("--junit", required=True)
    ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--cache")
    a = ap.parse_args()
    if a.seconds < len(TARGETS) or a.jobs < 1:
        sys.exit("--seconds must be at least %d and --jobs at least 1" % len(TARGETS))
    for n in ("corpus", "crashes"):
        setattr(a, n, os.path.abspath(getattr(a, n)))
    if a.cache:
        a.cache = os.path.abspath(a.cache)
    bits = mmap_rnd_bits()
    if bits is not None and bits > 28:
        sys.exit("vm.mmap_rnd_bits is %d (above 28): AddressSanitizer binaries of an old "
                 "libasan crash at start; the owner sets it to 28" % bits)
    if bits is None:
        print("note: vm.mmap_rnd_bits could not be read, not checked")

    build, a.libdir = locations(a.cache, os.environ.get("BUILD"))
    r = subprocess.run([sys.executable, "-I",
                        os.path.join(ROOT, "test", "fuzz", "build.py"), build])
    if r.returncode:
        print("FAIL  the targets were not built")
        return 2
    if not os.path.isfile(os.path.join(a.libdir, "libbearssl.a")):
        r = subprocess.run(["make", "-C", ROOT, "-j%d" % a.jobs, "BUILD=" + a.libdir,
                            os.path.join(a.libdir, "libbearssl.a")])
        if r.returncode:
            print("FAIL  the library for the seeds was not built")
            return 2

    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1")
    cases = []
    bad = False
    with tempfile.TemporaryDirectory(prefix="fuzz-") as work:
        for t in TARGETS:
            props, problems = run_target(t, a, build, work, env)
            cases.append((t, props, problems))
            print("%s: %s" % (t, " ".join("%s=%s" % kv for kv in props.items())))
            for p in problems:
                print("FAIL  %s: %s" % (t, p))
            bad = bad or bool(problems)
    write_junit(a.junit, cases)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main())
