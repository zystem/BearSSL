#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""Tests of tools/fuzz.py with fake fuzzers (no clang, no build): a pass, a
crash, a run that ends too early, a saved crash that still fails, a saved
crash that was fixed, and the JUnit file.

    python3 -I test/fuzz_entry_test.py [-o results.xml]

Exit 0 when every case behaves as written.
"""

import argparse
import importlib.util
import os
import stat
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
from junit_util import write_junit  # noqa: E402

FAKE = '''#!/usr/bin/env python3
import os, shutil, sys, time
here = os.path.dirname(os.path.abspath(__file__))
mode = open(os.path.join(here, "mode")).read().split()
args = sys.argv[1:]
pos = [a for a in args if not a.startswith("-")]
opt = {a.split("=")[0]: a.split("=", 1)[1] for a in args if a.startswith("-") and "=" in a}
if "-runs=0" in args:
    sys.exit(0 if "replay-ok" in mode else 77)
if "-merge=1" in args:
    for n in sorted(os.listdir(pos[1]))[:2]:
        shutil.copy(os.path.join(pos[1], n), pos[0])
    sys.exit(0)
open(os.path.join(pos[0], "new-%d" % os.getpid()), "w").write("x")
if "short" not in mode:
    time.sleep(int(opt["-max_total_time"]))
for j in range(int(opt["-jobs"])):
    open("fuzz-%d.log" % j, "w").write("Done 100 runs in 1 second(s)\\n")
if "crash" in mode:
    open(opt["-artifact_prefix"] + "crash-abc", "w").write("boom")
    sys.exit(77)
sys.exit(0)
'''


def load():
    spec = importlib.util.spec_from_file_location(
        "fuzzentry", os.path.join(ROOT, "tools", "fuzz.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def scenario(m, mode, saved=False, seconds=4):
    """Run run_target("client") against a fake fuzzer; returns (props, problems, crashes dir files)."""
    with tempfile.TemporaryDirectory(prefix="fuzz-test-") as d:
        build = os.path.join(d, "build")
        os.makedirs(build)
        exe = os.path.join(build, "fuzz_client")
        with open(exe, "w") as f:
            f.write(FAKE)
        os.chmod(exe, os.stat(exe).st_mode | stat.S_IXUSR)
        with open(os.path.join(build, "mode"), "w") as f:
            f.write(mode)
        corpus = os.path.join(d, "corpus")
        crashes = os.path.join(d, "crashes")
        os.makedirs(os.path.join(corpus, "client"))
        os.makedirs(os.path.join(crashes, "client"))
        for n in ("a", "b", "c"):
            with open(os.path.join(corpus, "client", n), "w") as f:
                f.write(n)
        if saved:
            with open(os.path.join(crashes, "client", "crash-old"), "w") as f:
                f.write("old")
        a = types.SimpleNamespace(seconds=seconds, corpus=corpus, crashes=crashes, jobs=2)
        work = os.path.join(d, "work")
        os.makedirs(work)
        props, problems = m.run_target("client", a, build, work, dict(os.environ))
        return props, problems, sorted(os.listdir(os.path.join(crashes, "client")))


def check(cond, what, out):
    if not cond:
        out.append(what)


def case_pass(m):
    out = []
    props, problems, files = scenario(m, "")
    check(problems == [], "no problem expected, got %r" % problems, out)
    check(props["execs"] == 200, "execs %r, want 200 (2 jobs x 100)" % props["execs"], out)
    check(props["seconds_requested"] == 2, "seconds_requested %r" % props["seconds_requested"], out)
    check(props["seconds_measured"] >= 2, "seconds_measured %r" % props["seconds_measured"], out)
    check(props["corpus_files"] == 2, "the corpus was not merged: %r files" % props["corpus_files"], out)
    return out


def case_crash(m):
    out = []
    props, problems, files = scenario(m, "crash")
    check(any("exit 77" in p for p in problems), "the exit status was not reported: %r" % problems, out)
    check(any("new failing input" in p for p in problems), "the new crash was not reported: %r" % problems, out)
    check(files == ["crash-abc"], "crash files %r" % files, out)
    return out


def case_short(m):
    out = []
    props, problems, files = scenario(m, "short")
    check(any("under 90" in p for p in problems), "a run that ended at once passed: %r" % problems, out)
    return out


def case_saved_still_fails(m):
    out = []
    props, problems, files = scenario(m, "", saved=True)
    check(any("saved crash still fails" in p for p in problems), "got %r" % problems, out)
    check(props["execs"] == 0, "the target was fuzzed (execs %r)" % props["execs"], out)
    return out


def case_saved_fixed(m):
    out = []
    props, problems, files = scenario(m, "replay-ok", saved=True)
    check(problems == [], "a fixed old crash made a failure: %r" % problems, out)
    check(files == ["crash-old"], "crash files %r" % files, out)
    return out


def case_junit(m):
    out = []
    import xml.etree.ElementTree as ET
    with tempfile.TemporaryDirectory(prefix="fuzz-test-") as d:
        path = os.path.join(d, "r.xml")
        props = {"seconds_requested": 5, "seconds_measured": 5, "execs": 7, "corpus_files": 3}
        m.write_junit(path, [("client", props, []), ("server", props, ["boom"])])
        root = ET.parse(path).getroot()
        tcs = root.findall("testcase")
        check([t.get("name") for t in tcs] == ["client", "server"], "case names", out)
        got = {p.get("name"): p.get("value") for p in tcs[0].find("properties")}
        check(got == {k: str(v) for k, v in props.items()}, "properties %r" % got, out)
        check(tcs[0].find("failure") is None and tcs[1].find("failure") is not None,
              "failures are on the wrong cases", out)
        check(root.get("failures") == "1", "failures attribute %r" % root.get("failures"), out)
    return out


def case_locations(m):
    out = []
    build, lib = m.locations("/c", "/other")
    check((build, lib) == ("/c/build-fuzz", "/c/lib"),
          "with --cache everything goes under it (BUILD does not win): %r" % ((build, lib),), out)
    build, lib = m.locations(None, None)
    check(build == os.path.join(ROOT, "build-fuzz") and lib == os.path.join(ROOT, "build"),
          "defaults without --cache: %r" % ((build, lib),), out)
    build, lib = m.locations(None, "/other")
    check(build == "/other", "BUILD without --cache: %r" % build, out)
    return out


def case_junit_folder(m):
    """--junit in a folder that does not exist yet (the runner of GitHub gives only a path)."""
    out = []
    with tempfile.TemporaryDirectory(prefix="fuzz-test-") as d:
        path = os.path.join(d, "no", "such", "junit", "fuzz.xml")
        m.write_junit(path, [("client", {"execs": 1}, [])])
        check(os.path.isfile(path), "the file was not written in a new folder", out)
    return out


CASES = [case_locations, case_pass, case_crash, case_short, case_saved_still_fails, case_saved_fixed, case_junit,
         case_junit_folder]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-o", dest="xml", help="write JUnit XML to this file")
    a = ap.parse_args()
    m = load()
    cases = []
    for fn in CASES:
        problems = fn(m)
        print("%-5s %s%s" % ("ok" if not problems else "FAIL", fn.__name__,
                             "" if not problems else ": " + "; ".join(problems)))
        cases.append((fn.__name__, not problems, "; ".join(problems)))
    if a.xml:
        write_junit(a.xml, "fuzz_entry_test", cases)
    return 0 if all(ok for _, ok, _ in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
