# SPDX-License-Identifier: MIT
# Copyright (c) 2026 BearSSL TLS 1.3 fork contributors
"""A small writer of JUnit XML for the test scripts (import it after putting
the folder of the script on sys.path: `python3 -I` does not do that)."""

import xml.etree.ElementTree as ET


def write_junit(path, suite_name, cases):
    """cases: list of (name, ok, text); ok is True, False or None (skipped).
    Returns (failures, skipped)."""
    suite = ET.Element("testsuite", name=suite_name)
    failures = skipped = 0
    for name, ok, text in cases:
        tc = ET.SubElement(suite, "testcase", classname=suite_name, name=name)
        if ok is None:
            ET.SubElement(tc, "skipped", message=text)
            skipped += 1
        elif not ok:
            ET.SubElement(tc, "failure", message="check failed").text = text
            failures += 1
        elif text:
            ET.SubElement(tc, "system-out").text = text
    suite.set("tests", str(len(cases)))
    suite.set("failures", str(failures))
    suite.set("skipped", str(skipped))
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)
    return failures, skipped
