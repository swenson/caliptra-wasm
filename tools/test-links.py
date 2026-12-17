#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Print Markdown links that run a CI job's failed tests in the browser.

Reads the JUnit report that cargo-nextest writes (caliptra-sw's CI has it at
/tmp/junit.xml) and the bundle.json that tools/build-test-bundle.sh made from
the same commit. A failed test that the bundle does not have is listed without
a link. Prints nothing if no test failed.

In a GitHub Actions job:
    tools/test-links.py /tmp/junit.xml www/tests/pr-123/bundle.json \\
        https://example.github.io/caliptra-wasm/tests.html >> "$GITHUB_STEP_SUMMARY"

Usage:
    tools/test-links.py JUNIT BUNDLE_JSON PAGE_URL
"""

import argparse
import json
import os
import urllib.parse
import xml.etree.ElementTree as ET


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("junit")
    parser.add_argument("bundle_json")
    parser.add_argument("page_url")
    args = parser.parse_args()

    with open(args.bundle_json) as f:
        tests = {s["id"]: set(s["tests"]) for s in json.load(f)["suites"]}
    # The build's name is its directory's.
    build = os.path.basename(os.path.dirname(os.path.abspath(args.bundle_json)))

    lines = []
    for suite in ET.parse(args.junit).getroot().iter("testsuite"):
        for case in suite.iter("testcase"):
            if case.find("failure") is None and case.find("error") is None:
                continue
            name = f"`{suite.get('name')} {case.get('name')}`"
            if case.get("name") in tests.get(suite.get("name"), ()):
                query = urllib.parse.urlencode(
                    {"build": build, "suite": suite.get("name"), "test": case.get("name")}, safe=":")
                name = f"[{name}]({args.page_url}?{query})"
            lines.append(f"- {name}")
    if lines:
        print("### Run the failed tests in the browser\n")
        print("\n".join(lines))


if __name__ == "__main__":
    main()
