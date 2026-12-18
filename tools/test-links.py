#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Print Markdown that links a CI job's failed tests to the page that reruns them.

Reads JUnit reports that cargo-nextest wrote (caliptra-sw's CI has one at
/tmp/junit.xml) and the bundle.json that tools/build-test-bundle.sh made from
the same commit. A failed test that the bundle does not have is listed without
a link.

The bundle is BUNDLE_JSON, or else it is fetched from the site: it is at
tests/<build>/bundle.json next to the page. If the site does not have it yet,
every failed test gets a link, and the page says so if it has no such test.

In a GitHub Actions job:
    tools/test-links.py https://<bucket>.storage.googleapis.com/<commit>/index.html \\
        /tmp/junit.xml >> "$GITHUB_STEP_SUMMARY"

Usage:
    tools/test-links.py [--build NAME] [--bundle BUNDLE_JSON] [--title TITLE] PAGE_URL JUNIT...
"""

import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

MAX_LISTED = 100


def fetch_bundle(page_url, build):
    """The site's bundle, or None if the site does not have it."""
    url = urllib.parse.urljoin(page_url, f"tests/{build}/bundle.json")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                return json.load(response)
        except (OSError, ValueError) as e:
            print(f"{url}: {e}", file=sys.stderr)
            if attempt < 2:
                time.sleep(5)
    return None


def failed_tests(junit):
    """(suite, test) of each failed test in a report."""
    for suite in ET.parse(junit).getroot().iter("testsuite"):
        for case in suite.iter("testcase"):
            if case.find("failure") is not None or case.find("error") is not None:
                yield suite.get("name"), case.get("name")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build", default="main", help="the bundle's name (default: main)")
    parser.add_argument("--bundle", help="the bundle's bundle.json (default: fetched from the site)")
    parser.add_argument("--title", help="what ran the tests, such as the job's name")
    parser.add_argument("page_url")
    parser.add_argument("junit", nargs="+")
    args = parser.parse_args()

    failed, reports = [], 0
    for junit in args.junit:
        if os.path.exists(junit):
            failed += [t for t in failed_tests(junit) if t not in failed]
            reports += 1
        else:
            print(f"{junit}: no such report", file=sys.stderr)

    # The page shows the build named main unless told otherwise.
    build = {} if args.build == "main" else {"build": args.build}
    page = args.page_url + ("?" + urllib.parse.urlencode(build) if build else "")
    title = f"{args.title}: " if args.title else ""
    if not failed:
        print(f"### {title}{'tests' if title else 'Tests'} in the browser\n")
        print(f"{'No test failed. ' if reports else ''}[Run any test in the browser]({page}), "
              "in an emulator built from this commit.")
        return

    if args.bundle:
        with open(args.bundle) as f:
            bundle = json.load(f)
    else:
        bundle = fetch_bundle(args.page_url, args.build)
    tests = bundle and {s["id"]: set(s["tests"]) for s in bundle["suites"]}

    print(f"### {title}{len(failed)} failed {'test' if len(failed) == 1 else 'tests'}\n")
    print(f"Each link reruns the test [in the browser]({page}), in an emulator built from this commit.")
    if tests is None:
        print("The page was not published when this was written, so a link may not work yet.")
    suite = None
    for suite_name, test in failed[:MAX_LISTED]:
        if suite_name != suite:
            suite = suite_name
            print(f"\n**{suite}**\n")
        if tests is None or test in tests.get(suite, ()):
            query = urllib.parse.urlencode({**build, "suite": suite, "test": test}, safe=":")
            print(f"- [`{test}`]({args.page_url}?{query})")
        else:
            print(f"- `{test}` (not built for the browser)")
    if len(failed) > MAX_LISTED:
        print(f"\nand {len(failed) - MAX_LISTED} more.")


if __name__ == "__main__":
    main()
