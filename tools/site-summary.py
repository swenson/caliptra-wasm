#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Print Markdown that links to a published site's bundles.

Usage:
    tools/site-summary.py SITE_DIR URL
"""

import argparse
import json
import os
import urllib.parse


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("site_dir")
    parser.add_argument("url")
    args = parser.parse_args()

    print("### Caliptra integration tests in the browser\n")
    tests = os.path.join(args.site_dir, "tests")
    for build in sorted(os.listdir(tests)):
        with open(os.path.join(tests, build, "bundle.json")) as f:
            bundle = json.load(f)
        source = bundle["source"]
        count = sum(len(s["tests"]) for s in bundle["suites"])
        # The page shows the build named main unless told otherwise.
        query = "" if build == "main" else "?" + urllib.parse.urlencode({"build": build})
        variant = f" ({build})" if build != "main" else ""
        print(f"[Run the tests of {source['repo']}@{source['rev'][:8]}{variant}]({args.url.rstrip('/')}/index.html{query}): "
              f"{count} tests in {len(bundle['suites'])} suites, in an emulator built from that commit.\n")


if __name__ == "__main__":
    main()
