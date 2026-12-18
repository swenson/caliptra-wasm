#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Copy the bundles of a site that another job built into a site directory.

A job that may publish takes the site from a job that may not, such as a pull
request's, as an artifact. This copies tests/<name>/ from it and nothing else,
so the page's scripts never come from the artifact. A bundle may hold only
bundle.json, <suite>.wasm files and fw/<image>.elf files. Anything else in
tests/, a link, or more than the limits below is an error, and nothing is
copied.

Usage:
    tools/copy-test-bundles.py FROM_SITE_DIR TO_SITE_DIR
"""

import argparse
import os
import re
import shutil
import stat
import sys

NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
MAX_FILES = 5000
MAX_BYTES = 1 << 30


def check(path, is_dir):
    """Exit unless the path is a plain file or directory with a plain name."""
    mode = os.lstat(path).st_mode
    if not NAME.fullmatch(os.path.basename(path)) or not (stat.S_ISDIR if is_dir else stat.S_ISREG)(mode):
        sys.exit(f"ERROR: {path} does not belong in a bundle")


def bundle_files(bundle):
    """A bundle's files, as paths relative to it."""
    files = []
    for name in sorted(os.listdir(bundle)):
        path = os.path.join(bundle, name)
        if name == "fw":
            check(path, True)
            for image in sorted(os.listdir(path)):
                if not image.endswith(".elf"):
                    sys.exit(f"ERROR: {os.path.join(path, image)} does not belong in a bundle")
                check(os.path.join(path, image), False)
                files.append(os.path.join("fw", image))
        elif name == "bundle.json" or name.endswith(".wasm"):
            check(path, False)
            files.append(name)
        else:
            sys.exit(f"ERROR: {path} does not belong in a bundle")
    if "bundle.json" not in files:
        sys.exit(f"ERROR: {bundle} has no bundle.json")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("from_site")
    parser.add_argument("to_site")
    args = parser.parse_args()

    tests = os.path.join(args.from_site, "tests")
    if not os.path.lexists(tests):
        sys.exit(f"ERROR: {args.from_site} has no tests directory")
    check(tests, True)
    files = []
    for name in sorted(os.listdir(tests)):
        check(os.path.join(tests, name), True)
        files += [os.path.join("tests", name, f) for f in bundle_files(os.path.join(tests, name))]
    if not files:
        sys.exit(f"ERROR: {tests} has no bundles")
    size = sum(os.path.getsize(os.path.join(args.from_site, f)) for f in files)
    if len(files) > MAX_FILES or size > MAX_BYTES:
        sys.exit(f"ERROR: {tests} has {len(files)} files of {size} bytes; the limits are {MAX_FILES} and {MAX_BYTES}")

    for f in files:
        os.makedirs(os.path.dirname(os.path.join(args.to_site, f)), exist_ok=True)
        shutil.copyfile(os.path.join(args.from_site, f), os.path.join(args.to_site, f))
    print(f"Copied {len(files)} files of {size} bytes")


if __name__ == "__main__":
    main()
