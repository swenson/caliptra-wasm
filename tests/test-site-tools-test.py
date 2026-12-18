#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Test of the scripts that publish an Integration tests site:
tools/copy-test-bundles.py, tools/write-test-page.sh and
tools/upload-test-site.sh. gcloud is a stand-in that copies into a directory,
so this checks the command and the address, not the upload.

Usage:
    tests/test-site-tools-test.py
"""

import os
import subprocess
import tempfile

TOOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools")

# Copies what `gcloud storage cp --recursive --gzip-local-all FILE... gs://B/P/`
# would upload to $FAKE_GCS/B/P/, and fails on any other command.
GCLOUD = """#!/bin/bash
set -euo pipefail
[ "$1 $2 $3 $4" = "storage cp --recursive --gzip-local-all" ]
shift 4
dest="${!#}"
[[ "$dest" == gs://*/ ]]
mkdir -p "$FAKE_GCS/${dest#gs://}"
cp -r "${@:1:$#-1}" "$FAKE_GCS/${dest#gs://}"
echo "Copying files"
"""


def write(path, data="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(data)


def files(root):
    return sorted(os.path.relpath(os.path.join(d, f), root) for d, _, names in os.walk(root) for f in names)


def run(*cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def artifact(tmp, extra=None):
    """A site as build-test-site writes it, with two bundles."""
    site = tempfile.mkdtemp(dir=tmp)
    write(f"{site}/index.html", "<script>alert(1)</script>")
    write(f"{site}/tests-page.js", "alert(1)")
    for name in ["main", "pr-1.2_x"]:
        write(f"{site}/tests/{name}/bundle.json", "{}")
        write(f"{site}/tests/{name}/runtime_integration_tests.wasm")
        write(f"{site}/tests/{name}/fw/caliptra-rom.elf")
    if extra:
        extra(site)
    return site


def test_copy(tmp):
    out = f"{tmp}/copied"
    result = run(f"{TOOLS}/copy-test-bundles.py", artifact(tmp), out)
    assert result.returncode == 0, result.stderr
    # The page files of the artifact are left behind.
    assert files(out) == [
        f"tests/{name}/{f}"
        for name in ["main", "pr-1.2_x"]
        for f in ["bundle.json", "fw/caliptra-rom.elf", "runtime_integration_tests.wasm"]
    ], files(out)

    rejected = {
        "a page in a bundle": lambda s: write(f"{s}/tests/main/index.html"),
        "a script in fw": lambda s: write(f"{s}/tests/main/fw/x.js"),
        "a file in tests": lambda s: write(f"{s}/tests/x.wasm"),
        "a directory in a bundle": lambda s: write(f"{s}/tests/main/more/x.wasm"),
        "a directory in fw": lambda s: write(f"{s}/tests/main/fw/more.elf/x.elf"),
        "a linked file": lambda s: os.symlink("/etc/passwd", f"{s}/tests/main/passwd.wasm"),
        "a linked bundle": lambda s: os.symlink(f"{s}/tests/main", f"{s}/tests/other"),
        "a linked fw": lambda s: (os.rename(f"{s}/tests/main/fw", f"{s}/fw"), os.symlink(f"{s}/fw", f"{s}/tests/main/fw")),
        "a name with a space": lambda s: write(f"{s}/tests/main/a b.wasm"),
        "a hidden file": lambda s: write(f"{s}/tests/main/.x.wasm"),
        "a bundle name with a space": lambda s: os.rename(f"{s}/tests/main", f"{s}/tests/a b"),
        "no bundle.json": lambda s: os.remove(f"{s}/tests/main/bundle.json"),
        "no bundles": lambda s: subprocess.run(["rm", "-r", f"{s}/tests/main", f"{s}/tests/pr-1.2_x"], check=True),
        "no tests": lambda s: os.rename(f"{s}/tests", f"{s}/other"),
    }
    for what, change in rejected.items():
        out = tempfile.mkdtemp(dir=tmp)
        result = run(f"{TOOLS}/copy-test-bundles.py", artifact(tmp, change), out)
        assert result.returncode != 0 and "ERROR" in result.stderr, f"{what} was accepted"
        assert files(out) == [], f"{what}: copied {files(out)}"


def test_page_and_upload(tmp):
    site = f"{tmp}/site"
    result = run(f"{TOOLS}/write-test-page.sh", site)
    assert result.returncode == 0, result.stderr
    page = open(f"{site}/index.html").read()
    assert "tests-page.js" in page and "<header" not in page and 'href="index.html"' not in page
    for script in ["tests-page.js", "test-worker.js", "run-test.js", "wasi.js"]:
        assert os.path.isfile(f"{site}/{script}"), script
    write(f"{site}/tests/main/bundle.json", "{}")

    write(f"{tmp}/bin/gcloud", GCLOUD)
    os.chmod(f"{tmp}/bin/gcloud", 0o755)
    env = dict(os.environ, PATH=f"{tmp}/bin:{os.environ['PATH']}", FAKE_GCS=f"{tmp}/gcs")
    upload = f"{TOOLS}/upload-test-site.sh"

    result = run(upload, site, "gs://my-bucket/pr/0123abc", env=env)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "https://my-bucket.storage.googleapis.com/pr/0123abc\n", result.stdout
    assert files(f"{tmp}/gcs/my-bucket/pr/0123abc") == files(site)

    result = run(upload, site, "gs://tests.example.org/", env=env)
    assert result.stdout == "https://storage.googleapis.com/tests.example.org\n", result.stdout
    assert files(f"{tmp}/gcs/tests.example.org") == files(site)

    for bad in ["my-bucket/pr", "gs://", "gs://my-bucket/a b", "gs://my-bucket/../x", "gs://my-bucket/a?b", "s3://my-bucket"]:
        result = run(upload, site, bad, env=env)
        assert result.returncode == 2 and result.stdout == "", f"{bad} was accepted"


with tempfile.TemporaryDirectory() as tmp:
    test_copy(tmp)
    test_page_and_upload(tmp)
print("PASS")
