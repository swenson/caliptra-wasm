#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Test of the scripts that publish an Integration tests site and link to
it: tools/copy-test-bundles.py, tools/write-test-page.sh,
tools/upload-test-site.sh, tools/site-summary.py, tools/test-links.py and
tools/create-deployment.py. gcloud is a stand-in that copies into a
directory, and GitHub's API is a local server, so this checks the commands,
addresses and requests, not the upload or the deployment.

Usage:
    tests/test-site-tools-test.py
"""

import http.server
import json
import os
import subprocess
import tempfile
import threading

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


BUNDLE = {
    "source": {"repo": "chipsalliance/caliptra-sw", "rev": "0123456789abcdef", "dirty": False},
    "suites": [{"id": "pkg::suite", "module": "suite.wasm", "tests": ["mod::passes", "mod::fails"]}],
}
JUNIT = """<testsuites>
<testsuite name="pkg::suite">
<testcase name="mod::passes"/>
<testcase name="mod::fails"><failure/></testcase>
<testcase name="mod::host_only"><error/></testcase>
</testsuite>
</testsuites>
"""


class Api(http.server.BaseHTTPRequestHandler):
    """Serves bundle.json, and records the requests that GitHub's API would get."""
    posts = []

    def do_GET(self):
        found = self.path == "/site/tests/main/bundle.json"
        self.send_response(200 if found else 404)
        self.end_headers()
        if found:
            self.wfile.write(json.dumps(BUNDLE).encode())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Api.posts.append((self.path, self.headers["Authorization"], body))
        self.send_response(201)
        self.end_headers()
        self.wfile.write(b'{"id": 7}')

    def log_message(self, *args):
        pass


def test_summary_links_and_deployment(tmp):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    here = f"http://127.0.0.1:{server.server_port}"

    write(f"{tmp}/s/tests/main/bundle.json", json.dumps(BUNDLE))
    write(f"{tmp}/s/tests/pr-1/bundle.json", json.dumps(BUNDLE))
    result = run(f"{TOOLS}/site-summary.py", f"{tmp}/s", "https://b.example/x/")
    assert result.returncode == 0, result.stderr
    assert "(https://b.example/x/index.html): 2 tests in 1 suites" in result.stdout, result.stdout
    assert "(pr-1)](https://b.example/x/index.html?build=pr-1)" in result.stdout, result.stdout

    write(f"{tmp}/junit.xml", JUNIT)
    links = f"{TOOLS}/test-links.py"
    # The bundle comes from the site; a report that does not exist is skipped.
    result = run(links, "--title", "FPGA", f"{here}/site/index.html", f"{tmp}/junit.xml", f"{tmp}/none.xml")
    assert result.returncode == 0, result.stderr
    assert "### FPGA: 2 failed tests" in result.stdout, result.stdout
    assert f"- [`mod::fails`]({here}/site/index.html?suite=pkg::suite&test=mod::fails)" in result.stdout, result.stdout
    assert "- `mod::host_only` (not built for the browser)" in result.stdout, result.stdout
    assert "mod::passes" not in result.stdout
    # A site that is not published yet: every failed test gets a link.
    result = run(links, "--build", "pr-1", f"{here}/later/index.html", f"{tmp}/junit.xml")
    assert result.returncode == 0, result.stderr
    assert f"({here}/later/index.html?build=pr-1&suite=pkg::suite&test=mod::host_only)" in result.stdout, result.stdout
    assert "may not work yet" in result.stdout
    write(f"{tmp}/passed.xml", '<testsuites><testsuite name="pkg::suite"><testcase name="a"/></testsuite></testsuites>')
    result = run(links, f"{here}/site/index.html", f"{tmp}/passed.xml")
    assert "No test failed. [Run any test in the browser]" in result.stdout, result.stdout
    result = run(links, f"{here}/site/index.html", f"{tmp}/none.xml")
    assert result.returncode == 0 and "No test failed" not in result.stdout and "[Run any test" in result.stdout

    env = dict(os.environ, GITHUB_API_URL=here, GITHUB_REPOSITORY="o/r", GH_TOKEN="t0ken",
               GITHUB_SERVER_URL="https://github.example", GITHUB_RUN_ID="42")
    result = run(f"{TOOLS}/create-deployment.py", "browser-tests", "abc123", "https://b.example/x/index.html", env=env)
    assert result.returncode == 0, result.stderr
    (path, auth, deployment), (status_path, _, status) = Api.posts
    assert (path, auth) == ("/repos/o/r/deployments", "Bearer t0ken")
    assert (deployment["ref"], deployment["environment"]) == ("abc123", "browser-tests")
    assert deployment["required_contexts"] == [] and deployment["auto_merge"] is False
    assert status_path == "/repos/o/r/deployments/7/statuses"
    assert status["state"] == "success" and status["environment_url"] == "https://b.example/x/index.html"
    assert status["log_url"] == "https://github.example/o/r/actions/runs/42"
    # An API that cannot be reached is an error for the caller to report.
    server.shutdown()
    result = run(f"{TOOLS}/create-deployment.py", "e", "abc123", "https://b.example", env=env)
    assert result.returncode != 0


with tempfile.TemporaryDirectory() as tmp:
    test_copy(tmp)
    test_page_and_upload(tmp)
    test_summary_links_and_deployment(tmp)
print("PASS")
