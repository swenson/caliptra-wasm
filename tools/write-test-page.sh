#!/bin/bash
# Licensed under the Apache-2.0 license
#
# Write the Integration tests page to a directory as a site of its own:
# index.html and its scripts. The bundles go in the directory's tests/.
#
# Usage: tools/write-test-page.sh SITE_DIR
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 SITE_DIR" >&2
    exit 2
fi
WWW="$(cd "$(dirname "${BASH_SOURCE[0]}")/../www" && pwd)"
mkdir -p "$1"

cp "$WWW"/{tests-page.js,test-worker.js,run-test.js,wasi.js,style.css} \
    "$WWW"/{favicon.ico,favicon.svg,apple-touch-icon.png} "$1/"
# The header links to this repository's other pages.
sed '/<header class="site-header">/,/<\/header>/d' "$WWW/tests.html" >"$1/index.html"
if grep -q 'site-nav' "$1/index.html"; then
    echo "ERROR: $1/index.html still has the header's links of www/tests.html" >&2
    exit 1
fi
