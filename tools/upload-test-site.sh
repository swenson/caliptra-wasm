#!/bin/bash
# Licensed under the Apache-2.0 license
#
# Upload a site that tools/build-test-bundle.sh wrote with SITE_DIR to a
# Google Cloud Storage bucket, and print the address it is served at. The
# page is index.html there.
#
# gcloud must be signed in with an account that may create and replace the
# bucket's objects, and the bucket's objects must be readable by everyone.
# The files are stored gzip-compressed, and GCS serves them so to browsers.
#
# Usage: tools/upload-test-site.sh SITE_DIR gs://BUCKET[/PATH]
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 SITE_DIR gs://BUCKET[/PATH]" >&2
    exit 2
fi
SITE_DIR="$(cd "$1" && pwd)"
DEST="${2%/}"
if ! [[ "$DEST" =~ ^gs://([a-z0-9][a-z0-9._-]*)((/[A-Za-z0-9_][A-Za-z0-9_.-]*)*)$ ]]; then
    echo "ERROR: $2 is not gs://BUCKET[/PATH] (in PATH: letters, digits, '_', '.' and '-', not starting with '.' or '-')" >&2
    exit 2
fi
bucket="${BASH_REMATCH[1]}" path="${BASH_REMATCH[2]}"

gcloud storage cp --recursive --gzip-local-all "$SITE_DIR"/* "$DEST/" >&2

# The certificate of BUCKET.storage.googleapis.com does not cover a bucket
# name that has a dot.
if [[ "$bucket" == *.* ]]; then
    echo "https://storage.googleapis.com/$bucket$path"
else
    echo "https://$bucket.storage.googleapis.com$path"
fi
