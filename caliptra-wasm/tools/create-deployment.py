#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Record a published site as a GitHub deployment of a commit.

The commit's pull request and the repository's Deployments page then show the
environment with a link to the site. Needs a token with deployments:write in
GH_TOKEN, and GITHUB_REPOSITORY. In a GitHub Actions job the deployment's log
link is the run.

Usage:
    tools/create-deployment.py ENVIRONMENT COMMIT URL
"""

import argparse
import json
import os
import urllib.request


def post(path, body):
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    request = urllib.request.Request(
        f"{api}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
        json.dumps(body).encode(),
        {
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("environment")
    parser.add_argument("commit")
    parser.add_argument("url")
    args = parser.parse_args()

    deployment = post("deployments", {
        "ref": args.commit,
        "environment": args.environment,
        "description": "Caliptra integration tests in the browser",
        # Neither merge the default branch into the commit nor wait for its checks.
        "auto_merge": False,
        "required_contexts": [],
        "transient_environment": True,
        "production_environment": False,
    })
    status = {
        "state": "success",
        "environment_url": args.url,
        # Each commit's site stays up, so the earlier deployments stay active.
        "auto_inactive": False,
    }
    if "GITHUB_RUN_ID" in os.environ:
        status["log_url"] = "{GITHUB_SERVER_URL}/{GITHUB_REPOSITORY}/actions/runs/{GITHUB_RUN_ID}".format(**os.environ)
    post(f"deployments/{deployment['id']}/statuses", status)
    print(f"Deployment {deployment['id']} of {args.commit} to {args.environment}")


if __name__ == "__main__":
    main()
