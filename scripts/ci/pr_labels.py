#!/usr/bin/env python3
"""The labels of a pull request: where it comes from (`from: …`), what kind of change it is
(`kind: …`) and `breaking`.

Usage: pr_labels.py, with everything in the environment: PR_NUMBER, PR_TITLE, PR_AUTHOR,
PR_AUTHOR_TYPE, PR_HEAD_REF, PR_FROM_FORK, GITHUB_REPOSITORY, GITHUB_API_URL, GITHUB_TOKEN.

It touches only labels of its own groups, and only labels that the repository already has: adding an
unknown name would create it. The labels only inform, so a fork, a read-only token and a failure of
the API end with success. The title, the author and the branch are untrusted and never printed.
Exit codes: 0 done or given up with a message, 2 misuse.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SETTINGS = (
    "PR_NUMBER PR_TITLE PR_AUTHOR PR_AUTHOR_TYPE PR_HEAD_REF PR_FROM_FORK "
    "GITHUB_REPOSITORY GITHUB_API_URL GITHUB_TOKEN"
).split()
# The types of scripts/ci/pr-title.sh.
TITLE = re.compile(
    r"(build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test)"
    r"(?:\(([a-z0-9][a-z0-9,._/-]*)\))?(!)?: [^ ].*"
)
KINDS = {"feat": "feature", "fix": "fix", "docs": "docs", "ci": "ci", "build": "ci"}
TIMEOUT_SECONDS = 10
ATTEMPTS = 3


class ApiError(Exception):
    def __init__(self, status: int | None) -> None:
        super().__init__(f"HTTP {status}" if status else "no usable answer")
        self.status = status


def wanted(title: str, author: str, author_type: str, head: str) -> list[str]:
    """The labels of our groups that this pull request should carry."""
    labels = []
    if author == "renovate[bot]":
        labels.append("from: renovate")
    elif author == "dependabot[bot]":
        labels.append("from: dependabot")
    elif author_type == "Bot" and head.startswith("release-please--"):
        labels.append("from: release")
    elif author_type == "User":
        labels.append("from: person")
    if found := TITLE.fullmatch(title):
        kind, scope, breaking = found.groups()
        deps = not {"deps", "deps-dev"}.isdisjoint((scope or "").split(","))
        labels.append("kind: " + ("deps" if deps else KINDS.get(kind, "other")))
        if breaking:
            labels.append("breaking")
    return labels


def is_ours(label: str) -> bool:
    name = label.casefold()
    return name.startswith(("from: ", "kind: ")) or name == "breaking"


def call(method: str, path: str, body: object = None) -> object:
    """One request, tried again after no answer, a 429 or a 5xx. Every one may be repeated."""
    request = urllib.request.Request(  # noqa: S310  the URL is GitHub's own, from the runner
        f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
        data=None if body is None else json.dumps(body).encode(),
        method=method,
        headers={"Accept": "application/vnd.github+json", "Content-Type": "application/json"},
    )
    # Unredirected: the token never follows a redirect to another host.
    request.add_unredirected_header("Authorization", f"Bearer {os.environ['GITHUB_TOKEN']}")
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
                return json.loads(response.read() or b"null")
        except urllib.error.HTTPError as error:
            status = error.code
            if status != 429 and status < 500:
                raise ApiError(status) from None
        except (OSError, http.client.HTTPException, ValueError):
            status = None
        if attempt < ATTEMPTS:
            time.sleep(2 * attempt)
    raise ApiError(status)


def names(path: str) -> list[str]:
    """The label names of every page."""
    found = []
    for page in range(1, 21):
        batch = [label["name"] for label in call("GET", f"{path}?per_page=100&page={page}")]
        found += batch
        if len(batch) < 100:
            break
    return found


def apply(labels: list[str], number: int) -> None:
    repository = {name.casefold(): name for name in names("labels")}
    present = names(f"issues/{number}/labels")
    have = {name.casefold() for name in present}
    add = [repository[name] for name in labels if name in repository and name not in have]
    if missing := [name for name in labels if name not in repository and name not in have]:
        print(f"::notice::labels: the repository has no label {', '.join(missing)}; not added")
    stale = [name for name in present if is_ours(name) and name.casefold() not in labels]
    for name in stale:
        try:
            call("DELETE", f"issues/{number}/labels/{urllib.parse.quote(name, safe='')}")
        except ApiError as error:
            if error.status != 404:  # already gone
                raise
    if add:
        call("POST", f"issues/{number}/labels", {"labels": add})
    print(f"labels: {len(add)} added, {len(stale)} removed")


def main() -> int:
    if missing := [name for name in SETTINGS if name not in os.environ]:
        print(f"pr_labels: set {', '.join(missing)}", file=sys.stderr)
        return 2
    env = os.environ
    if env["PR_FROM_FORK"] != "false":
        print("::notice::labels: a pull request from a fork gets no label")
        return 0
    labels = wanted(env["PR_TITLE"], env["PR_AUTHOR"], env["PR_AUTHOR_TYPE"], env["PR_HEAD_REF"])
    try:
        apply(labels, int(env["PR_NUMBER"]))
    except ApiError as error:
        if error.status == 403:
            print("::notice::labels: GitHub refused (HTTP 403): a read-only token or a rate limit")
        else:
            print(f"::warning::labels: not set, the API failed ({error})")
    except (KeyError, TypeError, ValueError):
        print("::warning::labels: not set, the API's answer or the number cannot be read")
    return 0


if __name__ == "__main__":
    sys.exit(main())
