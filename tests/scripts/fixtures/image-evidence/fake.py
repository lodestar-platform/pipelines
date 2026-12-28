"""Stand-ins for `gh` and `cosign` in ci-runs.bats and verify-image.bats. No network.

They refuse arguments that the scripts must not send (exit 96), and answer as the real tools do.
"""

import json
import os
import re
import sys
from pathlib import Path

ISSUER = "https://token.actions.githubusercontent.com"


def wrong(message):
    print(f"fake: {message}", file=sys.stderr)
    sys.exit(96)


def options(words, flags=()):
    found, rest = {}, list(words)
    while rest:
        word = rest.pop(0)
        if word in flags:
            found[word] = True
        elif word.startswith("--") and rest and word not in found:
            found[word] = rest.pop(0)
        else:
            wrong(f"unexpected argument {word}")
    return found


def identity_fits(found, exact, expression):
    if (exact in found) == (expression in found):
        wrong("exactly one identity")
    signer = os.environ["STUB_SIGNER"]
    if exact in found:
        return signer == found[exact]
    # RE2's `$` is the end of the text; Python's also stands before a last line break.
    return bool(re.search(re.sub(r"\$$", r"\\Z", found[expression]), signer))


def ref_fits(wanted):
    """Whether the certificate's ref is the one asked for."""
    return wanted is None or wanted in refs()


def refs():
    """What the certificates name: STUB_REF, one or several in turn; empty: no certificate field."""
    return os.environ.get("STUB_REF", "refs/tags/v1.2.3").split(" ")


def verified(kind, predicate, number):
    result = {"statement": {"predicateType": kind, "predicate": predicate}}
    if ref := refs()[number % len(refs())]:
        result["signature"] = {"certificate": {"sourceRepositoryRef": ref}}
    return {"attestation": {}, "verificationResult": result}


def cosign(words):
    if words[0] != "verify" or "@sha256:" not in words[1]:
        wrong("not a verify of a digest")
    found = options(words[2:])
    if found.get("--certificate-oidc-issuer") != ISSUER:
        wrong("no issuer")
    fits = identity_fits(found, "--certificate-identity", "--certificate-identity-regexp")
    fits = fits and found["--certificate-github-workflow-repository"] == os.environ["STUB_PROJECT"]
    fits = fits and found["--certificate-github-workflow-sha"] == os.environ["STUB_COMMIT"]
    fits = fits and ref_fits(found.get("--certificate-github-workflow-ref"))
    if os.environ.get("STUB_COSIGN_DOWN"):
        print('Error: Get "https://registry.invalid/v2/": dial tcp: i/o timeout', file=sys.stderr)
        sys.exit(1)
    if not fits:
        print(
            "Error: no matching attestations: none of the expected identities matched",
            file=sys.stderr,
        )
        sys.exit(12)
    print('[{"critical":{"type":"https://sigstore.dev/cosign/sign/v1"}}]')


def attestation(words):
    if words[:2] != ["attestation", "verify"] or not words[2].startswith("oci://"):
        wrong("not an attestation verify of an image")
    found = options(words[3:], flags=("--bundle-from-oci",))
    if not found.get("--bundle-from-oci") or found.get("--format") != "json":
        wrong("the bundle comes from the registry, the answer is JSON")
    if found.get("--cert-oidc-issuer") != ISSUER or found.get("--limit") != "1000":
        wrong("no issuer or no limit")
    kind = found["--predicate-type"]
    fits = identity_fits(found, "--cert-identity", "--cert-identity-regex")
    if os.environ.get("STUB_GH_DOWN") == kind:
        print("Error: failed to fetch remote image: connection refused", file=sys.stderr)
        sys.exit(1)
    statements = json.loads(Path(os.environ["STUB_ATTESTATIONS"]).read_text()).get(kind, [])
    if not statements:
        print(f"Error: no attestations found with predicate type: {kind}", file=sys.stderr)
        sys.exit(1)
    if not fits or found["--repo"] != os.environ["STUB_PROJECT"]:
        print('Error: verifying with issuer "sigstore.dev"', file=sys.stderr)
        sys.exit(1)
    if found["--source-digest"] != os.environ["STUB_COMMIT"]:
        print(
            f"Error: expected SourceRepositoryDigest to be {found['--source-digest']}, got another",
            file=sys.stderr,
        )
        sys.exit(1)
    if not ref_fits(found.get("--source-ref")):
        print(
            f"Error: expected SourceRepositoryRef to be {found['--source-ref']}, got another",
            file=sys.stderr,
        )
        sys.exit(1)
    result = [verified(kind, p, n) for n, p in enumerate(statements)]
    print(json.dumps(result))


def api(words):
    """A round starts with page 1 of the runs. STUB_ROUNDS: a list of rounds; the last repeats."""
    if len(words) != 2 or words[0] != "api":
        wrong("only `gh api PATH`")
    rounds = json.loads(Path(os.environ["STUB_ROUNDS"]).read_text())
    counter = Path(os.environ["STUB_ROUNDS"] + ".count")
    number = int(counter.read_text()) if counter.exists() else 0
    path = words[1]
    query = re.fullmatch(
        r"repos/acme/shop/actions/runs\?head_sha=[0-9a-f]{40}&per_page=100&page=([0-9]+)", path
    )
    jobs = re.fullmatch(
        r"repos/acme/shop/actions/runs/([0-9]+)/jobs\?filter=latest&per_page=([0-9]+)&page=([0-9]+)",
        path,
    )
    if not query and not jobs:
        wrong(f"unexpected path {path}")
    if query and query[1] == "1":
        number += 1
        counter.write_text(str(number))
    this = rounds[min(number, len(rounds)) - 1]
    if this.get("fail") and (query or not this.get("runs")):
        print("gh: Server Error (HTTP 502)", file=sys.stderr)
        sys.exit(1)
    if jobs and int(jobs[2]) > 30:
        # GitHub's answer for a run with 90 jobs and a second attempt (measured on 2026-12-27).
        print("gh: Server Error (HTTP 502)", file=sys.stderr)
        sys.exit(1)
    size = int(os.environ.get("STUB_PAGE_SIZE", jobs[2] if jobs else "100"))
    key, items, page = (
        ("workflow_runs", this["runs"], int(query[1]))
        if query
        else ("jobs", this["jobs"][jobs[1]], int(jobs[3]))
    )
    print(json.dumps({"total_count": len(items), key: items[(page - 1) * size : page * size]}))


if __name__ == "__main__":
    tool, words = sys.argv[1], sys.argv[2:]
    if tool == "cosign":
        cosign(words)
    elif words[:1] == ["api"]:
        api(words)
    else:
        attestation(words)
