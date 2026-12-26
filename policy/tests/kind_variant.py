"""The policy as the kind proof applies it: a test registry and a throwaway key.

Only what a kind cluster cannot have differs: the signer is a key without a transparency log, and
the images are below the test registry. tests/test_admission_policy.py keeps the rest equal.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "generate"))
import admission_policy  # noqa: E402


def swap(node: object, old: str, new: str) -> object:
    if isinstance(node, dict):
        return {key: swap(value, old, new) for key, value in node.items()}
    if isinstance(node, list):
        return [swap(value, old, new) for value in node]
    return node.replace(old, new) if isinstance(node, str) else node


def variant(document: dict, prefix: str, registry_prefix: str, keys: dict[str, str]) -> dict:
    """`document` with the images of `prefix` moved to `registry_prefix`; each attestor gets the
    public key of its name."""
    found = copy.deepcopy(document)
    for one in found["spec"].get("attestors", []):
        one["cosign"] = {
            "key": {"data": keys[one["name"]]},
            "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True},
        }
    return swap(found, prefix, registry_prefix)


def alias(name: str, registry: str, path: str) -> dict:
    """The second policy for `path` of the test registry `registry` (host:port)."""
    host = registry.partition(":")[0]
    return admission_policy.alias_policy(name, f"{registry}/{path}/", [host], path)
