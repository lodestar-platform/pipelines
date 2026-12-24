"""The eight frozen security scripts stay byte for byte (infra/security/frozen.sha256)."""

import hashlib
import os
from pathlib import Path

SECURITY = Path(__file__).resolve().parents[1] / "infra" / "security"
# name: executable in the source repository
FROZEN = {
    "_helpers.sh": False,
    "check-ci-hardening.sh": True,
    "generate-vex.sh": True,
    "sbom-generate.sh": True,
    "scan-licenses.sh": True,
    "scan-vulnerabilities.sh": True,
    "tools-install.sh": True,
    "verify-image-digest.sh": True,
}


def listed() -> dict[str, str]:
    lines = (SECURITY / "frozen.sha256").read_text().splitlines()
    return {name: digest for digest, name in (line.split("  ") for line in lines)}


def test_the_list_holds_exactly_the_eight():
    assert sorted(listed()) == sorted(FROZEN)
    assert len((SECURITY / "frozen.sha256").read_text().splitlines()) == len(FROZEN)


def test_every_frozen_script_is_there_unchanged_with_its_mode():
    for name, executable in FROZEN.items():
        path = SECURITY / name
        assert path.is_file() and not path.is_symlink(), name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == listed()[name], name
        assert os.access(path, os.X_OK) is executable, name
