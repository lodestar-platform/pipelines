"""A small project repository for the tests of the security scans."""

import os
import secrets
import string
import subprocess
from pathlib import Path


def token() -> str:
    """A string that gitleaks takes for a GitHub token; made at run time, so none is committed."""
    alphabet = string.ascii_letters + string.digits
    return "gh" + "p_" + "".join(secrets.choice(alphabet) for _ in range(36))


class Repo:
    def __init__(self, tmp: Path):
        self.path = tmp / "project"
        self.path.mkdir()
        (tmp / "home").mkdir()
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp / "home"),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t.invalid",
        }
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        done = subprocess.run(
            ["git", *args], cwd=self.path, env=self.env, capture_output=True, text=True, check=True
        )
        return done.stdout.strip()

    def commit(self, files: dict[str, str | None] | None = None, message: str = "c") -> str:
        for name, text in (files or {}).items():
            path = self.path / name
            if text is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", message, "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def pull_request(self, base: str) -> dict[str, str]:
        return {
            "EVENT_NAME": "pull_request",
            "BASE_SHA": base,
            "BASE_REF": "main",
            "DEFAULT_BRANCH": "main",
            "HEAD_SHA": self.git("rev-parse", "HEAD"),
        }

    def main(self) -> dict[str, str]:
        return {"EVENT_NAME": "push", "DEFAULT_BRANCH": "main"}
