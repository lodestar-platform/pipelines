"""reusable-labels.yml: the labels of a pull request (scripts/ci/pr_labels.py), against a local
stand-in of GitHub's API."""

import json
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
import pr_labels  # noqa: E402

FROM = ["from: person", "from: renovate", "from: dependabot", "from: release"]
KIND = ["kind: feature", "kind: fix", "kind: docs", "kind: ci", "kind: deps", "kind: other"]
ALL = [*FROM, *KIND, "breaking"]


class Api(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.repo = list(ALL)
        self.pr: list[str] = []
        self.calls: list[tuple[str, str]] = []
        self.fail: dict[str, list[int]] = {}  # method -> statuses of its next calls
        self.auth: set[str] = set()


class Handler(BaseHTTPRequestHandler):
    server: Api

    def log_message(self, *args) -> None:
        pass

    def answer(self, status: int, data: object = None) -> None:
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_one(self, method: str) -> None:
        url = urllib.parse.urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.calls.append((method, url.path))
        self.server.auth.add(self.headers["Authorization"])
        if self.server.fail.get(method):
            return self.answer(self.server.fail[method].pop(0), {})
        parts = url.path.split("/")[4:]  # /repos/OWNER/NAME/...
        if method == "GET":
            page = int(urllib.parse.parse_qs(url.query).get("page", ["1"])[0])
            names = self.server.repo if parts == ["labels"] else self.server.pr
            return self.answer(200, [{"name": n} for n in names[(page - 1) * 100 : page * 100]])
        if method == "POST":
            self.server.pr += json.loads(body)["labels"]
            return self.answer(200, [])
        name = urllib.parse.unquote(parts[-1])
        if name not in self.server.pr:
            return self.answer(404, {})
        self.server.pr.remove(name)
        return self.answer(200, [])

    def do_GET(self) -> None:
        self.handle_one("GET")

    def do_POST(self) -> None:
        self.handle_one("POST")

    def do_DELETE(self) -> None:
        self.handle_one("DELETE")


@pytest.fixture
def api(monkeypatch):
    server = Api()
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    env = {
        "PR_NUMBER": "7",
        "PR_TITLE": "feat: x",
        "PR_AUTHOR": "someone",
        "PR_AUTHOR_TYPE": "User",
        "PR_HEAD_REF": "feat/x",
        "PR_FROM_FORK": "false",
        "GITHUB_REPOSITORY": "o/r",
        "GITHUB_API_URL": f"http://127.0.0.1:{server.server_address[1]}",
        "GITHUB_TOKEN": "STUB_TOKEN",
        "no_proxy": "*",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(pr_labels.time, "sleep", lambda _: None)
    yield server
    server.shutdown()
    server.server_close()


def writes(api: Api) -> list[str]:
    return [method for method, _ in api.calls if method != "GET"]


@pytest.mark.parametrize(
    ("login", "kind", "head", "expected"),
    [
        ("renovate[bot]", "Bot", "renovate/x", "from: renovate"),
        ("dependabot[bot]", "Bot", "dependabot/x", "from: dependabot"),
        ("app[bot]", "Bot", "release-please--branches--main", "from: release"),
        ("app[bot]", "Bot", "feat/x", None),
        ("someone", "User", "feat/x", "from: person"),
        ("someone", "User", "release-please--branches--main", "from: person"),
        ("renovate", "User", "renovate/x", "from: person"),
    ],
)
def test_the_origin_is_the_author(login, kind, head, expected):
    found = pr_labels.wanted("x", login, kind, head)
    assert found == ([expected] if expected else [])


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("feat: x", ["kind: feature"]),
        ("fix(api): x", ["kind: fix"]),
        ("docs: x", ["kind: docs"]),
        ("ci: x", ["kind: ci"]),
        ("build(docker): x", ["kind: ci"]),
        ("chore(deps): x", ["kind: deps"]),
        ("fix(deps): x", ["kind: deps"]),
        ("chore(deps-dev): x", ["kind: deps"]),
        ("build(deps-dev): x", ["kind: deps"]),
        ("feat(api,deps): x", ["kind: deps"]),
        ("chore: x", ["kind: other"]),
        ("refactor: x", ["kind: other"]),
        ("feat!: x", ["kind: feature", "breaking"]),
        ("chore(deps)!: x", ["kind: deps", "breaking"]),
        ("Add a thing", []),
        ("feature: x", []),
        ("feat:x", []),
        ('Revert "feat!: x"', []),
        ("", []),
    ],
)
def test_the_kind_is_the_title_s_type(title, expected):
    assert pr_labels.wanted(title, "x[bot]", "Bot", "x") == expected


def test_it_adds_what_is_wanted_and_takes_off_only_its_own_stale_labels(api, monkeypatch):
    monkeypatch.setenv("PR_TITLE", "fix: x")
    api.pr = ["preview", "breaking-change", "kind: feature", "from: person", "breaking"]
    assert pr_labels.main() == 0
    assert sorted(api.pr) == ["breaking-change", "from: person", "kind: fix", "preview"]
    assert sorted(writes(api)) == ["DELETE", "DELETE", "POST"]
    assert api.auth == {"Bearer STUB_TOKEN"}


def test_a_title_that_is_no_conventional_commit_keeps_no_kind(api, monkeypatch):
    monkeypatch.setenv("PR_TITLE", "Add a thing")
    api.pr = ["from: person", "kind: feature", "breaking", "area: x"]
    assert pr_labels.main() == 0
    assert api.pr == ["from: person", "area: x"]


def test_nothing_to_change_is_no_write(api):
    api.pr = ["from: person", "kind: feature", "preview"]
    assert pr_labels.main() == 0
    assert writes(api) == []


def test_a_label_the_repository_lacks_is_not_created(api, capsys):
    api.repo = ["from: person"]
    assert pr_labels.main() == 0
    assert api.pr == ["from: person"]
    assert "::notice::" in (said := capsys.readouterr().out) and "kind: feature" in said


def test_a_repository_without_the_labels_gets_no_write(api):
    api.repo = ["bug"]
    assert pr_labels.main() == 0
    assert writes(api) == []


def test_the_labels_of_the_repository_are_read_to_the_last_page(api):
    api.repo = [f"l{i}" for i in range(150)] + ALL
    assert pr_labels.main() == 0
    assert sorted(api.pr) == ["from: person", "kind: feature"]


def test_the_repository_s_spelling_of_a_label_counts(api):
    api.repo = ["From: Person", "Kind: Feature"]
    api.pr = ["From: Person"]
    assert pr_labels.main() == 0
    assert api.pr == ["From: Person", "Kind: Feature"]


def test_a_fork_gets_a_notice_and_no_call(api, monkeypatch, capsys):
    monkeypatch.setenv("PR_FROM_FORK", "true")
    assert pr_labels.main() == 0
    assert api.calls == [] and "::notice::" in capsys.readouterr().out


def test_a_read_only_token_is_a_notice(api, capsys):
    api.fail = {"POST": [403]}
    assert pr_labels.main() == 0
    assert writes(api) == ["POST"]
    out = capsys.readouterr().out
    assert "::notice::" in out and "::warning::" not in out


def test_a_passing_failure_is_tried_again(api):
    api.fail = {"GET": [502, 429], "POST": [500]}
    assert pr_labels.main() == 0
    assert sorted(api.pr) == ["from: person", "kind: feature"]


@pytest.mark.parametrize(("status", "tries"), [(503, 3), (422, 1)])
def test_an_api_failure_warns_and_does_not_fail(api, capsys, status, tries):
    api.fail = {"GET": [status] * 5}
    assert pr_labels.main() == 0
    assert len(api.calls) == tries and writes(api) == []
    assert "::warning::" in capsys.readouterr().out


def test_no_answer_warns_and_does_not_fail(api, monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_API_URL", "http://127.0.0.1:1")
    assert pr_labels.main() == 0
    assert "::warning::" in capsys.readouterr().out


def test_a_label_already_gone_is_fine(api, capsys):
    api.pr = ["from: person", "kind: feature", "kind: fix"]
    api.fail = {"DELETE": [404]}
    assert pr_labels.main() == 0
    assert "::warning::" not in capsys.readouterr().out


def test_the_title_the_login_and_the_branch_are_never_printed(api, monkeypatch, capsys):
    monkeypatch.setenv("PR_TITLE", "feat: ::error::STUB_MARK")
    monkeypatch.setenv("PR_AUTHOR", "STUB_MARK")
    monkeypatch.setenv("PR_HEAD_REF", "STUB_MARK")
    api.repo = []
    assert pr_labels.main() == 0
    said = capsys.readouterr()
    assert "STUB_MARK" not in said.out + said.err


def test_without_a_setting_it_is_misuse(api, monkeypatch):
    monkeypatch.delenv("PR_TITLE")
    assert pr_labels.main() == 2
    assert api.calls == []


def load(path: str) -> dict:
    return yaml.load((ROOT / path).read_text(), Loader=yaml.BaseLoader)


def test_the_workflow_writes_pull_requests_only_and_runs_no_code_of_the_project():
    data = load(".github/workflows/reusable-labels.yml")
    assert data["on"] == {"workflow_call": ""} and data["permissions"] == {}
    ((_, job),) = data["jobs"].items()
    assert job["permissions"] == {"pull-requests": "write"}
    assert job["if"] == "github.event_name == 'pull_request'"
    assert job["steps"] == [{"uses": "$/.github/actions/label-pull-request"}]


def test_the_action_takes_everything_through_the_environment():
    (step,) = load(".github/actions/label-pull-request/action.yml")["runs"]["steps"]
    assert step["run"] == 'python3 -I "$OWN/scripts/ci/pr_labels.py"'
    assert step["env"]["GITHUB_TOKEN"] == "${{ github.token }}"
    assert step["env"]["PR_TITLE"] == "${{ github.event.pull_request.title }}"
    assert step["env"]["OWN"] == "${{ github.action_path }}/../../.."


def test_this_repository_calls_it_on_itself_outside_ci_ok():
    data = load(".github/workflows/pr-labels.yml")
    assert data["on"] == {"pull_request": {"types": ["opened", "edited", "reopened"]}}
    assert data["permissions"] == {}
    assert data["concurrency"]["group"] == "pr-labels-${{ github.event.pull_request.number }}"
    assert data["jobs"] == {
        "labels": {
            "name": "Labels",
            "permissions": {"pull-requests": "write"},
            "uses": "./.github/workflows/reusable-labels.yml",
        }
    }
    assert "labels" not in (ROOT / ".github/workflows/ci.yml").read_text()
