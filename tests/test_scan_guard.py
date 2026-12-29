"""What the security scans read of a project: from the base where a pull request could use it."""

import contextlib
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml
from scan_repo import Repo

ROOT = Path(__file__).resolve().parents[1]
CONFIG = "infra/security/config.yaml"


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def run(repo: Repo, event: dict, script: str, *args: str, **env: str):
    out = repo.path.parent / "out"
    summary = repo.path.parent / "summary"
    for path in (out, summary):
        path.write_text("")
    env = {**repo.env, **event, "GITHUB_OUTPUT": str(out), **env}
    env["GITHUB_STEP_SUMMARY"] = str(summary)
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), *args],
        cwd=repo.path,
        env=env,
        capture_output=True,
        text=True,
    )
    done.outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
    done.summary = summary.read_text()
    done.said = done.stdout + done.stderr
    return done


def guard(repo: Repo, event: dict, *args: str, **env: str):
    return run(repo, event, "scan_guard.py", *args, **env)


def work(repo: Repo) -> str:
    return str(repo.path.parent / "work")


# dependency review


def test_the_licences_and_the_exceptions_come_from_the_base(repo):
    base = repo.commit(
        {
            "infra/security/grant.yaml": "allow: [MIT, Apache-2.0, 'MIT License']\n",
            ".github/dependency-review-exceptions.txt": "# why\npkg:npm/a\npkg:npm/b\n",
        }
    )
    repo.commit(
        {
            "infra/security/grant.yaml": "allow: [GPL-3.0]\n",
            ".github/dependency-review-exceptions.txt": "pkg:npm/evil\n",
        }
    )
    done = guard(repo, repo.pull_request(base), "licences")
    assert done.returncode == 0, done.said
    assert done.outputs == {
        "allow": "MIT,Apache-2.0",
        "exceptions": "pkg:npm/a,pkg:npm/b",
        "base": base,
    }
    assert "grant.yaml" in done.summary and "exceptions" in done.summary


def test_without_a_grant_file_on_the_base_the_shared_one_holds(repo):
    base = repo.commit({"a": "a\n"})
    repo.commit({"infra/security/grant.yaml": "allow: [GPL-3.0]\n"})
    done = guard(repo, repo.pull_request(base), "licences")
    shared = yaml.safe_load((ROOT / "infra/security/grant.yaml").read_text())["allow"]
    assert done.outputs["allow"].split(",") == [n for n in shared if " " not in n]
    assert done.outputs["exceptions"] == ""


@pytest.mark.parametrize(
    "files",
    [
        {"infra/security/grant.yaml": "allow: []\n"},
        {"infra/security/grant.yaml": "deny: [x]\n"},
        {".github/dependency-review-exceptions.txt": "pkg:npm/a,pkg:npm/b\n"},
    ],
)
def test_a_broken_licence_setting_of_the_base_fails(repo, files):
    base = repo.commit(files)
    repo.commit({"b": "b\n"})
    assert guard(repo, repo.pull_request(base), "licences").returncode == 1


# pins


def test_the_pins_check_only_changed_rows_towards_the_default_branch(repo):
    base = repo.commit({"tools/pins.tsv": "x\n", "tools/requirements/a.txt": "a==1\n"})
    repo.git("update-ref", "refs/remotes/origin/main", base)
    repo.commit({"b": "b\n"})
    done = guard(repo, repo.pull_request(base), "pins")
    assert done.outputs == {"base": base, "locks": "true"}, done.said
    assert guard(repo, {**repo.pull_request(base), "BASE_REF": "x"}, "pins").outputs["base"] == ""
    assert guard(repo, repo.main(), "pins").outputs["base"] == ""


def test_a_removed_pin_source_is_named(repo):
    base = repo.commit({"tools/requirements/a.txt": "a==1\n", "mise.toml": "[tools]\n"})
    repo.commit({"tools/requirements/a.txt": None, "mise.toml": None})
    done = guard(repo, repo.pull_request(base), "pins")
    assert done.returncode == 0 and done.outputs["locks"] == "false"
    for name in ("mise.toml", "tools/requirements"):
        assert f"::warning title=Scan input removed::{name}" in done.stdout
        assert name in done.summary


# configuration of the scanners


def test_the_scanners_configuration_is_the_base_s(repo):
    base = repo.commit({CONFIG: "exceptions:\n  osv: []\n"})
    repo.commit({CONFIG: "exceptions:\n  osv: [{id: GHSA-x, reason: r}]\n", "uv.lock": "x\n"})
    done = guard(repo, repo.pull_request(base), "config", work(repo))
    assert done.returncode == 0, done.said
    assert (Path(work(repo)) / "config.yaml").read_text() == "exceptions:\n  osv: []\n"
    assert CONFIG in done.summary
    done = guard(repo, repo.main(), "config", work(repo))
    assert "GHSA-x" in (Path(work(repo)) / "config.yaml").read_text()


def test_without_a_configuration_on_the_base_it_is_empty_and_removed_locks_are_named(repo):
    base = repo.commit({"uv.lock": "x\n", "web/pnpm-lock.yaml": "x\n"})
    repo.commit({"uv.lock": None, "web/pnpm-lock.yaml": None, CONFIG: "exceptions: {}\n"})
    done = guard(repo, repo.pull_request(base), "config", work(repo))
    assert (Path(work(repo)) / "config.yaml").read_text() == "{}\n"
    assert "uv.lock" in done.summary and "web/pnpm-lock.yaml" in done.summary


# iac


@pytest.mark.parametrize(
    "line",
    [
        "# checkov:skip=CKV_K8S_1:no\n",
        "# CHECKOV:SKIP=CKV_K8S_1:no\n",
        "# bridgecrew:skip=CKV_K8S_1\n",
        "    checkov.io/skip1: CKV_K8S_40=no\n",
        "    bridgecrew.cloud/skip1: CKV_K8S_40=no\n",
    ],
)
def test_a_pull_request_cannot_add_a_skip_comment(repo, line):
    base = repo.commit({"m.yaml": "kind: Pod\n"})
    repo.commit({"m.yaml": "kind: Pod\n" + line})
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert done.returncode == 1 and "m.yaml" in done.said, done.said
    done = guard(repo, repo.main(), "iac", work(repo))
    assert done.returncode == 0 and "m.yaml" in done.summary


def test_a_skip_comment_of_the_base_stays_but_a_second_one_is_refused(repo):
    skip = "# checkov:skip=CKV_K8S_1:why\n"
    base = repo.commit({"m.yaml": skip})
    repo.commit({"m.yaml": skip + "kind: Pod\n"})
    assert guard(repo, repo.pull_request(base), "iac", work(repo)).returncode == 0
    repo.commit({"m.yaml": skip + skip, ".gitattributes": "m.yaml binary\n"})
    assert guard(repo, repo.pull_request(base), "iac", work(repo)).returncode == 1


def test_the_values_of_the_iac_render_are_the_base_s(repo):
    base = repo.commit(
        {"c/Chart.yaml": "name: c\n", "c/ci/scan-iac.yaml": "a: 1\n", "d/Chart.yaml": "name: d\n"}
    )
    repo.commit(
        {
            "c/ci/scan-iac.yaml": "a: off\n",
            "d/ci/scan-iac.yaml": "x: off\n",
            "c/Chart.yaml": "n: c\n",
        }
    )
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert done.returncode == 0, done.said
    assert (repo.path / "c/ci/scan-iac.yaml").read_text() == "a: 1\n"
    assert not (repo.path / "d/ci/scan-iac.yaml").exists()
    assert "c/ci/scan-iac.yaml" in done.summary and "d/ci/scan-iac.yaml" in done.summary


@pytest.mark.parametrize("scan", ["iac", "k8s"])
def test_the_identity_of_a_chart_is_the_base_s_unless_the_change_adds_the_chart(repo, scan):
    charts = ("old", "none")
    base = repo.commit(
        {f"{c}/Chart.yaml": f"name: {c}\n" for c in charts}
        | {"old/ci/identity.yaml": "a: 1\n", CONFIG: "exceptions: {}\n"}
    )
    repo.commit(
        {
            "old/ci/identity.yaml": "a: off\n",
            "none/ci/identity.yaml": "a: off\n",
            "new/Chart.yaml": "name: new\n",
            "new/ci/identity.yaml": "a: 2\n",
            "new/ci/scan-iac.yaml": "a: off\n",
            "loose/ci/identity.yaml": "a: 3\n",
        }
    )
    done = guard(repo, repo.pull_request(base), scan, work(repo))
    assert done.returncode == 0, done.said
    assert (repo.path / "old/ci/identity.yaml").read_text() == "a: 1\n"
    assert (repo.path / "new/ci/identity.yaml").read_text() == "a: 2\n"
    # No chart is there, or the chart is an old one: nothing of the change is used.
    for gone in ("none/ci/identity.yaml", "loose/ci/identity.yaml", "new/ci/scan-iac.yaml"):
        assert not (repo.path / gone).exists(), gone
        assert f"`{gone}` differs" in done.summary
    assert "`new/ci/identity.yaml` belongs to a new chart" in done.summary
    assert "::warning" in done.stdout and "new/ci/identity.yaml" in done.stdout


@pytest.mark.parametrize("scan", ["iac", "k8s"])
def test_a_moved_chart_does_not_bring_its_own_identity(repo, scan):
    base = repo.commit({"charts/app/Chart.yaml": "name: a\n", CONFIG: "exceptions: {}\n"})
    repo.commit(
        {
            "charts/app/Chart.yaml": None,
            "charts/api/Chart.yaml": "name: a\n",
            "charts/api/ci/identity.yaml": "scan: true\n",
        }
    )
    done = guard(repo, repo.pull_request(base), scan, work(repo))
    assert done.returncode == 0, done.said
    assert not (repo.path / "charts/api/ci/identity.yaml").exists()
    assert "`charts/api/ci/identity.yaml` differs" in done.summary


@pytest.mark.parametrize("scan", ["iac", "k8s"])
@pytest.mark.parametrize("parent", ["", "umbrella/"])
def test_a_new_parent_cannot_take_a_chart_of_the_base_over(repo, scan, parent):
    child = f"{parent}charts/app/Chart.yaml"
    base = repo.commit({child: "name: a\n", CONFIG: "exceptions: {}\n"})
    repo.commit({f"{parent}Chart.yaml": "name: p\n", f"{parent}ci/identity.yaml": "app: {}\n"})
    done = guard(repo, repo.pull_request(base), scan, work(repo))
    assert done.returncode == 1
    assert f"{parent}Chart.yaml" in done.said and child in done.said


def test_a_new_subchart_of_an_old_chart_is_no_new_parent(repo):
    base = repo.commit({"c/Chart.yaml": "name: c\n", CONFIG: "exceptions: {}\n"})
    repo.commit({"c/charts/sub/Chart.yaml": "name: s\n", "d/Chart.yaml": "name: d\n"})
    assert guard(repo, repo.pull_request(base), "iac", work(repo)).returncode == 0


def test_a_removed_chart_is_named(repo):
    base = repo.commit({"c/Chart.yaml": "name: c\n"})
    repo.commit({"c/Chart.yaml": None})
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert "c/Chart.yaml" in done.summary and "::warning" in done.stdout


def test_a_linked_folder_never_gets_the_base_s_values_written_through_it(repo, tmp_path):
    base = repo.commit({"c/ci/scan-iac.yaml": "a: 1\n"})
    (tmp_path / "outside").mkdir()
    (repo.path / "c/ci/scan-iac.yaml").unlink()
    (repo.path / "c/ci").rmdir()
    (repo.path / "c/ci").symlink_to(tmp_path / "outside")
    repo.commit()
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert done.returncode == 1 and not list((tmp_path / "outside").iterdir())


# only what Checkov itself skipped counts


def skips(repo: Repo, head: list, base: list, charts=(("", [], []),)):
    """Two folders as scan-iac.sh leaves them; each row is (check, file, resource)."""
    folders = []
    for name, rows, chart_rows in (("head", head, charts[0][1]), ("base", base, charts[0][2])):
        folder = repo.path.parent / f"ck-{name}"
        folder.mkdir(exist_ok=True)
        for file, found in (("checkov.json", rows), ("checkov-charts.json", chart_rows)):
            entries = [{"check_id": c, "file_path": f, "resource": r} for c, f, r in found]
            data = [{"check_type": "kubernetes", "results": {"skipped_checks": entries}}]
            (folder / file).write_text(json.dumps(data))
        (folder / "report.json").write_text('{"status": "GREEN"}')
        folders.append(str(folder))
    return folders


ONE = ("CKV_K8S_40", "/pod.yaml", "Pod.default.p")


@pytest.mark.parametrize(
    ("head", "base", "code"),
    [
        ([ONE], [ONE], 0),
        ([], [ONE], 0),
        ([ONE], [], 1),
        ([ONE, ONE], [ONE], 1),
        ([("CKV_K8S_40", "/pod.yaml", "Pod.default.other")], [ONE], 1),
        ([("CKV_K8S_1", "/pod.yaml", "Pod.default.p")], [ONE], 1),
        ([("CKV_K8S_40", "/b.yaml", "Pod.default.p")], [ONE], 1),
    ],
)
def test_a_skip_that_the_base_does_not_have_is_refused(repo, head, base, code):
    done = guard(repo, {}, "skips", *skips(repo, head, base))
    assert done.returncode == code, done.said
    if code:
        assert "Pod.default" in done.said


def test_a_skip_of_a_signed_library_is_accepted_and_named_once_for_each(repo, tmp_path):
    row = ("CKV_K8S_40", "/0/c/templates/app.yaml", "Pod.default.q")
    signed = tmp_path / "signed.json"

    def code(rows, listed):
        head, base = skips(repo, [], [], charts=(("", rows, []),))
        (Path(head) / "charts").write_text("a/\0")
        if listed is None:
            signed.unlink(missing_ok=True)
        else:
            signed.write_text(json.dumps(listed))
        return guard(repo, {}, "skips", head, base, str(signed))

    good = ["a/", "CKV_K8S_40", "Pod.default.q", 1]
    done = code([row], [good])
    assert done.returncode == 0 and "accepted: CKV_K8S_40 of Pod.default.q" in done.said
    assert code([row], None).returncode == 1
    assert code([row, row], [good]).returncode == 1
    for place, other in enumerate(("b/", "CKV_K8S_1", "Pod.default.z")):
        assert code([row], [[*good[:place], other, *good[place + 1 :]]]).returncode == 1
    head, base = skips(repo, [("CKV_K8S_40", "/a/x.yaml", "Pod.default.q")], [])
    assert guard(repo, {}, "skips", head, base, str(signed)).returncode == 1


@pytest.mark.parametrize(
    ("file", "chart_file"),
    [
        ("/a/: x.yaml", None),
        ("/a/x.yaml", None),
        (None, "/1/c/templates/x.yaml"),
        (None, "/0/c/templates/zz.yaml"),
    ],
    ids=["a-path-like-a-chart", "a-plain-file", "a-folder-like-a-chart", "the-same-chart"],
)
def test_an_object_of_the_same_name_does_not_take_the_library_s_skip(
    repo, tmp_path, file, chart_file
):
    """The base has the library's skip already, so its row is not needed for a new one."""
    row = ("CKV_K8S_40", "/0/c/templates/app.yaml", "Pod.default.q")
    other = ("CKV_K8S_40", file or chart_file, "Pod.default.q")
    rows = [row, other] if chart_file else [row]
    head, base = skips(repo, [other] if file else [], [], charts=(("", rows, [row]),))
    (Path(head) / "charts").write_text("a/\0a/: x/\0")
    (Path(base) / "charts").write_text("a/\0")
    signed = tmp_path / "signed.json"
    signed.write_text(json.dumps([["a/", "CKV_K8S_40", "Pod.default.q", 1]]))
    done = guard(repo, {}, "skips", head, base, str(signed))
    assert done.returncode == 1 and "\0" not in done.said, done.said


def test_a_chart_is_known_by_its_folder_not_by_its_place_in_the_render(repo):
    row = ("CKV_K8S_40", "/0/c/templates/p.yaml", "Pod.default.q")
    moved = ("CKV_K8S_40", "/1/c/templates/p.yaml", "Pod.default.q")
    head, base = skips(repo, [], [], charts=(("", [moved], [row]),))
    (Path(head) / "charts").write_text("a/\0z/\0")
    (Path(base) / "charts").write_text("z/\0")
    assert guard(repo, {}, "skips", head, base).returncode == 0
    (Path(base) / "charts").write_text("other/\0")
    assert guard(repo, {}, "skips", head, base).returncode == 1


OLD, NEW = "/old.yaml", "/new.yaml"
SKIP, READ = ("skipped_checks", "CKV_K8S_40"), ("passed_checks", "CKV_K8S_1")


@pytest.mark.parametrize(
    ("head", "base", "code"),
    [
        pytest.param([(SKIP, NEW)], [(SKIP, OLD)], 0, id="moved"),
        pytest.param([(SKIP, NEW), (READ, OLD)], [(SKIP, OLD)], 1, id="still-in-its-old-file"),
        pytest.param([(SKIP, NEW)], [(SKIP, OLD), (READ, NEW)], 1, id="was-in-the-new-file-before"),
        pytest.param([(SKIP, NEW), (SKIP, NEW)], [(SKIP, OLD)], 1, id="moved-and-one-more"),
        pytest.param([(SKIP, NEW), (SKIP, "/3.yaml")], [(SKIP, OLD)], 1, id="moved-to-two-files"),
        pytest.param(
            [(("skipped_checks", "CKV_K8S_2"), NEW)], [(SKIP, OLD)], 1, id="with-another-check"
        ),
        # The skip of a deleted object is not for another one of that name that also moved.
        pytest.param([(SKIP, NEW)], [(SKIP, OLD), (READ, "/2.yaml")], 1, id="or-another-object"),
        pytest.param([(SKIP, NEW)], [(SKIP, OLD), (SKIP, "/2.yaml")], 0, id="both-had-the-skip"),
        pytest.param(
            [(SKIP, NEW), (READ, "/2.yaml")], [(SKIP, OLD), (READ, "/2.yaml")], 0, id="other-stays"
        ),
    ],
)
@pytest.mark.parametrize("quiet", [None, "head", "base"])
def test_an_object_that_moves_to_another_file_keeps_its_skip(repo, head, base, code, quiet):
    """A thin chart renders every object from one file. Records without the passed checks
    cannot tell a move: then each skip of another file is a new one."""
    folders = skips(repo, [], [])
    for name, folder, rows in (("head", folders[0], head), ("base", folders[1], base)):
        results = {"passed_checks": [], "failed_checks": [], "skipped_checks": []}
        for (kind, check), file in rows:
            results[kind].append(
                {"check_id": check, "file_path": file, "resource": "Pod.default.p"}
            )
        if quiet == name:
            del results["passed_checks"]
        data = [{"check_type": "kubernetes", "results": results}]
        (Path(folder) / "checkov.json").write_text(json.dumps(data))
        (Path(folder) / "checkov-charts.json").write_text("[]")
    done = guard(repo, {}, "skips", *folders)
    assert done.returncode == (1 if quiet else code), done.said


@pytest.mark.parametrize(
    ("report", "charts", "code"),
    [
        ({"status": "GREEN"}, "", 0),
        ({"status": "RED"}, "", 0),
        ({"status": "RED", "unscanned_count": 1}, "", 1),
        ({"status": "INCOMPLETE"}, "", 1),
        ({"status": "ERROR"}, "", 1),
        ({"status": "GREEN"}, "c/\0", 1),
    ],
)
def test_a_base_that_was_not_read_whole_shows_no_move(repo, report, charts, code):
    """What the base's scan did not read may be the object that the pull request now skips."""
    head, base = skips(repo, [], [])
    for folder, file in ((head, NEW), (base, OLD)):
        row = {"check_id": "CKV_K8S_40", "file_path": file, "resource": "Pod.default.p"}
        data = [{"results": {"passed_checks": [], "skipped_checks": [row]}}]
        (Path(folder) / "checkov.json").write_text(json.dumps(data))
        (Path(folder) / "checkov-charts.json").unlink()
    (Path(base) / "report.json").write_text(json.dumps(report))
    (Path(base) / "charts").write_text(charts)
    done = guard(repo, {}, "skips", head, base)
    assert done.returncode == code, done.said


def test_a_green_head_scan_without_records_is_refused_and_no_base_records_are_none(repo):
    head, base = skips(repo, [ONE], [ONE])
    (Path(base) / "checkov.json").unlink()
    assert guard(repo, {}, "skips", head, base).returncode == 1
    (Path(head) / "checkov.json").unlink()
    assert guard(repo, {}, "skips", head, base).returncode == 1


def test_the_base_s_tree_is_there_for_the_second_scan(repo):
    base = repo.commit({"m.yaml": "kind: Pod\n"})
    repo.commit({"m.yaml": "kind: Deployment\n"})
    for _ in range(2):
        done = guard(repo, repo.pull_request(base), "iac", work(repo))
        assert done.returncode == 0, done.said
        assert (Path(work(repo)) / "base/m.yaml").read_text() == "kind: Pod\n"
    done = guard(repo, repo.main(), "iac", work(repo))
    assert not (Path(work(repo)) / "base").exists()


def test_the_early_message_reads_only_what_checkov_reads(repo):
    base = repo.commit({"a": "a\n"})
    skip = "Write `# checkov:skip=CKV_K8S_1:why`.\n"
    repo.commit({"CHANGELOG.md": skip, "wiki/ci-cd.md": skip})
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert done.returncode == 0, done.said
    repo.commit({"c/templates/_h.tpl": "# checkov:skip=CKV_K8S_1\n"})
    assert guard(repo, repo.pull_request(base), "iac", work(repo)).returncode == 1


# the verdict of a scanner script


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [("GREEN", 0, 0), ("RED", 1, 1), ("SKIPPED", 3, 3), (None, 127, 127), ("GREEN", 2, 2)]
    + [(None, 0, 3), ("SKIPPED", 0, 3), ("INCOMPLETE", 0, 3)],
)
def test_only_a_green_report_with_exit_0_is_green(repo, tmp_path, status, code, expected):
    report = tmp_path / "report.json"
    if status:
        report.write_text(json.dumps({"status": status}))
    done = guard(repo, {}, "verdict", "scan", str(report), str(code))
    assert done.returncode == expected, done.said
    assert "scan" in done.summary


# a repository that tracks no dependency file: OSV-Scanner and GuardDog have nothing to scan

CHARTS = {
    "charts/a/Chart.yaml": "name: a\n",
    "charts/a/Chart.lock": "dependencies: []\n",
    "charts/a/templates/lock.yaml": "a: b\n",
}
NOTHING = "nothing to scan: this repository tracks no dependency manifest or lockfile"


def judge(repo, tmp_path, event, name, **report):
    path = tmp_path / "scan/report.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"status": "SKIPPED", **report}))
    return guard(repo, event, "verdict", name, str(path), "3")


@pytest.mark.parametrize("name", ["osv-scanner", "guarddog"])
@pytest.mark.parametrize("on", ["pull_request", "push"])
def test_without_any_dependency_file_the_scanner_is_green_and_says_so(repo, tmp_path, name, on):
    base = repo.commit(CHARTS)
    repo.commit({"b": "b\n"})
    event = repo.pull_request(base) if on == "pull_request" else repo.main()
    done = judge(repo, tmp_path, event, name)
    assert done.returncode == 0, done.said
    assert f"{name}: {NOTHING}" in done.summary
    assert f"::notice title={name}::{NOTHING}" in done.stdout
    findings = tmp_path / "scan/osv.sarif"
    assert findings.exists() is (name == "osv-scanner")
    if findings.exists():
        # A complete run without findings: it is uploaded, as pip-audit's is.
        (run,) = json.loads(findings.read_text())["runs"]
        assert run["results"] == [] and run["tool"]["driver"]["name"] == "osv-scanner"


@pytest.mark.parametrize(
    "file",
    ["uv.lock", "web/pnpm-lock.yaml", "package.json", "a/b/pyproject.toml", "requirements-dev.txt"]
    + ["go.mod", "Cargo.toml", "Gemfile.lock", "pom.xml", "x/gradle.lockfile", "a.deps.json"]
    + ["package-lock.json", "yarn.lock", "bun.lock", "composer.json", "Pipfile", "setup.py"]
    + ["packages.lock.json", "App.csproj", "stack.yaml.lock", "bom.json", "sbom.spdx.json"],
)
@pytest.mark.parametrize("name", ["osv-scanner", "guarddog"])
def test_a_tracked_manifest_or_lockfile_keeps_a_skipped_scan_red(repo, tmp_path, name, file):
    repo.commit({**CHARTS, file: "x\n"})
    done = judge(repo, tmp_path, repo.main(), name)
    assert done.returncode == 3, done.said
    assert NOTHING not in done.summary
    assert not (tmp_path / "scan/osv.sarif").exists()


@pytest.mark.parametrize("name", ["osv-scanner", "guarddog"])
@pytest.mark.parametrize("to", ["main", "other"])
def test_a_dependency_file_that_the_pull_request_removes_stays_red(repo, tmp_path, name, to):
    base = repo.commit({**CHARTS, "uv.lock": "x\n"})
    repo.git("update-ref", "refs/remotes/origin/main", base)
    if to == "other":  # only the base branch has it, not the default branch
        repo.git("update-ref", "refs/remotes/origin/main", repo.commit({"uv.lock": None}))
        base = repo.commit({"uv.lock": "x\n"})
    repo.commit({"uv.lock": None})
    done = judge(repo, tmp_path, {**repo.pull_request(base), "BASE_REF": to}, name)
    assert done.returncode == 3, done.said
    assert NOTHING not in done.summary


def test_a_submodule_could_hold_a_manifest_and_stays_red(repo, tmp_path):
    sha = repo.commit(CHARTS)
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{sha},sub")
    repo.git("commit", "-qm", "c")
    assert judge(repo, tmp_path, repo.main(), "osv-scanner").returncode == 3


@pytest.mark.parametrize(
    ("name", "status", "code", "extra"),
    [
        ("osv-scanner", "INCOMPLETE", 3, {"unscanned": ["x: a link"]}),
        ("osv-scanner", "SKIPPED", 3, {"unscanned": ["x: a link"]}),
        ("guarddog", "ERROR", 1, {}),
        ("guarddog", "RED", 1, {}),
        ("osv-scanner", "SKIPPED", 2, {}),
        ("pip-audit", "SKIPPED", 3, {}),
    ],
)
def test_only_a_scan_with_nothing_to_read_is_excused(repo, tmp_path, name, status, code, extra):
    repo.commit(CHARTS)
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"status": status, **extra}))
    done = guard(repo, repo.main(), "verdict", name, str(path), str(code))
    assert done.returncode == code, done.said
    assert NOTHING not in done.summary


# workflow hardening

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
FLOW = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n"
LOCAL = FLOW + "      - uses: ./tools/act\n"


def listed(repo: Repo) -> list[str]:
    return (Path(work(repo)) / "files").read_text().split("\0")[:-1]


def test_every_workflow_and_action_is_checked(repo):
    base = repo.commit(
        {
            ".github/workflows/ci.yml": LOCAL,
            ".github/actions/b/action.yaml": "runs: {using: composite, steps: []}\n",
            "tools/act/action.yml": "runs:\n  using: composite\n  steps: [{uses: ./tools/two}]\n",
            "tools/two/action.yml": "runs: {using: composite, steps: []}\n",
            "tests/fixtures/action.yml": "bad\n",
        }
    )
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 0, done.said
    assert listed(repo) == [
        ".github/actions/b/action.yaml",
        ".github/workflows/ci.yml",
        "tools/act/action.yml",
        "tools/two/action.yml",
    ]
    flows = (Path(work(repo)) / "workflows").read_text().split("\0")[:-1]
    assert flows == [".github/workflows/ci.yml"]


@pytest.mark.parametrize(
    "files",
    [
        {"a": "a\n"},
        {".github/workflows/ci.yml": LOCAL},
        {".github/workflows/ci.yml": "[\n"},
    ],
)
def test_nothing_to_check_or_an_unreadable_file_fails(repo, files):
    base = repo.commit(files)
    assert guard(repo, repo.pull_request(base), "workflows", work(repo)).returncode == 1


def test_a_linked_workflow_fails(repo):
    base = repo.commit({"x.yml": FLOW, ".github/workflows/a.yml": FLOW})
    (repo.path / ".github/workflows/b.yml").symlink_to("../../x.yml")
    repo.commit()
    assert guard(repo, repo.pull_request(base), "workflows", work(repo)).returncode == 1


def test_a_step_s_folder_with_a_yaml_name_is_an_action(repo):
    base = repo.commit(
        {
            ".github/workflows/ci.yml": FLOW + "      - uses: ./x.yml\n",
            "x.yml/action.yml": "runs:\n  using: composite\n  steps: [{uses: a/b@v1}]\n",
        }
    )
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 0, done.said
    assert listed(repo) == [".github/workflows/ci.yml", "x.yml/action.yml"]


def test_only_a_job_s_call_of_a_workflow_is_no_action(repo):
    call = "on: push\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/b.yml\n"
    base = repo.commit({".github/workflows/a.yml": call, ".github/workflows/b.yml": FLOW})
    assert guard(repo, repo.pull_request(base), "workflows", work(repo)).returncode == 0
    for target in ("./x.yml", "./.github/workflows/b.yml"):
        step = FLOW + f"      - uses: {target}\n"
        repo.commit({".github/workflows/a.yml": step})
        assert guard(repo, repo.pull_request(base), "workflows", work(repo)).returncode == 1


def test_an_action_anywhere_gets_the_hardening_lint(repo):
    repo.commit(
        {
            ".github/workflows/ci.yml": LOCAL.replace(
                "    steps:\n", "    timeout-minutes: 5\n    steps:\n"
            ),
            "tools/act/action.yml": "runs:\n  using: composite\n  steps: [{uses: a/b@v1}]\n",
        }
    )
    assert guard(repo, repo.main(), "workflows", work(repo)).returncode == 0
    done = guard(repo, repo.main(), "hardening", str(Path(work(repo)) / "files"))
    assert done.returncode == 1 and "tools/act/action.yml" in done.said, done.said


def test_zizmor_s_configuration_and_ignore_comments_are_the_base_s(repo):
    ignore = "      - run: x # zizmor: ignore[github-env]\n"
    base = repo.commit(
        {".github/workflows/ci.yml": FLOW + ignore, ".github/zizmor.yml": "rules: {a: {}}\n"}
    )
    repo.commit({".github/zizmor.yml": "rules: {b: {disable: true}}\n"})
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 0, done.said
    assert (Path(work(repo)) / "zizmor.yml").read_text() == "rules: {a: {}}\n"
    assert ".github/zizmor.yml" in done.summary
    repo.commit({".github/workflows/ci.yml": FLOW + ignore + ignore.replace("x", "y")})
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 1 and "ci.yml" in done.said


def test_without_a_base_configuration_zizmor_gets_ours_without_rules(repo):
    base = repo.commit({".github/workflows/ci.yml": FLOW})
    repo.commit(
        {"zizmor.yml": "rules: {b: {disable: true}}\n", ".github/actionlint.yaml": "x: 1\n"}
    )
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert (Path(work(repo)) / "zizmor.yml").read_text() == "rules: {}\n"
    assert "actionlint.yaml" in done.summary


def test_the_hardening_lint_runs_on_the_project_without_the_template_s_osv_rule(repo):
    pinned = f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
    good = FLOW.replace("    steps:\n", "    timeout-minutes: 5\n    steps:\n") + pinned
    repo.commit({".github/workflows/ci.yml": good})
    listing = repo.path.parent / "listing"
    listing.write_text(".github/workflows/ci.yml\0")
    done = guard(repo, repo.main(), "hardening", str(listing))
    assert done.returncode == 0, done.said
    repo.commit({".github/workflows/ci.yml": good.replace(SHA, "v7")})
    done = guard(repo, repo.main(), "hardening", str(listing))
    assert done.returncode == 1 and "pinned-uses" in done.said
    assert "osv-coverage" not in done.said


# pip-audit


def test_zizmor_also_reads_the_dependabot_settings(repo):
    """zizmor takes them; the rules for workflows and the hardening lint do not."""
    update = "version: 2\nupdates: []\n"
    base = repo.commit({".github/workflows/a.yml": FLOW + f"      - uses: x/y@{SHA}\n"})
    for name in (".github/dependabot.yml", ".github/dependabot.yaml"):
        repo.commit({name: update})
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 0, done.said
    assert listed(repo) == [".github/workflows/a.yml"]
    zizmor = (Path(work(repo)) / "zizmor-files").read_text().split("\0")[:-1]
    assert zizmor == [".github/dependabot.yaml", ".github/dependabot.yml", *listed(repo)]


def test_a_new_zizmor_comment_in_the_dependabot_settings_is_refused(repo):
    base = repo.commit({".github/workflows/a.yml": FLOW + "      - run: x\n"})
    repo.commit({".github/dependabot.yml": "version: 2  # zizmor: ignore[all]\n"})
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 1 and "dependabot.yml" in done.said


RUNS = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]}'
NO_RUNS = '{"version":"2.1.0","runs":[]}'


@pytest.mark.parametrize(
    ("text", "outcome", "code", "complete"),
    [
        (RUNS, "success", 0, True),
        (RUNS, "failure", 0, True),  # findings
        (NO_RUNS, "failure", 0, False),  # not (completely) scanned
        (None, "failure", 0, False),
        (NO_RUNS, "success", 1, False),  # a green scan left nothing
        (None, "success", 1, False),
        ("", "failure", 1, False),
        ('{"runs":[{}],', "failure", 1, False),
        ("{}", "failure", 1, False),
    ],
)
def test_only_the_findings_of_a_complete_scan_are_kept_for_code_scanning(
    repo, tmp_path, text, outcome, code, complete
):
    repo.commit()
    source, kept = tmp_path / "in.sarif", tmp_path / "keep/x.sarif"
    if text is not None:
        source.write_text(text)
    done = guard(repo, repo.main(), "sarif", str(source), str(kept), outcome)
    assert done.returncode == code, done.said
    assert done.outputs == {}
    assert kept.exists() is complete
    # The upload job decides on the files: the findings, or the note that there is no complete scan.
    assert (kept.parent / "incomplete").exists() is (not complete and code == 0)
    if complete:
        assert kept.read_text() == text
    elif not code:
        assert "no upload" in done.summary


@pytest.mark.parametrize(
    ("name", "report", "expected"),
    [
        ("kubescape", {"status": "SKIPPED", "nothing": True, "reason": "none"}, 0),
        ("kubescape", {"status": "SKIPPED", "reason": "no resource"}, 3),
        ("kubescape", {"status": "SKIPPED", "nothing": "true", "reason": "x"}, 3),
        ("kubescape", {"status": "INCOMPLETE", "nothing": True}, 3),
        ("osv-scanner", {"status": "SKIPPED", "nothing": True}, 3),
    ],
)
def test_only_kubescape_with_neither_chart_nor_manifest_is_off(
    repo, tmp_path, name, report, expected
):
    repo.commit({"package.json": "{}\n"})  # OSV-Scanner had something to read
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    done = guard(repo, repo.main(), "verdict", name, str(path), "3")
    assert done.returncode == expected, done.said
    assert ("nothing to scan" in done.summary) is (expected == 0)
    assert ("closes" in done.summary) is (expected == 0)


def test_kubescape_s_render_values_and_ignore_file_are_the_base_s(repo):
    base = repo.commit(
        {
            "c/Chart.yaml": "name: c\n",
            "c/ci/scan-iac.yaml": "a: base\n",
            ".kubescapeignore": "old/\n",
            CONFIG: "exceptions: {}\n",
        }
    )
    repo.commit({"c/ci/scan-iac.yaml": "a: head\n", ".kubescapeignore": "c/\n"})
    done = guard(repo, repo.pull_request(base), "k8s", work(repo))
    assert done.returncode == 0, done.said
    assert (repo.path / "c/ci/scan-iac.yaml").read_text() == "a: base\n"
    assert (repo.path / ".kubescapeignore").read_text() == "old/\n"
    assert (Path(work(repo)) / "config.yaml").read_text() == "exceptions: {}\n"
    assert "kubescapeignore" in done.summary


def test_an_ignore_file_that_only_the_pull_request_has_is_removed(repo):
    base = repo.commit({"c/Chart.yaml": "name: c\n"})
    repo.commit({".kubescapeignore": "c/\n", "c/Chart.yaml": None})
    done = guard(repo, repo.pull_request(base), "k8s", work(repo))
    assert done.returncode == 0, done.said
    assert not (repo.path / ".kubescapeignore").exists()
    assert "c/Chart.yaml" in done.summary


NOT_ENABLED = [
    "Advanced Security must be enabled for this repository to use code scanning.",
    "Code Security must be enabled for this repository to use code scanning.",
    "Code scanning is not enabled for this repository. Please enable code scanning in the "
    "repository settings.",
]


@contextlib.contextmanager
def github(code: int, body: str, asked: list):
    class Answer(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append((self.path, self.headers["Authorization"]))
            self.send_response(code)
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Answer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield {
            "GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}",
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_TOKEN": "t",
        }
    finally:
        server.shutdown()
        server.server_close()


def upload(repo: Repo, tmp_path: Path, code: int, body: str, file: str | None = "x.sarif"):
    repo.commit()
    if file:
        (tmp_path / file).write_text(RUNS)
    asked: list = []
    with github(code, body, asked) as env:
        done = guard(repo, {**repo.main(), **env}, "upload", str(tmp_path / "x.sarif"))
    return done, asked


@pytest.mark.parametrize(("code", "body"), [(200, "[]"), (404, '{"message": "no analysis found"}')])
def test_findings_are_uploaded_where_github_has_code_scanning(repo, tmp_path, code, body):
    done, asked = upload(repo, tmp_path, code, body)
    assert done.returncode == 0, done.said
    assert done.outputs == {"upload": "true"}
    assert asked == [("/repos/o/r/code-scanning/alerts?per_page=1", "Bearer t")]


@pytest.mark.parametrize("message", NOT_ENABLED)
def test_without_code_scanning_the_upload_is_left_out_with_one_warning(repo, tmp_path, message):
    done, _ = upload(repo, tmp_path, 403, json.dumps({"message": message}))
    assert done.returncode == 0, done.said
    assert done.outputs == {"upload": "false"}
    assert done.stdout.count("::warning") == 1 and "not enabled" in done.summary


@pytest.mark.parametrize(
    ("code", "body"),
    [
        (403, '{"message": "Resource not accessible by integration"}'),
        (403, "<html>"),
        (404, '{"message": "Not Found"}'),
        (401, '{"message": "Bad credentials"}'),
        # The words alone are not the answer: only with 403.
        (401, json.dumps({"message": NOT_ENABLED[0]})),
        (404, json.dumps({"message": NOT_ENABLED[2]})),
    ],
)
def test_any_other_answer_of_github_is_red(repo, tmp_path, code, body):
    done, _ = upload(repo, tmp_path, code, body)
    assert done.returncode == 1 and done.outputs == {}, done.said


def test_an_incomplete_scan_is_not_uploaded_and_github_is_not_asked(repo, tmp_path):
    done, asked = upload(repo, tmp_path, 200, "[]", "incomplete")
    assert done.returncode == 0, done.said
    assert done.outputs == {"upload": "false"} and asked == []
    assert "no complete scan" in done.summary


def test_findings_that_are_missing_without_a_reason_are_red(repo, tmp_path):
    done, _ = upload(repo, tmp_path, 200, "[]", None)
    assert done.returncode == 1 and done.outputs == {}, done.said


PYPROJECT = '[project]\nname = "p"\nversion = "1"\nrequires-python = ">=3.12"\ndependencies = []\n'


# Records its arguments; lists the file's requirements as pip-audit does: one whose marker does not
# hold here is left out without a word, two versions of a name end it.
PIP_AUDIT = """#!{python}
import json, re, sys
open({log!r}, "a").write(" ".join(["pip-audit", *sys.argv[1:]]) + chr(10))
given = sys.argv[sys.argv.index("-r") + 1]
out = sys.argv[sys.argv.index("-o") + 1]
found = {{}}
for line in open(given):
    row = re.match(r"([A-Za-z0-9._-]+)==([^ ;\\\\]+)(.*)", line)
    if not row or "win32" in row[3]:
        continue
    if found.setdefault(row[1].lower(), row[2]) != row[2]:
        sys.exit(2)
deps = [{{"name": n, "version": v, "vulns": []}} for n, v in found.items() if n != "lost"]
json.dump({{"dependencies": deps}}, open(out, "w"))
"""


def tools(repo: Repo, export: str, audit: str | None, code: int) -> str:
    """Stand-ins: `uv export` writes `export`, or the folder's `export-here`; pip-audit writes
    `audit` and ends with `code`, or with audit=None reads its requirements."""
    folder = repo.path.parent / "bin"
    folder.mkdir(exist_ok=True)
    log = str(folder / "log")
    (folder / "export").write_text(export)
    out = 'while [ $# -gt 1 ]; do case "$1" in -o|--output-file) out="$2";; esac; shift; done'
    (folder / "uv").write_text(
        f'#!/bin/sh\necho "uv $PWD $*" >>"{log}"\n{out}\n'
        f'file="{folder}/export"; [ ! -f export-here ] || file=export-here\ncat "$file" >"$out"\n'
    )
    if audit is None:
        body = PIP_AUDIT.format(python=sys.executable, log=log)
    else:
        (folder / "audit").write_text(audit)
        body = (
            f'#!/bin/sh\necho "pip-audit $*" >>"{log}"\n{out}\n'
            f'[ -s "{folder}/audit" ] && cat "{folder}/audit" >"$out"\nexit {code}\n'
        )
    (folder / "pip-audit").write_text(body)
    for name in ("uv", "pip-audit"):
        (folder / name).chmod(0o755)
    return f"{folder}:{repo.env['PATH']}"


def calls(repo: Repo, tool: str) -> list[str]:
    lines = (repo.path.parent / "bin/log").read_text().splitlines()
    return [line for line in lines if line.startswith(tool + " ")]


REQUIREMENT = "a==1 --hash=sha256:00\n"


def report(*deps: dict) -> str:
    return json.dumps({"dependencies": list(deps), "fixes": []})


FINE = {"name": "a", "version": "1", "vulns": []}
BAD = {"name": "a", "version": "1", "vulns": [{"id": "PYSEC-1", "fix_versions": ["2"]}]}
SKIPPED = {"name": "a", "skip_reason": "no"}


@pytest.mark.parametrize(
    ("export", "audit", "code", "expected"),
    [
        (REQUIREMENT, report(FINE), 0, 0),
        (REQUIREMENT, report(BAD), 1, 1),
        (REQUIREMENT, "", 1, 3),
        (REQUIREMENT, "not json", 0, 3),
        (REQUIREMENT, report(), 0, 3),
        (REQUIREMENT, report(FINE, SKIPPED), 0, 3),
        (REQUIREMENT, report(FINE), 1, 3),
        (REQUIREMENT, report(FINE), 2, 3),
        ("# nothing\n", "", 0, 0),
    ],
)
def test_pip_audit_is_green_only_when_every_package_was_audited(
    repo, export, audit, code, expected
):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    path = tools(repo, export, audit, code)
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == expected, done.said
    assert "pip-audit" in done.summary


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"a": "a\n"}, 0),
        ({"pyproject.toml": PYPROJECT.replace("= []", '= ["x"]')}, 3),
        ({"requirements.txt": "a==1\n"}, 3),
        ({"uv.lock": "x\n"}, 3),
    ],
)
def test_pip_audit_without_a_lock(repo, files, expected):
    base = repo.commit(files)
    path = tools(repo, REQUIREMENT, "", 2)
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == expected, done.said


def test_a_removed_lock_is_named_by_pip_audit(repo):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    repo.commit({"pyproject.toml": None, "uv.lock": None})
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo))
    assert done.returncode == 0 and "uv.lock" in done.summary and "::warning" in done.stdout


def test_a_pip_audit_that_is_missing_is_127(repo):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    path = tools(repo, REQUIREMENT, "", 0)
    (repo.path.parent / "bin" / "pip-audit").unlink()
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == 127, done.said


def audit(repo: Repo, files: dict, export: str = REQUIREMENT, audit_: str | None = None):
    base = repo.commit(files)
    path = tools(repo, export, audit_, 0)
    return run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)


PROJECT_FILES = {"pyproject.toml": PYPROJECT, "uv.lock": "x\n"}
HASH = " \\\n    --hash=sha256:00\n"
FORKS = (
    f"a==1 ; sys_platform == 'win32'{HASH}a==2 ; sys_platform != 'win32'{HASH}"
    f"b==1 ; sys_platform == 'win32'{HASH}"
)


def test_what_a_marker_would_hide_is_audited(repo):
    done = audit(repo, PROJECT_FILES, FORKS)
    assert done.returncode == 0, done.said
    assert "3 package(s)" in done.summary
    for call in calls(repo, "pip-audit"):
        for flag in ("--require-hashes", "--disable-pip"):
            assert flag in call


@pytest.mark.parametrize(
    "export",
    [f"a==1{HASH}lost==1{HASH}", f"a==1{HASH}./lib\n", f"-e ./lib\na==1{HASH}"],
)
def test_a_line_of_the_export_that_is_not_in_the_report_fails(repo, export):
    assert audit(repo, PROJECT_FILES, export).returncode == 3


def test_uv_exports_every_package_of_the_lock_without_configuration(repo):
    assert audit(repo, PROJECT_FILES).returncode == 0
    (call,) = calls(repo, "uv")
    for flag in ("--frozen", "--offline", "--no-config", "--all-extras", "--all-groups"):
        assert flag in call
    assert "--all-packages" in call


def test_every_lock_of_the_project_is_audited(repo):
    files = PROJECT_FILES | {"tools/a b/uv.lock": "x\n", "tools/a b/pyproject.toml": PYPROJECT}
    files |= {"tools/a b/export-here": f"c==1{HASH}"}
    done = audit(repo, files)
    assert done.returncode == 0, done.said
    assert [c.split(" export ")[0] for c in calls(repo, "uv")] == [
        f"uv {repo.path}/tools/a b",
        f"uv {repo.path}",
    ]
    assert "2 package(s)" in done.summary


DEPENDS = PYPROJECT.replace("dependencies = []", 'dependencies = ["a"]')
MEMBER = PYPROJECT + '[tool.uv.workspace]\nmembers = ["libs/*"]\nexclude = ["libs/out"]\n'


@pytest.mark.parametrize(
    ("files", "code"),
    [
        ({"sub/pyproject.toml": DEPENDS}, 3),
        ({"sub/pyproject.toml": PYPROJECT + '[dependency-groups]\ndev = ["x"]\n'}, 3),
        ({"sub/pyproject.toml": PYPROJECT + '[project.optional-dependencies]\nd = ["x"]\n'}, 3),
        ({"sub/pyproject.toml": "[\n"}, 3),
        ({"sub/pyproject.toml": PYPROJECT}, 0),
        ({"sub/pyproject.toml": "[tool.ruff]\n"}, 0),
        ({"sub/requirements-dev.txt": "x==1\n"}, 3),
        ({"sub/requirements.txt": "# none\n"}, 0),
        (PROJECT_FILES | {"libs/in/pyproject.toml": DEPENDS, "pyproject.toml": MEMBER}, 0),
        (PROJECT_FILES | {"libs/out/pyproject.toml": DEPENDS, "pyproject.toml": MEMBER}, 3),
        (PROJECT_FILES | {"other/pyproject.toml": DEPENDS}, 3),
        # A requirements file is covered only when the lock's export holds each of its rows.
        (
            PROJECT_FILES
            | {"requirements.txt": "# c\n-e .\nA==1 ; os_name == 'x' \\\n  --hash=sha256:00\n"},
            0,
        ),
        (PROJECT_FILES | {"requirements.txt": "x==1\n"}, 3),
        (PROJECT_FILES | {"requirements.txt": "a==2\n"}, 3),
        (PROJECT_FILES | {"requirements.txt": "a>=1\n"}, 3),
        (PROJECT_FILES | {"requirements.txt": "-r other\n"}, 3),
        # A lock without its own manifest is the lock of a folder above.
        (PROJECT_FILES | {"sub/uv.lock": "x\n", "sub/requirements.txt": "a==1\n"}, 3),
        (PROJECT_FILES | {"sub/uv.lock": "x\n"}, 3),
        # A direct dependency that a lock behind its manifest does not have.
        (
            {
                "uv.lock": "x\n",
                "pyproject.toml": PYPROJECT.replace(
                    "= []", '= ["a", "New_1>=2 ; os_name == \'x\'"]'
                ),
            },
            3,
        ),
        (
            {
                "uv.lock": "x\n",
                "pyproject.toml": PYPROJECT + '[project.optional-dependencies]\nd = ["new"]\n',
            },
            3,
        ),
        (
            {
                "uv.lock": "x\n",
                "pyproject.toml": PYPROJECT
                + '[dependency-groups]\nd = ["new"]\ne = [{include-group = "d"}]\n',
            },
            3,
        ),
        (
            {
                "uv.lock": "x\n",
                "pyproject.toml": PYPROJECT
                + '[dependency-groups]\nd = ["A[y]"]\ne = [{include-group = "d"}]\n',
            },
            0,
        ),
        (
            PROJECT_FILES
            | {
                "pyproject.toml": MEMBER.replace("= []", '= ["lib-in", "a"]'),
                "libs/in/pyproject.toml": PYPROJECT.replace('"p"', '"Lib_In"'),
            },
            0,
        ),
        (
            PROJECT_FILES
            | {
                "libs/in/pyproject.toml": PYPROJECT.replace("= []", '= ["new"]'),
                "pyproject.toml": MEMBER,
            },
            3,
        ),
    ],
)
def test_a_manifest_with_dependencies_needs_a_lock(repo, files, code):
    done = audit(repo, files)
    assert done.returncode == code, done.said


def sarif_of(repo: Repo) -> dict:
    return json.loads((Path(work(repo)) / "pip-audit.sarif").read_text())


def test_pip_audit_writes_its_findings_for_code_scanning(repo):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    path = tools(repo, REQUIREMENT, report(BAD), 1)
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == 1, done.said
    (scan,) = sarif_of(repo)["runs"]
    assert scan["tool"]["driver"]["name"] == "pip-audit"
    assert scan["results"] == [
        {
            "ruleId": "PYSEC-1",
            "level": "warning",
            "message": {"text": "a 1: PYSEC-1 (fixed in: 2)"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "pyproject.toml"},
                        "region": {"startLine": 1},
                    }
                }
            ],
        }
    ]


@pytest.mark.parametrize("files", [{"a": "a\n"}, {"pyproject.toml": PYPROJECT, "uv.lock": "x\n"}])
def test_pip_audit_with_nothing_found_writes_an_empty_run(repo, files):
    base = repo.commit(files)
    path = tools(repo, REQUIREMENT, report(FINE), 0)
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == 0, done.said
    assert sarif_of(repo)["runs"][0]["results"] == []


def test_an_incomplete_pip_audit_leaves_no_findings_file_also_not_an_old_one(repo):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    Path(work(repo)).mkdir()
    (Path(work(repo)) / "pip-audit.sarif").write_text(RUNS)
    path = tools(repo, REQUIREMENT, report(FINE, SKIPPED), 0)
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == 3, done.said
    assert not (Path(work(repo)) / "pip-audit.sarif").exists()


@pytest.mark.parametrize("name", ["pip-audit", "osv-scanner", "guarddog", "kubescape"])
@pytest.mark.parametrize(
    ("status", "code"), [("INCOMPLETE", 0), ("INCOMPLETE", 3), ("ERROR", 2), ("GREEN", 127)]
)
def test_a_tool_error_or_part_of_a_scan_fails_every_advisory_scanner(
    repo, tmp_path, name, status, code
):
    repo.commit()
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"status": status}))
    done = guard(repo, repo.main(), "verdict", name, str(path), str(code))
    assert done.returncode == (code or 3), done.said


@pytest.mark.parametrize(
    ("report", "code", "count"),
    [
        ({"status": "INCOMPLETE", "unscanned": [{}, {}]}, 3, 2),
        ({"status": "INCOMPLETE", "unscanned": [{}], "unscanned_count": 73}, 3, 73),
        ({"status": "RED", "unscanned": [{}]}, 1, 1),
        ({"status": "GREEN", "unscanned": []}, 0, 0),
    ],
)
def test_what_a_scan_did_not_read_is_warned_about_with_its_number(
    repo, tmp_path, report, code, count
):
    repo.commit()
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    done = guard(repo, repo.main(), "verdict", "guarddog", str(path), str(code))
    assert done.returncode == code, done.said
    line = f"{count} item(s) not scanned"
    assert (line in done.summary) is bool(count)
    assert (f"::warning title=guarddog::{line}" in done.stdout) is bool(count)
    assert ("item(s)" in done.said) is bool(count)
