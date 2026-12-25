"""The kind and live-suite gates: which suites run (suites.py), how (run-suites.sh) and the cluster
(kind-cluster.sh), with stand-ins for kind and docker."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SUITES = ROOT / "scripts" / "suites.py"
RUN = ROOT / "scripts" / "ci" / "run-suites.sh"
CLUSTER = ROOT / "scripts" / "ci" / "kind-cluster.sh"


def git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    name = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(
        ["git", *name, "-C", str(repo), *args], env=env, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def commit(repo: Path, project: str | None) -> str:
    if project is not None:
        (repo / "project.yaml").write_text(project)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "x")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q")
    return path


KIND = """\
name: x
kind_suites:
  - node: floor
    targets: [kind-live, kind-smoke]
  - node: newest
    frontend: astro
    browser: true
    targets: [kind-e2e]
live_suites:
  - targets: [ci-live]
"""


def suites(repo, tmp_path, what="kind", base="", event=None, ref="main", code=0):
    out, summary = tmp_path / "out", tmp_path / "summary"
    out.write_text("")
    summary.write_text("")
    env = {
        **os.environ,
        "EVENT_NAME": event or ("pull_request" if base else "push"),
        "BASE_SHA": base,
        "BASE_REF": ref,
        "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    done = subprocess.run(
        [sys.executable, str(SUITES), what], cwd=repo, env=env, capture_output=True, text=True
    )
    assert done.returncode == code, done.stdout + done.stderr
    found = dict(line.split("=", 1) for line in out.read_text().splitlines())
    if code:
        assert found == {}
        return done.stderr
    return json.loads(found["matrix"])["include"], found["base"], summary.read_text()


def based(repo, base_text: str, head_text: str) -> str:
    base = commit(repo, base_text)
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    commit(repo, head_text)
    return base


def test_each_entry_is_one_job(repo, tmp_path):
    commit(repo, KIND)
    found, base, _ = suites(repo, tmp_path)
    assert base == ""
    assert found == [
        {
            "name": "floor, nextjs: kind-live kind-smoke",
            "node": "floor",
            "frontend": "nextjs",
            "browser": False,
            "targets": "kind-live kind-smoke",
            "dast": False,
        },
        {
            "name": "newest, astro: kind-e2e",
            "node": "newest",
            "frontend": "astro",
            "browser": True,
            "targets": "kind-e2e",
            "dast": True,
        },
    ]


@pytest.mark.parametrize(
    ("nodes", "marked"),
    [
        (["floor", "newest", "newest"], 1),
        (["newest", "floor"], 0),
        (["floor", "floor"], 0),
    ],
)
def test_zap_runs_in_exactly_one_job_the_first_of_the_newest_node(repo, tmp_path, nodes, marked):
    rows = "".join(f"  - {{node: {node}, targets: [t{n}]}}\n" for n, node in enumerate(nodes))
    commit(repo, "name: x\nkind_suites:\n" + rows)
    found, _, said = suites(repo, tmp_path)
    assert [n for n, job in enumerate(found) if job["dast"]] == [marked]
    assert f"the ZAP baseline (`dast`) runs after `t{marked}`" in said


def test_the_project_cannot_choose_or_drop_the_zap_job(repo, tmp_path):
    commit(repo, "name: x\nkind_suites:\n  - {node: newest, targets: [a], dast: false}\n")
    assert "a mapping with" in suites(repo, tmp_path, code=2)


def test_the_live_suite_has_its_own_list_without_nodes(repo, tmp_path):
    commit(repo, KIND)
    found, _, _ = suites(repo, tmp_path, "live")
    assert [(e["name"], e["targets"]) for e in found] == [("nextjs: ci-live", "ci-live")]
    assert "node" not in found[0] and "dast" not in found[0]


@pytest.mark.parametrize(
    "text",
    [
        "name: x\n",
        "name: x\nkind_suites: []\n",
        "name: x\nkind_suites:\n",
        "name: x\nkind_suites: [kind-live]\n",
        "name: x\nkind_suites: [{node: floor}]\n",
        "name: x\nkind_suites: [{node: floor, targets: []}]\n",
        "name: x\nkind_suites: [{node: oldest, targets: [a]}]\n",
        "name: x\nkind_suites: [{targets: [a]}]\n",
        "name: x\nkind_suites: [{node: floor, targets: [-n]}]\n",
        "name: x\nkind_suites: [{node: floor, targets: ['a b']}]\n",
        "name: x\nkind_suites: [{node: floor, targets: ['X=1']}]\n",
        "name: x\nkind_suites: [{node: floor, targets: [a], frontend: vue}]\n",
        "name: x\nkind_suites: [{node: floor, targets: [a], browser: yes please}]\n",
        "name: x\nkind_suites: [{node: floor, targets: [a], skip: true}]\n",
        "name: x\nkind_suites: [{node: floor, targets: [a], frontend: none, browser: true}]\n",
    ],
)
def test_a_missing_empty_or_wrong_list_fails(repo, tmp_path, text):
    commit(repo, text)
    assert "kind_suites" in suites(repo, tmp_path, code=2)


def test_what_the_pull_request_removes_is_named_and_not_run(repo, tmp_path):
    head = "name: x\nkind_suites: [{node: floor, targets: [kind-live, kind-new]}]\n"
    base = based(repo, KIND, head)
    found, sha, summary = suites(repo, tmp_path, base=base)
    assert [e["targets"] for e in found] == ["kind-live kind-new"] and sha == base
    for gone in ("floor, nextjs: kind-smoke", "newest, astro: kind-e2e"):
        assert gone in summary
    named = summary.split("- runs")[0]
    assert "kind-new" not in named and "kind-live" not in named
    assert "**This pull request no longer runs" in summary


def test_a_target_moved_to_another_entry_of_the_same_kind_is_not_removed(repo, tmp_path):
    one = "name: x\nkind_suites: [{node: floor, targets: [a]}, {node: floor, targets: [b]}]\n"
    base = based(repo, one, "name: x\nkind_suites: [{node: floor, targets: [b, a]}]\n")
    _, _, summary = suites(repo, tmp_path, base=base)
    assert "no longer runs" not in summary


@pytest.mark.parametrize("old", ["name: x\n", "- [\n", "name: x\nkind_suites: 3\n"])
def test_a_base_without_a_readable_list_is_said(repo, tmp_path, old):
    base = based(repo, old, KIND)
    _, _, summary = suites(repo, tmp_path, base=base)
    assert "nothing to compare" in summary


@pytest.mark.parametrize("event", ["pull_request_target", "merge_group", "release", "Push", ""])
def test_an_event_the_plan_does_not_accept_is_refused(repo, tmp_path, event):
    commit(repo, KIND)
    out = tmp_path / "out"
    out.write_text("")
    env = {**os.environ, "EVENT_NAME": event, "GITHUB_OUTPUT": str(out)}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "summary")
    if not event:
        del env["EVENT_NAME"]
    done = subprocess.run(
        [sys.executable, str(SUITES), "kind"], cwd=repo, env=env, capture_output=True, text=True
    )
    assert done.returncode == 2 and "event" in done.stderr, done.stderr
    assert out.read_text() == ""


@pytest.mark.parametrize("event", ["push", "schedule", "workflow_dispatch"])
def test_the_other_events_of_the_plan_have_no_base(repo, tmp_path, event):
    commit(repo, KIND)
    assert suites(repo, tmp_path, event=event)[1] == ""


def test_removed_suites_are_also_one_warning(repo, tmp_path):
    base = based(repo, KIND, "name: x\nkind_suites: [{node: floor, targets: [kind-live]}]\n")
    out = tmp_path / "out"
    env = {**os.environ, "EVENT_NAME": "pull_request", "BASE_SHA": base, "BASE_REF": "main"}
    env |= {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}
    done = subprocess.run(
        [sys.executable, str(SUITES), "kind"], cwd=repo, env=env, capture_output=True, text=True
    )
    (line,) = [li for li in done.stdout.splitlines() if li.startswith("::warning")]
    assert line == (
        "::warning title=Suites removed::This pull request no longer runs these kind suites: "
        "floor, nextjs: kind-smoke; newest, astro: kind-e2e"
    )


def test_nothing_removed_is_no_warning(repo, tmp_path):
    base = based(repo, KIND, KIND)
    env = {**os.environ, "EVENT_NAME": "pull_request", "BASE_SHA": base, "BASE_REF": "main"}
    env |= {"GITHUB_OUTPUT": str(tmp_path / "o"), "GITHUB_STEP_SUMMARY": str(tmp_path / "s")}
    done = subprocess.run(
        [sys.executable, str(SUITES), "kind"], cwd=repo, env=env, capture_output=True, text=True
    )
    assert done.returncode == 0 and "::warning" not in done.stdout


def test_the_base_must_be_a_commit_of_the_base_branch(repo, tmp_path):
    base = based(repo, KIND, KIND)
    head = git(repo, "rev-parse", "HEAD")
    assert "base" in suites(repo, tmp_path, base=head, code=2)
    for wrong in ("main", base[:12], "f" * 40):
        suites(repo, tmp_path, base=wrong, code=2)
    suites(repo, tmp_path, base=base, ref="other", code=2)
    suites(repo, tmp_path, event="pull_request", code=2)


def test_the_base_must_be_below_the_checkout(repo, tmp_path):
    first = commit(repo, KIND)
    base = commit(repo, KIND + "# later\n")
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    git(repo, "checkout", "-q", "--detach", first)
    commit(repo, KIND + "# side\n")
    assert "base" in suites(repo, tmp_path, base=base, code=2)


MAKEFILE = """\
.PHONY: good bad empty slow
good: ; @echo ran good $(KIND_BASE)
after: ; @echo ran after
bad: ; @exit 3
empty:
slow: ; @sleep 20
nested: ; @echo outer >>ran; $(MAKE) after
server: ; @sleep 30 & echo started
"""


def run_suites(tmp_path, targets, **more):
    (tmp_path / "Makefile").write_text(MAKEFILE)
    summary = tmp_path / "summary"
    summary.write_text("")
    env = {
        "PATH": os.environ["PATH"],
        "TARGETS": targets,
        "SUITE_LIMIT": "10s",
        "REQUIRED": "true",
        "GITHUB_STEP_SUMMARY": str(summary),
        **more,
    }
    done = subprocess.run(["bash", str(RUN)], cwd=tmp_path, env=env, capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr, summary.read_text()


def test_every_target_runs_in_order(tmp_path):
    code, out, summary = run_suites(tmp_path, "good after", KIND_BASE="abc")
    assert code == 0, out
    assert out.index("ran good abc") < out.index("ran after")
    assert "`good`: passed" in summary and "`after`: passed" in summary


def test_the_first_failure_stops_and_names_what_did_not_run(tmp_path):
    code, out, summary = run_suites(tmp_path, "bad after")
    assert code == 1 and "ran after" not in out
    assert "`bad`: FAILED" in summary and "`after`: not run" in summary


@pytest.mark.parametrize("target", ["nosuch", "empty", "folder", "Makefile", "-n", "A=1", ""])
def test_a_target_that_runs_nothing_fails(tmp_path, target):
    (tmp_path / "folder").mkdir()
    code, out, _ = run_suites(tmp_path, target)
    assert code == 1, out


def test_a_recipe_that_calls_make_runs_once(tmp_path):
    # `make -n` runs such a line, so no dry run may come before the run.
    code, out, _ = run_suites(tmp_path, "nested")
    assert code == 0, out
    assert (tmp_path / "ran").read_text() == "outer\n"
    assert out.count("ran after") == 1


def test_a_server_left_behind_does_not_hold_the_run(tmp_path):
    started = time.monotonic()
    code, out, _ = run_suites(tmp_path, "server")
    assert code == 0 and "started" in out
    assert time.monotonic() - started < 15


def test_a_target_over_its_time_limit_fails(tmp_path):
    code, out, summary = run_suites(tmp_path, "slow", SUITE_LIMIT="1s")
    assert code == 1 and "`slow`: FAILED" in summary, out


@pytest.mark.parametrize(("required", "warned"), [("true", False), ("false", True)])
def test_an_advisory_failure_is_shown(tmp_path, required, warned):
    code, out, summary = run_suites(tmp_path, "bad", REQUIRED=required)
    assert code == 1
    assert ("::warning title=Advisory suite failed::" in out) is warned
    assert ("advisory" in summary) is warned


@pytest.fixture
def cluster(tmp_path):
    """The script in a copy of this repository's layout, with stand-ins for kind and docker."""
    own = tmp_path / "own"
    (own / "scripts" / "ci").mkdir(parents=True)
    (own / "tools").mkdir()
    (own / ".tools" / "bin").mkdir(parents=True)
    shutil.copy(CLUSTER, own / "scripts" / "ci")
    shutil.copy(ROOT / "tools" / "kind-nodes.tsv", own / "tools")
    fake = '#!/bin/sh\necho "{name} $*" >>"{log}"\n[ "$FAIL" != "{name} $1" ] || exit 7\n'
    fake += '[ "{name} $1 $2" != "kind get clusters" ] || printf "%s\\n" $CLUSTERS\n'
    for where, name in ((own / ".tools" / "bin", "kind"), (own / ".tools" / "bin", "docker")):
        path = where / name
        path.write_text(fake.format(name=name, log=tmp_path / "log"))
        path.chmod(0o755)
    other = tmp_path / "other"
    other.mkdir()
    (other / "kind").write_text(f'#!/bin/sh\necho "other kind $*" >>"{tmp_path}/log"\nexit 99\n')
    (other / "kind").chmod(0o755)
    project = tmp_path / "project"
    project.mkdir()
    (tmp_path / "log").write_text("")

    def call(*args, fail="", clusters="", temp=""):
        env = {"PATH": f"{other}:{own}/.tools/bin:/usr/bin:/bin", "FAIL": fail}
        env["CLUSTERS"] = clusters
        if temp:
            env["RUNNER_TEMP"] = temp
        done = subprocess.run(
            ["bash", str(own / "scripts/ci/kind-cluster.sh"), *args],
            cwd=project,
            env=env,
            capture_output=True,
            text=True,
        )
        return done.returncode, (tmp_path / "log").read_text(), done.stdout + done.stderr

    call.project = project
    return call


def images() -> dict[str, str]:
    rows = (ROOT / "tools" / "kind-nodes.tsv").read_text().splitlines()
    return dict(row.split("\t") for row in rows if row and not row.startswith("#"))


def test_the_node_images_are_pinned_by_digest():
    found = images()
    assert sorted(found) == ["floor", "newest"]
    for image in found.values():
        assert image.startswith("kindest/node:v1.") and "@sha256:" in image
        assert len(image.rsplit(":", 1)[1]) == 64


@pytest.mark.parametrize("leg", ["floor", "newest"])
def test_the_cluster_is_created_from_the_leg_s_image_and_waited_for(cluster, leg):
    code, log, out = cluster("create", "fst", leg)
    assert code == 0, out
    kubeconfig = cluster.project / ".local/kind/kubeconfig"
    create = f"kind create cluster --name fst --kubeconfig {kubeconfig} --image {images()[leg]}"
    assert create + " --wait 300s" in log
    assert "docker exec fst-control-plane kubectl" in log
    assert "wait --for=condition=Ready nodes --all" in log


@pytest.mark.parametrize("fail", ["kind create", "docker exec"])
def test_a_cluster_that_does_not_start_fails(cluster, fail):
    code, _, out = cluster("create", "fst", "floor", fail=fail)
    assert code != 0, out


def test_a_kubeconfig_in_the_project_is_refused(cluster):
    path = cluster.project / ".local/kind/kubeconfig"
    path.parent.mkdir(parents=True)
    path.write_text("x\n")
    code, log, _ = cluster("create", "fst", "floor")
    assert code != 0 and log == ""


@pytest.mark.parametrize(
    "args", [("create", "fst", "oldest"), ("create", "-x", "floor"), ("create", "fst"), ("stop",)]
)
def test_the_cluster_script_refuses_what_it_does_not_know(cluster, args):
    code, log, _ = cluster(*args)
    assert code == 2 and log == ""


def marker(cluster) -> Path:
    return cluster.project / ".local/kind/cluster.created"


def test_delete_deletes_the_cluster_that_create_made(cluster):
    assert cluster("create", "fst", "floor")[0] == 0
    code, log, out = cluster("delete", "fst")
    assert code == 0, out
    assert "kind delete cluster --name fst --kubeconfig " in log
    assert not marker(cluster).exists()
    assert cluster("delete", "fst")[1].count("kind delete") == 1


@pytest.mark.parametrize("fail", ["kind create", "docker exec"])
def test_a_create_that_fails_half_way_is_still_cleaned_up(cluster, fail):
    assert cluster("create", "fst", "floor", fail=fail)[0] != 0
    code, log, out = cluster("delete", "fst")
    assert code == 0 and "kind delete cluster --name fst" in log, out


def test_a_name_that_exists_is_refused_and_never_deleted(cluster):
    code, log, out = cluster("create", "fst", "floor", clusters="lab fst")
    assert code == 1, out
    assert "kind create" not in log and not (cluster.project / ".local").exists()
    code, log, out = cluster("delete", "fst", clusters="lab fst")
    assert code == 0 and "kind delete" not in log, out


def test_a_name_that_only_contains_the_name_is_another_cluster(cluster):
    assert cluster("create", "fst", "floor", clusters="fst2 afst")[0] == 0


def test_a_list_of_clusters_that_cannot_be_read_fails(cluster):
    code, log, _ = cluster("create", "fst", "floor", fail="kind get")
    assert code != 0 and "kind create" not in log


def test_the_marker_of_another_name_deletes_nothing(cluster):
    assert cluster("create", "fst", "floor")[0] == 0
    assert "kind delete" not in cluster("delete", "other")[1]


@pytest.mark.parametrize("name", ["kubeconfig", "cluster.created"])
@pytest.mark.parametrize("target", ["outside", "nothing-there"])
def test_a_link_where_the_cluster_s_files_go_is_refused(cluster, tmp_path, name, target):
    (tmp_path / "outside").write_text("fst\n")
    path = cluster.project / ".local/kind" / name
    path.parent.mkdir(parents=True)
    path.symlink_to(tmp_path / target)
    code, log, _ = cluster("create", "fst", "floor")
    assert code == 1 and "kind create" not in log
    assert (tmp_path / "outside").read_text() == "fst\n"
    assert not (tmp_path / "nothing-there").exists()
    assert "kind delete" not in cluster("delete", "fst")[1]


def test_the_pinned_kind_is_used(cluster):
    assert cluster("create", "fst", "floor")[0] == 0
    assert "other kind" not in cluster("delete", "fst")[1]


def test_the_state_is_shown_even_when_parts_of_it_fail(cluster):
    code, log, out = cluster("state", "fst", fail="docker exec")
    assert code == 0, out
    for word in ("get nodes", "get pods,jobs -A", "get events -A"):
        assert word in log


def release_name(tmp_path, text: str):
    """The shared chart gate reads project.yaml with bash (scripts/lib/common.sh)."""
    (tmp_path / "project.yaml").write_text(text)
    script = str(ROOT / "scripts/ci/release-name.sh")
    env = {"PATH": "/usr/bin:/bin"}
    return subprocess.run(["bash", script], cwd=tmp_path, env=env, capture_output=True, text=True)


@pytest.mark.parametrize(
    "lists",
    [
        KIND.removeprefix("name: x\n"),
        "kind_suites:\n- node: floor\n  targets: [a]\n\n# c\nlive_suites: []\n",
        "kind_suites: [{node: floor, targets: [a]}]\n",
    ],
)
def test_the_suite_lists_do_not_break_the_shared_reader(tmp_path, lists):
    done = release_name(tmp_path, "name: before\n" + lists + "profile: lite\n")
    assert done.returncode == 0 and done.stdout == "before\n", done.stderr


@pytest.mark.parametrize(
    "text",
    [
        "name: a\n  - x\n",
        "name: a\n- x\n",
        "kind_suites:\n  - a\nother: 1\nname: a\n",
        "name: a\nkind_suites: x\n  - y\n",
        "name: a\nkind_suites:\nkind_suites:\n",
    ],
)
def test_the_shared_reader_still_refuses_what_it_does_not_know(tmp_path, text):
    assert release_name(tmp_path, text).returncode == 2


def test_the_state_of_a_failed_cluster_shows_the_port_forwards_logs(cluster, tmp_path):
    logs = tmp_path / "runner" / "kind-forward"
    logs.mkdir(parents=True)
    (logs / "backend-12.log").write_text("error: lost connection to pod\n")
    code, _, out = cluster("state", "fst", temp=str(logs.parent))
    assert code == 0
    assert "== backend-12.log\nerror: lost connection to pod\n" in out
    code, _, out = cluster("state", "fst")
    assert code == 0 and "==" not in out
