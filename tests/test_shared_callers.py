"""Our own checks take a project that calls the shared CI: the callers that docs/ prints,
and the one remote reference by tag, with all that stays refused."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "infra/security"))

import ci_hardening_lint as lint  # noqa: E402

WORKFLOWS = ROOT / ".github/workflows"
ZIZMOR = ROOT / ".tools/bin/zizmor"
OURS = "lodestar-platform/pipelines/.github/workflows/"
BUILD = OURS + "reusable-build-sign-attest.yml"
CHART = OURS + "reusable-chart-release.yml"
SHA = "0123456789abcdef0123456789abcdef01234567"
TAG = "v1.2.3"
# In this order: of two callers of the same workflows the later one counts.
PAGES = (
    "use-shared-ci",
    "chart-gate",
    "release-images",
    "release-chart",
    "override-report",
    "baseline",
    "labels-and-run-names",
)


def documented() -> dict[str, str]:
    """Each caller that the pages of docs/ print, by the shared workflows it calls."""
    text = "".join((ROOT / "docs" / f"{n}.md").read_text(encoding="utf-8") for n in PAGES)
    found = {}
    for block in re.findall(r"^```yaml\n(.*?)^```$", text, re.MULTILINE | re.DOTALL):
        if names := re.findall(rf"uses: {re.escape(OURS)}reusable-(\S+)\.yml@vX\.Y\.Z", block):
            found["+".join(names)] = block
    return found


CALLERS = documented()


def test_the_docs_print_the_callers():
    assert sorted(CALLERS) == [
        "baseline",
        "build-sign-attest",
        "build-sign-attest+chart-release",
        "chart-release",
        "ci",
        "labels",
        "override-report",
    ]


def gates(tmp_path: Path, name: str, text: str) -> tuple[list[str], str]:
    """The project's checks of a workflow, as the workflow-hardening gate runs them."""
    project = tmp_path / "project"
    (project / ".github/workflows").mkdir(parents=True)
    (project / ".github/workflows" / name).write_text(text, encoding="utf-8")
    git = ["git", "-C", str(project), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "x", "--no-gpg-sign"], check=True)
    out = tmp_path / "out"
    env = {**os.environ, "EVENT_NAME": "push", "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("GITHUB_STEP_SUMMARY", None)
    scripts = ROOT / "scripts"
    commands = [
        [sys.executable, scripts / "scan_guard.py", "workflows", out],
        [sys.executable, scripts / "check_workflows.py", "--root", ".", "--project"],
        [sys.executable, scripts / "scan_guard.py", "hardening", out / "files"],
        [sys.executable, scripts / "config_guard.py", "hadolint"],
        [sys.executable, scripts / "config_guard.py", "shellcheck"],
        [ZIZMOR, "--offline", "--no-progress", "--color", "never", "--strict-collection"]
        + ["--config", out / "zizmor.yml", "--", f".github/workflows/{name}"],
    ]
    red, said = [], ""
    for command in commands:
        done = subprocess.run(command, cwd=project, env=env, capture_output=True, text=True)
        said += done.stdout + done.stderr
        if done.returncode:
            red.append(" ".join(Path(str(part)).name for part in command[:3]))
    return red, said


@pytest.mark.parametrize("ref", [TAG, f"{SHA} # {TAG}"], ids=["tag", "commit"])
@pytest.mark.parametrize("caller", sorted(CALLERS))
def test_the_documented_caller_has_no_finding(tmp_path, caller, ref):
    name = "release.yml" if "release" in caller or "attest" in caller else "ci.yml"
    text = CALLERS[caller].replace("@vX.Y.Z", f"@{ref}")
    red, said = gates(tmp_path, name, text)
    assert red == [], said


def project(tmp_path: Path, files: dict[str, str]) -> list:
    for name, text in files.items():
        path = tmp_path / ".github/workflows" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    docs, errors = lint.gather(tmp_path)
    assert not errors
    return [f for f in lint.lint(docs) if f.check != "osv-coverage"]


def checks(tmp_path: Path, files: dict[str, str]) -> set[str]:
    return {f.check for f in project(tmp_path, files)}


GRANTS = """\
      actions: read # x
      contents: read
      packages: write # x
      id-token: write # x
      attestations: write # x
"""


def release(ref: str, *, grants: str = GRANTS, more: str = "", on: str = "push") -> str:
    return f"""\
on: {on}
permissions: {{}}
jobs:
  images:
    permissions:
{grants}    uses: {ref}
{more}"""


def rule_b(tmp_path: Path, text: str) -> int:
    path = tmp_path / ".github/workflows/w.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    command = [sys.executable, str(ROOT / "scripts/check_workflows.py")]
    command += ["--root", str(tmp_path), "--project"]
    return subprocess.run(command, capture_output=True).returncode


REFUSED = {
    "other-owner": BUILD.replace("lodestar-platform", "someone") + f"@{TAG}",
    "other-repository": BUILD.replace("/pipelines/", "/pipelines2/") + f"@{TAG}",
    "owner-capitals": BUILD.replace("lodestar", "Lodestar") + f"@{TAG}",
    "name-capitals": BUILD.replace("reusable-build", "Reusable-build") + f"@{TAG}",
    "not-offered": OURS + f"reusable-backend.yml@{TAG}",
    "unknown-file": OURS + f"release.yml@{TAG}",
    "branch": BUILD + "@main",
    "major": BUILD + "@v1",
    "minor": BUILD + "@v1.2",
    "pre-release": BUILD + "@v1.2.3-rc.1",
    "leading-zero": BUILD + "@v01.2.3",
    "short-commit": BUILD + "@0123456",
    "expression": BUILD + "@${{ vars.REF }}",
}


@pytest.mark.parametrize("ref", REFUSED.values(), ids=REFUSED.keys())
def test_no_other_reference_is_taken(tmp_path, ref):
    text = release(ref)
    assert {"pinned-uses", "image-push-isolation"} <= checks(tmp_path, {"release.yml": text})
    assert rule_b(tmp_path, text) == 1
    assert not lint.shared_tag_call(ref)


@pytest.mark.parametrize("path", [BUILD, CHART, OURS + "reusable-ci.yml"])
def test_the_shared_workflow_by_tag_is_refused_as_a_step_s_action(tmp_path, path):
    text = f"""\
on: push
permissions: {{}}
jobs:
  j:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {{}}
    steps:
      - uses: {path}@{TAG}
"""
    assert checks(tmp_path, {"ci.yml": text}) == {"pinned-uses"}
    assert rule_b(tmp_path, text) == 1


@pytest.mark.parametrize("target", [BUILD, CHART])
@pytest.mark.parametrize("ref", [TAG, f"{SHA} # {TAG}"], ids=["tag", "commit"])
def test_a_release_call_is_clean(tmp_path, target, ref):
    assert checks(tmp_path, {"release.yml": release(f"{target}@{ref}")}) == set()


@pytest.mark.parametrize(
    "change",
    [
        {"grants": GRANTS + "      security-events: write # x\n"},
        {"grants": GRANTS.replace("contents: read", "contents: write # x")},
        {"grants": GRANTS + "      pages: write # x\n"},
        {"grants": GRANTS.replace("      attestations: write # x\n", "")},
        {"grants": "      {} # x\n"},
        {"more": "    secrets: inherit\n"},
        {"more": "    secrets: {}\n"},
        {"more": "    secrets:\n      T: ${{ secrets.GITHUB_TOKEN }}\n"},
        {"more": "    with:\n      a: ${{ secrets.GITHUB_TOKEN }}\n"},
        {"on": "pull_request"},
        {"on": "[push, pull_request]"},
        {"on": "pull_request_target"},
        {"on": "[push, workflow_dispatch]"},
    ],
)
def test_a_release_call_holds_the_documented_grants_and_nothing_else(tmp_path, change):
    text = release(f"{BUILD}@{TAG}", **change)
    assert "image-push-isolation" in checks(tmp_path, {"release.yml": text})


def test_grants_of_the_workflow_level_are_not_the_job_s(tmp_path):
    top = "".join(line[4:] + "\n" for line in GRANTS.splitlines())
    text = f"on: push\npermissions:\n{top}jobs:\n  images:\n    uses: {BUILD}@{TAG}\n"
    assert "image-push-isolation" in checks(tmp_path, {"release.yml": text})


@pytest.mark.parametrize("name", ["reusable-build.yml", "reusable-chart-release.yml"])
def test_a_local_signing_file_name_does_not_widen_a_release_call(tmp_path, name):
    grants = GRANTS + "      security-events: write # x\n"
    text = release(f"{BUILD}@{TAG}", grants=grants)
    assert "image-push-isolation" in checks(tmp_path, {name: text})


@pytest.mark.parametrize("comment", ["", " # v1", " # main"])
def test_a_commit_without_its_version_comment_is_no_release_call(tmp_path, comment):
    found = checks(tmp_path, {"release.yml": release(f"{BUILD}@{SHA}{comment}")})
    assert "image-push-isolation" in found


@pytest.mark.parametrize("name", ["reusable-ci.yml", "reusable-override-report.yml"])
def test_only_a_release_may_sign(tmp_path, name):
    found = checks(tmp_path, {"release.yml": release(f"{OURS}{name}@{TAG}")})
    assert found == {"image-push-isolation", "no-release-cache"}


BUILD_STEPS = """\
on: workflow_call
permissions: {}
jobs:
  sign-attest:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {}
    steps:
      - run: docker push "$IMAGE"
"""


@pytest.mark.parametrize(
    "more", ["", "  own:\n    uses: ./.github/workflows/reusable-build.yml\n"], ids=["", "called"]
)
def test_a_project_that_pushes_itself_still_shows_the_provenance(tmp_path, more):
    files = {"release.yml": release(f"{BUILD}@{TAG}", more=more), "reusable-build.yml": BUILD_STEPS}
    assert "provenance" in checks(tmp_path, files)


def test_the_rest_of_the_release_path_is_still_judged_for_caches(tmp_path):
    more = f"""\
  own:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {{}}
    steps:
      - uses: actions/cache@{SHA} # v1.0.0
"""
    text = release(f"{BUILD}@{TAG}", more=more)
    found = project(tmp_path, {"release.yml": text})
    assert [(f.check, f.message.split()[0]) for f in found] == [
        ("no-release-cache", "actions/cache")
    ]


def test_the_messages_name_what_is_accepted(tmp_path):
    found = project(tmp_path, {"release.yml": release(BUILD + "@v1")})
    assert {f.check for f in found} == {"pinned-uses", "image-push-isolation", "no-release-cache"}
    for one in found:
        assert (
            "reusable-build-sign-attest.yml,reusable-chart-release.yml"
            in one.message.replace("reusable-ci.yml,", "")
            and "vX.Y.Z" in one.message
        ), one


def test_the_offered_workflows_are_those_that_no_shared_workflow_calls():
    files = {p.name for p in WORKFLOWS.glob("reusable-*.yml")}
    ci = (WORKFLOWS / "reusable-ci.yml").read_text(encoding="utf-8")
    called = set(re.findall(r"uses: \./\.github/workflows/(\S+)", ci))
    assert set(lint.SHARED_WORKFLOWS) == files - called
    assert set(lint.SHARED_RELEASES) < set(lint.SHARED_WORKFLOWS)
    for name in lint.SHARED_WORKFLOWS:
        data = yaml.load((WORKFLOWS / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        assert "workflow_call" in data["on"], name


def test_the_nested_check_holds_the_same_list():
    text = (ROOT / "scripts/ci/nested-actions-check.sh").read_text(encoding="utf-8")
    names = re.search(r"^SHARED_WORKFLOWS='([^']+)'$", text, re.MULTILINE)[1].split("|")
    assert [f"{n}.yml" for n in names] == list(lint.SHARED_WORKFLOWS)
    assert f"SHARED_REPOSITORY='{lint.SHARED_REPOSITORY}'" in text


@pytest.mark.parametrize("name", lint.SHARED_RELEASES)
def test_a_shared_release_uses_no_cache(name):
    """Why the lint may take a call of it on the release path."""
    files, seen = [WORKFLOWS / name], 0
    for path in files:
        data = lint.gather(ROOT, [path])[0][0]
        for step in data.steps():
            ref = str(step.get("uses", ""))
            seen += 1
            assert not lint._scan_texts(step), (path, step.line)
            if ref.startswith("$/"):
                action = ROOT / ref[2:] / "action.yml"
                files += [] if action in files else [action]
            elif ref and not ref.startswith("actions/attest@"):  # attests, has no cache input
                assert lint._action_problem(ref, step.get("with")) is None, (path, ref)
    assert seen > 10 and len(files) > 3


def zizmor_of(tmp_path, ref: str, config: str | None) -> str:
    flows = tmp_path / "p/.github"
    (flows / "workflows").mkdir(parents=True)
    (flows / "workflows/release.yml").write_text(release(ref), encoding="utf-8")
    if config is not None:
        (flows / "zizmor.yml").write_text(config, encoding="utf-8")
    git = ["git", "-C", str(tmp_path / "p"), "-c", "user.name=t", "-c", "user.email=t@x.invalid"]
    subprocess.run(["git", "init", "-q", str(tmp_path / "p")], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "x", "--no-gpg-sign"], check=True)
    command = [sys.executable, str(ROOT / "scripts/scan_guard.py"), "workflows", tmp_path / "out"]
    env = {**os.environ, "EVENT_NAME": "push", "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("GITHUB_STEP_SUMMARY", None)
    subprocess.run(command, cwd=tmp_path / "p", env=env, check=True, capture_output=True)
    return (tmp_path / "out/zizmor.yml").read_text()


def policies(text: str) -> dict:
    return yaml.safe_load(text)["rules"]["unpinned-uses"]["config"]["policies"]


def test_zizmor_is_told_of_the_tagged_path_alone(tmp_path):
    assert policies(zizmor_of(tmp_path, f"{BUILD}@{TAG}", None)) == {BUILD: "ref-pin"}


def test_a_policy_of_the_project_for_that_path_stays(tmp_path):
    config = f"rules:\n  unpinned-uses:\n    config:\n      policies:\n        {BUILD}: hash-pin\n"
    assert policies(zizmor_of(tmp_path, f"{BUILD}@{TAG}", config)) == {BUILD: "hash-pin"}


@pytest.mark.parametrize(
    "ref", [f"{BUILD}@v1", f"{BUILD}@{SHA}", OURS + f"reusable-kind.yml@{TAG}"]
)
def test_without_an_accepted_tag_zizmor_s_configuration_is_as_before(tmp_path, ref):
    assert zizmor_of(tmp_path, ref, None) == "rules: {}\n"


# Each signing file name with the job id that may attest there.
SIGNING_NAMES = {"reusable-build.yml": "sign-attest", "reusable-chart-release.yml": "chart"}
OTHER = f"someone/x/.github/workflows/sign.yml@{SHA} # v1.0.0"
MORE_GRANT = GRANTS.replace("contents: read", "contents: write # x")
NEXT_LINE = f"\n      {BUILD}@{SHA}"


@pytest.mark.parametrize("name", SIGNING_NAMES.keys())
@pytest.mark.parametrize(
    "change",
    [
        {"ref": f"{BUILD}@{SHA} # {TAG}", "grants": MORE_GRANT},
        {"ref": f"{BUILD}@{SHA}", "grants": MORE_GRANT},
        {"ref": NEXT_LINE, "grants": MORE_GRANT},
        {"ref": f"{BUILD}@{SHA} # {TAG}", "on": "pull_request"},
        {"ref": f"{BUILD}@{SHA}", "on": "pull_request"},
        {"ref": OTHER},
        {"ref": OTHER, "on": "pull_request"},
    ],
    ids=["extra", "extra-bare", "extra-next-line", "pr", "pr-bare", "other", "other-pr"],
)
def test_a_signing_file_name_exempts_no_caller(tmp_path, name, change):
    text = release(**change).replace("  images:", f"  {SIGNING_NAMES[name]}:")
    assert "image-push-isolation" in checks(tmp_path, {name: text})


FORMS = {
    "plain": ("{ref} # v1.2.3", True),
    "comment-goes-on": ("{ref} # v1.2.3 (candidate)", True),
    "double-quoted": ('"{ref}" # v1.2.3', True),
    "single-quoted": ("'{ref}' # v1.2.3", True),
    "next-line": ("\n      {ref} # v1.2.3", True),
    "key-comment": ("# v1.2.3\n      {ref}", False),
    "line-after": ("{ref}\n    # v1.2.3", False),
    "next-line-bare": ("\n      {ref}\n    # v1.2.3", False),
    "folded": (">-\n      {ref}\n    # v1.2.3", False),
    "folded-key-comment": (">- # v1.2.3\n      {ref}", False),
    "no-comment": ("{ref}", False),
    "short-comment": ("{ref} # v1", False),
    "zero-comment": ("{ref} # v01.2.3", False),
    "glued-comment": ('"{ref}"# v1.2.3', False),
}


@pytest.mark.parametrize(("form", "accepted"), FORMS.values(), ids=FORMS.keys())
def test_the_three_checks_read_a_commit_and_its_comment_alike(tmp_path, form, accepted):
    text = release(form.format(ref=f"{BUILD}@{SHA}"))
    found = checks(tmp_path, {"release.yml": text})
    assert ("pinned-uses" not in found) == accepted
    assert ("image-push-isolation" not in found) == accepted
    assert (rule_b(tmp_path / "b", text) == 0) == accepted


@pytest.mark.parametrize(
    "form", ["\n      {ref}", '"{ref}"', ">-\n      {ref}"], ids=["next-line", "quoted", "folded"]
)
def test_a_tag_is_read_from_the_value_wherever_it_stands(tmp_path, form):
    text = release(form.format(ref=f"{BUILD}@{TAG}"))
    assert checks(tmp_path, {"release.yml": text}) == set()
    assert rule_b(tmp_path / "b", text) == 0


@pytest.mark.parametrize("ref", [f"|\n      {BUILD}@{TAG}", f'"{BUILD}@{TAG}\\n"'])
def test_a_trailing_newline_is_no_tag(tmp_path, ref):
    text = release(ref)
    assert "pinned-uses" in checks(tmp_path, {"release.yml": text})
    assert rule_b(tmp_path / "b", text) == 1


@pytest.mark.parametrize(
    "event", ["schedule", "workflow_run", "workflow_dispatch", "repository_dispatch"]
)
def test_a_release_call_runs_on_no_other_event(tmp_path, event):
    text = release(f"{BUILD}@{TAG}", on=f"[push, {event}]")
    found = project(tmp_path, {"release.yml": text})
    assert [f.message for f in found] == [
        f"job images calls reusable-build-sign-attest.yml from a {event} workflow; push only"
    ]


def job(steps: str = "      - run: make\n", *, perms: str = "{}", more: str = "") -> str:
    return f"""\
on: push
permissions: {{}}
jobs:
  j:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
{more}    permissions: {perms} # x
    steps:
{steps}"""


def beside(tmp_path: Path, name: str, text: str) -> set[str]:
    return checks(tmp_path, {"release.yml": release(f"{BUILD}@{TAG}"), name: text})


@pytest.mark.parametrize("name", ["reusable-build.yml", "ci.yml", "reusable-chart-release.yml"])
@pytest.mark.parametrize(
    "perms",
    ["{packages: write}", "{id-token: write}", "{attestations: write}", "write-all"],
)
def test_a_job_with_signing_rights_beside_a_release_call_shows_provenance(tmp_path, name, perms):
    text = job("      - run: ./publish.sh\n", perms=perms)
    assert "provenance" in beside(tmp_path, name, text)


PUSHES = [
    'docker push "$IMAGE"',
    "docker buildx build --output type=registry .",
    "docker buildx build --output=type=registry .",
    "docker buildx build -o type=registry .",
    "docker buildx build --output type=image,name=x,push=true .",
]


@pytest.mark.parametrize("name", ["reusable-build.yml", "ci.yml", "reusable-chart-release.yml"])
@pytest.mark.parametrize("command", PUSHES)
def test_a_push_beside_a_release_call_shows_provenance(tmp_path, name, command):
    assert "provenance" in beside(tmp_path, name, job(f"      - run: {command}\n"))


def login(job_id: str = "j", environment: str = "prod", *, extra: str = "") -> str:
    text = job(perms=f"{{id-token: write{extra}}}", more=f"    environment: {environment}\n")
    return text.replace("  j:", f"  {job_id}:")


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("deploy.yml", login()),
        ("scorecard.yml", job(perms="{id-token: write}").replace("  j:", "  analysis:")),
        ("docs-site.yml", login("deploy", "github-pages", extra=", pages: write")),
    ],
    ids=["cloud-login", "scorecard", "pages"],
)
def test_the_documented_uses_of_id_token_stay(tmp_path, name, text):
    assert beside(tmp_path, name, text) == set()


def test_an_environment_excuses_id_token_alone(tmp_path):
    assert "provenance" in beside(tmp_path, "deploy.yml", login(extra=", packages: write"))


SIGNS = """\
      - run: cosign sign "$CHART"
      - run: cosign verify "$CHART"
"""
CHART_PERMS = "{packages: write, id-token: write}"


@pytest.mark.parametrize(
    ("steps", "perms", "shown"),
    [
        ('      - run: helm push c.tgz oci://r\n      - run: docker push "$I"\n', "{}", False),
        ('      - run: oras push "$CHART"\n', CHART_PERMS, False),
        (
            '      - run: oras push "$CHART"\n      - run: cosign sign "$CHART"\n',
            CHART_PERMS,
            False,
        ),
        ('      - run: cosign verify "$C"\n      - run: cosign sign "$C"\n', CHART_PERMS, False),
        ('      - run: oras push "$CHART"\n' + SIGNS, CHART_PERMS, True),
    ],
    ids=["push", "rights", "unverified", "verified-first", "signed-and-verified"],
)
def test_an_own_chart_release_beside_the_call_signs_and_verifies(tmp_path, steps, perms, shown):
    text = job(steps, perms=perms).replace("  j:", "  chart:")
    found = beside(tmp_path, "reusable-chart-release.yml", text)
    assert ("provenance" not in found) == shown, found


def test_without_a_release_call_nothing_of_this_is_asked(tmp_path):
    files = {"reusable-chart-release.yml": job(perms=CHART_PERMS).replace("  j:", "  chart:")}
    assert "provenance" not in checks(tmp_path, files)


def nested_project(tmp_path: Path, caller: str) -> subprocess.CompletedProcess[str]:
    """The nested-actions check of a caller, with this repository's files as what GitHub serves."""
    flows = tmp_path / "project/.github/workflows"
    flows.mkdir(parents=True)
    (flows / "release.yml").write_text(caller, encoding="utf-8")
    served = tmp_path / "served/lodestar-platform/pipelines/.github"
    shutil.copytree(ROOT / ".github/workflows", served / "workflows")
    shutil.copytree(ROOT / ".github/actions", served / "actions")
    allowed = set()
    for path in [*served.rglob("*.yml"), flows / "release.yml"]:
        for ref in re.findall(r"uses: (\S+)", path.read_text(encoding="utf-8")):
            if ref.startswith("$/"):
                allowed.add(f"lodestar-platform/pipelines/{ref[2:]}")
            elif "@" in ref and not ref.startswith("lodestar-platform/"):
                target = ref.partition("@")[0]
                allowed.add(target)
                stub = tmp_path / "served" / target / "action.yml"
                stub.parent.mkdir(parents=True, exist_ok=True)
                stub.write_text("runs: {using: node24, main: i.js}\n", encoding="utf-8")
    allowed |= {BUILD, CHART}
    (tmp_path / "allowed").write_text("".join(f"{a}@*\n" for a in sorted(allowed)))
    env = {
        **os.environ,
        "PROJECT_ROOT": str(tmp_path / "project"),
        "ALLOWED_ACTIONS_FILE": str(tmp_path / "allowed"),
        "NESTED_ACTIONS_FIXTURES": str(tmp_path / "served"),
    }
    script = ROOT / "scripts/ci/nested-actions-check.sh"
    return subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)


@pytest.mark.parametrize("ref", [TAG, f"{SHA} # {TAG}"], ids=["tag", "commit"])
def test_the_documented_release_passes_the_nested_actions_check(tmp_path, ref):
    caller = CALLERS["build-sign-attest+chart-release"].replace("@vX.Y.Z", f"@{ref}")
    done = nested_project(tmp_path, caller)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "all 2 pinned actions" in done.stdout


# Block scalars: in a plain `run:` YAML itself drops what follows a `#`.
COMMENTED = {
    "block": """      - run: |
          # cosign sign "$C"
      - run: |
          # cosign verify "$C"
""",
    "trailing": """      - run: |
          true # cosign sign x
      - run: |
          true;# cosign verify x
""",
    "verify": """      - run: cosign sign "$C"
      - run: |
          true # then cosign verify "$C"
""",
    "sign": """      - run: |
          true # cosign sign "$C"
      - run: cosign verify "$C"
""",
}
CHART_JOB = "reusable-chart-release.yml"


@pytest.mark.parametrize("steps", COMMENTED.values(), ids=COMMENTED.keys())
def test_a_shell_comment_signs_and_verifies_nothing(tmp_path, steps):
    text = job('      - run: oras push "$C"\n' + steps, perms=CHART_PERMS)
    assert "provenance" in beside(tmp_path, CHART_JOB, text)


@pytest.mark.parametrize("sign", ['cosign sign "${C#oci://}"', "# first\n          cosign sign x"])
def test_a_command_beside_a_comment_still_counts(tmp_path, sign):
    steps = f'      - run: |\n          {sign}\n      - run: cosign verify "$C" # done\n'
    text = job(steps, perms=CHART_PERMS)
    assert "provenance" not in beside(tmp_path, CHART_JOB, text)


def test_a_comment_does_not_join_two_lines():
    step = {"run": "echo cosign # x\nsign"}
    assert not lint._proves(step, lint._COSIGN_SIGN)


def test_every_proof_is_read_without_the_comments():
    text = Path(lint.__file__).read_text(encoding="utf-8")
    assert "_COSIGN_SIGN.search" not in text and "_COSIGN_VERIFY.search" not in text
