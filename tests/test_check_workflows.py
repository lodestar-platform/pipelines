"""scripts/check_workflows.py: one red and one green example for each rule."""

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_workflows.py"
SHA = "0123456789abcdef0123456789abcdef01234567"
PINNED = f"actions/checkout@{SHA} # v7.0.1"

GOOD = f"""\
name: Good
on:
  workflow_call:
    inputs:
      required:
        type: boolean
        default: true
permissions: {{}}
jobs:
  call:
    uses: ./.github/workflows/other.yml
  one:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    continue-on-error: ${{{{ !inputs.required }}}}
    steps:
      - uses: {PINNED}
      - uses: $/.github/actions/x
      - env:
          TITLE: ${{{{ github.event.pull_request.title }}}}
        run: echo "$TITLE ${{{{ github.event_name }}}} ${{{{ github.sha }}}}"
"""
OTHER = """\
name: Other
on:
  workflow_call:
permissions: {}
jobs:
  j:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {}
    steps:
      - run: echo
"""


def step(body: str, inputs: str = "") -> str:
    """A workflow that is good except for the given step lines."""
    lines = "".join(f"      {line}\n" for line in body.splitlines())
    return f"""\
name: T
on:
  workflow_call:
{inputs}permissions: {{}}
jobs:
  j:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {{}}
    steps:
{lines}"""


REQUIRED_INPUT = "    inputs:\n      required:\n        type: boolean\n        default: true\n"


def check(root: Path, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    for name, text in files.items():
        path = root / ".github" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


def one(root: Path, text: str) -> subprocess.CompletedProcess[str]:
    files = {"workflows/t.yml": text, "workflows/other.yml": OTHER}
    files["actions/x/action.yml"] = "name: x\nruns:\n  using: composite\n  steps: []\n"
    return check(root, files)


def refused(result: subprocess.CompletedProcess[str], rule: str) -> None:
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"rule {rule}:" in result.stdout
    assert ".github/" in result.stdout.split(":")[0]


def passed(result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 0, result.stdout + result.stderr


def test_good_workflow_passes(tmp_path):
    passed(one(tmp_path, GOOD))


def test_this_repository_passes():
    result = subprocess.run(
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, check=False
    )
    passed(result)


def test_message_names_file_and_line(tmp_path):
    result = one(tmp_path, step("- uses: actions/checkout@v7"))
    assert result.stdout.startswith(".github/workflows/t.yml:11: rule a:")


# rule a
@pytest.mark.parametrize(
    "uses",
    [
        "actions/checkout@v7",
        "actions/checkout@main # v7.0.1",
        "actions/checkout@0123456 # v7.0.1",
        f"actions/checkout@{SHA}",
        f"actions/checkout@{SHA} # v7",
        "docker://alpine:3.20",
        "docker://alpine@sha256:abc",
        "./.github/actions/x",
        "actions/checkout",
    ],
)
def test_a_step_uses_is_refused(tmp_path, uses):
    refused(one(tmp_path, step(f"- uses: {uses}")), "a")


@pytest.mark.parametrize(
    "uses",
    [
        PINNED,
        f"github/codeql-action/upload-sarif@{SHA} # v4.39.7",
        f'"actions/checkout@{SHA}" # v7.0.1',
        "$/.github/actions/x",
        "docker://alpine@sha256:" + "a" * 64,
    ],
)
def test_a_step_uses_is_accepted(tmp_path, uses):
    passed(one(tmp_path, step(f"- uses: {uses}")))


def test_a_composite_action_is_checked(tmp_path):
    action = "name: x\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@v7\n"
    refused(check(tmp_path, {"actions/x/action.yml": action}), "a")


def test_a_composite_action_with_a_pin_passes(tmp_path):
    action = f"name: x\nruns:\n  using: composite\n  steps:\n    - uses: {PINNED}\n"
    passed(check(tmp_path, {"actions/x/action.yml": action}))


# rule b
@pytest.mark.parametrize(
    "uses",
    [
        "./.github/workflows/missing.yml",
        f"other/repo/.github/workflows/x.yml@{SHA} # v1.0.0",
        "other/repo/.github/workflows/x.yml@v1.0.0",
        "$/.github/workflows/other.yml",
        "./.github/workflows/../workflows/other.yml",
    ],
)
def test_b_job_uses_is_refused(tmp_path, uses):
    text = f"name: T\non: push\npermissions: {{}}\njobs:\n  j:\n    uses: {uses}\n"
    refused(one(tmp_path, text), "b")


def test_b_job_uses_of_a_file_here_is_accepted(tmp_path):
    uses = "./.github/workflows/other.yml"
    text = f"name: T\non: push\npermissions: {{}}\njobs:\n  j:\n    uses: {uses}\n"
    passed(one(tmp_path, text))


# rule c
@pytest.mark.parametrize(
    "body",
    [
        f"- uses: lodestar-platform/pipelines/.github/actions/x@{SHA} # v1.0.0",
        f"- uses: {PINNED}\n  with:\n    repository: Lodestar-Platform/Pipelines",
        "- run: git clone https://github.com/LODESTAR-PLATFORM/pipelines",
    ],
)
def test_c_own_repository_is_refused(tmp_path, body):
    refused(one(tmp_path, step(body)), "c")


def test_c_a_job_uses_of_the_own_repository_is_refused(tmp_path):
    uses = f"lodestar-platform/pipelines/.github/workflows/other.yml@{SHA}"
    text = f"name: T\non: push\npermissions: {{}}\njobs:\n  j:\n    uses: {uses}\n"
    refused(one(tmp_path, text), "c")


def test_c_a_comment_may_name_it(tmp_path):
    passed(one(tmp_path, "# lodestar-platform/pipelines\n" + step("- run: echo")))


# rule d
@pytest.mark.parametrize(
    "value",
    [
        "true",
        "false",
        "${{ inputs.required }}",
        "${{ !inputs.other }}",
        "${{ !inputs.required || true }}",
        "${{ github.event_name == 'push' }}",
    ],
)
def test_d_continue_on_error_on_a_step_is_refused(tmp_path, value):
    body = f"- run: echo\n  continue-on-error: {value}"
    refused(one(tmp_path, step(body, REQUIRED_INPUT)), "d")


def test_d_continue_on_error_on_a_job_is_refused(tmp_path):
    text = step("- run: echo").replace("    steps:", "    continue-on-error: true\n    steps:")
    refused(one(tmp_path, text), "d")


def test_d_continue_on_error_by_the_required_input_passes(tmp_path):
    body = "- run: echo\n  continue-on-error: ${{ !inputs.required }}"
    passed(one(tmp_path, step(body, REQUIRED_INPUT)))


def test_d_continue_on_error_without_that_input_is_refused(tmp_path):
    body = "- run: echo\n  continue-on-error: ${{ !inputs.required }}"
    refused(one(tmp_path, step(body)), "d")


@pytest.mark.parametrize(
    "spec",
    [
        "type: string",
        "default: true",
        "type: boolean\n        default: false",
        "type: boolean\n        default: 'true'",
    ],
)
def test_d_a_wrong_required_input_is_refused(tmp_path, spec):
    inputs = f"    inputs:\n      required:\n        {spec}\n"
    refused(one(tmp_path, step("- run: echo", inputs)), "d")


def test_d_a_required_input_without_default_passes(tmp_path):
    inputs = "    inputs:\n      required:\n        type: boolean\n        required: true\n"
    passed(one(tmp_path, step("- run: echo", inputs)))


# rule e
@pytest.mark.parametrize(
    "old, new",
    [
        ("permissions: {}\njobs:", "jobs:"),
        ("permissions: {}\njobs:", "permissions:\n  contents: read\njobs:"),
        ("permissions: {}\njobs:", "permissions: read-all\njobs:"),
        ("    permissions: {}\n", ""),
        ("    permissions: {}\n", "    permissions: write-all\n"),
        ("    timeout-minutes: 5\n", ""),
    ],
)
def test_e_missing_limits_are_refused(tmp_path, old, new):
    text = step("- run: echo")
    assert old in text
    refused(one(tmp_path, text.replace(old, new, 1)), "e")


def test_e_a_calling_job_needs_no_limits(tmp_path):
    passed(one(tmp_path, GOOD))


# rule f
@pytest.mark.parametrize(
    "expression",
    [
        "github.event.pull_request.title",
        "github.head_ref",
        "inputs.name",
        "inputs['name']",
        "toJSON(github.event)",
        "toJSON(inputs)",
        "toJSON(github)",
        "github['head_ref']",
        "GitHub.Event.issue.body",
        "format('}}', inputs.name)",
    ],
)
def test_f_a_caller_value_in_run_is_refused(tmp_path, expression):
    body = f"- run: |\n    echo ok\n    echo ${{{{ {expression} }}}}"
    result = one(tmp_path, step(body))
    refused(result, "f")


def test_f_a_value_through_env_passes(tmp_path):
    body = '- env:\n    A: ${{ inputs.name }}\n  run: echo "$A inputs.name ${{ runner.os }}"'
    passed(one(tmp_path, step(body)))


# never a silent pass
def test_no_files_is_exit_2(tmp_path):
    assert check(tmp_path, {}).returncode == 2


@pytest.mark.parametrize(
    "text",
    [
        "jobs: [",
        "",
        "- a list\n",
        "name: x\n---\nname: y\n",
        "permissions: {}\njobs: {}\njobs: {}\n",
        "permissions: {}\n",
        "permissions: {}\njobs:\n  j: &a\n    <<: *a\n",
    ],
)
def test_an_unreadable_workflow_is_exit_2(tmp_path, text):
    result = one(tmp_path, text)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "t.yml" in result.stderr


def test_a_file_that_is_not_text_is_exit_2(tmp_path):
    path = tmp_path / ".github" / "workflows" / "t.yml"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"\xff\xfe\x00")
    assert check(tmp_path, {}).returncode == 2


def test_a_problem_and_an_unreadable_file_is_exit_2(tmp_path):
    result = check(
        tmp_path,
        {"workflows/a.yml": step("- uses: a/b@v1"), "workflows/b.yml": "jobs: ["},
    )
    assert result.returncode == 2
    assert "rule a:" in result.stdout


def test_a_yaml_extension_is_read_too(tmp_path):
    refused(check(tmp_path, {"workflows/t.yaml": step("- uses: a/b@v1")}), "a")


# rule d: an omitted input must not make a gate advisory
@pytest.mark.parametrize(
    "spec",
    [
        "type: boolean",
        "type: boolean\n        required: false",
        "type: boolean\n        required: 'true'",
    ],
)
def test_d_a_required_input_that_may_be_false_is_refused(tmp_path, spec):
    inputs = f"    inputs:\n      required:\n        {spec}\n"
    refused(one(tmp_path, step("- run: echo", inputs)), "d")


def test_d_a_required_input_with_a_true_default_passes(tmp_path):
    passed(one(tmp_path, step("- run: echo", REQUIRED_INPUT)))


def action(extra: str = "") -> str:
    return (
        f"name: x\nruns:\n  using: composite\n  steps:\n    - run: echo\n      shell: bash\n{extra}"
    )


@pytest.mark.parametrize("value", ["${{ !inputs.required }}", "true", "false"])
def test_d_continue_on_error_in_a_composite_action_is_refused(tmp_path, value):
    text = action(f"      continue-on-error: {value}\n")
    refused(check(tmp_path, {"actions/x/action.yml": text}), "d")


def test_d_a_composite_action_without_continue_on_error_passes(tmp_path):
    passed(check(tmp_path, {"actions/x/action.yml": action()}))


# rule f: more values that a caller or a pull request controls
@pytest.mark.parametrize(
    "expression",
    [
        "github.ref",
        "github.ref_name",
        "github.base_ref",
        "github.actor",
        "github.triggering_actor",
        "GitHub . Ref",
        "format('{0}', github.ref)",
        "github['event'].issue.title",
        "github.actor_id",
    ],
)
def test_f_a_ref_or_actor_in_run_is_refused(tmp_path, expression):
    refused(one(tmp_path, step(f"- run: echo ${{{{ {expression} }}}}")), "f")


@pytest.mark.parametrize(
    "expression",
    ["github.ref_type", "github.ref_protected", "github.sha"],
)
def test_f_a_fixed_value_in_run_passes(tmp_path, expression):
    passed(one(tmp_path, step(f"- run: echo ${{{{ {expression} }}}}")))


# rule d: under any other event the input is empty, and `!` makes the job advisory
ADVISORY = "- run: echo\n  continue-on-error: ${{ !inputs.required }}"
SPEC = "    inputs:\n      required:\n        type: boolean\n        default: true\n"


def with_on(on: str) -> str:
    """A workflow with `continue-on-error` and the given `on:` block."""
    text = step(ADVISORY, SPEC)
    start, end = text.index("on:"), text.index("permissions:")
    return text[:start] + on + text[end:]


@pytest.mark.parametrize(
    "on",
    [
        f"on:\n  push:\n  workflow_call:\n{SPEC}",
        f"on:\n  workflow_call:\n{SPEC}  workflow_dispatch:\n",
        f"on:\n  schedule:\n    - cron: '1 1 * * 1'\n  workflow_call:\n{SPEC}",
        "on: [push, workflow_call]\n",
        "on: workflow_call\n",
    ],
)
def test_d_continue_on_error_under_another_event_is_refused(tmp_path, on):
    refused(one(tmp_path, with_on(on)), "d")


def test_d_continue_on_error_under_call_and_dispatch_passes(tmp_path):
    on = f"on:\n  workflow_call:\n{SPEC}  workflow_dispatch:\n{SPEC}"
    passed(one(tmp_path, with_on(RUN_NAME + on)))


def test_d_another_event_without_continue_on_error_passes(tmp_path):
    text = step("- run: echo", SPEC).replace("on:\n", f"{RUN_NAME}on:\n  push:\n")
    passed(one(tmp_path, text))


# rule a: `$/` is an action of this repository, under .github/actions
@pytest.mark.parametrize(
    "uses",
    [
        "$/tools/y",
        "$/.github/actions/../../tools/y",
        "$/.github/actions/./x",
        "$/.github/actions/missing",
        "$/.github/actions/x/",
        "$/.github/actions",
        "$/.github/workflows/other.yml",
        "$/.github/actions/x@main",
    ],
)
def test_a_self_reference_that_is_not_an_action_here_is_refused(tmp_path, uses):
    (tmp_path / "tools" / "y").mkdir(parents=True)
    (tmp_path / "tools" / "y" / "action.yml").write_text("name: y\n")
    refused(one(tmp_path, step(f"- uses: {uses}")), "a")


def test_a_self_reference_through_a_link_is_refused(tmp_path):
    (tmp_path / "tools" / "y").mkdir(parents=True)
    (tmp_path / "tools" / "y" / "action.yml").write_text("name: y\n")
    (tmp_path / ".github" / "actions").mkdir(parents=True)
    (tmp_path / ".github" / "actions" / "y").symlink_to(tmp_path / "tools" / "y")
    refused(one(tmp_path, step("- uses: $/.github/actions/y")), "a")


@pytest.mark.parametrize("file", ["action.yml", "action.yaml"])
def test_a_nested_action_here_is_accepted(tmp_path, file):
    nested = tmp_path / ".github" / "actions" / "a" / "b" / file
    nested.parent.mkdir(parents=True)
    nested.write_text("name: b\nruns:\n  using: composite\n  steps: []\n")
    passed(one(tmp_path, step("- uses: $/.github/actions/a/b")))


# rule f: an allow-list
def run_of(script: str) -> str:
    body = "".join(f"    {line}\n" for line in script.splitlines())
    return step(f"- run: |\n{body}")


def test_f_a_value_copied_through_env_context_is_refused(tmp_path):
    body = "- env:\n    T: ${{ github.event.pull_request.title }}\n  run: echo ${{ env.T }}"
    result = one(tmp_path, step(body))
    refused(result, "f")
    assert "env.T" in result.stdout
    assert '"$NAME"' in result.stdout


@pytest.mark.parametrize(
    "expression",
    [
        "env.T",
        "vars.NAME",
        "secrets.TOKEN",
        "matrix.os",
        "needs.a.outputs.b",
        "steps.a.outputs.b",
        "job.workflow_sha",
        "strategy.job-index",
        "github",
        "github.token",
        "github.repository_owner",
        "github.sha.x",
        "github.*",
        "runner",
        "runner.os.x",
        "runner['os']",
        "github.sha || env.T",
        "format('{0}', vars.NAME)",
        "toJSON(github)",
        "'a' == 'a' && env.T",
        "format('it''s', env.T)",
        "fromJSON('{}').x",
        "github.sha; rm",
        "'open",
        "(github.sha",
        "github.sha)",
    ],
)
def test_f_everything_off_the_list_is_refused(tmp_path, expression):
    refused(one(tmp_path, run_of(f"echo ${{{{ {expression} }}}}")), "f")


@pytest.mark.parametrize("script", ["echo ${{ github.sha", "echo ${{", "echo ${{ '}}'"])
def test_f_an_unclosed_expression_is_refused(tmp_path, script):
    refused(one(tmp_path, run_of(script)), "f")


@pytest.mark.parametrize(
    "expression",
    [
        "github.sha",
        "github.run_id",
        "github.run_number",
        "github.run_attempt",
        "github.repository",
        "github.repository_id",
        "github.workspace",
        "github.action_path",
        "github.event_name",
        "github.server_url",
        "github.api_url",
        "GitHub . SHA",
        "runner.temp",
        "github.event_name == 'push' && github.sha || ''",
        "format('{0}/env.T inputs.x }} it''s', runner.os)",
        "!(github.ref_protected != true) && 1.5 > -2",
        "'vars.NAME'",
    ],
)
def test_f_the_allowed_values_pass(tmp_path, expression):
    passed(one(tmp_path, run_of(f"echo ${{{{ {expression} }}}} ${{{{ github.sha }}}}")))


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ("- uses: actions/cache@v6", "a"),
        ("- uses: lodestar-platform/pipelines/.github/actions/x@" + SHA + " # v1.0.0", "c"),
        ("- shell: bash\n  run: git clone https://github.com/lodestar-platform/pipelines", "c"),
    ],
)
def test_a_composite_action_is_checked_too(tmp_path, body, rule):
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    action = "name: x\nruns:\n  using: composite\n  steps:\n" + lines
    result = check(tmp_path, {"actions/x/action.yml": action})
    refused(result, rule)


# rule d: a workflow with more than one gate has one input `required-<gate id>` for each
def named(name: str, spec: str = "type: boolean\n        default: true") -> str:
    return f"    inputs:\n      {name}:\n        {spec}\n"


def advisory_by(name: str) -> str:
    return "- run: echo\n  continue-on-error: ${{ !inputs." + name + " }}"


@pytest.mark.parametrize("name", ["required-lint", "required-unit-tests", "required-pr-title"])
def test_d_continue_on_error_by_the_input_of_a_gate_passes(tmp_path, name):
    passed(one(tmp_path, step(advisory_by(name), named(name))))


def test_d_the_input_of_a_gate_must_be_declared(tmp_path):
    result = one(tmp_path, step(advisory_by("required-lint"), named("required-docs")))
    refused(result, "d")


@pytest.mark.parametrize("name", ["required-lnt", "required-", "required-LINT", "required-lint-x"])
def test_d_an_input_must_name_a_gate_of_the_policy(tmp_path, name):
    refused(one(tmp_path, step("- run: echo", named(name))), "d")


@pytest.mark.parametrize(
    "spec",
    [
        "type: string\n        default: true",
        "type: boolean",
        "type: boolean\n        default: false",
    ],
)
def test_d_a_wrong_input_of_a_gate_is_refused(tmp_path, spec):
    refused(one(tmp_path, step("- run: echo", named("required-lint", spec))), "d")


@pytest.mark.parametrize(
    "value",
    [
        "${{ inputs.required-lint }}",
        "${{ !inputs.required-lint || true }}",
        "${{ !inputs.required-lint && !inputs.required-docs }}",
    ],
)
def test_d_another_expression_with_the_input_of_a_gate_is_refused(tmp_path, value):
    body = f"- run: echo\n  continue-on-error: {value}"
    refused(one(tmp_path, step(body, named("required-lint"))), "d")


def test_d_the_input_of_a_gate_must_be_declared_for_every_event(tmp_path):
    text = step(advisory_by("required-lint"), named("required-lint"))
    text = text.replace("  workflow_call:\n", "  push:\n  workflow_call:\n")
    refused(one(tmp_path, text), "d")


# --project: a project's own workflows, where `./` is local and other repositories are called
PROJECT_WORKFLOW = f"""\
name: P
on: push
permissions: {{}}
jobs:
  shared:
    permissions:
      contents: read
    uses: lodestar-platform/pipelines/.github/workflows/reusable-ci.yml@{SHA} # v1.0.0
  own:
    uses: ./.github/workflows/other.yml
  one:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {{}}
    continue-on-error: true
    steps:
      - uses: ./tools/act
      - uses: {PINNED}
"""


def project(root: Path, text: str) -> subprocess.CompletedProcess[str]:
    (root / "tools/act").mkdir(parents=True, exist_ok=True)
    (root / "tools/act/action.yml").write_text("runs: {using: composite, steps: []}\n")
    for name, body in (("t.yml", text), ("other.yml", OTHER)):
        path = root / ".github/workflows" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    argv = [sys.executable, str(SCRIPT), "--root", str(root), "--project"]
    return subprocess.run(argv, capture_output=True, text=True, check=False)


def test_a_project_s_workflow_passes(tmp_path):
    passed(project(tmp_path, PROJECT_WORKFLOW))


@pytest.mark.parametrize(
    ("old", "new", "rule"),
    [
        (f"@{SHA} # v1.0.0", "@v1", "b"),
        ("./tools/act", "./tools/none", "a"),
        ("./tools/act", "./tools/../tools/act", "a"),
        (PINNED, "actions/checkout@v7", "a"),
        ("    permissions: {}\n    continue", "    continue", "e"),
        ("permissions: {}\njobs", "jobs", "e"),
        ("      - uses: ./tools/act", "      - run: echo ${{ github.head_ref }}", "f"),
    ],
)
def test_a_project_s_workflow_is_still_held_to_the_rules(tmp_path, old, new, rule):
    assert old in PROJECT_WORKFLOW
    refused(project(tmp_path, PROJECT_WORKFLOW.replace(old, new, 1)), rule)


def test_an_action_anywhere_is_checked_when_it_is_listed(tmp_path):
    action = tmp_path / "tools/act/action.yml"
    action.parent.mkdir(parents=True)
    action.write_text("runs:\n  using: composite\n  steps: [{uses: a/b@v1}]\n")
    listing = tmp_path / "list"
    listing.write_text("tools/act/action.yml\0")
    argv = [sys.executable, str(SCRIPT), "--root", str(tmp_path), "--project"]
    argv += ["--files", str(listing)]
    done = subprocess.run(argv, capture_output=True, text=True)
    assert done.returncode == 1 and "tools/act/action.yml:3: rule a:" in done.stdout, done.stdout


@pytest.mark.parametrize("project", [True, False])
def test_the_image_of_a_docker_action_needs_a_digest_in_every_mode(tmp_path, project):
    path = tmp_path / ".github/actions/a/action.yml"
    path.parent.mkdir(parents=True)
    path.write_text("name: a\nruns:\n  using: docker\n  image: docker://alpine:3\n")
    argv = [sys.executable, str(SCRIPT), "--root", str(tmp_path)]
    done = subprocess.run(argv + ["--project"] * project, capture_output=True, text=True)
    assert done.returncode == 1 and "rule a" in done.stdout, done.stdout + done.stderr


RUN_NAME = (
    "run-name: \"${{ github.event_name == 'pull_request' && format('PR #{0}: {1}', "
    "github.event.pull_request.number, github.event.pull_request.title) || "
    "github.event_name == 'schedule' && format('scheduled: {0}', github.workflow) || "
    "github.event_name == 'workflow_dispatch' && format('by hand: {0}, {1}', github.workflow, "
    "github.actor) || github.ref_type == 'tag' && "
    "format('release {0}', github.ref_name) || '' }}\"\n"
)


def triggered(on: str, run_name: str = "") -> str:
    return f"""\
name: T
{run_name}on: {on}
permissions: {{}}
jobs:
  j:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {{}}
    steps:
      - run: echo
"""


@pytest.mark.parametrize(
    "on", ["[push, pull_request]", "{schedule: [{cron: x}], workflow_dispatch: null}"]
)
def test_more_than_one_trigger_needs_the_run_name(tmp_path, on):
    done = check(tmp_path, {"workflows/t.yml": triggered(on)})
    assert done.returncode == 1 and "t.yml:1: rule g:" in done.stdout, done.stdout
    assert check(tmp_path, {"workflows/t.yml": triggered(on, RUN_NAME)}).returncode == 0


def test_another_run_name_is_not_that_line(tmp_path):
    other = RUN_NAME.replace("by hand", "manual")
    done = check(tmp_path, {"workflows/t.yml": triggered("[push, pull_request]", other)})
    assert done.returncode == 1 and "rule g" in done.stdout, done.stdout


@pytest.mark.parametrize("on", ["push", "[pull_request]", "{workflow_call: null}"])
def test_one_trigger_needs_no_run_name(tmp_path, on):
    assert check(tmp_path, {"workflows/t.yml": triggered(on)}).returncode == 0


@pytest.mark.parametrize("flag", ["--project", "--pins"])
def test_in_another_repository_the_run_name_is_only_reported(tmp_path, flag):
    check(tmp_path, {"workflows/t.yml": triggered("[push, pull_request]")})
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(tmp_path), flag],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stdout
    assert "rule g (report only)" in done.stdout and "1 files, no problem" in done.stdout


def test_the_docs_print_the_line():
    assert RUN_NAME in (ROOT / "docs/labels-and-run-names.md").read_text(encoding="utf-8")


def test_the_run_name_reads_as_one_expression():
    """A plain YAML scalar would be cut at ` #`."""
    value = yaml.safe_load(RUN_NAME)["run-name"]
    assert value.startswith("${{") and value.endswith("}}") and "PR #{0}" in value
