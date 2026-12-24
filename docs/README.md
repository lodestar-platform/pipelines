# Documentation

## What the repository holds

Reusable GitHub Actions workflows for the platform's repositories. So far it holds the foundations and the
gates ([gates.md](gates.md): profiles, overrides, the planner and the final check;
[gates-today.md](gates-today.md): the template's checks today beside `production`).

| Path | What it is |
|---|---|
| `.github/workflows/` | CI, PR title, Scorecard and release-please of this repository |
| `scripts/check_workflows.py` | the rules below |
| `scripts/ci-ok.sh` | this repository's final check: every job must have succeeded |
| `policy/` | the gates, the three profiles and the schema of the override file |
| `scripts/gate_planner.py`, `scripts/final_check.py` | the plan of a run, and the check that it was kept |
| `scripts/tools.sh`, `mise.toml`, `tools/` | the pinned tools and Python packages |
| `tests/` | bats and pytest |

## Rules for workflows and actions

`scripts/check_workflows.py` reads every workflow and composite action and fails on:

- **a.** A step that uses an action by a tag, a branch or a short commit. Use the full commit with a `# vX.Y.Z`
  comment. An action of this repository is `$/.github/actions/<name>`, and that folder holds its `action.yml`; no
  other `$/` path is accepted. A `docker://` image needs its sha256 digest. `./` is refused: in a called workflow it
  is the caller's file.
- **b.** A job that calls a workflow other than `./.github/workflows/<file>`, or a file that is not there.
- **c.** A `uses:`, `repository:` or shell text that names this repository.
- **d.** `continue-on-error` other than `${{ !inputs.required }}`. A workflow that has it may run only on
  `workflow_call` and `workflow_dispatch`, and each of them declares the input `required`: a boolean that states
  `default: true` or `required: true`; a default, when present, is true. Under any other event the input is empty and
  the job would be advisory. A composite action may not set `continue-on-error` at all.
- **e.** A workflow without `permissions: {}` at the top, or a job without its own `permissions` and
  `timeout-minutes`. A job that calls a workflow needs neither.
- **f.** An expression in `run:` that names anything off this list: `github.sha`, `run_id`, `run_number`,
  `run_attempt`, `repository`, `repository_id`, `workspace`, `action_path`, `event_name`, `server_url`, `api_url`,
  `ref_type`, `ref_protected` (all `github.`) and `runner.<name>`. Operators, strings and functions around these are
  fine. For any other value, set it in `env:` and write `"$NAME"` in the script. An expression that cannot be read is
  refused too.

It exits 1 on a problem, and 2 when it finds nothing to read or cannot read a file.

## Run the checks

```bash
make tools   # once: installs the pinned tools into ./.tools
make check   # everything CI runs
```

One area only: `make workflows-check`, `make scripts-check`, `make python-check` or `make secrets-check`.
