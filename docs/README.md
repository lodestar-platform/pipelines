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
| `scripts/ci/` | the gate scripts that run in a project's folder (below) |
| `.github/actions/` | `setup-python` and `setup-node`, the setup steps of a project (below) |
| `policy/` | the gates, the three profiles and the schema of the override file |
| `scripts/gate_planner.py`, `scripts/final_check.py` | the plan of a run, and the check that it was kept |
| `scripts/tools.sh`, `mise.toml`, `tools/` | the pinned tools and Python packages |
| `tests/` | bats and pytest |

## The gate scripts

Each script in `scripts/ci/` checks the project in `PROJECT_ROOT` (default: the current folder) and finds its own
library and reader beside itself. A `PROJECT_ROOT` that is no folder is exit 2. Run one with `bash <path>`;
`--help` prints the usage of those that have one. `make tools` installs the pinned tools (hadolint, squawk, oasdiff, jq,
yq, helm, kubeconform, promtool, node) and the Kubernetes OpenAPI spec (`tools/pins.tsv`); the scripts put them first
on `PATH`, so a project's copy never replaces them.

| Script | What it decides | Arguments | Environment (default) | Exit codes | Tool |
|---|---|---|---|---|---|
| `hadolint.sh` | every tracked Dockerfile and Containerfile passes hadolint; a project's `.hadolint.yaml` applies | none | `PROJECT_ROOT` | 0 passed; 1 none tracked or git failed; 2 misuse; 127 missing tool; else hadolint's | hadolint, git |
| `squawk.sh` | the migrations' PostgreSQL SQL, or the given files, pass squawk with the project's `.squawk.toml` | `[FILE...]` (from the current folder) | `PROJECT_ROOT`, `SQUAWK_LEGACY_REVISION` (`0001`), `SQUAWK_LEGACY_EXCLUDE` (`prefer-text-field`), `SQUAWK_DB_URL` (`postgresql+asyncpg://`), `SQUAWK_SCRIPT_LOCATION` (`alembic.ini`'s) | 0 clean; 1 findings or no input; 2 misuse; 127 missing tool; else squawk's | squawk; the project's `.venv` with Alembic |
| `oasdiff.sh` | no breaking change in the OpenAPI snapshot, unless labelled. Skips on events other than `pull_request`, and when the base has no snapshot yet | `[BASE REVISION]` (from the current folder) | `PROJECT_ROOT`, `EVENT_NAME` (`pull_request`), `BREAKING_CHANGE_LABEL` (`false`), `OPENAPI_SNAPSHOT` (`frontend-nextjs/lib/api/openapi.json`), `OASDIFF_GUIDE` (`wiki/api-lifecycle.md`) | 0 passed or skipped; 1 breaking or unreadable input; 2 misuse; 127 missing tool; else oasdiff's | oasdiff, jq, git |
| `check-secrets.sh` | Secret templates hold only placeholders (`check_secrets.py`). With no secret file it skips with exit 0, on purpose | none | `PROJECT_ROOT` | 0 clean or skipped; 1 a real value, an unreadable file or a failed run; 2 misuse; 127 no python3 | python3 |
| `lighthouse-assert.sh` | Lighthouse budgets: misses are warnings, no report or a tool error fails. `PROJECT_ROOT` is the frontend folder, after `lhci collect` | `[CONFIG]` (`lighthouserc.json`) | `PROJECT_ROOT`, `LIGHTHOUSE_REPORTS_ARTIFACT` (`lighthouse-reports`), `GITHUB_STEP_SUMMARY` | 0 met or findings only; 1 no report or unreadable results; 2 misuse; 127 missing tool; else lhci's | jq, pnpm with the project's `lhci` |
| `retry.sh` | runs one command again, with a time limit for each try. It reads nothing of a project | `ATTEMPTS DELAY TIMEOUT COMMAND [ARG...]` | none | the command's; 2 misuse; 143 or 130 on a signal | timeout |
| `check-pnpm-version.mjs` | the `pnpm` on `PATH` (the project's) is the one in `package.json`'s `packageManager`. `PROJECT_ROOT` is the folder with that file | none | `PROJECT_ROOT` | 0 same; 1 differs or unreadable; 2 misuse | node, pnpm |
| `render-floor.sh` | a render on stdin has at least `MIN` resources. It reads nothing of a project | `MIN [NAME]` | none | 0 enough; 1 too few; 2 misuse or unreadable | grep |
| `rules-test.sh` | the chart's alert and recording rules pass `promtool check rules` and the unit tests in `<chart>/tests/rules`, in both monitoring flavours. The chart holds `ci/identity.yaml` | none | `PROJECT_ROOT`, `CHART` (`charts/app`) | 0 passed; 1 no chart, render, rules or tests; 2 misuse; 127 missing tool; else promtool's | helm, promtool, yq |
| `kubeconform.sh` | every render of the chart, the bootstrap and the two manifest folders is valid, strictly and offline. The CRD schemas are the chart's `ci/crds` | none | `PROJECT_ROOT`, `CHART` (`charts/app`), `BOOTSTRAP_SCRIPT` (`scripts/k8s-bootstrap.sh`), `SECRETSTORE_DIR` (`deploy/external-secrets`), `CLOUDFLARED_DIR` (`deploy/cloudflared`), `RENDER_FLOOR` (`27`), `DEPLOY_RELEASE` (`project.yaml`'s name) | 0 valid; 1 a render, a schema or a missing folder; 2 misuse or unreadable `project.yaml`; 127 missing tool | helm, kubeconform, yq, python3 |
| `kube_schemas.py` | `core`: schemas from the OpenAPI spec. `crds fetch`, `generate`, `check`: the CRD schemas in `<chart>/ci/crds` match the sources in its `sources.tsv` | `core SPEC OUTDIR` or `crds fetch\|generate\|check` | `PROJECT_ROOT`, `CHART` (`charts/app`), `CRD_DIR`, `CRD_SOURCES`, `CRD_CACHE` (`.tools/crd-sources` here) | 0 done; 1 difference, no or bad source, failed download; 2 misuse | python3; PyYAML for `generate` and `check` |

`scripts/lib/` holds what the scripts source.

## The setup actions

Both are composite actions, used as `$/.github/actions/<name>` from a workflow of this repository.

| Action | What it does | Inputs (default) | Outputs |
|---|---|---|---|
| `setup-python` | Python, the project's pinned uv, `uv lock --check` and `uv sync --locked` into `.venv`; caches the uv cache by `uv.lock` | `python-version` (`3.13`), `project-root` (`.`) | none |
| `setup-node` | the Node version of `mise.toml`, the project's pinned pnpm, a check of that version and `pnpm install --frozen-lockfile`; caches the pnpm store by the lockfile | `directory` (`frontend-nextjs`), `project-root` (`.`) | `node-version` |

A cache is restored everywhere and saved only on a push to `main`.

The project is the contract. Below `project-root` it holds:

- `scripts/tools.sh`, whose `install uv` and `install pnpm` put verified copies into `.tools/bin`.
- `mise.toml` with a line `"core:node" = "<version>"`, and `mise.lock` for pnpm's checksum.
- `uv.lock` (and `pyproject.toml`) for `setup-python`.
- in `<directory>`: `package.json` with `packageManager: pnpm@<version>`, and `pnpm-lock.yaml`.
- a pnpm store in `.tools/pnpm/store` (`storeDir` in `pnpm-workspace.yaml`).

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
