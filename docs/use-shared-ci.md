# Call the shared CI

A project's `ci` workflow holds the triggers, the concurrency, the permissions and one `uses:`:

```yaml
name: CI
on:
  pull_request:
    types: [opened, synchronize, reopened, edited, labeled, unlabeled]
  push:
    branches: [main]
permissions: {}
concurrency:
  group: ci-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  ci:
    permissions:
      contents: read
      security-events: write # only the jobs that upload findings to code scanning get it
    uses: lodestar-platform/pipelines/.github/workflows/reusable-ci.yml@vX.Y.Z
```

Name a final release tag, `vX.Y.Z`, not a commit and not a branch. The tag becomes part of the identity that signs an
image, and clusters accept only final tags. A release tag here cannot be moved: releases are immutable. A trial may name
a full commit; that works only while the commit is on a branch or a tag ([troubleshooting](runbooks.md#troubleshooting)). These are all the permissions the called jobs ask for; with fewer, the run ends before any job
starts. GitHub gives a pull request from a fork a read-only token all the same. The required check is `ci / CI OK`. `edited` covers a new title and a new base branch.

| Workflow | Gates | What it needs of the project |
|---|---|---|
| `reusable-ci.yml` | plans, calls the others, ends with `CI OK` | `project.yaml`; `.github/changes.yml` if parts are to be skipped |
| `reusable-backend.yml` | `lint`, `migration-lint`, `unit-tests`, `api-compatibility` (oasdiff), `integration-tests` | `uv.lock`, `mise.toml`, `scripts/tools.sh`, `.squawk.toml`, `alembic.ini`, and the make targets `ruff-format-check`, `ruff-lint`, `mypy-check`, `env-docs-check`, `unit-test`, `ci-test-integration`, `e2e-test` |
| `reusable-frontend.yml` | `lint`, `unit-tests`, `api-compatibility` (OpenAPI drift only), `accessibility`, `lighthouse` | `mise.toml`, `scripts/tools.sh`; in the frontend's folder `package.json` with `packageManager`, `pnpm-lock.yaml`, `lighthouserc.json`, the scripts `lint`, `format-check`, `typecheck`, `build`, `test:unit`, `test:coverage`, `test:a11y` and Playwright and `lhci`; the make targets `openapi-drift-check` and `ci-frontend-guards`. Its guards also run for the static frontend and count as `lint` |
| `reusable-frontend-astro.yml` | `lint`, `unit-tests`, `accessibility` (all browser tests and axe), `lighthouse` | the same files in its folder, the scripts `lint`, `format-check`, `typecheck`, `test:unit`, `build`, `test:e2e`; a Dockerfile whose server takes `PORT` and answers `/healthz` |
| `reusable-docs-site.yml` | `docs` | `mise.toml`, `scripts/tools.sh` with `lychee`, the make targets `docs-links` and `docs-shell-lint`; with a docs site also its scripts `test`, `build`, `test:a11y` and the make target `ci-docs-guards`. It uploads nothing to Pages |
| `reusable-pr-title.yml` | `pr-title` | nothing |
| `reusable-chart.yml` | `chart` | the chart (`charts/app`) and the `chart` block of `project.yaml` for what it has beside that ([The chart gate](chart-gate.md#the-chart-gate)) |
| `reusable-container-hardening.yml` | `container-hardening` | `.github/container-images.yml` when it has Dockerfiles; its `.hadolint.yaml` if any |
| `reusable-shell-policy-tests.yml` | `shell-policy-tests` | what its tests need: `scripts/tools.sh` for the names of `bats-tools`; with policies, a `kyverno-test.yaml` below them |
| `reusable-kind.yml` | `kind`, `dast` | `kind_suites` in `project.yaml`, the make targets `ci-kind-deploy` and `ci-kind-dast` and the listed ones; `dast.health_path` in `infra/security/config.yaml`; `mise.toml`, `scripts/tools.sh`; a chart |
| `reusable-live-suite.yml` | `live-suite` | `live_suites` in `project.yaml` and the listed make targets; `mise.toml`, `scripts/tools.sh` |
| `reusable-security.yml` | `secret-scan`, `workflow-hardening`, `dependency-review`, `chart-libraries`, `pins`, `iac-scan`, `kubernetes-scan`, `advisory-scanners`, `sast`, `scorecard` ([gates.md](gates.md#the-security-scans)) | `.github/allowed-actions.txt` (one `OWNER/REPO[/PATH]@*` a line: the project's own actions, and [the lines to copy](gate-scripts.md#the-allow-list-of-nested-actions-checksh) for the shared workflows); pins to check; the dependency graph; code scanning |
| `reusable-override-report.yml` | none: [the weekly override report](override-report.md#the-weekly-override-report) | `project.yaml` |
| `reusable-labels.yml` | none: [the labels of a pull request](labels-and-run-names.md#labels-of-a-pull-request) | nothing; the labels exist in the repository |

In the two frontend workflows every job starts directly after `Settings`: none uses what another makes, and each
installs and builds for itself. So a lint error does not keep the tests from running, and one run shows all faults.

`make ci-frontend-guards` and `make ci-docs-guards` run the project's own configuration tests; a missing target fails
the gate. The guards of the frontends run with the frontends installed, and with the backend when there is one.

`api-compatibility` has two checks. With a backend, oasdiff compares the committed OpenAPI file (`openapi-file`) with
the base's, which is read from git. A base without it is a new API, and the run warns so; a file that the pull request
deletes while the backend stays fails. An intended break carries the label `breaking-change`. With a frontend too, the
drift check compares that file with the code. A backend alone therefore has nothing that compares the file with the
code. A project with a frontend and no backend has the gate off (`no-backend`).
