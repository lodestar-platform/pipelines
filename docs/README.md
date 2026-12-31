# Documentation

## What the repository holds

Reusable GitHub Actions workflows for the platform's repositories. So far it holds the foundations and the
gates ([gates.md](gates.md): profiles, overrides, the planner and the final check;
[gates-today.md](gates-today.md): the template's checks today beside `production`).
What to do when a release, a candidate or a gate goes wrong is in [runbooks.md](runbooks.md).

| Path | What it is |
|---|---|
| `.github/workflows/` | CI, PR title, PR labels, Scorecard, the weekly pin check and release-please of this repository |
| `scripts/check_workflows.py` | the rules below |
| `scripts/pins-refresh.sh`, `scripts/pins_refresh.py` | the pinned checksums against the vendors (below) |
| `scripts/ci-ok.sh` | this repository's final check: every job must have succeeded |
| `scripts/ci/` | the gate scripts that run in a project's folder (below) |
| `.github/scripts/`, `scripts/release/`, `infra/security/local/` | the image manifest reader, the chart push, the changelog cut and release notes, and the base image check (below) |
| `infra/security/` | the scanner scripts (frozen), their default policy files and `run.sh` (below) |
| `.github/actions/` | `setup-python` and `setup-node`, the setup steps of a project (below) |
| `renovate/default.json5` | the Renovate preset a project extends ([renovate.md](renovate.md)) |
| `policy/` | the gates, the three profiles, the lowest admission level of each environment and the schema of the override file |
| `scripts/gate_planner.py`, `scripts/final_check.py` | the plan of a run, and the check that it was kept |
| `scripts/plan_run.py`, `scripts/parts.py`, `scripts/gate_report.py`, `scripts/backend_settings.py`, `scripts/frontend_settings.py`, `scripts/part_settings.py`, `scripts/config_guard.py`, `scripts/unbuilt_dockerfiles.py`, `scripts/yaml-venv.sh` | the planning job, the table of parts, a called workflow's report, the workflows' settings, a Python with PyYAML |
| `policy/generate/admission_policy.py`, `policy/tests/` | the policies that admit a project's images, Kyverno's and Kubernetes' own ([admission.md](admission.md)) |
| `policy/generate/tenants.py` | the tenants and image rules of a cluster, from the registry of projects ([tenants.md](tenants.md)) |
| `scripts/evidence.py`, `policy/predicates/` | the documents that are signed for an image ([evidence.md](evidence.md)) |
| `scripts/chart_release.py`, `scripts/ci/chart-release.sh` | the chart release's plan, checks and package ([Release the chart](#release-the-chart)) |
| `scripts/chart_libraries.py` | the committed chart libraries are the signed ones ([Use a chart library](#use-a-chart-library)) |
| `scripts/render_compare.py` | whether two renders of a chart hold the same objects ([Compare two renders](#compare-two-renders)) |
| `scripts/deletion_guard.py`, `.github/actions/check-deletions` | what a change deletes, and whether it may ([Check what a change deletes](#check-what-a-change-deletes)) |
| `scripts/image_release.py`, `scripts/ci/release-image.sh`, `scripts/ci/gate-run.sh` | the image workflow's plan, checks, documents and registry steps ([Release the images](#release-the-images)) |
| `scripts/ci-runs.sh`, `scripts/verify-image.sh` | the test results of a commit, and the check of a signed image ([evidence.md](evidence.md#verifying-an-image)) |
| `scripts/locks-check.sh` | every hashed Python lock still resolves (below) |
| `scripts/scan_guard.py`, `scripts/secret_scan.py`, `scripts/pip_audit.py`, `scripts/sast.py`, `scripts/scorecard.py` | what the security scans read of a project, two of the scans, and the verdicts on CodeQL and Scorecard ([gates.md](gates.md#the-security-scans)) |
| `.github/workflows/reusable-*.yml` | the workflows a project calls (below) |
| `.github/actions/plan-gates`, `check-gates`, `report-gates`, `check-settings`, `check-pr-title`, `lint-migrations`, `run-unit-tests`, `check-frontend-settings`, `install-playwright-deps`, `download-chromium`, `collect-lighthouse-runs`, `check-lighthouse-budgets`, `check-api-compatibility`, `check-part-settings`, `check-chart`, `check-chart-libraries`, `lint-dockerfiles`, `plan-images`, `check-image`, `check-shell`, `scan-secrets`, `check-workflow-hardening`, `check-workflows`, `review-dependencies`, `check-pins`, `scan-iac`, `scan-advisory`, `scan-k8s`, `upload-findings`, `plan-codeql`, `clear-codeql-settings`, `check-codeql`, `scan-scorecard`, `scan-dast`, `check-dast`, `report-overrides`, `check-release`, `plan-release`, `build-release-image`, `create-image-index`, `make-image-sbom`, `scan-release-image`, `check-release-image`, `check-image-licences`, `scan-release-dast`, `summarize-tests`, `write-evidence`, `sign-release-image`, `verify-release-image`, `publish-latest`, `list-release-images`, `pick-output` | their steps, so that scripts and pins come from the called commit |
| `scripts/tools.sh`, `mise.toml`, `tools/` | the pinned tools and Python packages |
| `tests/` | bats and pytest |

## Call the shared CI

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
a full commit; that works only while the commit is on a branch or a tag ([troubleshooting](#troubleshooting)). These are all the permissions the called jobs ask for; with fewer, the run ends before any job
starts. GitHub gives a pull request from a fork a read-only token all the same. The required check is `ci / CI OK`. `edited` covers a new title and a new base branch.

| Workflow | Gates | What it needs of the project |
|---|---|---|
| `reusable-ci.yml` | plans, calls the others, ends with `CI OK` | `project.yaml`; `.github/changes.yml` if parts are to be skipped |
| `reusable-backend.yml` | `lint`, `migration-lint`, `unit-tests`, `api-compatibility` (oasdiff), `integration-tests` | `uv.lock`, `mise.toml`, `scripts/tools.sh`, `.squawk.toml`, `alembic.ini`, and the make targets `ruff-format-check`, `ruff-lint`, `mypy-check`, `env-docs-check`, `unit-test`, `ci-test-integration`, `e2e-test` |
| `reusable-frontend.yml` | `lint`, `unit-tests`, `api-compatibility` (OpenAPI drift only), `accessibility`, `lighthouse` | `mise.toml`, `scripts/tools.sh`; in the frontend's folder `package.json` with `packageManager`, `pnpm-lock.yaml`, `lighthouserc.json`, the scripts `lint`, `format-check`, `typecheck`, `build`, `test:unit`, `test:coverage`, `test:a11y` and Playwright and `lhci`; the make targets `openapi-drift-check` and `ci-frontend-guards`. Its guards also run for the static frontend and count as `lint` |
| `reusable-frontend-astro.yml` | `lint`, `unit-tests`, `accessibility` (all browser tests and axe), `lighthouse` | the same files in its folder, the scripts `lint`, `format-check`, `typecheck`, `test:unit`, `build`, `test:e2e`; a Dockerfile whose server takes `PORT` and answers `/healthz` |
| `reusable-docs-site.yml` | `docs` | `mise.toml`, `scripts/tools.sh` with `lychee`, the make targets `docs-links` and `docs-shell-lint`; with a docs site also its scripts `test`, `build`, `test:a11y` and the make target `ci-docs-guards`. It uploads nothing to Pages |
| `reusable-pr-title.yml` | `pr-title` | nothing |
| `reusable-chart.yml` | `chart` | the chart (`charts/app`) and the `chart` block of `project.yaml` for what it has beside that ([The chart gate](#the-chart-gate)) |
| `reusable-container-hardening.yml` | `container-hardening` | `.github/container-images.yml` when it has Dockerfiles; its `.hadolint.yaml` if any |
| `reusable-shell-policy-tests.yml` | `shell-policy-tests` | what its tests need: `scripts/tools.sh` for the names of `bats-tools`; with policies, a `kyverno-test.yaml` below them |
| `reusable-kind.yml` | `kind`, `dast` | `kind_suites` in `project.yaml`, the make targets `ci-kind-deploy` and `ci-kind-dast` and the listed ones; `dast.health_path` in `infra/security/config.yaml`; `mise.toml`, `scripts/tools.sh`; a chart |
| `reusable-live-suite.yml` | `live-suite` | `live_suites` in `project.yaml` and the listed make targets; `mise.toml`, `scripts/tools.sh` |
| `reusable-security.yml` | `secret-scan`, `workflow-hardening`, `dependency-review`, `chart-libraries`, `pins`, `iac-scan`, `kubernetes-scan`, `advisory-scanners`, `sast`, `scorecard` ([gates.md](gates.md#the-security-scans)) | `.github/allowed-actions.txt` (one `OWNER/REPO[/PATH]@*` a line, also for the shared workflows and actions); pins to check; the dependency graph; code scanning |
| `reusable-override-report.yml` | none: [the weekly override report](#the-weekly-override-report) | `project.yaml` |
| `reusable-labels.yml` | none: [the labels of a pull request](#labels-of-a-pull-request) | nothing; the labels exist in the repository |

In the two frontend workflows every job starts directly after `Settings`: none uses what another makes, and each
installs and builds for itself. So a lint error does not keep the tests from running, and one run shows all faults.

`make ci-frontend-guards` and `make ci-docs-guards` run the project's own configuration tests; a missing target fails
the gate. The guards of the frontends run with the frontends installed, and with the backend when there is one.

`api-compatibility` has two checks. With a backend, oasdiff compares the committed OpenAPI file (`openapi-file`) with
the base's, which is read from git. A base without it is a new API, and the run warns so; a file that the pull request
deletes while the backend stays fails. An intended break carries the label `breaking-change`. With a frontend too, the
drift check compares that file with the code. A backend alone therefore has nothing that compares the file with the
code. A project with a frontend and no backend has the gate off (`no-backend`).

### The chart gate

Every chart is linted, rendered with its default values and with each `values.<env>.yaml` (`ci/identity.yaml`, when
there, goes first), and each render is validated against the Kubernetes schemas. A chart that requires a value names a
placeholder for it in `ci/identity.yaml`. What the chart has beyond that is declared in `project.yaml`:

```yaml
chart:
  resource_floor: 27                      # the least resources of the default render; without it: 1
  bootstrap_script: scripts/k8s-bootstrap.sh
  rules: [prometheus-operator, gmp]       # the flavours of the alert and recording rules, with tests/rules
  render_modes: [gateway, ingress, tunnel]  # ci/<mode>-values.yaml, the mode [a-z0-9][a-z0-9-]*
  optional_objects: true                  # every optional object, and the Cloud SQL Auth Proxy
  gmp_environment: prod                   # the bootstrap with the GMP ClusterRules
  crd_sources: true                       # ci/crds/sources.tsv and the schemas made from it
  secretstore_dir: deploy/external-secrets
  cloudflared_dir: deploy/cloudflared
  ci_tests: true                          # make ci-chart-tests
  libraries:                              # who may sign a chart library (below)
    - {name: app-lib, repository: "oci://ghcr.io/OWNER/REPO", source: OWNER/REPO}
```

Nothing is left out without a word. A file of a part that is not declared makes the gate red and names the line to
add: `scripts/k8s-bootstrap.sh`, `<chart>/tests/rules/`, `<chart>/ci/*-values.yaml`, anything at `<chart>/ci/crds`,
`deploy/external-secrets/secretstore-*.yaml`, `deploy/cloudflared/*.yaml`, `<chart>/tests/*_test.yaml` or a
`ci-chart-tests` target. So do a rule kind in a template of the chart whose flavour `rules`
does not name, and in `values.yaml` two or more of `waf.enabled`, `edge.gateway.gke.enabled`, `cloudSqlProxy.enabled`
and `externalDatabase.manageSecret` without `optional_objects`. A declared part without its file is red too, and so is a
`values-*.yaml` or `values.*.yml` in the chart's folder: an environment's file is `values.<env>.yaml`. A custom resource
without a schema fails by its name, so rules need `crd_sources` with the schema of their kind.

Each named flavour of `rules` is rendered and must hold a rule group; a rule object of another flavour in a render is
red. A rule kind that only a subchart's templates hold (below `charts/`, packed too) is a warning. `ct lint` builds no
dependency (`--skip-helm-dependencies`): every render takes the committed, checked package. A templated kind (`kind: {{ ... }}`) cannot be read in a template, so
such a rule is seen only where a render holds it. `optional_objects` renders with the template chart's switches and needs `ci/gateway-values.yaml`. A library of `charts-folder` needs neither `rules` nor
`optional_objects`: nothing renders it, and its own `ci-chart-tests` see its objects. The template's
monitoring switches are set only for a chart whose `values.yaml` has `monitoring.flavour`, and
`monitoring.prometheusRule` and `monitoring.serviceMonitor` as booleans. A chart without `resource_floor`
whose default render has more than 10 resources gets a notice that suggests the line.

A part leaves a project in one pull request: its line together with its files (also a mode, or a rule flavour). The
run's summary names it in bold, with a warning. The line without the files gone, or the files without the line, is red,
and so is a declared path that moves while the old file stays. Only a lower `resource_floor` takes two pull requests (on a
pull request the higher of its own and the base's counts): first lower the line, then remove the objects. A rename or removal of `values.<env>.yaml` files is named in a warning; losing all of
them is red. A changed declared path, a lower or removed `resource_floor` and a changed or removed `gmp_environment`
are named in a warning with the old and the new value. A `chart` block on the base that cannot be read stops the gate. `.github/ct.yaml` is optional: without it
`ct lint` takes `policy/ct` of this repository. A project that has one cannot remove it in a pull request.

`ci-chart-tests` is the project's own test of its chart: unit tests, golden renders and its guards, such as a
production release that must not render a development `ENV`. With `ci_tests` a missing target fails the gate. It runs
with `CHART` and `SERVICE_NAME` set and the pinned helm and helm-unittest on `PATH`.

Of [several charts](#a-repository-of-charts) (`charts-folder`), the gate runs the target twice for each chart, with
Helm 3 and then with Helm 4, and fails when either run fails. It passes two variables to `make`:

| Variable | What it is | Use it |
|---|---|---|
| `HELM` | the path of the Helm to test with | `"$(HELM)"` in a recipe, `"${HELM:-helm}"` in a script; a plain `helm` on `PATH` stays Helm 4 |
| `RENDER_COMPARE` | [`render_compare.py`](#compare-two-renders) with a Python that has PyYAML, as shell words | `$(RENDER_COMPARE) a.yaml b.yaml` in a recipe; `eval "$RENDER_COMPARE \"\$a\" \"\$b\""` in a script |

With one chart (`chart-directory`) the gate passes neither.

#### A repository of charts

A repository may hold only charts: several application and library charts, each a folder with its own version, and
documentation. It calls the same CI, with `charts-folder` instead of `chart-directory`; the gates that have nothing to
check are off with their reason ([gates.md](gates.md#a-repository-of-charts)). Each chart gets the whole chart gate in a
job of its own, `Helm lint and template (NAME)`.

```
app-lib/       Chart.yaml (type: library), values.yaml, templates/, tests/lib-user/ (a chart that uses it)
tenant/        Chart.yaml, values.yaml, ci/team-a-values.yaml, templates/
secret-store/  Chart.yaml, values.yaml, templates/, ci/crds/ (the schemas of its custom resources)
docs/          Markdown
```

- An application chart is linted, and rendered and validated with its default values, each `values.<env>.yaml` and
  each `ci/*.yaml` (`ci/identity.yaml` goes before each and is not a render of its own).
- A library chart cannot be rendered: it is linted, and `make ci-chart-tests` tests it. Without `ci_tests` it is red.
  It needs a `values.yaml`, also one that holds only a comment: `ct lint` is red without the file.
  The target builds a chart that uses the library in a temporary folder, with the library below its `charts/`; a
  committed `file://` dependency is refused ([below](#use-a-chart-library)). The gate cannot judge the recipe: one
  that does nothing for the library passes.

`project.yaml`:

```yaml
name: platform-charts
chart:
  ci_tests: true
```

`.github/workflows/ci.yml`:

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
    with:
      charts-folder: .
```

The other gates ask the same of this repository as of any project: `.github/allowed-actions.txt`; pins to check;
for `docs`, `mise.toml`, `scripts/tools.sh` with `lychee` and the make targets `docs-links` and `docs-shell-lint`.
The release is [Several charts in one repository](#several-charts-in-one-repository).

#### Compare two renders

`scripts/render_compare.py` answers whether a change of a chart, such as templates that move into a library, renders
the same objects as before. It is not a gate. The chart tests of a repository of charts get it as `RENDER_COMPARE`
([The chart gate](#the-chart-gate)); elsewhere it runs from a checkout of this repository at a release tag, with a
Python that has PyYAML.

```bash
helm template t ./before -f values.yaml >before.yaml
helm template t ./after -f values.yaml >after.yaml
git clone --depth 1 --branch vX.Y.Z https://github.com/lodestar-platform/pipelines.git ../pipelines
bash ../pipelines/scripts/yaml-venv.sh ../yaml-venv
../yaml-venv/bin/python -I ../pipelines/scripts/render_compare.py before.yaml after.yaml
```

Each side is one render: a file, or a folder of `*.yaml` and `*.yml` files (`helm template --output-dir`). Give the
same release name and namespace to both, and compare one values file at a time: two renders in one folder are doubled
documents.

"The same" is: each document parsed (comments and layout are gone), keys in any order, documents in any order (they are
matched by kind, namespace and name), and the label `helm.sh/chart` left out wherever it stands in `metadata.labels`.
Nothing else is left out: a selector, an annotation such as a checksum, the order in a list, and `1` beside `"1"` count.
A difference is one line, without any value, so that no Secret reaches a log:

```text
Deployment team-a/web: spec.template.spec.containers: changed order
ConfigMap -/settings: metadata.labels["app.kubernetes.io/name"]: changed
Service -/web: missing in the second render
Secret -/token: 2 times in the second render
```

Exit codes: 0 the same; 1 different; 2 misuse, or a side that cannot be read (not YAML, a key twice, a document without
`kind` or `metadata.name`) or holds no object. An empty render is never "the same".

### Use a chart library

A dependency of a chart is a library chart that another repository released with `reusable-chart-release.yml`
(`charts-folder`), committed as its package. `scripts/chart_libraries.py` refuses everything else, before anything
renders, scans or packages a chart: in the chart gate, the chart release, `iac-scan`, the Kubescape scan and the
cluster tests. It is also a floor gate of its own, `chart-libraries` ([gates.md](gates.md#the-chart-libraries-gate)),
required in every profile, so a refused library blocks even where those gates are advisory or off. It checks every
folder with a `Chart.yaml`, and it needs no network for a chart without dependencies.

It takes two pull requests:

1. Name the library under `chart.libraries` in `project.yaml`: its `name`, its OCI folder `repository`
   (`oci://ghcr.io/OWNER/REPO`) and the `source` repository (`OWNER/REPO`) whose release signs it. Merge it. A pull
   request cannot add a library and its permission at once.
2. Add the dependency to `Chart.yaml`, run `helm dependency update`, and commit `Chart.yaml`, `Chart.lock` and
   `charts/NAME-VERSION.tgz`.

```yaml
dependencies:
  - {name: app-lib, version: 1.0.0, repository: "oci://ghcr.io/OWNER/REPO"}
```

The rules: each dependency is exactly the file `charts/NAME-VERSION.tgz`, and nothing else lies below `charts/` (no
unpacked folder, no second or hidden file, no link). `Chart.lock` names the same dependencies, versions and
repositories. The repository is an `oci://` address (not `file://` or `https://`), the version exact. `alias`,
`condition`, `tags`, `import-values` and `enabled` are refused, and so are `requirements.yaml` and unknown keys of
`Chart.yaml`. So an ordinary third-party chart, such as one from an `https://` repository, cannot be a dependency:
release it with `reusable-chart-release.yml` in a repository of yours, or leave it out of the chart. The file is byte
for byte the chart of the registry's manifest, signed by this repository's `reusable-chart-release.yml` at a final tag,
for the `source` repository and the tag `NAME-vVERSION`.

After the check, nothing of this repository builds dependencies anew, and the chart gate, the chart release, both
scans and the cluster job end with a guard: `Chart.yaml`, `Chart.lock` and what lies below `charts/` are the same bytes
as at the check, or the job is red. It catches a download by a project's target; code that means harm holds the machine
and could change the guard too. The `iac-scan` of a pull request also renders the base: a chart there that the check
refuses is not rendered, so its inline skips count as new, except those that the signed library itself brings
([docs/gates.md](gates.md#the-skips-of-a-chart-library)). `Chart.lock` has `dependencies`, `digest` and `generated`
and no other key.

The registry is read anonymously: the library's package must be public. A private one would need `packages: read` for
every job named above, a token in the check and read access for the project on the package; none of that is there.

Renovate (the preset of this repository) updates the version, `Chart.lock` and the committed package in one pull
request. When the check is red, its line names the chart, the library and the reason:

| The reason | What to do |
|---|---|
| no entry in `chart.libraries`, or the base has not the same | merge the setting first, in its own pull request; then update this branch |
| `Chart.lock`, or the file in `charts/` | run `helm dependency update`, delete what `Chart.yaml` does not name, commit |
| not the signed package | do not merge; run `helm dependency update` again, and compare with the library's release |
| `cosign`: no matching signatures | do not merge; check `source` and that the version was released on its tag `NAME-vVERSION` |
| `curl`: 404 | the version is not published, or the address is wrong |
| `curl`: 401 or 403, or no answer | the package is private, or the registry is late: run the failed jobs again |
| the repository must be an `oci://` address | only signed libraries are taken: release the chart with `reusable-chart-release.yml` in a repository of yours, or leave it out of the chart |
| `alias`, `condition`, `tags`, `import-values` or `enabled` is refused | remove the key; a dependency has `name`, `version` and `repository` alone |
| no dependency of `Chart.yaml` is this file; not a regular file; `charts`: not a folder (an unpacked subchart or another file below `charts/`) | move it out or remove it |
| `requirements.yaml` or `requirements.lock`: declare dependencies in `Chart.yaml` | move it out or remove it |
| `Chart.yaml`: cannot read it (not plain YAML, as in a scaffold) | give the template another file name, such as `Chart.yaml.jinja` |

### Targets and files a project writes

The shared workflows call these by name, so they are a contract: `scripts/tools.sh` (installs the named tools) and
`mise.toml` with `mise.lock` (their versions), for every job that runs the project's code.

| Target or file | Gate | Required from | With nothing to check |
|---|---|---|---|
| `ruff-format-check`, `ruff-lint`, `mypy-check` | `lint`, with a backend | `lite` | a target that runs `true` |
| `env-docs-check` | `lint`, with a backend | `lite` | leave it out, without `wiki/environment-variables.md`; the file and the target leave together, with a warning |
| `unit-test` | `unit-tests` | `lite` | tests are required: there is no empty form |
| `ci-test-integration`, `e2e-test` | `integration-tests`, with a backend | `standard` | a target that runs `true` |
| `openapi-drift-check` | `api-compatibility`, frontend and backend | `standard` (`lite`: advisory) | no frontend: not called |
| `ci-frontend-guards` | `lint`, with a frontend | `lite` | a target that runs `true` |
| `docs-links`, `docs-shell-lint` | `docs` | `standard` | a target that runs `true`; no documentation: not called |
| `ci-docs-guards` | `docs`, with a docs site | `standard` | a target that runs `true` |
| `ci-chart-tests` | `chart` | `standard` (PR: advisory) | leave `ci_tests` out |
| `ci-kind-deploy`, `ci-kind-dast`, the targets of `kind_suites` | `kind`, `dast` | `standard` (PR: advisory) | no chart: not called |
| the targets of `live_suites` | `live-suite` | `production` on main | no image: not called |

The image checks run on a pull request only: each image of the manifest is built for linux/amd64, without a push,
registry login or secret. hadolint reads every tracked Dockerfile on every run; one that no image builds is named in a
warning. Dockerfiles without a manifest fail. The images of the default branch are the release's to check.

The shell gate runs on every run, whatever changed: shellcheck and shfmt (the project's own
`scripts/ci/shell-lint-relaxed.txt`), the secret templates, the bats files of `bats-directories` and
`kyverno test <policy-directory> --require-tests`. The template's tree-wide pytest guards are not part of it and stay
in the project's own workflow.

**Another `pyproject.toml` or `package.json` than the parts' own stops the plan, and so does a submodule.** The parts'
own are the `pyproject.toml` at the top and the `package.json` directly in each of the three folders. A project that has
another one on purpose, also below `src`, `alembic`, `tests` or a part's folder, lists its folder in `project.yaml`
(`.` is the files at the top alone), a submodule by its path or a folder above it. It merges that before the file is
added, because the list is read from the base. The planner does not look at a listed folder: a part moved below it goes
unseen. The [check of the chart libraries](#use-a-chart-library) does: it walks every folder but `.git`, listed ones
included, so a `Chart.yaml` there, such as a test fixture, must pass it too.

The same holds for a `Chart.yaml` outside the chart's folder, a `.bats` file that is not directly in one of
`bats-directories` and a `kyverno-test.yaml` outside `policy-directory`: each stops the plan, so that nothing is left
unchecked without a word.

```yaml
manifest_folders: [tools/report, "."]
```

A project that adopts the shared CI merges this list before it makes `ci / CI OK` required.

A `.github/dependabot.yml` without a `cooldown` turns the workflow check red (zizmor, `dependabot-cooldown`): add one.

`CI OK` fails for every gate of the plan that no called workflow runs. The one exception is `ai-review`, which has no
job here (a project runs its own reviewer, or none): it is only named. On the default branch it names `sbom`,
`vulnerability`, `licences` and `signed-images` without judging them: they run in [the release of the
images](#release-the-images), which stops by itself when a required one fails. Without a job of a workflow that calls
it, `CI OK` fails for a required one and warns for an advisory one. Every floor gate of a pull request has a job.

Settings, under `with:` of the `uses:` job. None switches a gate off; a wrong value fails the run.

| Input | Default | What it is |
|---|---|---|
| `python-version` | `3.13` | the Python of the lint, migration, integration and end-to-end jobs |
| `python-versions` | `["3.12", "3.13"]` | a JSON list: unit tests that block; at least one |
| `advisory-python-versions` | `["3.14"]` | a JSON list: unit tests that only warn; may be `[]` |
| `unit-tools` | `helm4 helm-unittest yq jq node promtool crd-sources` | what the unit tests need, installed by the project's `scripts/tools.sh` |
| `coverage-floor` | `85` | 1 to 100; the project's own `fail_under` holds too |
| `frontend-directory` | `frontend-nextjs` | the frontend's folder |
| `astro-directory` | `frontend-astro` | the static frontend's folder |
| `docs-directory` | `docs-site` | the docs site's folder |
| `astro-dockerfile` | `Dockerfile.frontend-astro` | the image Lighthouse runs against |
| `astro-lighthouse-port` | `3419` | the port of the URLs in its `lighthouserc.json` |
| `openapi-file` | `frontend-nextjs/lib/api/openapi.json` | the committed OpenAPI file |
| `chart-directory` | `charts/app` | the chart's folder |
| `healthcheck-exempt-ids` | `frontend-astro waf` | image ids that may declare no health check |
| `unsigned-base-images` | empty | a file of the project with the unsigned bases it accepts; empty is this repository's list |
| `policy-directory` | `deploy/policies` | the Kyverno policies and their tests |
| `bats-directories` | `infra/security/local/tests tests/scripts` | the folders of bats files |
| `bats-tools` | `shellcheck shfmt bats yq kyverno squawk oasdiff lychee helm4 promtool jq mise` | what the bats files need, installed by the project's `scripts/tools.sh` |
| `kind-cluster` | `fst` | the kind cluster's name |
| `kind-tools` | `helm4 kubectl kubectl-floor kind ct yq jq node pnpm uv crd-sources cosign kyverno-chart external-secrets-chart` | what the deploy and the cluster suites need, installed by the project's `scripts/tools.sh` |
| `live-tools` | `jq` | the same for the live suite |

A folder is a path inside the project, without `..` or a link. A folder other than the default must be in the project,
in the pull request or its base. Write a folder setting as a plain value: the planner reads it from the base's caller too,
and a part whose setting differs between base and pull request runs. Node and pnpm are the versions of the project's `mise.toml`.

A part is skipped only when it did not change, the project does not have it, or the pull request removes it
([gates.md](gates.md#parts)). So give a
project that skips parts these names in `.github/changes.yml`: `backend`, `frontend`, `frontend_astro`, `docs`, `chart`, `images`, `kind`, `live`.

Group the runs by the pull request's number, as above: after a merge `github.ref` of a pull request's event is the
default branch, and an edited title would cancel the run of main.

A run that is not a pull request's is planned only for the default branch, or for a tag whose commit is on it: a check
counts for its commit, so a manual run on another branch could otherwise stand in for the pull request's. For the same
reason a pull request to another branch has to meet the default branch's bar too, and one that is merged is refused.

The planning job takes the base commit of a pull request from GitHub and fetches it when the checkout lacks it.
It sets `paths-unchanged` only on a pull request to the default branch, from the base's `.github/changes.yml`; without
that file or a part's name that part runs. It sets `no-database` when neither the pull request nor its base has
`alembic.ini`. A gate that is `off` inside a workflow that runs all the same runs none of its jobs
([gates.md](gates.md#modes-inside-a-called-workflow)).

### Check what a change deletes

The action `check-deletions` compares two sets of rendered manifests, what runs now and what comes, and fails when the
change deletes more than it may without an approval. It reads the two sets only: it needs no cluster and no token. It is
not a gate of the shared CI: a workflow that renders manifests uses it on its own, before it commits or merges them. A
project with an Actions allow-list adds `lodestar-platform/pipelines/.github/actions/check-deletions@*`.

```yaml
jobs:
  deletions:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    # The approval: an environment whose required reviewer is the person who may give it.
    environment: approve-deletions
    steps:
      # ... put what runs now into old/ and the new render into new/
      - id: deletions
        uses: lodestar-platform/pipelines/.github/actions/check-deletions@<commit> # vX.Y.Z
        with:
          old: old
          new: new
          apps: |
            cert-manager=cert-manager
            kyverno=kyverno
          default-namespace: argocd
          allow-deletions: ${{ inputs.allow-deletions }}
```

**Who may approve is the caller's matter.** The action cannot know who wrote `allow-deletions`. Take it from an input of
a workflow run, not from a file of the pull request, and put the job that reads it behind an environment with a required
reviewer. Without that, whoever can start the workflow can approve.

**Both sets are the caller's to make right.** `old` must be what runs now, taken from the branch the cluster reads, not
from the pull request. A wrong `old` hides a deletion. Every file below a set is a `.yaml`, `.yml` or `.json` manifest:
anything else, such as a README, is refused, so point at the manifests' folder.

**One object** is its API group, kind, namespace and name. The version does not count (`v1beta1` to `v1` is no
deletion), and neither does the file it stands in. A rename is a deletion. An object without a namespace takes
`default-namespace`, and the text says how many did; without that input, "no namespace" is a namespace of its own. Two
objects with one identity in a set are refused. A `List` is unpacked.

**An app.** `apps` maps folders to apps, one `folder=app` per line, `.` for the set's root; the longest folder wins, and
an object that belongs to no line is refused. In a platform tree one add-on's folder is one app. Without `apps` the
whole set is one app. An object that moves to another app counts as removed from the one it leaves, because that app's
sync prunes it.

**Needs an approval** (`allow-deletions`, a reason of 10 to 200 printable characters), when at least one holds:

- a protected object is removed: a Namespace, PersistentVolumeClaim, StatefulSet, CustomResourceDefinition,
  Application or AppProject (by the kind's name, in any group), or an object that had the label `protected-label`
  (`lodestar-platform.github.io/protected`, with any value) in the old set;
- an object stays but loses protection: the label or its value, `Prune=false`, `Delete=false`, `Prune=confirm` or
  `Delete=confirm` in `argocd.argoproj.io/sync-options`, or `helm.sh/resource-policy: keep`;
- more than 10 objects are removed;
- more than 25% of an app's objects are removed. **In an app with fewer than 4 objects, one object is more than 25%.**

An object that loses protection counts as removed in both numbers. An approval switches nothing off: the text lists
everything and writes the reason.

**Always refused,** approved or not: the new set is empty, or an app that had objects has none left. The one exception is
`decommission`, the exact names in `apps` of the apps that are retired, separated by spaces (a project with two
environments is two apps). Their removals still need the approval. The new set may be empty only when every app that had
objects is named. A name that is no emptied app is refused, and so is an emptied app that is not named.

**Can't tell is no:** a file that is not YAML, a key twice, a document without `apiVersion`, `kind` or `metadata.name`,
`generateName`, a symlink in a set or on its way, a missing old or new set, an old set without objects, or a wrong
input. A first render has no old set: say `first: true`, which is refused when the old set is there.

| Verdict | Exit code | Meaning |
|---|---|---|
| `fine` | 0 | nothing needs an approval |
| `approved` | 0 | it needed one, and `allow-deletions` gives a reason |
| `approval-missing` | 1 | it needs one |
| `refused` | 1 | no approval allows it |
| `cannot-tell` | 2 | a set or an input cannot be read |

The outputs are `verdict`, `removed` (a count; empty when it cannot be told) and `text`: at most 60 lines for a commit
message, also written to the run's summary. It holds names only, with every character other than letters, digits,
`.`, `_` and `-` percent-encoded, and counts what it does not list. A later step reads them with `if: always()`, and
passes `text` through `env:`, never inside `run:`.

**What it does not see.** It compares objects by identity and reads only the protections above:

- what a changed field deletes: a StatefulSet that must be recreated, a smaller `replicas`, a key that leaves a
  ConfigMap or Secret, a claim template, a changed selector;
- what Argo CD or Helm delete for other reasons: an Application's `syncPolicy` (`prune`, `allowEmpty`, sync options of
  the whole Application), the resources finalizer, `Replace=true` or `Force=true`, hooks and their delete policies,
  a changed `source`, `path` or destination;
- what a controller deletes by itself: the objects behind a removed custom resource, the claims of a StatefulSet's
  retention policy;
- anything that is not in the two sets.

### Release the images

`reusable-build-sign-attest.yml` builds each image of `.github/container-images.yml` once for each platform, checks
that digest, and signs and attests only what passed. It runs on a push to the default branch or of a `v*` tag. On any
other event it refuses, and nothing gets a right to write.

```yaml
name: Release
on:
  push:
    branches: [main]
    tags: ["v*"]
permissions: {}
concurrency:
  group: release-${{ github.ref }}
  cancel-in-progress: false
jobs:
  images:
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the images, the signatures and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml@vX.Y.Z
```

Name a final release tag: it is part of the identity that signs, and admission accepts only final tags. A full commit id
is for a trial: its images are candidates, which get neither the release tag nor `latest`, only the tag of their run.
Anything else is refused before a push.

The project needs:

- `.github/container-images.yml`, each repository below `ghcr.io/OWNER/REPO/`. DAST scans the image with the id
  `backend`, at `dast.health_path` of `infra/security/config.yaml`.
- A `ci` that calls `reusable-ci.yml` on the push to the default branch. The release waits for its `CI OK` and signs
  only when it passed.
- A public repository, or GitHub Enterprise Cloud with the variable `ATTESTATIONS_ENABLED` set to `true`.

The order is: build and push by digest, the index under a tag of this run alone, then the SBOM, the vulnerability
scan, the image checks, the licences, DAST and the CI results beside each other, the documents
([evidence.md](evidence.md)), signing, `verify-image.sh`, and then the tags. The gate plan sets each check's mode
([gates.md](gates.md)). A required check that failed stops the run before any signature. An advisory one says `failed`
in its document; one that left no report has no document. The SBOM is made whatever the gate `sbom` says, because an
image without it does not verify.

Nothing that is signed, attested, tagged or listed is taken from an artifact by its name: digests are job outputs, and
the documents are downloaded by the id of their upload. Before signing, the index in the registry must hold exactly the
platforms that were built. A release holds at most 6 images and 12 images and platforms. The test summary relies on the
project's own workflow files at that commit: whoever can change them on the default branch can make it say passed.

- **The release tag** `VERSION-CHANNEL-SHA` is set on the verified digest, and never moved. A tag that names another
  digest fails the run: the commit was released before. That image stays; release a new commit, or delete that version
  of the package and run the failed jobs again. A registry that does not answer also stops the run.
- **`latest`** moves at a final tag `vX.Y.Z` of the project, and only when it is the highest final tag of the
  repository. Otherwise it stays, and the summary says so.
- One run at a time tags an image. GitHub keeps one waiting run: a third one cancels it; run its jobs again.

The statements are on the index digest, the one a Pod names; each platform's SBOM is also on its platform digest. The
outputs are `images`, `{"<id>": "repository@sha256:…"}` once every image verified, and the gate `report`.

The inputs are `arm64` (default `false`), `healthcheck-exempt-ids`, `unsigned-base-images` and the folders of the
parts, as `reusable-ci.yml` takes them; give both the same values.

### Release the chart

`reusable-chart-release.yml` packages the chart, pushes it to `ghcr.io/OWNER/REPO/charts/NAME`, signs and attests it
and verifies it. `NAME` is the name in `Chart.yaml`. Call it after the images, in the same file:

```yaml
name: Release
on:
  push:
    branches: [main]
    tags: ["v*"]
permissions: {}
jobs:
  images:
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the images, the signatures and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml@vX.Y.Z
  chart:
    needs: images
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the chart, its signature and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-chart-release.yml@vX.Y.Z
```

The events, the identity and what the project needs are those of the images. The input is `chart-directory` (default
`charts/app`) and `charts-folder` ([several charts](#several-charts-in-one-repository)). The outputs are `chart`,
`version` and `digest`, empty unless the chart verified. A tag push whose chart was not pushed, signed and verified
ends red.

- **Versions.** A tag `vX.Y.Z` or `vX.Y.Z-PRE` (semver) gives the chart that version and appVersion; the ones written in
  `Chart.yaml` are ignored. Any other `v*` tag fails, `+` included, which an OCI tag cannot hold. A push to the default
  branch publishes no chart and succeeds. A call by commit is a candidate: `VERSION-candidate.RUN.ATTEMPT`, with
  `0.0.0` as `VERSION` on the default branch.
- **Dependencies** are only signed chart libraries, committed as their packages and checked before the package is made
  ([Use a chart library](#use-a-chart-library)). `helm package` downloads nothing.
- **A version is pushed once.** The run asks the registry first: a version that exists fails the run, and so does a
  registry that does not answer. Release a new version, or delete that version of the package and run the failed jobs
  again.
- What is signed is what was packaged: the manifest must be a helm chart whose one layer is this run's package.

#### Several charts in one repository

With `charts-folder`, each chart has its own version and its own tag. The folder holds one folder for each chart
(`.` is the repository's root). This caller releases the chart that the pushed tag names:

```yaml
name: Release charts
on:
  push:
    tags: ['*-v[0-9]*']
permissions: {}
jobs:
  chart:
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the chart, its signature and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-chart-release.yml@vX.Y.Z
    with:
      charts-folder: charts
```

- **The tag** `NAME-vX.Y.Z` or `NAME-vX.Y.Z-rc.N` releases the chart in `charts/NAME`, and only that, to
  `ghcr.io/OWNER/REPO/NAME`. `NAME` is lower case letters, digits and single hyphens, and starts with a letter.
- **`Chart.yaml`** must say `name: NAME` and `version:` the tag's version: raise it in a commit first. `appVersion` stays
  as the file has it, or absent.
- **Refused, with a red run:** a plain `vX.Y.Z` tag, another ref, a missing chart, another name or version, a linked
  folder or `..`, and `chart-directory` beside `charts-folder`. A push to the default branch publishes no chart and
  succeeds, also for a call by commit (there is no chart to name).
- **A candidate** (a call by commit) on a tag is `VERSION-candidate.RUN.ATTEMPT`.
- **Verify** with the chart's own tag: `verify-image.sh ghcr.io/OWNER/REPO/NAME@sha256:DIGEST --chart --source-tag
  NAME-vX.Y.Z ...` ([evidence.md](evidence.md#verifying-an-image)).
- A chart cannot have the package of an image of `.github/container-images.yml`: the run is refused, also when that
  file cannot be read.
- A workflow that releases images on `v*` also starts on a tag such as `vault-v1.0.0`: give it `v[0-9]*`.
- GitHub starts no run when more than three tags are pushed at once.

### The cluster tests and the live suite

The shared workflows own the cluster (this repository's kind, a node image by digest from
[`tools/kind-nodes.tsv`](../tools/kind-nodes.tsv), creation, the state on failure, deletion), the time limits and the
verdict. What is deployed and tested is the project's, listed in `project.yaml`. Each entry is one job; a `kind` job
has a cluster of its own:

```yaml
kind_suites:
  - node: floor            # or newest
    targets: [kind-live, kind-smoke]
  - node: newest
    frontend: astro        # nextjs (default), astro or none
    browser: true          # install that frontend's Playwright first
    targets: [kind-e2e]
live_suites:
  - browser: true
    targets: [ci-live]
```

- A list that is missing or empty fails. So does a target that make does not know, or one with nothing to do.
- The checkout's list runs. A target that only the base's list holds is named in the summary.
- `kind` first runs `make ci-kind-deploy`. It gets `KIND_BASE` (the pull request's base commit; empty on main: install
  fresh), `KIND_FRONTEND`, `KIND_CLUSTER`, `KUBECONFIG` (`.local/kind/kubeconfig`, the only cluster there),
  `SOURCE_URL`, `VCS_REF`, `VCS_BRANCH`, `PYTHON` (with PyYAML) and `yamllint` and `yamale` on `PATH`.
- Then the project's Python environment (with a `uv.lock`), with `browser: true` the frontend's dependencies and
  Playwright, and the entry's targets in order. The first failure stops the job.
- A `live_suites` target starts the stack it needs, tests it, stops it and prints its logs when it fails. Reports in the
  frontends' `test-results` and `playwright-report` folders are kept for 7 days when the job fails.
- Time limits: 40 minutes for the deploy, 25 for each cluster target and 60 for its job; 30 for each live target and 40
  for its job.
- The ZAP baseline is the gate `dast`. Do not list it: the first entry of the newest node runs `make ci-kind-dast` after
  its targets, for at most 15 minutes. The target makes the deployed app reachable on the runner, sets `DAST_TARGET_URL`
  to that address (`http://127.0.0.1:PORT`) and runs `bash "$DAST_SCAN"`, whose exit status it keeps. With a script that
  forwards the ports, exports the variable and runs a command:

  ```make
  ci-kind-dast:
  	scripts/ci/kind-forward.sh bash "$$DAST_SCAN"
  ```

  It gets the variables of the suites, `DAST_SCAN` and `DAST_OUTPUT_DIR`. `dast.health_path` in the project's
  `infra/security/config.yaml` is the path that must answer first ([gates.md](gates.md#the-zap-baseline)).
- What the project's code gets: the runner, with its Docker daemon, `sudo` and the network, as any job on a
  GitHub-hosted runner; the cluster's admin kubeconfig; a read-only checkout without stored credentials. No secret and
  no registry login.

### The weekly override report

A second workflow of the project lists every entry of the default branch's `.github/gate-overrides.yaml` with its reason and end date, and
those that ended or that the planner refuses. The list is in the run's summary and in the artifact `gate-overrides`; ended or
refused entries also give a warning. It opens no issue and blocks nothing; a file that cannot be read makes it red.

```yaml
name: Override report
on:
  schedule:
    - cron: "23 5 * * 1"
  workflow_dispatch:
permissions: {}
jobs:
  overrides:
    permissions:
      contents: read
    uses: lodestar-platform/pipelines/.github/workflows/reusable-override-report.yml@vX.Y.Z
```

## The baseline

`reusable-baseline.yml` holds the basic checks for a repository that is not a service. It needs no file of the
repository: no `project.yaml`, no `.github/allowed-actions.txt`, no `infra/security/`. It takes no input and no secret,
and only reads. Call it beside your own checks, and let your `CI OK` need it:

```yaml
name: CI
on:
  pull_request:
  push:
    branches: [main]
permissions: {}
jobs:
  baseline:
    permissions:
      contents: read
    uses: lodestar-platform/pipelines/.github/workflows/reusable-baseline.yml@vX.Y.Z

  ci-ok:
    name: CI OK
    if: always()
    needs: [baseline]
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {}
    steps:
      - name: Require every job
        env:
          RESULTS: ${{ join(needs.*.result, ' ') }}
        run: |
          for result in $RESULTS; do [[ "$result" == success ]] || exit 1; done
```

Add your own jobs to `needs`. Call it on `pull_request`, `push`, `schedule` or `workflow_dispatch`; another event is
red. A repository with an Actions allow-list also needs the lines of `policy/caller-actions.txt` for this workflow
(`actions/checkout`, `actions/dependency-review-action`, and our workflow and actions).

It checks:

1. **Secrets.** gitleaks over a pull request's commits, else the whole history, with this repository's rules. An entry
   of `.gitleaksignore` counts only from the default branch; `gitleaks:allow` comments do not count.
2. **Workflows.** Every `uses:` is a full commit with its `# vX.Y.Z` comment, or a shared workflow of ours at a final
   tag ([by tag](#the-shared-workflows-by-tag)). Every tracked `action.yml` of the repository counts, at any depth; one
   under `tests/**/fixtures/` that nothing uses is left out, and the summary says how many and where. actionlint with
   shellcheck, and zizmor with its online audits. zizmor's
   configuration is the default branch's; actionlint's is this repository's; a pull request cannot add a
   `zizmor: ignore` or a `shellcheck disable` comment. A repository without workflows passes and says so.
3. **Dependencies.** New advisories from high, and licences, on a pull request of a public repository. Otherwise the
   summary says why it did not run. A private repository would need GitHub's paid dependency review.

It leaves out what is made for the template and would fail another shape: the hardening lint, the nested-actions
check, and the rules of `check_workflows.py` beside the pins (top-level `permissions: {}`, time limits, expressions in
`run:`). Scans of code, images and infrastructure belong to [`reusable-ci.yml`](#call-the-shared-ci).

For a code scan beside the baseline, a public repository switches on GitHub's default setup: Settings, Advanced
Security, CodeQL analysis, Set up, Default. It needs no file. It reports and blocks nothing. A project that calls
`reusable-ci.yml` leaves it off: its gate `sast` runs CodeQL.

## Labels of a pull request

`reusable-labels.yml` labels a pull request with where it comes from, what kind of change it is and whether it breaks.
The labels only inform: no gate, merge or deploy reads them. Call it from a file of its own, for example
`.github/workflows/pr-labels.yml`:

```yaml
name: PR labels
on:
  pull_request:
    types: [opened, edited, reopened]
permissions: {}
concurrency:
  group: pr-labels-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  labels:
    permissions:
      pull-requests: write # the labels of this pull request
    uses: lodestar-platform/pipelines/.github/workflows/reusable-labels.yml@vX.Y.Z
```

Keep the job out of `CI OK` and of the required checks. Never call it on `pull_request_target`; on any other event
than `pull_request` the job is skipped. A repository with an Actions allow-list also needs the lines of
`policy/caller-actions.txt` for this workflow and its action.

| Label | Colour | When |
|---|---|---|
| `from: person` | `1d76db` | the author is a user |
| `from: renovate` | `0e8a16` | the author is `renovate[bot]` |
| `from: dependabot` | `006b75` | the author is `dependabot[bot]` |
| `from: release` | `5319e7` | a bot's branch `release-please--…` |
| `kind: feature` | `a2eeef` | `feat` |
| `kind: fix` | `d73a4a` | `fix` |
| `kind: docs` | `0075ca` | `docs` |
| `kind: ci` | `fbca04` | `ci`, `build` |
| `kind: deps` | `c5def5` | the scope `deps` or `deps-dev`, whatever the type |
| `kind: other` | `ededed` | every other type |
| `breaking` | `b60205` | `!` before the colon |

Another bot gets no `from:` label, and a title that is no Conventional Commit gets no `kind:` label. Labels of these
groups that no longer fit are removed (every name that starts with `from: ` or `kind: `, and `breaking`); no other
label is touched. A label that the repository does not have is left out with a notice, never created. Create one with:

```bash
gh label create "from: person" --color 1d76db --repo OWNER/REPO
```

A pull request from a fork, a read-only token and a failure of GitHub's API end with success and a message.

**Way back:** delete the calling file. The labels can stay; they do nothing.

## Run names

A workflow with more than one event under `on:` carries this line, unchanged, below its `name:`:

```yaml
run-name: "${{ github.event_name == 'pull_request' && format('PR #{0}: {1}', github.event.pull_request.number, github.event.pull_request.title) || github.event_name == 'schedule' && format('scheduled: {0}', github.workflow) || github.event_name == 'workflow_dispatch' && format('by hand: {0}, {1}', github.workflow, github.actor) || github.ref_type == 'tag' && format('release {0}', github.ref_name) || '' }}"
```

| Started by | Name in the list of runs |
|---|---|
| pull request | `PR #123: <title>` |
| push to the default branch | the commit title (GitHub's default; a squash commit ends with `(#123)`) |
| schedule | `scheduled: <workflow>` |
| by hand | `by hand: <workflow>, <who>` |
| tag | `release v1.2.3` |

Code that looks for a run must use its workflow's `path` or `id`: the `name` of a run in the REST API and in a
`workflow_run` payload is this title, not the workflow's name.

`check_workflows.py` fails on a missing or different line in this repository (rule **g**). In another repository
(`--project`, `--pins`) it only reports it in the log. **Way back:** delete the line.

## Release this repository

1. Every `feat` and `fix` pull request adds its entry under `[Unreleased]` in `CHANGELOG.md`.
2. On each push to `main`, `release-please.yml` opens or updates the release pull request. It then commits the cut to
   that branch (`scripts/release/cut-release-pr.sh`): `[Unreleased]` becomes `## [X.Y.Z] - DATE`, with an empty
   `[Unreleased]` above it. With nothing under `[Unreleased]` the run is red; add the entries on `main`, and the next
   push cuts again. A new line in `policy/caller-actions.txt` must be named there too, by its last path part:
   `make python-check` fails otherwise (`tests/test_caller_actions.py`, which needs the release tags).
3. The owner reads the version and the changelog, and approves and merges the release pull request. Its CI is red as
   long as the changelog is not cut.
4. The run on that merge creates the `vX.Y.Z` tag and a draft release, and writes the draft's notes from the version's
   section (`scripts/release/release_notes.py`). If only the notes step failed, a re-run does not repeat it. Run at
   the tag:
   `python3 scripts/release/release_notes.py --version X.Y.Z --repo OWNER/REPO --tag vX.Y.Z CHANGELOG.md > notes.md`,
   then `gh release edit vX.Y.Z --notes-file notes.md`.
5. Try the version on a real project before it is published ([below](#before-publishing-the-trial-on-a-project)).
6. The owner reads the draft and publishes it.

The App, its variable and its secret are named at the top of `release-please.yml`. The names gate
(`tests/test_names.py`, part of `make python-check`) checks names against `NAMING.md`.

### Before publishing: the trial on a project

The tag exists as soon as the release pull request is merged, and the release is still a draft (step 4). So the
project's normal update to the new version is the trial, with every rule of the project in force:

1. Check that the tag names the merge commit:
   `gh api repos/lodestar-platform/pipelines/git/ref/tags/vX.Y.Z --jq .object.sha`
2. In the project, open the update as an ordinary pull request: the callers in `.github/workflows/` name `vX.Y.Z`; one
   that is pinned to a commit gets that commit, with the comment `# vX.Y.Z`.
3. Expected: `CI OK` is green. Do not merge the pull request yet.
4. The owner publishes the draft (step 6). Then merge the project's pull request.

If it is red through a fault here: do not publish. Delete the draft release, but keep its tag, which cannot be moved or
deleted. Repair the fault by a pull request with its changelog entry; the next patch version is the next trial. The
number of the faulty version is not used again.

A pull request does not run the project's release. If the version changes how images or the chart are built or signed,
watch the first release of the project after the merge.

### The candidate run, for a project that does not check its pins

`make candidate-run` tries the commit of a release pull request before the merge (step 3), without a tag. It is of use
only for a project that has no check of the version behind a commit. The template has two (its tests want a final tag,
and zizmor looks the tag up), so there the run is always red.

```sh
make candidate-run PROJECT=OWNER/REPO                # the one open release pull request
make candidate-run PR=12 PROJECT=OWNER/REPO
```

It needs `gh` signed in, SSH access to GitHub and `make tools`. The pull request must be open, from this repository,
with a green `CI OK`. It shows what it will do and asks for the project's name typed out. Without a terminal it refuses;
`scripts/candidate-run.sh --yes` skips the question. A project without a caller of these workflows is refused.

What it changes:

- In the project: the branch `candidate/pipelines-SHORT`, whose callers name the commit, and a draft pull request. Both
  are gone at the end. The commit's author is the login's noreply address.
- Here: the commit status `candidate` on the release pull request's head (`pending`, then the result).

Expected: the draft's runs start, and after them the run says `green`, writes `success` and exits 0. It waits at most
90 minutes (`CANDIDATE_MINUTES`).

Green means all of these:

- every run of the draft's commit ended `success` or `skipped`;
- there is a check ending in ` / CI OK` (the called workflow's), and it and every other `CI OK` check ended `success`;
- a successful run called `reusable-ci.yml` at the candidate's commit, so the candidate really ran.

Red (`failure`, exit 1): one of these does not hold; the status says which. Open the draft that the status links to, fix
it here, merge, and run it again on the new head. `error` means no verdict: interrupted, out of time or a step failed.
A result "for the old commit" means that the release pull request moved during the run; it is never `success`.

The clean-up runs apart from the terminal, so a second Ctrl-C does not stop it.

If the clean-up failed, the run prints the commands. By hand:

```sh
gh pr close URL-OF-THE-DRAFT
git push git@github.com:OWNER/REPO.git --delete candidate/pipelines-SHORT
```

## The gate scripts

Each script in `scripts/ci/` checks the project in `PROJECT_ROOT` (default: the current folder) and finds its own
library and reader beside itself. A `PROJECT_ROOT` that is no folder is exit 2. Run one with `bash <path>`;
`--help` prints the usage of those that have one. `make tools` installs the pinned tools (hadolint, squawk, oasdiff, jq,
yq, helm, kubeconform, promtool, node, chart-testing, helm-unittest, kyverno) and the Kubernetes OpenAPI spec (`tools/pins.tsv`); the scripts put them first
on `PATH`, so a project's copy never replaces them.

| Script | What it decides | Arguments | Environment (default) | Exit codes | Tool |
|---|---|---|---|---|---|
| `hadolint.sh` | every tracked Dockerfile and Containerfile passes hadolint; a project's `.hadolint.yaml` applies | none | `PROJECT_ROOT` | 0 passed; 1 none tracked or git failed; 2 misuse; 127 missing tool; else hadolint's | hadolint, git |
| `squawk.sh` | the migrations' PostgreSQL SQL, or the given files, pass squawk with the project's `.squawk.toml` | `[FILE...]` (from the current folder) | `PROJECT_ROOT`, `SQUAWK_LEGACY_REVISION` (`0001`), `SQUAWK_LEGACY_EXCLUDE` (`prefer-text-field`), `SQUAWK_DB_URL` (`postgresql+asyncpg://`), `SQUAWK_SCRIPT_LOCATION` (`alembic.ini`'s) | 0 clean; 1 findings or no input; 2 misuse; 127 missing tool; else squawk's | squawk; the project's `.venv` with Alembic |
| `oasdiff.sh` | no breaking change in the OpenAPI snapshot, unless labelled. Skips on events other than `pull_request`, and when the base has no snapshot yet | `[BASE REVISION]` (from the current folder) | `PROJECT_ROOT`, `EVENT_NAME` (`pull_request`), `BREAKING_CHANGE_LABEL` (`false`), `OPENAPI_SNAPSHOT` (`frontend-nextjs/lib/api/openapi.json`), `OPENAPI_BASE_SNAPSHOT` (`OPENAPI_SNAPSHOT`; the file's path at the base), `OASDIFF_GUIDE` (`wiki/api-lifecycle.md`) | 0 passed or skipped; 1 breaking or unreadable input; 2 misuse; 127 missing tool; else oasdiff's | oasdiff, jq, git |
| `check-secrets.sh` | Secret templates hold only placeholders (`check_secrets.py`). With no secret file it skips with exit 0, on purpose | none | `PROJECT_ROOT` | 0 clean or skipped; 1 a real value, an unreadable file or a failed run; 2 misuse; 127 no python3 | python3 |
| `lighthouse-collect.sh` | runs `lhci collect`; tries at most twice more, only on Lighthouse's `NO_NAVSTART` error, without the failed try's `.lighthouseci` | `[CONFIG]` (`lighthouserc.json`) | `PROJECT_ROOT`, `CHROME_PATH` | 0 collected; 2 misuse; 127 missing tool; else lhci's | pnpm with the project's `lhci` |
| `lighthouse-assert.sh` | Lighthouse budgets: a miss is a warning, or a failure when the gate is required; no report or a tool error fails. `PROJECT_ROOT` is the frontend folder, after `lhci collect` | `[CONFIG]` (`lighthouserc.json`) | `PROJECT_ROOT`, `LIGHTHOUSE_REPORTS_ARTIFACT` (`lighthouse-reports`), `LIGHTHOUSE_REQUIRED` (off), `GITHUB_STEP_SUMMARY` | 0 met, or advisory findings only; 1 a finding when required, no report or unreadable results; 2 misuse; 127 missing tool; else lhci's | jq, pnpm with the project's `lhci` |
| `retry.sh` | runs one command again, with a time limit for each try. It reads nothing of a project | `ATTEMPTS DELAY TIMEOUT COMMAND [ARG...]` | none | the command's; 2 misuse; 143 or 130 on a signal | timeout |
| `check-pnpm-version.mjs` | the `pnpm` on `PATH` (the project's) is the one in `package.json`'s `packageManager`. `PROJECT_ROOT` is the folder with that file | none | `PROJECT_ROOT`, `PINNED_PNPM_VERSION` | 0 same; 1 differs or unreadable; 2 misuse | node, pnpm |
| `pr-title.sh` | the pull request title is a Conventional Commit; with the breaking-change label it has `!`. The title is never printed | none | `PR_TITLE` and `PR_BREAKING` (`true` or `false`), both required; `GITHUB_STEP_SUMMARY`. It reads nothing of a project | 0 fine; 1 refused; 2 misuse | bash |
| `render-floor.sh` | a render on stdin has at least `MIN` resources. It reads nothing of a project | `MIN [NAME]` | none | 0 enough; 1 too few; 2 misuse or unreadable | grep |
| `rules-test.sh` | the chart's alert and recording rules pass `promtool check rules` and the unit tests in `<chart>/tests/rules`, in both monitoring flavours. The chart holds `ci/identity.yaml`, and no link that leaves it | none | `PROJECT_ROOT`, `CHART` (`charts/app`), and those below | 0 passed; 1 no chart, render, rules or tests; 2 misuse; 127 missing tool; else promtool's | helm, promtool, yq |
| `chart-values.sh` | `helm lint` and `helm template` of the chart with every `values.*.yaml` and `ci/*-values.yaml`; a chart without a `values.<env>.yaml` or with a link fails | none | `PROJECT_ROOT`, `CHART` (`charts/app`), `DEPLOY_RELEASE` | 0 passed; 1 a render or no values file; 2 misuse; 127 no helm | helm |
| `release-name.sh` | prints the release name: `SERVICE_NAME`, else the name in `project.yaml` | none | `PROJECT_ROOT`, `SERVICE_NAME` | 0 printed; 2 no usable name | bash |
| `shell-lint.sh` | shellcheck over every tracked `.sh` and `.bats`; folders off the relaxed list also get the optional checks and shfmt | `[SHELLCHECK]` | `PROJECT_ROOT`, `SHFMT`, `SHELL_LINT_RELAXED` (`scripts/ci/shell-lint-relaxed.txt`) | 0 passed; 1 nothing tracked or a finding; 2 misuse; 127 missing tool | git, shellcheck, shfmt |
| `project-bats.sh` | the bats files of each folder pass; `infra/security/local/tests` with `LIB_TS=0`. No bats file at all is a warning | `FOLDER...` | `PROJECT_ROOT` | 0 passed or none; 2 misuse; else `run-bats.sh`'s | bats |
| `kind-dast.sh` | the ZAP baseline of the app at `DAST_TARGET_URL`, an address of this machine; the project's `ci-kind-dast` runs it | none | `DAST_TARGET_URL`, `DAST_OUTPUT_DIR` (both required) | 0 no finding; 1 findings or a ZAP error; 2 misuse; 3 nothing scanned; 127 missing tool | docker, curl, jq, yq |
| `run-bats.sh` | bats files side by side, one process for each file or `# bats-group:` | `[-j JOBS] PATH...` (from the current folder) | none | 0 passed; 1 failed or no test; 2 misuse; 127 no bats | bats |
| `kubeconform.sh` | every render of the chart, the bootstrap and the two manifest folders is valid, strictly and offline. The CRD schemas are the chart's `ci/crds`. A link that leaves the chart is refused | none | `PROJECT_ROOT`, `CHART` (`charts/app`), `BOOTSTRAP_SCRIPT` (`scripts/k8s-bootstrap.sh`), `SECRETSTORE_DIR` (`deploy/external-secrets`), `CLOUDFLARED_DIR` (`deploy/cloudflared`), `RENDER_FLOOR` (`27`), `DEPLOY_RELEASE`, and those below | 0 valid; 1 a render, a schema or a missing folder; 2 misuse or unreadable `project.yaml`; 127 missing tool | helm, kubeconform, yq, python3 |
| `kube_schemas.py` | `core`: schemas from the OpenAPI spec. `crds fetch`, `generate`, `check`: the CRD schemas in `<chart>/ci/crds` match the sources in its `sources.tsv` | `core SPEC OUTDIR` or `crds fetch\|generate\|check` | `PROJECT_ROOT`, `CHART` (`charts/app`), `CRD_DIR`, `CRD_SOURCES`, `CRD_CACHE` (`.tools/crd-sources` here) | 0 done; 1 difference, no or bad source, failed download; 2 misuse | python3; PyYAML for `generate` and `check` |

### Settings of the chart gate

Paths are relative to `PROJECT_ROOT`. A `..._SET` value is one `helm --set` list (`k=v,k=v`); given empty, it adds no flag.

| Setting | Script | Default | What it is |
|---|---|---|---|
| `CHART` | kubeconform, rules-test, kube_schemas | `charts/app` | the chart's folder |
| `BOOTSTRAP_SCRIPT` | kubeconform | `scripts/k8s-bootstrap.sh` | the admin bootstrap, run with an environment's name |
| `BOOTSTRAP_GMP_ENV` | kubeconform | `prod` | the environment of the bootstrap with the GMP ClusterRules |
| `SECRETSTORE_DIR` | kubeconform | `deploy/external-secrets` | the `secretstore-*.yaml` manifests; given empty: off, and the output says so |
| `CLOUDFLARED_DIR` | kubeconform | `deploy/cloudflared` | the tunnel's manifests; given empty: off, and the output says so |
| `RENDER_FLOOR` | kubeconform | `27` | the least resources of the default render |
| `DEPLOY_RELEASE` | kubeconform | the name in `project.yaml` | the release name |
| `K8S_VERSION` | kubeconform | the pinned one | `N.N.N`; `tools/pins.tsv` must hold its `k8s-openapi` row (today only the default has one) |
| `CHART_MONITOR_SET` | kubeconform | `monitoring.serviceMonitor=true,monitoring.prometheusRule=true` | turns the monitors on |
| `CHART_GMP_SET` | kubeconform, rules-test | `monitoring.flavour=gmp,monitoring.gmp.clusterRules.enabled=true` | chooses the gmp flavour |
| `CHART_FEATURE_SET` | kubeconform | the template chart's optional objects (in the script) | the render with every optional object |
| `CHART_PROXY_SET` | kubeconform | the Cloud SQL Auth Proxy values (in the script) | the proxy render |
| `CHART_RULES_SET` | rules-test | `monitoring.prometheusRule=true,monitoring.alerts.certificateExpiry.enabled=true` | turns the rules on |
| `RULES_TEST_RELEASE` | rules-test | `svc` | the release the test files' series use |
| `RULES_TEST_NAMESPACE` | rules-test | `app` | their namespace |

A render, a manifest or a bootstrap output without any resource fails.

`scripts/lib/` holds what the scripts source.

## Which jobs a pull request starts, nested actions and pins

These work on the project in `PROJECT_ROOT` (default: the current folder) too.

| Script | What it decides | Arguments | Environment (default) | Exit codes | Tool |
|---|---|---|---|---|---|
| `scripts/ci/changes.sh` | a `name=true` or `name=false` line for each name of the project's `.github/changes.yml`, from the changed paths (below). `PROJECT_ROOT` is the top folder of its repository | `BASE HEAD`, or `--all` | `PROJECT_ROOT` | 0 done; 1 git, the filter file or a pattern; 2 misuse or no commit; 127 missing tool | git, grep, jq, the pinned yq |
| `scripts/ci/nested-actions-check.sh` | every action that a pinned action calls, at any depth, is in the caller's allow-list. No script of the project runs | none | `PROJECT_ROOT`, `ALLOWED_ACTIONS_FILE` (required), `GITHUB_TOKEN` (optional, to raw.githubusercontent.com and, when that is busy, api.github.com only; no redirect is followed) | 0 covered; 1 not listed, empty list, unreadable or a failed fetch; 2 misuse; 127 missing tool | the pinned yq, curl |
| `scripts/ci/workflow-lint.sh` | actionlint or zizmor, with this repository's configuration, over the files that `scan_guard.py` listed | `actionlint\|zizmor LIST_DIR` | `EXPECTED_FILES` (none: no file is an error), `GH_TOKEN` (zizmor) | 0 clean; 1 not linted; 2 misuse; else the linter's | the pinned actionlint, shellcheck, zizmor |
| `scripts/pins-refresh.sh` | the recorded checksums and versions match the vendors (below) | `[--check] [--base REF] [name...]` | `PROJECT_ROOT`, the settings below, `GITHUB_TOKEN` (api.github.com only) | 0 match; 1 a difference, an error or no pin at all; 2 misuse; 127 missing tool | python3 3.11+, uv to rewrite a lock |

### The filter file of `changes.sh`

```yaml
backend:
  patterns: ['^(src/|tests/)']
docs:
  on_delete: true            # also when any file is deleted or renamed
  patterns:
    - '^docs/'
    - '\.md$'
```

A name is `[a-z][a-z0-9_]*`. A pattern is a `grep -E` pattern, matched against each changed path as a whole (a newline in
a name does not split it). A moved file counts with both names. The file is read from `BASE`. A diff that touches it,
or a `BASE` without it, answers true for every name of `HEAD`'s file and of `BASE`'s.

A pull request can be moved to another base branch, and it keeps the results of its jobs. Pass the base commit only for
a pull request to `main` and use `--all` for another base, or run the workflow on `edited` too.

### The allow-list of `nested-actions-check.sh`

One pattern a line, as in the repository's Actions settings. An action is allowed only by its own line
`OWNER/REPO[/PATH]@*`; other forms allow nothing. A link under `.github/workflows` or `.github/actions` is refused.
In another repository's file `$/PATH` is that repository at the same commit, and needs its line too.
A project that calls the shared workflows copies the lines of [`policy/caller-actions.txt`](../policy/caller-actions.txt),
at the version it calls: a test keeps that file equal to what the workflows reach.
A shared workflow called [by tag](#the-shared-workflows-by-tag) is read at that tag, and its own `./` and `$/` calls
mean the same tag. A step's `uses: ./PATH` is followed wherever the folder is; it needs an `action.yml` or `action.yaml`, behind no link and
inside the project.

### The settings of `pins-refresh.sh`

| Setting (default) | What is checked |
|---|---|
| `PINS` (`tools/pins.tsv`) | each row's sha256 against its vendor; the source of each name is `SOURCES` in the script |
| `SECURITY_CONFIG` (`infra/security/config.yaml`) | each scanner release still has a checksum; a `tools_pip` version equals its lock's |
| `REQS` (`tools/requirements`) | every hash of every lock is on PyPI, and its file is 7 days old |
| `MISE_TOML`, `MISE_LOCK` (`mise.toml`, `mise.lock`) | the lock follows the config, from the right origin; every sha256 against its vendor (below) |
| `CRD_SOURCES` (`charts/app/ci/crds/sources.tsv`) | the sha256 of each CRD file |
| `PNPM_DOCKERFILE`, `PNPM_DOCKERFILE_ASTRO` (`Dockerfile.frontend`, `Dockerfile.frontend-astro`) | the image's pnpm follows mise and the release |

A default that is not there is printed as `not checked`. A setting that names nothing, a link or a path outside the
project is an error. A url must be exactly the vendor's address for the row's version (`SOURCES`; for the CRD files
`CRD_SOURCE_URLS`, which binds each name to a repository), or the run stops before any request. `mise.lock` holds one
entry for each tool and every platform table in it is checked; `linux-x64` must be in `lockfile_platforms`. A package is
in a requirements lock once. `--check` writes nothing and runs nothing of the project; without it a lagging
`mise.lock` is rewritten by the project's `scripts/tools.sh mise lock`.
`mise.toml` may hold only the settings and options the check knows: a setting such as `url_replacements` would send
every download to another server. A new one is first added to `CONFIG_SETTINGS` or `CONFIG_OPTIONS` in `pins_refresh.py`.

Each sha256 of `mise.lock`, of every platform, is compared by its url: `github:` tools with the vendor's checksum file;
helm, kubectl and node with the file on the vendor's site; another release asset with the digest GitHub lists. An asset
without a digest is printed as `not compared`; an asset the release does not list, or an unknown origin, is a fault.
A tag archive is downloaded and hashed. The release digests are api.github.com requests: set `GITHUB_TOKEN`.

Not every download has a vendor checksum: Kubescape's framework files, the spec and the CRD files have no vendor checksum and are hashed
on download; `squawk` publishes none, so its lock holds the digest GitHub computes; `uv` verifies Python itself.

This repository checks its own pins: CI's `pins` job for the rows a pull request to `main` changes, every row on a push
to `main`, for a pull request to another branch and once a week (`.github/workflows/pins.yml`).

The same job runs `scripts/locks-check.sh` on every run: each `tools/requirements/*.txt` must resolve with its hashes,
from wheels only, for the Python of `tools/pins.tsv` (`pyyaml.txt` also for the machine's `python3`). Nothing is
installed. A lock without a `==` row fails. It takes no argument and needs `uv` and the network. Exit codes: 0 resolves; 1 a lock does not, or there is
none; 2 misuse; 127 missing tool. With `PROJECT_ROOT` it resolves that project's locks, for its Python when its
`tools/pins.tsv` names one.

## The image and release scripts

They work on the project in `PROJECT_ROOT` (default: the current folder): each runs there, so relative paths in
arguments and variables count from it. A `PROJECT_ROOT` that is no folder is exit 2. They put the pinned tools of this
repository first on `PATH`; docker and git are the machine's.

| Script | What it decides | Arguments | Environment (default) | Exit codes | Tool |
|---|---|---|---|---|---|
| `.github/scripts/container_matrix.py` | the build matrix, the version and the image tag from the project's manifest, which it checks first | `--matrix`, `--deploy-matrix --select IDS`, `--dump` or `--entry JSON`; `--no-images`, `--root`, `--config` | `PROJECT_ROOT`; `GITHUB_REF_NAME`, `GITHUB_REF_TYPE`, `GITHUB_SHA`, `GITHUB_REPOSITORY_OWNER`, `GITHUB_REPOSITORY` (required for a matrix); `BUILD_ARM64`, `GITHUB_OUTPUT`, `HEALTHCHECK_EXEMPT_IDS` (none), `ALLOWED_RUNNERS` (`ubuntu-24.04 ubuntu-24.04-arm`), `ALLOWED_REPOSITORY_PREFIX` (`ghcr.io/<owner>/`) | 0 done; 2 misuse or refused input | python3 with PyYAML, git |
| `infra/security/local/verify-base-images.sh` | every distroless base has the vendor's signature, every other base is on the unsigned list beside the script | `[--list] [Dockerfile...]` (default: every tracked one) | `PROJECT_ROOT`, `COSIGN` (`cosign`), `BASE_IMAGES_UNSIGNED` (`unsigned-base-images.tsv` here), `BASE_IMAGES_ATTEMPTS` (`3`), `BASE_IMAGES_BACKOFF` (`5`) | 0 passed; 1 policy; 2 misuse; 3 could not check; 127 no cosign | cosign, git |
| `scripts/ci/build-image.sh` | builds one matrix entry into the local daemon: no push, login or cache | `<entry-json> <tag>` | `PROJECT_ROOT`; `SOURCE_URL`, `VCS_REF`, `VCS_BRANCH` (required); `PLATFORM` (the daemon's) | 0 built; 1 unset variable or unusable entry; 2 misuse or refused entry; 127 missing tool; else docker's | docker, git, jq, python3 |
| `scripts/ci/image-checks.sh` | a built image runs as a non-root number, has no shell if distroless, becomes healthy and has the OCI labels | `[--strict] <image-id> <image-ref>` | `PROJECT_ROOT`, `IMAGE_CHECKS_MANIFEST` (the project's manifest), `IMAGE_CHECKS_POLL` (`1`), `HEALTHCHECK_EXEMPT_IDS` (none) | 0 passed; 1 a failed check or a refused manifest; 2 misuse; 127 missing tool; 130, 143 on a signal | docker, yq, tar, python3 |
| `scripts/ci/grype-findings.sh` | prints a Grype report's counts and blocking findings. No gate: it never fails on findings | `REPORT CONFIG TITLE` | `PROJECT_ROOT` | 0 printed, also with no report file; 1 unreadable input or no `matches` array; 2 misuse; 127 missing tool | jq, yq |
| `scripts/chart_libraries.py` | every chart's dependencies are the committed packages that their release signed ([Use a chart library](#use-a-chart-library)) | none | `CHART_DIRECTORY` (optional), `EVENT_NAME`, `BASE_SHA`, `BASE_REF`, `DEFAULT_BRANCH` | 0 passed; 1 refused | python3 with PyYAML, curl, cosign, git |
| `scripts/ci/chart-release.sh` | packages the release chart without a download, and checks the package before its push | `package DIR NAME VERSION OUT`, `check FILE NAME VERSION SHA256` | `YQ_BIN` (`yq`), `KEEP_APP_VERSION` (`false`; `true` leaves `appVersion`) | 0 done; 1 refused; 2 misuse | helm, yq, tar |
| `scripts/release/push-chart.sh` | pushes a packaged chart, up to 4 attempts; prints the digest | `PACKAGE oci://HOST/PATH` | `PROJECT_ROOT`, `HELM_REGISTRY_CONFIG` (the credentials), `PUSH_CHART_WAIT_SECONDS` (`10 30 60`), `PUSH_CHART_GUIDE` (`wiki/releasing.md, The chart`) | 0 pushed; 1 refused or no digest; 2 misuse; 127 no helm | helm |

### The image manifest

`.github/container-images.yml` stays in the project. A pull request controls it, so `container_matrix.py` checks all of
it before any script uses it: a link or path that leads out of the project, an unknown key or a missing or empty list
fails, as does a key given twice. A project without images says so: `--no-images` (the matrix is then empty, and the caller skips the image jobs).

| Key | Rule | Default |
|---|---|---|
| `schema_version`, `version` | information only | none |
| `runners` | platform to runner label, only labels of `ALLOWED_RUNNERS` | required |
| `images[].id` | `[a-z0-9][a-z0-9-]*`, unique | required |
| `images[].repository` | an image name under `ALLOWED_REPOSITORY_PREFIX` after `${OWNER}`, `${REPO}`, `${VERSION}` | required |
| `images[].dockerfile` | a regular file git tracks at that path, named like a Dockerfile or Containerfile, outside `tests/` | required |
| `images[].context`, `dockerfile_context` | an existing folder of the project | `.` |
| `images[].build_args` | names to one-line strings; no `BUILDKIT_*`, `TARGET*`, `BUILDPLATFORM`, `BUILDOS`, `BUILDARCH`, `BUILDVARIANT` | none |
| `images[].platforms` | `linux/amd64`, `linux/arm64` | `[linux/amd64]` |
| `images[].distroless` | `true`: no shell, package manager or fetcher | `false` |
| `images[].run_env` | environment of the health-check container | none |
| `images[].run_args` | only `--read-only`, `--init`, `--tmpfs`, `--cap-drop`, `--memory`, `--cpus`, `--shm-size`, `--pids-limit` | none |
| `images[].healthcheck_exempt` | a reason; only for an id the caller names in `HEALTHCHECK_EXEMPT_IDS` | none |

The health check uses the image's own `HEALTHCHECK`, so no port or probe path is set anywhere.

The unsigned list beside `verify-base-images.sh` holds bases that ship in an image. A project with another one (a CI
replay runner, say) passes its whole list in `BASE_IMAGES_UNSIGNED`.

## The scanner scripts

Call them only through `infra/security/run.sh SCRIPT [ARG...]`. The project is `PROJECT_ROOT` (default: the current
folder); the script runs there, so relative paths in arguments and variables count from it. `-h` behind a script's
name prints its arguments and variables.

```bash
PROJECT_ROOT=../service bash infra/security/run.sh sbom-generate.sh -q
```

| Script | What it does | Tools |
|---|---|---|
| `sbom-generate.sh` | SBOMs of the images in `image.services`, or of project folders | syft, jq, yq |
| `scan-vulnerabilities.sh` | scans the SBOMs; fails at `policy.fail_level` | grype, jq, yq |
| `scan-licenses.sh` | checks the SBOMs against the license policy | grant, jq |
| `generate-vex.sh` | an OpenVEX document from the Grype reports | jq |
| `check-ci-hardening.sh` | lints the project's workflows and actions | python3 with PyYAML |
| `tools-install.sh` | downloads a release of a scanner and checks its checksum | curl |
| `verify-image-digest.sh` | an image reference has the digest captured at build | none |
| `scan-osv.sh` | known vulnerabilities and malicious packages in the lockfiles | osv-scanner, jq |
| `scan-iac.sh` | misconfigurations in Terraform, CloudFormation, Kubernetes files and rendered Helm charts | checkov, helm, jq, python3 |
| `scan-k8s.sh` | manifests and charts (rendered as `scan-iac.sh` renders them, with `ci/identity.yaml` and `ci/scan-iac.yaml`) against the NSA-CISA and MITRE frameworks, without a network | kubescape and its framework files, helm (with a chart), jq, python3, yq |
| `scan-malware-heuristic.sh` | direct dependencies whose name imitates a known package | guarddog, git, jq, python3, yq |
| `scan-dast.sh` | the OWASP ZAP baseline against a running app | Docker, curl, jq |

`run.sh` exits with the script's code; 2 for misuse, a `PROJECT_ROOT` that is no folder, or a configuration file that
is missing, unreadable or invalid; 127 for a missing tool (`yq` is always needed: without it the scripts would read
an empty configuration and drop rules without a word). TERM, INT, HUP and QUIT reach the script and its children. A
script gets no terminal input.

`run.sh` needs `yq`, `jq` and `realpath`. `make tools` provides `yq`, `jq`, `cosign` and PyYAML (`.tools/venv`, used for the lint); `run.sh` puts them first on
`PATH`. syft, grype, grant, osv-scanner and kubescape come from `tools-install.sh`, with the versions under `tools` in
`infra/security/config.yaml`:

```bash
bash infra/security/run.sh tools-install.sh syft "$(yq -r .tools.syft infra/security/config.yaml)" "$PWD/.tools/bin"
```

(Run from this repository's root, so `$PWD/.tools/bin` is the folder `run.sh` searches first.)

Checkov and GuardDog are Python packages. After `make tools`, each gets a folder of its own in `.tools`, from a lock file
with hashes (`tools/requirements/checkov.txt` and `guarddog.txt`):

```bash
bash scripts/tools.sh checkov
bash scripts/tools.sh guarddog
```

`bash scripts/tools.sh pip-audit` does the same for the audit of the advisory scanners.

Kubescape's frameworks and control inputs are three pinned files (`kubescape-*` in `tools/pins.tsv`, one release of its
regolibrary). `scan-k8s.sh` checks their sha256 at every run; a missing file is exit 127, another content exit 2:

```bash
bash scripts/tools.sh kubescape
```

A script that uses syft, grype, grant, osv-scanner, checkov, kubescape or guarddog runs only when the one on `PATH`
reports the pinned version, else exit 127 with both versions (also with `DRY_RUN=true`: the scripts scan all the same).

Renovate raises the pins in `config.yaml` (the two regex managers in `renovate.json`). No checksum of these tools is
in this repository: `tools-install.sh` reads the release's own checksum file, so a version bump needs no second edit.
The DAST image's digest changes with its tag, by Renovate. For a new regolibrary release Renovate raises the version in
`tools/pins.tsv`; put it into the three addresses and write the three new sha256 by hand. A new version of Checkov or GuardDog needs its lock file
compiled again; a test compares the two:

```bash
for tool in checkov guarddog; do
  printf '%s==%s\n' "$tool" "$(yq -r ".tools_pip.$tool" infra/security/config.yaml)" |
    .tools/bin/uv pip compile --universal --python-version 3.13 --generate-hashes --no-header - -o "tools/requirements/$tool.txt"
done
```

### The five scanners in local/

`scan-osv.sh`, `scan-iac.sh`, `scan-k8s.sh`, `scan-malware-heuristic.sh` and `scan-dast.sh` take one argument, the output
folder (default: `SEC_OUTPUT_DIR`, else `output.base`). Each writes a folder of its own there (`osv`, `iac`, `k8s`,
`malware-heuristic`, `dast`) with `report.json` and a SARIF file, `<folder>.sarif`. The SARIF has no run when the scan
left something out, also when it has findings: an upload would close the open alerts of what was not read. The findings
are then in the scanner's own reports in that folder.

| `status` in `report.json` | Meaning | Exit code |
|---|---|---|
| `GREEN` | everything was scanned, nothing found | 0 |
| `RED` | findings | 1; with `SCAN_ADVISORY=1` it is 0, or 3 when something was not read |
| `ERROR` | the tool failed, left no readable result or could not reach its database | 1 |
| `INCOMPLETE` | no finding, but not everything was read; `unscanned` lists it | 3 |
| `SKIPPED` | nothing to scan (or no Helm for a chart, an app that does not start or answer for ZAP) | 3 |

Exit 2 is misuse, or a file of the project that would steer the scanner. `SCAN_ADVISORY` changes findings only: a scan
that did not happen, or not completely, never passes.

`unscanned` lists what a scan left out, and the first ones are in the log:

- all four file scanners: a `node_modules` folder that holds files git tracks
- OSV: a lockfile that it cannot read, and a link with the name of a lockfile
- Checkov: files that it drops, `.tofu` and `.tf.json` files, `.tf` files with a resource when it wrote no Terraform
  result (it also writes none when it has no check for any of the resources), and in a hidden folder Terraform files,
  templates and every YAML or JSON file with `apiVersion` and `kind`, or that does not parse (a
  `devcontainer.json` with comments too: name it under `exceptions.checkov_paths`)
- Kubescape: files that it cannot read, a chart or a nested kustomization that does not render
- GuardDog: a package that is not from the registry, and every setting in a manifest that could bring in another one

| Variable of the caller | For | Default |
|---|---|---|
| `SCAN_ADVISORY` | findings of a complete scan exit 0 | off |
| `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` | OSV's database | `.tools/cache/osv` of this repository |
| `KS_CACHE_DIR` | Kubescape's own cache; the frameworks do not come from it | `.tools/cache/kubescape` of this repository |
| `KUBESCAPE_VERBOSE` | `1` prints the failed controls of each resource | off |
| `SECURITY_GUARDDOG_TIMEOUT_SECONDS` | time limit per package | `120` |
| `DAST_TARGET_IMAGE` | the app image that `scan-dast.sh` starts | none: SKIPPED |
| `DAST_TARGET_RUNNING` | `true` scans what already runs at `DAST_TARGET_URL` | `false` |
| `DAST_TARGET_URL` | the address to scan | `http://localhost:8000` |
| `DAST_PORT`, `DAST_CONTAINER_PORT` | the port on this machine (127.0.0.1) and in the container | `8000`, `8000` |
| `DAST_CONTAINER`, `DAST_ZAP_CONTAINER` | names of the two containers | `dast-target`, unnamed |
| `DAST_HEALTH_PATH` | path of the health check | `dast.health_path` of the project |
| `DAST_HEALTH_RETRIES`, `SECURITY_DAST_HEALTH_DELAY_SECONDS` | attempts, and seconds between them | `30`, `2` |
| `DAST_ZAP_IMAGE` | another ZAP image | `dast.zap_image` here |
| `DAST_SARIF_LOCATION` | the file of the project that the ZAP alerts point at | `infra/security/config.yaml` |

What a file of the project can do to each scan:

| Scan | Allowed, and named in the output | Refused (exit 2) or without effect |
|---|---|---|
| OSV | `exceptions.osv` | an `osv-scanner.toml` is refused; a `.gitignore` hides nothing; a `pom.xml`'s registries are not asked |
| Checkov | `exceptions.checkov`, `exceptions.checkov_paths`, inline skips, a chart's `ci/scan-iac.yaml` with the keys it sets | a `.checkov.yaml` or `.yml` at the root is refused: it can run code. A chart with a link that leaves it, or whose `Chart.yaml` is a link, is refused: Helm would read the file |
| Kubescape | `exceptions.kubescape`, a `.kubescapeignore` at the root | a kustomization that names anything but a plain path of a file of the project (below), a chart with a link that leaves it or whose `Chart.yaml` is a link, a manifest that is a link out of the project and a `.kubescapeignore` that is a link are refused; skip annotations have no effect |
| GuardDog | nothing | another package index, a URL, a path, a Git source, a pip option that is not known as harmless, a requirements file in another encoding than UTF-8 and a quoted `.npmrc` key are listed as not scanned; pnpm's and npm's overrides are not read |
| ZAP | `dast.health_path`, a plain path | the image, the address and the ports are the caller's only |

**A chart that shares files through a link** (`charts/common -> ../../common`) is refused with exit 2, by both scans and
by the chart gate. Release the shared chart as a library and depend on it
([Use a chart library](#use-a-chart-library)); a `file://` dependency is refused.

**A kustomization** is checked before Kubescape starts, since Kustomize fetches a git address or a URL wherever it takes
a path:

- Every path is a plain relative one, of a file or folder that is there, in the project and outside `node_modules`. No
  address, `?`, `:`, `//` or `.git`.
- A first part with a dot is a host name for Kustomize, also when there is such a folder: write `./v1.2/base`.
- A key that the check does not know, a key given twice, a merge key (`<<`), a linked kustomization file and a folder
  under `generators`, `transformers` or `validators` are refused.

Also refused: a path that goes through a link and back (`link/..`), `helmCharts` in a kustomization (it runs Helm), and two
kustomization files in one folder.

Behind this check, Kubescape runs with `git`, `ssh`, `curl`, `wget`, `hg` and `helm` replaced by programs that fail, and
with every proxy set to a closed port. A call of one of them refuses the whole result.

Exceptions are lists in the project's `infra/security/config.yaml`. Each entry has an exact id or path, and a reason:

```yaml
exceptions:
  osv: [{id: GHSA-xxxx-xxxx-xxxx, reason: "no fix, the code path is not used"}]
  checkov: [{id: CKV_K8S_11, reason: "no CPU limit by design"}]
  checkov_paths: [{path: deploy/policies/tests, reason: "test resources, never deployed"}]
  kubescape: [{id: C-0270, reason: "no CPU limit by design"}]
```

#### A Kubescape exception for named resources

A Kubescape entry without `resources` excepts its control for every resource. With `resources` it counts only for the
ones named, and the control is still reported for all others:

```yaml
exceptions:
  kubescape:
    - id: C-0015
      reason: "the deployer's Role reads Helm's release Secrets"
      resources:
        - {kind: Role, name: bootstrap-deployer, namespace: my-app}
```

- `kind` and `name` are required, and compared exactly, case included. `namespace` is optional: **without it the entry
  counts in every namespace**, and for a resource that has none.
- A name is as Kubernetes allows it: a DNS subdomain, for a Role or ClusterRole any name without `/`, `%` and control
  characters (`system:metrics` is one). A namespace is a DNS label. There are no wildcards: `*` in the name of a Role is
  only that character. An empty list or another key is refused (exit 2).
- `namespace` is the one of the scanned render, which can differ from the cluster's: a chart is rendered with its default
  values and its `ci/identity.yaml`. A render with an empty release gives namespaces such as `-dev`, which no entry can
  name: leave `namespace` out then. `kubescape.json` of the scan has each finding's resource in `resourceID`.
- **For a finding about rights, name the Role or ClusterRole.** Kubescape reports it for a subject, with the binding and
  the role beside it. The entry counts for that role, whoever is bound to it. `RoleBinding`, `ClusterRoleBinding`,
  `ServiceAccount`, `User` and `Group` are refused, in any letter case: such an entry would also cover a role bound
  later.
- The same holds for any finding that lists several objects: naming one of them excepts it.
- A named resource that excepts no finding is warned about in the log. The scan does not fail for it.

### What a project may override, and what not

| What | A project's file | How it applies | Caller's variable |
|---|---|---|---|
| settings | `infra/security/config.yaml` | merged over the defaults: maps key by key, a list as a whole | `CONFIG_FILE`, in the place of the project's file |
| license policy | `infra/security/grant.yaml` | replaces the default as a whole | `GRANT_CONFIG` |
| Grype policy | `infra/security/grype.yaml` | replaces the default as a whole | `GRYPE_CONFIG` |
| reviewed `not_affected` list | `infra/security/local/vex-not-affected.json` | replaces the default (empty) | `VEX_NOT_AFFECTED_LIST` |

- `tools`, `tools_pip` (versions) and `dast.zap_image` (the image and its digest) always come from this repository.
  Another value in the project is ignored, and the output names it.
- `run.sh` says which file it uses for each, and every `policy` value of the project that differs from the default.
  A variable that is set must name a file, else the run fails; empty counts as set.
- A `license.policy_file` in the configuration wins over both `grant.yaml` files. It is one line that names a readable
  YAML mapping inside the project, else exit 2. `GRANT_CONFIG` is always set, so licenses are never only listed
  because of the configuration (`-L` does that).
- The defaults name no service (`image.services`), no project folder (`paths.projects`), no health route
  (`dast.health_path`), no excepted package and no exception of a scan. A project that scans images lists its services.

### What run.sh checks in a project

A pull request controls every file of the project; the workflow's variables and arguments are trusted. Each of these
is exit 2:

- A project file (configuration, policy, list, sourced file) that leads out of the project through a link or a path.
- `image.services`: each entry has its own `name` (letters, digits, `_`), an `env_var` `<ID>_IMAGE` and, if set, a
  `docker_env_var` `<ID>_IMAGE_DOCKER`. `<ID>` is capitals, digits and `_`, and no variable starts with `SYFT_`,
  `GRYPE_`, `GRANT_`, `LD_`, `GIT_`, `SEC_`, `BASH_`, `DOCKER_`, `RUNNER_`, `GITHUB_` or `ACTIONS_`.
- **Results are never committed.** A file that Git tracks at `scan.env`, `image-digests.env` or `image-ref.txt`, or in the
  folder of the results (`output.base`, or what the caller names), fails: only a run may write there, and a commit could
  bring a forged SBOM or the name of another image. A committed link or a submodule on the way there fails too. On GitHub the job needs
  a Git checkout: in a container, install Git before `actions/checkout`.
- `output.base` and `paths.projects` stay inside the project, and the output names them, `image.services` and a changed
  `sbom.enable`. With every kind of SBOM off, `sbom-generate.sh` fails.
- The files that `sbom-generate.sh` and `generate-vex.sh` source (`image.env_file`, `image.digest_file`, `-s`, `-d`,
  their arguments, `SCAN_ENV_PATH`, `DIGEST_ENV`, else `scan.env` and `image-digests.env`) hold only blank lines,
  `#` comments and these lines, without quotes, spaces or `export`. The message names the file and the line number.
  A name without `/` that is also a file on `PATH` is refused.

  | Line | Value (may be empty) |
  |---|---|
  | `<ID>_IMAGE=` | letters, digits, `@ : . _ / + -`, starting with a letter or digit |
  | `<ID>_IMAGE_DOCKER=` | `docker:` and then the same |
  | `<ID>_IMAGE_DIGEST=` | `sha256:` and 64 hex digits |

- `exceptions` holds the four lists above and nothing else: no wildcard, no id list in one entry, no path that is
  missing or leads out, no entry without a reason.
- A Grype configuration that the project can write (its `grype.yaml`, or a relative or in-project file named by
  `GRYPE_CONFIG` or `-c`) holds only `ignore`, `fail-on`, `only-fixed` and `add-cpes-if-none`. Each `ignore` entry
  and a higher `fail-on` loosen the scan: that the project's file is used is named in the output.

The scanners read no other configuration: Syft gets `SYFT_CONFIG` (the file `syft.yaml` here, or the caller's),
Grype gets `GRYPE_CONFIG`, and `grant check -c` reads only its policy. A project's `.syft.yaml`, `.grype.yaml` or
`.grant.yaml` is named as ignored. Grype's database is in `.tools/cache/grype/db` of this repository unless the caller
sets `GRYPE_DB_CACHE_DIR`; a workflow that caches the database sets it.

### The eight are frozen

`_helpers.sh`, `sbom-generate.sh`, `scan-vulnerabilities.sh`, `scan-licenses.sh`, `generate-vex.sh`,
`check-ci-hardening.sh`, `tools-install.sh` and `verify-image-digest.sh` are the template's, byte for byte:
services that took over the template carry the same files, and they are the reviewed supply-chain contract.
`infra/security/frozen.sha256` holds their checksums and `tests/test_frozen.py` compares them. Change behaviour in
`run.sh`, not in them. shellcheck reads them; shfmt does not (their layout stays). `ci_hardening_lint.py` and
`sample-vex.json` came along unchanged, but are not on the list.

## The setup actions

Both are composite actions, used as `$/.github/actions/<name>` from a workflow of this repository.

| Action | What it does | Inputs (default) | Outputs |
|---|---|---|---|
| `setup-python` | Python, the project's pinned uv, `uv lock --check` and `uv sync --locked` into `.venv`; caches the uv cache by `uv.lock` | `python-version` (`3.13`), `project-root` (`.`) | none |
| `setup-node` | the Node version of `mise.toml`, the project's pinned pnpm, a check of that version and `pnpm install --frozen-lockfile`; caches the pnpm store by the lockfile | `directory` (`frontend-nextjs`), `project-root` (`.`) | `node-version` |

The pinned pnpm always runs: `setup-node` sets `pnpm_config_pm_on_fail=ignore` for its own steps and, through
`GITHUB_ENV`, for the job's later steps. Without it pnpm fetches and runs the version that `packageManager` or
`devEngines` names.

A cache is restored everywhere and saved only on a push to `main`.

The project is the contract. Below `project-root` it holds:

- `scripts/tools.sh`, whose `install uv` and `install pnpm` put verified copies into `.tools/bin`.
- `mise.toml` with the lines `"core:node" = "<version>"` and `"aqua:pnpm/pnpm" = "<version>"`, and `mise.lock` for
  pnpm's checksum.
- `uv.lock` (and `pyproject.toml`) for `setup-python`.
- in `<directory>`: `package.json` with `packageManager: pnpm@<version>`, the same version as in `mise.toml` (the
  check fails otherwise), and `pnpm-lock.yaml`.
- a pnpm store in `.tools/pnpm/store` (`storeDir` in `pnpm-workspace.yaml`).

## Rules for workflows and actions

`scripts/check_workflows.py` reads every workflow and composite action and fails on:

- **a.** A step that uses an action by a tag, a branch or a short commit. Use the full commit with a `# vX.Y.Z`
  comment. An action of this repository is `$/.github/actions/<name>`, and that folder holds its `action.yml`; no
  other `$/` path is accepted. A `docker://` image needs its sha256 digest, also as the
  `runs.image` of a Docker action. `./` is refused: in a called workflow it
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

- **g.** A workflow with more than one event under `on:` without [the run-name line](#run-names). Only reported with
  `--pins` and `--project`.

It exits 1 on a problem, and 2 when it finds nothing to read or cannot read a file.

`--pins` checks another repository for rules **a** and **b** only, as [the baseline](#the-baseline) does.

`--root DIR --project` checks another repository (the `workflow-hardening` gate): in **a** an action of the project is
`./PATH`, **b** also takes another repository's workflow at a full commit with its version comment (and the shared
workflows [by tag](#the-shared-workflows-by-tag)), and **c** and **d**
are off. `--files LIST` checks the files of a NUL-ended list instead of those under `.github`.

### The shared workflows by tag

One remote reference needs no commit: a **job's** `uses:` of
`lodestar-platform/pipelines/.github/workflows/NAME.yml@vX.Y.Z`, `NAME` one of `reusable-ci`,
`reusable-build-sign-attest`, `reusable-chart-release`, `reusable-override-report`, `reusable-baseline` and `reusable-labels`, at a final tag (no leading zero,
no suffix). A branch, `v1`, `v1.2`, a release candidate, a short commit, an expression, other capitals, another
repository or workflow, and a step's `uses:` stay refused. Rule **b**, the hardening lint, the nested-actions check
(which reads the workflow and what it calls at that tag) and zizmor's `unpinned-uses` take it: the gate adds a
`ref-pin` policy for each path that the project calls so, unless the base's configuration has one for it.

A job that calls `reusable-build-sign-attest.yml` or `reusable-chart-release.yml`, by such a tag or by a full commit
with its `# vX.Y.Z` comment on the line of the value, may sign. A commit pushed to a fork of this repository looks like
one of ours to the lint; only zizmor's online audit `impostor-commit` sees it. The hardening lint asks of it:

- on the job itself exactly `actions: read`, `contents: read`, `packages: write`, `id-token: write` and
  `attestations: write`;
- no `secrets:` and no secret anywhere in the job;
- a workflow that runs on `push` alone.

It then asks for no signing, verifying, attesting or cache setting of that call: they are the called workflow's. All
else in the release path is judged as before, and a project that calls its own `reusable-build.yml` still shows all
of it. Beside such a call, every own job that holds `packages`, `id-token` or `attestations: write`, or pushes (by
command, `--output type=registry` or `push=true`), shows it too: its own `reusable-chart-release.yml` signs and
verifies in that job. `id-token: write` with an `environment` (a cloud login) and Scorecard's job are not counted.

zizmor's online audit `ref-version-mismatch` stays on: a commit whose comment names a tag that this repository does not
have is a finding. Before the first release there is no such tag.

## Run the checks

```bash
make tools   # once: installs the pinned tools into ./.tools
make check   # everything CI runs
```

One area only: `make workflows-check`, `make scripts-check`, `make python-check` or `make secrets-check`.

## Troubleshooting

### A run ends with "workflow file issue" and no job

- **Symptom:** the project's run fails at once, GitHub says "workflow file issue", and there is no job and no log.
- **Evidence:** seen on 2026-12-24. The call named a commit; it worked while the commit's branch existed and ended this
  way after the branch was deleted.
- **Cause:** a reusable workflow called by commit is found only while that commit is on a branch or a tag.
- **Fix:** name a release tag, `@vX.Y.Z`. For a trial, name a commit that is on `main`.

The same message with no job also comes from a caller that grants fewer permissions than the example above, such as one
without `security-events: write`.

### CodeQL says that every finding counts as new

- **Symptom:** `sast` is red with findings that nobody added, and the summary has "every finding counts as new".
- **Cause:** the default branch has no CodeQL analysis of that language for another commit (404, or "no earlier
  analysis"), or the API refused or failed. The summary holds the reason.
- **Fix:** let the default branch's run finish and upload, even red, then run the pull request again.

### An update of a Python lock is green, but the tool cannot be installed

- **Symptom:** a dependency update passes every check; later `scripts/tools.sh checkov` cannot install a set that fits.
- **Evidence:** Dependabot's asteval 1.0.9 (pull request 12, closed) was green, although checkov 3.4.15 needs
  asteval 1.0.6.
- **Cause:** no job installed or resolved `tools/requirements/*.txt`, and `tools.sh` installs a lock with `--no-deps`.
- **Fix:** the job "Pins against the vendors" now resolves every lock (`scripts/locks-check.sh`). When it is red, do
  not take the single row: compile the lock again, so that the tool's own requirements decide the version.
