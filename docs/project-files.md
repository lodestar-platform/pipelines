# Targets and files a project writes

The shared workflows call these by name, so they are a contract: `scripts/tools.sh` (installs the named tools) and
`mise.toml` with `mise.lock` (their versions), for every job that runs the project's code.

The jobs call `scripts/tools.sh install NAME...` and expect the tools in `.tools/bin`, each checked against a checksum. The
names they ask for by themselves are `uv` (backend), `pnpm` (frontend), `jq` (backend) and `lychee` (documentation); the others are
those you list in the settings below. The refresh of the pins also calls `scripts/tools.sh mise lock`.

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
| `ci-kind-deploy`, the targets of `kind_suites` | `kind` | `standard` (PR: advisory) | no chart: not called |
| `ci-kind-dast` | `dast` | `production` on main | no chart: not called |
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
unseen. The [check of the chart libraries](chart-libraries.md#use-a-chart-library) does: it walks every folder but `.git`, listed ones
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
images](release-images.md#release-the-images), which stops by itself when a required one fails. Without a job of a workflow that calls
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

Group the runs by the pull request's number, as [the example caller](use-shared-ci.md#call-the-shared-ci) does: after a merge `github.ref` of a pull request's event is the
default branch, and an edited title would cancel the run of main.

A run that is not a pull request's is planned only for the default branch, or for a tag whose commit is on it: a check
counts for its commit, so a manual run on another branch could otherwise stand in for the pull request's. For the same
reason a pull request to another branch has to meet the default branch's bar too, and one that is merged is refused.

The planning job takes the base commit of a pull request from GitHub and fetches it when the checkout lacks it.
It sets `paths-unchanged` only on a pull request to the default branch, from the base's `.github/changes.yml`; without
that file or a part's name that part runs. It sets `no-database` when neither the pull request nor its base has
`alembic.ini`. A gate that is `off` inside a workflow that runs all the same runs none of its jobs
([gates.md](gates.md#modes-inside-a-called-workflow)).
