# The gate scripts

Each script in `scripts/ci/` checks the project in `PROJECT_ROOT` (default: the current folder) and finds its own
library and reader beside itself. A `PROJECT_ROOT` that is no folder is exit 2. Run one with `bash <path>`, from a checkout of this
repository at the tag the project calls (`git clone --branch vX.Y.Z https://github.com/lodestar-platform/pipelines`, then `make tools`);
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
| `rules-test.sh` | the chart's alert and recording rules pass `promtool check rules` and the unit tests in `<chart>/tests/rules`, in both monitoring flavours. The chart holds `ci/identity.yaml`, and no link that leaves it | none | `PROJECT_ROOT`, `CHART` (`charts/app`), and [those of the chart gate](chart-gate.md#settings-of-the-chart-gate) | 0 passed; 1 no chart, render, rules or tests; 2 misuse; 127 missing tool; else promtool's | helm, promtool, yq |
| `chart-values.sh` | `helm lint` and `helm template` of the chart with every `values.*.yaml` and `ci/*-values.yaml`; the default values too; a link that leads out of the chart fails | none | `PROJECT_ROOT`, `CHART` (`charts/app`), `DEPLOY_RELEASE` | 0 passed; 1 no chart folder, or such a link; 2 misuse; 127 no helm; else helm's own | helm |
| `release-name.sh` | prints the release name: `SERVICE_NAME`, else the name in `project.yaml` | none | `PROJECT_ROOT`, `SERVICE_NAME` | 0 printed; 2 no usable name | bash |
| `shell-lint.sh` | shellcheck over every tracked `.sh` and `.bats`; folders off the relaxed list also get the optional checks and shfmt | `[SHELLCHECK]` | `PROJECT_ROOT`, `SHFMT`, `SHELL_LINT_RELAXED` (`scripts/ci/shell-lint-relaxed.txt`) | 0 passed; 1 nothing tracked or a finding; 2 misuse; 127 missing tool | git, shellcheck, shfmt |
| `project-bats.sh` | the bats files of each folder pass; `infra/security/local/tests` with `LIB_TS=0`. No bats file at all is a warning | `FOLDER...` | `PROJECT_ROOT` | 0 passed or none; 2 misuse; else `run-bats.sh`'s | bats |
| `kind-dast.sh` | the ZAP baseline of the app at `DAST_TARGET_URL`, an address of this machine; the project's `ci-kind-dast` runs it | none | `DAST_TARGET_URL`, `DAST_OUTPUT_DIR` (both required) | 0 no finding; 1 findings or a ZAP error; 2 misuse; 3 nothing scanned; 127 missing tool | docker, curl, jq, yq |
| `run-bats.sh` | bats files side by side, one process for each file or `# bats-group:` | `[-j JOBS] PATH...` (from the current folder) | none | 0 passed; 1 failed or no test; 2 misuse; 127 no bats | bats |
| `kubeconform.sh` | every render of the chart, the bootstrap and the two manifest folders is valid, strictly and offline. The CRD schemas are the chart's `ci/crds`. A link that leaves the chart is refused | none | `PROJECT_ROOT`, `CHART` (`charts/app`), `BOOTSTRAP_SCRIPT` (`scripts/k8s-bootstrap.sh`), `SECRETSTORE_DIR` (`deploy/external-secrets`), `CLOUDFLARED_DIR` (`deploy/cloudflared`), `RENDER_FLOOR` (`27`), `DEPLOY_RELEASE`, and [those of the chart gate](chart-gate.md#settings-of-the-chart-gate) | 0 valid; 1 a render, a schema or a missing folder; 2 misuse or unreadable `project.yaml`; 127 missing tool | helm, kubeconform, yq, python3 |
| `kube_schemas.py` | `core`: schemas from the OpenAPI spec. `crds fetch`, `generate`, `check`: the CRD schemas in `<chart>/ci/crds` match the sources in its `sources.tsv` | `core SPEC OUTDIR` or `crds fetch\|generate\|check` | `PROJECT_ROOT`, `CHART` (`charts/app`), `CRD_DIR`, `CRD_SOURCES`, `CRD_CACHE` (`.tools/crd-sources` here) | 0 done; 1 difference, no or bad source, failed download; 2 misuse | python3; PyYAML for `generate` and `check` |

`scripts/lib/` holds what the scripts source.

## Which jobs a pull request starts, nested actions and pins

These work on the project in `PROJECT_ROOT` (default: the current folder) too.

| Script | What it decides | Arguments | Environment (default) | Exit codes | Tool |
|---|---|---|---|---|---|
| `scripts/ci/changes.sh` | a `name=true` or `name=false` line for each name of the project's `.github/changes.yml`, from the changed paths ([the filter file](#the-filter-file-of-changessh)). `PROJECT_ROOT` is the top folder of its repository | `BASE HEAD`, or `--all` | `PROJECT_ROOT` | 0 done; 1 git, the filter file or a pattern; 2 misuse or no commit; 127 missing tool | git, grep, jq, the pinned yq |
| `scripts/ci/nested-actions-check.sh` | every action that a pinned action calls, at any depth, is in the caller's allow-list. No script of the project runs | none | `PROJECT_ROOT`, `ALLOWED_ACTIONS_FILE` (required), `GITHUB_TOKEN` (optional, to raw.githubusercontent.com and, when that is busy, api.github.com only; no redirect is followed) | 0 covered; 1 not listed, empty list, unreadable or a failed fetch; 2 misuse; 127 missing tool | the pinned yq, curl |
| `scripts/ci/workflow-lint.sh` | actionlint or zizmor, with this repository's configuration, over the files that `scan_guard.py` listed | `actionlint\|zizmor LIST_DIR` | `EXPECTED_FILES` (none: no file is an error), `GH_TOKEN` (zizmor) | 0 clean; 1 not linted; 2 misuse; else the linter's | the pinned actionlint, shellcheck, zizmor |
| `scripts/pins-refresh.sh` | the recorded checksums and versions match the vendors ([the settings](#the-settings-of-pins-refreshsh)) | `[--check] [--base REF] [name...]` | `PROJECT_ROOT`, the settings below, `GITHUB_TOKEN` (api.github.com only) | 0 match; 1 a difference, an error or no pin at all; 2 misuse; 127 missing tool | python3 3.11+, uv to rewrite a lock |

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
A shared workflow called [by tag](workflow-rules.md#the-shared-workflows-by-tag) is read at that tag, and its own `./` and `$/` calls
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
