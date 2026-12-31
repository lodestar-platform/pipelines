# Changelog

All notable changes to this project, following [Keep a Changelog](https://keepachangelog.com/) format.

---

## [Unreleased]

### Changed

- The messages of the scanner scripts and of the chart push name the new pages of `docs/`, which replace the one long
  `docs/README.md`.

## [1.8.1] - 2026-12-31

### Fixed

- `candidate-run.sh`: a signal during the wait is no longer lost now and then. bash 5.2 could drop one that arrived while
  it read a `$( )`; the waiting loop has none any more.

## [1.8.0] - 2026-12-31

### Added

- **`check-deletions` takes several names in `decommission`** ([docs/README.md](docs/README.md)), separated by spaces, so a change can
  retire a project with two environments or the last project. Each name must still be an app that the change empties, and the
  removals still need the approval. One name works as before; a caller has nothing to do.

## [1.7.0] - 2026-12-31

### Added

- **The tenants' generator** ([docs/tenants.md](docs/tenants.md)): `policy/generate/tenants.py` makes a cluster's tenants, stores,
  image rules and OpenBao entries from the registry of projects and the private values. No workflow calls it yet; a caller has
  nothing to do.
- **Admission: audit mode, fences and a rule without Kyverno** ([docs/admission.md](docs/admission.md)). New options of
  `admission_policy.py`: `--mode audit`, `--unreachable allow`, `--webhook-timeout`, `--only-namespaces`,
  `--namespace-label`, and `--allow-below` / `--allow-image` for a `ValidatingAdmissionPolicy` of the allowed image
  addresses. Without them the output is unchanged; a caller has nothing to do.

## [1.6.0] - 2026-12-30

### Added

- **`AGENTS.md`**: what a coding agent needs in this repository, linked from the README. No change for a caller.
- **The action `check-deletions`** says what a change of rendered manifests deletes, and fails when that needs an
  approval or is never allowed ([docs/check-deletions.md](docs/check-deletions.md#check-what-a-change-deletes)). It is not part of the
  shared CI: a workflow uses it on its own, and one with an Actions allow-list adds
  `lodestar-platform/pipelines/.github/actions/check-deletions@*`.

## [1.5.0] - 2026-12-29

### Added

- **The signed chart libraries are a floor gate of their own.** `chart-libraries`, the job "Chart libraries
  (signatures)" of `reusable-security.yml`, is required in every profile, on pull requests and on main, and runs in
  every project; a project without a chart passes. It has no input, override or `--not-applicable` reason
  ([docs/gates.md](docs/gates.md#the-chart-libraries-gate)).

### Changed

- **The chart library check can turn a caller red that was green**, above all in the profile `lite`, where the gates
  that ran it are advisory or off, and for a workflow that calls `reusable-security.yml` itself. It walks every folder
  but `.git`, so a `Chart.yaml` in a folder of `manifest_folders`, such as a test fixture, is checked too. What to do:
  follow the line of the red job ([docs/README.md](docs/README.md), "Use a chart library"). A third-party chart, such as
  one from an `https://` repository, cannot be a dependency: release it with `reusable-chart-release.yml` in a
  repository of yours, or leave it out of the chart. A fixture or scaffold that is not plain YAML gets another file
  name, such as `Chart.yaml.jinja`.

## [1.4.3] - 2026-12-29

### Fixed

- **A project can take a signed chart library, or a new version of it, in one pull request.** `iac-scan` refused the skip
  annotations that the library brings as new ones, and nothing could merge them first. They are accepted now, each named
  in the log, when the annotation is written in the signed package and only the library made the object; a skip from a
  value, a template or a file of the project is still refused
  ([docs/gates.md](docs/gates.md#the-skips-of-a-chart-library)).

## [1.4.2] - 2026-12-28

### Fixed

- **Findings in a packaged chart reach code scanning.** `iac-scan` and `kubernetes-scan` dropped a finding in a chart
  that is committed as a package under `charts/`. It is now at the `Chart.yaml` that depends on it
  ([docs/gates.md](docs/gates.md#findings-in-code-scanning)).
- **A new object gets its own alert.** A rendered file with several objects, as a library chart makes it, has one result
  for each rule and object, not one for the file, so those alerts close and open again once. `iac-scan` also names a
  workload that Checkov did not read in such a file: the scan is then not complete.
- **A moved object keeps its Checkov skip.** `iac-scan` refused the accepted skips of a project that moves its objects to
  another file, as into a library chart. Now they stay accepted when each object is gone from its old file and was not in
  the new one before; every other new skip is still refused.

## [1.4.1] - 2026-12-28

### Fixed

- **The advisory scanners are not red when there is nothing to scan.** In a repository that tracks no dependency manifest
  or lockfile, such as a repository of Helm charts, `OSV-Scanner` and `GuardDog` are green with a notice. On a pull
  request the base must track none either, so a lockfile that the change removes still fails. A manifest without a
  lockfile, a file that was not read, a tool error and a finding fail as before ([docs/gates.md](docs/gates.md)).

## [1.4.0] - 2026-12-28

### Added

- **A repository of charts is tested with Helm 3 and Helm 4.** The chart gate runs `make ci-chart-tests` of each chart
  with both, passes the binary as `HELM` and `scripts/render_compare.py` as `RENDER_COMPARE`, and fails when either run
  fails. Helm 3 is pinned as `helm3`; Renovate keeps it on 3.x. A project with one chart is unchanged
  ([docs/README.md](docs/README.md), "The chart gate").
- **Compare two renders of a chart.** `scripts/render_compare.py` reports every object that differs, by kind, namespace,
  name and path, and ignores only the order of documents and keys, comments and layout, and the label `helm.sh/chart`. It
  prints no value ([docs/README.md](docs/README.md), "Compare two renders").
- **A repository of charts.** `reusable-ci.yml` and `reusable-chart.yml` take `charts-folder`: each chart directly below
  it gets the whole chart gate in a job that names it, and a folder without a chart is red. A library chart needs
  `ci_tests`, and a `values.yaml` for `ct lint`, which may hold only a comment. It needs no `rules` and no
  `optional_objects`: nothing renders it, and its own tests see its objects. In a repository without an app, `lint`, `unit-tests`, `sast`, `kind` and the gates of the image release
  are off with a reason (`charts-only`, `no-code`, `no-suites`, `no-images`). There the shell lint says so, and is not red,
  when no shell script is tracked. A project with one chart is unchanged
  ([docs/README.md](docs/README.md), "A repository of charts").
- **The committed chart library is the signed one.** The chart gate, the chart release, `iac-scan`, the Kubescape scan
  and the cluster tests first check every chart: each dependency is exactly the package in `charts/` that
  `reusable-chart-release.yml` signed for the repository that `chart.libraries` of `project.yaml` names (on a pull
  request the base's too). A chart with an unpacked or undeclared dependency below `charts/` is now refused, as is a
  `file://` or `https://` repository, a version range and an unknown key of `Chart.yaml`. The Renovate preset updates
  the committed package with its lock ([docs/README.md](docs/README.md), "Use a chart library").
  A project with an Actions allow-list adds the line of `check-chart-libraries` (`policy/caller-actions.txt`).
- **Several charts in one repository.** `reusable-chart-release.yml` takes `charts-folder`: a tag `NAME-vX.Y.Z` releases
  the chart `NAME` of it to `ghcr.io/OWNER/REPO/NAME`, `appVersion` untouched. `verify-image.sh --chart` takes
  `--source-tag`, required for such a chart; without it, the certificate of a chart must name a version tag. A chart
  with the package of an image is refused. A tag push whose chart was not verified now ends red, with and without
  `charts-folder` ([docs/README.md](docs/README.md), "Release the chart").

### Changed

- **A stricter chart check can turn a caller red** (chart gate, chart release, `iac-scan`, Kubescape, cluster tests),
  also where nothing of the caller changed. What to do:
  - a `https://`, `file://` or alias repository, such as an ordinary third-party chart: only signed libraries are taken.
    Release the chart with `reusable-chart-release.yml` in a repository of yours, or leave it out of the chart;
  - another file or folder below `charts/`, an unpacked subchart, `requirements.yaml`: move it out or remove it;
  - a `Chart.yaml` anywhere in the repository that is not plain YAML (a scaffold): give the template another file name,
    such as `Chart.yaml.jinja`;
  - `ct lint` no longer builds dependencies: commit the packages that `helm dependency update` writes.

### Fixed

- A test fails when a new line of `policy/caller-actions.txt` is not named here. The 1.3.0 section now names its new
  lines.

## [1.3.0] - 2026-12-28

### Changed

- **New lines for an Actions allow-list** (`policy/caller-actions.txt`): the actions `collect-lighthouse-runs` and
  `label-pull-request`, and the workflow `reusable-labels.yml`.
- **The `production` profile is stricter: Kubescape now blocks** (new gate `kubernetes-scan`). It was one of the scanners
  of `advisory-scanners`, which only reports. A project on `production` with an open Kubescape finding gets a red `CI OK`
  after the update. Fix the finding, add an exception with a reason (`exceptions.kubescape` in
  `infra/security/config.yaml`), or add a dated override. An error of the tool fails the gate too. A project with neither
  a chart nor a manifest stays green. Each caller now sees two gates: `kubernetes-scan` (Kubescape; advisory in `lite`
  and `standard`, required in `production`) and `advisory-scanners` (pip-audit, OSV-Scanner, GuardDog; advisory in every
  profile). Job names and the code scanning category `kubescape` are the same. An override of `advisory-scanners` no
  longer covers Kubescape.
  **If you call `reusable-security.yml` yourself:** it has the new inputs `run-kubernetes-scan` and
  `required-kubernetes-scan`, both `true` when you give neither, in every profile. A call that switched the advisory
  scanners off or made them advisory now runs a blocking Kubescape: set `required-kubernetes-scan: false` to only report.
- **The frontends' jobs start together**, directly after `Settings` (`reusable-frontend.yml`,
  `reusable-frontend-astro.yml`): none used what another made, and each link of the chain queued again for a runner.
  A lint error no longer stops the tests and builds, so one run shows all faults; a red pull request can use a little
  more runner time. Job names, gates and required checks are the same.

### Added

- **Labels on pull requests.** `reusable-labels.yml` sets `from: …`, `kind: …` and `breaking` from the author and the
  title; it creates no label and fails no run ([docs/README.md](docs/README.md), "Labels of a pull request").
- **Run names.** A workflow with more than one trigger carries one shared `run-name:` line. `check_workflows.py`
  only reports a missing one in another repository ([docs/README.md](docs/README.md), "Run names").

### Fixed

- **Kubescape in a project without a chart:** the shared CI's list of parts (`.github/changes.yml`, with its key `kind`)
  was taken for a broken manifest, and the scan was red or incomplete. It is left out there too. A manifest whose ending
  is in capitals, or tracked files in `node_modules`, no longer count as "nothing to scan".
- **"Re-run failed jobs" can turn a gate green again.** When one part of a job with several parts (the kind clusters, the
  Python versions, CodeQL's languages) failed and passed on the second try, `CI OK` stayed red: GitHub keeps the outputs of
  the first try, and one of them said `failed`. A required gate now goes by GitHub's own result alone. An advisory gate can
  still be reported as failed after such a repeat; it blocks nothing.
- **Lighthouse CI:** `lhci collect` is tried again, at most twice, when Lighthouse loses the trace of the page load
  (`NO_NAVSTART`). Any other failure still fails at once.

## [1.2.1] - 2026-12-27

### Fixed

- `pins-refresh.sh` waits up to about two minutes for a download server that is busy (429 or 5xx) or does not answer. Seven
  seconds were too few: one "503" of a file server turned a project's main branch red and stopped its release.
- A release goes on after a repeated CI run. GitHub could not list the jobs of such a run in time (502 after 10 seconds, with
  about 90 jobs), so the image and chart release ended at the tests' result. `ci-runs.sh` now asks for 30 jobs a page.

## [1.2.0] - 2026-12-27

### Added

- **A baseline of checks for every repository.** `reusable-baseline.yml` scans for secrets, lints the workflows (every
  `uses:` pinned, actionlint, zizmor) and reviews the new dependencies of a public repository's pull request. It needs
  no file of the repository ([docs/README.md](docs/README.md), "The baseline").

### Changed

- **A Docker action's `runs.image` from a registry needs its sha256 digest** (rule **a** of `check_workflows.py`). This
  also holds in the `workflow-hardening` gate: a project's action with `image: docker://NAME:TAG` is red now.

## [1.1.0] - 2026-12-27

### Added

- **Admission asks for more proof in qa and prod.** `admission_policy.py` takes `--environment` and
  `--namespace`, and writes a third policy when the environment's level (`policy/environments.yaml`) is stricter than
  the project's profile (`docs/admission.md`, "Environments"). A cluster enforces this only once the policies are
  applied there.
- A Kubescape exception can name the resources it counts for (`resources: [{kind, name, namespace}]`), so that a role
  that is too wide elsewhere is still reported. A named resource that excepts no finding is warned about
  (`docs/README.md`, "A Kubescape exception for named resources").

### Fixed

- **The pins check did not compare most checksums of `mise.lock` with their vendor.** Only `github:` tools were
  compared, so a wrong sha256 of another tool passed as `ok mise.lock`. Every tool and platform is compared now.

## [1.0.1] - 2026-12-26

### Fixed

- **`CI OK` could not pass on a pull request with the profile `standard` or `production`.** `ai-review` is advisory
  there and no job of the shared CI runs it: a project has its own workflow for it, or none. The final check failed for
  it and now only names it. Every other gate still needs a job, an advisory one too.

## [1.0.0] - 2026-12-26

### Added

- `make candidate-run` tries the commit of a release pull request on a project before the release: a draft pull
  request there names the commit, the result is the commit status `candidate`, and the draft and its branch are
  removed (`docs/README.md`, "Before a release: the candidate run").
- A gate that is `off` runs no job, also inside a shared workflow that runs for another gate: each job follows a
  `run-<gate>` input that `reusable-ci.yml` sets from the plan (`docs/gates.md`, "Modes inside a called workflow").
- `policy/caller-actions.txt` lists every workflow and action behind the shared workflows, for a project's
  `.github/allowed-actions.txt` (`docs/README.md`, "The allow-list of `nested-actions-check.sh`").
- The pinned tools are locked for 64-bit ARM Linux too, so an image can be built on its native runner.
- Checkov and Kubescape render a chart with its `ci/identity.yaml`, then its `ci/scan-iac.yaml`. On a pull request both
  are the base's; a chart that the change adds brings its own `ci/identity.yaml` (`docs/gates.md`).
- `project.yaml` takes a `chart` block that declares what a chart has beside its values files: `resource_floor`,
  `bootstrap_script`, `rules` (a list of flavours), `render_modes`, `optional_objects`, `gmp_environment`,
  `crd_sources`, `secretstore_dir`, `cloudflared_dir`, `ci_tests`. The chart gate refuses a part's file that is not
  declared and a declared part without its file; a part leaves with its line and its files, named in a warning, and a
  pull request cannot lower the floor (`docs/README.md`, "The chart gate"). A project with such files adds the block
  when it takes this version. A plain chart needs none, and `.github/ct.yaml` and `ci/identity.yaml` are optional.
- The usual Markdown files at the top alone no longer turn the `docs` gate on, and `env-docs-check` runs only for a
  project with an environment reference or that target (`docs/README.md`, "Targets and files a project writes").
- A release of this repository cuts this file: the release pull request moves `[Unreleased]` under the version and the
  date, and the draft release's notes are that section (`docs/README.md`, "Release this repository").
- A names gate, `tests/test_names.py`, checks tracked names against `NAMING.md` in `make python-check`; the exceptions
  are in `tools/naming-exceptions.txt`.
- The checks of a project take the shared CI as `docs/README.md` calls it: a job's call of an offered workflow at a
  final tag `vX.Y.Z`, and a job that calls the image or chart release with exactly the documented grants
  (`docs/README.md`, "The shared workflows by tag"). Beside such a call, every own job that could publish
  shows its provenance; a job with `uses:` takes the caller's rules in a signing file too; `--output type=registry` and
  `push=true` count as a push. An example in `docs/README.md` gets the comments on its
  permissions that the lint asks for.

- `policy/generate/admission_policy.py` writes a project's Kyverno admission policies from its gate profile: signed by
  the shared build at a final tag, with provenance, SBOM and the statements the profile requires; other spellings of
  the image path and image volumes of the project are refused. For public repositories only (`docs/admission.md`).
  `policy/tests/kind-proof.sh` proves them on a throwaway kind cluster.
- A Renovate preset, `renovate/default.json5`: grouped updates, 7 days of release age, our own releases at once and by
  final tag, no automerge (`docs/renovate.md`).
- `reusable-chart-release.yml`: on a `v*` tag it packages the project's chart at the tag's version, pushes it once to
  `ghcr.io/OWNER/REPO/charts/NAME`, signs, attests and verifies it (`docs/README.md`, "Release the chart").
  `verify-image.sh` takes `--chart`.
- `reusable-build-sign-attest.yml`: on a push to the default branch or of a `v*` tag it builds each image by digest,
  runs the image gates on it, and signs, attests and verifies only what passed; `latest` moves at a final tag alone
  (`docs/README.md`, "Release the images"). A caller grants `actions: read`, `packages`, `id-token` and
  `attestations: write`. `plan-images` takes `arm64` and `repository-prefix`. The release tag is set only on a verified
  image and never moved, `latest` never goes back to a lower version, and a release holds at most 6 images. `CI OK`
  names the release's gates only for a project that calls it.
- The evidence of an image: `scripts/evidence.py` writes the predicates for the vulnerability scan, the licences,
  DAST and the test summary, checked against `policy/predicates/` (`docs/evidence.md`). A required check that failed
  or did not finish leaves no file.
- `scripts/verify-image.sh` checks an image's signature, provenance, SBOM and statements, and `scripts/ci-runs.sh`
  waits for the CI results of a commit that the test summary reads (`docs/evidence.md`).
- CodeQL, Scorecard and ZAP in the shared CI, the gates `sast`, `scorecard` and `dast`. In `production` a new high or
  critical CodeQL finding blocks, compared with the default branch, and Scorecard needs 6.0 in total and 10 in four
  checks. ZAP's findings are only reported. A scan that did not finish is red in every profile, and so is a changed file
  that CodeQL did not read; CodeQL settings of the project are removed before the scan (`docs/gates.md`). A caller must now grant
  `security-events: write`, and a project with a chart and a backend needs the make target `ci-kind-dast`. Without a chart
  `dast` is off (`no-chart`).
- Kubescape in the gate `advisory-scanners`; `scan-k8s.sh` scans each chart as it renders with its `ci/scan-iac.yaml`.
  It is off only with neither a chart nor a manifest (also JSON, or with quoted or indented keys), and then uploads an
  empty run that closes the old alerts.
- `scan-k8s.sh` and `scan-iac.sh` name every template that no render has, or that the scanner does not read, and end
  INCOMPLETE: also a chart below a library chart, and for Kubescape a chart whose name starts with a dot.
- The findings of pip-audit, OSV-Scanner, Checkov and Kubescape go to code scanning, from complete scans only, under the
  categories of the template. Where code scanning is not enabled, the uploads (CodeQL's too) warn and pass. The workflow check also reads `.github/dependabot.yml` with zizmor and checks the nested
  actions after a red lint; the versions of Checkov and GuardDog are printed.
- `reusable-override-report.yml`: a weekly list of a project's gate overrides, with their reasons and end dates.
- The security scans that only read code in the shared CI: `reusable-security.yml` with `secret-scan`,
  `workflow-hardening`, `dependency-review`, `pins`, `iac-scan` and `advisory-scanners`. A pull request cannot silence
  its own scan: exceptions are read from the default branch, and a skip that Checkov does not make on the base is refused
  (`docs/gates.md`). Without infrastructure code `iac-scan` is off (`no-iac`). A
  project needs `.github/allowed-actions.txt`.
- The kind and live-suite gates in the shared CI: `reusable-kind.yml` and `reusable-live-suite.yml`. A project lists
  its jobs in `project.yaml` (`kind_suites`, `live_suites`), has a make target `ci-kind-deploy` and may name `kind` and
  `live` in `.github/changes.yml`. A missing or empty list, or a target with nothing to do, fails.
- `scripts/lib/common.sh` accepts `manifest_folders` in `project.yaml`: a project that needs it had a red chart gate.
- The chart, the images and the shell and policy tests in the shared CI: `reusable-chart.yml`,
  `reusable-container-hardening.yml` and `reusable-shell-policy-tests.yml`, and oasdiff in the backend's call. A project
  needs the make target `ci-chart-tests`. A `Chart.yaml`, a `.bats` file or a `kyverno-test.yaml` where no job looks
  stops the plan. A configuration
  file cannot switch hadolint, shellcheck, `ct` or yamllint off (`docs/gates.md`).
- The frontends and the docs site in the shared CI: `reusable-frontend.yml`, `reusable-frontend-astro.yml` and
  `reusable-docs-site.yml`. The plan now says for each part (backend, frontends, docs) whether it runs, did not change
  is absent or is removed by the pull request, and the final check accepts a skip only by that. A project needs the
  make targets `ci-frontend-guards`, `ci-docs-guards`, `docs-links` and `docs-shell-lint`. A submodule, or another
  `pyproject.toml` or `package.json` than the parts' own, stops the plan unless `manifest_folders` of `project.yaml`
  lists it. A
  missed Lighthouse budget fails a required gate.
- The pins job resolves every Python lock (`scripts/locks-check.sh`), so an update that cannot be installed is red.
- The frame of the shared CI: `reusable-ci.yml` plans the gates from the project's base and head, calls the
  workflows and ends with `CI OK`, which reads a report of each gate from every call. `reusable-backend.yml`
  (lint, migration lint, unit and integration tests) and `reusable-pr-title.yml`. `check_workflows.py` accepts
  `continue-on-error` by `inputs.required-<gate id>`, and `tools.sh only` installs single tools.
- The foundations of the repository: pinned tools (`make tools`), the workflow rules
  (`scripts/check_workflows.py`), CI with one `CI OK` check, and release-please.
- The gate profiles `lite`, `standard` and `production` (`policy/`), the override file, the gate planner
  (`scripts/gate_planner.py`) and the final check (`scripts/final_check.py`). See `docs/gates.md`.
- The first gate scripts (`scripts/ci/`): hadolint, squawk, oasdiff, the secret template check and the Lighthouse
  budget check, each for the project in `PROJECT_ROOT`, with hadolint, squawk and oasdiff pinned.
- The setup actions `setup-python` and `setup-node`, for a project at the repository root or below it.
- The retry helper and the chart gate (`scripts/ci/`): render floor, rule tests, kubeconform and its schema
  generator, and the pnpm version check, with helm, kubeconform, promtool, Node and the Kubernetes OpenAPI spec pinned.
- Settings of the chart gate (manifest folders, Kubernetes version, chart flags, release, namespace, bootstrap
  environment); it refuses an input without a resource and a chart with a link that leaves it, and the pinned pnpm never switches to another version.
- The eight frozen security scripts (`infra/security/`, byte for byte, `frozen.sha256`) with default policy files,
  and `infra/security/run.sh`, which runs them for the project in `PROJECT_ROOT` with its settings over the defaults.
  It refuses project input that could run commands or switch a scan off (sourced env files, service names, Grype
  keys, license policy, scanner configuration files and versions); Renovate raises the scanner pins.
- The image chain for a project at `PROJECT_ROOT`: the manifest reader `container_matrix.py`, the base image
  signature check, `build-image.sh`, `image-checks.sh`, `grype-findings.sh` and `push-chart.sh`. A pull request's
  manifest cannot reach outside the project, choose the build frontend, a base image, the runner or the registry
  path, or widen the health-check container.
- `run.sh` refuses committed scan results, results outside the project and a run with every SBOM switched off.
- Five more scanners through `run.sh`: OSV-Scanner, Checkov, Kubescape, GuardDog and the OWASP ZAP baseline. Findings
  fail unless the caller sets `SCAN_ADVISORY`; a scan that did not run, or not completely, never passes. A project takes
  something out only with an id or path and a reason under `exceptions`, and the output names it. What a scanner leaves
  out by itself is listed, and then `SCAN_ADVISORY` does not pass and no SARIF run is written. Checkov and GuardDog
  are installed from lock files with hashes (`scripts/tools.sh checkov`, `guarddog`). Kubescape runs without a network,
  with pinned framework files (`scripts/tools.sh kubescape`), and only when every kustomization names plain paths of
  the project's files.
- `scripts/ci/changes.sh`: which jobs a pull request starts, from the project's `.github/changes.yml`, read from the
  base commit.
- `scripts/ci/nested-actions-check.sh`: the actions that pinned actions call, against the caller's allow-list file; a
  step's `uses: ./PATH` is followed wherever the folder is.
- `scripts/pins-refresh.sh`: a project's pinned checksums against the vendors. This repository checks its own pins with
  it, in CI and weekly. A url must be exactly the vendor's address for its version, and every entry and platform of
  `mise.lock` is checked.

### Changed

- The SBOM statements are made by `actions/attest`; `actions/attest-sbom` is deprecated and only called it. The
  statements stay the same. `check-ci-hardening.sh` takes both as an SBOM statement, `actions/attest` only with an
  `sbom-path`, and `policy/caller-actions.txt` no longer lists the old one.

### Fixed

- `nested-actions-check.sh` reads through `api.github.com` when `raw.githubusercontent.com` is busy. That file server
  answered 503 for longer than nine minutes, and the workflow gate of every caller was red with it.
- The image workflow reads the digest of a new index where `docker buildx imagetools create` writes it, and its SBOM
  step works on a runner. The licence check names every package it refuses.
- The release's DAST scans the backend image. It got an empty name, so it failed at once and scanned nothing.
- The merged SBOM of an image for two platforms has a serial number, without which GitHub's attestation refuses it.
- The hardening lint takes no shell comment for a proof of signing or verifying, and the nested-actions check fetches a
  shared workflow's tag as a tag, so a branch of the same name is not taken.
- The nested-actions check retries a failed fetch 7 times, not 3 (about two minutes in all): GitHub's file server can
  answer 503 for longer than a few seconds.
- The download of the CRD sources waits longer for a busy server: five attempts over about two minutes, not three over
  25 seconds.
- `scripts/tools.sh` tries a download from a busy server for about two minutes, not for seven seconds.
- `kubeconform.sh` fails when no pinned schemas are those of the chart's `kubeVersion` floor, and `kube_schemas.py` when
  a CRD kind is listed twice or a source is not https with a sha256.
- The pin check fails for a Dockerfile that `project.yaml` names and that is missing, and for a Renovate annotation in
  `config.yaml` that names another repository than the pin's checksum comes from.
- A SARIF upload that code scanning refuses or does not process is one error line that names the artifact.
- The cluster job restores no cache: `setup-python` and `setup-node` take `cache: "false"`.
- A project whose only manifest is a UTF-16 file no longer counts as one with nothing to scan.
- Kubescape no longer takes the project's `.github/changes.yml` for a broken manifest, which made every scan incomplete.
- The scan verdict names how many items were not scanned. The state of a failed cluster job shows the port-forward logs.
- The chart gate finds the Helm plugin of the chart tests in a project whose Makefile sets `HELM_PLUGINS`.
- `nested-actions-check.sh` reads `$/PATH` in another repository's workflow or action as that repository at the
  same commit; it refused it.
