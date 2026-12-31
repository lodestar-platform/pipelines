# Gates

A gate is one kind of check. A profile says for each gate, on a pull request and on main, whether it is
`required` (a failure blocks), `advisory` (a failure is only reported) or `off`. The files in `policy/` are the
policy; a test compares the table below with them.

## The gates

The floor gates are required wherever they run, in every profile. No profile, override or input relaxes them.
`chart-libraries` also runs in every project: no `--not-applicable` reason switches it off.

| Gate | Floor | What it checks |
|---|---|---|
| `secret-scan` | yes | Secrets in the commits (gitleaks, push protection). |
| `workflow-hardening` | yes | Pinned actions, workflow lint and least-privilege tokens. |
| `dependency-review` | yes | New dependencies with known vulnerabilities. |
| `signed-images` | yes | Images signed, with provenance. |
| `chart-libraries` | yes | The committed chart libraries are the packages their release signed. |
| `lint` |  | Lint, format and types. |
| `unit-tests` |  | Unit tests. |
| `pins` |  | Tool checksums, hashed locks and the nested-actions allow-list. |
| `container-hardening` |  | hadolint and the image checks. |
| `shell-policy-tests` |  | shellcheck, bats and the Kyverno policy tests. |
| `migration-lint` |  | Migration lint and release class (projects with a database). |
| `api-compatibility` |  | OpenAPI drift and oasdiff. |
| `accessibility` |  | Accessibility checks (axe). |
| `lighthouse` |  | Lighthouse budgets. |
| `integration-tests` |  | Integration, end-to-end and contract tests. |
| `chart` |  | Chart lint and kubeconform. |
| `kind` |  | The chart in a kind cluster. |
| `live-suite` |  | The live suite against the full stack. |
| `sast` |  | Static analysis (CodeQL). |
| `iac-scan` |  | Infrastructure-as-code scan (checkov). |
| `kubernetes-scan` |  | Kubescape over the manifests and the rendered charts. |
| `sbom` |  | A software bill of materials per image. |
| `vulnerability` |  | The vulnerability gate on the images (grype). |
| `licences` |  | Licence check (grant). |
| `dast` |  | DAST (ZAP baseline). |
| `advisory-scanners` |  | pip-audit, osv-scanner and guarddog. |
| `docs` |  | Doc links, docs shell lint and the docs site. |
| `scorecard` |  | OpenSSF Scorecard. |
| `pr-title` |  | The pull request title is a Conventional Commit. |
| `ai-review` |  | Review by an outside model. Never required. |

The `lighthouse` gate collects its runs again, at most twice more, when `lhci collect` fails with Lighthouse's own
`NO_NAVSTART` error (the trace of the page load was lost). Any other failure ends at once.

## The chart libraries gate

`chart-libraries` is the job "Chart libraries (signatures)" of `reusable-security.yml`. It checks out the whole history
and runs the check of the committed chart libraries ([chart-libraries.md](chart-libraries.md#use-a-chart-library)), with no step of the
project before it. It runs in every project, on pull requests and on main. A project without a chart passes: the log
says `the project has no chart`. A project cannot switch the gate off by hiding a chart from the plan.

This gate has no input at all: no caller can make it advisory or skip it. The other floor gates of
`reusable-security.yml` (`secret-scan`, `workflow-hardening`, `dependency-review`) have a `required-` input. It matters
only to a workflow that calls `reusable-security.yml` itself: `reusable-ci.yml` passes the plan's mode, which for a
floor gate is `required` wherever the gate runs.

When it is red, open the job's log. The error line names the chart, the library and the reason; the
[table of reasons](chart-libraries.md#use-a-chart-library) says what to do. The other jobs that read a chart keep their own run
of the check, since each must check what it is about to use. They can be red with the same line.

## The profiles

| Gate | lite PR | lite main | standard PR | standard main | production PR | production main |
|---|---|---|---|---|---|---|
| `secret-scan` | required | required | required | required | required | required |
| `workflow-hardening` | required | required | required | required | required | required |
| `dependency-review` | required | off | required | off | required | off |
| `signed-images` | off | required | off | required | off | required |
| `chart-libraries` | required | required | required | required | required | required |
| `lint` | required | required | required | required | required | required |
| `unit-tests` | required | required | required | required | required | required |
| `pins` | required | required | required | required | required | required |
| `container-hardening` | required | required | required | required | required | required |
| `shell-policy-tests` | required | required | required | required | required | required |
| `migration-lint` | required | required | required | required | required | required |
| `api-compatibility` | advisory | advisory | required | required | required | required |
| `accessibility` | advisory | advisory | required | required | required | required |
| `lighthouse` | off | off | advisory | advisory | advisory | advisory |
| `integration-tests` | off | off | required | required | required | required |
| `chart` | off | off | advisory | required | required | required |
| `kind` | off | off | advisory | required | required | required |
| `live-suite` | off | off | advisory | advisory | advisory | required |
| `sast` | advisory | advisory | required | required | required | required |
| `iac-scan` | advisory | advisory | required | required | required | required |
| `kubernetes-scan` | advisory | advisory | advisory | advisory | required | required |
| `sbom` | off | required | off | required | off | required |
| `vulnerability` | off | off | off | required | off | required |
| `licences` | off | off | off | advisory | off | required |
| `dast` | off | off | advisory | advisory | advisory | required |
| `advisory-scanners` | advisory | advisory | advisory | advisory | advisory | advisory |
| `docs` | off | off | required | required | required | required |
| `scorecard` | off | off | off | advisory | off | required |
| `pr-title` | advisory | off | required | off | required | off |
| `ai-review` | off | off | advisory | off | advisory | off |

`sbom`, `vulnerability`, `licences`, `signed-images` and `scorecard` run on main only.
`dependency-review`, `pr-title` and `ai-review` run on pull requests only. `ai-review` is never more than
advisory.

The design puts DAST on main with the other supply-chain gates; here it also runs, advisory, on a pull request
in `standard` and `production`, against the kind cluster, as the template does today
([ZAP](#the-zap-baseline)).

| Setting | lite | standard | production |
|---|---|---|---|
| vulnerability fail level | high | high | medium |
| accepted findings need VEX | no | no | yes |
| new CodeQL findings that block | none | none | high and critical |
| Scorecard | reported | reported | at least 6.0 in total, and `Dangerous-Workflow`, `Token-Permissions`, `Binary-Artifacts` and `Vulnerabilities` each 10 |

With `none` a required `sast` still fails when the scan did not finish. A pull request is held to the stricter
settings of its base and itself.

## Choose a profile

Write it in the project's `project.yaml`:

```yaml
profile: production
```

Without the line, the profile is `standard`. The planner reads only `profile`, and refuses a key that is not in this
example of a whole file. A line that is left out means what exists:

```yaml
profile: production
# the release's name in Helm: small letters, digits and -, a letter first, at most 41 characters
name: my-service
frontends: [frontend-nextjs]
dockerfiles: [Dockerfile.backend, Dockerfile.frontend]
docs_site: docs-site
# folders with a chart, a pyproject.toml or a package.json of their own
manifest_folders: [tools/report]
# what the chart has beside its values files
chart:
  resource_floor: 27
  ci_tests: true
# one job a line, its make targets in order
kind_suites:
  - {targets: [kind-smoke], node: newest}
live_suites:
  - {targets: [ci-live-nextjs], browser: true}
```

The keys of `chart` are in [chart-gate.md](chart-gate.md), those of the suites in [cluster-tests.md](cluster-tests.md).

## What an environment asks

The profile also decides what a cluster admits. dev asks for the project's own profile, qa for at least `standard`,
prod for `production`: [admission.md](admission.md#environments). A cluster enforces this only once the
admission policies are applied there.

## Write an override

`.github/gate-overrides.yaml` is a list:

```yaml
- gate: lighthouse
  context: pull_request
  mode: "off"
  reason: The pages change this month and the budgets are being set again.
  owner: web team
  expires: 2027-02-01
  adr: docs/adr/0007-lighthouse.md
```

- `context` is `pull_request` or `main`. `mode` is `required`, `advisory` or `"off"` (in quotes: YAML reads a
  bare `off` as false).
- `reason` and `owner` are one line each.
- `expires` is the first day the override no longer holds, at most 90 days ahead.
- `adr` is an https link or a path to a `.md` file in the repository. An override that relaxes a gate needs it.
- One entry for each gate and context.

The planner refuses an entry that names a floor gate (even to tighten it), an unknown gate or key, a context in
which the gate does not run, or that breaks one of the rules above. The shape of the file is
`policy/overrides.schema.json`; dates, relaxations and duplicates are checked by the planner only.

## The planner

```bash
gate_planner.py plan --context pull_request --project project.yaml --overrides .github/gate-overrides.yaml \
  --base-project base/project.yaml --base-overrides base/gate-overrides.yaml --today 2027-01-10
```

It prints one line of JSON: `profile`, `context`, `gates` (each with `mode` and `reason`), `settings`,
`overrides` and `notes`. Exit 0 with the plan, or exit 2 with a message and no output.

**A pull request cannot lower its own bar.** On a pull request the planner needs what main holds:

- `--base-overrides`, always. Where main has no override file, pass a file that holds `[]`.
- `--base-project`, or `--base-absent` where main has no `project.yaml`. Main then runs `standard`, so that is
  the base, and a note says so.

A base file that is missing, empty or not a regular file is a wiring error and ends the run. Without a project
file, main is only ever described by `--base-absent`.

**`--context`, the base files, `--base-absent` and `--not-applicable` never come from a project or from a
caller's input.** The shared workflow sets them from what it sees itself.

**What this repository cannot stop:** the project's own `ci` workflow is a file of the pull request too. It could
lower `coverage-floor`, or put a job of its own named `ci / CI OK` in the place of the call. Let a person review every
change under `.github/workflows/`, with a CODEOWNERS rule or a required workflow of the organization.

Each side is worked out alone, its profile first and then its overrides. For each gate and setting the
stricter one wins. So a lower profile or a relaxing override takes effect after it is merged, and a stricter
one at once.

The pull request's side is strict: a broken file, or an invalid or expired override, ends the run.
The base side must not block the pull request that repairs it:

- a base project file that cannot be read or understood counts as `production`;
- an invalid or expired base override is dropped, and if the file cannot be read all are dropped;
- base entries that repeat a gate and context can tighten it and never relax it.

Each case is named in `notes`. **An expired override that tightened a gate holds no longer:** the base drops
it. While it stays in the file, main's runs and pull requests that keep it fail; once a pull request removes
it, the gate is back at the profile's mode. Renew it to keep the gate tight.

**Gates that do not apply.** `--not-applicable GATE=REASON` turns a gate off. `policy/gates.yaml` lists the
reasons for each gate (`not_applicable`); any other pair is refused. `paths-unchanged` is for pull requests only.

| Reason | Gates it may switch off |
|---|---|
| `no-backend` | `api-compatibility`, `integration-tests`, `dast` |
| `no-database` | `migration-lint` |
| `no-frontend` | `accessibility`, `lighthouse` |
| `no-chart` | `chart`, `kind`, `dast` |
| `charts-only` | `lint`, `unit-tests` |
| `no-code` | `sast` |
| `no-suites` | `kind` |
| `no-images` | `signed-images`, `container-hardening`, `live-suite`, `sbom`, `vulnerability`, `licences`, `dast` |
| `no-docs` | `docs` |
| `no-iac` | `iac-scan` |
| `tag` | `scorecard` |
| `paths-unchanged` | `lint`, `unit-tests`, `container-hardening`, `shell-policy-tests`, `migration-lint`, `api-compatibility`, `accessibility`, `lighthouse`, `integration-tests`, `chart`, `kind`, `live-suite`, `iac-scan`, `dast`, `docs` |

`gate_planner.py summary` turns the plan on stdin into Markdown for the run's summary. Text from the project is
shown as code. `gate_planner.py expiring --overrides FILE --today DATE [--days 14]` lists the overrides that
end within the days or have ended. `gate_planner.py report --project FILE --overrides FILE --today DATE` lists every
override with its reason and end date, in three groups: active, no longer valid, refused. The weekly report
([override-report.md](override-report.md#the-weekly-override-report)) shows it.

## Parts

The planning job says for each part of a project whether it is `run`, `unchanged`, `absent` or `removed` (`parts` in
the plan; `parts.site` says the same of the docs site's folder). The table of which gate belongs to which part is
`scripts/parts.py`.

| Part | In a project when | Gates |
|---|---|---|
| `backend` | `src`, `pyproject.toml`, `uv.lock` or `alembic.ini` is there | `lint`, `migration-lint`, `unit-tests`, `integration-tests`, `api-compatibility` |
| `frontend` | its folder is there | `lint`, `unit-tests`, `api-compatibility`, `accessibility`, `lighthouse` |
| `frontend-astro` | its folder is there | `lint`, `unit-tests`, `accessibility`, `lighthouse` |
| `docs` | the docs site's folder, a `docs` folder or a tracked `.md`, `.markdown`, `.mdx`, `.rst` or `.adoc` file is there; the usual files at the top alone do not count | `docs` |
| `chart` | the chart's folder is there, or `project.yaml` has a `chart` block; with `charts-folder` always | `chart` |
| `images` | a tracked Dockerfile or `.github/container-images.yml` is there | `container-hardening` |
| `shell` | a tracked `.sh` or `.bats` file is there; never `unchanged` | `shell-policy-tests` |
| `policies` | the policy folder is there; never `unchanged` | `shell-policy-tests` (its Kyverno tests) |
| `kind` | the chart's folder is there; with `charts-folder`, an app or `kind_suites` on either side | `kind`, `dast` |
| `live` | a tracked Dockerfile or `.github/container-images.yml` is there | `live-suite` |

- `absent`: neither the pull request nor its base has it.
- `unchanged`: only on a pull request to the default branch, when the base's filter file answers false for the part's
  name (`frontend_astro` for `frontend-astro`) **and** git shows no change there: the part's folder; for the backend its
  four marks, `alembic` and `tests`; for `docs` the site's folder, every documentation file, `lychee.toml` and `Makefile`; for
  `chart` the folder, the paths that its `chart` block declares (the base's too), `project.yaml`, `Makefile`, `scripts`, `deploy`, `infra`, `.github`, `tools` and the mise files; for
  `images` the Dockerfiles, the manifest and its contexts, both frontends' folders, the backend's paths, `.github`,
  `scripts`, `tools`, the mise files, `.dockerignore`, `.hadolint.yaml`, `.hadolint.yml`, `README.md`, `LICENSE` and
  `VERSION`. A manifest context of `.` adds nothing: **a folder at the top that a Dockerfile copies must be in the
  project's `images` filter**, else a change there leaves the images `unchanged`. For `kind` and `live` git looks at
  what it looks at for `images`, and `project.yaml`, `Makefile`, `deploy` and `infra`; for `kind` the chart's folder too.
- `removed`: the pull request deletes the whole part, the run's summary says so in bold, and the pull request
  shows a warning. Only when all of this
  holds: the base has it; nothing is at its path any more, no file, link or submodule (for the backend all four marks);
  the folder setting of the callers is the same in base and pull request; `project.yaml` no longer declares it; another
  part with code stays. Else the part runs, and fails on what is missing. In such a pull request no part is `unchanged`.
  Ending the `kind_suites` or `live_suites` of a project that has no chart or no image is a removal too.
- Another `pyproject.toml` or `package.json` than the parts' own, or a submodule, stops the plan
  ([project-files.md](project-files.md)), and so does a folder that `frontends` or `docs_site` of `project.yaml` declares and that is
  nowhere. A part moved to another place is therefore found, not taken for removed, unless a listed folder holds it.
- A gate is switched off only when every part that holds it is unchanged, absent or removed: `paths-unchanged` if one
  is unchanged, else `no-frontend`, `no-backend`, `no-docs`, `no-chart` or `no-images` where the policy allows it. `shell-policy-tests`
  is never switched off by a part: its call always runs, as does the call of the security scans. `iac-scan` is `no-iac`
  when the checkout has nothing Checkov reads here: no chart, `.tf`, `.tofu` or `.template` file, no
  Kubernetes manifest and no CloudFormation template. Dockerfiles and compose files do not count (`container-hardening`
  checks Dockerfiles). Only the checkout decides; when the base had such a file, the summary says so in bold and the
  pull request shows a warning. A `.yaml`, `.yml` or `.json` file with a NUL byte counts, and in doubt the scan runs. Without a backend,
  `api-compatibility` and `dast` are `no-backend` and `migration-lint` is `no-database`. `lint` and `unit-tests` have no such reason:
  in a project without any part they stay required and fail. The one exception is a repository of charts
  ([below](#a-repository-of-charts)).
- A call of `reusable-ci.yml` runs when a part of one of its gates is `run` (the shell call: always). The frontend's call also runs for a change
  of the backend alone (the OpenAPI drift check) or of the static frontend alone (the guards); its other jobs are then
  skipped.
- The usual files are `README.md`, `CHANGELOG.md`, `LICENSE.md`, `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`, `AGENTS.md`, `CLAUDE.md` and `NAMING.md` (and the same names with the other suffixes).
- The `docs` gate checks the Markdown's links and the guides' shell blocks. With a docs site it also builds and checks
  the site.

## A repository of charts

With `charts-folder` (an input of `reusable-ci.yml`, instead of `chart-directory`) each folder directly below that
folder with a `Chart.yaml` is a chart. A `Chart.yaml` outside those charts stops the plan, and the `chart` part is
never `unchanged` or `removed`: a folder without a chart is red.

| Setting | Where | With `charts-folder` |
|---|---|---|
| `chart-directory`, `charts-folder` | the caller's `ci` | one of the two; `.` is the root |
| `resource_floor` | `chart` in `project.yaml` | holds for each application chart |
| `crd_sources` | the same | holds for each chart that has `ci/crds`; at least one must |
| `ci_tests` | the same | `make ci-chart-tests` runs once for each chart, `CHART` naming it; a library chart needs it |
| `secretstore_dir`, `cloudflared_dir` | the same | checked when named; without the line nothing asks for it |
| `libraries` | the same | as for one chart |
| `bootstrap_script`, `rules`, `render_modes`, `optional_objects`, `gmp_environment` | the same | refused: the one-chart template's checks |

Where the repository builds nothing on any side (head, base and, towards another branch, the default branch), these
gates are off. It builds something with `src`, `uv.lock` or `alembic.ini`, a frontend's folder, a Dockerfile or an
image manifest, or anywhere a `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle`,
`build.gradle.kts`, `*.csproj`, `Gemfile`, `composer.json` or a source file of a language that CodeQL knows (a chart's
own folder included), or a workflow that calls `reusable-build-sign-attest.yml`.

| Gate | Reason |
|---|---|
| `lint`, `unit-tests` | `charts-only`: the `chart` gate lints and tests the charts |
| `sast` | `no-code`: there is no source file |
| `kind` | `no-suites`, when neither side lists `kind_suites`; a listed suite keeps the gate on, and the cluster tests do not know `charts-folder` |
| `signed-images`, `sbom`, `vulnerability`, `licences` | `no-images`: there is no release of images |

A pull request that removes an app keeps these gates on, and they are red, as for any project. Only in such a
repository may the shell lint find no shell script; it says so.

A library chart is linted and not rendered only with `charts-folder`, and a pull request cannot turn a chart that
the base has as another type into a library. A `ci/*.yml` file is refused: a values file is `ci/<name>.yaml`.
`secretstore_dir` and `cloudflared_dir` are refused when every chart is a library.

## The final check

```bash
final_check.py --plan plan.json --needs needs.json --jobs jobs.json
```

`needs.json` is `toJSON(needs)`. `jobs.json` names every job and the gates it runs, for example
`{"backend": ["lint", "unit-tests"], "plan": []}`. A job with gates is a call of a workflow. Its output `report` is a
JSON object with each of its gates and the real result of that gate's jobs (`success`, `failure`, `cancelled`,
`skipped`), because GitHub calls a call with a skipped job a success. The check passes only when:

- `needs` and the job map name the same jobs;
- every gate in the map is in the plan, the plan holds every gate, and every gate that is not `off` has a job;
- a call ended in `success` and reports each of its gates and no other;
- a required gate reports `success`, and a gate reports `skipped` only when the plan has it `off`, or every part that
  starts it in that call is `unchanged`, `absent` or `removed`;
- a required gate is started by at least one part that runs;
- every floor gate that runs in the plan's context is `required` (only `signed-images` may be off, for
  `no-images`);
- a skipped call has only gates that are `off` or that no running part starts there; a part that is `run`, unknown or
  missing from the plan runs;
- a job without gates ended in `success`.

An advisory or off gate that reports `failure` or `cancelled` is a warning. Everything else fails. Exit 1 on a
problem, 2 on a file that cannot be read.

## The cluster tests and the live suite

`kind` and `live-suite` run what the project lists ([cluster-tests.md](cluster-tests.md#the-cluster-tests-and-the-live-suite)). Their
verdict is the exit status of the project's make targets, after the project's own code ran in the same job. So:

- **A target is only as good as its recipe.** A recipe that does nothing, or a test run that skips every test, passes.
  The shared job refuses a missing target and one with nothing to do, and does not count tests.
- The list of the pull request runs, so it can shorten it. The summary names what it left out, and a warning on the
  run's checks does too; review it.
- A list that is not empty keeps its gate on: without its chart or Dockerfile the jobs run and fail, and the part is
  neither `absent` nor `removed`.
- Code of the deploy or of a suite can replace the tools or scripts of the later steps. The list itself is read in a
  job of its own, before any of it, and the job's result comes from GitHub.

The cluster job restores no cache and gets no token.

### The ZAP baseline

`dast` scans the app that the `kind` job deployed. The first `kind_suites` entry of the newest node (without one, the
first entry) runs it after its own targets; no setting of the project chooses the entry or leaves ZAP out. The job calls
`make ci-kind-dast`, which makes the app reachable and runs this repository's scan
([cluster-tests.md](cluster-tests.md#the-cluster-tests-and-the-live-suite)). ZAP and its image are this repository's.

- **Findings are only reported, in every profile and whatever their risk**, as in the template today, which has no alert
  that blocks and no list of accepted ones. `required` means that the scan must finish.
- The step never fails the cluster job. Its report goes to the job "ZAP verdict", on a machine that ran nothing of the
  project. Status `GREEN` with exit 0 is green, and `RED`, a finished scan with findings, is green with a warning. A tool
  error, a target that is missing or never starts the scan, an app that does not answer, and no report at all (also because
  the suites before it failed) are red.
- **The scan is only as honest as the project's code:** it runs behind the deploy and the suites, which hold the machine
  and could replace the scanner or its report, and the target names the address. An address that is not this machine's is
  refused, and the report names the one that was scanned.
- Without a chart there is no cluster and so no scan (`no-chart`).
- Its findings are an artifact (`dast`), not in code scanning.

## Shared checks and the project's code

A job's steps share the machine: the project's code (its make targets, scripts, tests, package installs) could replace
this repository's scripts and tools, or set `BASH_ENV` for the steps after it. So the shared checks run first. The chart
job starts with the check of the committed chart libraries ([chart-libraries.md](chart-libraries.md#use-a-chart-library)): every
dependency is the signed package in `charts/`, before anything reads a chart. `iac-scan`, the Kubescape scan and the
cluster job run the same check after their checkout, since each runs beside the chart gate and must check what it is
about to use; Checkov and Helm would otherwise render a changed package, or Checkov download a missing one. The shell
and unit-test jobs do not: they run the project's own targets with a read-only token and publish nothing. The
`chart-libraries` gate runs the check alone. Each of the other four ends with a guard: the checked files are unchanged.
In the chart gate and the cluster job it runs after the project's code, so it catches a mistake, not code that means
harm. Then `ct lint` runs, building no dependency, and the job ends with `kubeconform` and, when declared,
`make ci-chart-tests` ([what a chart declares](chart-gate.md#the-chart-gate)); the shell job runs the Kyverno tests before it
installs the project's tools and runs its bats files.

`kubeconform` checks against the schemas of the chart's `kubeVersion` floor (`tools/pins.tsv`, or `K8S_VERSION`); a floor
without a pinned spec fails. A CRD kind listed twice in `ci/crds/sources.tsv`, or a row without https and sha256, fails.

Where this cannot hold, the check is only as good as the project's code is honest:

- `kubeconform.sh` runs the project's bootstrap script, so its renders after that script are checked behind project
  code.
- Of several charts, `make ci-chart-tests` runs with Helm 3 and then with Helm 4: the second run is behind the project
  code of the first.
- `migration-lint` renders the SQL with the project's Alembic, after the project's install.
- The Lighthouse runs are collected and judged after the project's build, and judge what it made.
- The coverage floor is judged by the project's own Python environment, after `make unit-test`.
- Where a job needs both languages, `setup-node` runs after the project's Python packages are installed.
- `setup-node` checks the pnpm version after the project's script installed it, and Playwright's system packages and
  browser come from the project's own Playwright.
- The image checks run what the project's Dockerfile built, in containers.
- `kind` and `live-suite`: every target after the first, the state of the cluster on failure and its deletion run
  behind project code. So does the ZAP scan ([above](#the-zap-baseline)); its verdict does not.

## Configuration files

A configuration file of the project may not switch a check off (`scripts/config_guard.py`, before the check):

| Tool | Refused | Named in the summary |
|---|---|---|
| hadolint (`.hadolint.yaml`, `.hadolint.yml`) | `no-fail`, `failure-threshold` `none` or `ignore` | another `failure-threshold`, `ignored`, `override` |
| shellcheck (every tracked `.shellcheckrc` and `shellcheckrc`) | a `disable` with anything but single codes (`all`, a range), also in a comment; a link | each `disable`; the folders of the relaxed list |
| `ct` (`.github/ct.yaml`) | every key that can run a command, pass arguments to helm or leave a chart out, and any key not known; a missing `lint-conf` or `chart-yaml-schema`, for which `ct` would look by itself | `chart-yaml-schema` (the project's schema); `validate-*` keys, which have no effect |
| yamllint (`ct`'s `lint-conf` and what it extends) | `ignore`, `ignore-from-file` | disabled and warning-only rules, `extends` |

Chart.yaml validation and YAML linting are turned on on the command line. `shfmt` gets its options on the command line
and applies no `.editorconfig` ignore rule to the files it is given; `kubeconform` and `promtool` read no
configuration file. `kyverno test` fails when the policy tests hold no result at all. Comments that switch a rule off
inside a checked file (`# shellcheck disable=...`, `# hadolint ignore=...`, `# yamllint disable...`) stay allowed: a
reader of the change sees them.

## The baseline is no profile

`reusable-baseline.yml` is for a repository that is not a service ([baseline.md](baseline.md#the-baseline)). It has no
`project.yaml`, no planner, no gate modes and no override. Every part is on and a failed part makes the run red.

## The security scans

`reusable-security.yml` runs whatever changed, one job for each scanner, without any code of the project. Each has
`contents: read` and nothing more, but for the CodeQL scan, which also has `security-events: read`, and the upload jobs,
which alone have `security-events: write`. A gate's verdict is its scanner's own result. The findings of CodeQL, pip-audit,
OSV-Scanner, Checkov and Kubescape go to code scanning ([below](#findings-in-code-scanning)); every scanner leaves artifacts.

| Gate | What runs | Green means |
|---|---|---|
| `secret-scan` | gitleaks (`scripts/secret_scan.py`): base..head of a pull request, every commit of the checkout else | gitleaks counted exactly the commits that change a line of a file that stays, and found nothing |
| `workflow-hardening` | `check_workflows.py --project`, the hardening lint without `osv-coverage`, actionlint (workflows), zizmor with its online audits (workflows, actions and `.github/dependabot.yml`), `nested-actions-check.sh` (also after a red lint) | no finding; a missing file list, token or `.github/allowed-actions.txt` fails |
| `dependency-review` | the dependency review action, pull requests only: from `high`, licences of `grant.yaml` | the action passed; where GitHub refuses it (no dependency graph, no paid feature on a private repository) the gate fails |
| `pins` | `pins-refresh.sh --check` (changed rows towards the default branch, else all) and `locks-check.sh` over the project's `tools/requirements` | every vendor answered and agreed. A Dockerfile that `project.yaml` names but lacks, and a Renovate annotation naming another repository than the pin's, fail |
| `iac-scan` | Checkov (`scan-iac.sh`) over the files and rendered charts, the bootstrap chart among them; on a pull request over the base too | report `GREEN` and exit 0, and no skipped check that the base does not have |
| `sast` | CodeQL, `security-extended`, without a build, for Python and for JavaScript and TypeScript | every language of the project was scanned to the end, and in `production` nothing new is high or critical ([below](#codeql)) |
| `scorecard` | OpenSSF Scorecard, on the default branch only | a readable result, and in `production` the limits ([below](#scorecard)) |
| `kubernetes-scan` | Kubescape (`scan-k8s.sh`) over the manifests and the charts as they render with their `ci/identity.yaml` and `ci/scan-iac.yaml` | report `GREEN` and exit 0. A finding without an exception fails it, and so does an error of the tool or a scan of a part only. With neither a chart nor a manifest it is off, and green; tracked files in `node_modules` are not read and fail it ([below](#findings-in-code-scanning)) |
| `advisory-scanners` | pip-audit (from every tracked `uv.lock`), OSV-Scanner, GuardDog | each read everything and found nothing; exit 1, 2, 3 and 127 all fail the job. One case is green: OSV-Scanner or GuardDog skipped the scan, and neither the commit under test nor, on a pull request, its base tracks a dependency manifest or lockfile (a submodule counts as one). The job says `nothing to scan`, and OSV-Scanner uploads a complete run without findings. pip-audit is green without a `uv.lock` and a Python manifest with dependencies |

No variable switches a scan off: `CODE_SECURITY` of today's workflows is not read. The dependency graph is free on
public repositories; a private one needs the paid feature, or the floor gate fails.

A scan reads from the **base** what a pull request could use against it: from the base commit towards the default
branch, else from the default branch. On other events the checkout is the base. An input the pull request removes (a
pin file, a lockfile, a chart) is named in the summary with a warning.

| What could silence a scan | What happens to it |
|---|---|
| `.gitleaks.toml` | not read: the scan reads commits through a bare repository, with this repository's configuration |
| `.gitleaksignore` | the base's, and only fingerprints of one commit (`commit:file:rule:line`); others are dropped and named |
| `gitleaks:allow` comments | not honoured |
| `.gitattributes` (`-diff`, `binary`) | not read; binary files are scanned as text |
| `.github/zizmor.yml`, `zizmor.yml` | the base's; a change is named. For a shared workflow [called by tag](workflow-rules.md#the-shared-workflows-by-tag) a `ref-pin` policy of that path is added |
| `# zizmor: ignore` comments | a new one is refused; those of the base stay and hold |
| `.github/actionlint.yaml` | not read, and named (self-hosted labels are therefore unknown) |
| `# shellcheck disable` in a `run:` block | allowed: a reader of the change sees it (actionlint runs shellcheck with `--norc`) |
| `.checkov.yaml`, `.checkov.yml` at the top | refused |
| `checkov:skip`, `bridgecrew:skip`, `cortex:skip` comments and skip annotations, however written (escaped keys, built by a chart template, moved) | each (check, file, resource) that Checkov skips and did not skip on the base is refused, unless the object only moved: it is gone from its old file, the base did not have it in the new one, each object of that name that left its file had the skip, and the base was scanned whole (a pod check names the pod by its labels: another label is a new skip). A skip annotation that a signed chart library brings is accepted and named ([below](#the-skips-of-a-chart-library)); a plain new comment is refused before the scan |
| `<chart>/ci/identity.yaml`, then `<chart>/ci/scan-iac.yaml` (the render's values) | the base's. A chart that the change adds brings its own `ci/identity.yaml`, which is named, unless the change also removes or moves a chart: move it in one pull request, and add the file in the next. A new chart above a chart of the base (`charts/` in it) is refused. In a chart that is there already, add that file in one pull request and the value it is needed for in the next |
| `.kubescapeignore` | the base's; a change is named. `.github/changes.yml` needs no entry: it is left out while it holds no `apiVersion` |
| `infra/security/config.yaml` (exceptions of Checkov, Kubescape and OSV) | the base's, printed. A Kubescape exception can be [for named resources only](scanner-scripts.md#a-kubescape-exception-for-named-resources) |
| `infra/security/grant.yaml`, `.github/dependency-review-exceptions.txt` | the base's, printed |
| `osv-scanner.toml` | refused |
| `.github/codeql/` and every `codeql-database.yml` | removed from the checkout before CodeQL starts, on every event, and named: the queries, models and paths are this repository's |
| comments that suppress a CodeQL alert (`codeql[...]`, `lgtm`) | no effect on the verdict: a result marked as suppressed counts like any other |
| pip and uv configuration (`pip.conf`, `uv.toml`, `UV_*`, `PIP_*`) | not used: every uv call of ours has `--no-config`, `tools.sh` and `locks-check.sh` run uv outside the project and drop the variables; pip-audit reads uv's export alone |
| environment markers in `uv.lock` | taken off before pip-audit: every `name==version` of the export must be in a report |
| a `python` row in `tools/pins.tsv` that is a path | refused: `3.N` or `3.N.N` only |
| a local action outside `.github/actions` | found through its `uses:`, and checked by every rule |
| `mise.toml` settings that send downloads elsewhere | refused by `pins_refresh.py` |

### The skips of a chart library

A signed chart library ([chart-libraries.md](chart-libraries.md)) holds skip annotations of its own, with their reasons, which its
own release reviewed. A pull request that takes the library, or a new version of it, does not have them on the base.
`iac-scan` accepts such a skip and names it in the log when all of this holds (`scripts/library_skips.py`):

- in the render that Checkov read, the object is there once and is equal to what the signed packages alone render with
  the same values, and Checkov counted no other skip of that check for an object of that name in the chart;
- the key and the check are written in a file of the package. For this the packages are rendered once more with a random
  word in each: a skip that shows it cannot come from a value, a template or a file of the project;
- the object has no other skip, and no template of the library uses `tpl`, with which a value could run its templates.

Not for a check that Checkov reports on the pod of a workload (`CKV2_…`): it is a new skip. A package of
`type: library` renders all its objects with `include "NAME.all"`; one without it gives none. A chart for which this
cannot be told, or that renders an object without a `metadata.name`, gives none, with a notice that says why, and its
skips are new ones.

To accept a finding of the pull request itself (for CodeQL see [below](#codeql)), merge the fingerprint, comment or exception to the default branch
first.

What these scans do not see:

- `secret-scan` is not a proof that no secret was committed. gitleaks reads the added lines of each commit's diff, not
  the whole files: a secret of several lines of which a commit changes only some is not seen as one. Its own path
  allow-list (`node_modules`, `vendor`, lock files, images and the like) holds; commit messages, archives and what a
  submodule holds are not read. The count of commits is compared; gitleaks does not say which it read.
- A skip that the base has holds for whatever now has the same file, check and resource name. A file or resource with
  such a skip cannot be renamed in a pull request: rename it on the default branch.
- pip-audit audits the lock. A `requirements*.txt` beside it must hold rows of its export only, and each direct
  dependency of a manifest must be in it by name; a version range that the lock no longer meets is not seen.
- A workspace member named with `**` is not recognised: its manifest fails as one without a lock.
- `.github/allowed-actions.txt` is the pull request's own: it mirrors the repository's setting, which GitHub enforces.
- The dependency review blocks in the `runtime` scope only, the action's default, as today (decided).
- Checkov and Kubescape put a finding of a rendered chart on its template at line 1, one for each rule, when the
  rendered file holds one object; the reports in the artifact have each resource.

`sbom`, `vulnerability`, `licences` and `signed-images` come with the build on the default branch, not with `CI OK`
(`workflow:` in `policy/gates.yaml`), which only names them when a job of a workflow file of the project, at that commit,
calls `reusable-build-sign-attest.yml` of pipelines (`release-caller` in the plan). Without a caller a required one
fails `CI OK` and an advisory one is a warning.
`reusable-build-sign-attest.yml` ([release-images.md](release-images.md#release-the-images)) runs them, with `dast` for the backend image
and the image checks of `container-hardening`. A check follows its gate's mode in the plan. The SBOM is always made,
because an image without its SBOM statement does not verify.

### Findings in code scanning

pip-audit, OSV-Scanner, Checkov, Kubescape and CodeQL upload in jobs of their own, the only ones that may write, through
one action (`upload-findings`). The categories of the first four (`pip-audit`, `osv-scanner`, `checkov`, `kubescape`)
are the ones of today's `security.yml`, so open alerts carry over. The upload runs after findings too, and only for a
complete scan: an upload from a part of the project would close the alerts of the rest. The scan job leaves the findings
file, or a note that there is no complete scan; with neither, the upload fails. A pull request from a fork uploads
nothing. Where GitHub answers that code scanning is not enabled (a private repository without code security), the upload
job warns and passes, and the scan's own result still counts. Every other answer and every failed upload fails the gate;
an upload that code scanning refuses, or does not process, ends with one error line that names the artifact.
GuardDog uploads nothing.

A rendered file with several objects has one result for each rule and object (`kind/namespace/name`, its fingerprint),
so that a new object is a new alert. A finding in a chart that is committed as a package under `charts/` is at the
`Chart.yaml` that depends on it, at the line of that dependency (else line 1), also one for each rule and object. Dismiss
or fix it there. `iac-scan` is not complete when Checkov did not read a workload of a file with several objects.

When the last chart and manifest are removed, Kubescape says that there is nothing to scan and uploads a complete run
without findings, which closes the old alerts of its category. Every template of a chart is rendered and scanned, or
named as not scanned: then the scan is not complete.

### CodeQL

`scripts/sast.py` judges the SARIF file of this run, not GitHub's own check.

**High or critical** is a rule with a `security-severity` of 7.0 or more. A rule without one counts when its level is
`error`. A finding whose rule or severity cannot be read counts too.

**New** is decided against the default branch, on every event and for a pull request to any branch:

- The comparison is the newest CodeQL analysis of the default branch for the same language **that was made for another
  commit than the one under test**. GitHub's analysis holds every finding at that commit: the open alerts and the
  dismissed ones, not the fixed ones.
- A finding is old when that analysis holds the same rule with the same fingerprint (`primaryLocationLineHash`, made of
  the text of the lines). So a finding that moved, or whose file was renamed, is old. Each one is counted: a second copy
  of a known finding is new. A known finding that is now in another file is a warning that names both.
- A finding without a fingerprint is new.
- **When there is nothing to compare with** (no analysis yet, no right, GitHub does not answer) every high or critical
  finding is new, and the summary says so with the reason. Without such a finding the run is green.

What that means:

| Run | What happens |
|---|---|
| the first run of a project | every high or critical finding blocks. Run the default branch first: its run is red when it has some, and uploads them all the same. They are old from the next commit on |
| a pull request | compared with the default branch. An alert that only the pull request has, open or dismissed, never makes its finding old |
| the default branch | compared with an earlier commit. A finding that a new query or a merge brings turns the run red once. Running it again stays red, and the next commit is green: the alert stays open in code scanning until somebody fixes or dismisses it |
| a pull request right after a merge | until the default branch's run has uploaded, findings of that merge count as new. Run it again |

**To accept a false finding of a pull request**, change the code, or merge an override of `sast` first. Dismissing the
alert on the pull request changes nothing: accepted findings come from the default branch.

**A scan that did not finish is red** in every profile: no result file or two, one that is not CodeQL's, that names no
rule or no file that it read, that does not say the scan ended well or that holds an error of the whole scan, and a
project without a file of either language. A language whose last file the pull request removes is named with a warning.
Files of the other languages that CodeQL knows are named as not scanned.

**Every tracked file of the language must have been read.** The result lists the files that CodeQL read, and its warnings
and errors about single files. A file that is not on the list (also because a `tsconfig.json` names its folder as output),
or that has such a note (it does not parse), is **red when the pull request changes it**, compared with its base as in
[Parts](#parts). Otherwise, and on the default branch, it is a warning that names it. Left out are only the files that
CodeQL leaves out in every project, for JavaScript and TypeScript: `node_modules/`, `*.min.js` and `*-min.js`. The summary
names them.

The upload runs after a red verdict too, as [above](#findings-in-code-scanning): when it fails, the gate fails; without
code scanning it is left out with a warning. No variable switches it off.

Limits:

- The files that CodeQL always leaves out, and languages other than the two, are not scanned.
- Whoever may push a branch to the repository can upload a forged analysis for the default branch, just as they can
  replace the workflow that calls this one. The gate is for changes that are reviewed, not against those who may write.
- A private repository may need `actions: read` for the upload. The jobs do not ask for it.

### Scorecard

It runs on the default branch only (pushes, the schedule and manual runs), **never on a pull request or a tag**: several checks
read the default branch and its settings, and a pull request would be judged by what is already merged. So it cannot stop a merge: it turns the
default branch's run red afterwards. A new advisory for a dependency (`Vulnerabilities`) can do that without any change.

`scripts/scorecard.py` reads the JSON result. In `production` the total must be at least 6.0 and each of the four checks
exactly 10. Such a check without a result (Scorecard writes -1) or that is missing is not a 10 and fails. Another check without
a result does not block, but Scorecard leaves it out of the total, so the summary names it. No result, or one that
cannot be read, is red in every profile. So is an `osv-scanner.toml` in the project: it could leave ids out of
`Vulnerabilities`. In the other profiles the numbers are only reported.

The result is an artifact. It is not published to the Scorecard API and not uploaded to code scanning, so the job needs
no right to write. On a tag the plan has the gate off, with the reason
`tag`: it judges the default branch, not the tag's commit.

## Modes inside a called workflow

A called workflow has one boolean input for each gate, `required-<gate id>` (`required` when it has one gate). The one
exception is `chart-libraries`, which [has no input](#the-chart-libraries-gate). Its
jobs set `continue-on-error: ${{ !inputs.required... }}`, and GitHub then calls the call a success although a job
failed. So each job of an advisory gate notes its own failure and the workflow's last job reports it. A required gate has no
note: GitHub keeps it when only the failed jobs are run again, and the gate could never turn green. An advisory job whose runner dies
cannot note it, and counts as a success: this holds for every advisory gate, each leg of `kind` and `live-suite` too.

`off` means that the gate's jobs do not run. A workflow with more than one gate is called when any of them is on, so it
also has a boolean input `run-<gate id>` (default `true`) for each gate that may be off, and `reusable-ci.yml` passes
`false` for one that is. A floor gate has none. A job that another job needs runs when any job that needs it runs: the
frontends' build for the unit tests, the accessibility and Lighthouse, and the cluster job of `kind` for `dast`. So with
`kind` off and `dast` on, the cluster job still deploys and runs the suites before ZAP. A skipped job reports
`skipped`, which the final check takes only from a gate that is off (or whose parts do not run).
