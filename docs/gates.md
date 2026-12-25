# Gates

A gate is one kind of check. A profile says for each gate, on a pull request and on main, whether it is
`required` (a failure blocks), `advisory` (a failure is only reported) or `off`. The files in `policy/` are the
policy; a test compares the table below with them.

## The gates

The floor gates are required wherever they run, in every profile. No profile, override or input relaxes them.

| Gate | Floor | What it checks |
|---|---|---|
| `secret-scan` | yes | Secrets in the commits (gitleaks, push protection). |
| `workflow-hardening` | yes | Pinned actions, workflow lint and least-privilege tokens. |
| `dependency-review` | yes | New dependencies with known vulnerabilities. |
| `signed-images` | yes | Images signed, with provenance. |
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
| `sbom` |  | A software bill of materials per image. |
| `vulnerability` |  | The vulnerability gate on the images (grype). |
| `licences` |  | Licence check (grant). |
| `dast` |  | DAST (ZAP baseline). |
| `advisory-scanners` |  | pip-audit, osv-scanner and guarddog. |
| `docs` |  | Doc links, docs shell lint and the docs site. |
| `scorecard` |  | OpenSSF Scorecard. |
| `pr-title` |  | The pull request title is a Conventional Commit. |
| `ai-review` |  | Review by an outside model. Never required. |

## The profiles

| Gate | lite PR | lite main | standard PR | standard main | production PR | production main |
|---|---|---|---|---|---|---|
| `secret-scan` | required | required | required | required | required | required |
| `workflow-hardening` | required | required | required | required | required | required |
| `dependency-review` | required | off | required | off | required | off |
| `signed-images` | off | required | off | required | off | required |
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
in `standard` and `production`, against the kind cluster, as the template does today.

| Setting | lite | standard | production |
|---|---|---|---|
| vulnerability fail level | high | high | medium |
| accepted findings need VEX | no | no | yes |
| Scorecard threshold | none | none | none yet: decided later, from the score at that time |

## Choose a profile

Write it in the project's `project.yaml`:

```yaml
profile: production
```

Without the line, the profile is `standard`. The planner reads only `profile`. It accepts the keys `name`,
`frontends`, `dockerfiles`, `docs_site`, `manifest_folders`, `kind_suites` and `live_suites` and refuses any other
key.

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
| `no-chart` | `chart`, `kind` |
| `no-images` | `signed-images`, `container-hardening`, `live-suite`, `sbom`, `vulnerability`, `licences`, `dast` |
| `no-docs` | `docs` |
| `no-iac` | `iac-scan` |
| `paths-unchanged` | `lint`, `unit-tests`, `container-hardening`, `shell-policy-tests`, `migration-lint`, `api-compatibility`, `accessibility`, `lighthouse`, `integration-tests`, `chart`, `kind`, `live-suite`, `iac-scan`, `dast`, `docs` |

`gate_planner.py summary` turns the plan on stdin into Markdown for the run's summary. Text from the project is
shown as code. `gate_planner.py expiring --overrides FILE --today DATE [--days 14]` lists the overrides that
end within the days or have ended.

## Parts

The planning job says for each part of a project whether it is `run`, `unchanged`, `absent` or `removed` (`parts` in
the plan; `parts.site` says the same of the docs site's folder). The table of which gate belongs to which part is
`scripts/parts.py`.

| Part | In a project when | Gates |
|---|---|---|
| `backend` | `src`, `pyproject.toml`, `uv.lock` or `alembic.ini` is there | `lint`, `migration-lint`, `unit-tests`, `integration-tests`, `api-compatibility` |
| `frontend` | its folder is there | `lint`, `unit-tests`, `api-compatibility`, `accessibility`, `lighthouse` |
| `frontend-astro` | its folder is there | `lint`, `unit-tests`, `accessibility`, `lighthouse` |
| `docs` | the docs site's folder or a tracked Markdown file is there | `docs` |
| `chart` | the chart's folder is there | `chart` |
| `images` | a tracked Dockerfile or `.github/container-images.yml` is there | `container-hardening` |
| `shell` | a tracked `.sh` or `.bats` file is there; never `unchanged` | `shell-policy-tests` |
| `policies` | the policy folder is there; never `unchanged` | `shell-policy-tests` (its Kyverno tests) |
| `kind` | the chart's folder is there | `kind` |
| `live` | a tracked Dockerfile or `.github/container-images.yml` is there | `live-suite` |

- `absent`: neither the pull request nor its base has it.
- `unchanged`: only on a pull request to the default branch, when the base's filter file answers false for the part's
  name (`frontend_astro` for `frontend-astro`) **and** git shows no change there: the part's folder; for the backend its
  four marks, `alembic` and `tests`; for `docs` the site's folder, every `.md` file, `lychee.toml` and `Makefile`; for
  `chart` the folder, `project.yaml`, `Makefile`, `scripts`, `deploy`, `infra`, `.github`, `tools` and the mise files; for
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
  ([README.md](README.md)), and so does a folder that `frontends` or `docs_site` of `project.yaml` declares and that is
  nowhere. A part moved to another place is therefore found, not taken for removed, unless a listed folder holds it.
- A gate is switched off only when every part that holds it is unchanged, absent or removed: `paths-unchanged` if one
  is unchanged, else `no-frontend`, `no-backend`, `no-docs`, `no-chart` or `no-images` where the policy allows it. `shell-policy-tests`
  is never switched off by a part: its call always runs, as does the call of the security scans. `iac-scan` is `no-iac`
  when the checkout has nothing Checkov reads here: no chart, `.tf`, `.tofu` or `.template` file, no
  Kubernetes manifest and no CloudFormation template. Dockerfiles and compose files do not count (`container-hardening`
  checks Dockerfiles). Only the checkout decides; when the base had such a file, the summary says so in bold and the
  pull request shows a warning. A `.yaml`, `.yml` or `.json` file with a NUL byte counts, and in doubt the scan runs. Without a backend,
  `api-compatibility` is `no-backend` and `migration-lint` is `no-database`. `lint` and `unit-tests` have no such reason:
  in a project without any part they stay required and fail.
- A call of `reusable-ci.yml` runs when a part of one of its gates is `run` (the shell call: always). The frontend's call also runs for a change
  of the backend alone (the OpenAPI drift check) or of the static frontend alone (the guards); its other jobs are then
  skipped.
- The `docs` gate checks the Markdown's links and the guides' shell blocks. With a docs site it also builds and checks
  the site.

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

`kind` and `live-suite` run what the project lists ([README.md](README.md#the-cluster-tests-and-the-live-suite)). Their
verdict is the exit status of the project's make targets, after the project's own code ran in the same job. So:

- **A target is only as good as its recipe.** A recipe that does nothing, or a test run that skips every test, passes.
  The shared job refuses a missing target and one with nothing to do, and does not count tests.
- The list of the pull request runs, so it can shorten it. The summary names what it left out, and a warning on the
  run's checks does too; review it.
- A list that is not empty keeps its gate on: without its chart or Dockerfile the jobs run and fail, and the part is
  neither `absent` nor `removed`.
- Code of the deploy or of a suite can replace the tools or scripts of the later steps. The list itself is read in a
  job of its own, before any of it, and the job's result comes from GitHub.

## Shared checks and the project's code

A job's steps share the machine: the project's code (its make targets, scripts, tests, package installs) could replace
this repository's scripts and tools, or set `BASH_ENV` for the steps after it. So the shared checks run first. The
chart job starts with `ct lint`, which also fetches the chart's dependencies for the renders, and ends with
`kubeconform` and `make ci-chart-tests`; the shell job runs the Kyverno tests before it
installs the project's tools and runs its bats files.

Where this cannot hold, the check is only as good as the project's code is honest:

- `kubeconform.sh` runs the project's bootstrap script, so its renders after that script are checked behind project
  code.
- `migration-lint` renders the SQL with the project's Alembic, after the project's install.
- The Lighthouse budgets judge what the project's build made.
- The coverage floor is judged by the project's own Python environment, after `make unit-test`.
- Where a job needs both languages, `setup-node` runs after the project's Python packages are installed.
- `setup-node` checks the pnpm version after the project's script installed it, and Playwright's system packages and
  browser come from the project's own Playwright.
- The image checks run what the project's Dockerfile built, in containers.
- `kind` and `live-suite`: every target after the first, the state of the cluster on failure and its deletion run
  behind project code.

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

## The security scans

`reusable-security.yml` runs whatever changed, one job for each scanner, each with `contents: read`, the whole history
and no code of the project. A gate's verdict is its scanner's own result; SARIF uploads are not here yet.

| Gate | What runs | Green means |
|---|---|---|
| `secret-scan` | gitleaks (`scripts/secret_scan.py`): base..head of a pull request, every commit of the checkout else | gitleaks counted exactly the commits that change a line of a file that stays, and found nothing |
| `workflow-hardening` | `check_workflows.py --project`, the hardening lint without `osv-coverage`, actionlint (workflows), zizmor with its online audits (workflows and actions), `nested-actions-check.sh` | no finding; a missing file list, token or `.github/allowed-actions.txt` fails |
| `dependency-review` | the dependency review action, pull requests only: from `high`, licences of `grant.yaml` | the action passed; where GitHub refuses it (no dependency graph, no paid feature on a private repository) the gate fails |
| `pins` | `pins-refresh.sh --check` (changed rows towards the default branch, else all) and `locks-check.sh` over the project's `tools/requirements` | every vendor answered and agreed |
| `iac-scan` | Checkov (`scan-iac.sh`) over the files and rendered charts, the bootstrap chart among them; on a pull request over the base too | report `GREEN` and exit 0, and no skipped check that the base does not have |
| `advisory-scanners` | pip-audit (from every tracked `uv.lock`), OSV-Scanner, GuardDog | each audited everything; exit 1, 2, 3 and 127 all fail the job |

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
| `.github/zizmor.yml`, `zizmor.yml` | the base's; a change is named |
| `# zizmor: ignore` comments | a new one is refused; those of the base stay and hold |
| `.github/actionlint.yaml` | not read, and named (self-hosted labels are therefore unknown) |
| `# shellcheck disable` in a `run:` block | allowed: a reader of the change sees it (actionlint runs shellcheck with `--norc`) |
| `.checkov.yaml`, `.checkov.yml` at the top | refused |
| `checkov:skip`, `bridgecrew:skip`, `cortex:skip` comments and skip annotations, however written (escaped keys, built by a chart template, moved) | each (check, file, resource) that Checkov skips and did not skip on the base is refused; a plain new comment is refused before the scan |
| `<chart>/ci/scan-iac.yaml` (the render's values) | the base's |
| `infra/security/config.yaml` (exceptions of Checkov and OSV) | the base's, printed |
| `infra/security/grant.yaml`, `.github/dependency-review-exceptions.txt` | the base's, printed |
| `osv-scanner.toml` | refused |
| pip and uv configuration (`pip.conf`, `uv.toml`, `UV_*`, `PIP_*`) | not used: every uv call of ours has `--no-config`, `tools.sh` and `locks-check.sh` run uv outside the project and drop the variables; pip-audit reads uv's export alone |
| environment markers in `uv.lock` | taken off before pip-audit: every `name==version` of the export must be in a report |
| a `python` row in `tools/pins.tsv` that is a path | refused: `3.N` or `3.N.N` only |
| a local action outside `.github/actions` | found through its `uses:`, and checked by every rule |
| `mise.toml` settings that send downloads elsewhere | refused by `pins_refresh.py` |

To accept a finding of the pull request itself, merge the fingerprint, comment or exception to the default branch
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
- Kubescape stays with the template for now.

`sbom`, `vulnerability`, `licences` and `signed-images` come with the build on the default branch. `sast`,
`scorecard` and `dast` have no job yet.

## Modes inside a called workflow

A called workflow has one boolean input for each gate, `required-<gate id>` (`required` when it has one gate). Its
jobs set `continue-on-error: ${{ !inputs.required... }}`, and GitHub then calls the call a success although a job
failed. So each job notes its own failure and the workflow's last job reports it. An advisory job whose runner dies
cannot note it, and counts as a success: this holds for every advisory gate, each leg of `kind` and `live-suite` too.
