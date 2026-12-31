# Rules for workflows and actions

`scripts/check_workflows.py` reads every workflow and composite action and fails on:

- **a.** A step that uses an action by a tag, a branch or a short commit. Use the full commit with a `# vX.Y.Z`
  comment. An action of this repository is `$/.github/actions/<name>`, and that folder holds its `action.yml`; no
  other `$/` path is accepted. A `docker://` image needs its sha256 digest, also as the
  `runs.image` of a Docker action. `./` is refused: in a called workflow it
  is the caller's file.
- **b.** A job that calls a workflow other than `./.github/workflows/<file>`, or a file that is not there.
- **c.** A `uses:`, `repository:` or shell text that names this repository.
- **d.** `continue-on-error` other than `${{ !inputs.required }}`, or `${{ !inputs.required-<gate id> }}` in a workflow with
  more than one gate. A workflow that has it may run only on
  `workflow_call` and `workflow_dispatch`, and each of them declares that input: a boolean that states
  `default: true` or `required: true`; a default, when present, is true. Under any other event the input is empty and
  the job would be advisory. A composite action may not set `continue-on-error` at all.
- **e.** A workflow without `permissions: {}` at the top, or a job without its own `permissions` and
  `timeout-minutes`. A job that calls a workflow needs neither.
- **f.** An expression in `run:` that names anything off this list: `github.sha`, `run_id`, `run_number`,
  `run_attempt`, `repository`, `repository_id`, `workspace`, `action_path`, `event_name`, `server_url`, `api_url`,
  `ref_type`, `ref_protected` (all `github.`) and `runner.<name>`. Operators, strings and functions around these are
  fine. For any other value, set it in `env:` and write `"$NAME"` in the script. An expression that cannot be read is
  refused too.

- **g.** A workflow with more than one event under `on:` without [the run-name line](labels-and-run-names.md#run-names). Only reported with
  `--pins` and `--project`.

It exits 1 on a problem, and 2 when it finds nothing to read or cannot read a file.

`--pins` checks another repository for rules **a** and **b** only, as [the baseline](baseline.md#the-baseline) does.

`--root DIR --project` checks another repository (the `workflow-hardening` gate): in **a** an action of the project is
`./PATH`, **b** also takes another repository's workflow at a full commit with its version comment (and the shared
workflows [by tag](#the-shared-workflows-by-tag)), and **c** and **d**
are off. `--files LIST` checks the files of a NUL-ended list instead of those under `.github`.

## The shared workflows by tag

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
