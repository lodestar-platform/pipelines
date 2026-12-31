# The baseline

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
   tag ([by tag](workflow-rules.md#the-shared-workflows-by-tag)). Every tracked `action.yml` of the repository counts, at any depth; one
   under `tests/**/fixtures/` that nothing uses is left out, and the summary says how many and where. actionlint with
   shellcheck, and zizmor with its online audits. zizmor's
   configuration is the default branch's; actionlint's is this repository's; a pull request cannot add a
   `zizmor: ignore` or a `shellcheck disable` comment. A repository without workflows passes and says so.
3. **Dependencies.** New advisories from high, and licences, on a pull request of a public repository. Otherwise the
   summary says why it did not run. A private repository would need GitHub's paid dependency review.

It leaves out what is made for the template and would fail another shape: the hardening lint, the nested-actions
check, and the rules of `check_workflows.py` beside the pins (top-level `permissions: {}`, time limits, expressions in
`run:`). Scans of code, images and infrastructure belong to [`reusable-ci.yml`](use-shared-ci.md#call-the-shared-ci).

For a code scan beside the baseline, a public repository switches on GitHub's default setup: Settings, Advanced
Security, CodeQL analysis, Set up, Default. It needs no file. It reports and blocks nothing. A project that calls
`reusable-ci.yml` leaves it off: its gate `sast` runs CodeQL.
