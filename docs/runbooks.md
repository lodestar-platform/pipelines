# Runbooks

What to do, step by step, with the shared CI: move a project to another release, go back to the one before, deal
with a red candidate or a faulty release, and relax a gate for a while. How each part works is in
[README.md](README.md) and [gates.md](gates.md).

| You want to | Go to |
|---|---|
| publish a release of this repository | [Release this repository](releasing.md#release-this-repository) |
| know why the candidate run is red | [The candidate run is red](#the-candidate-run-is-red) |
| move a project to another release | [Move a project to a release](#move-a-project-to-a-release) |
| undo such a move | [Go back to the release before](#go-back-to-the-release-before) |
| repair a release that is already published | [A published release has a fault](#a-published-release-has-a-fault) |
| know why a gate is red | [A gate is red](#a-gate-is-red) |
| accept one finding | [Accept one finding](#accept-one-finding) |
| relax a gate for a while | [Relax a gate with an override](#relax-a-gate-with-an-override) |
| understand a failure that names no cause | [Troubleshooting](#troubleshooting) |

Release of this repository: `tests/test_caller_actions.py` fails when a new line of `policy/caller-actions.txt` is not
named in `CHANGELOG.md`.

The commands below run in the root of the project that calls the shared CI, unless a step says otherwise. They need
`gh`, signed in.

## The candidate run is red

`make candidate-run` in this repository ended with exit 1, and the status `candidate` on the release pull request says
`failure`. Nothing is published, so nothing has to be taken back.

1. Open the draft pull request that the status links to. It is closed, but its checks stay readable.
2. Read the errors of its failed runs. `BRANCH` is the draft's branch, `candidate/pipelines-SHORT`:

   ```bash
   gh run list --repo OWNER/PROJECT --branch BRANCH --json databaseId,name,conclusion
   gh run view RUN_ID --repo OWNER/PROJECT --log-failed
   ```

3. Decide whose fault it is. Look at the newest run on the project's main branch:
   - red there with the same error: the project's fault. Repair the project first;
   - green there: the candidate's fault. Repair it here by a pull request with its changelog entry.
4. The merge moves the release pull request to a new commit, and the old status no longer counts. Run
   `make candidate-run` again.

The candidate run sees only what its project uses. A project with the profile `lite` runs neither the gates that
`lite` leaves out nor their rules on pull requests. Choose a project with the profile that the change touches.

## Move a project to a release

Renovate opens this pull request for a project that extends [the preset](renovate.md). By hand:

1. Read the release's section in [CHANGELOG.md](../CHANGELOG.md).
2. List every reference. All of them move together:

   ```bash
   git grep -n 'lodestar-platform/pipelines' -- .github 'renovate*'
   ```

   The newest release: `gh release view --repo lodestar-platform/pipelines --json tagName --jq .tagName`.

3. Change each tag `@vX.Y.Z`. A reference by commit needs the new tag's commit, and the tag in its comment:

   ```bash
   gh api repos/lodestar-platform/pipelines/commits/vX.Y.Z --jq .sha
   ```

4. Compare [`policy/caller-actions.txt`](../policy/caller-actions.txt) at the new tag with the project's `.github/allowed-actions.txt`, and add
   what is new. The repository's Actions settings need the same lines.
5. Open a pull request. Expected: the check ending in ` / CI OK` and the project's own `CI OK` are green.
6. After the merge, read every run on the main branch, not only CI. The release workflow doesn't run on a pull request,
   so the merge is the first time the new version builds and signs this project's images.

Some files count from the main branch on purpose, so that a pull request can't lower its own bar: the profile,
the overrides and the scanners' ignore lists. A change to them shows its effect only after its merge.

## Go back to the release before

A project goes back by a pull request, like any other change. No tag is moved or deleted.

1. Find the commit that moved the project, and revert it on a branch:

   ```bash
   git log --oneline -5 -- .github/workflows
   git switch -c fix/previous-shared-ci
   git revert --no-edit COMMIT
   ```

2. Check that every reference names the old release again, with the `git grep` above.
3. Open the pull request and merge it when it is green.

Images that the newer release signed stay valid: the [admission policy](admission.md) accepts every final tag of
the shared workflow. Renovate may offer the newer release again: leave that pull request unmerged until the repaired
release is out.

## A published release has a fault

A published release is immutable, and a `v*` tag of this repository is never deleted or moved: projects name it, and
signatures hold its name. The repair is always the next patch release.

1. Tell the projects that use it to go back, or to wait with the move.
2. Repair the fault here by a pull request, with a test that is red without the repair and a changelog entry.
3. [Release](releasing.md#release-this-repository) the patch version, with the trial on a project that showed the
   fault.
4. Move the projects to it.

This happened with 1.0.0: `CI OK` was red on every pull request in the profiles `standard` and `production`, because
the advisory gate `ai-review` had no job. The trial project used `lite`, which leaves that gate out. 1.0.1 repaired it,
and a test now checks the plan of every profile against the jobs of `reusable-ci.yml`.

## A gate is red

1. Open the red job. `CI OK` names the gates that failed; the job of a gate has its summary at the end of the run's page.
2. Find the gate: [what each one runs](gates.md#shared-checks-and-the-projects-code), and [the security scans](gates.md#the-security-scans).
3. For `chart`, the steps run in this order, and the first red one is the cause: the chart libraries
   ([reasons](chart-libraries.md#use-a-chart-library)), `ct lint`, every values file, the CRD schemas, the rules, `kubeconform`,
   `make ci-chart-tests`. A missing or undeclared part
   is explained in [the chart gate](chart-gate.md#the-chart-gate).
4. Run the same script on your computer: [the gate scripts](gate-scripts.md#the-gate-scripts). For `chart` these are `chart-values.sh`,
   `kubeconform.sh` and `rules-test.sh`.
5. The log names no cause: [Troubleshooting](#troubleshooting).

## Accept one finding

For a finding that is false, or has no fix yet, while the rest of the gate stays strict.

1. Write the finding's ID and the reason into the scanner's list: `exceptions` in `infra/security/config.yaml` for OSV, Checkov and Kubescape
   ([the form](scanner-scripts.md#what-a-project-may-override-and-what-not)); for a licence, `.github/dependency-review-exceptions.txt`, one package URL a line, such as
   `pkg:npm/some-package`, with the reason in a comment line that starts with `#`.
2. Merge that alone. These lists are read from the main branch, so the change counts for the next pull request.

**Such an exception never ends by itself.** Write a date to look at it again beside the reason. Only an override, below, ends by itself, and it
relaxes the whole gate.

## Relax a gate with an override

For a gate that is red for a known reason and for a limited time. The five floor gates can't be relaxed.

1. Write down the reason, as an ADR in the project or behind an https link.
2. Add an entry to `.github/gate-overrides.yaml` ([the format](gates.md#write-an-override)). `expires` is at most
   90 days ahead.
3. Open a pull request with this change alone and merge it. The gate is still as strict as before on this pull request:
   a relaxation counts only once it is on the main branch. If the same gate is red here too, only somebody
   whom the repository's ruleset lets past the checks can merge it. That is the owner's decision, with the reason in the pull request.
4. Check the next pull request: the planning job's summary names the override.
5. Remove the entry before its end date. **An expired entry makes main's runs red**, and pull requests that keep it. The
   [weekly report](override-report.md#the-weekly-override-report) lists the ones that ended.

An override for the context `main` can leave a release without a passed statement for that gate. The admission policy of
the profile `production` then refuses the images.

## Troubleshooting

### A run ends with "workflow file issue" and no job

- **Symptom:** the project's run fails at once, GitHub says "workflow file issue", and there is no job and no log.
- **Evidence:** seen on 2026-12-24. The call named a commit; it worked while the commit's branch existed and ended this
  way after the branch was deleted.
- **Cause:** a reusable workflow called by commit is found only while that commit is on a branch or a tag.
- **Fix:** name a release tag, `@vX.Y.Z`. For a trial, name a commit that is on `main`.

The same message with no job also comes from a caller that grants fewer permissions than [the example caller](use-shared-ci.md#call-the-shared-ci), such as one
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
