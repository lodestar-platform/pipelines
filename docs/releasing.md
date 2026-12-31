# Release this repository

- **When:** `main` holds changes that projects should get.
- **Before you start:** the changes have their entries under `[Unreleased]` in `CHANGELOG.md`.
- **How long:** not measured.
- **Who:** the owner approves, merges and publishes.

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
5. Try the version on a real project before it is published ([Before publishing](#before-publishing-the-trial-on-a-project)).
6. The owner reads the draft and publishes it.

The App, its variable and its secret are named at the top of `release-please.yml`. The names gate
(`tests/test_names.py`, part of `make python-check`) checks names against `NAMING.md`.

## Before publishing: the trial on a project

The tag exists as soon as the release pull request is merged, and the release is still a draft (step 4). So the
project's normal update to the new version is the trial, with every rule of the project in force:

1. Check that the tag names the merge commit:
   `gh api repos/lodestar-platform/pipelines/git/ref/tags/vX.Y.Z --jq .object.sha`
2. In the project, open the update as an ordinary pull request: the callers in `.github/workflows/` name `vX.Y.Z`; one
   that is pinned to a commit gets that commit, with the comment `# vX.Y.Z`. If `policy/caller-actions.txt` has new lines,
   add them to the project's `.github/allowed-actions.txt`, or the trial is red through no fault here.
3. Expected: `CI OK` is green. Do not merge the pull request yet.
4. The owner publishes the draft (step 6). Then merge the project's pull request.

If it is red through a fault here: do not publish. Delete the draft release, but keep its tag, which cannot be moved or
deleted. Repair the fault by a pull request with its changelog entry; the next patch version is the next trial. The
number of the faulty version is not used again.

A pull request does not run the project's release. If the version changes how images or the chart are built or signed,
watch the first release of the project after the merge.

## The candidate run, for a project that does not check its pins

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
