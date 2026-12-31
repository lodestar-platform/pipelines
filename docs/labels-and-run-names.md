# Run names and labels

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
