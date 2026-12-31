# The Renovate preset

`renovate/default.json5` holds the update rules that every project shares.

## What it does

- Minor and patch updates arrive together, early on Monday. Each major update is its own pull request.
- A release must be 7 days old. A release without a date waits.
- Our own releases (`lodestar-platform/...`, on GitHub and `ghcr.io`) come at once, in their own group.
- Our own releases are named by a final tag, `vX.Y.Z`: never by a commit or a digest, and never a candidate (`-rc`).
  The tag is part of the identity that signs an image.
- Every other GitHub Action is pinned by digest, with its version as a comment. Images are pinned by digest too.
- Every title is `fix(deps): ...`.
- `.copier-answers.yml` is left to the template updates.
- A Helm dependency's version, `Chart.lock` and the committed package change in one pull request
  (`helmUpdateSubChartArchives`): the chart checks refuse one without the others
  ([chart-libraries.md](chart-libraries.md#use-a-chart-library)).
- A second Helm pinned as `helm3` in `mise.toml` stays on 3.x.
- Nothing merges by itself.

## Extend it

In the project's `renovate.json5`, name a final release tag of this repository:

```json
{
  "extends": ["github>lodestar-platform/pipelines//renovate/default.json5#vX.Y.Z"]
}
```

Renovate proposes the next tag like any other update.

The preset does not refresh lock files on a schedule. A project that turns `lockFileMaintenance` on must hold the
7 days where each lock is written (`exclude-newer` for uv, `minimumReleaseAge` for pnpm), and then give the
maintenance `"minimumReleaseAge": null` and `"minimumReleaseAgeBehaviour": "timestamp-optional"`.

## Override one rule

Add a rule to the project's own `packageRules`. It comes after the preset's rules, and a later match wins:

```json
{
  "packageRules": [{ "matchPackageNames": ["postgres"], "allowedVersions": "<19" }]
}
```

A project that already has a pin by commit on a shared workflow changes it to the tag by hand.

## What stays the owner's

- Merging the pull requests.
- Automerge for our own patch releases: the rule `Lodestar patch releases: automerge is off` in the preset.
- Installing the Renovate app on a repository.
