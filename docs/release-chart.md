# Release the chart

`reusable-chart-release.yml` packages the chart, pushes it to `ghcr.io/OWNER/REPO/charts/NAME`, signs and attests it
and verifies it. `NAME` is the name in `Chart.yaml`. Call it after the images, in the same file:

```yaml
name: Release
on:
  push:
    branches: [main]
    tags: ["v*"]
permissions: {}
jobs:
  images:
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the images, the signatures and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml@vX.Y.Z
  chart:
    needs: images
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the chart, its signature and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-chart-release.yml@vX.Y.Z
```

The events, the identity and what the project needs are [those of the images](release-images.md). The input is `chart-directory` (default
`charts/app`) and `charts-folder` ([several charts](#several-charts-in-one-repository)). The outputs are `chart`,
`version` and `digest`, empty unless the chart verified. A tag push whose chart was not pushed, signed and verified
ends red.

- **Versions.** A tag `vX.Y.Z` or `vX.Y.Z-PRE` (semver) gives the chart that version and appVersion; the ones written in
  `Chart.yaml` are ignored. Any other `v*` tag fails, `+` included, which an OCI tag cannot hold. A push to the default
  branch publishes no chart and succeeds. A call by commit is a candidate: `VERSION-candidate.RUN.ATTEMPT`, with
  `0.0.0` as `VERSION` on the default branch.
- **Dependencies** are only signed chart libraries, committed as their packages and checked before the package is made
  ([Use a chart library](chart-libraries.md#use-a-chart-library)). `helm package` downloads nothing.
- **A version is pushed once.** The run asks the registry first: a version that exists fails the run, and so does a
  registry that does not answer. Release a new version, or delete that version of the package and run the failed jobs
  again.
- What is signed is what was packaged: the manifest must be a helm chart whose one layer is this run's package.

## Several charts in one repository

With `charts-folder`, each chart has its own version and its own tag. The folder holds one folder for each chart
(`.` is the repository's root). This caller releases the chart that the pushed tag names:

```yaml
name: Release charts
on:
  push:
    tags: ['*-v[0-9]*']
permissions: {}
jobs:
  chart:
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the chart, its signature and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-chart-release.yml@vX.Y.Z
    with:
      charts-folder: charts
```

- **The tag** `NAME-vX.Y.Z` or `NAME-vX.Y.Z-rc.N` releases the chart in `charts/NAME`, and only that, to
  `ghcr.io/OWNER/REPO/NAME`. `NAME` is lower case letters, digits and single hyphens, and starts with a letter.
- **`Chart.yaml`** must say `name: NAME` and `version:` the tag's version: raise it in a commit first. `appVersion` stays
  as the file has it, or absent.
- **Refused, with a red run:** a plain `vX.Y.Z` tag, another ref, a missing chart, another name or version, a linked
  folder or `..`, and `chart-directory` beside `charts-folder`. A push to the default branch publishes no chart and
  succeeds, also for a call by commit (there is no chart to name).
- **A candidate** (a call by commit) on a tag is `VERSION-candidate.RUN.ATTEMPT`.
- **Verify** with the chart's own tag: `verify-image.sh ghcr.io/OWNER/REPO/NAME@sha256:DIGEST --chart --source-tag
  NAME-vX.Y.Z ...` ([evidence.md](evidence.md#verifying-an-image)).
- A chart cannot have the package of an image of `.github/container-images.yml`: the run is refused, also when that
  file cannot be read.
- A workflow that releases images on `v*` also starts on a tag such as `vault-v1.0.0`: give it `v[0-9]*`.
- GitHub starts no run when more than three tags are pushed at once.
