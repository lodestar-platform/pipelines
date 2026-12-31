# Release the images

`reusable-build-sign-attest.yml` builds each image of `.github/container-images.yml` once for each platform, checks
that digest, and signs and attests only what passed. It runs on a push to the default branch or of a `v*` tag. On any
other event it refuses, and nothing gets a right to write.

```yaml
name: Release
on:
  push:
    branches: [main]
    tags: ["v*"]
permissions: {}
concurrency:
  group: release-${{ github.ref }}
  cancel-in-progress: false
jobs:
  images:
    permissions:
      actions: read # the CI results of the commit
      contents: read
      packages: write # the images, the signatures and the statements
      id-token: write # keyless signing
      attestations: write # GitHub's record of each statement
    uses: lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml@vX.Y.Z
```

Name a final release tag: it is part of the identity that signs, and admission accepts only final tags. A full commit id
is for a trial: its images are candidates, which get neither the release tag nor `latest`, only the tag of their run.
Anything else is refused before a push.

The project needs:

- `.github/container-images.yml`, each repository below `ghcr.io/OWNER/REPO/`. DAST scans the image with the id
  `backend`, at `dast.health_path` of `infra/security/config.yaml`.
- A `ci` that calls `reusable-ci.yml` on the push to the default branch. The release waits for its `CI OK` and signs
  only when it passed.
- A public repository, or GitHub Enterprise Cloud with the variable `ATTESTATIONS_ENABLED` set to `true`.

The order is: build and push by digest, the index under a tag of this run alone, then the SBOM, the vulnerability
scan, the image checks, the licences, DAST and the CI results beside each other, the documents
([evidence.md](evidence.md)), signing, `verify-image.sh`, and then the tags. The gate plan sets each check's mode
([gates.md](gates.md)). A required check that failed stops the run before any signature. An advisory one says `failed`
in its document; one that left no report has no document. The SBOM is made whatever the gate `sbom` says, because an
image without it does not verify.

Nothing that is signed, attested, tagged or listed is taken from an artifact by its name: digests are job outputs, and
the documents are downloaded by the id of their upload. Before signing, the index in the registry must hold exactly the
platforms that were built. A release holds at most 6 images and 12 images and platforms. The test summary relies on the
project's own workflow files at that commit: whoever can change them on the default branch can make it say passed.

- **The release tag** `VERSION-CHANNEL-SHA` is set on the verified digest, and never moved. A tag that names another
  digest fails the run: the commit was released before. That image stays; release a new commit, or delete that version
  of the package and run the failed jobs again. A registry that does not answer also stops the run.
- **`latest`** moves at a final tag `vX.Y.Z` of the project, and only when it is the highest final tag of the
  repository. Otherwise it stays, and the summary says so.
- One run at a time tags an image. GitHub keeps one waiting run: a third one cancels it; run its jobs again.

The statements are on the index digest, the one a Pod names; each platform's SBOM is also on its platform digest. The
outputs are `images`, `{"<id>": "repository@sha256:…"}` once every image verified, and the gate `report`.

The inputs are `arm64` (default `false`), `healthcheck-exempt-ids`, `unsigned-base-images` and the folders of the
parts, as `reusable-ci.yml` takes them; give both the same values.
