# Admission: what a cluster lets in

`policy/generate/admission_policy.py` writes two Kyverno policies (Kyverno 1.20, `policies.kyverno.io/v1`) for one
project. Images outside `ghcr.io/owner/repo/` are not judged.

```text
.tools/venv/bin/python policy/generate/admission_policy.py --profile P --repository OWNER/REPO [--accept-own-signer] [--out DIR]
```

| Option | Meaning |
|---|---|
| `--profile` | `lite`, `standard` or `production`: the profile the project releases with |
| `--repository` | the project, spelled exactly as GitHub spells it (the certificate keeps the case) |
| `--out` | write `verify-images.yaml` and `deny-image-aliases.yaml` there; without it both go to stdout |
| `--accept-own-signer` | temporary, see below |

Apply the output as it is:

```bash
.tools/venv/bin/python policy/generate/admission_policy.py --profile standard --repository Owner/Repo | kubectl apply -f -
```

Then check that it works: a server-side dry run of an unsigned image of the project must be refused. Make the files
again after a change of the profile, and after an update of this repository that changes them. The policy names hold
the repository, so projects do not overwrite each other. A private package needs registry credentials in the
policy's `spec.credentials`. Run at least two admission replicas: with `failurePolicy: Fail` no pod starts while
Kyverno is down.

## What is admitted

An image below `ghcr.io/owner/repo/` is admitted only when all of this holds. Its tag is then replaced by the digest.

1. A keyless signature of `lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml` at a final
   tag `vX.Y.Z`, with GitHub as the issuer, an entry in the public transparency log, and the project as the workflow's
   repository.
2. A provenance and an SBOM statement by the same identity.
3. Our own statements by the same identity, each saying `passed`, of this profile, and not made with a candidate:

| Profile | Statements |
|---|---|
| `lite` | test summary |
| `standard` | test summary, vulnerability scan |
| `production` | test summary, vulnerability scan, licences, and DAST for the image `backend` alone |

A statement that is missing, failed, of another profile (also a stronger one), unreadable or without the field is
refused. The second policy refuses other spellings of the path (a port, capital letters), which the first one would
not match. Containers, init containers and ephemeral containers are judged.

## Several statements of one kind

This differs from `verify-image.sh`, which refuses when any of the statements is bad. Kyverno 1.20 reads **one**
statement of a kind and has no function that reads them all. When several of the accepted identity differ, it takes the
newest by the time in the transparency log or a timestamp, and refuses when none has a time. So expect a later
`passed` statement to hide an earlier `failed` one of the same image, and the other way round. The refusal without a
time was seen with the CLI; the choice by time is what Kyverno says of itself and is not proven here. Statements of
other signers are not read.

## A gate override

An override of a project does not change the policy. When it leaves a needed statement out or lets one say `failed`,
the policy refuses the image. The same holds when a gate does not apply to the project: without a chart there is no
DAST, so a `production` policy refuses such a `backend`.

## What admission does not prove

- The commit: Kyverno does not know which commit should run. Any release of the project is admitted, an old one too.
  `verify-image.sh --commit` checks it.
- That the tests are good: the test summary relies on the project's own workflow files ([evidence.md](evidence.md)).
- DAST findings: they are only reported; `passed` says that the scan finished.
- How old the vulnerability scan is. A new finding does not stop an admitted image.
- The image `backend` is known by its path, `ghcr.io/owner/repo/backend`. A project that publishes it under another
  name is not asked for DAST.
- Images of other places. Add a registry allow-list if every image must come from known registries.
- A running pod: only creating and changing one is judged.

The signature rules cannot be tested offline. `policy/tests/kind-proof.sh` proves them on a kind cluster of its own,
with a throwaway key in place of the keyless identity and without the log; `policy/tests/kyverno/` holds the offline
test of the second policy. The keyless identity, the log and GitHub's own bundles are proven by neither.

## The project's own signer (temporary)

`--accept-own-signer` also admits an image with a signature and provenance by the project's own `reusable-build.yml`
at `main` or a `v*` tag, as the template's policy does today. Such an image needs no SBOM and no statement. It is for
the change-over to the shared build; the option goes once no release of the project's own build is left running.
