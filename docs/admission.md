# Admission: what a cluster lets in

`policy/generate/admission_policy.py` writes two Kyverno policies (Kyverno 1.20, `policies.kyverno.io/v1`) for one
project, and a third one for an [environment](#environments) that asks for more than the project's profile. Images
outside `ghcr.io/owner/repo/` are not judged.

**For public repositories only, for now.** GitHub signs the statements of a private repository with its own Sigstore
instance, which writes nothing to the public transparency log. The policy asks for that log, so it refuses every
image of such a repository.

```text
.tools/venv/bin/python policy/generate/admission_policy.py --profile P --repository OWNER/REPO [--accept-own-signer] [--out DIR]
    [--environment ENV --namespace NS [--namespace NS ...]]
```

| Option | Meaning |
|---|---|
| `--profile` | `lite`, `standard` or `production`: the profile the project releases with |
| `--repository` | the project, spelled exactly as GitHub spells it (the certificate keeps the case) |
| `--out` | write `verify-images.yaml` and `deny-image-aliases.yaml` there; without it the policies go to stdout |
| `--environment` | `preview`, `dev`, `qa` or `production`: what the namespaces are ([Environments](#environments)) |
| `--namespace` | a namespace of that environment, once for each; needs `--environment`, and it needs this |
| `--accept-own-signer` | temporary, see below |

Apply the output as it is:

```bash
.tools/venv/bin/python policy/generate/admission_policy.py --profile standard --repository Owner/Repo | kubectl apply -f -
```

Then check that it works: a server-side dry run of an unsigned image of the project must be refused. Trust that answer
more than the column READY of `kubectl get imagevalidatingpolicies`: it was `true` for every policy of the kind proof, but once, in
a trial with the keyless identity, it said `false` while the policy refused what it should. The cause is not known.
Make the files
again after a change of the profile, and after an update of this repository that changes them. The policy names hold
the repository, so projects do not overwrite each other. A private package of a public repository also needs
registry credentials in the policy's `spec.credentials`. Run at least two admission replicas: with `failurePolicy: Fail` no pod starts while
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
refused. Containers, init containers and ephemeral containers are judged.

**The first check after a start is slow.** On a new cluster the first Pod was refused after 30 seconds, the limit of
the webhook (`context deadline exceeded`), in two runs of two. The next check took 8 seconds, then 2. The likely cause
is that Kyverno first fetches the signature service's keys and the image's statements. Nothing unsigned gets in: no
answer is a refusal. A Deployment tries again by itself; for a Pod of your own, run the command again. Expect the same after
Kyverno's Pods restart, and look at the network to `ghcr.io` and the signature service only if the third try fails too.

The second policy refuses what the first one does not see:

- other spellings of the path, which it would not match: any port, a trailing dot, capital letters, and the old address
  `docker.pkg.github.com/owner/repo/`;
- an image of the project mounted as a volume (`spec.volumes[].image`), in any spelling: it is not verified there.
  Images of other places may be mounted.

The signature is not a check of its own. Kyverno's source says that for Sigstore bundles a provenance bundle of the
same identity counts as a signature. No other signer gains by it: the identity asked for is the same. Seen on
the kind proof's cluster: an image with every statement and no signature was admitted.

Kyverno skips a bundle above 10 MB unpacked (its flag `--imageVerifyPayloadLimit`), so an SBOM above about 7.5 MB is
refused as missing.

## Several statements of one kind

This differs from `verify-image.sh`, which refuses when any of the statements is bad. Kyverno 1.20 reads **one**
statement of a kind and has no function that reads them all. When several of the accepted identity differ, it takes the
newest by the verified time of the bundle, and refuses when none has a time. So expect a later `passed` statement to
hide an earlier `failed` one of the same image, and the other way round. The refusal without a time was seen with the
CLI; the choice by time is read from Kyverno's source (`timestamp.go`) and was not tried here. Statements of other
signers are not read.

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
- Every namespace. Kyverno's chart leaves `kube-system` and Kyverno's own namespace out by default, so an unsigned
  image starts there. Close it by limiting who may create pods in them, or with the chart's setting
  `config.webhooks.namespaceSelector`.
- Which repository it is. Only the name `OWNER/REPO` is bound, not the repository's number: a deleted and newly
  registered repository of the same name would pass.
- A running pod: it is judged when it is created, and again at an update, not in between.

The signature rules cannot be tested offline. `policy/tests/kind-proof.sh` proves them on a kind cluster of its own,
with a throwaway key in place of the keyless identity and without the log, both policies' refusals, and the
environments in a namespace each; `policy/tests/kyverno/` holds the offline test of the second policy. The keyless
identity, the log and GitHub's own bundles are proven by neither.

## Environments

dev asks for the project's own profile, qa for the stricter of that and `standard`, production always for
`production`. `policy/environments.yaml` holds the lowest level of each environment; the order is `lite`, `standard`,
`production`.

| Environment | a `lite` project | a `standard` project | a `production` project |
|---|---|---|---|
| `preview`, `dev` | `lite` | `standard` | `production` |
| `qa` | `standard` | `standard` | `production` |
| `production` | `production` | `production` | `production` |

```bash
.tools/venv/bin/python policy/generate/admission_policy.py --profile lite --repository Owner/Repo \
  --environment qa --namespace shop-qa --out admission
kubectl apply -f admission/
```

The first two policies are the same as without the options: the whole cluster, at the project's profile. A namespace
that no option names therefore keeps the project's own level. When the environment's level is stricter than the
profile, there is also `verify-images-ENV.yaml`: the image policy at that level for the named namespaces alone, told
apart by the label `kubernetes.io/metadata.name`, which the API server sets. Both image policies must pass there.

- Run the command once for each environment of the cluster, into the same directory. Each run replaces the third
  file of its own environment, or removes it when the level is no longer stricter. Delete that policy in the cluster
  too: `kubectl delete imagevalidatingpolicy NAME` (`kubectl get imagevalidatingpolicies` lists the names).
- A statement must name exactly the asked profile. So an environment that is stricter than the profile refuses every
  image of the project, with "qa asks for the profile standard: set it in project.yaml and release again".
- To move up: set `profile` in `project.yaml`, merge, let main build and release again, then make the policies again
  with the new `--profile` and apply them. From then on the images of the old profile are refused everywhere, dev
  too: deploy the new release with the new policies.
- A cluster enforces this only once the policies are applied there.

## The project's own signer (temporary)

It is for dev and qa only: with `--environment production` it is refused.

`--accept-own-signer` also admits an image with a signature and provenance by the project's own `reusable-build.yml`
at `main` or a `v*` tag, as the template's policy does today. Such an image needs no SBOM and no statement. It is for
the change-over to the shared build; the option goes once no release of the project's own build is left running.

`kind-proof.sh` tries this too, with a second key as the project's own: its image is admitted alone and beside one of
the shared build. Without provenance, with another key, or beside an unsigned image, the Pod is refused.
