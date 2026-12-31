# Check what a change deletes

The action `check-deletions` compares two sets of rendered manifests, what runs now and what comes, and fails when the
change deletes more than it may without an approval. It reads the two sets only: it needs no cluster and no token. It is
not a gate of the shared CI: a workflow that renders manifests uses it on its own, before it commits or merges them. A
project with an Actions allow-list adds `lodestar-platform/pipelines/.github/actions/check-deletions@*`.

```yaml
on:
  workflow_dispatch:
    inputs:
      allow-deletions: {description: "Why these objects may go, 10 to 200 characters", default: ""}
      decommission: {description: "The exact names of the apps that are retired, separated by spaces", default: ""}
jobs:
  deletions:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    # The approval: an environment whose required reviewer is the person who may give it.
    environment: approve-deletions
    steps:
      # ... put what runs now into old/ and the new render into new/
      - id: deletions
        uses: lodestar-platform/pipelines/.github/actions/check-deletions@<commit> # vX.Y.Z
        with:
          old: old
          new: new
          apps: |
            cert-manager=cert-manager
            kyverno=kyverno
          default-namespace: argocd
          allow-deletions: ${{ inputs.allow-deletions }}
          decommission: ${{ inputs.decommission }}
```

**A change was stopped, and the deletion is meant.** A pull request's own run has no inputs, so it can't be approved, and running it
again changes nothing. Start the workflow by hand on the branch, with the reason and, for a retired app, its name:

```bash
gh workflow run WORKFLOW.yml --ref BRANCH -f allow-deletions="REASON" -f decommission="APP"
```

Expected: the run waits for the reviewer of the environment, then ends with the verdict `approved`. It is a second run: the red
check of the pull request stays. So let the step that commits or merges the manifests follow this run, and don't require the
pull request's check, or nothing that deletes can ever be merged.

**Who may approve is the caller's matter.** The action cannot know who wrote `allow-deletions`. Take it from an input of
a workflow run, not from a file of the pull request, and put the job that reads it behind an environment with a required
reviewer. Without that, whoever can start the workflow can approve.

**Both sets are the caller's to make right.** `old` must be what runs now, taken from the branch the cluster reads, not
from the pull request. A wrong `old` hides a deletion. Every file below a set is a `.yaml`, `.yml` or `.json` manifest:
anything else, such as a README, is refused, so point at the manifests' folder.

**One object** is its API group, kind, namespace and name. The version does not count (`v1beta1` to `v1` is no
deletion), and neither does the file it stands in. A rename is a deletion. An object without a namespace takes
`default-namespace`, and the text says how many did; without that input, "no namespace" is a namespace of its own. Two
objects with one identity in a set are refused. A `List` is unpacked.

**An app.** `apps` maps folders to apps, one `folder=app` per line, `.` for the set's root; the longest folder wins, and
an object that belongs to no line is refused. In a platform tree one add-on's folder is one app. Without `apps` the
whole set is one app. An object that moves to another app counts as removed from the one it leaves, because that app's
sync prunes it.

**Needs an approval** (`allow-deletions`, a reason of 10 to 200 printable characters), when at least one holds:

- a protected object is removed: a Namespace, PersistentVolumeClaim, StatefulSet, CustomResourceDefinition,
  Application or AppProject (by the kind's name, in any group), or an object that had the label `protected-label`
  (`lodestar-platform.github.io/protected`, with any value) in the old set;
- an object stays but loses protection: the label or its value, `Prune=false`, `Delete=false`, `Prune=confirm` or
  `Delete=confirm` in `argocd.argoproj.io/sync-options`, or `helm.sh/resource-policy: keep`;
- more than 10 objects are removed;
- more than 25% of an app's objects are removed. **In an app with fewer than 4 objects, one object is more than 25%.**

An object that loses protection counts as removed in both numbers. An approval switches nothing off: the text lists
everything and writes the reason.

**Always refused,** approved or not: the new set is empty, or an app that had objects has none left. The one exception is
the input `decommission`, the exact names in `apps` of the apps that are retired, separated by spaces (a project with two
environments is two apps). Their removals still need the approval. The new set may be empty only when every app that had
objects is named. A name that is no emptied app is refused, and so is an emptied app that is not named.

**Can't tell is no:** a file that is not YAML, a key twice, a document without `apiVersion`, `kind` or `metadata.name`,
`generateName`, a symlink in a set or on its way, a missing old or new set, an old set without objects, or a wrong
input. A first render has no old set: say `first: true`, which is refused when the old set is there.

| Verdict | Exit code | Meaning |
|---|---|---|
| `fine` | 0 | nothing needs an approval |
| `approved` | 0 | it needed one, and `allow-deletions` gives a reason |
| `approval-missing` | 1 | it needs one |
| `refused` | 1 | no approval allows it |
| `cannot-tell` | 2 | a set or an input cannot be read |

The outputs are `verdict`, `removed` (a count; empty when it cannot be told) and `text`: at most 60 lines for a commit
message, also written to the run's summary. It holds names only, with every character other than letters, digits,
`.`, `_` and `-` percent-encoded, and counts what it does not list. A later step reads them with `if: always()`, and
passes `text` through `env:`, never inside `run:`.

**What it does not see.** It compares objects by identity and reads only the protections above:

- what a changed field deletes: a StatefulSet that must be recreated, a smaller `replicas`, a key that leaves a
  ConfigMap or Secret, a claim template, a changed selector;
- what Argo CD or Helm delete for other reasons: an Application's `syncPolicy` (`prune`, `allowEmpty`, sync options of
  the whole Application), the resources finalizer, `Replace=true` or `Force=true`, hooks and their delete policies,
  a changed `source`, `path` or destination;
- what a controller deletes by itself: the objects behind a removed custom resource, the claims of a StatefulSet's
  retention policy;
- anything that is not in the two sets.
