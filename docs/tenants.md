# Tenants: from the registry to the cluster

`policy/generate/tenants.py` reads the registry of projects (the folder `registry/` of `infra`) and the private values of one
cluster, and writes the tenants and the image rules of that cluster into a new folder. It reads no cluster and uses no network.
Nothing calls it in a workflow yet.

```text
.tools/venv/bin/python policy/generate/tenants.py --registry DIR --registry-commit HEX40 --pipelines-commit HEX40 \
  --cluster apps|prod --organization ORG --inputs DIR --tenant-chart FILE.tgz --store-chart FILE.tgz [--helm PATH] --out DIR
```

| Option | What |
|---|---|
| `--registry` | `project.schema.json` and `projects/<name>.yaml` |
| `--registry-commit`, `--pipelines-commit` | the commits of `infra` and of this repository, written into `made-from` |
| `--cluster` | only the environments of this cluster |
| `--organization` | the GitHub organization: the images of a project are below `ghcr.io/<organization>/<repository>/`, in lower case |
| `--inputs` | the private values, see [The inputs](#the-inputs) |
| `--tenant-chart`, `--store-chart` | the archives of the charts `tenant` and `secret-store` (1.1.0 or newer). The generator fetches nothing; check them against their pins first |
| `--out` | a folder that must not exist. A run that fails leaves none |

Exit codes: 0 written, 2 refused, with one line on stderr. The output of a run is the same bytes for the same input. It names projects,
namespaces and counts; no message holds a value of `--inputs`. When helm refuses a chart, its own text is left out for that reason.

## The inputs

Nothing else may be in the folder of `--inputs`.

| File | What |
|---|---|
| `platform.yaml` | `repo_url` and `signing_keys` |
| `tenants/<namespace>.yaml` | one tenant's values, in the form of `platform/tenant.example.yaml` of `deploy` |
| `openbao-ca.crt` | the CA of OpenBao's certificate: one or more certificates of a CA in PEM form, 64 KiB at most, and nothing else. It becomes the ConfigMap `openbao-ca` of each namespace of a tenant, which the store reads. Needed as soon as a tenant is made |
| `openbao.yaml` | may be there, as in `deploy`'s folder; the generator does not read it |

`signing_keys` go into each tenant's project `<namespace>-base`, because the chart needs a list. `deploy`'s render writes its own
list there, so a replaced platform key needs no new run of the generator.

## What it writes

| Path | What |
|---|---|
| `made-from` | the two commits |
| `root/<kind>-<name>.yaml` | each tenant's two Argo CD projects and two Applications |
| `tenants/<namespace>/*.yaml` | the namespaces, limits, network rule and rights of a tenant, and in each of its namespaces the store (`secret-store`, kind `openbao`, role `app-<namespace>`, `operator.tokenRole: true`) |
| `image-rules/<name>-<environment>/*.yaml` | the policies of [admission.md](admission.md), for those namespaces only |
| `openbao/projects.yaml` | the tenants in the form of `gitops/openbao/projects.yaml` of `deploy` |

The objects are written as JSON, which every YAML reader takes.

## Watched and managed

| Entry | It gets |
|---|---|
| `mode: watch` | image rules in `audit` mode, and nothing else. Its namespaces have any names |
| `mode: managed` | image rules as its `image_rules` says, and with its values file a tenant, the stores and the OpenBao entry |

Under `enforce` a Pod that Kyverno cannot check is refused, in `dev` and `qa` too.

The namespaces of a managed environment are `<name>-<environment>`, and with `database: true` in its values also
`<name>-<environment>-db`.

**A managed environment without its values file waits:** its image rules are written, nothing else, and the run says
`waits for its values: <namespace>`. A values file without a managed environment of this cluster is an error.

## What is refused

One entry that does not match the schema stops the whole run; so do two projects with one repository, and a namespace named
twice in one cluster. A word of the schema that the generator cannot judge is refused too. Links in `--registry` and `--inputs` are
refused. So is a chart that makes a Secret, a hook, a kind a tenant may not have (every cluster-wide one but its own
Namespaces), or an object outside the tenant's namespaces (the projects and Applications in `argocd` excepted).

## Not done yet

`deploy` does not take `image-rules/`, `openbao/` or the stores yet, and its render refuses `openbao-ca.crt` in its own folder of
inputs.
