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
| `--inputs` | the private values: `platform.yaml` (`repo_url`, `signing_keys`) and `tenants/<namespace>.yaml`, in the form of `platform/tenant.example.yaml` of `deploy` |
| `--tenant-chart`, `--store-chart` | the archives of the charts `tenant` and `secret-store` (1.1.0 or newer). The generator fetches nothing; check them against their pins first |
| `--out` | a folder that must not exist. A run that fails leaves none |

Exit codes: 0 written, 2 refused, with one line on stderr. The output of a run is the same bytes for the same input. It names projects,
namespaces and counts; no message holds a value of `--inputs`. When helm refuses a chart, its own text is left out for that reason.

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

One entry that does not match the schema stops the whole run; so do two projects with one repository. Links in `--registry` and
`--inputs` are refused. So is a chart that makes a Secret, a hook, a kind a tenant may not have (every cluster-wide one but its own
Namespaces), or an object outside the tenant's namespaces (the projects and Applications in `argocd` excepted).

## Not done yet

- The store reads OpenBao's CA from the ConfigMap `openbao-ca` of its namespace. The inputs hold no CA, so the generator does not
  make that ConfigMap.
- `deploy` does not take `image-rules/`, `openbao/` or the stores yet.
