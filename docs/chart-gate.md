# The chart gate

Every chart is linted, rendered with its default values and with each `values.<env>.yaml` (`ci/identity.yaml`, when
there, goes first), and each render is validated against the Kubernetes schemas. A chart that requires a value names a
placeholder for it in `ci/identity.yaml`. What the chart has beyond that is declared in `project.yaml`:

```yaml
chart:
  resource_floor: 27                      # the least resources of the default render; without it: 1
  bootstrap_script: scripts/k8s-bootstrap.sh
  rules: [prometheus-operator, gmp]       # the flavours of the alert and recording rules, with tests/rules
  render_modes: [gateway, ingress, tunnel]  # ci/<mode>-values.yaml, the mode [a-z0-9][a-z0-9-]*
  optional_objects: true                  # every optional object, and the Cloud SQL Auth Proxy
  gmp_environment: prod                   # the bootstrap with the GMP ClusterRules
  crd_sources: true                       # ci/crds/sources.tsv and the schemas made from it
  secretstore_dir: deploy/external-secrets
  cloudflared_dir: deploy/cloudflared
  ci_tests: true                          # make ci-chart-tests
  libraries:                              # who may sign a chart library ([Use a chart library](chart-libraries.md))
    - {name: app-lib, repository: "oci://ghcr.io/OWNER/REPO", source: OWNER/REPO}
```

Nothing is left out without a word. A file of a part that is not declared makes the gate red and names the line to
add: `scripts/k8s-bootstrap.sh`, `<chart>/tests/rules/`, `<chart>/ci/*-values.yaml`, anything at `<chart>/ci/crds`,
`deploy/external-secrets/secretstore-*.yaml`, `deploy/cloudflared/*.yaml`, `<chart>/tests/*_test.yaml` or a
`ci-chart-tests` target. So do a rule kind in a template of the chart whose flavour `rules`
does not name, and in `values.yaml` two or more of `waf.enabled`, `edge.gateway.gke.enabled`, `cloudSqlProxy.enabled`
and `externalDatabase.manageSecret` without `optional_objects`. A declared part without its file is red too, and so is a
`values-*.yaml` or `values.*.yml` in the chart's folder: an environment's file is `values.<env>.yaml`. A custom resource
without a schema fails by its name, so rules need `crd_sources` with the schema of their kind.

Each named flavour of `rules` is rendered and must hold a rule group; a rule object of another flavour in a render is
red. A rule kind that only a subchart's templates hold (below `charts/`, packed too) is a warning. `ct lint` builds no
dependency (`--skip-helm-dependencies`): every render takes the committed, checked package. A templated kind (`kind: {{ ... }}`) cannot be read in a template, so
such a rule is seen only where a render holds it. `optional_objects` renders with the template chart's switches and needs `ci/gateway-values.yaml`. A library of `charts-folder` needs neither `rules` nor
`optional_objects`: nothing renders it, and its own `ci-chart-tests` see its objects. The template's
monitoring switches are set only for a chart whose `values.yaml` has `monitoring.flavour`, and
`monitoring.prometheusRule` and `monitoring.serviceMonitor` as booleans. A chart without `resource_floor`
whose default render has more than 10 resources gets a notice that suggests the line.

A part leaves a project in one pull request: its line together with its files (also a mode, or a rule flavour). The
run's summary names it in bold, with a warning. The line without the files gone, or the files without the line, is red,
and so is a declared path that moves while the old file stays. Only a lower `resource_floor` takes two pull requests (on a
pull request the higher of its own and the base's counts): first lower the line, then remove the objects. A rename or removal of `values.<env>.yaml` files is named in a warning; losing all of
them is red. A changed declared path, a lower or removed `resource_floor` and a changed or removed `gmp_environment`
are named in a warning with the old and the new value. A `chart` block on the base that cannot be read stops the gate. `.github/ct.yaml` is optional: without it
`ct lint` takes `policy/ct` of this repository. A project that has one cannot remove it in a pull request.

`ci-chart-tests` is the project's own test of its chart: unit tests, golden renders and its guards, such as a
production release that must not render a development `ENV`. With `ci_tests` a missing target fails the gate. It runs
with `CHART` and `SERVICE_NAME` set and the pinned helm and helm-unittest on `PATH`.

Of [several charts](#a-repository-of-charts) (`charts-folder`), the gate runs the target twice for each chart, with
Helm 3 and then with Helm 4, and fails when either run fails. It passes two variables to `make`:

| Variable | What it is | Use it |
|---|---|---|
| `HELM` | the path of the Helm to test with | `"$(HELM)"` in a recipe, `"${HELM:-helm}"` in a script; a plain `helm` on `PATH` stays Helm 4 |
| `RENDER_COMPARE` | [`render_compare.py`](compare-renders.md#compare-two-renders) with a Python that has PyYAML, as shell words | `$(RENDER_COMPARE) a.yaml b.yaml` in a recipe; `eval "$RENDER_COMPARE \"\$a\" \"\$b\""` in a script |

With one chart (`chart-directory`) the gate passes neither.

## A repository of charts

A repository may hold only charts: several application and library charts, each a folder with its own version, and
documentation. It calls the same CI, with `charts-folder` instead of `chart-directory`; the gates that have nothing to
check are off with their reason ([gates.md](gates.md#a-repository-of-charts)). Each chart gets the whole chart gate in a
job of its own, `Helm lint and template (NAME)`.

```
app-lib/       Chart.yaml (type: library), values.yaml, templates/, tests/lib-user/ (a chart that uses it)
tenant/        Chart.yaml, values.yaml, ci/team-a-values.yaml, templates/
secret-store/  Chart.yaml, values.yaml, templates/, ci/crds/ (the schemas of its custom resources)
docs/          Markdown
```

- An application chart is linted, and rendered and validated with its default values, each `values.<env>.yaml` and
  each `ci/*.yaml` (`ci/identity.yaml` goes before each and is not a render of its own).
- A library chart cannot be rendered: it is linted, and `make ci-chart-tests` tests it. Without `ci_tests` it is red.
  It needs a `values.yaml`, also one that holds only a comment: `ct lint` is red without the file.
  The target builds a chart that uses the library in a temporary folder, with the library below its `charts/`; a
  committed `file://` dependency is refused ([Use a chart library](chart-libraries.md#use-a-chart-library)). The gate cannot judge the recipe: one
  that does nothing for the library passes.

`project.yaml`:

```yaml
name: platform-charts
chart:
  ci_tests: true
```

`.github/workflows/ci.yml`:

```yaml
name: CI
on:
  pull_request:
    types: [opened, synchronize, reopened, edited, labeled, unlabeled]
  push:
    branches: [main]
permissions: {}
concurrency:
  group: ci-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  ci:
    permissions:
      contents: read
      security-events: write # only the jobs that upload findings to code scanning get it
    uses: lodestar-platform/pipelines/.github/workflows/reusable-ci.yml@vX.Y.Z
    with:
      charts-folder: .
```

The other gates ask the same of this repository as of any project: `.github/allowed-actions.txt`; pins to check;
for `docs`, `mise.toml`, `scripts/tools.sh` with `lychee` and the make targets `docs-links` and `docs-shell-lint`.
The release is [Several charts in one repository](release-chart.md#several-charts-in-one-repository).

## Settings of the chart gate

Paths are relative to `PROJECT_ROOT`. A `..._SET` value is one `helm --set` list (`k=v,k=v`); given empty, it adds no flag.

| Setting | Script | Default | What it is |
|---|---|---|---|
| `CHART` | kubeconform, rules-test, kube_schemas | `charts/app` | the chart's folder |
| `BOOTSTRAP_SCRIPT` | kubeconform | `scripts/k8s-bootstrap.sh` | the admin bootstrap, run with an environment's name |
| `BOOTSTRAP_GMP_ENV` | kubeconform | `prod` | the environment of the bootstrap with the GMP ClusterRules |
| `SECRETSTORE_DIR` | kubeconform | `deploy/external-secrets` | the `secretstore-*.yaml` manifests; given empty: off, and the output says so |
| `CLOUDFLARED_DIR` | kubeconform | `deploy/cloudflared` | the tunnel's manifests; given empty: off, and the output says so |
| `RENDER_FLOOR` | kubeconform | `27` | the least resources of the default render |
| `DEPLOY_RELEASE` | kubeconform | the name in `project.yaml` | the release name |
| `K8S_VERSION` | kubeconform | the pinned one | `N.N.N`; `tools/pins.tsv` must hold its `k8s-openapi` row (as of 2026-12-31 only the default has one) |
| `CHART_MONITOR_SET` | kubeconform | `monitoring.serviceMonitor=true,monitoring.prometheusRule=true` | turns the monitors on |
| `CHART_GMP_SET` | kubeconform, rules-test | `monitoring.flavour=gmp,monitoring.gmp.clusterRules.enabled=true` | chooses the gmp flavour |
| `CHART_FEATURE_SET` | kubeconform | the template chart's optional objects (in the script) | the render with every optional object |
| `CHART_PROXY_SET` | kubeconform | the Cloud SQL Auth Proxy values (in the script) | the proxy render |
| `CHART_RULES_SET` | rules-test | `monitoring.prometheusRule=true,monitoring.alerts.certificateExpiry.enabled=true` | turns the rules on |
| `RULES_TEST_RELEASE` | rules-test | `svc` | the release the test files' series use |
| `RULES_TEST_NAMESPACE` | rules-test | `app` | their namespace |

A render, a manifest or a bootstrap output without any resource fails.
