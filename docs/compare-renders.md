# Compare two renders

`scripts/render_compare.py` answers whether a change of a chart, such as templates that move into a library, renders
the same objects as before. It is not a gate. The chart tests of a repository of charts get it as `RENDER_COMPARE`
([The chart gate](chart-gate.md#the-chart-gate)); elsewhere it runs from a checkout of this repository at a release tag, with a
Python that has PyYAML.

```bash
helm template t ./before -f values.yaml >before.yaml
helm template t ./after -f values.yaml >after.yaml
git clone --depth 1 --branch vX.Y.Z https://github.com/lodestar-platform/pipelines.git ../pipelines
bash ../pipelines/scripts/yaml-venv.sh ../yaml-venv
../yaml-venv/bin/python -I ../pipelines/scripts/render_compare.py before.yaml after.yaml
```

Each side is one render: a file, or a folder of `*.yaml` and `*.yml` files (`helm template --output-dir`). Give the
same release name and namespace to both, and compare one values file at a time: two renders in one folder are doubled
documents.

"The same" is: each document parsed (comments and layout are gone), keys in any order, documents in any order (they are
matched by kind, namespace and name), and the label `helm.sh/chart` left out wherever it stands in `metadata.labels`.
Nothing else is left out: a selector, an annotation such as a checksum, the order in a list, and `1` beside `"1"` count.
A difference is one line, without any value, so that no Secret reaches a log:

```text
Deployment team-a/web: spec.template.spec.containers: changed order
ConfigMap -/settings: metadata.labels["app.kubernetes.io/name"]: changed
Service -/web: missing in the second render
Secret -/token: 2 times in the second render
```

Exit codes: 0 the same; 1 different; 2 misuse, or a side that cannot be read (not YAML, a key twice, a document without
`kind` or `metadata.name`) or holds no object. An empty render is never "the same".
