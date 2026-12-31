# Use a chart library

A dependency of a chart is a library chart that another repository released with `reusable-chart-release.yml`
(`charts-folder`), committed as its package. `scripts/chart_libraries.py` refuses everything else, before anything
renders, scans or packages a chart: in the chart gate, the chart release, `iac-scan`, the Kubescape scan and the
cluster tests. It is also a floor gate of its own, `chart-libraries` ([gates.md](gates.md#the-chart-libraries-gate)),
required in every profile, so a refused library blocks even where those gates are advisory or off. It checks every
folder with a `Chart.yaml`, and it needs no network for a chart without dependencies.

It takes two pull requests:

1. Name the library under `chart.libraries` in `project.yaml`: its `name`, its OCI folder `repository`
   (`oci://ghcr.io/OWNER/REPO`) and the `source` repository (`OWNER/REPO`) whose release signs it. Merge it. A pull
   request cannot add a library and its permission at once.
2. Add the dependency to `Chart.yaml`, run `helm dependency update`, and commit `Chart.yaml`, `Chart.lock` and
   `charts/NAME-VERSION.tgz`.

```yaml
dependencies:
  - {name: app-lib, version: 1.0.0, repository: "oci://ghcr.io/OWNER/REPO"}
```

The rules: each dependency is exactly the file `charts/NAME-VERSION.tgz`, and nothing else lies below `charts/` (no
unpacked folder, no second or hidden file, no link). `Chart.lock` names the same dependencies, versions and
repositories. The repository is an `oci://` address (not `file://` or `https://`), the version exact. `alias`,
`condition`, `tags`, `import-values` and `enabled` are refused, and so are `requirements.yaml` and unknown keys of
`Chart.yaml`. So an ordinary third-party chart, such as one from an `https://` repository, cannot be a dependency:
release it with `reusable-chart-release.yml` in a repository of yours, or leave it out of the chart. The file is byte
for byte the chart of the registry's manifest, signed by this repository's `reusable-chart-release.yml` at a final tag,
for the `source` repository and the tag `NAME-vVERSION`.

After the check, nothing of this repository builds dependencies anew, and the chart gate, the chart release, both
scans and the cluster job end with a guard: `Chart.yaml`, `Chart.lock` and what lies below `charts/` are the same bytes
as at the check, or the job is red. It catches a download by a project's target; code that means harm holds the machine
and could change the guard too. The `iac-scan` of a pull request also renders the base: a chart there that the check
refuses is not rendered, so its inline skips count as new, except those that the signed library itself brings
([docs/gates.md](gates.md#the-skips-of-a-chart-library)). `Chart.lock` has `dependencies`, `digest` and `generated`
and no other key.

The registry is read anonymously: the library's package must be public. A private one would need `packages: read` for
every job named above, a token in the check and read access for the project on the package; none of that is there.

Renovate (the preset of this repository) updates the version, `Chart.lock` and the committed package in one pull
request. When the check is red, its line names the chart, the library and the reason:

| The reason | What to do |
|---|---|
| no entry in `chart.libraries`, or the base has not the same | merge the setting first, in its own pull request; then update this branch |
| `Chart.lock`, or the file in `charts/` | run `helm dependency update`, delete what `Chart.yaml` does not name, commit |
| not the signed package | do not merge; run `helm dependency update` again, and compare with the library's release |
| `cosign`: no matching signatures | do not merge; check `source` and that the version was released on its tag `NAME-vVERSION` |
| `curl`: 404 | the version is not published, or the address is wrong |
| `curl`: 401 or 403, or no answer | the package is private, or the registry is late: run the failed jobs again |
| the repository must be an `oci://` address | only signed libraries are taken: release the chart with `reusable-chart-release.yml` in a repository of yours, or leave it out of the chart |
| `alias`, `condition`, `tags`, `import-values` or `enabled` is refused | remove the key; a dependency has `name`, `version` and `repository` alone |
| no dependency of `Chart.yaml` is this file; not a regular file; `charts`: not a folder (an unpacked subchart or another file below `charts/`) | move it out or remove it |
| `requirements.yaml` or `requirements.lock`: declare dependencies in `Chart.yaml` | move it out or remove it |
| `Chart.yaml`: cannot read it (not plain YAML, as in a scaffold) | give the template another file name, such as `Chart.yaml.jinja` |
