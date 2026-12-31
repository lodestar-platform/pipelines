# The scanner scripts

Call them only through `infra/security/run.sh SCRIPT [ARG...]`. The project is `PROJECT_ROOT` (default: the current
folder); the script runs there, so relative paths in arguments and variables count from it. `-h` behind a script's
name prints its arguments and variables.

```bash
PROJECT_ROOT=../service bash infra/security/run.sh sbom-generate.sh -q
```

| Script | What it does | Tools |
|---|---|---|
| `sbom-generate.sh` | SBOMs of the images in `image.services`, or of project folders | syft, jq, yq |
| `scan-vulnerabilities.sh` | scans the SBOMs; fails at `policy.fail_level` | grype, jq, yq |
| `scan-licenses.sh` | checks the SBOMs against the license policy | grant, jq |
| `generate-vex.sh` | an OpenVEX document from the Grype reports | jq |
| `check-ci-hardening.sh` | lints the project's workflows and actions | python3 with PyYAML |
| `tools-install.sh` | downloads a release of a scanner and checks its checksum | curl |
| `verify-image-digest.sh` | an image reference has the digest captured at build | none |
| `scan-osv.sh` | known vulnerabilities and malicious packages in the lockfiles | osv-scanner, jq |
| `scan-iac.sh` | misconfigurations in Terraform, CloudFormation, Kubernetes files and rendered Helm charts | checkov, helm, jq, python3 |
| `scan-k8s.sh` | manifests and charts (rendered as `scan-iac.sh` renders them, with `ci/identity.yaml` and `ci/scan-iac.yaml`) against the NSA-CISA and MITRE frameworks, without a network | kubescape and its framework files, helm (with a chart), jq, python3, yq |
| `scan-malware-heuristic.sh` | direct dependencies whose name imitates a known package | guarddog, git, jq, python3, yq |
| `scan-dast.sh` | the OWASP ZAP baseline against a running app | Docker, curl, jq |

`run.sh` exits with the script's code; 2 for misuse, a `PROJECT_ROOT` that is no folder, or a configuration file that
is missing, unreadable or invalid; 127 for a missing tool (`yq` is always needed: without it the scripts would read
an empty configuration and drop rules without a word). TERM, INT, HUP and QUIT reach the script and its children. A
script gets no terminal input.

`run.sh` needs `yq`, `jq` and `realpath`. `make tools` provides `yq`, `jq`, `cosign` and PyYAML (`.tools/venv`, used for the lint); `run.sh` puts them first on
`PATH`. syft, grype, grant, osv-scanner and kubescape come from `tools-install.sh`, with the versions under `tools` in
`infra/security/config.yaml`:

```bash
bash infra/security/run.sh tools-install.sh syft "$(yq -r .tools.syft infra/security/config.yaml)" "$PWD/.tools/bin"
```

(Run from this repository's root, so `$PWD/.tools/bin` is the folder `run.sh` searches first.)

Checkov and GuardDog are Python packages. After `make tools`, each gets a folder of its own in `.tools`, from a lock file
with hashes (`tools/requirements/checkov.txt` and `guarddog.txt`):

```bash
bash scripts/tools.sh checkov
bash scripts/tools.sh guarddog
```

`bash scripts/tools.sh pip-audit` does the same for the audit of the advisory scanners.

Kubescape's frameworks and control inputs are three pinned files (`kubescape-*` in `tools/pins.tsv`, one release of its
regolibrary). `scan-k8s.sh` checks their sha256 at every run; a missing file is exit 127, another content exit 2:

```bash
bash scripts/tools.sh kubescape
```

A script that uses syft, grype, grant, osv-scanner, checkov, kubescape or guarddog runs only when the one on `PATH`
reports the pinned version, else exit 127 with both versions (also with `DRY_RUN=true`: the scripts scan all the same).

Renovate raises the pins in `config.yaml` (the two regex managers in `renovate.json`). No checksum of these tools is
in this repository: `tools-install.sh` reads the release's own checksum file, so a version bump needs no second edit.
The DAST image's digest changes with its tag, by Renovate. For a new regolibrary release Renovate raises the version in
`tools/pins.tsv`; put it into the three addresses and write the three new sha256 by hand. A new version of Checkov or GuardDog needs its lock file
compiled again; a test compares the two:

```bash
for tool in checkov guarddog; do
  printf '%s==%s\n' "$tool" "$(yq -r ".tools_pip.$tool" infra/security/config.yaml)" |
    .tools/bin/uv pip compile --universal --python-version 3.13 --generate-hashes --no-header - -o "tools/requirements/$tool.txt"
done
```

## The five scanners in local/

`scan-osv.sh`, `scan-iac.sh`, `scan-k8s.sh`, `scan-malware-heuristic.sh` and `scan-dast.sh` take one argument, the output
folder (default: `SEC_OUTPUT_DIR`, else `output.base`). Each writes a folder of its own there (`osv`, `iac`, `k8s`,
`malware-heuristic`, `dast`) with `report.json` and a SARIF file, `<folder>.sarif`. The SARIF has no run when the scan
left something out, also when it has findings: an upload would close the open alerts of what was not read. The findings
are then in the scanner's own reports in that folder.

| `status` in `report.json` | Meaning | Exit code |
|---|---|---|
| `GREEN` | everything was scanned, nothing found | 0 |
| `RED` | findings | 1; with `SCAN_ADVISORY=1` it is 0, or 3 when something was not read |
| `ERROR` | the tool failed, left no readable result or could not reach its database | 1 |
| `INCOMPLETE` | no finding, but not everything was read; `unscanned` lists it | 3 |
| `SKIPPED` | nothing to scan (or no Helm for a chart, an app that does not start or answer for ZAP) | 3 |

Exit 2 is misuse, or a file of the project that would steer the scanner. `SCAN_ADVISORY` changes findings only: a scan
that did not happen, or not completely, never passes.

`unscanned` lists what a scan left out, and the first ones are in the log:

- all four file scanners: a `node_modules` folder that holds files git tracks
- OSV: a lockfile that it cannot read, and a link with the name of a lockfile
- Checkov: files that it drops, `.tofu` and `.tf.json` files, `.tf` files with a resource when it wrote no Terraform
  result (it also writes none when it has no check for any of the resources), and in a hidden folder Terraform files,
  templates and every YAML or JSON file with `apiVersion` and `kind`, or that does not parse (a
  `devcontainer.json` with comments too: name it under `exceptions.checkov_paths`)
- Kubescape: files that it cannot read, a chart or a nested kustomization that does not render
- GuardDog: a package that is not from the registry, and every setting in a manifest that could bring in another one

| Variable of the caller | For | Default |
|---|---|---|
| `SCAN_ADVISORY` | findings of a complete scan exit 0 | off |
| `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` | OSV's database | `.tools/cache/osv` of this repository |
| `KS_CACHE_DIR` | Kubescape's own cache; the frameworks do not come from it | `.tools/cache/kubescape` of this repository |
| `KUBESCAPE_VERBOSE` | `1` prints the failed controls of each resource | off |
| `SECURITY_GUARDDOG_TIMEOUT_SECONDS` | time limit per package | `120` |
| `DAST_TARGET_IMAGE` | the app image that `scan-dast.sh` starts | none: SKIPPED |
| `DAST_TARGET_RUNNING` | `true` scans what already runs at `DAST_TARGET_URL` | `false` |
| `DAST_TARGET_URL` | the address to scan | `http://localhost:8000` |
| `DAST_PORT`, `DAST_CONTAINER_PORT` | the port on this machine (127.0.0.1) and in the container | `8000`, `8000` |
| `DAST_CONTAINER`, `DAST_ZAP_CONTAINER` | names of the two containers | `dast-target`, unnamed |
| `DAST_HEALTH_PATH` | path of the health check | `dast.health_path` of the project |
| `DAST_HEALTH_RETRIES`, `SECURITY_DAST_HEALTH_DELAY_SECONDS` | attempts, and seconds between them | `30`, `2` |
| `DAST_ZAP_IMAGE` | another ZAP image | `dast.zap_image` here |
| `DAST_SARIF_LOCATION` | the file of the project that the ZAP alerts point at | `infra/security/config.yaml` |

What a file of the project can do to each scan:

| Scan | Allowed, and named in the output | Refused (exit 2) or without effect |
|---|---|---|
| OSV | `exceptions.osv` | an `osv-scanner.toml` is refused; a `.gitignore` hides nothing; a `pom.xml`'s registries are not asked |
| Checkov | `exceptions.checkov`, `exceptions.checkov_paths`, inline skips, a chart's `ci/scan-iac.yaml` with the keys it sets | a `.checkov.yaml` or `.yml` at the root is refused: it can run code. A chart with a link that leaves it, or whose `Chart.yaml` is a link, is refused: Helm would read the file |
| Kubescape | `exceptions.kubescape`, a `.kubescapeignore` at the root | a kustomization that names anything but a plain path of a file of the project (below), a chart with a link that leaves it or whose `Chart.yaml` is a link, a manifest that is a link out of the project and a `.kubescapeignore` that is a link are refused; skip annotations have no effect |
| GuardDog | nothing | another package index, a URL, a path, a Git source, a pip option that is not known as harmless, a requirements file in another encoding than UTF-8 and a quoted `.npmrc` key are listed as not scanned; pnpm's and npm's overrides are not read |
| ZAP | `dast.health_path`, a plain path | the image, the address and the ports are the caller's only |

**A chart that shares files through a link** (`charts/common -> ../../common`) is refused with exit 2, by both scans and
by the chart gate. Release the shared chart as a library and depend on it
([Use a chart library](chart-libraries.md#use-a-chart-library)); a `file://` dependency is refused.

**A kustomization** is checked before Kubescape starts, since Kustomize fetches a git address or a URL wherever it takes
a path:

- Every path is a plain relative one, of a file or folder that is there, in the project and outside `node_modules`. No
  address, `?`, `:`, `//` or `.git`.
- A first part with a dot is a host name for Kustomize, also when there is such a folder: write `./v1.2/base`.
- A key that the check does not know, a key given twice, a merge key (`<<`), a linked kustomization file and a folder
  under `generators`, `transformers` or `validators` are refused.

Also refused: a path that goes through a link and back (`link/..`), `helmCharts` in a kustomization (it runs Helm), and two
kustomization files in one folder.

Behind this check, Kubescape runs with `git`, `ssh`, `curl`, `wget`, `hg` and `helm` replaced by programs that fail, and
with every proxy set to a closed port. A call of one of them refuses the whole result.

Exceptions are lists in the project's `infra/security/config.yaml`. Each entry has an exact id or path, and a reason:

```yaml
exceptions:
  osv: [{id: GHSA-xxxx-xxxx-xxxx, reason: "no fix, the code path is not used"}]
  checkov: [{id: CKV_K8S_11, reason: "no CPU limit by design"}]
  checkov_paths: [{path: deploy/policies/tests, reason: "test resources, never deployed"}]
  kubescape: [{id: C-0270, reason: "no CPU limit by design"}]
```

### A Kubescape exception for named resources

A Kubescape entry without `resources` excepts its control for every resource. With `resources` it counts only for the
ones named, and the control is still reported for all others:

```yaml
exceptions:
  kubescape:
    - id: C-0015
      reason: "the deployer's Role reads Helm's release Secrets"
      resources:
        - {kind: Role, name: bootstrap-deployer, namespace: my-app}
```

- `kind` and `name` are required, and compared exactly, case included. `namespace` is optional: **without it the entry
  counts in every namespace**, and for a resource that has none.
- A name is as Kubernetes allows it: a DNS subdomain, for a Role or ClusterRole any name without `/`, `%` and control
  characters (`system:metrics` is one). A namespace is a DNS label. There are no wildcards: `*` in the name of a Role is
  only that character. An empty list or another key is refused (exit 2).
- `namespace` is the one of the scanned render, which can differ from the cluster's: a chart is rendered with its default
  values and its `ci/identity.yaml`. A render with an empty release gives namespaces such as `-dev`, which no entry can
  name: leave `namespace` out then. `kubescape.json` of the scan has each finding's resource in `resourceID`.
- **For a finding about rights, name the Role or ClusterRole.** Kubescape reports it for a subject, with the binding and
  the role beside it. The entry counts for that role, whoever is bound to it. `RoleBinding`, `ClusterRoleBinding`,
  `ServiceAccount`, `User` and `Group` are refused, in any letter case: such an entry would also cover a role bound
  later.
- The same holds for any finding that lists several objects: naming one of them excepts it.
- A named resource that excepts no finding is warned about in the log. The scan does not fail for it.

## What a project may override, and what not

| What | A project's file | How it applies | Caller's variable |
|---|---|---|---|
| settings | `infra/security/config.yaml` | merged over the defaults: maps key by key, a list as a whole | `CONFIG_FILE`, in the place of the project's file |
| license policy | `infra/security/grant.yaml` | replaces the default as a whole | `GRANT_CONFIG` |
| Grype policy | `infra/security/grype.yaml` | replaces the default as a whole | `GRYPE_CONFIG` |
| reviewed `not_affected` list | `infra/security/local/vex-not-affected.json` | replaces the default (empty) | `VEX_NOT_AFFECTED_LIST` |

- `tools`, `tools_pip` (versions) and `dast.zap_image` (the image and its digest) always come from this repository.
  Another value in the project is ignored, and the output names it.
- `run.sh` says which file it uses for each, and every `policy` value of the project that differs from the default.
  A variable that is set must name a file, else the run fails; empty counts as set.
- A `license.policy_file` in the configuration wins over both `grant.yaml` files. It is one line that names a readable
  YAML mapping inside the project, else exit 2. `GRANT_CONFIG` is always set, so licenses are never only listed
  because of the configuration (`-L` does that).
- The defaults name no service (`image.services`), no project folder (`paths.projects`), no health route
  (`dast.health_path`), no excepted package and no exception of a scan. A project that scans images lists its services.

## What run.sh checks in a project

A pull request controls every file of the project; the workflow's variables and arguments are trusted. Each of these
is exit 2:

- A project file (configuration, policy, list, sourced file) that leads out of the project through a link or a path.
- `image.services`: each entry has its own `name` (letters, digits, `_`), an `env_var` `<ID>_IMAGE` and, if set, a
  `docker_env_var` `<ID>_IMAGE_DOCKER`. `<ID>` is capitals, digits and `_`, and no variable starts with `SYFT_`,
  `GRYPE_`, `GRANT_`, `LD_`, `GIT_`, `SEC_`, `BASH_`, `DOCKER_`, `RUNNER_`, `GITHUB_` or `ACTIONS_`.
- **Results are never committed.** A file that Git tracks at `scan.env`, `image-digests.env` or `image-ref.txt`, or in the
  folder of the results (`output.base`, or what the caller names), fails: only a run may write there, and a commit could
  bring a forged SBOM or the name of another image. A committed link or a submodule on the way there fails too. On GitHub the job needs
  a Git checkout: in a container, install Git before `actions/checkout`.
- `output.base` and `paths.projects` stay inside the project, and the output names them, `image.services` and a changed
  `sbom.enable`. With every kind of SBOM off, `sbom-generate.sh` fails.
- The files that `sbom-generate.sh` and `generate-vex.sh` source (`image.env_file`, `image.digest_file`, `-s`, `-d`,
  their arguments, `SCAN_ENV_PATH`, `DIGEST_ENV`, else `scan.env` and `image-digests.env`) hold only blank lines,
  `#` comments and these lines, without quotes, spaces or `export`. The message names the file and the line number.
  A name without `/` that is also a file on `PATH` is refused.

  | Line | Value (may be empty) |
  |---|---|
  | `<ID>_IMAGE=` | letters, digits, `@ : . _ / + -`, starting with a letter or digit |
  | `<ID>_IMAGE_DOCKER=` | `docker:` and then the same |
  | `<ID>_IMAGE_DIGEST=` | `sha256:` and 64 hex digits |

- `exceptions` holds the four lists above and nothing else: no wildcard, no id list in one entry, no path that is
  missing or leads out, no entry without a reason.
- A Grype configuration that the project can write (its `grype.yaml`, or a relative or in-project file named by
  `GRYPE_CONFIG` or `-c`) holds only `ignore`, `fail-on`, `only-fixed` and `add-cpes-if-none`. Each `ignore` entry
  and a higher `fail-on` loosen the scan: that the project's file is used is named in the output.

The scanners read no other configuration: Syft gets `SYFT_CONFIG` (the file `syft.yaml` here, or the caller's),
Grype gets `GRYPE_CONFIG`, and `grant check -c` reads only its policy. A project's `.syft.yaml`, `.grype.yaml` or
`.grant.yaml` is named as ignored. Grype's database is in `.tools/cache/grype/db` of this repository unless the caller
sets `GRYPE_DB_CACHE_DIR`; a workflow that caches the database sets it.

## The eight are frozen

`_helpers.sh`, `sbom-generate.sh`, `scan-vulnerabilities.sh`, `scan-licenses.sh`, `generate-vex.sh`,
`check-ci-hardening.sh`, `tools-install.sh` and `verify-image-digest.sh` are the template's, byte for byte:
services that took over the template carry the same files, and they are the reviewed supply-chain contract.
`infra/security/frozen.sha256` holds their checksums and `tests/test_frozen.py` compares them. Change behaviour in
`run.sh`, not in them. shellcheck reads them; shfmt does not (their layout stays). `ci_hardening_lint.py` and
`sample-vex.json` came along unchanged, but are not on the list.
