# Scripts

What each script is for, and the page that explains it. Most of them run in the shared CI, not by you.

- Looking for a task instead? Start at [what you want to do](../docs/README.md#what-you-want-to-do).
- `make help` lists what you run in this repository.
- A test is red when a script has no line here (`tests/test_script_index.py`).

## Run by you

On your computer, in this repository or in a project.

| Script | What it is for | Page |
|---|---|---|
| [tools.sh](tools.sh) | installs the pinned tools into `.tools` (`make tools`) | [the repository](../docs/repository.md) |
| [candidate-run.sh](candidate-run.sh) | tries a release pull request on a real project (`make candidate-run`) | [before publishing](../docs/releasing.md#before-publishing-the-trial-on-a-project) |
| [pins-refresh.sh](pins-refresh.sh) | refreshes or checks the pinned checksums | [gate scripts](../docs/gate-scripts.md) |
| [pins_refresh.py](pins_refresh.py) | the work of `pins-refresh.sh` | [gate scripts](../docs/gate-scripts.md) |
| [verify-image.sh](verify-image.sh) | says whether an image or chart is ours, and what is proven about it | [evidence](../docs/evidence.md) |
| [render_compare.py](render_compare.py) | says whether two renders of a chart hold the same objects | [compare renders](../docs/compare-renders.md) |
| [policy/generate/tenants.py](../policy/generate/tenants.py) | makes the tenants and the image rules of a cluster | [tenants](../docs/tenants.md) |
| [policy/generate/admission_policy.py](../policy/generate/admission_policy.py) | writes the policies that admit one project's images | [admission](../docs/admission.md) |

## The plan and the result of a run

Which gates run, and whether all of them passed.

| Script | What it is for | Page |
|---|---|---|
| [plan_run.py](plan_run.py) | the planning job: the gates and the changed parts | [gates](../docs/gates.md) |
| [gate_planner.py](gate_planner.py) | says for each gate: required, advisory or off | [gates](../docs/gates.md) |
| [parts.py](parts.py) | the parts of a project, and the gates of each | [gates](../docs/gates.md) |
| [config_guard.py](config_guard.py) | no configuration file of the project switches a check off | [gates](../docs/gates.md) |
| [gate_report.py](gate_report.py) | one result for each gate of a called workflow | [gates](../docs/gates.md) |
| [final_check.py](final_check.py) | the last job: did every gate run and pass | [gates](../docs/gates.md) |
| [ci-ok.sh](ci-ok.sh) | this repository's own last check | [the repository](../docs/repository.md) |
| [ci/gate-run.sh](ci/gate-run.sh) | runs a check by its gate's mode | [gates](../docs/gates.md) |
| [ci/changes.sh](ci/changes.sh) | which jobs a pull request starts | [gate scripts](../docs/gate-scripts.md) |
| [backend_settings.py](backend_settings.py) | checks the settings of the backend workflow | [project files](../docs/project-files.md) |
| [frontend_settings.py](frontend_settings.py) | checks the settings of the frontend and docs workflows | [project files](../docs/project-files.md) |
| [part_settings.py](part_settings.py) | checks the settings of the chart, image and shell workflows | [project files](../docs/project-files.md) |

## The checks of a project

Each belongs to one gate.

| Script | What it is for | Page |
|---|---|---|
| [ci/hadolint.sh](ci/hadolint.sh) | Dockerfiles | [gate scripts](../docs/gate-scripts.md) |
| [ci/squawk.sh](ci/squawk.sh) | the migrations' SQL | [gate scripts](../docs/gate-scripts.md) |
| [ci/oasdiff.sh](ci/oasdiff.sh) | breaking changes of the API | [gate scripts](../docs/gate-scripts.md) |
| [ci/check-secrets.sh](ci/check-secrets.sh) | real values in Secret templates | [gate scripts](../docs/gate-scripts.md) |
| [ci/check_secrets.py](ci/check_secrets.py) | the work of `check-secrets.sh` | [gate scripts](../docs/gate-scripts.md) |
| [ci/lighthouse-collect.sh](ci/lighthouse-collect.sh) | runs Lighthouse | [gate scripts](../docs/gate-scripts.md) |
| [ci/lighthouse-assert.sh](ci/lighthouse-assert.sh) | the Lighthouse budgets | [gate scripts](../docs/gate-scripts.md) |
| [ci/pr-title.sh](ci/pr-title.sh) | the title of a pull request | [gate scripts](../docs/gate-scripts.md) |
| [ci/render-floor.sh](ci/render-floor.sh) | a render that is too small | [gate scripts](../docs/gate-scripts.md) |
| [ci/rules-test.sh](ci/rules-test.sh) | alert and recording rules | [gate scripts](../docs/gate-scripts.md) |
| [ci/chart-values.sh](ci/chart-values.sh) | the chart with every values file | [gate scripts](../docs/gate-scripts.md) |
| [ci/kubeconform.sh](ci/kubeconform.sh) | rendered objects against the schemas | [gate scripts](../docs/gate-scripts.md) |
| [ci/kube_schemas.py](ci/kube_schemas.py) | makes those schemas | [gate scripts](../docs/gate-scripts.md) |
| [ci/shell-lint.sh](ci/shell-lint.sh) | shell style | [gate scripts](../docs/gate-scripts.md) |
| [ci/workflow-lint.sh](ci/workflow-lint.sh) | workflows | [gate scripts](../docs/gate-scripts.md) |
| [ci/nested-actions-check.sh](ci/nested-actions-check.sh) | actions called by actions | [gate scripts](../docs/gate-scripts.md) |
| [ci/run-bats.sh](ci/run-bats.sh) | runs bats files side by side | [gate scripts](../docs/gate-scripts.md) |
| [ci/project-bats.sh](ci/project-bats.sh) | runs a project's bats folders | [gate scripts](../docs/gate-scripts.md) |
| [ci/release-name.sh](ci/release-name.sh) | prints the release name | [gate scripts](../docs/gate-scripts.md) |
| [ci/retry.sh](ci/retry.sh) | repeats a command that needs the network | [gate scripts](../docs/gate-scripts.md) |
| [ci/check-pnpm-version.mjs](ci/check-pnpm-version.mjs) | the pnpm in use is the pinned one | [gate scripts](../docs/gate-scripts.md) |
| [ci/kind-dast.sh](ci/kind-dast.sh) | ZAP against the app in kind | [gate scripts](../docs/gate-scripts.md) |
| [ci/kind-cluster.sh](ci/kind-cluster.sh) | the throwaway cluster of the kind gate | [cluster tests](../docs/cluster-tests.md) |
| [suites.py](suites.py) | the jobs of the kind and live suites | [cluster tests](../docs/cluster-tests.md) |
| [ci/run-suites.sh](ci/run-suites.sh) | runs those suites, each with a time limit | [cluster tests](../docs/cluster-tests.md) |
| [ci/playwright-deps.sh](ci/playwright-deps.sh) | installs the browser's system packages on a runner | [project files](../docs/project-files.md) |
| [ci/pr_labels.py](ci/pr_labels.py) | the labels of a pull request | [labels](../docs/labels-and-run-names.md) |
| [chart_settings.py](chart_settings.py) | the settings of the chart gate | [chart gate](../docs/chart-gate.md) |
| [chart_libraries.py](chart_libraries.py) | the committed chart library is the signed one | [chart libraries](../docs/chart-libraries.md) |
| [library_skips.py](library_skips.py) | the accepted findings that a signed library brings | [chart libraries](../docs/chart-libraries.md) |
| [deletion_guard.py](deletion_guard.py) | what a change deletes, and whether it may | [deletions](../docs/check-deletions.md) |
| [unbuilt_dockerfiles.py](unbuilt_dockerfiles.py) | Dockerfiles that no image uses | [gates](../docs/gates.md) |

## The security scans

The eight frozen scripts are named on [their page](../docs/scanner-scripts.md#the-eight-are-frozen).

| Script | What it is for | Page |
|---|---|---|
| [infra/security/run.sh](../infra/security/run.sh) | the one way to call the scanner scripts | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/_helpers.sh](../infra/security/_helpers.sh) | shared by the scanner scripts | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/project-checks.sh](../infra/security/project-checks.sh) | what a project's files may say | [what run.sh checks](../docs/scanner-scripts.md#what-runsh-checks-in-a-project) |
| [infra/security/sbom-generate.sh](../infra/security/sbom-generate.sh) | lists what an image holds | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/scan-vulnerabilities.sh](../infra/security/scan-vulnerabilities.sh) | known vulnerabilities of images | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/scan-licenses.sh](../infra/security/scan-licenses.sh) | licences | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/generate-vex.sh](../infra/security/generate-vex.sh) | says which findings do not apply | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/check-ci-hardening.sh](../infra/security/check-ci-hardening.sh) | workflows and actions | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/ci_hardening_lint.py](../infra/security/ci_hardening_lint.py) | the work of `check-ci-hardening.sh` | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/tools-install.sh](../infra/security/tools-install.sh) | installs a scanner and checks it | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/verify-image-digest.sh](../infra/security/verify-image-digest.sh) | an image is the one that was built | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/scan-common.sh](../infra/security/local/scan-common.sh) | shared by the scanners beside it | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/scan-osv.sh](../infra/security/local/scan-osv.sh) | vulnerable and malicious packages | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/scan-iac.sh](../infra/security/local/scan-iac.sh) | Terraform, Kubernetes files and charts | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/scan-k8s.sh](../infra/security/local/scan-k8s.sh) | Kubernetes files against NSA and MITRE | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/kubescape-resources.jq](../infra/security/local/kubescape-resources.jq) | exceptions for named resources | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/kustomization_paths.py](../infra/security/local/kustomization_paths.py) | a kustomization loads only files of the project | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/scan-malware-heuristic.sh](../infra/security/local/scan-malware-heuristic.sh) | packages that imitate a known name | [scanner scripts](../docs/scanner-scripts.md) |
| [infra/security/local/scan-dast.sh](../infra/security/local/scan-dast.sh) | ZAP against a running app | [scanner scripts](../docs/scanner-scripts.md) |
| [scan_guard.py](scan_guard.py) | a pull request cannot silence its own scan | [gates](../docs/gates.md) |
| [pip_audit.py](pip_audit.py) | Python packages with known vulnerabilities | [gates](../docs/gates.md) |
| [sast.py](sast.py) | what CodeQL found new | [gates](../docs/gates.md) |
| [scorecard.py](scorecard.py) | the verdict on Scorecard's result | [gates](../docs/gates.md) |
| [secret_scan.py](secret_scan.py) | secrets in the commits | [gates](../docs/gates.md) |

## Images and releases

| Script | What it is for | Page |
|---|---|---|
| [.github/scripts/container_matrix.py](../.github/scripts/container_matrix.py) | the images to build, from the manifest | [release scripts](../docs/release-scripts.md) |
| [infra/security/local/verify-base-images.sh](../infra/security/local/verify-base-images.sh) | the signatures of the base images | [release scripts](../docs/release-scripts.md) |
| [ci/build-image.sh](ci/build-image.sh) | builds one image | [release scripts](../docs/release-scripts.md) |
| [ci/image-checks.sh](ci/image-checks.sh) | user, shell, health and labels of a built image | [release scripts](../docs/release-scripts.md) |
| [ci/grype-findings.sh](ci/grype-findings.sh) | prints the findings of an image | [release scripts](../docs/release-scripts.md) |
| [image_release.py](image_release.py) | what the image workflow decides | [release images](../docs/release-images.md) |
| [ci/release-image.sh](ci/release-image.sh) | its steps at the registry | [release images](../docs/release-images.md) |
| [evidence.py](evidence.py) | the documents that get signed | [evidence](../docs/evidence.md) |
| [ci-runs.sh](ci-runs.sh) | GitHub's answers about a commit's tests, for the evidence | [evidence](../docs/evidence.md) |
| [chart_release.py](chart_release.py) | what the chart release decides | [release a chart](../docs/release-chart.md) |
| [ci/chart-release.sh](ci/chart-release.sh) | packages a chart and checks it | [release scripts](../docs/release-scripts.md) |
| [release/push-chart.sh](release/push-chart.sh) | pushes a chart | [release scripts](../docs/release-scripts.md) |
| [release/cut-release-pr.sh](release/cut-release-pr.sh) | writes the changelog of a release pull request | [releasing](../docs/releasing.md) |
| [release/cut_changelog.py](release/cut_changelog.py) | the work of `cut-release-pr.sh` | [releasing](../docs/releasing.md) |
| [release/release_notes.py](release/release_notes.py) | a release's notes, from the changelog | [releasing](../docs/releasing.md) |

## Checks of this repository

| Script | What it is for | Page |
|---|---|---|
| [check_workflows.py](check_workflows.py) | the rules for workflows and actions | [workflow rules](../docs/workflow-rules.md) |
| [locks-check.sh](locks-check.sh) | the locks of the Python tools still resolve | [the repository](../docs/repository.md) |
| [tools/docs_check.py](../tools/docs_check.py) | the Markdown pages; a shared copy, not edited here | [the repository](../docs/repository.md) |
| [tools/naming_copy.py](../tools/naming_copy.py) | `NAMING.md` is the shared version; a shared copy, not edited here | [the naming rules](../NAMING.md) |

## Shared parts

Used by other scripts, never run alone.

| Script | What it is for |
|---|---|
| [lib/common.sh](lib/common.sh) | messages and small functions |
| [lib/chart.sh](lib/chart.sh) | renders a chart |
| [lib/sha256.sh](lib/sha256.sh) | compares a checksum |
| [lib/yq.sh](lib/yq.sh) | checks the version of yq |
| [safe_extract.py](safe_extract.py) | unpacks an archive without leaving its folder |
| [yaml-venv.sh](yaml-venv.sh) | a Python with the pinned PyYAML |
