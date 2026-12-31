# What the repository holds

Reusable GitHub Actions workflows for the platform's repositories. As of 2026-12-31 it holds the foundations and the
gates ([gates.md](gates.md): profiles, overrides, the planner and the final check).
What to do when a release, a candidate or a gate goes wrong is in [runbooks.md](runbooks.md).

| Path | What it is |
|---|---|
| `.github/workflows/` | CI, PR title, PR labels, Scorecard, the weekly pin check and release-please of this repository |
| `scripts/check_workflows.py` | the [rules for workflows and actions](workflow-rules.md) |
| `scripts/pins-refresh.sh`, `scripts/pins_refresh.py` | the pinned checksums against the vendors ([pins](gate-scripts.md#the-settings-of-pins-refreshsh)) |
| `scripts/ci-ok.sh` | this repository's final check: every job must have succeeded |
| `scripts/ci/` | the gate scripts that run in a project's folder ([The gate scripts](gate-scripts.md)) |
| `.github/scripts/`, `scripts/release/`, `infra/security/local/` | the image manifest reader, the chart push, the changelog cut and release notes, and the base image check ([The image and release scripts](release-scripts.md)) |
| `infra/security/` | the scanner scripts (frozen), their default policy files and `run.sh` ([The scanner scripts](scanner-scripts.md)) |
| `.github/actions/` | `setup-python` and `setup-node`, the setup steps of a project ([The setup actions](setup-actions.md)) |
| `renovate/default.json5` | the Renovate preset a project extends ([renovate.md](renovate.md)) |
| `policy/` | the gates, the three profiles, the lowest admission level of each environment and the schema of the override file |
| `scripts/gate_planner.py`, `scripts/final_check.py` | the plan of a run, and the check that it was kept |
| `scripts/plan_run.py`, `scripts/parts.py`, `scripts/gate_report.py`, `scripts/backend_settings.py`, `scripts/frontend_settings.py`, `scripts/part_settings.py`, `scripts/config_guard.py`, `scripts/unbuilt_dockerfiles.py`, `scripts/yaml-venv.sh` | the planning job, the table of parts, a called workflow's report, the workflows' settings, a Python with PyYAML |
| `policy/generate/admission_policy.py`, `policy/tests/` | the policies that admit a project's images, Kyverno's and Kubernetes' own ([admission.md](admission.md)) |
| `policy/generate/tenants.py` | the tenants and image rules of a cluster, from the registry of projects ([tenants.md](tenants.md)) |
| `scripts/evidence.py`, `policy/predicates/` | the documents that are signed for an image ([evidence.md](evidence.md)) |
| `scripts/chart_release.py`, `scripts/ci/chart-release.sh` | the chart release's plan, checks and package ([Release the chart](release-chart.md#release-the-chart)) |
| `scripts/chart_libraries.py` | the committed chart libraries are the signed ones ([Use a chart library](chart-libraries.md#use-a-chart-library)) |
| `scripts/render_compare.py` | whether two renders of a chart hold the same objects ([Compare two renders](compare-renders.md#compare-two-renders)) |
| `scripts/deletion_guard.py`, `.github/actions/check-deletions` | what a change deletes, and whether it may ([Check what a change deletes](check-deletions.md#check-what-a-change-deletes)) |
| `scripts/image_release.py`, `scripts/ci/release-image.sh`, `scripts/ci/gate-run.sh` | the image workflow's plan, checks, documents and registry steps ([Release the images](release-images.md#release-the-images)) |
| `scripts/ci-runs.sh`, `scripts/verify-image.sh` | the test results of a commit, and the check of a signed image ([evidence.md](evidence.md#verifying-an-image)) |
| `scripts/locks-check.sh` | every hashed Python lock still resolves ([pins](gate-scripts.md#the-settings-of-pins-refreshsh)) |
| `scripts/scan_guard.py`, `scripts/secret_scan.py`, `scripts/pip_audit.py`, `scripts/sast.py`, `scripts/scorecard.py` | what the security scans read of a project, two of the scans, and the verdicts on CodeQL and Scorecard ([gates.md](gates.md#the-security-scans)) |
| `.github/workflows/reusable-*.yml` | the workflows a project calls ([Call the shared CI](use-shared-ci.md)) |
| `.github/actions/plan-gates`, `check-gates`, `report-gates`, `check-settings`, `check-pr-title`, `lint-migrations`, `run-unit-tests`, `check-frontend-settings`, `install-playwright-deps`, `download-chromium`, `collect-lighthouse-runs`, `check-lighthouse-budgets`, `check-api-compatibility`, `check-part-settings`, `check-chart`, `check-chart-libraries`, `lint-dockerfiles`, `plan-images`, `check-image`, `check-shell`, `scan-secrets`, `check-workflow-hardening`, `check-workflows`, `review-dependencies`, `check-pins`, `scan-iac`, `scan-advisory`, `scan-k8s`, `upload-findings`, `plan-codeql`, `clear-codeql-settings`, `check-codeql`, `scan-scorecard`, `scan-dast`, `check-dast`, `report-overrides`, `check-release`, `plan-release`, `build-release-image`, `create-image-index`, `make-image-sbom`, `scan-release-image`, `check-release-image`, `check-image-licences`, `scan-release-dast`, `summarize-tests`, `write-evidence`, `sign-release-image`, `verify-release-image`, `publish-latest`, `list-release-images`, `pick-output` | their steps, so that scripts and pins come from the called commit |
| `scripts/tools.sh`, `mise.toml`, `tools/` | the pinned tools and Python packages |
| `tests/` | bats and pytest |

## Run the checks

```bash
make tools   # once: installs the pinned tools into ./.tools
make check   # CI's checks, but the two below; needs Docker
```

Only CI runs the job `Pins against the vendors` (`scripts/locks-check.sh` and `scripts/pins-refresh.sh --check`: both need the
network, and you can run them) and the baseline.

One area only: `make workflows-check`, `make scripts-check`, `make python-check`, `make secrets-check` or `make docs-check`.
