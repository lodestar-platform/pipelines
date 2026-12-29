# Gates today and under `production`

What the template's workflows do now, beside the `production` profile (`policy/profiles/production.yaml`).
Read from `.github/workflows/` of the template on 2026-12-24. File names below are in that folder.

- **required:** on a pull request the job is in the `needs` of `CI OK`, or is itself a required check. On main a
  failure turns the CI or Release run red.
- **advisory:** `continue-on-error`, a step that only warns, or a workflow that is not required.
- **off:** does not run.

The path filters of `ci.yml` skip some jobs on a pull request, and `CI OK` accepts those skips without a
reason. "Verdict" compares `production` with today.

| Gate | Today PR | Today main | Evidence (workflow: job) | `production` PR / main | Verdict |
|---|---|---|---|---|---|
| `secret-scan` | required | required | `security.yml`: `gitleaks`, called by `ci.yml`: `security`. Push protection is set by `scripts/github-settings.sh`, best effort | required / required | same |
| `workflow-hardening` | required | required | `ci.yml`: `workflows` (`check-ci-hardening.sh`, actionlint, zizmor) | required / required | same |
| `dependency-review` | required, off when `CODE_SECURITY` is `off` | off | `security.yml`: `dependency-review` | required / off | stronger: no variable turns it off |
| `signed-images` | off | required | `release.yml`: `images`; `reusable-build.yml`: `sign-attest` | off / required | same |
| `chart-libraries` | off | off | not found | required / required | new: a floor gate, in every profile |
| `lint` | required | required | `reusable-backend.yml`: `lint`; `reusable-frontend.yml`: `eslint`, `prettier`, `type-check`; `reusable-frontend-astro.yml`: `checks` | required / required | same |
| `unit-tests` | required (Python 3.14 advisory) | required (3.14 advisory) | `reusable-backend.yml`: `unit`; `reusable-frontend.yml`: `unit`, `integration`; `reusable-frontend-astro.yml`: `checks` | required / required | same |
| `pins` | required | required | `reusable-pins.yml`: `pins`, called by `ci.yml`: `pins` | required / required | same |
| `container-hardening` | required | required | `ci.yml`: `hadolint`, `images` (PR); `reusable-build.yml`: `image-checks` (main) | required / required | same |
| `shell-policy-tests` | required | required | `ci.yml`: `repo` (shellcheck, bats, `kyverno test`) | required / required | same |
| `migration-lint` | required (lint); release class: not found | required (lint); release class: not found | `reusable-backend.yml`: `lint` (squawk) | required / required | same for the lint |
| `api-compatibility` | required | required (drift only; oasdiff skips outside pull requests) | `ci.yml`: `api-compat`; `reusable-frontend.yml`: `openapi-drift` | required / required | same |
| `accessibility` | required | required | `reusable-frontend.yml`: `a11y`; `reusable-frontend-astro.yml`: `e2e`; `reusable-docs-site.yml`: `build` | required / required | same |
| `lighthouse` | advisory | advisory | `reusable-frontend.yml` and `reusable-frontend-astro.yml`: `lighthouse` | advisory / advisory | same |
| `integration-tests` | required | required | `reusable-backend.yml`: `integration`, `e2e` | required / required | same |
| `chart` | required | required | `reusable-chart.yml`: `chart`, called by `ci.yml`: `chart` | required / required | same |
| `kind` | required | off | `reusable-kind.yml`: `kind`; `ci.yml`: `kind` runs on pull requests only | required / required | stronger on main |
| `live-suite` | advisory | required | `reusable-live.yml`: `live`, `live-astro` | advisory / required | same |
| `sast` | required job, off when `CODE_SECURITY` is `off` | the same | `security.yml`: `codeql`. A rule that blocks on findings: not found | required / required | stronger: new high and critical findings block |
| `iac-scan` | advisory | advisory | `security.yml`: `advisory` (checkov); only a tool error fails | required / required | stronger |
| `kubernetes-scan` | advisory | advisory | `security.yml`: `advisory` (kubescape); only a tool error fails | required / required | stronger: a finding without an exception blocks |
| `sbom` | off | required | `reusable-build.yml`: `sbom`, `attest-sbom` | off / required | same |
| `vulnerability` | off | required at `high`, fixed findings only; VEX advisory | `reusable-build.yml`: `grype`; `release.yml`: `vex`; `infra/security/grype.yaml` | off / required, `medium`, VEX | stronger |
| `licences` | off | advisory | `release.yml`: `grant` | off / required | stronger |
| `dast` | advisory | advisory, after the release | `reusable-kind.yml`: `kind` (ZAP steps); `dast.yml`: `dast` | advisory / required | same on PR; on main the scan must finish, findings are reported as today |
| `advisory-scanners` | advisory | advisory | `security.yml`: `pip-audit`, `advisory` (osv, guarddog) | advisory / advisory | same |
| `docs` | required | required | `ci.yml`: `repo` (`docs-links`, `docs-shell-lint`), `docs-site` | required / required | same |
| `scorecard` | off | advisory; threshold: not found | `scorecard.yml`: `analysis` | off / required | stronger: at least 6.0, and four checks at 10 |
| `pr-title` | required | off | `pr-title.yml`: `title`; required per `wiki/github-repository-settings.md` | required / off | same |
| `ai-review` | advisory, only when `PR_AGENT_ENABLED` is `true` | off | `pr-agent.yml`: `review` | advisory / off | same |

## Checks of today that no gate names

These block in the template's `CI OK` now. They stay jobs of the template, with an empty gate list in the final
check's job map (`[]`), so each must succeed. A skip fails too: `renovate` and `local-loop` are skipped by path
filters today, so their callers have to run them every time.

| Check | Evidence |
|---|---|
| The adopted copy (only in the template itself) | `ci.yml`: `adopted` |
| Renovate's configuration | `ci.yml`: `renovate` |
| The local loop | `ci.yml`: `local-loop` (`reusable-local-loop.yml`) |
| Secret templates | `ci.yml`: `repo` (`check-secrets.sh`) |
| Repository-wide pytest guards | `ci.yml`: `repo` |
| The docs site's configuration guards | `reusable-docs-site.yml`: `guards` |
