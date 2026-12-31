# The cluster tests and the live suite

The shared workflows own the cluster (this repository's kind, a node image by digest from
[`tools/kind-nodes.tsv`](../tools/kind-nodes.tsv), creation, the state on failure, deletion), the time limits and the
verdict. What is deployed and tested is the project's, listed in `project.yaml`. Each entry is one job; a `kind` job
has a cluster of its own:

```yaml
kind_suites:
  - node: floor            # or newest
    targets: [kind-live, kind-smoke]
  - node: newest
    frontend: astro        # nextjs (default), astro or none
    browser: true          # install that frontend's Playwright first
    targets: [kind-e2e]
live_suites:
  - browser: true
    targets: [ci-live]
```

- A list that is missing or empty fails. So does a target that make does not know, or one with nothing to do.
- The checkout's list runs. A target that only the base's list holds is named in the summary.
- `kind` first runs `make ci-kind-deploy`. It gets `KIND_BASE` (the pull request's base commit; empty on main: install
  fresh), `KIND_FRONTEND`, `KIND_CLUSTER`, `KUBECONFIG` (`.local/kind/kubeconfig`, the only cluster there),
  `SOURCE_URL`, `VCS_REF`, `VCS_BRANCH`, `PYTHON` (with PyYAML) and `yamllint` and `yamale` on `PATH`.
- Then the project's Python environment (with a `uv.lock`), with `browser: true` the frontend's dependencies and
  Playwright, and the entry's targets in order. The first failure stops the job.
- A `live_suites` target starts the stack it needs, tests it, stops it and prints its logs when it fails. Reports in the
  frontends' `test-results` and `playwright-report` folders are kept for 7 days when the job fails.
- Time limits: 40 minutes for the deploy, 25 for each cluster target and 60 for its job (95 for the job that runs ZAP); 30 for each live target and 40
  for its job.
- The ZAP baseline is the gate `dast`. Do not list it: the first entry of the newest node runs `make ci-kind-dast` after
  its targets, for at most 15 minutes. The target makes the deployed app reachable on the runner, sets `DAST_TARGET_URL`
  to that address (`http://127.0.0.1:PORT`) and runs `bash "$DAST_SCAN"`, whose exit status it keeps. With a script that
  forwards the ports, exports the variable and runs a command:

  ```make
  ci-kind-dast:
  	scripts/ci/kind-forward.sh bash "$$DAST_SCAN"
  ```

  It gets the variables of the suites, `DAST_SCAN` and `DAST_OUTPUT_DIR`. `dast.health_path` in the project's
  `infra/security/config.yaml` is the path that must answer first ([gates.md](gates.md#the-zap-baseline)).
- What the project's code gets: the runner, with its Docker daemon, `sudo` and the network, as any job on a
  GitHub-hosted runner; the cluster's admin kubeconfig; a read-only checkout without stored credentials. No secret and
  no registry login.
