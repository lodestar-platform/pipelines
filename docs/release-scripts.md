# The image and release scripts

They work on the project in `PROJECT_ROOT` (default: the current folder): each runs there, so relative paths in
arguments and variables count from it. A `PROJECT_ROOT` that is no folder is exit 2. They put the pinned tools of this
repository first on `PATH`; docker and git are the machine's.

| Script | What it decides | Arguments | Environment (default) | Exit codes | Tool |
|---|---|---|---|---|---|
| `.github/scripts/container_matrix.py` | the build matrix, the version and the image tag from the project's manifest, which it checks first | `--matrix`, `--deploy-matrix --select IDS`, `--dump` or `--entry JSON`; `--no-images`, `--root`, `--config` | `PROJECT_ROOT`; `GITHUB_REF_NAME`, `GITHUB_REF_TYPE`, `GITHUB_SHA`, `GITHUB_REPOSITORY_OWNER`, `GITHUB_REPOSITORY` (required for a matrix); `BUILD_ARM64`, `GITHUB_OUTPUT`, `HEALTHCHECK_EXEMPT_IDS` (none), `ALLOWED_RUNNERS` (`ubuntu-24.04 ubuntu-24.04-arm`), `ALLOWED_REPOSITORY_PREFIX` (`ghcr.io/<owner>/`) | 0 done; 2 misuse or refused input | python3 with PyYAML, git |
| `infra/security/local/verify-base-images.sh` | every distroless base has the vendor's signature, every other base is on the unsigned list beside the script | `[--list] [Dockerfile...]` (default: every tracked one) | `PROJECT_ROOT`, `COSIGN` (`cosign`), `BASE_IMAGES_UNSIGNED` (`unsigned-base-images.tsv` here), `BASE_IMAGES_ATTEMPTS` (`3`), `BASE_IMAGES_BACKOFF` (`5`) | 0 passed; 1 policy; 2 misuse; 3 could not check; 127 no cosign | cosign, git |
| `scripts/ci/build-image.sh` | builds one matrix entry into the local daemon: no push, login or cache | `<entry-json> <tag>` | `PROJECT_ROOT`; `SOURCE_URL`, `VCS_REF`, `VCS_BRANCH` (required); `PLATFORM` (the daemon's) | 0 built; 1 unset variable or unusable entry; 2 misuse or refused entry; 127 missing tool; else docker's | docker, git, jq, python3 |
| `scripts/ci/image-checks.sh` | a built image runs as a non-root number, has no shell if distroless, becomes healthy and has the OCI labels | `[--strict] <image-id> <image-ref>` | `PROJECT_ROOT`, `IMAGE_CHECKS_MANIFEST` (the project's manifest), `IMAGE_CHECKS_POLL` (`1`), `HEALTHCHECK_EXEMPT_IDS` (none) | 0 passed; 1 a failed check or a refused manifest; 2 misuse; 127 missing tool; 130, 143 on a signal | docker, yq, tar, python3 |
| `scripts/ci/grype-findings.sh` | prints a Grype report's counts and blocking findings. No gate: it never fails on findings | `REPORT CONFIG TITLE` | `PROJECT_ROOT` | 0 printed, also with no report file; 1 unreadable input or no `matches` array; 2 misuse; 127 missing tool | jq, yq |
| `scripts/chart_libraries.py` | every chart's dependencies are the committed packages that their release signed ([Use a chart library](chart-libraries.md#use-a-chart-library)) | none | `CHART_DIRECTORY` (optional), `EVENT_NAME`, `BASE_SHA`, `BASE_REF`, `DEFAULT_BRANCH` | 0 passed; 1 refused | python3 with PyYAML, curl, cosign, git |
| `scripts/ci/chart-release.sh` | packages the release chart without a download, and checks the package before its push | `package DIR NAME VERSION OUT`, `check FILE NAME VERSION SHA256` | `YQ_BIN` (`yq`), `KEEP_APP_VERSION` (`false`; `true` leaves `appVersion`) | 0 done; 1 refused; 2 misuse | helm, yq, tar |
| `scripts/release/push-chart.sh` | pushes a packaged chart, up to 4 attempts; prints the digest | `PACKAGE oci://HOST/PATH` | `PROJECT_ROOT`, `HELM_REGISTRY_CONFIG` (the credentials), `PUSH_CHART_WAIT_SECONDS` (`10 30 60`), `PUSH_CHART_GUIDE` (`wiki/releasing.md, The chart`) | 0 pushed; 1 refused or no digest; 2 misuse; 127 no helm | helm |

## The image manifest

`.github/container-images.yml` stays in the project. A pull request controls it, so `container_matrix.py` checks all of
it before any script uses it: a link or path that leads out of the project, an unknown key or a missing or empty list
fails, as does a key given twice. A project without images says so: `--no-images` (the matrix is then empty, and the caller skips the image jobs).

| Key | Rule | Default |
|---|---|---|
| `schema_version`, `version` | information only | none |
| `runners` | platform to runner label, only labels of `ALLOWED_RUNNERS` | required |
| `images[].id` | `[a-z0-9][a-z0-9-]*`, unique | required |
| `images[].repository` | an image name under `ALLOWED_REPOSITORY_PREFIX` after `${OWNER}`, `${REPO}`, `${VERSION}` | required |
| `images[].dockerfile` | a regular file git tracks at that path, named like a Dockerfile or Containerfile, outside `tests/` | required |
| `images[].context`, `dockerfile_context` | an existing folder of the project | `.` |
| `images[].build_args` | names to one-line strings; no `BUILDKIT_*`, `TARGET*`, `BUILDPLATFORM`, `BUILDOS`, `BUILDARCH`, `BUILDVARIANT` | none |
| `images[].platforms` | `linux/amd64`, `linux/arm64` | `[linux/amd64]` |
| `images[].distroless` | `true`: no shell, package manager or fetcher | `false` |
| `images[].run_env` | environment of the health-check container | none |
| `images[].run_args` | only `--read-only`, `--init`, `--tmpfs`, `--cap-drop`, `--memory`, `--cpus`, `--shm-size`, `--pids-limit` | none |
| `images[].healthcheck_exempt` | a reason; only for an id the caller names in `HEALTHCHECK_EXEMPT_IDS` | none |

The health check uses the image's own `HEALTHCHECK`, so no port or probe path is set anywhere.

The unsigned list beside `verify-base-images.sh` holds bases that ship in an image. A project with another one (a CI
replay runner, say) passes its whole list in `BASE_IMAGES_UNSIGNED`.
