<!-- lodestar-naming 2.2.0 sha256=a0c8518a3718b3890c5703985148faa36cc7e1c34fb08c45d7681cddc40ba04c -->
# NAMING.md

The Lodestar naming convention as pipelines applies it: this repository's own section first, then the shared part (its version and checksum are on line 1).
The shared part is copied word for word from lodestar-platform/.github; it changes only with a new convention version, never by hand here.

## This repository

- **Role:** the reusable GitHub Actions workflows, actions and check scripts that the platform's repositories call. Workflow files and job ids follow section 8 of the shared part.
- **Checked by (N17):** names and this copy by `tests/test_names.py`. Nothing checks the links in the pages yet (as of 2026-12-31): a reviewer looks.
- **Prefix:** none yet. Settings that land here take the prefix this section then names.
- **Old names still to move:** none.

<!-- naming:shared:start -->

## How to read it

- **The ecosystem wins.** When a language, tool or platform defines a name form (PEP 8, HCL identifiers, Kubernetes DNS names, Helm's best practices, GitHub's community files and actions), we follow it. These rules fill the gaps, and pick one form where the ecosystem allows several. So `pins-refresh.sh` beside `pins_refresh.py` is correct, not drift.
- **Upstream names are not ours.** A chart's values keys, an upstream namespace, a tool's environment variable or an upstream image tag keeps its form.
- **One concept, one word** (section 1).
- **New names follow it now.** Existing names move per the rename plan, by risk class:
  - internal names freely;
  - interfaces with a deprecation alias;
  - OpenTofu addresses with `moved` blocks;
  - live names only at a rebuild, or with the owner's go.
- **Rule ids** are `N<section>.<n>`. The names gate prints them.

## 0. Case forms

| Form | Used for |
|---|---|
| `kebab-case` | file and directory names (except Python), make targets, CLI long options, Kubernetes object names, workflow files, branch slugs, repository names, cloud resource names, URL path segments |
| `snake_case` | Python; shell functions, local variables and globals that change; OpenTofu identifiers and `tftest` run names; keys of our own data files (JSON, YAML, TSV headers); database tables and columns; HTTP JSON fields and query parameters; Prometheus metric and label names |
| `<library>::<name>` | a shell library's public functions (section 5) |
| `UPPER_SNAKE` | environment variables; shell constants (`readonly`); make variables; GitHub secrets and variables |
| `camelCase` | Kubernetes object fields, Helm values keys, TypeScript values and functions |
| `PascalCase` | Python classes and test classes, TypeScript types, Astro/React components, Prometheus alert names |

Dots separate the segments of a file name (`.tftest.hcl`, `.test.ts`, `values.prod.yaml`). Each segment follows the form of its language.

## 1. Glossary: one concept, one word

| Concept | Write | Not |
|---|---|---|
| deployment environment | `env` in names (`ORRERY_ENV`, `DEPLOY_ENV`). Values: `local` (your own machine), `ovh`, `hetzner`, `dev`, `qa`, `prod`, `preview` | `stage`, `ENV_NAME`, `HELM_ENV`, `production`, `laptop` |
| take secrets out of output | `redact` (`redaction::add`, `redact.sh`, `REDACT_*`) | `mask`, `scrub` (GitHub's own `::add-mask::` keeps its name) |
| delete secret files from disk | `remove` (`remove_plaintext`) | `scrub`, `wipe`, `redact` |
| create / destroy the whole thing | `up` / `down` | `create`, `delete`, `teardown` as target names |
| power on / off, keep the disks | `start` / `stop` | `boot`, `halt` |
| one-time foundation a later step needs | `bootstrap` | `setup`, `init` (except the tools' own `tofu init` and `setup-<tool>` actions) |
| put a tool or package in place | `install` (the `tools` target) | `setup`, `get` |
| read-only gate, non-zero on failure | `check` | `verify`, `validate`, `test` for the same thing |
| cryptographic proof (signature, digest, checksum) | `verify` | `check` |
| read-only report on state | `status` | `info`, `show` |
| read-only list of items | `list` | `ls`, `show` |
| compute a change / make it | `plan` / `apply` | `diff`, `deploy` for the same step |
| fill templates | `render` | `generate`, `template` (except `helm template`) |
| format / lint / test | `fmt` / `lint` / `test` | `format`, `style` |
| fix a dependency to an exact version or digest | `pin` (`pins.tsv`, `pins-refresh`) | `lock`, except a tool's own lock file (`Chart.lock`, `.terraform.lock.hcl`, `uv.lock`) |
| one run at a time | `lock` (`env_lock`) | `mutex`, `guard` |
| point-in-time copy made by the system itself | `snapshot` | `dump` |
| a copy kept somewhere else | `backup` (`offsite` for a copy off the provider) | `archive` |
| put data back from a backup or snapshot | `restore` | `recover` |
| bring a broken system back (break-glass) | `recover` | `restore`, `repair` |
| make a key pair | `keygen` | `key-create`, `generate` |
| Kubernetes namespace | `namespace` (`NAMESPACE`) | `ns`, `NS` outside kubectl flags |
| kubeconfig / talosconfig file | `kubeconfig`, `talosconfig` (`KUBECONFIG_FILE`) | `KC`, `KCFG`, `TC` |
| repository root | `REPO_ROOT` | `ROOT`, `PROJECT_ROOT`, `<PREFIX>_ROOT` |
| test double | stub (`tests/stubs/`, `STUB_*`) | `fake`, `mock` for the same thing |

**Abbreviations.** Use only these, and spell out everything else (`coverage`, not `cov`):

> API, CA, CD, CERT, CI, CIDR, CLI, CP, CPU, CRD, DB, DIR, DNS, ENV, GCP, GIB, GKE, HTTP, HTTPS, ID, IP, JSON, K8S (`k8s` in names), KIB, KMS, LB, MAX, MIB, MIN, OIDC, OTEL, OVH, PID, PR, R2, RAM, RSS, S3, SA, SBOM, SHA, SSH, TCP, TLS, TMP, TTL, UDP, UI, URI, URL, UTC, UUID, VEX, VM, WIF, YAML.

A tool's own word keeps its form (`kubeconfig`, `talosctl`).

## 2. Repositories, directories, files

| # | Rule | Example |
|---|---|---|
| N2.1 | Repository names are lowercase kebab-case | `deploy`, `fullstack-template` |
| N2.2 | A local clone folder is named after its repository: `lodestar-<repo>` for the organization's repositories | `lodestar-infra`, `lodestar-github` |
| N2.3 | A directory is one lowercase word, else kebab-case | `gitops`, `docs-site` |
| N2.4 | A file name follows its language. Kebab-case: shell, YAML, Markdown, JSON, HCL, `.mjs`/`.ts` modules, workflows. snake_case: Python. PascalCase: components. Executables end in `.sh` | `ovh-preflight.sh`, `safe_extract.py`, `Diagram.astro` |
| N2.5 | Root files that GitHub or agents look for are UPPERCASE; every other doc is lowercase kebab-case | `README.md`, `AGENTS.md`, `NAMING.md`; `roadmap-supply-chain.md` |
| N2.6 | Sequenced docs carry 4 digits, `NNNN-<slug>.md` (ADRs and records alike). Dated documents are `YYYY-MM-DD-<slug>.md` | `0035-kind-default-local-cluster.md` |
| N2.7 | A data file that varies by environment: one file is `<name>.<env>.<ext>`, a set of files is a directory `<area>/<env>/`. The base file has no environment part | `values.prod.yaml`, `nodes.ovh.json`, `talos/patches/ovh/` |
| N2.8 | A program for one environment only puts the environment first, as its area | `ovh-preflight.sh`, `make ovh-firewall` |
| N2.9 | Sourced shell libraries live in `scripts/lib/`, never with the name of a script (shell standard S92) | `scripts/lib/redaction.sh` |
| N2.10 | A leading `_` in a file name only where the tool gives it meaning | Helm `_helpers.tpl` |

## 3. Environment variables and settings

| # | Rule | Example |
|---|---|---|
| N3.1 | `UPPER_SNAKE` | `ORRERY_ENV` |
| N3.2 | A name a tool or platform defines keeps its form and its meaning | `KUBECONFIG`, `OS_REGION_NAME`, `GH_REPO`, `NO_COLOR`, `CI` |
| N3.3 | Never invent a name under a prefix a tool reserves: `ACTIONS_`, `AWS_`, `BATS_`, `CLOUDSDK_`, `DOCKER_`, `GH_`, `GIT_`, `GITHUB_`, `GOOGLE_`, `HELM_`, `KUBE`, `LC_`, `MISE_`, `NPM_CONFIG_`, `OS_`, `OTEL_`, `RUNNER_`, `TF_`, `UV_`, `XDG_` | Helm reads `HELM_MAX_HISTORY`, so ours must not sit beside it as `HELM_HISTORY_MAX` |
| N3.4 | The environment carries **run-wide settings** only, each with the repository's prefix (orrery `ORRERY_`). A repository without a prefix of its own (the template, which becomes the adopter's project) uses an area prefix (`DEPLOY_`, `KIND_`, `DB_`). Two shared run-mode names stay bare in every repository: `DRY_RUN`, `NO_COLOR`. A value for one command is a flag, not a variable (N4.4) | `ORRERY_ENV`, `ORRERY_YES`, `DEPLOY_ENV` |
| N3.5 | Booleans: write `1`. Read `1`, `true`, `yes`, `on` as on, and `0`, `false`, `no`, `off`, empty or unset as off. Anything else exits 2 naming the variable. GitHub variables and workflow inputs: `true` / `false` | `DRY_RUN=1`, `vars.DEPLOY_ENABLED == 'true'` |
| N3.6 | Boolean names are positive. Switches are `<FEATURE>_ENABLED`; per-run modes an imperative or adjective. No `_ON`, `_ENABLE`, `DISABLE_` (the standard `NO_COLOR` excepted) | `PREVIEW_ENABLED`, `ORRERY_YES` |
| N3.7 | Enumerations are lowercase words. The accepted set is in the docs and in the error message | `ORRERY_BANNER=box\|plain\|group\|off` |
| N3.8 | Suffixes: `_FILE` for a file path, `_DIR` for a directory, `_URL`, `_ID`, `_SA`, `_HOST`, `_PORT`. Every number names its unit, durations included (`_SECONDS`, `_DAYS`, `_GIB`, `_PERCENT`) | `ORRERY_MIN_FREE_GIB`, `ORRERY_GITOPS_TIMEOUT_SECONDS` |
| N3.9 | A list has a plural name and comma-separated values, with no spaces | `TRUSTED_PROXY_CIDRS=10.0.0.0/8,192.168.0.0/16` |
| N3.10 | A secret's name ends in its kind: `_TOKEN`, `_PASSWORD`, `_KEY`. Prefer `<NAME>_FILE`, which points at a mode-600 file holding the value | `GRAFANA_PASSWORD_FILE` |
| N3.11 | A value that is not secret is a variable, never a secret, and lives in one place only | `TRUSTED_PROXY_CIDRS` as a variable |

## 4. Make

| # | Rule | Example |
|---|---|---|
| N4.1 | A target is kebab-case `<area>-<verb>[-<variant>]`, its area taken from the repository's area words (section 18). Whole-system verbs stand alone: `help`, `tools`, `up`, `down`, `start`, `stop`, `check`, `status`, `plan`, `apply`, `render`, `fmt`, `lint`, `test` | `gitops-up`, `etcd-offsite-fetch`; `up`, `check` |
| N4.2 | `make <area>-<verb>` runs `scripts/<area>.sh <verb>`. A target that cannot follow this says what it runs in `make help` | `make machines-up` runs `scripts/machines.sh up` |
| N4.3 | `test` runs every suite and `<suite>-test` one; `check` runs every gate and `<area>-check` one | `unit-test`, `e2e-test`; `render-check` |
| N4.4 | A value a person gives one target is that script's long option, written `UPPER_SNAKE`. The Makefile passes it as the option, never through the environment | `make down DELETE_IMAGE=1` runs `scripts/down.sh --delete-image`; `MARGIN_GIB=4` becomes `--margin-gib 4` |
| N4.5 | Every target a person runs has a help line. `help` is the default goal. Every target is `.PHONY` unless it makes a file | `## Create the VMs` |

## 5. Shell

The Google shell style guide and the Lodestar shell standard govern shell code; these are their naming rules in one place.

| # | Rule | Example |
|---|---|---|
| N5.1 | Script files are kebab-case: one script per area, with verb subcommands | `scripts/gitops.sh up` |
| N5.2 | Script-local functions are snake_case, verb first | `wait_for_api` |
| N5.3 | Library functions:<br>• a library's public function is `<library>::<verb>[_<object>]`, where `<library>` is the file stem with `-` written `_`;<br>• a private one is `_<library>::<name>`;<br>• the core library (`common.sh`) is the shared vocabulary and stays flat | `redaction::add`, `run_log::start`, `_redaction::refresh`; `die`, `run`, `confirm` |
| N5.4 | Subcommand handlers are `cmd_<verb>`; guards that exit are `need_<thing>`; tests that return 0 or 1 are `is_<x>` / `has_<x>` | `cmd_down`, `need_cluster`, `is_local` |
| N5.5 | Variables:<br>• locals are lower_snake, declared `local`;<br>• a global that changes is lower_snake;<br>• `UPPER_SNAKE` only for a constant (`readonly` once set) and an environment variable;<br>• no global of one or two letters | `local node`; `readonly KUBECONFIG_FILE` |
| N5.6 | Options are GNU long options in kebab-case. Short letters mean the same everywhere: `-h` help, `-n` dry run, `-y` yes, `-v` verbose, `-q` quiet. `--version` prints the version | `--delete-image`, `--margin-gib 4` |
| N5.7 | Library settings carry `LIB_` where the repository has no prefix of its own, and the repository prefix where it has one | `LIB_ASCII`, `ORRERY_ASCII` |

Exit codes are the shell standard's table, which this file does not copy.

## 6. OpenTofu

| # | Rule | Example |
|---|---|---|
| N6.1 | Identifiers are snake_case (HashiCorp style guide) | `node_checks` |
| N6.2 | A resource or data source is `this` when the module has one of that type; otherwise a singular role noun that does not repeat the type | `libvirt_network.this`, `libvirt_volume.data` |
| N6.3 | Variables:<br>• nouns;<br>• `_file` / `_dir` for paths;<br>• booleans `<feature>_enabled`;<br>• every number names its unit | `image_file`, `security_group_enabled`, `boot_timeout_seconds` |
| N6.4 | Outputs are snake_case. Values that feed GitHub settings come out as one map output, `github_variables`, whose keys are the GitHub names | `github_variables["GCP_PROJECT_ID"]` |
| N6.5 | Module directories are `modules/<provider>-<thing>`; module calls are snake_case | `modules/gcp-state-backend`, `module "state_backend"` |
| N6.6 | File names follow the HashiCorp style guide:<br>• `terraform.tf` (the `terraform` block);<br>• `providers.tf`, `backend.tf`, `main.tf`;<br>• `variables.tf`, `outputs.tf`, `locals.tf` | |
| N6.7 | Cloud resource names are lowercase kebab-case `<system>-<env>-<role>[-<n>]`, with numbers as `-<n>` and no padding. A per-node child is `<node>-<role>` | `orrery-ovh-net`, `orrery-ovh-cp-1`, `orrery-ovh-cp-1-data` |
| N6.8 | Labels and tags use one vocabulary with Kubernetes (N7.3): `part-of=<system>`, `component=<role>`, `managed-by=opentofu`, `env=<env>` | `part-of=orrery`, `env=ovh` |
| N6.9 | Test files are `<root or module>.tftest.hcl`; run names are snake_case | `gcp-state-backend.tftest.hcl` |

## 7. Kubernetes and Helm

| # | Rule | Example |
|---|---|---|
| N7.1 | Object names are DNS-1123 lowercase kebab-case, `<app>-<component>`. Secrets and ConfigMaps are `<app>-<purpose>`. A container is named after its component | `app-db`, `app-db-credentials` |
| N7.2 | Namespaces: a third-party component installs into its upstream documented namespace. Our own namespaces are one role noun | `cert-manager`, `argocd`, `cnpg-system`; `app`, `monitoring`, `gateway` |
| N7.3 | Labels are the recommended `app.kubernetes.io/{name,instance,component,part-of,managed-by,version}`. Our own label and annotation keys go under the prefix `lodestar-platform.github.io/` | `lodestar-platform.github.io/db-client` |
| N7.4 | Port names are IANA service names of at most 15 characters | `http`, `metrics`, `grpc` |
| N7.5 | Charts are kebab-case and values keys camelCase. An Argo CD Application name is the Helm release name, which is the file stem in `gitops/apps/templates/`. A release name an upstream chart requires is a listed exception | `barman-cloud` |

## 8. GitHub

| # | Rule | Example |
|---|---|---|
| N8.1 | Workflow files are kebab-case, and called workflows `reusable-<name>.yml`. `name:` is sentence case, in the same words as the file stem (acronyms in capitals) | `pins-drift.yml` is "Pins drift" |
| N8.2 | Job ids are kebab-case. A job per root or environment always carries its suffix. The required gate job is `ci-ok`, named "CI OK", in every repository | `plan-apps`, `plan-prod` |
| N8.3 | Step names are sentence case and imperative | "Install OpenTofu" |
| N8.4 | Secrets and variables are `UPPER_SNAKE` `<PROVIDER>[_<SCOPE>]_<THING>`, with one name per concept in every repository | `GCP_PROJECT_ID`, `GCP_APPS_APPLIER_SA` |
| N8.5 | Deployment environments use the glossary's environment values. Approval-only environments are `<action>-<target>` | `dev`, `qa`, `prod`, `preview`; `apply-apps` |
| N8.6 | The branch is `main`. Work branches are `<type>/<slug>`, with a Conventional Commits type and a kebab-case slug, and no task numbers. PR titles and commits follow Conventional Commits, and a scope is an area word | `feat/run-lock`; `feat(gitops): …` |
| N8.7 | Release tags are `v<MAJOR>.<MINOR>.<PATCH>` | `v4.5.2` |
| N8.8 | Labels are kebab-case. Composite actions are `.github/actions/<verb>-<noun>`, GitHub's own form (`setup-node`, `upload-artifact`) | `breaking-change`, `setup-backend` |

## 9. Images and versions

| # | Rule | Example |
|---|---|---|
| N9.1 | Our images are `ghcr.io/<org>/<repo>/<component>` | `…/backend` |
| N9.2 | Our tags are `v<semver>`, deployed by digest. Upstream images keep their tags and are always pinned `@sha256:` | |
| N9.3 | Every image we build carries the OCI annotations `org.opencontainers.image.{source,revision,version,created,licenses}` | |
| N9.4 | Pins live in one place per repository: the tool manager's own file where one is used (`mise.toml`), else `tools/pins.tsv`. A version file the build reads holds one line and is named `<thing>-version` | `image/talos-version` |

## 10. Docs

Two things are meant here: where a page is, and how it is written. Section 17 says what a machine checks.

| # | Rule | Example |
|---|---|---|
| N10.1 | Runbooks live under `docs/operations/`, in six categories: `setup`, `deploy`, `operate`, `debug`, `teardown`, `troubleshooting`. These six names are fixed; the glossary's "Not" words do not apply to them.<br>• A category is one file, `<category>.md`, or a folder `<category>/` once it has more than one subject. It is a folder at the latest at about 800 lines.<br>• A folder has a `README.md`, the index in reading order with the category as its first heading, and one `<topic>.md` per subject.<br>• A category without a page does not exist yet.<br>• Topic file names are kebab-case (N2.4) and follow the glossary | `docs/operations/operate.md`, `docs/operations/setup/gke-cluster.md` |
| N10.2 | Headings are sentence case; numbered only in procedures read in order | `## Restore a snapshot` |
| N10.3 | A README's first heading is the repository's name, or the name people know it by | `# deploy`, `# Fullstack template` |
| N10.4 | `.md`, or `.mdx` when the page imports components | |
| N10.5 | `docs/operations/README.md` is the main index. It begins with what a person wants to do, one line per task, and links every page | "restore OpenBao from a snapshot" |
| N10.6 | A page that explains and has no steps (background, drills, a glossary, a list of scripts) is a reference page. It lies beside the categories, and the main index names it | `docs/operations/drills.md` |
| N10.7 | A procedure begins with four lines: **When**, **Before you start**, **How long** ("not measured" is an answer) and **Who**. A page about a fault begins with what you see | |
| N10.8 | A page works alone: each variable, function and login that its commands need is set there, or linked under **Before you start** | |
| N10.9 | A command that changes something says which cluster or account it reaches, and what to expect. A command that nobody ran says "not run" | |
| N10.10 | One fact has one home. Other pages link to it | |
| N10.11 | A link to another of our repositories goes to `main`, or to a tag where the page describes that release. Never to a line number | |
| N10.12 | Wording: plain words; one idea per sentence; what the reader does comes first; a date beside "today" and "not yet". What these rules leave open follows [Google's developer documentation style guide](https://developers.google.com/style), for new text. It is no reason to rewrite a good page | "As of 2026-12-31" |

## 11. Tests

| # | Rule | Example |
|---|---|---|
| N11.1 | File names follow the runner: `test_*.py`, `<area>.bats`, `*.test.mjs` / `*.test.ts` unit, `*.spec.ts` Playwright, `<root>.tftest.hcl`, helm-unittest `*_test.yaml`, promtool `*.test.yaml` | |
| N11.2 | One `tests/` tree per repository or package, one subdirectory per suite. Tests sit beside the code only where the framework expects it | `tests/unit/`, `tests/e2e/` |
| N11.3 | Titles are a sentence that starts with the subject; Python uses `test_<subject>_<behaviour>` | `"down refuses when the API does not answer"` |
| N11.4 | Paths:<br>• fixtures are `tests/fixtures/<area>/<case>/`, with cases `pass-<case>` / `fail-<case>`;<br>• goldens are `tests/golden/<script>-<scenario>.<kind>`;<br>• stubs are `tests/stubs/<tool>`, with stub settings `STUB_*` | `tests/fixtures/requests/fail-no-limits/` |

## 12. Files written at run time

| # | Rule | Example |
|---|---|---|
| N12.1 | Times are UTC: `YYYYMMDDTHHMMSSZ` in file names, `YYYY-MM-DD HH:MM:SSZ` for people | `20261213T101500Z-3fa9c1-down.log` |
| N12.2 | Per-user files live under the XDG directories, by system and then environment | `~/.local/state/orrery/ovh/`, `~/.config/orrery/` |
| N12.3 | Run logs are `<UTC>-<run id>-<target>.log`, where the run id is six lowercase hex digits | |

## 13. Languages

| # | Rule |
|---|---|
| N13.1 | Python follows PEP 8. Packages are lowercase without underscores, modules snake_case, classes PascalCase, constants UPPER_SNAKE, private names a leading `_` |
| N13.2 | TypeScript: values and functions camelCase, types and components PascalCase, `UPPER_SNAKE` only for true constants; files per N2.4 |
| N13.3 | Shell follows the Google shell style guide and the Lodestar shell standard (section 5) |

## 14. Databases

| # | Rule | Example |
|---|---|---|
| N14.1 | Tables are plural snake_case; columns are snake_case | `users`, `display_name` |
| N14.2 | The key is `id`; a foreign key is `<table_singular>_id` | `user_id` |
| N14.3 | Times end in `_at` (UTC); booleans start with `is_` or `has_` | `created_at`, `is_active` |
| N14.4 | Constraints and indexes use PostgreSQL's default forms | `users_pkey`, `orders_user_id_fkey`, `users_email_key`, `orders_user_id_idx` |
| N14.5 | Migrations are `<NNNN>_<verb>_<object>` | `0007_add_users_display_name` |

## 15. HTTP APIs

| # | Rule | Example |
|---|---|---|
| N15.1 | Paths are kebab-case plural nouns, under `/v<major>/` | `/v1/api-keys` |
| N15.2 | JSON fields and query parameters are snake_case, one form from the database to the wire, with no alias layer | `{"created_at": …}`, `?page_size=50` |
| N15.3 | An error body's `code` field is snake_case words | `"code": "not_found"` |

## 16. Observability

| # | Rule | Example |
|---|---|---|
| N16.1 | Metrics are `<namespace>_<name>_<base unit>`. Counters end in `_total`, and base units are seconds and bytes | `app_http_request_duration_seconds`, `app_jobs_failed_total` |
| N16.2 | Metric label names are snake_case | `status_code` |
| N16.3 | Alert names are PascalCase; recording rules are `level:metric:operations` | `AppDbReplicaLagHigh`, `job:app_http_requests:rate5m` |
| N16.4 | Log and trace attributes follow the OpenTelemetry semantic conventions; ours go under `lodestar.<area>.<name>` | `service.name`, `lodestar.gitops.revision` |

## 17. How it is enforced

**Names.** Three repositories with a copy have a names gate in `make check`: orrery, infra (with tflint's `terraform_naming_convention`) and pipelines. In the others a reviewer looks. Each repository's own section says which it is.

**What a gate checks.** Whatever a machine can:
- file-name case by extension, and environment variants;
- make target forms against the area words;
- workflow file and job id forms;
- reserved prefixes, run-wide variables and unit suffixes;
- the glossary's "Not" words;
- shell function and variable forms;
- OpenTofu snake_case and file names;
- our label prefix;
- fixture names.

**Exceptions.** Every exception sits in `tools/naming-exceptions.txt` with its reason, and a gate fails on an exception that matches nothing. Three kinds are allowed:
- upstream names;
- live names that move at the next rebuild;
- a different concept that shares a glossary word, with a reason naming the glossary row.

**The copy.** Line 1 holds the version and the checksum of the shared part. `tools/naming_copy.py check` compares them; a repository runs that script or a test that does the same. A weekly job in `lodestar-platform/.github` opens an issue for a public copy that is old or was edited. A private repository, or one outside the organization, is looked at by hand when a version comes out.

**Pages.** Each repository says in its own section or its `AGENTS.md` which check reads its pages. The places and the first lines of pages (N10.1, N10.5 to N10.7) are checked where a repository has switched that on. The rest of section 10 is for the reviewer.

<!-- naming:shared:end -->
