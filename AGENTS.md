# AGENTS.md

## What this is

Reusable GitHub Actions workflows, actions and gate scripts that other repositories call by release tag. A change here
reaches every caller at its next update. The repository is public; change it by pull request.

## Where to read

| Task | Read |
|---|---|
| any workflow or action | [docs/workflow-rules.md](docs/workflow-rules.md#rules-for-workflows-and-actions) |
| a gate, profile, override or scanner | [docs/gates.md](docs/gates.md) |
| what a project calls and must hold | [docs/use-shared-ci.md](docs/use-shared-ci.md#call-the-shared-ci) |
| a release | [docs/releasing.md](docs/releasing.md#release-this-repository), [docs/runbooks.md](docs/runbooks.md) |
| what lies where | [docs/repository.md](docs/repository.md) |
| any other page | [docs/README.md](docs/README.md) |
| a name | [NAMING.md](NAMING.md) |

## Commands

```bash
make tools             # once: the pinned tools and Python packages, into ./.tools (needs the network)
make check             # the five below it (needs Docker)
make workflows-check   # actionlint, zizmor offline, scripts/check_workflows.py
make scripts-check     # shellcheck, shfmt -d, every bats file (minutes)
make python-check      # ruff check, ruff format --check, pytest (needs the release tags in the clone)
make secrets-check     # gitleaks over the whole history
make docs-check        # the Markdown pages, against tools/docs-check.json; their style with markdownlint (needs Docker)

scripts/pins-refresh.sh --check   # not in `make check`: pinned checksums against the vendors (needs the network)
scripts/locks-check.sh            # nor is this: every Python lock still resolves (needs the network)
```

## Always

- **Add your entry under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) by hand,** in every `feat` and `fix` change.
  Nothing writes it for you, and the release run is red when the section is empty.
- **Pin an action by its full commit, with `# vX.Y.Z` behind it.**
- **Give a downloaded tool or data file its url and sha256 in `tools/pins.tsv`;** the tools of `mise.toml` are locked in
  `mise.lock` instead.
- **Treat a reusable workflow's inputs, outputs, job ids and permissions as an interface:** every caller sees a change.
  A new `uses:` also needs a line in `policy/caller-actions.txt`, named in the changelog, or a caller with an
  allow-list turns red.
- **Take a gate's mode from the plan,** and keep [docs/gates.md](docs/gates.md) true: no project can lower a floor
  gate.
- **Accept a false finding on the default branch first** (fingerprint, comment or exception). The scans read these from
  the base, so a pull request cannot silence itself ([how](docs/gates.md#the-security-scans)).

## Ask first

- Making a gate less strict, or adding an exception to a scanner or to `tools/naming-exceptions.txt`.
- Removing or renaming an input, a workflow or a gate id.

## Never

- Change one of the [eight frozen scripts](docs/scanner-scripts.md#the-eight-are-frozen) in `infra/security/`: projects
  carry the same bytes, and a checksum test fails. Change behaviour in `run.sh`.
- Edit the shared part of `NAMING.md`: line 1 holds its checksum. An exception goes into
  `tools/naming-exceptions.txt`, with its reason.
- Put a secret, a token or a private value into a file, a test or a log: the repository is public.
