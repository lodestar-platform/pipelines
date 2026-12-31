# The setup actions

Both are composite actions, used as `$/.github/actions/<name>` from a workflow of this repository.

| Action | What it does | Inputs (default) | Outputs |
|---|---|---|---|
| `setup-python` | Python, the project's pinned uv, `uv lock --check` and `uv sync --locked` into `.venv`; caches the uv cache by `uv.lock` | `python-version` (`3.13`), `project-root` (`.`) | none |
| `setup-node` | the Node version of `mise.toml`, the project's pinned pnpm, a check of that version and `pnpm install --frozen-lockfile`; caches the pnpm store by the lockfile | `directory` (`frontend-nextjs`), `project-root` (`.`) | `node-version` |

The pinned pnpm always runs: `setup-node` sets `pnpm_config_pm_on_fail=ignore` for its own steps and, through
`GITHUB_ENV`, for the job's later steps. Without it pnpm fetches and runs the version that `packageManager` or
`devEngines` names.

A cache is restored everywhere and saved only on a push to `main`.

The project is the contract. Below `project-root` it holds:

- `scripts/tools.sh`, whose `install uv` and `install pnpm` put verified copies into `.tools/bin`.
- `mise.toml` with the lines `"core:node" = "<version>"` and `"aqua:pnpm/pnpm" = "<version>"`, and `mise.lock` for
  pnpm's checksum.
- `uv.lock` (and `pyproject.toml`) for `setup-python`.
- in `<directory>`: `package.json` with `packageManager: pnpm@<version>`, the same version as in `mise.toml` (the
  check fails otherwise), and `pnpm-lock.yaml`.
- a pnpm store in `.tools/pnpm/store` (`storeDir` in `pnpm-workspace.yaml`).
