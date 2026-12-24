# Changelog

All notable changes to this project, following [Keep a Changelog](https://keepachangelog.com/) format.

---

## [Unreleased]

### Added

- The foundations of the repository: pinned tools (`make tools`), the workflow rules
  (`scripts/check_workflows.py`), CI with one `CI OK` check, and release-please.
- The gate profiles `lite`, `standard` and `production` (`policy/`), the override file, the gate planner
  (`scripts/gate_planner.py`) and the final check (`scripts/final_check.py`). See `docs/gates.md`.
- The first gate scripts (`scripts/ci/`): hadolint, squawk, oasdiff, the secret template check and the Lighthouse
  budget check, each for the project in `PROJECT_ROOT`, with hadolint, squawk and oasdiff pinned.
