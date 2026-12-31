# The weekly override report

A second workflow of the project lists every entry of the default branch's `.github/gate-overrides.yaml` with its reason and end date, and
those that ended or that the planner refuses. The list is in the run's summary and in the artifact `gate-overrides`; ended or
refused entries also give a warning. It opens no issue and blocks nothing; a file that cannot be read makes it red.

```yaml
name: Override report
on:
  schedule:
    - cron: "23 5 * * 1"
  workflow_dispatch:
permissions: {}
jobs:
  overrides:
    permissions:
      contents: read
    uses: lodestar-platform/pipelines/.github/workflows/reusable-override-report.yml@vX.Y.Z
```
