# The evidence of an image

`scripts/evidence.py` turns the results of an image's checks into the documents that the workflow signs. A document
says `passed` only for a check that finished and passed. Provenance and SBOM keep their standard types.

| Type | Schema in `policy/predicates/` | `summary` | Failed when |
|---|---|---|---|
| `https://lodestar-platform.github.io/attestations/vulnerability-scan/v1` | `vulnerability-scan.schema.json` | `failOn`, the counts by severity, `ignored`, `databaseBuilt` (the oldest), `platforms` | a match is at `failOn` or above |
| `https://lodestar-platform.github.io/attestations/licences/v1` | `licences.schema.json` | `packages`, `denied`, `unlicensed` | grant says `noncompliant` |
| `https://lodestar-platform.github.io/attestations/dast/v1` | `dast.schema.json` | alerts by risk: `high`, `medium`, `low`, `informational` | the scan did not finish; findings are only reported |
| `https://lodestar-platform.github.io/attestations/test-summary/v1` | `test-summary.schema.json` | `runs` (`id`, `workflow`, `conclusion`), `jobs` (`passed`, `failed`, `skipped`) | a job that ends in `CI OK` did not succeed |

Every document also holds `result` (`passed` or `failed`), `mode` (`required` or `advisory`), `profile`, `commit`,
`finishedAt` (UTC, when the document was written) and `tool` (`name`, `version`). No other field is allowed.

## Usage

```text
evidence.py KIND --commit SHA --profile P --mode M --tool-version V --out FILE REPORT...
```

| Exit | Meaning |
|---|---|
| 0 | written; a failed advisory check is written with `result: failed` and one line on stderr |
| 1 | the check failed and is required: nothing is written |
| 2 | misuse, or a report that is missing, empty, cut off, of another tool or without its fields: nothing is written |

After 1 and 2 there is no file at `--out`, also when an earlier run left one there.

## The reports

- `vulnerability-scan --fail-on LEVEL`: one `grype -o json` report for each platform. `platforms` holds the file
  names without `.json`, so give each platform's file its own name.
- `licences`: reports of `grant check -o json`. `scan-licenses.sh` keeps the output of `grant list`, which judges
  nothing; such a report is refused.
- `dast`: `report.json` and `zap.json` of `scan-dast.sh`.
- `test-summary`: GitHub's answers for the commit's workflow runs and for the jobs of each run that counts, every page.
  A run counts when its `head_sha` is the commit, its event is `push` and it calls this repository's `reusable-ci.yml`
  at a final tag (`refs/tags/vX.Y.Z`). `--allow-commit-ref` also takes a call by commit, for a canary; the document
  then has `"candidate": true`. Each run that counts needs a job `CI OK`. The script calls nothing.
