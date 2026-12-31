# The evidence of an image

`scripts/evidence.py` turns the results of an image's checks into the documents that the workflow signs. A document
says `passed` only for a check that finished and passed. Provenance and SBOM keep their standard types.
`reusable-build-sign-attest.yml` writes and signs them ([release-images.md](release-images.md#release-the-images)).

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

## The tests' result

`scripts/ci-runs.sh` fetches the answers that `test-summary` reads, and waits for them.

```text
ci-runs.sh OWNER/REPO SHA OUTDIR
```

It writes `runs-N.json`, the commit's workflow runs, and `jobs-RUNID-N.json`, the latest attempt's jobs of each run of
a push that calls this repository's `reusable-ci.yml`, every page of both. It asks every 30 seconds until each of these
runs has a job `CI OK` with a conclusion. It judges nothing: a red run is written as it is, and `evidence.py` decides.
Files of an earlier call in `OUTDIR` are removed. It needs `gh` with a token that may read Actions, and `jq`.

| Variable | Default | Meaning |
|---|---|---|
| `CI_WAIT_MINUTES` | 60 | how long to wait for the results, counted in rounds of 30 seconds |
| `CI_START_MINUTES` | 10 | how long to wait for a first run of the commit |

Exit 0: written. Exit 1: no result in time, five failed rounds in a row, or an answer without one of its fields. Exit 2:
misuse.

## What each statement does not prove

- `test-summary`: it relies on the workflow files of the project at that commit. A job that ends in `CI OK` counts, and
  the project names its jobs itself: whoever can change the workflows on the default branch can make it say passed.

## Verifying an image

`scripts/verify-image.sh` says whether an image is ours and what is proven about it. It needs `cosign`, `gh` (signed
in, and with a login to the registry) and `jq`.

```text
verify-image.sh IMAGE@sha256:DIGEST --repository OWNER/REPO --commit SHA --profile P
                [--chart] [--source-tag TAG] [--required KIND,...] [--candidate IDENTITY]
```

- The image is named by its digest. A tag alone is refused.
- The signature, the provenance, the SBOM and each statement of `--required` must come from
  `reusable-build-sign-attest.yml` of this repository at a final tag (`refs/tags/vX.Y.Z`), run for `--repository` at
  `--commit`.
- `--required` takes `vulnerability-scan`, `licences`, `dast` and `test-summary`. Each statement of such a kind must say
  `result: passed`, with the same `commit` and `profile`. Leave an advisory kind out.
- `--chart` checks a chart instead: the signature, the provenance and the test summary must come from
  `reusable-chart-release.yml` at a final tag. A chart has no SBOM, and no other kind may be asked for. An image does
  not pass as a chart, nor a chart as an image.
- `--source-tag NAME-vX.Y.Z` (or `-rc.N`), with `--chart`: the signature and the statements must also name that tag of
  `--repository`, and `NAME` must be the last part of the chart's name. It is required for one of
  [several charts](release-chart.md#several-charts-in-one-repository), wherever it lies.
- Without `--source-tag`, the certificates of a chart's statements must all name the same tag `vX.Y.Z` (or `-PRE`), with
  `--candidate` also a branch. Anything else is refused, a `NAME-vX.Y.Z` tag included. The `ok` lines name the ref.
- `--candidate` takes exactly the given identity instead of a final tag: the same workflow at a full commit id. The
  result then says `candidate: not admitted anywhere`.

Each check prints one line, and all checks run. `ok`: proven. `REFUSED`: the tool looked and it is not proven.
`NO ANSWER`: the tool could not say (network, registry, an unknown message).

| Exit | Meaning |
|---|---|
| 0 | all proven |
| 1 | something is refused |
| 2 | misuse, or at least one check has no answer: never read this as refused or as ok |
