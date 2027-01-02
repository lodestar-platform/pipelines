# pipelines

Reusable GitHub Actions workflows for the platform's repositories.

## What you want to do

| You want to | Go to |
|---|---|
| use the shared CI in a new repository | [Call the shared CI](use-shared-ci.md), then [the files a project writes](project-files.md) |
| find out why a gate is red | [A gate is red](runbooks.md#a-gate-is-red) |
| accept one finding | [Accept one finding](runbooks.md#accept-one-finding): it stays until somebody takes it out |
| make an exception that ends | [Relax a gate with an override](runbooks.md#relax-a-gate-with-an-override): it holds for the whole gate |
| take over a new version | [Move a project to a release](runbooks.md#move-a-project-to-a-release) |
| compare two renders | [Compare two renders](compare-renders.md) |
| see what a change deletes | [Check what a change deletes](check-deletions.md) |
| retire an app | [Check what a change deletes](check-deletions.md): `decommission` |
| release images | [Release the images](release-images.md) |
| release a chart | [Release the chart](release-chart.md) |
| run the cluster tests | [The cluster tests and the live suite](cluster-tests.md) |
| release this repository | [Release this repository](releasing.md) |
| try a version on a project before publishing | [Before publishing](releasing.md#before-publishing-the-trial-on-a-project) |

## Reference

| Page | What it holds |
|---|---|
| [repository.md](repository.md) | what the repository holds, and how to run its checks |
| [use-shared-ci.md](use-shared-ci.md) | the caller of the shared CI and its workflows |
| [project-files.md](project-files.md) | the targets and files a project writes, and the settings of the caller |
| [gates.md](gates.md) | gates, profiles, overrides, the planner, the final check and the security scans |
| [chart-gate.md](chart-gate.md) | the chart gate, a repository of charts and the settings of the gate |
| [chart-libraries.md](chart-libraries.md) | signed chart libraries |
| [compare-renders.md](compare-renders.md) | whether two renders hold the same objects |
| [check-deletions.md](check-deletions.md) | the action that guards deletions |
| [cluster-tests.md](cluster-tests.md) | the kind suites, the live suite and the ZAP baseline |
| [baseline.md](baseline.md) | the basic checks for a repository that is not a service |
| [override-report.md](override-report.md) | the weekly list of overrides |
| [labels-and-run-names.md](labels-and-run-names.md) | the labels of a pull request and the names of runs |
| [release-images.md](release-images.md) | the release of the images |
| [release-chart.md](release-chart.md) | the release of one chart or of several |
| [evidence.md](evidence.md) | the signed documents of an image, and how to verify it |
| [admission.md](admission.md) | what a cluster admits |
| [tenants.md](tenants.md) | the tenants of a cluster, from the registry of projects |
| [renovate.md](renovate.md) | the Renovate preset |
| [the scripts](../scripts/README.md) | one line for each script, and the page that explains it |
| [gate-scripts.md](gate-scripts.md) | the scripts of the gates, of the changed paths and of the pins |
| [release-scripts.md](release-scripts.md) | the scripts of images and releases, and the image manifest |
| [scanner-scripts.md](scanner-scripts.md) | the scanner scripts, their exceptions and the frozen eight |
| [setup-actions.md](setup-actions.md) | the actions that set up Python and Node |
| [workflow-rules.md](workflow-rules.md) | the rules for workflows and actions |
| [releasing.md](releasing.md) | how this repository is released |
| [runbooks.md](runbooks.md) | what to do when something is wrong |

## Moved

This page held all of the text until 2026-12-31. Other repositories and printed messages still name these headings.

| Heading | Now in |
|---|---|
| The baseline | [baseline.md](baseline.md) |
| Labels of a pull request | [labels-and-run-names.md](labels-and-run-names.md#labels-of-a-pull-request) |
| Use a chart library | [chart-libraries.md](chart-libraries.md) |
| Check what a change deletes | [check-deletions.md](check-deletions.md) |
| Release the chart | [release-chart.md](release-chart.md) |
| The scanner scripts | [scanner-scripts.md](scanner-scripts.md) |
