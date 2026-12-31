# flux-scanner

[![release](https://img.shields.io/github/release/controlplaneio-fluxcd/flux-scanner/all.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/releases)
[![test](https://github.com/controlplaneio-fluxcd/flux-scanner/actions/workflows/test.yaml/badge.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/actions/workflows/test.yaml)
[![license](https://img.shields.io/github/license/controlplaneio-fluxcd/flux-scanner.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/blob/main/LICENSE)
[![slsa](https://slsa.dev/images/gh-badge-level2.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/attestations)

Flux Scanner is a Kubernetes controller that scans the container images of
running pods for known vulnerabilities and publishes the findings of each
opted-in namespace as a Flux artifact, which lets AI agents triage the CVEs
and patch the affected workloads.

> [!WARNING]
> Flux Scanner is experimental. Its API and the format of the published
> artifact can change between releases.

## Features

- Opt in a namespace with a `VulnerabilityScan`, selecting pods by label and
  filtering findings by severity.
- Scan running pods as workloads change and rescan stored SBOMs when
  vulnerability databases update.
- Read totals from the `VulnerabilityScan` status, and per-image CSV findings
  with a description of each vulnerability from its Flux artifact.
- See when each finding first appeared in a namespace, across image and
  package updates.
- Let AI agents read the status and search the artifact through the
  [Flux MCP Server](https://fluxoperator.dev/mcp-server/).
- Suppress findings with OpenVEX documents from a Flux source or inline in a
  `VulnerabilityScan`.
- Accept a risk until a date, with a reason, in documents from a Flux source.
- Flag distribution releases past their end of life.
- Choose Grype or Trivy as the scanner engine.

## Use AI agents to triage and fix vulnerabilities

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/agent-scan-results-dark.png">
  <img alt="An AI agent greps CVEs through the Flux MCP Server, which reads the scan status from the app namespace and the CSV findings from Flux Scanner, and opens a pull request in the app repository; the fix is built and deployed to the app namespace; Flux Scanner creates an SBOM Job per app image, which mounts the image on a Kubernetes node, passes the SBOMs to the Grype or Trivy engine and publishes the result in the app namespace" src="docs/diagrams/agent-scan-results.png">
</picture>

Through the [Flux MCP Server](https://fluxoperator.dev/mcp-server/), an AI agent
reads a namespace's scan status and searches the findings for its images. It can
identify the affected images and workloads, inspect package and severity data,
and see a fixed version when the scanner reports one.

Each SBOM Job mounts its image as a Kubernetes image volume, on a node that
already runs the image when it can, so a scan usually downloads nothing.

The agent triages the findings, then follows the workflow its team has defined.
That workflow might create an issue, send a notification, or propose a fix in a
pull request. When the changed image is deployed, Flux Scanner scans it and
publishes the current findings.

The [agent skill](docs/install.md#agent-skill), published with every release,
tells an agent how to read the reports and draft VEX statements and accepted
risks.

## Suppress findings and accept risks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/vex-source-dark.png">
  <img alt="An AI agent proposes a VEX statement or an accepted risk in a pull request to a Git repository that holds both kinds of documents, and the platform team reviews and merges it; Flux source-controller pulls and verifies the repository; Flux Scanner reads the references to that source from its ScannerConfig, downloads the documents and publishes the results of the app namespaces with the findings they suppress or accept" src="docs/diagrams/vex-source.png">
</picture>

[OpenVEX](https://github.com/openvex/spec) documents kept in a Git repository
suppress findings that do not affect a workload. Accepted-risk documents, kept
next to them, set aside findings that do affect it and that the team lives with
until a date. An AI agent or a person proposes either one in a pull request, and
the platform team reviews and merges it.

Flux source-controller pulls and verifies the repository, and `ScannerConfig`
points Flux Scanner at the two directories. Flux Scanner applies the documents
to every namespace: suppressed and accepted findings leave the severity counts
and stay recorded with their reason, and an accepted finding comes back on its
own when its date passes. See the [VEX guide](docs/vex.md) and the
[accepted risks guide](docs/accepted-risks.md).

Statements for a single namespace can also be written inline in its
`VulnerabilityScan`.

## Get started

Flux Scanner requires Kubernetes 1.35 or later, Flux v2.8 or later and one
scanner engine: Grype or Trivy.
Follow the [install guide](docs/install.md) to run your first scan.

## Documentation

- [Install guide](docs/install.md): install and configure Flux Scanner.
- [VEX guide](docs/vex.md): keep OpenVEX documents in Git and apply them to every namespace.
- [Accepted risks guide](docs/accepted-risks.md): accept a vulnerability until a date, with a reason.
- [Monitoring guide](docs/monitoring.md): check status, scrape metrics and alert on findings.
- [VulnerabilityScan API](docs/api/v1/vulnerabilityscan.md): scan spec and status.
- [ScannerConfig API](docs/api/v1/scannerconfig.md): SBOM Jobs, databases, the VEX source and accepted risks.
- [Artifact format](docs/api/v1/artifact.md): CSV files and columns in the result.

## Development

Run `make test` for the controller. To try a development build on a kind
cluster, load the images and deploy one engine:

```sh
make kind-load KIND_CLUSTER=<name>
make deploy SCANNER=grype # or SCANNER=trivy
```

See the [Makefile](Makefile) and [AGENTS.md](AGENTS.md) for other targets.

License: [AGPL-3.0](LICENSE).
