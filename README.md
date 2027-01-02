# flux-scanner

[![release](https://img.shields.io/github/release/controlplaneio-fluxcd/flux-scanner/all.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/releases)
[![test](https://github.com/controlplaneio-fluxcd/flux-scanner/actions/workflows/test.yaml/badge.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/actions/workflows/test.yaml)
[![license](https://img.shields.io/github/license/controlplaneio-fluxcd/flux-scanner.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/blob/main/LICENSE)
[![slsa](https://slsa.dev/images/gh-badge-level2.svg)](https://github.com/controlplaneio-fluxcd/flux-scanner/attestations)

Flux Scanner is a Kubernetes controller that scans the container images of
running pods for known vulnerabilities. It publishes a report for each
opted-in namespace as a Flux artifact, in a format optimised for AI agents to
triage the CVEs and patch the affected workloads.

> [!WARNING]
> Flux Scanner is experimental. Its API and the format of the published
> artifact can change between releases.

## Features

- Continuous vulnerability scanning of the container images running in your
  clusters, with Grype or Trivy.
- Vulnerability reports optimised for agentic triage and remediation, kept
  current as workloads and vulnerability databases change.
- Access for AI agents through the
  [Flux MCP Server](https://fluxoperator.dev/mcp-server/), efficient even with
  thousands of CVEs in a namespace.
- An agent skill for triaging findings, prioritising fixes, and proposing
  OpenVEX statements and accepted risks in Git.
- Low overhead: images are scanned on the nodes that already run them.
- Detection of end-of-life base images, and tracking of when each
  vulnerability was first seen in a namespace and when it was resolved.
- Prometheus metrics for alerting on findings.

## Use AI agents to triage and fix vulnerabilities

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/agent-scan-results-dark.png">
  <img alt="An AI agent greps CVEs through the Flux MCP Server, which reads the scan status from the app namespace and the CSV findings from Flux Scanner, and opens a pull request in the app repository; the fix is built and deployed to the app namespace; Flux Scanner creates an SBOM Job per app image, which mounts the image on a Kubernetes node, passes the SBOMs to the Grype or Trivy engine and publishes the result in the app namespace" src="docs/diagrams/agent-scan-results.png">
</picture>

Through the [Flux MCP Server](https://fluxoperator.dev/mcp-server/), an AI
agent reads the scan status of a namespace and searches its report. Even with
thousands of CVEs, it reads only the findings that answer a question.

With the [agent skill](docs/install.md#agent-skill), published with every
release, the agent answers questions such as:

- What is vulnerable in the `apps` namespace?
- Which workloads are affected by a given CVE?
- What should we fix first, and which versions have the fix?
- What is new since last week?
- Which images are end of life, and which were not scanned?

The agent then proposes the fix in the app repository: a pull request that
updates the base image or the dependency.

When the new image is deployed, Flux Scanner scans it with an SBOM Job that
mounts the image as a Kubernetes image volume, on a node that already runs it.
The new report shows whether the finding is gone.

## Suppress findings and accept risks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/vex-source-dark.png">
  <img alt="An AI agent proposes a VEX statement or an accepted risk in a pull request to a Git repository that holds both kinds of documents, and the platform team reviews and merges it; Flux source-controller pulls and verifies the repository; Flux Scanner reads the references to that source from its ScannerConfig, downloads the documents and publishes the results of the app namespaces with the findings they suppress or accept" src="docs/diagrams/vex-source.png">
</picture>

A finding that is not fixed is handled with one of two documents, kept in a
Git repository:

- **[OpenVEX documents](docs/vex.md)** suppress findings that do not affect a
  workload. They have no end date.
- **[Accepted risks](docs/accepted-risks.md)** defer findings that affect a
  workload, with a reason and an expiry date. When the date passes, the
  finding is reported again.

An AI agent with the agent skill, or a person, proposes either one in a pull
request, and the platform team reviews and merges it.

Flux source-controller pulls and verifies the repository, and `ScannerConfig`
points Flux Scanner at the two directories. Flux Scanner applies the documents
to every namespace: suppressed and accepted findings leave the severity counts
and stay recorded with their reason.

Statements for a single namespace can also be written inline in its
`VulnerabilityScan`.

## Get started

Flux Scanner requires Kubernetes 1.35 or later, Flux v2.10 or later and one
scanner engine: Grype or Trivy.
Follow the [install guide](docs/install.md) to run your first scan.

## Documentation

- [Install guide](docs/install.md): install and configure Flux Scanner.
- [VEX guide](docs/vex.md): keep OpenVEX documents in Git and apply them to every namespace.
- [Accepted risks guide](docs/accepted-risks.md): defer a finding until an expiry date, with a reason.
- [Monitoring guide](docs/monitoring.md): check status, scrape metrics and alert on findings.
- [VulnerabilityScan API](docs/api/v1/vulnerabilityscan.md): scan spec and status.
- [ScannerConfig API](docs/api/v1/scannerconfig.md): SBOM Jobs, databases, the VEX source and accepted risks.
- [Artifact format](docs/api/v1/artifact.md): CSV files and columns in the result.

## Development

Run `make test` for the controller. To try a development build on a kind
cluster that runs Flux, load the images and deploy one engine. `make deploy` acts on
the current kubeconfig context:

```sh
make kind-load KIND_CLUSTER=<name>
make deploy SCANNER=grype # or SCANNER=trivy
```

See the [Makefile](Makefile) and [AGENTS.md](AGENTS.md) for other targets.

License: [AGPL-3.0](LICENSE).
