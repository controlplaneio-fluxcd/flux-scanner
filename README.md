# flux-scanner

Flux Scanner is a Kubernetes controller that scans the container images of
running pods for known vulnerabilities and publishes the findings of each
opted-in namespace as a Flux artifact, which lets AI agents triage the CVEs
and patch the affected workloads.

> [!WARNING]
> Flux Scanner is experimental. Its API and the format of the published
> artifact can change between releases.

- Opt in a namespace with a `VulnerabilityScan` and select pods by label.
- Read scan totals from the object and per-image findings from CSV files.
- Filter findings by severity and suppress them with VEX statements.
- Identify distribution releases past their end of life.
- Choose Grype or Trivy as the scanner engine.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/agent-scan-results-dark.png">
  <img alt="An AI agent greps CVEs through the Flux MCP Server, which reads the scan status from the app namespace and the CSV findings from Flux Scanner; Flux Scanner creates an SBOM Job per image, passes the SBOMs to the Grype or Trivy engine and publishes the result in the app namespace" src="docs/diagrams/agent-scan-results.png">
</picture>

## Get started

Flux Scanner requires Flux v2.8 or later and one scanner engine: Grype or Trivy.
Follow the [install guide](docs/install.md) to run your first scan.

## Documentation

- [Install guide](docs/install.md): install and configure Flux Scanner.
- [VulnerabilityScan API](docs/api/v1/vulnerabilityscan.md): scan spec and status.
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
