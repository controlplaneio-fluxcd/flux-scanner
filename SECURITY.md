# Security Policy

This document defines security reporting, handling and disclosure for the
Flux Scanner project, and the threat model it is built for.

## Supported Versions

Only the latest stable
[release](https://github.com/controlplaneio-fluxcd/flux-scanner/releases) is
supported. A vulnerability is fixed in a new release, and older releases are
not patched.

## Report a Vulnerability

You can privately disclose a vulnerability through GitHub's
[private vulnerability reporting](https://github.com/controlplaneio-fluxcd/flux-scanner/security/advisories/new)
mechanism. Please do not open a public issue for it.

You will be able to choose if you want public acknowledgement of your effort
and how you would like to be credited.

Read the [threat model](#threat-model) first. What it lists as accepted by
design is not handled as a vulnerability.

## Disclosures

Vulnerability disclosures are made public on GitHub's
[security advisories](https://github.com/controlplaneio-fluxcd/flux-scanner/security/advisories)
page.

Disclosures will contain an overview, details about the vulnerability, a fix
that will typically be an update, and optionally a workaround if one is
available.

Disclosures will be made public in a timely manner after a release is
published that fixes the vulnerability.

## Threat Model

Flux Scanner runs as one pod in the Flux namespace, with two containers: the
controller and the scanner. For each image, the controller starts a
short-lived SBOM Job in the same namespace, which reads the image and uploads
the list of its packages.

### Not trusted

The images it scans. An SBOM Job reads its image from a read-only volume as a
non-root user, with every capability dropped, a read-only root filesystem and
no token for the Kubernetes API.

With `spec.sbom.job.runAsRoot` in the ScannerConfig, the Job reads the image
as root with one capability, `DAC_OVERRIDE`. This is an opt-in for images that
close their files to other users.

### Trusted

- Who can create pods or read Secrets in the namespace of the controller.
- Who can edit the VulnerabilityScan of a namespace. They can hide the findings
  of that namespace with VEX statements.
- Who can edit the ScannerConfig, the Flux sources in the namespace of the
  controller, or what those sources fetch. They can hide the findings of every
  namespace with VEX statements or accepted risks.
- The publishers of the vulnerability databases.

### Network

NetworkPolicy is what keeps other pods away from the ports of Flux Scanner. A
cluster that does not enforce it is not supported as a secure setup.

| Port | Serves | Access |
|---|---|---|
| Upload, 9292 | SBOMs from the Jobs | No authentication and no TLS by default. It takes an SBOM only for an image that an active Job is working on. With the [`upload-tls` component](docs/install.md#tls-on-the-upload-port), it has TLS and takes an SBOM only with the token of a pod of that Job. |
| Artifacts, 9091 | The scan results | No authentication and no TLS, as in Flux source-controller. |
| Metrics, 8080 | Prometheus metrics, including scan state and finding counts | Open, as in Flux. Anyone who can reach this port can read how many critical findings a namespace has, but not which images or vulnerabilities they concern. |
| Scanner API, 9090 | The controller, inside the pod | No authentication. It listens on loopback only and refuses to start on any other address. |

All of the above is accepted by design.
