# Install Flux Scanner

This guide installs Flux Scanner with Flux, runs a first scan and reads its
result.

Flux Scanner runs as one Deployment in `flux-system` with two containers:
`manager`, the controller, and `scanner`, which holds the vulnerability
databases and matches packages against them. To list the packages of an image,
the controller starts a short-lived Job that reads the image from a read-only
Kubernetes image volume and builds its software bill of materials (SBOM).
The kubelet provides the image from the node's cache or pulls it if needed.

## Prerequisites

- **Kubernetes 1.35 or later** (OpenShift 4.22 or later). Nodes that run SBOM
  Jobs need Linux, kubelet 1.35 or later, and either containerd 2.1 or later
  or CRI-O 1.31 or later. Jobs avoid the nodes that do not meet this. When no
  node does, the ScannerConfig reports `ClusterNotSupported`.
- **Flux v2.8 or later**, with the `flux-system` namespace. Flux v2.7
  introduced `ExternalArtifact`; cosign v3 verification requires v2.8.
- **A StorageClass** for a `30Gi` `ReadWriteOnce` volume that holds the
  databases, SBOMs, findings and archives. The claim uses the default class
  unless you [set one](#storage-and-scanner-settings).
- **Room on the nodes for SBOM Jobs.** By default, up to four Jobs run at once,
  each with a `1Gi` limit on its temp directory and a `2Gi` memory limit. See the
  [ScannerConfig SBOM settings](api/v1/scannerconfig.md#sbom) to adjust them.
- **Network access** from the scanner pod to its database servers or their
  mirrors, and from SBOM Jobs to the `flux-scanner` Service on port 9292.
- **A CNI that enforces NetworkPolicy.** The scanner's policy allows archive
  reads only from pods in `flux-system`.

## Choose an engine

Choose Grype or Trivy. For database sources and mirror settings, see
[ScannerConfig](api/v1/scannerconfig.md#database).

Each release publishes an OCI artifact with two complete installs,
`grype/install.yaml` and `trivy/install.yaml`, with the controller and engine
images pinned to the version of the release.

## Install

Add these objects to the manifests Flux reconciles. The Kustomization's `path`
selects the engine. The `OCIRepository` follows the latest stable release; to
stay on one version, replace `semver` with `tag` and a version from the
[releases](https://github.com/controlplaneio-fluxcd/flux-scanner/releases).
A release candidate is installed only by its `tag`: `semver` skips
prereleases.

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  interval: 1h
  url: oci://ghcr.io/controlplaneio-fluxcd/flux-scanner-manifests
  ref:
    semver: "*"
  verify:
    provider: cosign
    matchOIDCIdentity:
      - issuer: '^https://token\.actions\.githubusercontent\.com$'
        subject: '^https://github\.com/controlplaneio-fluxcd/flux-scanner/\.github/workflows/release\.yaml@refs/.*$'
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  interval: 10m
  sourceRef:
    kind: OCIRepository
    name: flux-scanner
  path: ./grype # Use ./trivy for Trivy.
  prune: true
  wait: true
```

Run `kubectl -n flux-system get deploy flux-scanner` and look for `1/1` ready.

The Deployment can be ready during the first database download. For the first
150 seconds after controller startup, a new VulnerabilityScan waiting for the
databases shows `Ready=Unknown`. If it is still waiting at that point, it shows
`Ready=False` with reason `ScannerNotReady`. Scanning starts automatically
when the databases are ready.

### Install without Flux reconciling it

Flux must still be installed, for the `ExternalArtifact` kind. Set `VERSION` to
a [release](https://github.com/controlplaneio-fluxcd/flux-scanner/releases),
pull its artifact and apply one file (use `trivy/install.yaml` for Trivy):

```sh
VERSION=<version>
mkdir -p flux-scanner
flux pull artifact oci://ghcr.io/controlplaneio-fluxcd/flux-scanner-manifests:$VERSION --output ./flux-scanner
kubectl apply -f ./flux-scanner/grype/install.yaml
```

The first apply ends with `no matches for kind "ScannerConfig"`, because the CRD
it has just created is not ready yet. Run the same `kubectl apply` again.

## Run a first scan

A namespace opts in with a VulnerabilityScan named `flux-scanner`, the only
accepted name. Save this as `scan.yaml`. It scans the pods of the `apps`
namespace and reports all severities; change `namespace` to one of yours.

```yaml
apiVersion: fluxcd.controlplane.io/v1
kind: VulnerabilityScan
metadata:
  name: flux-scanner
  namespace: apps
```

```sh
kubectl apply -f scan.yaml
kubectl get vulnerabilityscans -A
```

The first scan can take minutes while Jobs build the SBOMs.
When the result is ready, the message shows the counts, for example:
`Scanned 8 of 8 images: 2 critical, 131 high`. Findings do not make `Ready` false.

To select pods by label, choose severities or suppress findings with VEX
statements, see the
[full sample](../config/samples/fluxcd_v1_vulnerabilityscan.yaml) and the
[VulnerabilityScan API](api/v1/vulnerabilityscan.md), which also covers the
scan interval and suspension.

To scrape the metrics of the scans and set up alerts, see the
[monitoring guide](monitoring.md).

## Read the result

The result is the `flux-scanner-result` ExternalArtifact in the scanned
namespace. Its `.status.artifact.url` is the download address inside the
cluster.

### With an AI agent

An agent connected to the
[Flux MCP Server](https://fluxoperator.dev/mcp-server/) running in the cluster
reads the result without a download. Point the agent at the VulnerabilityScan:

```text
Read the VulnerabilityScan in the apps namespace and its result.
Which workloads run images with critical vulnerabilities,
and which versions fix them?
```

The agent looks up the artifact of the VulnerabilityScan and searches its
content for the answers.

The [agent skill](#agent-skill) tells the agent where the files are and what
their columns mean.

### With kubectl

To read the archive from your machine, keep this port-forward running in one
terminal:

```sh
kubectl -n flux-system port-forward service/flux-scanner 8080:80
```

In another terminal, look up the archive path in the scanned namespace and
download it:

```sh
archive_path=$(kubectl -n apps get externalartifact flux-scanner-result -o jsonpath='{.status.artifact.path}')
mkdir -p scan-result
curl -fsS "http://127.0.0.1:8080/$archive_path" -o scan-result.tar.gz && tar -xzf scan-result.tar.gz -C scan-result
```

Start with `scan-result/index.csv` to see the images, workloads and counts. Look
up a finding's ID or alias in `scan-result/vulnerabilities.csv` for its description.
The [artifact reference](api/v1/artifact.md) describes the files and columns.

## Agent skill

The `flux-scanner` skill tells an AI agent how to read the reports through the
Flux MCP Server, what their values mean, and how to draft the OpenVEX
statements and accepted risks that change what a report counts. Every release
publishes it as a signed artifact, with the version of the scanner.

Install it in the repository a coding agent works in with the
[Flux Operator CLI](https://fluxoperator.dev/docs/guides/skills-package-manager/),
which verifies the signature:

```sh
flux-operator skills install \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-skills \
  --agent claude-code
```

Without `--tag` the CLI installs the latest stable release. The skill names the
files and columns of its own release, so where the scanner is pinned to a
version, pass the same version with `--tag`.

An agent that loads its skills from a Flux source reads the same artifact
through an `OCIRepository`. Give it the same `ref` as the scanner's
`OCIRepository`:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: flux-scanner-skills
  namespace: flux-system
spec:
  interval: 1h
  url: oci://ghcr.io/controlplaneio-fluxcd/flux-scanner-skills
  ref:
    semver: "*"
  verify:
    provider: cosign
    matchOIDCIdentity:
      - issuer: '^https://token\.actions\.githubusercontent\.com$'
        subject: '^https://github\.com/controlplaneio-fluxcd/flux-scanner/\.github/workflows/release\.yaml@refs/.*$'
```

## Configure

### Storage and scanner settings

Use `spec.patches` on the Flux Kustomization to set fields on
[`ScannerConfig/flux-scanner`](api/v1/scannerconfig.md). Changes apply without a
restart. Without Flux, edit the object in `install.yaml` and apply the file again.

This example runs up to two scans at once and selects the `fast-ssd` StorageClass.
Set the class before installation; Kubernetes cannot change it on an existing claim.

```yaml
spec:
  patches:
    - target: {kind: PersistentVolumeClaim, name: flux-scanner}
      patch: |
        - op: add
          path: /spec/storageClassName
          value: fast-ssd
    - target: {kind: ScannerConfig, name: flux-scanner}
      patch: |
        apiVersion: fluxcd.controlplane.io/v1
        kind: ScannerConfig
        metadata:
          name: flux-scanner
        spec:
          scan:
            concurrency: 2
```

### Dedicated or tainted nodes

An SBOM Job runs on a Linux node of the image's architecture and prefers a
node that already runs the image. The scanner image is therefore pulled on
workload nodes as well.

Jobs have no tolerations by default and run on untainted nodes. If every node
of an architecture is tainted, its images fail with `Unschedulable`.
To allow Jobs on a pool tainted `dedicated=scanner:NoSchedule`, set
`spec.sbom.job.tolerations` on the ScannerConfig:

```yaml
spec:
  sbom:
    job:
      tolerations:
        - key: dedicated
          value: scanner
          effect: NoSchedule
```

To place the controller itself on a pool with that taint and the label
`pool=scanner`, patch the `flux-scanner` Deployment in the Flux Kustomization.
Its placement settings apply only to the controller:

```yaml
spec:
  patches:
    - target: {kind: Deployment, name: flux-scanner}
      patch: |
        - op: add
          path: /spec/template/spec/tolerations
          value:
            - key: dedicated
              operator: Equal
              value: scanner
              effect: NoSchedule
        - op: add
          path: /spec/template/spec/nodeSelector
          value:
            pool: scanner
```

### Reading images as root

Set `spec.sbom.job.runAsRoot: true` on the ScannerConfig to read package
databases and directories closed to the default Job. Turning it on reads
every image again, once, unless a root Job already made its SBOM. Each
image keeps its findings until the root Job uploads its new SBOM. Turning
the setting off reads nothing again.

The Job runs as root with one capability, `DAC_OVERRIDE`. The image volume
stays read-only.

The controller's namespace must allow `baseline` pod security for these pods.
`restricted` refuses UID 0 and `DAC_OVERRIDE`: the Job gets no pod and the
image fails with `Unschedulable`. The Job's events give the reason.
On OpenShift, the `flux-scanner-sbom` service account needs a security context
constraint that allows UID 0 and the `DAC_OVERRIDE` capability.

### Private registries

The kubelet uses the node's registry mirrors, certificates and credentials
when it provides the image volume. What a scan needs depends on how the
workload image is pulled:

- A public image, without credentials: nothing.
- With the node's credentials, from the runtime's registry settings or a cloud
  kubelet credential provider: nothing.
- With a pull secret in the workload's namespace: a pull secret with valid
  credentials for that registry on the `flux-scanner-sbom` service account.

For an image pulled with a workload secret, Kubernetes checks credentials even
when the image is cached. Without valid credentials the kubelet cannot mount
it. Create the pull secret in `flux-system` and add it to the service account:

```yaml
spec:
  patches:
    - target: {kind: ServiceAccount, name: flux-scanner-sbom}
      patch: |
        apiVersion: v1
        kind: ServiceAccount
        metadata:
          name: flux-scanner-sbom
        imagePullSecrets: [{name: registry-auth}]
```

Use `kubectl patch` only for an install that Flux does not reconcile: Flux
reverts it otherwise. Include any existing names you want to keep; this command
replaces the list:

```sh
kubectl -n flux-system patch serviceaccount flux-scanner-sbom --type=merge -p '{"imagePullSecrets":[{"name":"registry-auth"}]}'
```

### TLS on the upload port

By default, SBOM Jobs upload over plain HTTP on port 9292, and only NetworkPolicy
keeps other pods away. With the `upload-tls` component, Jobs upload over HTTPS and
the controller accepts an SBOM only from the Job of that image.

The component needs [cert-manager](https://cert-manager.io). It adds a self-signed
CA and a certificate for the upload port to `flux-system`, and mounts the
certificate's Secret in the controller.

With Flux, add the component to the Kustomization from the
[install section](#install):

```yaml
spec:
  components:
    - ../components/upload-tls
```

Without Flux reconciling the install, pull the artifact as
[above](#install-without-flux-reconciling-it). Save this as
`./flux-scanner/kustomization.yaml` and run `kubectl apply -k ./flux-scanner`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - grype/install.yaml # Use trivy/install.yaml for Trivy.
components:
  - components/upload-tls
```

To use your own Issuer, patch `spec.issuerRef` on the `flux-scanner-upload`
Certificate. Its Secret must include `ca.crt`, and the certificate must cover
`flux-scanner.flux-system.svc`.

Turning TLS on or off restarts the controller. When TLS is turned on, the pod
starts once cert-manager has written the `flux-scanner-upload-tls` Secret. SBOM
Jobs running during the change fail, and new Jobs read their images again. The
controller serves a renewed certificate without a restart.

To turn TLS off, remove the component. Flux prunes its Certificates and Issuers.
Without Flux, delete them after applying the install without the component:

```shell
kubectl -n flux-system delete certificate flux-scanner-upload flux-scanner-ca
kubectl -n flux-system delete issuer flux-scanner-ca flux-scanner-selfsigned
```

cert-manager keeps the Secrets `flux-scanner-upload-tls` and `flux-scanner-ca`.
Delete them too.

### VEX documents

To suppress findings in every namespace with OpenVEX documents, point the
ScannerConfig at the Flux source that holds them. The source must be in
`flux-system`. This patch reads the documents under `security/vex` of the
cluster's repository:

```yaml
spec:
  patches:
    - target: {kind: ScannerConfig, name: flux-scanner}
      patch: |
        apiVersion: fluxcd.controlplane.io/v1
        kind: ScannerConfig
        metadata:
          name: flux-scanner
        spec:
          vex:
            sourceRef:
              kind: GitRepository
              name: flux-system
              path: security/vex
```

The [VEX guide](vex.md) covers the workflow from the pull request to the
suppressed finding. For the other source kinds and the documents that are
accepted, see the [VEX settings](api/v1/scannerconfig.md#vex).

For findings the team will live with until a date, configure an
[accepted-risk source](accepted-risks.md#connect-the-source).

## Verify the release

The three images support `linux/amd64` and `linux/arm64` and include SBOM and
provenance attestations. The `OCIRepository` above verifies the signature of
the install artifact. To verify the images and the two artifacts yourself, use
cosign v3, with `VERSION` set to the release:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/controlplaneio-fluxcd/flux-scanner/\.github/workflows/release\.yaml@refs/.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/controlplaneio-fluxcd/flux-scanner:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-grype:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-trivy:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-manifests:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-skills:$VERSION
```

Each of the five also has a GitHub attestation of its build provenance, which
the GitHub CLI verifies:

```sh
gh attestation verify \
  oci://ghcr.io/controlplaneio-fluxcd/flux-scanner:$VERSION \
  --repo controlplaneio-fluxcd/flux-scanner
```

## Uninstall

First delete the VulnerabilityScans from every namespace, removing them from
Git if Flux manages them. Wait until `kubectl get vulnerabilityscans -A` shows
none: each finalizer removes its ExternalArtifact, archive files and findings
history while the controller is still running.

Then remove the `flux-scanner` Kustomization and OCIRepository from the manifests
Flux reconciles. With `prune: true`, Flux deletes the installed resources,
including the PersistentVolumeClaim unless you excluded it from pruning.

For an install without Flux, run `kubectl delete -f ./flux-scanner/grype/install.yaml`
(use `trivy` for Trivy), or `kubectl delete -k ./flux-scanner` if you installed
with `kubectl apply -k`. This also deletes the claim. The `flux-system` namespace
remains.

## Known limits

- Mirrors of the Trivy databases cannot ask for a username and password. A
  [client certificate](api/v1/scannerconfig.md#certificate-secret) is supported.
- Windows images and images of architectures other than `amd64` and `arm64`
  are not scanned. They are reported as `PlatformNotSupported`.
- An SBOM Job runs as a non-root user with group 0, so it reads the files
  open to that group. The directories it cannot open are missing from the
  SBOM, and the controller logs them with `--log-level=debug`. To read them, set
  [`spec.sbom.job.runAsRoot`](#reading-images-as-root).
- Grype matches a RapidFort image marked only by its `maintainer` label
  against the plain distribution.
- Without [upload TLS](#tls-on-the-upload-port), SBOM uploads are unauthenticated.
  Flux's default policies let other pods in `flux-system` reach the upload port; the
  [endpoint](api/v1/vulnerabilityscan.md#images-whose-scan-failed)
  accepts uploads only for the digest and platform of an active Job.
- There is no Helm chart.
