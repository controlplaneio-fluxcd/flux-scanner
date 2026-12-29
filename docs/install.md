# Install Flux Scanner

This guide installs Flux Scanner with Flux, runs a first scan and reads its
result.

Flux Scanner runs as one Deployment in `flux-system` with two containers:
`manager`, the controller, and `scanner`, which holds the vulnerability
databases and matches packages against them. To list the packages of an image,
the controller starts a short-lived Job that pulls the image and builds its
software bill of materials (SBOM).

## Prerequisites

- **Flux v2.8 or later**, with the `flux-system` namespace. Flux v2.7
  introduced `ExternalArtifact`; cosign v3 verification requires v2.8.
- **A StorageClass** for a `30Gi` `ReadWriteOnce` volume that holds the
  databases, SBOMs, findings and archives. The claim uses the default class
  unless you [set one](#storage-and-scanner-settings).
- **Room on the nodes for SBOM Jobs.** By default, up to four Jobs run at once,
  each with `12Gi` of temporary storage and a `2Gi` memory limit. See the
  [ScannerConfig SBOM settings](api/v1/scannerconfig.md#sbom) to adjust them.
- **Network access** from the scanner pod to its database servers or their
  mirrors, and from SBOM Jobs to the registries named in the scanned pods.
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

The Deployment can be ready during the first database download. Until the
databases are ready, a VulnerabilityScan shows `Ready=False` with reason
`ScannerNotReady`. It starts scanning automatically afterwards.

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

The first scan can take minutes while Jobs pull images and build their SBOMs.
When the result is ready, the message shows the counts, for example:
`Scanned 8 of 8 images: 2 critical, 131 high`. Findings do not make `Ready` false.

To select pods by label, choose severities or suppress findings with VEX
statements, see the
[full sample](../config/samples/fluxcd_v1_vulnerabilityscan.yaml) and the
[VulnerabilityScan API](api/v1/vulnerabilityscan.md), which also covers the
scan interval and suspension.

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

Start with `scan-result/index.csv` to see the images, workloads and counts. The
[artifact reference](api/v1/artifact.md) describes the files and columns.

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

SBOM Jobs use the tolerations, node selector and node affinity of the controller
pod. Set these on the pod template of the `flux-scanner` Deployment. The Jobs
always select Linux nodes. When the controller restarts, Jobs still waiting
for a node are started again with the new settings.

For a pool labeled `pool=scanner` and tainted `dedicated=scanner:NoSchedule`,
add this patch to the Flux Kustomization:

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

The Jobs then run on the same pool as the controller. Its nodes need the room
for the Jobs described in [Prerequisites](#prerequisites).

### Private registries

Create the pull secret in `flux-system` and add it to the `flux-scanner-sbom`
service account. Each SBOM Job mounts it:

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

For cloud registries, set `spec.registry.provider` on the ScannerConfig to
`aws`, `azure` or `gcp`. Add your cloud's workload identity annotation to
`flux-scanner-sbom`. Jobs try that identity first for the provider's registries.

For registries with a private CA, a client certificate or behind a proxy, see the
[registry settings](api/v1/scannerconfig.md#registry).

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

## Verify the release

The three images support `linux/amd64` and `linux/arm64` and include SBOM and
provenance attestations. The `OCIRepository` above verifies the signature of
the install artifact. To verify the images and the artifact yourself, use
cosign v3, with `VERSION` set to the release:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/controlplaneio-fluxcd/flux-scanner/\.github/workflows/release\.yaml@refs/.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/controlplaneio-fluxcd/flux-scanner:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-grype:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-trivy:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-manifests:$VERSION
```

## Uninstall

First delete the VulnerabilityScans from every namespace, removing them from
Git if Flux manages them. Wait until `kubectl get vulnerabilityscans -A` shows
none: each finalizer removes its ExternalArtifact and archive files while the
controller is still running.

Then remove the `flux-scanner` Kustomization and OCIRepository from the manifests
Flux reconciles. With `prune: true`, Flux deletes the installed resources,
including the PersistentVolumeClaim unless you excluded it from pruning.

For an install without Flux, run
`kubectl delete -f ./flux-scanner/grype/install.yaml` (use `trivy` for Trivy);
this also deletes the claim. The `flux-system` namespace remains.

## Known limits

- Mirrors of the Trivy databases cannot ask for a username and password. A
  [client certificate](api/v1/scannerconfig.md#certificate-secret) is supported.
- An image fails with `ImageTooLarge` if four times the registry size of its
  config and layers exceeds the Job's temp limit. Raise `spec.sbom.job.tempLimit`
  on the ScannerConfig.
- SBOM uploads are unauthenticated. Flux's default policies let other pods in
  `flux-system` reach the upload port; the
  [endpoint](api/v1/vulnerabilityscan.md#images-whose-scan-failed)
  accepts uploads only for the digest and platform of an active Job.
- There is no Helm chart.
