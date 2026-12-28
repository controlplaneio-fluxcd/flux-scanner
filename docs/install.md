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
  unless you [set one](#storage-class-and-flags).
- **Room on the nodes for the SBOM Jobs.** By default, up to four Jobs run at
  once (`--sbom-jobs`), each with a `12Gi` `emptyDir` on its node for the image
  pull (`--sbom-temp-limit`) and a `2Gi` memory limit (`--sbom-memory-limit`).
- **Network access** from the scanner pod to its database servers or their
  mirrors, and from SBOM Jobs to the registries named in the scanned pods.
- **A CNI that enforces NetworkPolicy.** The scanner's policy allows archive
  reads only from pods in `flux-system`.

## Choose an engine

Choose one engine; there is no default.

| Engine | Default database sources | Mirror flags |
| --- | --- | --- |
| Grype | Anchore's vulnerability database, listed at `https://grype.anchore.io/databases/v6/latest.json` | `--database-url` |
| Trivy | Vulnerability database `trivy-db:2` and Java archive index `trivy-java-db:1`, each from `mirror.gcr.io/aquasec` first, then `ghcr.io/aquasecurity` | `--database-repository`, `--java-database-repository` |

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

### Storage class and flags

Set the storage class and container flags with `spec.patches` on the Flux
Kustomization, or edit the engine's `install.yaml` before applying it without
Flux. SBOM Job flags go on `manager`; database mirror and scan concurrency
flags go on `scanner`.

This example selects the `fast-ssd` StorageClass and runs up to two scans at
once. Set the storage class before the first install: Kubernetes does not
allow changing it on an existing claim.

```yaml
spec:
  patches:
    - target: {kind: PersistentVolumeClaim, name: flux-scanner}
      patch: |
        - op: add
          path: /spec/storageClassName
          value: fast-ssd
    - target: {kind: Deployment, name: flux-scanner}
      patch: |
        - op: add
          path: /spec/template/spec/containers/1/args/-
          value: --scan-concurrency=2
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

SBOM Jobs mount the pull secrets named by the `flux-scanner-sbom` service
account in `flux-system`; the controller never reads a Secret. Create the
Secret in `flux-system` and add this patch to the Kustomization:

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

With `--provider` set to `aws`, `azure` or `gcp` on `manager` (default:
`generic`), SBOM Jobs try their workload identity first for that provider's
registries. The identity is the one bound to the `flux-scanner-sbom` service
account, which needs the annotation of your cloud for it; add it with a
patch like the one above.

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

- Mirrors for both Trivy databases must allow anonymous pulls.
- An image fails with `ImageTooLarge` if four times the registry size of its
  config and layers exceeds the Job's temp limit. Raise `--sbom-temp-limit` on
  `manager`.
- SBOM uploads are unauthenticated. Flux's default policies let other pods in
  `flux-system` reach the upload port; the
  [endpoint](api/v1/vulnerabilityscan.md#images-whose-scan-failed)
  accepts uploads only for the digest and platform of an active Job.
- `spec.vex` accepts inline statements only, with no external document reference.
- There is no Helm chart.
