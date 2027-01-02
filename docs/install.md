# Install Flux Scanner

This guide installs Flux Scanner with its Helm chart and Flux, runs a first scan
and reads its result.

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
- **Flux v2.10 or later**, with source-controller, helm-controller and the `flux-system`
  namespace.
- **A StorageClass** for a `30Gi` `ReadWriteOnce` volume that holds the
  databases, SBOMs, findings and archives. The claim uses the default class
  unless you [set one](#storage-and-scanner-settings).
- **Room on the nodes for SBOM Jobs.** By default, up to four Jobs run at once,
  each with a `1Gi` limit on its temp directory and a `2Gi` memory limit. See the
  [ScannerConfig SBOM settings](api/v1/scannerconfig.md#sbom) to adjust them.
- **Network access** from the scanner pod to its database servers or their
  mirrors, and from SBOM Jobs to the `flux-scanner` Service on port 9292.
- **A CNI that enforces NetworkPolicy.** The scanner's policy allows archive
  reads only from pods in `flux-system`, and in the namespaces you
  [allow](#access-from-other-namespaces).

## Choose an engine

Both engines scan the same images and publish the same files, but give different
IDs, severities and counts for the same image:

- **Grype** adds the EPSS probability, the known-exploited flag and a risk score,
  and orders the findings of an image by risk.
- **Trivy** adds a title to each vulnerability and orders the findings by severity.

For database sources and mirror settings, see
[ScannerConfig](api/v1/scannerconfig.md#database).

## Install

Add this HelmRelease to the manifests Flux reconciles and set `engine`, which has
no default:

```yaml
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  interval: 1h
  releaseName: flux-scanner
  chart:
    kind: OCIRepository
    spec:
      url: oci://ghcr.io/controlplaneio-fluxcd/charts/flux-scanner
      ref:
        semver: "*"
      verify:
        provider: cosign
        matchOIDCIdentity:
          - issuer: '^https://token\.actions\.githubusercontent\.com$'
            subject: '^https://github\.com/controlplaneio-fluxcd/flux-scanner/\.github/workflows/release\.yaml@refs/.*$'
  install:
    crds: CreateReplace
    strategy:
      name: RetryOnFailure
  upgrade:
    crds: CreateReplace
    strategy:
      name: RetryOnFailure
  values:
    engine: grype # Use trivy for Trivy.
```

Flux verifies the signature of the chart and follows the latest stable release.
The chart has the version of the
[release](https://github.com/controlplaneio-fluxcd/flux-scanner/releases) without
the `v`. To stay on one version, or to install a release candidate, replace
`semver` with `tag` and that version.

The release must be named `flux-scanner`. Keep `crds: CreateReplace` and
`RetryOnFailure` in both places: Flux then updates the CRDs with the chart, and
retries a failed install or upgrade without uninstalling it or rolling it back.

The HelmRelease is `Ready` when the scanner runs. It does not wait for the first
database download. A VulnerabilityScan created before the databases are ready shows
`Ready=Unknown`, and after 150 seconds `Ready=False` with reason `ScannerNotReady`.
Scanning starts when the databases are ready.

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

The Kubernetes `edit` and `admin` roles can manage VulnerabilityScans, and `view`
can read them.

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
content for the answers. If the MCP server runs outside `flux-system`,
[allow its namespace](#access-from-other-namespaces).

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
version, pass the same version with `--tag`: the version of the chart with a `v`
in front. Where the HelmRelease follows new releases, run
`flux-operator skills update` after an upgrade.

An agent that loads its skills from a Flux source reads the same artifact
through an `OCIRepository`. Keep it on the same version as the scanner:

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

The examples in this section go in the `flux-scanner` HelmRelease. The
[chart README](../charts/flux-scanner/README.md) lists all the values.

### Storage and scanner settings

The `config` value is the spec of
[`ScannerConfig/flux-scanner`](api/v1/scannerconfig.md). Changes to it apply
without a restart. The `Ready` condition of the ScannerConfig says whether they were
applied.

This example runs up to two scans at once and selects the `fast-ssd` StorageClass.
Set the class before installation; Kubernetes cannot change it on an existing claim.

```yaml
spec:
  values:
    storage:
      className: fast-ssd
    config:
      scan:
        concurrency: 2
```

### Dedicated or tainted nodes

An SBOM Job runs on a Linux node of the image's architecture and prefers a
node that already runs the image. The scanner image is therefore pulled on
workload nodes as well.

Jobs have no tolerations by default and run on untainted nodes. If every node
of an architecture is tainted, its images fail with `Unschedulable`.
To allow Jobs on a pool tainted `dedicated=scanner:NoSchedule`, set their
tolerations:

```yaml
spec:
  values:
    config:
      sbom:
        job:
          tolerations:
            - key: dedicated
              value: scanner
              effect: NoSchedule
```

To place the controller itself on a pool with that taint and the label
`pool=scanner`, set the values of its pod. They do not apply to the Jobs:

```yaml
spec:
  values:
    tolerations:
      - key: dedicated
        value: scanner
        effect: NoSchedule
    nodeSelector:
      pool: scanner
```

### Reading images as root

Some images keep packages in directories that only their own user can open. The
official `flink` image does so with the jars under `/opt/flink`: the default Job
cannot read most of these jars, and their vulnerabilities are missing from the
report. To find such images, set the `logLevel` value to `debug`: the controller then
logs the directories that a Job could not open.

Set [`config.sbom.job.runAsRoot`](api/v1/scannerconfig.md#sbom) to `true` to read
such directories. When the setting is turned on, every image is read again once, and
keeps its findings until its new SBOM is uploaded. Turning the setting off does not
read the images again.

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
it. Create the pull secret in `flux-system` and set:

```yaml
spec:
  values:
    sbom:
      imagePullSecrets:
        - name: registry-auth
```

### Access from other namespaces

Only pods in `flux-system` can read the scan results. To let the Flux MCP Server or
another reader in, allow its namespace:

```yaml
spec:
  values:
    networkPolicy:
      ingress:
        namespaces:
          - flux-mcp
```

### TLS on the upload port

By default, SBOM Jobs upload over plain HTTP on port 9292, and only NetworkPolicy
keeps other pods away. With upload TLS, Jobs upload over HTTPS and the controller
accepts an SBOM only from the Job of that image:

```yaml
spec:
  values:
    uploadTLS:
      enabled: true
```

It needs [cert-manager](https://cert-manager.io). The chart adds a self-signed CA
and a certificate for the upload port to `flux-system`.

To use your own issuer, set its name, and its kind when it is a ClusterIssuer. The
Secret it writes must include `ca.crt`:

```yaml
spec:
  values:
    uploadTLS:
      enabled: true
      issuerRef:
        kind: ClusterIssuer
        name: internal-ca
```

Turning TLS on or off restarts the controller. When TLS is turned on, the pod
starts once cert-manager has written the `flux-scanner-upload-tls` Secret. SBOM
Jobs running during the change fail, and new Jobs read their images again. The
controller serves a renewed certificate without a restart.

When TLS is turned off, Flux removes the Certificates and Issuers, and cert-manager
keeps the Secrets `flux-scanner-upload-tls` and `flux-scanner-ca`. Delete them too.

### VEX documents

To suppress findings in every namespace with OpenVEX documents, point the
ScannerConfig at the Flux source that holds them. The source must be in
`flux-system`. This example reads the documents under `security/vex` of the
cluster's repository:

```yaml
spec:
  values:
    config:
      vex:
        sourceRef:
          kind: GitRepository
          name: flux-system
          path: security/vex
```

The [VEX guide](vex.md) covers the workflow from the pull request to the
suppressed finding. For the other source kinds and the documents that are
accepted, see the [VEX settings](api/v1/scannerconfig.md#vex).

To defer findings until an expiry date, configure an
[accepted-risk source](accepted-risks.md#connect-the-source).

## Verify the release

The three images support `linux/amd64` and `linux/arm64` and include SBOM and
provenance attestations. To verify the images, the chart and the agent skill
yourself, use cosign v3, with `VERSION` set to the release:

```sh
cosign verify \
  --certificate-identity-regexp '^https://github\.com/controlplaneio-fluxcd/flux-scanner/\.github/workflows/release\.yaml@refs/.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/controlplaneio-fluxcd/flux-scanner:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-grype:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-trivy:$VERSION \
  ghcr.io/controlplaneio-fluxcd/flux-scanner-skills:$VERSION \
  ghcr.io/controlplaneio-fluxcd/charts/flux-scanner:${VERSION#v}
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

Then remove the `flux-scanner` HelmRelease. Flux uninstalls the chart, including
the PersistentVolumeClaim. To keep the claim for a later install, set this value
and wait until the HelmRelease is `Ready` with it before you remove it:

```yaml
spec:
  values:
    storage:
      annotations:
        helm.sh/resource-policy: keep
```

If upload TLS was on, delete the Secrets `flux-scanner-upload-tls` and
`flux-scanner-ca`, which cert-manager keeps.

Helm leaves the CRDs in place. To delete them once the scans are gone, run:

```sh
kubectl delete crd vulnerabilityscans.fluxcd.controlplane.io scannerconfigs.fluxcd.controlplane.io
```

## Known limits

- Database mirrors cannot ask for a username and password. A
  [client certificate](api/v1/scannerconfig.md#certificate-secret) is supported.
- Windows images and images of architectures other than `amd64` and `arm64`
  are not scanned. They are reported as `PlatformNotSupported`.
- Packages in directories that only their own user can open are missing from the
  report, such as most of the jars in the official `flink` image. Set
  [`runAsRoot`](#reading-images-as-root) to include these packages.
- Without [upload TLS](#tls-on-the-upload-port), SBOM uploads are unauthenticated.
  Flux's default policies let other pods in `flux-system` reach the upload port,
  which accepts an SBOM only for the digest and platform of an active Job.
