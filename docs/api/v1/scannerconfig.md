---
title: ScannerConfig CRD
description: Flux Scanner API for SBOM Jobs, scanning, vulnerability database updates, VEX documents and accepted risks
---

# ScannerConfig CRD

**ScannerConfig** configures flux-scanner for all namespaces. It controls how
the software bills of materials (SBOMs) of workload images are built and
scanned, and where the scanner gets its vulnerability database. It can also
supply [OpenVEX documents](#vex) and [accepted-risk documents](#accepted-risks)
for every VulnerabilityScan. Its status shows the running engine and whether
its databases are ready to scan with.

The object must be named `flux-scanner`. The controller reads only the object
in its own namespace, usually `flux-system`. The install includes this object:

```yaml
apiVersion: fluxcd.controlplane.io/v1
kind: ScannerConfig
metadata:
  name: flux-scanner
  namespace: flux-system
spec: {}
```

An empty spec uses the defaults. To select which workloads to scan in a
namespace, create a [VulnerabilityScan](vulnerabilityscan.md) there.

## Writing a ScannerConfig spec

All fields of `.spec` are optional. Changes take effect without restarting the
controller or scanner. Durations are written with `s`, `m` and `h`, such as `90s` or
`1h30m`. There is no unit for days: one day is `24h`.

### SBOM

The `.spec.sbom` settings control the Jobs that build SBOMs and how long the
scanner keeps SBOMs and findings.

- `concurrency` (default `4`): From 1 to 64. Maximum number of SBOM Jobs running
  at once across all namespaces.
- `retention` (default `720h`, 30 days): At least `1h`. How long to keep the
  SBOM and findings of an image after no scanned pod runs it. A change applies
  at the next hourly check of the images in use.
- `job.memoryLimit` (default `2Gi`): Memory limit of the Job container, as a
  Kubernetes quantity.
- `job.tempLimit` (default `1Gi`): Size limit of the `emptyDir` holding the SBOM
  file and the engine's temporary files.
- `job.timeout` (default `15m`): From `2m` to `24h`. Time the pod has to mount
  the image, build its SBOM and upload it. This includes the kubelet's pull if
  the node does not have the image.
- `job.tolerations` (default none): Node taints an SBOM Job tolerates. The
  supported operators are `Equal` (the default) and `Exists`.
- `job.runAsRoot` (default `false`): Read the image as root with the
  `DAC_OVERRIDE` capability. The controller's namespace must allow `baseline`
  pod security.

Turning on `job.runAsRoot` reads every image again unless a root Job made its SBOM.
See [Reading images as root](../../install.md#reading-images-as-root).

A Job runs on a Linux node of the image's architecture that can mount images.
It prefers a node that already runs the image. To allow Jobs on a tainted pool,
see [Dedicated or tainted nodes](../../install.md#dedicated-or-tainted-nodes).

Running Jobs finish with their original settings. Raising `concurrency` allows
more waiting Jobs to start. Changing a Job's limits, tolerations or `runAsRoot`
shortens the wait before images whose Jobs failed are tried again.

### Scan

The `.spec.scan.concurrency` field limits the number of SBOMs the scanner
scans at once. Set it to an integer from 1 to 64, or omit it to use the CPU
count of the scanner container. A change applies to new scans; scans already
in progress finish.

### Database

The `.spec.database` settings apply to database updates. The install selects
the engine. Set at most one of `grype` and `trivy`, and only the one for the
running engine.

- `interval` (default `2h`): At least `1m`. Time to wait after a successful
  check for a newer database. A failed check retries sooner.
- `maxAge` (default `120h`, 5 days): At least `1h`. Maximum age of the
  vulnerability database, counted from when the publisher built it. Scanning
  stops once the database is older.
- `certSecretRef.name`: Name of the [certificate Secret](#certificate-secret)
  for database downloads.
- `proxySecretRef.name`: Name of the [proxy Secret](#proxy-secret) for database
  downloads.

**Grype.** `.spec.database.grype.url` is the HTTP or HTTPS URL of a
`latest.json` listing, or the base URL that holds `v6/latest.json`. The
default is `https://grype.anchore.io/databases`. The URL cannot contain a username,
password, query or fragment.

**Trivy.** Each of the following fields lists up to 8 OCI repositories with their tag,
in the order the scanner tries them.

- `repositories` (vulnerability database), by default
  `mirror.gcr.io/aquasec/trivy-db:2`, `ghcr.io/aquasecurity/trivy-db:2`.
- `javaRepositories` (index of Java archives), by default
  `mirror.gcr.io/aquasec/trivy-java-db:1`,
  `ghcr.io/aquasecurity/trivy-java-db:1`.

Shortening `interval` shortens the current wait. If raising `maxAge` makes the
build in use fresh enough again, scanning resumes. Changing the database
source, certificate or proxy triggers a check of the new source. The build in
use stays active until a newer build passes verification. A mirror with an
older build does not replace the one in use.

### VEX

`.spec.vex.sourceRef` points to a Flux source whose artifact holds
[OpenVEX](https://github.com/openvex/spec) v0.2.0 documents. Their statements
apply to the findings of every VulnerabilityScan in the cluster.

```yaml
spec:
  vex:
    sourceRef:
      kind: GitRepository
      name: flux-system
      path: security/vex
```

- `kind`: `GitRepository`, `OCIRepository`, `Bucket` or `ExternalArtifact`.
- `name`: Name of the source, in the namespace of the ScannerConfig.
- `path`: Optional. A directory or a file in the artifact. Without it, the whole
  artifact is searched.

To apply the documents of several sources, merge them into one
ExternalArtifact with an
[ArtifactGenerator](#vex-documents-from-several-sources).

The controller reads the `.json` files under `path` that are OpenVEX documents
and ignores the other files. A statement is applied when it has:

- a `vulnerability.name` and a `status`: `not_affected`, `fixed`, `affected`
  or `under_investigation`
- a `timestamp` in RFC 3339 format, its own or the document's
- at least one product whose `@id` is a
  [package URL](vulnerabilityscan.md#how-a-product-matches)
- for `not_affected`, a `justification` or an `impact_statement`

A product is an image, `pkg:oci/<name>` with an optional digest and
`repository_url`, or a package. An image can list packages as `subcomponents`
to narrow the statement to them. A package matches in every image of the
cluster and cannot have subcomponents. An image with a tag, a namespace or
another qualifier is skipped.

A document, statement or product that breaks a rule is skipped and
[reported](#conditions), and the rest applies. A revision whose documents are
all skipped is rejected.

A revision with no document under `path` applies nothing, and so does a `path`
that is not in the artifact: removing the documents from the source removes
their suppressions.

A VulnerabilityScan applies its [inline statements](vulnerabilityscan.md#vex-statements)
first. For a finding that they leave, the newest statement of the source that
matches decides: `not_affected` and `fixed` suppress the finding, `affected`
and `under_investigation` keep it. A newer statement takes back an older one
this way. At equal timestamps, the statement of the document that sorts last
by path wins.

A revision is rejected when the documents under `path` are more than 1,000,
are larger than 8 MiB together, or hold more than 10,000 statements or 100,000
products, subcomponents and aliases. A `.json` file larger than 8 MiB is not read.

The controller checks the source at every reconciliation of the ScannerConfig,
or at once on a [reconcile request](#reconciliation). When the documents
change, every VulnerabilityScan runs a scan round.

### Accepted risks

`.spec.acceptedRisks.sourceRef` points to a Flux source of
[accepted-risk documents](../../accepted-risks.md), whose format is given by a
[JSON Schema](../../schemas/accepted-risks-v1.json). Use a directory of their
own. It can be in the same source as the VEX documents or in another source.

```yaml
spec:
  acceptedRisks:
    sourceRef:
      kind: GitRepository
      name: flux-system
      path: security/accepted-risks
```

`kind`, `name` and `path` have the same rules as for the [VEX source](#vex):
name a `GitRepository`, `OCIRepository`, `Bucket` or `ExternalArtifact` in the
ScannerConfig's namespace. `path` can be a file or a directory. Without it,
the whole artifact is searched.

The controller reads every `.json` file under `path`, including subdirectories.
Other files are ignored. Invalid JSON or a file that is not an accepted-risk
document is [reported](#conditions) as a skipped document. A broken entry or
product is skipped and the rest of the document applies.

A revision is rejected if every document is skipped, or if the `.json` files
under `path` exceed 1,000 files, 8 MiB together, 10,000 entries, or 100,000
products, subcomponents and aliases together. These limits are separate from
the VEX limits.

A path with no `.json` files, including a path missing from the artifact,
accepts nothing, and so does a ScannerConfig without `.spec.acceptedRisks`.

### Certificate Secret

`.spec.database.certSecretRef` names a Secret of type `Opaque` or
`kubernetes.io/tls` in the controller's namespace. The Secret holds one or
both of the following:

- `ca.crt`: a PEM-encoded CA certificate for verifying the server. The CA is
  added to the system CAs.
- `tls.crt` and `tls.key`: a PEM-encoded client certificate and its private
  key for mutual TLS. Set both keys together.

One Secret applies to all database servers, including Trivy's Java
repositories. Use a database client key that grants access only to the mirror.

```sh
kubectl -n flux-system create secret generic database-mirror-tls \
  --from-file=ca.crt --from-file=tls.crt --from-file=tls.key
```

### Proxy Secret

`.spec.database.proxySecretRef` names a Secret in the controller's namespace.
Its keys are:

- `address` (required): Proxy URL with scheme `http`, `https` or `socks5`, such
  as `http://proxy.internal:3128`.
- `username` (optional): Username for proxy authentication.
- `password` (optional): Password for proxy authentication with `username`.
- `noProxy` (optional): Comma-separated exceptions in `NO_PROXY` format, such as
  `registry.internal,10.0.0.0/8`.

```sh
kubectl -n flux-system create secret generic egress-proxy \
  --from-literal=address=http://proxy.internal:3128 \
  --from-literal=username=scanner \
  --from-literal=password="$PROXY_PASSWORD" \
  --from-literal=noProxy=registry.internal,10.0.0.0/8
```

### Reconciliation

The controller reconciles the ScannerConfig when its spec changes and when
the scanner reports a change of engine, database or health. It checks support
for image volumes, the database Secrets and both document sources every 10 minutes.
To apply a rotated Secret or check for a new database or a new revision of
either source without waiting for the interval or the next retry, set a new
value of `reconcile.fluxcd.io/requestedAt`:

```sh
kubectl -n flux-system annotate --overwrite scannerconfig/flux-scanner \
  reconcile.fluxcd.io/requestedAt="$(date +%s)"
```

The controller records the value it handled in `.status.lastHandledReconcileAt`.

### Invalid settings and a missing object

The API server rejects a name other than `flux-scanner` and values outside the
size, duration and concurrency limits above.

For a spec that the API server accepts but the controller cannot apply, such
as an invalid Job toleration or settings for the other engine, the controller
sets `Ready=False` and `Stalled=True` with reason `InvalidSpec` and emits a
`Warning` event.

A missing or unusable database Secret or an unreachable scanner sets
`Ready=False` (`ReconciliationFailed`) and `Reconciling=True`
(`ProgressingWithRetry`). The controller retries with backoff.

At startup the scanner waits for a valid ScannerConfig. While it waits, no
database is fetched and no SBOM Job starts. On a supported cluster, a
VulnerabilityScan reports the wait in `Reconciling`. If scanning is still
unavailable 150 seconds after startup, including time spent waiting for the
databases, the scan reports `Ready=False` with reason `ScannerNotReady`.
To request the defaults, create the object with an empty spec.

After a valid spec has been applied, an invalid edit or deletion of the
ScannerConfig leaves the last applied settings in use. Deleting the ScannerConfig
also leaves the VEX statements and accepted risks of the last applied revisions
in force. If only the scanner restarts, the controller supplies those settings again. If the
controller also restarts, it waits for a valid object and its database Secrets.

## ScannerConfig Status

The status is also exported as Prometheus metrics, see the
[monitoring guide](../../monitoring.md#scannerconfig-metrics).

`.status.engine.name` and `.status.engine.version` identify the running engine
(`grype` or `trivy`). `.status.database.build` identifies the vulnerability
database in use. `.status.database.builtAt`, when available, is the time the
publisher built it. `kubectl -n flux-system get scannerconfig` shows that
build's age in the `DATABASE` column and the status of `VEXSourceReady` in the
`VEX` column.

`.status.vexSource` describes the artifact of the [VEX source](#vex).
`.status.acceptedRisksSource` describes the artifact of the
[accepted-risk source](#accepted-risks) with the same fields:

- `lastAppliedRevision`: Revision of the artifact whose documents are in force.
- `lastAppliedDigest`: Digest of that artifact.
- `lastAttemptedRevision`: Revision of the last artifact the controller tried to
  apply.

### Conditions

`Ready` answers whether the current settings were applied and the cluster
supports image volumes. A Flux Kustomization can wait for `Ready=True`
without waiting for the first database download.
Compare the `Ready` condition's `observedGeneration` with `.metadata.generation`
to check which spec it describes.

- `Ready`: `True` with `ReconciliationSucceeded` when the settings are applied
  and the cluster supports image volumes. `False` with `InvalidSpec`,
  `ClusterNotSupported` or `ReconciliationFailed`.
- `Reconciling`: `True` with `ProgressingWithRetry` while the controller retries
  applying the settings or retries a failed first cluster check.
- `Stalled`: `True` with `InvalidSpec` when the settings cannot be applied until
  the spec is corrected, or with `ClusterNotSupported` when the settings are
  applied but the cluster does not support image volumes.
- `DatabaseReady`: `True` (`Succeeded`) when the databases are ready to scan
  with. `False` if a required database is missing (`DatabaseMissing`) or the
  vulnerability database exceeds `maxAge` (`DatabaseTooOld`). `Unknown`
  (`ScannerNotReady`) while the scanner is unreachable or unconfigured.
- `DatabaseFetchFailed`: `True` (`DownloadFailed`) while a database check or
  download has failed. The message names the database. A successful check clears
  it.
- `DiskPressure`: `True` (`VolumeFull`) while the scanner refuses SBOMs because
  its volume is low on space.
- `VEXSourceReady`: `True` (`Succeeded`) when the statements of the current
  artifact of the VEX source are in force. `False` (`ArtifactFailed`) when the
  source cannot be read or fetched, or its revision is rejected. Absent without
  `.spec.vex.sourceRef`.
- `AcceptedRisksSourceReady`: `True` (`Succeeded`) when the entries of the
  current accepted-risk artifact are in force. `False` (`ArtifactFailed`) when
  the source cannot be read or fetched, or its revision is rejected. Absent
  without `.spec.acceptedRisks.sourceRef`.

`ClusterNotSupported` means the API server is older than 1.35 or no Linux node
meets the [image volume requirements](../../install.md#prerequisites). Upgrade
the API server or add or update a Linux node to meet the requirements. The
controller checks again every 10 minutes, or at once on a
[reconcile request](#reconciliation). Once the requirements are met,
`Ready` becomes `True` and `Stalled` clears without editing the ScannerConfig.

The three scanner conditions do not change `Ready`. For example, if a mirror
goes down while its database is still fresh, both `DatabaseFetchFailed` and
`DatabaseReady` are `True` and scanning continues. If the database grows
too old, `DatabaseReady` becomes `False` and scanning stops, even though
`Ready` remains `True`.

Trivy needs the index of Java archives as well as the vulnerability database.
A missing index makes `DatabaseReady` false and a failed index download sets
`DatabaseFetchFailed`. The index has no age limit and no field in `.status.database`.

`Ready` does not depend on either source condition. While a source fails, the
last applied revision of that reference stays in force. Accepted-risk entries
still expire at their `expires` instant. The controller emits an `ArtifactFailed`
warning event and retries with a delay that doubles from 750 ms up to two minutes.

When part of an applied revision was skipped, the condition gives the counts,
such as `Applied 7 documents, 31 statements; skipped 1 document, 2 statements,
1 product`. For accepted risks it counts entries in place of statements. A
`VEXSkipped` or `AcceptedRisksSkipped` warning event names the first five skips.
The controller logs the first 100, including for a rejected revision.

## ScannerConfig Events

The controller emits the following Kubernetes events for the ScannerConfig.
An event is sent when the state changes, not at every retry:

- `Warning` `InvalidSpec`: The controller refuses the spec. The message says
  which setting it cannot apply. Sent once for a generation.
- `Warning` `ReconciliationFailed`: The settings cannot be applied, or support
  for image volumes cannot be checked, and the controller retries. The message
  says why, such as which database Secret it cannot read. Sent again when the
  cause changes.
- `Normal` `ReconciliationSucceeded`: `Ready` is `True` again after one of the
  two warnings above.
- `Warning` `DownloadFailed`: A database check or download failed. The message
  names the database and gives the error.
- `Normal` `Succeeded`: The download error is gone. The database can still be
  too old to scan with, which `DatabaseReady` says.
- `Warning` `VolumeFull`: The scanner refuses SBOMs because its volume is low
  on space.
- `Normal` `Succeeded`: The volume has room again.
- `Warning` `ArtifactFailed`: The VEX or accepted-risk source cannot be applied.
  Sent again when the message changes.
- `Warning` `VEXSkipped`: A VEX artifact was applied and part of it was
  skipped. The message has the counts and the first five skips.
- `Warning` `AcceptedRisksSkipped`: An accepted-risk artifact was applied with
  skips. The message has the counts and the first five skips.
- `Normal` `ReconciliationSucceeded`: A document source artifact was applied with nothing
  skipped. The message names the source and the revision.

A scanner that does not answer sends no event here. The VulnerabilityScans
report it with `ScannerNotReady` after 150 seconds.

## Examples

### Grype with a database mirror

This configuration is for a cluster without direct internet access. The Grype
database comes from an HTTPS mirror. The status shows the build in use:

```yaml
apiVersion: fluxcd.controlplane.io/v1
kind: ScannerConfig
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  sbom:
    concurrency: 6
    job:
      memoryLimit: 4Gi
      tempLimit: 2Gi
      timeout: 20m
  scan:
    concurrency: 2
  database:
    interval: 4h
    maxAge: 168h
    certSecretRef:
      name: database-mirror-tls
    grype:
      url: https://mirror.internal/grype/databases
status:
  conditions:
    - type: Ready
      status: "True"
      reason: ReconciliationSucceeded
      message: Configuration applied
      observedGeneration: 1
      lastTransitionTime: "2026-12-29T08:00:05Z"
    - type: DatabaseReady
      status: "True"
      reason: Succeeded
      message: Databases are ready
      observedGeneration: 1
      lastTransitionTime: "2026-12-29T08:03:41Z"
  engine:
    name: grype
    version: 0.124.0
  database:
    build: 20261229T013122Z
    builtAt: "2026-12-29T01:31:22Z"
```

### Trivy with database mirrors

Trivy tries the internal registry first for both its vulnerability database and
its index of Java archives:

```yaml
spec:
  database:
    certSecretRef:
      name: database-mirror-tls
    trivy:
      repositories:
        - registry.internal/aquasec/trivy-db:2
        - mirror.gcr.io/aquasec/trivy-db:2
      javaRepositories:
        - registry.internal/aquasec/trivy-java-db:1
        - mirror.gcr.io/aquasec/trivy-java-db:1
```

### VEX documents from a GitRepository

The Flux distribution publishes one OpenVEX document per minor version. Its
statements name the controller images without a version, so `path` selects
the document of the Flux version that runs in the cluster:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: distribution
  namespace: flux-system
spec:
  interval: 1h
  url: https://github.com/controlplaneio-fluxcd/distribution
  ref:
    branch: main
---
apiVersion: fluxcd.controlplane.io/v1
kind: ScannerConfig
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  vex:
    sourceRef:
      kind: GitRepository
      name: distribution
      path: vex/v2.7.json
```

### VEX documents from several sources

An ArtifactGenerator, of the source-watcher component of Flux, copies files of
several sources into one ExternalArtifact. This one merges the documents under
`security/vex/` of the cluster's repository with the document of the Flux
distribution from the example above:

```yaml
apiVersion: source.extensions.fluxcd.io/v1beta1
kind: ArtifactGenerator
metadata:
  name: vex
  namespace: flux-system
spec:
  sources:
    - alias: cluster
      kind: GitRepository
      name: flux-system
    - alias: distribution
      kind: GitRepository
      name: distribution
  artifacts:
    - name: vex
      copy:
        - from: "@cluster/security/vex/**"
          to: "@artifact/cluster/"
        - from: "@distribution/vex/v2.7.json"
          to: "@artifact/flux/v2.7.json"
---
apiVersion: fluxcd.controlplane.io/v1
kind: ScannerConfig
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  vex:
    sourceRef:
      kind: ExternalArtifact
      name: vex
```

### Flux Kustomization patch

Use `.spec.patches` on the Flux Kustomization that installs the scanner. This
patch raises the memory and temp limits of SBOM Jobs and limits the scanner
to two scans at once:

```yaml
spec:
  patches:
    - target:
        kind: ScannerConfig
        name: flux-scanner
      patch: |
        apiVersion: fluxcd.controlplane.io/v1
        kind: ScannerConfig
        metadata:
          name: flux-scanner
        spec:
          sbom:
            job:
              memoryLimit: 4Gi
              tempLimit: 2Gi
          scan:
            concurrency: 2
```
