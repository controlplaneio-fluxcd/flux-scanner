---
title: ScannerConfig CRD
description: Flux Scanner API for registry access, SBOM Jobs, scanning, vulnerability database updates and VEX documents
---

# ScannerConfig CRD

**ScannerConfig** configures flux-scanner for all namespaces. It controls how
images are pulled, how their software bills of materials (SBOMs) are built and
scanned, and where the scanner gets its vulnerability database. It can also
supply [OpenVEX documents](#vex) for every VulnerabilityScan. Its status shows
the running engine and whether its databases are ready to scan with.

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

### Registry

The `.spec.registry` settings apply to the registries that SBOM Jobs pull
workload images from. The OCI repositories of the Trivy databases have
[their own settings](#database).

| Field | Meaning |
|---|---|
| `provider` | `generic` (the default), `aws`, `azure` or `gcp`. With `generic`, Jobs use the `imagePullSecrets` of the `flux-scanner-sbom` service account. The other providers also use the cloud workload identity of that service account. |
| `certSecretRef.name` | Name of the [certificate Secret](#certificate-secret) for the registries. |
| `proxySecretRef.name` | Name of the [proxy Secret](#proxy-secret) for the registries and the cloud login. |

Each Job mounts the two Secrets, so a rotated Secret is used by the Jobs that start
after it. An image that failed before the rotation is tried again at its next retry, or
on a [reconcile request](vulnerabilityscan.md#images-whose-scan-failed) of its
VulnerabilityScan.

### SBOM

The `.spec.sbom` settings control the Jobs that build SBOMs and how long the
scanner keeps SBOMs and findings.

| Field | Default | Limits and meaning |
|---|---|---|
| `concurrency` | `4` | From 1 to 64. Maximum number of SBOM Jobs running at once across all namespaces. |
| `retention` | `720h` (30 days) | At least `1h`. How long to keep the SBOM and findings of an image after no scanned pod runs it. A change applies at the next hourly check of the images in use. |
| `job.memoryLimit` | `2Gi` | Memory limit of the Job container, as a Kubernetes quantity. |
| `job.tempLimit` | `12Gi` | Size limit of the Job's `emptyDir` volume, which holds the pulled image layers. |
| `job.timeout` | `15m` | From `2m` to `24h`. Time to pull the image, build its SBOM and upload it. |

Running Jobs finish with their original settings. Raising `concurrency` allows
more waiting Jobs to start. Changing registry settings or a Job's limits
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

| Field | Default | Limits and meaning |
|---|---|---|
| `interval` | `2h` | At least `1m`. Time to wait after a successful check for a newer database. A failed check retries sooner. |
| `maxAge` | `120h` (5 days) | At least `1h`. Maximum age of the vulnerability database, counted from when the publisher built it. Scanning stops once the database is older. |
| `certSecretRef.name` | | Name of the [certificate Secret](#certificate-secret) for database downloads. |
| `proxySecretRef.name` | | Name of the [proxy Secret](#proxy-secret) for database downloads. |

**Grype.** `.spec.database.grype.url` is the HTTP or HTTPS URL of a
`latest.json` listing, or the base URL that holds `v6/latest.json`. The
default is `https://grype.anchore.io/databases`. The URL cannot contain a username,
password, query or fragment.

**Trivy.** Each of the following fields lists up to 8 OCI repositories with their tag,
in the order the scanner tries them.

| Field under `.spec.database.trivy` | Default repositories, in order |
|---|---|
| `repositories` (vulnerability database) | `mirror.gcr.io/aquasec/trivy-db:2`, `ghcr.io/aquasecurity/trivy-db:2` |
| `javaRepositories` (index of Java archives) | `mirror.gcr.io/aquasec/trivy-java-db:1`, `ghcr.io/aquasecurity/trivy-java-db:1` |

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

| Field | Meaning |
|---|---|
| `kind` | `GitRepository`, `OCIRepository`, `Bucket` or `ExternalArtifact`. |
| `name` | Name of the source, in the namespace of the ScannerConfig. |
| `path` | Optional. A directory or a file in the artifact. Without it, the whole artifact is searched. |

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

### Certificate Secret

`certSecretRef` names a Secret of type `Opaque` or `kubernetes.io/tls` in the
controller's namespace. The Secret holds one or both of the following:

- `ca.crt`: a PEM-encoded CA certificate for verifying the server. The CA is
  added to the system CAs.
- `tls.crt` and `tls.key`: a PEM-encoded client certificate and its private
  key for mutual TLS. Set both keys together.

One Secret applies to all servers of its group: all workload registries under
`registry`, or all database servers under `database`, including Trivy's Java
repositories. Use a database client key that grants access only to the mirror.

```sh
kubectl -n flux-system create secret generic database-mirror-tls \
  --from-file=ca.crt --from-file=tls.crt --from-file=tls.key
```

### Proxy Secret

`proxySecretRef` names a Secret in the controller's namespace. Its keys are:

| Key | Required | Meaning |
|---|---|---|
| `address` | Yes | Proxy URL with scheme `http`, `https` or `socks5`, such as `http://proxy.internal:3128`. |
| `username` | No | Username for proxy authentication. |
| `password` | No | Password for proxy authentication with `username`. |
| `noProxy` | No | Comma-separated exceptions in `NO_PROXY` format, such as `registry.internal,10.0.0.0/8`. |

A Job sends its SBOM to the controller directly, never through the proxy,
so cluster addresses need no exception for it.

```sh
kubectl -n flux-system create secret generic egress-proxy \
  --from-literal=address=http://proxy.internal:3128 \
  --from-literal=username=scanner \
  --from-literal=password="$PROXY_PASSWORD" \
  --from-literal=noProxy=registry.internal,10.0.0.0/8
```

### Reconciliation

The controller reconciles the ScannerConfig when its spec changes and when
the scanner reports a change of engine, database or health. It checks the
database Secrets and the VEX source every 10 minutes. To apply a rotated
Secret or check for a new database or a new revision of the VEX source without
waiting for the interval or the next retry, set a new value of
`reconcile.fluxcd.io/requestedAt`:

```sh
kubectl -n flux-system annotate --overwrite scannerconfig/flux-scanner \
  reconcile.fluxcd.io/requestedAt="$(date +%s)"
```

The controller records the value it handled in `.status.lastHandledReconcileAt`.

### Invalid settings and a missing object

The API server rejects a name other than `flux-scanner` and a value outside the
limits above.

If the scanner cannot use a spec that the API server accepted, such as settings for
the other engine or an invalid OCI reference, the controller sets `Ready=False` and
`Stalled=True` with reason `InvalidSpec` and emits a `Warning` event.

A missing or unusable **database** Secret or an unreachable scanner sets
`Ready=False` (`ReconciliationFailed`) and `Reconciling=True`
(`ProgressingWithRetry`). The controller retries with backoff. A missing or
unusable **registry** Secret is reported by the SBOM Job as `Credentials`.

At startup the scanner waits for a valid ScannerConfig. While it waits, no
database is fetched, no SBOM Job starts and VulnerabilityScans report
`Ready=False` with reason `ScannerNotReady`. To request the defaults, create
the object with an empty spec.

After a valid spec has been applied, an invalid edit or deletion of the
ScannerConfig leaves the last applied settings in use. Deleting the ScannerConfig
also leaves the statements of the VEX source in force. If only the scanner
restarts, the controller supplies those settings again. If the controller also
restarts, it waits for a valid object and its database Secrets.

## ScannerConfig Status

`.status.engine.name` and `.status.engine.version` identify the running engine
(`grype` or `trivy`). `.status.database.build` identifies the vulnerability
database in use. `.status.database.builtAt`, when available, is the time the
publisher built it. `kubectl -n flux-system get scannerconfig` shows that
build's age in the `DATABASE` column and the status of `VEXSourceReady` in the
`VEX` column.

`.status.vexSource` describes the artifact of the [VEX source](#vex):

| Field | Meaning |
|---|---|
| `lastAppliedRevision` | Revision of the artifact whose statements are in force. |
| `lastAppliedDigest` | Digest of that artifact. |
| `lastAttemptedRevision` | Revision of the last artifact the controller tried to apply. |

### Conditions

`Ready` answers whether the current settings were applied. A Flux Kustomization
can wait for `Ready=True` without waiting for the first database download.
Compare the `Ready` condition's `observedGeneration` with `.metadata.generation`
to check which spec it describes.

| Condition | When |
|---|---|
| `Ready` | `True` with reason `ReconciliationSucceeded` when the configuration is applied. `False` with `InvalidSpec` for a stalled configuration or `ReconciliationFailed` for a failed reconciliation that will retry. |
| `Reconciling` | `True` with `ProgressingWithRetry` while the controller retries applying the settings. |
| `Stalled` | `True` with `InvalidSpec` when the settings cannot be applied until the spec is corrected. |
| `DatabaseReady` | `True` (`Succeeded`) when scanning can run. `False` if a required database is missing (`DatabaseMissing`) or the vulnerability database exceeds `maxAge` (`DatabaseTooOld`). `Unknown` (`ScannerNotReady`) while the scanner is unreachable or unconfigured. |
| `DatabaseFetchFailed` | `True` (`DownloadFailed`) while a database check or download has failed. The message names the database. A successful check clears it. |
| `DiskPressure` | `True` (`VolumeFull`) while the scanner refuses SBOMs because its volume is low on space. |
| `VEXSourceReady` | `True` (`Succeeded`) when the statements of the current artifact of the VEX source are in force. `False` (`ArtifactFailed`) when the source cannot be read or fetched, or its revision is rejected. Absent without `.spec.vex.sourceRef`. |

The three scanner conditions do not change `Ready`. For example, if a mirror
goes down while its database is still fresh, both `DatabaseFetchFailed` and
`DatabaseReady` are `True` and scanning continues. If the database grows
too old, `DatabaseReady` becomes `False` and scanning stops, even though
`Ready` remains `True`.

Trivy needs the index of Java archives as well as the vulnerability database.
A missing index makes `DatabaseReady` false and a failed index download sets
`DatabaseFetchFailed`. The index has no age limit and no field in `.status.database`.

`Ready` does not depend on `VEXSourceReady`. While the source fails, the
statements of the last applied revision stay in force, and the controller
emits an `ArtifactFailed` warning event and retries with backoff.

When something of a revision was skipped, the message of the condition has
the counts, such as `Applied 7 documents, 31 statements; skipped 1 document,
2 statements, 1 product`. A `VEXSkipped` warning event names the first five
skips and the log of the controller the first 100.

## Examples

### Grype with a database mirror

This configuration is for a cluster without direct internet access. Images
come from an internal registry with a private CA or, for public registries,
through the egress proxy. The Grype database comes from an HTTPS mirror. The
status shows the build in use:

```yaml
apiVersion: fluxcd.controlplane.io/v1
kind: ScannerConfig
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  registry:
    certSecretRef:
      name: registry-tls
    proxySecretRef:
      name: egress-proxy
  sbom:
    concurrency: 6
    job:
      memoryLimit: 4Gi
      tempLimit: 24Gi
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
patch enables AWS workload identity on EKS, gives Jobs room for larger images
and limits the scanner to two scans at once:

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
          registry:
            provider: aws
          sbom:
            job:
              memoryLimit: 4Gi
              tempLimit: 24Gi
          scan:
            concurrency: 2
```
