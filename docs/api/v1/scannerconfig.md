---
title: ScannerConfig CRD
description: Flux Scanner API for registry access, SBOM Jobs, scanning and vulnerability database updates
---

# ScannerConfig CRD

**ScannerConfig** configures flux-scanner for all namespaces. It controls how
images are pulled, how their software bills of materials (SBOMs) are built and
scanned, and where the scanner gets its vulnerability database. Its status
shows the running engine and whether its databases are ready to scan with.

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
controller or scanner. Durations use seconds (`s`), minutes (`m`) or hours
(`h`), alone or in combination. For example, `1.5h` and `1h30m` both mean
90 minutes. Write one day as `24h`.

### Registry

The `.spec.registry` settings apply to the registries that SBOM Jobs pull
workload images from. The OCI repositories of the Trivy databases have
[their own settings](#database).

| Field | Meaning |
|---|---|
| `provider` | `generic` (the default), `aws`, `azure` or `gcp`. With `generic`, Jobs use the `imagePullSecrets` of the `flux-scanner-sbom` service account. The other providers also use the cloud workload identity of that service account. |
| `certSecretRef.name` | Name of the [certificate Secret](#certificate-secret) mounted by each Job. Omit it to use the system CAs without a client certificate. |
| `proxySecretRef.name` | Name of the [proxy Secret](#proxy-secret) mounted by each Job. Without it, no registry proxy is configured. The proxy applies to registry connections and cloud login. The Job sends its SBOM directly to the controller. |

A new Job uses the current Secrets. Rotating a registry Secret does not restart
a running Job. An image that failed before the rotation is tried again on its
next retry, or on a reconcile request on its VulnerabilityScan.

### SBOM

The `.spec.sbom` settings control the Jobs that build SBOMs and how long the
scanner keeps SBOMs and findings.

| Field | Default | Limits and meaning |
|---|---|---|
| `concurrency` | `4` | From 1 to 64. Maximum number of SBOM Jobs running at once across all namespaces. |
| `retention` | `720h` (30 days) | At least `1h`. How long to keep the SBOM and findings of an image after no scanned pod runs it. A change applies at the next hourly check of the images in use. |
| `job.memoryLimit` | `2Gi` | Memory limit of the Job container. A positive Kubernetes quantity, such as `4Gi`, or a positive integer number of bytes. |
| `job.tempLimit` | `12Gi` | Size limit of the Job's `emptyDir` volume for image layers. A positive Kubernetes quantity, such as `24Gi`, or a positive integer number of bytes. |
| `job.timeout` | `15m` | At least `2m`. Time for the pod to pull the image, build its SBOM and upload it. |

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
| `certSecretRef.name` | Omitted | Name of the [certificate Secret](#certificate-secret) for database downloads. Without it, the scanner uses the system CAs without a client certificate. |
| `proxySecretRef.name` | Omitted | Name of the [proxy Secret](#proxy-secret) for database downloads. Without it, no database proxy is configured. |

**Grype.** `.spec.database.grype.url` is the HTTP or HTTPS URL of a
`latest.json` listing, or the base URL that holds `v6/latest.json`. The
default is `https://grype.anchore.io/databases`. A port and path are allowed.
The URL can have at most 2048 characters and cannot contain a username,
password, query or fragment.

**Trivy.** Each of the following fields lists tagged OCI repository references
in the order the scanner tries them. If set, a list must hold 1 to 8 entries
of 1 to 512 characters each.

| Field under `.spec.database.trivy` | Default repositories, in order |
|---|---|
| `repositories` (vulnerability database) | `mirror.gcr.io/aquasec/trivy-db:2`, `ghcr.io/aquasecurity/trivy-db:2` |
| `javaRepositories` (index of Java archives) | `mirror.gcr.io/aquasec/trivy-java-db:1`, `ghcr.io/aquasecurity/trivy-java-db:1` |

Shortening `interval` shortens the current wait. If raising `maxAge` makes the
build in use fresh enough again, scanning resumes. Changing the database
source, certificate or proxy triggers a check of the new source. The build in
use stays active until a newer build passes verification. A mirror with an
older build does not replace the one in use.

### Certificate Secret

`certSecretRef` names a Secret of type `Opaque` or `kubernetes.io/tls` in the
controller's namespace. The name must not be empty. The Secret holds one or
both of the following:

- `ca.crt`: a PEM-encoded CA certificate for verifying the server. The CA is
  added to the system CAs.
- `tls.crt` and `tls.key`: a PEM-encoded client certificate and its private
  key for mutual TLS. Set both keys together.

One Secret applies to all servers of its group: all workload registries under
`registry`, or all database servers under `database`, including Trivy's Java
repositories. Use a database client key that grants access only to the mirror.

### Proxy Secret

`proxySecretRef` names a Secret in the controller's namespace. The name must
not be empty. Its keys are:

| Key | Required | Meaning |
|---|---|---|
| `address` | Yes | Proxy URL with scheme `http`, `https` or `socks5`, such as `http://proxy.internal:3128`. At most 2048 bytes. |
| `username` | No | Username for proxy authentication. |
| `password` | No | Password for proxy authentication with `username`. |
| `noProxy` | No | Comma-separated exceptions in `NO_PROXY` format, such as `.svc,.cluster.local,registry.internal`. |

A registry proxy applies to all workload registries except those it bypasses.
A database proxy applies to all database servers except those it bypasses.

### Reconciliation

The controller reconciles the ScannerConfig when its spec changes and when
the scanner reports a change of engine, database or health. It checks the
database Secrets every 10 minutes. To apply a rotated Secret or check for a
new database without waiting for the interval or the next retry, set a new
value of `reconcile.fluxcd.io/requestedAt`:

```sh
kubectl -n flux-system annotate --overwrite scannerconfig/flux-scanner \
  reconcile.fluxcd.io/requestedAt="$(date +%s)"
```

The controller records the value it handled in `.status.lastHandledReconcileAt`.
Each new value requests one check.

### Invalid settings and a missing object

The API server rejects a name other than `flux-scanner`, an unknown provider,
an empty Secret name, an out-of-range limit or duration, a Grype URL or Trivy
list outside the limits above, and a spec with both engine sections.

If the API server accepts a spec that the scanner cannot use, such as settings
for the other engine, a malformed database URL or an invalid OCI reference,
the controller sets `Ready=False` and `Stalled=True` with reason `InvalidSpec`
and emits a `Warning` event. Correct the spec to apply it.

A missing or unusable **database** Secret or an unreachable scanner sets
`Ready=False` (`ReconciliationFailed`) and `Reconciling=True`
(`ProgressingWithRetry`). The controller retries with backoff. A missing or
unusable **registry** Secret is reported by the SBOM Job as `Credentials`.

At startup the scanner waits for a valid ScannerConfig. While it waits, no
database is fetched, no SBOM Job starts and VulnerabilityScans report
`Ready=False` with reason `ScannerNotReady`. To request the defaults, create
the object with an empty spec.

After a valid spec has been applied, an invalid edit or deletion leaves the
last applied settings in use. If only the scanner restarts, the controller
supplies those settings again. If the controller also restarts, it waits for
a valid object and its database Secrets.

## ScannerConfig Status

`.status.engine.name` and `.status.engine.version` identify the running engine
(`grype` or `trivy`). `.status.database.build` identifies the vulnerability
database in use. `.status.database.builtAt`, when available, is the time the
publisher built it. `kubectl -n flux-system get scannerconfig` shows that
build's age in the `DATABASE` column.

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
| `DatabaseReady` | `True` with `Succeeded` when every database the engine needs is in use and the vulnerability database is fresh enough. `False` while a required database is missing, or with `DatabaseTooOld` once the vulnerability database exceeds `maxAge`. `Unknown` when the scanner does not answer. |
| `FetchFailed` | Present and `True` with `DownloadFailed` while the last database check or download failed. Its message names the database. The next successful check or download clears the condition. |
| `DiskPressure` | Present and `True` while the scanner refuses SBOMs because its volume is low on space. It clears when the volume has room again. |

The three scanner conditions do not change `Ready`. For example, if a mirror
goes down while its database is still fresh, both `FetchFailed` and
`DatabaseReady` are `True` and scanning continues. If the database grows
too old, `DatabaseReady` becomes `False` and scanning stops, even though
`Ready` remains `True`.

Trivy needs the index of Java archives as well as the vulnerability database.
A missing index makes `DatabaseReady` false and a failed index download sets
`FetchFailed`. The index has no age limit and no field in `.status.database`.

## Examples

### Grype

This configuration uses AWS workload identity for image pulls and an HTTPS
mirror for the Grype database. The status shows the build in use:

```yaml
apiVersion: fluxcd.controlplane.io/v1
kind: ScannerConfig
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  registry:
    provider: aws
    certSecretRef:
      name: registry-tls
    proxySecretRef:
      name: egress-proxy
  sbom:
    concurrency: 6
    retention: 720h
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
    proxySecretRef:
      name: egress-proxy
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

### Trivy

This configuration uses Azure workload identity for image pulls. Trivy tries
the internal registry first for both its vulnerability database and its Java
index:

```yaml
apiVersion: fluxcd.controlplane.io/v1
kind: ScannerConfig
metadata:
  name: flux-scanner
  namespace: flux-system
spec:
  registry:
    provider: azure
    certSecretRef:
      name: registry-tls
    proxySecretRef:
      name: egress-proxy
  sbom:
    concurrency: 6
    retention: 720h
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
    proxySecretRef:
      name: egress-proxy
    trivy:
      repositories:
        - registry.internal/aquasec/trivy-db:2
        - mirror.gcr.io/aquasec/trivy-db:2
      javaRepositories:
        - registry.internal/aquasec/trivy-java-db:1
        - mirror.gcr.io/aquasec/trivy-java-db:1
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
    name: trivy
    version: 0.77.0
  database:
    build: sha256-4f1c2d8e9ab07c35d6e1f08b72a94c5310de6b7f8a29c4e35b061d7f92e8ac14
    builtAt: "2026-12-29T00:42:10Z"
```

### Flux Kustomization patches

Use `.spec.patches` on the Flux Kustomization that installs the scanner. The
following patch enables AWS workload identity on EKS, gives Jobs room for
larger images and limits the scanner to two scans at once:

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

For an air-gapped cluster with a Grype HTTPS mirror that requires mutual TLS:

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
          database:
            maxAge: 336h
            certSecretRef:
              name: database-mirror-tls
            grype:
              url: https://mirror.internal/grype/databases
```

For an air-gapped cluster with Trivy OCI mirrors that require mutual TLS,
set both repository lists:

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
          database:
            maxAge: 336h
            certSecretRef:
              name: database-mirror-tls
            trivy:
              repositories:
                - registry.internal/aquasec/trivy-db:2
              javaRepositories:
                - registry.internal/aquasec/trivy-java-db:1
```
