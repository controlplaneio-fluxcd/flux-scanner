# Monitor Flux Scanner

Flux Scanner reports the state of each scan in the status of its objects,
emits Kubernetes events, and exports Prometheus metrics for monitoring and
alerting.

## Status

To list the scans of all namespaces, run:

```sh
kubectl get vulnerabilityscans -A
```

`Ready` says whether the namespace was scanned, not whether it has
vulnerabilities: a scan with critical findings is `Ready=True`. The findings
are counted in `.status.findings` and the failed images in `.status.coverage`.
See the [VulnerabilityScan status](api/v1/vulnerabilityscan.md#vulnerabilityscan-status).

To check the scanner, its vulnerability database and the document sources, run:

```sh
kubectl -n flux-system get scannerconfig flux-scanner
```

`Ready` says whether the settings are applied. A database that is missing or
too old, a failed download, a full volume, and a failing VEX or accepted-risk
source have conditions of their own. See the
[ScannerConfig status](api/v1/scannerconfig.md#scannerconfig-status).

## Events

Flux Scanner emits a Kubernetes event when the state of a scan or of the
ScannerConfig changes.

To list the events of the scan in the `apps` namespace, run:

```sh
kubectl -n apps events --for vulnerabilityscan/flux-scanner
```

To list the events of the ScannerConfig, run:

```sh
kubectl -n flux-system events --for scannerconfig/flux-scanner
```

The API docs list the
[VulnerabilityScan events](api/v1/vulnerabilityscan.md#vulnerabilityscan-events)
and the [ScannerConfig events](api/v1/scannerconfig.md#scannerconfig-events).

## Prometheus Metrics

The controller exports metrics in the Prometheus format on port `8080` of its
pod, at `/metrics`.

On clusters where the Prometheus Operator is installed, the metrics can be
scraped by creating a `PodMonitor` as follows:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: flux-scanner
  namespace: flux-system
  labels:
    release: kube-prometheus-stack
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: flux-scanner
  podMetricsEndpoints:
    - port: http-metrics
      path: /metrics
      interval: 30s
```

On clusters with Prometheus auto-discovery enabled, the metrics are scraped
from the `flux-scanner` pod, which has the `prometheus.io/scrape: "true"`
annotation.

### VulnerabilityScan Metrics

The controller exports metrics for each
[VulnerabilityScan](api/v1/vulnerabilityscan.md). They are refreshed every
time the scan is reconciled and removed when the scan is deleted.

Metrics:

```text
flux_vulnerabilityscan_info{uid, kind, name, exported_namespace, ready, reason, suspended}
flux_vulnerabilityscan_images{kind, name, exported_namespace, state}
flux_vulnerabilityscan_findings{kind, name, exported_namespace, severity}
flux_vulnerabilityscan_findings_fixable{kind, name, exported_namespace}
flux_vulnerabilityscan_findings_known_exploited{kind, name, exported_namespace}
flux_vulnerabilityscan_findings_suppressed{kind, name, exported_namespace}
flux_vulnerabilityscan_findings_accepted{kind, name, exported_namespace}
```

Labels:

- `uid`: The Kubernetes unique identifier of the scan.
- `kind`: The kind of the resource, `VulnerabilityScan`.
- `name`: The name of the scan, `flux-scanner`.
- `exported_namespace`: The namespace of the scan (e.g. `apps`).
- `ready`: The status of the `Ready` condition (`True`, `False` or `Unknown`).
- `reason`: The reason of the `Ready` condition (e.g. `ScanFailed`,
  `ScannerNotReady`).
- `suspended`: `True` when the reconciliation of the scan is disabled,
  otherwise `False`.
- `state`: The state of an image: `scanned`, `failed` or `unsupported`.
- `severity`: The severity of a finding: `critical`, `high`, `medium`, `low`
  or `unknown`.

Values:

- `flux_vulnerabilityscan_info`: Always `1`.
- `flux_vulnerabilityscan_images`: The number of images in each state, as in
  `.status.coverage`.
- `flux_vulnerabilityscan_findings`: The number of findings of each severity,
  as in `.status.findings`. A severity that `.spec.severities` leaves out has no
  series.
- `flux_vulnerabilityscan_findings_fixable`: The number of findings that have
  a fixed version.
- `flux_vulnerabilityscan_findings_known_exploited`: The number of findings on
  the known-exploited list. It has no series with the Trivy engine, which has
  no such list.
- `flux_vulnerabilityscan_findings_suppressed`: The number of findings
  suppressed by VEX statements. They are not in the other counts.
- `flux_vulnerabilityscan_findings_accepted`: The number of findings covered
  by accepted risks. They are not in the other counts.

The counts are those of the last completed scan round. They have no series
until the first round of a scan has completed.

### ScannerConfig Metrics

The controller exports the state of the
[ScannerConfig](api/v1/scannerconfig.md), with its conditions as labels. The
metric has no series when there is no ScannerConfig.

Metrics:

```text
flux_scannerconfig_info{uid, kind, name, exported_namespace, ready, reason, suspended,
  engine, database_ready, database_fetch_failed, disk_pressure, vex_source_ready,
  accepted_risks_source_ready}
```

Labels:

- `uid`: The Kubernetes unique identifier of the ScannerConfig.
- `kind`: The kind of the resource, `ScannerConfig`.
- `name`: The name of the ScannerConfig, `flux-scanner`.
- `exported_namespace`: The namespace of the controller (e.g. `flux-system`).
- `ready`: The status of the `Ready` condition (`True`, `False` or `Unknown`).
- `reason`: The reason of the `Ready` condition (e.g. `InvalidSpec`,
  `ClusterNotSupported`).
- `suspended`: Always `False`.
- `engine`: The scanner engine, `grype` or `trivy`. Empty while it is not
  known.
- `database_ready`: The status of the `DatabaseReady` condition. `False` when
  a database is missing or too old, `Unknown` while the scanner does not
  answer.
- `database_fetch_failed`: `True` while a database check or download fails,
  otherwise `False`.
- `disk_pressure`: `True` while the scanner volume is too full to accept
  SBOMs, otherwise `False`.
- `vex_source_ready`: The status of the `VEXSourceReady` condition. `Unknown`
  when no VEX source is set.
- `accepted_risks_source_ready`: The status of the `AcceptedRisksSourceReady`
  condition. `Unknown` when no accepted-risk source is set.

### Scanner Metrics

The controller exports metrics for the SBOM Jobs, the scanner volume and the
vulnerability database. They have no labels.

Metrics:

```text
flux_scanner_sbom_jobs_queued
flux_scanner_sbom_jobs_running
flux_scanner_sbom_jobs_limit
flux_scanner_volume_capacity_bytes
flux_scanner_volume_available_bytes
flux_scanner_database_built_timestamp_seconds
```

Values:

- `flux_scanner_sbom_jobs_queued`: The number of images that wait for an SBOM
  Job.
- `flux_scanner_sbom_jobs_running`: The number of SBOM Jobs that count
  against the limit: starting, running or stopping.
- `flux_scanner_sbom_jobs_limit`: The number of SBOM Jobs allowed at once,
  `.spec.sbom.concurrency` of the ScannerConfig. It has no series until a
  ScannerConfig is applied.
- `flux_scanner_volume_capacity_bytes`: The size of the scanner volume.
- `flux_scanner_volume_available_bytes`: The free space on the scanner
  volume.
- `flux_scanner_database_built_timestamp_seconds`: The time at which the
  vulnerability database in use was built, in Unix seconds.

The volume metrics have no series until the scanner has its settings, and the
database metric until the scanner has a database. They keep their last values
while the scanner does not answer.

### Controller Runtime Metrics

The controller exports the
[controller runtime metrics](https://book.kubebuilder.io/reference/metrics-reference)
and the Go runtime metrics.

Relevant metrics for troubleshooting:

- `controller_runtime_reconcile_errors_total{controller}`: Total number of
  reconciliation errors per controller.
- `rest_client_requests_total{code, method, host}`: Number of Kubernetes API
  requests, partitioned by status code, method and host.
- `go_memstats_alloc_bytes`: Number of bytes allocated and still in use.
- `go_goroutines`: Number of goroutines that currently exist.
- `workqueue_longest_running_processor_seconds`: Longest time a workqueue item
  has been processed.

## Alerts

On clusters where the Prometheus Operator is installed, alerts for failed
scans, findings and the health of the scanner can be set up by creating a
`PrometheusRule` as follows:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: flux-scanner
  namespace: flux-system
  labels:
    release: kube-prometheus-stack
spec:
  groups:
    - name: flux-scanner
      rules:
        - alert: FluxScannerScanFailed
          expr: |
            max by (exported_namespace, name) (
              flux_vulnerabilityscan_info{ready="False", suspended="False",
                reason!~"ScannerNotReady|ClusterNotSupported"}
            ) == 1
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: The scan of namespace {{ $labels.exported_namespace }} is failing.
        - alert: FluxScannerImagesFailed
          expr: |
            max by (exported_namespace, name) (
              flux_vulnerabilityscan_images{state="failed"}
            ) > 0
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: 'Images of namespace {{ $labels.exported_namespace }} that could not be scanned: {{ $value }}.'
        - alert: FluxScannerCriticalFindings
          expr: |
            max by (exported_namespace, name) (
              flux_vulnerabilityscan_findings{severity="critical"}
            ) > 0
          for: 10m
          labels:
            severity: critical
          annotations:
            summary: 'Critical vulnerabilities in namespace {{ $labels.exported_namespace }}: {{ $value }}.'
        - alert: FluxScannerKnownExploited
          expr: |
            max by (exported_namespace, name) (
              flux_vulnerabilityscan_findings_known_exploited
            ) > 0
          for: 10m
          labels:
            severity: critical
          annotations:
            summary: 'Known-exploited vulnerabilities in namespace {{ $labels.exported_namespace }}: {{ $value }}.'
        - alert: FluxScannerConfigNotReady
          expr: absent(flux_scannerconfig_info{ready="True"})
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: The ScannerConfig is missing or not ready.
        - alert: FluxScannerDatabaseNotReady
          expr: max(flux_scannerconfig_info{database_ready="False"}) == 1
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: A database is missing or too old, scanning is stopped.
        - alert: FluxScannerDatabaseOutdated
          expr: time() - flux_scanner_database_built_timestamp_seconds > 172800
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: The vulnerability database is older than two days.
        - alert: FluxScannerVEXSourceFailed
          expr: max(flux_scannerconfig_info{vex_source_ready="False"}) == 1
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: The VEX source of the ScannerConfig is failing.
        - alert: FluxScannerAcceptedRisksSourceFailed
          expr: max(flux_scannerconfig_info{accepted_risks_source_ready="False"}) == 1
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: The accepted-risk source of the ScannerConfig is failing.
        - alert: FluxScannerVolumeNearlyFull
          expr: |
            flux_scanner_volume_available_bytes
              / flux_scanner_volume_capacity_bytes < 0.1
          for: 10m
          labels:
            severity: warning
          annotations:
            summary: The scanner volume has less than 10% of free space.
        - alert: FluxScannerJobsBackedUp
          expr: |
            flux_scanner_sbom_jobs_queued > 0 and
              flux_scanner_sbom_jobs_running >= flux_scanner_sbom_jobs_limit
          for: 30m
          labels:
            severity: warning
          annotations:
            summary: Images have been waiting for an SBOM Job for 30 minutes.
```

What the rules leave out:

- `FluxScannerScanFailed` does not fire for a suspended scan, nor for a scan
  that waits for the scanner or runs on a cluster without image volumes. All
  scans share those two causes, which `FluxScannerConfigNotReady` and
  `FluxScannerDatabaseNotReady` report once.
- `FluxScannerCriticalFindings` does not fire for a scan whose
  `.spec.severities` leaves out `critical`.
- `FluxScannerKnownExploited` does not fire with the Trivy engine.
- `FluxScannerConfigNotReady` with several clusters in one Prometheus needs the
  cluster label in its expression, such as
  `absent(flux_scannerconfig_info{ready="True", cluster="prod"})`. Without it,
  one ready ScannerConfig hides a missing one in another cluster.
