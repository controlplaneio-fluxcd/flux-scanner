# flux-scanner

[Flux Scanner](https://github.com/controlplaneio-fluxcd/flux-scanner) scans the container images
that run in a Kubernetes cluster and publishes the vulnerabilities as Flux artifacts.

The chart installs the controller with the scanner engine of your choice, Grype or Trivy.

## Prerequisites

- Kubernetes 1.35 or later
- Flux v2.10 or later

The [install guide](https://github.com/controlplaneio-fluxcd/flux-scanner/blob/main/docs/install.md#prerequisites)
lists what the nodes, the storage and the network need.

## Install with Flux

Add this HelmRelease to the manifests Flux reconciles:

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

The release must be named `flux-scanner`, and a cluster can have only one.

To run a first scan, see the
[install guide](https://github.com/controlplaneio-fluxcd/flux-scanner/blob/main/docs/install.md#run-a-first-scan).

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/os","operator":"In","values":["linux"]}]}]}}}` | Set affinity rules for scheduling the controller pod. |
| commonAnnotations | object | `{}` | Add annotations to chart resources and the controller pod, except for the CRDs. |
| commonLabels | object | `{}` | Add labels to chart resources and the controller pod, except for the CRDs. |
| config | object | `{}` | Set the cluster-wide scanning settings in the ScannerConfig spec. |
| engine | string | `""` | Choose the scanner engine, `grype` or `trivy`. Required. |
| extraArgs | list | `[]` | Pass additional command-line arguments to the controller. |
| image.repository | string | `"ghcr.io/controlplaneio-fluxcd/flux-scanner"` | Set the controller image repository. |
| image.tag | string | `""` | Override the controller image tag, which defaults to the chart's app version. |
| imagePullPolicy | string | `"IfNotPresent"` | Set the image pull policy for the controller, scanner and SBOM Jobs. |
| imagePullSecrets | list | `[]` | Use these Secrets to pull images for the controller pod. |
| logLevel | string | `""` | Override the controller log level, which defaults to `info`. |
| networkPolicy.create | bool | `true` | Create a NetworkPolicy that controls access to the controller pod. |
| networkPolicy.ingress.namespaces | list | `[]` | Allow pods in these namespaces to read the scan results, in addition to the release namespace. |
| nodeSelector | object | `{}` | Place the controller pod on nodes with these labels. |
| podMonitor.create | bool | `false` | Create a PodMonitor for Prometheus to scrape controller metrics. |
| podMonitor.interval | string | `"30s"` | Set how often Prometheus scrapes controller metrics. |
| podMonitor.labels | object | `{}` | Label the PodMonitor so your Prometheus instance can select it. |
| podSecurityContext | object | `{"fsGroup":65532,"fsGroupChangePolicy":"OnRootMismatch"}` | Set the security context for the controller pod. On OpenShift, the default `fsGroup` is left out. |
| priorityClassName | string | `""` | Assign a priority class to the controller pod. |
| rbac.createAggregation | bool | `true` | Grant the Kubernetes view, edit and admin roles access to VulnerabilityScans. |
| resources | object | `{"limits":{"cpu":"2000m","memory":"1Gi"},"requests":{"cpu":"10m","memory":"64Mi"}}` | Set the resource requests and limits for the controller container. |
| sbom.imagePullSecrets | list | `[]` | Use these Secrets to pull images for SBOM Jobs. |
| scanner.image.repository | string | `""` | Override the scanner image repository, which defaults to `ghcr.io/controlplaneio-fluxcd/flux-scanner-<engine>`. |
| scanner.image.tag | string | `""` | Override the scanner image tag, which defaults to the chart's app version. |
| scanner.resources | object | `{"limits":{"cpu":"2000m","memory":"2Gi"},"requests":{"cpu":"100m","memory":"512Mi"}}` | Set the resource requests and limits for the scanner container. |
| storage.annotations | object | `{}` | Annotate the volume claim, for example with `helm.sh/resource-policy: keep` to keep it on uninstall. |
| storage.className | string | `nil` | Select a storage class for the scanner volume or leave it unset for the cluster default. |
| storage.size | string | `"30Gi"` | Request this much storage for the scanner volume. |
| tolerations | list | `[]` | Allow the controller pod to run on nodes with matching taints. |
| uploadTLS.enabled | bool | `false` | Secure SBOM uploads with TLS using cert-manager. |
| uploadTLS.issuerRef | object | `{}` | Choose an existing certificate issuer or leave this empty to create a self-signed CA. |
