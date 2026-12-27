---
title: VulnerabilityScan artifact
description: The ExternalArtifact published by a VulnerabilityScan and the files of its archive
---

# VulnerabilityScan artifact

A [VulnerabilityScan](vulnerabilityscan.md) publishes the findings of its namespace
as a Flux **ExternalArtifact** (`source.toolkit.fluxcd.io/v1`). The status of the
VulnerabilityScan holds the totals; the artifact holds the findings, image by image.

The artifact is a `tar.gz` archive of CSV files. It is meant to be read with
line-based tools: by people with `grep`, and by agents through the artifact tools
of the Flux MCP server.

> **Note:** this page describes the artifact as it is designed. The controller in
> this repository does not publish it yet.

## The ExternalArtifact

There is one ExternalArtifact per VulnerabilityScan, in the same namespace,
named `flux-scanner-result`:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: ExternalArtifact
metadata:
  name: flux-scanner-result
  namespace: nubis
  ownerReferences:
    - apiVersion: fluxcd.controlplane.io/v1
      kind: VulnerabilityScan
      name: flux-scanner
      uid: 6c1f4a52-0d6e-4d0b-9b1e-2f6a7c3e9d10
      controller: true
spec:
  sourceRef:
    apiVersion: fluxcd.controlplane.io/v1
    kind: VulnerabilityScan
    name: flux-scanner
    namespace: nubis
status:
  artifact:
    digest: sha256:5cf51335944d49f05210a1c351fb1a29a1379483f3bda92a5c51b8e6d0b21a50
    revision: latest@sha256:5cf51335944d49f05210a1c351fb1a29a1379483f3bda92a5c51b8e6d0b21a50
    path: externalartifact/nubis/flux-scanner-result/2410445226.tar.gz
    url: http://flux-scanner.flux-system.svc.cluster.local./externalartifact/nubis/flux-scanner-result/2410445226.tar.gz
    size: 3689
    lastUpdateTime: "2026-12-27T14:02:11Z"
  conditions:
    - type: Ready
      status: "True"
      reason: Succeeded
      message: Artifact is ready
      observedGeneration: 1
      lastTransitionTime: "2026-12-27T14:02:11Z"
```

- `.spec.sourceRef` points at the VulnerabilityScan.
- The owner reference makes the deletion of the VulnerabilityScan remove
  the ExternalArtifact. The VulnerabilityScan has a finalizer, and the controller
  removes the stored archive before the object is deleted.
- `.status.artifact.url` is the address the archive is downloaded from, inside
  the cluster. The host is the service of the controller; the one in the example
  is illustrative.
- `.status.artifact.path` is the path of the archive in the controller's storage,
  `.status.artifact.size` its size in bytes and `.status.artifact.lastUpdateTime`
  the time it was published.
- `.status.artifact.digest` is the SHA-256 digest of the archive. The same digest
  is in the `.status.inventory` of the VulnerabilityScan, next to the name of
  the archive file.
- `.status.artifact.revision` is `latest@` followed by the digest. It is derived
  from the content, so a reconciliation that finds the same findings for the same
  workloads publishes nothing new.

An ExternalArtifact named `flux-scanner-result` that the VulnerabilityScan does
not own is never overwritten. The controller leaves it alone and sets the `Ready`
condition of the VulnerabilityScan to `False`.

## Files of the archive

```text
index.csv
scan.csv
suppressed.csv
images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv
images/ghcr.io/nubis-weather/climate/5047a8649f16-linux-arm64.csv
images/ghcr.io/nubis-weather/forecast/37b3fb835898-linux-arm64.csv
images/ghcr.io/nubis-weather/nowcast/7f0c64a2e203-linux-arm64.csv
images/ghcr.io/nubis-weather/nubis/1679b085581f-linux-arm64.csv
images/ghcr.io/nubis-weather/radar/3f1572c6bb2b-linux-arm64.csv
images/ghcr.io/nubis-weather/satellite/3f5631fcc9d9-linux-arm64.csv
images/ghcr.io/nubis-weather/station/88a0bd7f3e80-linux-arm64.csv
```

| File | Holds |
|---|---|
| [`scan.csv`](#scancsv) | One line that says how the results were made |
| [`index.csv`](#indexcsv) | One line per image that the selected pods run, scanned or not |
| [`images/**/*.csv`](#image-files) | One file per scanned image, with one line per finding |
| [`suppressed.csv`](#suppressedcsv) | One line per finding that a VEX statement took out. Present only when a statement matched |

Rules common to all the files:

- Every file starts with a header line.
- A cell never holds a line break. In free text, which is the `error` and
  `impact_statement` columns, a line break becomes a space.
- A cell with a comma or a quote is quoted the CSV way.
- A list inside a cell is separated by `;`, and its entries are in alphabetical order.
  The one exception is a list of severities, which goes from `critical` down to
  `unknown`.
- The order of the lines is fixed, so the same findings always give the same bytes.

### scan.csv

The file has one line that says how the results were made.

| Column | Content |
|---|---|
| `scanner` | The scanner engine: `grype` or `trivy` |
| `version` | The version of that engine |
| `severities` | The severities selected by `.spec.severities`, separated by `;` |

```csv
scanner,version,severities
grype,0.124.0,critical;high;medium;low;unknown
```

The two engines give different counts, severities and IDs for the same image,
so a reader has to know which one made the results. The file says which
severities were selected even when the archive holds no image.

The build of the vulnerability database is not in the file. A new build arrives
about daily, and with it every artifact would get a new digest each day with
no finding changed.

### index.csv

The file has one line per image that the selected pods run, scanned or not,
sorted by image.

| Column | Content |
|---|---|
| `file` | Path of the image's file in the archive |
| `image` | Repository and digest |
| `workloads` | The [workloads](#workloads) that run the image, separated by `;` |
| `critical`, `high`, `medium`, `low`, `unknown` | Findings by severity |
| `fixed` | Findings with a fixed version |
| `kev` | Findings in the known-exploited list; empty with Trivy |
| `total` | All findings of the image, without the suppressed ones |
| `suppressed` | Findings taken out by VEX statements |
| `error` | Why the image could not be scanned; empty for a scanned image |

```csv
file,image,workloads,critical,high,medium,low,unknown,fixed,kev,total,suppressed,error
,docker.io/library/git-signer:trial,Deployment/git-signer,,,,,,,,,,image has no registry digest
images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv,docker.io/valkey/valkey@sha256:1789cb99...,Deployment/cache,2,68,94,69,0,21,0,233,1,
images/ghcr.io/nubis-weather/nubis/1679b085581f-linux-arm64.csv,ghcr.io/nubis-weather/nubis@sha256:1679b085...,Deployment/nubis,0,9,3,0,0,12,0,12,0,
```

The digests in the example are shortened; the file holds them in full.

The columns are the same in every namespace, and a count that does not apply is
blank, not zero. With `severities: [critical, high]` the valkey line becomes:

```csv
images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv,docker.io/valkey/valkey@sha256:1789cb99...,Deployment/cache,2,68,,,,6,0,70,1,
```

The three blanks are `medium`, `low` and `unknown`. The `fixed`, `kev` and `total`
columns count the critical and high findings only.

An image that could not be scanned has a line like the others, with three differences:

- `file` is empty, because there are no findings to point at.
- The counts are empty, not zero. A zero would read as "clean".
- `error` holds one line of text, cut to a fixed length.

The lines with an error add up to `.status.coverage.failed` of the VulnerabilityScan,
and the other lines to `.status.coverage.scanned`.

### Image files

A scanned image has one file, named
`images/<registry>/<repository>/<first 12 hex characters of the digest>-<os>-<arch>.csv`.
The registry is spelled as the pod reports it, such as `docker.io`.

- The path names the image, so a search result shows the registry and the
  repository without a second read of the index.
- Two digests of one repository, as during a rollout, are two files in one
  directory. Two registries with the same repository name are two directories.
- A glob such as `images/ghcr.io/nubis-weather/**` reads the images of one
  organisation.
- The name depends only on the image, so it is the same in every scan.
- The platform is always in the name. On a cluster with arm64 and amd64 nodes,
  one digest can be scanned for two platforms.
- The full digest is in the index.

The file has one line per finding, the highest risk first: findings are ordered by
risk, then by ID, package and version. With Trivy, which has no risk score, findings
are ordered by severity first.

| Column | Content |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low` or `unknown` |
| `state` | `fixed`, `not-fixed`, `wont-fix` or `unknown` |
| `id` | The ID the database gives the finding: a CVE, or an ID such as `GO-2026-7052` |
| `aliases` | Its other IDs, separated by `;` |
| `package` | Package name |
| `version` | Installed version |
| `fix` | Fixed versions, separated by `;`; empty when there is none |
| `type` | The type in the package URL, such as `deb`, `apk` or `golang` |
| `epss` | EPSS probability, in percent; empty with Trivy |
| `kev` | `kev` when the finding is in the known-exploited list, otherwise empty; always empty with Trivy |
| `risk` | Grype's risk score; empty with Trivy |
| `location` | The file in the image where the package was found |
| `workloads` | The [workloads](#workloads) that run the image, as in the index |

```csv
severity,state,id,aliases,package,version,fix,type,epss,kev,risk,location,workloads
high,wont-fix,CVE-2026-119586,,libsqlite3-0,3.46.1-7+deb13u2,,deb,1.6,,1.26,/var/lib/dpkg/status,Deployment/cache
critical,not-fixed,CVE-2026-151129,,perl-base,5.40.1-6+deb13u1,,deb,0.8,,0.74,/var/lib/dpkg/status,Deployment/cache
high,fixed,GO-2026-7052,CVE-2026-97047,stdlib,go1.27.4,1.27.5,golang,1.3,,0.94,/agent-sandbox-controller,Deployment/agent-sandbox-controller
```

The first two lines are from the Valkey image. The third is from an image of
another namespace, shown here for its alias.

Only findings of the severities selected by `.spec.severities` are in the file,
and the "negligible" severity of Grype is written as `low`. The file holds exactly
what the status counts: a search for `^critical,` returns the findings behind
`.status.summary.critical`.

### suppressed.csv

The file has one line per finding that a VEX statement took out, for the whole
namespace. A namespace where no statement matched has no `suppressed.csv`.

A line is the finding as it would have been in the image's file, with two columns
in front and two at the end:

| Column | Content |
|---|---|
| `vex` | The statement's status: `not_affected` or `fixed` |
| `justification` | The statement's justification; may be empty |
| `severity` to `workloads` | The 13 columns of an [image's file](#image-files) |
| `file` | Path of the image's file in the archive |
| `impact_statement` | The statement's impact statement; may be empty |

```csv
vex,justification,severity,state,id,aliases,package,version,fix,type,epss,kev,risk,location,workloads,file,impact_statement
not_affected,vulnerable_code_not_in_execute_path,high,wont-fix,CVE-2026-119586,,libsqlite3-0,3.46.1-7+deb13u2,,deb,1.6,,1.26,/var/lib/dpkg/status,Deployment/cache,images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv,Valkey does not use sqlite
```

- A suppressed line starts with `not_affected,` or `fixed,`, so it cannot match
  a filter on severity.
- A search by CVE across the archive still finds the finding, and the result names
  `suppressed.csv` and says why it was suppressed.
- The `fixed` in the `vex` column is the status of the VEX statement. It is not
  the `fixed` of the `state` column, which says that a fixed version exists.

## Workloads

The `workloads` column names the workloads that run an image. A workload is always
written as `Kind/name`, and it comes from the controller owner reference of the pod.

| The pod belongs to | Written as |
|---|---|
| A ReplicaSet of a Deployment | `Deployment/cache` |
| A StatefulSet or a DaemonSet | `StatefulSet/db`, `DaemonSet/agent` |
| A Job owned by a CronJob | `CronJob/backup` |
| A Job with no owner | `Job/migrate` |
| A ReplicaSet owned by a custom resource | `Rollout.argoproj.io/checkout` |
| A ReplicaSet with no owner | `ReplicaSet/name` |
| No owner, or a node, as for a static pod | `Pod/name` |
| A custom resource, directly or through a Job | `TaskRun.tekton.dev/*` |

- Every entry splits on `/` into a kind and a name, and `*` reads as "any".
- Kinds of the core, `apps` and `batch` API groups are written without a group.
  A custom kind carries its API group, as `kubectl` writes it, so the Job of
  Volcano is `Job.batch.volcano.sh/*` and never merges with a Kubernetes Job.
- A custom resource that owns pods directly, or through a Job, gets `*` as its
  name. Such an owner is usually created per run, as a Tekton TaskRun is, and its
  name would rewrite the artifact on every run.
- A custom resource that owns a ReplicaSet, as an Argo Rollout does, is written
  with its name.
- Results name the workload and not the pod, so scaling a workload does not
  change the artifact.

Known limits:

- Two pipelines that use the same image both show as `TaskRun.tekton.dev/*`.
- A Job or a pod with no owner can have a generated name. Its entry then changes
  with every run.
- A short-lived custom resource that owns a ReplicaSet, such as an Argo Rollouts
  Experiment, is written with its name, which then changes with every experiment.
- A ReplicaSet left behind by a deleted Deployment is still written as that Deployment.

## Reading the artifact

Severity and state are the first two columns of a finding, so the common filters
are prefixes of a line. With the archive unpacked in the current directory:

```sh
# What is critical and has a fix?
grep -r '^critical,fixed,' images/

# Which workloads are affected by a CVE? The aliases column makes the search
# find a finding that the database filed under another ID.
grep -r 'CVE-2026-97047' images/

# Was a finding suppressed, and why?
grep 'CVE-2026-119586' suppressed.csv

# Which images could not be scanned?
awk -F, 'NR > 1 && $1 == ""' index.csv
```

The workloads are on every line of an image's file, so the answer to "who has
this CVE" names the workloads without a second read of the index.
