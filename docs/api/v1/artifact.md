---
title: VulnerabilityScan artifact
description: The ExternalArtifact published by a VulnerabilityScan and the files of its archive
---

# VulnerabilityScan artifact

A [VulnerabilityScan](vulnerabilityscan.md) publishes the findings of its namespace
as a Flux **ExternalArtifact**. The cluster must have Flux's source-controller
with the `ExternalArtifact` kind (`source.toolkit.fluxcd.io/v1`). If the kind is
missing, the VulnerabilityScan reports `Ready=False` with reason `ReconciliationFailed`
and the message `failed to publish the scan result:` followed by the API error.

The status of the VulnerabilityScan holds the totals; the artifact holds the
findings, image by image, and describes each vulnerability once.

The artifact is a `tar.gz` archive of CSV files, in a format optimised for agentic
triage and remediation. An AI agent searches the files through the artifact tools
of the Flux MCP server and reads only the lines that a question needs, even in a
namespace with thousands of CVEs. People read the same files with `grep`.

## The ExternalArtifact

There is one ExternalArtifact per VulnerabilityScan, in the same namespace,
named `flux-scanner-result`:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: ExternalArtifact
metadata:
  name: flux-scanner-result
  namespace: apps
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
    namespace: apps
status:
  artifact:
    digest: sha256:5cf51335944d49f05210a1c351fb1a29a1379483f3bda92a5c51b8e6d0b21a50
    revision: latest@sha256:5cf51335944d49f05210a1c351fb1a29a1379483f3bda92a5c51b8e6d0b21a50
    path: externalartifact/apps/flux-scanner-result/2410445226.tar.gz
    url: http://flux-scanner.flux-system.svc.cluster.local./externalartifact/apps/flux-scanner-result/2410445226.tar.gz
    size: 3689
    lastUpdateTime: "2026-12-27T14:02:11Z"
    metadata:
      fluxcd.controlplane.io/contentDigest: sha256:73af0fe77b66637fe862f897a426bb7d818319bd0105dd2a86b6cd4bc7fcb292
  conditions:
    - type: Ready
      status: "True"
      reason: Succeeded
      message: Artifact is ready
      observedGeneration: 1
      lastTransitionTime: "2026-12-27T14:02:11Z"
```

- `.spec.sourceRef` points at the VulnerabilityScan.
- When the VulnerabilityScan is deleted, its ExternalArtifact and its archives are
  deleted with it.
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
  from the content, so a reconciliation that changes none of the files publishes
  nothing new.
- `.status.artifact.metadata["fluxcd.controlplane.io/contentDigest"]` identifies
  the CSV contents before compression. Use `.status.artifact.digest` to verify a download.

The `flux-scanner` Service serves the archive on port 80, without authentication.
The install allows archive reads from the controller's namespace. If the UI or the
MCP server runs elsewhere, add its namespace to the artifact ingress rule.

A `flux-scanner-result` that the VulnerabilityScan does not own is left untouched,
and the VulnerabilityScan's `Ready` condition is `False`.

## Files of the archive

```text
index.csv
scan.csv
suppressed.csv
accepted.csv
resolved.csv
vulnerabilities.csv
images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv
images/ghcr.io/nubis-weather/climate/5047a8649f16-linux-arm64.csv
images/ghcr.io/nubis-weather/forecast/37b3fb835898-linux-arm64.csv
images/ghcr.io/nubis-weather/nowcast/7f0c64a2e203-linux-arm64.csv
images/ghcr.io/nubis-weather/nubis/1679b085581f-linux-arm64.csv
images/ghcr.io/nubis-weather/radar/3f1572c6bb2b-linux-arm64.csv
images/ghcr.io/nubis-weather/satellite/3f5631fcc9d9-linux-arm64.csv
images/ghcr.io/nubis-weather/station/88a0bd7f3e80-linux-arm64.csv
```

- [`scan.csv`](#scancsv): One line that says how the results were made.
- [`index.csv`](#indexcsv): One line per image that the selected pods run,
  scanned or not.
- [`images/**/*.csv`](#image-files): One file per image with results, including
  unsupported images, with one line per finding.
- [`suppressed.csv`](#suppressedcsv): One line per finding that a VEX statement
  suppressed. Present only when a statement matched.
- [`accepted.csv`](#acceptedcsv): One line per accepted finding, with its expiry
  and reason. Present only when it has lines.
- [`resolved.csv`](#resolvedcsv): One line per finding that is no longer found,
  with the day and the reason. Present only when it has lines.
- [`vulnerabilities.csv`](#vulnerabilitiescsv): One line per vulnerability, with
  its description. Present only when it has lines.

Rules common to all the files:

- Every file starts with a header line.
- A cell never holds a line break. In free text, a line break becomes a space.
  So does any other control character, such as a tab. Spaces around the text
  of a cell are removed.
- A cell with a comma or a quote is quoted, as in standard CSV.
- A list inside a cell is separated by `;`, and its entries are in alphabetical order.
  The one exception is a list of severities, which goes from `critical` down to
  `unknown`.
- Alphabetical order compares text byte by byte, here and in the order of the
  lines. An upper-case letter comes before a lower-case one, and a number is
  compared as text: `1.26.12` comes before `1.3.0`, and `CVE-2026-154740` before
  `CVE-2026-97047`. An entry is in a list once, and a `;` inside an entry is
  written as a space.
- The order of the lines is fixed, so the same findings always give the same bytes.

### scan.csv

The file has one line that says how the results were made. Its columns, in
order:

- `scanner`: The scanner engine: `grype` or `trivy`.
- `version`: The version of that engine.
- `severities`: The severities selected by `.spec.severities`, separated by `;`.

```csv
scanner,version,severities
grype,0.124.0,critical;high;medium;low;unknown
```

The two engines give different counts, severities and IDs for the same image, so
the file always names the engine and its version. During an engine upgrade,
`version` lists the versions that produced the findings, separated by `;`.

### index.csv

The file has one line per image that the selected pods run, scanned or not,
sorted by image. An image that runs on two platforms has two lines, sorted by
operating system and then by architecture.

An image has one line, whichever way the pods write its reference. The `image`
column holds its [name](#image-names), which is `<registry>/<repository>@<digest>`.

The columns of the index, in order:

- `file`: Path of the image's file in the archive.
- `image`: The [name](#image-names) of the image: registry, repository and
  digest.
- `platform`: Operating system and architecture, such as `linux/arm64`; empty
  when not known.
- `distribution`: Linux distribution of the image and its release, such as
  `debian 13.1`; empty when the scanner cannot name one or the image could not
  be scanned.
- `distribution_eol`: Day the distribution release reaches its end of life,
  such as `2027-05-01`; empty when the scanner has no date for it.
- `workloads`: The [workloads](#workloads) that run the image, separated by `;`.
- `critical`, `high`, `medium`, `low`, `unknown`: Findings by severity.
- `fixed`: Findings with a fixed version, which are the lines with a `fix`
  column that is not empty.
- `kev`: Findings in the known-exploited list; empty with Trivy.
- `total`: Active findings of the image, excluding suppressed and accepted findings.
- `suppressed`: Findings suppressed by VEX statements.
- `accepted`: Findings covered by accepted risks.
- `unsupported_os`: Distribution whose OS packages the scanner could not match,
  such as `gentoo 2.14`; otherwise empty.
- `error`: Why the image could not be scanned; empty for a scanned image.

```csv
file,image,platform,distribution,distribution_eol,workloads,critical,high,medium,low,unknown,fixed,kev,total,suppressed,accepted,unsupported_os,error
,docker.io/library/git-signer:trial,,,,Deployment/git-signer,,,,,,,,,,,,image has no registry digest
images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv,docker.io/valkey/valkey@sha256:1789cb99...,linux/arm64,debian 13.1,2030-06-30,Deployment/cache,2,68,94,69,0,21,0,233,1,1,,
images/ghcr.io/nubis-weather/nubis/1679b085581f-linux-arm64.csv,ghcr.io/nubis-weather/nubis@sha256:1679b085...,linux/arm64,alpine 3.22.2,2027-05-01,Deployment/nubis,0,9,3,0,0,12,0,12,0,0,,
```

The digests in the example are shortened; the file holds them in full.

The columns are the same in every namespace, and a count that does not apply is
blank, not zero. With `severities: [critical, high]` the valkey line becomes:

```csv
images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv,docker.io/valkey/valkey@sha256:1789cb99...,linux/arm64,debian 13.1,2030-06-30,Deployment/cache,2,68,,,,6,0,70,1,1,,
```

The three blanks are `medium`, `low` and `unknown`. The `fixed`, `kev` and `total`
columns count the critical and high findings only.

The `distribution` column holds the name and the release of the image's Linux
distribution, as the scanner engine writes them. The name is the one in the
package URLs of the image's OS packages, such as `debian` in
`pkg:deb/debian/tar`, so it can be copied into a
[VEX statement](../../vex.md) or an [accepted risk](../../accepted-risks.md).

The two engines write some distributions differently: Amazon Linux is `amzn`
with Grype and `amazon` with Trivy. The release can differ too.

The column is empty for an image without a distribution, such as a static
binary on `scratch`, and for one whose distribution the scanner cannot name.

The `distribution_eol` column holds the day, in UTC, on which the release stops
getting security updates. While the day is ahead, it says how long there is to
move the image to a newer release. Once it has passed, scans report the
[`END-OF-LIFE`](#end-of-life) finding, and the date stays in the column.

To list the images whose distribution ends in the first half of 2027:

```shell
grep -E ',2027-0[1-6]-[0-9]{2},' index.csv
```

The engines take the dates from different lists. Ubuntu 26.04 ends on
`2031-05-29` with Grype and on `2031-05-31` with Trivy, and Debian 13 ends on
`2030-06-30` with Grype and has no date with Trivy. An empty cell means the
engine has no date for the release, not that the release has no end.

An image that could not be scanned has a line like the others, with three differences:

- `file` is empty, because there are no findings to point at.
- The counts are empty, not zero. A zero would read as "clean".
- `error` holds one line of text, cut to 256 characters.

An image that could not be identified from its pod holds
[the reason](vulnerabilityscan.md#images-that-cannot-be-scanned) in the `error`
column, such as `container has not started`.

An image whose platform is not supported, whose SBOM Job failed, or whose SBOM
the scanner engine failed on, holds
[the sentence of the failure](vulnerabilityscan.md#images-whose-scan-failed) in
the `error` column, such as `SBOM job was killed for using more memory than its
limit`.

An image whose results cannot be given a [file](#image-files) is written the same
way, and its findings are in no count. The `error` column says which it is:

- `image reference is not valid`: the image has a reference that is not the
  [name of an image](#image-names).
- `image reference has no digest`: the image has a name and no digest.
- `image digest is not a sha256 or sha512 digest`: the image has a digest that
  is not one of the two, in lower-case hex and in full.
- `image name cannot be used as a file path`: the image has a registry of more
  than 255 characters, or one that counts as a registry only because of an
  upper-case letter, as `Team` in `Team/app`.
- `image platform cannot be used as a file name`: the image has an operating
  system, an architecture or a variant that is not 1 to 32 lower-case letters,
  digits and `_`.
- `file name is taken by another image`: the image would get the file of an
  image that comes before it in the index.

The `image` column of a line with an error holds the name and the digest of the
image when the digest is known. Otherwise it holds the image of the pod's spec,
with its registry and its repository written in full, such as
`docker.io/library/git-signer:trial`. A digest in the spec is written in place of
the tag.

The `fixed` column counts the fixed versions and not the `fixed` state. The two
differ when the scanner knows a fixed version and gives the finding another
state, or the `fixed` state and no version.

An image with a value in `unsupported_os` has **no findings of its OS packages**.
It still has a file and counts for its other findings, for example those of a
Go binary. A zero in `total` does not establish that its OS packages are clean.
These lines add up to `.status.coverage.unsupported`, the lines with an error
to `.status.coverage.failed`, and the rest to `.status.coverage.scanned`.

### Image names

The reference of an image comes from a pod. It is read as the container runtime
reads it, and every spelling of an image gives one name,
`<registry>/<repository>@<digest>`:

- `docker.io/valkey/valkey@sha256:1789cb99...` is named
  `docker.io/valkey/valkey@sha256:1789cb99...`
- `docker.io/valkey/valkey:9.2.2@sha256:1789cb99...` is named
  `docker.io/valkey/valkey@sha256:1789cb99...`
- `busybox:1.37@sha256:88a0bd7f...` is named
  `docker.io/library/busybox@sha256:88a0bd7f...`
- `team/app@sha256:5047a864...` is named `docker.io/team/app@sha256:5047a864...`
- `registry-1.docker.io/team/app@sha256:5047a864...` is named
  `docker.io/team/app@sha256:5047a864...`
- `GHCR.io/nubis-weather/nubis@sha256:1679b085...` is named
  `ghcr.io/nubis-weather/nubis@sha256:1679b085...`

- A tag is ignored. The digest names the image.
- A reference without a registry is a Docker Hub image, under `docker.io`, and
  an official image of Docker Hub is under `library`.
- The names `index.docker.io` and `registry-1.docker.io` are Docker Hub too,
  and are written as `docker.io`.
- The registry is written in lower case. It is a host name or an IP address,
  with an optional port, of at most 255 characters.
- The repository is one or more segments separated by `/`, of at most 255
  characters together. A segment is made of lower-case letters and digits, which
  can be separated by one `.`, one or two `_`, or any number of `-`.
- The digest is a `sha256` or a `sha512` digest.

The name is in the `image` column of the index, and the registry and the
repository are the directory of the image's file.

A reference with anything else gets no name and no file, and the image has an
[error in the index](#indexcsv): a `..` segment, an empty segment, an upper-case
letter in the repository, a digest on its own, or a scheme in front, as in
`docker://docker.io/valkey/valkey@sha256:1789cb99...`.

### Image files

A scanned image has one file, named
`images/<registry>/<repository>/<first 12 hex characters of the digest>-<os>-<arch>.csv`.
The registry and the repository are those of the [name](#image-names) of the image.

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

Of two images that would get the same file, only the one that comes first in the
index has it. This happens with two digests of one repository that start with the
same 12 characters.

The file has one line per finding. `END-OF-LIFE`, when present, comes first.
The remaining findings are ordered by risk (highest first), then by ID, package
and version. With Trivy, which has no risk score, they are ordered by severity first.

A finding without a risk score comes after the findings that have one.

The columns of an image's file, in order:

- `severity`: `critical`, `high`, `medium`, `low` or `unknown`.
- `state`: `fixed`, `not-fixed`, `wont-fix` or `unknown`.
- `id`: The ID the database gives the finding: a CVE, or an ID such as
  `GO-2026-7052`.
- `aliases`: Its other IDs, separated by `;`; never the one of the `id` column.
- `package`: Package name.
- `version`: Installed version.
- `fix`: Fixed versions, separated by `;`; empty when there is none.
- `type`: The type in the package URL, such as `deb`, `apk` or `golang`.
- `epss`: EPSS probability, in percent; empty with Trivy.
- `kev`: `kev` when the finding is in the known-exploited list, otherwise empty;
  always empty with Trivy.
- `risk`: Grype's risk score; empty with Trivy.
- `location`: The file in the image where the package was found.
- `workloads`: The [workloads](#workloads) that run the image, as in the index.
- `published_date`: The UTC day the vulnerability was published, or empty when
  the engine's database has no date. The two engines can give different days
  for the same vulnerability.
- `first_seen`: The UTC day the finding was [first found](#when-a-finding-keeps-its-date)
  in this image repository of the namespace.

```csv
severity,state,id,aliases,package,version,fix,type,epss,kev,risk,location,workloads,published_date,first_seen
critical,not-fixed,CVE-2026-151129,,perl-base,5.40.1-6+deb13u1,,deb,0.82,,0.74,/var/lib/dpkg/status,Deployment/cache,2026-12-14,2026-12-26
high,wont-fix,CVE-2026-154740,,libsqlite3-0,3.46.1-7+deb13u2,,deb,0.55,,0.44,/var/lib/dpkg/status,Deployment/cache,2026-12-17,2026-12-26
high,fixed,GO-2026-7052,CVE-2026-97047,stdlib,go1.24.3,1.26.12,golang,1.25,,0.94,/home/app/podinfo,Deployment/podinfo,2026-12-08,2026-12-26
```

The third line is from another image and shows a finding with an alias.

The `epss` and `risk` columns hold a number rounded to two decimals and written
without zeros at the end: `1.6`, `1.26`, `12` and `0`. An empty cell means that
the scanner has no score for the finding, which is not a score of `0`.

Only findings of the severities selected by `.spec.severities` are in the file,
and the "negligible" severity of Grype is written as `low`. The file holds exactly
what the status counts: a search for `^critical,` returns the findings behind
`.status.findings.critical.count`.

Both engines leave out the vulnerabilities of the Linux kernel on its header
packages, such as `linux-libc-dev`, `linux-headers-*`, `linux-kbuild-*` and
`kernel-headers`, because those packages hold no kernel code that runs.

#### When a finding keeps its date

A finding keeps its `first_seen` date across the tags, digests, platforms and
workloads of an image repository, and when its package is upgraded. The date
is recorded also while the finding is suppressed, accepted or its severity is not selected.

A new date starts when:

- the image moves to another registry or repository;
- the finding returns after 90 days of scans that did not find it;
- the VulnerabilityScan is deleted and created again, or the volume of the
  controller is lost.

#### End of life

When the scanner reports a distribution release past its end of life, the
image has one finding with ID `END-OF-LIFE`, severity `critical` and state
`wont-fix`. The `package` and `version` are the distribution and its release,
for example `debian` and `10`. There is no fix, advisory alias, package type,
location, risk data or publication date. The day the release ended is in the
`distribution_eol` column of [`index.csv`](#indexcsv).

A VEX statement naming `END-OF-LIFE` with the image as its product moves this
line to `suppressed.csv`, where it comes first among the suppressed findings of
that image. An accepted risk naming `END-OF-LIFE` for the image moves the active
finding to `accepted.csv`. Leaving `critical` out of `.spec.severities` excludes
it from all files and counts.

### suppressed.csv

The file has one line per finding that a VEX statement suppressed, for the whole
namespace. A namespace where no statement matched has no `suppressed.csv`.

Findings of the severities that `.spec.severities` leaves out are not in this file
either, so a namespace where the statements matched only such findings has no
`suppressed.csv`. The number of lines after the header is
`.status.findings.suppressed`.

The lines follow the order of the index, image by image. The lines of an image
are in the order they would have in the image's file.

The columns of `suppressed.csv`, in order:

- `vex`: The statement's status: `not_affected` or `fixed`.
- `justification`: The statement's justification; may be empty.
- `severity` to `workloads`: The first 13 columns of an [image's file](#image-files).
- `file`: Path of the image's file in the archive.
- `document`: Path of the OpenVEX document in the artifact of the
  [VEX source](scannerconfig.md#vex); empty for an inline statement.
- `impact_statement`: The statement's impact statement; may be empty.
- `published_date` and `first_seen`: The last two columns of an image's file.

```csv
vex,justification,severity,state,id,aliases,package,version,fix,type,epss,kev,risk,location,workloads,file,document,impact_statement,published_date,first_seen
not_affected,vulnerable_code_not_in_execute_path,high,wont-fix,CVE-2026-154740,,libsqlite3-0,3.46.1-7+deb13u2,,deb,0.55,,0.44,/var/lib/dpkg/status,Deployment/cache,images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv,,Valkey does not use SQLite.,2026-12-17,2026-12-26
```

- A suppressed line starts with `not_affected,` or `fixed,`, so it cannot match
  a filter on severity.
- A search by CVE across the archive still finds the finding, and the result names
  `suppressed.csv` and says why it was suppressed.
- The `fixed` in the `vex` column is the status of the VEX statement. It is not
  the `fixed` of the `state` column, which says that a fixed version exists.

### accepted.csv

This file lists the findings covered by [accepted risks](scannerconfig.md#accepted-risks),
in the same order as `suppressed.csv`. A finding suppressed by VEX stays in
`suppressed.csv`. Only selected severities count: the number of lines after the
header is `.status.findings.accepted`.

- `expires`: When the acceptance ends, in RFC 3339 UTC. If several entries apply,
  the one ending last is shown.
- `severity` to `workloads`: The first 13 columns of an [image's file](#image-files).
- `file`: Path of the image's file in the archive.
- `document`: Path of the accepted-risk document in the source artifact.
- `author`: Who accepted the risk.
- `timestamp`: When the acceptance began, in RFC 3339 UTC.
- `reason`: Why the risk was accepted.
- `published_date` and `first_seen`: The last two columns of an image's file.

```csv
expires,severity,state,id,aliases,package,version,fix,type,epss,kev,risk,location,workloads,file,document,author,timestamp,reason,published_date,first_seen
2027-02-01T00:00:00Z,high,not-fixed,CVE-2026-148636,,perl-base,5.40.1-6+deb13u1,,deb,1.1,,0.83,/var/lib/dpkg/status,Deployment/cache,images/docker.io/valkey/valkey/1789cb9924bd-linux-arm64.csv,security/accepted-risks/apps.json,platform-team@example.org,2026-12-31T10:00:00Z,Debian 13 has no fixed perl-base yet.,2026-12-09,2026-12-26
```

At expiry, a finding still present returns to its image's file with its original
`first_seen`.

### resolved.csv

This file lists the findings that are no longer found in any running image of
their repository, for the whole namespace. It says when each one went away,
whether the images or only the scanner's data changed, and when it was first
found. Its columns, in order:

- `resolved`: The UTC day of the first scan that covered every running image of
  the repository and did not find the finding.
- `reason`: What changed in the repository.
  - `image`: The running images changed: an update, or an image that was added
    or no longer runs. This is the reason also when the scanner's data changed
    at the same time.
  - `data`: The same images run and the scanner no longer reports the finding,
    as when its advisory is withdrawn or corrected, or the scanner is upgraded.
    Nothing was fixed in the image.
- `severity`: The severity when the finding was last found, the highest if the
  images differed.
- `id`: The ID the finding was last reported under.
- `aliases`: The CVE of the finding when `id` is not one; empty when it has none
  or several. Other aliases are not listed, so search by the CVE.
- `package` and `type`: As in an [image's file](#image-files).
- `first_seen`: The UTC day the finding was [first found](#when-a-finding-keeps-its-date).
  The days from `first_seen` to `resolved` are about how long it was open.
- `repository`: The image repository, without tag or digest.

```csv
resolved,reason,severity,id,aliases,package,type,first_seen,repository
2027-01-01,image,high,CVE-2025-31498,,c-ares,apk,2027-01-01,ghcr.io/stefanprodan/podinfo
2027-01-01,image,critical,GO-2025-3563,CVE-2025-22871,stdlib,golang,2027-01-01,ghcr.io/stefanprodan/podinfo
```

The lines are in order of `resolved`, newest first, then of repository, ID,
package and type. Only selected severities are listed. A search for a day at the
end of a line finds `first_seen` in the other files and never matches this one.

A finding leaves the report without being listed here when the scanner cannot
tell that it is gone:

- **No image of its repository runs:** a Deployment scaled to zero, a CronJob
  between two runs, a workload that was deleted or moved to another repository.
- **An image of its repository was not fully scanned:** it has an `error` or a
  value in `unsupported_os` in the [index](#indexcsv). The finding is listed by
  the first scan without such an image. For `unsupported_os`, that scan has to
  come within 90 days of scans.

A finding that a VEX statement suppresses or an accepted risk covers is still
found, so it is in `suppressed.csv` or `accepted.csv` and not here.

When the scanner is changed to the other engine, the findings that only the
first engine reported are not listed: the two engines report different findings
for the same image.

An `END-OF-LIFE` line says that the image left that release. The new release can
be past its end of life too: look for `END-OF-LIFE` in the image's file.

A finding that is found again leaves the file and keeps its `first_seen`. A
line stays for 90 days of scans after the finding was last found, not after
`resolved`. The file starts again when the VulnerabilityScan is deleted and
created again, or the volume of the controller is lost.

### vulnerabilities.csv

This file says what each vulnerability is. It has one line per ID of the image
files, `suppressed.csv` and `accepted.csv`, sorted by ID, and none for `END-OF-LIFE`.
An ID that is only in `resolved.csv` has no line.

- `id`: The ID, as on the finding lines.
- `aliases`: The other IDs of the vulnerability, as on the finding lines.
- `severity`: The highest severity of the lines of this ID in the archive. A
  finding line of one package can have a lower one.
- `cvss`: The CVSS base score, from `0.0` to `10.0`.
- `cvss_vector`: The CVSS vector the score is computed from. Metrics other than
  the base ones, such as the exploit maturity, are kept in the vector and do not
  change the score.
- `title`: A one-line title; empty with Grype.
- `description`: What the vulnerability is. A text longer than 4,000 characters
  is cut there and ends with `…`.
- `url`: A page about the vulnerability.

Apart from `id` and `severity`, a cell is empty when the engine's database has no
value for it. The severity is the engine's, often the rating of a distribution,
and the score is NVD's when NVD has one, so a `low` beside a `9.8` is possible.

```csv
id,aliases,severity,cvss,cvss_vector,title,description,url
CVE-2026-154740,,high,8.5,CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X,,"SQLite through 3.55.0 built with FTS5 contains a heap buffer overflow vulnerability in fts5MergePrefixLists() that allows attackers to write past buffer bounds by supplying crafted FTS5 indexes. Attackers can provide a malicious database file or execute SQL building a malformed index, then trigger a prefix MATCH query to achieve code execution in the host process.",https://security-tracker.debian.org/tracker/CVE-2026-154740
GO-2026-7052,CVE-2026-97047,high,7.5,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H,,"A malicious backend returning a very large number of trailers could cause excessive consumption in ReverseProxy, due to inefficient trailer deduplication in the net/http server. The server now handles deduplication of large numbers of trailers more efficiently.",https://go.dev/cl/862201
```

## Workloads

The `workloads` column names the workloads that run an image. A workload is always
written as `Kind/name`, and it comes from the controller owner reference of the pod.

- A ReplicaSet of a Deployment: `Deployment/cache`.
- A StatefulSet or a DaemonSet: `StatefulSet/db`, `DaemonSet/agent`.
- A Job owned by a CronJob: `CronJob/backup`.
- A Job with no owner: `Job/migrate`.
- A ReplicaSet owned by a custom resource: `Rollout.argoproj.io/checkout`.
- A ReplicaSet with no owner: `ReplicaSet/name`.
- No owner, or a node, as for a static pod: `Pod/name`.
- A custom resource, directly or through a Job: `TaskRun.tekton.dev/*`.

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
- A change of the owner of a Job or of a ReplicaSet, such as a CronJob deleted
  while its Jobs are kept, can take more than an hour to show.
- A pod that points at a Job or a ReplicaSet that cannot be read, because it is
  gone or because the owner reference of the pod is wrong, is written with that
  owner: `Job/name`, `ReplicaSet/name`.

## Reading the artifact

Severity and state are the first two columns of a finding, so the common filters
are prefixes of a line. With the archive unpacked in the current directory:

```sh
# What is critical and has a fix?
grep -r '^critical,fixed,' images/

# Which workloads are affected by a CVE? The aliases column makes the search
# find a finding that the database filed under another ID.
grep -r 'CVE-2026-97047' images/

# What is a vulnerability about? Search by the ID or an alias of the finding.
grep -w 'CVE-2026-97047' vulnerabilities.csv

# Which findings have a vulnerability published in December 2026?
grep -rE ',2026-12-[0-9]{2},[0-9-]+$' images/

# What first appeared on December 26, including suppressed and accepted findings?
grep -r ',2026-12-26$' .

# Which findings have been open since before December 2026?
find images -name '*.csv' -type f -exec awk -F, 'FNR > 1 && $NF < "2026-12-01"' {} +

# Was a finding suppressed, and why?
grep 'CVE-2026-154740' suppressed.csv

# Which accepted risks expire in February 2027?
grep '^2027-02-' accepted.csv

# What was resolved in January 2027?
grep '^2027-01-' resolved.csv

# Which critical findings went away when the images changed?
grep -E '^[0-9-]+,image,critical,' resolved.csv

# In which repositories was a CVE resolved, and when?
grep -w 'CVE-2025-22871' resolved.csv

# Who accepted this finding, and why?
grep -w 'CVE-2026-148636' accepted.csv

# Which images could not be scanned?
awk -F, 'NR > 1 && $1 == ""' index.csv
```

The workloads are on every line of an image's file, so the answer to "who has
this CVE" names the workloads without a second read of the index.

An agent connected to the [Flux MCP Server](https://fluxoperator.dev/mcp-server/)
running in the cluster reads the same files without a download. It passes the
`flux-scanner-result` ExternalArtifact of the namespace to `list_flux_artifact_files`
to see the files, and to `read_flux_artifact_files` to read or search them. The
`grep` option of that tool takes the expressions above, such as `^critical,fixed,`,
and `paths` set to `images/**` keeps the search to the image files.
