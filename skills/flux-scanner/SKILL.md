---
name: flux-scanner
description: Answer questions about the vulnerabilities of the container images running in a Kubernetes cluster from the Flux Scanner reports, read through the Flux MCP Server, and write the OpenVEX statements and accepted risks that change what a report counts. Use for any security question about what is deployed, such as what is vulnerable in a cluster or a namespace, which workloads have a CVE, what to patch first, what is new or was fixed since last week, or which images are end of life or were not scanned, and whenever a finding on a running image should be ignored, suppressed, accepted until a date or counted again, even when Flux Scanner is not named. Also use for the VulnerabilityScan and ScannerConfig kinds. Not for auditing the dependencies of a source repository (npm audit, govulncheck), explaining a CVE with no cluster in question, or debugging Flux itself.
license: AGPL-3.0
compatibility: Requires flux-operator-mcp v0.66 or later, running in the cluster
---

# Flux Scanner

Flux Scanner scans the images that run in a namespace and publishes one
report per namespace as CSV files. You read the reports with the Flux MCP
Server.

## Where things are

- `VulnerabilityScan/<namespace>/flux-scanner`
  (`fluxcd.controlplane.io/v1`): one per scanned namespace. Its status has
  the counts and what was covered.
- `ExternalArtifact/<namespace>/flux-scanner-result`
  (`source.toolkit.fluxcd.io/v1`): the report of that namespace. Read it
  with `list_flux_artifact_files` and `read_flux_artifact_files`.
- `ScannerConfig/flux-scanner` (`fluxcd.controlplane.io/v1`): one for the
  cluster, in the controller's namespace, usually `flux-system`. Its spec
  names the sources of the VEX documents and the accepted risks
  (`.spec.vex.sourceRef`, `.spec.acceptedRisks.sourceRef`), which the same
  two tools read, and its conditions say whether they were applied.

The two artifact tools exist only when the MCP server runs in the cluster.
Without them you have the counts of the status and no findings.

## Read a report

Start with the status of the VulnerabilityScan, then read only the files the
question needs from the ExternalArtifact. `read_flux_artifact_files` takes
several `paths` and a `grep` expression, so search the image files instead of
reading them whole. With `grep`, set `context` to 0, or each match brings the
lines around it.

An answer holds about 32 KiB. When it reports `truncated` or `omitted` it
is not complete: narrow `paths` or the expression. Take totals from the
status and `index.csv`, not from counting the lines of a search.

| File | What it answers |
| --- | --- |
| `scan.csv` | Which engine made the report (`grype` or `trivy`) and which severities are in it |
| `index.csv` | One line per image: its distribution and when that reaches its end of life, workloads, counts, and the path of its file in `file` |
| `images/**/*.csv` | The findings of one image, most urgent first |
| `vulnerabilities.csv` | One line per vulnerability ID: severity, CVSS score and vector, description, URL |
| `suppressed.csv` | Findings a VEX statement suppressed |
| `accepted.csv` | Findings an accepted risk covers |
| `resolved.csv` | Findings that are no longer found: the day, and whether the image changed or only the scanner's data |

These last three files exist only when something is in them. Each line of
`suppressed.csv` and `accepted.csv` has its decision: the status,
justification and impact statement of the VEX statement, or the author,
time, reason and end date of the accepted risk, and the path of the
document. Open a document only for the author and the time of a VEX
statement: the report has the rest.

A finding line starts with `severity,state,id,aliases,package,version,fix`,
so the common searches are prefixes over `images/**`: `^critical,fixed,`
finds what is critical and has a fix. Every finding line carries its
workloads, and the path of the file names the image, so one search over
`images/**` for an ID answers "who runs this".

To rank or filter by CVSS, search `vulnerabilities.csv`, where the columns
are `id,aliases,severity,cvss,cvss_vector,...`, then look the IDs up in
`images/**` for the packages, fixes and workloads. An ID found in no image
file is suppressed or accepted. `END-OF-LIFE` is not in this file.

**What to fix first.**

1. Read the VulnerabilityScan, then `scan.csv`, `index.csv`,
   `suppressed.csv` and `accepted.csv` in one call. The paths of the image
   files are in `index.csv`, so there is no need to list the files. A path
   reported as `unmatched` is a file that does not exist.
2. In the files of the images asked about, take `,END-OF-LIFE,` first:
   that image has to move to a supported release, and updating its OS
   packages does not replace that. Then the known-exploited findings
   (`,kev,`, Grype only), then `^(critical|high),fixed,`.
3. Group by image and package: one update often clears many lines, and the
   update is what someone can act on.
4. Look up the few IDs you will name in `vulnerabilities.csv`.
5. Say what has no fix, and whether it is a candidate for a VEX statement
   or a risk to accept.
6. In `accepted.csv`, point out a line that has `kev`, or a fix that its
   `reason` does not account for, and one that is about to end: the team
   may have to decide again.

What the team already decided is in `suppressed.csv` and `accepted.csv`:
this needs neither the ScannerConfig nor its documents.

**What is new.** `latestFirstSeen` under each severity of
`.status.findings` says whether anything is. To list it, search `images/**`
for the days at the end of the line: `,2026-12-(2[5-9]|3[01])$`. When
almost every line has the same day, that is the day the history began, not
the day the findings appeared.

**What was fixed.** `resolved.csv` has the findings no longer found in any
running image of their repository, newest first. Search `^2027-01-` for a
month and `^[0-9-]+,image,` for those that went away when the images
changed: an update, or an image that no longer runs. `data` means the same
images run and the scanner's database or engine changed: do not report
that as a fix. A line is about one package in one repository: the same CVE
can be open elsewhere, and an `END-OF-LIFE` line only says the image left
that release. `vulnerabilities.csv` does not describe an ID that is only
here.

To check that an update landed, search `images/**`, `suppressed.csv`,
`accepted.csv` and `resolved.csv` for the ID and its CVE. It landed when
the repository has an `image` line in `resolved.csv` and no line in the
others. With no line anywhere, do not conclude: in `index.csv`, a
repository that is missing does not run, and one with an `error` or
`unsupported_os` is not fully scanned. Say which it is.

## What the values mean

Mention one of these only when it changes the answer.

- **Coverage.** `Ready` does not mean every image was scanned. An image
  that could not be scanned is a line of `index.csv` with an empty `file`
  and a reason in `error`; an image with a value in `unsupported_os` was
  scanned without its OS packages. Their vulnerabilities are unknown, not
  zero. `.status.coverage` has the totals.
- **What the scan was told to look at.** With `.spec.podSelector` only the
  matching pods are scanned, and nothing counts the rest. With
  `.spec.severities` the other severities are in no file and have no count.
  A namespace without a VulnerabilityScan is not scanned at all.
- **How old the report is.** While `Ready` is not `True`, `Reconciling` is
  set, or the annotation `fluxcd.controlplane.io/reconcile` is `disabled`,
  the report is the one of the last completed round.
- **Counts are of active findings.** Suppressed and accepted findings are
  left out of the severity counts and of the image's file, and counted in
  `.status.findings.suppressed` and `.status.findings.accepted`.
- **A line is one vulnerability in one package of one image.** The same CVE
  is often several lines: two packages built from one source, or two
  binaries with the same Go module. Count distinct IDs when asked how many
  vulnerabilities there are.
- **`state` is about the fix, not about the workload.** `fixed` means a
  fixed version exists and is in `fix`; the image still has the vulnerable
  one. `not-fixed`: no fixed version yet. `wont-fix`: the distribution
  decided not to fix it. `unknown`: the database does not say.
- **`severity` and `cvss` come from different places.** The severity is the
  engine's, usually the rating of the distribution or the advisory that
  matched. The score is NVD's when NVD has assessed the vulnerability, and
  otherwise another source's. A `low` beside a `9.8` is normal for an old
  Debian finding: Debian judged it minor in its packages. `cvss` is the
  base score of `cvss_vector`; an empty cell means no score, not zero.
- **`epss`, `kev` and `risk` exist only with Grype.** `epss` is a
  probability in percent. `kev` holds the word `kev` when the finding is on
  the known-exploited list, so search for `,kev,` (the header line matches
  too). `risk` is Grype's priority score, and an image's file is sorted by
  it, highest first. With Trivy the three are empty, which means not known,
  and the file is sorted by severity.
- **The two engines differ.** They give different IDs (Grype files Go
  findings under `GO-` and `GHSA-` IDs with the CVE in `aliases`), different
  severities and different counts for the same image. Name the engine, and
  never compare numbers across engines.
- **`END-OF-LIFE`** is a finding of its own, `critical` and `wont-fix`, for
  an image whose distribution release is past its end of life. Its package
  and version are the distribution and its release. No package update
  fixes it: the image has to move to a supported release.
  `distribution_eol` in `index.csv` has the day, past or ahead: name an
  image that is close to it. A past day counts also when the finding is
  not in the report, as when `critical` is not selected. An empty cell
  means no date is known, not that there is no end.
- **`first_seen`** is the UTC day the finding was first found in that image
  repository of the namespace. It survives new tags and digests, so it
  answers "how long has this been open" and "what is new". It starts again
  when the scan is deleted, the image moves to another repository, the
  finding returns after 90 days of scans without it, or the controller
  loses its volume. **`published_date`** is the day the vulnerability was
  published.
- **A report says a package is present.** It does not say the workload
  runs the vulnerable code. Do not state that a finding is exploitable or
  harmless on the report alone.

## Change what a report counts

Two documents do this, and they are not interchangeable.

- **A VEX statement** says the workload is not affected, or already has a
  fix the scanner cannot see. It has no end date.
- **An accepted risk** says the workload is affected and the team
  defers the fix until a date. It always expires.

Both are claims a person signs, and the pull request is where that person
decides. Write one for a reason the user gave or that you found, never
without a reason. To find the reason for `not_affected` yourself, take from
the description (`vulnerabilities.csv`) the program, module or option that
has the flaw, and check whether it is absent or never used: in the files of
the image when you can inspect them, and in the report and the workload's
configuration. What you know of the software in general is not a check,
and neither is finding no evidence. A statement that rests on either is
still worth proposing: mark it as not verified in the pull request, and
name the check that would settle it. Do not hold a document back for a
check you cannot make, and do not call one checked that was not.

The document has that reason in one sentence and nothing about how you
checked it: the evidence and what you did not verify go in the pull request,
in brief. The `author` is whoever owns the decision, and it is shown in the
report. Use the name the user gave, or the author of the existing documents,
and say it has to be confirmed. With neither, write `OWNER-TO-CONFIRM` and
say the document cannot be merged like that. Do not take a name or an email
from your session or from Git.

Before you write, change, take back or check either document, read
`references/documents.md`, beside this file. It has where the documents
live and the steps to add one, the package URLs that say what a document
applies to, both formats, and how to check that a change applied. Do not
write one without it.
