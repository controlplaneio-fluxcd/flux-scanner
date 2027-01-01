---
name: flux-scanner
description: Answer questions about the vulnerabilities of the container images running in a Kubernetes cluster from the Flux Scanner reports, read through the Flux MCP Server, and write the OpenVEX statements and accepted risks that change what a report counts. Use for any security question about what is deployed, such as what is vulnerable in a cluster or a namespace, which workloads have a CVE, what to patch first, what is new since last week, or which images are end of life or were not scanned, and whenever a finding on a running image should be ignored, suppressed, accepted until a date or counted again, even when Flux Scanner is not named. Also use for the VulnerabilityScan and ScannerConfig kinds. Not for auditing the dependencies of a source repository (npm audit, govulncheck), explaining a CVE with no cluster in question, or debugging Flux itself.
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
  names the sources of the VEX documents and the accepted risks, and its
  conditions say whether they were applied.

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
| `index.csv` | One line per image: its distribution, workloads, counts, and the path of its file in `file` |
| `images/**/*.csv` | The findings of one image, most urgent first |
| `vulnerabilities.csv` | One line per vulnerability ID: severity, CVSS score and vector, description, URL |
| `suppressed.csv` | Findings a VEX statement suppressed |
| `accepted.csv` | Findings an accepted risk covers |

`suppressed.csv` and `accepted.csv` exist only when something is in them.
Each line has its decision: the status, justification and impact statement
of the VEX statement, or the author, time, reason and end date of the
accepted risk, and the path of the document. Open a document only for the
author and the time of a VEX statement: the report has the rest.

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
the day the findings appeared. The report holds the present findings only:
it cannot tell what was fixed or went away.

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
has the flaw, and look in the report and the workload's configuration for
whether it is absent or never used. What you know of the software in
general is not a check, and neither is finding no evidence. A statement
that rests on either is still worth proposing: mark it as not verified in
the pull request, and name the check that would settle it. Do not hold a
document back for a check you cannot make, and do not call one checked
that was not.

The document has that reason in one sentence and nothing about how you
checked it: the evidence and what you did not verify go in the pull request,
in brief. The `author` is whoever owns the decision, and it is shown in the
report. Use the name the user gave, or the author of the existing documents,
and say it has to be confirmed. With neither, write `OWNER-TO-CONFIRM` and
say the document cannot be merged like that. Do not take a name or an email
from your session or from Git.

Both live as `.json` files in a Flux source that the ScannerConfig names in
`.spec.vex.sourceRef` and `.spec.acceptedRisks.sourceRef`. They apply to
every namespace of the cluster. To write one:

1. Find the finding: search `images/**` for the ID, and take the image,
   package, version and workloads from its line. If it is not there, look
   in `suppressed.csv` and `accepted.csv`: it may be decided already. When
   a VEX reason is about the package and not one vulnerability, write a
   statement for each of its findings in that image.
2. Read the ScannerConfig for the source and `path` of the kind you need.
3. Read the documents already there: `read_flux_artifact_files` on that
   source, with `paths` set to `**/*.json`. The answer also has the origin
   of the source (`url`, `originURL`), so you need not read its object.
4. Look for the image in the `index.csv` of the other scanned namespaces:
   the document applies there too. When the image runs nowhere else, the
   source is the place, also when the user named one namespace. When it
   runs elsewhere and the reason was given or checked for one namespace
   only, a VEX statement goes inline (below).
5. Write the change in the layout of the existing documents: add to the
   file that fits, or add a file beside it. Give an added statement or
   entry its own `timestamp`; without one it takes the older one of the
   document.
6. Open a pull request in the Git repository behind the source. If you
   cannot, answer with the complete file and its path. Pushing an artifact
   replaces all of it, so the other files must stay in it.

When the ScannerConfig names no source for the kind you need, the document
has no effect until one is connected. Draft that change too, and say it is
needed. `path` goes inside `sourceRef`:

```yaml
spec:
  acceptedRisks: # or vex
    sourceRef:
      kind: GitRepository # or OCIRepository, Bucket, ExternalArtifact
      name: flux-system # in the ScannerConfig's namespace
      path: security/accepted-risks
```

Use a source that `get_kubernetes_resources` shows in that namespace. When
there is none, draft one and leave its URL for the user to fill in.

A VEX statement goes inline in one case only: the image runs in several
namespaces and the reason holds in one. An inline statement has no author
and no review, so do not choose it because it is quicker, because the
statement is about one workload, or because no VEX source is connected yet.
It goes under `.spec.vex` of that namespace's VulnerabilityScan: a list of
statements with the fields shown below, where the status can only be
`not_affected` or `fixed`. It is applied before the source, and nothing in
the source can take it back: remove it there. A package URL that is not
valid stalls the scan until it is corrected. Accepted risks have no inline
form, so say when one reaches further than the user asked.

### Products

Both formats say what they apply to with package URLs. In a source, a
product that matches nothing is not an error: the finding simply stays.
Choose the narrowest scope that fits the reason.

- **One package in one image:** the image as the product, the package under
  `subcomponents`. The usual choice.
- **Every package of one image:** the image alone. The only way to match
  `END-OF-LIFE`, and the safe choice when you cannot build the package URL
  with certainty.
- **One package in every image of the cluster:** the package directly as
  the product. Use it only when the reason holds everywhere.

An image is `pkg:oci/<name>?repository_url=<registry>/<repository>`, where
`<name>` is the last segment of the repository:
`pkg:oci/valkey?repository_url=docker.io/valkey/valkey`. Take the registry
and repository from the `image` column of `index.csv`.

- Leave `repository_url` out to match the image in every registry.
- A tag never matches. No other qualifier and no namespace is allowed
  (`pkg:oci/valkey/valkey` is skipped).
- A digest as the version (`pkg:oci/valkey@sha256:...?repository_url=...`)
  pins one build. The statement then stops applying at the next image
  update, so pin only when the reason is about that build.

A package is `pkg:<type>/<package>`, with the `type` and `package` columns
of the finding: `pkg:golang/google.golang.org/grpc`, `pkg:golang/stdlib`.

- An OS package has its distribution before the name: `pkg:deb/debian/tar`,
  `pkg:deb/ubuntu/passwd`, `pkg:apk/alpine/zlib`. Copy it from the first
  word of the image's `distribution` column in `index.csv`: `debian` in
  `debian 13.1`. The wrong distribution matches nothing: when the column is
  empty, name the image alone.
- A Maven package is `pkg:maven/<group>/<artifact>`. Grype's `package`
  column has the artifact alone, so name the image alone instead.

A version on the package (`pkg:apk/alpine/zlib@1.2.12-r0`) makes the
document lapse when the package is upgraded; without one it keeps applying.

- Leave it out, in both documents. Give it only when the decision is
  about that version, such as a backported fix: with a version, the
  finding comes back at the first rebuild that changes the package.
- Copy it from the `version` column, with a `+` written as `%2B`, and with
  two exceptions. Go's standard library is `stdlib@1.24.3`, without the
  `go` of the column. A version with an epoch (`1:4.17.4-2`) is written
  differently by each engine: leave the version out.

`vulnerability.name` takes the finding's ID or one of its aliases. Naming
the CVE matches a finding filed under a `GO-` or `GHSA-` ID.

### A VEX statement

An OpenVEX document. Use this `@context` exactly.

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.org/vex/valkey",
  "author": "platform-team@example.org",
  "timestamp": "2026-12-29T10:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": { "name": "CVE-2026-154740" },
      "products": [{
        "@id": "pkg:oci/valkey?repository_url=docker.io/valkey/valkey",
        "subcomponents": [
          { "@id": "pkg:deb/debian/libsqlite3-0" }
        ]
      }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "Valkey does not use SQLite."
    }
  ]
}
```

- `not_affected` and `fixed` suppress. `fixed` is for a backported fix and
  takes no `justification`.
- `not_affected` needs a `justification`, an `impact_statement` of at most
  1,024 characters, or both. The justifications are
  `component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`,
  `vulnerable_code_cannot_be_controlled_by_adversary` and
  `inline_mitigations_already_exist`.
- Code that is not in the image is `vulnerable_code_not_present`; code that
  is there and never runs is `vulnerable_code_not_in_execute_path`, also
  when a setting keeps it from running: name the setting in the
  `impact_statement`. A NetworkPolicy, or a setting that only makes the
  flaw harder to reach, is not `inline_mitigations_already_exist`: the
  workload is affected, so that is a risk to accept.
- Timestamps are RFC 3339 with a time and a zone.
- To take a suppression back, delete the statement, or add a newer one for
  the same vulnerability and product with the status `affected` or
  `under_investigation`: in a source the newest matching statement decides.

### An accepted risk

Flux Scanner's own format. Use this `@context` exactly; unknown fields are
errors.

```json
{
  "@context": "https://fluxcd.controlplane.io/accepted-risks/v1",
  "@id": "https://example.org/accepted-risks/apps",
  "author": "platform-team@example.org",
  "timestamp": "2026-12-31T10:00:00Z",
  "version": 1,
  "accepted_risks": [
    {
      "vulnerability": { "name": "CVE-2026-148636" },
      "products": [{
        "@id": "pkg:oci/valkey?repository_url=public.ecr.aws/valkey/valkey",
        "subcomponents": [{ "@id": "pkg:deb/debian/perl-base" }]
      }],
      "reason": "Debian 13 has no fixed perl-base yet.",
      "expires": "2027-02-01T00:00:00Z"
    }
  ]
}
```

- `author` and `timestamp` say who accepted the risks and when. An entry
  can set its own.
- An entry applies from its timestamp, so one dated in the future accepts
  nothing until then. When you do not know the current time, do not guess
  it: use the start of today, UTC (`T00:00:00Z`).
- `reason` goes into the report: not blank, at most 1,024 characters.
- `expires` is an RFC 3339 instant with a time and a zone, after the
  entry's timestamp (the document's when the entry has none) and at most
  366 days after it. The entry applies up to, not including, that instant;
  then the finding counts again on its own. For "until" a day that is
  meant to be covered, end at the start of the next day, and say so.
- To extend an acceptance, set a new `timestamp` and `expires` on the entry.

### Check that it applied

These checks are yours, and they mean something only once the change is in
the cluster. Until then, say that the document is not in force yet. When
you are asked about the finding again, check in this order:

1. **The source has the change.** Read the document from the source with
   `read_flux_artifact_files`. If the change is missing, it is not merged,
   not pushed, or not fetched yet.
2. **The scanner applied that revision.** `.status.vexSource` or
   `.status.acceptedRisksSource` of the ScannerConfig has a
   `lastAppliedRevision` equal to the source's `.status.artifact.revision`.
   The ScannerConfig reads its sources every 10 minutes.
3. **Nothing was skipped.** The message of `VEXSourceReady` or
   `AcceptedRisksSourceReady` counts what was applied and skipped, and a
   `VEXSkipped` or `AcceptedRisksSkipped` warning event names the first
   five skips. `False` means the revision was not applied, and the message
   says why. The last one applied from that source stays in force.
4. **The finding moved.** A changed document starts a new round of every
   active scan. After it, the finding is in `suppressed.csv` or
   `accepted.csv` and no longer in the image's file.

For an inline statement, skip 1 to 3 and read the VulnerabilityScan: a
`Stalled` condition names the package URL to correct.

When all of this holds and the finding is still active, the product or the
vulnerability ID matched nothing, or the entry is dated in the future.
