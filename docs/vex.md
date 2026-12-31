# Suppress findings with VEX documents

This guide sets up a Git-backed [OpenVEX](https://github.com/openvex/spec)
workflow for Flux Scanner: keeping VEX documents in a Git repository, proposing
and reviewing statements in pull requests, delivering them through a Flux source
referenced by `ScannerConfig`, and verifying how they apply to scan results.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/vex-source-dark.png">
  <img alt="An AI agent proposes a VEX statement or an accepted risk in a pull request to a Git repository that holds both kinds of documents, and the platform team reviews and merges it; Flux source-controller pulls and verifies the repository; Flux Scanner reads the references to that source from its ScannerConfig, downloads the documents and publishes the results of the app namespaces with the findings they suppress or accept" src="diagrams/vex-source.png">
</picture>

A VEX statement records that a reported vulnerability does not affect a running
workload, or that a fix has been backported in a way the scanner cannot detect.
Flux Scanner never deletes a suppressed finding: it removes the finding from
the severity counts and the image's CSV file, counts it under
`.status.findings.suppressed`, and records it in `suppressed.csv` with its
reason and the path of the document that suppressed it.

If the workload is affected and the team will defer the fix, record an
[accepted risk](accepted-risks.md) with a reason and an expiry.

## How the workflow fits together

1. **Triage.** An AI agent connected to the
   [Flux MCP Server](https://fluxoperator.dev/mcp-server/) or an engineer reads
   a namespace's `VulnerabilityScan` and its `flux-scanner-result` artifact,
   investigates a finding, and concludes that the workload is not affected or
   already contains a backported fix.
2. **Propose.** They open a pull request that adds or updates an OpenVEX `.json`
   document in a Git repository.
3. **Review and merge.** The platform or security team reviews the product
   scope, justification, and evidence, then merges the pull request.
4. **Deliver.** Flux `source-controller` fetches the repository—verifying commit
   signatures if configured—and serves it as a source artifact.
5. **Apply.** Flux Scanner reads the source named in
   `ScannerConfig/flux-scanner`, downloads and verifies the artifact, and
   applies its statements to every `VulnerabilityScan` in the cluster. When the
   OpenVEX documents change, every active scan runs a new round automatically,
   reusing the findings from stored SBOMs.

This repository-backed flow is for reviewed suppressions that apply across
namespaces, and for consuming upstream OpenVEX documents. Statements that belong
to a single namespace can also be written inline under `.spec.vex` of that
namespace's [VulnerabilityScan](api/v1/vulnerabilityscan.md#vex-statements);
inline statements are evaluated before the cluster-wide VEX source.

## Set up the VEX repository

Keep your OpenVEX documents either in a directory of your cluster repository
(such as `security/vex/`) or in a dedicated Git repository owned by the
platform team. Require pull-request review on that path or repository so every
suppression is reviewed before Flux delivers it.

Flux Scanner searches the configured `path` recursively for `.json` files whose
top-level `"@context"` starts with `https://openvex.dev/ns`. Other files—such
as a `README.md` or unrelated JSON files—are ignored. Organizing documents by
image, team, or upstream project (for example `security/vex/valkey.json`) keeps
pull requests small and makes the `document` column in `suppressed.csv` easy to
trace.

The path can be referenced before it holds a document: a revision with no
OpenVEX document under `path` applies nothing.

## Connect Flux Scanner to the source

`ScannerConfig/flux-scanner` points Flux Scanner at a Flux source in its own
namespace (`flux-system`) through `.spec.vex.sourceRef`. The source can be a
`GitRepository`, `OCIRepository`, `Bucket`, or `ExternalArtifact`. Flux
Scanner's default Role in `flux-system` already allows reading all four kinds.

### From the cluster's GitRepository

If your documents live under `security/vex/` in the `flux-system` repository,
add a patch to the `flux-scanner` Flux Kustomization from the
[install guide](install.md#install):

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
          vex:
            sourceRef:
              kind: GitRepository
              name: flux-system
              path: security/vex
```

If you installed Flux Scanner without Flux reconciling it, edit
`ScannerConfig/flux-scanner` in your `install.yaml` and apply the file again.

### From a dedicated GitRepository

Using a separate repository lets you give it its own branch protection,
CODEOWNERS, and commit signature verification. Create a `GitRepository` in
`flux-system` and reference it from `ScannerConfig`:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: vex-policies
  namespace: flux-system
spec:
  interval: 5m
  url: https://github.com/org/cluster-vex
  ref:
    branch: main
  verify:
    mode: HEAD
    secretRef:
      name: vex-pgp-keys
```

`spec.verify` is optional: when set, `source-controller` verifies the `HEAD`
commit signature against the PGP (`.asc`) or SSH (`.sshpub`) public keys in the
referenced Secret. For a private repository, also set `spec.secretRef`.

Then patch `ScannerConfig/flux-scanner` to read from `vex-policies`:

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
          vex:
            sourceRef:
              kind: GitRepository
              name: vex-policies
              path: vex
```

Omit `path` if you want Flux Scanner to search the whole repository.

### Combine your repository with upstream VEX documents

`ScannerConfig` references one source. To apply both your own VEX documents and
documents published by an upstream project—such as the Flux distribution's
per-version OpenVEX files—merge them into one `ExternalArtifact` with Flux's
`ArtifactGenerator` (from `source-watcher`) and point `ScannerConfig` at that
`ExternalArtifact`. See
[VEX documents from several sources](api/v1/scannerconfig.md#vex-documents-from-several-sources)
for a complete example.

## Write OpenVEX documents

Flux Scanner reads OpenVEX v0.2.0 documents (`"@context":
"https://openvex.dev/ns/v0.2.0"`). Unlike inline statements on a
`VulnerabilityScan`, source documents may include standard OpenVEX metadata
fields such as `@id`, `author`, `role`, `version`, `last_updated`, or
`action_statement`; fields that Flux Scanner does not use are ignored.

This document suppresses one finding in Valkey because the vulnerable code path
is not executed, and one vulnerability in every package of the
`source-controller` image because a fix was backported:

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.org/vex/platform",
  "author": "platform-team@example.org",
  "timestamp": "2026-12-29T10:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {
        "name": "CVE-2026-119586"
      },
      "products": [
        {
          "@id": "pkg:oci/valkey?repository_url=docker.io/valkey/valkey",
          "subcomponents": [
            {
              "@id": "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2"
            }
          ]
        }
      ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "Valkey does not use SQLite."
    },
    {
      "vulnerability": {
        "name": "CVE-2026-47680",
        "aliases": [
          "GHSA-jjrm-hr5f-673x"
        ]
      },
      "timestamp": "2026-12-29T11:30:00Z",
      "products": [
        {
          "@id": "pkg:oci/source-controller"
        }
      ],
      "status": "fixed",
      "impact_statement": "The fix was backported to the shipped release branch."
    }
  ]
}
```

Each statement needs:

- **`vulnerability.name`**, such as a CVE ID, and optional **`aliases`**.
  Naming the CVE suppresses a finding even when the scanner database files it
  under another ID (such as a `GO-` or `GHSA-` advisory) that lists the CVE as
  an alias. See
  [how a vulnerability matches](api/v1/vulnerabilityscan.md#how-a-vulnerability-matches).
- **`timestamp`** in RFC 3339 format with upper-case `T` and `Z` or a timezone
  offset, such as `2026-12-29T11:30:00Z`. If a statement omits `timestamp` (or
  sets it to `null`), it inherits the document's top-level `timestamp`. Do not
  set `timestamp` to an empty string `""`: an explicit empty string does not
  inherit the document timestamp and causes the statement to be skipped.
- **`products`**, each with an `"@id"` that is a
  [package URL](https://github.com/package-url/purl-spec) (`pkg:...`).
- **`status`**:
  - `not_affected` suppresses the finding and requires a `justification`
    (`component_not_present`, `vulnerable_code_not_present`,
    `vulnerable_code_not_in_execute_path`,
    `vulnerable_code_cannot_be_controlled_by_adversary`, or
    `inline_mitigations_already_exist`), a non-empty `impact_statement`, or
    both.
  - `fixed` suppresses the finding for a backported fix that the scanner cannot
    see. It must not have a `justification`, and may have an `impact_statement`.
  - `affected` and `under_investigation` keep the finding active and are used to
    [take back an earlier suppression](#take-back-a-suppression).

### Choose the right product scope

A statement's products control how broadly it suppresses a finding. Prefer the
narrowest scope that fits:

- **One package in one image (recommended):** name the image as the product and
  the package in `subcomponents`, as in the Valkey example above. Include
  `@<version>` on the package so the suppression stops matching automatically
  when the package is upgraded; omit the version only when the reason holds
  across upgrades.
- **One image, every package:** name the image with no `subcomponents`. Use
  this when the finding applies to the image as a whole, including
  [end-of-life distribution findings](api/v1/artifact.md#end-of-life) (with
  `"name": "END-OF-LIFE"`).
- **One package across the whole cluster:** name a non-OCI package URL directly
  under `products`, with no `subcomponents`. Because this suppresses the
  vulnerability in every image of every namespace, use it only when you have
  verified that it holds cluster-wide.

Keep these package URL rules in mind when writing statements:

- Write image products as `pkg:oci/<name>`, where `<name>` is the last segment
  of the repository. Omit `repository_url` to match the image across mirrors
  and private registries, or add `?repository_url=<registry>/<repository>` to
  pin it to one repository. Docker Hub names (`docker.io`, `index.docker.io`,
  `registry-1.docker.io`, and official `library/` shorthand) are normalized to
  the same registry.
- To pin a statement to one image build, put the digest in the version
  (`pkg:oci/valkey@sha256:...`). Do not use a namespace, or any qualifier other
  than `repository_url`, in `pkg:oci/...` (for example `pkg:oci/valkey/valkey`
  or `pkg:oci/valkey?tag=9.2.2`): image products with a namespace, a subpath,
  another qualifier or a non-digest version are skipped, and so is one whose
  `repository_url` carries a tag or a digest.
- A package URL with a qualifier that the scanner's finding does not carry will
  not match. Avoid engine-specific qualifiers such as `upstream` so the
  statement works with both Grype and Trivy. A leading `v` before a digit in a
  package version is ignored (`v1.27.4` matches `1.27.4`).

For the full matching rules, see
[how a product matches](api/v1/vulnerabilityscan.md#how-a-product-matches).

## Propose and review statements

### With an AI agent

An agent connected to the
[Flux MCP Server](https://fluxoperator.dev/mcp-server/) can read a namespace's
findings, inspect the workload's source code or configuration to check whether
the vulnerable code is reachable, and open a pull request against your VEX
repository:

```text
Read the VulnerabilityScan in the apps namespace and its result.
Check whether the workloads running valkey call SQLite for CVE-2026-119586.
If they are not affected, add an OpenVEX statement to security/vex/valkey.json
and open a pull request explaining why.
```

When the agent finds that the workload is affected and the fix has to wait, have
it propose an [accepted risk](accepted-risks.md#propose-and-review-a-decision)
instead.

### What to check in a pull request

Because a merged document applies to every namespace in the cluster, review
each proposed statement before merging:

- **Scope:** Confirm the product is as narrow as it should be. Watch for bare
  package products (which match every image in the cluster), missing
  `subcomponents` on an image product, and omitted package versions.
- **Evidence:** Confirm the `justification` is accurate and the
  `impact_statement` explains the reason clearly—it is written to
  `suppressed.csv` and is what auditors and agents will read later. A statement
  whose `impact_statement` is longer than 1,024 characters is skipped.
- **Timestamp:** Confirm the document or statement has a valid RFC 3339
  timestamp, and that any statement meant to supersede an older one has a
  strictly newer timestamp.
- **Package URLs:** Confirm `pkg:oci/...` products have no namespace and no
  qualifier other than `repository_url`, package products have no
  `subcomponents`, and no version or qualifier value is left empty.

## Take back a suppression

When a workload changes or an earlier assessment turns out to be wrong, you can
undo a suppression in two ways:

- **Delete the statement**, or its whole document, from your repository when
  you own the document and no other document suppresses the same finding.
- **Add a newer statement with `affected` or `under_investigation`** when you
  want to keep the history in Git or need to override a suppression coming from
  an upstream source merged with `ArtifactGenerator`:

```json
{
  "vulnerability": {
    "name": "CVE-2026-119586"
  },
  "timestamp": "2026-12-30T09:00:00Z",
  "products": [
    {
      "@id": "pkg:oci/valkey?repository_url=docker.io/valkey/valkey",
      "subcomponents": [
        {
          "@id": "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2"
        }
      ]
    }
  ],
  "status": "affected",
  "action_statement": "A module loaded into Valkey now calls SQLite; upgrade the image."
}
```

Within the VEX source, the matching statement with the **newest timestamp**
decides, regardless of whether it names an image or a package: `not_affected`
and `fixed` suppress the finding, while `affected` and `under_investigation`
keep it active. At equal timestamps, the statement in the document that sorts
last by path (byte by byte) wins, and within one document the later statement
in `statements` wins.

Inline statements in a namespace's `VulnerabilityScan` are always checked
before the VEX source. A `not_affected` or `fixed` statement in
`VulnerabilityScan.spec.vex` cannot be overridden by the VEX source; remove it
from the `VulnerabilityScan` instead.

## Check delivery and verify suppressions

After a pull request is merged, Flux `source-controller` fetches the new commit
on its `spec.interval` (or immediately if a Flux webhook receiver triggers it).
Flux Scanner reads the artifact of the source on every reconciliation of
`ScannerConfig`, which runs every 10 minutes. To read it without waiting, once
the source has the new revision:

```sh
kubectl -n flux-system annotate --overwrite scannerconfig/flux-scanner \
  reconcile.fluxcd.io/requestedAt="$(date +%s)"
```

Check that the revision was applied:

```sh
kubectl -n flux-system get scannerconfig
kubectl -n flux-system describe scannerconfig flux-scanner
```

The `VEX` column shows the status of `VEXSourceReady`. In `describe`, look at
the `VEXSourceReady` condition message (for example, `Applied 3 documents, 12
statements`) and `.status.vexSource.lastAppliedRevision`.

Commits that touch only files outside `path` or non-OpenVEX files update the
recorded revision without re-running namespace scans. When the OpenVEX
documents change, Flux Scanner reconciles every active `VulnerabilityScan`.

To verify that a finding was suppressed in a namespace:

```sh
kubectl -n apps describe vulnscan flux-scanner
```

Check `.status.findings`: the suppressed finding leaves the severity counts and
appears in `suppressed` (as long as its severity is included by
`.spec.severities`).

To inspect the full record, either ask your AI agent through the Flux MCP
Server which findings are suppressed in `apps`, or unpack the
`flux-scanner-result` archive as shown in the
[install guide](install.md#with-kubectl) and search `suppressed.csv`:

```sh
grep 'CVE-2026-119586' scan-result/suppressed.csv
```

After the header, each line in
[`suppressed.csv`](api/v1/artifact.md#suppressedcsv) begins with
`not_affected,` or `fixed,` and includes the `document` path from the VEX
source artifact (empty for inline statements) and the `impact_statement`.

## Troubleshoot skipped or rejected documents

Flux Scanner isolates VEX errors from the rest of the scanner configuration:
`Ready` on `ScannerConfig` stays `True` even if the VEX source fails.

### Skipped documents, statements, or products

If one document, statement, or product breaks a rule—such as an unsupported
`@context`, a missing timestamp, a `not_affected` statement with neither
`justification` nor `impact_statement`, or an invalid package URL—Flux Scanner
skips only the broken part and applies the rest. When every document is
skipped, the revision is [rejected](#rejected-revisions-and-source-errors).

`VEXSourceReady` remains `True`, its message includes the skip counts (such as
`Applied 7 documents, 31 statements; skipped 1 document, 2 statements, 1
product`), and a `VEXSkipped` warning event on `ScannerConfig/flux-scanner`
lists the first five skips with the document path, statement index, field, and
reason. The controller log records up to the first 100 skips:

```sh
kubectl -n flux-system logs deploy/flux-scanner -c manager | grep "Skipped VEX content"
```

Pay attention to `VEXSkipped` warnings: if an `affected` or
`under_investigation` statement is skipped, the older suppression it was meant
to take back stays in force.

### Rejected revisions and source errors

`VEXSourceReady` becomes `False` with reason `ArtifactFailed` and a warning
event when:

- the referenced source is missing, its kind is not installed, it cannot be
  read, it has no artifact yet, or its download or digest verification fails;
- every OpenVEX document under `path` is skipped;
- the revision exceeds the limits: more than 1,000 OpenVEX documents under
  `path`, more than 8 MiB across those documents, more than 10,000 statements,
  or more than 100,000 products, subcomponents, and aliases combined; or
- the documents cannot be stored on the volume of the controller.

A single `.json` file larger than 8 MiB is not read. It does not reject the
revision and is not counted among the skips: the log line `VEX candidate
exceeds the file size limit` is its only trace.

When a revision is rejected or the source cannot be fetched, **the last applied
revision stays in force**—even across controller restarts, because Flux Scanner
persists the verified documents on its volume. The message of `VEXSourceReady`
says what failed. For a rejected revision or a failed download,
`.status.vexSource.lastAttemptedRevision` on `ScannerConfig/flux-scanner` holds
the revision that failed and `.status.vexSource.lastAppliedRevision` the one in
force. The controller retries with a delay that doubles from 750 ms up to
two minutes.

If you change `.spec.vex.sourceRef` to a different source or path and that new
source fails, the statements from the previous source are cleared instead of
kept. Removing `.spec.vex.sourceRef` removes the stored documents and clears
the `VEXSourceReady` condition.

For the full API reference, see [VEX in ScannerConfig](api/v1/scannerconfig.md#vex),
[VEX statements in VulnerabilityScan](api/v1/vulnerabilityscan.md#vex-statements),
and [suppressed.csv in the artifact reference](api/v1/artifact.md#suppressedcsv).
