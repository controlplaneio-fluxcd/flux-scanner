# VEX statements and accepted risks

How to write, change and check the two documents that change what a Flux
Scanner report counts. `SKILL.md` says what each one claims, when one may
be written, and what to put as the reason and the author.

- [Add one to a source](#add-one-to-a-source)
- [Products](#products): the package URLs of an image and of a package
- [A VEX statement](#a-vex-statement)
- [An accepted risk](#an-accepted-risk)
- [Check that it applied](#check-that-it-applied)

## Add one to a source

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
needed. The Helm chart owns the ScannerConfig and overwrites other changes to
it: its spec is the `config` value of the `flux-scanner` HelmRelease, so the
change goes there. `path` goes inside `sourceRef`:

```yaml
spec:
  values:
    config:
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

## Products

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

## A VEX statement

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

## An accepted risk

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
  it: use the start of the day of the report
  (`.status.artifact.lastUpdateTime` of the `flux-scanner-result`
  ExternalArtifact), in UTC (`T00:00:00Z`). Your own date can be a day ahead of UTC.
- `reason` goes into the report: not blank, at most 1,024 characters.
- `expires` is an RFC 3339 instant with a time and a zone, after the
  entry's timestamp (the document's when the entry has none) and at most
  366 days after it. The entry applies up to, not including, that instant;
  then the finding counts again on its own. For "until" a day that is
  meant to be covered, end at the start of the next day, and say so.
- To extend an acceptance, set a new `timestamp` and `expires` on the entry.

## Check that it applied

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
