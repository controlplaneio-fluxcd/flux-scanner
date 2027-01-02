# Accept a risk until a date

Use an accepted risk when a vulnerability affects a workload and the team
defers the fix for a limited time. The finding leaves the active counts, but
the report still says who accepted it, why, and until when. Use a
[VEX statement](vex.md) instead when the workload is not affected or already
contains a fix the scanner cannot detect.

## Connect the source

Keep accepted-risk documents in a directory of their own, such as
`security/accepted-risks/`. Flux Scanner reads `.json` files there and in its
subdirectories. Require pull-request review on that path: an entry applies to
matching findings in every namespace.

If the directory is in the cluster's `flux-system` GitRepository, add this
patch to the Flux Kustomization that [installs the scanner](install.md#install):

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
          acceptedRisks:
            sourceRef:
              kind: GitRepository
              name: flux-system
              path: security/accepted-risks
```

Use a `GitRepository`, `OCIRepository`, `Bucket` or `ExternalArtifact` in the
ScannerConfig's namespace. To give the security team its own repository, follow
the [dedicated GitRepository example](vex.md#from-a-dedicated-gitrepository)
and reference it under `.spec.acceptedRisks.sourceRef`.

## Write a document

In `security/accepted-risks/apps.json`, the platform team accepts a `perl-base`
finding in Valkey. The security team accepts the `END-OF-LIFE` finding in
phpMyAdmin while it prepares to move off Debian 11:

```json
{
  "@context": "https://fluxcd.controlplane.io/accepted-risks/v1",
  "@id": "https://example.org/accepted-risks/apps",
  "author": "platform-team@example.org",
  "timestamp": "2026-12-31T10:00:00Z",
  "last_updated": "2027-01-04T09:00:00Z",
  "version": 2,
  "accepted_risks": [
    {
      "vulnerability": { "name": "CVE-2026-148636" },
      "products": [{
        "@id": "pkg:oci/valkey?repository_url=public.ecr.aws/valkey/valkey",
        "subcomponents": [{ "@id": "pkg:deb/debian/perl-base" }]
      }],
      "reason": "Debian 13 has no fixed perl-base yet.",
      "expires": "2027-02-01T00:00:00Z"
    },
    {
      "vulnerability": { "name": "END-OF-LIFE" },
      "products": [{
        "@id": "pkg:oci/phpmyadmin?repository_url=public.ecr.aws/docker/library/phpmyadmin"
      }],
      "reason": "Runs Debian 11, moves to Debian 13 in March.",
      "author": "security-team@example.org",
      "timestamp": "2027-01-04T09:00:00Z",
      "expires": "2027-04-01T00:00:00Z"
    }
  ]
}
```

Use the exact `@context` above. Set the document's `author` and `timestamp`:
who accepted the risks and when. An entry can override either field; the
phpMyAdmin entry overrides both. `@id`, `last_updated`, `version`, `role` and
`tooling` are optional metadata; changing them does not renew an acceptance.

For each entry in `accepted_risks`, set:

- `vulnerability.name`: one finding ID. List other IDs for the same
  vulnerability in the optional `vulnerability.aliases`. See
  [how a vulnerability matches](api/v1/vulnerabilityscan.md#how-a-vulnerability-matches).
- `products`: at least one image or package, identified by its package URL
  in `@id`.
- `reason`: why the team is deferring the fix. This goes in the report; it
  cannot be blank or longer than 1,024 characters.
- `expires`: the instant the decision ends. It must be **after the entry's
  `timestamp`, or the document's when the entry has none, and at most 366 days
  after it**. Write each instant in
  RFC 3339 with a time and zone: `2027-02-01T00:00:00Z`, not `2027-02-01`.

### Choose the product scope

- **One package in one image:** name the image and list the package under
  `subcomponents`, as for Valkey above. Add a package version if the decision
  applies only to that version. Without one it also covers upgrades.
- **One image, every package:** omit `subcomponents` to cover this
  vulnerability anywhere in the image. Accept `END-OF-LIFE` this way, image
  by image. It has no package URL, so naming a package will not match it and
  there is no cluster-wide acceptance for `END-OF-LIFE`.
- **One package in every image:** put a non-OCI package URL directly in
  `products`, without `subcomponents`. This accepts the vulnerability in that
  package across the cluster, including in images deployed later.

For an image, use `pkg:oci/<name>` and set `repository_url` to pin the registry
and repository, as in the example. Without it, other repositories with the
same image name can match. To pin one build, use a digest as the version;
image tags are not supported.

For an OS package, the distribution in the package URL, such as `debian` in
`pkg:deb/debian/perl-base`, is the first word of the image's `distribution`
column in [`index.csv`](api/v1/artifact.md#indexcsv).

Unknown fields are errors. If you write `subcomponent` instead of
`subcomponents` in the Valkey example, Flux Scanner skips that product. With
no usable product left, it skips the entry rather than accepting the risk for
the whole image.

An editor can check a document against the
[JSON Schema](schemas/accepted-risks-v1.json) of the format when the document
names it:

```json
"$schema": "https://raw.githubusercontent.com/controlplaneio-fluxcd/flux-scanner/main/docs/schemas/accepted-risks-v1.json"
```

## Propose and review a decision

To have an agent propose the change, give it access to the
[Flux MCP Server](https://fluxoperator.dev/mcp-server/) and the Git repository:

```text
Read the VulnerabilityScan in apps and its flux-scanner-result artifact.
Check CVE-2026-148636 in perl-base in public.ecr.aws/valkey/valkey.
If Debian 13 still has no fixed perl-base, propose accepting just that
package in that image until 2027-02-01T00:00:00Z. Add the entry to
security/accepted-risks/apps.json and open a pull request with the evidence.
```

Before merging, check:

- Does the workload have the vulnerability, and does the reason explain why
  the team will wait? Confirm the named author owns the decision.
- Do the vulnerability ID, repository, package and version match what the
  team reviewed? Check what else the entry would accept in other namespaces.
- Do the start and end match the period the team agreed to? Check any values
  inherited from the document.

## Read the result

An accepted finding of a selected severity moves from its image's file to
[`accepted.csv`](api/v1/artifact.md#acceptedcsv) in the namespace's
`flux-scanner-result` artifact. VEX is applied first: a finding it suppresses
stays in `suppressed.csv`. If nothing is accepted, there is no `accepted.csv`.

```csv
expires,severity,state,id,aliases,package,version,fix,type,epss,kev,risk,location,workloads,file,document,author,timestamp,reason,published_date,first_seen
2027-02-01T00:00:00Z,high,not-fixed,CVE-2026-148636,,perl-base,5.40.1-6+deb13u1,,deb,1.1,,0.83,/var/lib/dpkg/status,Deployment/cache,images/public.ecr.aws/valkey/valkey/1789cb9924bd-linux-arm64.csv,security/accepted-risks/apps.json,platform-team@example.org,2026-12-31T10:00:00Z,Debian 13 has no fixed perl-base yet.,2026-12-09,2026-12-26
```

To find the decision after [unpacking the result](install.md#with-kubectl):

```sh
grep -w 'CVE-2026-148636' scan-result/accepted.csv
```

The `accepted` column in `index.csv` counts accepted findings per image.
The number of data rows in `accepted.csv` is `.status.findings.accepted` on
the VulnerabilityScan and is exported as the
[`flux_vulnerabilityscan_findings_accepted` gauge](monitoring.md#vulnerabilityscan-metrics).
These findings do not count toward the active severity totals.

## When an acceptance ends

An entry applies from its `timestamp` up to, but not including, `expires`.
At `2027-02-01T00:00:00Z`, the Valkey finding becomes active again if it is
still present and nothing else covers it. It returns to the image's file with
its original `first_seen`; no Git change or new image scan is needed.
When several entries apply, `accepted.csv` shows the one that expires last.
A scan that is suspended, or whose `Ready` condition is not `True`, keeps its
last report until it runs again.

- **Let it expire:** the expired entry can stay in Git. If a fix becomes
  available before expiry, it appears in `fix` and the acceptance continues.
- **Extend it:** review the finding again. Set a new `timestamp` and `expires`
  on the entry so the pull request records the new decision without changing
  the start for other entries.
- **Take it back early:** delete the entry and merge the change. Check for
  other entries that still cover the finding.

## Check delivery

Flux Scanner checks the source every 10 minutes. To apply a merged change at
once, [request a reconciliation](api/v1/scannerconfig.md#reconciliation). Then
check the ScannerConfig:

```sh
kubectl -n flux-system describe scannerconfig flux-scanner
```

`Ready` does not depend on the accepted-risk source. Look for
`AcceptedRisksSourceReady` and compare
`.status.acceptedRisksSource.lastAppliedRevision` with the revision you merged.

- **`True`:** the revision was applied. Check the condition's skip counts and
  the `AcceptedRisksSkipped` warning event for the file and field to correct.
  Invalid JSON skips a document; a bad entry or product can be skipped while
  the rest applies. If the path has no `.json` files, nothing is accepted.
- **`False` (`ArtifactFailed`):** read the condition message. Either the source
  is missing or cannot be fetched, or the revision is rejected because every
  document is skipped or a source limit is exceeded. The last applied
  revision of the same source and path stays in force, but its entries still
  expire. The controller log names the file and the field of each skip:

  ```sh
  kubectl -n flux-system logs deploy/flux-scanner -c manager | grep "Skipped accepted-risk content"
  ```

See the ScannerConfig reference for the
[source limits](api/v1/scannerconfig.md#accepted-risks) and the
[conditions](api/v1/scannerconfig.md#conditions).
