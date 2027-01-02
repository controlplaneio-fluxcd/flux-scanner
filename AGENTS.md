# AGENTS instructions

## Code

- Never remove or rename a field of the v1 API.
- Never change the number of an `sbom` exit code.
- Import Grype and Syft only in `scanners/grype`, and Trivy only in
  `scanners/trivy`.
- Never put what a Job, the kubelet or the scanner said about a failed
  image in the status, an event or the artifact. It goes to the log.
- Never send the scanner a partial list of the images in use: it deletes
  the SBOMs that are not on the list.
- Never hold the lock of the SBOM Jobs during a call to the API server
  or the scanner.
- Before reading another field of a cached pod or node, add it to the
  cache transform.
- When `make generate` changes `config/rbac/role.yaml`, make the same
  change in `charts/flux-scanner/templates/rbac.yaml`.

## Comments

- A doc comment says what the function or type is for, in one to three
  lines.
- Inside a function, comment only why: a constraint, a workaround, a bug
  upstream. Never retell the code.
- When you change code, fix its comment or delete it.

## Docs

Update in the same pull request:

- `docs/api/v1/vulnerabilityscan.md` for the VulnerabilityScan API, its
  conditions, reasons and what starts a reconciliation
- `docs/api/v1/scannerconfig.md` for the ScannerConfig API, its Secrets,
  conditions and reasons
- `docs/api/v1/artifact.md` for the files of the artifact
- `docs/monitoring.md` for the metrics and their labels
- `internal/scanner/server/doc.go` for the scanner API
- `skills/flux-scanner/SKILL.md` for the files of the artifact, and
  `skills/flux-scanner/references/documents.md` for the VEX and
  accepted-risks formats and how a product or a vulnerability matches

## Upgrading an engine

- Compare the findings with the CLI of the same version, and Trivy's SBOMs
  with the CLI run on the same directory. The `trivy` CLI reports the
  findings on kernel-header packages, which the Trivy scanner leaves out.
- Compare the code we copied from the engine with the new version.
- Raise `sbomRevision` when the SBOMs change, and `scanRevision` when the
  findings change for the same SBOM and database.

## Commands

- `make test lint build` for the controller. Prefix each target with
  `grype-` or `trivy-` for a scanner.
- Run the tests of all three modules before committing.
- `make install`, `uninstall`, `deploy`, `undeploy` and `run` act on the
  current kubeconfig context.

## Threat model

The threat model is in [SECURITY.md](SECURITY.md). What it lists is accepted
by design: do not report it or add guards for it.
