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
- `internal/scanner/server/doc.go` for the scanner API

## Upgrading an engine

- Compare the findings with the CLI of the same version, and Trivy's SBOMs
  with the CLI run on the same directory.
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

Accepted by design. Do not report these or add guards for them:

- NetworkPolicy is what keeps other pods away from our ports. A cluster
  that does not enforce it is not supported as a secure setup.
- Without `--upload-tls-dir`, the upload port (9292) has no authentication
  and no TLS. It takes an SBOM only for an image that an active Job is
  working on. With it, the port has TLS and takes an SBOM only with the
  token of a pod of that Job.
- The artifact port (9091) has no authentication and no TLS, as in
  source-controller. The metrics port is open, as in Flux.
- The scanner API has no authentication. It listens on loopback only
  (`127.0.0.1:9090`) and refuses to start on any other address.
- Who can create pods or read Secrets in the namespace of the controller
  is trusted.
- Who can edit the VulnerabilityScan of a namespace can hide findings of
  that namespace with VEX statements.
- Who can edit the ScannerConfig, the sources of the namespace of the
  controller or what they fetch can hide findings of every namespace with
  VEX statements.
- The publishers of the vulnerability databases are trusted.
- With `runAsRoot`, the SBOM Job reads an untrusted image as root with one capability.
