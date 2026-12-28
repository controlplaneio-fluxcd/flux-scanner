# AGENTS instructions

## Project Overview

Flux Scanner is a Kubernetes controller that scans the container images of
running pods for known vulnerabilities. A namespace opts in with a
`VulnerabilityScan` object (`fluxcd.controlplane.io/v1`), and the controller
publishes the findings of that namespace as a Flux `ExternalArtifact`.

The project is in its scaffolding phase. The repository holds the API types,
the CRD, the Kubernetes manifests and a controller built with
controller-runtime and the Flux runtime packages. The controller manages the
finalizer and the conditions of a VulnerabilityScan, checks its spec, and
watches the pods and the nodes of the cluster to list the images that the
selected pods run. It does not scan images and does not publish the artifact
yet.

The scanning is done by a scanner program, one per engine (Grype, Trivy),
which runs as a second container next to the controller and as the `sbom`
command of the Jobs that pull the images. The repository holds the code that
the scanner programs share: the engine interface, the files on the volume,
the HTTP API of the scanner with its client, and the `sbom` command. The
scanner program of Grype is a Go module of its own under `scanners/grype`.
There is no scanner program of Trivy yet, and the controller does not call
the scanner yet.

### Repository Structure

```bash
├── api/
│   └── v1/           # VulnerabilityScan types, constants and generated deep copies
├── cmd/
│   └── controller/   # Main entrypoint of the controller
├── internal/
│   ├── artifact/     # Writes the CSV files of the published artifact
│   ├── controller/   # VulnerabilityScan reconciler, pod and node watches, and the envtest suite
│   ├── scanner/      # What the scanner programs of the two engines share: the Finding type,
│   │   │             # the reading of an image reference, the Engine interface, the bodies of
│   │   │             # the scanner API, the exit codes of a Job
│   │   ├── store/    # Files of the scanner on the volume: SBOMs, findings, database builds
│   │   ├── server/   # The scanner: its HTTP API, the scans and the life of the databases
│   │   ├── client/   # Client of the scanner API, for the controller and for the Jobs
│   │   ├── sbomcmd/  # The sbom command that an SBOM Job runs
│   │   └── fake/     # Made-up engine and a running scanner, for tests
│   └── vex/          # Matches VEX statements to findings
├── scanners/
│   └── grype/        # Scanner program of the Grype engine, a Go module of its own: the engine
│                     # (Syft and Grype as libraries), the serve and sbom commands, its Dockerfile
├── config/
│   ├── crd/          # CRD generated from the API types
│   ├── rbac/         # Roles and bindings, role.yaml is generated from the rbac markers
│   ├── manager/      # Service account and Deployment of the controller
│   ├── default/      # Kustomize overlay that deploys all of the above
│   ├── samples/      # Example VulnerabilityScan
│   └── testdata/     # Manifests used by the tests
├── docs/
│   └── api/v1/       # API documentation, one file per CRD, and the artifact format
├── hack/             # License header for the generated Go files
├── .github/          # CI workflows
├── Dockerfile        # Container image for the controller
├── PROJECT           # Kubebuilder project file
└── Makefile          # Build, test, lint and deploy targets
```

Shared Go packages go under `internal/`. There is no `pkg/` directory.

The repository has two Go modules, the root and `scanners/grype`, and no
`go.work`. The scanner module requires the root module with a `replace` to
`../..`, which lets it import the packages under `internal/`. The go command
skips a nested module: `./...` in the root does not reach `scanners/`.

The `plans/` directory is local, ignored by git and a Go module of its own,
so that the scratch code in it stays out of the main module.

## Rules of Engagement for AI Agents

- Do not deviate from the established patterns in the codebase
- New files must have a license header matching existing files
- All new features must have associated tests
- Never run `git tag` and never push tags
- Follow the Go code style used in the project
- Add proper doc comments for new functions and types
- After modifying a function or type, update its doc comment
- Add comments for complex logic but don't comment obvious code
- Read existing tests before writing new ones
- Run individual tests when debugging, run the full test suite when done
- Replace `interface{}` with `any` type alias
- Use `go doc` to read func signatures in external packages
- Don't add a dependency before the code that needs it

## Code Conventions

- Every `.go` file starts with the two-line AGPL-3.0 header, enforced by the
  `revive.file-header` lint rule. Generated files get it from
  `hack/boilerplate.go.txt`.
- The API follows the Flux Operator kinds, with which it shares the API group:
  the interval and the suspension are annotations and not spec fields, the
  conditions are `Ready`, `Reconciling` and `Stalled`, and the status has no
  top-level `observedGeneration`.
- The API is `v1`, so every field is a compatibility commitment. Adding an
  optional field is safe, removing or renaming one is not.
- Validation belongs in the CRD, as kubebuilder markers on the types. A rule
  over several fields is a CEL rule (`XValidation`). A CEL rule cannot read a
  field named `@id` from the object that holds it, so those fields have schema
  rules only.
- Never edit `api/v1/zz_generated.deepcopy.go`,
  `config/crd/bases/fluxcd.controlplane.io_vulnerabilityscans.yaml` or
  `config/rbac/role.yaml`. Change the types or the `+kubebuilder` markers and
  run `make generate`.
- The reconciler writes the status and the finalizers with the Flux `patch`
  helper and sets conditions with the Flux `conditions` package.
- An image reference is read by `scanner.ParseImageName` and nowhere else, so
  that every package gives an image the same name.
- The controller watches pods and nodes cluster-wide and nothing else
  cluster-wide. The cache keeps of them only what `TransformPod` and
  `TransformNode` in `internal/controller/cache.go` let through: code that
  reads another field of a cached pod or node adds it there first, and to
  `podChanged` when a change of it must start a reconciliation. Of the state
  of a container the cache keeps one fact, whether it waits for its image.
- Pods and nodes are read through the cache only: the ClusterRole grants
  `list` and `watch` on them and not `get`.
- ReplicaSets and Jobs are not watched. The owner of one is read from the API
  server with the uncached `APIReader` when a pod points at it, and the answer
  is used by the reconciliations of the next hour.
- The root module imports no engine library (Grype, Syft, Trivy). An engine
  is linked into its scanner program only, behind the `scanner.Engine`
  interface.
- A scanner program is one `package main` with two commands: `serve` is
  `internal/scanner/server` and `sbom` is `internal/scanner/sbomcmd`, each
  with the engine of the program. What does not depend on the engine goes
  into the shared packages, not into a scanner program.
- The Grype engine matches with the defaults of the `grype` program, which
  are copied from unexported code of Grype (`scanners/grype/scan.go` and
  `sbom.go`). An upgrade of Grype or Syft compares the findings with the ones
  of the `grype` program of the same version on the same SBOMs, and raises
  `sbomRevision` when what an SBOM holds changes.
- The Grype scanner program imports the pure Go SQLite driver by name. Syft
  reads the package database of an RPM image with it, and finds no package
  without it.
- Grype logs a failed database lookup and returns the findings it has, with
  no error. A scan of the Grype engine fails instead, when a statement on the
  database failed while it ran (`readFailures` in `scanners/grype/database.go`).
  Any other error of a lookup is about a package: Grype skips the package and
  the scan logs a warning. The provider of a scan (`skippedLookups` in
  `scanners/grype/scan.go`) has every method of the provider that Grype makes
  for its database. An upgrade of Grype that adds a method to that provider
  adds it there, which `TestSkippedLookups` checks.
- Grype, Syft and stereoscope log through `scanners/grype/log.go`: their
  warnings and errors go to the log of the program, and nothing below.
- The settings Syft makes an SBOM with are written into the SBOM. None of them
  comes from the environment of the process (`sbomConfig`).
- An error of the Grype engine shows a database URL without its user
  information and its query (`redacted`), as a mirror can have a password or
  a token there.
- The controller links `internal/scanner`, `internal/scanner/client` and, in
  its tests, `internal/scanner/fake`. It must not import
  `internal/scanner/sbomcmd`, the only package that imports
  go-containerregistry and the Flux auth packages with their cloud SDKs. For
  the same reason the `scanner` package itself imports none of them.
- A digest, a platform, an engine name, an SBOM revision and a database
  build name are validated before they become a path, and the store reaches
  the volume through `os.Root`.
- The store serves no findings of an SBOM other than the stored one: an
  upload removes the findings of the SBOM it replaces before it replaces it,
  and a scan writes its findings only if no SBOM was uploaded since it read
  its own.
- The API of the scanner is not a user-facing API and has no page under
  `docs/`. It is documented in the package comment of
  `internal/scanner/server` (`doc.go`): a change to a route, a body, a
  status code or a limit updates that comment and the typed method of
  `internal/scanner/client` in the same pull request.
- The exit codes of the `sbom` command (`scanner.ExitCode`) are read by the
  controller from the status of a pod. A code keeps its number.
- Tests use Gomega with the dot-import and are table-driven. Ginkgo is not used.
- Tests of the scanner packages use `fake.Start`, which runs the real server
  and store with a made-up engine in a temporary directory, and the
  in-process registry of go-containerregistry for an image to pull. They do
  not sleep to synchronise: the clock (`fake.Clock`), the database check and
  the retry delays are injected, and `Scanner.Wait` returns when the scans
  are done.
- Tests of the Grype scanner download nothing. They build a small database
  with the writer of Grype and serve its listing and archive from a local
  HTTP server (`publisher`), build their images in the in-process registry,
  and run the real server and store with the Grype engine (`startScanner`).
- Controller tests run against a real API server started by
  `github.com/fluxcd/pkg/runtime/testenv`, and call `Reconcile` directly.
  envtest has no kubelet: no pod and no Job ever runs, so a test writes the
  status of a pod and creates the Node objects itself. One test,
  `TestVulnerabilityScanReconciler_Watches`, runs the controller in a manager
  of its own, with the permissions of `config/rbac/role.yaml`, to check the
  watches, the trimmed cache and the ClusterRole.
- Every validation rule of the CRD has cases in
  `internal/controller/vulnerabilityscan_validation_test.go`, both accepted
  and rejected, checked against the API server.
- `make test` downloads the ExternalArtifact CRD of source-controller to
  `config/crd/bases/externalartifacts.yaml`, at the version of
  `github.com/fluxcd/source-controller/api` in `go.mod`. The file is ignored
  by git. Apart from that download, tests use no network beyond loopback
  and never a Kubernetes cluster.

## Documentation

- `docs/api/v1/vulnerabilityscan.md` documents the VulnerabilityScan API and
  `docs/api/v1/artifact.md` documents the published ExternalArtifact and the
  files of its archive. Both are written by hand.
- A change under `api/v1` updates `docs/api/v1/vulnerabilityscan.md` in the
  same pull request. This covers fields, validation rules, defaults,
  annotations, conditions and reasons.
- A change to the files of the artifact, such as a file name, a column or
  the order of the lines, updates `docs/api/v1/artifact.md` in the same pull
  request.
- Keep the example in `config/samples/` and the examples in the docs valid.
  `TestManifests_Validation` creates the example of `config/samples/` and the
  manifests of `config/testdata/` on the API server. The Deployment, the RBAC
  other than the ClusterRole of the controller, and the examples in the docs
  are not tested.
- Write plain, direct technical prose. Document what the controller does,
  not how the code is laid out.

## Development Commands for AI Agents

All development goes through the Makefile, which installs the pinned tools
into `bin/` and stamps `main.VERSION`.

- Run `make generate` after changing the API types or the `+kubebuilder` markers
- Run `make test` to execute all Go tests, it runs `tidy`, `generate`, `fmt` and `vet` first
    - Single test: `make test GO_TEST_ARGS="-run TestVulnerabilityScan_SpecValidation"`
- Run `make lint` after completing a task and fix lint errors
- Run `make fix` to apply the `go fix` modernizers
- Run `make build` to build `./bin/flux-scanner`
- Run `make grype-test` to execute the tests of the Grype scanner, it runs
  `grype-tidy`, `grype-fmt` and `grype-vet` first
    - Single test: `make grype-test GO_TEST_ARGS="-run TestScan"`
- Run `make grype-lint` after changing the Grype scanner and fix lint errors
- Run `make grype-build` to build `./bin/flux-scanner-grype`
- Run `make grype-docker-build` to build the container image of the Grype
  scanner, with the root of the repository as the build context
- Run `make run` to run the controller against the cluster in the current kubeconfig
- Run `make docker-build` to build the container image
- Run `make kind-load` to build the image and load it into a local kind cluster
- Run `make install` to apply the CRD, and `make deploy` to apply the CRD,
  the RBAC and the controller with kustomize. The `flux-system` namespace
  must exist.

`make tidy`, `make fmt`, `make vet`, `make fix`, `make test`, `make build`
and `make lint` are for the root module alone. The Grype scanner has its own:
`make grype-test` and `make grype-build` run `grype-tidy`, `grype-fmt` and
`grype-vet` first, and `make grype-fix` applies the `go fix` modernizers.
`make all` runs the targets of both modules.

CI runs `make lint`, `make test` and `make build` in the `controller` job,
and `make grype-lint`, `make grype-test` and `make grype-build` in the
`scanner-grype` job. Both fail if the working tree has a changed or a new
file after that, so run `make test` and `make grype-test` before committing.
