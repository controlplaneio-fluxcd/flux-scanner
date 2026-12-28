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
the HTTP API of the scanner with its client, the `sbom` command and the
`health` command of the probes. Each
scanner program is a Go module of its own, `scanners/grype` and
`scanners/trivy`. The controller does not call the scanner yet.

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
│   │   ├── client/   # Client of the scanner API, for the controller and for the Jobs,
│   │   │             # and the health command of the scanner programs
│   │   ├── sbomcmd/  # The sbom command that an SBOM Job runs
│   │   └── fake/     # Made-up engine and a running scanner, for tests
│   └── vex/          # Matches VEX statements to findings
├── scanners/
│   ├── grype/        # Scanner program of the Grype engine, a Go module of its own: the engine
│   │                 # (Syft and Grype as libraries), the serve, sbom and health commands,
│   │                 # its Dockerfile
│   └── trivy/        # Scanner program of the Trivy engine, a Go module of its own: the engine
│                     # (Trivy as a library), the serve, sbom and health commands, the scan
│                     # and check-database commands that the engine starts, its Dockerfile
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

The repository has three Go modules, the root, `scanners/grype` and
`scanners/trivy`, and no `go.work`. A scanner module requires the root module
with a `replace` to `../..`, which lets it import the packages under
`internal/`. The go command skips a nested module: `./...` in the root does
not reach `scanners/`.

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
- A scanner program is one `package main` with three commands: `serve` is
  `internal/scanner/server` and `sbom` is `internal/scanner/sbomcmd`, each
  with the engine of the program, and `health` is `client.Health`, which
  opens no engine and writes no file. What does not depend on the engine
  goes into the shared packages, not into a scanner program.
- The probes of the scanner container run the `health` command: the scanner
  listens on a loopback address, where the kubelet cannot reach it. The
  command exits with 0 when the scanner answers `GET /v1/status` with 200,
  whatever the status says, and with 1 otherwise. The program has the same
  path in the image of every engine, `/scanner`, so one probe command works
  with any of them. The local builds keep their names
  (`bin/flux-scanner-grype`, `bin/flux-scanner-trivy`).
- `Engine.Scan` returns a `scanner.EngineScan`: the findings, and the name
  of the distribution of the image when the engine has no advisories for its
  packages (`UnsupportedOS`), which the scanner serves as `unsupportedOS`
  with the findings. An image of a distribution that is past its end of life
  has one more finding, `scanner.EndOfLifeID`. The Trivy engine reports
  both, the Grype engine neither yet.
- The scanner refuses a database build that says it was built more than 24
  hours after now, as a build that failed its check: the age of a build is
  counted from that time.
- The scanner gives the download of a database build the room that the
  volume has for it (`roomFor` in `internal/scanner/server/database.go`):
  what the volume has left, less the size of the largest upload, also for
  the first build. `Database.Download` takes it as `maxBytes`, and an engine
  stops at the lower of it and its own size limit, with the archive and the
  files unpacked from it counted together while both are on the volume. A
  download that fails leaves nothing in its directory. The Grype engine does
  not count the indexes that Grype's import adds after it has unpacked.
- The image of a platform is found in an index by `sbomcmd.PlatformImages`,
  for the size check of the `sbom` command and for the engine that pulls it,
  so that both mean the same image. The size check counts the config of an
  image with its layers.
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
- The Trivy engine links the packages of Trivy below its commands
  (`pkg/fanal`, `pkg/scan`, `pkg/db`) and never `pkg/commands`. It makes an
  SBOM and scans one with the settings of the `trivy` program, which are
  copied from unexported code of Trivy (`disabledAnalyzers` and `sbomOption`
  in `scanners/trivy/sbom.go`, the scan options in `scan.go`). None of
  Trivy's analyzers of the config of an image is on. An upgrade of Trivy
  compares the SBOMs and the findings with the ones of the `trivy` program
  of the same version, and raises `sbomRevision` when what an SBOM holds
  changes. The revision is 2. `TestDisabledAnalyzers` names every analyzer
  that is off: an upgrade compares its list with `disabledAnalyzers` in
  `pkg/commands/artifact/run.go` of Trivy.
- An SBOM of the Trivy engine is the CycloneDX that Trivy writes, with one
  property of our own on the operating system component of an Alpine image:
  `flux-scanner:alpine:repository-release`, the release of
  `etc/apk/repositories`. Trivy matches the packages against the advisories
  of that release and keeps it in no SBOM, so the scan reads the property
  and gives it to Trivy (`repositoryApplier` in `scanners/trivy/scan.go`).
- A scan of the Trivy engine adds the `END-OF-LIFE` finding as its first
  finding when Trivy says the release is past its end of life, and names the
  distribution when Trivy has no detector for its packages
  (`ErrUnsupportedOS`) or could not name it (`unknown`). An image with no
  packages of a distribution is not unsupported: the packages are counted
  in the SBOM, whatever family it names. The time that decides the end of
  life is the clock of the machine unless `Options.Now` sets it, which a
  test does.
- A scan of the Trivy engine also names the distribution when Trivy has a
  detector for it and the database of the scan holds no advisory in the
  bucket of its family and release (`withoutAdvisories` and `advisoryBucket`
  in `scanners/trivy/distribution.go`): Trivy finds nothing then, and says
  nothing. The name of a bucket comes from trivy-db's own functions, and the
  release in it is the one that Trivy's detector of the family asks for,
  copied from `pkg/detector/ospkg/<family>`. It is done for Alpine, with the
  release of its package repositories, AlmaLinux, Amazon Linux, Azure Linux,
  CBL-Mariner, Debian, Ubuntu, Rocky Linux, Oracle Linux, Photon OS, SUSE
  Linux Enterprise, SLE Micro, openSUSE Leap and Tumbleweed, Wolfi,
  Chainguard, Echo, MinimOS and Bottlerocket, and CoreOS is always named,
  as Trivy's detector for it matches nothing. It is not done for Red Hat
  and CentOS, which Trivy matches by the repositories of Red Hat, for Ubuntu
  with extended security maintenance, and for an image whose packages Trivy
  matches with the advisories of a supplier (`suppliedBy`). A release that
  Trivy has no end-of-life date for is supported when the database has its
  advisories. `TestScan_Advisories` scans a package of every family with an
  advisory in the bucket, and fails when an upgrade of Trivy or trivy-db
  reads another one. An upgrade of Trivy also compares the detectors and
  the suppliers of `pkg/detector/ospkg/detect.go` with the two functions.
- An SBOM with more than one operating system component is not an SBOM of
  the Trivy engine, and its scan fails as the scan of an invalid SBOM
  (`readDistribution`): Trivy would scan it with whichever its map gives
  first. The family and the release of a distribution are cut at 64 bytes
  each where a scan names them (`cutName`), in the `END-OF-LIFE` finding and
  in `unsupportedOS`.
- Trivy keeps state for the whole process: the one vulnerability database
  that trivy-db has open, one temp directory, and the default logger of
  `log/slog`. So the Trivy engine runs a scan and the check of a database
  build in a process of their own, the `scan` and `check-database` commands
  of the program, which the usage does not list. It makes one SBOM at a time,
  and `NewEngine` sets `slog.Default`. No code of the `serve` and `sbom`
  commands opens a vulnerability database (`openDatabase` in
  `scanners/trivy/database.go`).
- Trivy creates its temp directory once for a process, in the temp
  directory of the first SBOM. A process makes its SBOMs with one temp
  directory, and `CreateSBOM` fails for a request with another one
  (`checkTempDir`).
- The scan and check processes write the warnings of Trivy to their
  standard error, each as a line that starts with `trivy-warning: `. The
  engine logs the first five of a process as one warning, with the image of
  the scan, and keeps them out of the error of a process that fails. Three
  warnings of Trivy that say nothing of the image are passed on by no
  command (`adviceWarnings` in `scanners/trivy/log.go`), matched as Trivy
  writes them: the hint on the severities of other vendors, which comes
  with nearly every scan, and the second line of the warnings about a
  release past its end of life and about an image with no OS package.
- Trivy logs the error of an analyzer at debug level and goes on with the
  image. The Trivy engine catches the three log records that say so
  (`droppedErrors` in `scanners/trivy/log.go`), which are matched as Trivy
  writes them. An SBOM fails only when a package database could not be read:
  the error was wrapped by a function of Trivy's analyzers of the packages
  of a distribution (`pkg/fanal/analyzer/pkg`: apk, dpkg, rpm and the
  inventory of Bottlerocket), or by no function of Trivy at all. Any other
  file that cannot be parsed, such as a Java archive, is skipped, and the
  `sbom` command logs a warning with its path, for the first twenty files
  and a count of the rest. An upgrade of Trivy checks the three records
  against the code of Trivy; `TestCreateSBOM_PackageDatabaseErrors`,
  `TestCreateSBOM_SkippedFiles` and `TestWrappedBy` fail when one changes.
- The Java archives of an image are read by the analyzer of
  `scanners/trivy/jar.go`, which is Trivy's own with another source of
  answers: the `JavaLookup` function of the request, asked one batch per
  layer. Trivy's `jar` analyzer is switched off. The engine never opens an
  index of Java archives to make an SBOM and never downloads one for it.
- The Trivy scanner program imports the pure Go SQLite driver by name
  (`scanners/trivy/sqlite.go`), as Trivy's library does not register it.
  Without it Trivy finds no package in an RPM image, and no lookup in the
  index of Java archives works.
- The index of Java archives is read with statements of our own, copied
  from trivy-java-db, through `database/sql` with the context of the request
  (`scanners/trivy/javaindex.go`): trivy-java-db's functions take no
  context. `TestLookupJava_AsTrivy` compares the answers with the ones of
  trivy-java-db at every upgrade. A group, a name or a version of more than
  512 bytes is no answer and no question: the statements compare the length
  of a value, which SQLite knows without loading it, and the lookup of a
  group counts at most 100,000 rows. The check of a build refuses an index
  with such a value in a row.
- The Trivy engine opens an image itself, with the credentials of the request
  and no others, and hands it to Trivy. A build of a database of Trivy is
  named after the digest of the layer of its OCI artifact, which is the same
  on every registry that publishes it.
- A build of a database of Trivy is unpacked by the engine and not by Trivy
  (`unpackArchive` in `scanners/trivy/database.go`): a layer that its
  manifest says is over 8 GiB is not read, and the archive is unpacked as it
  arrives, regular files with plain names only, up to 16 files and 16 GiB
  or the room that the volume has when that is less, with a `metadata.json`
  of at most 1 MiB, until the context ends. The check
  of a build of the vulnerability database asks for a vulnerability and for
  an advisory in a bucket that the database names, and the check of the
  index of Java archives for a row in each of its tables.
- An error of the Trivy engine about a repository flag names the flag and
  the place of the value, and never the value, which can hold a password or
  a token (`repositoryError`).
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
- Tests of the Trivy scanner download nothing. `TestMain` builds the program
  once, and the engine of a test starts it for every scan and check, so the
  test process never opens a vulnerability database and the tests use as many
  databases as they need. They write a small vulnerability database with the
  public functions of trivy-db and a bolt handle of their own
  (`writeDatabase`) and a small index of Java archives with trivy-java-db
  (`writeJavaIndex`), publish both as OCI artifacts in the in-process
  registry, build their images there, and run the real server and store with
  the Trivy engine (`startScanner`). A test gets its engine from `newEngine`,
  which puts back the temp directory and the default logger of the process
  when the test ends. Every SBOM request of the test run has one temp
  directory (`sbomTempDir`), as a process has, and a test that depends on the
  end of life of a distribution or on the age of a build sets the clock of
  the engine and of the server.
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
- Run `make trivy-test` to execute the tests of the Trivy scanner, it runs
  `trivy-tidy`, `trivy-fmt` and `trivy-vet` first
    - Single test: `make trivy-test GO_TEST_ARGS="-run TestScan"`
- Run `make trivy-lint` after changing the Trivy scanner and fix lint errors
- Run `make trivy-build` to build `./bin/flux-scanner-trivy`
- Run `make trivy-docker-build` to build the container image of the Trivy
  scanner, with the root of the repository as the build context
- Run `make run` to run the controller against the cluster in the current kubeconfig
- Run `make docker-build` to build the container image
- Run `make kind-load` to build the image and load it into a local kind cluster
- Run `make install` to apply the CRD, and `make deploy` to apply the CRD,
  the RBAC and the controller with kustomize. The `flux-system` namespace
  must exist.

`make tidy`, `make fmt`, `make vet`, `make fix`, `make test`, `make build`
and `make lint` are for the root module alone. Each scanner has its own, with
`grype-` or `trivy-` in front: `make grype-test` and `make grype-build` run
`grype-tidy`, `grype-fmt` and `grype-vet` first, and `make grype-fix` applies
the `go fix` modernizers. `make all` runs the targets of the three modules.

CI runs `make lint`, `make test` and `make build` in the `controller` job,
`make grype-lint`, `make grype-test` and `make grype-build` in the
`scanner-grype` job, and `make trivy-lint`, `make trivy-test` and
`make trivy-build` in the `scanner-trivy` job. Each fails if the working tree
has a changed or a new file after that, so run `make test`, `make grype-test`
and `make trivy-test` before committing.
