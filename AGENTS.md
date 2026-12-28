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
selected pods run. It has the SBOM of each image made by a Job and asks the
scanner for the findings. On a completed round it applies the namespace's
severities and VEX statements, publishes the archive as `flux-scanner-result`
and writes its digest, coverage and summary to the VulnerabilityScan.

The scanning is done by a scanner program, one per engine (Grype, Trivy),
which runs as a second container next to the controller and as the `sbom`
command of the Jobs that pull the images. The repository holds the code that
the scanner programs share: the engine interface, the files on the volume,
the HTTP API of the scanner with its client, the `sbom` command and the
`health` command of the probes. Each
scanner program is a Go module of its own, `scanners/grype` and
`scanners/trivy`. The Deployment probes its `scanner` container with
`/scanner health`.

The controller and the scanner work together as follows:

- The controller asks the scanner for the findings of every image, on the
  loopback address of their pod. For an image that the scanner has no SBOM
  of, it starts an SBOM Job in its own namespace, one per image and platform,
  whatever number of VulnerabilityScans run the image.
- An SBOM Job runs the image that the `scanner` container runs, by its
  digest, with the `sbom` command, under the service account
  `flux-scanner-sbom`. It pulls the image and uploads the SBOM to the upload
  endpoint of the controller, port 9292, which passes it on to the scanner.
  Uploads are not authenticated. The endpoint accepts an SBOM only for the
  digest and platform of an active Job.
- The controller reads how a Job ended from the Job and its pod, deletes the
  Job, and starts the next Job of a failed image after a delay, or at once
  when the VulnerabilityScan asks with `reconcile.fluxcd.io/requestedAt`.
- Once its caches are filled and the scanner first answers a status read,
  the controller sends the list of the images in use, then sends it every
  hour for the retention of the SBOMs. The first list needs no usable database.
- The controller serves the `artifacts/` sub-path of the claim. Only the
  scanner mounts `scanner/`. The CSV files are staged on the manager's
  `emptyDir`, outside the served directory.

### Repository Structure

```bash
├── api/
│   └── v1/           # VulnerabilityScan types, constants and generated deep copies
├── cmd/
│   └── controller/   # Main entrypoint of the controller
├── internal/
│   ├── artifact/     # Writes the CSV files of the published artifact
│   ├── controller/   # VulnerabilityScan reconciler, pod and node watches, the SBOM Jobs,
│   │                 # the upload endpoint and the envtest suite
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
│   ├── manager/      # Deployment of the controller and its scanner, with their volume,
│   │                 # Service, NetworkPolicy and service accounts
│   ├── default/      # Kustomize base of all of the above, which names no engine
│   ├── install/
│   │   ├── grype/    # Overlay that deploys the base with the Grype scanner
│   │   └── trivy/    # Overlay that deploys the base with the Trivy scanner
│   ├── samples/      # Example VulnerabilityScan
│   └── testdata/     # Manifests used by the tests
├── docs/
│   ├── api/v1/       # API documentation, one file per CRD, and the artifact format
│   └── diagrams/     # Diagrams of the README, HTML source with light and dark PNG renders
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
- A round publishes its archive, then its ExternalArtifact, then the scan
  status. Coverage and summary are what `internal/artifact.Write` counted
  in the files. An unsupported image keeps its file and contributes its
  findings but counts only in `coverage.unsupported`. An `END-OF-LIFE`
  finding takes the same severity and VEX paths as any other finding.
- The ExternalArtifact is read by its fixed name with the uncached API
  reader. Its controller owner UID is checked before the archive is built;
  writes to an existing object use its resource version. Never adopt an
  unowned object or add a watch for the result.
- The archive filename follows source-watcher's Adler-32 directory hash.
  Reusing a file requires the digest of the CSV tree as well as verification
  of the archive against the inventory. Repairing the same bytes must not
  change the ExternalArtifact. Garbage collection keeps the current file;
  finalization removes its directory even if no inventory was written.
  The leader removes orphan namespace directories before serving or reconciling.
- An image reference is read by `scanner.ParseImageName` and nowhere else, so
  that every package gives an image the same name.
- The controller watches pods and nodes cluster-wide and nothing else
  cluster-wide. The cache keeps of them only what `NewPodTransform` and
  `TransformNode` in `internal/controller/cache.go` let through: code that
  reads another field of a cached pod or node adds it there first, and to
  `podChanged` when a change of it must start a reconciliation. Of the state
  of a container the cache keeps one fact, whether it waits for its image.
- Pods and nodes are read through the cache only: the ClusterRole grants
  `list` and `watch` on them and not `get`. The exceptions are in the
  namespace of the controller. The pod of an SBOM Job is listed from the API
  server when the cache does not show it, or not how it ended: a Job can be
  seen as failed before the end of its pod is, and a pod is gone only when
  the API server says so. The pod of the controller itself is read with
  `get`, which the Role of that namespace grants, for the image that its
  `scanner` container runs.
- The pods of the SBOM Jobs are not workloads: `listImages`, the images in
  use and `requestsForPod` leave out the pods of the namespace of the
  controller that carry the labels of an SBOM Job (`sbomJobPod`). The labels
  alone, in another namespace, hide nothing.
- ReplicaSets and the Jobs of the workloads are not watched. The owner of one
  is read from the API server with the uncached `APIReader` when a pod points
  at it, and the answer is used by the reconciliations of the next hour.
- The SBOM Jobs are watched, and only they: the cache holds the Jobs of the
  namespace of the controller that have the labels of an SBOM Job. The cache
  keeps more of the pods of those Jobs than of other pods (`NewPodTransform`):
  their phase and the details needed to tell whether and why they failed.
- The files of `internal/controller` are named after what they hold:
  `vulnerabilityscan_*.go` for the reconciler, `sbomjob.go` for the Job and
  its settings, `sbomjob_failure.go` for how a failed Job is read,
  `sbomjobs.go` for the Jobs that run, `upload.go` for the upload endpoint,
  `scanner_monitor.go` for the status of the scanner and `imagesinuse.go` for
  the retention list.
- While a later scan round is in progress the Ready condition keeps the
  value of the last round, next to a `Reconciling` condition. It is unknown
  when the spec is new or the previous Ready condition was not the result
  of a round, as with `ScannerNotReady` or `ReconciliationFailed`.
- The controller never reads a Secret and has no permission to. The pull
  secrets of the scanned images are named by the `imagePullSecrets` of the
  `flux-scanner-sbom` service account and mounted into the SBOM Jobs.
- The state of the SBOM Jobs is kept in memory (`SBOMJobs`): the queue, the
  failures and the delays. After a restart the Jobs that exist are found by
  their labels and their annotations. A change there keeps these properties:
  at most `--sbom-jobs` pods of Jobs run, also when the cache is behind, as a
  Job holds its place until its pod has ended or is gone; the end of a Job is
  read once; and the lock of `SBOMJobs` is never held during a call to the
  API server or to the scanner.
- Every call of the controller to the scanner has a time limit
  (`scannerTimeout`, `imagesInUseTimeout`, and the deadlines of the upload
  endpoint).
- The monitor reads the scanner status every second until it is ready, then
  every 30 seconds. Before the first answer, it logs a failed read at info
  once and at error if the scanner still does not answer after the startup
  probe's 150 seconds. Losing a scanner that answered is an error at once.
  The read error is for the monitor log only. A database that is not open
  yet is reported as not ready: the status cannot distinguish a missing
  build from one still being checked on the volume.
- A failed pull is a failure of the repository that was pulled from
  (`registryFailure`), and any other failure one of the image. `SBOMJobs`
  keeps the references under which an image runs, so that the next Job pulls
  from another repository.
- The reason of a failed image and its sentence are user-facing. They are
  listed in `docs/api/v1/vulnerabilityscan.md`, and a change updates that
  table. The sentence is one of `failureMessages`, written by the controller:
  nothing that an SBOM Job, the kubelet or the scanner said goes into the
  status, an event or the artifact of a namespace, as a Job reads an image
  that nobody vouches for with the pull secrets mounted. What was said is the
  `Detail` of a failure, for the log of the controller.
- The upload endpoint reads the Job for the digest and platform from the
  controller's cache on each request. It must be an SBOM Job of this
  controller, unfinished and not being deleted. Java lookups name no
  image, so any such Job suffices. Neither check needs a reconciliation.
  On its two routes the endpoint itself answers 400 `InvalidRequest` for
  an invalid digest or platform, 403 `Forbidden` for no matching active
  Job (final for `sbom`), 429 `TooManyRequests` at the request limit,
  502 `ScannerUnavailable` if forwarding fails, or 503 `NotLeader` on a
  replica or `Internal` if a cache read fails. The 429 and the cache
  error carry `Retry-After: 5`. Scanner responses pass through unchanged.
- A Job that completes did its work when it left an SBOM of the revision
  that the scanner takes. The upload endpoint tells `SBOMJobs` of every
  upload that the scanner acknowledged (`Uploaded`), by the Job UID read at
  admission. `Sync` prunes acknowledgments whose UID is absent from its
  cache list. A controller that has not seen the upload asks the scanner,
  where findings of an SBOM of a lower revision prove nothing.
- A request to try the failed images again (`SBOMJobs.Retry`) never brings a
  Job sooner than `minRetryDelay` after the Job that failed.
- The list of the images in use is never sent to the scanner when a part of
  it could not be computed: the scanner removes what no list names.
- The probes of the `scanner` container run `/scanner health`, as the kubelet
  cannot send a request to the loopback address that the scanner listens on.
  The path of the program in the scanner images and its `health` command are
  what the images and `config/manager/deployment.yaml` agree on, and
  `TestManifests_Overlays` pins them. The startup probe allows for the two
  minutes that a scanner waits for the lock of its data directory. The
  controller also keeps its own readiness check of the scanner
  (`ScannerCheck`).
- The manifests of `config/crd`, `config/rbac`, `config/manager` and
  `config/default` name no engine. What differs between the engines is in
  `config/install/grype` and `config/install/trivy`. Each overlay replaces
  the scanner placeholder and renders `flux-scanner:devel` and
  `flux-scanner-<engine>:devel`, without a registry.
- The root module imports no engine library (Grype, Syft, Trivy). An engine
  is linked into its scanner program only, behind the `scanner.Engine`
  interface.
- A scanner program is one `package main` with three commands: `serve` is
  `internal/scanner/server` and `sbom` is `internal/scanner/sbomcmd`, each
  with the engine of the program, and `health` is `client.Health`, which
  opens no engine and writes no file. What does not depend on the engine
  goes into the shared packages, not into a scanner program.
  Each program sets up its logger and engine. `server.ServeFlags` binds
  the common flags, opens the store and serves until the process stops.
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
  has one more finding, `scanner.EndOfLifeID`, first in the scan. Both
  engines cut the family and the release at 64 bytes each in that finding
  and in `unsupportedOS` (`cutName` in `internal/scanner`).
- The scanner refuses a database build that says it was built more than 24
  hours after now, as a build that failed its check: the age of a build is
  counted from that time.
- The scanner gives the download of a database build the room that the
  volume has for it (`roomFor` in `internal/scanner/server/database.go`):
  what the volume has left, less the size of the largest upload, also for
  the first build. `Database.Download` takes it as `maxBytes`, and an engine
  stops at the lower of it and its own size limit, with the archive and the
  files unpacked from it counted together while both are on the volume. A
  download that fails leaves nothing in its directory. After the engine
  checks the build, the store syncs the whole tree before switching to it.
  Grype's download limit does not count the indexes its import adds after
  it has unpacked.
- The image of a platform is found in an index by `sbomcmd.PlatformImages`,
  for the size check of the `sbom` command and for the engine that pulls it,
  so that both mean the same image. The size check counts the config of an
  image with its layers. Grype gives stereoscope the first image digest
  that `PlatformImages` returns. The SBOM names the requested reference
  and repository digest, and the manifest of the selected platform image.
  `TestCreateSBOM_Platform` checks both the source and the packages.
  Both engines pull with `sbomcmd.Authenticator`, using only the credentials
  of the request.
- Every request of a scanner program to a registry or a database server
  has the User-Agent of `scanner.UserAgentFor`, `fluxcd-scanner/<version>`
  with the `VERSION` of the program, which `main.go` also gives
  `sbomcmd.Run`.
  stereoscope sends `os.Args[0]` and has no option for it, so the Grype
  engine sets that for the time of a pull (`setProgramName` in
  `scanners/grype/sbom.go`).
- The Grype engine matches with the defaults of the `grype` program, which
  are copied from unexported code of Grype (`scanners/grype/scan.go` and
  `sbom.go`). An upgrade of Grype or Syft compares the findings with the ones
  of the `grype` program of the same version on the same SBOMs, and raises
  `sbomRevision` when what an SBOM holds changes.
  An upgrade or a change to the scan that can give a different result for
  the same SBOM and database build raises `scanRevision`.
- Grype reports the end of life of the image's release from its matcher's
  `EOLDistroPackages`. Grype uses the database date, then `SUPPORT_END`
  from the image, and reads the machine's clock. If a point release has
  no exact record and is not already past `SUPPORT_END`, the provider
  tries the same distribution's major release with an empty minor, keeping
  the image's codename and disabling aliases. It skips this lookup when
  `ID_LIKE` supplied the type. An image with no packages gets no end-of-life
  finding. The finding names the image's own release. `TestScan_EndOfLife`
  and `TestScan_EndOfLifeMajorRelease` check the sources and their order;
  `TestScan_EndOfLifeReadFails` checks that a failed EOL statement fails the scan.
- A Grype scan names a known distribution without advisories only when
  a package lookup queried the operating system and found no record. If no
  matcher queried it, the scan tries the distribution packages in turn.
  If every lookup fails before that query, the scan logs the package
  warnings and leaves the distribution unnamed. If the scan context ends,
  it stops after the current lookup and returns the context error. The reader
  sees the lookups after Grype has applied its search rules, aliases and
  release fallbacks. A lookup that finds the release but no affected package is
  supported. `TestScan_Distribution` checks real matches through a database
  alias, a major release and `ID_LIKE`. When Grype takes the type from
  `ID_LIKE`, the unsupported distribution and the end-of-life finding
  name the image's own release. Without distribution advisories, language
  packages can still have findings, and Grype still matches apk packages
  against NVD records by CPE. A scan with no distribution packages is not
  unsupported; packages with no named distribution are `unknown`.
  `TestDistributionPackage_AsGrype` compares the package types with
  `isOSPackage` in Grype's `grype/pkg/package.go` through `FromPackages`.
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
  changes. The SBOM revision is 2. An upgrade or a change to the scan that
  can give a different result for the same SBOM and database build raises
  `scanRevision`. `TestDisabledAnalyzers` names every analyzer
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
  as Trivy's detector for it matches nothing. Red Hat is checked by product
  instead: `check-database` writes the sorted CPE indices used by Red Hat
  advisories into `index/redhat-advisory-cpes.json` in the build directory.
  Reopening that build reuses its index. The Red Hat driver in
  `scanners/trivy/redhat.go` looks up the repositories and NVRs of the
  packages Trivy passes it, with the detector's default content sets for
  packages without build information. Any index in common means
  the database has advisories for the image's products, even when none of
  its packages is affected. `TestScan_RedHatAdvisories` checks the mappings
  against Trivy's detector, including its defaults and repository suffixes.
  No coverage check is made for CentOS, for Ubuntu with extended security
  maintenance, or for packages matched by a supplier (`suppliedBy`). A
  release that Trivy has no end-of-life date for is supported when the
  database has its advisories. For each family checked by bucket,
  `TestScan_Advisories` scans a package with an advisory in that bucket and
  fails if Trivy reads another one. An upgrade of Trivy also compares the
  detectors and suppliers in `pkg/detector/ospkg/detect.go` with
  `advisoryBucket` and `suppliedBy`.
- An SBOM with more than one operating system component is not an SBOM of
  the Trivy engine, and its scan fails as the scan of an invalid SBOM
  (`readDistribution`): Trivy would scan it with whichever its map gives
  first.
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
- One scanner at a time has the directory of an engine: `store.Open` takes
  an exclusive lock (flock) on `<engine>.lock` in the data directory, waits
  up to two minutes for it, and holds it until `Close`. After taking the
  lock it checks that the name still refers to the locked file: cleanup
  may have unlinked it since it was opened. On startup it
  removes the directory and lock file of each other known engine (`grype`
  or `trivy`) under that engine's lock, without waiting. A held lock or
  a cleanup error is logged and does not stop startup. A test that needs
  the store of a running scanner uses `Scanner.Store()`, and does not open
  the directory again.
- The store serves no findings of an SBOM other than the stored one: an
  upload removes the findings of the SBOM it replaces before it replaces it,
  and a scan writes its findings only if no SBOM was uploaded since it read
  its own. At startup the scanner reuses findings only when the engine,
  its version, the SBOM and scan revisions and the database build match;
  a change of scan revision alone rescans the stored SBOM.
- The API of the scanner is not a user-facing API and has no page under
  `docs/`. It is documented in the package comment of
  `internal/scanner/server` (`doc.go`): a change to a route, a body, a
  status code or a limit updates that comment and the typed method of
  `internal/scanner/client` in the same pull request.
- The exit codes of the `sbom` command (`scanner.ExitCode`) are read by the
  controller from the status of a pod. A code keeps its number.
  The Job and the command share the flag and provider names in `internal/scanner`.
- Tests use Gomega with the dot-import and are table-driven. Ginkgo is not used.
- Tests of the scanner packages use `fake.Start`, which runs the real server
  and store with a made-up engine in a temporary directory, and the
  in-process registry of go-containerregistry for an image to pull. They do
  not sleep to synchronise: the clock (`fake.Clock`), the database check and
  the retry delays are injected, and `Scanner.Wait` returns when the scans
  are done. The engine suites use `fake.StartServer` to open their store
  and start the server with their own engine and clock.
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
  watches, the trimmed cache, the ClusterRole and the Role.
- A controller test gets its reconciler from `newTestController`, with a
  scanner of its own (`fake.Start`), a namespace of its own for the SBOM Jobs
  and a clock for their delays. The API server keeps the objects of every
  test, so a test asserts on its own namespaces.
- A test plays the Job controller and the kubelet with `playJob`, which
  writes the status of a Job and of its pod from a file of
  `internal/controller/testdata/sbomjob`. Those files are statuses measured
  on a cluster, one per way a Job ends: a new case gets a measured file, not
  a status written from memory.
- A test that checks a time limit of the upload endpoint or of a call to the
  scanner sets a short one and waits for it. It proves who ended the wait:
  the client of the test waits for longer than the limit.
- `make test` installs kustomize into `bin/` and gives its path to the tests
  in `KUSTOMIZE`. The tests of the overlays are skipped without it.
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
  manifests of `config/testdata/` on the API server. `TestManifests_Overlays`
  builds `config/install/grype` and `config/install/trivy` with kustomize
  and checks them against the API server and against the names that the
  controller uses. The examples in the docs are not tested.
- A change to a condition, a reason, the sentence of a failed image or to
  what starts a reconciliation updates `docs/api/v1/vulnerabilityscan.md` in
  the same pull request.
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
- Run `make build-manifests VERSION=<version>` to write `grype/install.yaml`
  and `trivy/install.yaml` under `bin/manifests`. The build sets the registry
  to `ghcr.io/controlplaneio-fluxcd` and the tag to `<version>` for both
  images without editing the overlays.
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
- Run `make run SCANNER=grype` or `make run SCANNER=trivy` to run the controller
  against the cluster in the current kubeconfig. It needs a scanner on
  `127.0.0.1:9090`. The SBOM Jobs use `flux-scanner-$(SCANNER):devel`
  unless `SCANNER_IMG` is set. They upload to the `flux-scanner` Service unless
  `UPLOAD_ADV_ADDR=<host>:9292` names an address of the machine that the pods
  of the cluster reach.
- Run `make docker-build` to build the controller image (`IMG`, default `flux-scanner:devel`)
- Run `make kind-load KIND_CLUSTER=<name>` to build and load the controller and both scanner images into a named local kind cluster.
- Run `make install` to apply the CRD, and `make deploy SCANNER=grype` or
  `make deploy SCANNER=trivy` to apply the CRD, the RBAC, the controller and
  its scanner from `config/install/grype` or `config/install/trivy`. Deploy
  uses the local `:devel` images by default; set `IMG` and `SCANNER_IMG` to
  override them. It then restarts the Deployment, so that an image loaded again
  under the same tag is the one that runs. The `flux-system` namespace must
  exist. `make undeploy` takes the same `SCANNER`.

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

`.github/workflows/release.yaml` builds each image natively on amd64 and
arm64 and joins the two builds into one signed index. A dispatch publishes
the three images and the signed `flux-scanner-manifests` OCI artifact under
`rc-<short sha>` (eight characters) or the version given. Only the owner
pushes a release tag (`v*`), which publishes the same images and manifests
at that version and creates the GitHub release with generated notes.
The workflow never publishes `latest`. A named version is published once:
both a dispatch with a version and a tag push stop if any of the three
image tags already exists. To continue a partial release, use
"Re-run failed jobs" on the original run.
