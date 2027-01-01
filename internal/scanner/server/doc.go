// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package server is the scanner: the second container of the controller's
// pod. It stores the SBOMs that the SBOM Jobs make, scans them with the
// engine of the scanner program, keeps the findings, and downloads and
// replaces the databases of the engine. The controller is its only client.
// ServeFlags binds the common flags of serve and runs the scanner on its
// store until the process stops.
//
// # The API
//
// The API is plain HTTP with JSON bodies. It has no authentication, so it
// is served on a loopback address only, which the containers of a pod
// share and no other pod can reach. An image is named in a path by its
// digest and its platform: {digest} is sha256:<64 hex> or sha512:<128
// hex>, and {os} and {arch} are lower case letters, digits and
// underscores, such as linux and arm64. The types of the bodies are in
// the scanner package.
//
// An answer that is not a success has the body of an APIError:
//
//	{"reason": "SBOMNotFound", "message": "the scanner has no SBOM of the image"}
//
// The reason is what a client acts on. A path or a body that cannot be
// read is answered with 400 InvalidRequest, a JSON body over the limit of
// its route with 413 TooLarge, and a failure of the scanner itself with
// 500 Internal, on every route. A JSON body is one value: a body with
// anything but white space after it is not read as far as it goes, it is
// refused with 400. No route answers with a redirect, and the client
// follows none.
//
// A request has a time limit. A client has five minutes to send a
// request, an upload or any other, and five minutes to read the answer
// once the scanner starts to write it. A client that stalls loses its
// connection: an upload that stops half-way is answered with 400 and its
// part is removed. The headers of a request are limited to 64 KiB. A
// request ends when the scanner stops: its context is cancelled, and a
// connection that is still open ten seconds later is closed.
//
// # PUT /v1/config
//
// Applies a Config. The controller sends its digest, scanConcurrency (zero
// uses the container's CPU count), retentionSeconds, databaseIntervalSeconds
// and databaseMaxAgeSeconds. It may send databaseTLS with the PEM text of
// ca.crt, tls.crt and tls.key, and databaseProxy with address, username,
// password and noProxy. The scanner keeps credentials in memory only.
// The grype section sets url; trivy sets repositories and javaRepositories.
// Only the running engine's section can be set. The body is limited to 4 MiB.
//
//	200  The settings are in use. The answer does not wait for a download or scan.
//	400  InvalidConfig: the settings were refused. The previous settings stay in use.
//
// The digest identifies all resolved settings except requestedAt. A new
// requestedAt asks for an immediate database check and retries held downloads.
// Changing the source, TLS or proxy also checks at once and forgets older
// builds refused from the previous source. A change cancels the old download;
// rescans and cleanup of builds already in use finish. A new interval changes
// the wait from the end of the last check. If a new maximum age makes the database
// usable again, stored SBOMs with stale or missing findings are scanned.
// A new scan limit lets running scans finish. Retention takes effect when
// the controller next sends the images in use.
//
// At startup the scanner serves status and waits for settings before it opens
// or updates the databases or scans stored SBOMs. Until then the SBOM,
// findings, images and Java lookup routes answer 503 DatabaseNotReady.
//
// # PUT /v1/sboms/{digest}/{os}/{arch}?engine={name}&revision={n}
//
// Stores the SBOM that the Job made from its read-only image volume and
// has it scanned. The body is in the engine's format, compressed with zstd.
// It is read as a stream and never held in memory. The query names the
// engine that made the SBOM and its SBOM revision. The optional boolean
// root is true when the Job ran as UID 0 and defaults to false.
//
//	201  The SBOM is on the volume, synced and renamed into place. The scan
//	     follows: the findings are there when a GET of them answers 200.
//	     No other status acknowledges an upload.
//	409  EngineMismatch: the engine or the revision is not the scanner's
//	     own. The SBOM was made by a Job from before an upgrade.
//	413  TooLarge: the body is over 64 MiB, or it decompresses to more
//	     than 128 MiB. Both limits are settings, and both cut the upload
//	     off while it is read.
//	507  VolumeFull: the volume has less room left than the largest
//	     upload takes, or a write found it full.
//
// The checks that need no body are made before the body is read, so a
// client that sends "Expect: 100-continue" is refused without sending it.
// The same image can be sent again: the SBOM replaces the stored one of
// its revision, the findings of the replaced SBOM are removed before it
// is replaced, and a GET of the findings answers ScanPending until the
// new SBOM is scanned. An SBOM of a new revision does not remove the one
// of the old revision. The old SBOM and its findings stay in use until
// the new SBOM is scanned and its findings are stored.
//
// An upload is not bound to the Job that made it, and the number of
// uploads at once is not limited: the scanner trusts its one client on
// loopback. The controller's upload endpoint takes an SBOM only for an
// image and platform with an active SBOM Job and limits concurrent requests.
// With --upload-tls-dir the controller serves HTTPS and reviews a pod-bound
// token for each request. Only the Job's pod can upload its SBOM; a pod of
// any active SBOM Job can request Java lookups. The scanner receives no token.
//
// # GET /v1/findings/{digest}/{os}/{arch}
//
// Returns the findings of an image, before the severities and the VEX
// statements of any namespace.
//
//	200  A ScanResult: the findings, the build of the vulnerability
//	     database they were made with, the SBOM and scan revisions, and
//	     the name and version of the engine. Its unsupportedOS names the
//	     distribution of the image, as its family and its release, when the
//	     image has packages of a distribution that the engine has no
//	     advisories for. They were not matched against distribution advisories;
//	     Grype can still find NVD records for apk packages by CPE.
//	     The field is left out otherwise.
//	     When known, distribution gives the OS package namespace (or engine family) and release.
//	     distributionEOL gives the release's end-of-life day in UTC (YYYY-MM-DD), when known.
//	     An image whose distribution is past its end of life has one
//	     finding with the ID END-OF-LIFE (scanner.EndOfLifeID), next to
//	     the findings of its packages.
//	404  SBOMNotFound: the scanner has no SBOM of the image that its
//	     engine can scan. The image needs an SBOM Job.
//	409  ScanPending: the SBOM is stored and has no findings yet. Its scan
//	     waits for its turn, or for a database that can be scanned with.
//	409  ScanFailed: the engine failed on the SBOM, or was stopped at the
//	     time limit of a scan. The message is the error. Retry-After is
//	     the seconds until its next try, rounded up and at least one.
//	     The boolean sbomRoot says whether a root Job made the stored SBOM.
//	     It is omitted if the mark cannot be read.
//	     An image with findings of an earlier scan still returns 200.
//
// A finding's published field is the RFC 3339 publication time of the
// vulnerability record in the engine's database. It is omitted when unknown
// and for the END-OF-LIFE finding.
//
// Alongside findings, vulnerabilities lists each vulnerability ID once per image,
// excluding END-OF-LIFE. A record has id and, when known, title, description
// and url. cvssVector is the CVSS vector and cvss is its numeric base score,
// including zero. Both are omitted when no vector is known. Descriptions are
// at most 4,000 characters including the ellipsis when cut. A missing list
// means there are no vulnerability records.
//
// Findings are served only next to the SBOM they were made from, and for
// as long as that SBOM is stored, also when the database has become too
// old to scan with. A client can compare the engine version, scan revision
// and database build with the status to tell whether a rescan is due.
// The SBOM revision tells it whether the image needs a new SBOM.
// In a ScanResult, sbomRoot is true if a root Job made the SBOM. An absent field means false.
//
// A failed scan retries one minute after it ends. Each consecutive failure
// of that image doubles the wait, up to 30 minutes. Database updates do not
// drive the retries. A database switch still tries every SBOM, and a scan
// put off for lack of a usable database waits for a switch or a longer
// maximum age. Success, a new
// upload, removal of the SBOM or a restart clears that image's backoff.
//
// # PUT /v1/images
//
// Takes the full list of the images that pods run, as an ImagesInUse, and
// applies the retention. Every SBOM of the list is marked as in use now.
// An image that no list has named for the retention period, 30 days
// unless set, is removed: its findings first, then its SBOMs. The time is
// kept on the file, so a restart does not start the period again, and
// nothing is removed before the first list after a start, since only a
// list removes. An image that is uploaded or listed while the retention
// runs is kept.
//
// The images field is required. A cluster that runs nothing sends an
// empty list, and a body without the field or with null for it is
// refused with 400: it is not taken for that list. The body is limited
// to 64 MiB.
//
//	200  A Retention: the number of SBOMs removed.
//
// # GET /v1/status
//
//	200  A Status: the engine's name, version, SBOM revision and scan
//	     revision, the build and the age of each database, whether each is
//	     downloaded, whether the vulnerability database is too old, why
//	     the last check or switch to a build failed, and the usage of the volume.
//
// Configured says whether the scanner has accepted settings since startup.
// ConfigDigest echoes the digest of the last accepted settings. Before the
// first settings the digest is empty, configured and ready are false, and
// volume usage is not measured. Ready requires settings and usable databases.
// The controller starts no SBOM Job while ready is false.
//
// # POST /v1/java/lookups
//
// Answers a batch of questions about Java archives, a JavaLookup, from
// the index of the engine. A batch holds at most 10,000 queries
// (scanner.MaxJavaQueries) in a body of at most 4 MiB
// (scanner.MaxJavaLookupSize). The client sends a longer list as several
// batches, one after the other, and joins the answers.
//
//	200  A JavaAnswers: one answer per query, in the order of the queries.
//	404  NotSupported: the engine has no index of Java archives.
//	413  TooLarge: the batch has more queries or more bytes than the limit.
//	503  DatabaseNotReady: the index is not downloaded yet.
//
// # Scans
//
// A scan matches one stored SBOM against the build of the vulnerability
// database in use and writes the findings file of the image again. The
// number of scans that run at once is bounded, and the scans of one image
// run one after the other. However many uploads and requests name an
// image, one scan of it runs and at most one more waits.
//
// A scan has a time limit, 15 minutes unless set. At the limit the
// context of the scan is cancelled, and an engine that then returns an
// error is reported as a scan that took too long. Findings that the
// engine returns after the limit are kept: they are valid. The same
// holds for the time limits of a database below. The limits count on an
// engine that watches its context: the scanner does not leave a call of
// the engine behind.
//
// A scan that fails is recorded for the SBOM that it read, and tried
// again after a delay.
//
// The findings of an image are the findings of the SBOM that is stored,
// byte for byte. A scan writes its findings only if the SBOM it read is
// still the stored one. When another was uploaded meanwhile, the result
// is thrown away and the image is scanned again. A kill at any point
// leaves an SBOM with the findings made from it, or an SBOM without
// findings, which the next start scans: never findings of other bytes
// than the stored ones.
//
// The engine scans the SBOM of its own SBOM revision, or else the one of
// the highest revision below it. It does not scan an SBOM of a revision
// above its own, which a newer engine made before the scanner image was
// rolled back. Once the findings of its own revision are stored, the
// SBOMs of the other revisions are removed.
//
// One scanner at a time has the volume of an engine. The store that a
// scanner opens before it starts locks the directory of the engine, with
// an advisory lock on a file next to it, until the scanner ends: a scanner
// that starts while another one still runs on the same volume, as when a
// pod is replaced before it has stopped, waits for it for two minutes and
// then fails to start, and removes nothing under it.
//
// Every stored SBOM is scanned again after a switch to a new database
// build. At start, the findings that have no SBOM are removed, and the
// SBOMs whose findings are missing or name a different database build,
// engine version, SBOM revision or scan revision are scanned. Findings
// without a scan revision have revision zero. A change of scan revision
// alone reuses the stored SBOM.
//
// A file that does not decompress or parse is treated as missing. A
// damaged findings file is written again by the next scan of its SBOM. A
// damaged SBOM, and one that the engine reports as not valid, is removed
// with the findings made from it, and the image is answered with
// SBOMNotFound, unless the SBOM of an older revision is still in use.
// Only what zstd, its checksum or the engine refuses is damage: a file
// that cannot be read is a failed scan, and nothing is removed.
//
// # Databases
//
// The scanner asks for the newest build of each database at startup. After
// a successful update it waits the check interval, two hours unless set.
// If any database fails, the scanner retries them all. The wait starts
// at one minute and doubles with each consecutive failure, up to 30 minutes.
// No wait exceeds the check interval. Each wait starts when the update ends.
//
// A newer build is downloaded into an empty directory and checked. The store
// syncs the tree and puts it in use with one rename. Scans that run finish
// on the old build, which is removed once nothing reads it. A failed
// download or check, or a kill before the rename, leaves the build in use
// as it was. What follows a switch, the rescan and the removal of the old build,
// is done by the next check when the one that switched was interrupted.
//
// A build is told from another by its name, which is the name of its
// directory. Names that differ only in the case of their letters are two
// builds: the volume is a Linux file system. A build that the engine
// finds to be older than the one in use is not put in use, whatever its
// name: the scanner logs it once, and the build is not downloaded again. A
// build that says it was built more than 24 hours after now fails its
// check, whatever the engine finds: its time cannot be true, and every
// later build would be refused as older than it.
//
// After a downloaded build fails its check, the next update downloads it
// again. After the second and each later failed check of the same build,
// the scanner waits a full check interval before downloading it again.
// Meanwhile it still asks for the newest build at every retry: it reports
// the error if the build is held and tries a new build at once. A failed
// download, a check stopped by shutdown and a check of a build already on
// the volume do not count. The scanner forgets these failures on restart.
// A database's error reports a failed check for, download of or switch to
// a new build. Errors rescanning SBOMs and removing old builds go to the log.
//
// The engine has two minutes to name the newest build. It has an hour,
// unless set, to download a build, and that time again to check one: a
// check reads the whole build. If the check of a build on the volume is
// cut short, as when the pod is stopped while it starts, the build is
// kept and checked again at the next update or start.
//
// A build that a scan or a lookup reads is never removed, and never
// replaced by a build of the same name: the removal and the switch wait
// until nothing reads it.
//
// A download can write what the volume has left, less the size of the
// largest upload: the engine stops there, so a build of any size leaves
// room for an SBOM. An update is skipped while the volume has no such
// room, and while it has less than the size of the build in use and a
// quarter more. Nothing is scanned with a vulnerability
// database that was built more than the maximum age ago, five days unless
// set. While the database is too old, the status says so and the stored
// findings are still served.
package server
