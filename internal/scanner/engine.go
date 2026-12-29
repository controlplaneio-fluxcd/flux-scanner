// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// ErrInvalidSBOM is the error an engine wraps when it cannot read an SBOM.
// The scanner then removes the SBOM, and the image gets a new one.
var ErrInvalidSBOM = errors.New("the SBOM cannot be read")

// Engine is what a scanner program implements with the library of its
// engine. The shared code calls it from two programs that share no memory:
// the sbom command of a Job calls CreateSBOM, and the scanner calls the
// rest. An engine may run a scan in a process of its own, so a scan gets
// paths and returns values, and nothing else crosses the interface.
type Engine interface {
	// Info says what the engine is. It returns the same value on every call.
	Info() EngineInfo

	// CreateSBOM pulls one image for one platform
	// and writes its SBOM to the file of the request.
	CreateSBOM(ctx context.Context, req SBOMRequest) error

	// Scan matches the SBOM in the file sbomPath against the build of the
	// vulnerability database in databaseDir and returns what it found.
	// The error wraps ErrInvalidSBOM when the SBOM is at fault.
	// Several scans can run at once, also on two builds. Scan returns
	// when ctx is done: the scanner stops a scan that takes too long by
	// its context, and counts on that to free the scan's slot and build.
	// The context says which image the SBOM is of (ImageKeyFrom), for
	// what the engine logs about the scan.
	Scan(ctx context.Context, sbomPath, databaseDir string) (EngineScan, error)

	// Database returns the vulnerability database of the engine.
	Database() Database
}

// Configurable applies settings without contacting the source. The server asks
// for Database and JavaIndex once and keeps them; Configure changes those handles.
type Configurable interface {
	// Configure may run during an update. It reports a changed source or transport,
	// or a secret-free validation error that leaves the engine unchanged.
	Configure(EngineConfig) (changed bool, err error)
}

// EngineConfig holds the settings for the engine's database downloads.
type EngineConfig struct {
	TLS   *TLSConfig
	Proxy *ProxyConfig
	Grype *GrypeConfig
	Trivy *TrivyConfig
}

// EngineScan is what the scan of an SBOM by an engine gives. An engine
// that scans in a child process can return it as JSON.
type EngineScan struct {
	// Findings holds what the scan found, in any order.
	Findings []Finding `json:"findings"`

	// UnsupportedOS names the distribution of the image, as its family
	// and its release such as "gentoo 2.17", when the image has packages
	// of a distribution that the engine has no advisories for, in its
	// code or in the database of the scan. The packages were not matched
	// against distribution advisories. They can still have other findings:
	// Grype also matches apk packages by CPE. UnsupportedOS is empty
	// when the engine knows the distribution, and when the image has no
	// packages of a distribution, as a static binary on scratch.
	UnsupportedOS string `json:"unsupportedOS,omitempty"`
}

// imageKeyContext is the key of the image of a scan in a context.
type imageKeyContext struct{}

// WithImageKey returns a context that says which image a scan is of. The
// scanner gives it to the Scan of an engine, which has the path of an
// SBOM and nothing that names the image.
func WithImageKey(ctx context.Context, key ImageKey) context.Context {
	return context.WithValue(ctx, imageKeyContext{}, key)
}

// ImageKeyFrom returns the image that a scan is of, and false when the
// context does not say.
func ImageKeyFrom(ctx context.Context) (ImageKey, bool) {
	key, ok := ctx.Value(imageKeyContext{}).(ImageKey)
	return key, ok
}

// EngineInfo identifies an engine, the SBOMs it makes and how it scans them.
type EngineInfo struct {
	// Name is the name of the engine, grype or trivy. It is the name of
	// the engine's directory on the volume, so it holds lower case
	// letters, digits and dashes only.
	Name string

	// Version is the version of the engine's library.
	Version string

	// SBOMRevision is our own revision of the SBOMs the engine makes.
	// It starts at 1 and is raised when an upgrade of the engine changes
	// what its SBOMs hold.
	SBOMRevision int

	// ScanRevision is our own revision of the engine's scans. Raise it
	// when the same SBOM, library version and database build can give a
	// different result.
	ScanRevision int

	// KnownExploited says that the engine's database has a known-exploited
	// list, so a finding without that mark is known not to be on it.
	KnownExploited bool
}

// Platform is the operating system and the architecture of an image.
// It has no variant: a node reports none.
type Platform struct {
	// OS is the operating system, such as linux.
	OS string `json:"os"`

	// Arch is the architecture, such as arm64.
	Arch string `json:"arch"`
}

// RegistryAuth holds the credentials for the registry of one image.
// The zero value is anonymous access.
type RegistryAuth struct {
	// Username is the user of basic authentication.
	Username string

	// Password is the password of that user.
	Password string

	// IdentityToken is exchanged with the registry for an access token.
	IdentityToken string

	// RegistryToken is sent as a bearer token.
	RegistryToken string
}

// SBOMRequest tells an engine which SBOM to make and with what.
type SBOMRequest struct {
	// Image is the image with its digest, as repository@digest.
	Image string

	// Platform is the platform to pull when the digest is of an index.
	Platform Platform

	// Auth holds the credentials for the registry of the image. The engine
	// uses these and no others, such as the ones of a Docker config file.
	Auth RegistryAuth

	// Transport is the transport for registry requests. A nil transport
	// uses the registry client's defaults.
	Transport *http.Transport

	// CAFile is the optional file of CA certificates to trust for registry requests.
	CAFile string

	// ClientCertFile and ClientKeyFile are the optional client certificate and key for registry requests.
	ClientCertFile string
	ClientKeyFile  string

	// TempDir is the one directory the engine can write to.
	TempDir string

	// Output is the path of the file the SBOM is written to,
	// in the format the engine scans.
	Output string

	// Parallelism is the number of CPUs of the container,
	// which is not the number the node has.
	Parallelism int

	// JavaLookup answers questions about Java archives. It is set when
	// the engine is a JavaIndexer, and it sends one batch per call. An
	// error it returns has to fail CreateSBOM: an SBOM made without the
	// answers lacks packages.
	JavaLookup func(ctx context.Context, queries []JavaQuery) ([]JavaAnswer, error)
}

// Database is a database of an engine that its publisher replaces with a
// new build from time to time. The scanner keeps each build in a directory
// of its own and never changes one: it downloads the next build into an
// empty directory, checks it, and then scans with it.
type Database interface {
	// Latest asks the publisher for the newest build and returns its
	// name. The name becomes the name of the build's directory: letters,
	// digits, dots, dashes and underscores. Two builds never share a name.
	Latest(ctx context.Context) (string, error)

	// Download downloads the build and unpacks it into dir, which is
	// empty. The engine can remove and create dir again, and it leaves
	// nothing outside of dir but in the temp directory of the process.
	//
	// maxBytes is the room that the volume of dir has for the download.
	// The engine has a size limit of its own for a build, and stops at
	// the lower of the two while it writes: the archive and the files
	// that are unpacked from it count together while both are in dir. A
	// download that needs more fails, and leaves nothing in dir.
	Download(ctx context.Context, build, dir string, maxBytes int64) error

	// Check verifies the build in dir, such as its checksum, opens it and
	// reads from it. It returns the time the publisher built it, which is
	// what the age of a database counts from.
	Check(ctx context.Context, dir string) (time.Time, error)

	// Close releases what the engine holds open of the build in dir.
	// The scanner calls it before it removes the directory,
	// once no scan and no lookup reads the build.
	Close(dir string) error
}

// JavaIndexer is implemented by an engine that needs an index of Java
// archives to make an SBOM. The scanner keeps the index as it keeps the
// vulnerability database, and answers the lookups of the Jobs from it.
type JavaIndexer interface {
	// JavaIndex returns the index, a second database of the engine.
	JavaIndex() Database

	// LookupJava answers the queries from the build of the index in
	// indexDir. It returns one answer per query, in the same order.
	LookupJava(ctx context.Context, indexDir string, queries []JavaQuery) ([]JavaAnswer, error)
}

// JavaQuery is one question about a Java archive. It has one of three
// forms: SHA1 asks which archive a file is, ArtifactID with Version asks
// for the group of an archive, and GroupID with ArtifactID asks whether
// the archive is known.
type JavaQuery struct {
	// SHA1 is the SHA-1 digest of the archive's file, in hex.
	SHA1 string `json:"sha1,omitempty"`

	// GroupID is the Maven group of the archive.
	GroupID string `json:"groupID,omitempty"`

	// ArtifactID is the Maven name of the archive.
	ArtifactID string `json:"artifactID,omitempty"`

	// Version is the version of the archive.
	Version string `json:"version,omitempty"`
}

// JavaAnswer is the answer to one JavaQuery.
type JavaAnswer struct {
	// Found says that the index knows the archive.
	// When false, the other fields are empty.
	Found bool `json:"found"`

	// GroupID is the Maven group of the archive.
	GroupID string `json:"groupID,omitempty"`

	// ArtifactID is the Maven name of the archive.
	ArtifactID string `json:"artifactID,omitempty"`

	// Version is the version of the archive.
	Version string `json:"version,omitempty"`
}
