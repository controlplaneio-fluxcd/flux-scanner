// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// This file holds what crosses the API of the scanner: the bodies of its
// requests and of its answers. The routes are documented in the server
// package.

var (
	// digestRegexp matches a digest of the two algorithms that get a file.
	digestRegexp = regexp.MustCompile(`^(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$`)

	// platformRegexp matches an operating system or an architecture. It has
	// no dash and no dot, so that a file name splits into its parts again.
	platformRegexp = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
)

// Validate checks that the platform can be part of a file name.
func (p Platform) Validate() error {
	if !platformRegexp.MatchString(p.OS) {
		return fmt.Errorf("operating system %q is not valid", p.OS)
	}
	if !platformRegexp.MatchString(p.Arch) {
		return fmt.Errorf("architecture %q is not valid", p.Arch)
	}
	return nil
}

// String returns the platform as os/arch.
func (p Platform) String() string {
	return p.OS + "/" + p.Arch
}

// ParsePlatform reads a platform written as os/arch, such as linux/arm64.
func ParsePlatform(s string) (Platform, error) {
	osName, arch, found := strings.Cut(s, "/")
	if !found {
		return Platform{}, fmt.Errorf("platform %q is not written as os/arch", s)
	}
	p := Platform{OS: osName, Arch: arch}
	if err := p.Validate(); err != nil {
		return Platform{}, err
	}
	return p, nil
}

// ImageKey names the content of an image on one platform. It is the key
// of an SBOM and of its findings. It has no repository: one content has one
// SBOM, whatever number of repositories hold it.
type ImageKey struct {
	// Digest is the digest of the image as a pod reports it, such as
	// sha256:1789cb99... It is the digest of a manifest or of an index.
	Digest string `json:"digest"`

	// Platform is the platform the image runs on.
	Platform
}

// Validate checks that the key can be the path of a file. A key comes from
// outside, with a request or from the name of a file, and is never used
// before it is checked.
func (k ImageKey) Validate() error {
	if err := ValidateDigest(k.Digest); err != nil {
		return err
	}
	return k.Platform.Validate()
}

// ValidateDigest checks that a digest is a sha256 or a sha512 digest
// in lower case hex, which can be the name of a directory.
func ValidateDigest(digest string) error {
	if !digestRegexp.MatchString(digest) {
		return errors.New("digest is not a sha256 or sha512 digest")
	}
	return nil
}

// String returns the key as digest/os/arch, which is its path in the API.
func (k ImageKey) String() string {
	return k.Digest + "/" + k.OS + "/" + k.Arch
}

// ScanResult holds the findings of one image on one platform, with what
// made them. It is the content of a findings file and the answer of the
// scanner when it is asked for the findings of an image.
type ScanResult struct {
	// Engine is the name of the engine that scanned the image.
	Engine string `json:"engine"`

	// EngineVersion is the version of the engine that scanned the image.
	EngineVersion string `json:"engineVersion"`

	// SBOMRevision is the revision of the SBOM that was scanned.
	SBOMRevision int `json:"sbomRevision"`

	// SBOMRoot says a Job running as root made the SBOM.
	SBOMRoot bool `json:"sbomRoot,omitempty"`

	// ScanRevision is the engine's scan revision when it made these findings.
	// Findings stored before the revision was recorded have revision zero.
	ScanRevision int `json:"scanRevision"`

	// Database is the build of the vulnerability database
	// that the SBOM was scanned against.
	Database string `json:"database"`

	// Findings holds what was found, before the severities
	// and the VEX statements of any namespace.
	Findings []Finding `json:"findings"`

	// Vulnerabilities describes each package vulnerability ID once.
	// The end-of-life finding has no record.
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`

	// Distribution is the OS package namespace (or engine family) and release.
	Distribution string `json:"distribution,omitempty"`

	// DistributionEOL is the UTC day the release reaches end of life (YYYY-MM-DD), when known.
	DistributionEOL string `json:"distributionEOL,omitempty"`

	// UnsupportedOS names the distribution of the image, as its family
	// and its release, when the image has packages of a distribution
	// that the engine has no advisories for. Those packages can still
	// match other sources, such as NVD for apk packages scanned by Grype.
	// It is left out when the engine has distribution coverage or the
	// image has no distribution packages.
	UnsupportedOS string `json:"unsupportedOS,omitempty"`
}

// Vulnerability describes a vulnerability independently of the packages it affects.
type Vulnerability struct {
	ID          string   `json:"id"`
	CVSS        *float64 `json:"cvss,omitempty"`
	CVSSVector  string   `json:"cvssVector,omitempty"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
}

// ImagesInUse is the full list of the images that pods run, which the
// controller sends for retention.
type ImagesInUse struct {
	// Images lists the images, in any order. An image can be listed twice.
	Images []ImageKey `json:"images"`
}

// Retention is the answer to a list of images in use.
type Retention struct {
	// Removed is the number of SBOMs that were removed
	// because no list has named them for the retention period.
	Removed int `json:"removed"`
}

const (
	// MaxJavaQueries is the number of questions that one JavaLookup can
	// hold. The scanner refuses a larger batch, and its client sends a
	// longer list as several batches.
	MaxJavaQueries = 10_000

	// MaxJavaLookupSize is the limit of the body of a JavaLookup as
	// JSON, in bytes.
	MaxJavaLookupSize = 4 << 20
)

// JavaLookup is one batch of questions about Java archives.
type JavaLookup struct {
	// Queries holds the questions.
	Queries []JavaQuery `json:"queries"`
}

// JavaAnswers answers a JavaLookup.
type JavaAnswers struct {
	// Answers holds one answer per question, in the order of the questions.
	Answers []JavaAnswer `json:"answers"`
}

// Config is the resolved configuration sent by the controller. Digest identifies
// the settings, including the database credentials, but excludes RequestedAt.
type Config struct {
	Digest                  string       `json:"digest"`
	ScanConcurrency         int          `json:"scanConcurrency"`
	RetentionSeconds        int64        `json:"retentionSeconds"`
	DatabaseIntervalSeconds int64        `json:"databaseIntervalSeconds"`
	DatabaseMaxAgeSeconds   int64        `json:"databaseMaxAgeSeconds"`
	DatabaseTLS             *TLSConfig   `json:"databaseTLS,omitempty"`
	DatabaseProxy           *ProxyConfig `json:"databaseProxy,omitempty"`
	Grype                   *GrypeConfig `json:"grype,omitempty"`
	Trivy                   *TrivyConfig `json:"trivy,omitempty"`
	RequestedAt             string       `json:"requestedAt,omitempty"`
}

// TLSConfig holds a PEM CA bundle, a PEM client certificate and key, or both.
type TLSConfig struct {
	CA   string `json:"ca.crt,omitempty"`
	Cert string `json:"tls.crt,omitempty"`
	Key  string `json:"tls.key,omitempty"`
}

// ProxyConfig names a proxy and the hosts to reach without it.
type ProxyConfig struct {
	Address  string `json:"address"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	NoProxy  string `json:"noProxy,omitempty"`
}

// GrypeConfig names the source of the Grype vulnerability database.
type GrypeConfig struct {
	URL string `json:"url,omitempty"`
}

// TrivyConfig names the mirrors of the Trivy databases, in order of preference.
type TrivyConfig struct {
	Repositories     []string `json:"repositories,omitempty"`
	JavaRepositories []string `json:"javaRepositories,omitempty"`
}

// Status is the state of the scanner.
type Status struct {
	// Engine is the name of the engine, grype or trivy.
	Engine string `json:"engine"`

	// EngineVersion is the version of the engine.
	EngineVersion string `json:"engineVersion"`

	// SBOMRevision is the revision of the SBOMs the scanner takes.
	SBOMRevision int `json:"sbomRevision"`

	// ScanRevision is the revision the engine uses to scan stored SBOMs.
	ScanRevision int `json:"scanRevision"`

	// KnownExploited says that the engine has a known-exploited list.
	KnownExploited bool `json:"knownExploited"`

	// Configured says that the scanner has accepted settings since startup.
	Configured bool `json:"configured"`

	// ConfigDigest is the digest sent with the last accepted settings.
	ConfigDigest string `json:"configDigest"`

	// Ready says that the scanner is configured, every database is downloaded
	// and the vulnerability database is not too old.
	Ready bool `json:"ready"`

	// Database is the state of the vulnerability database.
	Database DatabaseStatus `json:"database"`

	// JavaIndex is the state of the index of Java archives.
	// It is nil when the engine has none.
	JavaIndex *DatabaseStatus `json:"javaIndex,omitempty"`

	// Volume is the usage of the volume the scanner writes to.
	Volume VolumeStatus `json:"volume"`
}

// DatabaseStatus is the state of one database of the engine.
type DatabaseStatus struct {
	// Downloaded says that a build is on the volume and passed its check.
	Downloaded bool `json:"downloaded"`

	// Build is the name of the build in use.
	Build string `json:"build,omitempty"`

	// Built is the time the publisher built it.
	Built *time.Time `json:"built,omitempty"`

	// AgeSeconds is the time since then, in seconds.
	AgeSeconds int64 `json:"ageSeconds,omitempty"`

	// TooOld says that the build is past the maximum age,
	// so nothing is scanned with it.
	TooOld bool `json:"tooOld,omitempty"`

	// Error says why checking for or switching to the newest build failed.
	Error string `json:"error,omitempty"`
}

// VolumeStatus is the usage of the filesystem the scanner writes to.
// The controller's archives are on the same volume and count too.
type VolumeStatus struct {
	// CapacityBytes is the size of the filesystem.
	CapacityBytes int64 `json:"capacityBytes"`

	// AvailableBytes is what the scanner can still write.
	AvailableBytes int64 `json:"availableBytes"`

	// Full says that the scanner refuses new SBOMs for want of room.
	Full bool `json:"full"`
}

// The reasons of the errors of the API. A reason does not change between
// releases of one version of the API; the message next to it can.
const (
	// ReasonInvalidRequest is the reason of a request that cannot be read:
	// a key that is not valid, a body that is not what the route takes.
	ReasonInvalidRequest = "InvalidRequest"

	// ReasonInvalidConfig is the reason when the scanner refuses settings.
	ReasonInvalidConfig = "InvalidConfig"

	// ReasonEngineMismatch is the reason of an upload that names another
	// engine or another SBOM revision than the scanner's own.
	ReasonEngineMismatch = "EngineMismatch"

	// ReasonTooLarge is the reason of a request over one of its size limits.
	ReasonTooLarge = "TooLarge"

	// ReasonVolumeFull is the reason of an upload that the volume has no
	// room for.
	ReasonVolumeFull = "VolumeFull"

	// ReasonSBOMNotFound is the reason when the scanner has no SBOM of an
	// image: the image needs an SBOM Job.
	ReasonSBOMNotFound = "SBOMNotFound"

	// ReasonScanPending is the reason when the scanner has the SBOM of an
	// image and no findings yet: the scan waits for its turn or for a
	// database that can be used.
	ReasonScanPending = "ScanPending"

	// ReasonScanFailed is the reason when the engine failed on the SBOM of
	// an image. The message is the engine's error.
	ReasonScanFailed = "ScanFailed"

	// ReasonNotSupported is the reason when the engine does not have what
	// a route offers.
	ReasonNotSupported = "NotSupported"

	// ReasonDatabaseNotReady means the scanner has no settings yet or the
	// route needs a database that is not downloaded.
	ReasonDatabaseNotReady = "DatabaseNotReady"

	// ReasonInternal is the reason of a failure of the scanner itself.
	ReasonInternal = "Internal"
)

// APIError is the body of every answer of the API that is not a success.
type APIError struct {
	// Reason is one of the reasons above.
	Reason string `json:"reason"`

	// Message says what happened, for a person.
	Message string `json:"message"`

	// SBOMRoot says whether a root Job made the stored SBOM, when known for ScanFailed.
	SBOMRoot *bool `json:"sbomRoot,omitempty"`
}
