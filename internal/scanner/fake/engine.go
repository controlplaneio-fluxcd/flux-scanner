// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package fake is a scanner with a made-up engine, for tests. The engine
// needs no registry, no network and no real database: the SBOM of an image
// is made from its reference alone, a database is a JSON file that is
// "downloaded" from a directory, and a scan matches the two by package
// name. Start runs the real server and the real store with that engine,
// so a test of the controller covers uploads, findings, retention and
// database updates as they work with Grype or Trivy. StartServer and
// UploadSBOM also work with the scanner programs' own engines and SBOMs.
package fake

import (
	"context"
	"crypto/sha1" //nolint:gosec // the made-up file digest of a Java archive
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// Package is one package of a made-up SBOM.
type Package struct {
	// Name is the name of the package.
	Name string `json:"name"`

	// Version is its installed version.
	Version string `json:"version"`

	// PURL is its package URL.
	PURL string `json:"purl"`

	// Type is the type in the package URL.
	Type string `json:"type"`

	// Location is the file the package was found in.
	Location string `json:"location,omitempty"`
}

// SBOM is the format of the SBOMs that the engine makes and scans.
type SBOM struct {
	// Image is the reference the SBOM was made from.
	Image string `json:"image"`

	// Platform is the platform it was made for.
	Platform scanner.Platform `json:"platform"`

	// Packages holds the packages of the image.
	Packages []Package `json:"packages"`
}

// Advisory is one vulnerability of a made-up database. A scan reports it
// for every package of an SBOM with its name.
type Advisory struct {
	// Package is the name of the package the advisory is about.
	Package string `json:"package"`

	// ID is the ID of the vulnerability.
	ID string `json:"id"`

	// Aliases holds its other IDs.
	Aliases []string `json:"aliases,omitempty"`

	// Severity is its severity.
	Severity fluxcdv1.Severity `json:"severity"`

	// CVSSVector is the advisory's vector, when known.
	CVSSVector string `json:"cvssVector,omitempty"`

	// State says whether it has a fix.
	State scanner.FixState `json:"state"`

	// Fix holds the versions that fix it.
	Fix []string `json:"fix,omitempty"`

	// KEV says that it is on the known-exploited list.
	KEV bool `json:"kev,omitempty"`
}

// DefaultAdvisories returns the advisories of the database that Start
// publishes. Every made-up SBOM has the two packages they are about, so
// every image has these three findings.
func DefaultAdvisories() []Advisory {
	return []Advisory{
		{
			Package:    "libfake",
			ID:         "CVE-2026-0001",
			CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			Severity:   fluxcdv1.SeverityCritical,
			State:      scanner.FixStateFixed,
			Fix:        []string{"2.0.1"},
			KEV:        true,
		},
		{
			Package:  "stdlib",
			ID:       "GO-2026-0002",
			Aliases:  []string{"CVE-2026-0002"},
			Severity: fluxcdv1.SeverityHigh,
			State:    scanner.FixStateNotFixed,
		},
		{
			Package:    "libfake",
			ID:         "CVE-2026-0003",
			CVSSVector: "AV:N/AC:L/Au:N/C:N/I:N/A:N",
			Severity:   fluxcdv1.SeverityLow,
			State:      scanner.FixStateWontFix,
		},
	}
}

// Packages returns the packages of the made-up SBOM of an image, which
// depend on its reference and its platform only: libfake, a Debian
// package; stdlib, the Go standard library; and a package named after the
// last part of the repository, such as valkey for
// docker.io/valkey/valkey@sha256:1789..., whose version comes from the
// digest.
func Packages(image string, platform scanner.Platform) []Package {
	name, digest, _ := strings.Cut(image, "@")
	if slash := strings.LastIndex(name, "/"); slash >= 0 {
		name = name[slash+1:]
	}
	name, _, _ = strings.Cut(name, ":")
	if name == "" {
		name = "image"
	}
	_, hexDigest, _ := strings.Cut(digest, ":")
	version := "1.0.0"
	if len(hexDigest) >= 2 {
		version = "1.0." + hexDigest[:2]
	}
	return []Package{
		{
			Name:    "libfake",
			Version: "2.0.0",
			PURL:    "pkg:deb/debian/libfake@2.0.0?arch=" + platform.Arch,
			Type:    "deb",
		},
		{
			Name:     "stdlib",
			Version:  "v1.27.4",
			PURL:     "pkg:golang/stdlib@v1.27.4",
			Type:     "golang",
			Location: "usr/local/bin/" + name,
		},
		{
			Name:    name,
			Version: version,
			PURL:    "pkg:generic/" + name + "@" + version,
			Type:    "generic",
		},
	}
}

// Findings returns what a scan of the made-up SBOM of an image reports
// against a database with the given advisories: one finding per advisory
// and package of its name, in the order of the advisories.
func Findings(image string, platform scanner.Platform, advisories []Advisory) []scanner.Finding {
	return match(Packages(image, platform), advisories).Findings
}

// match reports every advisory for every package of its name.
func match(packages []Package, advisories []Advisory) scanner.EngineScan {
	result := scanner.EngineScan{Findings: []scanner.Finding{}}
	byID := make(map[string]scanner.Vulnerability)
	candidates := make(map[string][]scanner.CVSSCandidate)
	for _, advisory := range advisories {
		for _, pkg := range packages {
			if pkg.Name != advisory.Package {
				continue
			}
			result.Findings = append(result.Findings, scanner.Finding{
				ID:       advisory.ID,
				Aliases:  advisory.Aliases,
				Severity: advisory.Severity,
				State:    advisory.State,
				Package:  pkg.Name,
				Version:  pkg.Version,
				Fix:      advisory.Fix,
				PURL:     pkg.PURL,
				Type:     pkg.Type,
				Location: pkg.Location,
				KEV:      advisory.KEV,
			})
			if advisory.ID != scanner.EndOfLifeID {
				byID[advisory.ID] = scanner.Vulnerability{ID: advisory.ID}
				candidates[advisory.ID] = append(candidates[advisory.ID], scanner.CVSSCandidate{Vector: advisory.CVSSVector})
			}
		}
	}
	result.Vulnerabilities = scanner.VulnerabilityList(byID, candidates)
	return result
}

// JarSHA1 returns the SHA-1 digest of the one Java archive that the
// made-up engine finds in every image, when it is given a Java lookup.
func JarSHA1(image string) string {
	sum := sha1.Sum([]byte(image + "/app.jar")) //nolint:gosec // not a security use
	return hex.EncodeToString(sum[:])
}

// Engine is a made-up engine. It implements scanner.Engine, and it has
// what a test needs to publish a database build, to change the version of
// the engine and to make a step fail.
type Engine struct {
	database  *Database
	javaIndex *Database

	// mu guards the fields below.
	mu         sync.Mutex
	info       scanner.EngineInfo
	config     scanner.EngineConfig
	configErr  error
	createSBOM func(ctx context.Context, req scanner.SBOMRequest) error
	scan       func(ctx context.Context, sbomPath, databaseDir string) error

	// unsupportedOS is the distribution that a scan says it has no
	// advisories for.
	unsupportedOS   string
	distribution    string
	distributionEOL string
}

// NewEngine returns an engine named fake, at version 1.0.0 with SBOM and
// scan revisions of 1, that downloads its databases from sourceDir. A build is
// published there with PublishDatabase and PublishJavaIndex.
func NewEngine(sourceDir string) *Engine {
	return &Engine{
		database:        &Database{source: filepath.Join(sourceDir, store.DatabaseDir)},
		javaIndex:       &Database{source: filepath.Join(sourceDir, store.JavaIndexDir)},
		distribution:    "debian 13",
		distributionEOL: "2027-05-01",
		info: scanner.EngineInfo{
			Name:           "fake",
			Version:        "1.0.0",
			SBOMRevision:   1,
			ScanRevision:   1,
			KnownExploited: true,
		},
	}
}

// Info says what the engine is.
func (e *Engine) Info() scanner.EngineInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.info
}

// Configure validates the transport and records the database settings in memory.
func (e *Engine) Configure(c scanner.EngineConfig) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.configErr != nil {
		return false, e.configErr
	}
	if reflect.DeepEqual(e.config, c) {
		return false, nil
	}
	if _, err := scanner.NewTransport(c.TLS, c.Proxy); err != nil {
		return false, err
	}
	e.config = c
	return true, nil
}

// Config returns the last applied engine settings. Treat them as read-only.
func (e *Engine) Config() scanner.EngineConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.config
}

// FailConfigure makes Configure refuse settings until the error is cleared.
func (e *Engine) FailConfigure(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.configErr = err
}

// SetInfo changes what the engine says it is. A scanner reads it when it
// is created, so a test changes it before it starts the scanner again, as
// an upgrade of the engine does.
func (e *Engine) SetInfo(info scanner.EngineInfo) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.info = info
}

// OnCreateSBOM sets a function that CreateSBOM calls first. An error it
// returns is the error of CreateSBOM. Nil removes it.
func (e *Engine) OnCreateSBOM(fn func(ctx context.Context, req scanner.SBOMRequest) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.createSBOM = fn
}

// OnScan sets a function that Scan calls first. An error it returns is
// the error of Scan. Nil removes it.
func (e *Engine) OnScan(fn func(ctx context.Context, sbomPath, databaseDir string) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.scan = fn
}

// SetDistribution sets the distribution and its end-of-life day for subsequent scans.
func (e *Engine) SetDistribution(name, eol string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.distribution, e.distributionEOL = name, eol
}

// SetUnsupportedOS has every scan say that the image has packages of a
// distribution that the engine has no advisories for, with the given
// name. Empty, which it is at first, has a scan say nothing of the kind.
func (e *Engine) SetUnsupportedOS(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.unsupportedOS = name
}

// CreateSBOM writes the made-up SBOM of the image of the request. It
// reaches no registry. With a Java lookup, it asks about the one Java
// archive of the image, and adds the archive as a package when the index
// knows it.
func (e *Engine) CreateSBOM(ctx context.Context, req scanner.SBOMRequest) error {
	e.mu.Lock()
	hook := e.createSBOM
	e.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, req); err != nil {
			return err
		}
	}

	sbom := SBOM{Image: req.Image, Platform: req.Platform, Packages: Packages(req.Image, req.Platform)}
	if req.JavaLookup != nil {
		answers, err := req.JavaLookup(ctx, []scanner.JavaQuery{{SHA1: JarSHA1(req.Image)}})
		if err != nil {
			return fmt.Errorf("java lookup failed: %w", err)
		}
		if len(answers) == 1 && answers[0].Found {
			sbom.Packages = append(sbom.Packages, Package{
				Name:     answers[0].ArtifactID,
				Version:  answers[0].Version,
				PURL:     "pkg:maven/" + answers[0].GroupID + "/" + answers[0].ArtifactID + "@" + answers[0].Version,
				Type:     "maven",
				Location: "app.jar",
			})
		}
	}

	data, err := json.Marshal(sbom)
	if err != nil {
		return err
	}
	return os.WriteFile(req.Output, data, 0o644)
}

// Scan reports the matching advisories and configured distribution for the
// made-up SBOM. A file that is not a made-up SBOM gets scanner.ErrInvalidSBOM.
func (e *Engine) Scan(ctx context.Context, sbomPath, databaseDir string) (scanner.EngineScan, error) {
	e.mu.Lock()
	hook, unsupportedOS := e.scan, e.unsupportedOS
	distribution, distributionEOL := e.distribution, e.distributionEOL
	e.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, sbomPath, databaseDir); err != nil {
			return scanner.EngineScan{}, err
		}
	}

	data, err := os.ReadFile(sbomPath)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	var sbom SBOM
	if err := json.Unmarshal(data, &sbom); err != nil || sbom.Image == "" {
		return scanner.EngineScan{}, fmt.Errorf("%w: it is not an SBOM of the fake engine", scanner.ErrInvalidSBOM)
	}
	build, err := readBuild(databaseDir)
	if err != nil {
		return scanner.EngineScan{}, err
	}
	result := match(sbom.Packages, build.Advisories)
	result.Distribution = distribution
	result.DistributionEOL = distributionEOL
	result.UnsupportedOS = unsupportedOS
	return result, nil
}

// Database returns the vulnerability database of the engine.
func (e *Engine) Database() scanner.Database {
	return e.database
}

// FakeDatabase returns the vulnerability database with what a test needs
// to make its steps fail.
func (e *Engine) FakeDatabase() *Database {
	return e.database
}

// FakeJavaIndex returns the index of Java archives with what a test needs
// to make its steps fail.
func (e *Engine) FakeJavaIndex() *Database {
	return e.javaIndex
}

// PublishDatabase publishes a build of the vulnerability database, built
// at the given time, with the given advisories. It is the newest build
// from then on, and a scanner downloads it at its next update.
func (e *Engine) PublishDatabase(build string, built time.Time, advisories ...Advisory) error {
	return e.database.publish(build, buildFile{Built: built, Advisories: advisories})
}

// PublishJavaIndex publishes a build of the index of Java archives, built
// at the given time. The archives are keyed by the SHA-1 digest of their
// file, such as the one JarSHA1 returns.
func (e *Engine) PublishJavaIndex(build string, built time.Time, archives map[string]scanner.JavaAnswer) error {
	return e.javaIndex.publish(build, buildFile{Built: built, Archives: archives})
}

// JavaEngine is the made-up engine with an index of Java archives. It
// implements scanner.JavaIndexer, which Engine does not.
type JavaEngine struct {
	*Engine
}

// JavaIndex returns the index of Java archives of the engine.
func (e JavaEngine) JavaIndex() scanner.Database {
	return e.javaIndex
}

// LookupJava answers the queries from the build of the index in indexDir.
func (e JavaEngine) LookupJava(_ context.Context, indexDir string, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
	build, err := readBuild(indexDir)
	if err != nil {
		return nil, err
	}
	answers := make([]scanner.JavaAnswer, len(queries))
	for i, query := range queries {
		answers[i] = lookupJava(build.Archives, query)
	}
	return answers, nil
}

// lookupJava answers one query in each of its three forms.
func lookupJava(archives map[string]scanner.JavaAnswer, query scanner.JavaQuery) scanner.JavaAnswer {
	if query.SHA1 != "" {
		answer := archives[query.SHA1]
		answer.Found = answer.ArtifactID != ""
		return answer
	}
	for _, archive := range archives {
		byVersion := query.Version != "" && archive.ArtifactID == query.ArtifactID && archive.Version == query.Version
		byGroup := query.GroupID != "" && archive.ArtifactID == query.ArtifactID && archive.GroupID == query.GroupID
		if byVersion {
			return scanner.JavaAnswer{Found: true, GroupID: archive.GroupID, ArtifactID: archive.ArtifactID, Version: archive.Version}
		}
		if byGroup {
			return scanner.JavaAnswer{Found: true, GroupID: archive.GroupID, ArtifactID: archive.ArtifactID}
		}
	}
	return scanner.JavaAnswer{}
}

// buildFileName is the name of the one file of a made-up database build.
const buildFileName = "database.json"

// buildFile is the content of a made-up database build.
type buildFile struct {
	// Built is the time the build was made.
	Built time.Time `json:"built"`

	// Advisories holds the vulnerabilities of a vulnerability database.
	Advisories []Advisory `json:"advisories,omitempty"`

	// Archives holds the archives of an index of Java archives.
	Archives map[string]scanner.JavaAnswer `json:"archives,omitempty"`
}

// readBuild reads the build in a directory.
func readBuild(dir string) (*buildFile, error) {
	data, err := os.ReadFile(filepath.Join(dir, buildFileName))
	if err != nil {
		return nil, err
	}
	var build buildFile
	if err := json.Unmarshal(data, &build); err != nil {
		return nil, fmt.Errorf("database build in %s is damaged: %w", dir, err)
	}
	if build.Built.IsZero() {
		return nil, fmt.Errorf("database build in %s has no build time", dir)
	}
	return &build, nil
}

// Database is a made-up database of the engine: its builds are
// directories under a source directory, and a download is a copy. It
// implements scanner.Database.
type Database struct {
	// source is the directory the builds are published in.
	source string

	// mu guards the fields below.
	mu          sync.Mutex
	latest      string
	latestErr   error
	downloadErr error
	checkErr    error
	closeErr    error
	downloads   []string
	rooms       []int64
	closed      []string
}

// publish writes a build to the source directory and makes it the newest.
func (d *Database) publish(build string, content buildFile) error {
	if err := store.ValidateBuild(build); err != nil {
		return err
	}
	data, err := json.Marshal(content)
	if err != nil {
		return err
	}
	dir := filepath.Join(d.source, build)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, buildFileName), data, 0o644); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.latest = build
	return nil
}

// FailLatest makes Latest fail with err. Nil makes it work again.
func (d *Database) FailLatest(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.latestErr = err
}

// FailDownload makes Download fail with err, after it has written half
// of the build. Nil makes it work again.
func (d *Database) FailDownload(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.downloadErr = err
}

// FailCheck makes Check fail with err. Nil makes it work again.
func (d *Database) FailCheck(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.checkErr = err
}

// FailClose makes Close fail with err. Nil makes it work again.
func (d *Database) FailClose(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closeErr = err
}

// Downloads returns the builds that were downloaded, in their order.
func (d *Database) Downloads() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.downloads...)
}

// Rooms returns the room on the volume that each download was given, in
// bytes, in the order of Downloads.
func (d *Database) Rooms() []int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]int64(nil), d.rooms...)
}

// Closed returns the directories that Close was called for, in the order
// of the calls.
func (d *Database) Closed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.closed...)
}

// Latest returns the name of the build that was published last.
func (d *Database) Latest(context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.latestErr != nil {
		return "", d.latestErr
	}
	if d.latest == "" {
		return "", errors.New("no database build is published")
	}
	return d.latest, nil
}

// Download copies a published build into dir. A build that is larger
// than maxBytes is not copied.
func (d *Database) Download(_ context.Context, build, dir string, maxBytes int64) error {
	d.mu.Lock()
	downloadErr := d.downloadErr
	d.downloads = append(d.downloads, build)
	d.rooms = append(d.rooms, maxBytes)
	d.mu.Unlock()

	data, err := os.ReadFile(filepath.Join(d.source, build, buildFileName))
	if err != nil {
		return err
	}
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("the build has %d bytes and the volume has room for %d", len(data), maxBytes)
	}
	if downloadErr != nil {
		// What a download that breaks off leaves behind.
		return errors.Join(downloadErr, os.WriteFile(filepath.Join(dir, buildFileName), data[:len(data)/2], 0o644))
	}
	return os.WriteFile(filepath.Join(dir, buildFileName), data, 0o644)
}

// Check reads the build in dir and returns the time it was built.
func (d *Database) Check(_ context.Context, dir string) (time.Time, error) {
	d.mu.Lock()
	checkErr := d.checkErr
	d.mu.Unlock()
	if checkErr != nil {
		return time.Time{}, checkErr
	}
	build, err := readBuild(dir)
	if err != nil {
		return time.Time{}, err
	}
	return build.Built, nil
}

// Close records the call and returns the configured error.
func (d *Database) Close(dir string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = append(d.closed, dir)
	return d.closeErr
}
