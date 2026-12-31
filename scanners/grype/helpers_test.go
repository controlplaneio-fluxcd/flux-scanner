// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

const (
	testDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	testImage  = "registry.invalid/apps/demo@" + testDigest

	availabilityVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
	criticalVector     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

var (
	linuxArm64 = scanner.Platform{OS: "linux", Arch: "arm64"}
	ctx        = context.Background()
)

// imageRoot writes the files of a mounted image to a new directory.
func imageRoot(t *testing.T, files map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// publisher is a local HTTP server that stands for the server of Anchore:
// it has a listing and the archive of the build that the listing names,
// with a small database that the test builds with the writer of Grype.
type publisher struct {
	t      *testing.T
	server *httptest.Server

	// mu guards the fields below.
	mu sync.Mutex

	// listing is the body of the listing file.
	listing []byte

	// archives holds the archives by their file name.
	archives map[string][]byte

	// userAgents holds the User-Agent header of every request.
	userAgents []string

	// requests holds the path and the query of every request.
	requests []string

	// referers holds the Referer header of every request that had one.
	referers []string

	// intercept can answer a request in the place of the publisher.
	intercept func(w http.ResponseWriter, r *http.Request) bool
}

// newPublisher starts a publisher that has nothing to offer yet.
func newPublisher(t *testing.T) *publisher {
	t.Helper()
	p := &publisher{t: t, archives: map[string][]byte{}}
	p.server = httptest.NewServer(p)
	t.Cleanup(p.server.Close)
	return p
}

// ServeHTTP serves the listing as v6/latest.json and the archives next
// to it, as Anchore does.
func (p *publisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.userAgents = append(p.userAgents, r.Header.Get("User-Agent"))
	p.requests = append(p.requests, r.URL.RequestURI())
	if referer := r.Header.Get("Referer"); referer != "" {
		p.referers = append(p.referers, referer)
	}
	intercept, listing := p.intercept, p.listing
	archive, found := p.archives[filepath.Base(r.URL.Path)]
	p.mu.Unlock()

	switch {
	case intercept != nil && intercept(w, r):
	case r.URL.Path == "/v6/latest.json" && listing != nil:
		_, _ = w.Write(listing)
	case filepath.Dir(r.URL.Path) == "/v6" && found:
		_, _ = w.Write(archive)
	default:
		http.NotFound(w, r)
	}
}

// url returns the URL of the publisher, as the database URL of an engine.
func (p *publisher) url() string {
	return p.server.URL
}

// setIntercept sets the function that can answer in the publisher's place.
func (p *publisher) setIntercept(fn func(w http.ResponseWriter, r *http.Request) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.intercept = fn
}

// setListing replaces the listing with a document of the test's making.
func (p *publisher) setListing(listing string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.listing = []byte(listing)
}

// agents returns the User-Agent header of every request so far.
func (p *publisher) agents() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.userAgents...)
}

// asked returns the path and the query of every request so far.
func (p *publisher) asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.requests...)
}

// archiveSize returns the size of the one archive of the publisher.
func (p *publisher) archiveSize() int64 {
	p.t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.archives) != 1 {
		p.t.Fatalf("the publisher has %d archives", len(p.archives))
	}
	for _, archive := range p.archives {
		return int64(len(archive))
	}
	return 0
}

// publish builds the test database with the given build time, publishes
// its archive and makes it the build of the listing. It returns the name
// of the build as the engine gives it. change can alter the entry of the
// listing before it is written.
func (p *publisher) publish(built time.Time, change ...func(*distribution.Archive)) string {
	p.t.Helper()
	return p.publishDatabase(built, databaseOptions{}, change...)
}

// publishDatabase is publish for a test database that differs from the
// usual one.
func (p *publisher) publishDatabase(built time.Time, opts databaseOptions, change ...func(*distribution.Archive)) string {
	p.t.Helper()
	built = built.UTC().Truncate(time.Second)
	dir := p.t.TempDir()
	writeTestDatabase(p.t, dir, built, opts)
	archive := archiveOf(p.t, filepath.Join(dir, v6.VulnerabilityDBFileName))

	// The file name of Anchore's archives, which has the build time in it.
	name := fmt.Sprintf("vulnerability-db_v%d.%d.%d_%s_%d.tar.zst",
		v6.ModelVersion, v6.Revision, v6.Addition, built.Format(time.RFC3339), built.Unix())
	entry := distribution.Archive{
		Description: *v6.DescriptionFromMetadata(&v6.DBMetadata{
			BuildTimestamp: &built,
			Model:          v6.ModelVersion,
			Revision:       v6.Revision,
			Addition:       v6.Addition,
		}),
		Path:     name,
		Checksum: checksumOf(archive),
	}
	for _, fn := range change {
		fn(&entry)
	}
	listing, err := json.Marshal(distribution.LatestDocument{Status: distribution.StatusActive, Archive: entry})
	if err != nil {
		p.t.Fatal(err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.archives[name] = archive
	p.listing = listing
	return buildName(entry.Built.Time)
}

// checksumOf returns the checksum of an archive as a listing has it.
func checksumOf(archive []byte) string {
	sum := sha256.Sum256(archive)
	return checksumPrefix + hex.EncodeToString(sum[:])
}

// archiveOf returns the archive of a database file as Anchore publishes
// it: a tar file with the one file, compressed with zstd.
func archiveOf(t *testing.T, databaseFile string) []byte {
	t.Helper()
	content, err := os.ReadFile(databaseFile)
	if err != nil {
		t.Fatal(err)
	}
	return archiveWith(t, v6.VulnerabilityDBFileName, content)
}

// archiveWith returns a tar file with one file, compressed with zstd.
func archiveWith(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var tarball bytes.Buffer
	w := tar.NewWriter(&tarball)
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := store.Compress(&archive, &tarball); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// cvss31 returns a CVSS v3.1 severity for a Grype database fixture.
func cvss31(sourceName string, rank int, vector string) v6.Severity {
	return v6.Severity{Scheme: v6.SeveritySchemeCVSS, Source: sourceName, Rank: rank, Value: v6.CVSSSeverity{Version: "3.1", Vector: vector}}
}

// writeTestDatabase writes a small Grype database to dir as an archive of
// Anchore holds it: one SQLite file without its indexes, which the import
// adds. It has the records that the packages of the test SBOM match, one
// per fix state, and records that they must not match:
//
//	CVE-2099-0001        debian  openssl  high        fixed in 3.5.1-1, EPSS 1.23%, known exploited
//	CVE-2099-0002        debian  openssl  low         will not be fixed, EPSS 0.5%
//	CVE-2099-0003        nvd     widget   by CPE, also related to the GitHub advisory
//	GHSA-mini-0003-aaaa  github  x/net    medium      fixed in 0.17.0, alias CVE-2099-0003, EPSS 45.678%
//	GHSA-mini-0004-bbbb  github  x/net    critical    only for a binary that has html.Parse: no match
//	CVE-2099-0005        debian  zlib     high        fixed in 1:1.2.0-1, before the installed version: no match
//	CVE-2099-0006        debian  zlib     negligible  not fixed
//	CVE-2099-0007        debian  zlib     none        no fix information
//
// The options can add a record, leave the EPSS scores out and give the
// database the schema version of an older Grype or release records for EOL checks.
func writeTestDatabase(t *testing.T, dir string, built time.Time, opts databaseOptions) {
	t.Helper()
	// The default cache size asks SQLite for 1 GiB.
	w, err := v6.NewWriter(v6.Config{DBDirPath: dir, CacheSizeKiB: 4096})
	if err != nil {
		t.Fatal(err)
	}

	provider := func(id string) *v6.Provider {
		return &v6.Provider{ID: id, Version: "1", Processor: "flux-scanner-test", DateCaptured: &built, InputDigest: "xxh64:0000000000000000"}
	}
	debian13 := &v6.OperatingSystem{Name: "debian", ReleaseID: "debian", MajorVersion: "13", Codename: "trixie", EOLDate: opts.eol}
	record := func(p *v6.Provider, id, severity string, aliases ...string) *v6.VulnerabilityHandle {
		blob := &v6.VulnerabilityBlob{ID: id, Description: "test record", Aliases: aliases}
		if severity != "" {
			blob.Severities = []v6.Severity{{Scheme: v6.SeveritySchemeCHML, Value: severity}}
		}
		return &v6.VulnerabilityHandle{
			Name:       id,
			Status:     v6.VulnerabilityActive,
			ProviderID: p.ID,
			Provider:   p,
			BlobValue:  blob,
		}
	}

	debian, github, nvd := provider("debian"), provider("github"), provider("nvd")
	v1 := record(debian, "CVE-2099-0001", "high")
	v1.BlobValue.Description = ""
	v1.BlobValue.References = []v6.Reference{{URL: "https://example.org/debian/1"}, {URL: "https://example.org/second"}}
	v1.PublishedDate = new(time.Date(2026, 12, 20, 14, 5, 0, 0, time.UTC))
	v2 := record(debian, "CVE-2099-0002", "low")
	v3 := record(github, "GHSA-mini-0003-aaaa", "medium", "CVE-2099-0003")
	v3.BlobValue.Description = "GitHub advisory summary"
	v3.BlobValue.References = []v6.Reference{{URL: "https://example.org/github/3"}}
	v3.PublishedDate = new(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))
	v4 := record(github, "GHSA-mini-0004-bbbb", "critical")
	v5 := record(debian, "CVE-2099-0005", "high")
	v6a := record(debian, "CVE-2099-0006", "negligible")
	v6a.BlobValue.Severities = append(v6a.BlobValue.Severities, cvss31("", 1, criticalVector))
	v6a.PublishedDate = new(time.Time)
	v7 := record(debian, "CVE-2099-0007", "")
	v1nvd := record(nvd, v1.Name, "medium")
	v1nvd.BlobValue.Description = "NVD description for 1"
	v1nvd.BlobValue.Severities = []v6.Severity{cvss31("cna@example.org", 1, criticalVector), cvss31("nvd@nist.gov", 2, availabilityVector)}
	v1nvd.PublishedDate = new(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))
	v2nvd := record(nvd, v2.Name, "medium")
	v2nvd.BlobValue.Description = "NVD description for 2"
	v2nvd.BlobValue.Severities = []v6.Severity{cvss31("cna@example.org", 1, availabilityVector)}
	v2nvd.PublishedDate = new(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	v3nvd := record(nvd, "CVE-2099-0003", "")
	v3nvd.BlobValue.Description = "NVD description for 3"
	v3nvd.PublishedDate = new(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	v3nvd.BlobValue.Severities = []v6.Severity{cvss31("nvd@nist.gov", 1, availabilityVector)}
	v8 := record(debian, extraFindingID, "medium")
	// Only another distribution dates this CVE; NVD has no record for it.
	v6other := record(provider("fedora"), v6a.Name, "medium")
	v6other.PublishedDate = v1nvd.PublishedDate
	v7nvd := record(nvd, v7.Name, "medium")
	if err := w.AddVulnerabilities(v1, v2, v3, v4, v5, v6a, v7, v1nvd, v2nvd, v3nvd, v6other, v7nvd); err != nil {
		t.Fatal(err)
	}
	if err := w.AddAffectedCPEs(&v6.AffectedCPEHandle{
		VulnerabilityID: v3nvd.ID,
		CPE:             &v6.Cpe{Part: "a", Vendor: "acme", Product: "widget"},
		BlobValue:       &v6.PackageBlob{Ranges: []v6.Range{{Version: v6.Version{Type: "unknown", Constraint: "< 2.0"}}}},
	}); err != nil {
		t.Fatal(err)
	}
	if opts.extraRecord {
		if err := w.AddVulnerabilities(v8); err != nil {
			t.Fatal(err)
		}
	}

	deb := func(v *v6.VulnerabilityHandle, name, constraint string, fix *v6.Fix) *v6.AffectedPackageHandle {
		return &v6.AffectedPackageHandle{
			VulnerabilityID: v.ID,
			OperatingSystem: debian13,
			Package:         &v6.Package{Ecosystem: "deb", Name: name},
			BlobValue: &v6.PackageBlob{Ranges: []v6.Range{{
				Version: v6.Version{Type: "dpkg", Constraint: constraint},
				Fix:     fix,
			}}},
		}
	}
	goModule := func(v *v6.VulnerabilityHandle, cves []string, imports ...v6.GoImport) *v6.AffectedPackageHandle {
		handle := &v6.AffectedPackageHandle{
			VulnerabilityID: v.ID,
			Package:         &v6.Package{Ecosystem: "go-module", Name: "golang.org/x/net"},
			BlobValue: &v6.PackageBlob{CVEs: cves, Ranges: []v6.Range{{
				Version: v6.Version{Type: "go", Constraint: "<0.17.0"},
				Fix:     &v6.Fix{Version: "0.17.0", State: v6.FixedStatus},
			}}},
		}
		if len(imports) > 0 {
			handle.BlobValue.Qualifiers = &v6.PackageQualifiers{GoImports: imports}
		}
		return handle
	}
	if err := w.AddAffectedPackages(
		deb(v1, "openssl", "< 3.5.1-1", &v6.Fix{Version: "3.5.1-1", State: v6.FixedStatus}),
		deb(v2, "openssl", "", &v6.Fix{State: v6.WontFixStatus}),
		goModule(v3, []string{"CVE-2099-0003"}),
		goModule(v4, nil, v6.GoImport{Path: "golang.org/x/net/html", Symbols: []string{"Parse"}}),
		deb(v5, "zlib", "< 1:1.2.0-1", &v6.Fix{Version: "1:1.2.0-1", State: v6.FixedStatus}),
		deb(v6a, "zlib", "", &v6.Fix{State: v6.NotFixedStatus}),
		deb(v7, "zlib", "", nil),
	); err != nil {
		t.Fatal(err)
	}
	if opts.extraRecord {
		if err := w.AddAffectedPackages(deb(v8, "openssl", "", &v6.Fix{State: v6.NotFixedStatus})); err != nil {
			t.Fatal(err)
		}
	}
	// Grype's writer creates OS records from the packages that name them.
	for i := range opts.releases {
		p := deb(v1, "fixture-package", "", nil)
		p.OperatingSystem = &opts.releases[i]
		if err := w.AddAffectedPackages(p); err != nil {
			t.Fatal(err)
		}
	}

	if !opts.withoutEPSS {
		if err := w.AddEpss(
			&v6.EpssHandle{Cve: "CVE-2099-0001", Epss: 0.0123, Percentile: 0.5, Date: built},
			&v6.EpssHandle{Cve: "CVE-2099-0002", Epss: 0.005, Percentile: 0.2, Date: built},
			&v6.EpssHandle{Cve: "CVE-2099-0003", Epss: 0.45678, Percentile: 0.9, Date: built},
		); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.AddKnownExploitedVulnerabilities(&v6.KnownExploitedVulnerabilityHandle{
		Cve:       "CVE-2099-0001",
		BlobValue: &v6.KnownExploitedVulnerabilityBlob{Cve: "CVE-2099-0001", DateAdded: &built},
	}); err != nil {
		t.Fatal(err)
	}
	// Close stamps the build with the time of the call,
	// drops the indexes and compacts the file.
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := v6.NewLowLevelDB(filepath.Join(dir, v6.VulnerabilityDBFileName), false, true, false)
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]any{"build_timestamp": &built}
	if opts.schema != (schemaVersion{}) {
		metadata["model"], metadata["revision"], metadata["addition"] = opts.schema[0], opts.schema[1], opts.schema[2]
	}
	if err := db.Model(&v6.DBMetadata{}).Where("true").Updates(metadata).Error; err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
}

// databaseOptions says how a test database differs from the usual one.
type databaseOptions struct {
	// eol is the end of life of the Debian release.
	eol *time.Time

	// releases adds OS records for a package outside the test SBOM.
	releases []v6.OperatingSystem

	// extraRecord adds a record that the test SBOM matches:
	//
	//	CVE-2099-0008  debian  openssl  medium  not fixed
	extraRecord bool

	// withoutEPSS leaves the EPSS scores out, and with them what the
	// database says about the scores as a whole.
	withoutEPSS bool

	// schema is the schema version of the database, the one of the
	// Grype that is linked in when it is zero.
	schema schemaVersion
}

// extraFindingID is the ID of the record that databaseOptions adds.
const extraFindingID = "CVE-2099-0008"

// countedContext is a context that counts how often it is asked whether
// it is done, tells the test of every time, and is done from the time the
// test chooses. It stands for a deadline that passes, or for something
// that happens, while code that cannot be stopped runs.
type countedContext struct {
	context.Context

	// mu guards calls.
	mu sync.Mutex

	// calls is the number of calls of Err so far.
	calls int

	// doneFrom is the call of Err from which the context is done.
	// The context of zero is never done.
	doneFrom int

	// onCall is called with the number of every call of Err.
	onCall func(call int)
}

// Err returns the error of a deadline from the chosen call on.
func (c *countedContext) Err() error {
	c.mu.Lock()
	c.calls++
	call := c.calls
	c.mu.Unlock()
	if c.onCall != nil {
		c.onCall(call)
	}
	if c.doneFrom > 0 && call >= c.doneFrom {
		return context.DeadlineExceeded
	}
	return c.Context.Err()
}

// mustEngine returns the engine for options that are valid.
func mustEngine(opts Options) *Engine {
	engine, err := NewEngine(opts)
	if err != nil {
		panic(err)
	}
	return engine
}

// newTestEngine returns an engine that gets its database from p.
func newTestEngine(p *publisher) *Engine {
	p.t.Helper()
	e := mustEngine(Options{Version: "1.2.3"})
	if _, err := e.Configure(mirrorConfig(p.url())); err != nil {
		p.t.Fatal(err)
	}
	return e
}

func mirrorConfig(url string) scanner.EngineConfig {
	return scanner.EngineConfig{Grype: &scanner.GrypeConfig{URL: url}}
}

// download downloads the build of the listing of the engine's publisher
// into a new directory, as the scanner does, and returns the directory.
// The build is closed when the test ends.
func download(t *testing.T, e *Engine) string {
	t.Helper()
	database := e.Database()
	build, err := database.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "next")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := database.Download(ctx, build, dir, math.MaxInt64); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close(dir) })
	return dir
}

// testSBOM returns an SBOM that the test database has answers for: two
// Debian packages, one of them with another source package, and a Go
// module in a binary that does not have the function of GHSA-mini-0004.
func testSBOM() sbom.SBOM {
	status := file.NewLocation("/var/lib/dpkg/status").
		WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)
	md5sums := file.NewLocation("/var/lib/dpkg/info/openssl.md5sums").
		WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation)
	binary := file.NewLocation("/usr/local/bin/app").
		WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)

	packages := []pkg.Package{
		{
			Name: "openssl", Version: "3.5.0-1", Type: pkg.DebPkg,
			// The supporting file sorts before the primary one.
			Locations: file.NewLocationSet(md5sums, status),
			PURL:      "pkg:deb/debian/openssl@3.5.0-1?arch=arm64&distro=debian-13",
			Metadata:  pkg.DpkgDBEntry{Package: "openssl", Version: "3.5.0-1", Architecture: "arm64"},
		},
		{
			Name: "zlib1g", Version: "1:1.3.1-1", Type: pkg.DebPkg,
			Locations: file.NewLocationSet(status),
			PURL:      "pkg:deb/debian/zlib1g@1%3A1.3.1-1?arch=arm64&distro=debian-13&upstream=zlib",
			Metadata:  pkg.DpkgDBEntry{Package: "zlib1g", Source: "zlib", Version: "1:1.3.1-1", Architecture: "arm64"},
		},
		{
			Name: "golang.org/x/net", Version: "v0.10.0", Type: pkg.GoModulePkg, Language: pkg.Go,
			Locations: file.NewLocationSet(binary),
			PURL:      "pkg:golang/golang.org/x/net@v0.10.0",
			Metadata: pkg.GolangBinaryBuildinfoEntry{
				GoCompiledVersion: "go1.27.5",
				Architecture:      "arm64",
				MainModule:        "example.com/app",
				Symbols:           map[string][]string{"golang.org/x/net/http2": {"(*Transport).RoundTrip"}},
			},
		},
	}
	for i := range packages {
		packages[i].SetID()
	}
	return sbom.SBOM{
		Artifacts: sbom.Artifacts{
			Packages: pkg.NewCollection(packages...),
			LinuxDistribution: &linux.Release{
				ID: "debian", VersionID: "13", Version: "13 (trixie)", VersionCodename: "trixie",
				PrettyName: "Debian GNU/Linux 13 (trixie)", Name: "Debian GNU/Linux",
			},
		},
		Source: source.Description{
			ID: "test", Name: "registry.example.com/app", Version: "sha256:0000",
			Metadata: source.ImageMetadata{UserInput: "registry.example.com/app:1", Architecture: "arm64", OS: "linux"},
		},
		Descriptor: sbom.Descriptor{Name: toolName, Version: "1.2.3"},
	}
}

// writeTestSBOM writes the test SBOM as Syft JSON to a file of a new
// directory and returns the path of the file.
func writeTestSBOM(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbom.json")
	var encoded bytes.Buffer
	if err := syftjson.NewFormatEncoder().Encode(&encoded, testSBOM()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
