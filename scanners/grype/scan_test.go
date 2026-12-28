// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/match"
	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	syftpkg "github.com/anchore/syft/syft/pkg"
	. "github.com/onsi/gomega"
	"gorm.io/gorm"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// rounded returns findings with their scores rounded to four decimals,
// so that a test can write them down.
func rounded(findings []scanner.Finding) []scanner.Finding {
	round := func(score *float64) *float64 {
		if score == nil {
			return nil
		}
		return new(math.Round(*score*1e4) / 1e4)
	}
	out := make([]scanner.Finding, 0, len(findings))
	for _, finding := range findings {
		finding.EPSS, finding.Risk = round(finding.EPSS), round(finding.Risk)
		out = append(out, finding)
	}
	return out
}

// What the findings of the test SBOM say of its Debian packages.
const (
	opensslPURL = "pkg:deb/debian/openssl@3.5.0-1?arch=arm64&distro=debian-13"
	zlibPURL    = "pkg:deb/debian/zlib1g@1%3A1.3.1-1?arch=arm64&distro=debian-13&upstream=zlib"
	dpkgStatus  = "/var/lib/dpkg/status"
)

// testFindingsWithExtra returns the findings of the test SBOM with a
// test database that has the extra record of databaseOptions.
func testFindingsWithExtra() []scanner.Finding {
	findings := testFindings()
	// By its ID, the record comes after the four of Debian.
	return slices.Insert(findings, 4, scanner.Finding{
		ID:       extraFindingID,
		Severity: fluxcdv1.SeverityMedium,
		State:    scanner.FixStateNotFixed,
		Package:  "openssl",
		Version:  "3.5.0-1",
		PURL:     opensslPURL,
		Type:     "deb",
		Location: dpkgStatus,
		Risk:     new(0.0),
	})
}

// testFindings returns the findings of the test SBOM with the test
// database, in the order Grype sorts its matches: by the ID of the
// vulnerability.
func testFindings() []scanner.Finding {
	return []scanner.Finding{
		{
			// Fixed and known to be exploited, which counts as a
			// probability of 1 and raises the risk by 5%: 0.75 * 1.05.
			// Grype relates the record to the CVE of its own ID,
			// which is not an alias.
			ID:       "CVE-2099-0001",
			Severity: fluxcdv1.SeverityHigh,
			State:    scanner.FixStateFixed,
			Package:  "openssl",
			Version:  "3.5.0-1",
			Fix:      []string{"3.5.1-1"},
			PURL:     opensslPURL,
			Type:     "deb",
			Location: dpkgStatus,
			EPSS:     new(1.23),
			KEV:      true,
			Risk:     new(78.75),
		},
		{
			// Will not be fixed: 0.005 * 0.3.
			ID:       "CVE-2099-0002",
			Severity: fluxcdv1.SeverityLow,
			State:    scanner.FixStateWontFix,
			Package:  "openssl",
			Version:  "3.5.0-1",
			PURL:     opensslPURL,
			Type:     "deb",
			Location: dpkgStatus,
			EPSS:     new(0.5),
			Risk:     new(0.15),
		},
		{
			// Not fixed, of a severity that Grype calls negligible,
			// found through the source package of zlib1g. Without an
			// EPSS score there is none, and the risk is zero.
			ID:       "CVE-2099-0006",
			Severity: fluxcdv1.SeverityLow,
			State:    scanner.FixStateNotFixed,
			Package:  "zlib1g",
			Version:  "1:1.3.1-1",
			PURL:     zlibPURL,
			Type:     "deb",
			Location: dpkgStatus,
			Risk:     new(0.0),
		},
		{
			// No severity and nothing about a fix.
			ID:       "CVE-2099-0007",
			Severity: fluxcdv1.SeverityUnknown,
			State:    scanner.FixStateUnknown,
			Package:  "zlib1g",
			Version:  "1:1.3.1-1",
			PURL:     zlibPURL,
			Type:     "deb",
			Location: dpkgStatus,
			Risk:     new(0.0),
		},
		{
			// Fixed, with an EPSS score through the CVE of its alias.
			// The risk is the EPSS probability times the severity as
			// a number, 0.45678 * 0.5, on a scale of 100.
			ID:       "GHSA-mini-0003-aaaa",
			Aliases:  []string{"CVE-2099-0003"},
			Severity: fluxcdv1.SeverityMedium,
			State:    scanner.FixStateFixed,
			Package:  "golang.org/x/net",
			Version:  "v0.10.0",
			Fix:      []string{"0.17.0"},
			PURL:     "pkg:golang/golang.org/x/net@v0.10.0",
			Type:     "golang",
			Location: "/usr/local/bin/app",
			EPSS:     new(45.678),
			Risk:     new(22.839),
		},
	}
}

func TestScan(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)

	// The database is opened by the scan, with no check before it.
	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rounded(findings)).To(Equal(testFindings()))
	for _, finding := range findings {
		g.Expect(finding.Validate()).To(Succeed())
	}

	// The same SBOM gets the same findings in the same order.
	again, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(again).To(Equal(findings))

	// What the scanner gets: the findings, and no name of a distribution
	// without advisories.
	scanned, err := engine.Scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(scanned).To(Equal(scanner.EngineScan{Findings: findings}))
}

func TestScan_NoFindings(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)

	// An SBOM without packages is a valid SBOM.
	sbomPath := filepath.Join(t.TempDir(), "sbom.json")
	g.Expect(os.WriteFile(sbomPath, []byte(`{
		"artifacts": [],
		"artifactRelationships": [],
		"source": {"id": "test", "name": "scratch", "version": "", "type": "image", "metadata": {}},
		"distro": {},
		"descriptor": {"name": "syft", "version": "1.58.0"},
		"schema": {"version": "16.1.3", "url": "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.3.json"}
	}`), 0o644)).To(Succeed())

	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).NotTo(BeNil())
	g.Expect(findings).To(BeEmpty())
}

func TestScan_InvalidSBOM(t *testing.T) {
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)

	tests := []struct {
		name    string
		content string
	}{
		{name: "empty file", content: ""},
		{name: "not JSON", content: "this is not an SBOM"},
		{name: "JSON of another kind", content: `{"image": "registry.example.com/app", "packages": []}`},
		{name: "cut off", content: `{"artifacts": [{"id": "1", "name": "openssl", "version": "3.5.0-1", "type": "deb"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			sbomPath := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(os.WriteFile(sbomPath, []byte(tt.content), 0o644)).To(Succeed())

			findings, err := engine.scan(ctx, sbomPath, dir)
			g.Expect(err).To(MatchError(scanner.ErrInvalidSBOM))
			g.Expect(findings).To(BeNil())
		})
	}
}

func TestScan_Errors(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)

	// A file that is missing is not an SBOM that is not valid: the
	// scanner removes an SBOM that is not valid.
	_, err := engine.scan(ctx, filepath.Join(t.TempDir(), "missing.json"), dir)
	g.Expect(err).To(HaveOccurred())
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())
	g.Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())

	// A file that cannot be read is not an SBOM that is not valid
	// either: a directory can be opened, and not read.
	_, err = engine.scan(ctx, t.TempDir(), dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the SBOM")))
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())

	// A directory without a database.
	_, err = engine.scan(ctx, sbomPath, t.TempDir())
	g.Expect(err).To(MatchError(ContainSubstring("no database in")))
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())

	// A context that is done.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = engine.scan(cancelled, sbomPath, dir)
	g.Expect(err).To(MatchError(context.Canceled))
}

func TestSBOMReader(t *testing.T) {
	g := NewWithT(t)
	// The end of a file is not an error of the file.
	reader := &sbomReader{ctx: ctx, file: strings.NewReader("{}")}
	content, err := io.ReadAll(reader)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(string(content)).To(Equal("{}"))
	g.Expect(reader.err).NotTo(HaveOccurred())
	position, err := reader.Seek(1, io.SeekStart)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(position).To(Equal(int64(1)))

	// The first error of a read or of a seek is kept.
	_, err = reader.Seek(-1, io.SeekStart)
	g.Expect(err).To(HaveOccurred())
	g.Expect(reader.err).To(Equal(err))
	closed, err := os.Open(writeTestSBOM(t))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(closed.Close()).To(Succeed())
	reader = &sbomReader{ctx: ctx, file: closed}
	_, err = reader.Read(make([]byte, 16))
	g.Expect(err).To(MatchError(os.ErrClosed))
	g.Expect(reader.err).To(MatchError(os.ErrClosed))
	_, err = reader.Seek(0, io.SeekStart)
	g.Expect(err).To(HaveOccurred())
	g.Expect(reader.err).To(MatchError(os.ErrClosed))

	// Once the context is done, nothing more is read from the file,
	// and the error is not one of the file.
	readCtx, cancel := context.WithCancel(ctx)
	content = []byte("abcdef")
	unread := bytes.NewReader(content)
	reader = &sbomReader{ctx: readCtx, file: unread}
	buffer := make([]byte, 2)
	g.Expect(reader.Read(buffer)).To(Equal(2))
	cancel()
	n, err := reader.Read(buffer)
	g.Expect(err).To(MatchError(context.Canceled))
	g.Expect(n).To(BeZero())
	g.Expect(unread.Len()).To(Equal(len(content) - 2))
	g.Expect(reader.err).NotTo(HaveOccurred())
}

func TestLoadSBOM_ContextEnds(t *testing.T) {
	path := writeTestSBOM(t)
	tests := []struct {
		name string
		// doneFrom is the time the context is asked from which it is
		// done: the reader asks once before every read.
		doneFrom int
	}{
		{name: "before the first read", doneFrom: 1},
		{name: "after the first read", doneFrom: 2},
		{name: "after two reads", doneFrom: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			packages, _, err := loadSBOM(&countedContext{Context: ctx, doneFrom: tt.doneFrom}, path)
			g.Expect(err).To(MatchError(context.DeadlineExceeded))
			g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())
			g.Expect(packages).To(BeNil())
		})
	}

	// The same file with a context that is not done.
	g := NewWithT(t)
	counted := &countedContext{Context: ctx}
	packages, _, err := loadSBOM(counted, path)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(packages).To(HaveLen(3))
	g.Expect(counted.calls).To(BeNumerically(">", 3))
}

func TestScan_DatabaseFailsWhileLoading(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)
	build, err := engine.database.openBuild(dir)
	g.Expect(err).NotTo(HaveOccurred())
	handle, ok := build.reader.(interface{ GetDB() *gorm.DB })
	g.Expect(ok).To(BeTrue())

	// A statement on the build fails while the scan reads its SBOM, as
	// the statement of a scan that runs with it would: the reader of
	// the SBOM asks the context before each read, and the scan asked
	// it once before.
	loading := &countedContext{Context: ctx, onCall: func(call int) {
		if call == 3 {
			g.Expect(handle.GetDB().Exec("SELECT id FROM nowhere").Error).To(HaveOccurred())
		}
	}}
	findings, err := engine.scan(loading, sbomPath, dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database: ")))
	g.Expect(err).To(MatchError(ContainSubstring("no such table: nowhere")))
	g.Expect(findings).To(BeNil())
	g.Expect(loading.calls).To(BeNumerically(">", 3))

	// The scan that follows is not failed by it.
	findings, err = engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).To(HaveLen(len(testFindings())))
}

func TestScan_Concurrent(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-2 * time.Hour))
	engine := newTestEngine(p)
	first := download(t, engine)
	// A second build, as during the rescan that follows an update. It
	// has one more record, so that the findings say which build a scan
	// has read.
	p.publishDatabase(time.Now().Add(-time.Hour), databaseOptions{extraRecord: true})
	second := download(t, engine)
	sbomPath := writeTestSBOM(t)

	// The scans start together on two builds that nothing has opened
	// yet. With the race detector, this is the test of what the reader
	// of Grype keeps between lookups.
	const scans = 16
	results := make([][]scanner.Finding, scans)
	errs := make([]error, scans)
	var wg sync.WaitGroup
	for i := range scans {
		wg.Go(func() {
			dir := first
			if i%2 == 1 {
				dir = second
			}
			results[i], errs[i] = engine.scan(ctx, sbomPath, dir)
		})
	}
	wg.Wait()
	for i := range scans {
		g.Expect(errs[i]).NotTo(HaveOccurred())
		want := testFindings()
		if i%2 == 1 {
			want = testFindingsWithExtra()
		}
		g.Expect(rounded(results[i])).To(Equal(want))
	}

	// A build that is closed is opened again by the next scan.
	g.Expect(engine.Database().Close(first)).To(Succeed())
	g.Expect(engine.Database().Close(first)).To(Succeed())
	findings, err := engine.scan(ctx, sbomPath, first)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).To(HaveLen(len(testFindings())))
}

func TestReadFailures(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())
	handle, ok := build.reader.(interface{ GetDB() *gorm.DB })
	g.Expect(ok).To(BeTrue())
	db := handle.GetDB()

	tests := []struct {
		name string
		// read runs one statement on the database.
		read func() error
		// failure is in the error that is counted, when one is.
		failure string
	}{
		{
			name: "records that are there",
			read: func() error {
				var rows []v6.Provider
				return db.Find(&rows).Error
			},
		},
		{
			name: "no records for the question",
			read: func() error {
				var rows []v6.Provider
				return db.Where("id = ?", "nowhere").Find(&rows).Error
			},
		},
		{
			name: "one record that is not there",
			read: func() error {
				var row v6.Provider
				err := db.Where("id = ?", "nowhere").First(&row).Error
				g.Expect(err).To(MatchError(gorm.ErrRecordNotFound))
				return nil
			},
		},
		{
			name:    "records of a table that is not there",
			read:    func() error { return db.Table("nowhere").Find(&[]map[string]any{}).Error },
			failure: "no such table: nowhere",
		},
		{
			name:    "rows of a statement that fails",
			read:    func() error { return db.Raw("SELECT id FROM nowhere").Scan(&[]string{}).Error },
			failure: "no such table: nowhere",
		},
		{
			name:    "a statement that fails",
			read:    func() error { return db.Exec("SELECT id FROM nowhere").Error },
			failure: "no such table: nowhere",
		},
		{
			name: "one row of a statement that fails",
			read: func() error {
				var id string
				return db.Raw("SELECT id FROM nowhere").Row().Scan(&id)
			},
			failure: "no such table: nowhere",
		},
		{
			name: "one row of a statement that has none",
			read: func() error {
				var id string
				err := db.Raw("SELECT id FROM providers WHERE id = ?", "nowhere").Row().Scan(&id)
				g.Expect(err).To(MatchError(sql.ErrNoRows))
				return nil
			},
		},
		{
			name: "a table that is asked for and is there",
			read: func() error {
				g.Expect(db.Migrator().HasTable(&v6.Provider{})).To(BeTrue())
				return nil
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			before := build.failures.count()
			err := tt.read()
			if tt.failure == "" {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(build.failures.count()).To(Equal(before))
				g.Expect(build.failures.since(before)).To(Succeed())
				return
			}
			g.Expect(err).To(MatchError(ContainSubstring(tt.failure)))
			g.Expect(build.failures.count()).To(Equal(before + 1))
			g.Expect(build.failures.since(before)).To(MatchError(err))
			// A scan that starts now has no failure of its own.
			g.Expect(build.failures.since(before + 1)).To(Succeed())
		})
	}

	// Another build has its own count.
	other := newPublisher(t)
	other.publish(time.Now().Add(-time.Hour))
	otherEngine := newTestEngine(other)
	otherBuild, err := otherEngine.database.openBuild(download(t, otherEngine))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(build.failures.count()).To(BeNumerically(">", 0))
	g.Expect(otherBuild.failures.count()).To(BeZero())

	// gorm takes a table for one that is not there when it cannot ask
	// for it. Grype then reads nothing from the table and uses what is
	// built into it. The question that failed is counted.
	g.Expect(otherBuild.reader.Close()).To(Succeed())
	otherHandle, ok := otherBuild.reader.(interface{ GetDB() *gorm.DB })
	g.Expect(ok).To(BeTrue())
	g.Expect(otherHandle.GetDB().Migrator().HasTable(&v6.Provider{})).To(BeFalse())
	g.Expect(otherBuild.failures.count()).To(Equal(1))
	g.Expect(otherBuild.failures.since(0)).To(MatchError(ContainSubstring("database is closed")))
}

func TestScan_ContextEndsWhileMatching(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())
	packages, pkgContext, err := loadSBOM(ctx, writeTestSBOM(t))
	g.Expect(err).NotTo(HaveOccurred())

	findings, err := findMatches(ctx, build.provider, packages, pkgContext)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rounded(findings)).To(Equal(testFindings()))

	// A context that ends at the first lookup. Grype stops there and
	// returns what it has until then, as if it were all, with no error.
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	lookups := 0
	findings, err = findMatches(scanCtx, &lookupHook{scanProvider: build.provider, onLookup: func() {
		lookups++
		cancel()
	}}, packages, pkgContext)
	g.Expect(err).To(MatchError(context.Canceled))
	g.Expect(findings).To(BeNil())
	g.Expect(lookups).To(BeNumerically(">", 0))
}

// lookupHook is the provider of a build that tells the test of every
// search for records.
type lookupHook struct {
	scanProvider

	// onLookup is called at the start of a search for records.
	onLookup func()
}

// FindVulnerabilities calls the hook and then searches the build.
func (h *lookupHook) FindVulnerabilities(criteria ...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	h.onLookup()
	return h.scanProvider.FindVulnerabilities(criteria...)
}

func TestScan_DatabaseFails(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)
	var logs bytes.Buffer
	libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { libraryLog.use(nil) })

	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).To(HaveLen(len(testFindings())))
	g.Expect(logs.String()).NotTo(ContainSubstring("matcher returned error"))

	// The file of the database is closed behind the back of the engine:
	// every lookup of the scans that follow fails. Grype logs a warning
	// for each package and returns no findings and no error.
	g.Expect(engine.database.open[dir].reader.Close()).To(Succeed())
	findings, err = engine.scan(ctx, sbomPath, dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database: ")))
	g.Expect(err).To(MatchError(ContainSubstring("database is closed")))
	g.Expect(errors.Is(err, scanner.ErrInvalidSBOM)).To(BeFalse())
	g.Expect(findings).To(BeNil())

	// The warnings of Grype are in the log of the program.
	var warning map[string]any
	for line := range strings.Lines(logs.String()) {
		var fields map[string]any
		g.Expect(json.Unmarshal([]byte(line), &fields)).To(Succeed())
		if fields["msg"] == "matcher returned error" {
			warning = fields
		}
	}
	g.Expect(warning).To(HaveKeyWithValue("level", "WARN"))
	g.Expect(warning).To(HaveKeyWithValue("library", "grype"))
	g.Expect(warning).To(HaveKeyWithValue("error", ContainSubstring("database is closed")))
	g.Expect(warning).To(HaveKey("package"))

	// The build is opened again by the scan that follows its close, and
	// the failures of before are not held against that scan.
	g.Expect(engine.Database().Close(dir)).To(Succeed())
	findings, err = engine.scan(ctx, sbomPath, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(findings).To(HaveLen(len(testFindings())))
}

func TestSkippedLookups(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	build, err := engine.database.openBuild(download(t, engine))
	g.Expect(err).NotTo(HaveOccurred())

	// The provider of a scan has every method of the provider of Grype:
	// a matcher that looks for one of them finds it.
	lookups := &skippedLookups{scanProvider: build.provider, failures: build.failures}
	wrapped, wrapper := reflect.TypeOf(build.provider), reflect.TypeOf(lookups)
	g.Expect(wrapped.NumMethod()).To(BeNumerically(">", 0))
	for method := range wrapped.Methods() {
		_, found := wrapper.MethodByName(method.Name)
		g.Expect(found).To(BeTrue(), "method %s of the provider of Grype", method.Name)
	}

	// A scan does not close the build.
	g.Expect(lookups.Close()).To(Succeed())
	_, err = build.reader.GetDBMetadata()
	g.Expect(err).NotTo(HaveOccurred())

	widget := grypepkg.Package{Name: "widget", Version: "1.0", Type: syftpkg.BinaryPkg}
	withoutProduct := cpe.Must("cpe:2.3:a:acme:*:1.0:*:*:*:*:*:*:*", cpe.DeclaredSource)
	tests := []struct {
		name string
		// criteria are the ones of a search that fails.
		criteria []vulnerability.Criteria
		// wantErr is in the error of the search.
		wantErr string
		// broken says whether a statement on the database failed first.
		broken bool
		// logged is the package of the warning, when there is one.
		logged string
	}{
		{
			name:     "search of a package",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct), search.WithPackage(widget)},
			wantErr:  "must specify product to search by CPE",
			logged:   "widget@1.0 (type=binary)",
		},
		{
			name: "search with criteria that contradict each other",
			criteria: []vulnerability.Criteria{
				search.ByPackageName("widget"), search.ByPackageName("gadget"), search.WithPackage(widget),
			},
			wantErr: "multiple conflicting criteria specified",
			logged:  "widget@1.0 (type=binary)",
		},
		{
			name: "search of a package with a purl",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct), search.WithPackage(grypepkg.Package{
				Name: "widget", Version: "1.0", PURL: "pkg:generic/widget@1.0",
			})},
			wantErr: "must specify product to search by CPE",
			logged:  "pkg:generic/widget@1.0",
		},
		{
			name:     "search that names no package",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct)},
			wantErr:  "must specify product to search by CPE",
			logged:   "unknown, searched does not match CPE: cpe:2.3:a:acme:*:1.0",
		},
		{
			name:     "search in a database that failed a read",
			criteria: []vulnerability.Criteria{search.ByCPE(withoutProduct), search.WithPackage(widget)},
			wantErr:  "must specify product to search by CPE",
			broken:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var logs bytes.Buffer
			libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { libraryLog.use(nil) })

			lookups := &skippedLookups{scanProvider: build.provider, failures: build.failures, started: build.failures.count()}
			if tt.broken {
				build.failures.record(errors.New("disk I/O error"))
			}
			// A search that works logs nothing.
			_, err := lookups.FindVulnerabilities(search.ByPackageName("openssl"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(logs.String()).To(BeEmpty())

			_, err = lookups.FindVulnerabilities(tt.criteria...)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			if tt.logged == "" {
				g.Expect(logs.String()).To(BeEmpty())
				return
			}
			var line map[string]any
			g.Expect(json.Unmarshal(logs.Bytes(), &line)).To(Succeed())
			g.Expect(line).To(HaveKeyWithValue("level", "WARN"))
			g.Expect(line).To(HaveKeyWithValue("library", "grype"))
			g.Expect(line).To(HaveKeyWithValue("msg", "search returned error, the matcher skips the package"))
			g.Expect(line).To(HaveKeyWithValue("error", ContainSubstring(tt.wantErr)))
			g.Expect(line).To(HaveKeyWithValue("package", HavePrefix(tt.logged)))
		})
	}
}

func TestScan_DatabaseFailsQuietly(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(time.Now().Add(-time.Hour))
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)
	var logs bytes.Buffer
	libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { libraryLog.use(nil) })

	// A build that lost the table of the known-exploited list. Grype
	// drops the error of that lookup inside its provider, and returns
	// the findings without the data, with no error and no warning.
	build, err := sql.Open("sqlite", filepath.Join(dir, "6", v6.VulnerabilityDBFileName))
	g.Expect(err).NotTo(HaveOccurred())
	_, err = build.Exec("DROP TABLE known_exploited_vulnerability_handles")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(build.Close()).To(Succeed())

	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database: ")))
	g.Expect(err).To(MatchError(ContainSubstring("no such table: known_exploited_vulnerability_handles")))
	g.Expect(findings).To(BeNil())
	g.Expect(logs.String()).NotTo(ContainSubstring("matcher returned error"))
}

func TestScan_PackageSkipped(t *testing.T) {
	// The packages below get an error from the provider of Grype that
	// is no failure to read the database. Grype skips them, and so does
	// the scan: the other packages keep their findings.
	tests := []struct {
		name string
		// skipped is the package that the provider has an error for.
		skipped syftpkg.Package
		// warning is in the error of the warning of Grype.
		warning string
	}{
		{
			name: "CPE without a product",
			skipped: syftpkg.Package{
				Name: "widget", Version: "1.0", Type: syftpkg.BinaryPkg,
				CPEs: []cpe.CPE{cpe.Must("cpe:2.3:a:acme:*:1.0:*:*:*:*:*:*:*", cpe.DeclaredSource)},
			},
			warning: "must specify product to search by CPE",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			p.publish(time.Now().Add(-time.Hour))
			engine := newTestEngine(p)
			dir := download(t, engine)
			var logs bytes.Buffer
			libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { libraryLog.use(nil) })

			tt.skipped.Locations = file.NewLocationSet(file.NewLocation("/opt/" + tt.skipped.Name))
			tt.skipped.SetID()
			s := testSBOM()
			s.Artifacts.Packages.Add(tt.skipped)
			var encoded bytes.Buffer
			g.Expect(syftjson.NewFormatEncoder().Encode(&encoded, s)).To(Succeed())
			sbomPath := filepath.Join(t.TempDir(), "sbom.json")
			g.Expect(os.WriteFile(sbomPath, encoded.Bytes(), 0o644)).To(Succeed())

			// A statement on the database that failed before the scan
			// is not held against it.
			build, err := engine.database.openBuild(dir)
			g.Expect(err).NotTo(HaveOccurred())
			handle, ok := build.reader.(interface{ GetDB() *gorm.DB })
			g.Expect(ok).To(BeTrue())
			g.Expect(handle.GetDB().Exec("SELECT id FROM nowhere").Error).To(HaveOccurred())
			g.Expect(build.failures.count()).To(Equal(1))

			findings, err := engine.scan(ctx, sbomPath, dir)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(rounded(findings)).To(Equal(testFindings()))
			g.Expect(build.failures.count()).To(Equal(1))

			// The warning names the package and the error.
			var warning map[string]any
			for line := range strings.Lines(logs.String()) {
				var fields map[string]any
				g.Expect(json.Unmarshal([]byte(line), &fields)).To(Succeed())
				if fields["msg"] == "search returned error, the matcher skips the package" {
					warning = fields
				}
			}
			g.Expect(warning).To(HaveKeyWithValue("level", "WARN"))
			g.Expect(warning).To(HaveKeyWithValue("error", ContainSubstring(tt.warning)))
			g.Expect(warning).To(HaveKeyWithValue("package", ContainSubstring(tt.skipped.Name)))
		})
	}
}

func TestToFinding(t *testing.T) {
	g := NewWithT(t)

	// A match without the metadata of its record, of a package that
	// Syft found nowhere and gave no package URL.
	finding := toFinding(match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2099-0100"},
			Fix:       vulnerability.Fix{State: vulnerability.FixState("not-affected")},
		},
		Package: grypepkg.Package{Name: "busybox", Version: "1.37.0"},
	})
	g.Expect(finding).To(Equal(scanner.Finding{
		ID:       "CVE-2099-0100",
		Severity: fluxcdv1.SeverityUnknown,
		State:    scanner.FixStateUnknown,
		Package:  "busybox",
		Version:  "1.37.0",
	}))
	g.Expect(finding.Validate()).To(Succeed())
}

func TestAliases(t *testing.T) {
	reference := func(id string) vulnerability.Reference {
		return vulnerability.Reference{ID: id, Namespace: "nvd:cpe"}
	}
	tests := []struct {
		name    string
		id      string
		related []vulnerability.Reference
		want    []string
	}{
		{name: "none", id: "CVE-2099-0001"},
		{name: "only itself", id: "CVE-2099-0001", related: []vulnerability.Reference{reference("CVE-2099-0001")}},
		{name: "itself in another case", id: "GHSA-mini-0003-aaaa", related: []vulnerability.Reference{reference("ghsa-mini-0003-aaaa")}},
		{
			name:    "sorted, without duplicates and empty IDs",
			id:      "GHSA-mini-0003-aaaa",
			related: []vulnerability.Reference{reference("GO-2099-0003"), reference("CVE-2099-0003"), reference(""), reference("GO-2099-0003")},
			want:    []string{"CVE-2099-0003", "GO-2099-0003"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(aliases(vulnerability.Vulnerability{
				Reference:              vulnerability.Reference{ID: tt.id},
				RelatedVulnerabilities: tt.related,
			})).To(Equal(tt.want))
		})
	}
}

func TestFixState(t *testing.T) {
	tests := []struct {
		state vulnerability.FixState
		want  scanner.FixState
	}{
		{state: vulnerability.FixStateFixed, want: scanner.FixStateFixed},
		{state: vulnerability.FixStateNotFixed, want: scanner.FixStateNotFixed},
		{state: vulnerability.FixStateWontFix, want: scanner.FixStateWontFix},
		{state: vulnerability.FixStateUnknown, want: scanner.FixStateUnknown},
		{state: "", want: scanner.FixStateUnknown},
		{state: "not-affected", want: scanner.FixStateUnknown},
	}
	for _, tt := range tests {
		t.Run(string(tt.state), func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(fixState(tt.state)).To(Equal(tt.want))
		})
	}
}

func TestPURLType(t *testing.T) {
	tests := []struct {
		purl string
		want string
	}{
		{purl: "pkg:deb/debian/openssl@3.5.0-1?arch=arm64&distro=debian-13", want: "deb"},
		{purl: "pkg:apk/alpine/busybox@1.37.0-r30?arch=aarch64&distro=alpine-3.23.4", want: "apk"},
		{purl: "pkg:golang/golang.org/x/net@v0.10.0", want: "golang"},
		{purl: "pkg:golang/stdlib@1.27.5", want: "golang"},
		{purl: "pkg:npm/%40angular/core@19.0.0", want: "npm"},
		{purl: "pkg:Maven/org.apache.logging.log4j/log4j-core@2.14.1", want: "maven"},
		{purl: "pkg://rpm/redhat/openssl@3.5.1", want: "rpm"},
		{purl: "", want: ""},
		{purl: "openssl", want: ""},
		{purl: "pkg:deb", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(purlType(tt.purl)).To(Equal(tt.want))
		})
	}
}

func TestLocation(t *testing.T) {
	primary := func(path string) file.Location {
		return file.NewLocation(path).WithAnnotation(syftpkg.EvidenceAnnotationKey, syftpkg.PrimaryEvidenceAnnotation)
	}
	supporting := func(path string) file.Location {
		return file.NewLocation(path).WithAnnotation(syftpkg.EvidenceAnnotationKey, syftpkg.SupportingEvidenceAnnotation)
	}
	tests := []struct {
		name      string
		locations []file.Location
		want      string
	}{
		{name: "none"},
		{name: "one", locations: []file.Location{file.NewLocation("/app")}, want: "/app"},
		{
			name:      "the primary evidence, not the first path",
			locations: []file.Location{supporting("/var/lib/dpkg/info/openssl.md5sums"), primary("/var/lib/dpkg/status")},
			want:      "/var/lib/dpkg/status",
		},
		{
			name:      "the first of two primary files",
			locations: []file.Location{primary("/usr/bin/b"), primary("/usr/bin/a")},
			want:      "/usr/bin/a",
		},
		{
			name:      "the first path when none is marked",
			locations: []file.Location{file.NewLocation("/opt/b.jar"), file.NewLocation("/opt/a.jar")},
			want:      "/opt/a.jar",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(location(file.NewLocationSet(tt.locations...))).To(Equal(tt.want))
		})
	}
}
