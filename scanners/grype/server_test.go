// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anchore/grype/grype/db/v6/distribution"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// testDigest is the digest of the image that the test SBOM is uploaded for.
const testDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// testScanner is a running scanner with the Grype engine: the real server
// on the real store, in a temporary directory, behind a test HTTP server.
// It gets its database from a publisher and has a clock the test moves.
type testScanner struct {
	t *testing.T

	// publisher is where the engine gets its database from.
	publisher *publisher

	// clock is the clock of the server.
	clock *fake.Clock

	// dir is the directory that stands for the volume.
	dir string

	// url is the address of the API, and client a client of it.
	url    string
	client *client.Client

	// server and store are replaced by restart.
	server *server.Server
	store  *store.Store
}

// startScanner starts a scanner that has no database yet.
func startScanner(t *testing.T, p *publisher) *testScanner {
	t.Helper()
	s := &testScanner{
		t:         t,
		publisher: p,
		clock:     fake.NewClock(),
		dir:       filepath.Join(t.TempDir(), "volume"),
	}
	s.open()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.server.Handler().ServeHTTP(w, r)
	}))
	s.url = httpServer.URL
	t.Cleanup(func() {
		httpServer.Close()
		s.close()
	})
	var err error
	if s.client, err = client.New(s.url, nil); err != nil {
		t.Fatal(err)
	}
	return s
}

// open opens the store and starts a server on it, with a new engine.
func (s *testScanner) open() {
	s.t.Helper()
	st, err := store.Open(s.dir, engineName)
	if err != nil {
		s.t.Fatal(err)
	}
	srv, err := server.New(server.Options{Engine: newTestEngine(s.publisher), Store: st, Now: s.clock.Now})
	if err != nil {
		s.t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		s.t.Fatal(err)
	}
	s.server, s.store = srv, st
}

// close stops the server and closes the store.
func (s *testScanner) close() {
	s.server.Close()
	_ = s.store.Close()
}

// restart stops the scanner and starts it again on the same directory,
// as a restart of the pod does.
func (s *testScanner) restart() {
	s.t.Helper()
	s.close()
	s.open()
}

// update has the scanner check for a newer database build and returns
// the error of the check.
func (s *testScanner) update() error {
	return s.server.UpdateDatabases(ctx)
}

// upload sends an SBOM for an image as a Job does, compressed, and
// waits for its scan.
func (s *testScanner) upload(digest string, sbom []byte) scanner.ImageKey {
	s.t.Helper()
	key := scanner.ImageKey{Digest: digest, Platform: linuxArm64}
	var compressed bytes.Buffer
	if err := store.Compress(&compressed, bytes.NewReader(sbom)); err != nil {
		s.t.Fatal(err)
	}
	if err := s.client.PutSBOM(ctx, client.Upload{
		Image:    key,
		Engine:   engineName,
		Revision: sbomRevision,
		Size:     int64(compressed.Len()),
	}, &compressed); err != nil {
		s.t.Fatal(err)
	}
	if err := s.server.Wait(ctx); err != nil {
		s.t.Fatal(err)
	}
	return key
}

// readTestSBOM returns the test SBOM as Syft JSON.
func readTestSBOM(t *testing.T) []byte {
	t.Helper()
	content, err := os.ReadFile(writeTestSBOM(t))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func TestServer(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	s := startScanner(t, p)

	// Without a database the scanner is not ready.
	status, err := s.client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Ready).To(BeFalse())
	g.Expect(status.Engine).To(Equal("grype"))
	g.Expect(status.EngineVersion).To(Equal(grypeVersion()))
	g.Expect(status.SBOMRevision).To(Equal(1))
	g.Expect(status.KnownExploited).To(BeTrue())
	g.Expect(status.JavaIndex).To(BeNil())
	g.Expect(s.update()).To(MatchError(ContainSubstring("404 Not Found")))

	// The first build is downloaded, checked and put in use.
	firstBuilt := s.clock.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	first := p.publish(firstBuilt)
	g.Expect(s.update()).To(Succeed())
	status, err = s.client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(first))
	g.Expect(status.Database.Built.Equal(firstBuilt)).To(BeTrue())
	g.Expect(status.Database.Error).To(BeEmpty())
	builds := filepath.Join(s.dir, engineName, "db")
	g.Expect(filepath.Join(builds, first, "6", "vulnerability.db")).To(BeAnExistingFile())

	// An SBOM is uploaded, and its findings are the ones of the engine.
	key := s.upload(testDigest, readTestSBOM(t))
	result, err := s.client.Findings(ctx, key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result.Engine).To(Equal("grype"))
	g.Expect(result.EngineVersion).To(Equal(grypeVersion()))
	g.Expect(result.SBOMRevision).To(Equal(1))
	g.Expect(result.Database).To(Equal(first))
	g.Expect(rounded(result.Findings)).To(Equal(testFindings()))

	// Nothing is downloaded while the listing names the same build.
	g.Expect(s.update()).To(Succeed())
	g.Expect(entries(t, builds)).To(ConsistOf("current", first))

	// A newer build takes over: the SBOM is scanned again with it and
	// the old build is closed and removed.
	second := p.publish(s.clock.Now())
	g.Expect(s.update()).To(Succeed())
	result, err = s.client.Findings(ctx, key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result.Database).To(Equal(second))
	g.Expect(rounded(result.Findings)).To(Equal(testFindings()))
	g.Expect(entries(t, builds)).To(ConsistOf("current", second))

	// A build that fails its download changes nothing.
	p.publish(s.clock.Now().Add(time.Hour), func(archive *distribution.Archive) {
		archive.Checksum = "sha256:" + strings.Repeat("0", 64)
	})
	g.Expect(s.update()).To(MatchError(ContainSubstring("the listing says sha256:0000")))
	status, err = s.client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(second))
	g.Expect(status.Database.Error).To(ContainSubstring("the listing says sha256:0000"))
	g.Expect(entries(t, builds)).To(ConsistOf("current", second))

	// After a restart the build on the volume is checked and in use,
	// with nothing downloaded, and the findings are still there.
	requests := len(p.agents())
	s.restart()
	g.Expect(p.agents()).To(HaveLen(requests))
	status, err = s.client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(second))
	result, err = s.client.Findings(ctx, key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rounded(result.Findings)).To(Equal(testFindings()))

	// An SBOM that Grype cannot read is removed.
	broken := s.upload("sha256:"+strings.Repeat("2", 64), []byte(`{"not": "an SBOM"}`))
	_, err = s.client.Findings(ctx, broken)
	g.Expect(client.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))

	// A build that was damaged on the volume fails the check at the
	// next start and is removed: the scanner waits for a download.
	file, err := os.OpenFile(filepath.Join(builds, second, "6", "vulnerability.db"), os.O_WRONLY|os.O_APPEND, 0)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = file.Write(make([]byte, 4096))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(file.Close()).To(Succeed())
	s.restart()
	status, err = s.client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Ready).To(BeFalse())
	g.Expect(status.Database.Downloaded).To(BeFalse())
}

func TestServer_DatabaseTooOld(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	s := startScanner(t, p)

	// A build of six days ago, one more than the scanner scans with.
	// It is a good build: the engine downloads it and it passes the
	// check. The age is for the scanner to judge.
	old := p.publish(s.clock.Now().Add(-6 * 24 * time.Hour))
	g.Expect(s.update()).To(Succeed())
	status, err := s.client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Database.Downloaded).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(old))
	g.Expect(status.Database.TooOld).To(BeTrue())
	g.Expect(status.Ready).To(BeFalse())

	// An SBOM is stored and not scanned.
	key := s.upload(testDigest, readTestSBOM(t))
	_, err = s.client.Findings(ctx, key)
	g.Expect(client.Reason(err)).To(Equal(scanner.ReasonScanPending))
	g.Expect(err).To(MatchError(ContainSubstring("too old")))

	// A build of today is scanned with, and one that ages is not.
	fresh := p.publish(s.clock.Now().Add(-time.Hour))
	g.Expect(s.update()).To(Succeed())
	result, err := s.client.Findings(ctx, key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result.Database).To(Equal(fresh))
	g.Expect(rounded(result.Findings)).To(Equal(testFindings()))

	s.clock.Advance(5 * 24 * time.Hour)
	status, err = s.client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Database.TooOld).To(BeTrue())
	g.Expect(status.Ready).To(BeFalse())
}

func TestServer_SBOMCommand(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	s := startScanner(t, p)
	build := p.publish(s.clock.Now().Add(-time.Hour))
	g.Expect(s.update()).To(Succeed())

	images := newTestRegistry(t)
	image := images.push("apps/demo", imageOf(t, linuxArm64, debianFiles(linuxArm64, "3.5.0-1")))
	_, digest, _ := strings.Cut(image, "@")
	var mu sync.Mutex
	var agents []string
	images.setIntercept(func(_ http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		agents = append(agents, r.UserAgent())
		return false
	})

	// The sbom command of the program, as an SBOM Job runs it: it pulls
	// the image, makes its SBOM with Syft and uploads it.
	dir := t.TempDir()
	messagePath := filepath.Join(dir, "termination-log")
	var stderr bytes.Buffer
	code := run(ctx, []string{
		"sbom",
		"--image", image,
		"--platform", "linux/arm64",
		"--upload-url", s.url,
		"--temp-dir", dir,
		"--termination-message-path", messagePath,
	}, &stderr)
	message, err := os.ReadFile(messagePath)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(code).To(Equal(int(scanner.ExitOK)), string(message))
	var termination scanner.TerminationMessage
	g.Expect(json.Unmarshal(message, &termination)).To(Succeed())
	g.Expect(termination.Code).To(Equal(scanner.ExitOK))

	// The size check and the pull give the registry the version of the
	// program.
	g.Expect(agents).NotTo(BeEmpty())
	g.Expect(agents).To(HaveEach(HavePrefix("fluxcd-scanner/" + VERSION + " ")))

	// The scanner has scanned the SBOM of the Job.
	g.Expect(s.server.Wait(ctx)).To(Succeed())
	result, err := s.client.Findings(ctx, scanner.ImageKey{Digest: digest, Platform: linuxArm64})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result.Database).To(Equal(build))
	ids := make([]string, 0, len(result.Findings))
	for _, finding := range result.Findings {
		ids = append(ids, finding.ID+" "+finding.Package)
	}
	g.Expect(ids).To(Equal([]string{
		"CVE-2099-0001 openssl",
		"CVE-2099-0002 openssl",
		"CVE-2099-0006 zlib1g",
		"CVE-2099-0007 zlib1g",
	}))
}
