// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// testScanner is the real server of the scanner with the Trivy engine,
// on a store in a temp directory, with its databases downloaded from a
// registry of the test.
type testScanner struct {
	engine   *Engine
	server   *server.Server
	api      *client.Client
	url      string
	registry *testRegistry

	// now is the time of the clock of the scanner and of its engine,
	// which stands still.
	now time.Time

	// database and javaIndex are the names of the builds in use.
	database  string
	javaIndex string
}

// startScanner publishes the two test databases, starts a scanner that
// downloads them, and returns it when it is ready.
func startScanner(t *testing.T) *testScanner {
	t.Helper()
	registry := newRegistry(t)
	// The clock of the scanner stands still, at a time that is not the
	// one of the machine: the age of a build is exact, and so is what is
	// past its end of life.
	now := afterEndOfLife
	s := &testScanner{
		registry:  registry,
		now:       now,
		database:  publishDatabase(t, registry, "trivy-db:2", now.Add(-time.Hour)),
		javaIndex: publishJavaIndex(t, registry, now.Add(-2*time.Hour)),
	}
	s.engine = newEngine(t, Options{
		DatabaseRepositories:  []string{registry.host + "/trivy-db:2"},
		JavaIndexRepositories: []string{registry.host + "/" + javaIndexRepository},
		Now:                   at(now),
	})
	st, err := store.Open(t.TempDir(), engineName)
	if err != nil {
		t.Fatal(err)
	}
	s.server, err = server.New(server.Options{Engine: s.engine, Store: st, Now: at(now)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(s.server.Handler())
	t.Cleanup(func() {
		httpServer.Close()
		s.server.Close()
		_ = st.Close()
	})
	s.url = httpServer.URL
	if s.api, err = client.New(s.url, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.server.UpdateDatabases(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

// upload sends a file to the scanner as the SBOM of an image.
func (s *testScanner) upload(t *testing.T, key scanner.ImageKey, path string) error {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	if err := store.Compress(&compressed, bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	info := s.engine.Info()
	return s.api.PutSBOM(ctx, client.Upload{
		Image:    key,
		Engine:   info.Name,
		Revision: info.SBOMRevision,
		Size:     int64(compressed.Len()),
	}, &compressed)
}

// keyOf returns the key of an image written as repository@digest.
func keyOf(image string) scanner.ImageKey {
	_, digest, _ := strings.Cut(image, "@")
	return scanner.ImageKey{Digest: digest, Platform: linuxAMD64}
}

// javaFindings are the findings of the Java image with the test database.
func javaFindings() []scanner.Finding {
	return []scanner.Finding{
		{
			ID:       "CVE-2099-0010",
			Severity: fluxcdv1.SeverityHigh,
			State:    scanner.FixStateFixed,
			Package:  "com.example:flux-lib",
			Version:  "1.0.0",
			Fix:      []string{"1.0.1"},
			PURL:     "pkg:maven/com.example/flux-lib@1.0.0",
			Type:     "maven",
			Location: pomJarPath,
		},
		{
			ID:       "CVE-2099-0011",
			Severity: fluxcdv1.SeverityLow,
			State:    scanner.FixStateNotFixed,
			Package:  "org.example:looked-up",
			Version:  "2.0.0",
			PURL:     "pkg:maven/org.example/looked-up@2.0.0",
			Type:     "maven",
			Location: digestJarPath,
		},
	}
}

// The real server with the Trivy engine, end to end: the databases are
// downloaded and checked, a Java lookup is answered, an SBOM that the
// engine made with those lookups is uploaded and scanned, and a newer
// database build is switched to and scanned with.
func TestServer(t *testing.T) {
	g := NewWithT(t)
	s := startScanner(t)

	// The scanner is ready with the two builds of the registry.
	status, err := s.api.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Engine).To(Equal("trivy"))
	g.Expect(status.EngineVersion).To(Equal(s.engine.Info().Version))
	g.Expect(status.SBOMRevision).To(Equal(2))
	g.Expect(status.KnownExploited).To(BeFalse())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Downloaded).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(s.database))
	g.Expect(status.Database.Error).To(BeEmpty())
	g.Expect(status.Database.AgeSeconds).To(Equal(int64(3600)))
	g.Expect(status.JavaIndex).ToNot(BeNil())
	g.Expect(status.JavaIndex.Downloaded).To(BeTrue())
	g.Expect(status.JavaIndex.Build).To(Equal(s.javaIndex))
	g.Expect(status.JavaIndex.AgeSeconds).To(Equal(int64(7200)))

	// A Java lookup is answered from the index that was downloaded.
	answers, err := s.api.LookupJava(ctx, []scanner.JavaQuery{
		{ArtifactID: "guess", Version: "3.1.0"},
		{GroupID: "com.acme", ArtifactID: "none"},
	})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(answers).To(Equal([]scanner.JavaAnswer{
		{Found: true, GroupID: "org.guess", ArtifactID: "guess", Version: "3.1.0"},
		{},
	}))

	// The engine makes the SBOM of the Java image with lookups that go
	// through the API, as the lookups of a Job do.
	image := s.registry.push(t, "java", javaImage(t))
	key := keyOf(image)
	req := newRequest(t, image, linuxAMD64)
	req.JavaLookup = s.api.LookupJava
	g.Expect(s.engine.CreateSBOM(ctx, req)).To(Succeed())
	_, err = s.api.Findings(ctx, key)
	g.Expect(client.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))

	// The SBOM is uploaded and scanned, in a process of the program.
	g.Expect(s.upload(t, key, req.Output)).To(Succeed())
	g.Expect(s.server.Wait(ctx)).To(Succeed())
	result, err := s.api.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Engine).To(Equal("trivy"))
	g.Expect(result.EngineVersion).To(Equal(s.engine.Info().Version))
	g.Expect(result.SBOMRevision).To(Equal(2))
	g.Expect(result.Database).To(Equal(s.database))
	g.Expect(result.Findings).To(ConsistOf(javaFindings()))

	// An upload that Trivy cannot read is removed: the image needs an
	// SBOM Job again.
	other := scanner.ImageKey{Digest: "sha256:" + string(bytes.Repeat([]byte("ab"), 32)), Platform: linuxAMD64}
	notAnSBOM := filepath.Join(t.TempDir(), "sbom.json")
	g.Expect(os.WriteFile(notAnSBOM, []byte(`{"packages": []}`), 0o600)).To(Succeed())
	g.Expect(s.upload(t, other, notAnSBOM)).To(Succeed())
	g.Expect(s.server.Wait(ctx)).To(Succeed())
	_, err = s.api.Findings(ctx, other)
	g.Expect(client.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))

	// A newer build without the advisories of Java is published. The
	// scanner downloads it, checks it, switches to it, and scans the
	// stored SBOM again, while the old build is still on the volume.
	dir := t.TempDir()
	writeDatabase(t, dir, s.now)
	clearBucket(t, dir, mavenBucket)
	newer := s.registry.pushArtifact(t, "trivy-db:2", databaseMediaType, archiveOf(t, dir))
	g.Expect(newer).ToNot(Equal(s.database))
	g.Expect(s.server.UpdateDatabases(ctx)).To(Succeed())
	g.Expect(s.server.Wait(ctx)).To(Succeed())
	status, err = s.api.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(newer))
	g.Expect(status.Database.Error).To(BeEmpty())
	result, err = s.api.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal(newer))
	g.Expect(result.Findings).To(BeEmpty())
	g.Expect(result.UnsupportedOS).To(BeEmpty())

	// The image of a distribution that Trivy has no advisories for: the
	// scanner serves the name of the distribution with the findings.
	fedora := s.registry.push(t, "fedora", fedoraImage(t))
	req = newRequest(t, fedora, linuxAMD64)
	g.Expect(s.engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(s.upload(t, keyOf(fedora), req.Output)).To(Succeed())
	g.Expect(s.server.Wait(ctx)).To(Succeed())
	result, err = s.api.Findings(ctx, keyOf(fedora))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.UnsupportedOS).To(Equal("fedora 40"))
	g.Expect(result.Findings).To(BeEmpty())

	// An image of a release that is past its end of life at the time of
	// the clock of the scanner.
	alpine := s.registry.push(t, "alpine", alpineImage(t, "v3.20"))
	req = newRequest(t, alpine, linuxAMD64)
	g.Expect(s.engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(s.upload(t, keyOf(alpine), req.Output)).To(Succeed())
	g.Expect(s.server.Wait(ctx)).To(Succeed())
	result, err = s.api.Findings(ctx, keyOf(alpine))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.UnsupportedOS).To(BeEmpty())
	g.Expect(result.Findings).To(HaveLen(2))
	g.Expect(result.Findings[0].ID).To(Equal(scanner.EndOfLifeID))
	g.Expect(result.Findings[1].ID).To(Equal("CVE-2099-0020"))

	// A build that does not pass its check is not switched to.
	damaged := t.TempDir()
	writeDatabase(t, damaged, s.now)
	emptyDatabase(t, damaged)
	s.registry.pushArtifact(t, "trivy-db:2", databaseMediaType, archiveOf(t, damaged))
	g.Expect(s.server.UpdateDatabases(ctx)).ToNot(Succeed())
	status, err = s.api.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.Build).To(Equal(newer))
	g.Expect(status.Database.Error).To(ContainSubstring("the vulnerability database cannot be scanned with: it has no vulnerabilities"))
}

// The sbom command of the program, run as a Job runs it: it pulls the
// image, asks the scanner its Java lookups, and uploads the SBOM. Every
// temp file of the process is in the temp directory of the command.
func TestSBOMCommand(t *testing.T) {
	g := NewWithT(t)
	s := startScanner(t)
	image := s.registry.push(t, "java", javaImage(t))
	var mu sync.Mutex
	var agents []string
	s.registry.watch(func(req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		agents = append(agents, req.UserAgent())
	})
	tempDir, elsewhere := t.TempDir(), t.TempDir()
	messagePath := filepath.Join(t.TempDir(), "termination-log")

	command := exec.Command(testBinary, "sbom",
		"--image", image,
		"--platform", "linux/amd64",
		"--upload-url", s.url,
		"--temp-dir", tempDir,
		"--termination-message-path", messagePath,
	)
	// The temp directory of the system is another one: nothing is
	// written to it.
	command.Env = append(os.Environ(), tempDirEnv+"="+elsewhere)
	output, err := command.CombinedOutput()
	g.Expect(err).ToNot(HaveOccurred(), string(output))

	// The size check and the pull give the registry the version of the
	// program.
	s.registry.watch(nil)
	g.Expect(agents).ToNot(BeEmpty())
	g.Expect(agents).To(HaveEach(HavePrefix("fluxcd-scanner/" + VERSION + " ")))

	var message scanner.TerminationMessage
	data, err := os.ReadFile(messagePath)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(json.Unmarshal(data, &message)).To(Succeed())
	g.Expect(message.Code).To(Equal(scanner.ExitOK))
	g.Expect(elsewhere).To(BeADirectory())
	entries, err := os.ReadDir(elsewhere)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(entries).To(BeEmpty())
	// The temp directory of Trivy is in the one of the command, and the
	// cache of the layers is removed.
	trivyDirs, err := filepath.Glob(filepath.Join(tempDir, "trivy-*"))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(trivyDirs).To(HaveLen(1))
	g.Expect(filepath.Base(trivyDirs[0])).ToNot(HavePrefix(cachePattern))

	g.Expect(s.server.Wait(ctx)).To(Succeed())
	result, err := s.api.Findings(ctx, keyOf(image))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(ConsistOf(javaFindings()))
}

// The serve command with a data directory and a registry: it downloads
// the databases and answers on its address until it is told to end.
func TestServeCommand(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", time.Now().Add(-time.Hour))
	publishJavaIndex(t, registry, time.Now().Add(-time.Hour))
	dataDir := t.TempDir()

	command := exec.Command(testBinary, "serve",
		"--listen-addr", "127.0.0.1:0",
		"--data-dir", dataDir,
		"--database-repository", registry.host+"/trivy-db:2",
		"--java-database-repository", registry.host+"/"+javaIndexRepository,
		"--log-level", "debug",
	)
	logs := &lineWriter{lines: make(chan []byte, 1024)}
	command.Stderr = logs
	g.Expect(command.Start()).To(Succeed())
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	t.Cleanup(func() {
		_ = command.Process.Kill()
	})

	// The address is in the log of the scanner.
	var address string
	g.Eventually(func() string {
		for {
			select {
			case line := <-logs.lines:
				var record struct {
					Msg     string `json:"msg"`
					Address string `json:"address"`
				}
				if json.Unmarshal(line, &record) == nil && record.Msg == "scanner started" {
					address = record.Address
					return address
				}
			default:
				return address
			}
		}
	}).WithTimeout(time.Minute).WithPolling(10 * time.Millisecond).ShouldNot(BeEmpty())
	api, err := client.New("http://"+address, nil)
	g.Expect(err).ToNot(HaveOccurred())
	g.Eventually(func() (bool, error) {
		status, err := api.Status(ctx)
		if err != nil {
			return false, err
		}
		return status.Ready, nil
	}).WithTimeout(time.Minute).WithPolling(10 * time.Millisecond).Should(BeTrue())
	status, err := api.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Engine).To(Equal("trivy"))
	g.Expect(status.Database.Build).To(Equal(build))
	g.Expect(filepath.Join(dataDir, engineName, store.DatabaseDir, build)).To(BeADirectory())
	g.Expect(filepath.Join(dataDir, engineName, store.JavaIndexDir)).To(BeADirectory())

	g.Expect(command.Process.Signal(os.Interrupt)).To(Succeed())
	g.Eventually(exited).WithTimeout(time.Minute).Should(Receive(BeNil()))
}

// lineWriter passes on what is written to it, line by line.
type lineWriter struct {
	lines   chan []byte
	pending []byte
}

// Write splits p into lines and sends each. A line that finds the
// channel full is dropped.
func (w *lineWriter) Write(p []byte) (int, error) {
	w.pending = append(w.pending, p...)
	for {
		line, rest, found := bytes.Cut(w.pending, []byte("\n"))
		if !found {
			return len(p), nil
		}
		select {
		case w.lines <- bytes.Clone(line):
		default:
		}
		w.pending = rest
	}
}
