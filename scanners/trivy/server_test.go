// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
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
	s.engine = newEngine(t, Options{Now: at(now)})
	srv, st := fake.StartServer(t, t.TempDir(), s.engine, at(now), registryConfig(registry.host))
	s.server = srv
	httpServer := httptest.NewServer(s.server.Handler())
	t.Cleanup(func() {
		httpServer.Close()
		s.server.Close()
		_ = st.Close()
	})
	s.url = httpServer.URL
	var err error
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
	return fake.UploadSBOM(s.api, key, s.engine.Info(), content)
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
	g.Expect(status.SBOMRevision).To(Equal(3))
	g.Expect(status.ScanRevision).To(Equal(7))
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

	// The engine makes the SBOM of the Java image with lookups that go
	// through the API, as the lookups of a Job do.
	req := newRequest(t, javaImage(t), linuxAMD64)
	key := fake.Key(req.Image, req.Platform)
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
	g.Expect(result.SBOMRevision).To(Equal(3))
	g.Expect(result.Database).To(Equal(s.database))
	g.Expect(result.Findings).To(ConsistOf(javaFindings()))
	g.Expect(result.Vulnerabilities).To(ContainElement(And(
		HaveField("ID", "CVE-2099-0010"),
		HaveField("CVSSVector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MA:N"),
		HaveField("CVSS", Equal(new(9.8))),
	)))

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
}

// The sbom command of the program, run as a Job runs it: it reads the
// mounted image, asks the scanner its Java lookups, and uploads the SBOM. Every
// temp file of the process is in the temp directory of the command.
func TestSBOMCommand(t *testing.T) {
	g := NewWithT(t)
	s := startScanner(t)
	root := javaImage(t)
	tempDir, elsewhere := t.TempDir(), t.TempDir()
	messagePath := filepath.Join(t.TempDir(), "termination-log")

	command := exec.Command(testBinary, "sbom",
		"--image", testImage,
		"--image-dir", root,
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
	result, err := s.api.Findings(ctx, fake.Key(testImage, linuxAMD64))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(ConsistOf(javaFindings()))
}

// registryConfig points both databases at a registry of the test.
func registryConfig(host string) scanner.Config {
	config := fake.DefaultConfig()
	config.Digest = "test-registry"
	config.Trivy = testRepositories(host)
	return config
}

// TestServeCommand starts the program and gives it both mirrors over the API.
func TestServeCommand(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", time.Now().Add(-time.Hour))
	publishJavaIndex(t, registry, time.Now().Add(-time.Hour))
	dataDir := t.TempDir()

	command := exec.Command(testBinary, "serve",
		"--listen-addr", "127.0.0.1:0",
		"--data-dir", dataDir,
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
	var starting map[string]any
	g.Eventually(func() string {
		for {
			select {
			case line := <-logs.lines:
				var record struct {
					Msg     string `json:"msg"`
					Address string `json:"address"`
				}
				if json.Unmarshal(line, &record) != nil {
					continue
				}
				switch record.Msg {
				case "starting scanner":
					g.Expect(json.Unmarshal(line, &starting)).To(Succeed())
				case "scanner started":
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
	status, err := api.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(starting).To(HaveKeyWithValue("version", VERSION))
	g.Expect(starting).To(HaveKeyWithValue("engineVersion", status.EngineVersion))
	g.Expect(status.Configured).To(BeFalse())
	g.Expect(status.Ready).To(BeFalse())
	g.Expect(api.PutConfig(ctx, registryConfig(registry.host))).To(Succeed())
	g.Eventually(func() (bool, error) {
		status, err := api.Status(ctx)
		if err != nil {
			return false, err
		}
		return status.Ready, nil
	}).WithTimeout(time.Minute).WithPolling(10 * time.Millisecond).Should(BeTrue())
	status, err = api.Status(ctx)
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
