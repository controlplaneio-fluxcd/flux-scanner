// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

// logWriter is where the program writes its log in a test. A test waits
// on it for a line, which is how it knows what the program has done.
type logWriter struct {
	// mu guards the fields below.
	mu sync.Mutex

	// lines holds the lines that were written.
	lines []string

	// written is closed and replaced at every write.
	written chan struct{}
}

// newLogWriter returns a log writer without lines.
func newLogWriter() *logWriter {
	return &logWriter{written: make(chan struct{})}
}

// Write takes one line of the log.
func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = append(w.lines, string(p))
	close(w.written)
	w.written = make(chan struct{})
	return len(p), nil
}

// String returns the log so far.
func (w *logWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.lines, "")
}

// waitFor returns the fields of the first line with the given message,
// once it is written.
func (w *logWriter) waitFor(t *testing.T, message string) map[string]any {
	t.Helper()
	timeout := time.After(time.Minute)
	for {
		w.mu.Lock()
		lines, written := w.lines, w.written
		w.mu.Unlock()
		for _, line := range lines {
			var fields map[string]any
			if err := json.Unmarshal([]byte(line), &fields); err == nil && fields["msg"] == message {
				return fields
			}
		}
		select {
		case <-written:
		case <-timeout:
			t.Fatalf("the log has no line %q:\n%s", message, strings.Join(lines, ""))
		}
	}
}

// nowhere returns a URL that no server answers.
func nowhere(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	return server.URL
}

func TestServe_EngineError(t *testing.T) {
	g := NewWithT(t)
	var stderr bytes.Buffer
	exit := serve(ctx, nil, &stderr, func(Options) (*Engine, error) {
		return nil, errors.New("engine initialization failed")
	})
	g.Expect(exit).To(Equal(1))
	var entry map[string]any
	g.Expect(json.Unmarshal(stderr.Bytes(), &entry)).To(Succeed())
	g.Expect(entry).To(HaveKeyWithValue("level", "ERROR"))
	g.Expect(entry).To(HaveKeyWithValue("error", "engine initialization failed"))
}

func TestRun_Usage(t *testing.T) {
	dir := t.TempDir()
	noDatabase := nowhere(t)
	tests := []struct {
		name       string
		args       []string
		want       scanner.ExitCode
		wantStderr string
	}{
		{name: "no command", want: scanner.ExitUsage, wantStderr: "flux-scanner-grype serve [flags]"},
		{name: "unknown command", args: []string{"scan"}, want: scanner.ExitUsage, wantStderr: `unknown command "scan"`},
		{name: "health of a stopped scanner", args: []string{"health", "--addr", strings.TrimPrefix(noDatabase, "http://")}, want: 1, wantStderr: "health: the scanner at "},
		{name: "unknown flag of serve", args: []string{"serve", "--bogus"}, want: scanner.ExitUsage, wantStderr: "unknown flag: --bogus"},
		{
			name:       "log level that is none",
			args:       []string{"serve", "--data-dir", dir, "--log-level", "loud"},
			want:       scanner.ExitUsage,
			wantStderr: `--log-level "loud" is not a log level`,
		},
		{
			name:       "argument of serve that is no flag",
			args:       []string{"serve", "--data-dir", dir, "--listen-addr", "127.0.0.1:0", "now"},
			want:       scanner.ExitUsage,
			wantStderr: `serve takes flags only, and got ["now"]`,
		},
		{
			name:       "removed database URL flag",
			args:       []string{"serve", "--data-dir", dir, "--database-url", "ftp://flux:hunter2@mirror.example.com/grype"},
			want:       scanner.ExitUsage,
			wantStderr: "unknown flag: --database-url",
		},
		{
			// The sbom command has no list of its flags: the usage
			// text does not promise one.
			name:       "help of sbom",
			args:       []string{"sbom", "--help", "--termination-message-path", filepath.Join(dir, "termination-log")},
			want:       scanner.ExitUsage,
			wantStderr: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var stderr bytes.Buffer
			t.Cleanup(func() { libraryLog.use(nil) })
			t.Setenv(tempDirEnv, os.Getenv(tempDirEnv))
			runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			g.Expect(run(runCtx, tt.args, &stderr)).To(Equal(int(tt.want)))
			g.Expect(stderr.String()).To(ContainSubstring(tt.wantStderr))
			g.Expect(stderr.String()).NotTo(ContainSubstring("hunter2"))
			// A command that is refused has not made the volume its
			// temp directory.
			g.Expect(entries(t, dir)).NotTo(ContainElement("grype"))
		})
	}
}

func TestRun_ServeFlags(t *testing.T) {
	g := NewWithT(t)
	var stderr bytes.Buffer
	g.Expect(run(ctx, []string{"serve", "--help"}, &stderr)).To(Equal(int(scanner.ExitOK)))
	for _, name := range []string{"listen-addr", "data-dir", "log-level"} {
		g.Expect(stderr.String()).To(ContainSubstring("--" + name))
	}
	g.Expect(strings.Count(stderr.String(), "--")).To(Equal(3))
	for _, name := range []string{"database-ca-file", "database-check-interval", "database-max-age", "scan-concurrency"} {
		stderr.Reset()
		g.Expect(run(ctx, []string{"serve", "--" + name}, &stderr)).To(Equal(int(scanner.ExitUsage)))
		g.Expect(stderr.String()).To(ContainSubstring("unknown flag: --" + name))
	}
}

func TestRun_SBOMLog(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	t.Cleanup(func() { libraryLog.use(nil) })
	var stderr bytes.Buffer
	g.Expect(run(ctx, []string{
		"sbom", "--temp-dir", dir, "--termination-message-path", filepath.Join(dir, "termination-log"),
	}, &stderr)).To(Equal(int(scanner.ExitUsage)))

	// What Syft and stereoscope warn of while the command runs is
	// written as a line of JSON, where the command writes its result.
	libraryLogger{state: libraryLog, library: "syft"}.Warn("a warning of the library")
	libraryLogger{state: libraryLog, library: "syft"}.Info("not a warning")
	var line map[string]any
	g.Expect(json.Unmarshal(stderr.Bytes(), &line)).To(Succeed())
	g.Expect(line).To(HaveKeyWithValue("level", "WARN"))
	g.Expect(line).To(HaveKeyWithValue("msg", "a warning of the library"))
	g.Expect(line).To(HaveKeyWithValue("library", "syft"))
}

func TestRun_Serve(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(time.Now().Add(-time.Hour))
	dataDir := t.TempDir()
	// The command points the temp directory of the process at the
	// volume. The test puts it back when it ends.
	t.Setenv(tempDirEnv, os.Getenv(tempDirEnv))

	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	logs := newLogWriter()
	exited := make(chan int, 1)
	go func() {
		exited <- run(serveCtx, []string{
			"serve",
			"--listen-addr", "127.0.0.1:0",
			"--data-dir", dataDir,
			"--log-level", "debug",
		}, logs)
	}()

	starting := logs.waitFor(t, "starting scanner")
	g.Expect(starting["version"]).To(Equal(VERSION))
	started := logs.waitFor(t, "scanner started")
	g.Expect(started["engine"]).To(Equal("grype"))
	g.Expect(started["address"]).To(HavePrefix("127.0.0.1:"))
	api, err := client.New("http://"+started["address"].(string), nil)
	g.Expect(err).NotTo(HaveOccurred())
	status, err := api.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Configured).To(BeFalse())
	g.Expect(started).To(HaveKeyWithValue("engineVersion", status.EngineVersion))
	g.Expect(started).NotTo(HaveKey("version"))
	g.Expect(status.Ready).To(BeFalse())
	config := fake.DefaultConfig()
	config.Grype = &scanner.GrypeConfig{URL: p.url()}
	g.Expect(api.PutConfig(ctx, config)).To(Succeed())
	switched := logs.waitFor(t, "database switched")
	g.Expect(switched["build"]).To(Equal(build))

	// What Grype warns of is in the log of the program.
	t.Cleanup(func() { libraryLog.use(nil) })
	libraryLogger{state: libraryLog, library: "grype"}.Warn("a warning of the library")
	g.Expect(logs.waitFor(t, "a warning of the library")).To(HaveKeyWithValue("library", "grype"))

	status, err = api.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Configured).To(BeTrue())
	g.Expect(status.Engine).To(Equal("grype"))
	g.Expect(status.EngineVersion).To(Equal(grypeVersion()))
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(build))

	// The files of the engine are in its directory of the volume, and
	// so are the temp files of the process.
	g.Expect(filepath.Join(dataDir, "grype", "db", build, "6", "vulnerability.db")).To(BeAnExistingFile())
	tempDir, err := filepath.EvalSymlinks(os.Getenv(tempDirEnv))
	g.Expect(err).NotTo(HaveOccurred())
	volume, err := filepath.EvalSymlinks(dataDir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(tempDir).To(Equal(filepath.Join(volume, "grype", "tmp")))
	g.Expect(p.agents()).To(HaveEach("fluxcd-scanner/" + VERSION))

	// The program ends without an error when it is told to.
	stop()
	g.Eventually(exited, time.Minute).Should(Receive(Equal(int(scanner.ExitOK))))
}

func TestRun_ServeFails(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{
			name:       "address that is not a loopback address",
			args:       []string{"--listen-addr", "0.0.0.0:9090", "--data-dir", t.TempDir()},
			wantStderr: "is not a loopback address",
		},
		{
			name:       "data directory that is a file",
			args:       []string{"--data-dir", file},
			wantStderr: "scanner failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			t.Setenv(tempDirEnv, os.Getenv(tempDirEnv))
			logs := newLogWriter()
			runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			g.Expect(run(runCtx, append([]string{"serve"}, tt.args...), logs)).To(Equal(1))
			g.Expect(logs.String()).To(ContainSubstring(tt.wantStderr))
		})
	}
}
