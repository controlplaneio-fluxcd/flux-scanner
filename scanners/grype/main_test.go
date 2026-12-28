// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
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

// nowhere returns a database URL that no server answers. A test of a
// command that must be refused gives it one, and a context that ends: a
// command that is not refused then finds no database and fails the test,
// where it would download the database of Anchore and run for good.
func nowhere(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	return server.URL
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
		{name: "no command, where to find the flags", want: scanner.ExitUsage, wantStderr: "Run serve --help or health --help to list the flags of the command."},
		{name: "no command, the health command", want: scanner.ExitUsage, wantStderr: "flux-scanner-grype health [flags]"},
		{name: "unknown command", args: []string{"scan"}, want: scanner.ExitUsage, wantStderr: `unknown command "scan"`},
		{name: "help of serve", args: []string{"serve", "--help"}, want: scanner.ExitOK, wantStderr: "--database-check-interval duration"},
		{name: "unknown flag of serve", args: []string{"serve", "--bogus"}, want: scanner.ExitUsage, wantStderr: "unknown flag: --bogus"},
		{
			name:       "log level that is none",
			args:       []string{"serve", "--data-dir", dir, "--database-url", noDatabase, "--log-level", "loud"},
			want:       scanner.ExitUsage,
			wantStderr: `--log-level "loud" is not a log level`,
		},
		{
			name:       "argument of serve that is no flag",
			args:       []string{"serve", "--data-dir", dir, "--database-url", noDatabase, "--listen-addr", "127.0.0.1:0", "now"},
			want:       scanner.ExitUsage,
			wantStderr: `serve takes flags only, and got ["now"]`,
		},
		{
			name:       "database URL that is none",
			args:       []string{"serve", "--data-dir", dir, "--database-url", "ftp://flux:hunter2@mirror.example.com/grype"},
			want:       scanner.ExitUsage,
			wantStderr: "--database-url: the database URL is not valid: it has to be an http or https URL",
		},
		{
			// The sbom command has no list of its flags: the usage
			// text does not promise one.
			name:       "help of sbom",
			args:       []string{"sbom", "--help", "--termination-message-path", filepath.Join(dir, "termination-log")},
			want:       scanner.ExitUsage,
			wantStderr: "",
		},
		{
			name: "sbom without an image",
			args: []string{"sbom", "--temp-dir", dir, "--termination-message-path", filepath.Join(dir, "termination-log")},
			want: scanner.ExitUsage,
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
			g.Expect(stderr.String()).NotTo(ContainSubstring("Run a command with --help"))
			// A command that is refused has not made the volume its
			// temp directory.
			g.Expect(entries(t, dir)).NotTo(ContainElement("grype"))
		})
	}
}

// The health command of the program: it exits with 0 when a scanner
// answers at the address, and with 1 when none does. It is the shared
// command of the client package, which has the tests of what it does.
func TestRun_Health(t *testing.T) {
	answering := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/status" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(answering.Close)
	stopped := httptest.NewServer(http.NotFoundHandler())
	stopped.Close()
	tests := []struct {
		name   string
		server *httptest.Server
		code   int
		stderr string
	}{
		{name: "a scanner that answers", server: answering},
		{name: "a scanner that is stopped", server: stopped, code: 1, stderr: "health: the scanner at "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var stderr bytes.Buffer

			code := run(ctx, []string{"health", "--addr", strings.TrimPrefix(tt.server.URL, "http://")}, &stderr)

			g.Expect(code).To(Equal(tt.code), stderr.String())
			g.Expect(stderr.String()).To(ContainSubstring(tt.stderr))
			if tt.code == 0 {
				g.Expect(stderr.String()).To(BeEmpty())
			}
		})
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
			"--database-url", p.url(),
			"--database-check-interval", "1h",
			"--database-max-age", "48h",
			"--scan-concurrency", "2",
			"--log-level", "debug",
		}, logs)
	}()

	// The program serves the API of the scanner on the loopback
	// address and downloads the database at once.
	starting := logs.waitFor(t, "starting scanner")
	g.Expect(starting["version"]).To(Equal(VERSION))
	started := logs.waitFor(t, "scanner started")
	g.Expect(started["engine"]).To(Equal("grype"))
	g.Expect(started["address"]).To(HavePrefix("127.0.0.1:"))
	switched := logs.waitFor(t, "database switched")
	g.Expect(switched["build"]).To(Equal(build))

	// What Grype warns of is in the log of the program.
	t.Cleanup(func() { libraryLog.use(nil) })
	libraryLogger{state: libraryLog, library: "grype"}.Warn("a warning of the library")
	g.Expect(logs.waitFor(t, "a warning of the library")).To(HaveKeyWithValue("library", "grype"))

	api, err := client.New("http://"+started["address"].(string), nil)
	g.Expect(err).NotTo(HaveOccurred())
	status, err := api.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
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
	noDatabase := nowhere(t)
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
		{
			name:       "a negative database check interval",
			args:       []string{"--data-dir", t.TempDir(), "--database-check-interval", "-1h"},
			wantStderr: "is negative",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			t.Setenv(tempDirEnv, os.Getenv(tempDirEnv))
			logs := newLogWriter()
			runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			g.Expect(run(runCtx, append([]string{"serve", "--database-url", noDatabase}, tt.args...), logs)).To(Equal(1))
			g.Expect(logs.String()).To(ContainSubstring(tt.wantStderr))
		})
	}
}
