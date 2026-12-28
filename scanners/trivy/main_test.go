// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// testBinary is the path of the program, built once for the test run.
// The engine starts it for every scan and for every check of a build of
// the vulnerability database, as it does in the scanner. The test process
// itself never opens a vulnerability database: trivy-db has one handle
// for a process, so the tests can use as many databases as they like,
// each read by processes of their own.
var testBinary string

// ctx is the context of the tests that have no reason for another.
var ctx = context.Background()

// sbomTempDir is the temp directory of every SBOM request of the test
// run but the ones that test another. Trivy keeps a directory of its own
// in the temp directory of the first SBOM that a process makes, so a
// process makes its SBOMs with one temp directory, as a Job does. Nothing
// tells Trivy about the directory before a test makes an SBOM.
var sbomTempDir string

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

// runTests builds the program, creates the temp directory of the SBOM
// requests, and runs the tests.
func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "flux-scanner-trivy-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)

	testBinary = filepath.Join(dir, "flux-scanner-trivy")
	args := []string{"build", "-o", testBinary}
	if mode := testing.CoverMode(); mode != "" {
		// The processes that the tests start count their coverage too:
		// the go command gives the tests a directory for it, in
		// GOCOVERDIR, and adds what it finds there to the profile.
		args = append(args, "-cover", "-covermode="+mode)
	}
	build := exec.Command("go", append(args, ".")...)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build the program: %v\n%s", err, output)
		return 1
	}

	sbomTempDir = filepath.Join(dir, "tmp")
	if err := os.Mkdir(sbomTempDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	return m.Run()
}

func TestRun(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		code   int
		stderr string
		// stderrNot is what the standard error must not hold.
		stderrNot string
	}{
		{
			name:   "no command",
			code:   int(scanner.ExitUsage),
			stderr: "Usage:",
		},
		{
			name:   "no command, the health command",
			code:   int(scanner.ExitUsage),
			stderr: "flux-scanner-trivy health [flags]",
		},
		{
			name:   "unknown command",
			args:   []string{"version"},
			code:   int(scanner.ExitUsage),
			stderr: `unknown command "version"`,
		},
		{
			name:   "serve with an unknown flag",
			args:   []string{"serve", "--no-such-flag"},
			code:   int(scanner.ExitUsage),
			stderr: "unknown flag: --no-such-flag",
		},
		{
			name:   "serve with a log level that is none",
			args:   []string{"serve", "--log-level", "loud"},
			code:   int(scanner.ExitUsage),
			stderr: `--log-level "loud" is not a log level`,
		},
		{
			name:   "serve with an argument that is no flag",
			args:   []string{"serve", "now"},
			code:   int(scanner.ExitUsage),
			stderr: `serve takes flags only, and got ["now"]`,
		},
		{
			// A URL is no repository, and it can hold a password.
			name: "serve with a repository that is none",
			args: []string{"serve", "--database-repository", "registry.example.com/trivy-db:2",
				"--database-repository", "https://scanner:s3cr3t-token@registry.example.com/trivy-db:2"},
			code:      int(scanner.ExitUsage),
			stderr:    "--database-repository: value 2 is not a repository reference, such as registry.example.com/trivy-db:2\n",
			stderrNot: "s3cr3t-token",
		},
		{
			name: "serve with a repository of the Java index that is none",
			args: []string{"serve", "--java-database-repository",
				"registry.example.com/trivy-java-db:1,https://registry.example.com/trivy-java-db?token=s3cr3t-token"},
			code:      int(scanner.ExitUsage),
			stderr:    "--java-database-repository: value 2 is not a repository reference",
			stderrNot: "s3cr3t-token",
		},
		{
			name: "serve with several repositories",
			args: []string{"serve", "--data-dir", testBinary,
				"--database-repository", "registry.example.com/a/trivy-db:2,registry.example.com/b/trivy-db:2",
				"--database-repository", "registry.example.com/c/trivy-db:2",
				"--java-database-repository", "registry.example.com/trivy-java-db:1"},
			code:   exitFailure,
			stderr: "scanner failed",
		},
		{
			name:   "serve help",
			args:   []string{"serve", "--help"},
			code:   int(scanner.ExitOK),
			stderr: "--database-repository",
		},
		{
			name:   "serve on an address that is not loopback",
			args:   []string{"serve", "--data-dir", t.TempDir(), "--listen-addr", "0.0.0.0:0"},
			code:   exitFailure,
			stderr: "scanner failed",
		},
		{
			name:   "serve with a data directory that is a file",
			args:   []string{"serve", "--data-dir", testBinary},
			code:   exitFailure,
			stderr: "scanner failed",
		},
		{
			name:   "scan without an SBOM",
			args:   []string{"scan", "--database-dir", t.TempDir()},
			code:   int(scanner.ExitUsage),
			stderr: "usage: scan --database-dir DIR --sbom FILE [--now TIME]",
		},
		{
			name: "scan with a time that is none",
			args: []string{"scan", "--database-dir", t.TempDir(), "--sbom", filepath.Join(t.TempDir(), "none.json"),
				"--now", "yesterday"},
			code:   int(scanner.ExitUsage),
			stderr: "usage: scan",
		},
		{
			name:   "scan with a flag it does not have",
			args:   []string{"scan", "--cache-dir", t.TempDir()},
			code:   int(scanner.ExitUsage),
			stderr: "usage: scan",
		},
		{
			name:   "scan of an SBOM that is missing",
			args:   []string{"scan", "--database-dir", t.TempDir(), "--sbom", filepath.Join(t.TempDir(), "none.json")},
			code:   exitFailure,
			stderr: "failed to open the SBOM",
		},
		{
			name:   "check-database without a directory",
			args:   []string{"check-database"},
			code:   int(scanner.ExitUsage),
			stderr: "usage: check-database --database-dir DIR",
		},
		{
			name:   "check-database of an empty directory",
			args:   []string{"check-database", "--database-dir", t.TempDir()},
			code:   exitFailure,
			stderr: "has no metadata",
		},
		{
			name:   "sbom without an image",
			args:   []string{"sbom", "--termination-message-path", filepath.Join(t.TempDir(), "message")},
			code:   int(scanner.ExitUsage),
			stderr: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			restoreProcess(t)
			var stdout, stderr bytes.Buffer

			code := run(ctx, tt.args, &stdout, &stderr)

			g.Expect(code).To(Equal(tt.code), stderr.String())
			g.Expect(stderr.String()).To(ContainSubstring(tt.stderr))
			if tt.stderrNot != "" {
				g.Expect(stderr.String()).ToNot(ContainSubstring(tt.stderrNot))
			}
			g.Expect(stdout.String()).To(BeEmpty())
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
			var stdout, stderr bytes.Buffer

			code := run(ctx, []string{commandHealth, "--addr", strings.TrimPrefix(tt.server.URL, "http://")}, &stdout, &stderr)

			g.Expect(code).To(Equal(tt.code), stderr.String())
			g.Expect(stderr.String()).To(ContainSubstring(tt.stderr))
			if tt.code == 0 {
				g.Expect(stderr.String()).To(BeEmpty())
			}
			g.Expect(stdout.String()).To(BeEmpty())
		})
	}
}
