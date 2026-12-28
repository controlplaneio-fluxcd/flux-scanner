// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	trivydb "github.com/aquasecurity/trivy/pkg/db"
	"github.com/aquasecurity/trivy/pkg/javadb"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

func TestEngine_Info(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})

	info := engine.Info()

	g.Expect(info.Name).To(Equal("trivy"))
	// The version of Trivy in go.mod, read from the build information.
	g.Expect(info.Version).To(MatchRegexp(`^0\.\d+\.\d+$`))
	g.Expect(info.SBOMRevision).To(Equal(2))
	g.Expect(info.ScanRevision).To(Equal(2))
	g.Expect(info.KnownExploited).To(BeFalse())
	g.Expect(engine.Database()).ToNot(BeNil())
	g.Expect(engine.JavaIndex()).ToNot(BeNil())
	var indexer scanner.JavaIndexer = engine
	g.Expect(indexer.JavaIndex()).To(BeIdenticalTo(engine.JavaIndex()))
}

func TestNewEngine(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		options Options
		want    func(g Gomega, engine *Engine)
		wantErr string
		// wantNot is what the error must not hold.
		wantNot string
	}{
		{
			name: "the defaults are the program that runs and the repositories of Trivy",
			want: func(g Gomega, engine *Engine) {
				g.Expect(engine.executable).To(Equal(executable))
				g.Expect(engine.maxOutput).To(Equal(int64(defaultMaxScanOutput)))
				g.Expect(repositoriesOf(engine.database)).To(Equal([]string{
					"mirror.gcr.io/aquasec/trivy-db:2", "ghcr.io/aquasecurity/trivy-db:2"}))
				g.Expect(repositoriesOf(engine.database)).To(Equal([]string{
					trivydb.DefaultGCRRepository, trivydb.DefaultGHCRRepository}))
				g.Expect(repositoriesOf(engine.javaIndex)).To(Equal([]string{
					"mirror.gcr.io/aquasec/trivy-java-db:1", "ghcr.io/aquasecurity/trivy-java-db:1"}))
				g.Expect(repositoriesOf(engine.javaIndex)).To(Equal([]string{
					javadb.DefaultGCRRepository, javadb.DefaultGHCRRepository}))
			},
		},
		{
			name: "the options",
			options: Options{
				Executable:            "/scanner",
				DatabaseRepositories:  []string{"registry.example.com/trivy-db:2"},
				JavaIndexRepositories: []string{"registry.example.com/trivy-java-db:1"},
				MaxScanOutput:         1024,
			},
			want: func(g Gomega, engine *Engine) {
				g.Expect(engine.executable).To(Equal("/scanner"))
				g.Expect(engine.maxOutput).To(Equal(int64(1024)))
				g.Expect(repositoriesOf(engine.database)).To(Equal([]string{"registry.example.com/trivy-db:2"}))
				g.Expect(repositoriesOf(engine.javaIndex)).To(Equal([]string{"registry.example.com/trivy-java-db:1"}))
			},
		},
		{
			name:    "a negative limit of the output",
			options: Options{MaxScanOutput: -1},
			wantErr: "the limit of the output of a scan is negative",
		},
		{
			// The value is not part of the error: it can hold a password.
			name: "a repository of the vulnerability database that is no repository",
			options: Options{DatabaseRepositories: []string{
				"ghcr.io/aquasecurity/trivy-db:2", "https://scanner:s3cr3t@registry.example.com/trivy-db:2"}},
			wantErr: "repository 2 of the vulnerability database is not a repository reference",
			wantNot: "s3cr3t",
		},
		{
			name:    "a repository of the index of Java archives that is no repository",
			options: Options{JavaIndexRepositories: []string{"ghcr.io/aquasecurity/trivy java db"}},
			wantErr: "repository 1 of the index of Java archives is not a repository reference",
			wantNot: "trivy java db",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			restoreProcess(t)

			engine, err := NewEngine(tt.options)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(Equal(tt.wantErr)))
				if tt.wantNot != "" {
					g.Expect(err.Error()).ToNot(ContainSubstring(tt.wantNot))
					var repository *repositoryError
					g.Expect(err).To(BeAssignableToTypeOf(repository))
				}
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			tt.want(g, engine)
		})
	}
}

// repositoriesOf returns the repositories of a database as they are written.
func repositoriesOf(database *Database) []string {
	repositories := make([]string, 0, len(database.repositories))
	for _, repository := range database.repositories {
		repositories = append(repositories, repository.String())
	}
	return repositories
}

func TestEngine_RunChild(t *testing.T) {
	script := func(body string) string {
		path := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tests := []struct {
		name       string
		executable string
		want       string
		wantErr    string
		wantCode   int
		// warnings are the warnings of Trivy that the process wrote, and
		// more the number of them that were not kept.
		warnings []string
		more     int
	}{
		{
			name:       "the output of a process that exits with 0",
			executable: script(`echo "$1 $2"; echo "ignored" >&2`),
			want:       "one two\n",
		},
		{
			name:       "the standard error of a process that fails",
			executable: script(`echo "partial"; echo "it broke" >&2; exit 7`),
			wantErr:    "it broke",
			wantCode:   7,
		},
		{
			// A warning is no part of the text of the error.
			name: "the warnings of a process that fails",
			executable: script(`echo "trivy-warning: Unsupported os family=\"fedora\"" >&2; echo "it broke" >&2; ` +
				`echo "trivy-warning: another" >&2; exit 7`),
			wantErr:  "it broke",
			wantCode: 7,
			warnings: []string{`Unsupported os family="fedora"`, "another"},
		},
		{
			name: "the warnings of a process that exits with 0",
			executable: script(`echo "trivy-warning: one" >&2; echo "trivy-warning: one" >&2; echo "found"; ` +
				`printf "trivy-warning: the last line has no end" >&2`),
			want:     "found\n",
			warnings: []string{"one", "the last line has no end"},
		},
		{
			name: "more warnings than are kept, and a long one",
			executable: script(`printf "trivy-warning: " >&2; i=0; while [ $i -lt 100 ]; do printf "0123456789" >&2; i=$((i+1)); done; echo >&2; ` +
				`i=0; while [ $i -lt 9 ]; do echo "trivy-warning: warning $i" >&2; i=$((i+1)); done`),
			warnings: []string{strings.Repeat("0123456789", 100)[:maxWarningLength], "warning 0", "warning 1", "warning 2", "warning 3"},
			more:     5,
		},
		{
			name:       "a process that fails and says nothing",
			executable: script(`exit 4`),
			wantErr:    "exit status 4",
			wantCode:   4,
		},
		{
			name:       "the end of a long standard error",
			executable: script(`i=0; while [ $i -lt 2000 ]; do echo "line $i of the standard error" >&2; i=$((i+1)); done; echo "the last line" >&2; exit 1`),
			wantErr:    "the last line",
			wantCode:   1,
		},
		{
			name:       "a process that a signal ends",
			executable: script(`echo "fault" >&2; kill -KILL $$`),
			wantErr:    "the process was ended by a signal (signal: killed): fault",
			wantCode:   -1,
		},
		{
			name:       "a process that writes more than the limit",
			executable: script(`while true; do echo "0123456789abcdef0123456789abcdef"; done`),
			wantErr:    "the output of the process is over the limit of 4096 bytes",
		},
		{
			name:       "a program that is missing",
			executable: filepath.Join(t.TempDir(), "none"),
			wantErr:    "failed to start",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{MaxScanOutput: 4096})
			engine.executable = tt.executable

			output, warnings, err := engine.runChild(ctx, "one", "two")

			if warnings != nil {
				g.Expect(warnings.kept).To(Equal(tt.warnings))
				g.Expect(warnings.more).To(Equal(tt.more))
			} else {
				g.Expect(tt.warnings).To(BeNil())
			}
			if tt.wantErr == "" {
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(string(output)).To(Equal(tt.want))
				return
			}
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(output).To(BeNil())
			var child *childError
			if tt.wantCode != 0 {
				g.Expect(err).To(BeAssignableToTypeOf(child))
				child, _ = err.(*childError)
				g.Expect(child.exitCode).To(Equal(tt.wantCode))
				g.Expect(len(child.text)).To(BeNumerically("<=", maxChildStderr+128))
				g.Expect(strings.Contains(child.text, "line 0 of")).To(BeFalse())
				g.Expect(child.text).ToNot(ContainSubstring(warningPrefix))
				for _, warning := range tt.warnings {
					g.Expect(child.text).ToNot(ContainSubstring(warning))
				}
			}
		})
	}
}

func TestTailBuffer(t *testing.T) {
	tests := []struct {
		name   string
		writes []string
		want   string
	}{
		{name: "nothing", want: ""},
		{name: "under the limit", writes: []string{"ab", "cd"}, want: "abcd"},
		{name: "at the limit", writes: []string{"abcd", "efgh"}, want: "abcdefgh"},
		{name: "over the limit", writes: []string{"abcd", "efgh", "ij"}, want: "cdefghij"},
		{name: "one write over the limit", writes: []string{"abcdefghijkl"}, want: "efghijkl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			buffer := &tailBuffer{limit: 8}

			for _, write := range tt.writes {
				buffer.write([]byte(write))
			}

			g.Expect(buffer.String()).To(Equal(tt.want))
		})
	}
}

func TestChildStderr(t *testing.T) {
	long := strings.Repeat("x", maxChildStderr+10)
	tests := []struct {
		name     string
		writes   []string
		text     string
		warnings []string
	}{
		{name: "nothing"},
		{
			name:   "lines that are no warnings",
			writes: []string{"one\ntwo\n"},
			text:   "one\ntwo\n",
		},
		{
			name:     "a warning between two lines, written in parts",
			writes:   []string{"one\ntrivy-war", "ning: care", "ful\ntw", "o"},
			text:     "one\ntwo\n",
			warnings: []string{"careful"},
		},
		{
			name:   "the prefix of a warning inside a line",
			writes: []string{"failed: trivy-warning: no\n"},
			text:   "failed: trivy-warning: no\n",
		},
		{
			name:   "a line that is longer than what is kept is no warning",
			writes: []string{warningPrefix + long, "\nlast\n"},
			text:   (warningPrefix + long + "\nlast\n")[len(warningPrefix)+10+len("\nlast\n"):],
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			stderr := &childStderr{text: tailBuffer{limit: maxChildStderr}}

			for _, write := range tt.writes {
				n, err := stderr.Write([]byte(write))
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(n).To(Equal(len(write)))
			}
			stderr.endLine()

			g.Expect(stderr.text.String()).To(Equal(tt.text))
			g.Expect(stderr.warnings.kept).To(Equal(tt.warnings))
		})
	}
}

func TestChildWarnings_Log(t *testing.T) {
	tests := []struct {
		name     string
		warnings *childWarnings
		want     []string
		wantNot  string
	}{
		{name: "no warnings of a process that did not start"},
		{name: "no warnings", warnings: &childWarnings{}},
		{
			name:     "warnings",
			warnings: &childWarnings{kept: []string{"one", "two"}},
			want:     []string{"level=WARN", `msg="trivy warned"`, "image=sha256:abc/linux/amd64", `warnings="[one two]"`},
			wantNot:  "more=",
		},
		{
			name:     "warnings that were not kept",
			warnings: &childWarnings{kept: []string{"one"}, more: 3},
			want:     []string{"warnings=[one]", "more=3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var output bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&output, nil))

			tt.warnings.log(ctx, logger, "trivy warned", "image", "sha256:abc/linux/amd64")

			for _, want := range tt.want {
				g.Expect(output.String()).To(ContainSubstring(want))
			}
			if len(tt.want) == 0 {
				g.Expect(output.String()).To(BeEmpty())
			}
			if tt.wantNot != "" {
				g.Expect(output.String()).ToNot(ContainSubstring(tt.wantNot))
			}
			g.Expect(strings.Count(output.String(), "\n")).To(BeNumerically("<=", 1), fmt.Sprint(output.String()))
		})
	}
}
