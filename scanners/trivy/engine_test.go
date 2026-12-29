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

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

func TestEngine_Info(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})

	g.Expect(engine.Info().Version).To(MatchRegexp(`^\d+\.\d+\.\d+$`))
}

func TestNewEngine(t *testing.T) {
	g := NewWithT(t)
	restoreProcess(t)
	engine, err := NewEngine(Options{})
	g.Expect(err).NotTo(HaveOccurred())
	executable, err := os.Executable()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(engine.executable).To(Equal(executable))
	g.Expect(repositoriesOf(engine.database)).To(Equal([]string{
		"mirror.gcr.io/aquasec/trivy-db:2", "ghcr.io/aquasecurity/trivy-db:2"}))
	g.Expect(repositoriesOf(engine.javaIndex)).To(Equal([]string{
		"mirror.gcr.io/aquasec/trivy-java-db:1", "ghcr.io/aquasecurity/trivy-java-db:1"}))

	_, err = NewEngine(Options{MaxScanOutput: -1})
	g.Expect(err).To(MatchError("the limit of the output of a scan is negative"))
}

// repositoriesOf returns the repositories of a database as they are written.
func repositoriesOf(database *Database) []string {
	source := database.currentSource()
	repositories := make([]string, 0, len(source.repositories))
	for _, repository := range source.repositories {
		repositories = append(repositories, repository.String())
	}
	return repositories
}

func TestEngine_Configure(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})
	repos := scanner.TrivyConfig{Repositories: repositoriesOf(engine.database), JavaRepositories: repositoriesOf(engine.javaIndex)}
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeFalse())
	repos.JavaRepositories = []string{}
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeFalse())
	repos.Repositories[0], repos.Repositories[1] = repos.Repositories[1], repos.Repositories[0]
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeTrue())
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeFalse())
	g.Expect(repositoriesOf(engine.database)).To(Equal(repos.Repositories))
	repos.JavaRepositories = repositoriesOf(engine.javaIndex)
	repos.JavaRepositories[0], repos.JavaRepositories[1] = repos.JavaRepositories[1], repos.JavaRepositories[0]
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeTrue())
	g.Expect(repositoriesOf(engine.javaIndex)).To(Equal(repos.JavaRepositories))
	g.Expect(engine.Configure(scanner.EngineConfig{})).To(BeTrue())
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &scanner.TrivyConfig{}})).To(BeFalse())

	repos = scanner.TrivyConfig{Repositories: []string{"trivy-db:2"}}
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeTrue())
	repos.Repositories[0] = "docker.io/library/trivy-db:2"
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeFalse())
	repos.Repositories[0] = "registry-1.docker.io/library/trivy-db:2"
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: &repos})).To(BeTrue())
	g.Expect(repositoriesOf(engine.database)).To(Equal(repos.Repositories))
}

func TestEngine_ConfigureRefused(t *testing.T) {
	engine := newEngine(t, Options{})
	valid := scanner.EngineConfig{
		Trivy: &scanner.TrivyConfig{Repositories: []string{"mirror.internal/db:2"}, JavaRepositories: []string{"mirror.internal/java:1"}},
		Proxy: &scanner.ProxyConfig{Address: "http://proxy.internal", Password: "proxy-secret"},
	}
	NewWithT(t).Expect(engine.Configure(valid)).To(BeTrue())
	transport := engine.database.currentSource().transport
	for name, config := range map[string]scanner.EngineConfig{
		"Grype settings":        {Grype: &scanner.GrypeConfig{}},
		"bad repository":        {Trivy: &scanner.TrivyConfig{Repositories: []string{"mirror.internal/db:2", "https://user:proxy-secret@mirror.internal/db:2"}}},
		"missing tag":           {Trivy: &scanner.TrivyConfig{Repositories: []string{"mirror.internal:5000/db"}}},
		"empty tag":             {Trivy: &scanner.TrivyConfig{Repositories: []string{"db:"}}},
		"digest":                {Trivy: &scanner.TrivyConfig{JavaRepositories: []string{"db@sha256:" + strings.Repeat("a", 64)}}},
		"bad Java repository":   {Trivy: &scanner.TrivyConfig{Repositories: []string{"other:2"}, JavaRepositories: []string{""}}},
		"too many repositories": {Trivy: &scanner.TrivyConfig{Repositories: strings.Fields(strings.Repeat("db:2 ", 9))}},
		"long repository":       {Trivy: &scanner.TrivyConfig{JavaRepositories: []string{strings.Repeat("long.", 102) + "net/db:1"}}},
		"empty TLS":             {TLS: &scanner.TLSConfig{}},
		"invalid CA":            {TLS: &scanner.TLSConfig{CA: "not a certificate"}},
		"missing certificate":   {TLS: &scanner.TLSConfig{Key: "private-key-text"}},
		"invalid pair":          {TLS: &scanner.TLSConfig{Cert: "not a certificate", Key: "private-key-text"}},
		"invalid proxy":         {Proxy: &scanner.ProxyConfig{Address: "ftp://invalid/proxy-secret", Password: "proxy-secret"}},
		"invalid noProxy":       {Proxy: &scanner.ProxyConfig{Address: "http://proxy.internal", NoProxy: ":443"}},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			changed, err := engine.Configure(config)
			g.Expect(err).To(HaveOccurred())
			g.Expect(err.Error()).NotTo(ContainSubstring("private-key-text"))
			g.Expect(err.Error()).NotTo(ContainSubstring("proxy-secret"))
			g.Expect(changed).To(BeFalse())
			g.Expect(engine.Configure(valid)).To(BeFalse())
			g.Expect(engine.database.currentSource().transport == transport).To(BeTrue())
			g.Expect(engine.javaIndex.currentSource().transport == transport).To(BeTrue())
			g.Expect(repositoriesOf(engine.database)).To(Equal(valid.Trivy.Repositories))
			g.Expect(repositoriesOf(engine.javaIndex)).To(Equal(valid.Trivy.JavaRepositories))
		})
	}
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
