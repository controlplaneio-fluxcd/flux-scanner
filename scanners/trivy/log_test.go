// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer/language"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	trivylog "github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/version/doc"
	xio "github.com/aquasecurity/trivy/pkg/x/io"
	. "github.com/onsi/gomega"
	"golang.org/x/xerrors"
)

// failingParser is a parser of a language file that fails.
type failingParser struct{}

// Parse fails.
func (failingParser) Parse(context.Context, xio.ReadSeekerAt) ([]ftypes.Package, []ftypes.Dependency, error) {
	return nil, nil, errors.New("zip: not a valid zip file")
}

// languageError returns the error that Trivy gives for a language file
// that its parser cannot read, wrapped by the function of Trivy that
// every analyzer of language files parses with.
func languageError(path string) error {
	_, err := language.ParsePackage(ctx, ftypes.Jar, path, bytes.NewReader(nil), failingParser{}, false)
	return err
}

func TestLogHandler(t *testing.T) {
	// An error that no function of Trivy wrapped: nothing says that it is
	// not the error of a package database.
	unknown := errors.New("unable to open the database")
	tests := []struct {
		name string
		// log writes records as Trivy does, through its log package.
		log func()
		// wantErr is the error of the SBOM, empty when it has none.
		wantErr string
		// wantSkipped are the files that the SBOM goes on without, and
		// wantMore the number of them that were not kept.
		wantSkipped []skippedFile
		wantMore    int
		// wantLog is what the logger of the engine gets, at warn level.
		wantLog []string
	}{
		{
			name: "nothing logged",
			log:  func() {},
		},
		{
			name: "records that are no dropped errors",
			log: func() {
				trivylog.Debug("Parsing Java artifacts...", trivylog.FilePath("app/a.jar"))
				trivylog.Info("Number of language-specific files", trivylog.Int("num", 2))
				trivylog.Warn("This OS version is not on the EOL list")
				// The messages of dropped errors, from other loggers.
				trivylog.Debug("Analysis error", trivylog.Err(unknown))
				trivylog.WithPrefix("dpkg").Debug("Failed to parse", trivylog.String("file", "a"), trivylog.Err(unknown))
				trivylog.WithPrefix("jar").Debug("Walk error", trivylog.FilePath("a"), trivylog.Err(unknown))
			},
			wantLog: []string{"This OS version is not on the EOL list"},
		},
		{
			name: "an analysis error that no function of Trivy wrapped",
			log: func() {
				trivylog.WithPrefix("analyzer").Debug("Analysis error", trivylog.Err(unknown))
			},
			wantErr: `trivy could not read 1 package databases, so the SBOM would lack packages: ` +
				`Analysis error err="unable to open the database"`,
		},
		{
			name: "an analysis error with no error",
			log: func() {
				trivylog.WithPrefix("analyzer").Debug("Analysis error")
			},
			wantErr: `trivy could not read 1 package databases, so the SBOM would lack packages: Analysis error`,
		},
		{
			name: "an analysis error that a function of this program wrapped",
			log: func() {
				trivylog.WithPrefix("analyzer").Debug("Analysis error", trivylog.Err(xerrors.Errorf("wrapped: %w", unknown)))
			},
			wantErr: `Analysis error err="wrapped: unable to open the database"`,
		},
		{
			name: "an analysis error of a language file",
			log: func() {
				trivylog.WithPrefix("analyzer").Debug("Analysis error", trivylog.Err(languageError("app/package.json")))
			},
			wantSkipped: []skippedFile{{reason: "failed to parse app/package.json: zip: not a valid zip file"}},
		},
		{
			name: "a walk error of a language file, logged twice",
			log: func() {
				for range 2 {
					trivylog.Debug("Walk error", trivylog.FilePath("app/a.jar"), trivylog.Err(languageError("app/a.jar")))
				}
			},
			wantSkipped: []skippedFile{{path: "app/a.jar", reason: "failed to parse app/a.jar: zip: not a valid zip file"}},
		},
		{
			name: "a walk error that no function of Trivy wrapped",
			log: func() {
				trivylog.Debug("Walk error", trivylog.FilePath("var/lib/dpkg/status"), trivylog.Err(unknown))
			},
			wantErr: `Walk error file_path="var/lib/dpkg/status" err="unable to open the database"`,
		},
		{
			name: "a Java archive in another, at another level and in a group",
			log: func() {
				trivylog.WithPrefix("jar").WithGroup("archive").Warn("Failed to parse",
					trivylog.String("file", "lib/inner.jar"), trivylog.Err(unknown))
			},
			wantSkipped: []skippedFile{{path: "lib/inner.jar", reason: "unable to open the database"}},
			wantLog:     []string{"Failed to parse"},
		},
		{
			// A path and an error are what the image says.
			name: "a path and an error that are longer than what is kept",
			log: func() {
				long := strings.Repeat("a", 2*maxCapturedLength)
				trivylog.Debug("Walk error", trivylog.FilePath(long), trivylog.Err(languageError(long)))
				trivylog.WithPrefix("analyzer").Debug("Analysis error", trivylog.Err(errors.New(long)))
			},
			wantErr: "trivy could not read 1 package databases, so the SBOM would lack packages: " +
				(`Analysis error err="` + strings.Repeat("a", maxCapturedLength))[:maxCapturedLength],
			wantSkipped: []skippedFile{{
				path:   strings.Repeat("a", maxCapturedLength),
				reason: ("failed to parse " + strings.Repeat("a", maxCapturedLength))[:maxCapturedLength],
			}},
		},
		{
			name: "more errors of package databases than are kept",
			log: func() {
				for i := range maxCapturedErrors + 3 {
					trivylog.Debug("Walk error", trivylog.FilePath(fmt.Sprintf("status.d/%d", i)))
				}
			},
			wantErr: `trivy could not read 8 package databases, so the SBOM would lack packages: Walk error file_path="status.d/0"; ` +
				`Walk error file_path="status.d/1"; Walk error file_path="status.d/2"; Walk error file_path="status.d/3"; ` +
				`Walk error file_path="status.d/4"; and 3 more`,
		},
		{
			name: "more skipped files than are kept",
			log: func() {
				for i := range maxSkippedFiles + 7 {
					path := fmt.Sprintf("app/%02d.jar", i)
					trivylog.Debug("Walk error", trivylog.FilePath(path), trivylog.Err(languageError(path)))
				}
			},
			wantSkipped: func() []skippedFile {
				files := make([]skippedFile, 0, maxSkippedFiles)
				for i := range maxSkippedFiles {
					path := fmt.Sprintf("app/%02d.jar", i)
					files = append(files, skippedFile{path: path, reason: "failed to parse " + path + ": zip: not a valid zip file"})
				}
				return files
			}(),
			wantMore: 7,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			restoreProcess(t)
			var output bytes.Buffer
			installLogHandler(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelWarn})))

			// What is logged while no SBOM is made is not kept.
			trivylog.Debug("Walk error", trivylog.FilePath("before.jar"))
			analyzerErrors.start()
			tt.log()
			skipped, more, err := analyzerErrors.stop()
			trivylog.Debug("Walk error", trivylog.FilePath("after.jar"))

			if tt.wantErr == "" {
				g.Expect(err).ToNot(HaveOccurred())
			} else {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(len(err.Error())).To(BeNumerically("<=", (maxCapturedErrors+1)*(maxCapturedLength+16)))
			}
			g.Expect(skipped).To(Equal(tt.wantSkipped))
			g.Expect(more).To(Equal(tt.wantMore))
			for _, want := range tt.wantLog {
				g.Expect(output.String()).To(ContainSubstring(want))
			}
			if len(tt.wantLog) == 0 {
				g.Expect(output.String()).To(BeEmpty())
			}
			// What the capture holds does not grow with what is logged.
			g.Expect(len(analyzerErrors.failures)).To(BeNumerically("<=", maxCapturedErrors))
			g.Expect(len(analyzerErrors.skipped)).To(BeNumerically("<=", maxSkippedFiles))
			// A second SBOM starts with nothing.
			analyzerErrors.start()
			skipped, more, err = analyzerErrors.stop()
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(skipped).To(BeEmpty())
			g.Expect(more).To(BeZero())
		})
	}
}

// Without a logger the records of Trivy are dropped, and the dropped
// errors are still caught.
func TestLogHandler_NoLogger(t *testing.T) {
	g := NewWithT(t)
	restoreProcess(t)
	installLogHandler(nil)

	analyzerErrors.start()
	trivylog.WithPrefix("analyzer").Error("Analysis error")
	_, _, err := analyzerErrors.stop()

	g.Expect(err).To(MatchError(ContainSubstring("Analysis error")))
}

// xerrors gives the function of a wrap to a printer in a format of its
// own, which is not part of what it promises.
func TestWrappedBy(t *testing.T) {
	const here = "github.com/controlplaneio-fluxcd/flux-scanner/scanners/trivy.TestWrappedBy"
	plain := errors.New("plain")
	tests := []struct {
		name  string
		err   error
		want  []string
		fails bool
	}{
		{name: "no error", fails: true},
		{name: "an error that nothing wrapped", err: plain, fails: true},
		{name: "an error that fmt wrapped", err: fmt.Errorf("wrapped: %w", plain), fails: true},
		{
			name:  "an error that a function of this program wrapped",
			err:   xerrors.Errorf("wrapped: %w", plain),
			want:  []string{here},
			fails: true,
		},
		{
			name: "an error that a function of Trivy wrapped",
			err:  languageError("app/a.jar"),
			want: []string{"github.com/aquasecurity/trivy/pkg/fanal/analyzer/language.ParsePackage"},
		},
		{
			name: "an error that was wrapped several times, also by fmt",
			err:  xerrors.Errorf("outer: %w", fmt.Errorf("middle: %w", languageError("app/a.jar"))),
			want: []string{here, "github.com/aquasecurity/trivy/pkg/fanal/analyzer/language.ParsePackage"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			g.Expect(wrappedBy(tt.err)).To(Equal(tt.want))
			g.Expect(failsSBOM(tt.err)).To(Equal(tt.fails))
		})
	}
}

func TestChildLogHandler(t *testing.T) {
	g := NewWithT(t)
	restoreProcess(t)
	var stderr bytes.Buffer
	slog.SetDefault(slog.New(childLogHandler{mu: &sync.Mutex{}, stderr: &stderr}))

	trivylog.Debug("Detecting vulnerabilities...")
	trivylog.Info("Number of packages", trivylog.Int("num", 2))
	trivylog.WithPrefix("alpine").Warn("Mixing Alpine versions is unsupported",
		trivylog.String("os", "3.20"), trivylog.String("repository", "3.21"))
	trivylog.Warn("two\nlines")
	// The warnings that say nothing of the image, as Trivy writes them.
	trivylog.Warnf("Using severities from other vendors for some vulnerabilities. Read %s for details.",
		doc.URL("guide/scanner/vulnerability/", "severity-selection"))
	trivylog.Warn("The vulnerability detection may be insufficient because security updates are not provided")
	trivylog.Warn(`e.g. files under "/lib/apk/db/", "/var/lib/dpkg/" and "/var/lib/rpm"`)
	// Another text is passed on, and so is an error with that text.
	trivylog.Warn("Using severities from other vendors for some vulnerabilities.")
	trivylog.Error("The vulnerability detection may be insufficient because security updates are not provided")
	trivylog.Error("Failed to read", trivylog.Err(errors.New("broken")))

	g.Expect(strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")).To(Equal([]string{
		`trivy-warning: Mixing Alpine versions is unsupported os="3.20" repository="3.21"`,
		`trivy-warning: two\nlines`,
		`trivy-warning: Using severities from other vendors for some vulnerabilities.`,
		`The vulnerability detection may be insufficient because security updates are not provided`,
		`Failed to read err="broken"`,
	}))
}
