// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	trivydb "github.com/aquasecurity/trivy/pkg/db"
	"github.com/aquasecurity/trivy/pkg/javadb"
	"github.com/google/go-containerregistry/pkg/name"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// engineName is the name of the engine, and of its directory on the
	// volume.
	engineName = "trivy"

	// sbomRevision is our own revision of the SBOMs that this program
	// makes. It is raised when an upgrade of Trivy or a change of the
	// settings in sbom.go changes what an SBOM holds, so that every image
	// gets a new SBOM. Revision 2 added the release of the package
	// repositories of an Alpine image (alpineReleaseProperty), which a
	// scan needs to give the fixed versions that Trivy gives for the
	// image.
	sbomRevision = 2

	// scanRevision is our revision of Trivy scans. Revision 2 reports
	// Red Hat releases without advisories as unsupported.
	scanRevision = 2

	// trivyModule is the path of the Go module of Trivy.
	trivyModule = "github.com/aquasecurity/trivy"

	// unknownVersion is the version of the engine when the program has no
	// build information.
	unknownVersion = "unknown"

	// defaultMaxScanOutput is the default limit of what one scan process
	// writes, in bytes. The findings of an image are a few hundred bytes
	// each.
	defaultMaxScanOutput = 256 << 20

	// maxChildStderr is how much of the standard error of a scan or check
	// process is kept for the error, in bytes.
	maxChildStderr = 16 << 10

	// warningPrefix starts a line of the standard error of a scan or
	// check process that is a warning of Trivy and not the text of an
	// error.
	warningPrefix = "trivy-warning: "

	// maxChildWarnings is the number of warnings of one scan or check
	// process that are kept for the log. The rest are counted.
	maxChildWarnings = 5

	// maxWarningLength is how much of one warning is kept, in bytes.
	maxWarningLength = 512
)

// Options configures the Trivy engine.
type Options struct {
	// Executable is the path of this program, which the engine starts
	// again for every scan and for every check of a database build.
	// Empty means the program that runs.
	Executable string

	// DatabaseRepositories are the OCI repositories that publish the
	// vulnerability database, each with its tag, tried in their order.
	// Empty means the two repositories of Trivy.
	DatabaseRepositories []string

	// JavaIndexRepositories are the OCI repositories that publish the
	// index of Java archives, each with its tag, tried in their order.
	// Empty means the two repositories of Trivy.
	JavaIndexRepositories []string

	// MaxScanOutput is the limit of what one scan process writes, in
	// bytes. Zero means defaultMaxScanOutput.
	MaxScanOutput int64

	// Logger gets the log records of Trivy at the level of its handler,
	// and the warnings of the engine. Nil discards them.
	Logger *slog.Logger

	// Now returns the time that a scan takes as now, which decides
	// whether a distribution is past its end of life. Nil means the clock
	// of the machine.
	Now func() time.Time
}

// Engine is the Trivy engine: Trivy makes the SBOMs and scans them, linked
// in as a library. It implements scanner.Engine and scanner.JavaIndexer.
//
// Trivy keeps state for the whole process: the default logger of
// log/slog, which it logs to, one temp directory, a list of analyzers,
// and the one vulnerability database that trivy-db has open. A process
// therefore has one engine, makes one SBOM at a time, and runs a scan and
// a check of the vulnerability database in a process of their own.
type Engine struct {
	info       scanner.EngineInfo
	executable string
	maxOutput  int64
	database   *Database
	javaIndex  *Database

	// log gets the warnings of the scan and check processes, and the
	// files that an SBOM was made without.
	log *slog.Logger

	// now is the time that a scan takes as now, and nil for the clock of
	// the machine.
	now func() time.Time
}

// sbomMu is held while an SBOM is made: Trivy has one temp directory for
// the process and logs the analyzer errors it drops to the one default
// logger, with nothing that says which image they are about.
var sbomMu sync.Mutex

var (
	_ scanner.Engine      = (*Engine)(nil)
	_ scanner.JavaIndexer = (*Engine)(nil)
)

// NewEngine returns the Trivy engine. It reads nothing and opens nothing,
// but it changes the process: the default logger of log/slog becomes the
// one of the engine, which Trivy logs to, and the analyzer of Java
// archives is registered with Trivy. It fails with a repositoryError when
// a repository of the options is not the name of an OCI repository.
func NewEngine(opts Options) (*Engine, error) {
	executable := opts.Executable
	if executable == "" {
		var err error
		if executable, err = os.Executable(); err != nil {
			return nil, fmt.Errorf("failed to find the path of the program: %w", err)
		}
	}
	if len(opts.DatabaseRepositories) == 0 {
		opts.DatabaseRepositories = []string{trivydb.DefaultGCRRepository, trivydb.DefaultGHCRRepository}
	}
	if len(opts.JavaIndexRepositories) == 0 {
		opts.JavaIndexRepositories = []string{javadb.DefaultGCRRepository, javadb.DefaultGHCRRepository}
	}
	if opts.MaxScanOutput == 0 {
		opts.MaxScanOutput = defaultMaxScanOutput
	}
	if opts.MaxScanOutput < 0 {
		return nil, errors.New("the limit of the output of a scan is negative")
	}

	e := &Engine{
		info: scanner.EngineInfo{
			Name:         engineName,
			Version:      trivyVersion(),
			SBOMRevision: sbomRevision,
			ScanRevision: scanRevision,
			// Trivy's database has no known-exploited list.
			KnownExploited: false,
		},
		executable: executable,
		maxOutput:  opts.MaxScanOutput,
		log:        opts.Logger,
		now:        opts.Now,
	}
	if e.log == nil {
		e.log = slog.New(slog.DiscardHandler)
	}
	var err error
	e.database = &Database{
		title:           "vulnerability database",
		mediaType:       databaseMediaType,
		maxLayerSize:    maxLayerSize,
		maxUnpackedSize: maxUnpackedSize,
		check:           e.checkDatabase,
	}
	if e.database.repositories, err = parseRepositories(opts.DatabaseRepositories, false); err != nil {
		return nil, err
	}
	e.javaIndex = &Database{
		title:           "Java index",
		mediaType:       javaIndexMediaType,
		maxLayerSize:    maxLayerSize,
		maxUnpackedSize: maxUnpackedSize,
		check:           checkJavaIndex,
	}
	if e.javaIndex.repositories, err = parseRepositories(opts.JavaIndexRepositories, true); err != nil {
		return nil, err
	}
	installLogHandler(opts.Logger)
	registerJarAnalyzer()
	return e, nil
}

// repositoryError says that a repository of the options is not the name
// of an OCI repository. It says which one by its place, and holds neither
// the value nor the error of its parser, which repeats the value: what is
// written where a repository belongs can be a URL with a password or a
// token in it, and the error is printed and logged.
type repositoryError struct {
	// javaIndex says that the repository is one of the index of Java
	// archives, and not one of the vulnerability database.
	javaIndex bool

	// position is the place of the repository in its list, from 1.
	position int
}

// Error says which repository is at fault, without its value.
func (e *repositoryError) Error() string {
	title := "vulnerability database"
	if e.javaIndex {
		title = "index of Java archives"
	}
	return fmt.Sprintf("repository %d of the %s is not a repository reference", e.position, title)
}

// parseRepositories reads the names of OCI repositories, each with its
// tag or its digest. javaIndex says which database they are of, for the
// error.
func parseRepositories(repositories []string, javaIndex bool) ([]name.Reference, error) {
	refs := make([]name.Reference, 0, len(repositories))
	for i, repository := range repositories {
		ref, err := name.ParseReference(repository)
		if err != nil {
			return nil, &repositoryError{javaIndex: javaIndex, position: i + 1}
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

// trivyVersion returns the version of Trivy that is linked into the
// program, without the leading v, from the build information.
func trivyVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return unknownVersion
	}
	for _, dep := range info.Deps {
		if dep.Path != trivyModule {
			continue
		}
		if dep.Replace != nil {
			dep = dep.Replace
		}
		if version := strings.TrimPrefix(dep.Version, "v"); version != "" {
			return version
		}
	}
	return unknownVersion
}

// Info says what the engine is.
func (e *Engine) Info() scanner.EngineInfo {
	return e.info
}

// Database returns the vulnerability database of Trivy.
func (e *Engine) Database() scanner.Database {
	return e.database
}

// JavaIndex returns the index of Java archives of Trivy.
func (e *Engine) JavaIndex() scanner.Database {
	return e.javaIndex
}

// childError is the error of a process of this program that the engine
// started.
type childError struct {
	// exitCode is the exit code of the process, -1 when a signal ended it.
	exitCode int

	// text is what the process wrote to its standard error, or how it
	// ended when it wrote nothing.
	text string
}

// Error returns what the process said.
func (e *childError) Error() string { return e.text }

// runChild starts this program again with the given arguments and returns
// what it writes to its standard output, up to the limit of the engine,
// and the warnings of Trivy that it writes to its standard error. The
// process is killed when ctx ends and when it writes more than that. A
// process that does not exit with 0 gives a childError, whose text is the
// rest of its standard error.
func (e *Engine) runChild(ctx context.Context, args ...string) ([]byte, *childWarnings, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(ctx, e.executable, args...)
	stderr := &childStderr{text: tailBuffer{limit: maxChildStderr}}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("failed to start %s: %w", e.executable, err)
	}

	// One byte over the limit says that there is more.
	output, readErr := io.ReadAll(io.LimitReader(stdout, e.maxOutput+1))
	tooLarge := int64(len(output)) > e.maxOutput
	if tooLarge || readErr != nil {
		// The process waits for its output to be read: it is killed.
		cancel()
	}
	// Wait returns when the standard error is read to its end.
	waitErr := cmd.Wait()
	stderr.endLine()
	warnings := &stderr.warnings

	switch {
	case tooLarge:
		return nil, warnings, fmt.Errorf("the output of the process is over the limit of %d bytes", e.maxOutput)
	case ctx.Err() != nil && waitErr != nil:
		return nil, warnings, context.Cause(ctx)
	case readErr != nil:
		return nil, warnings, fmt.Errorf("failed to read the output of the process: %w", readErr)
	case waitErr != nil:
		text := strings.TrimSpace(stderr.text.String())
		if text == "" {
			text = waitErr.Error()
		}
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			return nil, warnings, waitErr
		}
		if exitErr.ExitCode() < 0 {
			// A signal: Trivy dies on a memory fault when it reads a
			// damaged database.
			text = fmt.Sprintf("the process was ended by a signal (%v): %s", waitErr, text)
		}
		return nil, warnings, &childError{exitCode: exitErr.ExitCode(), text: text}
	}
	return output, warnings, nil
}

// childWarnings holds the warnings that Trivy logged in a scan or check
// process: the first maxChildWarnings of them, each once and cut at
// maxWarningLength, and the number of the others.
type childWarnings struct {
	// kept are the warnings that are kept.
	kept []string

	// more is the number of warnings that are not kept.
	more int
}

// add records one warning.
func (w *childWarnings) add(text string) {
	if len(text) > maxWarningLength {
		text = text[:maxWarningLength]
	}
	if slices.Contains(w.kept, text) {
		return
	}
	if len(w.kept) == maxChildWarnings {
		w.more++
		return
	}
	w.kept = append(w.kept, text)
}

// log writes the warnings as one record at the level of a warning, with
// the given message and attributes, and nothing when there are none.
func (w *childWarnings) log(ctx context.Context, logger *slog.Logger, message string, attrs ...any) {
	if w == nil || len(w.kept) == 0 {
		return
	}
	attrs = append(attrs, "warnings", w.kept)
	if w.more > 0 {
		attrs = append(attrs, "more", w.more)
	}
	logger.WarnContext(ctx, message, attrs...)
}

// childStderr reads the standard error of a scan or check process line by
// line. A line that starts with warningPrefix is a warning of Trivy, and
// the rest is the text of the error of the process, of which the end is
// kept.
type childStderr struct {
	// text is what the process wrote that is no warning.
	text tailBuffer

	// warnings are the warnings of Trivy.
	warnings childWarnings

	// line is the start of the line that is being read, and long says
	// that it had more than maxChildStderr bytes and went to text.
	line []byte
	long bool
}

// Write takes what the process wrote. It never fails.
func (s *childStderr) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		end := bytes.IndexByte(p, '\n')
		if end < 0 {
			s.keep(p)
			break
		}
		s.keep(p[:end])
		s.endLine()
		p = p[end+1:]
	}
	return n, nil
}

// keep adds a part of a line to the line that is being read. A line that
// is longer than what is kept of the error text is no warning.
func (s *childStderr) keep(part []byte) {
	if !s.long {
		s.line = append(s.line, part...)
		if len(s.line) <= maxChildStderr {
			return
		}
		part, s.line, s.long = s.line, nil, true
	}
	s.text.write(part)
}

// endLine ends the line that is being read, at a new line and at the end
// of what the process wrote.
func (s *childStderr) endLine() {
	line := string(s.line)
	s.line = s.line[:0]
	switch warning, ok := strings.CutPrefix(line, warningPrefix); {
	case s.long:
		s.long = false
		s.text.write([]byte("\n"))
	case ok:
		s.warnings.add(warning)
	case line != "":
		s.text.write([]byte(line + "\n"))
	}
}

// tailBuffer keeps the last bytes that are written to it.
type tailBuffer struct {
	limit int
	buf   bytes.Buffer
}

// write keeps p and drops what is over the limit from the start.
func (b *tailBuffer) write(p []byte) {
	b.buf.Write(p)
	if over := b.buf.Len() - b.limit; over > 0 {
		b.buf.Next(over)
	}
}

// String returns what was kept.
func (b *tailBuffer) String() string {
	return b.buf.String()
}
