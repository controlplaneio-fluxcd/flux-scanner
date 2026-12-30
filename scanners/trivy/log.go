// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/aquasecurity/trivy/pkg/version/doc"
	"golang.org/x/xerrors"
)

// droppedError is a place where Trivy logs, at debug level, the error of
// a file that it could not read, and goes on with the image without what
// the file holds. The place is told by the message of the record and by
// the prefix of the logger that wrote it, which Trivy sets as an
// attribute of the logger.
type droppedError struct {
	// message is the message of the log record.
	message string

	// prefix is the prefix of the logger, such as "[jar] ", and empty for
	// Trivy's logger without a prefix.
	prefix string

	// fileKey is the key of the attribute that holds the path of the
	// file, and empty when the record has none.
	fileKey string

	// skip says that the place is about a file that is never a package
	// database, whatever its error is.
	skip bool
}

// droppedErrors are the three places where Trivy drops the error of a
// file while it reads an image:
//
//   - "Analysis error" is logged by the analyzer group for an analyzer
//     that fails on a file (pkg/fanal/analyzer/analyzer.go), such as the
//     RPM analyzer on a database it cannot open. The record has the error
//     and no path.
//   - "Walk error" is logged when a file that a post-analyzer walks cannot
//     be parsed (pkg/parallel/walk.go and pkg/utils/fsutils/fs.go), such
//     as a Java archive that is not a zip file, and a status file of dpkg.
//   - "Failed to parse" is logged by the parser of Java archives for an
//     archive inside another that it cannot read
//     (pkg/dependency/parser/java/jar/parse.go). Its path is the one
//     inside the outer archive. The logger of that parser logs about Java
//     archives only, so the file is skipped whatever the error is.
//
// They are matched as they are written in Trivy, whatever their level, so
// they are checked at every upgrade: the tests of an image with a damaged
// RPM database, a damaged dpkg status file and damaged Java archives fail
// when one changes.
var droppedErrors = []droppedError{
	{message: "Analysis error", prefix: "[analyzer] "},
	{message: "Walk error", fileKey: "file_path"},
	{message: "Failed to parse", prefix: "[jar] ", fileKey: "file", skip: true},
}

const (
	// prefixKey is the key of the attribute that Trivy gives a logger
	// with a prefix (pkg/log/handler.go).
	prefixKey = "prefix"

	// errorKey is the key of the attribute that holds an error in a log
	// record of Trivy.
	errorKey = "err"

	// trivyPackages starts the name of every Go function of Trivy.
	trivyPackages = "github.com/aquasecurity/trivy/"

	// osPackageAnalyzers starts the name of every Go function of Trivy's
	// analyzers of the packages of a distribution: apk, dpkg, rpm and
	// the inventory of Bottlerocket.
	osPackageAnalyzers = trivyPackages + "pkg/fanal/analyzer/pkg/"

	// maxCapturedErrors is the number of errors of package databases that
	// are kept for the error of an SBOM. The rest are counted.
	maxCapturedErrors = 5

	// maxSkippedFiles is the number of skipped files that are kept for
	// the log of an SBOM. The rest are counted.
	maxSkippedFiles = 20

	// maxCapturedLength is how much of one error and of one path is kept,
	// in bytes. Both hold what the image says.
	maxCapturedLength = 1024
)

// skippedFile is a file of an image that Trivy could not parse and that
// the SBOM goes on without.
type skippedFile struct {
	// path is the path of the file in the image, when Trivy logs it. For
	// an archive inside a Java archive it is the path inside the outer
	// one.
	path string

	// reason is the error that Trivy dropped.
	reason string
}

// analyzerErrors collects the dropped errors of the SBOM that is being
// made. There is one for the process, as there is one default logger.
var analyzerErrors = &logCapture{}

// logCapture collects the errors that Trivy drops while an SBOM is made,
// in two kinds.
//
// An error of an analyzer of the packages of a distribution fails the
// SBOM: the package database was not read, and an SBOM without its
// packages would pass for an image with no findings. The first
// maxCapturedErrors of them are kept, and the rest are counted.
//
// Any other error is about one file, such as a Java archive or the
// metadata of a language package. The file is skipped and the SBOM is
// made without it, since one file that cannot be read must not cost the
// image the findings of all the others. The first maxSkippedFiles are
// kept for the log, and the rest are counted.
//
// Nothing else is kept, and what is kept is cut at maxCapturedLength, so
// the capture does not grow with the image. An error that Trivy logs
// twice, as it does for a Java archive that is parsed twice, is recorded
// once while it is among the ones that are kept, and counted twice after
// that.
type logCapture struct {
	mu     sync.Mutex
	active bool

	// failures are the errors that fail the SBOM, and moreFailures the
	// number of them that are not kept.
	failures     []string
	moreFailures int

	// skipped are the files that the SBOM goes on without, and
	// moreSkipped the number of them that are not kept.
	skipped     []skippedFile
	moreSkipped int
}

// start begins to collect. What was collected before is dropped.
func (c *logCapture) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = true
	c.failures, c.moreFailures = nil, 0
	c.skipped, c.moreSkipped = nil, 0
}

// stop ends the collection. It returns the files that were skipped, the
// number of skipped files that were not kept, and an error that holds
// what Trivy logged about the package databases, or nil when it read
// them all.
func (c *logCapture) stop() (skipped []skippedFile, more int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = false
	if len(c.failures) > 0 {
		text := strings.Join(c.failures, "; ")
		if c.moreFailures > 0 {
			text += fmt.Sprintf("; and %d more", c.moreFailures)
		}
		err = fmt.Errorf("trivy could not read %d package databases, so the SBOM would lack packages: %s",
			len(c.failures)+c.moreFailures, text)
	}
	return c.skipped, c.moreSkipped, err
}

// cut returns the start of a text that is longer than maxCapturedLength.
func cut(text string) string {
	if len(text) > maxCapturedLength {
		return text[:maxCapturedLength]
	}
	return text
}

// fail records an error that fails the SBOM.
func (c *logCapture) fail(text string) {
	text = cut(text)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case !c.active || slices.Contains(c.failures, text):
	case len(c.failures) == maxCapturedErrors:
		c.moreFailures++
	default:
		c.failures = append(c.failures, text)
	}
}

// skip records a file that the SBOM goes on without.
func (c *logCapture) skip(file skippedFile) {
	file.path, file.reason = cut(file.path), cut(file.reason)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case !c.active || slices.Contains(c.skipped, file):
	case len(c.skipped) == maxSkippedFiles:
		c.moreSkipped++
	default:
		c.skipped = append(c.skipped, file)
	}
}

// logHandler is the handler of the default logger of the process, which
// Trivy logs to. It sees every record, at any level, hands the errors
// that Trivy drops to the capture, and passes on to the next handler what
// that one takes at its own level, without the warnings in adviceWarnings.
type logHandler struct {
	next    slog.Handler
	capture *logCapture

	// prefix is the prefix that Trivy gave the logger of this handler.
	prefix string
}

// installLogHandler makes the default logger of log/slog one that
// captures the errors that Trivy drops and passes the records on to the
// handler of logger, or to nothing when logger is nil. Trivy logs to the
// default logger, and until one is set it keeps every record in memory.
func installLogHandler(logger *slog.Logger) {
	next := slog.DiscardHandler
	if logger != nil {
		next = logger.Handler()
	}
	slog.SetDefault(slog.New(&logHandler{next: next, capture: analyzerErrors}))
}

// Enabled says that every record is looked at: Trivy logs the errors it
// drops at debug level.
func (h *logHandler) Enabled(context.Context, slog.Level) bool {
	return true
}

// Handle captures a dropped error and passes the record on, unless it is
// one of adviceWarnings.
func (h *logHandler) Handle(ctx context.Context, record slog.Record) error {
	for _, dropped := range droppedErrors {
		if record.Message == dropped.message && h.prefix == dropped.prefix {
			h.captureDropped(record, dropped)
			break
		}
	}
	if isAdvice(record) || !h.next.Enabled(ctx, record.Level) {
		return nil
	}
	return h.next.Handle(ctx, record)
}

// captureDropped hands a dropped error to the capture: as an error that
// fails the SBOM when it is of a package database, and as a skipped file
// otherwise.
func (h *logHandler) captureDropped(record slog.Record, dropped droppedError) {
	var file skippedFile
	var dropErr error
	record.Attrs(func(attr slog.Attr) bool {
		switch attr.Key {
		case errorKey:
			dropErr, _ = attr.Value.Any().(error)
			file.reason = attr.Value.String()
		case dropped.fileKey:
			file.path = attr.Value.String()
		}
		return true
	})
	if !dropped.skip && failsSBOM(dropErr) {
		h.capture.fail(describe(record))
		return
	}
	h.capture.skip(file)
}

// WithAttrs returns a handler that adds the attributes to what it passes
// on, and that knows the prefix that Trivy gives a logger among them.
func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	prefix := h.prefix
	for _, attr := range attrs {
		if attr.Key == prefixKey {
			prefix = attr.Value.String()
		}
	}
	return &logHandler{next: h.next.WithAttrs(attrs), capture: h.capture, prefix: prefix}
}

// WithGroup returns a handler that puts what it passes on in a group.
func (h *logHandler) WithGroup(name string) slog.Handler {
	return &logHandler{next: h.next.WithGroup(name), capture: h.capture, prefix: h.prefix}
}

// failsSBOM says whether an error that Trivy dropped is the error of a
// package database, which fails the SBOM, and not the error of one file
// that the SBOM can go on without.
//
// A log record of Trivy does not name the analyzer that failed, but the
// error does: Trivy wraps its errors with xerrors, which records the Go
// function of every wrap. An error that one of Trivy's analyzers of the
// packages of a distribution wrapped is the error of a package database:
// the analyzers of apk (lib/apk/db/installed), of dpkg (the status files,
// the lists of files and the copyright files under var/lib/dpkg and
// usr/share/doc), of rpm (the databases under var/lib/rpm and
// usr/lib/sysimage/rpm, and the manifests of rpm -qa) and of the
// inventory of Bottlerocket. So is an error that no function of Trivy
// wrapped: nothing says which analyzer it is from, and an SBOM is not
// made without a package database on a guess. Every other error was
// wrapped by an analyzer or a parser of language packages, or by the
// analyzer of the SBOMs, the build information and the package
// repositories that an image holds.
func failsSBOM(err error) bool {
	functions := wrappedBy(err)
	if !slices.ContainsFunc(functions, func(function string) bool { return strings.HasPrefix(function, trivyPackages) }) {
		return true
	}
	return slices.ContainsFunc(functions, func(function string) bool { return strings.HasPrefix(function, osPackageAnalyzers) })
}

// wrappedBy returns the names of the Go functions that wrapped an error
// with xerrors, from the outermost wrap to the innermost.
func wrappedBy(err error) []string {
	var printer framePrinter
	var formatter xerrors.Formatter
	// The next error in the chain that xerrors made, and then the one
	// that it wraps.
	for errors.As(err, &formatter) {
		err = formatter.FormatError(&printer)
	}
	return printer.functions
}

// frameFormat is the format that xerrors prints the function of a frame
// with (Frame.Format in golang.org/x/xerrors). TestWrappedBy fails when
// it changes.
const frameFormat = "%s\n    "

// framePrinter is the printer that an error of xerrors is formatted
// with. It keeps the functions of the frames and drops the rest.
type framePrinter struct {
	functions []string
}

// Print drops the message of an error.
func (p *framePrinter) Print(...any) {}

// Printf keeps the function of a frame and drops the rest.
func (p *framePrinter) Printf(format string, args ...any) {
	if format != frameFormat || len(args) != 1 {
		return
	}
	if function, ok := args[0].(string); ok {
		p.functions = append(p.functions, function)
	}
}

// Detail asks for the frames.
func (p *framePrinter) Detail() bool { return true }

// describe returns the message of a record with its attributes, such as
// the file and the error that Trivy dropped.
func describe(record slog.Record) string {
	var text strings.Builder
	text.WriteString(record.Message)
	record.Attrs(func(attr slog.Attr) bool {
		fmt.Fprintf(&text, " %s=%q", attr.Key, attr.Value.String())
		return true
	})
	return text.String()
}

// adviceWarnings are the warnings of Trivy that are not passed on to the
// log, as Trivy writes them: hints for a person at a terminal, and what
// it says of the end of life of a release, which a scan reports as the
// END-OF-LIFE finding.
var adviceWarnings = []string{
	// pkg/vulnerability, once for a process.
	fmt.Sprintf("Using severities from other vendors for some vulnerabilities. Read %s for details.",
		doc.URL("guide/scanner/vulnerability/", "severity-selection")),
	// pkg/detector/ospkg/version.
	"This OS version is not on the EOL list",
	// pkg/scan, and the hint that follows it.
	"This OS version is no longer supported by the distribution",
	"The vulnerability detection may be insufficient because security updates are not provided",
	// pkg/scan/local, after "No OS package is detected".
	`e.g. files under "/lib/apk/db/", "/var/lib/dpkg/" and "/var/lib/rpm"`,
}

// isAdvice says whether a log record of Trivy is one of adviceWarnings.
func isAdvice(record slog.Record) bool {
	return record.Level == slog.LevelWarn && slices.Contains(adviceWarnings, record.Message)
}

// childLogHandler is the handler of the default logger of a scan or check
// process. It writes the warnings and the errors that Trivy logs to the
// standard error of the process, one line each, and drops the rest, and
// the warnings in adviceWarnings. A warning starts with warningPrefix,
// which is how the scanner tells it from the text of the error of the
// process.
type childLogHandler struct {
	mu     *sync.Mutex
	stderr io.Writer
}

// Enabled takes the warnings and the errors.
func (h childLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

// Handle writes a record as one line.
func (h childLogHandler) Handle(_ context.Context, record slog.Record) error {
	if isAdvice(record) {
		return nil
	}
	line := strings.NewReplacer("\n", `\n`, "\r", `\r`).Replace(describe(record)) + "\n"
	if record.Level < slog.LevelError {
		line = warningPrefix + line
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.stderr.Write([]byte(line))
	return err
}

// WithAttrs returns the handler: the attributes of a logger of Trivy are
// its prefix, which a line does without.
func (h childLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

// WithGroup returns the handler: Trivy logs no groups.
func (h childLogHandler) WithGroup(string) slog.Handler { return h }
