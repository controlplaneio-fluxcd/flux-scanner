// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"

	logger "github.com/anchore/go-logger"
	"github.com/anchore/grype/grype"
	"github.com/anchore/stereoscope"
	"github.com/anchore/syft/syft"
)

const (
	// maxLogValue is the length that the message and each field of a
	// line of a library are cut at. Grype logs whole records as fields.
	maxLogValue = 2048

	// minSecretLength is the length from which a credential is replaced
	// in the lines of the libraries. A shorter one would also replace
	// parts of ordinary words.
	minSecretLength = 4

	// redaction is what a credential is replaced with.
	redaction = "***"
)

// libraryLog is where the lines of Grype, Syft and stereoscope go. Each of
// the three has one logger for the whole process, so this is the one
// place they share.
var libraryLog = newLibraryLog()

// libraryLogState is what the loggers of the libraries write through: the
// logger of the program, once it has one, and the credentials that no
// line may show.
type libraryLogState struct {
	// mu guards the fields below.
	mu sync.RWMutex

	// out is the logger of the program. Nothing is logged while it is nil.
	out *slog.Logger

	// secrets holds the credentials that are replaced in every line.
	secrets []string
}

// newLibraryLog gives each library its logger. They are set once, before
// any code of the libraries runs, and log nothing until use is called.
func newLibraryLog() *libraryLogState {
	state := &libraryLogState{}
	grype.SetLogger(libraryLogger{state: state, library: "grype"})
	syft.SetLogger(libraryLogger{state: state, library: "syft"})
	stereoscope.SetLogger(libraryLogger{state: state, library: "stereoscope"})
	return state
}

// use sends the warnings and the errors of the libraries to log from now
// on. A nil log drops them.
func (s *libraryLogState) use(log *slog.Logger) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out = log
}

// hide adds credentials that no line of a library may show. Empty and
// very short values are not added.
func (s *libraryLogState) hide(values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, value := range values {
		if len(value) >= minSecretLength && !slices.Contains(s.secrets, value) {
			s.secrets = append(s.secrets, value)
		}
	}
}

// clean returns a value of a line as it is logged: as text, without the
// credentials, and cut when it is long.
func (s *libraryLogState) clean(value any) string {
	text := fmt.Sprint(value)
	s.mu.RLock()
	for _, secret := range s.secrets {
		text = strings.ReplaceAll(text, secret, redaction)
	}
	s.mu.RUnlock()
	if len(text) > maxLogValue {
		text = strings.ToValidUTF8(text[:maxLogValue], "") + "..."
	}
	return text
}

// libraryLogger is the logger of one library. It implements the logger
// interface of the Anchore libraries, and passes their warnings and their
// errors to the logger of the program. What a library logs at the info,
// debug and trace levels is dropped: it is written for the person who
// runs the grype program, a line or more per package.
type libraryLogger struct {
	// state is shared by the loggers of all the libraries.
	state *libraryLogState

	// library is the name of the library, a field of every line.
	library string

	// fields holds the fields of the lines, as the libraries give them:
	// keys and values in turn, or maps.
	fields []any
}

var _ logger.Logger = libraryLogger{}

// log writes a line of the library at a level of the program's logger.
func (l libraryLogger) log(level slog.Level, message string) {
	l.state.mu.RLock()
	out := l.state.out
	l.state.mu.RUnlock()
	if out == nil || !out.Enabled(context.Background(), level) {
		return
	}

	attrs := []any{slog.String("library", l.library)}
	for i := 0; i < len(l.fields); i++ {
		// A map of fields can be anywhere among the keys and values.
		var fields map[string]any
		switch value := l.fields[i].(type) {
		case logger.Fields:
			fields = value
		case map[string]any:
			fields = value
		}
		if fields != nil {
			for _, key := range slices.Sorted(maps.Keys(fields)) {
				attrs = append(attrs, slog.String(key, l.state.clean(fields[key])))
			}
			continue
		}
		if i+1 < len(l.fields) {
			attrs = append(attrs, slog.String(fmt.Sprint(l.fields[i]), l.state.clean(l.fields[i+1])))
			i++
		}
	}
	out.Log(context.Background(), level, l.state.clean(message), attrs...)
}

// Errorf logs an error of the library.
func (l libraryLogger) Errorf(format string, args ...any) {
	l.log(slog.LevelError, fmt.Sprintf(format, args...))
}

// Error logs an error of the library.
func (l libraryLogger) Error(args ...any) {
	l.log(slog.LevelError, fmt.Sprint(args...))
}

// Warnf logs a warning of the library.
func (l libraryLogger) Warnf(format string, args ...any) {
	l.log(slog.LevelWarn, fmt.Sprintf(format, args...))
}

// Warn logs a warning of the library.
func (l libraryLogger) Warn(args ...any) {
	l.log(slog.LevelWarn, fmt.Sprint(args...))
}

// Infof drops the line.
func (l libraryLogger) Infof(string, ...any) {}

// Info drops the line.
func (l libraryLogger) Info(...any) {}

// Debugf drops the line.
func (l libraryLogger) Debugf(string, ...any) {}

// Debug drops the line.
func (l libraryLogger) Debug(...any) {}

// Tracef drops the line.
func (l libraryLogger) Tracef(string, ...any) {}

// Trace drops the line.
func (l libraryLogger) Trace(...any) {}

// WithFields returns a logger that adds the fields to its lines.
func (l libraryLogger) WithFields(fields ...any) logger.MessageLogger {
	return l.Nested(fields...)
}

// Nested returns a logger that adds the fields to its lines.
func (l libraryLogger) Nested(fields ...any) logger.Logger {
	l.fields = append(slices.Clone(l.fields), fields...)
	return l
}
