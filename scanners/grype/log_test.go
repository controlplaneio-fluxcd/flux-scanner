// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	logger "github.com/anchore/go-logger"
	. "github.com/onsi/gomega"
)

// linesOf returns the lines of a JSON log, without their time.
func linesOf(g Gomega, logs *bytes.Buffer) []map[string]any {
	var lines []map[string]any
	for line := range strings.Lines(logs.String()) {
		var fields map[string]any
		g.Expect(json.Unmarshal([]byte(line), &fields)).To(Succeed())
		delete(fields, "time")
		lines = append(lines, fields)
	}
	logs.Reset()
	return lines
}

func TestLibraryLogger(t *testing.T) {
	g := NewWithT(t)
	var logs bytes.Buffer
	state := &libraryLogState{}
	log := libraryLogger{state: state, library: "syft"}

	// Before the program has a logger, nothing is logged.
	log.Error("too early")
	g.Expect(logs.String()).To(BeEmpty())

	// Warnings and errors are passed on, and nothing below them, also
	// to a logger that takes everything.
	state.use(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.Error("an error ", 1)
	log.Errorf("an error of %s", "a file")
	log.Warn("a warning")
	log.Warnf("a warning of %d files", 2)
	log.Info("an info line")
	log.Infof("an info line of %d", 1)
	log.Debug("a debug line")
	log.Debugf("a debug line of %d", 1)
	log.Trace("a trace line")
	log.Tracef("a trace line of %d", 1)
	g.Expect(linesOf(g, &logs)).To(Equal([]map[string]any{
		{"level": "ERROR", "msg": "an error 1", "library": "syft"},
		{"level": "ERROR", "msg": "an error of a file", "library": "syft"},
		{"level": "WARN", "msg": "a warning", "library": "syft"},
		{"level": "WARN", "msg": "a warning of 2 files", "library": "syft"},
	}))

	// The fields of a line: keys and values in turn, or a map. A key
	// without a value is left out. The logger they were added to keeps
	// its own.
	nested := log.Nested("cataloger", "dpkg-db-cataloger")
	nested.WithFields("path", "/var/lib/dpkg/status", logger.Fields{"size": 12}, map[string]any{"error": "short read"}, "dangling").
		Warn("failed to read a file")
	nested.Warn("failed again")
	log.Warn("no fields")
	g.Expect(linesOf(g, &logs)).To(Equal([]map[string]any{
		{
			"level": "WARN", "msg": "failed to read a file", "library": "syft",
			"cataloger": "dpkg-db-cataloger", "path": "/var/lib/dpkg/status", "error": "short read", "size": "12",
		},
		{"level": "WARN", "msg": "failed again", "library": "syft", "cataloger": "dpkg-db-cataloger"},
		{"level": "WARN", "msg": "no fields", "library": "syft"},
	}))

	// No line shows a credential, in its message or in a field. A value
	// that is too short to be told from a word is not one.
	state.hide("hunter2", "", "abc", "hunter2", "t0ken-of-the-registry")
	g.Expect(state.secrets).To(Equal([]string{"hunter2", "t0ken-of-the-registry"}))
	log.WithFields("request", "GET https://flux:hunter2@registry.example.com/v2/", "abc", "abc").
		Errorf("failed with Bearer %s", "t0ken-of-the-registry")
	g.Expect(linesOf(g, &logs)).To(Equal([]map[string]any{{
		"level": "ERROR", "msg": "failed with Bearer ***", "library": "syft",
		"request": "GET https://flux:***@registry.example.com/v2/", "abc": "abc",
	}}))

	// A long value is cut, a credential in it replaced first.
	log.WithFields("record", strings.Repeat("r", maxLogValue-3)+"hunter2").Warn(strings.Repeat("m", maxLogValue+1))
	lines := linesOf(g, &logs)
	g.Expect(lines).To(HaveLen(1))
	g.Expect(lines[0]["msg"]).To(Equal(strings.Repeat("m", maxLogValue) + "..."))
	g.Expect(lines[0]["record"]).To(Equal(strings.Repeat("r", maxLogValue-3) + "***"))

	// A logger that takes errors only gets no warning.
	state.use(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelError})))
	log.Warn("a warning")
	log.Error("an error")
	g.Expect(linesOf(g, &logs)).To(Equal([]map[string]any{{"level": "ERROR", "msg": "an error", "library": "syft"}}))

	// And without a logger, nothing again.
	state.use(nil)
	log.Error("too late")
	g.Expect(logs.String()).To(BeEmpty())
}
