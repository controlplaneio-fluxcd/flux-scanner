// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server

import (
	"context"
	"io"
	"net"
	"time"
)

// SetTicks replaces the timer of Run, so that a test decides when each
// wait between database updates ends.
func (s *Server) SetTicks(ticks func(time.Duration) (<-chan time.Time, func())) {
	s.ticks = ticks
}

// Serve serves the API on a listener of the test and runs the server.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	return s.serve(ctx, listener)
}

// SetTimeouts replaces the time a client has to send a request and to
// read its answer, and the time that requests have to end when the server
// stops, so that a test of a client that stalls does not take minutes.
func (s *Server) SetTimeouts(request, shutdown time.Duration) {
	s.requestTimeout, s.shutdownTimeout = request, shutdown
}

// SetUploadFile puts a writer between an upload and its temp file, so
// that a test decides when a write to the volume fails.
func (s *Server) SetUploadFile(wrap func(io.Writer) io.Writer) {
	s.uploadFile = wrap
}

// LatestTimeout is the timeout that a test compares with what an engine
// is given.
const LatestTimeout = latestTimeout

// LockedImages counts distinct images with scans running or waiting for a slot.
func (s *Server) LockedImages() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.locks)
}
