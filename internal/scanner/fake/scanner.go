// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package fake

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

const (
	// DefaultDatabaseBuild is the name of the build of the vulnerability
	// database that Start publishes.
	DefaultDatabaseBuild = "db-1"

	// DefaultJavaIndexBuild is the name of the build of the index of Java
	// archives that Start publishes when it is asked for one.
	DefaultJavaIndexBuild = "java-1"
)

// Clock is a clock that a test moves. It starts at the time it is made
// and stands still.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a clock that shows the time of the call.
func NewClock() *Clock {
	return &Clock{now: time.Now()}
}

// Now returns the time the clock shows.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Key returns the key of an image written as repository@digest on a
// platform. A reference without a digest gets a key that is not valid.
func Key(image string, platform scanner.Platform) scanner.ImageKey {
	_, digest, _ := strings.Cut(image, "@")
	return scanner.ImageKey{Digest: digest, Platform: platform}
}

// CompressedSBOM returns the made-up SBOM of an image, compressed as a
// Job uploads it.
func CompressedSBOM(image string, platform scanner.Platform) ([]byte, error) {
	data, err := json.Marshal(SBOM{Image: image, Platform: platform, Packages: Packages(image, platform)})
	if err != nil {
		return nil, err
	}
	var compressed bytes.Buffer
	if err := store.Compress(&compressed, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

// Scanner is a running scanner with the made-up engine: the real server
// on the real store, in a temporary directory, behind a test HTTP server.
type Scanner struct {
	// Engine is the made-up engine of the scanner.
	Engine *Engine

	// Clock is the clock of the scanner. Moving it ages the database and
	// the SBOMs.
	Clock *Clock

	// Client is a client of the scanner's API.
	Client *client.Client

	// URL is the address of the scanner's API.
	URL string

	// Dir is the directory that stands for the scanner's volume.
	Dir string

	t      testing.TB
	config config

	// mu guards the fields below, which Restart replaces.
	mu     sync.Mutex
	server *server.Server
	store  *store.Store
}

// config holds the options of Start.
type config struct {
	javaIndex  bool
	noDatabase bool
	options    []func(*server.Options)
}

// Option changes what Start does.
type Option func(*config)

// WithJavaIndex gives the engine an index of Java archives: the scanner
// keeps it and answers lookups from it.
func WithJavaIndex() Option {
	return func(c *config) { c.javaIndex = true }
}

// WithoutDatabase starts the scanner before any database build is
// published, as a scanner is right after it is installed: its status
// says not ready, and nothing is scanned. The test publishes a build and
// calls Update to get it out of that state.
func WithoutDatabase() Option {
	return func(c *config) { c.noDatabase = true }
}

// WithServerOptions changes the options of the server, such as its size
// limits. The engine, the store and the clock are set already.
func WithServerOptions(fn func(*server.Options)) Option {
	return func(c *config) { c.options = append(c.options, fn) }
}

// Start runs a scanner with the made-up engine and returns it with a
// client. Unless told otherwise the vulnerability database is downloaded,
// with the advisories of DefaultAdvisories, so the scanner is ready. The
// scanner checks for database builds only when the test calls Update,
// and it stops when the test ends.
func Start(t testing.TB, opts ...Option) *Scanner {
	t.Helper()
	dir := t.TempDir()
	s := &Scanner{
		Engine: NewEngine(filepath.Join(dir, "source")),
		Clock:  NewClock(),
		Dir:    filepath.Join(dir, "volume"),
		t:      t,
	}
	for _, opt := range opts {
		opt(&s.config)
	}

	if !s.config.noDatabase {
		built := s.Clock.Now().Add(-time.Hour)
		if err := s.Engine.PublishDatabase(DefaultDatabaseBuild, built, DefaultAdvisories()...); err != nil {
			t.Fatalf("failed to publish the database: %v", err)
		}
		if s.config.javaIndex {
			if err := s.Engine.PublishJavaIndex(DefaultJavaIndexBuild, built, nil); err != nil {
				t.Fatalf("failed to publish the Java index: %v", err)
			}
		}
	}

	s.open()
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Server().Handler().ServeHTTP(w, r)
	}))
	s.URL = httpServer.URL
	// As the transport of the controller, it waits for the scanner to
	// accept an upload before it sends the body.
	transport := &http.Transport{ExpectContinueTimeout: time.Second}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		httpServer.Close()
		s.close()
	})

	var err error
	s.Client, err = client.New(s.URL, &http.Client{Transport: transport})
	if err != nil {
		t.Fatalf("failed to create the client: %v", err)
	}
	if !s.config.noDatabase {
		s.Update()
	}
	return s
}

// open opens the store and starts a server on it.
func (s *Scanner) open() {
	s.t.Helper()
	var engine scanner.Engine = s.Engine
	if s.config.javaIndex {
		engine = JavaEngine{Engine: s.Engine}
	}
	st, err := store.Open(s.Dir, s.Engine.Info().Name)
	if err != nil {
		s.t.Fatalf("failed to open the store: %v", err)
	}
	options := server.Options{Engine: engine, Store: st, Now: s.Clock.Now}
	for _, fn := range s.config.options {
		fn(&options)
	}
	srv, err := server.New(options)
	if err != nil {
		s.t.Fatalf("failed to create the server: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		s.t.Fatalf("failed to start the server: %v", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.server, s.store = srv, st
}

// close stops the server and closes the store.
func (s *Scanner) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.server.Close()
	_ = s.store.Close()
}

// Server returns the server of the scanner. Restart replaces it.
func (s *Scanner) Server() *server.Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.server
}

// Store returns the store of the scanner. Restart replaces it.
func (s *Scanner) Store() *store.Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store
}

// Restart stops the scanner and starts it again on the same directory, as
// a restart of the pod does. The files in tmp/ and the leftovers of a
// database update are removed, and the SBOMs with findings that are out
// of date are scanned. The address of the API stays.
func (s *Scanner) Restart() {
	s.t.Helper()
	s.close()
	s.open()
}

// Update has the scanner check for newer database builds, as it does at
// an interval, and returns when the switch and the rescan are done.
func (s *Scanner) Update() {
	s.t.Helper()
	if err := s.Server().UpdateDatabases(context.Background()); err != nil {
		s.t.Fatalf("failed to update the databases: %v", err)
	}
}

// Upload plays an SBOM Job: it sends the made-up SBOM of an image to the
// scanner and waits for its scan. It returns the key of the image.
func (s *Scanner) Upload(image string, platform scanner.Platform) scanner.ImageKey {
	s.t.Helper()
	key := Key(image, platform)
	sbom, err := CompressedSBOM(image, platform)
	if err != nil {
		s.t.Fatalf("failed to make the SBOM of %s: %v", image, err)
	}
	info := s.Engine.Info()
	err = s.Client.PutSBOM(context.Background(), client.Upload{
		Image:    key,
		Engine:   info.Name,
		Revision: info.SBOMRevision,
		Size:     int64(len(sbom)),
	}, bytes.NewReader(sbom))
	if err != nil {
		s.t.Fatalf("failed to upload the SBOM of %s: %v", image, err)
	}
	s.Wait()
	return key
}

// Wait returns when no scan waits or runs.
func (s *Scanner) Wait() {
	s.t.Helper()
	if err := s.Server().Wait(context.Background()); err != nil {
		s.t.Fatalf("failed to wait for the scans: %v", err)
	}
}
