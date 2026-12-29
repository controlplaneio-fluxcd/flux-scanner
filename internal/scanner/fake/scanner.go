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
	"sync/atomic"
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

// Timer is one scheduled retry. Fire runs it synchronously and returns
// false if the timer already fired or was stopped.
type Timer struct {
	Wait time.Duration
	Fire func() bool
}

// Timers captures scan retries for a test to fire.
type Timers chan Timer

// Configure replaces the scanner's retry timer with one controlled by the test.
func (timers Timers) Configure(o *server.Options) {
	o.AfterFunc = func(wait time.Duration, retry func()) func() bool {
		var done atomic.Bool
		stop := func() bool { return done.CompareAndSwap(false, true) }
		timers <- Timer{Wait: wait, Fire: func() bool {
			if !stop() {
				return false
			}
			retry()
			return true
		}}
		return stop
	}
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
	return compressSBOM(data)
}

// compressSBOM encodes an SBOM as a Job sends it.
func compressSBOM(data []byte) ([]byte, error) {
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
	stop   context.CancelFunc
	done   chan struct{}
}

// config holds the options of Start.
type config struct {
	javaIndex  bool
	noDatabase bool
	noConfig   bool
	settings   scanner.Config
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

// WithoutConfig runs the update loop waiting for its first PUT /v1/config.
func WithoutConfig() Option {
	return func(c *config) { c.noConfig = true }
}

// WithConfig edits the configuration the scanner sends at each start.
func WithConfig(fn func(*scanner.Config)) Option {
	return func(c *config) { fn(&c.settings) }
}

// WithServerOptions changes the options of the server, such as its size
// limits. The engine, the store and the clock are set already.
func WithServerOptions(fn func(*server.Options)) Option {
	return func(c *config) { c.options = append(c.options, fn) }
}

// Start serves a scanner with the made-up engine. By default it applies
// settings, downloads a database with DefaultAdvisories and leaves later
// checks to the test. WithoutConfig lets the controller drive the scanner.
func Start(t testing.TB, opts ...Option) *Scanner {
	t.Helper()
	dir := t.TempDir()
	s := &Scanner{
		Engine: NewEngine(filepath.Join(dir, "source")),
		Clock:  NewClock(),
		Dir:    filepath.Join(dir, "volume"),
		t:      t,
		config: config{settings: DefaultConfig()},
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
	if !s.config.noDatabase && !s.config.noConfig {
		s.Update()
	}
	return s
}

// open starts a server on the scanner's volume and installs it for requests.
func (s *Scanner) open() {
	s.t.Helper()
	var engine scanner.Engine = s.Engine
	if s.config.javaIndex {
		engine = JavaEngine{Engine: s.Engine}
	}
	srv, st := startServer(s.t, s.Dir, engine, s.Clock.Now, s.config)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.server, s.store = srv, st
	if s.config.noConfig {
		ctx, stop := context.WithCancel(context.Background())
		s.stop, s.done = stop, make(chan struct{})
		go func() {
			defer close(s.done)
			_ = srv.Run(ctx)
		}()
	}
}

// StartServer opens a store and starts a configured server with the given test
// engine and clock. The caller closes the server and then the store.
func StartServer(t testing.TB, dir string, engine scanner.Engine, now func() time.Time,
	settings scanner.Config) (*server.Server, *store.Store) {
	t.Helper()
	return startServer(t, dir, engine, now, config{settings: settings})
}

func startServer(t testing.TB, dir string, engine scanner.Engine, now func() time.Time,
	c config) (*server.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(dir, engine.Info().Name)
	if err != nil {
		t.Fatalf("failed to open the store: %v", err)
	}
	options := server.Options{Engine: engine, Store: st, Now: now}
	for _, fn := range c.options {
		fn(&options)
	}
	srv, err := server.New(options)
	if err != nil {
		_ = st.Close()
		t.Fatalf("failed to create the server: %v", err)
	}
	if c.noConfig {
		return srv, st
	}
	ConfigureServer(t, srv, c.settings)
	if err := srv.Start(context.Background()); err != nil {
		srv.Close()
		_ = st.Close()
		t.Fatalf("failed to start the server: %v", err)
	}
	return srv, st
}

// ConfigureServer sends settings to a test server before it has a listener.
func ConfigureServer(t testing.TB, srv *server.Server, config scanner.Config) {
	t.Helper()
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	srv.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodPut, "/v1/config", bytes.NewReader(body)))
	if response.Code != http.StatusOK {
		t.Fatalf("failed to configure the scanner: HTTP %d", response.Code)
	}
}

// DefaultConfig returns the resolved settings of a scanner with an empty spec.
func DefaultConfig() scanner.Config {
	return scanner.Config{
		Digest:                  "default",
		RetentionSeconds:        int64(server.DefaultRetention / time.Second),
		DatabaseIntervalSeconds: int64(server.DefaultDatabaseCheckInterval / time.Second),
		DatabaseMaxAgeSeconds:   int64(server.DefaultDatabaseMaxAge / time.Second),
	}
}

// close stops the server and closes the store.
func (s *Scanner) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop != nil {
		s.stop()
		<-s.done
	}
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
	if err := putCompressedSBOM(s.Client, key, s.Engine.Info(), sbom); err != nil {
		s.t.Fatalf("failed to upload the SBOM of %s: %v", image, err)
	}
	s.Wait()
	return key
}

// UploadSBOM compresses a real engine's SBOM and sends it as a Job would.
// The caller decides when to wait for the scan.
func UploadSBOM(c *client.Client, key scanner.ImageKey, info scanner.EngineInfo, data []byte) error {
	compressed, err := compressSBOM(data)
	if err != nil {
		return err
	}
	return putCompressedSBOM(c, key, info, compressed)
}

// putCompressedSBOM uploads an SBOM with its engine, revision and wire size.
func putCompressedSBOM(c *client.Client, key scanner.ImageKey, info scanner.EngineInfo, body []byte) error {
	return c.PutSBOM(context.Background(), client.Upload{
		Image: key, Engine: info.Name, Revision: info.SBOMRevision, Size: int64(len(body)),
	}, bytes.NewReader(body))
}

// Wait returns when no scan waits or runs.
func (s *Scanner) Wait() {
	s.t.Helper()
	if err := s.Server().Wait(context.Background()); err != nil {
		s.t.Fatalf("failed to wait for the scans: %v", err)
	}
}
