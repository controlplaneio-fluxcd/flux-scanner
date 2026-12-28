// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

const (
	// DefaultMaxUploadSize is the default limit of an upload, compressed.
	DefaultMaxUploadSize = 64 << 20

	// DefaultMaxSBOMSize is the default limit of what an upload
	// decompresses to: 128 MiB. The largest SBOM measured has 8 MB, and
	// a scan holds an SBOM in memory several times over.
	DefaultMaxSBOMSize = 128 << 20

	// DefaultRetention is the default time an SBOM is kept
	// after the last list of images in use that named it.
	DefaultRetention = 30 * 24 * time.Hour

	// DefaultDatabaseCheckInterval is the default wait after a successful
	// check for newer database builds.
	DefaultDatabaseCheckInterval = 2 * time.Hour

	// DefaultDatabaseMaxAge is the default age of the vulnerability
	// database, counted from when it was built, past which nothing is
	// scanned with it.
	DefaultDatabaseMaxAge = 120 * time.Hour

	// DefaultDatabaseDownloadTimeout is the default time the engine has
	// to download a database build, and to check one.
	DefaultDatabaseDownloadTimeout = time.Hour

	// DefaultScanTimeout is the default time the engine has to scan
	// one SBOM.
	DefaultScanTimeout = 15 * time.Minute

	// maxImagesSize is the limit of the body of a list of images in use.
	maxImagesSize = 64 << 20

	// maxHeaderSize is the limit of the headers of a request.
	maxHeaderSize = 64 << 10

	// requestTimeout is the time a client has to send a request, an
	// upload or any other, and the time it then has to read the answer.
	requestTimeout = 5 * time.Minute

	// shutdownTimeout is the time the requests that run have to end
	// when the server stops, before their connections are closed.
	shutdownTimeout = 10 * time.Second

	// latestTimeout is the time an engine has to name the newest build
	// of a database.
	latestTimeout = 2 * time.Minute

	// retryMin and retryMax bound the backoff for database updates and scans.
	retryMin = time.Minute
	retryMax = 30 * time.Minute
)

// Options configures a Server.
type Options struct {
	// Engine is the engine of the scanner program. It is required.
	Engine scanner.Engine

	// Store is the directory of that engine on the volume. It is required.
	Store *store.Store

	// Logger gets the events of the server. Nil discards them.
	Logger *slog.Logger

	// MaxUploadSize is the limit of an upload in bytes, compressed.
	// Zero means DefaultMaxUploadSize.
	MaxUploadSize int64

	// MaxSBOMSize is the limit of what an upload decompresses to,
	// in bytes. Zero means DefaultMaxSBOMSize.
	MaxSBOMSize int64

	// Retention is the time an SBOM is kept after the last list of
	// images in use that named it. Zero means DefaultRetention.
	Retention time.Duration

	// DatabaseCheckInterval is the wait after a successful database update.
	// Retries wait no longer than this. Zero means DefaultDatabaseCheckInterval.
	DatabaseCheckInterval time.Duration

	// DatabaseMaxAge is the age of the vulnerability database past which
	// nothing is scanned with it. Zero means DefaultDatabaseMaxAge.
	DatabaseMaxAge time.Duration

	// DatabaseDownloadTimeout is the time the engine has to get a build
	// ready: to download it, and the same time again to check it, at an
	// update and at start. A check reads the whole build, which on a
	// slow volume takes as long as the download. Past it the context of
	// the engine is cancelled, and the error that the engine then
	// returns fails the update. Zero means
	// DefaultDatabaseDownloadTimeout.
	DatabaseDownloadTimeout time.Duration

	// ScanConcurrency is the number of scans that run at once.
	// Zero means the number of CPUs of the container.
	ScanConcurrency int

	// ScanTimeout is the time the engine has to scan one SBOM. Past it
	// the context of the scan is cancelled, and the error that the
	// engine then returns is reported as a scan that took too long.
	// Findings that the engine returns after it are kept: they are
	// valid. Zero means DefaultScanTimeout.
	ScanTimeout time.Duration

	// Now returns the time. Nil means time.Now. Tests set it.
	Now func() time.Time

	// AfterFunc schedules a scan retry and returns the timer's Stop method.
	// Nil uses time.AfterFunc. Tests control when retries fire.
	AfterFunc func(time.Duration, func()) func() bool

	// VolumeUsage returns the usage of the volume.
	// Nil means the usage that the store reports. Tests set it.
	VolumeUsage func() (store.Usage, error)
}

// Server is the scanner: it stores the SBOMs it is sent, scans them, keeps
// the findings, and keeps the databases of its engine up to date.
type Server struct {
	opts   Options
	engine scanner.Engine
	info   scanner.EngineInfo
	store  *store.Store
	log    *slog.Logger
	mux    *http.ServeMux

	// vulnDB is the vulnerability database, and javaIndex is the index
	// of Java archives, nil when the engine has none.
	vulnDB    *database
	javaIndex *database

	// updateMu is held by the one round of database updates that runs.
	updateMu sync.Mutex

	// ctx is done when the server is closed. Scans that an upload
	// started run under it, since they outlive their request.
	ctx    context.Context
	cancel context.CancelFunc

	// slots bounds the scans that run at once.
	slots chan struct{}

	// mu guards the fields below.
	mu sync.Mutex

	// locks holds the lock of each image that a scan waits for or runs
	// on. It serialises the scans of one image, so that an image is
	// never scanned twice at once.
	locks map[scanner.ImageKey]*imageLock

	// queued holds the images that a goroutine of enqueue scans. The
	// value says that the image was asked for again meanwhile.
	queued map[scanner.ImageKey]bool

	// pending counts the scans that wait or run, and idle is closed
	// when it drops to zero.
	pending int
	idle    chan struct{}

	// failures holds the last failed scan of each image and its retry.
	failures map[scanner.ImageKey]*scanFailure

	// retries counts retry timers until they are stopped or their scans end.
	retries sync.WaitGroup

	// uploads identifies the current SBOM of each image, counting both
	// uploads and SBOMs first seen on disk. A failed scan compares this
	// with the number it started with.
	uploads        map[scanner.ImageKey]uint64
	uploadSequence uint64

	// ticks starts a timer for the next database update and returns its
	// channel and stop function. Tests replace it.
	ticks func(time.Duration) (<-chan time.Time, func())

	// requestTimeout is the time a client has to send a request and
	// the time it has to read the answer, and shutdownTimeout the time
	// that requests have to end when the server stops. Tests shorten
	// them.
	requestTimeout  time.Duration
	shutdownTimeout time.Duration

	// uploadFile returns the writer that an upload is written through
	// to its temp file. Tests replace it with one that fails.
	uploadFile func(io.Writer) io.Writer
}

// New returns a server for an engine and its store. It reads nothing from
// the volume: Start does.
func New(opts Options) (*Server, error) {
	if opts.Engine == nil {
		return nil, errors.New("an engine is required")
	}
	if opts.Store == nil {
		return nil, errors.New("a store is required")
	}
	info := opts.Engine.Info()
	if info.Name == "" || info.Version == "" {
		return nil, fmt.Errorf("engine %q has no name or no version", info.Name)
	}
	// The revision is part of the name of every SBOM file.
	if err := store.ValidateSBOMRevision(info.SBOMRevision); err != nil {
		return nil, fmt.Errorf("engine %s: %w", info.Name, err)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.MaxUploadSize == 0 {
		opts.MaxUploadSize = DefaultMaxUploadSize
	}
	if opts.MaxSBOMSize == 0 {
		opts.MaxSBOMSize = DefaultMaxSBOMSize
	}
	if opts.Retention == 0 {
		opts.Retention = DefaultRetention
	}
	if opts.DatabaseCheckInterval == 0 {
		opts.DatabaseCheckInterval = DefaultDatabaseCheckInterval
	}
	if opts.DatabaseMaxAge == 0 {
		opts.DatabaseMaxAge = DefaultDatabaseMaxAge
	}
	if opts.DatabaseDownloadTimeout == 0 {
		opts.DatabaseDownloadTimeout = DefaultDatabaseDownloadTimeout
	}
	if opts.ScanConcurrency == 0 {
		opts.ScanConcurrency = runtime.GOMAXPROCS(0)
	}
	if opts.ScanTimeout == 0 {
		opts.ScanTimeout = DefaultScanTimeout
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.AfterFunc == nil {
		opts.AfterFunc = func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }
	}
	if opts.VolumeUsage == nil {
		opts.VolumeUsage = opts.Store.Usage
	}
	if opts.MaxUploadSize < 0 || opts.MaxSBOMSize < 0 || opts.Retention < 0 || opts.DatabaseCheckInterval < 0 ||
		opts.DatabaseMaxAge < 0 || opts.DatabaseDownloadTimeout < 0 || opts.ScanConcurrency < 0 || opts.ScanTimeout < 0 {
		return nil, errors.New("a limit, a duration or the scan concurrency is negative")
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		opts:     opts,
		engine:   opts.Engine,
		info:     info,
		store:    opts.Store,
		log:      opts.Logger,
		ctx:      ctx,
		cancel:   cancel,
		slots:    make(chan struct{}, opts.ScanConcurrency),
		locks:    make(map[scanner.ImageKey]*imageLock),
		queued:   make(map[scanner.ImageKey]bool),
		idle:     make(chan struct{}),
		failures: make(map[scanner.ImageKey]*scanFailure),
		uploads:  make(map[scanner.ImageKey]uint64),
		ticks: func(d time.Duration) (<-chan time.Time, func()) {
			timer := time.NewTimer(d)
			return timer.C, func() { timer.Stop() }
		},
		requestTimeout:  requestTimeout,
		shutdownTimeout: shutdownTimeout,
		uploadFile:      func(file io.Writer) io.Writer { return file },
	}

	var err error
	s.vulnDB, err = newDatabase("vulnerability database", store.DatabaseDir, opts.Engine.Database(), opts.Store)
	if err != nil {
		cancel()
		return nil, err
	}
	if indexer, ok := opts.Engine.(scanner.JavaIndexer); ok {
		s.javaIndex, err = newDatabase("Java index", store.JavaIndexDir, indexer.JavaIndex(), opts.Store)
		if err != nil {
			cancel()
			return nil, err
		}
	}

	s.mux = http.NewServeMux()
	s.routes()
	return s, nil
}

// Handler returns the API of the scanner. It has no authentication: it is
// served on a loopback address only.
func (s *Server) Handler() http.Handler {
	return s.timed(s.mux)
}

// Start opens the databases that are on the volume, removes the findings
// that have no SBOM, and scans every stored SBOM whose findings are
// missing or name a different database build, engine version, SBOM
// revision or scan revision. That is what a kill, a restart during
// a rescan and an upgrade of the engine leave to do. It returns when
// those scans are done.
func (s *Server) Start(ctx context.Context) error {
	var errs []error
	for _, d := range s.databases() {
		errs = append(errs, s.open(ctx, d))
	}
	removed, err := s.store.RemoveFindingsWithoutSBOM()
	if removed > 0 {
		s.log.Info("findings without an SBOM removed", "removed", removed)
	}
	return errors.Join(append(errs, err, s.rescanStale(ctx))...)
}

// Run starts the server and keeps its databases up to date: it checks for
// newer builds at once, then waits a check interval after success or retries
// with exponential backoff after failure. It returns when ctx is done,
// after stopping the scan retries and waiting for the scans that were running.
func (s *Server) Run(ctx context.Context) error {
	defer s.Close()
	// The scans of the uploads stop with ctx and not after this function
	// is through: a rescan that it waits for may itself wait for one.
	defer context.AfterFunc(ctx, s.cancel)()
	if err := s.Start(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("failed to scan the stored SBOMs at start", "error", err)
	}

	var retry time.Duration
	for {
		err := s.UpdateDatabases(ctx)
		if ctx.Err() != nil {
			return nil
		}
		wait := s.opts.DatabaseCheckInterval
		if err != nil {
			s.log.Error("failed to update the databases", "error", err)
			retry = nextRetry(retry)
			wait = min(wait, retry)
		} else {
			retry = 0
		}
		tick, stop := s.ticks(wait)
		select {
		case <-ctx.Done():
			stop()
			return nil
		case <-tick:
		}
	}
}

// nextRetry gives the wait after a failure, starting at retryMin.
func nextRetry(previous time.Duration) time.Duration {
	return min(max(retryMin, 2*previous), retryMax)
}

// ListenAndServe serves the API on addr, which has to be a loopback
// address such as 127.0.0.1:9090, and runs the server until ctx is done.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("address %q is not valid: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("address %q is not a loopback address: the API has no authentication", addr)
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.serve(ctx, listener)
}

// serve serves the API on a listener and runs the server until ctx is
// done, or until the API cannot be served any more, which is an error.
func (s *Server) serve(ctx context.Context, listener net.Listener) error {
	httpServer := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    maxHeaderSize,
		// A request ends with the server: Shutdown waits for the
		// requests and does not stop them.
		BaseContext: func(net.Listener) context.Context { return s.ctx },
	}
	// A scanner that cannot be reached must not go on on its own.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	served := make(chan error, 1)
	go func() {
		served <- httpServer.Serve(listener)
		stop()
	}()

	s.log.Info("scanner started", "address", listener.Addr().String(),
		"engine", s.info.Name, "version", s.info.Version, "sbomRevision", s.info.SBOMRevision)
	runErr := s.Run(ctx)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
	defer cancel()
	shutdownErr := httpServer.Shutdown(shutdownCtx)
	if shutdownErr != nil {
		// A request that is still running, such as an upload of a
		// client that stalls, loses its connection.
		shutdownErr = errors.Join(
			fmt.Errorf("requests were still running %s after the server stopped: %w", s.shutdownTimeout, shutdownErr),
			httpServer.Close())
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return errors.Join(runErr, fmt.Errorf("the API cannot be served: %w", err))
	}
	return errors.Join(runErr, shutdownErr)
}

// Close stops queued retries and waits for running retries and upload scans.
// It does not close the store.
func (s *Server) Close() {
	s.cancel()
	s.mu.Lock()
	for key := range s.failures {
		s.forgetFailureLocked(key)
	}
	s.mu.Unlock()
	s.retries.Wait()
	_ = s.Wait(context.Background())
}

// Wait returns when no scan waits or runs, or when ctx is done.
// A test calls it after an upload, to read the findings of the upload.
func (s *Server) Wait(ctx context.Context) error {
	for {
		s.mu.Lock()
		pending, idle := s.pending, s.idle
		s.mu.Unlock()
		if pending == 0 {
			return nil
		}
		select {
		case <-idle:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// databases lists the databases of the engine, the vulnerability
// database first.
func (s *Server) databases() []*database {
	if s.javaIndex == nil {
		return []*database{s.vulnDB}
	}
	return []*database{s.vulnDB, s.javaIndex}
}

// imageLock is the lock of one image, with the number of scans that
// hold it or wait for it.
type imageLock struct {
	// held has room for one value, which the scan that holds the lock
	// puts in.
	held  chan struct{}
	users int
}

// lockImage takes the lock of an image and returns the function that
// gives it back. It gives up when ctx is done. The lock exists for as
// long as a scan uses it.
func (s *Server) lockImage(ctx context.Context, key scanner.ImageKey) (unlock func(), err error) {
	s.mu.Lock()
	lock := s.locks[key]
	if lock == nil {
		lock = &imageLock{held: make(chan struct{}, 1)}
		s.locks[key] = lock
	}
	lock.users++
	s.mu.Unlock()

	leave := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		lock.users--
		if lock.users == 0 {
			delete(s.locks, key)
		}
	}
	select {
	case lock.held <- struct{}{}:
		return func() {
			<-lock.held
			leave()
		}, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}
