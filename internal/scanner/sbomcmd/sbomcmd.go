// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package sbomcmd implements the SBOM Job's command. It sets the Go memory
// limit to 80% of the container limit when given, checks the image mount,
// and opens the distribution's package databases for reading. On success its
// termination message reports directories whose contents may be missing from the SBOM.
// The engine reads the mounted directory and writes the SBOM in the temp
// directory. The command compresses it with zstd and uploads it with a mark
// when it runs as root. Java lookups and uploads retry temporary errors
// until the command's deadline.
//
// The image, image directory, platform and upload URL are required. Each
// flag takes its default from its environment variable when set:
//
//	--image                     SBOM_IMAGE                     image identity, as repository@digest
//	--image-dir                 SBOM_IMAGE_DIR                 read-only mount of the image
//	--platform                  SBOM_PLATFORM                  image platform, as os/arch
//	--upload-url                SBOM_UPLOAD_URL                controller URL for uploads and Java lookups
//	--upload-ca                 SBOM_UPLOAD_CA                 PEM certificates trusted for that URL
//	--upload-token-file         SBOM_UPLOAD_TOKEN_FILE         bearer token file read for each request
//	--temp-dir                  SBOM_TEMP_DIR                  working directory (default: system temp directory)
//	--memory-limit              SBOM_MEMORY_LIMIT              container memory limit as a Kubernetes quantity
//	--deadline                  SBOM_DEADLINE                  time available (default: 14m)
//	--termination-message-path  SBOM_TERMINATION_MESSAGE_PATH  result file (default: /dev/termination-log)
//
// The command writes a JSON [scanner.TerminationMessage] to the result file
// and standard error. Its [scanner.ExitCode] is 0 after an acknowledged
// upload, 10 for invalid usage, 25 for a missing mount, or 26 for permission
// denied on a package database. Engine and Java lookup failures are 18 and
// 19; a refused upload is 20 and an upload that runs out of time is 21.
// Other deadline expiry is 22, SIGTERM or SIGINT is 23, and a failure in
// the command's own work is 24.
package sbomcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

const (
	// sbomFile is the name of the SBOM in the temp directory.
	sbomFile = "sbom.json"

	// The Job gives the controller ten seconds beyond its endpoint
	// deadlines (uploadSBOMTimeout and uploadLookupTimeout) to reply.
	uploadTimeout = 5*time.Minute + 10*time.Second
	lookupTimeout = time.Minute + 10*time.Second

	// maxRetryDelay is the longest wait between upload or lookup attempts.
	maxRetryDelay = 30 * time.Second
)

// Run runs the sbom command with the arguments after its name and returns its exit code.
func Run(ctx context.Context, engine scanner.Engine, args []string) int {
	return int(newCommand(engine).run(ctx, args))
}

// command is the sbom command with what it needs from its process, which
// a test replaces.
type command struct {
	engine scanner.Engine

	// getenv reads an environment variable.
	getenv func(string) string

	euid int

	// stderr is where the result is logged.
	stderr io.Writer

	// withDeadline returns a context that ends after the time the
	// command has.
	withDeadline func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)

	// wait waits before the next try of a call that failed.
	// The first try is attempt 1.
	wait func(ctx context.Context, attempt int) error

	// setMemoryLimit sets the Go memory limit of the process.
	setMemoryLimit func(limit int64)
}

// newCommand returns the command with the settings of the current process.
func newCommand(engine scanner.Engine) *command {
	return &command{
		engine:         engine,
		getenv:         os.Getenv,
		euid:           os.Geteuid(),
		stderr:         os.Stderr,
		withDeadline:   context.WithTimeout,
		wait:           wait,
		setMemoryLimit: func(limit int64) { debug.SetMemoryLimit(limit) },
	}
}

// wait waits before the next try: one second after the first, then twice
// as long each time, up to maxRetryDelay.
func wait(ctx context.Context, attempt int) error {
	delay := maxRetryDelay
	if attempt < 6 {
		delay = time.Second << (attempt - 1)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// run runs the command and reports how it ended.
func (c *command) run(ctx context.Context, args []string) scanner.ExitCode {
	// Uploads and Java lookups go directly to the controller even when
	// the process environment specifies a proxy.
	direct := http.DefaultTransport.(*http.Transport).Clone()
	direct.Proxy = nil
	defer direct.CloseIdleConnections()
	opts, err := c.parse(args, direct)
	if err != nil {
		return c.report(opts.messagePath, scanner.ExitUsage, err.Error(), "")
	}
	size, note, err := c.execute(ctx, opts)
	if err != nil {
		return c.report(opts.messagePath, exitCode(err), err.Error(), "")
	}
	return c.report(opts.messagePath, scanner.ExitOK,
		fmt.Sprintf("the SBOM of %s for %s is uploaded, %d bytes compressed", opts.image, opts.platform, size), note)
}

// execute returns the size of the uploaded SBOM and any note about closed directories.
func (c *command) execute(ctx context.Context, opts options) (int64, string, error) {
	if opts.memoryLimit > 0 {
		c.setMemoryLimit(opts.memoryLimit / 5 * 4)
	}

	signalCtx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := c.withDeadline(signalCtx, opts.deadline)
	defer cancel()

	note, err := checkMount(ctx, opts.imageDir)
	if err != nil {
		return 0, "", interrupted(ctx, opts, "checking the mounted image", err)
	}
	req := scanner.SBOMRequest{
		Image:       opts.image,
		Platform:    opts.platform,
		Root:        opts.imageDir,
		TempDir:     opts.tempDir,
		Output:      filepath.Join(opts.tempDir, sbomFile),
		Parallelism: runtime.GOMAXPROCS(0),
	}
	if err := c.createSBOM(ctx, opts.api, req); err != nil {
		return 0, "", interrupted(ctx, opts, "making the SBOM", err)
	}

	compressed, size, err := compress(ctx, req.Output)
	if err != nil {
		return 0, "", interrupted(ctx, opts, "compressing the SBOM", err)
	}
	if err := c.upload(ctx, opts, compressed, size); err != nil {
		return 0, "", err
	}
	return size, note, nil
}

// createSBOM runs the engine and collects outstanding Java lookup errors
// before accepting its SBOM.
func (c *command) createSBOM(ctx context.Context, api *client.Client, req scanner.SBOMRequest) error {
	// The error of a lookup is kept here, since an engine may log it and
	// go on, and an SBOM made without the answers lacks packages.
	var mu sync.Mutex
	var lookupErr error
	var lookupCancelled bool
	var lookups sync.RWMutex
	if _, ok := c.engine.(scanner.JavaIndexer); ok {
		req.JavaLookup = func(lookupCtx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
			lookups.RLock()
			defer lookups.RUnlock()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// End with the command even if the engine detached its context.
			lookupCtx, cancel := context.WithCancel(lookupCtx)
			defer cancel()
			defer context.AfterFunc(ctx, cancel)()
			answers, err := c.lookupJava(lookupCtx, api, queries)
			if err != nil {
				mu.Lock()
				if lookupCtx.Err() != nil && ctx.Err() == nil && retryable(err) {
					lookupCancelled = true
				} else {
					lookupErr = errors.Join(lookupErr, err)
				}
				mu.Unlock()
			}
			return answers, err
		}
	}

	// A file that is there already is not the SBOM of this run, and it
	// must not be taken for it when the engine writes none.
	if err := os.Remove(req.Output); err != nil && !errors.Is(err, os.ErrNotExist) {
		return failf(scanner.ExitInternal, "failed to remove what is at the path of the SBOM: %w", err)
	}

	done := make(chan error, 1)
	go func() { done <- c.engine.CreateSBOM(ctx, req) }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err == nil || ctx.Err() != nil {
		lookups.Lock()
		defer lookups.Unlock()
	}

	mu.Lock()
	defer mu.Unlock()
	if lookupErr != nil {
		return failf(scanner.ExitJavaLookupFailed, "a lookup of Java archives failed: %w", lookupErr)
	}
	if err != nil {
		return failf(scanner.ExitSBOMFailed, "the engine failed to make the SBOM: %w", err)
	}
	if lookupCancelled {
		return failf(scanner.ExitJavaLookupFailed, "the engine cancelled a lookup of Java archives")
	}
	if info, err := os.Stat(req.Output); err != nil || info.Size() == 0 {
		return failf(scanner.ExitSBOMFailed, "the engine wrote no SBOM")
	}
	return nil
}

// lookupJava retries a batch with the upload backoff until it gets an
// answer, is refused for good, or its context ends.
func (c *command) lookupJava(ctx context.Context, api *client.Client, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
	for attempt := 1; ; attempt++ {
		try, cancel := context.WithTimeout(ctx, lookupTimeout)
		answers, err := api.LookupJava(try, queries)
		cancel()
		if err == nil {
			return answers, nil
		}
		if !retryable(err) || ctx.Err() != nil || c.wait(ctx, attempt) != nil {
			return nil, err
		}
	}
}

// compress compresses the SBOM next to itself and removes it, which makes
// room in the temp directory. It returns the path and the size of the
// compressed file. It stops when the context ends, with its error.
func compress(ctx context.Context, sbomPath string) (string, int64, error) {
	src, err := os.Open(sbomPath)
	if err != nil {
		return "", 0, failf(scanner.ExitInternal, "failed to open the SBOM: %w", err)
	}
	defer src.Close()
	compressed := sbomPath + ".zst"
	dst, err := os.Create(compressed)
	if err != nil {
		return "", 0, failf(scanner.ExitInternal, "failed to create the compressed SBOM: %w", err)
	}
	defer dst.Close()

	if err := store.Compress(dst, &contextReader{ctx: ctx, reader: src}); err != nil {
		return "", 0, failf(scanner.ExitInternal, "failed to compress the SBOM: %w", err)
	}
	info, err := dst.Stat()
	if err != nil {
		return "", 0, failf(scanner.ExitInternal, "failed to compress the SBOM: %w", err)
	}
	if err := dst.Close(); err != nil {
		return "", 0, failf(scanner.ExitInternal, "failed to compress the SBOM: %w", err)
	}
	_ = os.Remove(sbomPath)
	return compressed, info.Size(), nil
}

// contextReader is a reader that fails once its context has ended, so
// that a long copy from it stops.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

// Read reads from the reader unless the context has ended.
func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// upload sends the compressed SBOM until it is acknowledged, refused for
// good, or the context ends.
func (c *command) upload(ctx context.Context, opts options, path string, size int64) error {
	info := c.engine.Info()
	target := client.Upload{
		Image:    scanner.ImageKey{Digest: opts.digest, Platform: opts.platform},
		Engine:   info.Name,
		Revision: info.SBOMRevision,
		Root:     c.euid == 0,
		Size:     size,
	}

	for attempt := 1; ; attempt++ {
		try, cancel := context.WithTimeout(ctx, uploadTimeout)
		err := put(try, opts.api, target, path)
		cancel()
		if err == nil {
			return nil
		}
		if !retryable(err) {
			return failf(scanner.ExitUploadRefused, "the upload of the SBOM was refused: %w", err)
		}
		if ctx.Err() == nil && c.wait(ctx, attempt) == nil {
			continue
		}
		if expired(ctx) {
			return failf(scanner.ExitUploadFailed,
				"the SBOM was made and no upload was acknowledged before the deadline of %s, after %d tries: %w",
				opts.deadline, attempt, err)
		}
		return failf(scanner.ExitTerminated,
			"terminated by a signal while uploading the SBOM, after %d tries: %w", attempt, err)
	}
}

// put sends the file once.
func put(ctx context.Context, api *client.Client, target client.Upload, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return api.PutSBOM(ctx, target, file)
}

// retryable says whether a call that failed can work when it is made
// again: it got no answer, or the answer says that the other side cannot
// take the call now.
func retryable(err error) bool {
	// A missing token file is a transport failure; the kubelet can replace it.
	// A missing local SBOM, on the other hand, cannot be uploaded on a retry.
	if _, ok := errors.AsType[*url.Error](err); ok {
		return true
	}
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	var apiErr *client.Error
	if !errors.As(err, &apiErr) {
		return true
	}
	switch apiErr.StatusCode {
	case 408, 429:
		return true
	case 507:
		// A full volume is not emptied within the deadline of a Job.
		return false
	}
	return apiErr.StatusCode >= 500
}
