// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package sbomcmd is the sbom command of a scanner program, which an SBOM
// Job runs: it makes the SBOM of one image for one platform with the
// engine of the program and uploads it to the controller.
//
// The command works in this order, and ends at the first step that fails:
//
//  1. It sets the Go memory limit to 80% of the memory limit of the
//     container.
//  2. It reads the mounted registry certificate and proxy Secrets when
//     configured. If either is missing or unusable, it exits with
//     Credentials before making any request.
//  3. It gets the registry credentials of the Job: the identity of the
//     cloud, through the Flux libraries, and the mounted pull secrets,
//     matched to the image as the kubelet matches them.
//  4. It reads the manifest of the image, with each credential in turn
//     until the registry accepts one. A registry that takes none of them
//     is tried without. In an index it looks for the image of the
//     platform, also in an index that the index holds.
//  5. It ends at once when four times the size of the config and of the
//     compressed layers is over the limit of the temp directory: a pull
//     that cannot finish is not started. Sizes that cannot be true,
//     negative ones and ones that add up to more than a number holds, are
//     an error of the registry.
//  6. It has the engine make the SBOM in the temp directory, with the
//     credential that worked and the number of CPUs of the container. A
//     file that is at the path of the SBOM already is removed first. A
//     missing manifest means the image was not found; a missing layer
//     after that manifest was read is a retryable registry error. Java
//     lookups retry temporary errors until the command ends, with the
//     same waits as the upload.
//  7. It compresses the SBOM and uploads it, and tries again until the
//     upload is acknowledged with a 201, refused for good, or the
//     deadline passes.
//
// A registry is called as go-containerregistry calls it, which is how
// Flux calls it: over HTTPS, with plain HTTP as the fallback for a
// registry that is localhost, a name that ends in .localhost, a loopback
// address or a private address (10.0.0.0/8, 172.16.0.0/12,
// 192.168.0.0/16).
//
// The deadline is the command's own, a little earlier than the one of the
// pod, so that the command is the one to say why it gave up. Every way of
// giving up has an exit code of its own, a scanner.ExitCode, and writes a
// scanner.TerminationMessage as JSON to the termination message path and
// to the standard error. A registry or proxy can echo credentials in its
// error. The command replaces registry passwords, tokens and encoded
// credentials, and the proxy username, password and Basic credential,
// with *** in these messages. They retain the host and error details.
// A value of fewer than four characters is left as it is: replacing it
// would cut up the words of a message and show the value by where the
// stars are. On SIGTERM and SIGINT the command exits with
// scanner.ExitTerminated: a command that exits 0 while its pod is evicted
// leaves a Job that is complete with no SBOM.
//
// The Job and the command use the flag names from package scanner. Each
// flag has an environment variable that is used when the flag is not given:
//
//	--image                     SBOM_IMAGE                     the image, as repository@digest
//	--platform                  SBOM_PLATFORM                  the platform, as os/arch
//	--upload-url                SBOM_UPLOAD_URL                the URL of the controller's upload port
//	--temp-dir                  SBOM_TEMP_DIR                  the directory to work in, the temp directory of the system when not set
//	--temp-limit                SBOM_TEMP_LIMIT                the size limit of the temp directory, such as 12Gi
//	--memory-limit              SBOM_MEMORY_LIMIT              the memory limit of the container, such as 2Gi
//	--deadline                  SBOM_DEADLINE                  the time the command has, 14m when not set
//	--provider                  SBOM_PROVIDER                  the cloud to get registry credentials from: aws, azure, gcp or generic for none
//	--pull-secrets-dir          SBOM_PULL_SECRETS_DIR          the directory the pull secrets are mounted in
//	--registry-cert-dir         SBOM_REGISTRY_CERT_DIR         the directory the registry certificate Secret is mounted in
//	--registry-proxy-dir        SBOM_REGISTRY_PROXY_DIR        the directory the registry proxy Secret is mounted in
//	--termination-message-path  SBOM_TERMINATION_MESSAGE_PATH  the file the result is written to, /dev/termination-log when not set
//
// The sizes are Kubernetes quantities, so a Job can pass its own resource
// limits as they are written. The pull secrets directory holds one
// directory per secret, each with the .dockerconfigjson or the .dockercfg
// file of the secret. The secrets are tried in the order of their names.
//
// The registry certificate directory holds ca.crt, a pair of tls.crt and
// tls.key, or both. The registry proxy directory holds address and may
// also hold username, password and noProxy. The cloud login uses these
// settings too, reaching the node's metadata address directly. Uploads
// and Java lookups connect directly with the system's trust settings.
//
// The upload URL is the address of the two routes that a Job uses, which
// the controller passes on to the scanner: PUT /v1/sboms/... and POST
// /v1/java/lookups, as the server package documents them.
package sbomcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

const (
	// sbomFile is the name of the SBOM in the temp directory.
	sbomFile = "sbom.json"

	// tempFactor is the room the pull of an image is taken to need in the
	// temp directory, as a multiple of the size of its config and of its
	// compressed layers.
	tempFactor = 4

	// The Job gives the controller ten seconds beyond its endpoint
	// deadlines (uploadSBOMTimeout and uploadLookupTimeout) to reply.
	uploadTimeout = 5*time.Minute + 10*time.Second
	lookupTimeout = time.Minute + 10*time.Second

	// maxRetryDelay is the longest wait between upload or lookup attempts.
	maxRetryDelay = 30 * time.Second
)

// Run runs the sbom command with the engine of a scanner program and
// returns its exit code, a scanner.ExitCode. The version is the one of the
// program, which the command gives a registry in its User-Agent. The args
// are the arguments after the name of the command. The main function of the
// program exits with the code.
func Run(ctx context.Context, engine scanner.Engine, version string, args []string) int {
	return int(newCommand(engine, version).run(ctx, args))
}

// command is the sbom command with what it needs from its process, which
// a test replaces.
type command struct {
	engine scanner.Engine

	// userAgent is what the command calls itself to a registry.
	userAgent string

	// getenv reads an environment variable.
	getenv func(string) string

	// stderr is where the result is logged.
	stderr io.Writer

	// cloudCredentials returns the credentials that a cloud provider
	// gives the Job for a repository, or nil when the repository is not
	// in a registry of that provider.
	cloudCredentials func(ctx context.Context, provider, repository string) (authn.Authenticator, error)

	// remoteOptions are added to the options of every call to the registry.
	remoteOptions []remote.Option

	// withDeadline returns a context that ends after the time the
	// command has.
	withDeadline func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)

	// wait waits before the next try of a call that failed.
	// The first try is attempt 1.
	wait func(ctx context.Context, attempt int) error

	// setMemoryLimit sets the Go memory limit of the process.
	setMemoryLimit func(limit int64)

	// secrets holds the registry and proxy credentials to redact from messages.
	secrets []string
}

// newCommand returns the command as a scanner program of the version runs
// it.
func newCommand(engine scanner.Engine, version string) *command {
	return &command{
		engine:           engine,
		userAgent:        scanner.UserAgentFor(version),
		getenv:           os.Getenv,
		stderr:           os.Stderr,
		cloudCredentials: cloudCredentials,
		withDeadline:     context.WithTimeout,
		wait:             wait,
		setMemoryLimit:   func(limit int64) { debug.SetMemoryLimit(limit) },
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
	c.secrets = nil
	// Uploads and Java lookups go directly to the controller, even if the
	// registry proxy is also in the environment.
	direct := http.DefaultTransport.(*http.Transport).Clone()
	direct.Proxy = nil
	defer direct.CloseIdleConnections()
	opts, err := c.parse(args, &http.Client{Transport: direct})
	if err != nil {
		return c.report(opts.messagePath, scanner.ExitUsage, err.Error())
	}
	size, err := c.execute(ctx, opts)
	if err != nil {
		return c.report(opts.messagePath, exitCode(err), err.Error())
	}
	return c.report(opts.messagePath, scanner.ExitOK,
		fmt.Sprintf("the SBOM of %s for %s is uploaded, %d bytes compressed", opts.image, opts.platform, size))
}

// execute does the work of the command and returns the size of the
// compressed SBOM that it uploaded.
func (c *command) execute(ctx context.Context, opts options) (int64, error) {
	if opts.memoryLimit > 0 {
		c.setMemoryLimit(opts.memoryLimit / 5 * 4)
	}

	signalCtx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	ctx, cancel := c.withDeadline(signalCtx, opts.deadline)
	defer cancel()

	req := scanner.SBOMRequest{
		Image:       opts.image,
		Platform:    opts.platform,
		TempDir:     opts.tempDir,
		Output:      filepath.Join(opts.tempDir, sbomFile),
		Parallelism: runtime.GOMAXPROCS(0),
	}
	if err := c.configureRegistry(opts, &req); err != nil {
		return 0, failf(scanner.ExitCredentials, "%w", err)
	}
	if req.Transport != nil {
		// Cloud clients and stereoscope clone the process default. The
		// controller client already has its own direct transport.
		http.DefaultTransport = req.Transport
		defer req.Transport.CloseIdleConnections()
	}
	candidates, err := c.credentials(ctx, opts)
	if err != nil {
		return 0, interrupted(ctx, opts, "getting the registry credentials", err)
	}
	manifest, err := c.readManifest(ctx, opts, candidates, req.Transport)
	if err != nil {
		return 0, interrupted(ctx, opts, "reading the manifest of the image", err)
	}
	// The product cannot overflow: readManifest refuses such sizes.
	if need := manifest.size * tempFactor; opts.tempLimit > 0 && need > opts.tempLimit {
		return 0, failf(scanner.ExitImageTooLarge,
			"the config and the layers of the image are %d bytes in the registry and pulling them is taken to need %d times that, "+
				"which is over the limit of the temp directory of %d bytes",
			manifest.size, tempFactor, opts.tempLimit)
	}

	req.Auth = manifest.auth
	if err := c.createSBOM(ctx, opts.api, req); err != nil {
		return 0, interrupted(ctx, opts, "making the SBOM", err)
	}

	compressed, size, err := compress(ctx, req.Output)
	if err != nil {
		return 0, interrupted(ctx, opts, "compressing the SBOM", err)
	}
	if err := c.upload(ctx, opts, compressed, size); err != nil {
		return 0, err
	}
	return size, nil
}

// createSBOM keeps lookup errors separate from registry and local errors.
// A lookup cancelled by the engine fails the SBOM only if the engine
// would otherwise report success.
// Before accepting an SBOM it collects errors from outstanding lookups.
// When the command ends it waits only for those lookups, not the engine.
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
		return layerFailure(err)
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

// upload sends the compressed SBOM until the upload is acknowledged or
// refused for good, or until the context ends. The pull is the costly
// part, and it is done by now: a finished SBOM is not thrown away over an
// upload that fails. Each try ends shortly after the endpoint's time limit.
func (c *command) upload(ctx context.Context, opts options, path string, size int64) error {
	info := c.engine.Info()
	target := client.Upload{
		Image:    scanner.ImageKey{Digest: opts.digest, Platform: opts.platform},
		Engine:   info.Name,
		Revision: info.SBOMRevision,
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
