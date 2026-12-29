// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

var (
	linuxArm64 = scanner.Platform{OS: "linux", Arch: "arm64"}
	ctx        = context.Background()
)

// job is an SBOM Job in a test: the command with a made-up engine, an
// in-process registry to pull from and a real scanner to upload to, which
// stands for the controller that passes the two routes of a Job on.
type job struct {
	t *testing.T

	// engine is the engine of the Job, which is not the scanner's: the
	// two run in two pods.
	engine *fake.Engine

	cmd     *command
	scanner *fake.Scanner

	// registryHost is the address of the registry, and intercept can
	// answer a request to the registry in its place.
	registryHost string
	registry     http.Handler
	intercept    func(w http.ResponseWriter, r *http.Request) bool

	// logins are the user:password pairs that the registry takes.
	// With none, the registry takes everyone.
	logins []string

	// uploadURL is where the Job uploads, the scanner unless a test
	// puts a server in front of it.
	uploadURL string

	tempDir     string
	messagePath string
	stderr      bytes.Buffer
	env         map[string]string

	// mu guards the fields below, which the command writes from its
	// goroutines.
	mu          sync.Mutex
	expire      func()
	deadline    time.Duration
	waits       []int
	onWait      func(ctx context.Context, attempt int)
	memoryLimit int64
	requests    []scanner.SBOMRequest
}

// newJob returns a Job with its registry and its scanner.
func newJob(t *testing.T, opts ...fake.Option) *job {
	t.Helper()
	dir := t.TempDir()
	j := &job{
		t:           t,
		engine:      fake.NewEngine(filepath.Join(dir, "no-database")),
		scanner:     fake.Start(t, opts...),
		tempDir:     filepath.Join(dir, "tmp"),
		messagePath: filepath.Join(dir, "termination-log"),
		env:         map[string]string{},
	}
	j.uploadURL = j.scanner.URL
	if err := os.Mkdir(j.tempDir, 0o755); err != nil {
		t.Fatal(err)
	}

	images := registry.New()
	registryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if j.intercept != nil && j.intercept(w, r) {
			return
		}
		if len(j.logins) > 0 {
			user, password, _ := r.BasicAuth()
			if !slices.Contains(j.logins, user+":"+password) {
				w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`))
				return
			}
		}
		images.ServeHTTP(w, r)
	}))
	t.Cleanup(registryServer.Close)
	j.registry = registryServer.Config.Handler
	j.registryHost = strings.TrimPrefix(registryServer.URL, "http://")

	j.engine.OnCreateSBOM(func(_ context.Context, req scanner.SBOMRequest) error {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.requests = append(j.requests, req)
		return nil
	})
	j.cmd = newCommand(j.engine, "1.2.3")
	j.cmd.getenv = func(key string) string { return j.env[key] }
	j.cmd.stderr = &j.stderr
	j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) {
		return nil, errors.New("the test has no cloud")
	}
	// A failed call to the registry is not tried again after a delay.
	j.cmd.remoteOptions = []remote.Option{remote.WithRetryBackoff(remote.Backoff{Duration: time.Millisecond, Factor: 1, Steps: 1})}
	j.cmd.withDeadline = func(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		deadlineCtx, cancel := context.WithCancelCause(parent)
		j.mu.Lock()
		defer j.mu.Unlock()
		j.deadline = d
		j.expire = func() { cancel(context.DeadlineExceeded) }
		return deadlineCtx, func() { cancel(context.Canceled) }
	}
	j.cmd.wait = func(ctx context.Context, attempt int) error {
		j.mu.Lock()
		j.waits = append(j.waits, attempt)
		onWait := j.onWait
		j.mu.Unlock()
		if onWait != nil {
			onWait(ctx, attempt)
		}
		return ctx.Err()
	}
	j.cmd.setMemoryLimit = func(limit int64) {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.memoryLimit = limit
	}
	return j
}

// pushImage pushes an image of two layers to the registry and returns
// its reference with its digest, and the size of its config and layers.
func (j *job) pushImage(repository string) (string, int64) {
	j.t.Helper()
	image, err := random.Image(2048, 2)
	if err != nil {
		j.t.Fatal(err)
	}
	digest, err := image.Digest()
	if err != nil {
		j.t.Fatal(err)
	}
	ref, err := name.NewDigest(j.registryHost + "/" + repository + "@" + digest.String())
	if err != nil {
		j.t.Fatal(err)
	}
	if err := remote.Write(ref, image); err != nil {
		j.t.Fatal(err)
	}
	return ref.String(), imageSizeOf(j.t, image)
}

// pushIndex pushes an index with one image per platform and returns its
// reference with the digest of the index, and the size of the config and
// the layers of each of its images in the order of the platforms.
func (j *job) pushIndex(repository string, platforms ...v1.Platform) (string, []int64) {
	j.t.Helper()
	var index v1.ImageIndex = empty.Index
	sizes := make([]int64, 0, len(platforms))
	for i, platform := range platforms {
		image, err := random.Image(int64(1024*(i+1)), 2)
		if err != nil {
			j.t.Fatal(err)
		}
		index = mutate.AppendManifests(index, mutate.IndexAddendum{
			Add:        image,
			Descriptor: v1.Descriptor{Platform: &platform},
		})
		sizes = append(sizes, imageSizeOf(j.t, image))
	}
	digest, err := index.Digest()
	if err != nil {
		j.t.Fatal(err)
	}
	ref, err := name.NewDigest(j.registryHost + "/" + repository + "@" + digest.String())
	if err != nil {
		j.t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, index); err != nil {
		j.t.Fatal(err)
	}
	return ref.String(), sizes
}

// imageSizeOf returns the size of the config and of the layers of an
// image, as its manifest gives them.
func imageSizeOf(t *testing.T, image v1.Image) int64 {
	t.Helper()
	manifest, err := image.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	size := manifest.Config.Size
	for _, layer := range manifest.Layers {
		size += layer.Size
	}
	return size
}

// run runs the command for an image, with more arguments after the ones
// every Job has, and returns its exit code and its termination message.
func (j *job) run(image string, args ...string) (scanner.ExitCode, scanner.TerminationMessage) {
	j.t.Helper()
	return j.runArgs(append([]string{
		"--image", image,
		"--platform", "linux/arm64",
		"--upload-url", j.uploadURL,
		"--temp-dir", j.tempDir,
		"--termination-message-path", j.messagePath,
	}, args...)...)
}

// runArgs runs the command with the given arguments and no others.
func (j *job) runArgs(args ...string) (scanner.ExitCode, scanner.TerminationMessage) {
	j.t.Helper()
	g := NewWithT(j.t)
	j.stderr.Reset()
	_ = os.Remove(j.messagePath)

	// Each Job starts a new process with the original default transport.
	original := http.DefaultTransport
	defer func() {
		if http.DefaultTransport != original {
			http.DefaultTransport = original
		}
	}()
	code := j.cmd.run(ctx, args)

	data, err := os.ReadFile(j.messagePath)
	g.Expect(err).ToNot(HaveOccurred(), "every end of the command writes a termination message")
	g.Expect(len(data)).To(BeNumerically("<", scanner.MaxTerminationMessageSize))
	var message scanner.TerminationMessage
	g.Expect(json.Unmarshal(data, &message)).To(Succeed())
	g.Expect(message.Code).To(Equal(code))
	g.Expect(message.Reason).To(Equal(code.Reason()))
	g.Expect(message.Message).ToNot(BeEmpty())
	g.Expect(j.stderr.String()).To(HavePrefix(string(data)+"\n"), "the same is logged")
	return code, message
}

// lastRequest returns what the engine was last asked to make.
func (j *job) lastRequest() scanner.SBOMRequest {
	j.t.Helper()
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.requests) == 0 {
		j.t.Fatal("the engine was not asked for an SBOM")
	}
	return j.requests[len(j.requests)-1]
}

// stored says whether the scanner has the SBOM of an image.
func (j *job) stored(image string) bool {
	j.t.Helper()
	j.scanner.Wait()
	revisions, err := j.scanner.Store().SBOMRevisions(fake.Key(image, linuxArm64))
	return err == nil && len(revisions) > 0
}

func TestRun_Uploads(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, _ := j.pushImage("valkey/valkey")

	// What the registry is told of who asks.
	var agents []string
	j.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		j.mu.Lock()
		defer j.mu.Unlock()
		agents = append(agents, r.UserAgent())
		return false
	}

	code, message := j.run(image, "--memory-limit", "2Gi", "--temp-limit", "12Gi")
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(message.Reason).To(Equal("Uploaded"))
	g.Expect(message.Message).To(MatchRegexp(`^the SBOM of %s for linux/arm64 is uploaded, \d+ bytes compressed$`, image))
	g.Expect(agents).ToNot(BeEmpty())
	g.Expect(agents).To(HaveEach(HavePrefix("fluxcd-scanner/1.2.3 ")))

	// What the engine got.
	req := j.lastRequest()
	g.Expect(req.Image).To(Equal(image))
	g.Expect(req.Platform).To(Equal(linuxArm64))
	g.Expect(req.Auth).To(Equal(scanner.RegistryAuth{}), "the registry takes everyone")
	g.Expect(req.TempDir).To(Equal(j.tempDir))
	g.Expect(req.Output).To(Equal(filepath.Join(j.tempDir, "sbom.json")))
	g.Expect(req.Parallelism).To(Equal(runtime.GOMAXPROCS(0)), "the CPUs of the container, not of the node")
	g.Expect(req.JavaLookup).To(BeNil(), "the engine has no Java index")
	g.Expect(j.memoryLimit).To(Equal(int64(2<<30) / 5 * 4))
	g.Expect(j.deadline).To(Equal(14 * time.Minute))
	g.Expect(j.waits).To(BeEmpty())

	// What the scanner got: the SBOM under the digest of the reference,
	// scanned.
	j.scanner.Wait()
	result, err := j.scanner.Client.Findings(ctx, fake.Key(image, linuxArm64))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(Equal(fake.Findings(image, linuxArm64, fake.DefaultAdvisories())))

	// The temp directory holds the compressed SBOM only.
	entries, err := os.ReadDir(j.tempDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(entries).To(HaveLen(1))
	g.Expect(entries[0].Name()).To(Equal("sbom.json.zst"))

	// A Job that runs again for the same image uploads again.
	code, _ = j.run(image)
	g.Expect(code).To(Equal(scanner.ExitOK))
	g.Expect(j.memoryLimit).To(Equal(int64(2<<30)/5*4), "no memory limit, none set")
}

func TestRun_Environment(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, _ := j.pushImage("valkey/valkey")
	j.env = map[string]string{
		"SBOM_IMAGE":                    image,
		"SBOM_PLATFORM":                 "linux/arm64",
		"SBOM_UPLOAD_URL":               j.uploadURL,
		"SBOM_TEMP_DIR":                 j.tempDir,
		"SBOM_TEMP_LIMIT":               "12Gi",
		"SBOM_MEMORY_LIMIT":             "1073741824",
		"SBOM_DEADLINE":                 "9m30s",
		"SBOM_PROVIDER":                 "generic",
		"SBOM_TERMINATION_MESSAGE_PATH": j.messagePath,
	}

	code, message := j.runArgs()
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.deadline).To(Equal(9*time.Minute + 30*time.Second))
	g.Expect(j.memoryLimit).To(Equal(int64(858993456)))
	g.Expect(j.stored(image)).To(BeTrue())

	// A flag wins over its variable.
	code, message = j.runArgs("--deadline", "5m", "--platform", "linux/s390x")
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.deadline).To(Equal(5 * time.Minute))
	g.Expect(j.lastRequest().Platform).To(Equal(scanner.Platform{OS: "linux", Arch: "s390x"}))
}

func TestRun_Usage(t *testing.T) {
	j := newJob(t)
	image, _ := j.pushImage("valkey/valkey")
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		args     []string
		env      map[string]string
		wantText string
	}{
		{name: "no image", args: []string{"--image", ""}, wantText: "--image is required"},
		{name: "an image by tag", args: []string{"--image", "docker.io/valkey/valkey:9"}, wantText: "is not an image with its digest"},
		{
			name:     "an image with a digest that has no file name",
			args:     []string{"--image", "docker.io/valkey/valkey@sha384:" + strings.Repeat("0", 96)},
			wantText: "digest is not a sha256 or sha512 digest",
		},
		{name: "no platform", args: []string{"--platform", ""}, wantText: `--platform: platform "" is not written as os/arch`},
		{name: "a platform with a variant", args: []string{"--platform", "linux/arm/v7"}, wantText: "--platform: architecture"},
		{name: "no upload URL", args: []string{"--upload-url", ""}, wantText: "--upload-url: scanner URL"},
		{name: "an upload URL without a scheme", args: []string{"--upload-url", "flux-scanner:9292"}, wantText: "--upload-url"},
		{name: "a temp directory that is not there", args: []string{"--temp-dir", file + "-missing"}, wantText: "is not a directory"},
		{name: "a temp directory that is a file", args: []string{"--temp-dir", file}, wantText: "is not a directory"},
		{name: "a temp limit that is not a quantity", args: []string{"--temp-limit", "large"}, wantText: `--temp-limit: "large" is not a quantity`},
		{name: "a negative memory limit", args: []string{"--memory-limit", "-1Gi"}, wantText: `--memory-limit: "-1Gi" is negative`},
		{name: "no time to work in", args: []string{"--deadline", "0s"}, wantText: "--deadline 0s is not a time to work in"},
		{name: "a deadline that is not a duration", args: []string{"--deadline", "soon"}, wantText: "invalid argument"},
		{name: "a provider that is not known", args: []string{"--provider", "ibm"}, wantText: `--provider "ibm" is not one of aws, azure, gcp or generic`},
		{name: "a flag that is not known", args: []string{"--insecure"}, wantText: "unknown flag: --insecure"},
		{name: "an argument that is not a flag", args: []string{"scan"}, wantText: `the command takes flags only, got "scan"`},
		{name: "a variable that is not valid", env: map[string]string{"SBOM_DEADLINE": "soon"}, wantText: "SBOM_DEADLINE: "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j.env = tt.env
			if tt.env != nil {
				// The flag of the variable is not given.
				code, message := j.runArgs("--image", image, "--platform", "linux/arm64", "--upload-url", j.uploadURL,
					"--temp-dir", j.tempDir, "--termination-message-path", j.messagePath)
				g.Expect(code).To(Equal(scanner.ExitUsage))
				g.Expect(message.Message).To(ContainSubstring(tt.wantText))
				return
			}

			code, message := j.run(image, tt.args...)
			g.Expect(code).To(Equal(scanner.ExitUsage))
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.requests).To(BeEmpty(), "nothing is pulled")
		})
	}
}

// A Job must not start a pull that it cannot finish.
func TestRun_ImageTooLarge(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, size := j.pushImage("valkey/valkey")

	// One byte less than four times the config and the layers.
	code, message := j.run(image, "--temp-limit", fmt.Sprint(size*4-1))
	g.Expect(code).To(Equal(scanner.ExitImageTooLarge))
	g.Expect(message.Reason).To(Equal("ImageTooLarge"))
	g.Expect(message.Message).To(Equal(fmt.Sprintf(
		"the config and the layers of the image are %d bytes in the registry and pulling them is taken to need 4 times that, "+
			"which is over the limit of the temp directory of %d bytes", size, size*4-1)))
	g.Expect(j.requests).To(BeEmpty(), "the image is not pulled")
	g.Expect(j.stored(image)).To(BeFalse())

	code, message = j.run(image, "--temp-limit", fmt.Sprint(size*4))
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
}

// The config of an image is a blob as a layer is, of the size that its
// manifest says. An image of small layers and a config of gigabytes is
// too large as well, and is refused before its config is read.
func TestRun_ConfigTooLarge(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	manifest := func(configSize string) string {
		return `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
			`"config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":` + configSize + `,` +
			`"digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},` +
			`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":1024,` +
			`"digest":"sha256:88a0bd7f3e80aa11bb22cc33dd44ee55ff66778899aabbccddeeff0011223344"}]}`
	}
	var blobs atomic.Int32
	j.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/blobs/") {
			blobs.Add(1)
		}
		return false
	}

	// 8 GiB of config and 1 KiB of layers, with a temp directory of 1 GiB.
	image := j.pushManifest("valkey/valkey", "application/vnd.oci.image.manifest.v1+json", manifest("8589934592"))
	code, message := j.run(image, "--temp-limit", "1Gi")

	g.Expect(code).To(Equal(scanner.ExitImageTooLarge), message.Message)
	g.Expect(message.Message).To(HavePrefix("the config and the layers of the image are 8589935616 bytes in the registry"))
	g.Expect(j.requests).To(BeEmpty(), "the image is not pulled")
	g.Expect(blobs.Load()).To(BeZero(), "no blob is read")

	// The same layers with a config of 2 bytes fit.
	image = j.pushManifest("valkey/valkey", "application/vnd.oci.image.manifest.v1+json", manifest("2"))
	code, message = j.run(image, "--temp-limit", "1Gi")
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
}

// The digest of a pod is often the one of an index. The SBOM is of the
// image for the platform, under the digest of the index.
func TestRun_Index(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, sizes := j.pushIndex("nubis-weather/nubis",
		v1.Platform{OS: "linux", Architecture: "amd64"},
		v1.Platform{OS: "linux", Architecture: "arm64"},
		v1.Platform{OS: "unknown", Architecture: "unknown"},
	)

	// The size check counts the layers of the platform of the Job.
	code, message := j.run(image, "--temp-limit", fmt.Sprint(sizes[1]*4))
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.stored(image)).To(BeTrue())
	code, _ = j.run(image, "--temp-limit", fmt.Sprint(sizes[1]*4-1))
	g.Expect(code).To(Equal(scanner.ExitImageTooLarge))
	code, _ = j.run(image, "--platform", "linux/amd64", "--temp-limit", fmt.Sprint(sizes[0]*4))
	g.Expect(code).To(Equal(scanner.ExitOK))

	code, message = j.run(image, "--platform", "linux/riscv64")
	g.Expect(code).To(Equal(scanner.ExitNoSuchPlatform))
	g.Expect(message.Message).To(Equal(image + " has no manifest for linux/riscv64"))

	// Two variants of one architecture: the larger one counts, since
	// a node does not say which it runs.
	image, sizes = j.pushIndex("zipkin/zipkin",
		v1.Platform{OS: "linux", Architecture: "arm", Variant: "v6"},
		v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"},
	)
	code, _ = j.run(image, "--platform", "linux/arm", "--temp-limit", fmt.Sprint(sizes[1]*4-1))
	g.Expect(code).To(Equal(scanner.ExitImageTooLarge))
	code, _ = j.run(image, "--platform", "linux/arm", "--temp-limit", fmt.Sprint(sizes[1]*4))
	g.Expect(code).To(Equal(scanner.ExitOK))
}

// The errors of the registry, each with its exit code.
func TestRun_RegistryErrors(t *testing.T) {
	answer := func(status int, body string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return true
		}
	}
	onManifest := func(handle func(http.ResponseWriter, *http.Request) bool) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			return strings.Contains(r.URL.Path, "/manifests/") && handle(w, r)
		}
	}

	tests := []struct {
		name      string
		image     func(j *job, pushed string) string
		intercept func(http.ResponseWriter, *http.Request) bool
		wantCode  scanner.ExitCode
		wantText  string
	}{
		{
			name: "the image is not in the registry",
			image: func(j *job, _ string) string {
				return j.registryHost + "/valkey/valkey@sha256:" + strings.Repeat("0", 64)
			},
			wantCode: scanner.ExitImageNotFound,
			wantText: "the registry does not have ",
		},
		{
			name: "the repository is not in the registry",
			image: func(_ *job, pushed string) string {
				return strings.Replace(pushed, "valkey/valkey", "valkey/missing", 1)
			},
			wantCode: scanner.ExitImageNotFound,
			wantText: "NAME_UNKNOWN",
		},
		{
			name: "the registry limits the rate",
			intercept: onManifest(answer(http.StatusTooManyRequests,
				`{"errors":[{"code":"TOOMANYREQUESTS","message":"You have reached your unauthenticated pull rate limit"}]}`)),
			wantCode: scanner.ExitRegistryRateLimited,
			wantText: "You have reached your unauthenticated pull rate limit",
		},
		{
			name:      "the registry fails",
			intercept: answer(http.StatusInternalServerError, `{"errors":[{"code":"UNKNOWN","message":"storage backend is down"}]}`),
			wantCode:  scanner.ExitRegistryError,
			wantText:  "failed to read the manifest of ",
		},
		{
			name:      "the registry refuses everyone",
			intercept: onManifest(answer(http.StatusForbidden, `{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}`)),
			wantCode:  scanner.ExitRegistryUnauthorized,
			wantText:  "with no credentials: ",
		},
		{
			name:      "the manifest cannot be read",
			intercept: onManifest(answer(http.StatusOK, `{"schemaVersion":`)),
			wantCode:  scanner.ExitRegistryError,
			wantText:  "failed to read the manifest of ",
		},
		{
			name:     "the registry cannot be reached",
			image:    func(*job, string) string { return "127.0.0.1:1/valkey/valkey@sha256:" + strings.Repeat("0", 64) },
			wantCode: scanner.ExitRegistryError,
			wantText: "connection refused",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			image, _ := j.pushImage("valkey/valkey")
			if tt.image != nil {
				image = tt.image(j, image)
			}
			j.intercept = tt.intercept

			code, message := j.run(image)
			g.Expect(code).To(Equal(tt.wantCode), message.Message)
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.requests).To(BeEmpty(), "the engine is not started")
			g.Expect(j.waits).To(BeEmpty())
		})
	}
}

// writeSecret writes a pull secret as the kubelet mounts it.
func writeSecret(t *testing.T, dir, secretName, key, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, secretName), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, secretName, key), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The pull secrets of the Job are matched to the image as the kubelet
// matches them, and each one that matches is tried in turn.
func TestRun_PullSecrets(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, _ := j.pushImage("team-a/valkey")
	j.logins = []string{"scanner:right", "robot:token"}
	secrets := t.TempDir()

	// No secret: the registry refuses the Job.
	code, message := j.run(image, "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitRegistryUnauthorized))
	g.Expect(message.Message).To(HavePrefix("the registry refused access to " + image + ": with no credentials: "))
	g.Expect(j.requests).To(BeEmpty())

	// A secret of another registry, and one with a password that is not
	// valid any more.
	writeSecret(t, secrets, "a-other", ".dockerconfigjson", `{"auths":{"ghcr.io":{"username":"scanner","password":"right"}}}`)
	writeSecret(t, secrets, "b-old", ".dockerconfigjson",
		fmt.Sprintf(`{"auths":{%q:{"username":"scanner","password":"wrong"}}}`, j.registryHost))
	code, message = j.run(image, "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitRegistryUnauthorized))
	g.Expect(message.Message).To(ContainSubstring("with pull secret b-old: "))
	g.Expect(message.Message).To(ContainSubstring("; with no credentials: "))
	g.Expect(message.Message).ToNot(ContainSubstring("a-other"))

	// A second secret for the same registry, of the older type and for a
	// path of the registry: it is tried after the first.
	writeSecret(t, secrets, "c-team", ".dockercfg",
		fmt.Sprintf(`{%q:{"username":"scanner","password":"right"}}`, j.registryHost+"/team-a"))
	// What the kubelet keeps next to the mounted secrets.
	g.Expect(os.Mkdir(filepath.Join(secrets, "..2026_12_28_10_00_00.123456789"), 0o755)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(secrets, "README"), nil, 0o644)).To(Succeed())

	code, message = j.run(image, "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.lastRequest().Auth).To(Equal(scanner.RegistryAuth{Username: "scanner", Password: "right"}),
		"the engine pulls with the credential that the registry took")
	g.Expect(j.stored(image)).To(BeTrue())

	// The path of that secret does not cover another team's image.
	other := j.pushPrivateImage("team-b/valkey")
	code, _ = j.run(other, "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitRegistryUnauthorized))

	// A secret that holds the two values as one.
	writeSecret(t, secrets, "d-robot", ".dockerconfigjson",
		fmt.Sprintf(`{"auths":{%q:{"auth":"cm9ib3Q6dG9rZW4="}}}`, "http://"+j.registryHost))
	code, message = j.run(other, "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.lastRequest().Auth).To(Equal(scanner.RegistryAuth{Username: "robot", Password: "token"}))
}

// pushPrivateImage pushes an image to a registry that asks for a login.
func (j *job) pushPrivateImage(repository string) string {
	j.t.Helper()
	logins := j.logins
	j.logins = nil
	defer func() { j.logins = logins }()
	image, _ := j.pushImage(repository)
	return image
}

func TestRun_PullSecretsUnreadable(t *testing.T) {
	tests := []struct {
		name     string
		secrets  func(t *testing.T, dir string) string
		wantText string
	}{
		{
			name:     "the directory is not there",
			secrets:  func(_ *testing.T, dir string) string { return filepath.Join(dir, "missing") },
			wantText: "failed to read the pull secrets: ",
		},
		{
			name: "a secret without its file",
			secrets: func(t *testing.T, dir string) string {
				writeSecret(t, dir, "regcred", "config.json", `{}`)
				return dir
			},
			wantText: "pull secret regcred has no .dockerconfigjson and no .dockercfg file",
		},
		{
			name: "a secret that is not JSON",
			secrets: func(t *testing.T, dir string) string {
				writeSecret(t, dir, "regcred", ".dockerconfigjson", `auths:`)
				return dir
			},
			wantText: "pull secret regcred cannot be read: ",
		},
		{
			name: "a secret whose file is a directory",
			secrets: func(t *testing.T, dir string) string {
				if err := os.MkdirAll(filepath.Join(dir, "regcred", ".dockerconfigjson"), 0o755); err != nil {
					t.Fatal(err)
				}
				return dir
			},
			wantText: "pull secret regcred cannot be read: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			image, _ := j.pushImage("valkey/valkey")

			code, message := j.run(image, "--pull-secrets-dir", tt.secrets(t, t.TempDir()))
			g.Expect(code).To(Equal(scanner.ExitCredentials))
			g.Expect(message.Reason).To(Equal("Credentials"))
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.requests).To(BeEmpty())
		})
	}
}

// failingAuthenticator is a credential that the cloud does not give.
type failingAuthenticator struct{}

func (failingAuthenticator) Authorization() (*authn.AuthConfig, error) {
	return nil, errors.New("AccessDenied: not authorized to perform sts:AssumeRoleWithWebIdentity")
}

// The identity of a cloud comes first, through the Flux libraries.
func TestRun_CloudCredentials(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, _ := j.pushImage("valkey/valkey")
	j.logins = []string{"AWS:token-of-the-cloud", "scanner:right"}
	secrets := t.TempDir()
	writeSecret(t, secrets, "regcred", ".dockerconfigjson",
		fmt.Sprintf(`{"auths":{%q:{"username":"scanner","password":"right"}}}`, j.registryHost))

	var asked []string
	j.cmd.cloudCredentials = func(_ context.Context, provider, repository string) (authn.Authenticator, error) {
		asked = append(asked, provider+" "+repository)
		return authn.FromConfig(authn.AuthConfig{Username: "AWS", Password: "token-of-the-cloud"}), nil
	}
	code, message := j.run(image, "--provider", "aws", "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(asked).To(Equal([]string{"aws " + j.registryHost + "/valkey/valkey"}))
	g.Expect(j.lastRequest().Auth).To(Equal(scanner.RegistryAuth{Username: "AWS", Password: "token-of-the-cloud"}))

	// The generic provider asks no cloud.
	asked = nil
	code, _ = j.run(image, "--provider", "generic", "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitOK))
	g.Expect(asked).To(BeEmpty())

	// A token that the registry refuses: the pull secret is next.
	j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) {
		return authn.FromConfig(authn.AuthConfig{RegistryToken: "expired"}), nil
	}
	code, message = j.run(image, "--provider", "gcp", "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.lastRequest().Auth).To(Equal(scanner.RegistryAuth{Username: "scanner", Password: "right"}))
	code, message = j.run(image, "--provider", "gcp")
	g.Expect(code).To(Equal(scanner.ExitRegistryUnauthorized))
	g.Expect(message.Message).To(ContainSubstring("with the identity of gcp: "))

	// An image that is not in a registry of the cloud.
	j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) { return nil, nil }
	code, _ = j.run(image, "--provider", "azure", "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitOK))

	// The cloud refuses the identity of the Job.
	j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) {
		return failingAuthenticator{}, nil
	}
	requests := len(j.requests)
	code, message = j.run(image, "--provider", "aws", "--pull-secrets-dir", secrets)
	g.Expect(code).To(Equal(scanner.ExitCredentials))
	g.Expect(message.Message).To(Equal("failed to get the registry credentials from the identity of aws: " +
		"AccessDenied: not authorized to perform sts:AssumeRoleWithWebIdentity"))
	g.Expect(j.requests).To(HaveLen(requests))

	j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) {
		return nil, errors.New("no such provider")
	}
	code, message = j.run(image, "--provider", "aws")
	g.Expect(code).To(Equal(scanner.ExitCredentials))
	g.Expect(message.Message).To(Equal("failed to get the registry credentials of aws: no such provider"))
}

// The Flux libraries, as far as they go without a cloud.
func TestCloudCredentials(t *testing.T) {
	tests := []struct {
		name       string
		provider   string
		repository string
		want       OmegaMatcher
		wantErr    bool
	}{
		{name: "ECR", provider: "aws", repository: "123456789012.dkr.ecr.eu-west-1.amazonaws.com/valkey", want: Not(BeNil())},
		{name: "a public image on AWS", provider: "aws", repository: "index.docker.io/valkey/valkey", want: BeNil()},
		{name: "ACR", provider: "azure", repository: "scanner.azurecr.io/valkey", want: Not(BeNil())},
		{name: "another registry on Azure", provider: "azure", repository: "ghcr.io/nubis-weather/nubis", want: BeNil()},
		{name: "Artifact Registry", provider: "gcp", repository: "europe-west4-docker.pkg.dev/project/repo/valkey", want: Not(BeNil())},
		{name: "another registry on GCP", provider: "gcp", repository: "registry.k8s.io/pause", want: BeNil()},
		{name: "a provider that is not known", provider: "ibm", repository: "icr.io/valkey", want: BeNil(), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			authenticator, err := cloudCredentials(ctx, tt.provider, tt.repository)
			if tt.wantErr {
				g.Expect(err).To(HaveOccurred())
			} else {
				g.Expect(err).ToNot(HaveOccurred())
			}
			// The cloud is asked when the credentials are used, not here.
			g.Expect(authenticator).To(tt.want)
		})
	}
}

// TestAuthenticator checks every credential field separately.
func TestAuthenticator(t *testing.T) {
	tests := []struct {
		name string
		auth scanner.RegistryAuth
		want authn.AuthConfig
	}{
		{name: "none"},
		{name: "user and password", auth: scanner.RegistryAuth{Username: "u", Password: "p"}, want: authn.AuthConfig{Username: "u", Password: "p"}},
		{name: "identity token", auth: scanner.RegistryAuth{IdentityToken: "identity"}, want: authn.AuthConfig{IdentityToken: "identity"}},
		{name: "registry token", auth: scanner.RegistryAuth{RegistryToken: "registry"}, want: authn.AuthConfig{RegistryToken: "registry"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			config, err := Authenticator(tt.auth).Authorization()
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(config).To(HaveValue(Equal(tt.want)))
		})
	}
}

func TestRegistryAuth(t *testing.T) {
	tests := []struct {
		name   string
		config authn.AuthConfig
		want   scanner.RegistryAuth
	}{
		{name: "none"},
		{
			name:   "user and password",
			config: authn.AuthConfig{Username: "scanner", Password: "pass:word"},
			want:   scanner.RegistryAuth{Username: "scanner", Password: "pass:word"},
		},
		{
			name:   "the two as one value",
			config: authn.AuthConfig{Auth: "c2Nhbm5lcjpwYXNzOndvcmQ="},
			want:   scanner.RegistryAuth{Username: "scanner", Password: "pass:word"},
		},
		{name: "a value that is not base64", config: authn.AuthConfig{Auth: "scanner:password"}},
		{name: "an identity token", config: authn.AuthConfig{IdentityToken: "refresh"}, want: scanner.RegistryAuth{IdentityToken: "refresh"}},
		{name: "a registry token", config: authn.AuthConfig{RegistryToken: "bearer"}, want: scanner.RegistryAuth{RegistryToken: "bearer"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(registryAuth(tt.config)).To(Equal(tt.want))
		})
	}
}

// The manifest succeeds; the engine then reports a wrapped error while
// pulling or unpacking the layers.
func TestRun_LayerErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		code scanner.ExitCode
	}{
		{"unauthorized", &transport.Error{StatusCode: 401}, scanner.ExitRegistryUnauthorized},
		{"forbidden", &transport.Error{StatusCode: 403}, scanner.ExitRegistryUnauthorized},
		{"missing blob", &transport.Error{
			StatusCode: 404,
			Request:    httptest.NewRequest(http.MethodGet, "https://registry.example.com/v2/demo/blobs/sha256:1234", nil),
			Errors:     []transport.Diagnostic{{Code: transport.BlobUnknownErrorCode, Message: "layer was removed"}},
		}, scanner.ExitRegistryError},
		{"rate limited", &transport.Error{StatusCode: 429}, scanner.ExitRegistryRateLimited},
		{"unavailable", &transport.Error{StatusCode: 503}, scanner.ExitRegistryError},
		{"DNS", &net.DNSError{Name: "registry.example.com", Err: "no answer"}, scanner.ExitRegistryError},
		{"refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, scanner.ExitRegistryError},
		{"reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, scanner.ExitRegistryError},
		{"HTTP EOF", &url.Error{Op: "Get", URL: "https://registry.example.com", Err: io.EOF}, scanner.ExitRegistryError},
		{"full disk", &os.PathError{Op: "write", Path: "layer", Err: syscall.ENOSPC}, scanner.ExitSBOMFailed},
		{"bad URL in a package", &url.Error{Op: "parse", URL: "https://bad%url", Err: url.EscapeError("%ur")}, scanner.ExitSBOMFailed},
		{"truncated archive", io.ErrUnexpectedEOF, scanner.ExitSBOMFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			image, _ := j.pushImage("valkey/valkey")
			j.engine.OnCreateSBOM(func(context.Context, scanner.SBOMRequest) error {
				return fmt.Errorf("reading layer: %w", tt.err)
			})
			dir := t.TempDir()
			writeSecret(t, dir, "", "address", "http://proxy.example.com")
			code, message := j.run(image, "--registry-proxy-dir", dir)
			g.Expect(code).To(Equal(tt.code), message.Message)
			g.Expect(message.Message).To(ContainSubstring("reading layer: " + tt.err.Error()))
			g.Expect(j.stored(image)).To(BeFalse())
		})
	}
}

// The body marks transport errors without hiding their causes from the
// registry client. EOF and cancellation keep their original meanings.
func TestRegistryBody(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tt := range []struct {
		name   string
		ctx    context.Context
		cause  error
		marked bool
	}{
		{"end of body", ctx, io.EOF, false},
		{"short body", ctx, io.ErrUnexpectedEOF, true},
		{"closed stream", ctx, &net.OpError{Op: "read", Err: net.ErrClosed}, true},
		{"cancelled request", cancelled, io.ErrUnexpectedEOF, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			body := registryBody{ReadCloser: io.NopCloser(iotest.ErrReader(tt.cause)), ctx: tt.ctx}
			_, err := body.Read(make([]byte, 1))
			var marked *registryReadError
			g.Expect(errors.As(err, &marked)).To(Equal(tt.marked))
			g.Expect(errors.Is(err, tt.cause)).To(BeTrue())
			if op, ok := tt.cause.(*net.OpError); ok {
				var got *net.OpError
				g.Expect(errors.As(err, &got)).To(BeTrue())
				g.Expect(got).To(BeIdenticalTo(op))
			}
		})
	}
}

func TestRun_SBOMFails(t *testing.T) {
	t.Run("the engine fails", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		j.engine.OnCreateSBOM(func(context.Context, scanner.SBOMRequest) error {
			return errors.New("failed to fetch layer sha256:88a0bd7f: unexpected EOF")
		})

		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitSBOMFailed))
		g.Expect(message.Message).To(Equal("the engine failed to make the SBOM: failed to fetch layer sha256:88a0bd7f: unexpected EOF"))
		g.Expect(j.stored(image)).To(BeFalse())
	})

	t.Run("a long error is cut and stays JSON", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		long := strings.Repeat(`cataloger "java" failed: "\u00e9\n" `, 2000)
		j.engine.OnCreateSBOM(func(context.Context, scanner.SBOMRequest) error {
			return errors.New(long + "no space left on device")
		})

		// The size and the JSON are checked by run.
		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitSBOMFailed))
		g.Expect(len(message.Message)).To(BeNumerically(">", 1000))
		g.Expect(message.Message).To(HavePrefix("the engine failed to make the SBOM: cataloger"), "the step that failed")
		g.Expect(message.Message).To(HaveSuffix("no space left on device"), "and the cause")
		g.Expect(message.Message).To(ContainSubstring(" ... "))
	})

	t.Run("the temp directory cannot be written to", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		g.Expect(os.Mkdir(filepath.Join(j.tempDir, "sbom.json.zst"), 0o755)).To(Succeed())

		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitInternal))
		g.Expect(message.Reason).To(Equal("Internal"))
		g.Expect(message.Message).To(ContainSubstring("failed to create the compressed SBOM"))
	})
}

// noSBOMEngine is an engine that says it made an SBOM and wrote none.
type noSBOMEngine struct{ scanner.Engine }

func (noSBOMEngine) CreateSBOM(context.Context, scanner.SBOMRequest) error { return nil }

// javaJob returns a Job whose engine needs the Java index of the scanner.
func javaJob(t *testing.T) *job {
	t.Helper()
	j := newJob(t, fake.WithJavaIndex())
	j.cmd.engine = fake.JavaEngine{Engine: j.engine}
	return j
}

// The Java lookups of a Job go where its upload goes.
func TestRun_JavaLookups(t *testing.T) {
	g := NewWithT(t)
	j := javaJob(t)
	image, _ := j.pushImage("zipkin/zipkin")
	g.Expect(j.scanner.Engine.PublishJavaIndex("java-2", j.scanner.Clock.Now(), map[string]scanner.JavaAnswer{
		fake.JarSHA1(image): {GroupID: "io.zipkin", ArtifactID: "zipkin-server", Version: "3.4.1"},
	})).To(Succeed())
	g.Expect(j.scanner.Engine.PublishDatabase("db-2", j.scanner.Clock.Now(), fake.Advisory{
		Package: "zipkin-server", ID: "CVE-2026-0100", Severity: fluxcdv1.SeverityHigh, State: scanner.FixStateNotFixed,
	})).To(Succeed())
	j.scanner.Update()

	code, message := j.run(image)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.lastRequest().JavaLookup).ToNot(BeNil())

	// The SBOM has the package that only the index could name.
	j.scanner.Wait()
	result, err := j.scanner.Client.Findings(ctx, fake.Key(image, linuxArm64))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(1))
	g.Expect(result.Findings[0].PURL).To(Equal("pkg:maven/io.zipkin/zipkin-server@3.4.1"))
}

// A lookup that gets no answer must fail the Job: an SBOM made without
// the answers lacks packages, and it would be stored as if it were whole.
func TestRun_JavaLookupFails(t *testing.T) {
	tests := []struct {
		name string
		// status is what the lookups are answered with, and failures the
		// number of lookups that get it. Zero is all of them.
		status   int
		failures int
		// swallow makes the engine go on after a lookup that failed.
		swallow   bool
		wantCode  scanner.ExitCode
		wantWaits []int
		wantText  string
	}{
		{
			name:      "the deadline passes while the controller is down",
			status:    http.StatusBadGateway,
			wantCode:  scanner.ExitDeadlineExceeded,
			wantWaits: []int{1, 2, 3, 4},
			wantText:  "a lookup of Java archives failed: scanner answered 502",
		},
		{
			name:     "the engine goes on without the answers",
			status:   http.StatusForbidden,
			swallow:  true,
			wantCode: scanner.ExitJavaLookupFailed,
			wantText: "a lookup of Java archives failed: scanner answered 403",
		},
		{
			name:      "the Job stops during a lookup",
			status:    http.StatusServiceUnavailable,
			wantCode:  scanner.ExitTerminated,
			wantWaits: []int{1, 2, 3, 4},
			wantText:  "terminated by a signal while making the SBOM: a lookup of Java archives failed: scanner answered 503",
		},
		{
			name:      "the fifth try is answered",
			status:    http.StatusServiceUnavailable,
			failures:  4,
			wantCode:  scanner.ExitOK,
			wantWaits: []int{1, 2, 3, 4},
		},
		{
			name:     "the lookup is refused",
			status:   http.StatusBadRequest,
			wantCode: scanner.ExitJavaLookupFailed,
			wantText: "a lookup of Java archives failed: scanner answered 400",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := javaJob(t)
			image, _ := j.pushImage("zipkin/zipkin")
			if tt.swallow {
				j.cmd.engine = swallowingEngine{JavaEngine: fake.JavaEngine{Engine: j.engine}}
			}
			lookups := 0
			controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/java/lookups" {
					lookups++
					if tt.failures == 0 || lookups <= tt.failures {
						http.Error(w, "the scanner does not answer", tt.status)
						return
					}
				}
				j.scanner.Server().Handler().ServeHTTP(w, r)
			}))
			defer controller.Close()
			j.uploadURL = controller.URL

			j.onWait = func(ctx context.Context, attempt int) {
				if attempt != 4 {
					return
				}
				switch tt.wantCode {
				case scanner.ExitDeadlineExceeded:
					j.expire()
				case scanner.ExitTerminated:
					if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
						panic(err)
					}
					<-ctx.Done()
				}
			}
			code, message := j.run(image)
			g.Expect(code).To(Equal(tt.wantCode), message.Message)
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.waits).To(Equal(tt.wantWaits))
			g.Expect(j.stored(image)).To(Equal(tt.wantCode == scanner.ExitOK), "an SBOM without its Java packages is not uploaded")
		})
	}
}

// A layer failure can cancel another layer's Java lookup during its backoff.
// If the engine instead writes an SBOM, the missing answer still fails the Job.
func TestRun_EngineCancelsLookup(t *testing.T) {
	for _, tt := range []struct {
		name      string
		engineErr error
		want      scanner.ExitCode
	}{
		{"another layer is rate limited", &transport.Error{StatusCode: 429}, scanner.ExitRegistryRateLimited},
		{"the engine writes an incomplete SBOM", nil, scanner.ExitJavaLookupFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := javaJob(t)
			image, _ := j.pushImage("zipkin/zipkin")
			var lookups atomic.Int32
			controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/java/lookups" && lookups.Add(1) == 1 {
					http.Error(w, "scanner unavailable", http.StatusBadGateway)
					return
				}
				j.scanner.Server().Handler().ServeHTTP(w, r)
			}))
			t.Cleanup(controller.Close)
			j.uploadURL = controller.URL
			j.engine.OnCreateSBOM(func(ctx context.Context, req scanner.SBOMRequest) error {
				layerCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				j.onWait = func(context.Context, int) { cancel() }
				_, err := req.JavaLookup(layerCtx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(image)}})
				if err == nil {
					return errors.New("expected the lookup to fail")
				}
				return tt.engineErr
			})
			code, message := j.run(image)
			g.Expect(code).To(Equal(tt.want), message.Message)
			g.Expect(j.waits).To(Equal([]int{1}))
			g.Expect(j.stored(image)).To(BeFalse())
		})
	}
}

// attemptTransport lets the virtual clock expire a request without a socket.
type attemptTransport func(*http.Request) (*http.Response, error)

// RoundTrip delegates the request to the test.
func (f attemptTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// A stuck attempt on either route times out and is retried while the
// command still has time. The second upload sends the file from the start.
func TestControllerAttemptDeadlines(t *testing.T) {
	for _, lookup := range []bool{false, true} {
		route := "upload"
		want := 5*time.Minute + 10*time.Second
		if lookup {
			route, want = "lookup", time.Minute+10*time.Second
		}
		t.Run(route, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := NewWithT(t)
				commandCtx, cancel := context.WithTimeout(t.Context(), 14*time.Minute)
				defer cancel()
				attempts := 0
				api, err := client.New("http://controller", &http.Client{Transport: attemptTransport(func(req *http.Request) (*http.Response, error) {
					attempts++
					deadline, ok := req.Context().Deadline()
					g.Expect(ok).To(BeTrue())
					g.Expect(time.Until(deadline)).To(Equal(want))
					defer req.Body.Close()
					if attempts == 1 {
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
					status := http.StatusOK
					if !lookup {
						g.Expect(io.ReadAll(req.Body)).To(Equal([]byte("compressed")))
						status = http.StatusCreated
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"answers":[]}`))}, nil
				})})
				g.Expect(err).NotTo(HaveOccurred())
				cmd := newCommand(fake.NewEngine(t.TempDir()), "test")
				start := time.Now()
				if lookup {
					_, err = cmd.lookupJava(commandCtx, api, nil)
				} else {
					path := filepath.Join(t.TempDir(), "upload")
					g.Expect(os.WriteFile(path, []byte("compressed"), 0o600)).To(Succeed())
					err = cmd.upload(commandCtx, options{api: api, digest: "sha256:" + strings.Repeat("1", 64), platform: linuxArm64}, path, 10)
				}
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(attempts).To(Equal(2))
				g.Expect(time.Since(start)).To(Equal(want + time.Second))
				g.Expect(commandCtx.Err()).NotTo(HaveOccurred())
			})
		})
	}
}

// swallowingEngine is an engine that logs a failed lookup and goes on,
// as Trivy does.
type swallowingEngine struct{ fake.JavaEngine }

func (e swallowingEngine) CreateSBOM(ctx context.Context, req scanner.SBOMRequest) error {
	lookup := req.JavaLookup
	req.JavaLookup = func(ctx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
		if _, err := lookup(ctx, queries); err != nil {
			return make([]scanner.JavaAnswer, len(queries)), nil
		}
		return lookup(ctx, queries)
	}
	return e.JavaEngine.CreateSBOM(ctx, req)
}

// A finished SBOM is not thrown away over an upload that fails: the
// command tries again until its deadline.
func TestRun_UploadRetries(t *testing.T) {
	tests := []struct {
		name string
		// fail answers the first uploads in place of the scanner.
		fail func(w http.ResponseWriter, attempt int) bool
		// expireAt is the try after which the deadline passes.
		expireAt  int
		wantCode  scanner.ExitCode
		wantWaits []int
		wantText  string
	}{
		{
			name: "the controller is restarting",
			fail: func(w http.ResponseWriter, attempt int) bool {
				if attempt > 2 {
					return false
				}
				hijacker, _ := w.(http.Hijacker)
				conn, _, _ := hijacker.Hijack()
				_ = conn.Close()
				return true
			},
			wantCode:  scanner.ExitOK,
			wantWaits: []int{1, 2},
		},
		{
			name: "the scanner is not there yet",
			fail: func(w http.ResponseWriter, attempt int) bool {
				if attempt > 3 {
					return false
				}
				http.Error(w, "no healthy upstream", http.StatusServiceUnavailable)
				return true
			},
			wantCode:  scanner.ExitOK,
			wantWaits: []int{1, 2, 3},
		},
		{
			name: "no upload is acknowledged before the deadline",
			fail: func(w http.ResponseWriter, _ int) bool {
				http.Error(w, "no healthy upstream", http.StatusServiceUnavailable)
				return true
			},
			expireAt:  4,
			wantCode:  scanner.ExitUploadFailed,
			wantWaits: []int{1, 2, 3, 4},
			wantText: "the SBOM was made and no upload was acknowledged before the deadline of 14m0s, after 4 tries: " +
				"scanner answered 503: no healthy upstream",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			image, _ := j.pushImage("valkey/valkey")
			uploads := 0
			controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				uploads++
				if tt.fail(w, uploads) {
					return
				}
				j.scanner.Server().Handler().ServeHTTP(w, r)
			}))
			defer controller.Close()
			j.uploadURL = controller.URL
			j.onWait = func(_ context.Context, attempt int) {
				if attempt == tt.expireAt {
					j.expire()
				}
			}

			code, message := j.run(image)
			g.Expect(code).To(Equal(tt.wantCode), message.Message)
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.waits).To(Equal(tt.wantWaits))
			g.Expect(j.requests).To(HaveLen(1), "the SBOM is made once")
			g.Expect(j.stored(image)).To(Equal(tt.wantCode == scanner.ExitOK))
		})
	}
}

// An upload that the scanner refuses for good is not tried again.
func TestRun_UploadRefused(t *testing.T) {
	// available is what the volume of the scanner has left, in bytes.
	var available atomic.Int64
	available.Store(1 << 30)
	tests := []struct {
		name    string
		scanner func(o *server.Options)
		// started is called once the scanner runs.
		started  func()
		engine   scanner.EngineInfo
		wantText string
	}{
		{
			name:     "the scanner is of a newer SBOM revision",
			engine:   scanner.EngineInfo{Name: "fake", Version: "0.9.0", SBOMRevision: 2},
			wantText: "scanner answered 409 EngineMismatch",
		},
		{
			name:     "the scanner is of another engine",
			engine:   scanner.EngineInfo{Name: "other", Version: "1.0.0", SBOMRevision: 1},
			wantText: "scanner answered 409 EngineMismatch",
		},
		{
			name:     "the SBOM is over the limit of an upload",
			scanner:  func(o *server.Options) { o.MaxUploadSize = 16 },
			wantText: "scanner answered 413 TooLarge",
		},
		{
			// The volume fills once the scanner has its database: there
			// is no download without room for it.
			name: "the volume of the scanner is full",
			scanner: func(o *server.Options) {
				o.VolumeUsage = func() (store.Usage, error) {
					return store.Usage{Capacity: 1 << 30, Available: available.Load()}, nil
				}
			},
			started:  func() { available.Store(1 << 20) },
			wantText: "scanner answered 507 VolumeFull",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var opts []fake.Option
			if tt.scanner != nil {
				opts = append(opts, fake.WithServerOptions(tt.scanner))
			}
			j := newJob(t, opts...)
			if tt.started != nil {
				tt.started()
			}
			image, _ := j.pushImage("valkey/valkey")
			if tt.engine.Name != "" {
				j.engine.SetInfo(tt.engine)
			}

			code, message := j.run(image)
			g.Expect(code).To(Equal(scanner.ExitUploadRefused), message.Message)
			g.Expect(message.Reason).To(Equal("UploadRefused"))
			g.Expect(message.Message).To(HavePrefix("the upload of the SBOM was refused: "))
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.waits).To(BeEmpty(), "it is not tried again")
			g.Expect(j.stored(image)).To(BeFalse())
		})
	}
}

// The deadline of the command is its own, and it says in which step it
// passed.
func TestRun_Deadline(t *testing.T) {
	// The wait for the cloud ends with the context. What ended the
	// command is reported, and not that the credentials are at fault.
	t.Run("while the cloud is asked for credentials", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		j.cmd.cloudCredentials = func(ctx context.Context, _, _ string) (authn.Authenticator, error) {
			j.expire()
			<-ctx.Done()
			return nil, fmt.Errorf("failed to get a token: %w", ctx.Err())
		}

		code, message := j.run(image, "--provider", "aws")
		g.Expect(code).To(Equal(scanner.ExitDeadlineExceeded))
		g.Expect(message.Message).To(Equal("the deadline of 14m0s passed while getting the registry credentials"))
	})

	t.Run("while the manifest is read", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		j.intercept = func(http.ResponseWriter, *http.Request) bool {
			j.expire()
			return false
		}

		code, message := j.run(image, "--deadline", "9m")
		g.Expect(code).To(Equal(scanner.ExitDeadlineExceeded))
		g.Expect(message.Message).To(Equal("the deadline of 9m0s passed while reading the manifest of the image"))
	})

	t.Run("while the engine works, which is not waited for", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		stuck := make(chan struct{})
		t.Cleanup(func() { close(stuck) })
		j.engine.OnCreateSBOM(func(context.Context, scanner.SBOMRequest) error {
			j.expire()
			// An engine that does not look at its context.
			<-stuck
			return nil
		})

		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitDeadlineExceeded))
		g.Expect(message.Reason).To(Equal("DeadlineExceeded"))
		g.Expect(message.Message).To(Equal("the deadline of 14m0s passed while making the SBOM"))
		g.Expect(j.stored(image)).To(BeFalse())
	})
}

// On SIGTERM the command exits non-zero. A command that exits 0 while
// its pod is evicted leaves a Job that is complete with no SBOM.
func TestRun_Terminated(t *testing.T) {
	terminate := func(ctx context.Context) {
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			panic(err)
		}
		<-ctx.Done()
	}

	t.Run("while the cloud is asked for credentials", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		j.cmd.cloudCredentials = func(ctx context.Context, _, _ string) (authn.Authenticator, error) {
			terminate(ctx)
			return nil, fmt.Errorf("failed to get a token: %w", ctx.Err())
		}

		code, message := j.run(image, "--provider", "aws")
		g.Expect(code).To(Equal(scanner.ExitTerminated))
		g.Expect(message.Reason).To(Equal("Terminated"))
		g.Expect(message.Message).To(Equal("terminated by a signal while getting the registry credentials"))
		g.Expect(j.requests).To(BeEmpty())

		// Credentials that the cloud refuses are still their own error.
		j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) {
			return nil, errors.New("the identity of the pod has no role")
		}
		code, message = j.run(image, "--provider", "aws")
		g.Expect(code).To(Equal(scanner.ExitCredentials))
		g.Expect(message.Message).To(ContainSubstring("the identity of the pod has no role"))
	})

	t.Run("while the engine works", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		j.engine.OnCreateSBOM(func(ctx context.Context, _ scanner.SBOMRequest) error {
			terminate(ctx)
			return ctx.Err()
		})

		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitTerminated))
		g.Expect(message.Reason).To(Equal("Terminated"))
		g.Expect(message.Message).To(Equal("terminated by a signal while making the SBOM"))
		g.Expect(j.stored(image)).To(BeFalse())
	})

	t.Run("while the upload is tried again", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("valkey/valkey")
		controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "no healthy upstream", http.StatusServiceUnavailable)
		}))
		defer controller.Close()
		j.uploadURL = controller.URL
		j.onWait = func(ctx context.Context, attempt int) {
			if attempt == 2 {
				terminate(ctx)
			}
		}

		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitTerminated))
		g.Expect(message.Message).To(HavePrefix("terminated by a signal while uploading the SBOM, after 2 tries: "))
	})
}

// The command as a scanner program calls it.
func TestRun(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	messagePath := filepath.Join(dir, "termination-log")
	engine := fake.NewEngine(dir)

	code := Run(ctx, engine, "1.2.3", []string{"--termination-message-path", messagePath})
	g.Expect(code).To(Equal(10))
	g.Expect(os.ReadFile(messagePath)).To(MatchJSON(`{"code":10,"reason":"Usage","message":"--image is required"}`))

	// A termination message that cannot be written does not change the
	// exit code.
	code = Run(ctx, engine, "1.2.3", []string{"--termination-message-path", filepath.Join(dir, "missing", "log")})
	g.Expect(code).To(Equal(10))

	// The deadline of the command as it is in a Job: a time, which has
	// passed here before the registry is asked.
	code = Run(ctx, engine, "1.2.3", []string{
		"--image", "127.0.0.1:1/valkey/valkey@sha256:" + strings.Repeat("0", 64),
		"--platform", "linux/arm64",
		"--upload-url", "http://127.0.0.1:1",
		"--temp-dir", dir,
		"--deadline", "1ns",
		"--termination-message-path", messagePath,
	})
	g.Expect(code).To(Equal(22))
	g.Expect(os.ReadFile(messagePath)).To(MatchJSON(
		`{"code":22,"reason":"DeadlineExceeded","message":"the deadline of 1ns passed while reading the manifest of the image"}`))
}

func TestExitCode(t *testing.T) {
	g := NewWithT(t)
	err := failf(scanner.ExitImageNotFound, "the registry does not have it: %w", os.ErrNotExist)
	g.Expect(exitCode(err)).To(Equal(scanner.ExitImageNotFound))
	g.Expect(exitCode(fmt.Errorf("reading the manifest: %w", err))).To(Equal(scanner.ExitImageNotFound))
	g.Expect(err).To(MatchError(os.ErrNotExist))
	g.Expect(exitCode(os.ErrNotExist)).To(Equal(scanner.ExitInternal), "an error without a code is the command's own")
}

// The wait between two tries grows and ends with the context.
func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := NewWithT(t)
		for i, seconds := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
			start := time.Now()
			g.Expect(wait(ctx, i+1)).To(Succeed())
			g.Expect(time.Since(start)).To(Equal(seconds*time.Second), "attempt %d", i+1)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		g.Expect(wait(cancelled, 1)).To(MatchError(context.Canceled))
	})
}

func TestRetryable(t *testing.T) {
	g := NewWithT(t)
	g.Expect(retryable(errors.New("connection refused"))).To(BeTrue())
	g.Expect(retryable(fmt.Errorf("open: %w", os.ErrNotExist))).To(BeFalse())
	for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests} {
		g.Expect(retryable(&client.Error{StatusCode: status})).To(BeTrue(), "HTTP %d", status)
	}
}

// A registry can repeat what it was sent in its error, and the error goes
// to the log of the pod and to its termination message, which the
// controller copies to the status of an object. No credential value that
// the command holds is in either.
func TestRun_CredentialsNotReported(t *testing.T) {
	// The registry of this test says what it was sent, as it was sent
	// and decoded.
	echo := func(j *job) {
		j.intercept = func(w http.ResponseWriter, r *http.Request) bool {
			user, password, ok := r.BasicAuth()
			authorization := r.Header.Get("Authorization")
			if authorization == "" || (ok && slices.Contains(j.logins, user+":"+password)) {
				return false
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{
				"code":    "UNAUTHORIZED",
				"message": fmt.Sprintf("no access for %s with password %s (Authorization: %s)", user, password, authorization),
			}}})
			return true
		}
	}

	tests := []struct {
		name string
		// config is the Docker config of the pull secret, with the
		// address of the registry in place of the verb.
		config string
		// secrets are the values that must not be reported.
		secrets []string
		// kept is what the message still says.
		kept string
	}{
		{
			name:    "a password",
			config:  `{"auths":{%q:{"username":"scanner","password":"p4ss-of-2026"}}}`,
			secrets: []string{"p4ss-of-2026", base64.StdEncoding.EncodeToString([]byte("scanner:p4ss-of-2026"))},
			kept:    "no access for scanner with password *** (Authorization: Basic ***)",
		},
		{
			name:    "a user and a password as one value",
			config:  `{"auths":{%q:{"auth":"cm9ib3Q6dDBrZW4tb2YtMjAyNg=="}}}`,
			secrets: []string{"t0ken-of-2026", "cm9ib3Q6dDBrZW4tb2YtMjAyNg=="},
			kept:    "no access for robot with password *** (Authorization: Basic ***)",
		},
		{
			name:    "a registry token",
			config:  `{"auths":{%q:{"registrytoken":"eyJhbGciOiJSUzI1NiJ9.registry-token"}}}`,
			secrets: []string{"eyJhbGciOiJSUzI1NiJ9.registry-token"},
			kept:    "(Authorization: Bearer ***)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			image, _ := j.pushImage("team-a/valkey")
			j.logins = []string{"scanner:right"}
			echo(j)
			secrets := t.TempDir()
			writeSecret(t, secrets, "pull", ".dockerconfigjson", fmt.Sprintf(tt.config, j.registryHost))

			code, message := j.run(image, "--pull-secrets-dir", secrets)

			g.Expect(code).To(Equal(scanner.ExitRegistryUnauthorized))
			g.Expect(message.Message).To(ContainSubstring("with pull secret pull: "))
			g.Expect(message.Message).To(ContainSubstring(tt.kept))
			for _, secret := range tt.secrets {
				g.Expect(message.Message).ToNot(ContainSubstring(secret))
				g.Expect(j.stderr.String()).ToNot(ContainSubstring(secret))
			}
		})
	}

	t.Run("the credentials of a run do not stay for the next", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		image, _ := j.pushImage("team-a/valkey")
		j.logins = []string{"scanner:right"}
		echo(j)
		secrets := t.TempDir()
		writeSecret(t, secrets, "pull", ".dockerconfigjson",
			fmt.Sprintf(`{"auths":{%q:{"username":"scanner","password":"missing"}}}`, j.registryHost))
		code, _ := j.run(image, "--pull-secrets-dir", secrets)
		g.Expect(code).To(Equal(scanner.ExitRegistryUnauthorized))

		code, message := j.run("docker.io/missing/image")
		g.Expect(code).To(Equal(scanner.ExitUsage))
		g.Expect(message.Message).To(ContainSubstring("missing"))
	})
}

func TestRedact(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		secrets []string
		want    string
	}{
		{name: "no secrets", text: "unauthorized", want: "unauthorized"},
		{name: "one secret, twice", text: "user:s3cret, s3cret", secrets: []string{"s3cret"}, want: "user:***, ***"},
		{name: "an empty value", text: "unauthorized", secrets: []string{""}, want: "unauthorized"},
		{name: "a short value", text: "the old password", secrets: []string{"old"}, want: "the old password"},
		{
			name:    "a value that starts with another",
			text:    "sent token-2026-long and token-2026",
			secrets: []string{"token-2026", "token-2026-long"},
			want:    "sent *** and ***",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			secrets := slices.Clone(tt.secrets)
			g.Expect(scanner.Redact(tt.text, tt.secrets)).To(Equal(tt.want))
			g.Expect(tt.secrets).To(Equal(secrets), "the list of the caller is not sorted")
		})
	}
}

// pushManifest pushes a manifest as it is, without the layers it names,
// and returns its reference with its digest.
func (j *job) pushManifest(repository, mediaType, manifest string) string {
	j.t.Helper()
	digest := "sha256:" + fmt.Sprintf("%x", sha256.Sum256([]byte(manifest)))
	manifestURL := "http://" + j.registryHost + "/v2/" + repository + "/manifests/" + digest
	req, err := http.NewRequest(http.MethodPut, manifestURL, strings.NewReader(manifest))
	if err != nil {
		j.t.Fatal(err)
	}
	req.Header.Set("Content-Type", mediaType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		j.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		j.t.Fatalf("the registry answered %d to the manifest", resp.StatusCode)
	}
	return j.registryHost + "/" + repository + "@" + digest
}

// The sizes of a manifest are what its publisher says. Sizes that are
// negative or that add up to more than a number can hold would pass for
// a small image, and the pull would fill the node.
func TestRun_ImpossibleSizes(t *testing.T) {
	layer := func(size string) string { return `{"size":` + size + `}` }
	tests := []struct {
		name   string
		config string
		layers []string
		valid  bool
	}{
		{name: "a negative size", config: "2", layers: []string{layer("1024"), layer("-1")}},
		{name: "sizes that cancel each other out", config: "2", layers: []string{layer("-9223372036854775807"), layer("9223372036854775807")}},
		{name: "a sum that overflows", config: "2", layers: []string{layer("9223372036854775807"), layer("9223372036854775807")}},
		{name: "a product that overflows", config: "2", layers: []string{layer("2305843009213693952")}},
		{name: "a config of a negative size", config: "-1", layers: []string{layer("1024")}},
		{name: "a config that cancels the layers out", config: "-1024", layers: []string{layer("1024")}},
		{name: "a config that makes the sum overflow", config: "9223372036854775807", layers: []string{layer("1024")}},
		{name: "a config that makes the product overflow", config: "3", layers: []string{layer("2305843009213693948"), layer("1")}},
		{name: "the largest sizes that can be true", config: "2", layers: []string{layer("2305843009213693948"), layer("1")}, valid: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			raw := `{"config":{"size":` + tt.config + `},"layers":[` + strings.Join(tt.layers, ",") + `]}`
			size, err := manifestSize([]byte(raw))
			if tt.valid {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(size).To(Equal(int64(math.MaxInt64 / 4)))
			} else {
				g.Expect(err).To(MatchError(errImpossibleSizes))
			}
		})
	}

	g := NewWithT(t)
	j := newJob(t)
	image := j.pushManifest("valkey/valkey", "application/vnd.oci.image.manifest.v1+json",
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"size":-1},"layers":[]}`)
	code, message := j.run(image)
	g.Expect(code).To(Equal(scanner.ExitRegistryError))
	g.Expect(message.Message).To(Equal("the manifest of the image has sizes that cannot be true"))
	g.Expect(j.requests).To(BeEmpty(), "the image is not pulled")
}

// An index can hold an index. Each entry is read as what its media type
// says it is: an index that is read as an image has no layers, and its
// image would pass the size check at zero bytes.
func TestRun_NestedIndex(t *testing.T) {
	arm64 := v1.Platform{OS: "linux", Architecture: "arm64"}
	// nest returns an index that holds the given index and nothing else.
	nest := func(inner v1.ImageIndex, platform *v1.Platform) v1.ImageIndex {
		return mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: inner, Descriptor: v1.Descriptor{Platform: platform}})
	}
	// leaf returns an index with one image for a platform, and the size
	// of the config and the layers of the image.
	leaf := func(t *testing.T, platform v1.Platform) (v1.ImageIndex, int64) {
		t.Helper()
		image, err := random.Image(4096, 2)
		if err != nil {
			t.Fatal(err)
		}
		return mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
			Add:        image,
			Descriptor: v1.Descriptor{Platform: &platform},
		}), imageSizeOf(t, image)
	}
	push := func(t *testing.T, j *job, index v1.ImageIndex) string {
		t.Helper()
		digest, err := index.Digest()
		if err != nil {
			t.Fatal(err)
		}
		ref, err := name.NewDigest(j.registryHost + "/nubis-weather/nubis@" + digest.String())
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.WriteIndex(ref, index); err != nil {
			t.Fatal(err)
		}
		return ref.String()
	}

	t.Run("the layers of an image in an index in an index are counted", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		inner, size := leaf(t, arm64)
		image := push(t, j, nest(nest(inner, nil), nil))

		code, message := j.run(image, "--temp-limit", fmt.Sprint(size*4-1))
		g.Expect(code).To(Equal(scanner.ExitImageTooLarge), message.Message)
		g.Expect(message.Message).To(ContainSubstring(fmt.Sprintf("the config and the layers of the image are %d bytes in the registry", size)))

		code, message = j.run(image, "--temp-limit", fmt.Sprint(size*4))
		g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	})

	t.Run("an index of the platform is searched", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		inner, size := leaf(t, arm64)
		image := push(t, j, nest(inner, &arm64))

		code, _ := j.run(image, "--temp-limit", fmt.Sprint(size*4-1))
		g.Expect(code).To(Equal(scanner.ExitImageTooLarge))
	})

	t.Run("an index of another platform is not", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		inner, _ := leaf(t, arm64)
		image := push(t, j, nest(inner, &v1.Platform{OS: "linux", Architecture: "amd64"}))

		code, _ := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitNoSuchPlatform))
	})

	t.Run("an entry that is neither an image nor an index is not an image to pull", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		pushed, _ := j.pushImage("nubis-weather/nubis")
		_, digest, _ := strings.Cut(pushed, "@")
		image := j.pushManifest("nubis-weather/nubis", "application/vnd.oci.image.index.v1+json",
			`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[`+
				`{"mediaType":"application/vnd.in-toto+json","size":2,"digest":"`+digest+`",`+
				`"platform":{"os":"linux","architecture":"arm64"}}]}`)

		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitNoSuchPlatform), message.Message)
	})

	t.Run("an index that is listed as an image is read as the index it is", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		inner, size := leaf(t, arm64)
		pushed := push(t, j, inner)
		_, digest, _ := strings.Cut(pushed, "@")
		image := j.pushManifest("nubis-weather/nubis", "application/vnd.oci.image.index.v1+json",
			`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[`+
				`{"mediaType":"application/vnd.oci.image.manifest.v1+json","size":2,"digest":"`+digest+`",`+
				`"platform":{"os":"linux","architecture":"arm64"}}]}`)

		code, message := j.run(image, "--temp-limit", fmt.Sprint(size*4-1))
		g.Expect(code).To(Equal(scanner.ExitImageTooLarge), message.Message)
		g.Expect(j.requests).To(BeEmpty(), "the image is not pulled")
	})

	t.Run("indexes more than three deep are refused", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		inner, _ := leaf(t, arm64)
		image := push(t, j, nest(nest(nest(inner, nil), nil), nil))

		code, message := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitRegistryError))
		g.Expect(message.Message).To(Equal("the index of the image holds indexes more than three levels deep"))
		g.Expect(j.requests).To(BeEmpty())
	})

	t.Run("an index in an index that the registry does not have", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		inner, _ := leaf(t, arm64)
		image := push(t, j, nest(inner, nil))
		digest, err := inner.Digest()
		g.Expect(err).ToNot(HaveOccurred())
		j.intercept = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/manifests/"+digest.String()) {
				http.Error(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`, http.StatusNotFound)
				return true
			}
			return false
		}

		code, _ := j.run(image)
		g.Expect(code).To(Equal(scanner.ExitImageNotFound))
	})
}

// The engine pulls the image that the size check has found. Both find it
// with PlatformImages, which gives the images of a platform in the order
// of their index, also from an index inside an index.
func TestPlatformImages(t *testing.T) {
	arm64 := v1.Platform{OS: "linux", Architecture: "arm64"}
	amd64 := v1.Platform{OS: "linux", Architecture: "amd64"}
	newImage := func(t *testing.T) v1.Image {
		t.Helper()
		image, err := random.Image(1024, 1)
		if err != nil {
			t.Fatal(err)
		}
		return image
	}
	// indexOf returns an index of the given images and indexes. An entry
	// with a nil platform says nothing about its platform.
	type entry struct {
		add      mutate.Appendable
		platform *v1.Platform
	}
	indexOf := func(entries ...entry) v1.ImageIndex {
		var index v1.ImageIndex = empty.Index
		for _, e := range entries {
			index = mutate.AppendManifests(index, mutate.IndexAddendum{Add: e.add, Descriptor: v1.Descriptor{Platform: e.platform}})
		}
		return index
	}
	digestOf := func(t *testing.T, image v1.Image) string {
		t.Helper()
		digest, err := image.Digest()
		if err != nil {
			t.Fatal(err)
		}
		return digest.String()
	}

	armImage, amdImage, v6Image, v7Image := newImage(t), newImage(t), newImage(t), newImage(t)
	tests := []struct {
		name    string
		index   v1.ImageIndex
		image   v1.Image
		want    []v1.Image
		wantErr string
	}{
		{name: "the digest of an image", image: amdImage, want: []v1.Image{amdImage}},
		{
			name:  "an index",
			index: indexOf(entry{amdImage, &amd64}, entry{armImage, &arm64}),
			want:  []v1.Image{armImage},
		},
		{
			// go-containerregistry takes a child index that names no
			// platform as linux/amd64, and finds no linux/arm64 image.
			name:  "an index inside an index that names no platform",
			index: indexOf(entry{indexOf(entry{amdImage, &amd64}, entry{armImage, &arm64}), nil}),
			want:  []v1.Image{armImage},
		},
		{
			name: "the variants of a platform, in the order of the indexes",
			index: indexOf(
				entry{v7Image, &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}},
				entry{indexOf(entry{v6Image, &arm64}, entry{amdImage, &amd64}), nil},
				entry{armImage, &arm64},
			),
			want: []v1.Image{v7Image, v6Image, armImage},
		},
		{
			name:    "an index without the platform",
			index:   indexOf(entry{indexOf(entry{amdImage, &amd64}), nil}),
			wantErr: "no manifest for the platform",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			var digest v1.Hash
			var err error
			if tt.index != nil {
				digest, err = tt.index.Digest()
			} else {
				digest, err = tt.image.Digest()
			}
			g.Expect(err).ToNot(HaveOccurred())
			ref, err := name.NewDigest(j.registryHost + "/nubis-weather/nubis@" + digest.String())
			g.Expect(err).ToNot(HaveOccurred())
			if tt.index != nil {
				g.Expect(remote.WriteIndex(ref, tt.index)).To(Succeed())
			} else {
				g.Expect(remote.Write(ref, tt.image)).To(Succeed())
			}

			images, err := PlatformImages(ref, linuxArm64)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(tt.wantErr))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			got := make([]string, 0, len(images))
			for _, image := range images {
				got = append(got, image.Digest.String())
			}
			want := make([]string, 0, len(tt.want))
			for _, image := range tt.want {
				want = append(want, digestOf(t, image))
			}
			g.Expect(got).To(Equal(want))
		})
	}
}

// The path that the engine writes the SBOM to can hold a file already,
// from an earlier run on the same directory. It is not the SBOM of this
// run, and it is not uploaded when the engine writes none.
func TestRun_StaleSBOM(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, _ := j.pushImage("valkey/valkey")
	stale, err := json.Marshal(fake.SBOM{Image: "docker.io/another/image", Platform: linuxArm64})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(os.WriteFile(filepath.Join(j.tempDir, "sbom.json"), stale, 0o644)).To(Succeed())
	j.cmd.engine = noSBOMEngine{Engine: j.engine}

	code, message := j.run(image)

	g.Expect(code).To(Equal(scanner.ExitSBOMFailed))
	g.Expect(message.Message).To(Equal("the engine wrote no SBOM"))
	g.Expect(j.stored(image)).To(BeFalse())

	// What is at the path and cannot be removed ends the run.
	g.Expect(os.MkdirAll(filepath.Join(j.tempDir, "sbom.json", "file"), 0o755)).To(Succeed())
	code, message = j.run(image)
	g.Expect(code).To(Equal(scanner.ExitInternal))
	g.Expect(message.Message).To(ContainSubstring("failed to remove what is at the path of the SBOM"))
}

// cancelAfter is a reader that ends a context once a number of bytes
// were read from it.
type cancelAfter struct {
	reader io.Reader
	left   int
	cancel context.CancelFunc
	read   int
}

func (c *cancelAfter) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.read += n
	c.left -= n
	if c.left <= 0 {
		c.cancel()
	}
	return n, err
}

// The compression of a large SBOM takes a while. A SIGTERM during it
// leaves the command a few seconds to write its termination message.
func TestCompress_Stops(t *testing.T) {
	t.Run("when the context has ended", func(t *testing.T) {
		g := NewWithT(t)
		path := filepath.Join(t.TempDir(), "sbom.json")
		g.Expect(os.WriteFile(path, bytes.Repeat([]byte(`{"name":"libfake"}`), 1000), 0o644)).To(Succeed())
		stopped, stop := context.WithCancel(ctx)
		stop()

		_, _, err := compress(stopped, path)

		g.Expect(err).To(MatchError(context.Canceled))
		g.Expect(err).To(MatchError(ContainSubstring("failed to compress the SBOM")))
		g.Expect(path).To(BeARegularFile(), "the SBOM is not removed")
	})

	t.Run("in the middle of a copy", func(t *testing.T) {
		g := NewWithT(t)
		const size = 64 << 20
		stopped, stop := context.WithCancel(ctx)
		source := &cancelAfter{reader: io.LimitReader(zeroes{}, size), left: 1 << 20, cancel: stop}

		_, err := io.Copy(io.Discard, &contextReader{ctx: stopped, reader: source})

		g.Expect(err).To(MatchError(context.Canceled))
		g.Expect(source.read).To(BeNumerically("<", size/2), "the rest is not read")
	})
}

// zeroes is a reader of zero bytes without end.
type zeroes struct{}

func (zeroes) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
