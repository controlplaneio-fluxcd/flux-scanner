// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	. "github.com/onsi/gomega"
	"k8s.io/client-go/util/cert"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

const testImage = "example.com/apps/valkey@sha256:88a0bd7f3e80aa11bb22cc33dd44ee55ff66778899aabbccddeeff0011223344"

var (
	linuxArm64 = scanner.Platform{OS: "linux", Arch: "arm64"}
	ctx        = context.Background()
)

// job runs the command with an image directory, a fake engine and a scanner
// that handles uploads and Java lookups.
type job struct {
	t *testing.T

	// engine is the engine of the Job, which is not the scanner's: the
	// two run in two pods.
	engine *fake.Engine

	cmd     *command
	scanner *fake.Scanner

	// uploadURL is where the Job uploads, the scanner unless a test
	// puts a server in front of it.
	uploadURL string

	imageDir    string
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

// newJob returns a Job with an empty image directory and a separate temp directory.
func newJob(t *testing.T, opts ...fake.Option) *job {
	t.Helper()
	dir := t.TempDir()
	j := &job{
		t:           t,
		engine:      fake.NewEngine(filepath.Join(dir, "no-database")),
		scanner:     fake.Start(t, opts...),
		imageDir:    t.TempDir(),
		tempDir:     t.TempDir(),
		messagePath: filepath.Join(dir, "termination-log"),
		env:         map[string]string{},
	}
	j.uploadURL = j.scanner.URL

	j.engine.OnCreateSBOM(func(_ context.Context, req scanner.SBOMRequest) error {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.requests = append(j.requests, req)
		return nil
	})
	j.cmd = newCommand(j.engine)
	j.cmd.getenv = func(key string) string { return j.env[key] }
	j.cmd.stderr = &j.stderr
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

// run runs the command for the test image with any extra arguments after the Job defaults.
func (j *job) run(args ...string) (scanner.ExitCode, scanner.TerminationMessage) {
	j.t.Helper()
	return j.runArgs(append([]string{
		"--image", testImage,
		"--image-dir", j.imageDir,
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

	code := j.cmd.run(ctx, args)

	data, err := os.ReadFile(j.messagePath)
	g.Expect(err).ToNot(HaveOccurred(), "every end of the command writes a termination message")
	g.Expect(len(data)).To(BeNumerically("<", scanner.MaxTerminationMessageSize))
	var message scanner.TerminationMessage
	g.Expect(json.Unmarshal(data, &message)).To(Succeed())
	g.Expect(message.Code).To(Equal(code))
	g.Expect(message.Reason).To(Equal(code.Reason()))
	g.Expect(message.Message).ToNot(BeEmpty())
	g.Expect(j.stderr.String()).To(HaveSuffix(string(data)+"\n"), "the same is logged")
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

// stored says whether the scanner has the SBOM of the test image.
func (j *job) stored() bool {
	j.t.Helper()
	j.scanner.Wait()
	revisions, err := j.scanner.Store().SBOMRevisions(fake.Key(testImage, linuxArm64))
	return err == nil && len(revisions) > 0
}

func TestRun_Uploads(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)

	code, message := j.run("--memory-limit", "2Gi")
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(message.Reason).To(Equal("Uploaded"))
	g.Expect(message.Message).To(MatchRegexp(`^the SBOM of %s for linux/arm64 is uploaded, \d+ bytes compressed$`, testImage))
	req := j.lastRequest()
	g.Expect(req.Image).To(Equal(testImage))
	g.Expect(req.Platform).To(Equal(linuxArm64))
	g.Expect(req.Root).To(Equal(j.imageDir))
	g.Expect(req.TempDir).To(Equal(j.tempDir))
	g.Expect(req.Output).To(Equal(filepath.Join(j.tempDir, "sbom.json")))
	g.Expect(req.Parallelism).To(Equal(runtime.GOMAXPROCS(0)), "the CPUs of the container, not of the node")
	g.Expect(req.JavaLookup).To(BeNil(), "the engine has no Java index")
	g.Expect(j.memoryLimit).To(Equal(int64(2<<30) / 5 * 4))
	g.Expect(j.deadline).To(Equal(14 * time.Minute))
	g.Expect(j.waits).To(BeEmpty())

	j.scanner.Wait()
	result, err := j.scanner.Client.Findings(ctx, fake.Key(testImage, linuxArm64))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(Equal(fake.Findings(testImage, linuxArm64, fake.DefaultAdvisories())))

	entries, err := os.ReadDir(j.tempDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(entries).To(HaveLen(1))
	g.Expect(entries[0].Name()).To(Equal("sbom.json.zst"))

	// A Job that runs again for the same image uploads again.
	code, _ = j.run()
	g.Expect(code).To(Equal(scanner.ExitOK))
	g.Expect(j.memoryLimit).To(Equal(int64(2<<30)/5*4), "no memory limit, none set")
}

func TestRun_Environment(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	j.env = map[string]string{
		"SBOM_IMAGE":                    testImage,
		"SBOM_IMAGE_DIR":                j.imageDir,
		"SBOM_PLATFORM":                 "linux/arm64",
		"SBOM_UPLOAD_URL":               j.uploadURL,
		"SBOM_TEMP_DIR":                 j.tempDir,
		"SBOM_MEMORY_LIMIT":             "1073741824",
		"SBOM_DEADLINE":                 "9m30s",
		"SBOM_TERMINATION_MESSAGE_PATH": j.messagePath,
	}

	code, message := j.runArgs()
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.deadline).To(Equal(9*time.Minute + 30*time.Second))
	g.Expect(j.memoryLimit).To(Equal(int64(858993456)))
	g.Expect(j.stored()).To(BeTrue())

	// A flag wins over its variable.
	code, message = j.runArgs("--deadline", "5m", "--platform", "linux/s390x")
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.deadline).To(Equal(5 * time.Minute))
	g.Expect(j.lastRequest().Platform).To(Equal(scanner.Platform{OS: "linux", Arch: "s390x"}))
}

func TestRun_Usage(t *testing.T) {
	j := newJob(t)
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
		{name: "invalid upload CA", args: []string{"--upload-ca", "not a certificate"}, wantText: "--upload-ca"},
		{name: "an upload URL without a scheme", args: []string{"--upload-url", "flux-scanner:9292"}, wantText: "--upload-url"},
		{name: "a temp directory that is not there", args: []string{"--temp-dir", file + "-missing"}, wantText: "is not a directory"},
		{name: "a temp directory that is a file", args: []string{"--temp-dir", file}, wantText: "is not a directory"},
		{name: "a memory limit that is not a quantity", args: []string{"--memory-limit", "large"}, wantText: `--memory-limit: "large" is not a quantity`},
		{name: "a negative memory limit", args: []string{"--memory-limit", "-1Gi"}, wantText: `--memory-limit: "-1Gi" is negative`},
		{name: "no time to work in", args: []string{"--deadline", "0s"}, wantText: "--deadline 0s is not a time to work in"},
		{name: "a deadline that is not a duration", args: []string{"--deadline", "soon"}, wantText: "invalid argument"},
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
				code, message := j.runArgs("--image", testImage, "--platform", "linux/arm64", "--upload-url", j.uploadURL,
					"--image-dir", j.imageDir, "--temp-dir", j.tempDir, "--termination-message-path", j.messagePath)
				g.Expect(code).To(Equal(scanner.ExitUsage))
				g.Expect(message.Message).To(ContainSubstring(tt.wantText))
				return
			}

			code, message := j.run(tt.args...)
			g.Expect(code).To(Equal(scanner.ExitUsage))
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.requests).To(BeEmpty())
		})
	}
}

func TestRun_UploadCertificate(t *testing.T) {
	g := NewWithT(t)
	chain, key, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
	g.Expect(err).NotTo(HaveOccurred())
	pair, err := tls.X509KeyPair(chain, key)
	g.Expect(err).NotTo(HaveOccurred())
	_, ca := pem.Decode(chain)
	other, _, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
	g.Expect(err).NotTo(HaveOccurred())
	_, otherCA := pem.Decode(other)
	controller := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("upload reached a server with an untrusted certificate")
		w.WriteHeader(http.StatusForbidden)
	}))
	controller.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	controller.StartTLS()
	t.Cleanup(controller.Close)
	for _, tt := range []struct{ name, url, ca, want string }{
		{"another CA", controller.URL, string(otherCA), "unknown authority"},
		{"another name", strings.Replace(controller.URL, "127.0.0.1", "localhost", 1), string(ca), "localhost"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			j.uploadURL = tt.url
			j.onWait = func(context.Context, int) { j.expire() }
			code, message := j.run("--upload-ca", tt.ca)
			g.Expect(code).To(Equal(scanner.ExitUploadFailed))
			g.Expect(message.Message).To(ContainSubstring("tls: failed to verify certificate"))
			g.Expect(message.Message).To(ContainSubstring(tt.want))
		})
	}
}

func TestRun_UploadTokenRenewal(t *testing.T) {
	g := NewWithT(t)
	j := javaJob(t)
	path := filepath.Join(t.TempDir(), "token")
	var requests []string
	controller := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.Header.Get("Authorization"))
		if r.ProtoMajor != 2 {
			t.Error("upload client did not negotiate HTTP/2")
		}
		var next string
		switch len(requests) {
		case 1:
			next = "upload"
		case 2:
			next = "retry"
		}
		if next != "" {
			if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
				t.Error(err)
			}
		}
		if len(requests) == 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		j.scanner.Server().Handler().ServeHTTP(w, r)
	}))
	controller.EnableHTTP2 = true
	controller.StartTLS()
	t.Cleanup(controller.Close)
	j.uploadURL = controller.URL
	j.env["SBOM_UPLOAD_CA"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: controller.Certificate().Raw}))
	j.env["SBOM_UPLOAD_TOKEN_FILE"] = path
	j.onWait = func(context.Context, int) {
		if len(j.waits) == 1 {
			g.Expect(os.WriteFile(path, []byte("lookup\n"), 0o600)).To(Succeed())
		}
		if len(j.waits) > 2 {
			j.expire()
		}
	}
	code, message := j.run()
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.waits).To(Equal([]int{1, 1}))
	g.Expect(requests).To(Equal([]string{"POST Bearer lookup", "PUT Bearer upload", "PUT Bearer retry"}))
}

func TestRun_SBOMFails(t *testing.T) {
	t.Run("the engine fails", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		j.engine.OnCreateSBOM(func(context.Context, scanner.SBOMRequest) error {
			return errors.New("reading a package archive: unexpected EOF")
		})

		code, message := j.run()
		g.Expect(code).To(Equal(scanner.ExitSBOMFailed))
		g.Expect(message.Message).To(Equal("the engine failed to make the SBOM: reading a package archive: unexpected EOF"))
		g.Expect(j.stored()).To(BeFalse())
	})

	t.Run("a long error is cut and stays JSON", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		long := strings.Repeat(`cataloger "java" failed: "\u00e9\n" `, 2000)
		j.engine.OnCreateSBOM(func(context.Context, scanner.SBOMRequest) error {
			return errors.New(long + "no space left on device")
		})

		// The size and the JSON are checked by run.
		code, message := j.run()
		g.Expect(code).To(Equal(scanner.ExitSBOMFailed))
		g.Expect(len(message.Message)).To(BeNumerically(">", 1000))
		g.Expect(message.Message).To(HavePrefix("the engine failed to make the SBOM: cataloger"), "the step that failed")
		g.Expect(message.Message).To(HaveSuffix("no space left on device"), "and the cause")
		g.Expect(message.Message).To(ContainSubstring(" ... "))
	})

	t.Run("the temp directory cannot be written to", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		g.Expect(os.Mkdir(filepath.Join(j.tempDir, "sbom.json.zst"), 0o755)).To(Succeed())

		code, message := j.run()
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
	g.Expect(j.scanner.Engine.PublishJavaIndex("java-2", j.scanner.Clock.Now(), map[string]scanner.JavaAnswer{
		fake.JarSHA1(testImage): {GroupID: "io.zipkin", ArtifactID: "zipkin-server", Version: "3.4.1"},
	})).To(Succeed())
	g.Expect(j.scanner.Engine.PublishDatabase("db-2", j.scanner.Clock.Now(), fake.Advisory{
		Package: "zipkin-server", ID: "CVE-2026-0100", Severity: fluxcdv1.SeverityHigh, State: scanner.FixStateNotFixed,
	})).To(Succeed())
	j.scanner.Update()

	code, message := j.run()
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(j.lastRequest().JavaLookup).ToNot(BeNil())

	// The SBOM has the package that only the index could name.
	j.scanner.Wait()
	result, err := j.scanner.Client.Findings(ctx, fake.Key(testImage, linuxArm64))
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
			if tt.swallow {
				j.cmd.engine = swallowingEngine{Engine: j.engine}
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
			code, message := j.run()
			g.Expect(code).To(Equal(tt.wantCode), message.Message)
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.waits).To(Equal(tt.wantWaits))
			g.Expect(j.stored()).To(Equal(tt.wantCode == scanner.ExitOK), "an SBOM without its Java packages is not uploaded")
		})
	}
}

// An engine failure can cancel a pending Java lookup during its backoff.
// If the engine instead writes an SBOM, the missing answer still fails the Job.
func TestRun_EngineCancelsLookup(t *testing.T) {
	for _, tt := range []struct {
		name      string
		engineErr error
		want      scanner.ExitCode
	}{
		{"the engine fails", errors.New("failed to catalog packages"), scanner.ExitSBOMFailed},
		{"the engine writes an incomplete SBOM", nil, scanner.ExitJavaLookupFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := javaJob(t)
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
				lookupCtx, cancel := context.WithCancel(ctx)
				defer cancel()
				j.onWait = func(context.Context, int) { cancel() }
				_, err := req.JavaLookup(lookupCtx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(testImage)}})
				if err == nil {
					return errors.New("expected the lookup to fail")
				}
				return tt.engineErr
			})
			code, message := j.run()
			g.Expect(code).To(Equal(tt.want), message.Message)
			g.Expect(j.waits).To(Equal([]int{1}))
			g.Expect(j.stored()).To(BeFalse())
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
				cmd := newCommand(fake.NewEngine(t.TempDir()))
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

			code, message := j.run()
			g.Expect(code).To(Equal(tt.wantCode), message.Message)
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.waits).To(Equal(tt.wantWaits))
			g.Expect(j.requests).To(HaveLen(1), "the SBOM is made once")
			g.Expect(j.stored()).To(Equal(tt.wantCode == scanner.ExitOK))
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
			if tt.engine.Name != "" {
				j.engine.SetInfo(tt.engine)
			}

			code, message := j.run()
			g.Expect(code).To(Equal(scanner.ExitUploadRefused), message.Message)
			g.Expect(message.Reason).To(Equal("UploadRefused"))
			g.Expect(message.Message).To(HavePrefix("the upload of the SBOM was refused: "))
			g.Expect(message.Message).To(ContainSubstring(tt.wantText))
			g.Expect(j.waits).To(BeEmpty(), "it is not tried again")
			g.Expect(j.stored()).To(BeFalse())
		})
	}
}

// The deadline of the command is its own, and it says in which step it
// passed.
func TestRun_Deadline(t *testing.T) {
	t.Run("while the engine works, which is not waited for", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		stuck := make(chan struct{})
		t.Cleanup(func() { close(stuck) })
		j.engine.OnCreateSBOM(func(context.Context, scanner.SBOMRequest) error {
			j.expire()
			// An engine that does not look at its context.
			<-stuck
			return nil
		})

		code, message := j.run()
		g.Expect(code).To(Equal(scanner.ExitDeadlineExceeded))
		g.Expect(message.Reason).To(Equal("DeadlineExceeded"))
		g.Expect(message.Message).To(Equal("the deadline of 14m0s passed while making the SBOM"))
		g.Expect(j.stored()).To(BeFalse())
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

	t.Run("while the engine works", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		j.engine.OnCreateSBOM(func(ctx context.Context, _ scanner.SBOMRequest) error {
			terminate(ctx)
			return ctx.Err()
		})

		code, message := j.run()
		g.Expect(code).To(Equal(scanner.ExitTerminated))
		g.Expect(message.Reason).To(Equal("Terminated"))
		g.Expect(message.Message).To(Equal("terminated by a signal while making the SBOM"))
		g.Expect(j.stored()).To(BeFalse())
	})

	t.Run("while the upload is tried again", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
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

		code, message := j.run()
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

	code := Run(ctx, engine, []string{"--termination-message-path", messagePath})
	g.Expect(code).To(Equal(10))
	g.Expect(os.ReadFile(messagePath)).To(MatchJSON(`{"code":10,"reason":"Usage","message":"--image is required"}`))

	// A termination message that cannot be written does not change the
	// exit code.
	code = Run(ctx, engine, []string{"--termination-message-path", filepath.Join(dir, "missing", "log")})
	g.Expect(code).To(Equal(10))

	code = Run(ctx, engine, []string{
		"--image", testImage,
		"--image-dir", dir,
		"--platform", "linux/arm64",
		"--upload-url", "http://127.0.0.1:1",
		"--temp-dir", dir,
		"--deadline", "1ns",
		"--termination-message-path", messagePath,
	})
	g.Expect(code).To(Equal(22))
	g.Expect(os.ReadFile(messagePath)).To(MatchJSON(
		`{"code":22,"reason":"DeadlineExceeded","message":"the deadline of 1ns passed while checking the mounted image"}`))
}

func TestExitCode(t *testing.T) {
	g := NewWithT(t)
	err := failf(scanner.ExitImageNotMounted, "no image directory: %w", os.ErrNotExist)
	g.Expect(exitCode(err)).To(Equal(scanner.ExitImageNotMounted))
	g.Expect(exitCode(fmt.Errorf("checking the mount: %w", err))).To(Equal(scanner.ExitImageNotMounted))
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
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		g.Expect(retryable(&client.Error{StatusCode: status})).To(BeFalse())
	}
}

// The path that the engine writes the SBOM to can hold a file already,
// from an earlier run on the same directory. It is not the SBOM of this
// run, and it is not uploaded when the engine writes none.
func TestRun_StaleSBOM(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	stale, err := json.Marshal(fake.SBOM{Image: "docker.io/another/image", Platform: linuxArm64})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(os.WriteFile(filepath.Join(j.tempDir, "sbom.json"), stale, 0o644)).To(Succeed())
	j.cmd.engine = noSBOMEngine{Engine: j.engine}

	code, message := j.run()

	g.Expect(code).To(Equal(scanner.ExitSBOMFailed))
	g.Expect(message.Message).To(Equal("the engine wrote no SBOM"))
	g.Expect(j.stored()).To(BeFalse())

	// What is at the path and cannot be removed ends the run.
	g.Expect(os.MkdirAll(filepath.Join(j.tempDir, "sbom.json", "file"), 0o755)).To(Succeed())
	code, message = j.run()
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
