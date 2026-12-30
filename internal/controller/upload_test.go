// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	batchv1 "k8s.io/api/batch/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
)

// uploadTest serves the controller's upload endpoint in front of its scanner.
type uploadTest struct {
	*testController

	// endpoint is the upload endpoint.
	endpoint *UploadServer

	// url is the address the endpoint is served on.
	url string

	// client calls the endpoint as the sbom command of a Job does.
	client *scannerclient.Client
}

// newUploadTest serves the upload endpoint of a new controller, which is
// the leader, in front of its scanner.
func newUploadTest(t *testing.T, g *WithT, opts ...fake.Option) *uploadTest {
	t.Helper()
	return serveUploads(t, g, newTestController(t, opts...))
}

// serveUploads serves the upload endpoint of tc as the leader.
func serveUploads(t *testing.T, g *WithT, tc *testController) *uploadTest {
	t.Helper()
	scannerURL, err := url.Parse(tc.scanner.URL)
	g.Expect(err).ToNot(HaveOccurred())
	elected := make(chan struct{})
	close(elected)
	u := &uploadTest{testController: tc}
	u.endpoint = &UploadServer{
		ScannerURL: scannerURL,
		Jobs:       tc.Jobs,
		Elected:    elected,
	}
	u.serve(t, g)
	return u
}

// serve serves the endpoint as it is set, on a new address.
func (u *uploadTest) serve(t *testing.T, g *WithT) {
	t.Helper()
	ts := httptest.NewServer(u.endpoint.Handler())
	t.Cleanup(ts.Close)
	u.url = ts.URL
	c, err := scannerclient.New(ts.URL, nil)
	g.Expect(err).ToNot(HaveOccurred())
	u.client = c
}

// createJob creates an SBOM Job on the API server without reconciling a scan.
func (u *uploadTest) createJob(ctx context.Context, g *WithT, image testImage) *batchv1.Job {
	job := newSBOMJob(u.Jobs.options, image.key, image.reference, testScannerImage)
	g.Expect(testClient.Create(ctx, job)).To(Succeed())
	return job
}

// upload sends the SBOM of an image to the endpoint.
func (u *uploadTest) upload(ctx context.Context, g *WithT, image testImage) error {
	sbom, err := fake.CompressedSBOM(image.reference, testPlatform)
	g.Expect(err).ToNot(HaveOccurred())
	return u.client.PutSBOM(ctx, scannerclient.Upload{
		Image:    image.key,
		Engine:   "fake",
		Revision: 1,
		Size:     int64(len(sbom)),
	}, bytes.NewReader(sbom))
}

// uploaded returns the acknowledgments recorded by the request handlers.
func (u *uploadTest) uploaded() map[types.UID]struct{} {
	u.Jobs.mu.Lock()
	defer u.Jobs.mu.Unlock()
	return maps.Clone(u.Jobs.uploads)
}

// lookup sends a batch of Java lookups to the endpoint.
func (u *uploadTest) lookup(ctx context.Context) ([]scanner.JavaAnswer, error) {
	return u.client.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1("registry.example.com/apps/app-1")}})
}

// statusOf returns the HTTP status of an answer of the endpoint or of the
// scanner, 0 for an error that is not an answer, and 200 for no error.
func statusOf(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if apiErr, ok := errors.AsType[*scannerclient.Error](err); ok {
		return apiErr.StatusCode
	}
	return 0
}

// The upload path identifies the Job. Lookups have no image key.
func TestUploadServer_ActiveJobs(t *testing.T) {
	otherNamespace, err := testEnv.CreateNamespace(t.Context(), "other-controller")
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	images := newTestImages(2)
	image := images[0]
	otherPlatform := image
	otherPlatform.key.Platform.Arch = "amd64"
	tests := []struct {
		name       string
		job        *testImage
		change     func(*batchv1.Job)
		wantUpload bool
		wantLookup bool
	}{
		{name: "no job"},
		{name: "active job without a pod", job: &image, wantUpload: true, wantLookup: true},
		{name: "another digest", job: &images[1], wantLookup: true},
		{name: "another platform", job: &otherPlatform, wantLookup: true},
		{name: "another controller namespace", job: &image, change: func(j *batchv1.Job) { j.Namespace = otherNamespace.Name }},
		{name: "wrong labels", job: &image, change: func(j *batchv1.Job) { delete(j.Labels, managedByLabel) }},
		{name: "missing annotation", job: &image, change: func(j *batchv1.Job) { delete(j.Annotations, ImageKeyAnnotation) }},
		{name: "wrong annotation", job: &image, change: func(j *batchv1.Job) { j.Annotations[ImageKeyAnnotation] = images[1].key.String() }},
		{name: "wrong name", job: &image, change: func(j *batchv1.Job) { j.Name = "other-job" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			ctx := t.Context()
			u := newUploadTest(t, g)
			if tt.job != nil {
				job := newSBOMJob(u.Jobs.options, tt.job.key, tt.job.reference, testScannerImage)
				if tt.change != nil {
					tt.change(job)
				}
				g.Expect(testClient.Create(ctx, job)).To(Succeed())
			}

			_, err := u.lookup(ctx)
			if tt.wantLookup {
				// The scanner received the lookup but has no Java index.
				g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonNotSupported))
			} else {
				g.Expect(statusOf(err)).To(Equal(http.StatusForbidden))
				g.Expect(scannerclient.Reason(err)).To(Equal(ReasonForbidden))
			}
			g.Expect(u.uploaded()).To(BeEmpty())

			err = u.upload(ctx, g, image)
			if tt.wantUpload {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(u.uploaded()).To(HaveKey(getSBOMJob(ctx, g, u.namespace, image.key).UID))
			} else {
				g.Expect(err).To(Equal(&scannerclient.Error{StatusCode: http.StatusForbidden,
					Reason: ReasonForbidden, Message: "no active SBOM job needs this request"}))
				_, err = u.scanner.Client.Findings(ctx, image.key)
				g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))
				g.Expect(u.uploaded()).To(BeEmpty())
			}
		})
	}
}

// A Job that spans a restart can upload before the first settings or scan reconciliation.
func TestUploadServer_Restart(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	u := newUploadTest(t, g)
	image := newTestImages(1)[0]
	job := u.createJob(ctx, g, image)
	pod := testJobPod(job)
	pod.Spec.NodeName = "scanner-node"
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	cached := testEnv.Manager.GetClient()
	u.Jobs.Client = cached
	g.Eventually(func() error {
		return cached.Get(ctx, client.ObjectKeyFromObject(job), &batchv1.Job{})
	}, timeout).Should(Succeed())
	u.Jobs.options.sbomJobSettings = sbomJobSettings{}
	u.Jobs.cluster = nil
	g.Expect(u.Jobs.Sync(ctx)).To(Succeed())
	handler := u.endpoint.Handler()

	sbom, err := fake.CompressedSBOM(image.reference, testPlatform)
	g.Expect(err).NotTo(HaveOccurred())
	req := httptest.NewRequestWithContext(ctx, http.MethodPut,
		"/v1/sboms/"+image.key.String()+"?engine=fake&revision=1", bytes.NewReader(sbom))
	req.RemoteAddr = ""
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	g.Expect(rec.Code).To(Equal(http.StatusCreated))
	g.Expect(u.uploaded()).To(HaveKey(job.UID))
	_, err = u.lookup(ctx)
	g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonNotSupported))
}

func TestUploadServer_ClusterNotSupported(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	u := newUploadTest(t, g)
	image := newTestImages(1)[0]
	request(ctx, g, u.Jobs, image)
	job := getSBOMJob(ctx, g, u.namespace, image.key)
	g.Expect(u.Jobs.checkCluster(ctx, &serverVersion{version: "v1.34"})).To(Succeed())
	g.Expect(u.upload(ctx, g, image)).To(Succeed())
	g.Expect(u.uploaded()).To(HaveKey(job.UID))
	playJob(ctx, g, job, "complete")
	g.Expect(u.Jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, u.namespace)).To(BeEmpty())
	g.Expect(u.Jobs.images[image.key].failure).To(BeNil())
	g.Expect(u.Jobs.images[image.key].retryAt).To(Equal(u.clock.Now().Add(uploadedDelay)))
}

// Once the only scan is suspended, no reconciliation observes the end of
// its Job. This also covers a Job already complete when its creation returns
// AlreadyExists: adoption reserves its place but cannot admit requests.
func TestUploadServer_InactiveJobs(t *testing.T) {
	for _, state := range []string{"finished", "deleting", "deleted", "adopted complete"} {
		t.Run(state, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newScanTest(ctx, t, g, fake.WithJavaIndex())
			u := serveUploads(t, g, s.testController)
			image := newTestImages(1)[0]
			s.run(ctx, g, s.obj, "app", image)

			cache := &staleCache{Client: testClient}
			if state == "adopted complete" {
				cache.holdJobs(ctx, g, s.namespace)
				s.Jobs.Client = cache
				playJob(ctx, g, u.createJob(ctx, g, image), "complete")
			}
			s.reconcile(ctx, g, s.obj)
			job := getSBOMJob(ctx, g, s.namespace, image.key)
			g.Expect(s.Jobs.jobs).To(HaveKey(job.Name))
			g.Expect(s.Jobs.jobs[job.Name].uid).To(Equal(job.UID))
			cache.jobs = nil

			s.obj.SetAnnotations(map[string]string{fluxcdv1.ReconcileAnnotation: fluxcdv1.DisabledValue})
			g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
			s.reconcile(ctx, g, s.obj)
			switch state {
			case "finished":
				playJob(ctx, g, job, "complete")
			case "deleting":
				g.Expect(testClient.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationForeground))).To(Succeed())
				g.Expect(getSBOMJob(ctx, g, s.namespace, image.key).DeletionTimestamp.IsZero()).To(BeFalse())
			case "deleted":
				g.Expect(testClient.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
				g.Expect(apierrors.IsNotFound(testClient.Get(ctx, client.ObjectKeyFromObject(job), job))).To(BeTrue())
			}

			sbom, err := fake.CompressedSBOM(image.reference, testPlatform)
			g.Expect(err).NotTo(HaveOccurred())
			handler := u.endpoint.Handler()
			for _, route := range []struct {
				method, path string
				body         io.Reader
			}{
				{http.MethodPut, "/v1/sboms/" + image.key.String() + "?engine=fake&revision=1", bytes.NewReader(sbom)},
				{http.MethodPost, "/v1/java/lookups", strings.NewReader(`{"queries":[]}`)},
			} {
				t.Run(route.method, func(t *testing.T) {
					g := NewWithT(t)
					req := httptest.NewRequestWithContext(t.Context(), route.method, route.path, route.body)
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					g.Expect(rec.Code).To(Equal(http.StatusForbidden))
					g.Expect(rec.Header()).NotTo(HaveKey("Retry-After"))
					var apiErr scanner.APIError
					g.Expect(json.NewDecoder(rec.Body).Decode(&apiErr)).To(Succeed())
					g.Expect(apiErr.Reason).To(Equal(ReasonForbidden))
				})
			}
		})
	}
}

// A failed cache read is retryable and logged, even when the API server
// has a Job that would match the request.
func TestUploadServer_CacheReadError(t *testing.T) {
	g := NewWithT(t)
	u := newUploadTest(t, g)
	u.createJob(t.Context(), g, newTestImages(1)[0])
	cache := &failingLister{Client: testClient}
	cache.fail.Store(true)
	u.Jobs.Client = cache

	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/java/lookups", nil)
	rec := httptest.NewRecorder()
	u.endpoint.Handler().ServeHTTP(rec, req)
	g.Expect(rec.Code).To(Equal(http.StatusServiceUnavailable))
	g.Expect(rec.Header().Get("Retry-After")).To(Equal("5"))
	var apiErr scanner.APIError
	g.Expect(json.NewDecoder(rec.Body).Decode(&apiErr)).To(Succeed())
	g.Expect(apiErr.Reason).To(Equal(scanner.ReasonInternal))
	var entry map[string]any
	g.Expect(json.NewDecoder(&log).Decode(&entry)).To(Succeed())
	g.Expect(entry).To(HaveKeyWithValue("level", "info"))
	g.Expect(entry).To(HaveKeyWithValue("path", req.URL.Path))
	g.Expect(entry).To(HaveKeyWithValue("remote", req.RemoteAddr))
	g.Expect(entry).To(HaveKeyWithValue("reason", apiErr.Reason))
	g.Expect(entry).To(HaveKeyWithValue("status", float64(rec.Code)))
}

// Each path part is checked before the request reaches the scanner.
func TestUploadServer_InvalidKey(t *testing.T) {
	g := NewWithT(t)
	u := newUploadTest(t, g)
	image := newTestImages(1)[0]
	u.createJob(t.Context(), g, image)
	// A forwarded request would fail with 502 instead of a local 400.
	u.endpoint.ScannerURL = &url.URL{Scheme: "http", Host: "127.0.0.1:1"}
	handler := u.endpoint.Handler()
	for _, path := range []string{
		"latest/linux/arm64",
		image.key.Digest + "/linux-gnu/arm64",
		image.key.Digest + "/linux/arm%2F64",
	} {
		req := httptest.NewRequest(http.MethodPut, "/v1/sboms/"+path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		g.Expect(rec.Code).To(Equal(http.StatusBadRequest), "%s", path)
		var apiErr scanner.APIError
		g.Expect(json.NewDecoder(rec.Body).Decode(&apiErr)).To(Succeed())
		g.Expect(apiErr.Reason).To(Equal(scanner.ReasonInvalidRequest))
	}
}

// The upload of a Job goes through the endpoint into the scanner, and the
// answers of the scanner come back as they are: the SBOM is stored and
// scanned, and a refusal has the status, the reason and the message that
// the scanner gave.
func TestUploadServer_PassThrough(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// A scanner that takes no upload over 64 KiB.
	u := newUploadTest(t, g, fake.WithJavaIndex(), fake.WithServerOptions(func(opts *server.Options) {
		opts.MaxUploadSize = 64 << 10
	}))
	image := newTestImages(1)[0]
	job := u.createJob(ctx, g, image)

	// The refusals of the scanner are the answers of the endpoint. The
	// body of a refused upload is never read: the Job that announced it
	// with "Expect: 100-continue" is answered before it sends it.
	sbom, err := fake.CompressedSBOM(image.reference, testPlatform)
	g.Expect(err).ToNot(HaveOccurred())
	refusals := []struct {
		name       string
		upload     scannerclient.Upload
		wantStatus int
		wantReason string
	}{
		{
			name:       "another engine",
			upload:     scannerclient.Upload{Image: image.key, Engine: "grype", Revision: 1, Size: int64(len(sbom))},
			wantStatus: http.StatusConflict,
			wantReason: scanner.ReasonEngineMismatch,
		},
		{
			name:       "another revision",
			upload:     scannerclient.Upload{Image: image.key, Engine: "fake", Revision: 7, Size: int64(len(sbom))},
			wantStatus: http.StatusConflict,
			wantReason: scanner.ReasonEngineMismatch,
		},
		{
			name:       "over the size limit",
			upload:     scannerclient.Upload{Image: image.key, Engine: "fake", Revision: 1, Size: 1 << 20},
			wantStatus: http.StatusRequestEntityTooLarge,
			wantReason: scanner.ReasonTooLarge,
		},
	}
	for _, tt := range refusals {
		body := &countingBody{Reader: bytes.NewReader(sbom)}
		direct := u.scanner.Client.PutSBOM(ctx, tt.upload, bytes.NewReader(sbom))
		g.Expect(statusOf(direct)).To(Equal(tt.wantStatus), tt.name)

		err := u.client.PutSBOM(ctx, tt.upload, body)
		g.Expect(statusOf(err)).To(Equal(tt.wantStatus), tt.name)
		g.Expect(scannerclient.Reason(err)).To(Equal(tt.wantReason), tt.name)
		g.Expect(err).To(Equal(direct), tt.name)
		g.Expect(body.read.Load()).To(BeZero(), tt.name)
	}

	// An SBOM that the scanner cannot read is refused once it is sent.
	err = u.client.PutSBOM(ctx, scannerclient.Upload{Image: image.key, Engine: "fake", Revision: 1},
		strings.NewReader("this is not compressed"))
	g.Expect(statusOf(err)).To(Equal(http.StatusBadRequest))
	g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonInvalidRequest))

	// An upload that the scanner refused is not one that the Job is told
	// to have made.
	g.Expect(u.uploaded()).To(BeEmpty())

	// The SBOM is stored and scanned, and the acknowledgment is recorded
	// for the Job the endpoint read.
	g.Expect(u.upload(ctx, g, image)).To(Succeed())
	g.Expect(u.uploaded()).To(HaveKey(job.UID))
	u.scanner.Wait()
	result, err := u.scanner.Client.Findings(ctx, image.key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(Equal(fake.Findings(image.reference, testPlatform, fake.DefaultAdvisories())))

	// The lookups are answered from the index of the scanner.
	archive := scanner.JavaAnswer{Found: true, GroupID: "org.example", ArtifactID: "app", Version: "1.2.3"}
	sha1 := fake.JarSHA1("registry.example.com/apps/app-1")
	g.Expect(u.scanner.Engine.PublishJavaIndex("java-2", u.scanner.Clock.Now(), map[string]scanner.JavaAnswer{sha1: archive})).To(Succeed())
	u.scanner.Update()
	answers, err := u.client.LookupJava(ctx, []scanner.JavaQuery{{SHA1: sha1}, {SHA1: strings.Repeat("0", 40)}})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(answers).To(Equal([]scanner.JavaAnswer{archive, {}}))

	// A batch that the scanner refuses is refused with its answer.
	post := func(base string) (int, string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/java/lookups", strings.NewReader(`{"queries":"all"}`))
		g.Expect(err).ToNot(HaveOccurred())
		resp, err := http.DefaultClient.Do(req)
		g.Expect(err).ToNot(HaveOccurred())
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		g.Expect(err).ToNot(HaveOccurred())
		return resp.StatusCode, string(body)
	}
	status, body := post(u.url)
	directStatus, directBody := post(u.scanner.URL)
	g.Expect(status).To(Equal(http.StatusBadRequest))
	g.Expect(status).To(Equal(directStatus))
	g.Expect(body).To(Equal(directBody))

	// The endpoint has the two routes of a Job and no other of the scanner.
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/v1/status"},
		{http.MethodGet, "/v1/findings/" + image.key.String()},
		{http.MethodGet, "/v1/sboms/" + image.key.String()},
		{http.MethodDelete, "/v1/sboms/" + image.key.String()},
		{http.MethodPut, "/v1/images"},
		{http.MethodPut, "/v1/config"},
		{http.MethodGet, "/v1/java/lookups"},
		{http.MethodGet, "/"},
	} {
		req, err := http.NewRequestWithContext(ctx, route.method, u.url+route.path, strings.NewReader(`{"images":[]}`))
		g.Expect(err).ToNot(HaveOccurred())
		resp, err := http.DefaultClient.Do(req)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(resp.Body.Close()).To(Succeed())
		g.Expect(resp.StatusCode).To(BeElementOf(http.StatusNotFound, http.StatusMethodNotAllowed), route.method+" "+route.path)
	}
}

// countingBody counts the bytes that are read from a body.
type countingBody struct {
	io.Reader
	read atomic.Int64
}

// Read reads from the body and counts.
func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read.Add(int64(n))
	return n, err
}

// A replica that is not the leader passes nothing on, whoever asks.
func TestUploadServer_NotLeader(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	u := newUploadTest(t, g)
	elected := make(chan struct{})
	u.endpoint.Elected = elected
	u.serve(t, g)
	image := newTestImages(1)[0]
	u.createJob(ctx, g, image)

	err := u.upload(ctx, g, image)
	g.Expect(statusOf(err)).To(Equal(http.StatusServiceUnavailable))
	g.Expect(scannerclient.Reason(err)).To(Equal(ReasonNotLeader))
	_, err = u.lookup(ctx)
	g.Expect(statusOf(err)).To(Equal(http.StatusServiceUnavailable))
	g.Expect(scannerclient.Reason(err)).To(Equal(ReasonNotLeader))
	_, err = u.scanner.Client.Findings(ctx, image.key)
	g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))

	// The replica becomes the leader.
	close(elected)
	g.Expect(u.upload(ctx, g, image)).To(Succeed())
}

// All slots can serve one Job. The next request waits for a retry.
func TestUploadServer_TooManyRequests(t *testing.T) {
	g := NewWithT(t)
	u := newUploadTest(t, g)
	u.Jobs.options.MaxJobs = 2
	for _, image := range newTestImages(2) {
		request(t.Context(), g, u.Jobs, image)
	}

	started := make(chan struct{}, 5)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()
	defer unblock()
	var err error
	u.endpoint.ScannerURL, err = url.Parse(slow.URL)
	g.Expect(err).NotTo(HaveOccurred())
	handler := u.endpoint.Handler()
	send := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/java/lookups", nil))
		return rec
	}

	settings := u.Jobs.currentOptions().sbomJobSettings
	settings.MaxJobs = 1
	u.Jobs.setJobSettings(settings)
	results := make(chan int, 5)
	for range 4 {
		go func() { results <- send().Code }()
	}
	for range 4 {
		g.Eventually(started, timeout).Should(Receive())
	}
	refusal := make(chan *httptest.ResponseRecorder, 1)
	go func() { refusal <- send() }()
	var rec *httptest.ResponseRecorder
	g.Eventually(refusal, timeout).Should(Receive(&rec))
	g.Expect(rec.Code).To(Equal(http.StatusTooManyRequests))
	g.Expect(rec.Header().Get("Retry-After")).To(Equal("5"))
	var apiErr scanner.APIError
	g.Expect(json.NewDecoder(rec.Body).Decode(&apiErr)).To(Succeed())
	g.Expect(apiErr).To(Equal(scanner.APIError{Reason: ReasonTooManyRequests,
		Message: "the upload endpoint serves as many requests as it takes"}))
	g.Expect(started).NotTo(Receive())

	settings.MaxJobs = 3
	u.Jobs.setJobSettings(settings)
	go func() { results <- send().Code }()
	g.Eventually(started, timeout).Should(Receive())
	settings.MaxJobs = 1
	u.Jobs.setJobSettings(settings)
	g.Expect(send().Code).To(Equal(http.StatusTooManyRequests))
	unblock()
	for range 5 {
		g.Eventually(results, timeout).Should(Receive(Equal(http.StatusOK)))
	}
	g.Expect(send().Code).To(Equal(http.StatusOK))
}

// A scanner that cannot be reached is a 502 of the endpoint.
func TestUploadServer_ScannerUnavailable(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	u := newUploadTest(t, g)
	image := newTestImages(1)[0]
	u.createJob(ctx, g, image)

	unreachable, err := url.Parse("http://127.0.0.1:1")
	g.Expect(err).ToNot(HaveOccurred())
	u.endpoint.ScannerURL = unreachable
	u.serve(t, g)

	_, err = u.lookup(ctx)
	g.Expect(statusOf(err)).To(Equal(http.StatusBadGateway))
	g.Expect(scannerclient.Reason(err)).To(Equal(ReasonScannerUnavailable))
}

// stalled sends the head of a request with a body of 4096 bytes and a part
// of that body, and then nothing, on a connection of its own. It returns
// the time the server took to end the connection. The client itself waits
// for longer than any time limit of the server, so a connection that ends
// was ended by the server.
func stalled(g *WithT, addr, method, path string) time.Duration {
	conn, err := net.Dial("tcp", addr)
	g.Expect(err).ToNot(HaveOccurred())
	defer conn.Close()
	g.Expect(conn.SetDeadline(time.Now().Add(timeout))).To(Succeed())

	start := time.Now()
	_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: flux-scanner\r\nContent-Length: 4096\r\n\r\nhalf of a body", method, path)
	g.Expect(err).ToNot(HaveOccurred())

	// The server may still write an answer, which is then an error. It
	// closes the connection after it, as the rest of the body is unread.
	reader := bufio.NewReader(conn)
	if answer, err := http.ReadResponse(reader, nil); err == nil {
		g.Expect(answer.StatusCode).To(BeNumerically(">=", http.StatusBadRequest))
		_, _ = io.Copy(io.Discard, answer.Body)
		_ = answer.Body.Close()
	}
	_, err = reader.ReadByte()
	g.Expect(err).To(HaveOccurred())
	g.Expect(errors.Is(err, os.ErrDeadlineExceeded)).To(BeFalse(), "the client gave up before the server did")
	return time.Since(start)
}

// The server limits the header of a request, cuts off a request that does
// not end in its time, whatever its path, and stops with its context.
func TestUploadServer_Start(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	u := newUploadTest(t, g)
	images := newTestImages(2)
	image := images[0]
	u.createJob(ctx, g, image)

	// A request has a quarter of a second until it is let through, and
	// an upload three quarters of a second from then on.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).ToNot(HaveOccurred())
	u.endpoint.Listener = listener
	u.endpoint.refusalTimeout = 250 * time.Millisecond
	u.endpoint.sbomTimeout = 750 * time.Millisecond
	u.endpoint.lookupTimeout = 500 * time.Millisecond
	serveCtx, stop := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	go func() { stopped <- u.endpoint.Start(serveCtx) }()
	addr := listener.Addr().String()
	u.url = "http://" + addr
	u.client, err = scannerclient.New(u.url, nil)
	g.Expect(err).ToNot(HaveOccurred())

	g.Expect(u.endpoint.NeedLeaderElection()).To(BeFalse())

	// A request is served.
	_, err = u.lookup(ctx)
	g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonNotSupported))

	// A header over the limit is refused.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url+"/v1/java/lookups", strings.NewReader(`{"queries":[]}`))
	g.Expect(err).ToNot(HaveOccurred())
	req.Header.Set("X-Padding", strings.Repeat("a", 2*uploadMaxHeaderBytes))
	resp, err := http.DefaultClient.Do(req)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(resp.Body.Close()).To(Succeed())
	g.Expect(resp.StatusCode).To(Equal(http.StatusRequestHeaderFieldsTooLarge))

	// An upload that stalls is cut off by the server at the time limit
	// of an upload, which is longer than the one of a request that is not
	// let through. The scanner keeps nothing of it.
	const slack = 10 * time.Second
	sbomPath := "/v1/sboms/" + image.key.String() + "?engine=fake&revision=1"
	took := stalled(g, addr, http.MethodPut, sbomPath)
	g.Expect(took).To(BeNumerically(">=", u.endpoint.sbomTimeout))
	g.Expect(took).To(BeNumerically("<", slack))
	_, err = u.scanner.Client.Findings(ctx, image.key)
	g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))

	// Java lookups get their own deadline.
	took = stalled(g, addr, http.MethodPost, "/v1/java/lookups")
	g.Expect(took).To(BeNumerically(">=", u.endpoint.lookupTimeout))
	g.Expect(took).To(BeNumerically("<", slack))

	// A request that is not let through is cut off as well, at the
	// shorter limit: one that is refused for its image, and one for a
	// path or a method that the endpoint does not have. The server reads
	// what is left of such a body, and would wait for it without an end.
	for _, route := range []struct{ method, path string }{
		{http.MethodPut, "/v1/sboms/" + images[1].key.String() + "?engine=fake&revision=1"},
		{http.MethodPut, "/v1/images"},
		{http.MethodPost, "/"},
		{http.MethodPatch, "/v1/java/lookups"},
	} {
		took := stalled(g, addr, route.method, route.path)
		g.Expect(took).To(BeNumerically(">=", u.endpoint.refusalTimeout), route.method+" "+route.path)
		g.Expect(took).To(BeNumerically("<", slack), route.method+" "+route.path)
	}

	// The deadline of one request does not stay on its connection: an
	// upload that follows a refused request on the same connection has
	// the time of an upload.
	conn, err := net.Dial("tcp", addr)
	g.Expect(err).ToNot(HaveOccurred())
	defer conn.Close()
	g.Expect(conn.SetDeadline(time.Now().Add(timeout))).To(Succeed())
	reader := bufio.NewReader(conn)
	_, err = fmt.Fprint(conn, "GET /v1/status HTTP/1.1\r\nHost: flux-scanner\r\n\r\n")
	g.Expect(err).ToNot(HaveOccurred())
	answer, err := http.ReadResponse(reader, nil)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(answer.StatusCode).To(Equal(http.StatusNotFound))
	_, _ = io.Copy(io.Discard, answer.Body)
	g.Expect(answer.Body.Close()).To(Succeed())
	sbom, err := fake.CompressedSBOM(image.reference, testPlatform)
	g.Expect(err).ToNot(HaveOccurred())
	_, err = fmt.Fprintf(conn, "PUT %s HTTP/1.1\r\nHost: flux-scanner\r\nContent-Length: %d\r\n\r\n", sbomPath, len(sbom))
	g.Expect(err).ToNot(HaveOccurred())
	// The body comes after the limit of a request that is not let through.
	wait := time.NewTimer(u.endpoint.refusalTimeout + 100*time.Millisecond)
	defer wait.Stop()
	<-wait.C
	_, err = conn.Write(sbom)
	g.Expect(err).ToNot(HaveOccurred())
	answer, err = http.ReadResponse(reader, nil)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(answer.StatusCode).To(Equal(http.StatusCreated))
	g.Expect(answer.Body.Close()).To(Succeed())
	_, err = u.scanner.Client.Findings(ctx, image.key)
	g.Expect(scannerclient.Reason(err)).To(BeElementOf("", scanner.ReasonScanPending))

	// The connections of the test are closed, and the server stops.
	g.Expect(conn.Close()).To(Succeed())
	http.DefaultClient.CloseIdleConnections()
	stop()
	g.Expect(<-stopped).ToNot(HaveOccurred())
	_, err = net.Dial("tcp", addr)
	g.Expect(err).To(HaveOccurred())
}
