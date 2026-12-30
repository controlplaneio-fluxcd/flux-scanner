// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/util/cert"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

// uploadToken asks the API server for a token bound to pod, or an unbound token when pod is nil.
func uploadToken(t *testing.T, namespace, account, audience string, pod *corev1.Pod) string {
	t.Helper()
	req := &authv1.TokenRequest{Spec: authv1.TokenRequestSpec{Audiences: []string{audience}}}
	if pod != nil {
		req.Spec.BoundObjectRef = &authv1.BoundObjectReference{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID}
	}
	sa := &corev1.ServiceAccount{Namespace: namespace, Name: account}
	NewWithT(t).Expect(testClient.SubResource("token").Create(t.Context(), sa, req)).To(Succeed())
	return req.Status.Token
}

// failingTokenReview simulates failed TokenReviews for selected test tokens.
type failingTokenReview struct {
	client.Client
}

func (c failingTokenReview) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if review, ok := obj.(*authv1.TokenReview); ok {
		switch review.Spec.Token {
		case "test-rejected-token":
			review.Status = authv1.TokenReviewStatus{Error: "credential expired"}
			return nil
		case "test-unavailable-token":
			return errors.New("API server unavailable")
		case "stalled":
			<-ctx.Done()
			return ctx.Err()
		}
	}
	return c.Client.Create(ctx, obj, opts...)
}

func TestUploadServer_TokenReview(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	u := newUploadTest(t, g)
	images := newTestImages(3)
	job := u.createJob(ctx, g, images[0])
	pod := testJobPod(job)
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	otherJob := u.createJob(ctx, g, images[1])
	other := testJobPod(otherJob)
	g.Expect(testClient.Create(ctx, other)).To(Succeed())
	finishedJob := u.createJob(ctx, g, images[2])
	finished := playJob(ctx, g, finishedJob, "complete")
	orphan := testJobPod(job)
	orphan.OwnerReferences = nil
	g.Expect(testClient.Create(ctx, orphan)).To(Succeed())
	replaced := testJobPod(job)
	replaced.OwnerReferences[0].UID = "previous-job"
	g.Expect(testClient.Create(ctx, replaced)).To(Succeed())
	const otherAccount = "other-account"
	g.Expect(testClient.Create(ctx, &corev1.ServiceAccount{Namespace: u.namespace, Name: otherAccount})).To(Succeed())
	foreign := testJobPod(job)
	foreign.Spec.ServiceAccountName = otherAccount
	g.Expect(testClient.Create(ctx, foreign)).To(Succeed())

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the scanner received an Authorization header")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	var err error
	u.endpoint.ScannerURL, err = url.Parse(backend.URL)
	g.Expect(err).NotTo(HaveOccurred())
	u.endpoint.CertWatcher = &certwatcher.CertWatcher{}
	u.Jobs.Client = failingTokenReview{testEnv.Manager.GetClient()}
	for _, obj := range []client.Object{job, otherJob, finishedJob, pod, other, finished, orphan, replaced, foreign} {
		key := client.ObjectKeyFromObject(obj)
		cached := obj.DeepCopyObject().(client.Object)
		g.Eventually(func() (string, error) {
			err := u.Jobs.Get(ctx, key, cached)
			return cached.GetResourceVersion(), err
		}, timeout).Should(Equal(obj.GetResourceVersion()), "%T %s", obj, key)
	}
	handler := u.endpoint.Handler()
	token := func(pod *corev1.Pod) string {
		return uploadToken(t, u.namespace, SBOMJobName, uploadAudience, pod)
	}
	for _, tt := range []struct {
		name, token    string
		upload, lookup int
		logError       string
	}{
		{"no token", "", 401, 401, ""},
		{"another audience", uploadToken(t, u.namespace, SBOMJobName, "another-audience", pod), 401, 401, ""},
		{"another service account", uploadToken(t, u.namespace, otherAccount, uploadAudience, foreign), 401, 401, ""},
		{"unbound token", token(nil), 401, 401, ""},
		{"not a Job pod", token(orphan), 403, 403, ""},
		{"finished Job", token(finished), 403, 403, ""},
		{"replaced Job", token(replaced), 403, 403, ""},
		{"another image", token(other), 403, 204, ""},
		{"right pod", token(pod), 204, 204, ""},
		{"rejected TokenReview", "test-rejected-token", 401, 401, "credential expired"},
		{"failed TokenReview", "test-unavailable-token", 503, 503, "API server unavailable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			for _, route := range []struct {
				method, path string
				status       int
			}{
				{http.MethodPut, "/v1/sboms/" + images[0].key.String(), tt.upload},
				{http.MethodPost, "/v1/java/lookups", tt.lookup},
			} {
				var log bytes.Buffer
				ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
				req := httptest.NewRequestWithContext(ctx, route.method, route.path, nil)
				if tt.token != "" {
					req.Header.Set("Authorization", "Bearer "+tt.token)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				g.Expect(rec.Code).To(Equal(route.status), route.method)
				if tt.token != "" && strings.Contains(log.String(), tt.token) {
					t.Fatal("the upload token was logged")
				}
				if tt.logError != "" {
					var entry map[string]any
					g.Expect(json.NewDecoder(&log).Decode(&entry)).To(Succeed())
					g.Expect(entry).To(HaveKeyWithValue("error", ContainSubstring(tt.logError)))
					g.Expect(entry).To(HaveKeyWithValue("status", float64(route.status)))
					g.Expect(rec.Body.String()).NotTo(ContainSubstring(tt.logError))
				}
				if route.status == http.StatusNoContent {
					continue
				}
				var refused scanner.APIError
				g.Expect(json.NewDecoder(rec.Body).Decode(&refused)).To(Succeed())
				switch route.status {
				case http.StatusUnauthorized:
					g.Expect(refused.Reason).To(Equal(ReasonUnauthorized))
				case http.StatusForbidden:
					g.Expect(refused.Reason).To(Equal(ReasonForbidden))
				case http.StatusServiceUnavailable:
					g.Expect(refused.Reason).To(Equal(scanner.ReasonInternal))
					g.Expect(rec.Header().Get("Retry-After")).To(Equal(uploadRetryAfter))
				}
			}
		})
	}
}

// writeUploadPair replaces the mounted pair and returns the PEM chain for a test client.
func writeUploadPair(t *testing.T, dir string) []byte {
	t.Helper()
	g := NewWithT(t)
	chain, key, err := cert.GenerateSelfSignedCertKey("127.0.0.1", nil, nil)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.WriteFile(filepath.Join(dir, "tls.crt"), chain, 0o600)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(dir, "tls.key"), key, 0o600)).To(Succeed())
	return chain
}

// startUploadTLS runs the listener and its certificate watcher on loopback.
func startUploadTLS(t *testing.T, u *uploadTest) (*http.Client, string) {
	t.Helper()
	g := NewWithT(t)
	dir := t.TempDir()
	roots := x509.NewCertPool()
	g.Expect(roots.AppendCertsFromPEM(writeUploadPair(t, dir))).To(BeTrue())
	watcher, err := certwatcher.New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	g.Expect(err).NotTo(HaveOccurred())
	u.endpoint.CertWatcher = watcher.WithWatchInterval(50 * time.Millisecond)
	u.endpoint.Listener, err = net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	u.url = "https://" + u.endpoint.Listener.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 2)
	go func() { stopped <- watcher.Start(ctx) }()
	go func() { stopped <- u.endpoint.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		for range 2 {
			g.Eventually(stopped, timeout).Should(Receive(BeNil()))
		}
	})
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: timeout}, dir
}

func TestUploadServer_TLSPodUpload(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	u := newUploadTest(t, g)
	image := newTestImages(1)[0]
	job := u.createJob(ctx, g, image)
	pod := testJobPod(job)
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	token := uploadToken(t, u.namespace, SBOMJobName, uploadAudience, pod)

	// TokenReview sees the live pod even when the cache has not seen it yet.
	cache := fakeclient.NewClientBuilder().WithScheme(u.Scheme).WithObjects(job).Build()
	var err error
	u.Jobs.Client, err = client.New(testEnv.Config, client.Options{Scheme: u.Scheme, Cache: &client.CacheOptions{Reader: cache}})
	g.Expect(err).NotTo(HaveOccurred())
	c, _ := startUploadTLS(t, u)
	path := u.url + "/v1/sboms/" + image.key.String() + "?engine=fake&revision=1"
	sbom, err := fake.CompressedSBOM(image.reference, testPlatform)
	g.Expect(err).NotTo(HaveOccurred())

	current := trimPod(pod)
	current.ResourceVersion = ""
	previous := current.DeepCopy()
	previous.UID = "old-uid"
	for _, tt := range []struct {
		name       string
		cached     *corev1.Pod
		status     int
		reason     string
		retryAfter string
	}{
		{"missing pod", nil, http.StatusServiceUnavailable, scanner.ReasonInternal, uploadRetryAfter},
		{"different pod UID", previous, http.StatusForbidden, ReasonForbidden, ""},
		{"matching pod", current, http.StatusCreated, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			if tt.cached != nil {
				g.Expect(cache.Create(ctx, tt.cached)).To(Succeed())
				t.Cleanup(func() { g.Expect(cache.Delete(ctx, tt.cached)).To(Succeed()) })
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, path, bytes.NewReader(sbom))
			g.Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := c.Do(req)
			g.Expect(err).NotTo(HaveOccurred())
			defer resp.Body.Close()
			g.Expect(resp.StatusCode).To(Equal(tt.status))
			g.Expect(resp.Header.Get("Retry-After")).To(Equal(tt.retryAfter))
			if tt.reason != "" {
				var refusal scanner.APIError
				g.Expect(json.NewDecoder(resp.Body).Decode(&refusal)).To(Succeed())
				g.Expect(refusal.Reason).To(Equal(tt.reason))
				g.Expect(u.uploaded()).To(BeEmpty())
				return
			}
			g.Expect(u.uploaded()).To(HaveKey(job.UID))
			u.scanner.Wait()
			result, err := u.scanner.Client.Findings(ctx, image.key)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(result.Findings).To(Equal(fake.Findings(image.reference, testPlatform, fake.DefaultAdvisories())))
		})
	}
}

func TestUploadServer_CertificateRenewal(t *testing.T) {
	g := NewWithT(t)
	u := newUploadTest(t, g)
	c, dir := startUploadTLS(t, u)
	resp, err := c.Get(u.url)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(resp.Body.Close()).To(Succeed())
	newRoots := x509.NewCertPool()
	g.Expect(newRoots.AppendCertsFromPEM(writeUploadPair(t, dir))).To(BeTrue())
	g.Eventually(func() error {
		conn, err := tls.Dial("tcp", u.endpoint.Listener.Addr().String(), &tls.Config{RootCAs: newRoots})
		if err != nil {
			return err
		}
		return conn.Close()
	}, timeout).Should(Succeed())
}

func TestUploadServer_HTTP2(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	u := newUploadTest(t, g)
	image := newTestImages(1)[0]
	pod := testJobPod(u.createJob(ctx, g, image))
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	token := uploadToken(t, u.namespace, SBOMJobName, uploadAudience, pod)
	u.Jobs.Client = failingTokenReview{testClient}
	u.endpoint.refusalTimeout = 300 * time.Millisecond
	u.endpoint.sbomTimeout = time.Second
	c, _ := startUploadTLS(t, u)
	path := u.url + "/v1/sboms/" + image.key.String()
	body := &countingBody{Reader: strings.NewReader("refused SBOM")}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, path+"?engine=other&revision=1", body)
	g.Expect(err).NotTo(HaveOccurred())
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Expect", "100-continue")
	resp, err := c.Do(req)
	g.Expect(err).NotTo(HaveOccurred())
	defer resp.Body.Close()
	g.Expect(resp.ProtoMajor).To(Equal(2))
	g.Expect(resp.StatusCode).To(Equal(http.StatusConflict))
	var refusal scanner.APIError
	g.Expect(json.NewDecoder(resp.Body).Decode(&refusal)).To(Succeed())
	g.Expect(refusal.Reason).To(Equal(scanner.ReasonEngineMismatch))
	g.Expect(body.read.Load()).To(BeZero())

	for _, tt := range []struct {
		name, token string
		deadline    time.Duration
	}{
		{"stalled TokenReview", "stalled", u.endpoint.refusalTimeout},
		{"stalled upload", token, u.endpoint.sbomTimeout},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			body, writer := io.Pipe()
			defer writer.Close()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, path+"?engine=fake&revision=1", body)
			g.Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Authorization", "Bearer "+tt.token)
			start := time.Now()
			resp, err := c.Do(req)
			if err == nil {
				g.Expect(resp.Body.Close()).To(Succeed())
				g.Expect(resp.StatusCode).To(BeNumerically(">=", http.StatusBadRequest))
			}
			g.Expect(time.Since(start)).To(BeNumerically(">=", tt.deadline))
			g.Expect(time.Since(start)).To(BeNumerically("<", tt.deadline+3*time.Second))
		})
	}
}
