// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
)

const image = "docker.io/valkey/valkey@sha256:1789cb9924bd0f2b8f1a4c8f4c1e3c1f6e0d6a3a4c1a2b3c4d5e6f708192a3b4"

var (
	linuxArm64 = scanner.Platform{OS: "linux", Arch: "arm64"}
	ctx        = context.Background()
)

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr string
	}{
		{name: "loopback", url: "http://127.0.0.1:9090"},
		{name: "a service", url: "https://flux-scanner.flux-system.svc:9443"},
		{name: "with a path", url: "http://127.0.0.1:9090/scanner/"},
		{name: "empty", url: "", wantErr: "is not an http or https URL"},
		{name: "no scheme", url: "127.0.0.1:9090", wantErr: "is not valid"},
		{name: "another scheme", url: "unix:///run/scanner.sock", wantErr: "is not an http or https URL"},
		{name: "no host", url: "http:///v1", wantErr: "is not an http or https URL"},
		{name: "not a URL", url: "http://[::1", wantErr: "is not valid"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			c, err := client.New(tt.url, nil)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(c).ToNot(BeNil())
		})
	}
}

// Every route of the scanner, called on a real one.
func TestClient_Scanner(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithJavaIndex())
	key := fake.Key(image, linuxArm64)
	sbom, err := fake.CompressedSBOM(image, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())

	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Engine).To(Equal("fake"))
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.JavaIndex.Build).To(Equal(fake.DefaultJavaIndexBuild))

	settings := fake.DefaultConfig()
	settings.Digest = "updated"
	settings.DatabaseProxy = &scanner.ProxyConfig{Address: "http://proxy.example", Password: "test password"}
	g.Expect(s.Client.PutConfig(ctx, settings)).To(Succeed())
	g.Expect(s.Engine.Config().Proxy).To(Equal(settings.DatabaseProxy))
	status, err = s.Client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Configured).To(BeTrue())
	g.Expect(status.ConfigDigest).To(Equal("updated"))

	_, err = s.Client.Findings(ctx, key)
	g.Expect(client.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))
	var apiErr *client.Error
	g.Expect(errors.As(err, &apiErr)).To(BeTrue())
	g.Expect(apiErr.StatusCode).To(Equal(http.StatusNotFound))
	g.Expect(err).To(MatchError("scanner answered 404 SBOMNotFound: the scanner has no SBOM of the image"))

	// The size is not known: the upload is sent in chunks.
	upload := client.Upload{Image: key, Engine: "fake", Revision: 1}
	g.Expect(s.Client.PutSBOM(ctx, upload, onlyReader{bytes.NewReader(sbom)})).To(Succeed())
	// The size is known.
	upload.Size = int64(len(sbom))
	g.Expect(s.Client.PutSBOM(ctx, upload, bytes.NewReader(sbom))).To(Succeed())
	s.Wait()

	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(Equal(fake.Findings(image, linuxArm64, fake.DefaultAdvisories())))

	answers, err := s.Client.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(image)}})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(answers).To(Equal([]scanner.JavaAnswer{{}}))

	removed, err := s.Client.SetImagesInUse(ctx, []scanner.ImageKey{key})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(removed).To(BeZero())

	// A client behind a path, as one behind a proxy is.
	prefixed := httptest.NewServer(http.StripPrefix("/scanner", s.Server().Handler()))
	defer prefixed.Close()
	c, err := client.New(prefixed.URL+"/scanner/", nil)
	g.Expect(err).ToNot(HaveOccurred())
	result, err = c.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))
	_, err = c.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
}

func TestClient_PutConfigErrors(t *testing.T) {
	const secret = "text from a Secret"
	g := NewWithT(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"reason":"InvalidConfig","message":"invalid CA certificate"}`)
	}))
	t.Cleanup(srv.Close)
	c, err := client.New(srv.URL, nil)
	g.Expect(err).NotTo(HaveOccurred())
	config := scanner.Config{DatabaseTLS: &scanner.TLSConfig{Key: secret}}
	err = c.PutConfig(ctx, config)
	g.Expect(client.Reason(err)).To(Equal(scanner.ReasonInvalidConfig))
	g.Expect(err).To(MatchError(ContainSubstring("invalid CA certificate")))
	srv.Close()
	err = c.PutConfig(ctx, config)
	g.Expect(err).To(MatchError(ContainSubstring("connection refused")))
	g.Expect(err.Error()).NotTo(ContainSubstring(secret))
}

// onlyReader hides every method of a reader but Read, so that the HTTP
// client cannot tell its size.
type onlyReader struct{ io.Reader }

// An upload that the scanner refuses is refused before its body is sent.
func TestClient_PutSBOM_RefusedBeforeBody(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) { o.MaxUploadSize = 1024 }))
	key := fake.Key(image, linuxArm64)

	tests := []struct {
		name       string
		upload     client.Upload
		wantReason string
	}{
		{
			name:       "another engine",
			upload:     client.Upload{Image: key, Engine: "trivy", Revision: 1, Size: 512},
			wantReason: scanner.ReasonEngineMismatch,
		},
		{
			name:       "over the limit",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 1, Size: 1 << 20},
			wantReason: scanner.ReasonTooLarge,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			body := &readCounter{reader: bytes.NewReader(make([]byte, tt.upload.Size))}

			err := s.Client.PutSBOM(ctx, tt.upload, body)
			g.Expect(client.Reason(err)).To(Equal(tt.wantReason))
			g.Expect(body.reads.Load()).To(BeZero(), "the body is not sent")
		})
	}

	// An image that is not valid is not sent at all.
	bad := client.Upload{Image: scanner.ImageKey{Digest: "latest", Platform: linuxArm64}, Engine: "fake", Revision: 1}
	g.Expect(s.Client.PutSBOM(ctx, bad, bytes.NewReader(nil))).To(MatchError(ContainSubstring("digest")))
	_, err := s.Client.Findings(ctx, bad.Image)
	g.Expect(err).To(MatchError(ContainSubstring("digest")))
	g.Expect(client.Reason(err)).To(BeEmpty())
}

// readCounter counts the calls to Read.
type readCounter struct {
	reader io.Reader
	reads  atomic.Int32
}

func (r *readCounter) Read(p []byte) (int, error) {
	r.reads.Add(1)
	return r.reader.Read(p)
}

// Answers that do not come from a scanner.
func TestClient_OtherAnswers(t *testing.T) {
	key := fake.Key(image, linuxArm64)

	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{
			name: "an error of a proxy",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "upstream connect error", http.StatusBadGateway)
			},
			wantErr: "scanner answered 502: upstream connect error",
		},
		{
			name:    "an error without a body",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
			wantErr: "scanner answered 503: Service Unavailable",
		},
		{
			name: "JSON that is not an error of the scanner",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"kind":"Status","code":403}`))
			},
			wantErr: `scanner answered 403: {"kind":"Status","code":403}`,
		},
		{
			name:    "a success that is not JSON",
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
			wantErr: "failed to read the answer of the scanner",
		},
		{
			name:    "fewer answers than queries",
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"answers":[]}`)) },
			wantErr: "scanner gave 0 answers to 1 queries",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			c, err := client.New(srv.URL, srv.Client())
			g.Expect(err).ToNot(HaveOccurred())

			_, err = c.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(image)}})
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			if tt.name == "fewer answers than queries" {
				return
			}
			_, err = c.Findings(ctx, key)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			_, err = c.Status(ctx)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			_, err = c.SetImagesInUse(ctx, nil)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(client.Reason(err)).To(BeEmpty())
		})
	}
}

// A scanner that cannot be reached, and a call that is given up.
func TestClient_NoAnswer(t *testing.T) {
	g := NewWithT(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	c, err := client.New(srv.URL, nil)
	g.Expect(err).ToNot(HaveOccurred())
	srv.Close()
	key := fake.Key(image, linuxArm64)

	_, err = c.Status(ctx)
	g.Expect(err).To(HaveOccurred())
	g.Expect(client.Reason(err)).To(BeEmpty())
	_, err = c.Findings(ctx, key)
	g.Expect(err).To(HaveOccurred())
	_, err = c.SetImagesInUse(ctx, nil)
	g.Expect(err).To(HaveOccurred())
	_, err = c.LookupJava(ctx, nil)
	g.Expect(err).To(HaveOccurred())
	err = c.PutSBOM(ctx, client.Upload{Image: key, Engine: "fake", Revision: 1}, bytes.NewReader(nil))
	g.Expect(err).To(HaveOccurred())

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	s := fake.Start(t)
	_, err = s.Client.Status(cancelled)
	g.Expect(err).To(MatchError(context.Canceled))
}

// Only a 201 says that an SBOM is on the volume. Any other answer, also
// another success and also a redirect, is not an acknowledgement: the Job
// would end as uploaded and the image would never have an SBOM.
func TestClient_PutSBOM_Acknowledged(t *testing.T) {
	key := fake.Key(image, linuxArm64)
	// A server that must not be reached: the redirects point at it.
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{name: "201", handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) }},
		{
			name:    "200, the page of a proxy",
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>welcome</html>")) },
			wantErr: "scanner answered 200: <html>welcome</html>",
		},
		{
			name:    "204",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
			wantErr: "scanner answered 204: No Content",
		},
		{
			name:    "202",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) },
			wantErr: "scanner answered 202: Accepted",
		},
		{
			// A client that follows it sends a GET, which a page answers with 200.
			name: "302",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+"/login", http.StatusFound)
			},
			wantErr: "scanner answered 302",
		},
		{
			// A client that follows it sends the body to another server.
			name: "307",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
			},
			wantErr: "scanner answered 307",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			httpClient := srv.Client()
			c, err := client.New(srv.URL, httpClient)
			g.Expect(err).ToNot(HaveOccurred())

			err = c.PutSBOM(ctx, client.Upload{Image: key, Engine: "fake", Revision: 1}, bytes.NewReader([]byte("sbom")))

			g.Expect(followed.Load()).To(BeZero(), "no redirect is followed")
			g.Expect(httpClient.CheckRedirect).To(BeNil(), "the client of the caller is not changed")
			if tt.wantErr == "" {
				g.Expect(err).ToNot(HaveOccurred())
				return
			}
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			var apiErr *client.Error
			g.Expect(errors.As(err, &apiErr)).To(BeTrue())
			g.Expect(client.Reason(err)).To(BeEmpty())
		})
	}

	t.Run("no other route follows a redirect either", func(t *testing.T) {
		g := NewWithT(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusMovedPermanently)
		}))
		defer srv.Close()
		c, err := client.New(srv.URL, nil)
		g.Expect(err).ToNot(HaveOccurred())

		_, err = c.Status(ctx)
		g.Expect(err).To(MatchError(ContainSubstring("scanner answered 301")))
		_, err = c.Findings(ctx, key)
		g.Expect(err).To(MatchError(ContainSubstring("scanner answered 301")))
		_, err = c.SetImagesInUse(ctx, nil)
		g.Expect(err).To(MatchError(ContainSubstring("scanner answered 301")))
		g.Expect(followed.Load()).To(BeZero())
		g.Expect(http.DefaultClient.CheckRedirect).To(BeNil())
	})
}

// A list of Java lookups that is over the limits of one batch is sent as
// several, and the answers come back as one list in the order of the
// queries.
func TestClient_LookupJava_Batches(t *testing.T) {
	// The scanner of this test answers each query with its group, and
	// records the size of each batch.
	var mu sync.Mutex
	var batches []int
	failAt := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var lookup scanner.JavaLookup
		if err := json.NewDecoder(r.Body).Decode(&lookup); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		batches = append(batches, len(lookup.Queries))
		fail := failAt == len(batches)
		mu.Unlock()
		if fail || len(lookup.Queries) > scanner.MaxJavaQueries || r.ContentLength > scanner.MaxJavaLookupSize {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_ = json.NewEncoder(w).Encode(scanner.APIError{Reason: scanner.ReasonTooLarge, Message: "too large"})
			return
		}
		answers := scanner.JavaAnswers{Answers: make([]scanner.JavaAnswer, 0, len(lookup.Queries))}
		for _, query := range lookup.Queries {
			answers.Answers = append(answers.Answers, scanner.JavaAnswer{Found: true, Version: query.Version})
		}
		_ = json.NewEncoder(w).Encode(answers)
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	numbered := func(n int, group string) []scanner.JavaQuery {
		queries := make([]scanner.JavaQuery, n)
		for i := range queries {
			queries[i] = scanner.JavaQuery{GroupID: group, Version: strconv.Itoa(i)}
		}
		return queries
	}

	tests := []struct {
		name        string
		queries     []scanner.JavaQuery
		failAt      int
		wantBatches []int
		wantErr     string
	}{
		{name: "no queries", queries: nil, wantBatches: []int{0}},
		{name: "one batch", queries: numbered(scanner.MaxJavaQueries, "g"), wantBatches: []int{10_000}},
		{name: "one query more", queries: numbered(scanner.MaxJavaQueries+1, "g"), wantBatches: []int{10_000, 1}},
		{name: "several batches", queries: numbered(25_000, "g"), wantBatches: []int{10_000, 10_000, 5_000}},
		{
			name:        "a batch over the size of a body is sent in halves",
			queries:     numbered(6_000, strings.Repeat("g", 1000)),
			wantBatches: []int{3_000, 3_000},
		},
		{
			name:        "the halves of the halves",
			queries:     numbered(6_000, strings.Repeat("g", 2000)),
			wantBatches: []int{1_500, 1_500, 1_500, 1_500},
		},
		{
			name:        "a query that is over the size on its own is sent, and refused",
			queries:     numbered(1, strings.Repeat("g", scanner.MaxJavaLookupSize)),
			wantBatches: []int{1},
			wantErr:     "scanner answered 413 TooLarge",
		},
		{name: "the second batch fails", queries: numbered(25_000, "g"), failAt: 2, wantBatches: []int{10_000, 10_000}, wantErr: "scanner answered 413"},
		{
			name:        "the first half fails",
			queries:     numbered(6_000, strings.Repeat("g", 1000)),
			failAt:      1,
			wantBatches: []int{3_000},
			wantErr:     "scanner answered 413",
		},
		{
			name:        "the second half fails",
			queries:     numbered(6_000, strings.Repeat("g", 1000)),
			failAt:      2,
			wantBatches: []int{3_000, 3_000},
			wantErr:     "scanner answered 413",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			mu.Lock()
			batches, failAt = nil, tt.failAt
			mu.Unlock()

			answers, err := c.LookupJava(ctx, tt.queries)

			mu.Lock()
			defer mu.Unlock()
			g.Expect(batches).To(Equal(tt.wantBatches))
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(answers).To(HaveLen(len(tt.queries)))
			for i, answer := range answers {
				if answer.Version != strconv.Itoa(i) {
					t.Fatalf("answer %d is the answer to query %s", i, answer.Version)
				}
			}
		})
	}
}
