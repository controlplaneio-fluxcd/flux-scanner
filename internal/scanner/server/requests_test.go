// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// fullAfter is a writer that takes a number of bytes and then finds the
// volume full.
type fullAfter struct {
	file io.Writer
	room int
}

// Write writes what there is room for.
func (f *fullAfter) Write(p []byte) (int, error) {
	if len(p) > f.room {
		n, _ := f.file.Write(p[:f.room])
		f.room -= n
		return n, &os.PathError{Op: "write", Path: "tmp", Err: syscall.ENOSPC}
	}
	n, err := f.file.Write(p)
	f.room -= n
	return n, err
}

// The volume can fill up between the check before an upload and the last
// write of the upload. The half-written file does not stay.
func TestServer_VolumeFullDuringUpload(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	sbom := sbomOf(t, imageA, fake.Packages(imageA, linuxArm64)[1])
	var written atomic.Int64
	s.Server().SetUploadFile(func(file io.Writer) io.Writer {
		return &fullAfter{file: countingWriter{file: file, written: &written}, room: len(sbom) / 2}
	})

	err := put(s, keyA, sbom)

	g.Expect(err).To(apiError(http.StatusInsufficientStorage, scanner.ReasonVolumeFull))
	g.Expect(written.Load()).To(Equal(int64(len(sbom)/2)), "a part of the upload was written")
	g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty(), "the part is removed")
	// The SBOM that was stored and its findings are as they were.
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))

	// A write that fails for another reason is an error of the scanner.
	s.Server().SetUploadFile(func(io.Writer) io.Writer { return failingWriter{} })
	g.Expect(put(s, keyA, sbom)).To(apiError(http.StatusInternalServerError, scanner.ReasonInternal))
	g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())
}

// countingWriter counts what is written through it.
type countingWriter struct {
	file    io.Writer
	written *atomic.Int64
}

// Write writes and counts.
func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.file.Write(p)
	c.written.Add(int64(n))
	return n, err
}

// failingWriter fails every write.
type failingWriter struct{}

// Write fails.
func (failingWriter) Write([]byte) (int, error) { return 0, syscall.EIO }

// request sends a request with a body to a scanner and returns the
// status and the body of the answer.
func request(t *testing.T, method, url, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(answer)
}

// A body is one JSON value. What follows it is not ignored: a body that
// was put together wrongly is not half obeyed.
func TestServer_BodyWithMore(t *testing.T) {
	s := fake.Start(t, fake.WithJavaIndex())
	s.Upload(imageA, linuxArm64)
	s.Clock.Advance(31 * day)

	tests := []struct {
		name   string
		method string
		path   string
		body   string
		want   int
	}{
		{name: "a second list of images", method: http.MethodPut, path: "/v1/images", body: `{"images":[]} {"images":[]}`, want: http.StatusBadRequest},
		{name: "text after the list of images", method: http.MethodPut, path: "/v1/images", body: `{"images":[]}x`, want: http.StatusBadRequest},
		{name: "a second batch of lookups", method: http.MethodPost, path: "/v1/java/lookups", body: `{"queries":[]}{"queries":[]}`, want: http.StatusBadRequest},
		{name: "white space after a batch of lookups", method: http.MethodPost, path: "/v1/java/lookups", body: `{"queries":[]}` + " \n", want: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			status, answer := request(t, tt.method, s.URL+tt.path, tt.body)
			g.Expect(status).To(Equal(tt.want), answer)
			if tt.want == http.StatusBadRequest {
				g.Expect(answer).To(ContainSubstring("it holds more than one JSON value"))
			}
			g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile(), "no retention ran")
		})
	}
}

// A batch of Java lookups is bounded in its queries and in its bytes:
// without a bound, a body of empty queries decodes to gigabytes.
func TestServer_JavaLookupLimits(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithJavaIndex())
	known := scanner.JavaAnswer{GroupID: "io.zipkin", ArtifactID: "zipkin-server", Version: "3.4.1"}
	g.Expect(s.Engine.PublishJavaIndex("java-2", s.Clock.Now(), map[string]scanner.JavaAnswer{
		fake.JarSHA1(imageA): known,
	})).To(Succeed())
	s.Update()
	batch := func(queries int) string {
		return `{"queries":[` + strings.TrimSuffix(strings.Repeat("{},", queries), ",") + `]}`
	}

	status, answer := request(t, http.MethodPost, s.URL+"/v1/java/lookups", batch(scanner.MaxJavaQueries))
	g.Expect(status).To(Equal(http.StatusOK), "the largest batch is answered")
	g.Expect(strings.Count(answer, `"found"`)).To(Equal(scanner.MaxJavaQueries))

	status, answer = request(t, http.MethodPost, s.URL+"/v1/java/lookups", batch(scanner.MaxJavaQueries+1))
	g.Expect(status).To(Equal(http.StatusRequestEntityTooLarge))
	g.Expect(answer).To(ContainSubstring(`"reason":"TooLarge"`))
	g.Expect(answer).To(ContainSubstring("the batch has 10001 queries, over the limit of 10000"))

	large := `{"queries":[{"groupID":"` + strings.Repeat("a", scanner.MaxJavaLookupSize) + `"}]}`
	status, answer = request(t, http.MethodPost, s.URL+"/v1/java/lookups", large)
	g.Expect(status).To(Equal(http.StatusRequestEntityTooLarge))
	g.Expect(answer).To(ContainSubstring("the body is over the limit of 4194304 bytes"))

	// The client sends a longer list as several batches, and the caller
	// gets one list of answers in the order of its queries.
	var requests atomic.Int32
	counted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		s.Server().Handler().ServeHTTP(w, r)
	}))
	defer counted.Close()
	c, err := client.New(counted.URL, nil)
	g.Expect(err).ToNot(HaveOccurred())

	queries := make([]scanner.JavaQuery, 2*scanner.MaxJavaQueries+500)
	for i := range queries {
		queries[i] = scanner.JavaQuery{SHA1: fake.JarSHA1(imageB)}
		if i%7 == 0 {
			queries[i] = scanner.JavaQuery{SHA1: fake.JarSHA1(imageA)}
		}
	}
	answers, err := c.LookupJava(ctx, queries)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(requests.Load()).To(Equal(int32(3)))
	g.Expect(answers).To(HaveLen(len(queries)))
	found := known
	found.Found = true
	for i, answer := range answers {
		if i%7 == 0 {
			g.Expect(answer).To(Equal(found), "answer %d", i)
		} else {
			g.Expect(answer).To(Equal(scanner.JavaAnswer{}), "answer %d", i)
		}
	}

	// A batch under the number of queries and over the size of a body
	// is sent in halves.
	requests.Store(0)
	long := make([]scanner.JavaQuery, 3000)
	for i := range long {
		long[i] = scanner.JavaQuery{GroupID: strings.Repeat("g", 2000), ArtifactID: "zipkin-server"}
		if i == 2999 {
			long[i] = scanner.JavaQuery{SHA1: fake.JarSHA1(imageA)}
		}
	}
	answers, err = c.LookupJava(ctx, long)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(requests.Load()).To(Equal(int32(2)))
	g.Expect(answers).To(HaveLen(3000))
	g.Expect(answers[0].Found).To(BeFalse())
	g.Expect(answers[2999]).To(Equal(found))
}

// A client that stalls does not keep what its request holds: the temp
// file of an upload, or the database build that an answer is made from.
func TestServer_StalledClient(t *testing.T) {
	// dial opens a connection to a scanner and sends the start of a
	// request on it.
	dial := func(t *testing.T, url, start string) net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		// The test fails, and does not hang, when no answer comes.
		if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte(start)); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	t.Run("an upload that stops half-way", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		s.Server().SetTimeouts(50*time.Millisecond, time.Minute)
		sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())

		conn := dial(t, s.URL, fmt.Sprintf(
			"PUT /v1/sboms/sha256:%s/linux/arm64?engine=fake&revision=1 HTTP/1.1\r\nHost: scanner\r\nContent-Length: %d\r\n\r\n%s",
			hexA, len(sbom), sbom[:len(sbom)/2]))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		g.Expect(err).ToNot(HaveOccurred())
		defer resp.Body.Close()
		answer, err := io.ReadAll(resp.Body)
		g.Expect(err).ToNot(HaveOccurred())

		g.Expect(resp.StatusCode).To(Equal(http.StatusBadRequest))
		g.Expect(string(answer)).To(ContainSubstring("the upload ended early"))
		g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())
		g.Expect(sbomFile(s, hexA, "1")).ToNot(BeAnExistingFile())
	})

	t.Run("a list of images that stops half-way", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		s.Server().SetTimeouts(50*time.Millisecond, time.Minute)

		conn := dial(t, s.URL, "PUT /v1/images HTTP/1.1\r\nHost: scanner\r\nContent-Length: 100\r\n\r\n"+`{"images":[`)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		g.Expect(err).ToNot(HaveOccurred())
		defer resp.Body.Close()
		g.Expect(resp.StatusCode).To(Equal(http.StatusBadRequest))
	})

	t.Run("an answer that is not read", func(t *testing.T) {
		g := NewWithT(t)
		// The findings of the image are larger than what a connection
		// takes before its other end reads.
		s := fake.Start(t, fake.WithoutDatabase())
		g.Expect(s.Engine.PublishDatabase("db-1", s.Clock.Now(), fake.Advisory{
			Package:  "libfake",
			ID:       "CVE-2026-0001",
			Severity: fluxcdv1.SeverityHigh,
			State:    scanner.FixStateFixed,
			Fix:      []string{strings.Repeat("9", 24<<20)},
		})).To(Succeed())
		s.Update()
		s.Upload(imageA, linuxArm64)
		s.Server().SetTimeouts(50*time.Millisecond, time.Minute)

		answered := make(chan struct{})
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.Server().Handler().ServeHTTP(w, r)
			close(answered)
		}))
		defer front.Close()

		dial(t, front.URL, fmt.Sprintf("GET /v1/findings/sha256:%s/linux/arm64 HTTP/1.1\r\nHost: scanner\r\n\r\n", hexA))
		g.Eventually(answered, 30*time.Second).Should(BeClosed(), "the scanner gives up on the answer")
	})
}

// Run ends when it is told to, also while the rescan after a database
// switch waits for a scan that an upload started.
func TestServer_Run_StopsDuringRescan(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(engine.PublishDatabase("db-1", time.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	st, err := store.Open(filepath.Join(dir, "volume"), "fake")
	g.Expect(err).ToNot(HaveOccurred())
	defer st.Close()
	srv, err := server.New(server.Options{Engine: engine, Store: st})
	g.Expect(err).ToNot(HaveOccurred())
	ticks := make(chan time.Time)
	srv.SetTicks(func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} })
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	c, err := client.New(api.URL, nil)
	g.Expect(err).ToNot(HaveOccurred())

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Run(runCtx) }()
	ticks <- time.Now()

	// The scan of the upload hangs in the engine until it is stopped.
	entered := make(chan struct{}, 16)
	engine.OnScan(func(ctx context.Context, _, _ string) error {
		entered <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})
	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	key := fake.Key(imageA, linuxArm64)
	g.Expect(c.PutSBOM(ctx, client.Upload{Image: key, Engine: "fake", Revision: 1}, strings.NewReader(string(sbom)))).To(Succeed())
	<-entered

	// The next check switches the database, and its rescan waits for
	// the image that is being scanned.
	g.Expect(engine.PublishDatabase("db-2", time.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	ticks <- time.Now()
	g.Eventually(func() (string, error) {
		status, err := c.Status(ctx)
		if err != nil {
			return "", err
		}
		return status.Database.Build, nil
	}).Should(Equal("db-2"))

	cancel()
	g.Eventually(done, 30*time.Second).Should(Receive(BeNil()))
}

// A scanner whose API cannot be served any more must not go on updating
// its databases with nobody to ask it anything: it ends, with the error.
func TestServer_Serve_Fails(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(engine.PublishDatabase("db-1", time.Now())).To(Succeed())
	st, err := store.Open(filepath.Join(dir, "volume"), "fake")
	g.Expect(err).ToNot(HaveOccurred())
	defer st.Close()
	srv, err := server.New(server.Options{Engine: engine, Store: st})
	g.Expect(err).ToNot(HaveOccurred())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).ToNot(HaveOccurred())

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, listener) }()
	c, err := client.New("http://"+listener.Addr().String(), nil)
	g.Expect(err).ToNot(HaveOccurred())
	g.Eventually(func() (bool, error) {
		status, err := c.Status(ctx)
		if err != nil {
			return false, err
		}
		return status.Ready, nil
	}).Should(BeTrue())

	// The listener fails under the server.
	g.Expect(listener.Close()).To(Succeed())

	g.Eventually(done, 30*time.Second).Should(Receive(MatchError(ContainSubstring("the API cannot be served"))))
}

// The headers of a request are bounded far below the megabyte that the
// HTTP server takes by default.
func TestServer_Serve_LargeHeaders(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(engine.PublishDatabase("db-1", time.Now())).To(Succeed())
	st, err := store.Open(filepath.Join(dir, "volume"), "fake")
	g.Expect(err).ToNot(HaveOccurred())
	defer st.Close()
	srv, err := server.New(server.Options{Engine: engine, Store: st})
	g.Expect(err).ToNot(HaveOccurred())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).ToNot(HaveOccurred())
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(runCtx, listener) }()

	get := func(header string) int {
		req, err := http.NewRequest(http.MethodGet, "http://"+listener.Addr().String()+"/v1/status", nil)
		g.Expect(err).ToNot(HaveOccurred())
		req.Header.Set("X-Padding", header)
		resp, err := http.DefaultClient.Do(req)
		g.Expect(err).ToNot(HaveOccurred())
		defer resp.Body.Close()
		return resp.StatusCode
	}
	g.Expect(get(strings.Repeat("a", 32<<10))).To(Equal(http.StatusOK))
	g.Expect(get(strings.Repeat("a", 128<<10))).To(Equal(http.StatusRequestHeaderFieldsTooLarge))

	cancel()
	g.Expect(<-done).ToNot(HaveOccurred())
}

// slowPublisher is an engine whose database can be made to hang when it
// is asked for its newest build, whatever its context says, as a call
// into a library that does not watch its context hangs.
type slowPublisher struct {
	scanner.Engine
	database *hangingDatabase
}

// Database returns the database that can hang.
func (p slowPublisher) Database() scanner.Database { return p.database }

// hangingDatabase is the database of slowPublisher.
type hangingDatabase struct {
	scanner.Database

	hang    atomic.Bool
	entered chan struct{}
	release chan struct{}
}

// Latest hangs until it is released, once it was told to.
func (d *hangingDatabase) Latest(ctx context.Context) (string, error) {
	if d.hang.Load() {
		d.entered <- struct{}{}
		<-d.release
	}
	return d.Database.Latest(ctx)
}

// The contexts of the scans that uploads started are cancelled when the
// scanner is told to stop, and not when its loop gets to it: the loop can
// be held up, and a pod has a few seconds to end. The loop itself is not
// ended by this. Run returns when the call that holds it up returns,
// which is the engine's to do, and which this test does by hand.
func TestServer_Run_StopsTheScansAtOnce(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(engine.PublishDatabase("db-1", time.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	database := &hangingDatabase{
		Database: engine.Database(),
		entered:  make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
	release := sync.OnceFunc(func() { close(database.release) })
	t.Cleanup(release)
	st, err := store.Open(filepath.Join(dir, "volume"), "fake")
	g.Expect(err).ToNot(HaveOccurred())
	defer st.Close()
	srv, err := server.New(server.Options{Engine: slowPublisher{Engine: engine, database: database}, Store: st})
	g.Expect(err).ToNot(HaveOccurred())
	ticks := make(chan time.Time)
	srv.SetTicks(func(time.Duration) (<-chan time.Time, func()) { return ticks, func() {} })
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	c, err := client.New(api.URL, nil)
	g.Expect(err).ToNot(HaveOccurred())

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Run(runCtx) }()
	ticks <- time.Now()

	// The scan of the upload hangs in the engine until it is stopped.
	entered := make(chan struct{}, 1)
	stopped := make(chan struct{})
	engine.OnScan(func(ctx context.Context, _, _ string) error {
		entered <- struct{}{}
		<-ctx.Done()
		close(stopped)
		return ctx.Err()
	})
	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	key := fake.Key(imageA, linuxArm64)
	g.Expect(c.PutSBOM(ctx, client.Upload{Image: key, Engine: "fake", Revision: 1}, strings.NewReader(string(sbom)))).To(Succeed())
	<-entered

	// The loop of the scanner is held up in the engine.
	database.hang.Store(true)
	ticks <- time.Now()
	<-database.entered

	cancel()
	g.Eventually(stopped, 10*time.Second).Should(BeClosed(), "the scan is stopped while the loop is held up")
	release()
	g.Eventually(done, 30*time.Second).Should(Receive(BeNil()))
}

// hangingIndexer is an engine whose Java lookups last until their
// context ends, as a lookup in a large index lasts.
type hangingIndexer struct {
	fake.JavaEngine
	entered chan struct{}
}

// LookupJava returns when its context ends.
func (e hangingIndexer) LookupJava(ctx context.Context, _ string, _ []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
	e.entered <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

// served starts a scanner on a listener of its own, as a scanner program
// runs it, once configure has set it up. It returns the address of the
// scanner, the function that stops it and the channel that gets what
// Serve returns.
func served(t *testing.T, engine scanner.Engine, dir string, configure func(*server.Server)) (url string, stop func(), done chan error) {
	t.Helper()
	g := NewWithT(t)
	st, err := store.Open(filepath.Join(dir, "volume"), "fake")
	g.Expect(err).ToNot(HaveOccurred())
	t.Cleanup(func() { _ = st.Close() })
	srv, err := server.New(server.Options{Engine: engine, Store: st})
	g.Expect(err).ToNot(HaveOccurred())
	configure(srv)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).ToNot(HaveOccurred())
	serveCtx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	done = make(chan error, 1)
	go func() { done <- srv.Serve(serveCtx, listener) }()

	url = "http://" + listener.Addr().String()
	c, err := client.New(url, nil)
	g.Expect(err).ToNot(HaveOccurred())
	g.Eventually(func() (bool, error) {
		status, err := c.Status(ctx)
		if err != nil {
			return false, err
		}
		return status.Ready, nil
	}).Should(BeTrue())
	return url, stop, done
}

// A request does not outlive the scanner. The server waits a while for
// the requests that run when it stops, and it does not stop them: their
// context does, and a request that holds a build of a database gives it
// back.
func TestServer_Serve_RequestsEndWithTheServer(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	fakeEngine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(fakeEngine.PublishDatabase("db-1", time.Now())).To(Succeed())
	g.Expect(fakeEngine.PublishJavaIndex("java-1", time.Now(), nil)).To(Succeed())
	engine := hangingIndexer{JavaEngine: fake.JavaEngine{Engine: fakeEngine}, entered: make(chan struct{}, 1)}
	url, stop, done := served(t, engine, dir, func(srv *server.Server) {
		// Without its context the lookup would run for these minutes.
		srv.SetTimeouts(5*time.Minute, 5*time.Minute)
	})

	c, err := client.New(url, nil)
	g.Expect(err).ToNot(HaveOccurred())
	answered := make(chan error, 1)
	go func() {
		_, err := c.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(imageA)}})
		answered <- err
	}()
	<-engine.entered

	stop()
	g.Eventually(done, 30*time.Second).Should(Receive(BeNil()))
	g.Eventually(answered, 30*time.Second).Should(Receive(HaveOccurred()))
}

// The requests that run when the scanner stops have a while to end. A
// client that stalls in the middle of an upload does not end its request,
// so its connection is closed, and its request ends with that.
func TestServer_Serve_ClosesWhatIsLeft(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(engine.PublishDatabase("db-1", time.Now())).To(Succeed())
	// The upload is under way once a part of it is written.
	writing := make(chan struct{})
	started := sync.OnceFunc(func() { close(writing) })
	url, stop, done := served(t, engine, dir, func(srv *server.Server) {
		srv.SetTimeouts(5*time.Minute, 50*time.Millisecond)
		srv.SetUploadFile(func(file io.Writer) io.Writer {
			return writerFunc(func(p []byte) (int, error) {
				started()
				return file.Write(p)
			})
		})
	})

	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	conn, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
	g.Expect(err).ToNot(HaveOccurred())
	defer conn.Close()
	g.Expect(conn.SetDeadline(time.Now().Add(30 * time.Second))).To(Succeed())
	_, err = fmt.Fprintf(conn,
		"PUT /v1/sboms/sha256:%s/linux/arm64?engine=fake&revision=1 HTTP/1.1\r\nHost: scanner\r\nContent-Length: %d\r\n\r\n%s",
		hexA, len(sbom), sbom[:len(sbom)/2])
	g.Expect(err).ToNot(HaveOccurred())
	<-writing

	stop()
	g.Eventually(done, 30*time.Second).Should(Receive(MatchError(ContainSubstring("requests were still running 50ms after the server stopped"))))
	// The connection is closed, so the request ends and its part of an
	// upload is removed.
	_, err = io.ReadAll(conn)
	g.Expect(errors.Is(err, os.ErrDeadlineExceeded)).To(BeFalse(), "the connection is not left open")
	g.Eventually(func() ([]os.DirEntry, error) {
		return os.ReadDir(filepath.Join(dir, "volume", "fake", "tmp"))
	}, 30*time.Second).Should(BeEmpty())
}

// writerFunc is a function as a writer.
type writerFunc func(p []byte) (int, error)

// Write calls the function.
func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
