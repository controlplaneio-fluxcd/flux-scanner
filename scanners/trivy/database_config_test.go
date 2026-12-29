// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

func TestDatabase_TLS(t *testing.T) {
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
	java := publishJavaIndex(t, registry, metadataTime)
	for _, tt := range []struct {
		name string
		auth tls.ClientAuthType
	}{
		{"private CA", tls.NoClientCert},
		{"client certificate required", tls.RequireAnyClientCert},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			mirror := httptest.NewUnstartedServer(registry.routes)
			mirror.TLS = &tls.Config{ClientAuth: tt.auth, MinVersion: tls.VersionTLS12}
			mirror.StartTLS()
			t.Cleanup(mirror.Close)
			pair := testTLSMaterial(t, mirror)
			engine := newEngine(t, Options{})
			config := scanner.EngineConfig{Trivy: testRepositories(mirror.Listener.Addr().String())}
			g.Expect(engine.Configure(config)).To(BeTrue())
			_, err := engine.Database().Latest(ctx)
			g.Expect(err).To(HaveOccurred())

			config.TLS = &scanner.TLSConfig{CA: pair.CA}
			g.Expect(engine.Configure(config)).To(BeTrue())
			if tt.auth == tls.RequireAnyClientCert {
				_, err := engine.Database().Latest(ctx)
				g.Expect(err).To(HaveOccurred())
				config.TLS.Cert, config.TLS.Key = pair.Cert, pair.Key
				g.Expect(engine.Configure(config)).To(BeTrue())
			}
			g.Expect(engine.Configure(config)).To(BeFalse())
			checkDownload(t, engine.Database(), build)
			checkDownload(t, engine.JavaIndex(), java)
		})
	}
}

// testTLSMaterial trusts the test server and uses its key pair as a client certificate.
func testTLSMaterial(t *testing.T, mirror *httptest.Server) *scanner.TLSConfig {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(mirror.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return &scanner.TLSConfig{CA: cert, Cert: cert, Key: key}
}

// checkDownload asks for the latest build and verifies its downloaded files.
func checkDownload(t *testing.T, db scanner.Database, build string) {
	t.Helper()
	g := NewWithT(t)
	g.Expect(db.Latest(ctx)).To(Equal(build))
	dir := t.TempDir()
	g.Expect(db.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	g.Expect(db.Check(ctx, dir)).To(Equal(metadataTime))
}

func TestDatabase_Proxy(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
	java := publishJavaIndex(t, registry, metadataTime)
	target, err := url.Parse("http://" + registry.host)
	g.Expect(err).NotTo(HaveOccurred())
	forward := httputil.NewSingleHostReverseProxy(target)
	const user, password = "scanner", "proxy:p@ssword"
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Proxy-Authorization") != auth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
			http.Error(w, "proxy refused", http.StatusProxyAuthRequired)
			return
		}
		if r.Method == http.MethodConnect {
			http.Error(w, "this registry serves HTTP", http.StatusMethodNotAllowed)
			return
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)

	// httpproxy always bypasses loopback IPs. Give the registry a name
	// and resolve it locally so that only noProxy can bypass the proxy.
	const host = "mirror.localhost"
	mirror := net.JoinHostPort(host, target.Port())
	original := http.DefaultTransport
	transport := original.(*http.Transport).Clone()
	dial := transport.DialContext
	var direct atomic.Int32
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == mirror {
			direct.Add(1)
			address = registry.host
		}
		return dial(ctx, network, address)
	}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = original
		transport.CloseIdleConnections()
	})

	engine := newEngine(t, Options{})
	config := scanner.EngineConfig{Trivy: testRepositories(mirror), Proxy: &scanner.ProxyConfig{
		Address: proxy.URL, Username: user, Password: "wrong-p@ssword",
	}}
	g.Expect(engine.Configure(config)).To(BeTrue())
	g.Expect(requests.Load()).To(BeZero())
	_, err = engine.Database().Latest(ctx)
	g.Expect(err).To(MatchError(And(ContainSubstring("407"), ContainSubstring(mirror+"/trivy-db:2"))))
	g.Expect(err.Error()).NotTo(ContainSubstring(config.Proxy.Password))
	g.Expect(requests.Load()).To(BeNumerically(">", 0))
	config.Proxy.Password = password
	g.Expect(engine.Configure(config)).To(BeTrue())
	g.Expect(engine.Configure(config)).To(BeFalse())
	checkDownload(t, engine.Database(), build)
	checkDownload(t, engine.JavaIndex(), java)
	g.Expect(direct.Load()).To(BeZero())

	before := requests.Load()
	config.Proxy.NoProxy = host
	g.Expect(engine.Configure(config)).To(BeTrue())
	checkDownload(t, engine.Database(), build)
	checkDownload(t, engine.JavaIndex(), java)
	g.Expect(direct.Load()).To(BeNumerically(">", 0))
	g.Expect(requests.Load()).To(Equal(before))
}

func TestDatabase_ProxyConnect(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
	mirror := httptest.NewTLSServer(registry.routes)
	t.Cleanup(mirror.Close)
	const password = "proxy:p@ssword"
	proxy := fake.ConnectProxy(t, mirror, "flux", password)
	c := scanner.EngineConfig{
		Trivy: testRepositories("mirror.example.com"),
		TLS:   &scanner.TLSConfig{CA: testTLSMaterial(t, mirror).CA},
		Proxy: &scanner.ProxyConfig{Address: proxy, Username: "flux", Password: "wrong-p@ssword"},
	}
	engine := newEngine(t, Options{})
	g.Expect(engine.Configure(c)).To(BeTrue())
	_, err := engine.Database().Latest(ctx)
	g.Expect(err).To(MatchError(And(ContainSubstring("mirror.example.com/trivy-db:2"), ContainSubstring("Proxy Authentication Required"))))
	g.Expect(err.Error()).NotTo(ContainSubstring(c.Proxy.Password))
	c.Proxy.Password = password
	g.Expect(engine.Configure(c)).To(BeTrue())
	checkDownload(t, engine.Database(), build)
}

func TestDatabase_SourceErrors(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
	mirror := httptest.NewTLSServer(registry.routes)
	t.Cleanup(mirror.Close)
	pair := testTLSMaterial(t, mirror)
	const password = "test-proxy-password"
	engine := newEngine(t, Options{})
	config := scanner.EngineConfig{
		Trivy: testRepositories(mirror.Listener.Addr().String()),
		TLS:   pair,
		Proxy: &scanner.ProxyConfig{Address: "http://proxy.invalid", Password: password, NoProxy: "*"},
	}
	g.Expect(engine.Configure(config)).To(BeTrue())
	g.Expect(engine.Database().Latest(ctx)).To(Equal(build))
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	err := engine.Database().Download(stopped, build, filepath.Join(t.TempDir(), "missing"), math.MaxInt64)
	g.Expect(err).To(MatchError(context.Canceled))
	g.Expect(err).To(MatchError(os.ErrNotExist))
	fail := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "mirror access denied")
	}
	registry.routes.HandleFunc("/v2/trivy-db/blobs/", fail)
	downloadErr := engine.Database().Download(ctx, build, t.TempDir(), math.MaxInt64)
	registry.routes.HandleFunc("/v2/trivy-db/manifests/", fail)
	_, latestErr := engine.Database().Latest(ctx)
	for _, err := range []error{downloadErr, latestErr} {
		g.Expect(err).To(MatchError(And(ContainSubstring("trivy-db:2"), ContainSubstring("403 Forbidden"), ContainSubstring("mirror access denied"))))
		g.Expect(err.Error()).NotTo(ContainSubstring(password))
		g.Expect(err.Error()).NotTo(ContainSubstring(strings.Split(pair.Key, "\n")[1]))
	}
}

func TestDatabase_RefusesHTTPRedirect(t *testing.T) {
	for _, path := range []string{"/v2/trivy-db/manifests/", "/v2/trivy-db/blobs/"} {
		t.Run(path, func(t *testing.T) {
			g := NewWithT(t)
			registry := newRegistry(t)
			build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
			var requests atomic.Int32
			plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
			t.Cleanup(plain.Close)
			registry.routes.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
			})
			mirror := httptest.NewTLSServer(registry.routes)
			t.Cleanup(mirror.Close)
			engine := newEngine(t, Options{})
			c := scanner.EngineConfig{Trivy: testRepositories(mirror.Listener.Addr().String()), TLS: testTLSMaterial(t, mirror)}
			g.Expect(engine.Configure(c)).To(BeTrue())
			err := engine.Database().Download(ctx, build, t.TempDir(), math.MaxInt64)
			g.Expect(err).To(MatchError(ContainSubstring("refused a database redirect from HTTPS to HTTP")))
			g.Expect(requests.Load()).To(BeZero())
		})
	}
}

func TestDatabase_ResponseHeaderTimeout(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
	var stalled atomic.Int32
	registry.routes.HandleFunc("/v2/stalled/manifests/", func(w http.ResponseWriter, r *http.Request) {
		stalled.Add(1)
		<-r.Context().Done()
	})
	engine := newEngine(t, Options{})
	config := testRepositories(registry.host)
	config.Repositories = append([]string{registry.host + "/stalled:2"}, config.Repositories...)
	g.Expect(engine.Configure(scanner.EngineConfig{Trivy: config})).To(BeTrue())
	tr := engine.database.currentSource().transport
	g.Expect(tr.ResponseHeaderTimeout).To(BeNumerically(">", 0))
	g.Expect(tr.ResponseHeaderTimeout).To(BeNumerically("<=", 30*time.Second))
	tr.ResponseHeaderTimeout = 100 * time.Millisecond
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	g.Expect(engine.Database().Latest(check)).To(Equal(build))
	g.Expect(stalled.Load()).To(BeNumerically(">", 0))
}

func TestDatabase_ConfigureDuringDownload(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	files := t.TempDir()
	writeDatabase(t, files, metadataTime)
	layer := archiveOf(t, files)
	build := registry.pushArtifact(t, "first:2", databaseMediaType, layer)
	registry.pushArtifact(t, "trivy-db:2", databaseMediaType, layer)
	newer := publishDatabase(t, registry, "new/trivy-db:2", metadataTime.Add(time.Hour))
	mirror := httptest.NewTLSServer(registry.routes)
	t.Cleanup(mirror.Close)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	registry.routes.HandleFunc("/v2/first/blobs/", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		http.NotFound(w, r)
	})
	engine := newEngine(t, Options{})
	db := engine.Database()
	host := mirror.Listener.Addr().String()
	config := scanner.EngineConfig{Trivy: testRepositories(host), TLS: testTLSMaterial(t, mirror)}
	config.Trivy.Repositories = []string{host + "/first:2", host + "/trivy-db:2"}
	g.Expect(engine.Configure(config)).To(BeTrue())
	dir := t.TempDir()
	download := make(chan error, 1)
	go func() { download <- db.Download(ctx, build, dir, math.MaxInt64) }()
	g.Eventually(started, 5*time.Second).Should(BeClosed())

	config = scanner.EngineConfig{Trivy: &scanner.TrivyConfig{Repositories: []string{registry.host + "/new/trivy-db:2"}}}
	configured := make(chan error, 1)
	go func() {
		_, err := engine.Configure(config)
		configured <- err
	}()
	g.Eventually(configured, 5*time.Second).Should(Receive(BeNil()))
	g.Expect(db.Latest(ctx)).To(Equal(newer))
	unblock()
	g.Eventually(download, 5*time.Second).Should(Receive(BeNil()))
	g.Expect(db.Check(ctx, dir)).To(Equal(metadataTime))
}
