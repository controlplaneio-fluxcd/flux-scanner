// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

// built is the build time of the database in the tests that name one.
var built = time.Date(2026, 12, 27, 1, 31, 22, 0, time.UTC)

// entries returns the names of what a directory holds.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(list))
	for _, entry := range list {
		names = append(names, entry.Name())
	}
	return names
}

// emptyDir returns a new empty directory, as the one the scanner gives a
// download.
func emptyDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "next")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDatabase_Latest(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(built)

	engine := mustEngine(Options{Version: "1.2.3"})
	for i, url := range []string{p.url(), p.url() + "/", p.url() + "/v6/latest.json"} {
		g.Expect(engine.Configure(mirrorConfig(url))).To(Equal(i == 0))
		build, err := engine.Database().Latest(ctx)
		g.Expect(err).NotTo(HaveOccurred(), url)
		g.Expect(build).To(Equal("20261227T013122Z"), url)
	}
	g.Expect(p.agents()).To(HaveEach("fluxcd-scanner/1.2.3"))
	g.Expect(p.asked()).To(Equal([]string{
		"/v6/latest.json", "/v6/latest.json", "/v6/latest.json",
	}))

	// A newer build takes its place in the listing.
	p.publish(built.Add(24 * time.Hour))
	build, err := newTestEngine(p).Database().Latest(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(build).To(Equal("20261228T013122Z"))
}

func TestParseListingURL(t *testing.T) {
	tests := []struct {
		name    string
		setting string
		want    string
	}{
		{name: "no setting, which is the listing of Anchore", want: "https://grype.anchore.io/databases/v6/latest.json"},
		{name: "a host", setting: "https://mirror.example.com", want: "https://mirror.example.com/v6/latest.json"},
		{name: "a host with a slash", setting: "https://mirror.example.com/", want: "https://mirror.example.com/v6/latest.json"},
		{name: "a path", setting: "http://mirror.example.com:8080/grype/", want: "http://mirror.example.com:8080/grype/v6/latest.json"},
		{name: "the listing file", setting: "https://mirror.example.com/grype/v6/latest.json", want: "https://mirror.example.com/grype/v6/latest.json"},
		{name: "a listing file of another name", setting: "https://mirror.example.com/newest.json", want: "https://mirror.example.com/newest.json"},
		{name: "escaped path", setting: "https://mirror.example.com/file%3F%23.json", want: "https://mirror.example.com/file%3F%23.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			u, err := parseListingURL(tt.setting)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(u.String()).To(Equal(tt.want))
		})
	}
}

func TestEngine_Configure(t *testing.T) {
	g := NewWithT(t)
	e := mustEngine(Options{})
	for _, c := range []scanner.EngineConfig{{}, mirrorConfig(""), mirrorConfig(DefaultDatabaseURL)} {
		g.Expect(e.Configure(c)).To(BeFalse())
	}
	p := newPublisher(t)
	mirror := httptest.NewTLSServer(p)
	t.Cleanup(mirror.Close)
	c := mirrorConfig(mirror.URL)
	g.Expect(e.Configure(c)).To(BeTrue())
	c.TLS = &scanner.TLSConfig{CA: caOf(mirror)}
	g.Expect(e.Configure(c)).To(BeTrue())
	g.Expect(e.Configure(c)).To(BeFalse())
	c.Proxy = &scanner.ProxyConfig{Address: "http://proxy.invalid", Username: "flux", Password: "first"}
	g.Expect(e.Configure(c)).To(BeTrue())
	c.Proxy.Password = "second"
	g.Expect(e.Configure(c)).To(BeTrue())
	c.Proxy = new(*c.Proxy)
	g.Expect(e.Configure(c)).To(BeFalse())
	c.Proxy = nil
	g.Expect(e.Configure(c)).To(BeTrue())
	c.TLS = nil
	g.Expect(e.Configure(c)).To(BeTrue())
	g.Expect(e.Configure(scanner.EngineConfig{})).To(BeTrue())
	g.Expect(e.Configure(mirrorConfig(""))).To(BeFalse())
	g.Expect(p.asked()).To(BeEmpty())
}

func TestEngine_ConfigureRefused(t *testing.T) {
	const secret = "private-test-material"
	p := newPublisher(t)
	build := p.publish(built)
	e := newTestEngine(p)
	for name, config := range map[string]scanner.EngineConfig{
		"Trivy":              {Trivy: &scanner.TrivyConfig{}},
		"both engines":       {Grype: &scanner.GrypeConfig{}, Trivy: &scanner.TrivyConfig{}},
		"malformed URL":      mirrorConfig("https://flux:" + secret + "@mirror.invalid:" + secret),
		"scheme":             mirrorConfig("ftp://mirror.invalid"),
		"no scheme":          mirrorConfig("mirror.invalid/grype"),
		"no host":            mirrorConfig("https:///grype"),
		"port without host":  mirrorConfig("http://:8080"),
		"port out of range":  mirrorConfig("https://mirror:99999"),
		"zero port":          mirrorConfig("https://mirror:0"),
		"user":               mirrorConfig("http://" + secret + "@mirror.invalid"),
		"password":           mirrorConfig("https://:" + secret + "@mirror.invalid"),
		"query":              mirrorConfig("https://mirror.invalid/latest.json?token=" + secret),
		"empty query":        mirrorConfig("https://mirror.invalid?"),
		"fragment":           mirrorConfig("https://mirror.invalid#" + secret),
		"empty fragment":     mirrorConfig("https://mirror.invalid#"),
		"empty TLS":          {TLS: &scanner.TLSConfig{}},
		"invalid CA":         {TLS: &scanner.TLSConfig{CA: secret}},
		"missing key":        {TLS: &scanner.TLSConfig{Cert: secret}},
		"missing cert":       {TLS: &scanner.TLSConfig{Key: secret}},
		"invalid pair":       {TLS: &scanner.TLSConfig{Cert: secret, Key: secret}},
		"empty proxy":        {Proxy: &scanner.ProxyConfig{}},
		"invalid proxy":      {Proxy: &scanner.ProxyConfig{Address: "ftp://flux:" + secret + "@proxy", Password: secret}},
		"invalid proxy port": {Proxy: &scanner.ProxyConfig{Address: "http://proxy:65536", Password: secret}},
		"invalid noProxy":    {Proxy: &scanner.ProxyConfig{Address: "http://proxy", Password: secret, NoProxy: "http://" + secret}},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			changed, err := e.Configure(config)
			g.Expect(changed).To(BeFalse())
			g.Expect(err).To(HaveOccurred())
			g.Expect(err.Error()).NotTo(ContainSubstring(secret))
			g.Expect(e.Database().Latest(ctx)).To(Equal(build))
			g.Expect(e.Configure(mirrorConfig(p.url()))).To(BeFalse())
		})
	}
}

func TestDatabase_LatestFails(t *testing.T) {
	const privateURL = "https://user:private-password@mirror.invalid/database"
	tests := []struct {
		name    string
		listing string
		change  func(*distribution.Archive)
		status  int
		want    string
	}{
		{name: "no listing", status: http.StatusNotFound, want: "404 Not Found"},
		{name: "not JSON", listing: "<html>", want: "invalid character '<'"},
		{name: "empty document", listing: "{}", want: "the database listing is empty"},
		{
			name:    "another schema",
			listing: `{"status":"active","schemaVersion":"v5.0.0","built":"2026-12-27T01:31:22Z","path":"db.tar.zst","checksum":"sha256:00"}`,
			want:    "this version of Grype reads schema 6",
		},
		{
			name:    "no build time",
			listing: `{"status":"active","schemaVersion":"v6.1.4","built":"0001-01-01T00:00:00Z","path":"db.tar.zst","checksum":"sha256:00"}`,
			want:    "the database listing has no build time",
		},
		{
			name:   "an archive that is no file name",
			change: func(archive *distribution.Archive) { archive.Path = "../.." },
			want:   "cannot be a file name",
		},
		{
			name:   "no archive",
			change: func(archive *distribution.Archive) { archive.Path = "" },
			want:   "cannot be a file name",
		},
		{
			name:   "a checksum of another kind",
			change: func(archive *distribution.Archive) { archive.Checksum = "md5:d41d8cd98f00b204e9800998ecf8427e" },
			want:   "no sha256 checksum",
		},
		{
			name:   "text in place of the checksum",
			change: func(archive *distribution.Archive) { archive.Checksum = checksumPrefix + privateURL },
			want:   "no sha256 checksum",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			switch {
			case tt.status != 0:
				p.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool {
					http.Error(w, "no", tt.status)
					return true
				})
			case tt.change != nil:
				p.publish(built, tt.change)
			default:
				p.setListing(tt.listing)
			}

			database := newTestEngine(p).Database()
			build, err := database.Latest(ctx)
			g.Expect(err).To(MatchError(ContainSubstring(tt.want)))
			g.Expect(err.Error()).NotTo(ContainSubstring("private-password"))
			g.Expect(build).To(BeEmpty())

			// A listing that names no build downloads none.
			dir := emptyDir(t)
			g.Expect(database.Download(ctx, "20261227T013122Z", dir, math.MaxInt64)).To(MatchError(ContainSubstring(tt.want)))
			g.Expect(entries(t, dir)).To(BeEmpty())
		})
	}
}

func TestDatabase_LatestContext(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(built)
	database := newTestEngine(p).Database()

	// A server that does not answer holds the call until its context
	// is done, and no longer.
	requestCtx, cancel := context.WithCancel(ctx)
	p.setIntercept(func(_ http.ResponseWriter, r *http.Request) bool {
		cancel()
		<-r.Context().Done()
		return true
	})
	_, err := database.Latest(requestCtx)
	g.Expect(err).To(MatchError(context.Canceled))

	// A server that is gone.
	p.server.Close()
	_, err = database.Latest(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("failed to download the database listing")))
}

func TestDatabase_Download(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	engine := newTestEngine(p)
	database := engine.Database()

	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())

	// The directory holds the database as Grype lays it out, and
	// neither the archive nor what the import unpacked it to.
	g.Expect(entries(t, dir)).To(Equal([]string{"6"}))
	g.Expect(entries(t, filepath.Join(dir, "6"))).To(Equal([]string{"import.json", "vulnerability.db"}))

	// The build passes the check, which returns the time it was built.
	checked, err := database.Check(ctx, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(checked.Equal(built)).To(BeTrue())

	// The scanner closes the build and renames its directory, then it
	// checks and scans it under its new name.
	g.Expect(database.Close(dir)).To(Succeed())
	renamed := filepath.Join(filepath.Dir(dir), build)
	g.Expect(os.Rename(dir, renamed)).To(Succeed())
	t.Cleanup(func() { _ = database.Close(renamed) })
	checked, err = database.Check(ctx, renamed)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(checked.Equal(built)).To(BeTrue())
	findings, err := engine.scan(ctx, writeTestSBOM(t), renamed)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(rounded(findings)).To(Equal(testFindings()))
}

func TestDatabase_DownloadFails(t *testing.T) {
	tests := []struct {
		name string
		// prepare changes what the publisher offers and returns the
		// build to ask for.
		prepare func(p *publisher) string
		want    string
	}{
		{
			name: "checksum of another archive",
			prepare: func(p *publisher) string {
				return p.publish(built, func(archive *distribution.Archive) {
					archive.Checksum = "sha256:" + strings.Repeat("0", 64)
				})
			},
			want: "and the listing says sha256:0000",
		},
		{
			name: "archive is not there",
			prepare: func(p *publisher) string {
				return p.publish(built, func(archive *distribution.Archive) {
					archive.Path = "vulnerability-db_v6.1.4_gone.tar.zst"
				})
			},
			want: "404 Not Found",
		},
		{
			name: "the listing has moved on",
			prepare: func(p *publisher) string {
				build := p.publish(built)
				p.publish(built.Add(24 * time.Hour))
				return build
			},
			want: "build 20261227T013122Z is not in the database listing any more, the newest is 20261228T013122Z",
		},
		{
			name: "archive is cut off",
			prepare: func(p *publisher) string {
				build := p.publish(built)
				p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
					if !strings.HasSuffix(r.URL.Path, ".tar.zst") {
						return false
					}
					w.Header().Set("Content-Length", "1048576")
					_, _ = w.Write([]byte("the start of an archive"))
					return true
				})
				return build
			},
			want: "failed to download the database archive",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			build := tt.prepare(p)
			database := newTestEngine(p).Database()

			dir := emptyDir(t)
			g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(MatchError(ContainSubstring(tt.want)))
			// Nothing of the download is left, and no database.
			g.Expect(entries(t, dir)).To(BeEmpty())
			_, err := database.Check(ctx, dir)
			g.Expect(err).To(HaveOccurred())
		})
	}
}

func TestDatabase_DownloadImportFails(t *testing.T) {
	tests := []struct {
		name    string
		content func(t *testing.T) []byte
		want    string
		// wantEmpty says that nothing was unpacked.
		wantEmpty bool
	}{
		{
			name:      "file that is no archive",
			content:   func(*testing.T) []byte { return []byte("not an archive") },
			want:      "failed to read the database archive",
			wantEmpty: true,
		},
		{
			name:    "archive without a database",
			content: func(t *testing.T) []byte { return archiveWith(t, "notes.txt", []byte("no database")) },
			want:    "failed to import the database archive",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			// An archive with the right checksum that holds no database.
			content := tt.content(t)
			build := p.publish(built, func(archive *distribution.Archive) {
				p.mu.Lock()
				defer p.mu.Unlock()
				archive.Path = "vulnerability-db_v6.1.4_broken.tar.zst"
				archive.Checksum = checksumOf(content)
				p.archives[archive.Path] = content
			})
			database := newTestEngine(p).Database()

			dir := emptyDir(t)
			g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(MatchError(ContainSubstring(tt.want)))
			// The archive is removed. The scanner empties the directory
			// before the next download, which removes what the import
			// of Grype left.
			g.Expect(entries(t, dir)).NotTo(ContainElement("vulnerability-db_v6.1.4_broken.tar.zst"))
			g.Expect(entries(t, dir)).NotTo(ContainElement("6"))
			if tt.wantEmpty {
				g.Expect(entries(t, dir)).To(BeEmpty())
			}
			_, err := database.Check(ctx, dir)
			g.Expect(err).To(HaveOccurred())
		})
	}
}

func TestDatabase_DownloadContext(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	database := newTestEngine(p).Database()

	// The download of the archive ends when the context does.
	requestCtx, cancel := context.WithCancel(ctx)
	p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, ".tar.zst") {
			return false
		}
		w.Header().Set("Content-Length", "1048576")
		_, _ = w.Write([]byte("the start of an archive"))
		w.(http.Flusher).Flush()
		cancel()
		<-r.Context().Done()
		return true
	})
	dir := emptyDir(t)
	g.Expect(database.Download(requestCtx, build, dir, math.MaxInt64)).To(MatchError(context.Canceled))
	g.Expect(entries(t, dir)).To(BeEmpty())

	// A directory that is not there.
	p.setIntercept(nil)
	g.Expect(database.Download(ctx, build, filepath.Join(dir, "missing"), math.MaxInt64)).To(MatchError(os.ErrNotExist))
}

func TestDatabase_Check(t *testing.T) {
	p := newPublisher(t)
	p.publish(built)

	tests := []struct {
		name string
		// damage changes the files of a build that was downloaded.
		damage func(g Gomega, dir string)
		want   string
	}{
		{name: "as downloaded"},
		{
			name: "file changed after the import",
			damage: func(g Gomega, dir string) {
				file, err := os.OpenFile(filepath.Join(dir, "6", v6.VulnerabilityDBFileName), os.O_WRONLY|os.O_APPEND, 0)
				g.Expect(err).NotTo(HaveOccurred())
				_, err = file.Write(make([]byte, 4096))
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(file.Close()).To(Succeed())
			},
			want: "bad db checksum",
		},
		{
			name: "no checksum of the import",
			damage: func(g Gomega, dir string) {
				g.Expect(os.Remove(filepath.Join(dir, "6", v6.ImportMetadataFileName))).To(Succeed())
			},
			want: "import.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			database := newTestEngine(p).Database()
			dir := emptyDir(t)
			g.Expect(database.Download(ctx, "20261227T013122Z", dir, math.MaxInt64)).To(Succeed())
			t.Cleanup(func() { _ = database.Close(dir) })
			if tt.damage != nil {
				tt.damage(g, dir)
			}

			checked, err := database.Check(ctx, dir)
			if tt.want != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.want)))
				g.Expect(checked.IsZero()).To(BeTrue())
				// A build that failed the check can be closed.
				g.Expect(database.Close(dir)).To(Succeed())
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(checked.Equal(built)).To(BeTrue())

			// The check can be repeated, and so can the closing.
			checked, err = database.Check(ctx, dir+"/")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(checked.Equal(built)).To(BeTrue())
			g.Expect(database.Close(dir)).To(Succeed())
			g.Expect(database.Close(dir)).To(Succeed())
		})
	}
}

func TestDatabase_CheckNoRecords(t *testing.T) {
	g := NewWithT(t)
	// A database that the writer of Grype made and that holds no record.
	dir := emptyDir(t)
	source := t.TempDir()
	w, err := v6.NewWriter(v6.Config{DBDirPath: source, CacheSizeKiB: 4096})
	g.Expect(err).NotTo(HaveOccurred())
	// Nothing but an EPSS score, without which a database is not opened.
	g.Expect(w.AddEpss(&v6.EpssHandle{Cve: "CVE-2099-0001", Epss: 0.0123, Percentile: 0.5, Date: built})).To(Succeed())
	g.Expect(w.Close()).To(Succeed())

	// The writer stamps the database with the time it is closed at.
	description, err := v6.ReadDescription(filepath.Join(source, v6.VulnerabilityDBFileName))
	g.Expect(err).NotTo(HaveOccurred())

	p := newPublisher(t)
	content := archiveOf(t, filepath.Join(source, v6.VulnerabilityDBFileName))
	build := p.publish(description.Built.Time, func(archive *distribution.Archive) {
		p.mu.Lock()
		defer p.mu.Unlock()
		archive.Path = "vulnerability-db_v6.1.4_empty.tar.zst"
		archive.Checksum = checksumOf(content)
		p.archives[archive.Path] = content
	})
	database := newTestEngine(p).Database()
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	t.Cleanup(func() { _ = database.Close(dir) })

	_, err = database.Check(ctx, dir)
	g.Expect(err).To(MatchError("the database has no data of any provider"))
}

func TestDatabase_TLS(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	tlsServer := httptest.NewTLSServer(p)
	t.Cleanup(tlsServer.Close)
	config := mirrorConfig(tlsServer.URL)
	e := mustEngine(Options{})
	g.Expect(e.Configure(config)).To(BeTrue())
	database := e.Database()
	_, err := database.Latest(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("x509:")))

	config.TLS = &scanner.TLSConfig{CA: caOf(tlsServer)}
	g.Expect(e.Configure(config)).To(BeTrue())
	g.Expect(database.Latest(ctx)).To(Equal(build))
	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	t.Cleanup(func() { _ = database.Close(dir) })
	checked, err := database.Check(ctx, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(checked.Equal(built)).To(BeTrue())

	mirror := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.TLS.PeerCertificates[0].Equal(tlsServer.Certificate()) {
			http.Error(w, "wrong certificate", http.StatusUnauthorized)
			return
		}
		p.ServeHTTP(w, r)
	}))
	mirror.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	mirror.StartTLS()
	t.Cleanup(mirror.Close)
	config.Grype.URL, config.TLS.CA = mirror.URL, caOf(mirror)
	g.Expect(e.Configure(config)).To(BeTrue())
	g.Expect(database.Download(ctx, build, emptyDir(t), math.MaxInt64)).NotTo(Succeed())

	key, err := x509.MarshalPKCS8PrivateKey(tlsServer.TLS.Certificates[0].PrivateKey)
	g.Expect(err).NotTo(HaveOccurred())
	config.TLS.Cert = caOf(tlsServer)
	config.TLS.Key = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	g.Expect(e.Configure(config)).To(BeTrue())
	g.Expect(e.Configure(config)).To(BeFalse())
	g.Expect(database.Download(ctx, build, emptyDir(t), math.MaxInt64)).To(Succeed())

	config.TLS.Cert = ""
	changed, err := e.Configure(config)
	g.Expect(changed).To(BeFalse())
	g.Expect(err).To(HaveOccurred())
	g.Expect(err.Error()).NotTo(ContainSubstring(config.TLS.Key))
	g.Expect(database.Latest(ctx)).To(Equal(build))
}

func caOf(server *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
}

func TestDatabase_Proxy(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	const password = "proxy-p@ssword"
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("flux:"+password))
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		if r.Header.Get("Proxy-Authorization") != auth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
			http.Error(w, password, http.StatusProxyAuthRequired)
			return
		}
		p.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	e := mustEngine(Options{})
	c := mirrorConfig("http://mirror.invalid")
	c.Proxy = &scanner.ProxyConfig{Address: proxy.URL, Username: "flux", Password: "wrong-password"}
	g.Expect(e.Configure(c)).To(BeTrue())
	err := e.Database().Download(ctx, build, emptyDir(t), math.MaxInt64)
	g.Expect(err).To(MatchError(ContainSubstring("407")))
	g.Expect(err.Error()).NotTo(ContainSubstring(c.Proxy.Password))
	g.Expect(err.Error()).NotTo(ContainSubstring(password))
	c.Proxy.Password = password
	g.Expect(e.Configure(c)).To(BeTrue())
	g.Expect(e.Database().Download(ctx, build, emptyDir(t), math.MaxInt64)).To(Succeed())
	g.Expect(proxied.Load()).To(Equal(int32(3)))

	c.Proxy.NoProxy = "mirror.invalid"
	g.Expect(e.Configure(c)).To(BeTrue())
	p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Proxy-Authorization") != "" {
			http.Error(w, "unexpected proxy credentials", http.StatusBadRequest)
			return true
		}
		return false
	})
	// Loopback always bypasses a proxy. Resolve only the test mirror to
	// loopback so a successful download proves the noProxy rule matched.
	transport := e.database.currentSource().client.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "mirror.invalid:80" {
			return nil, fmt.Errorf("unexpected dial to %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, p.server.Listener.Addr().String())
	}
	g.Expect(e.Database().Download(ctx, build, emptyDir(t), math.MaxInt64)).To(Succeed())
	g.Expect(proxied.Load()).To(Equal(int32(3)))
}

func TestDatabase_ProxyConnect(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	mirror := httptest.NewTLSServer(p)
	t.Cleanup(mirror.Close)
	const password = "proxy:p@ssword"
	proxy := fake.ConnectProxy(t, mirror, "flux", password)
	c := mirrorConfig("https://mirror.example.com")
	c.TLS = &scanner.TLSConfig{CA: caOf(mirror)}
	c.Proxy = &scanner.ProxyConfig{Address: proxy, Username: "flux", Password: "wrong-p@ssword"}
	e := mustEngine(Options{})
	g.Expect(e.Configure(c)).To(BeTrue())
	_, err := e.Database().Latest(ctx)
	g.Expect(err).To(MatchError(And(ContainSubstring("mirror.example.com"), ContainSubstring("Proxy Authentication Required"))))
	g.Expect(err.Error()).NotTo(ContainSubstring(c.Proxy.Password))
	g.Expect(p.asked()).To(BeEmpty())
	c.Proxy.Password = password
	g.Expect(e.Configure(c)).To(BeTrue())
	g.Expect(e.Database().Latest(ctx)).To(Equal(build))
	g.Expect(e.Database().Download(ctx, build, emptyDir(t), math.MaxInt64)).To(Succeed())
}

func TestDatabase_ShortResponse(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	db := newTestEngine(p).Database()
	for _, suffix := range []string{".json", ".tar.zst"} {
		p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, suffix) {
				return false
			}
			w.Header().Set("Content-Length", "10")
			_, _ = io.WriteString(w, "short")
			return true
		})
		g.Expect(db.Download(ctx, build, emptyDir(t), math.MaxInt64)).To(MatchError(io.ErrUnexpectedEOF))
	}
}

func TestDatabase_ConfigureDuringDownload(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	other := newPublisher(t)
	newBuild := other.publish(built.Add(time.Hour))
	listing := make(chan struct{})
	resume := make(chan struct{})
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v6/latest.json" {
			close(listing)
			select {
			case <-resume:
			case <-r.Context().Done():
				return
			}
		}
		p.ServeHTTP(w, r)
	}))
	t.Cleanup(mirror.Close)
	e := mustEngine(Options{})
	c := mirrorConfig(mirror.URL)
	c.TLS = &scanner.TLSConfig{CA: caOf(mirror)}
	g.Expect(e.Configure(c)).To(BeTrue())
	downloadCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	dir := emptyDir(t)
	go func() { done <- e.Database().Download(downloadCtx, build, dir, math.MaxInt64) }()
	g.Eventually(listing).Should(BeClosed())
	g.Expect(e.Configure(mirrorConfig(other.url()))).To(BeTrue())
	g.Expect(e.Database().Latest(ctx)).To(Equal(newBuild))
	close(resume)
	g.Eventually(done, 10*time.Second).Should(Receive(BeNil()))
	g.Expect(p.asked()).To(HaveLen(2))
	g.Expect(other.asked()).To(HaveLen(1))
}

// A download writes no more than the room that the volume has for it,
// when that is lower than the limits of the engine: the archive, and the
// files that are unpacked from it while the archive is still there.
func TestDatabase_Room(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	database := newTestEngine(p).database
	archivePath := filepath.Join(t.TempDir(), "vulnerability-db.tar.zst")
	p.mu.Lock()
	for _, archive := range p.archives {
		g.Expect(os.WriteFile(archivePath, archive, 0o644)).To(Succeed())
	}
	p.mu.Unlock()
	archived := p.archiveSize()
	unpacked, err := unpackedSize(ctx, archivePath, maxUnpackedSize)
	g.Expect(err).NotTo(HaveOccurred())

	tests := []struct {
		name string
		room int64
		// limit sets a limit of the engine that is lower than the room.
		limit func()
		// wantErr is the end of the error, empty for a download that
		// has the room.
		wantErr string
	}{
		{
			name:  "room for the archive and its files",
			room:  archived + unpacked,
			limit: func() { database.maxArchiveSize, database.maxUnpackedSize = archived, unpacked },
		},
		{
			name: "one byte less than the archive and its files",
			room: archived + unpacked - 1,
			wantErr: fmt.Sprintf("failed to read the database archive: handling file: vulnerability.db: the archive unpacks to more than the limit of %d bytes, "+
				"which is the room that the volume has for the build next to its archive", unpacked-1),
		},
		{
			name: "room for the archive and none for its files",
			room: archived,
			wantErr: "failed to read the database archive: handling file: vulnerability.db: the archive unpacks to more than the limit of 0 bytes, " +
				"which is the room that the volume has for the build next to its archive",
		},
		{
			name: "one byte less than the archive",
			room: archived - 1,
			wantErr: fmt.Sprintf("failed to download the database archive: the archive is over the limit of %d bytes, "+
				"which is the room that the volume has for the build", archived-1),
		},
		{
			name: "no room",
			room: 0,
			wantErr: "failed to download the database archive: the archive is over the limit of 0 bytes, " +
				"which is the room that the volume has for the build",
		},
		{
			// The limit of the engine is the lower one, and the error
			// names it alone.
			name:    "an archive over the limit of the engine, with room",
			room:    archived + unpacked,
			limit:   func() { database.maxArchiveSize = archived - 1 },
			wantErr: fmt.Sprintf("failed to download the database archive: the archive is over the limit of %d bytes", archived-1),
		},
		{
			name:    "files over the limit of the engine, with room",
			room:    archived + unpacked,
			limit:   func() { database.maxUnpackedSize = unpacked - 1 },
			wantErr: fmt.Sprintf("failed to read the database archive: handling file: vulnerability.db: the archive unpacks to more than the limit of %d bytes", unpacked-1),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			database.maxArchiveSize, database.maxUnpackedSize = maxArchiveSize, maxUnpackedSize
			if tt.limit != nil {
				tt.limit()
			}
			dir := emptyDir(t)

			err := database.Download(ctx, build, dir, tt.room)

			if tt.wantErr == "" {
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(database.Close(dir)).To(Succeed())
				return
			}
			g.Expect(err).To(MatchError(HaveSuffix(tt.wantErr)))
			// Nothing of the download is left.
			g.Expect(entries(t, dir)).To(BeEmpty())
		})
	}
}

func TestDatabase_SizeLimits(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	database := newTestEngine(p).database

	database.maxArchiveSize = p.archiveSize() - 1
	// A server that says a size over the limit is not read from at all:
	// the error is the one of the limit, not the one of a short answer.
	p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, ".tar.zst") {
			return false
		}
		w.Header().Set("Content-Length", strconv.FormatInt(p.archiveSize(), 10))
		_, _ = w.Write([]byte("short"))
		return true
	})
	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(MatchError(ContainSubstring("the archive is over the limit of")))
	g.Expect(entries(t, dir)).To(BeEmpty())
	p.setIntercept(nil)

	_, err := unpackedSize(ctx, filepath.Join(t.TempDir(), "missing.tar.zst"), maxUnpackedSize)
	g.Expect(err).To(MatchError(os.ErrNotExist))

	// A listing that goes on after its document, past the limit.
	p.mu.Lock()
	p.listing = append(p.listing, bytes.Repeat([]byte(" "), maxListingSize)...)
	p.mu.Unlock()
	_, err = database.Latest(ctx)
	g.Expect(err).To(MatchError("the database listing is over the limit of 1048576 bytes"))
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(MatchError(ContainSubstring("the database listing is over the limit")))
}

func TestDatabase_SecretsOfTheURL(t *testing.T) {
	const user, password, token = "flux-mirror", "hunter2", "tok3n-of-the-mirror"
	redirectTo := func(t *testing.T, p *publisher) *Database {
		t.Helper()
		target := strings.Replace(p.url(), "http://", "http://"+user+":"+password+"@", 1) + "/v6/latest.json?token=" + token
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusFound)
		}))
		t.Cleanup(mirror.Close)
		e := mustEngine(Options{})
		NewWithT(t).Expect(e.Configure(mirrorConfig(mirror.URL))).To(BeTrue())
		return e.database
	}

	t.Run("sends the token of the redirect for the listing and archive", func(t *testing.T) {
		g := NewWithT(t)
		p := newPublisher(t)
		build := p.publish(built)
		database := redirectTo(t, p)
		dir := emptyDir(t)
		g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
		g.Expect(database.Close(dir)).To(Succeed())
		g.Expect(p.asked()).To(HaveLen(2))
		g.Expect(p.asked()).To(HaveEach(HaveSuffix("?token=" + token)))
	})
	tests := []struct {
		name string
		// prepare changes what the publisher offers.
		prepare func(p *publisher)
		// call is what fails.
		call func(database *Database, build, dir string) error
		want string
	}{
		{
			name: "no listing",
			prepare: func(p *publisher) {
				p.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool {
					http.Error(w, "no", http.StatusForbidden)
					return true
				})
			},
			call: func(database *Database, _, _ string) error {
				_, err := database.Latest(ctx)
				return err
			},
			want: "/v6/latest.json: 403 Forbidden",
		},
		{
			name:    "no server",
			prepare: func(p *publisher) { p.server.Close() },
			call: func(database *Database, _, _ string) error {
				_, err := database.Latest(ctx)
				return err
			},
			want: "connection refused",
		},
		{
			name: "malformed redirect",
			prepare: func(p *publisher) {
				p.setIntercept(func(w http.ResponseWriter, _ *http.Request) bool {
					w.Header().Set("Location", "http://"+user+":"+password+"@mirror.invalid/%zz?token="+token)
					w.WriteHeader(http.StatusFound)
					return true
				})
			},
			call: func(database *Database, _, _ string) error {
				_, err := database.Latest(ctx)
				return err
			},
			want: "invalid redirect Location header",
		},
		{
			name: "no archive",
			prepare: func(p *publisher) {
				p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
					if !strings.HasSuffix(r.URL.Path, ".tar.zst") {
						return false
					}
					http.NotFound(w, r)
					return true
				})
			},
			call: func(database *Database, build, dir string) error {
				return database.Download(ctx, build, dir, math.MaxInt64)
			},
			want: ".tar.zst: 404 Not Found",
		},
		{
			name: "archive of another checksum",
			prepare: func(p *publisher) {
				p.publish(built, func(archive *distribution.Archive) {
					archive.Checksum = "sha256:" + strings.Repeat("0", 64)
				})
			},
			call: func(database *Database, build, dir string) error {
				return database.Download(ctx, build, dir, math.MaxInt64)
			},
			want: ".tar.zst is sha256:",
		},
		{
			name: "redirect without an end",
			prepare: func(p *publisher) {
				p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
					http.Redirect(w, r, r.URL.RequestURI(), http.StatusFound)
					return true
				})
			},
			call: func(database *Database, _, _ string) error {
				_, err := database.Latest(ctx)
				return err
			},
			want: "stopped after 10 redirects",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			build := p.publish(built)
			database := redirectTo(t, p)

			tt.prepare(p)
			err := tt.call(database, build, emptyDir(t))
			g.Expect(err).To(MatchError(ContainSubstring(tt.want)))
			// The error names the server and the file, and nothing
			// that only the one who set the URL knows.
			g.Expect(err).To(MatchError(ContainSubstring(" " + p.url() + "/v6/")))
			for _, secret := range []string{user, password, token} {
				g.Expect(err.Error()).NotTo(ContainSubstring(secret))
			}
		})
	}
}

func TestDatabase_Redirects(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	engine := mustEngine(Options{})
	database := engine.Database()
	configure := func(url string, issuer *httptest.Server) {
		t.Helper()
		config := mirrorConfig(url)
		if issuer != nil {
			config.TLS = &scanner.TLSConfig{CA: caOf(issuer)}
		}
		g.Expect(engine.Configure(config)).To(BeTrue())
	}

	// A mirror that sends every request on to the publisher, to where
	// the publisher has the listing: the archive is next to the listing
	// that was read, not next to the URL of the setting.
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/databases/grype.json" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, p.url()+"/v6/latest.json", http.StatusFound)
	}))
	t.Cleanup(mirror.Close)
	configure(mirror.URL+"/databases/grype.json", nil)
	g.Expect(database.Latest(ctx)).To(Equal(build))
	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	g.Expect(database.Close(dir)).To(Succeed())
	g.Expect(p.asked()).To(HaveLen(3))
	p.mu.Lock()
	g.Expect(p.referers).To(BeEmpty())
	p.mu.Unlock()

	// The same over HTTPS, from one path of a server to another.
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved/latest.json" {
			http.Redirect(w, r, "/v6/latest.json", http.StatusMovedPermanently)
			return
		}
		p.ServeHTTP(w, r)
	}))
	t.Cleanup(tlsServer.Close)
	configure(tlsServer.URL+"/moved/latest.json", tlsServer)
	dir = emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	g.Expect(database.Close(dir)).To(Succeed())

	// A download that is asked for over HTTPS does not go on over HTTP,
	// for the listing or for the archive.
	for _, redirected := range []string{"latest.json", ".tar.zst"} {
		leaving := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, redirected) {
				http.Redirect(w, r, p.url()+r.URL.Path+"?token=abc", http.StatusFound)
				return
			}
			p.ServeHTTP(w, r)
		}))
		t.Cleanup(leaving.Close)
		configure(leaving.URL, leaving)
		dir = emptyDir(t)
		err := database.Download(ctx, build, dir, math.MaxInt64)
		g.Expect(err).To(MatchError(ContainSubstring("refused the redirect from HTTPS to "+p.url()+"/v6/")), redirected)
		g.Expect(err.Error()).NotTo(ContainSubstring("token"))
		g.Expect(entries(t, dir)).To(BeEmpty())
	}

	// Nor does a download that is asked for over HTTP and sent on to
	// HTTPS: from there it does not come back to HTTP.
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, p.url()+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(secure.Close)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secure.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(plain.Close)
	before := len(p.asked())
	configure(plain.URL+"/v6/latest.json", secure)
	_, err := database.Latest(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("refused the redirect from HTTPS to " + p.url() + "/v6/latest.json")))
	g.Expect(p.asked()).To(HaveLen(before))

	// A download over HTTP alone, from one server to another, goes on.
	forward := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, p.url()+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(forward.Close)
	configure(forward.URL+"/v6/latest.json", nil)
	g.Expect(database.Latest(ctx)).To(Equal(build))
}

func TestDatabase_DownloadAnotherBuild(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	// A listing that gives the archive a build time that is not the one
	// of the database in it.
	build := p.publish(built, func(archive *distribution.Archive) {
		archive.Built = v6.Time{Time: built.Add(24 * time.Hour)}
	})
	g.Expect(build).To(Equal("20261228T013122Z"))
	database := newTestEngine(p).Database()
	g.Expect(database.Latest(ctx)).To(Equal(build))

	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(MatchError(
		"the archive of build 20261228T013122Z holds another build, 20261227T013122Z"))
	g.Expect(entries(t, dir)).NotTo(ContainElement(HaveSuffix(".tar.zst")))
}

// endsOnImport is a context that is done from the moment a file exists,
// as a deadline that passes while Grype imports an archive: the import
// puts the database in its place when it is done.
type endsOnImport struct {
	context.Context

	// database is the path of the imported database.
	database string
}

// Err returns the error of a deadline once the database is there.
func (c endsOnImport) Err() error {
	if _, err := os.Stat(c.database); err == nil {
		return context.DeadlineExceeded
	}
	return c.Context.Err()
}

func TestDatabase_DownloadContextEndsOnImport(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	database := newTestEngine(p).Database()

	dir := emptyDir(t)
	importing := endsOnImport{Context: ctx, database: filepath.Join(dir, "6", v6.VulnerabilityDBFileName)}
	g.Expect(importing.Err()).NotTo(HaveOccurred())
	// The import cannot be stopped. A download whose time is up when the
	// import returns has not worked: the scanner must not go on with it.
	g.Expect(database.Download(importing, build, dir, math.MaxInt64)).To(MatchError(context.DeadlineExceeded))
	g.Expect(importing.database).To(BeAnExistingFile())
}

func TestDatabase_CheckContextEnds(t *testing.T) {
	// The check asks its context three times: when it starts, after
	// the file is hashed and after the database is read.
	tests := []struct {
		name string
		// doneFrom is the time the context is asked from which it is
		// done.
		doneFrom int
		// opened says whether the check got to open the build.
		opened bool
	}{
		{name: "before the check", doneFrom: 1},
		{name: "while the file is hashed", doneFrom: 2},
		{name: "while the database is read", doneFrom: 3, opened: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			p.publish(built)
			engine := newTestEngine(p)
			dir := download(t, engine)

			ending := &countedContext{Context: ctx, doneFrom: tt.doneFrom}
			published, err := engine.Database().Check(ending, dir)
			g.Expect(err).To(MatchError(context.DeadlineExceeded))
			g.Expect(published).To(BeZero())
			g.Expect(ending.calls).To(Equal(tt.doneFrom))
			engine.database.mu.Lock()
			_, opened := engine.database.open[dir]
			engine.database.mu.Unlock()
			g.Expect(opened).To(Equal(tt.opened))

			// The build is a good one: with time, the check passes.
			patient := &countedContext{Context: ctx}
			published, err = engine.Database().Check(patient, dir)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(published).To(Equal(built))
			g.Expect(patient.calls).To(Equal(3))
		})
	}
}

func TestDatabase_OpenReadFails(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publish(built)
	engine := newTestEngine(p)
	dir := download(t, engine)
	sbomPath := writeTestSBOM(t)
	var logs bytes.Buffer
	libraryLog.use(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { libraryLog.use(nil) })

	// A build whose table of search rules cannot be read as Grype reads
	// it, by the IDs of its rows. Grype makes a provider all the same,
	// with the rules that are built into it, and logs a warning.
	databaseFile, err := sql.Open("sqlite", filepath.Join(dir, "6", v6.VulnerabilityDBFileName))
	g.Expect(err).NotTo(HaveOccurred())
	_, err = databaseFile.Exec("DROP TABLE search_rules")
	g.Expect(err).NotTo(HaveOccurred())
	_, err = databaseFile.Exec("CREATE TABLE search_rules (action TEXT PRIMARY KEY) WITHOUT ROWID")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(databaseFile.Close()).To(Succeed())

	build, err := engine.database.openBuild(dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database in " + dir + " while opening it: ")))
	g.Expect(err).To(MatchError(ContainSubstring("no such column: rowid")))
	g.Expect(build).To(BeNil())
	g.Expect(engine.database.open).To(BeEmpty())
	g.Expect(logs.String()).To(ContainSubstring("unable to read search rules from DB; using the built-in rules"))

	// No scan runs on it.
	findings, err := engine.scan(ctx, sbomPath, dir)
	g.Expect(err).To(MatchError(ContainSubstring("while opening it")))
	g.Expect(findings).To(BeNil())
}

func TestDatabase_CheckRefuses(t *testing.T) {
	// importedBy rewrites what the import wrote, as the import of
	// another version of Grype would have written it.
	importedBy := func(version string) func(g Gomega, dir string) {
		return func(g Gomega, dir string) {
			path := filepath.Join(dir, "6", v6.ImportMetadataFileName)
			content, err := os.ReadFile(path)
			g.Expect(err).NotTo(HaveOccurred())
			var metadata v6.ImportMetadata
			g.Expect(json.Unmarshal(content, &metadata)).To(Succeed())
			g.Expect(metadata.ClientVersion).To(Equal(clientSchema.String()))
			metadata.ClientVersion = version
			content, err = json.Marshal(metadata)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(os.WriteFile(path, content, 0o644)).To(Succeed())
		}
	}
	tests := []struct {
		name string
		opts databaseOptions
		// change alters the files of the build that was downloaded.
		change func(g Gomega, dir string)
		want   string
	}{
		{
			name: "schema without EPSS scores",
			opts: databaseOptions{schema: schemaVersion{6, 0, 1}},
			want: "the database is of schema v6.0.1, which has no known-exploited list or no EPSS scores: " +
				"the oldest schema this program scans with is v6.0.2",
		},
		{name: "oldest schema with EPSS scores", opts: databaseOptions{schema: schemaVersion{6, 0, 2}}},
		{
			name:   "imported by an older Grype",
			change: importedBy("v6.0.0"),
			want: "the database was imported by a version of Grype of schema v6.0.0, older than this one, of schema " +
				clientSchema.String(),
		},
		{name: "imported by a newer Grype", change: importedBy("v6.99.0")},
		{
			// Grype of schema 6.0.5 knew all the indexes of a database of
			// schema 6.0.2, and so does every Grype after it.
			name:   "imported by an older Grype that is newer than the database",
			opts:   databaseOptions{schema: schemaVersion{6, 0, 2}},
			change: importedBy("v6.0.5"),
		},
		{name: "imported by a Grype that wrote no version", change: importedBy(""), want: `"" is not a schema version`},
		{
			name: "no EPSS scores",
			opts: databaseOptions{withoutEPSS: true},
			want: "failed to read the EPSS scores of the database",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			p := newPublisher(t)
			build := p.publishDatabase(built, tt.opts)
			engine := newTestEngine(p)
			database := engine.Database()
			dir := emptyDir(t)
			g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
			t.Cleanup(func() { _ = database.Close(dir) })
			if tt.change != nil {
				tt.change(g, dir)
			}

			checked, err := database.Check(ctx, dir)
			if tt.want == "" {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(checked.Equal(built)).To(BeTrue())
				return
			}
			g.Expect(err).To(MatchError(ContainSubstring(tt.want)))
			g.Expect(checked.IsZero()).To(BeTrue())
			if tt.opts.withoutEPSS {
				g.Expect(engine.database.open).To(BeEmpty())
			}
			g.Expect(database.Close(dir)).To(Succeed())
		})
	}
}

func TestSchemaVersion(t *testing.T) {
	g := NewWithT(t)
	for _, text := range []string{"v6.1.4", "6.1.4", "v6.0.0", "v10.20.30"} {
		version, err := parseSchemaVersion(text)
		g.Expect(err).NotTo(HaveOccurred(), text)
		g.Expect(version.String()).To(Equal("v"+strings.TrimPrefix(text, "v")), text)
	}
	for _, text := range []string{"", "v6", "v6.1", "v6.1.x", "v6.1.4.5", "v6.1.4-rc1", "six"} {
		_, err := parseSchemaVersion(text)
		g.Expect(err).To(MatchError(ContainSubstring("is not a schema version")), text)
	}

	g.Expect(schemaVersion{6, 0, 1}.less(schemaVersion{6, 0, 2})).To(BeTrue())
	g.Expect(schemaVersion{6, 0, 9}.less(schemaVersion{6, 1, 0})).To(BeTrue())
	g.Expect(schemaVersion{5, 9, 9}.less(schemaVersion{6, 0, 0})).To(BeTrue())
	g.Expect(schemaVersion{6, 1, 4}.less(schemaVersion{6, 1, 4})).To(BeFalse())
	g.Expect(schemaVersion{6, 1, 4}.less(schemaVersion{6, 0, 9})).To(BeFalse())
	// The schema of the Grype that is linked in has the two lists.
	g.Expect(clientSchema.less(minSchema)).To(BeFalse())
}
