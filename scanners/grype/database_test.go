// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	. "github.com/onsi/gomega"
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

	// The setting is the URL that holds v6/latest.json, as the setting
	// of Grype, or the listing file itself. A query is no part of the
	// path, and is sent as it is.
	for _, url := range []string{p.url(), p.url() + "/", p.url() + "/v6/latest.json", p.url() + "?token=abc.json"} {
		database := mustEngine(Options{Version: "1.2.3", DatabaseURL: url}).Database()
		build, err := database.Latest(ctx)
		g.Expect(err).NotTo(HaveOccurred(), url)
		g.Expect(build).To(Equal("20261227T013122Z"), url)
	}
	g.Expect(p.agents()).To(HaveEach("flux-scanner-grype/1.2.3"))
	g.Expect(p.asked()).To(Equal([]string{
		"/v6/latest.json", "/v6/latest.json", "/v6/latest.json", "/v6/latest.json?token=abc.json",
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
		wantErr string
	}{
		{name: "no setting, which is the listing of Anchore", want: "https://grype.anchore.io/databases/v6/latest.json"},
		{name: "a host", setting: "https://mirror.example.com", want: "https://mirror.example.com/v6/latest.json"},
		{name: "a host with a slash", setting: "https://mirror.example.com/", want: "https://mirror.example.com/v6/latest.json"},
		{name: "a path", setting: "http://mirror.example.com:8080/grype/", want: "http://mirror.example.com:8080/grype/v6/latest.json"},
		{name: "the listing file", setting: "https://mirror.example.com/grype/v6/latest.json", want: "https://mirror.example.com/grype/v6/latest.json"},
		{name: "a listing file of another name", setting: "https://mirror.example.com/newest.json", want: "https://mirror.example.com/newest.json"},
		{
			name:    "a path and a query",
			setting: "https://mirror.example.com/grype?token=abc",
			want:    "https://mirror.example.com/grype/v6/latest.json?token=abc",
		},
		{
			name:    "a query that ends as a listing file does",
			setting: "https://mirror.example.com/grype?file=latest.json",
			want:    "https://mirror.example.com/grype/v6/latest.json?file=latest.json",
		},
		{
			name:    "a listing file with a user, a query and a fragment",
			setting: "https://flux:hunter2@mirror.example.com/latest.json?token=abc#top",
			want:    "https://flux:hunter2@mirror.example.com/latest.json?token=abc",
		},
		{name: "not a URL", setting: "https://flux:hunter2@mirror.example.com/%zz", wantErr: "the database URL is not valid"},
		{name: "another scheme", setting: "ftp://flux:hunter2@mirror.example.com/grype", wantErr: "it has to be an http or https URL"},
		{name: "no scheme", setting: "mirror.example.com/grype", wantErr: "it has to be an http or https URL"},
		{name: "no host", setting: "https:///grype", wantErr: "it has to be an http or https URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			u, err := parseListingURL(tt.setting)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				// The error does not repeat the URL, which has a password.
				g.Expect(err.Error()).NotTo(ContainSubstring("hunter2"))
				_, err = NewEngine(Options{DatabaseURL: tt.setting})
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(u.String()).To(Equal(tt.want))
		})
	}
}

func TestDatabase_LatestFails(t *testing.T) {
	tests := []struct {
		name    string
		listing string
		change  func(*distribution.Archive)
		status  int
		want    string
	}{
		{name: "no listing", status: http.StatusNotFound, want: "404 Not Found"},
		{name: "server error", status: http.StatusBadGateway, want: "502 Bad Gateway"},
		{name: "not JSON", listing: "<html>", want: "failed to read the database listing"},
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
			name:   "no database",
			damage: func(g Gomega, dir string) { g.Expect(os.RemoveAll(filepath.Join(dir, "6"))).To(Succeed()) },
			want:   "database does not exist",
		},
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
		{
			name: "not a database",
			damage: func(g Gomega, dir string) {
				g.Expect(os.WriteFile(filepath.Join(dir, "6", v6.VulnerabilityDBFileName), []byte("not SQLite"), 0o644)).To(Succeed())
			},
			want: "failed to read DB",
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

			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			_, err = database.Check(cancelled, dir)
			g.Expect(err).To(MatchError(context.Canceled))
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

func TestDatabase_CAFile(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	build := p.publish(built)
	// The same publisher behind TLS, with a certificate that no system
	// trusts.
	tlsServer := httptest.NewTLSServer(p)
	t.Cleanup(tlsServer.Close)
	caFile := caFileOf(t, tlsServer)

	// Without the CA file the server is not trusted.
	_, err := mustEngine(Options{DatabaseURL: tlsServer.URL}).Database().Latest(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("certificate")))

	// With it, the listing and the archive are downloaded.
	database := mustEngine(Options{DatabaseURL: tlsServer.URL, DatabaseCAFile: caFile}).Database()
	g.Expect(database.Latest(ctx)).To(Equal(build))
	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	t.Cleanup(func() { _ = database.Close(dir) })
	checked, err := database.Check(ctx, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(checked.Equal(built)).To(BeTrue())

	// A CA file that is missing, and one without a certificate.
	_, err = mustEngine(Options{DatabaseURL: tlsServer.URL, DatabaseCAFile: caFile + ".missing"}).Database().Latest(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the CA file")))
	empty := filepath.Join(t.TempDir(), "empty.crt")
	g.Expect(os.WriteFile(empty, []byte("no certificate"), 0o644)).To(Succeed())
	_, err = mustEngine(Options{DatabaseURL: tlsServer.URL, DatabaseCAFile: empty}).Database().Latest(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("has no certificate")))
}

// caFileOf writes the certificate of a TLS test server to a file, as the
// CA file of an engine, and returns its path.
func caFileOf(t *testing.T, server *httptest.Server) string {
	t.Helper()
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: server.Certificate().Raw,
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	return caFile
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
			name: "room for the archive and its files",
			room: archived + unpacked,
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

	// An archive of the size of the limit is downloaded.
	database.maxArchiveSize = p.archiveSize()
	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	g.Expect(database.Close(dir)).To(Succeed())

	// One byte over, it is not, whether the server says its size or not.
	database.maxArchiveSize = p.archiveSize() - 1
	for _, withLength := range []bool{false, true} {
		p.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
			if withLength && strings.HasSuffix(r.URL.Path, ".tar.zst") {
				w.Header().Set("Content-Length", strconv.FormatInt(p.archiveSize(), 10))
			}
			return false
		})
		dir = emptyDir(t)
		err := database.Download(ctx, build, dir, math.MaxInt64)
		g.Expect(err).To(MatchError(ContainSubstring("failed to download the database archive")))
		g.Expect(err).To(MatchError(ContainSubstring(fmt.Sprintf("the archive is over the limit of %d bytes", p.archiveSize()-1))))
		g.Expect(entries(t, dir)).To(BeEmpty())
	}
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
	dir = emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(MatchError(ContainSubstring("the archive is over the limit of")))
	g.Expect(entries(t, dir)).To(BeEmpty())
	p.setIntercept(nil)

	// The files of an archive are counted before Grype unpacks them. An
	// archive that unpacks to the size of the limit is imported.
	archivePath := filepath.Join(t.TempDir(), "vulnerability-db.tar.zst")
	p.mu.Lock()
	for _, archive := range p.archives {
		g.Expect(os.WriteFile(archivePath, archive, 0o644)).To(Succeed())
	}
	p.mu.Unlock()
	unpacked, err := unpackedSize(ctx, archivePath, maxUnpackedSize)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(unpacked).To(BeNumerically(">", p.archiveSize()))
	database.maxArchiveSize = maxArchiveSize
	database.maxUnpackedSize = unpacked
	dir = emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	g.Expect(database.Close(dir)).To(Succeed())

	// One byte over, it is not unpacked at all.
	database.maxUnpackedSize = unpacked - 1
	dir = emptyDir(t)
	err = database.Download(ctx, build, dir, math.MaxInt64)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the database archive")))
	g.Expect(err).To(MatchError(ContainSubstring(fmt.Sprintf("the archive unpacks to more than the limit of %d bytes", unpacked-1))))
	g.Expect(entries(t, dir)).To(BeEmpty())
	database.maxUnpackedSize = maxUnpackedSize

	// A file that is no archive, and one that is not there.
	g.Expect(os.WriteFile(archivePath, []byte("not an archive"), 0o644)).To(Succeed())
	_, err = unpackedSize(ctx, archivePath, maxUnpackedSize)
	g.Expect(err).To(HaveOccurred())
	_, err = unpackedSize(ctx, filepath.Join(t.TempDir(), "missing.tar.zst"), maxUnpackedSize)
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
	// The URL of a mirror with a user, a password and a token.
	const user, password, token = "flux-mirror", "hunter2", "tok3n-of-the-mirror"
	settingOf := func(p *publisher) string {
		return strings.Replace(p.url(), "http://", "http://"+user+":"+password+"@", 1) + "/?token=" + token
	}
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
			want: "/v6/latest.json: dial tcp",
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
			database := mustEngine(Options{Version: "1.2.3", DatabaseURL: settingOf(p)}).database

			// The token is sent for the listing and for the archive.
			dir := emptyDir(t)
			g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
			g.Expect(database.Close(dir)).To(Succeed())
			g.Expect(p.asked()).To(HaveLen(2))
			g.Expect(p.asked()).To(HaveEach(HaveSuffix("?token=" + token)))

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
	database := mustEngine(Options{DatabaseURL: mirror.URL + "/databases/grype.json?token=of-the-mirror"}).database
	g.Expect(database.Latest(ctx)).To(Equal(build))
	dir := emptyDir(t)
	g.Expect(database.Download(ctx, build, dir, math.MaxInt64)).To(Succeed())
	g.Expect(database.Close(dir)).To(Succeed())
	// The server that a redirect leads to is not told the URL of the
	// mirror, which has a token: not in its query and not as a Referer.
	g.Expect(p.asked()).To(HaveLen(3))
	g.Expect(p.asked()).NotTo(ContainElement(ContainSubstring("token")))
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
	caFile := caFileOf(t, tlsServer)
	database = mustEngine(Options{DatabaseURL: tlsServer.URL + "/moved/latest.json", DatabaseCAFile: caFile}).database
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
		database = mustEngine(Options{DatabaseURL: leaving.URL, DatabaseCAFile: caFileOf(t, leaving)}).database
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
	database = mustEngine(Options{DatabaseURL: plain.URL + "/v6/latest.json", DatabaseCAFile: caFileOf(t, secure)}).database
	_, err := database.Latest(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("refused the redirect from HTTPS to " + p.url() + "/v6/latest.json")))
	g.Expect(p.asked()).To(HaveLen(before))

	// A download over HTTP alone, from one server to another, goes on.
	forward := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, p.url()+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(forward.Close)
	database = mustEngine(Options{DatabaseURL: forward.URL + "/v6/latest.json"}).database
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
		{name: "as downloaded"},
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
			g.Expect(database.Close(dir)).To(Succeed())
		})
	}
}

func TestDatabase_OpenWithoutEPSS(t *testing.T) {
	g := NewWithT(t)
	p := newPublisher(t)
	p.publishDatabase(time.Now().Add(-time.Hour), databaseOptions{withoutEPSS: true})
	engine := newTestEngine(p)
	dir := download(t, engine)

	// The reader of Grype keeps what it reads about the scores at the
	// first lookup, and two scans race for it when that first read has
	// failed. A build whose first read fails is not opened, by a scan
	// as by a check.
	findings, err := engine.scan(ctx, writeTestSBOM(t), dir)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the EPSS scores of the database in " + dir)))
	g.Expect(findings).To(BeNil())
	g.Expect(engine.database.open).To(BeEmpty())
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
