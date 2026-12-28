// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/metadata"
	javaindex "github.com/aquasecurity/trivy-java-db/pkg/db"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

func TestDatabase_Latest(t *testing.T) {
	registry := newRegistry(t)
	build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
	mirrorBuild := publishDatabase(t, registry, "mirror/trivy-db:2", metadataTime.Add(time.Hour))
	indexBuild := publishJavaIndex(t, registry, metadataTime)
	registry.push(t, "debian", debianImage(t, linuxAMD64))
	repository := func(name string) string { return registry.host + "/" + name }

	tests := []struct {
		name    string
		options Options
		java    bool
		want    string
		wantErr string
	}{
		{
			name:    "the first repository",
			options: Options{DatabaseRepositories: []string{repository("trivy-db:2"), repository("mirror/trivy-db:2")}},
			want:    build,
		},
		{
			name:    "the second repository when the first has no such artifact",
			options: Options{DatabaseRepositories: []string{repository("none/trivy-db:2"), repository("mirror/trivy-db:2")}},
			want:    mirrorBuild,
		},
		{
			name:    "the index of Java archives",
			options: Options{JavaIndexRepositories: []string{repository(javaIndexRepository)}},
			java:    true,
			want:    indexBuild,
		},
		{
			name:    "no repository answers",
			options: Options{DatabaseRepositories: []string{repository("none/trivy-db:2"), repository("trivy-db:3")}},
			wantErr: "no repository of the vulnerability database answered",
		},
		{
			name:    "an artifact of another kind",
			options: Options{DatabaseRepositories: []string{repository(javaIndexRepository)}},
			wantErr: "the layer of the artifact has the media type",
		},
		{
			name:    "an image",
			options: Options{JavaIndexRepositories: []string{repository("debian")}},
			java:    true,
			wantErr: "no repository of the Java index answered",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, tt.options)
			database := engine.Database()
			if tt.java {
				database = engine.JavaIndex()
			}

			got, err := database.Latest(ctx)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))
			// The name of a build becomes a directory of the store.
			g.Expect(store.ValidateBuild(got)).To(Succeed())
			g.Expect(got).To(MatchRegexp(`^sha256-[0-9a-f]{64}$`))
		})
	}
}

func TestDatabase_Download(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	repositories := []string{registry.host + "/none/trivy-db:2", registry.host + "/trivy-db:2"}
	engine := newEngine(t, Options{
		DatabaseRepositories:  repositories,
		JavaIndexRepositories: []string{registry.host + "/" + javaIndexRepository},
	})
	database, index := engine.Database(), engine.JavaIndex()

	// The vulnerability database, from the second repository.
	source := t.TempDir()
	writeDatabase(t, source, metadataTime)
	first := registry.pushArtifact(t, "trivy-db:2", databaseMediaType, archiveOf(t, source))
	var mu sync.Mutex
	var agents []string
	registry.watch(func(req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		agents = append(agents, req.UserAgent())
	})
	g.Expect(database.Latest(ctx)).To(Equal(first))
	dir := filepath.Join(t.TempDir(), "next")
	g.Expect(os.Mkdir(dir, 0o700)).To(Succeed())
	g.Expect(database.Download(ctx, first, dir, math.MaxInt64)).To(Succeed())
	registry.watch(nil)
	g.Expect(agents).ToNot(BeEmpty())
	g.Expect(agents).To(HaveEach(HavePrefix("fluxcd-scanner/" + VERSION + " ")))
	entries, err := os.ReadDir(dir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(entries).To(HaveLen(2))
	g.Expect(trivydb.Path(dir)).To(BeARegularFile())
	g.Expect(metadata.Path(dir)).To(BeARegularFile())
	g.Expect(database.Check(ctx, dir)).To(Equal(metadataTime))
	g.Expect(database.Close(dir)).To(Succeed())
	// The files are the ones of the publisher, byte for byte.
	for _, name := range []string{filepath.Base(trivydb.Path(dir)), metadataFile} {
		want, err := os.ReadFile(filepath.Join(source, name))
		g.Expect(err).ToNot(HaveOccurred())
		got, err := os.ReadFile(filepath.Join(dir, name))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(bytes.Equal(got, want)).To(BeTrue(), name)
	}

	// A newer build is published: the old one cannot be downloaded any more.
	second := publishDatabase(t, registry, "trivy-db:2", metadataTime.Add(6*time.Hour))
	g.Expect(second).ToNot(Equal(first))
	g.Expect(database.Latest(ctx)).To(Equal(second))
	err = database.Download(ctx, first, dir, math.MaxInt64)
	g.Expect(err).To(MatchError(ContainSubstring("no repository of the vulnerability database gave build " + first)))
	g.Expect(err).To(MatchError(ContainSubstring("the repository holds build " + second)))
	g.Expect(database.Download(ctx, second, dir, math.MaxInt64)).To(Succeed())
	g.Expect(database.Check(ctx, dir)).To(Equal(metadataTime.Add(6 * time.Hour)))

	// The index of Java archives.
	indexBuild := publishJavaIndex(t, registry, metadataTime.Add(time.Hour))
	indexDir := t.TempDir()
	g.Expect(index.Download(ctx, indexBuild, indexDir, math.MaxInt64)).To(Succeed())
	g.Expect(filepath.Join(indexDir, javaIndexFile)).To(BeARegularFile())
	g.Expect(index.Check(ctx, indexDir)).To(Equal(metadataTime.Add(time.Hour)))
	g.Expect(index.Close(indexDir)).To(Succeed())
	answers, err := engine.LookupJava(ctx, indexDir, []scanner.JavaQuery{{ArtifactID: "guess", Version: "3.1.0"}})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(answers).To(Equal([]scanner.JavaAnswer{{Found: true, GroupID: "org.guess", ArtifactID: "guess", Version: "3.1.0"}}))

	// A download that the context ends.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	g.Expect(database.Download(cancelled, second, dir, math.MaxInt64)).To(MatchError(context.Canceled))
}

// A layer that its manifest says is over the limit is not read, and a
// layer that unpacks to more than the limit is not unpacked whole.
func TestDatabase_Limits(t *testing.T) {
	tests := []struct {
		name string
		// limit sets a limit of the database.
		limit func(database *Database)
		// room is the room that the volume has for the download, and
		// any when it is zero.
		room int64
		// latest says that the build is refused before it is downloaded.
		latest  bool
		wantErr string
	}{
		{
			name:    "a layer over the limit",
			limit:   func(database *Database) { database.maxLayerSize = 64 },
			latest:  true,
			wantErr: "which is over the limit of 64 bytes",
		},
		{
			name:    "files over the limit",
			limit:   func(database *Database) { database.maxUnpackedSize = 1024 },
			wantErr: "the archive unpacks to more than the limit of 1024 bytes",
		},
		{
			// The room is lower than the limit, and it has room for the
			// metadata.json of the archive, which comes first.
			name:    "files over the room of the volume",
			limit:   func(*Database) {},
			room:    1024,
			wantErr: "the archive unpacks to more than the limit of 1024 bytes, which is the room that the volume has for the build",
		},
		{
			name:    "files over the room of the volume, with a limit that is over it",
			limit:   func(database *Database) { database.maxUnpackedSize = 4096 },
			room:    1024,
			wantErr: "the archive unpacks to more than the limit of 1024 bytes, which is the room that the volume has for the build",
		},
		{
			name:    "files over the limit, with room on the volume",
			limit:   func(database *Database) { database.maxUnpackedSize = 1024 },
			room:    4096,
			wantErr: "the archive unpacks to more than the limit of 1024 bytes",
		},
		{
			name:    "no room on the volume",
			limit:   func(*Database) {},
			room:    -1,
			wantErr: "the archive unpacks to more than the limit of -1 bytes, which is the room that the volume has for the build",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			registry := newRegistry(t)
			build := publishDatabase(t, registry, "trivy-db:2", metadataTime)
			engine := newEngine(t, Options{DatabaseRepositories: []string{registry.host + "/trivy-db:2"}})
			tt.limit(engine.database)
			layers := 0
			registry.watch(func(r *http.Request) {
				if strings.Contains(r.URL.Path, "/blobs/") {
					layers++
				}
			})
			dir := t.TempDir()

			if tt.room == 0 {
				tt.room = math.MaxInt64
			}

			_, latestErr := engine.database.Latest(ctx)
			err := engine.database.Download(ctx, build, dir, tt.room)

			if tt.latest {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(latestErr).To(MatchError(ContainSubstring(tt.wantErr)))
				// Nothing of the layer was asked for.
				g.Expect(layers).To(BeZero())
				return
			}
			g.Expect(latestErr).ToNot(HaveOccurred())
			g.Expect(err).To(MatchError(HaveSuffix(tt.wantErr)))
			// The database file, which is over the limit, was not
			// written, and the metadata.json before it is removed.
			g.Expect(layers).To(Equal(1))
			g.Expect(os.ReadDir(dir)).To(BeEmpty())
		})
	}
}

// entry is an entry of the archive of a build.
type entry struct {
	name    string
	content string
	// kind is the type of the entry, a regular file when it is zero.
	kind byte
}

// archive returns a compressed archive of the entries, followed by
// trailing bytes inside the compressed stream.
func archive(t *testing.T, trailing int, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	compressor := gzip.NewWriter(&buf)
	writer := tar.NewWriter(compressor)
	for _, e := range entries {
		header := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.content)), Typeflag: tar.TypeReg}
		if e.kind != 0 {
			header.Typeflag, header.Size, header.Linkname = e.kind, 0, "target"
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			if _, err := writer.Write([]byte(e.content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := compressor.Write(bytes.Repeat([]byte{0}, trailing)); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// cancelAfter is a reader that ends a context once it has given a number
// of bytes.
type cancelAfter struct {
	reader io.Reader
	after  int
	cancel context.CancelFunc
}

// Read reads a few bytes at a time, and ends the context when it has
// given as many as it was told.
func (r *cancelAfter) Read(p []byte) (int, error) {
	if len(p) > 16 {
		p = p[:16]
	}
	n, err := r.reader.Read(p)
	if r.after -= n; r.after <= 0 {
		r.cancel()
	}
	return n, err
}

func TestUnpackArchive(t *testing.T) {
	const limit = 4096
	database := entry{name: "trivy.db", content: strings.Repeat("d", 1000)}
	meta := entry{name: metadataFile, content: `{"Version":2}`}
	many := make([]entry, 0, maxArchiveEntries+1)
	for i := range maxArchiveEntries + 1 {
		many = append(many, entry{name: fmt.Sprintf("file-%d", i), content: "x"})
	}
	tests := []struct {
		name    string
		archive []byte
		// want are the files that are written, by their name.
		want    map[string]string
		wantErr string
	}{
		{
			name:    "the two files of a build",
			archive: archive(t, 0, database, meta),
			want:    map[string]string{"trivy.db": database.content, metadataFile: meta.content},
		},
		{
			name:    "files up to the limit",
			archive: archive(t, 0, entry{name: "a", content: strings.Repeat("a", limit/2)}, entry{name: "b", content: strings.Repeat("b", limit/2)}),
			want:    map[string]string{"a": strings.Repeat("a", limit/2), "b": strings.Repeat("b", limit/2)},
		},
		{
			name:    "as many files as an archive can hold",
			archive: archive(t, 0, many[:maxArchiveEntries]...),
		},
		{
			name:    "an empty archive",
			archive: archive(t, 0),
			want:    map[string]string{},
		},
		{
			name:    "one file over the limit",
			archive: archive(t, 0, entry{name: "trivy.db", content: strings.Repeat("d", limit+1)}),
			wantErr: "the archive unpacks to more than the limit of 4096 bytes",
		},
		{
			name:    "files that are over the limit together",
			archive: archive(t, 0, entry{name: "a", content: strings.Repeat("a", limit/2)}, entry{name: "b", content: strings.Repeat("b", limit/2+1)}),
			wantErr: "the archive unpacks to more than the limit of 4096 bytes",
		},
		{
			name:    "bytes after the archive that are over the limit",
			archive: archive(t, limit, database),
			wantErr: "the archive unpacks to more than the limit of 4096 bytes",
		},
		{
			name:    "more files than an archive can hold",
			archive: archive(t, 0, many...),
			wantErr: "the archive holds more than 16 files",
		},
		{
			name:    "a metadata file over its limit",
			archive: archive(t, 0, entry{name: metadataFile, content: strings.Repeat(" ", maxMetadataSize+1)}),
			wantErr: "the metadata.json of the archive is over the limit of 1048576 bytes",
		},
		{
			name:    "a symbolic link",
			archive: archive(t, 0, database, entry{name: "link", kind: tar.TypeSymlink}),
			wantErr: `the archive holds "link", which is not a regular file`,
		},
		{
			name:    "a hard link",
			archive: archive(t, 0, database, entry{name: "link", kind: tar.TypeLink}),
			wantErr: `the archive holds "link", which is not a regular file`,
		},
		{
			name:    "a directory",
			archive: archive(t, 0, entry{name: "db/", kind: tar.TypeDir}),
			wantErr: `the archive holds "db/", which is not a regular file`,
		},
		{
			name:    "a device",
			archive: archive(t, 0, entry{name: "null", kind: tar.TypeChar}),
			wantErr: `the archive holds "null", which is not a regular file`,
		},
		{
			name:    "a file in a directory",
			archive: archive(t, 0, entry{name: "db/trivy.db", content: "d"}),
			wantErr: `the archive holds "db/trivy.db", which is not the plain name of a file`,
		},
		{
			name:    "a file outside the directory",
			archive: archive(t, 0, entry{name: "../trivy.db", content: "d"}),
			wantErr: `the archive holds "../trivy.db", which is not the plain name of a file`,
		},
		{
			name:    "a file with an absolute path",
			archive: archive(t, 0, entry{name: "/etc/passwd", content: "d"}),
			wantErr: `which is not the plain name of a file`,
		},
		{
			name:    "a file named as the directory above",
			archive: archive(t, 0, entry{name: "..", content: "d"}),
			wantErr: `the archive holds "..", which is not the plain name of a file`,
		},
		{
			name:    "one name twice",
			archive: archive(t, 0, database, database),
			wantErr: `the archive holds "trivy.db" twice`,
		},
		{
			name:    "bytes that are not compressed",
			archive: []byte("not an archive, not at all"),
			wantErr: "the archive is not compressed with gzip",
		},
		{
			name:    "compressed bytes that are no archive",
			archive: func() []byte { all := archive(t, 0, database); return all[:len(all)/2] }(),
			wantErr: "failed to",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			parent := t.TempDir()
			dir := filepath.Join(parent, "build")
			g.Expect(os.Mkdir(dir, 0o700)).To(Succeed())

			err := unpackArchive(ctx, bytes.NewReader(tt.archive), dir, limit)

			// Nothing is written outside the directory.
			entries, readErr := os.ReadDir(parent)
			g.Expect(readErr).ToNot(HaveOccurred())
			g.Expect(entries).To(HaveLen(1))
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			for name, content := range tt.want {
				got, err := os.ReadFile(filepath.Join(dir, name))
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(string(got)).To(Equal(content))
			}
			if tt.want != nil {
				entries, err := os.ReadDir(dir)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(entries).To(HaveLen(len(tt.want)))
				for _, entry := range entries {
					g.Expect(entry.Type().IsRegular()).To(BeTrue())
				}
			}
		})
	}
}

// The unpacking of an archive stops when its context ends, between two
// reads of the archive.
func TestUnpackArchive_ContextCancelled(t *testing.T) {
	g := NewWithT(t)
	// What does not compress, so that the archive is read in many reads.
	content := make([]byte, 64<<10)
	for i := range content {
		content[i] = byte(i * 7919 >> 3)
	}
	data := archive(t, 0, entry{name: "trivy.db", content: string(content)}, entry{name: metadataFile, content: "{}"})
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	source := &cancelAfter{reader: bytes.NewReader(data), after: len(data) / 4, cancel: cancel}
	dir := t.TempDir()

	err := unpackArchive(cancelled, source, dir, 1<<20)

	g.Expect(err).To(MatchError(context.Canceled))
	// The rest of the archive was not read.
	g.Expect(source.after).To(BeNumerically(">", -1024))
	g.Expect(filepath.Join(dir, metadataFile)).ToNot(BeAnExistingFile())
}

// The check of a build of the vulnerability database runs in a process
// of its own, which opens the build with trivy-db.
func TestDatabase_Check(t *testing.T) {
	tests := []struct {
		name    string
		damage  func(t *testing.T, dir string)
		wantErr string
	}{
		{
			name: "a build that opens",
		},
		{
			name:    "an empty directory",
			damage:  func(t *testing.T, dir string) { removeAll(t, trivydb.Path(dir), metadata.Path(dir)) },
			wantErr: "has no metadata",
		},
		{
			name:    "no database file",
			damage:  func(t *testing.T, dir string) { removeAll(t, trivydb.Path(dir)) },
			wantErr: "the vulnerability database is missing",
		},
		{
			name: "another schema version",
			damage: func(t *testing.T, dir string) {
				updateMetadata(t, dir, metadata.Metadata{Version: trivydb.SchemaVersion + 1, UpdatedAt: metadataTime})
			},
			wantErr: "has schema version 3 and this program reads 2",
		},
		{
			name: "no build time",
			damage: func(t *testing.T, dir string) {
				updateMetadata(t, dir, metadata.Metadata{Version: trivydb.SchemaVersion})
			},
			wantErr: "has no build time",
		},
		{
			name: "a database file that is cut short",
			damage: func(t *testing.T, dir string) {
				info, err := os.Stat(trivydb.Path(dir))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(trivydb.Path(dir), info.Size()/2); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "the file is cut short",
		},
		{
			name: "a database file that is something else",
			damage: func(t *testing.T, dir string) {
				if err := os.WriteFile(trivydb.Path(dir), []byte("not a database"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "failed to open the vulnerability database",
		},
		{
			name:    "a database with no buckets",
			damage:  func(t *testing.T, dir string) { emptyDatabase(t, dir) },
			wantErr: "the vulnerability database cannot be scanned with: it has no vulnerabilities",
		},
		{
			name:    "a database with no vulnerabilities",
			damage:  func(t *testing.T, dir string) { clearBucket(t, dir, vulnerabilityBucket) },
			wantErr: "the vulnerability database cannot be scanned with: it has no vulnerabilities",
		},
		{
			name: "a database with an empty bucket of vulnerabilities",
			damage: func(t *testing.T, dir string) {
				clearBucket(t, dir, vulnerabilityBucket)
				createBucket(t, dir, vulnerabilityBucket)
			},
			wantErr: "it has no vulnerabilities",
		},
		{
			name:    "a database that names no source of advisories",
			damage:  func(t *testing.T, dir string) { clearBucket(t, dir, dataSourceBucket) },
			wantErr: "the vulnerability database cannot be scanned with: it names no source of advisories",
		},
		{
			name: "a database with no advisories",
			damage: func(t *testing.T, dir string) {
				for _, bucket := range advisoryBuckets {
					clearBucket(t, dir, bucket)
				}
			},
			wantErr: "the vulnerability database cannot be scanned with: it has no advisories",
		},
		{
			name: "a database with empty buckets of advisories",
			damage: func(t *testing.T, dir string) {
				for _, bucket := range advisoryBuckets {
					clearBucket(t, dir, bucket)
					createBucket(t, dir, bucket)
				}
			},
			wantErr: "it has no advisories",
		},
		{
			// Any release of any distribution will do: none is asked for
			// by name.
			name: "a database with the advisories of one bucket",
			damage: func(t *testing.T, dir string) {
				for _, bucket := range advisoryBuckets[1:] {
					clearBucket(t, dir, bucket)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			dir := t.TempDir()
			writeDatabase(t, dir, metadataTime)
			if tt.damage != nil {
				tt.damage(t, dir)
			}

			built, err := engine.Database().Check(ctx, dir)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring("the check of the vulnerability database failed")))
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(built.IsZero()).To(BeTrue())
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(built).To(Equal(metadataTime))
		})
	}
}

func TestDatabase_CheckContextCancelled(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})
	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	_, err := engine.Database().Check(cancelled, newDatabase(t))

	g.Expect(err).To(MatchError(context.Canceled))
}

func TestJavaIndex_Check(t *testing.T) {
	tests := []struct {
		name    string
		damage  func(t *testing.T, dir string)
		wantErr string
	}{
		{
			name: "a build that opens",
		},
		{
			name: "an empty directory",
			damage: func(t *testing.T, dir string) {
				removeAll(t, filepath.Join(dir, javaIndexFile), filepath.Join(dir, "metadata.json"))
			},
			wantErr: "has no metadata",
		},
		{
			name:    "no index file",
			damage:  func(t *testing.T, dir string) { removeAll(t, filepath.Join(dir, javaIndexFile)) },
			wantErr: "the index of Java archives is missing",
		},
		{
			name: "another schema version",
			damage: func(t *testing.T, dir string) {
				updateJavaMetadata(t, dir, javaindex.Metadata{Version: javaindex.SchemaVersion + 1, UpdatedAt: metadataTime})
			},
			wantErr: "has schema version 2 and this program reads 1",
		},
		{
			name: "no build time",
			damage: func(t *testing.T, dir string) {
				updateJavaMetadata(t, dir, javaindex.Metadata{Version: javaindex.SchemaVersion})
			},
			wantErr: "has no build time",
		},
		{
			name:    "an index with no archives",
			damage:  func(t *testing.T, dir string) { deleteRows(t, dir, "indices") },
			wantErr: "the index of Java archives has no row in its table indices",
		},
		{
			name:    "an index with no names of archives",
			damage:  func(t *testing.T, dir string) { deleteRows(t, dir, "indices", "artifacts") },
			wantErr: "the index of Java archives has no row in its table artifacts",
		},
		{
			// No index of Trivy has a group, a name or a version that long.
			name: "an index with a long group",
			damage: func(t *testing.T, dir string) {
				execIndex(t, dir, "INSERT INTO artifacts(group_id, artifact_id) VALUES (?, 'long')", strings.Repeat("x", maxJavaField+1))
			},
			wantErr: "the index of Java archives has a row in its table artifacts with a value of more than 512 bytes",
		},
		{
			name: "an index with a long name",
			damage: func(t *testing.T, dir string) {
				execIndex(t, dir, "INSERT INTO artifacts(group_id, artifact_id) VALUES ('long', ?)", strings.Repeat("x", maxJavaField+1))
			},
			wantErr: "the index of Java archives has a row in its table artifacts with a value of more than 512 bytes",
		},
		{
			name: "an index with a long version",
			damage: func(t *testing.T, dir string) {
				execIndex(t, dir, "INSERT INTO indices(artifact_id, version, sha1, archive_type) VALUES (1, ?, x'00', 'jar')",
					strings.Repeat("x", maxJavaField+1))
			},
			wantErr: "the index of Java archives has a row in its table indices with a value of more than 512 bytes",
		},
		{
			name: "an index with a group, a name and a version of the limit",
			damage: func(t *testing.T, dir string) {
				longest := strings.Repeat("x", maxJavaField)
				execIndex(t, dir, "INSERT INTO artifacts(group_id, artifact_id) VALUES (?, ?)", longest, longest)
				execIndex(t, dir, "INSERT INTO indices(artifact_id, version, sha1, archive_type) VALUES (1, ?, x'00', 'jar')", longest)
			},
		},
		{
			name: "an index file that is something else",
			damage: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, javaIndexFile), []byte("not a database, not at all"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "the index of Java archives",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			dir := t.TempDir()
			writeJavaIndex(t, dir, metadataTime)
			if tt.damage != nil {
				tt.damage(t, dir)
			}

			built, err := engine.JavaIndex().Check(ctx, dir)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(built.IsZero()).To(BeTrue())
				// A check creates nothing in the directory.
				if tt.name == "an empty directory" {
					entries, err := os.ReadDir(dir)
					g.Expect(err).ToNot(HaveOccurred())
					g.Expect(entries).To(BeEmpty())
				}
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(built).To(Equal(metadataTime))
		})
	}
}

func TestJavaIndex_CheckContextCancelled(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})
	dir := t.TempDir()
	writeJavaIndex(t, dir, metadataTime)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()

	_, err := engine.JavaIndex().Check(cancelled, dir)

	g.Expect(err).To(MatchError(context.Canceled))
}

// deleteRows removes every row of tables of the index of Java archives
// in dir.
func deleteRows(t *testing.T, dir string, tables ...string) {
	t.Helper()
	for _, table := range tables {
		execIndex(t, dir, "DELETE FROM "+table)
	}
}

// execIndex runs a statement that changes the index of Java archives in
// dir.
func execIndex(t *testing.T, dir, statement string, args ...any) {
	t.Helper()
	index, err := sql.Open(sqliteDriver, filepath.Join(dir, javaIndexFile))
	if err != nil {
		t.Fatal(err)
	}
	defer index.Close()
	if _, err := index.Exec(statement, args...); err != nil {
		t.Fatal(err)
	}
	if err := index.Close(); err != nil {
		t.Fatal(err)
	}
}

// removeAll removes files.
func removeAll(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

// updateMetadata writes the metadata of a vulnerability database again.
func updateMetadata(t *testing.T, dir string, meta metadata.Metadata) {
	t.Helper()
	if err := metadata.NewClient(dir).Update(meta); err != nil {
		t.Fatal(err)
	}
}

// updateJavaMetadata writes the metadata of an index of Java archives again.
func updateJavaMetadata(t *testing.T, dir string, meta javaindex.Metadata) {
	t.Helper()
	client := javaindex.NewMetadata(dir)
	if err := client.Update(meta); err != nil {
		t.Fatal(err)
	}
}
