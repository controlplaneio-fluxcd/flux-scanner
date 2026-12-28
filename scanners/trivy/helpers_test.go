// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/metadata"
	dbtypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	javaindex "github.com/aquasecurity/trivy-java-db/pkg/db"
	javatypes "github.com/aquasecurity/trivy-java-db/pkg/types"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	bolt "go.etcd.io/bbolt"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

var (
	linuxAMD64 = scanner.Platform{OS: "linux", Arch: "amd64"}
	linuxARM64 = scanner.Platform{OS: "linux", Arch: "arm64"}
)

// restoreProcess puts back, when the test ends, what an engine changes
// for the whole process: the temp directory and the default logger.
func restoreProcess(t *testing.T) {
	t.Helper()
	t.Setenv(tempDirEnv, os.Getenv(tempDirEnv))
	logger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger) })
}

// newEngine returns an engine that starts the program built for the
// tests, with the given options.
func newEngine(t *testing.T, opts Options) *Engine {
	t.Helper()
	restoreProcess(t)
	opts.Executable = testBinary
	engine, err := NewEngine(opts)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

// testRegistry is a registry that runs in the test.
type testRegistry struct {
	// host is the address of the registry.
	host string

	// mu guards the fields below.
	mu sync.Mutex

	// login is the user:password pair that the registry takes.
	// Empty means that it takes everyone.
	login string

	// onRequest is called with every request, before it is answered.
	onRequest func(r *http.Request)
}

// newRegistry starts a registry.
func newRegistry(t *testing.T) *testRegistry {
	t.Helper()
	r := &testRegistry{}
	images := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		login, onRequest := r.login, r.onRequest
		r.mu.Unlock()
		if onRequest != nil {
			onRequest(req)
		}
		if login != "" {
			if user, password, _ := req.BasicAuth(); user+":"+password != login {
				w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`))
				return
			}
		}
		images.ServeHTTP(w, req)
	}))
	t.Cleanup(server.Close)
	r.host = strings.TrimPrefix(server.URL, "http://")
	return r
}

// requireLogin makes the registry take one user and password only.
func (r *testRegistry) requireLogin(user, password string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.login = user + ":" + password
}

// watch has fn called with every request to the registry.
func (r *testRegistry) watch(fn func(req *http.Request)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onRequest = fn
}

// push pushes an image to a repository of the registry and returns its
// reference with its digest.
func (r *testRegistry) push(t *testing.T, repository string, image v1.Image) string {
	t.Helper()
	digest, err := image.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.NewDigest(r.host + "/" + repository + "@" + digest.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, image); err != nil {
		t.Fatal(err)
	}
	return ref.String()
}

// pushIndex pushes an index of the images, each for the platform of its
// config, and returns its reference with the digest of the index.
func (r *testRegistry) pushIndex(t *testing.T, repository string, images ...v1.Image) string {
	t.Helper()
	var index v1.ImageIndex = empty.Index
	for _, image := range images {
		config, err := image.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		index = mutate.AppendManifests(index, mutate.IndexAddendum{
			Add:        image,
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: config.OS, Architecture: config.Architecture}},
		})
	}
	digest, err := index.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.NewDigest(r.host + "/" + repository + "@" + digest.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, index); err != nil {
		t.Fatal(err)
	}
	return ref.String()
}

// pushNestedIndex pushes an index that holds, with no platform, an index
// of the images, each for the platform of its config. It returns its
// reference with the digest of the outer index.
func (r *testRegistry) pushNestedIndex(t *testing.T, repository string, images ...v1.Image) string {
	t.Helper()
	var inner v1.ImageIndex = empty.Index
	for _, image := range images {
		config, err := image.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		inner = mutate.AppendManifests(inner, mutate.IndexAddendum{
			Add:        image,
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: config.OS, Architecture: config.Architecture}},
		})
	}
	outer := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: inner})
	digest, err := outer.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.NewDigest(r.host + "/" + repository + "@" + digest.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, outer); err != nil {
		t.Fatal(err)
	}
	return ref.String()
}

// pushArtifact pushes an OCI artifact of one layer under a tag, as the
// databases of Trivy are published, and returns the name of the build
// that the engine gives it.
func (r *testRegistry) pushArtifact(t *testing.T, repository, mediaType string, content []byte) string {
	t.Helper()
	layer := static.NewLayer(content, v1types.MediaType(mediaType))
	image, err := mutate.Append(mutate.MediaType(empty.Image, v1types.OCIManifestSchema1), mutate.Addendum{
		Layer:       layer,
		Annotations: map[string]string{"org.opencontainers.image.title": "db.tar.gz"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference(r.host + "/" + repository)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, image); err != nil {
		t.Fatal(err)
	}
	digest, err := layer.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest.Algorithm + "-" + digest.Hex
}

// file is a file of an image layer.
type file struct {
	path    string
	content []byte
}

// newLayer returns an image layer with the files.
func newLayer(t *testing.T, files ...file) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	writer := tar.NewWriter(&buf)
	for _, f := range files {
		header := &tar.Header{Name: f.path, Mode: 0o644, Size: int64(len(f.content)), Typeflag: tar.TypeReg}
		if strings.HasPrefix(f.path, "usr/local/bin/") {
			header.Mode = 0o755
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(f.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

// newImage returns an image of the layers for a platform.
func newImage(t *testing.T, platform scanner.Platform, layers ...v1.Layer) v1.Image {
	t.Helper()
	image, err := mutate.ConfigFile(empty.Image, &v1.ConfigFile{
		OS:           platform.OS,
		Architecture: platform.Arch,
		RootFS:       v1.RootFS{Type: "layers"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if image, err = mutate.AppendLayers(image, layers...); err != nil {
		t.Fatal(err)
	}
	return image
}

const (
	// zlibVersion is the version of the zlib1g package of the Debian
	// images, which the test database has advisories for.
	zlibVersion = "1:1.3.dfsg+really1.3.1-1"

	// widgetBinary is the path of the Go program in the Debian images.
	widgetBinary = "usr/local/bin/widget-app"
)

// debianPackage returns the entry of a package in the status file of dpkg.
func debianPackage(pkg, source, version, arch string) string {
	return fmt.Sprintf(`Package: %s
Status: install ok installed
Priority: optional
Section: libs
Installed-Size: 168
Maintainer: Flux Scanner <scanner@example.com>
Architecture: %s
Source: %s
Version: %s
Description: test package

`, pkg, arch, source, version)
}

// debianImage returns a small Debian 13 image for a platform: the zlib1g
// package, the libflux1 package on arm64 only, and a Go program that
// links example.com/flux/widget v1.2.0.
func debianImage(t *testing.T, platform scanner.Platform) v1.Image {
	t.Helper()
	status := debianPackage("zlib1g", "zlib", zlibVersion, platform.Arch)
	if platform == linuxARM64 {
		status += debianPackage("libflux1", "flux", "2.4.0-1", platform.Arch)
	}
	program, err := widgetProgram()
	if err != nil {
		t.Fatal(err)
	}
	return newImage(t, platform,
		newLayer(t,
			file{"etc/debian_version", []byte("13.1\n")},
			file{"etc/os-release", []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n")},
			file{"var/lib/dpkg/status", []byte(status)},
		),
		newLayer(t, file{widgetBinary, program}),
	)
}

// widgetProgram builds, once, a Go program for linux/amd64 that links the
// module example.com/flux/widget at v1.2.0. The module is vendored, so
// the build needs no network and no module cache.
var widgetProgram = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "widget-app-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	sources := map[string]string{
		"go.mod":             "module example.com/flux/app\n\ngo 1.24\n\nrequire example.com/flux/widget v1.2.0\n",
		"main.go":            "package main\n\nimport \"example.com/flux/widget\"\n\nfunc main() { widget.Run() }\n",
		"vendor/modules.txt": "# example.com/flux/widget v1.2.0\n## explicit; go 1.24\nexample.com/flux/widget\n",
		"vendor/example.com/flux/widget/widget.go": "package widget\n\n// Run does nothing.\nfunc Run() {}\n",
	}
	for path, content := range sources {
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return nil, err
		}
	}
	output := filepath.Join(dir, "widget-app")
	build := exec.Command("go", "build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", output, ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOFLAGS=", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("failed to build the Go program: %w\n%s", err, out)
	}
	return os.ReadFile(output)
})

// newZip returns a zip archive, which a Java archive is, with the files.
func newZip(t *testing.T, files ...file) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for _, f := range files {
		entry, err := writer.Create(f.path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(f.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The Java archives of the Java image. Each is told what it is by another
// part of Trivy's parser.
var (
	// pomJar says what it is in its pom.properties: no lookup.
	pomJarPath = "app/lib/flux-lib-1.0.0.jar"

	// digestJar says nothing: the index knows it by its digest.
	digestJarPath = "app/lib/mystery.jar"

	// nameJar says nothing and the index does not know its digest: its
	// name and version are in its file name, and the index has the group.
	nameJarPath = "app/lib/guess-3.1.0.jar"

	// manifestJar says what it is in its manifest, which Trivy believes
	// when the index knows the group and the name.
	manifestJarPath = "app/lib/manifested.jar"

	// unknownJar says nothing and the index knows nothing of it.
	unknownJarPath = "app/lib/unknown.jar"
)

// javaArchives returns the content of the Java archives of the Java
// image by their path.
func javaArchives(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		pomJarPath: newZip(t, file{"META-INF/maven/com.example/flux-lib/pom.properties",
			[]byte("groupId=com.example\nartifactId=flux-lib\nversion=1.0.0\n")}),
		digestJarPath: newZip(t, file{"org/example/Mystery.class", []byte("mystery")}),
		nameJarPath:   newZip(t, file{"org/guess/Guess.class", []byte("guess")}),
		manifestJarPath: newZip(t, file{"META-INF/MANIFEST.MF",
			[]byte("Manifest-Version: 1.0\nImplementation-Vendor-Id: com.acme\nImplementation-Title: manifested\nImplementation-Version: 4.0.0\n")}),
		unknownJarPath: newZip(t, file{"org/unknown/Unknown.class", []byte("unknown")}),
	}
}

// javaImage returns an image with Java archives in two layers. The first
// layer has one archive that needs a lookup, the second has three.
func javaImage(t *testing.T) v1.Image {
	t.Helper()
	archives := javaArchives(t)
	return newImage(t, linuxAMD64,
		newLayer(t,
			file{pomJarPath, archives[pomJarPath]},
			file{digestJarPath, archives[digestJarPath]},
		),
		newLayer(t,
			file{nameJarPath, archives[nameJarPath]},
			file{manifestJarPath, archives[manifestJarPath]},
			file{unknownJarPath, archives[unknownJarPath]},
		),
	)
}

// sha1Of returns the SHA-1 digest of the content, in hex.
func sha1Of(content []byte) string {
	sum := sha1.Sum(content)
	return hex.EncodeToString(sum[:])
}

// textDigest returns the SHA-1 digest of a text, as the digest of an
// archive that no image of the tests holds.
func textDigest(text string) []byte {
	sum := sha1.Sum([]byte(text))
	return sum[:]
}

// javaIndexEntries returns the entries of the test index of Java
// archives: the archives of the Java image that an index knows, groups
// that publish an archive of one name, and an archive that is no jar.
func javaIndexEntries(t *testing.T) []javatypes.Index {
	t.Helper()
	digest := textDigest
	mystery := sha1.Sum(javaArchives(t)[digestJarPath])
	return []javatypes.Index{
		{GroupID: "org.example", ArtifactID: "looked-up", Version: "2.0.0", SHA1: mystery[:], ArchiveType: javatypes.JarType},
		{GroupID: "org.guess", ArtifactID: "guess", Version: "3.1.0", SHA1: digest("guess-3.1.0"), ArchiveType: javatypes.JarType},
		{GroupID: "com.acme", ArtifactID: "manifested", Version: "4.0.0", SHA1: digest("manifested-4.0.0"), ArchiveType: javatypes.JarType},
		// Two groups publish jstl 1.2. The first has two versions in
		// the index, and Trivy takes the group with the most.
		{GroupID: "javax.servlet", ArtifactID: "jstl", Version: "1.2", SHA1: digest("javax-jstl-1.2"), ArchiveType: javatypes.JarType},
		{GroupID: "javax.servlet", ArtifactID: "jstl", Version: "1.1", SHA1: digest("javax-jstl-1.1"), ArchiveType: javatypes.JarType},
		{GroupID: "jstl", ArtifactID: "jstl", Version: "1.2", SHA1: digest("jstl-jstl-1.2"), ArchiveType: javatypes.JarType},
		// Two groups publish tie 1.0, each once.
		{GroupID: "org.b", ArtifactID: "tie", Version: "1.0", SHA1: digest("b-tie-1.0"), ArchiveType: javatypes.JarType},
		{GroupID: "org.a", ArtifactID: "tie", Version: "1.0", SHA1: digest("a-tie-1.0"), ArchiveType: javatypes.JarType},
		// An Android archive: Trivy asks for the group of a jar only.
		{GroupID: "org.packed", ArtifactID: "packed", Version: "1.0", SHA1: digest("packed-1.0"), ArchiveType: javatypes.AarType},
		// A group with two versions of an archive, and one with one
		// version that is an Android archive.
		{GroupID: "org.jars", ArtifactID: "mixed", Version: "2.0", SHA1: digest("jars-mixed-2.0"), ArchiveType: javatypes.JarType},
		{GroupID: "org.jars", ArtifactID: "mixed", Version: "2.1", SHA1: digest("jars-mixed-2.1"), ArchiveType: javatypes.JarType},
		{GroupID: "org.aars", ArtifactID: "mixed", Version: "2.0", SHA1: digest("aars-mixed-2.0"), ArchiveType: javatypes.AarType},
	}
}

// writeJavaIndex writes the test index of Java archives to dir with
// trivy-java-db, as its publisher does.
func writeJavaIndex(t *testing.T, dir string, built time.Time) {
	t.Helper()
	writeJavaIndexOf(t, dir, built, javaIndexEntries(t))
}

// writeJavaIndexOf writes an index of Java archives with the given
// entries to dir.
func writeJavaIndexOf(t *testing.T, dir string, built time.Time, entries []javatypes.Index) {
	t.Helper()
	index, err := javaindex.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := index.Init(); err != nil {
		t.Fatal(err)
	}
	// trivy-java-db inserts its entries with one statement, and SQLite
	// has a limit of the values of a statement.
	for batch := range slices.Chunk(entries, 4096) {
		if err := index.InsertIndexes(batch); err != nil {
			t.Fatal(err)
		}
	}
	if err := index.Close(); err != nil {
		t.Fatal(err)
	}
	meta := javaindex.NewMetadata(dir)
	err = meta.Update(javaindex.Metadata{
		Version:    javaindex.SchemaVersion,
		NextUpdate: built.Add(72 * time.Hour),
		UpdatedAt:  built,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Buckets of the test database, named as trivy-db names them.
const (
	alpine320Bucket = "alpine 3.20"
	alpine321Bucket = "alpine 3.21"
	debianBucket    = "debian 13"
	goBucket        = "go::GitHub Security Advisory Go"
	mavenBucket     = "maven::GitHub Security Advisory Maven"
)

// writeDatabase writes a small vulnerability database to dir, in the
// layout that trivy-db publishes, with the public functions of trivy-db
// and a bolt handle of its own: the one handle that trivy-db has for the
// process is not used.
func writeDatabase(t *testing.T, dir string, built time.Time) {
	t.Helper()
	db, err := bolt.Open(trivydb.Path(dir), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	config := trivydb.Config{}
	err = db.Update(func(tx *bolt.Tx) error {
		sources := map[string]dbtypes.DataSource{
			alpine320Bucket: {ID: vulnerability.Alpine, Name: "Alpine Secdb", URL: "https://secdb.alpinelinux.org/"},
			alpine321Bucket: {ID: vulnerability.Alpine, Name: "Alpine Secdb", URL: "https://secdb.alpinelinux.org/"},
			debianBucket:    {ID: vulnerability.Debian, Name: "Debian Security Tracker", URL: "https://salsa.debian.org/security-tracker-team/security-tracker"},
			goBucket:        {ID: vulnerability.GHSA, Name: "GitHub Security Advisory Go", URL: "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago"},
			mavenBucket:     {ID: vulnerability.GHSA, Name: "GitHub Security Advisory Maven", URL: "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven"},
		}
		for bucket, source := range sources {
			if err := config.PutDataSource(tx, bucket, source); err != nil {
				return err
			}
		}

		// An advisory is passed as a pointer: its status is written by
		// a method of the pointer only.
		advisories := []struct {
			bucket, pkg, id string
			advisory        *dbtypes.Advisory
		}{
			// Debian advisories are about the source package.
			{debianBucket, "zlib", "CVE-2099-0001", &dbtypes.Advisory{
				FixedVersion: "1:1.3.dfsg+really1.3.1-2",
				VendorIDs:    []string{"DSA-9999-1"},
			}},
			{debianBucket, "zlib", "CVE-2099-0002", &dbtypes.Advisory{
				Status:   dbtypes.StatusWillNotFix,
				Severity: dbtypes.SeverityLow,
			}},
			{debianBucket, "zlib", "CVE-2099-0004", &dbtypes.Advisory{Status: dbtypes.StatusFixDeferred}},
			{debianBucket, "zlib", "CVE-2099-0005", &dbtypes.Advisory{Status: dbtypes.StatusNotAffected}},
			{debianBucket, "zlib", "CVE-2099-0006", &dbtypes.Advisory{Status: dbtypes.StatusUnderInvestigation}},
			{debianBucket, "zlib", "CVE-2099-0007", &dbtypes.Advisory{Status: dbtypes.StatusEndOfLife}},
			// Fixed before the installed version: not a finding.
			{debianBucket, "zlib", "CVE-2099-0008", &dbtypes.Advisory{FixedVersion: "1:1.2.0-1"}},
			{goBucket, "example.com/flux/widget", "CVE-2099-0003", &dbtypes.Advisory{
				VulnerableVersions: []string{"<1.2.3"},
				PatchedVersions:    []string{"1.2.3", "2.0.1"},
				VendorIDs:          []string{"GHSA-xxxx-yyyy-zzzz"},
			}},
			{mavenBucket, "com.example:flux-lib", "CVE-2099-0010", &dbtypes.Advisory{
				VulnerableVersions: []string{"<1.0.1"},
				PatchedVersions:    []string{"1.0.1"},
			}},
			{mavenBucket, "org.example:looked-up", "CVE-2099-0011", &dbtypes.Advisory{
				VulnerableVersions: []string{"<=2.0.0"},
			}},
			// The two releases of Alpine fix one vulnerability in two
			// versions of the package.
			{alpine320Bucket, "musl", "CVE-2099-0020", &dbtypes.Advisory{FixedVersion: alpine320Fix}},
			{alpine321Bucket, "musl", "CVE-2099-0020", &dbtypes.Advisory{FixedVersion: alpine321Fix}},
		}
		for _, a := range advisories {
			if err := config.PutAdvisory(tx, []string{a.bucket, a.pkg}, a.id, a.advisory); err != nil {
				return err
			}
		}

		// CVE-2099-0004 has no details: its severity is not known.
		details := map[string]dbtypes.Vulnerability{
			"CVE-2099-0001": {Title: "zlib: test overflow", Severity: "HIGH", VendorSeverity: dbtypes.VendorSeverity{
				vulnerability.NVD: dbtypes.SeverityHigh, vulnerability.Debian: dbtypes.SeverityMedium}},
			"CVE-2099-0002": {Title: "zlib: test minor", Severity: "MEDIUM", VendorSeverity: dbtypes.VendorSeverity{
				vulnerability.NVD: dbtypes.SeverityMedium}},
			"CVE-2099-0003": {Title: "widget: test", Severity: "CRITICAL", VendorSeverity: dbtypes.VendorSeverity{
				vulnerability.GHSA: dbtypes.SeverityCritical}},
			"CVE-2099-0005": {Title: "zlib: not affected", Severity: "HIGH"},
			"CVE-2099-0006": {Title: "zlib: under investigation", Severity: "HIGH"},
			"CVE-2099-0007": {Title: "zlib: end of life", Severity: "MEDIUM"},
			"CVE-2099-0010": {Title: "flux-lib: test", Severity: "HIGH", VendorSeverity: dbtypes.VendorSeverity{
				vulnerability.GHSA: dbtypes.SeverityHigh}},
			"CVE-2099-0011": {Title: "looked-up: test", Severity: "LOW", VendorSeverity: dbtypes.VendorSeverity{
				vulnerability.GHSA: dbtypes.SeverityLow}},
			"CVE-2099-0020": {Title: "musl: test", Severity: "HIGH", VendorSeverity: dbtypes.VendorSeverity{
				vulnerability.Alpine: dbtypes.SeverityHigh}},
		}
		for id, detail := range details {
			if err := config.PutVulnerability(tx, id, detail); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	err = metadata.NewClient(dir).Update(metadata.Metadata{
		Version:    trivydb.SchemaVersion,
		NextUpdate: built.Add(24 * time.Hour),
		UpdatedAt:  built,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// newDatabase writes the test database to a new directory and returns it.
func newDatabase(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeDatabase(t, dir, time.Now().UTC().Truncate(time.Second))
	return dir
}

// archiveOf returns the files of a directory as a compressed archive, as
// the layer of a published database is.
func archiveOf(t *testing.T, dir string) []byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	compressor := gzip.NewWriter(&buf)
	writer := tar.NewWriter(compressor)
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteHeader(&tar.Header{Name: entry.Name(), Mode: 0o600, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// publishDatabase writes the test database with the given build time and
// pushes it to a repository of the registry, as Trivy's vulnerability
// database is published. It returns the name of the build.
func publishDatabase(t *testing.T, images *testRegistry, repository string, built time.Time) string {
	t.Helper()
	dir := t.TempDir()
	writeDatabase(t, dir, built)
	return images.pushArtifact(t, repository, databaseMediaType, archiveOf(t, dir))
}

// javaIndexRepository is the repository, with its tag, that the tests
// publish the index of Java archives to.
const javaIndexRepository = "trivy-java-db:1"

// publishJavaIndex writes the test index of Java archives with the given
// build time and pushes it to the registry. It returns the name of the
// build.
func publishJavaIndex(t *testing.T, images *testRegistry, built time.Time) string {
	t.Helper()
	dir := t.TempDir()
	writeJavaIndex(t, dir, built)
	return images.pushArtifact(t, javaIndexRepository, javaIndexMediaType, archiveOf(t, dir))
}

// component is a component of a CycloneDX SBOM.
type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Group   string `json:"group"`
	Version string `json:"version"`
	PURL    string `json:"purl"`

	// Properties are the properties of the component, by their name.
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
}

// property returns the value of a property of the component, and false
// when it has none of that name.
func (c component) property(key string) (string, bool) {
	for _, property := range c.Properties {
		if property.Name == key {
			return property.Value, true
		}
	}
	return "", false
}

// componentsOf returns the components of the SBOM in a file.
func componentsOf(t *testing.T, path string) []component {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		BOMFormat  string      `json:"bomFormat"`
		Components []component `json:"components"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if document.BOMFormat != "CycloneDX" {
		t.Fatalf("the SBOM has the format %q", document.BOMFormat)
	}
	return document.Components
}

// purlsOf returns the package URLs of the SBOM in a file, sorted.
func purlsOf(t *testing.T, path string) []string {
	t.Helper()
	var purls []string
	for _, c := range componentsOf(t, path) {
		if c.PURL != "" {
			purls = append(purls, c.PURL)
		}
	}
	slices.Sort(purls)
	return purls
}

// rpmHeader returns the header of an installed RPM package as rpm stores
// it in its database: a count of entries, the size of the data, one
// 16-byte entry per tag, and the data. The tags are strings only.
func rpmHeader(tags map[int32]string) []byte {
	const stringType = 6
	var entries, data bytes.Buffer
	for _, tag := range slices.Sorted(maps.Keys(tags)) {
		for _, field := range []int32{tag, stringType, int32(data.Len()), 1} {
			_ = binary.Write(&entries, binary.BigEndian, field)
		}
		data.WriteString(tags[tag])
		data.WriteByte(0)
	}
	var header bytes.Buffer
	_ = binary.Write(&header, binary.BigEndian, int32(len(tags)))
	_ = binary.Write(&header, binary.BigEndian, int32(data.Len()))
	header.Write(entries.Bytes())
	header.Write(data.Bytes())
	return header.Bytes()
}

// rpmDatabase returns the content of an rpmdb.sqlite file with one
// installed package, flux-tool 1.2.3-4.el9. It is written with the
// SQLite driver that the program registers.
func rpmDatabase(t *testing.T) []byte {
	t.Helper()
	const (
		tagName      = 1000
		tagVersion   = 1001
		tagRelease   = 1002
		tagLicense   = 1014
		tagArch      = 1022
		tagSourceRPM = 1044
	)
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	header := rpmHeader(map[int32]string{
		tagName:      "flux-tool",
		tagVersion:   "1.2.3",
		tagRelease:   "4.el9",
		tagLicense:   "MIT",
		tagArch:      "x86_64",
		tagSourceRPM: "flux-tool-1.2.3-4.el9.src.rpm",
	})
	if _, err := db.Exec("INSERT INTO Packages (blob) VALUES (?)", header); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// rpmImage returns an image of a Red Hat system with the given content
// as its RPM database.
func rpmImage(t *testing.T, database []byte) v1.Image {
	t.Helper()
	return newImage(t, linuxAMD64, newLayer(t,
		file{"etc/redhat-release", []byte("Red Hat Enterprise Linux release 9.4 (Plow)\n")},
		file{"var/lib/rpm/rpmdb.sqlite", database},
	))
}

// fedoraImage returns an image of Fedora 40, a distribution that Trivy
// has no advisories for, with one installed RPM package.
func fedoraImage(t *testing.T) v1.Image {
	t.Helper()
	return newImage(t, linuxAMD64, newLayer(t,
		file{"etc/fedora-release", []byte("Fedora release 40 (Forty)\n")},
		file{"var/lib/rpm/rpmdb.sqlite", rpmDatabase(t)},
	))
}

const (
	// muslVersion is the version of the musl package of the Alpine
	// images, which the test database has an advisory for in two releases
	// of Alpine, each with a fixed version of its own.
	muslVersion  = "1.2.5-r0"
	alpine320Fix = "1.2.5-r1"
	alpine321Fix = "1.2.5-r9"

	// muslPURL is the package URL of that package in an image of Alpine
	// 3.20.3.
	muslPURL = "pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=3.20.3"
)

// alpineImage returns an image of Alpine 3.20.3 with the musl package,
// whose package repositories are the ones of the given release, such as
// v3.20 or edge. Empty means that the image names no repositories.
func alpineImage(t *testing.T, repositories string) v1.Image {
	t.Helper()
	files := []file{
		{"etc/alpine-release", []byte("3.20.3\n")},
		{"etc/os-release", []byte("NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n")},
		{"lib/apk/db/installed", []byte("P:musl\nV:" + muslVersion + "\nA:x86_64\no:musl\nL:MIT\n\n")},
	}
	if repositories != "" {
		files = append(files, file{"etc/apk/repositories", []byte(
			"https://dl-cdn.alpinelinux.org/alpine/" + repositories + "/main\n" +
				"https://dl-cdn.alpinelinux.org/alpine/" + repositories + "/community\n")})
	}
	return newImage(t, linuxAMD64, newLayer(t, files...))
}

// metadataTime is a build time for the databases of the tests that do
// not care about it.
var metadataTime = time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)

// advisoryBuckets are the buckets of advisories of the test database.
var advisoryBuckets = []string{alpine320Bucket, alpine321Bucket, debianBucket, goBucket, mavenBucket}

// createBucket adds an empty bucket to the test database in dir, with a
// bolt handle of its own.
func createBucket(t *testing.T, dir, bucket string) {
	t.Helper()
	db, err := bolt.Open(trivydb.Path(dir), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucket([]byte(bucket))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// clearBucket removes a bucket from the test database in dir, with a
// bolt handle of its own.
func clearBucket(t *testing.T, dir, bucket string) {
	t.Helper()
	db, err := bolt.Open(trivydb.Path(dir), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		return tx.DeleteBucket([]byte(bucket))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// emptyDatabase removes every bucket from the test database in dir, with
// a bolt handle of its own.
func emptyDatabase(t *testing.T, dir string) {
	t.Helper()
	db, err := bolt.Open(trivydb.Path(dir), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		var buckets [][]byte
		if err := tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
			buckets = append(buckets, slices.Clone(name))
			return nil
		}); err != nil {
			return err
		}
		for _, bucket := range buckets {
			if err := tx.DeleteBucket(bucket); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}
