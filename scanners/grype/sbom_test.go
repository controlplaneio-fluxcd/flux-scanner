// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anchore/syft/syft/artifact"
	syftfile "github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	syftsource "github.com/anchore/syft/syft/source"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

// testRegistry is the in-process registry of go-containerregistry behind
// a local HTTP server.
type testRegistry struct {
	t *testing.T

	// host is the address of the registry.
	host string

	// mu guards the fields below.
	mu sync.Mutex

	// accepted holds the Authorization headers that the registry
	// takes. With none, the registry takes everyone.
	accepted []string

	// intercept can answer a request in the place of the registry.
	intercept func(w http.ResponseWriter, r *http.Request) bool
}

// newTestRegistry starts an empty registry.
func newTestRegistry(t *testing.T) *testRegistry {
	t.Helper()
	r := &testRegistry{t: t}
	images := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		accepted, intercept := r.accepted, r.intercept
		r.mu.Unlock()
		if intercept != nil && intercept(w, req) {
			return
		}
		if len(accepted) > 0 && !slices.Contains(accepted, req.Header.Get("Authorization")) {
			w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`))
			return
		}
		images.ServeHTTP(w, req)
	}))
	t.Cleanup(server.Close)
	r.host = strings.TrimPrefix(server.URL, "http://")
	return r
}

// require makes the registry take only requests with one of the given
// Authorization headers.
func (r *testRegistry) require(headers ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepted = headers
}

// setIntercept sets the function that can answer in the registry's place.
func (r *testRegistry) setIntercept(fn func(w http.ResponseWriter, r *http.Request) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.intercept = fn
}

// push pushes an image and returns its reference with its digest.
func (r *testRegistry) push(repository string, image v1.Image) string {
	r.t.Helper()
	digest, err := image.Digest()
	if err != nil {
		r.t.Fatal(err)
	}
	ref, err := name.NewDigest(r.host + "/" + repository + "@" + digest.String())
	if err != nil {
		r.t.Fatal(err)
	}
	if err := remote.Write(ref, image); err != nil {
		r.t.Fatal(err)
	}
	return ref.String()
}

// pushIndexes pushes a platform index inside an index whose child has no
// platform. Both indexes are then pullable by the returned references.
func (r *testRegistry) pushIndexes(repository string, images ...v1.Image) (plain, nested string) {
	r.t.Helper()
	var index v1.ImageIndex = empty.Index
	for _, image := range images {
		config, err := image.ConfigFile()
		if err != nil {
			r.t.Fatal(err)
		}
		index = mutate.AppendManifests(index, mutate.IndexAddendum{
			Add:        image,
			Descriptor: v1.Descriptor{Platform: config.Platform()},
		})
	}
	child, err := index.Digest()
	if err != nil {
		r.t.Fatal(err)
	}
	index = mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: index})
	digest, err := index.Digest()
	if err != nil {
		r.t.Fatal(err)
	}
	ref, err := name.NewDigest(r.host + "/" + repository + "@" + digest.String())
	if err != nil {
		r.t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, index); err != nil {
		r.t.Fatal(err)
	}
	return ref.Context().Digest(child.String()).Name(), ref.String()
}

// imageOf returns an image for a platform with one layer of the given
// files, by their paths.
func imageOf(t *testing.T, platform scanner.Platform, files map[string][]byte) v1.Image {
	t.Helper()
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		header := &tar.Header{Name: strings.TrimPrefix(path, "/"), Mode: 0o755, Size: int64(len(files[path]))}
		if err := w.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[path]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(layer.Bytes())), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	image, err := mutate.AppendLayers(empty.Image, content)
	if err != nil {
		t.Fatal(err)
	}
	config, err := image.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	config = config.DeepCopy()
	config.OS, config.Architecture = platform.OS, platform.Arch
	image, err = mutate.ConfigFile(image, config)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

// debianFiles returns the files of a small Debian 13 image with the
// packages of the test SBOM, openssl at the given version, and the files
// of openssl with the files in which dpkg lists them.
func debianFiles(platform scanner.Platform, opensslVersion string) map[string][]byte {
	status := fmt.Sprintf(`Package: openssl
Status: install ok installed
Priority: optional
Section: utils
Installed-Size: 2000
Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>
Architecture: %[1]s
Version: %[2]s
Depends: zlib1g (>= 1:1.1.4)
Description: Secure Sockets Layer toolkit - cryptographic utility

Package: zlib1g
Status: install ok installed
Priority: optional
Section: libs
Installed-Size: 200
Maintainer: Mark Brown <broonie@debian.org>
Architecture: %[1]s
Source: zlib
Version: 1:1.3.1-1
Description: compression library - runtime

`, platform.Arch, opensslVersion)
	return map[string][]byte{
		"/etc/os-release": []byte(`PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
ID=debian
`),
		"/var/lib/dpkg/status":               []byte(status),
		"/var/lib/dpkg/info/openssl.list":    []byte("/usr/bin/openssl\n/usr/share/doc/openssl/copyright\n"),
		"/var/lib/dpkg/info/openssl.md5sums": []byte("d41d8cd98f00b204e9800998ecf8427e  usr/bin/openssl\n"),
		"/usr/bin/openssl":                   []byte("#!/bin/sh\n"),
		"/usr/share/doc/openssl/copyright":   []byte("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"),
	}
}

// rpmPackage is a package in the package database of an RPM image.
type rpmPackage struct {
	name, version, release, arch, sourceRPM string

	// files are the paths of the files that the package owns.
	files []string
}

// rpmDatabase returns the package database of an RPM image as newer
// versions of RPM write it: a SQLite file with one header per package.
func rpmDatabase(t *testing.T, packages ...rpmPackage) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	for _, p := range packages {
		if _, err := db.Exec("INSERT INTO Packages (blob) VALUES (?)", rpmHeader(p)); err != nil {
			t.Fatal(err)
		}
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

// rpmHeader returns the header of a package in the format of RPM: the
// number of entries and the size of the data, one index entry per tag,
// then the data: one string per tag, and for a package with files the
// three tags that RPM keeps their paths in.
func rpmHeader(p rpmPackage) []byte {
	const (
		int32Type       = 4
		stringType      = 6
		stringArrayType = 8
	)
	// The tags of RPM for the name, the version, the release,
	// the architecture and the source package.
	tags := []struct {
		tag   uint32
		value string
	}{{1000, p.name}, {1001, p.version}, {1002, p.release}, {1022, p.arch}, {1044, p.sourceRPM}}

	var index, data []byte
	entries := uint32(0)
	add := func(tag, kind, count uint32, value []byte) {
		index = binary.BigEndian.AppendUint32(index, tag)
		index = binary.BigEndian.AppendUint32(index, kind)
		index = binary.BigEndian.AppendUint32(index, uint32(len(data)))
		index = binary.BigEndian.AppendUint32(index, count)
		data = append(data, value...)
		entries++
	}
	for _, entry := range tags {
		add(entry.tag, stringType, 1, append([]byte(entry.value), 0))
	}
	if len(p.files) > 0 {
		// A path is the name of a file and the index of its directory
		// in the list of the directories of the package.
		var dirIndexes, baseNames, dirNames []byte
		var dirs []string
		for _, file := range p.files {
			dir, base := filepath.Split(file)
			if !slices.Contains(dirs, dir) {
				dirs = append(dirs, dir)
				dirNames = append(append(dirNames, dir...), 0)
			}
			dirIndexes = binary.BigEndian.AppendUint32(dirIndexes, uint32(slices.Index(dirs, dir)))
			baseNames = append(append(baseNames, base...), 0)
		}
		// Numbers start at a multiple of their size.
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
		add(1116, int32Type, uint32(len(p.files)), dirIndexes)
		add(1117, stringArrayType, uint32(len(p.files)), baseNames)
		add(1118, stringArrayType, uint32(len(dirs)), dirNames)
	}
	header := binary.BigEndian.AppendUint32(nil, entries)
	header = binary.BigEndian.AppendUint32(header, uint32(len(data)))
	return append(append(header, index...), data...)
}

// goBinary builds a small Go program for Linux, of the standard library
// only so that the build downloads nothing, and returns the binary.
func goBinary(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "main.go")
	if err := os.WriteFile(source, []byte(`package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	fmt.Println(strings.ToUpper(strings.Join(os.Args[1:], " ")))
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "app")
	cmd := exec.Command("go", "build", "-o", output, source)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0",
		"GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local", "GO111MODULE=on")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build the Go binary: %v\n%s", err, out)
	}
	content, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// createSBOM makes the SBOM of an image with an engine and reads it back.
// It checks that the call leaves the temp directory of the request empty
// and the temp directory of the process as it was.
func createSBOM(t *testing.T, e *Engine, image string, platform scanner.Platform, auth scanner.RegistryAuth) (*sbom.SBOM, string, error) {
	t.Helper()
	g := NewWithT(t)
	dir := t.TempDir()
	req := scanner.SBOMRequest{
		Image:       image,
		Platform:    platform,
		Auth:        auth,
		TempDir:     filepath.Join(dir, "tmp"),
		Output:      filepath.Join(dir, "sbom.json"),
		Parallelism: 2,
	}
	g.Expect(os.Mkdir(req.TempDir, 0o755)).To(Succeed())

	before := os.Getenv(tempDirEnv)
	err := e.CreateSBOM(ctx, req)
	g.Expect(os.Getenv(tempDirEnv)).To(Equal(before))
	g.Expect(entries(t, req.TempDir)).To(BeEmpty())
	if err != nil {
		g.Expect(req.Output).NotTo(BeAnExistingFile())
		return nil, "", err
	}

	file, err := os.Open(req.Output)
	g.Expect(err).NotTo(HaveOccurred())
	defer file.Close()
	decoded, _, _, err := syftjson.NewFormatDecoder().Decode(file)
	g.Expect(err).NotTo(HaveOccurred())
	return decoded, req.Output, nil
}

// packagesOf returns the packages of an SBOM as name@version, sorted.
func packagesOf(s *sbom.SBOM) []string {
	var packages []string
	for p := range s.Artifacts.Packages.Enumerate() {
		packages = append(packages, p.Name+"@"+p.Version)
	}
	slices.Sort(packages)
	return packages
}

func TestCreateSBOM(t *testing.T) {
	g := NewWithT(t)
	images := newTestRegistry(t)
	files := debianFiles(linuxArm64, "3.5.0-1")
	files["/usr/local/bin/app"] = goBinary(t)
	image := images.push("apps/demo", imageOf(t, linuxArm64, files))

	engine := mustEngine(Options{Version: "1.2.3"})

	// While the image is pulled, its files are in the temp directory
	// of the request. The lookup of the platform and the pull give the
	// registry the same name.
	program := os.Args[0]
	var mu sync.Mutex
	var pulling, agents []string
	images.setIntercept(func(_ http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		agents = append(agents, r.UserAgent())
		if strings.Contains(r.URL.Path, "/blobs/") {
			if matches, err := filepath.Glob(filepath.Join(os.Getenv(tempDirEnv), "stereoscope-*")); err == nil {
				pulling = append(pulling, matches...)
			}
		}
		return false
	})
	result, path, err := createSBOM(t, engine, image, linuxArm64, scanner.RegistryAuth{})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(pulling).NotTo(BeEmpty())
	g.Expect(pulling).To(HaveEach(HavePrefix(filepath.Dir(path))))
	g.Expect(agents).To(HaveEach(HavePrefix("fluxcd-scanner/1.2.3 ")))
	g.Expect(os.Args[0]).To(Equal(program), "the name of the process is put back")

	// The packages of dpkg and of the Go binary.
	g.Expect(packagesOf(result)).To(ContainElements("openssl@3.5.0-1", "zlib1g@1:1.3.1-1"))
	g.Expect(result.Artifacts.LinuxDistribution.ID).To(Equal("debian"))
	g.Expect(result.Artifacts.LinuxDistribution.VersionID).To(Equal("13"))
	g.Expect(result.Descriptor.Name).To(Equal("flux-scanner-grype"))
	g.Expect(result.Descriptor.Version).To(Equal("1.2.3"))

	// The Go binary has the functions it calls, by their package.
	var symbols map[string][]string
	for p := range result.Artifacts.Packages.Enumerate(syftpkg.GoModulePkg) {
		if entry, ok := p.Metadata.(syftpkg.GolangBinaryBuildinfoEntry); ok && p.Name == "stdlib" {
			symbols = entry.Symbols
			g.Expect(p.Locations.ToSlice()[0].RealPath).To(Equal("/usr/local/bin/app"))
		}
	}
	g.Expect(symbols).To(HaveKeyWithValue("strings", ContainElement("ToUpper")))

	// What is dropped: the listing of the files of the image, which is
	// the files array of the document, with the metadata, the digests,
	// the contents and the executables of the files.
	g.Expect(result.Artifacts.FileMetadata).To(BeEmpty())
	g.Expect(result.Artifacts.FileDigests).To(BeEmpty())
	g.Expect(result.Artifacts.FileContents).To(BeEmpty())
	g.Expect(result.Artifacts.FileLicenses).To(BeEmpty())
	g.Expect(result.Artifacts.Executables).To(BeEmpty())
	g.Expect(result.Artifacts.Unknowns).To(BeEmpty())
	raw, err := os.ReadFile(path)
	g.Expect(err).NotTo(HaveOccurred())
	var document map[string]json.RawMessage
	g.Expect(json.Unmarshal(raw, &document)).To(Succeed())
	g.Expect(document).To(HaveKey("artifacts"))
	g.Expect(document).NotTo(HaveKey("files"))

	// And every relationship that has a file or the image at one end:
	// dpkg lists the files of openssl, and Syft relates each of them to
	// the package. What is kept is that openssl depends on zlib1g.
	g.Expect(result.Relationships).To(HaveLen(1))
	for _, relationship := range result.Relationships {
		g.Expect(relationship.From.(syftpkg.Package).Name).To(Equal("zlib1g"))
		g.Expect(relationship.To.(syftpkg.Package).Name).To(Equal("openssl"))
		g.Expect(relationship.Type).To(Equal(artifact.DependencyOfRelationship))
	}

	// What stays with a package: the files it was found in, and what
	// the package database says of it, without the files it owns.
	for p := range result.Artifacts.Packages.Enumerate(syftpkg.DebPkg) {
		g.Expect(p.Locations.ToSlice()).NotTo(BeEmpty())
		if p.Name != "openssl" {
			continue
		}
		var locations []string
		for _, location := range p.Locations.ToSlice() {
			locations = append(locations, location.RealPath)
		}
		g.Expect(locations).To(ConsistOf(
			"/var/lib/dpkg/status",
			"/var/lib/dpkg/info/openssl.list",
			"/var/lib/dpkg/info/openssl.md5sums",
			"/usr/share/doc/openssl/copyright",
		))
		// dpkg lists them in the md5sums file of the package.
		entry := p.Metadata.(syftpkg.DpkgDBEntry)
		g.Expect(entry.Files).To(BeEmpty())
		g.Expect(entry.Version).To(Equal("3.5.0-1"))
	}
	g.Expect(string(raw)).NotTo(ContainSubstring("/usr/bin/openssl"))
}

func TestCreateSBOM_Environment(t *testing.T) {
	g := NewWithT(t)
	images := newTestRegistry(t)
	files := debianFiles(linuxArm64, "3.5.0-1")
	files["/usr/local/bin/app"] = goBinary(t)
	image := images.push("apps/demo", imageOf(t, linuxArm64, files))
	engine := mustEngine(Options{Version: "1.2.3"})

	// descriptor returns what the SBOM of the image says about how it
	// was made, after checking that the SBOM has none of the values.
	descriptor := func(values ...string) string {
		_, path, err := createSBOM(t, engine, image, linuxArm64, scanner.RegistryAuth{})
		g.Expect(err).NotTo(HaveOccurred())
		raw, err := os.ReadFile(path)
		g.Expect(err).NotTo(HaveOccurred())
		for _, value := range values {
			g.Expect(string(raw)).NotTo(ContainSubstring(value))
		}
		var document map[string]json.RawMessage
		g.Expect(json.Unmarshal(raw, &document)).To(Succeed())
		g.Expect(document["descriptor"]).NotTo(BeEmpty())
		return string(document["descriptor"])
	}

	// The settings of Go that Syft takes from the process when it is
	// not told otherwise, and the home directory, where it looks for the
	// module cache and for the repository of Maven.
	for _, variable := range []string{"GOPROXY", "GOPRIVATE", "GONOPROXY", "GOPATH"} {
		t.Setenv(variable, "")
	}
	plain := descriptor(".m2", "pkg/mod")

	t.Setenv("GOPROXY", "https://builder:hunter2@proxy.example.com/go,direct")
	t.Setenv("GOPRIVATE", "private.example.com")
	t.Setenv("GONOPROXY", "internal.example.com")
	t.Setenv("GOPATH", "/builds/gopath")
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("HOME", "/builds/home")
	t.Setenv("MAVEN_OPTS", "-Dmaven.repo.local=/builds/maven")
	t.Setenv("VCPKG_ROOT", "/builds/vcpkg")
	withSettings := descriptor(
		"hunter2", "builder", "proxy.example.com", "private.example.com", "internal.example.com",
		"/builds", ".m2", "pkg/mod",
	)

	// What the SBOM says about how it was made is the same in the two.
	g.Expect(withSettings).To(Equal(plain))
	var settings struct {
		Configuration struct {
			Packages struct {
				Golang struct {
					Proxies []string `json:"proxies"`
				} `json:"golang"`
			} `json:"packages"`
		} `json:"configuration"`
	}
	g.Expect(json.Unmarshal([]byte(plain), &settings)).To(Succeed())
	g.Expect(settings.Configuration.Packages.Golang.Proxies).To(Equal([]string{"https://proxy.golang.org", "direct"}))
}

// withLabels returns an image with labels in its config.
func withLabels(t *testing.T, image v1.Image, labels map[string]string) v1.Image {
	t.Helper()
	config, err := image.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	config = config.DeepCopy()
	config.Config.Labels = labels
	image, err = mutate.ConfigFile(image, config)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func TestCreateSBOM_DistroMarker(t *testing.T) {
	// The file by which Grype knows an image of RapidFort.
	const marker = "/usr/share/rapidfort/curated.json"
	// Where dpkg lists the files of openssl, which is where Syft reads
	// what a package owns.
	const md5sums = "/var/lib/dpkg/info/openssl.md5sums"
	owned := func() map[string][]byte {
		files := debianFiles(linuxArm64, "3.5.0-1")
		files[marker] = []byte("{}\n")
		files[md5sums] = append(files[md5sums], "d41d8cd98f00b204e9800998ecf8427e  "+marker[1:]+"\n"...)
		return files
	}
	notOwned := func() map[string][]byte {
		files := debianFiles(linuxArm64, "3.5.0-1")
		files[marker] = []byte("{}\n")
		return files
	}
	notThere := func() map[string][]byte {
		files := debianFiles(linuxArm64, "3.5.0-1")
		files[md5sums] = append(files[md5sums], "d41d8cd98f00b204e9800998ecf8427e  "+marker[1:]+"\n"...)
		return files
	}
	tests := []struct {
		name   string
		files  map[string][]byte
		labels map[string]string
		// wantFiles holds the files that the SBOM lists.
		wantFiles []string
		// wantDistro is the distribution that Grype matches with.
		wantDistro string
	}{
		{name: "image of Debian", files: debianFiles(linuxArm64, "3.5.0-1"), wantDistro: "debian"},
		{name: "marker that a package owns", files: owned(), wantFiles: []string{marker}, wantDistro: "rapidfort-debian"},
		// As the grype program, which lists the files of packages only.
		{name: "marker that no package owns", files: notOwned(), wantDistro: "debian"},
		{name: "marker of a package that the image does not have", files: notThere(), wantDistro: "debian"},
		{
			name:       "label of the vendor",
			files:      debianFiles(linuxArm64, "3.5.0-1"),
			labels:     map[string]string{"maintainer": "RapidFort Curation Team <rfcurators@rapidfort.com>"},
			wantDistro: "rapidfort-debian",
		},
	}
	engine := mustEngine(Options{Version: "1.2.3"})
	images := newTestRegistry(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			image := images.push("apps/demo", withLabels(t, imageOf(t, linuxArm64, tt.files), tt.labels))
			result, path, err := createSBOM(t, engine, image, linuxArm64, scanner.RegistryAuth{})
			g.Expect(err).NotTo(HaveOccurred())

			// The marker is the one file that the SBOM lists.
			var listed []string
			for coordinates := range result.Artifacts.FileMetadata {
				listed = append(listed, coordinates.RealPath)
			}
			g.Expect(listed).To(Equal(tt.wantFiles))
			for _, relationship := range result.Relationships {
				g.Expect(relationship.To).To(BeAssignableToTypeOf(syftpkg.Package{}))
			}

			// The scan reads the distribution from it.
			_, pkgContext, err := loadSBOM(ctx, path)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(pkgContext.Distro.ID()).To(Equal(tt.wantDistro))
			g.Expect(pkgContext.Distro.Version).To(Equal("13"))
		})
	}
}

func TestKeepPackageRelationships(t *testing.T) {
	g := NewWithT(t)
	openssl := syftpkg.Package{Name: "openssl"}
	openssl.SetID()
	zlib := syftpkg.Package{Name: "zlib1g"}
	zlib.SetID()
	file := syftfile.NewCoordinates("/usr/bin/openssl", "")
	relationships := []artifact.Relationship{
		{From: openssl, To: file, Type: artifact.ContainsRelationship},
		{From: openssl, To: zlib, Type: artifact.DependencyOfRelationship},
		{From: file, To: openssl, Type: artifact.EvidentByRelationship},
		{From: zlib, To: file, Type: artifact.ContainsRelationship},
		{From: zlib, To: openssl, Type: artifact.OwnershipByFileOverlapRelationship},
	}
	result := &sbom.SBOM{Relationships: relationships}
	keepPackageRelationships(result)
	g.Expect(result.Relationships).To(Equal([]artifact.Relationship{
		{From: openssl, To: zlib, Type: artifact.DependencyOfRelationship},
		{From: zlib, To: openssl, Type: artifact.OwnershipByFileOverlapRelationship},
	}))

	// The relationships of an image are not held twice: what is kept is
	// in the slice it was in, and the rest of that slice holds nothing.
	g.Expect(&result.Relationships[0]).To(BeIdenticalTo(&relationships[0]))
	g.Expect(relationships[2:]).To(HaveEach(Equal(artifact.Relationship{})))

	// An SBOM without relationships.
	none := &sbom.SBOM{}
	keepPackageRelationships(none)
	g.Expect(none.Relationships).To(BeEmpty())
}

func TestCreateSBOM_FileLists(t *testing.T) {
	// A Python package in the two ways an image can have it: installed
	// by a package of the distribution, which lists its files, and
	// installed with pip, with its own list of files.
	const distInfo = "/site-packages/six-1.16.0.dist-info/"
	python := func(files map[string][]byte, root string) {
		files[root+distInfo+"METADATA"] = []byte("Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n")
		files[root+"/site-packages/six.py"] = []byte("# six\n")
	}
	pip := func(files map[string][]byte) {
		python(files, "/usr/local/lib/python3.13")
		files["/usr/local/lib/python3.13"+distInfo+"RECORD"] = []byte(
			"six.py,sha256=abc,6\nsix-1.16.0.dist-info/METADATA,sha256=abc,50\nsix-1.16.0.dist-info/RECORD,,\n")
	}
	debian := func(owned bool) map[string][]byte {
		files := debianFiles(linuxArm64, "3.5.0-1")
		if !owned {
			pip(files)
			return files
		}
		python(files, "/usr/lib/python3")
		files["/var/lib/dpkg/status"] = append(files["/var/lib/dpkg/status"], `Package: python3-six
Status: install ok installed
Priority: optional
Section: python
Installed-Size: 60
Maintainer: Debian Python Team <team+python@tracker.debian.org>
Architecture: all
Source: six
Version: 1.16.0-4
Description: Python 2 and 3 compatibility library

`...)
		files["/var/lib/dpkg/info/python3-six.md5sums"] = []byte(
			"d41d8cd98f00b204e9800998ecf8427e  usr/lib/python3" + distInfo + "METADATA\n" +
				"d41d8cd98f00b204e9800998ecf8427e  usr/lib/python3/site-packages/six.py\n")
		return files
	}
	rocky := func(owned bool) map[string][]byte {
		packages := []rpmPackage{{
			name: "openssl-libs", version: "3.5.1", release: "3.el9", arch: "aarch64", sourceRPM: "openssl-3.5.1-3.el9.src.rpm",
			files: []string{"/usr/lib64/libssl.so.3", "/usr/lib64/libcrypto.so.3"},
		}}
		files := map[string][]byte{
			"/etc/os-release": []byte(`NAME="Rocky Linux"
VERSION="9.6 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.6"
PLATFORM_ID="platform:el9"
`),
			"/usr/lib64/libssl.so.3":    []byte("ssl\n"),
			"/usr/lib64/libcrypto.so.3": []byte("crypto\n"),
		}
		if owned {
			python(files, "/usr/lib/python3.9")
			packages = append(packages, rpmPackage{
				name: "python3-six", version: "1.16.0", release: "2.el9", arch: "noarch", sourceRPM: "python-six-1.16.0-2.el9.src.rpm",
				files: []string{"/usr/lib/python3.9" + distInfo + "METADATA", "/usr/lib/python3.9/site-packages/six.py"},
			})
		} else {
			pip(files)
		}
		// Syft reads RPM packages only when a SQLite driver is registered.
		files["/var/lib/rpm/rpmdb.sqlite"] = rpmDatabase(t, packages...)
		return files
	}

	tests := []struct {
		name  string
		files map[string][]byte
		// owners are the packages that Syft has a list of files for,
		// with the number of files.
		owners []string
		// overlaps is the number of relationships that say that a
		// package owns the file another one was found in.
		overlaps int
		// matched are the packages that Grype matches.
		matched []string
	}{
		{
			name:     "dpkg, a package owned by a package of the distribution",
			files:    debian(true),
			owners:   []string{"openssl 1", "python3-six 2"},
			overlaps: 1,
			matched:  []string{"deb openssl@3.5.0-1", "deb python3-six@1.16.0-4", "deb zlib1g@1:1.3.1-1"},
		},
		{
			name:    "dpkg, no package owned by another",
			files:   debian(false),
			owners:  []string{"openssl 1", "six 3"},
			matched: []string{"deb openssl@3.5.0-1", "deb zlib1g@1:1.3.1-1", "python six@1.16.0"},
		},
		{
			name:     "RPM, a package owned by a package of the distribution",
			files:    rocky(true),
			owners:   []string{"openssl-libs 2", "python3-six 2"},
			overlaps: 1,
			matched:  []string{"rpm openssl-libs@3.5.1-3.el9", "rpm python3-six@1.16.0-2.el9"},
		},
		{
			name:    "RPM, no package owned by another",
			files:   rocky(false),
			owners:  []string{"openssl-libs 2", "six 3"},
			matched: []string{"python six@1.16.0", "rpm openssl-libs@3.5.1-3.el9"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			images := newTestRegistry(t)
			image := images.push("apps/demo", imageOf(t, linuxArm64, tt.files))
			p := newPublisher(t)
			p.publish(time.Now().Add(-time.Hour))
			engine := newTestEngine(p)
			database := download(t, engine)

			// The SBOM as Syft makes it, with the lists.
			dir := t.TempDir()
			req := scanner.SBOMRequest{
				Image: image, Platform: linuxArm64, Parallelism: 2,
				TempDir: filepath.Join(dir, "tmp"), Output: filepath.Join(dir, "sbom.json"),
			}
			g.Expect(os.Mkdir(req.TempDir, 0o755)).To(Succeed())
			cataloged, err := engine.catalogImage(ctx, req)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(entries(t, req.TempDir)).To(BeEmpty())
			withListsPath := filepath.Join(dir, "with-lists.json")
			g.Expect(writeSBOM(withListsPath, cataloged)).To(Succeed())
			written, err := os.Open(withListsPath)
			g.Expect(err).NotTo(HaveOccurred())
			defer written.Close()
			withLists, _, _, err := syftjson.NewFormatDecoder().Decode(written)
			g.Expect(err).NotTo(HaveOccurred())
			var owners []string
			for p := range withLists.Artifacts.Packages.Enumerate() {
				if owner, ok := p.Metadata.(syftpkg.FileOwner); ok && len(owner.OwnedFiles()) > 0 {
					owners = append(owners, fmt.Sprintf("%s %d", p.Name, len(owner.OwnedFiles())))
				}
			}
			slices.Sort(owners)
			g.Expect(owners).To(Equal(tt.owners))

			// The SBOM that is written has the same packages with the
			// same IDs and the same relationships, and no list.
			result, path, err := createSBOM(t, engine, image, linuxArm64, scanner.RegistryAuth{})
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(result.Artifacts.Packages.PackageCount()).To(Equal(withLists.Artifacts.Packages.PackageCount()))
			for p := range result.Artifacts.Packages.Enumerate() {
				if p.Type == syftpkg.RpmPkg {
					g.Expect(p.PURL).To(HavePrefix("pkg:rpm/rocky/" + p.Name + "@"))
					g.Expect(p.Locations.ToSlice()[0].RealPath).To(Equal("/var/lib/rpm/rpmdb.sqlite"))
				}
				if owner, ok := p.Metadata.(syftpkg.FileOwner); ok {
					g.Expect(owner.OwnedFiles()).To(BeEmpty(), p.Name)
				}
				before := withLists.Artifacts.Packages.Package(p.ID())
				g.Expect(before).NotTo(BeNil(), p.Name)
				g.Expect(before.Name).To(Equal(p.Name))
			}
			relationships := func(s *sbom.SBOM) []string {
				all := make([]string, 0, len(s.Relationships))
				for _, relationship := range s.Relationships {
					all = append(all, fmt.Sprintf("%s %s %s", relationship.From.ID(), relationship.Type, relationship.To.ID()))
				}
				slices.Sort(all)
				return all
			}
			g.Expect(relationships(result)).To(Equal(relationships(withLists)))
			overlaps := 0
			for _, relationship := range result.Relationships {
				if relationship.Type == artifact.OwnershipByFileOverlapRelationship {
					overlaps++
				}
			}
			g.Expect(overlaps).To(Equal(tt.overlaps))
			smaller, err := os.Stat(path)
			g.Expect(err).NotTo(HaveOccurred())
			larger, err := os.Stat(withListsPath)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(smaller.Size()).To(BeNumerically("<", larger.Size()))

			// Grype matches the same packages from both, each owned by
			// the same packages, and finds the same.
			matched := func(sbomPath string) []string {
				packages, _, err := loadSBOM(ctx, sbomPath)
				g.Expect(err).NotTo(HaveOccurred())
				all := make([]string, 0, len(packages))
				for _, p := range packages {
					line := fmt.Sprintf("%s %s@%s", p.Type, p.Name, p.Version)
					for _, owner := range p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship] {
						line += " owned by " + owner.Name
					}
					all = append(all, line)
				}
				slices.Sort(all)
				return all
			}
			g.Expect(matched(path)).To(Equal(tt.matched))
			g.Expect(matched(withListsPath)).To(Equal(tt.matched))
			findings, err := engine.scan(ctx, path, database)
			g.Expect(err).NotTo(HaveOccurred())
			findingsWithLists, err := engine.scan(ctx, withListsPath, database)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(findings).To(Equal(findingsWithLists))
		})
	}
}

func TestDropFileLists(t *testing.T) {
	paths := []string{"/usr/bin/tool", "/usr/share/tool/data"}
	tests := []struct {
		name string
		// metadata is the metadata of a package with a list of files.
		metadata any
		// want is the metadata that the SBOM is written with.
		want any
	}{
		{
			name:     "alpm",
			metadata: syftpkg.AlpmDBEntry{Package: "tool", Files: []syftpkg.AlpmFileRecord{{Path: paths[0]}}},
			want:     syftpkg.AlpmDBEntry{Package: "tool"},
		},
		{
			name:     "bitnami",
			metadata: syftpkg.BitnamiSBOMEntry{Name: "tool", Files: paths},
			want:     syftpkg.BitnamiSBOMEntry{Name: "tool"},
		},
		{
			name:     "conda",
			metadata: syftpkg.CondaMetaPackage{Name: "tool", Files: paths},
			want:     syftpkg.CondaMetaPackage{Name: "tool"},
		},
		{
			name:     "cpan",
			metadata: syftpkg.CpanDistribution{Dist: "tool", Files: paths},
			want:     syftpkg.CpanDistribution{Dist: "tool"},
		},
		{
			name:     "dpkg",
			metadata: syftpkg.DpkgDBEntry{Package: "tool", Source: "tools", Files: []syftpkg.DpkgFileRecord{{Path: paths[0]}}},
			want:     syftpkg.DpkgDBEntry{Package: "tool", Source: "tools"},
		},
		{
			name:     "deb archive",
			metadata: syftpkg.DpkgArchiveEntry{Package: "tool", Files: []syftpkg.DpkgFileRecord{{Path: paths[0]}}},
			want:     syftpkg.DpkgArchiveEntry{Package: "tool"},
		},
		{
			name:     "Java installation",
			metadata: syftpkg.JavaVMInstallation{Files: paths},
			want:     syftpkg.JavaVMInstallation{},
		},
		{
			name:     "nix",
			metadata: syftpkg.NixStoreEntry{Path: "/nix/store/tool", Files: paths},
			want:     syftpkg.NixStoreEntry{Path: "/nix/store/tool"},
		},
		{
			name:     "portage",
			metadata: syftpkg.PortageEntry{InstalledSize: 7, Files: []syftpkg.PortageFileRecord{{Path: paths[0]}}},
			want:     syftpkg.PortageEntry{InstalledSize: 7},
		},
		{
			name:     "python",
			metadata: syftpkg.PythonPackage{Name: "tool", Files: []syftpkg.PythonFileRecord{{Path: paths[0]}}},
			want:     syftpkg.PythonPackage{Name: "tool"},
		},
		{
			name:     "RPM",
			metadata: syftpkg.RpmDBEntry{Name: "tool", Epoch: new(2), ModularityLabel: new("tool:1"), Files: []syftpkg.RpmFileRecord{{Path: paths[0]}}},
			want:     syftpkg.RpmDBEntry{Name: "tool", Epoch: new(2), ModularityLabel: new("tool:1")},
		},
		{
			name:     "RPM archive",
			metadata: syftpkg.RpmArchive{Name: "tool", Files: []syftpkg.RpmFileRecord{{Path: paths[0]}}},
			want:     syftpkg.RpmArchive{Name: "tool"},
		},
		{
			name:     "gem",
			metadata: syftpkg.RubyGemspec{Name: "tool", Files: paths},
			want:     syftpkg.RubyGemspec{Name: "tool"},
		},
		{
			name:     "apk, which keeps its list",
			metadata: syftpkg.ApkDBEntry{Package: "tool", Files: []syftpkg.ApkFileRecord{{Path: paths[0]}}},
			want:     syftpkg.ApkDBEntry{Package: "tool", Files: []syftpkg.ApkFileRecord{{Path: paths[0]}}},
		},
		{
			name: "Go binary, which has no list",
			metadata: syftpkg.GolangBinaryBuildinfoEntry{
				MainModule: "example.com/tool", Symbols: map[string][]string{"strings": {"ToUpper"}},
			},
			want: syftpkg.GolangBinaryBuildinfoEntry{
				MainModule: "example.com/tool", Symbols: map[string][]string{"strings": {"ToUpper"}},
			},
		},
		{name: "no metadata"},
	}

	// All of them in one SBOM, each related to the next.
	packages := make([]syftpkg.Package, 0, len(tests))
	for _, tt := range tests {
		p := syftpkg.Package{Name: tt.name, Version: "1.0", Metadata: tt.metadata}
		p.SetID()
		packages = append(packages, p)
	}
	result := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: syftpkg.NewCollection(packages...)}}
	for i := range packages[1:] {
		result.Relationships = append(result.Relationships, artifact.Relationship{
			From: packages[i], To: packages[i+1], Type: artifact.OwnershipByFileOverlapRelationship,
		})
	}
	dropFileLists(result)

	g := NewWithT(t)
	g.Expect(result.Artifacts.Packages.PackageCount()).To(Equal(len(tests)))
	g.Expect(result.Relationships).To(HaveLen(len(tests) - 1))
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			// The package is found by the ID it had with its list.
			p := result.Artifacts.Packages.Package(packages[i].ID())
			g.Expect(p).NotTo(BeNil())
			g.Expect(p.Name).To(Equal(tt.name))
			if tt.want == nil {
				g.Expect(p.Metadata).To(BeNil())
				return
			}
			g.Expect(p.Metadata).To(Equal(tt.want))
			if owner, ok := p.Metadata.(syftpkg.FileOwner); ok && !reflect.DeepEqual(tt.metadata, tt.want) {
				g.Expect(owner.OwnedFiles()).To(BeEmpty())
			}
		})
	}

	// An SBOM without packages is left as it is.
	none := &sbom.SBOM{}
	dropFileLists(none)
	g.Expect(none.Artifacts.Packages).To(BeNil())
}

func TestCreateSBOM_Platform(t *testing.T) {
	images := newTestRegistry(t)
	linuxArm := scanner.Platform{OS: "linux", Arch: "arm"}
	platformImages := map[scanner.Platform]v1.Image{
		linuxArm:   imageOf(t, linuxArm, debianFiles(linuxArm, "3.5.0-1")),
		linuxAmd64: imageOf(t, linuxAmd64, debianFiles(linuxAmd64, "3.5.0-1")),
		linuxArm64: imageOf(t, linuxArm64, debianFiles(linuxArm64, "3.5.2-1")),
	}
	single := images.push("apps/demo", platformImages[linuxArm])
	index, nested := images.pushIndexes("apps/demo", platformImages[linuxAmd64], platformImages[linuxArm64])
	images.require("Bearer registry-token")
	engine := mustEngine(Options{Version: "1.2.3"})

	tests := []struct {
		name     string
		image    string
		platform scanner.Platform
		want     string
		wantErr  string
	}{
		{"image", single, linuxArm, "openssl@3.5.0-1", ""},
		{"index", index, linuxAmd64, "openssl@3.5.0-1", ""},
		{"nested index", nested, linuxAmd64, "openssl@3.5.0-1", ""},
		{"second platform", nested, linuxArm64, "openssl@3.5.2-1", ""},
		{"missing platform", nested, scanner.Platform{OS: "linux", Arch: "s390x"}, "", "failed to pull the image"},
		{"invalid platform", nested, scanner.Platform{OS: "linux"}, "", "arch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			result, _, err := createSBOM(t, engine, tt.image, tt.platform, scanner.RegistryAuth{RegistryToken: "registry-token"})
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(packagesOf(result)).To(Equal([]string{tt.want, "zlib1g@1:1.3.1-1"}))
			ref, err := name.NewDigest(tt.image)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(result.Source.Name).To(Equal(ref.Context().Name()))
			g.Expect(result.Source.Version).To(Equal(ref.DigestStr()))
			meta := result.Source.Metadata.(syftsource.ImageMetadata)
			g.Expect(meta.UserInput).To(Equal(tt.image))
			g.Expect(meta.RepoDigests).To(Equal([]string{tt.image}))
			g.Expect(meta.Architecture).To(Equal(tt.platform.Arch))
			g.Expect(meta.Variant).To(BeEmpty())
			// Even for an index request, the manifest and source ID
			// identify the selected platform image.
			digest, err := platformImages[tt.platform].Digest()
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(meta.ManifestDigest).To(Equal(digest.String()))
			g.Expect(result.Source.ID).To(Equal(digest.Hex))
		})
	}
}

// A missing config of the selected platform reaches the command as a registry
// error, even though stereoscope would return only its text.
func TestCreateSBOM_MissingConfig(t *testing.T) {
	g := NewWithT(t)
	images := newTestRegistry(t)
	selected := imageOf(t, linuxArm64, nil)
	index, _ := images.pushIndexes("apps/demo", imageOf(t, linuxAmd64, nil), selected)
	config, err := selected.ConfigName()
	g.Expect(err).NotTo(HaveOccurred())
	images.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet || r.URL.Path != "/v2/apps/demo/blobs/"+config.String() {
			return false
		}
		http.NotFound(w, r)
		return true
	})

	_, _, err = createSBOM(t, mustEngine(Options{}), index, linuxArm64, scanner.RegistryAuth{})
	var registryErr *transport.Error
	g.Expect(errors.As(err, &registryErr)).To(BeTrue(), "%v", err)
	g.Expect(registryErr.StatusCode).To(Equal(http.StatusNotFound))
}

func TestCreateSBOM_Credentials(t *testing.T) {
	images := newTestRegistry(t)
	image := images.push("private/demo", imageOf(t, linuxArm64, debianFiles(linuxArm64, "3.5.0-1")))
	images.require(
		"Basic "+base64.StdEncoding.EncodeToString([]byte("flux:secret")),
		"Bearer registry-token",
	)
	engine := mustEngine(Options{Version: "1.2.3"})

	// A Docker config file with the login of the registry, which a
	// request without credentials must not use.
	dockerConfig := t.TempDir()
	if err := os.WriteFile(filepath.Join(dockerConfig, "config.json"), fmt.Appendf(nil,
		`{"auths": {%q: {"username": "flux", "password": "secret"}}}`, images.host), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dockerConfig)

	tests := []struct {
		name    string
		auth    scanner.RegistryAuth
		wantErr bool
	}{
		{name: "no credentials", wantErr: true},
		{name: "wrong password", auth: scanner.RegistryAuth{Username: "flux", Password: "wrong"}, wantErr: true},
		{name: "user and password", auth: scanner.RegistryAuth{Username: "flux", Password: "secret"}},
		{name: "registry token", auth: scanner.RegistryAuth{RegistryToken: "registry-token"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			result, _, err := createSBOM(t, engine, image, linuxArm64, tt.auth)
			if tt.wantErr {
				g.Expect(err).To(MatchError(ContainSubstring("failed to pull the image")))
				g.Expect(err).To(MatchError(ContainSubstring("UNAUTHORIZED")))
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(packagesOf(result)).To(Equal([]string{"openssl@3.5.0-1", "zlib1g@1:1.3.1-1"}))
		})
	}

	// What a request sends to the registry is in no line that the
	// libraries log from then on.
	g := NewWithT(t)
	g.Expect(libraryLog.clean("Basic flux:secret, Bearer registry-token")).To(Equal("Basic flux:***, Bearer ***"))
}

func TestCreateSBOM_RegistryTLS(t *testing.T) {
	g := NewWithT(t)
	img := imageOf(t, linuxArm64, debianFiles(linuxArm64, "3.5.0-1"))
	manifest, err := img.Manifest()
	g.Expect(err).NotTo(HaveOccurred())
	layer := manifest.Layers[0]
	wantRange := fmt.Sprintf("bytes=%d-%d", layer.Size/2, layer.Size-1)
	images := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	plain := httptest.NewServer(images)
	t.Cleanup(plain.Close)
	index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
		Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}},
	})
	digest, err := index.Digest()
	g.Expect(err).NotTo(HaveOccurred())
	ref, err := name.NewDigest(plain.Listener.Addr().String() + "/apps/demo@" + digest.String())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(remote.WriteIndex(ref, index)).To(Succeed())
	engine := mustEngine(Options{})
	result, path, err := createSBOM(t, engine, ref.Name(), linuxArm64, scanner.RegistryAuth{})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(packagesOf(result)).To(ContainElement("openssl@3.5.0-1"))
	meta := result.Source.Metadata.(syftsource.ImageMetadata)
	g.Expect(meta.RepoDigests).To(Equal([]string{ref.Name()}))
	leaf, err := img.Digest()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(meta.ManifestDigest).To(Equal(leaf.String()))
	baseline, err := os.ReadFile(path)
	g.Expect(err).NotTo(HaveOccurred())

	for _, tt := range []struct {
		name      string
		auth      tls.ClientAuthType
		proxy     bool
		interrupt bool
	}{
		{name: "private CA"},
		{name: "client certificate", auth: tls.RequireAnyClientCert},
		{name: "authenticated CONNECT", auth: tls.RequireAnyClientCert, proxy: true},
		{name: "resume through authenticated CONNECT", auth: tls.RequireAnyClientCert, proxy: true, interrupt: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var layerReads atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/v2/apps/demo/blobs/"+layer.Digest.String() {
					n := layerReads.Add(1)
					if tt.interrupt && n == 1 {
						blob := httptest.NewRecorder()
						images.ServeHTTP(blob, r)
						w.Header().Set("Content-Length", fmt.Sprint(layer.Size))
						_, _ = w.Write(blob.Body.Next(int(layer.Size / 2)))
						return
					}
					if tt.interrupt && r.Header.Get("Range") != wantRange {
						t.Errorf("resumed layer with Range %q, want %q", r.Header.Get("Range"), wantRange)
					}
				}
				images.ServeHTTP(w, r)
			}))
			server.TLS = &tls.Config{ClientAuth: tt.auth, MinVersion: tls.VersionTLS12}
			server.StartTLS()
			t.Cleanup(server.Close)

			host := server.Listener.Addr().String()
			var proxy *scanner.ProxyConfig
			if tt.proxy {
				host = "mirror.example.com"
				const user, password = "proxy-user", "proxy:p@ssword"
				proxy = &scanner.ProxyConfig{Address: fake.ConnectProxy(t, server, user, password), Username: user, Password: password}
			}
			dir := t.TempDir()
			req := scanner.SBOMRequest{
				Image:       strings.Replace(ref.Name(), ref.RegistryStr(), host, 1),
				Platform:    linuxArm64,
				Parallelism: 2,
				TempDir:     t.TempDir(),
				Output:      filepath.Join(t.TempDir(), "sbom.json"),
			}
			material := &scanner.TLSConfig{CA: caOf(server)}
			if tt.auth == tls.NoClientCert {
				g.Expect(engine.CreateSBOM(ctx, req)).NotTo(Succeed())
			}
			req.CAFile = filepath.Join(dir, "ca.crt")
			g.Expect(os.WriteFile(req.CAFile, []byte(material.CA), 0o600)).To(Succeed())
			if tt.auth == tls.RequireAnyClientCert {
				key, err := x509.MarshalPKCS8PrivateKey(server.TLS.Certificates[0].PrivateKey)
				g.Expect(err).NotTo(HaveOccurred())
				material.Cert = caOf(server)
				material.Key = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
				req.ClientCertFile = filepath.Join(dir, "tls.crt")
				req.ClientKeyFile = filepath.Join(dir, "tls.key")
				g.Expect(os.WriteFile(req.ClientCertFile, []byte(material.Cert), 0o600)).To(Succeed())
				g.Expect(os.WriteFile(req.ClientKeyFile, []byte(material.Key), 0o600)).To(Succeed())
			}
			req.Transport, err = scanner.NewTransport(material, proxy)
			g.Expect(err).NotTo(HaveOccurred())
			t.Cleanup(req.Transport.CloseIdleConnections)
			if proxy != nil {
				req.Transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != strings.TrimPrefix(proxy.Address, "http://") {
						t.Errorf("direct dial to %s", addr)
						return nil, fmt.Errorf("unexpected dial to %s", addr)
					}
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}
			}
			// Stereoscope takes its proxy from the process default set by the sbom command.
			original := http.DefaultTransport
			http.DefaultTransport = req.Transport
			t.Cleanup(func() { http.DefaultTransport = original })
			g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
			g.Expect(entries(t, req.TempDir)).To(BeEmpty())
			if tt.interrupt {
				g.Expect(layerReads.Load()).To(Equal(int32(2)))
			} else {
				g.Expect(layerReads.Load()).To(BeNumerically(">", 0))
			}
			got, err := os.ReadFile(req.Output)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(got).To(MatchJSON(strings.ReplaceAll(string(baseline), ref.RegistryStr(), host)))
		})
	}
}

func TestCreateSBOM_Context(t *testing.T) {
	g := NewWithT(t)
	images := newTestRegistry(t)
	image := images.push("apps/demo", imageOf(t, linuxArm64, debianFiles(linuxArm64, "3.5.0-1")))
	engine := mustEngine(Options{Version: "1.2.3"})
	dir := t.TempDir()
	req := scanner.SBOMRequest{
		Image:       image,
		Platform:    linuxArm64,
		TempDir:     dir,
		Output:      filepath.Join(t.TempDir(), "sbom.json"),
		Parallelism: 1,
	}

	// A context that is done before the call.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	g.Expect(engine.CreateSBOM(cancelled, req)).To(MatchError(context.Canceled))

	// A context that ends while a layer is downloaded: the registry
	// holds the layer back until the request is given up.
	pullCtx, cancelPull := context.WithCancel(ctx)
	defer cancelPull()
	released := make(chan struct{})
	images.setIntercept(func(_ http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/blobs/") {
			return false
		}
		cancelPull()
		select {
		case <-r.Context().Done():
		case <-time.After(time.Minute):
		}
		close(released)
		return true
	})
	g.Expect(engine.CreateSBOM(pullCtx, req)).To(MatchError(context.Canceled))
	g.Expect(req.Output).NotTo(BeAnExistingFile())
	g.Expect(entries(t, dir)).To(BeEmpty())
	g.Eventually(released).Should(BeClosed())
}

func TestCreateSBOM_Errors(t *testing.T) {
	images := newTestRegistry(t)
	image := images.push("apps/demo", imageOf(t, linuxArm64, debianFiles(linuxArm64, "3.5.0-1")))
	engine := mustEngine(Options{Version: "1.2.3"})

	tests := []struct {
		name   string
		change func(req *scanner.SBOMRequest)
		want   string
	}{
		{
			name:   "image that is not in the registry",
			change: func(req *scanner.SBOMRequest) { req.Image = images.host + "/apps/missing:1.0.0" },
			want:   "failed to pull the image",
		},
		{
			name:   "temp directory that is not there",
			change: func(req *scanner.SBOMRequest) { req.TempDir = filepath.Join(req.TempDir, "missing") },
			want:   "is not a directory",
		},
		{
			name:   "output in a directory that is not there",
			change: func(req *scanner.SBOMRequest) { req.Output = filepath.Join(req.TempDir, "missing", "sbom.json") },
			want:   "failed to create the SBOM file",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			req := scanner.SBOMRequest{
				Image:    image,
				Platform: linuxArm64,
				TempDir:  t.TempDir(),
				Output:   filepath.Join(t.TempDir(), "sbom.json"),
			}
			tt.change(&req)
			g.Expect(engine.CreateSBOM(ctx, req)).To(MatchError(ContainSubstring(tt.want)))
		})
	}
}

func TestSetTempDir(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()

	// With no temp directory in the request, nothing changes.
	t.Setenv(tempDirEnv, "/somewhere")
	restore, err := setTempDir("")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.Getenv(tempDirEnv)).To(Equal("/somewhere"))
	restore()
	g.Expect(os.Getenv(tempDirEnv)).To(Equal("/somewhere"))

	// A variable that was set gets its value back.
	restore, err = setTempDir(dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.TempDir()).To(Equal(dir))
	restore()
	g.Expect(os.Getenv(tempDirEnv)).To(Equal("/somewhere"))

	// A variable that was not set is not set after.
	g.Expect(os.Unsetenv(tempDirEnv)).To(Succeed())
	restore, err = setTempDir(dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.Getenv(tempDirEnv)).To(Equal(dir))
	restore()
	_, set := os.LookupEnv(tempDirEnv)
	g.Expect(set).To(BeFalse())

	// A file is not a temp directory.
	file := filepath.Join(dir, "file")
	g.Expect(os.WriteFile(file, nil, 0o644)).To(Succeed())
	_, err = setTempDir(file)
	g.Expect(err).To(MatchError(ContainSubstring("is not a directory")))
}

func TestSBOMConfig(t *testing.T) {
	g := NewWithT(t)
	cfg := sbomConfig("1.2.3", 3)
	g.Expect(cfg.Parallelism).To(Equal(3))
	g.Expect(cfg.Packages.Golang.SearchRemoteLicenses).To(BeFalse())
	g.Expect(cfg.Packages.Golang.SearchLocalModCacheLicenses).To(BeFalse())
	g.Expect(cfg.Packages.JavaArchive.UseNetwork).To(BeFalse())
	g.Expect(cfg.Packages.JavaArchive.UseMavenLocalRepository).To(BeFalse())
	g.Expect(cfg.Packages.Golang.SearchLocalVendorLicenses).To(BeFalse())
	g.Expect(cfg.Packages.JavaScript.SearchRemoteLicenses).To(BeFalse())
	g.Expect(cfg.Packages.Python.SearchRemoteLicenses).To(BeFalse())
	g.Expect(cfg.Packages.Cpp.VcpkgAllowGitClone).To(BeFalse())
}

// catalogersOf returns the names of the catalogers that the SBOM in a
// file says it was made with.
func catalogersOf(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Descriptor struct {
			Configuration struct {
				Catalogers struct {
					Used []string `json:"used"`
				} `json:"catalogers"`
			} `json:"configuration"`
		} `json:"descriptor"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	return document.Descriptor.Configuration.Catalogers.Used
}

func TestCreateSBOM_Catalogers(t *testing.T) {
	g := NewWithT(t)
	images := newTestRegistry(t)
	image := images.push("apps/demo", imageOf(t, linuxArm64, debianFiles(linuxArm64, "3.5.0-1")))
	_, path, err := createSBOM(t, mustEngine(Options{Version: "1.2.3"}), image, linuxArm64, scanner.RegistryAuth{})
	g.Expect(err).NotTo(HaveOccurred())

	// The catalogers that Syft runs on an image. Each was read for what
	// it reads besides the image and for its use of the network: see
	// sbomConfig. A cataloger that an upgrade of Syft adds here is read
	// the same way before it is added to the list.
	g.Expect(catalogersOf(t, path)).To(Equal([]string{
		"alpm-db-cataloger",
		"apk-db-cataloger",
		"apple-app-bundle-cataloger",
		"binary-classifier-cataloger",
		"bitnami-cataloger",
		"cargo-auditable-binary-cataloger",
		"conan-info-cataloger",
		"dotnet-deps-binary-cataloger",
		"dotnet-packages-lock-cataloger",
		"dpkg-db-cataloger",
		"elf-binary-package-cataloger",
		"file-content-cataloger",
		"file-digest-cataloger",
		"file-executable-cataloger",
		"file-metadata-cataloger",
		"gguf-cataloger",
		"go-module-binary-cataloger",
		"graalvm-native-image-cataloger",
		"homebrew-cataloger",
		"java-archive-cataloger",
		"java-jvm-cataloger",
		"javascript-package-cataloger",
		"linux-kernel-cataloger",
		"lua-rock-cataloger",
		"nix-cataloger",
		"pe-binary-package-cataloger",
		"perl-cpan-installed-cataloger",
		"php-composer-installed-cataloger",
		"php-interpreter-cataloger",
		"php-pear-serialized-cataloger",
		"portage-cataloger",
		"python-installed-package-cataloger",
		"r-package-cataloger",
		"rpm-db-cataloger",
		"ruby-installed-gemspec-cataloger",
		"safetensors-cataloger",
		"snap-cataloger",
		"wordpress-plugins-cataloger",
	}))
}
