// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	syftfile "github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	syftsource "github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// debianFiles returns a Debian 13 fixture with openssl, zlib1g and dpkg's records of their installation.
func debianFiles(platform scanner.Platform) map[string][]byte {
	status := fmt.Sprintf(`Package: openssl
Status: install ok installed
Priority: optional
Section: utils
Installed-Size: 2000
Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>
Architecture: %[1]s
Version: 3.5.0-1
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

`, platform.Arch)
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

// createSBOM catalogs the mounted image and reads the written SBOM back,
// checking that the engine cleaned up its temp directory.
func createSBOM(t *testing.T, e *Engine, root, image string) (*sbom.SBOM, string) {
	t.Helper()
	g := NewWithT(t)
	dir := t.TempDir()
	req := scanner.SBOMRequest{
		Image:       image,
		Platform:    linuxArm64,
		Root:        root,
		TempDir:     filepath.Join(dir, "tmp"),
		Output:      filepath.Join(dir, "sbom.json"),
		Parallelism: 2,
	}
	g.Expect(os.Mkdir(req.TempDir, 0o755)).To(Succeed())

	before := os.Getenv(tempDirEnv)
	g.Expect(e.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(os.Getenv(tempDirEnv)).To(Equal(before))
	g.Expect(entries(t, req.TempDir)).To(BeEmpty())

	file, err := os.Open(req.Output)
	g.Expect(err).NotTo(HaveOccurred())
	defer file.Close()
	decoded, _, _, err := syftjson.NewFormatDecoder().Decode(file)
	g.Expect(err).NotTo(HaveOccurred())
	return decoded, req.Output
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

	files := debianFiles(linuxArm64)
	files["/usr/local/bin/app"] = goBinary(t)
	root := imageRoot(t, files)

	engine := mustEngine(Options{Version: "1.2.3"})
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to the image registry: %s", r.URL)
		http.NotFound(w, r)
	}))
	t.Cleanup(registry.Close)
	repository := registry.Listener.Addr().String() + "/apps/demo"
	image := repository + "@" + testDigest
	original := http.DefaultTransport
	http.DefaultTransport = &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		t.Errorf("unexpected network request to %s while making the SBOM", addr)
		return nil, fmt.Errorf("unexpected dial to %s", addr)
	}}
	t.Cleanup(func() { http.DefaultTransport = original })
	result, path := createSBOM(t, engine, root, image)
	g.Expect(result.Source.Name).To(Equal(repository))
	g.Expect(result.Source.Version).To(Equal(testDigest))
	g.Expect(result.Source.ID).To(Equal(strings.TrimPrefix(testDigest, "sha256:")))
	meta := result.Source.Metadata.(syftsource.ImageMetadata)
	g.Expect(meta.UserInput).To(Equal(image))
	g.Expect(meta.RepoDigests).To(ConsistOf(image))
	g.Expect(meta.ID).To(Equal(testDigest))
	g.Expect(meta.ManifestDigest).To(Equal(testDigest))
	g.Expect(meta.OS).To(Equal(linuxArm64.OS))
	g.Expect(meta.Architecture).To(Equal(linuxArm64.Arch))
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

	files := debianFiles(linuxArm64)
	files["/usr/local/bin/app"] = goBinary(t)
	root := imageRoot(t, files)
	engine := mustEngine(Options{Version: "1.2.3"})

	// descriptor returns what the SBOM of the image says about how it
	// was made, after checking that the SBOM has none of the values.
	descriptor := func(values ...string) string {
		_, path := createSBOM(t, engine, root, testImage)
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

func TestCreateSBOM_DistroMarker(t *testing.T) {
	// The file by which Grype knows an image of RapidFort.
	const marker = "/usr/share/rapidfort/curated.json"
	// Where dpkg lists the files of openssl, which is where Syft reads
	// what a package owns.
	const md5sums = "/var/lib/dpkg/info/openssl.md5sums"
	owned := func() map[string][]byte {
		files := debianFiles(linuxArm64)
		files[marker] = []byte("{}\n")
		files[md5sums] = append(files[md5sums], "d41d8cd98f00b204e9800998ecf8427e  "+marker[1:]+"\n"...)
		return files
	}
	notOwned := func() map[string][]byte {
		files := debianFiles(linuxArm64)
		files[marker] = []byte("{}\n")
		return files
	}
	notThere := func() map[string][]byte {
		files := debianFiles(linuxArm64)
		files[md5sums] = append(files[md5sums], "d41d8cd98f00b204e9800998ecf8427e  "+marker[1:]+"\n"...)
		return files
	}
	tests := []struct {
		name  string
		files map[string][]byte
		// wantFiles holds the files that the SBOM lists.
		wantFiles []string
		// wantDistro is the distribution that Grype matches with.
		wantDistro string
	}{
		{name: "image of Debian", files: debianFiles(linuxArm64), wantDistro: "debian"},
		{name: "marker that a package owns", files: owned(), wantFiles: []string{marker}, wantDistro: "rapidfort-debian"},
		// As the grype program, which lists the files of packages only.
		{name: "marker that no package owns", files: notOwned(), wantDistro: "debian"},
		{name: "marker of a package that the image does not have", files: notThere(), wantDistro: "debian"},
	}
	engine := mustEngine(Options{Version: "1.2.3"})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			root := imageRoot(t, tt.files)
			result, path := createSBOM(t, engine, root, testImage)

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
		files := debianFiles(linuxArm64)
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

			root := imageRoot(t, tt.files)
			p := newPublisher(t)
			p.publish(time.Now().Add(-time.Hour))
			engine := newTestEngine(p)
			database := download(t, engine)

			// The SBOM as Syft makes it, with the lists.
			dir := t.TempDir()
			req := scanner.SBOMRequest{
				Image: testImage, Platform: linuxArm64, Root: root, Parallelism: 2,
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
			result, path := createSBOM(t, engine, root, testImage)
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

func TestCreateSBOM_Symlinks(t *testing.T) {
	g := NewWithT(t)
	files := debianFiles(linuxArm64)
	const status = "/var/lib/dpkg/status"
	// Only the link has the name that dpkg's cataloger looks for.
	files["/data/packages"] = files[status]
	delete(files, status)
	root := imageRoot(t, files)
	g.Expect(os.Symlink("packages", filepath.Join(root, "data/current"))).To(Succeed())
	g.Expect(os.Symlink("/data/current", filepath.Join(root, status))).To(Succeed())

	outside := imageRoot(t, map[string][]byte{
		"packages": []byte("Package: host-only\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\n\n"),
	})
	statusDir := filepath.Join(root, status+".d")
	g.Expect(os.Mkdir(statusDir, 0o755)).To(Succeed())
	g.Expect(os.Symlink(filepath.Join(outside, "packages"), filepath.Join(statusDir, "host"))).To(Succeed())
	result, _ := createSBOM(t, mustEngine(Options{}), root, testImage)
	g.Expect(packagesOf(result)).To(ConsistOf("openssl@3.5.0-1", "zlib1g@1:1.3.1-1"))
}

func TestCreateSBOM_ChainedOutsideSymlinks(t *testing.T) {
	g := NewWithT(t)
	root := imageRoot(t, debianFiles(linuxArm64))
	outside := imageRoot(t, map[string][]byte{
		"sub/var/lib/dpkg/status":        []byte("Package: host-only\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\n\n"),
		"sub/pip-1.0.dist-info/METADATA": []byte("Metadata-Version: 2.1\nName: pip\nVersion: 1.0\n"),
	})
	// Two links reproduce Syft mapping only the first link into the image root.
	g.Expect(os.Symlink(outside, filepath.Join(root, "a"))).To(Succeed())
	g.Expect(os.Symlink("a/sub", filepath.Join(root, "b"))).To(Succeed())
	result, _ := createSBOM(t, mustEngine(Options{}), root, testImage)
	g.Expect(packagesOf(result)).To(ConsistOf("openssl@3.5.0-1", "zlib1g@1:1.3.1-1"))
}

func TestCreateSBOM_OutsideReferences(t *testing.T) {
	g := NewWithT(t)
	const status = "/var/lib/dpkg/status"
	parent := imageRoot(t, map[string][]byte{
		"image" + status:                             debianFiles(linuxArm64)[status],
		"image-other/sub" + status:                   []byte("Package: other\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\n\n"),
		"image/six-1.0.dist-info/METADATA":           []byte("Metadata-Version: 2.1\nName: six\nVersion: 1.0\n"),
		"image-other/sub/pip-1.0.dist-info/METADATA": []byte("Metadata-Version: 2.1\nName: pip\nVersion: 1.0\n"),
	})
	root := filepath.Join(parent, "image")
	g.Expect(os.Symlink(status, filepath.Join(root, "current"))).To(Succeed())
	mount := filepath.Join(t.TempDir(), "mount")
	g.Expect(os.Symlink(root, mount)).To(Succeed())
	src, err := newImageSource(scanner.SBOMRequest{Root: mount, Image: testImage, Platform: linuxArm64})
	g.Expect(err).NotTo(HaveOccurred())
	defer src.Close()

	// Model the index after Syft has added a second tree, independently of how it got there.
	index, err := directorysource.New(directorysource.Config{Path: parent, Base: root})
	g.Expect(err).NotTo(HaveOccurred())
	defer index.Close()
	src.Source = index
	all, err := index.FileResolver(syftsource.SquashedScope)
	g.Expect(err).NotTo(HaveOccurred())
	locations, err := all.FilesByGlob("**/image-other/sub" + status)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(locations).To(HaveLen(1))
	resolver, err := src.FileResolver(syftsource.SquashedScope)
	g.Expect(err).NotTo(HaveOccurred())
	// SBOM coordinates alone cannot distinguish files with the same image path.
	outside := locations[0]
	outside.RealPath = status
	_, err = resolver.FileContentsByLocation(outside)
	g.Expect(err).To(MatchError(os.ErrNotExist))
	_, err = resolver.FileMetadataByLocation(outside)
	g.Expect(err).To(MatchError(os.ErrNotExist))

	var current []byte
	for loc := range resolver.AllLocations(t.Context()) {
		g.Expect(string(loc.Reference().RealPath)).NotTo(ContainSubstring("/image-other"))
		if loc.RealPath == "/current" {
			reader, err := resolver.FileContentsByLocation(loc)
			g.Expect(err).NotTo(HaveOccurred())
			current, err = io.ReadAll(reader)
			g.Expect(reader.Close()).To(Succeed())
			g.Expect(err).NotTo(HaveOccurred())
		}
	}
	g.Expect(current).To(Equal(debianFiles(linuxArm64)[status]))
	result, err := syft.CreateSBOM(t.Context(), src, sbomConfig("1.2.3", 2))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(packagesOf(result)).To(ConsistOf("openssl@3.5.0-1", "zlib1g@1:1.3.1-1", "six@1.0"))
}

func TestCreateSBOM_UnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read the closed directory")
	}
	g := NewWithT(t)
	files := debianFiles(linuxArm64)
	files["/private/lib/dpkg/status"] = []byte("Package: hidden\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\n\n")
	root := imageRoot(t, files)
	closed := filepath.Join(root, "private")
	g.Expect(os.Chmod(closed, 0)).To(Succeed())
	t.Cleanup(func() { g.Expect(os.Chmod(closed, 0o755)).To(Succeed()) })
	result, _ := createSBOM(t, mustEngine(Options{}), root, testImage)
	g.Expect(packagesOf(result)).To(ConsistOf("openssl@3.5.0-1", "zlib1g@1:1.3.1-1"))
}

func TestCreateSBOM_Context(t *testing.T) {
	g := NewWithT(t)

	root := imageRoot(t, debianFiles(linuxArm64))
	engine := mustEngine(Options{Version: "1.2.3"})
	dir := t.TempDir()
	req := scanner.SBOMRequest{
		Image:       testImage,
		Root:        root,
		Platform:    linuxArm64,
		TempDir:     dir,
		Output:      filepath.Join(t.TempDir(), "sbom.json"),
		Parallelism: 1,
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	g.Expect(engine.CreateSBOM(cancelled, req)).To(MatchError(context.Canceled))

	g.Expect(req.Output).NotTo(BeAnExistingFile())
	g.Expect(entries(t, dir)).To(BeEmpty())
}

func TestCreateSBOM_Errors(t *testing.T) {
	root := imageRoot(t, debianFiles(linuxArm64))
	engine := mustEngine(Options{Version: "1.2.3"})

	tests := []struct {
		name   string
		change func(req *scanner.SBOMRequest)
		want   string
	}{
		{
			name:   "empty image directory",
			change: func(req *scanner.SBOMRequest) { req.Root = "" },
			want:   "failed to open the mounted image",
		},
		{
			name:   "missing image directory",
			change: func(req *scanner.SBOMRequest) { req.Root = filepath.Join(root, "missing") },
			want:   "failed to open the mounted image",
		},
		{
			name:   "invalid platform",
			change: func(req *scanner.SBOMRequest) { req.Platform.Arch = "" },
			want:   "arch",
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
				Image:    testImage,
				Platform: linuxArm64,
				Root:     root,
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

	root := imageRoot(t, debianFiles(linuxArm64))
	_, path := createSBOM(t, mustEngine(Options{Version: "1.2.3"}), root, testImage)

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
