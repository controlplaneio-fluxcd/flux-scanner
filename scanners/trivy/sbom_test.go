// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/types"
	. "github.com/onsi/gomega"
	"github.com/package-url/packageurl-go"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const testImage = "registry.example.invalid/team/image@sha256:96df4850880683a3706d2234c033e5ab0514453451a189d7a3de0db2289d8ed2"

// newRequest returns the request for the SBOM of an image, with the temp
// directory of the test run and a file of its own for the SBOM.
func newRequest(t *testing.T, root string, platform scanner.Platform) scanner.SBOMRequest {
	t.Helper()
	return scanner.SBOMRequest{
		Image:       testImage,
		Root:        root,
		Platform:    platform,
		TempDir:     sbomTempDir,
		Output:      filepath.Join(t.TempDir(), "sbom.json"),
		Parallelism: 2,
	}
}

// expectNothingLeft checks that a failed request left no SBOM and no
// layer cache in its temp directory.
func expectNothingLeft(g Gomega, req scanner.SBOMRequest) {
	g.Expect(req.Output).ToNot(BeAnExistingFile())
	expectNoCache(g, req.TempDir)
}

// expectNoCache checks that a temp directory holds no layer cache.
func expectNoCache(g Gomega, tempDir string) {
	caches, err := filepath.Glob(filepath.Join(tempDir, cachePattern+"*"))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(caches).To(BeEmpty())
}

// logRecord is a record of the log of an engine.
type logRecord struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
	Image string `json:"image"`
	Key   string `json:"key"`
	File  string `json:"file"`
	Error string `json:"error"`
	Count int    `json:"count"`

	// Warnings and More are the warnings of a scan or check process.
	Warnings []string `json:"warnings"`
	More     int      `json:"more"`
}

// newLog returns a logger for an engine, and a function that returns the
// records it got at the level of a warning and above.
func newLog(t *testing.T) (*slog.Logger, func() []logRecord) {
	t.Helper()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelWarn}))
	return logger, func() []logRecord {
		var records []logRecord
		for line := range bytes.Lines(output.Bytes()) {
			var record logRecord
			if err := json.Unmarshal(line, &record); err != nil {
				t.Fatalf("the log line %q is not JSON: %v", line, err)
			}
			records = append(records, record)
		}
		return records
	}
}

func TestCreateSBOM(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})
	req := newRequest(t, debianImage(t, linuxARM64), linuxARM64)
	registry := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to the image registry: %s", r.URL)
	}))
	t.Cleanup(registry.Close)
	req.Image = strings.Replace(testImage, "registry.example.invalid", registry.Listener.Addr().String(), 1)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
		t.Errorf("unexpected %s dial to %s during image analysis", network, addr)
		return nil, fmt.Errorf("unexpected dial to %s", addr)
	}
	original := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = original })

	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(purlsOf(t, req.Output)).To(ContainElements(
		"pkg:deb/debian/zlib1g@1.3.dfsg%2Breally1.3.1-1?arch=arm64&distro=debian-13.1&epoch=1",
		"pkg:deb/debian/libflux1@2.4.0-1?arch=arm64&distro=debian-13.1",
		"pkg:golang/example.com/flux/widget@v1.2.0",
	))
	var doc struct {
		Metadata struct{ Component component }
	}
	data, err := os.ReadFile(req.Output)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(json.Unmarshal(data, &doc)).To(Succeed())
	root := doc.Metadata.Component
	g.Expect(root.Type).To(Equal("container"))
	g.Expect(root.Name).To(Equal(req.Image))
	repository, digest, _ := strings.Cut(req.Image, "@")
	purl, err := packageurl.FromString(root.PURL)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(purl.Type).To(Equal("oci"))
	g.Expect(purl.Name).To(Equal("image"))
	g.Expect(purl.Version).To(Equal(digest))
	g.Expect(purl.Qualifiers.Map()).To(Equal(map[string]string{"arch": "arm64", "repository_url": repository}))
	value, found := root.property("aquasecurity:trivy:RepoDigest")
	g.Expect(found).To(BeTrue())
	g.Expect(value).To(Equal(req.Image))
	expectNoCache(g, req.TempDir)
}

func TestCreateSBOM_ContextCancelled(t *testing.T) {
	g := NewWithT(t)
	engine := newEngine(t, Options{})
	req := newRequest(t, javaImage(t), linuxAMD64)
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	req.JavaLookup = func(_ context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
		cancel()
		return nil, context.Canceled
	}
	g.Expect(engine.CreateSBOM(cancelled, req)).To(MatchError(context.Canceled))
	expectNothingLeft(g, req)
}

func TestImageArtifact_Platform(t *testing.T) {
	g := NewWithT(t)
	t.Setenv(tempDirEnv, sbomTempDir)
	req := newRequest(t, t.TempDir(), linuxARM64)
	image, err := newImageArtifact(ctx, req, cache.NewMemoryCache(), filepath.Join(t.TempDir(), "view"))
	g.Expect(err).NotTo(HaveOccurred())
	ref, err := image.Inspect(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ref.ImageMetadata.ConfigFile.OS).To(Equal(req.Platform.OS))
	g.Expect(ref.ImageMetadata.ConfigFile.Architecture).To(Equal(req.Platform.Arch))
}

func TestCreateSBOM_SymbolicLinks(t *testing.T) {
	g := NewWithT(t)
	root := alpineImage(t, "v3.20")
	outside := javaImage(t)
	target := filepath.Join(outside, pomJarPath)
	relative, err := filepath.Rel(root, target)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.Symlink(relative, filepath.Join(root, "relative.jar"))).To(Succeed())
	g.Expect(os.Symlink(target, filepath.Join(root, "absolute.jar"))).To(Succeed())
	g.Expect(os.Symlink(outside, filepath.Join(root, "linked-directory"))).To(Succeed())
	g.Expect(os.Symlink(target, filepath.Join(root, "etc", "hostname"))).To(Succeed())

	req := newRequest(t, root, linuxAMD64)
	g.Expect(newEngine(t, Options{}).CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(purlsOf(t, req.Output)).To(Equal([]string{muslPURL}))
}

func TestCreateSBOM_UnreadableFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode 000")
	}
	g := NewWithT(t)
	root := alpineImage(t, "")
	content := javaArchives(t)[pomJarPath]
	writeFiles(t, root, file{"private/closed.jar", content}, file{"unsearchable/closed.jar", content}, file{"unreadable.jar", content})
	closed := filepath.Join(root, "private")
	g.Expect(os.Chmod(closed, 0)).To(Succeed())
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	unsearchable := filepath.Join(root, "unsearchable")
	g.Expect(os.Chmod(unsearchable, 0o400)).To(Succeed())
	t.Cleanup(func() { _ = os.Chmod(unsearchable, 0o700) })
	g.Expect(os.Chmod(filepath.Join(root, "unreadable.jar"), 0)).To(Succeed())

	req := newRequest(t, root, linuxAMD64)
	g.Expect(newEngine(t, Options{}).CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(purlsOf(t, req.Output)).To(Equal([]string{muslPURL}))
}

// Trivy keeps the temp directory of the first SBOM of a process. A
// request with another one fails, and writes to neither.
func TestCreateSBOM_AnotherTempDir(t *testing.T) {
	g := NewWithT(t)
	image := debianImage(t, linuxAMD64)
	engine := newEngine(t, Options{})
	first := newRequest(t, image, linuxAMD64)
	g.Expect(engine.CreateSBOM(ctx, first)).To(Succeed())
	before, err := os.ReadDir(first.TempDir)
	g.Expect(err).ToNot(HaveOccurred())

	second := newRequest(t, image, linuxAMD64)
	second.TempDir = t.TempDir()

	err = engine.CreateSBOM(ctx, second)

	g.Expect(err).To(MatchError(ContainSubstring("the temp directory of the request is " + second.TempDir)))
	g.Expect(err).To(MatchError(ContainSubstring("trivy keeps the one of the first SBOM that this process made, " + first.TempDir)))
	g.Expect(err).To(MatchError(ContainSubstring("a process makes its SBOMs with one temp directory")))
	g.Expect(second.Output).ToNot(BeAnExistingFile())
	entries, err := os.ReadDir(second.TempDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(entries).To(BeEmpty())
	after, err := os.ReadDir(first.TempDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(after).To(HaveLen(len(before)))

	// The temp directory of the first SBOM still works.
	third := newRequest(t, image, linuxAMD64)
	g.Expect(engine.CreateSBOM(ctx, third)).To(Succeed())
}

// The file of an SBOM that was written when the context had ended is
// removed: the caller gave up on it.
func TestWriteSBOM(t *testing.T) {
	report := types.Report{SchemaVersion: 2, ArtifactName: "image", ArtifactType: ftypes.TypeContainerImage}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	tests := []struct {
		name    string
		ctx     context.Context
		wantErr error
	}{
		{name: "a context that goes on", ctx: ctx},
		{name: "a context that has ended", ctx: cancelled, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			path := filepath.Join(t.TempDir(), "sbom.json")

			err := writeSBOM(tt.ctx, path, report, nil)

			if tt.wantErr != nil {
				g.Expect(err).To(MatchError(tt.wantErr))
				g.Expect(path).ToNot(BeAnExistingFile())
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(componentsOf(t, path)).To(BeEmpty())
		})
	}
}

func TestSetOSProperties_PlainRelease(t *testing.T) {
	g := NewWithT(t)
	bom := cdx.NewBOM()
	bom.Components = &[]cdx.Component{{Type: cdx.ComponentTypeOS, Name: "ubuntu", Version: "20.04"}}
	before, err := json.Marshal(bom)
	g.Expect(err).NotTo(HaveOccurred())
	setOSProperties(bom, &ftypes.OS{Family: ftypes.Ubuntu, Name: "20.04"}, nil)
	g.Expect(json.Marshal(bom)).To(Equal(before))
}

// The release of the package repositories of an Alpine image is in its
// SBOM, as a property of the operating system.
func TestCreateSBOM_AlpineRepositories(t *testing.T) {
	tests := []struct {
		name         string
		repositories string
		want         string
	}{
		{name: "the release of the image", repositories: "v3.20", want: "3.20"},
		{name: "a newer release", repositories: "v3.21", want: "3.21"},
		{name: "edge", repositories: "edge", want: "edge"},
		{name: "no repositories"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			req := newRequest(t, alpineImage(t, tt.repositories), linuxAMD64)

			g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())

			var systems []component
			for _, c := range componentsOf(t, req.Output) {
				if c.Type == "operating-system" {
					systems = append(systems, c)
				}
			}
			g.Expect(systems).To(HaveLen(1))
			g.Expect(systems[0].Name).To(Equal("alpine"))
			g.Expect(systems[0].Version).To(Equal("3.20.3"))
			release, found := systems[0].property(alpineReleaseProperty)
			g.Expect(found).To(Equal(tt.want != ""))
			g.Expect(release).To(Equal(tt.want))
			// The properties of Trivy are still there, in their order.
			names := make([]string, 0, len(systems[0].Properties))
			for _, property := range systems[0].Properties {
				names = append(names, property.Name)
			}
			g.Expect(names).To(ContainElement("aquasecurity:trivy:Type"))
			g.Expect(slices.IsSorted(names)).To(BeTrue())
			g.Expect(purlsOf(t, req.Output)).To(ContainElement(muslPURL))
		})
	}
}

// The analyzers that are off, each by its name. An upgrade of Trivy
// compares this list with what disabledAnalyzers in
// pkg/commands/artifact/run.go gives the image command with the sbom
// scanner: the lock files, the apk commands, the secrets, the crypto
// assets, the config files, the license files, the history as a
// Dockerfile, the executables and the RPM archives. The last two of the
// list are not Trivy's: see disabledAnalyzers. An analyzer that Trivy
// adds to one of its groups fails this test, and is then added here or
// left on in disabledAnalyzers.
func TestDisabledAnalyzers(t *testing.T) {
	g := NewWithT(t)

	g.Expect(disabledAnalyzers()).To(ConsistOf(
		// Lock files.
		analyzer.TypeBundler,
		analyzer.TypeNpmPkgLock,
		analyzer.TypeYarn,
		analyzer.TypePnpm,
		analyzer.TypeBun,
		analyzer.TypePip,
		analyzer.TypePipenv,
		analyzer.TypePoetry,
		analyzer.TypeUv,
		analyzer.TypePyLock,
		analyzer.TypeGoMod,
		analyzer.TypePom,
		analyzer.TypeConanLock,
		analyzer.TypeGradleLock,
		analyzer.TypeSbtLock,
		analyzer.TypeCocoaPods,
		analyzer.TypeSwift,
		analyzer.TypePubSpecLock,
		analyzer.TypeMixLock,
		analyzer.TypeCondaEnv,
		analyzer.TypeComposer,
		// What could be installed, secrets and crypto assets.
		analyzer.TypeApkCommand,
		analyzer.TypeSecret,
		analyzer.TypeCrypto,
		// Config files.
		analyzer.TypeAzureARM,
		analyzer.TypeCloudFormation,
		analyzer.TypeDockerfile,
		analyzer.TypeHelm,
		analyzer.TypeKubernetes,
		analyzer.TypeTerraform,
		analyzer.TypeTerraformPlanJSON,
		analyzer.TypeTerraformPlanSnapshot,
		analyzer.TypeYAML,
		analyzer.TypeJSON,
		analyzer.TypeAnsible,
		// License files, the history, executables and RPM archives.
		analyzer.TypeLicenseFile,
		analyzer.TypeHistoryDockerfile,
		analyzer.TypeExecutable,
		analyzer.TypeRpmArchive,
		// Not on Trivy's list.
		analyzer.TypeImageConfigSecret,
		analyzer.TypeJar,
	))
}

// None of Trivy's analyzers of the config of an image is on.
func TestDisabledAnalyzers_ImageConfig(t *testing.T) {
	g := NewWithT(t)

	configAnalyzers, err := analyzer.NewConfigAnalyzerGroup(analyzer.ConfigAnalyzerOptions{
		DisabledAnalyzers: disabledAnalyzers(),
	})

	g.Expect(err).ToNot(HaveOccurred())
	versions := configAnalyzers.AnalyzerVersions()
	g.Expect(versions.Analyzers).To(BeEmpty())
	g.Expect(versions.PostAnalyzers).To(BeEmpty())
	// With no analyzer off, Trivy has the three.
	all, err := analyzer.NewConfigAnalyzerGroup(analyzer.ConfigAnalyzerOptions{})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(all.AnalyzerVersions().Analyzers).To(HaveLen(3))
	g.Expect(all.AnalyzerVersions().Analyzers).To(HaveKey(string(analyzer.TypeImageConfigSecret)))
}

func TestSBOMOption(t *testing.T) {
	g := NewWithT(t)

	option := sbomOption()

	g.Expect(option.LicenseScannerOption.ClassifierConfidenceLevel).To(Equal(flag.LicenseConfidenceLevel.Default))
	g.Expect(option.Parallel).To(Equal(flag.ParallelFlag.Default))
	g.Expect(option.FileChecksum).To(BeTrue())
	g.Expect(option.Offline).To(BeTrue())
	g.Expect(option.DetectionPriority).To(Equal(ftypes.PriorityPrecise))
	g.Expect(option.DisabledAnalyzers).To(Equal(disabledAnalyzers()))
}

func TestCreateSBOM_OutputNotWritable(t *testing.T) {
	g := NewWithT(t)
	image := debianImage(t, linuxAMD64)
	engine := newEngine(t, Options{})
	req := newRequest(t, image, linuxAMD64)
	req.Output = filepath.Join(req.TempDir, "none", "sbom.json")

	err := engine.CreateSBOM(ctx, req)

	g.Expect(err).To(MatchError(ContainSubstring("failed to create the SBOM")))
}

func TestCreateSBOM_MissingTempDir(t *testing.T) {
	g := NewWithT(t)
	req := newRequest(t, t.TempDir(), linuxAMD64)
	req.TempDir = filepath.Join(t.TempDir(), "missing")
	err := newEngine(t, Options{}).CreateSBOM(ctx, req)
	g.Expect(err).To(MatchError(ContainSubstring("failed to create the cache directory")))
	expectNothingLeft(g, req)
}

// The packages of an RPM image are read from a SQLite file. Trivy finds
// none, and says so at debug level only, when the program does not
// register the SQLite driver.
func TestCreateSBOM_RPM(t *testing.T) {
	g := NewWithT(t)
	image := rpmImage(t, rpmDatabase(t, "flux-tool"))
	engine := newEngine(t, Options{})
	req := newRequest(t, image, linuxAMD64)

	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())

	g.Expect(purlsOf(t, req.Output)).To(ContainElement(
		"pkg:rpm/redhat/flux-tool@1.2.3-4.el9?arch=x86_64&distro=redhat-9.4"))
}

func TestCreateSBOM_RPMBuildInfo(t *testing.T) {
	manifest := func(path, sets string) file {
		return file{path, []byte(`{"content_sets":` + sets + `}`)}
	}
	build := func(name, arch string) file {
		return file{"root/buildinfo/" + name, []byte("FROM scratch\nLABEL com.redhat.component=app architecture=" + arch + "\n")}
	}
	const oldManifest = "root/buildinfo/content_manifests/base.json"
	const newManifest = "usr/share/buildinfo/content-sets.json"
	base := manifest(oldManifest, `["z","a",""]`)
	first := build("Dockerfile-base-1-2", "aarch64")
	second := build("Dockerfile-app-1-2", "aarch64")
	db := rpmDatabase(t, "flux-tool", "flux-lib")
	// RPMs can also come from an SBOM shipped in the image.
	pkg := rpmPackage
	pkg.BuildInfo = &ftypes.BuildInfo{ContentSets: []string{"old-set"}}
	embeddedPath := newSBOMDocument(t, ftypes.OS{Family: ftypes.RedHat, Name: "9.4"}, pkg).write(t)
	embedded, err := os.ReadFile(embeddedPath)
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	for _, tt := range []struct {
		name       string
		files      []file
		want       *ftypes.BuildInfo
		runs       int
		unreadable bool
	}{
		{name: "no build information"},
		{name: "empty manifest", files: []file{manifest(newManifest, `[""]`)}},
		{name: "one manifest", files: []file{base}, want: &ftypes.BuildInfo{ContentSets: []string{"a", "z"}}},
		{name: "empty file with a valid manifest", files: []file{base, {newManifest, nil}},
			want: &ftypes.BuildInfo{ContentSets: []string{"a", "z"}}},
		{name: "unreadable manifest", files: []file{base, manifest(newManifest, `["unreadable"]`)}, unreadable: true,
			want: &ftypes.BuildInfo{ContentSets: []string{"a", "z"}}},
		{name: "disjoint sets", files: []file{base, manifest(newManifest, `["b"]`)},
			want: &ftypes.BuildInfo{ContentSets: []string{"a", "b", "z"}}},
		{name: "overlapping sets and matching builds", files: []file{base, manifest(newManifest, `["z","b","b"]`), first, second},
			want: &ftypes.BuildInfo{ContentSets: []string{"a", "b", "z"}, Nvr: "app-1-2", Arch: "aarch64"}, runs: 10},
		{name: "different NVRs", files: []file{base, first, build("Dockerfile-app-1-3", "aarch64")},
			want: &ftypes.BuildInfo{ContentSets: []string{"a", "z"}}},
		{name: "different build architectures", files: []file{first, build("Dockerfile-app-1-2", "x86_64")}},
		{name: "only a Dockerfile", files: []file{first}, want: &ftypes.BuildInfo{Nvr: "app-1-2", Arch: "aarch64"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			root := rpmImage(t, db)
			writeFiles(t, root, file{"app/packages.cdx.json", embedded})
			writeFiles(t, root, tt.files...)
			if tt.unreadable {
				if os.Geteuid() == 0 {
					t.Skip("root can read mode 000")
				}
				g.Expect(os.Chmod(filepath.Join(root, newManifest), 0)).To(Succeed())
			}
			engine := newEngine(t, Options{})
			req := newRequest(t, root, linuxAMD64)
			var previous []byte
			for range max(1, tt.runs) {
				g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
				sbom, err := readSBOM(ctx, req.Output)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(sbom.Packages).To(HaveLen(1))
				packages := sbom.Packages[0].Packages
				g.Expect(packages).To(HaveLen(3))
				for _, pkg := range packages {
					g.Expect(pkg.BuildInfo).To(Equal(tt.want))
				}
				data, err := json.Marshal(componentsOf(t, req.Output))
				g.Expect(err).NotTo(HaveOccurred())
				if previous != nil {
					g.Expect(data).To(Equal(previous))
				}
				previous = data
			}
		})
	}
}

// Trivy logs the error of an analyzer at debug level and goes on. The
// engine fails the SBOM when the error is of a package database.
func TestCreateSBOM_PackageDatabaseErrors(t *testing.T) {
	// The dpkg analyzer cannot hold an entry of more than 128 KiB.
	status := debianPackage("zlib1g", "zlib", zlibVersion, "amd64") +
		"Package: huge\nStatus: install ok installed\nVersion: 1.0\nDescription: " + strings.Repeat("x", 200<<10) + "\n\n"
	tests := []struct {
		name    string
		image   string
		wantErr string
	}{
		{
			name:    "an RPM database that cannot be read",
			image:   rpmImage(t, []byte(strings.Repeat("not a database ", 1024))),
			wantErr: "Analysis error",
		},
		{
			name: "a status file of dpkg that cannot be read",
			image: imageRoot(t,
				file{"etc/debian_version", []byte("13.1\n")},
				file{"var/lib/dpkg/status", []byte(status)},
				file{"app/damaged.jar", []byte("not a zip file")},
			),
			wantErr: `Walk error file_path="var/lib/dpkg/status"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			req := newRequest(t, tt.image, linuxAMD64)

			err := engine.CreateSBOM(ctx, req)

			g.Expect(err).To(MatchError(ContainSubstring("trivy could not read 1 package databases, so the SBOM would lack packages")))
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			expectNothingLeft(g, req)
		})
	}
}

// A file that Trivy cannot parse and that is no package database is
// skipped: the SBOM has the packages of the other files, and the engine
// logs a warning with the path of the file.
func TestCreateSBOM_SkippedFiles(t *testing.T) {
	const skippedMessage = "skipped a file of the image that cannot be parsed, the SBOM lacks its packages"
	pom := file{"META-INF/maven/com.example/flux-lib/pom.properties", []byte("groupId=com.example\nartifactId=flux-lib\nversion=1.0.0\n")}
	many := make([]file, 0, maxSkippedFiles+6)
	many = append(many, file{pomJarPath, newZip(t, pom)})
	for i := range maxSkippedFiles + 5 {
		many = append(many, file{fmt.Sprintf("app/damaged-%02d.jar", i), []byte("not a zip file")})
	}
	tests := []struct {
		name  string
		image string
		// want are the package URLs of the SBOM.
		want []string
		// wantFiles are the files that a warning names, and wantMore the
		// number of files that the last warning counts.
		wantFiles []string
		wantError string
		wantMore  int
	}{
		{
			name: "a Java archive that is no zip file",
			image: imageRoot(t,
				file{"etc/debian_version", []byte("13.1\n")},
				file{"var/lib/dpkg/status", []byte(debianPackage("zlib1g", "zlib", zlibVersion, "amd64"))},
				file{pomJarPath, newZip(t, pom)},
				file{"app/damaged.jar", []byte("not a zip file")}),
			want: []string{
				"pkg:deb/debian/zlib1g@1.3.dfsg%2Breally1.3.1-1?arch=amd64&distro=debian-13.1&epoch=1",
				"pkg:maven/com.example/flux-lib@1.0.0",
			},
			wantFiles: []string{"app/damaged.jar"},
			wantError: "zip: not a valid zip file",
		},
		{
			name: "a Java archive in another that is no zip file",
			image: imageRoot(t,
				file{pomJarPath, newZip(t, pom, file{"BOOT-INF/lib/inner.jar", []byte("not a zip file")})}),
			want: []string{"pkg:maven/com.example/flux-lib@1.0.0"},
			// The path inside the outer archive is all that Trivy logs.
			wantFiles: []string{"BOOT-INF/lib/inner.jar"},
			wantError: "zip: not a valid zip file",
		},
		{
			name: "a language file that cannot be parsed",
			image: imageRoot(t,
				file{pomJarPath, newZip(t, pom)},
				file{"usr/lib/node_modules/broken/package.json", []byte("{not JSON")}),
			want:      []string{"pkg:maven/com.example/flux-lib@1.0.0"},
			wantFiles: []string{""},
			wantError: "usr/lib/node_modules/broken/package.json",
		},
		{
			name:  "more files than a warning is logged for",
			image: imageRoot(t, many...),
			want:  []string{"pkg:maven/com.example/flux-lib@1.0.0"},
			wantFiles: func() []string {
				files := make([]string, 0, maxSkippedFiles)
				for i := range maxSkippedFiles {
					files = append(files, fmt.Sprintf("app/damaged-%02d.jar", i))
				}
				return files
			}(),
			wantError: "zip: not a valid zip file",
			wantMore:  5,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			logger, records := newLog(t)
			engine := newEngine(t, Options{Logger: logger})
			req := newRequest(t, tt.image, linuxAMD64)

			g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())

			g.Expect(purlsOf(t, req.Output)).To(Equal(tt.want))
			var files []string
			more := 0
			for _, record := range records() {
				g.Expect(record.Level).To(Equal("WARN"))
				g.Expect(record.Image).To(Equal(req.Image))
				if record.Msg == skippedMessage {
					files = append(files, record.File)
					g.Expect(record.Error).To(ContainSubstring(tt.wantError))
					continue
				}
				g.Expect(record.Msg).To(Equal("skipped more files of the image that cannot be parsed"))
				more += record.Count
			}
			g.Expect(more).To(Equal(tt.wantMore))
			if tt.wantMore == 0 {
				g.Expect(files).To(ConsistOf(tt.wantFiles))
				return
			}
			// The files are parsed at the same time: which ones are kept
			// is not told, their number is.
			g.Expect(files).To(HaveLen(len(tt.wantFiles)))
		})
	}
}
