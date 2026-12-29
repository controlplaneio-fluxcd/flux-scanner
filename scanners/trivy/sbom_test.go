// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/sbomcmd"
)

// newRequest returns the request for the SBOM of an image, with the temp
// directory of the test run and a file of its own for the SBOM.
func newRequest(t *testing.T, image string, platform scanner.Platform) scanner.SBOMRequest {
	t.Helper()
	return scanner.SBOMRequest{
		Image:       image,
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
	registry := newRegistry(t)
	single := registry.push(t, "debian", debianImage(t, linuxAMD64))
	platforms := imageIndex(t, debianImage(t, linuxAMD64), debianImage(t, linuxARM64))
	index := registry.pushIndex(t, "debian", platforms)
	nested := registry.pushIndex(t, "debian", mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: platforms}))

	const (
		zlibAMD64 = "pkg:deb/debian/zlib1g@1.3.dfsg%2Breally1.3.1-1?arch=amd64&distro=debian-13.1&epoch=1"
		zlibARM64 = "pkg:deb/debian/zlib1g@1.3.dfsg%2Breally1.3.1-1?arch=arm64&distro=debian-13.1&epoch=1"
		fluxARM64 = "pkg:deb/debian/libflux1@2.4.0-1?arch=arm64&distro=debian-13.1"
		widget    = "pkg:golang/example.com/flux/widget@v1.2.0"
	)
	tests := []struct {
		name     string
		image    string
		platform scanner.Platform
		want     []string
		wantNot  []string
	}{
		{
			name:     "an image",
			image:    single,
			platform: linuxAMD64,
			want:     []string{zlibAMD64, widget},
			wantNot:  []string{fluxARM64},
		},
		{
			name:     "the amd64 image of an index",
			image:    index,
			platform: linuxAMD64,
			want:     []string{zlibAMD64, widget},
			wantNot:  []string{zlibARM64, fluxARM64},
		},
		{
			name:     "the arm64 image of an index",
			image:    index,
			platform: linuxARM64,
			want:     []string{zlibARM64, fluxARM64, widget},
			wantNot:  []string{zlibAMD64},
		},
		{
			// The image that the size check of the sbom command counted.
			name:     "the arm64 image of an index in an index",
			image:    nested,
			platform: linuxARM64,
			want:     []string{zlibARM64, fluxARM64, widget},
			wantNot:  []string{zlibAMD64},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			req := newRequest(t, tt.image, tt.platform)

			g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())

			purls := purlsOf(t, req.Output)
			g.Expect(purls).To(ContainElements(tt.want))
			for _, purl := range tt.wantNot {
				g.Expect(purls).ToNot(ContainElement(purl))
			}
			// The cache of the layers is gone. What is left in the temp
			// directory is the directory that Trivy keeps for the process.
			expectNoCache(g, req.TempDir)
			kept, err := filepath.Glob(filepath.Join(req.TempDir, "trivy-*"))
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(kept).To(HaveLen(1))
			g.Expect(os.Getenv(tempDirEnv)).To(Equal(req.TempDir))
		})
	}
}

// Trivy keeps the temp directory of the first SBOM of a process. A
// request with another one fails, and writes to neither.
func TestCreateSBOM_AnotherTempDir(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	image := registry.push(t, "debian", debianImage(t, linuxAMD64))
	engine := newEngine(t, Options{})
	first := newRequest(t, image, linuxAMD64)
	g.Expect(engine.CreateSBOM(ctx, first)).To(Succeed())
	before, err := os.ReadDir(first.TempDir)
	g.Expect(err).ToNot(HaveOccurred())

	second := newRequest(t, image, linuxAMD64)
	second.TempDir = t.TempDir()
	// The registry is not asked for an image that cannot be read.
	asked := false
	registry.watch(func(*http.Request) { asked = true })

	err = engine.CreateSBOM(ctx, second)

	g.Expect(err).To(MatchError(ContainSubstring("the temp directory of the request is " + second.TempDir)))
	g.Expect(err).To(MatchError(ContainSubstring("trivy keeps the one of the first SBOM that this process made, " + first.TempDir)))
	g.Expect(err).To(MatchError(ContainSubstring("a process makes its SBOMs with one temp directory")))
	g.Expect(asked).To(BeFalse())
	g.Expect(second.Output).ToNot(BeAnExistingFile())
	entries, err := os.ReadDir(second.TempDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(entries).To(BeEmpty())
	after, err := os.ReadDir(first.TempDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(after).To(HaveLen(len(before)))

	// The temp directory of the first SBOM still works.
	registry.watch(nil)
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

// The release of the package repositories of an Alpine image is in its
// SBOM, as a property of the operating system.
func TestCreateSBOM_AlpineRepositories(t *testing.T) {
	registry := newRegistry(t)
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
			req := newRequest(t, registry.push(t, "alpine", alpineImage(t, tt.repositories)), linuxAMD64)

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
	g.Expect(option.DetectionPriority).To(Equal(ftypes.PriorityPrecise))
	g.Expect(option.DisabledAnalyzers).To(Equal(disabledAnalyzers()))
}

func TestCreateSBOM_Credentials(t *testing.T) {
	registry := newRegistry(t)
	image := registry.push(t, "private/debian", debianImage(t, linuxAMD64))
	registry.requireLogin("scanner", "secret")
	var mu sync.Mutex
	var agents []string
	registry.watch(func(req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		agents = append(agents, req.UserAgent())
	})

	tests := []struct {
		name    string
		auth    scanner.RegistryAuth
		wantErr string
	}{
		{
			name: "the credentials of the request",
			auth: scanner.RegistryAuth{Username: "scanner", Password: "secret"},
		},
		{
			name:    "no credentials",
			wantErr: "UNAUTHORIZED",
		},
		{
			name:    "a wrong password",
			auth:    scanner.RegistryAuth{Username: "scanner", Password: "guess"},
			wantErr: "UNAUTHORIZED",
		},
		{
			name:    "a token that the registry does not take",
			auth:    scanner.RegistryAuth{RegistryToken: "token"},
			wantErr: "UNAUTHORIZED",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			req := newRequest(t, image, linuxAMD64)
			req.Auth = tt.auth

			err := engine.CreateSBOM(ctx, req)

			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				expectNothingLeft(g, req)
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(purlsOf(t, req.Output)).ToNot(BeEmpty())
		})
	}

	g := NewWithT(t)
	mu.Lock()
	defer mu.Unlock()
	g.Expect(agents).ToNot(BeEmpty())
	g.Expect(agents).To(HaveEach(HavePrefix("fluxcd-scanner/" + VERSION + " ")))
}

func TestCreateSBOM_RegistryTLS(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	img := alpineImage(t, "v3.20")
	image := registry.push(t, "alpine", img)
	manifest, err := img.Manifest()
	g.Expect(err).NotTo(HaveOccurred())
	var layerReads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v2/alpine/blobs/"+manifest.Layers[0].Digest.String() {
			layerReads.Add(1)
		}
		registry.routes.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	req := newRequest(t, strings.Replace(image, registry.host, server.Listener.Addr().String(), 1), linuxAMD64)
	engine := newEngine(t, Options{})
	g.Expect(engine.CreateSBOM(ctx, req)).NotTo(Succeed())
	req.Transport, err = scanner.NewTransport(&scanner.TLSConfig{CA: testTLSMaterial(t, server).CA}, nil)
	g.Expect(err).NotTo(HaveOccurred())
	t.Cleanup(req.Transport.CloseIdleConnections)
	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(purlsOf(t, req.Output)).To(ContainElement(muslPURL))

	t.Run("authenticated CONNECT", func(t *testing.T) {
		g := NewWithT(t)
		const host, user, password = "mirror.example.com", "proxy-user", "proxy:p@ssword"
		proxy := fake.ConnectProxy(t, server, user, password)
		req := newRequest(t, strings.Replace(image, registry.host, host, 1), linuxAMD64)
		req.Transport, err = scanner.NewTransport(&scanner.TLSConfig{CA: testTLSMaterial(t, server).CA},
			&scanner.ProxyConfig{Address: proxy, Username: user, Password: password})
		g.Expect(err).NotTo(HaveOccurred())
		t.Cleanup(req.Transport.CloseIdleConnections)
		req.Transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != strings.TrimPrefix(proxy, "http://") {
				t.Errorf("direct dial to %s", addr)
				return nil, fmt.Errorf("unexpected dial to %s", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		layerReads.Store(0)
		g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
		g.Expect(layerReads.Load()).To(BeNumerically(">", 0))
		g.Expect(purlsOf(t, req.Output)).To(ContainElement(muslPURL))
	})
}

func TestCreateSBOM_ContextCancelled(t *testing.T) {
	tests := []struct {
		name string
		// when says which request to the registry ends the context.
		// Empty means that it has ended before the call.
		when string
	}{
		{name: "before the call"},
		{name: "while the manifest is read", when: "/manifests/"},
		{name: "while the layers are read", when: "/blobs/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			registry := newRegistry(t)
			image := registry.push(t, "debian", debianImage(t, linuxAMD64))
			engine := newEngine(t, Options{})
			req := newRequest(t, image, linuxAMD64)

			cancelled, cancel := context.WithCancel(ctx)
			defer cancel()
			if tt.when == "" {
				cancel()
			}
			registry.watch(func(r *http.Request) {
				if tt.when != "" && strings.Contains(r.URL.Path, tt.when) {
					cancel()
				}
			})

			err := engine.CreateSBOM(cancelled, req)

			g.Expect(err).To(MatchError(context.Canceled))
			expectNothingLeft(g, req)
		})
	}
}

// Both reads deliver the same partial tar header. Only the short HTTP
// response is a registry failure; the complete but damaged layer is not.
func TestRun_TruncatedLayer(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	layer, err := newLayer(t, file{"app/version", []byte("1.0")}).Uncompressed()
	g.Expect(err).NotTo(HaveOccurred())
	raw, err := io.ReadAll(layer)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(layer.Close()).To(Succeed())
	header := raw[:32]
	whole := static.NewLayer(raw, v1types.OCIUncompressedLayer)
	short := static.NewLayer(header, v1types.OCIUncompressedLayer)
	image := registry.push(t, "demo", newImage(t, linuxAMD64, whole))
	damaged := registry.push(t, "demo", newImage(t, linuxAMD64, short))
	digest, err := whole.Digest()
	g.Expect(err).NotTo(HaveOccurred())
	registry.routes.HandleFunc("GET /v2/demo/blobs/"+digest.String(), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
		_, _ = w.Write(header)
	})

	for _, tt := range []struct {
		name  string
		image string
		code  scanner.ExitCode
	}{
		{"transfer cut short", image, scanner.ExitRegistryError},
		{"archive cut short", damaged, scanner.ExitSBOMFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			path := filepath.Join(t.TempDir(), "termination-log")
			code := sbomcmd.Run(t.Context(), newEngine(t, Options{}), VERSION, []string{
				"--image", tt.image, "--platform", linuxAMD64.String(), "--temp-dir", sbomTempDir,
				"--upload-url", "http://" + registry.host, "--termination-message-path", path,
			})
			data, err := os.ReadFile(path)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(code).To(Equal(int(tt.code)), string(data))
			g.Expect(string(data)).To(ContainSubstring(io.ErrUnexpectedEOF.Error()))
		})
	}
}

func TestCreateSBOM_NotAnImage(t *testing.T) {
	registry := newRegistry(t)
	chart := registry.push(t, "charts/app",
		mutate.ConfigMediaType(newImage(t, linuxAMD64, newLayer(t, file{"Chart.yaml", []byte("name: app\n")})),
			"application/vnd.cncf.helm.config.v1+json"))
	image := registry.push(t, "debian", debianImage(t, linuxAMD64))
	repository, digest, _ := strings.Cut(image, "@")

	tests := []struct {
		name    string
		image   string
		tempDir string
		wantErr string
	}{
		{
			name:    "an artifact that is no image",
			image:   chart,
			wantErr: "is not a container image",
		},
		{
			name:    "a tag",
			image:   repository + ":latest",
			wantErr: "is not a repository with a digest",
		},
		{
			name:    "an image that the registry does not have",
			image:   repository + "@sha256:" + strings.Repeat("0", 64),
			wantErr: "failed to read the manifest",
		},
		{
			name:    "a temp directory that is missing",
			image:   repository + "@" + digest,
			tempDir: filepath.Join(t.TempDir(), "none"),
			wantErr: "failed to create the cache directory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine := newEngine(t, Options{})
			req := newRequest(t, tt.image, linuxAMD64)
			if tt.tempDir != "" {
				req.TempDir = tt.tempDir
			}

			err := engine.CreateSBOM(ctx, req)

			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(req.Output).ToNot(BeAnExistingFile())
		})
	}
}

func TestCreateSBOM_OutputNotWritable(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	image := registry.push(t, "debian", debianImage(t, linuxAMD64))
	engine := newEngine(t, Options{})
	req := newRequest(t, image, linuxAMD64)
	req.Output = filepath.Join(req.TempDir, "none", "sbom.json")

	err := engine.CreateSBOM(ctx, req)

	g.Expect(err).To(MatchError(ContainSubstring("failed to create the SBOM")))
}

// The packages of an RPM image are read from a SQLite file. Trivy finds
// none, and says so at debug level only, when the program does not
// register the SQLite driver.
func TestCreateSBOM_RPM(t *testing.T) {
	g := NewWithT(t)
	registry := newRegistry(t)
	image := registry.push(t, "redhat", rpmImage(t, rpmDatabase(t)))
	engine := newEngine(t, Options{})
	req := newRequest(t, image, linuxAMD64)

	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())

	g.Expect(purlsOf(t, req.Output)).To(ContainElement(
		"pkg:rpm/redhat/flux-tool@1.2.3-4.el9?arch=x86_64&distro=redhat-9.4"))
}

// Trivy logs the error of an analyzer at debug level and goes on. The
// engine fails the SBOM when the error is of a package database.
func TestCreateSBOM_PackageDatabaseErrors(t *testing.T) {
	registry := newRegistry(t)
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
			image:   registry.push(t, "damaged-rpm", rpmImage(t, []byte(strings.Repeat("not a database ", 1024)))),
			wantErr: "Analysis error",
		},
		{
			name: "a status file of dpkg that cannot be read",
			image: registry.push(t, "damaged-dpkg", newImage(t, linuxAMD64, newLayer(t,
				file{"etc/debian_version", []byte("13.1\n")},
				file{"var/lib/dpkg/status", []byte(status)},
				// A file that is skipped does not hide the error.
				file{"app/damaged.jar", []byte("not a zip file")},
			))),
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
	registry := newRegistry(t)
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
			image: registry.push(t, "damaged-jar", newImage(t, linuxAMD64, newLayer(t,
				file{"etc/debian_version", []byte("13.1\n")},
				file{"var/lib/dpkg/status", []byte(debianPackage("zlib1g", "zlib", zlibVersion, "amd64"))},
				file{pomJarPath, newZip(t, pom)},
				file{"app/damaged.jar", []byte("not a zip file")}))),
			want: []string{
				"pkg:deb/debian/zlib1g@1.3.dfsg%2Breally1.3.1-1?arch=amd64&distro=debian-13.1&epoch=1",
				"pkg:maven/com.example/flux-lib@1.0.0",
			},
			wantFiles: []string{"app/damaged.jar"},
			wantError: "zip: not a valid zip file",
		},
		{
			name: "a Java archive in another that is no zip file",
			image: registry.push(t, "damaged-nested-jar", newImage(t, linuxAMD64, newLayer(t,
				file{pomJarPath, newZip(t, pom, file{"BOOT-INF/lib/inner.jar", []byte("not a zip file")})}))),
			want: []string{"pkg:maven/com.example/flux-lib@1.0.0"},
			// The path inside the outer archive is all that Trivy logs.
			wantFiles: []string{"BOOT-INF/lib/inner.jar"},
			wantError: "zip: not a valid zip file",
		},
		{
			name: "a language file that cannot be parsed",
			image: registry.push(t, "damaged-python", newImage(t, linuxAMD64, newLayer(t,
				file{pomJarPath, newZip(t, pom)},
				file{"usr/lib/node_modules/broken/package.json", []byte("{not JSON")}))),
			want:      []string{"pkg:maven/com.example/flux-lib@1.0.0"},
			wantFiles: []string{""},
			wantError: "usr/lib/node_modules/broken/package.json",
		},
		{
			name:  "more files than a warning is logged for",
			image: registry.push(t, "many-damaged-jars", newImage(t, linuxAMD64, newLayer(t, many...))),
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

func TestRepositoryName(t *testing.T) {
	tests := []struct {
		image string
		want  string
	}{
		{image: "ghcr.io/fluxcd/source-controller", want: "ghcr.io/fluxcd/source-controller"},
		{image: "docker.io/library/alpine", want: "alpine"},
		{image: "alpine", want: "alpine"},
		{image: "valkey/valkey", want: "valkey/valkey"},
		{image: "127.0.0.1:5000/app", want: "127.0.0.1:5000/app"},
	}
	for _, tt := range tests {
		t.Run(tt.image, func(t *testing.T) {
			g := NewWithT(t)
			ref, err := name.ParseReference(tt.image)
			g.Expect(err).ToNot(HaveOccurred())

			g.Expect(repositoryName(ref)).To(Equal(tt.want))
		})
	}
}
