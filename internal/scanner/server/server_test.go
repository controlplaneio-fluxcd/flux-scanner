// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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

const (
	hexA = "1789cb9924bd0f2b8f1a4c8f4c1e3c1f6e0d6a3a4c1a2b3c4d5e6f708192a3b4"
	hexB = "88a0bd7f3e80aa11bb22cc33dd44ee55ff66778899aabbccddeeff0011223344"
	hexC = "3f1572c6bb2b00112233445566778899aabbccddeeff00112233445566778899"

	imageA = "docker.io/valkey/valkey@sha256:" + hexA
	imageB = "ghcr.io/nubis-weather/nubis@sha256:" + hexB
	imageC = "registry.k8s.io/agent-sandbox/agent-sandbox-controller@sha256:" + hexC

	day = 24 * time.Hour
)

var (
	linuxArm64 = scanner.Platform{OS: "linux", Arch: "arm64"}
	linuxAmd64 = scanner.Platform{OS: "linux", Arch: "amd64"}
	ctx        = context.Background()
)

// apiError matches an error of the API with a reason and a status.
func apiError(status int, reason string) OmegaMatcher {
	return WithTransform(func(err error) [2]any {
		var apiErr *client.Error
		if !errors.As(err, &apiErr) {
			return [2]any{0, err.Error()}
		}
		return [2]any{apiErr.StatusCode, apiErr.Reason}
	}, Equal([2]any{status, reason}))
}

// put sends an SBOM of the fake engine at its revision.
func put(s *fake.Scanner, key scanner.ImageKey, body []byte) error {
	info := s.Engine.Info()
	return s.Client.PutSBOM(ctx, client.Upload{
		Image: key, Engine: info.Name, Revision: info.SBOMRevision, Size: int64(len(body)),
	}, bytes.NewReader(body))
}

// compress returns content as zstd.
func compress(t *testing.T, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := store.Compress(&buf, bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sbomOf returns an SBOM of the fake engine for an image on linux/arm64
// with the given packages, compressed as a Job uploads it.
func sbomOf(t *testing.T, image string, packages ...fake.Package) []byte {
	t.Helper()
	data, err := json.Marshal(fake.SBOM{Image: image, Platform: linuxArm64, Packages: packages})
	if err != nil {
		t.Fatal(err)
	}
	return compress(t, data)
}

// readOnly takes the write permission from a directory until the test
// ends. The root user writes anyway, so its tests are skipped.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("the root user writes to a read-only directory")
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
}

// blockScans makes every scan of the engine wait in the engine until the
// function it returns is called, and returns a channel that gets a value
// for each scan that has started. The scans are let go when the test ends.
func blockScans(t *testing.T, s *fake.Scanner) (entered chan struct{}, release func()) {
	t.Helper()
	entered = make(chan struct{}, 64)
	gate := make(chan struct{})
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	s.Engine.OnScan(func(context.Context, string, string) error {
		entered <- struct{}{}
		<-gate
		return nil
	})
	return entered, release
}

// sbomFile returns the path of the SBOM of an image at a revision on the
// volume of a scanner, and findingsFile the path of its findings.
func sbomFile(s *fake.Scanner, hex string, revision string) string {
	return filepath.Join(s.Dir, "fake", "sboms", "sha256", hex, "linux-arm64.r"+revision+".json.zst")
}

func findingsFile(s *fake.Scanner, hex string) string {
	return filepath.Join(s.Dir, "fake", "findings", "sha256", hex, "linux-arm64.json.zst")
}

func TestServer_UploadAndFindings(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)

	_, err := s.Client.Findings(ctx, fake.Key(imageA, linuxArm64))
	g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))

	key := s.Upload(imageA, linuxArm64)
	g.Expect(key).To(Equal(scanner.ImageKey{Digest: "sha256:" + hexA, Platform: linuxArm64}))
	g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
	g.Expect(findingsFile(s, hexA)).To(BeARegularFile())

	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(*result).To(Equal(scanner.ScanResult{
		Engine:        "fake",
		EngineVersion: "1.0.0",
		SBOMRevision:  1,
		ScanRevision:  1,
		Database:      fake.DefaultDatabaseBuild,
		Findings:      fake.Findings(imageA, linuxArm64, fake.DefaultAdvisories()),
	}))
	g.Expect(result.Findings).To(HaveLen(3))

	// The same digest on another platform is another image.
	_, err = s.Client.Findings(ctx, fake.Key(imageA, linuxAmd64))
	g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
	amd64 := s.Upload(imageA, linuxAmd64)
	result, err = s.Client.Findings(ctx, amd64)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings[0].PURL).To(Equal("pkg:deb/debian/libfake@2.0.0?arch=amd64"))

	// A Job that never got the answer uploads again: the file is written
	// again and scanned again. What it sends is not what it sent before,
	// since two pulls of an image need not give the same SBOM, and the
	// findings are those of what is stored now.
	second := sbomOf(t, imageA, fake.Packages(imageA, linuxArm64)[1])
	g.Expect(put(s, key, second)).To(Succeed())
	s.Wait()
	g.Expect(os.ReadFile(sbomFile(s, hexA, "1"))).To(Equal(second))
	result, err = s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(1))
	g.Expect(result.Findings[0].ID).To(Equal("GO-2026-0002"))
	g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty(), "no file is left in tmp")
}

// An upload names its engine and its SBOM revision, and one that is not
// the scanner's own is refused: a Job left over from before an upgrade
// cannot store a stale SBOM.
func TestServer_UploadRefused(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		o.MaxUploadSize = 1024
		o.MaxSBOMSize = 4096
	}))
	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(len(sbom)).To(BeNumerically("<", 1024))
	key := fake.Key(imageA, linuxArm64)

	random := make([]byte, 2048)
	_, _ = rand.Read(random)

	tests := []struct {
		name       string
		upload     client.Upload
		body       []byte
		wantStatus int
		wantReason string
		wantText   string
	}{
		{
			name:       "another engine",
			upload:     client.Upload{Image: key, Engine: "grype", Revision: 1},
			body:       sbom,
			wantStatus: http.StatusConflict,
			wantReason: scanner.ReasonEngineMismatch,
			wantText:   `the SBOM is of engine "grype" at revision "1", the scanner takes engine fake at revision 1`,
		},
		{
			name:       "an older revision",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 0},
			body:       sbom,
			wantStatus: http.StatusConflict,
			wantReason: scanner.ReasonEngineMismatch,
		},
		{
			name:       "a newer revision",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 2},
			body:       sbom,
			wantStatus: http.StatusConflict,
			wantReason: scanner.ReasonEngineMismatch,
		},
		{
			name:       "no engine",
			upload:     client.Upload{Image: key, Revision: 1},
			body:       sbom,
			wantStatus: http.StatusBadRequest,
			wantReason: scanner.ReasonInvalidRequest,
			wantText:   "does not name its engine",
		},
		{
			name:       "over the limit of an upload, by its declared size",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 1, Size: 2048},
			body:       random,
			wantStatus: http.StatusRequestEntityTooLarge,
			wantReason: scanner.ReasonTooLarge,
			wantText:   "the upload is over the limit of 1024 bytes",
		},
		{
			name:       "over the limit of what it decompresses to",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 1},
			body:       compress(t, make([]byte, 100_000)),
			wantStatus: http.StatusRequestEntityTooLarge,
			wantReason: scanner.ReasonTooLarge,
			wantText:   "the SBOM decompresses to more than the limit of 4096 bytes",
		},
		{
			name:       "one byte over the limit of what it decompresses to",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 1},
			body:       compress(t, make([]byte, 4097)),
			wantStatus: http.StatusRequestEntityTooLarge,
			wantReason: scanner.ReasonTooLarge,
		},
		{
			name:       "not zstd",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 1},
			body:       []byte(`{"image":"docker.io/valkey/valkey"}`),
			wantStatus: http.StatusBadRequest,
			wantReason: scanner.ReasonInvalidRequest,
			wantText:   "is not an SBOM compressed with zstd",
		},
		{
			name:       "zstd that is cut short",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 1},
			body:       sbom[:len(sbom)/2],
			wantStatus: http.StatusBadRequest,
			wantReason: scanner.ReasonInvalidRequest,
		},
		{
			name:       "zstd of nothing",
			upload:     client.Upload{Image: key, Engine: "fake", Revision: 1},
			body:       compress(t, nil),
			wantStatus: http.StatusBadRequest,
			wantReason: scanner.ReasonInvalidRequest,
			wantText:   "the SBOM is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			err := s.Client.PutSBOM(ctx, tt.upload, bytes.NewReader(tt.body))
			g.Expect(err).To(apiError(tt.wantStatus, tt.wantReason))
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantText)))

			_, err = s.Client.Findings(ctx, key)
			g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound), "nothing is stored")
			g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty(), "no file is left in tmp")
		})
	}

	t.Run("an SBOM at the limit of what it decompresses to is stored", func(t *testing.T) {
		g := NewWithT(t)
		atLimit := scanner.ImageKey{Digest: "sha256:" + hexC, Platform: linuxArm64}
		g.Expect(put(s, atLimit, compress(t, make([]byte, 4096)))).To(Succeed())
		s.Wait()
		// It is not an SBOM of the engine, which is not the server's to know.
		_, err := s.Client.Findings(ctx, atLimit)
		g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
	})
}

// The limit of an upload cuts it off while it is read, also when the
// upload does not say how large it is.
func TestServer_UploadOverLimitWhileRead(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) { o.MaxUploadSize = 1024 }))
	random := make([]byte, 64<<10)
	_, _ = rand.Read(random)

	body := &countingReader{reader: bytes.NewReader(compress(t, random))}
	req := httptest.NewRequest(http.MethodPut, "/v1/sboms/sha256:"+hexA+"/linux/arm64?engine=fake&revision=1", body)
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	s.Server().Handler().ServeHTTP(rec, req)

	g.Expect(rec.Code).To(Equal(http.StatusRequestEntityTooLarge))
	var apiErr scanner.APIError
	g.Expect(json.Unmarshal(rec.Body.Bytes(), &apiErr)).To(Succeed())
	g.Expect(apiErr.Reason).To(Equal(scanner.ReasonTooLarge))
	g.Expect(apiErr.Message).To(Equal("the upload is over the limit of 1024 bytes"))
	g.Expect(body.count).To(BeNumerically("<", 8<<10), "the rest of the upload is not read")
	g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())
	g.Expect(sbomFile(s, hexA, "1")).ToNot(BeAnExistingFile())
}

// countingReader counts the bytes that are read from a reader.
type countingReader struct {
	reader io.Reader
	count  int
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.count += n
	return n, err
}

// A client that goes away in the middle of an upload leaves nothing.
func TestServer_UploadEndsEarly(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())

	body := io.MultiReader(bytes.NewReader(sbom[:10]), failingReader{})
	req := httptest.NewRequest(http.MethodPut, "/v1/sboms/sha256:"+hexA+"/linux/arm64?engine=fake&revision=1", body)
	rec := httptest.NewRecorder()
	s.Server().Handler().ServeHTTP(rec, req)

	g.Expect(rec.Code).To(Equal(http.StatusBadRequest))
	g.Expect(rec.Body.String()).To(ContainSubstring("the upload ended early"))
	g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())
	g.Expect(sbomFile(s, hexA, "1")).ToNot(BeAnExistingFile())
}

// failingReader is a reader that fails.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// A digest and a platform come with the request and become a path.
func TestServer_InvalidPaths(t *testing.T) {
	s := fake.Start(t)
	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		path string
	}{
		{name: "digest without algorithm", path: hexA + "/linux/arm64"},
		{name: "digest in upper case", path: "sha256:" + strings.ToUpper(hexA) + "/linux/arm64"},
		{name: "short digest", path: "sha256:" + hexA[:12] + "/linux/arm64"},
		{name: "digest that leaves the directory", path: "sha256:..%2F..%2F..%2Ftmp/linux/arm64"},
		{name: "dots as the digest", path: "..%2F..%2Fdb/linux/arm64"},
		{name: "os that leaves the directory", path: "sha256:" + hexA + "/..%2F..%2Flinux/arm64"},
		{name: "os in upper case", path: "sha256:" + hexA + "/Linux/arm64"},
		{name: "arch with a dot", path: "sha256:" + hexA + "/linux/arm64.r2"},
		{name: "arch with a dash", path: "sha256:" + hexA + "/linux/arm-v7"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			for _, call := range []struct{ method, url string }{
				{http.MethodPut, s.URL + "/v1/sboms/" + tt.path + "?engine=fake&revision=1"},
				{http.MethodGet, s.URL + "/v1/findings/" + tt.path},
			} {
				req, err := http.NewRequest(call.method, call.url, bytes.NewReader(sbom))
				g.Expect(err).ToNot(HaveOccurred())
				resp, err := http.DefaultClient.Do(req)
				g.Expect(err).ToNot(HaveOccurred())
				body, err := io.ReadAll(resp.Body)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(resp.Body.Close()).To(Succeed())

				g.Expect(resp.StatusCode).To(Equal(http.StatusBadRequest), string(body))
				var apiErr scanner.APIError
				g.Expect(json.Unmarshal(body, &apiErr)).To(Succeed())
				g.Expect(apiErr.Reason).To(Equal(scanner.ReasonInvalidRequest))
			}
			entries, err := os.ReadDir(filepath.Join(s.Dir, "fake", "sboms"))
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(entries).To(BeEmpty())
		})
	}
}

// The engine is told how much the download of a build can write: what
// the volume has left, less the room that is kept for an upload. A build
// of any size then leaves room for an SBOM.
func TestServer_DownloadRoom(t *testing.T) {
	const kept = 1 << 20
	var available atomic.Int64
	withVolume := fake.WithServerOptions(func(o *server.Options) {
		o.MaxUploadSize = kept
		o.VolumeUsage = func() (store.Usage, error) {
			return store.Usage{Capacity: 30 << 30, Available: available.Load()}, nil
		}
	})

	t.Run("a first build and a second", func(t *testing.T) {
		g := NewWithT(t)
		available.Store(10 << 30)
		s := fake.Start(t, withVolume)
		database := s.Engine.FakeDatabase()
		// The first build, with no build in use.
		g.Expect(database.Rooms()).To(Equal([]int64{10<<30 - kept}))

		// A second build, next to the one in use.
		available.Store(5 << 30)
		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
		s.Update()
		g.Expect(database.Rooms()).To(Equal([]int64{10<<30 - kept, 5<<30 - kept}))
		g.Expect(databaseBuild(g, s)).To(Equal("db-2"))

		// A build that is larger than the room: the engine stops, and
		// nothing of the download is left.
		size, err := os.Stat(filepath.Join(s.Dir, "fake", "db", "db-2", "database.json"))
		g.Expect(err).ToNot(HaveOccurred())
		need := size.Size() + size.Size()/4
		available.Store(kept + need)
		many := slices.Repeat(fake.DefaultAdvisories(), 4)
		g.Expect(s.Engine.PublishDatabase("db-3", s.Clock.Now(), many...)).To(Succeed())
		err = s.Server().UpdateDatabases(ctx)
		g.Expect(err).To(MatchError(ContainSubstring("failed to download build db-3: the build has")))
		g.Expect(err).To(MatchError(ContainSubstring(fmt.Sprintf("the volume has room for %d", need))))
		g.Expect(database.Downloads()).To(Equal([]string{"db-1", "db-2", "db-3"}))
		g.Expect(database.Rooms()).To(Equal([]int64{10<<30 - kept, 5<<30 - kept, need}))
		g.Expect(filepath.Join(s.Dir, "fake", "db", "next")).ToNot(BeADirectory())
		g.Expect(databaseBuild(g, s)).To(Equal("db-2"))

		// With room, it is downloaded.
		available.Store(10 << 30)
		s.Update()
		g.Expect(databaseBuild(g, s)).To(Equal("db-3"))
	})

	t.Run("no room for a first build", func(t *testing.T) {
		g := NewWithT(t)
		available.Store(kept)
		s := fake.Start(t, fake.WithoutDatabase(), withVolume)
		g.Expect(s.Engine.PublishDatabase("db-1", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())

		g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(fmt.Sprintf(
			"vulnerability database: update skipped: the volume has %d bytes left, and %d are kept for the uploads",
			kept, kept)))
		g.Expect(s.Engine.FakeDatabase().Downloads()).To(BeEmpty())

		// One byte of room is room: the engine stops at it.
		available.Store(kept + 1)
		g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("the volume has room for 1")))
		g.Expect(s.Engine.FakeDatabase().Rooms()).To(Equal([]int64{1}))
		g.Expect(filepath.Join(s.Dir, "fake", "db", "next")).ToNot(BeADirectory())

		available.Store(10 << 30)
		s.Update()
		g.Expect(databaseBuild(g, s)).To(Equal("db-1"))
	})
}

// Volume full: the scanner refuses new SBOMs and skips the database
// update. It keeps serving what it has.
func TestServer_VolumeFull(t *testing.T) {
	g := NewWithT(t)
	var mu sync.Mutex
	usage := store.Usage{Capacity: 30 << 30, Available: 10 << 30}
	var usageErr error
	setUsage := func(u store.Usage, err error) {
		mu.Lock()
		defer mu.Unlock()
		usage, usageErr = u, err
	}
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		o.VolumeUsage = func() (store.Usage, error) {
			mu.Lock()
			defer mu.Unlock()
			return usage, usageErr
		}
	}))
	keyA := s.Upload(imageA, linuxArm64)

	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Volume).To(Equal(scanner.VolumeStatus{CapacityBytes: 30 << 30, AvailableBytes: 10 << 30}))

	// Less room than the largest upload takes.
	setUsage(store.Usage{Capacity: 30 << 30, Available: server.DefaultMaxUploadSize - 1}, nil)
	sbom, err := fake.CompressedSBOM(imageB, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	err = put(s, fake.Key(imageB, linuxArm64), sbom)
	g.Expect(err).To(apiError(http.StatusInsufficientStorage, scanner.ReasonVolumeFull))
	g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())

	status, err = s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Volume.Full).To(BeTrue())
	g.Expect(status.Ready).To(BeTrue())
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))

	// A database update needs room for a second build, which is taken to
	// be a quarter larger than the one in use, next to the room that is
	// kept for an upload.
	size, err := os.Stat(filepath.Join(s.Dir, "fake", "db", "db-1", "database.json"))
	g.Expect(err).ToNot(HaveOccurred())
	need := size.Size() + size.Size()/4
	setUsage(store.Usage{Capacity: 30 << 30, Available: server.DefaultMaxUploadSize + need - 1}, nil)
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
	g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(fmt.Sprintf(
		"vulnerability database: update skipped: the volume has %d bytes left, %d are kept for the uploads and a second build needs %d",
		server.DefaultMaxUploadSize+need-1, int64(server.DefaultMaxUploadSize), need)))
	status, err = s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.Build).To(Equal(fake.DefaultDatabaseBuild))
	g.Expect(status.Database.Error).To(ContainSubstring("update skipped"))
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{fake.DefaultDatabaseBuild}), "nothing is downloaded")
	result, err = s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal(fake.DefaultDatabaseBuild))

	// With room again, both work.
	setUsage(store.Usage{Capacity: 30 << 30, Available: 10 << 30}, nil)
	s.Update()
	g.Expect(put(s, fake.Key(imageB, linuxArm64), sbom)).To(Succeed())
	s.Wait()
	status, err = s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.Build).To(Equal("db-2"))
	g.Expect(status.Database.Error).To(BeEmpty())
	g.Expect(status.Volume.Full).To(BeFalse())

	// A volume that cannot be asked is an error of the scanner.
	setUsage(store.Usage{}, errors.New("statfs failed"))
	err = put(s, fake.Key(imageB, linuxArm64), sbom)
	g.Expect(err).To(apiError(http.StatusInternalServerError, scanner.ReasonInternal))
	_, err = s.Client.Status(ctx)
	g.Expect(err).To(apiError(http.StatusInternalServerError, scanner.ReasonInternal))
	g.Expect(s.Engine.PublishDatabase("db-3", s.Clock.Now())).To(Succeed())
	g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("statfs failed")))

	// A write that finds the volume full is answered as a full volume.
	setUsage(store.Usage{}, syscall.ENOSPC)
	err = put(s, fake.Key(imageB, linuxArm64), sbom)
	g.Expect(err).To(apiError(http.StatusInsufficientStorage, scanner.ReasonVolumeFull))
}

func TestServer_Status(t *testing.T) {
	t.Run("of a scanner that is ready", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)

		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Engine).To(Equal("fake"))
		g.Expect(status.EngineVersion).To(Equal("1.0.0"))
		g.Expect(status.SBOMRevision).To(Equal(1))
		g.Expect(status.KnownExploited).To(BeTrue())
		g.Expect(status.Ready).To(BeTrue())
		g.Expect(status.JavaIndex).To(BeNil())
		g.Expect(status.Database.Downloaded).To(BeTrue())
		g.Expect(status.Database.Build).To(Equal(fake.DefaultDatabaseBuild))
		g.Expect(*status.Database.Built).To(BeTemporally("==", s.Clock.Now().Add(-time.Hour)))
		g.Expect(status.Database.AgeSeconds).To(Equal(int64(3600)))
		g.Expect(status.Database.TooOld).To(BeFalse())
		g.Expect(status.Database.Error).To(BeEmpty())
		g.Expect(status.Volume.CapacityBytes).To(BeNumerically(">", 0))
		g.Expect(status.Volume.AvailableBytes).To(BeNumerically(">", 0))
	})

	t.Run("of a scanner without a database", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithoutDatabase())

		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Ready).To(BeFalse())
		g.Expect(status.Database).To(Equal(scanner.DatabaseStatus{}))

		// The publisher cannot be reached.
		g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("no database build is published")))
		status, err = s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Ready).To(BeFalse())
		g.Expect(status.Database.Downloaded).To(BeFalse())
		g.Expect(status.Database.Error).To(Equal("failed to find the newest build: no database build is published"))

		g.Expect(s.Engine.PublishDatabase("db-1", s.Clock.Now().Add(-2*day))).To(Succeed())
		s.Update()
		status, err = s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Ready).To(BeTrue())
		g.Expect(status.Database.Build).To(Equal("db-1"))
		g.Expect(status.Database.AgeSeconds).To(Equal(int64(2 * 24 * 3600)))
		g.Expect(status.Database.Error).To(BeEmpty())
	})

	t.Run("of an engine with a Java index", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithJavaIndex(), fake.WithoutDatabase())

		// The vulnerability database alone does not make the scanner
		// ready: a Job would meet a scanner without an index.
		g.Expect(s.Engine.PublishDatabase("db-1", s.Clock.Now())).To(Succeed())
		g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("Java index: failed to find the newest build")))
		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Database.Downloaded).To(BeTrue())
		g.Expect(status.JavaIndex.Downloaded).To(BeFalse())
		g.Expect(status.JavaIndex.Error).ToNot(BeEmpty())
		g.Expect(status.Ready).To(BeFalse())

		// The index has no maximum age.
		g.Expect(s.Engine.PublishJavaIndex("java-1", s.Clock.Now().Add(-90*day), nil)).To(Succeed())
		s.Update()
		status, err = s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Ready).To(BeTrue())
		g.Expect(status.JavaIndex.Build).To(Equal("java-1"))
		g.Expect(status.JavaIndex.TooOld).To(BeFalse())
		g.Expect(filepath.Join(s.Dir, "fake", "java-db", "java-1", "database.json")).To(BeARegularFile())
	})
}

// After a database update every SBOM is rescanned and its findings file
// is written again with the new build. The old build is removed.
func TestServer_DatabaseUpdate(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	keyB := s.Upload(imageB, linuxArm64)
	db := filepath.Join(s.Dir, "fake", "db")

	// Nothing new: nothing is downloaded.
	s.Update()
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1"}))

	advisories := []fake.Advisory{
		{Package: "valkey", ID: "CVE-2026-0010", Severity: fluxcdv1.SeverityMedium, State: scanner.FixStateFixed, Fix: []string{"9.0.0"}},
	}
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), advisories...)).To(Succeed())
	s.Update()

	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.Build).To(Equal("db-2"))
	g.Expect(status.Database.AgeSeconds).To(BeZero())

	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-2"))
	g.Expect(result.Findings).To(Equal(fake.Findings(imageA, linuxArm64, advisories)))
	g.Expect(result.Findings).To(HaveLen(1))
	// The findings of an image with none are written again too.
	result, err = s.Client.Findings(ctx, keyB)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-2"))
	g.Expect(result.Findings).To(BeEmpty())

	g.Expect(os.Readlink(filepath.Join(db, "current"))).To(Equal("db-2"))
	g.Expect(filepath.Join(db, "db-1")).ToNot(BeADirectory(), "the old build is removed")
	g.Expect(filepath.Join(db, "next")).ToNot(BeADirectory())
	g.Expect(s.Engine.FakeDatabase().Closed()).To(ContainElement(filepath.Join(db, "db-1")),
		"the engine is told to let go of the old build")
}

// A failed update changes nothing: the build in use stays in use.
func TestServer_DatabaseUpdateFails(t *testing.T) {
	tests := []struct {
		name    string
		fail    func(db *fake.Database)
		wantErr string
	}{
		{
			name:    "the publisher cannot be reached",
			fail:    func(db *fake.Database) { db.FailLatest(errors.New("listing: connection refused")) },
			wantErr: "failed to find the newest build: listing: connection refused",
		},
		{
			name:    "the download breaks off",
			fail:    func(db *fake.Database) { db.FailDownload(errors.New("unexpected EOF")) },
			wantErr: "failed to download build db-2: unexpected EOF",
		},
		{
			name:    "the new build does not verify",
			fail:    func(db *fake.Database) { db.FailCheck(errors.New("checksum mismatch")) },
			wantErr: "build db-2 failed its check: checksum mismatch",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			s := fake.Start(t)
			keyA := s.Upload(imageA, linuxArm64)
			db := filepath.Join(s.Dir, "fake", "db")
			g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
			tt.fail(s.Engine.FakeDatabase())

			err := s.Server().UpdateDatabases(ctx)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))

			status, err := s.Client.Status(ctx)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(status.Ready).To(BeTrue())
			g.Expect(status.Database.Build).To(Equal("db-1"))
			g.Expect(status.Database.Error).To(ContainSubstring(tt.wantErr))
			g.Expect(os.Readlink(filepath.Join(db, "current"))).To(Equal("db-1"))
			g.Expect(filepath.Join(db, "next")).ToNot(BeADirectory(), "the half-made build is removed")
			g.Expect(filepath.Join(db, "db-2")).ToNot(BeADirectory())

			// Scanning goes on with the old build.
			keyB := s.Upload(imageB, linuxArm64)
			for _, key := range []scanner.ImageKey{keyA, keyB} {
				result, err := s.Client.Findings(ctx, key)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(result.Database).To(Equal("db-1"))
			}

			// The next check works.
			s.Engine.FakeDatabase().FailLatest(nil)
			s.Engine.FakeDatabase().FailDownload(nil)
			s.Engine.FakeDatabase().FailCheck(nil)
			s.Update()
			status, err = s.Client.Status(ctx)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(status.Database.Build).To(Equal("db-2"))
			g.Expect(status.Database.Error).To(BeEmpty())
		})
	}
}

// Past the maximum age scanning stops. What was scanned before is still
// served, and a new build starts the scans again.
func TestServer_DatabaseTooOld(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)

	// The database is one hour old at start, and the limit is five days.
	s.Clock.Advance(5*day - 2*time.Hour)
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.TooOld).To(BeFalse())
	g.Expect(status.Ready).To(BeTrue())

	s.Clock.Advance(2 * time.Hour)
	status, err = s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.TooOld).To(BeTrue())
	g.Expect(status.Database.Downloaded).To(BeTrue())
	g.Expect(status.Ready).To(BeFalse())

	// An SBOM is still stored, since it is costly to make. It is not scanned.
	var scans atomic.Int32
	s.Engine.OnScan(func(context.Context, string, string) error {
		scans.Add(1)
		return nil
	})
	keyB := s.Upload(imageB, linuxArm64)
	g.Expect(sbomFile(s, hexB, "1")).To(BeARegularFile())
	_, err = s.Client.Findings(ctx, keyB)
	g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
	g.Expect(err).To(MatchError(ContainSubstring("the vulnerability database is too old to scan with")))
	s.Wait()
	g.Expect(scans.Load()).To(BeZero())

	// The findings made before are served.
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-1"))

	// A restart does not scan with the old database either.
	s.Restart()
	g.Expect(scans.Load()).To(BeZero())
	status, err = s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.TooOld).To(BeTrue())

	// A build that is too old when it is published changes nothing.
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now().Add(-5*day-30*time.Minute))).To(Succeed())
	s.Update()
	g.Expect(scans.Load()).To(BeZero())

	g.Expect(s.Engine.PublishDatabase("db-3", s.Clock.Now().Add(-time.Hour))).To(Succeed())
	s.Update()
	g.Expect(scans.Load()).To(Equal(int32(2)))
	for _, key := range []scanner.ImageKey{keyA, keyB} {
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Database).To(Equal("db-3"))
	}
	status, err = s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
}

// An SBOM that arrives before the first database is downloaded is stored,
// and scanned once the database is there.
func TestServer_UploadBeforeDatabase(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithoutDatabase())

	key := s.Upload(imageA, linuxArm64)
	_, err := s.Client.Findings(ctx, key)
	g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
	g.Expect(err).To(MatchError(ContainSubstring("once the vulnerability database is downloaded")))

	g.Expect(s.Engine.PublishDatabase("db-1", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	s.Update()
	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))
}

// After a restart during a rescan the scanner rescans every SBOM whose
// findings name an older build, and no other.
func TestServer_RestartDuringRescan(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	keyB := s.Upload(imageB, linuxArm64)
	keyC := s.Upload(imageC, linuxArm64)

	// The pod is killed after the switch, when one of the three SBOMs is
	// rescanned: the scans of the two others never happen.
	killed := errors.New("killed")
	s.Engine.OnScan(func(_ context.Context, sbomPath, _ string) error {
		data, err := os.ReadFile(sbomPath)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), imageA) {
			return nil
		}
		return killed
	})
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
	s.Update()
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-2"))
	for _, key := range []scanner.ImageKey{keyB, keyC} {
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Database).To(Equal("db-1"), "the findings of the old build are served meanwhile")
	}

	var scanned []string
	var mu sync.Mutex
	s.Engine.OnScan(func(_ context.Context, sbomPath, databaseDir string) error {
		data, err := os.ReadFile(sbomPath)
		if err != nil {
			return err
		}
		var sbom fake.SBOM
		if err := json.Unmarshal(data, &sbom); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		scanned = append(scanned, sbom.Image+" "+filepath.Base(databaseDir))
		return nil
	})
	s.Restart()

	g.Expect(scanned).To(ConsistOf(imageB+" db-2", imageC+" db-2"))
	for _, key := range []scanner.ImageKey{keyA, keyB, keyC} {
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Database).To(Equal("db-2"))
	}

	// A restart with nothing to do scans nothing.
	scanned = nil
	s.Restart()
	g.Expect(scanned).To(BeEmpty())
}

// What a kill leaves on the volume is removed at the next start.
func TestServer_RestartAfterKill(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	root := filepath.Join(s.Dir, "fake")

	// Killed between the write to tmp/ and the rename, during an upload.
	g.Expect(os.WriteFile(filepath.Join(root, "tmp", "upload"), []byte("half an SBOM"), 0o644)).To(Succeed())
	// Killed during the download of a database build.
	g.Expect(os.MkdirAll(filepath.Join(root, "db", "next"), 0o755)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(root, "db", "next", "database.json"), []byte(`{"built":`), 0o644)).To(Succeed())
	// Killed between the two renames of the switch.
	g.Expect(os.MkdirAll(filepath.Join(root, "db", "db-2"), 0o755)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(root, "db", "db-2", "database.json"), []byte(`{}`), 0o644)).To(Succeed())

	s.Restart()

	g.Expect(os.ReadDir(filepath.Join(root, "tmp"))).To(BeEmpty())
	entries, err := os.ReadDir(filepath.Join(root, "db"))
	g.Expect(err).ToNot(HaveOccurred())
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	g.Expect(names).To(ConsistOf("current", "db-1"))
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal("db-1"))
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))
}

// A database on the volume that fails the engine's check at start is
// removed and downloaded again.
func TestServer_DamagedDatabaseAtStart(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	file := filepath.Join(s.Dir, "fake", "db", "db-1", "database.json")
	g.Expect(os.WriteFile(file, []byte(`{"built":`), 0o644)).To(Succeed())

	s.Restart()

	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeFalse())
	g.Expect(status.Database.Downloaded).To(BeFalse())
	g.Expect(status.Database.Error).To(ContainSubstring("build db-1 failed its check and was removed"))
	g.Expect(filepath.Join(s.Dir, "fake", "db", "db-1")).ToNot(BeADirectory())
	// The findings that were made with it are still served.
	_, err = s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())

	s.Update()
	status, err = s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal("db-1"))
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1", "db-1"}))
}

// A new version of the engine rescans every SBOM, as a new database
// does, so stored findings are never published under a version that did
// not make them.
func TestServer_EngineUpgrade(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	keyB := s.Upload(imageB, linuxArm64)

	info := s.Engine.Info()
	info.Version = "1.1.0"
	s.Engine.SetInfo(info)
	s.Restart()

	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.EngineVersion).To(Equal("1.1.0"))
	for _, key := range []scanner.ImageKey{keyA, keyB} {
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.EngineVersion).To(Equal("1.1.0"))
		g.Expect(result.SBOMRevision).To(Equal(1))
		g.Expect(result.Database).To(Equal("db-1"))
	}
}

// Changing only the scan revision rescans the stored SBOM at startup.
func TestServer_ScanRevision(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	key := s.Upload(imageA, linuxArm64)
	sbom, err := os.ReadFile(sbomFile(s, hexA, "1"))
	g.Expect(err).ToNot(HaveOccurred())

	// A findings file from before the scanner recorded its scan revision.
	const legacy = `{"engine":"fake","engineVersion":"1.0.0","sbomRevision":1,"database":"db-1","findings":[]}`
	g.Expect(os.WriteFile(findingsFile(s, hexA), compress(t, []byte(legacy)), 0o644)).To(Succeed())
	result, err := s.Store().ReadFindings(key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.ScanRevision).To(BeZero())

	var scans atomic.Int32
	s.Engine.OnScan(func(context.Context, string, string) error {
		scans.Add(1)
		return nil
	})
	info := s.Engine.Info()
	for _, restart := range []struct {
		revision int
		scans    int32
	}{
		{1, 1}, // Legacy findings are stale.
		{2, 1}, // Only the scan revision changed.
		{2, 0}, // The stored findings are current.
	} {
		info.ScanRevision = restart.revision
		s.Engine.SetInfo(info)
		s.Restart()

		g.Expect(scans.Swap(0)).To(Equal(restart.scans))
		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.ScanRevision).To(Equal(restart.revision))
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.ScanRevision).To(Equal(restart.revision))
		g.Expect(result.Findings).To(Equal(fake.Findings(imageA, linuxArm64, fake.DefaultAdvisories())))
		g.Expect(os.ReadFile(sbomFile(s, hexA, "1"))).To(Equal(sbom))
	}
}

// When the SBOM revision is raised, an old SBOM and its findings stay in
// use until the new SBOM of that image arrives: the new SBOM is stored,
// it is scanned, its findings replace the old ones, and only then is the
// old SBOM removed.
func TestServer_SBOMRevisionRaised(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	old, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())

	info := s.Engine.Info()
	info.Version, info.SBOMRevision = "2.0.0", 2
	s.Engine.SetInfo(info)
	s.Restart()

	// The old SBOM is scanned by the new engine and stays in use.
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.SBOMRevision).To(Equal(2))
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.SBOMRevision).To(Equal(1), "the controller sees that the image needs a new SBOM")
	g.Expect(result.EngineVersion).To(Equal("2.0.0"))
	g.Expect(result.Findings).To(HaveLen(3))

	// A Job of the old scanner image is refused.
	err = s.Client.PutSBOM(ctx, client.Upload{Image: keyA, Engine: "fake", Revision: 1}, bytes.NewReader(old))
	g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonEngineMismatch))

	// The new SBOM arrives while its scan cannot run: the old SBOM and
	// its findings are still there.
	failed := errors.New("no memory")
	s.Engine.OnScan(func(context.Context, string, string) error { return failed })
	s.Upload(imageA, linuxArm64)
	g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
	g.Expect(sbomFile(s, hexA, "2")).To(BeARegularFile())
	result, err = s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.SBOMRevision).To(Equal(1))

	// Once the new SBOM is scanned, its findings replace the old ones
	// and the old SBOM goes.
	s.Engine.OnScan(nil)
	s.Upload(imageA, linuxArm64)
	result, err = s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.SBOMRevision).To(Equal(2))
	g.Expect(sbomFile(s, hexA, "1")).ToNot(BeAnExistingFile())
	g.Expect(sbomFile(s, hexA, "2")).To(BeARegularFile())
}

// A findings file that does not decompress or parse is treated as
// missing and the SBOM is rescanned.
func TestServer_DamagedFindings(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	g.Expect(os.WriteFile(findingsFile(s, hexA), []byte("not zstd"), 0o644)).To(Succeed())

	_, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
	s.Wait()

	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))

	// The same at a restart, with no request for the findings.
	g.Expect(os.WriteFile(findingsFile(s, hexA), []byte("not zstd"), 0o644)).To(Succeed())
	s.Restart()
	result, err = s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))
}

// An SBOM that does not decompress or parse is treated as missing and
// the image gets a new SBOM Job.
func TestServer_DamagedSBOM(t *testing.T) {
	tests := []struct {
		name    string
		content func(t *testing.T) []byte
	}{
		{name: "does not decompress", content: func(*testing.T) []byte { return []byte("not zstd") }},
		{name: "does not parse", content: func(t *testing.T) []byte { return compress(t, []byte("not an SBOM")) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			s := fake.Start(t)
			keyA := s.Upload(imageA, linuxArm64)
			keyB := s.Upload(imageB, linuxArm64)
			g.Expect(os.WriteFile(sbomFile(s, hexA, "1"), tt.content(t), 0o644)).To(Succeed())

			// The damage is found when the SBOM is next scanned.
			g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
			s.Update()

			_, err := s.Client.Findings(ctx, keyA)
			g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
			g.Expect(sbomFile(s, hexA, "1")).ToNot(BeAnExistingFile())
			g.Expect(findingsFile(s, hexA)).ToNot(BeAnExistingFile())
			result, err := s.Client.Findings(ctx, keyB)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(result.Database).To(Equal("db-2"))

			// The new SBOM of the Job is scanned as any other.
			s.Upload(imageA, linuxArm64)
			result, err = s.Client.Findings(ctx, keyA)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(result.Findings).To(HaveLen(3))
		})
	}
}

// A scan that fails is reported for its image, with the engine's error.
func TestServer_ScanFails(t *testing.T) {
	t.Run("the engine fails", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		s.Engine.OnScan(func(context.Context, string, string) error {
			return errors.New("signal: segmentation fault")
		})

		key := s.Upload(imageA, linuxArm64)
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanFailed))
		g.Expect(err).To(MatchError(ContainSubstring("signal: segmentation fault")))
		g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile(), "the SBOM is kept")
		g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())

		// The other images are not affected, and the next database
		// update tries the image again.
		s.Engine.OnScan(nil)
		s.Upload(imageB, linuxArm64)
		_, err = s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanFailed))
		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
		s.Update()
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Database).To(Equal("db-2"))
	})

	t.Run("the failure of a removed image is forgotten", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		s.Engine.OnScan(func(context.Context, string, string) error { return errors.New("failed") })
		key := s.Upload(imageA, linuxArm64)
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanFailed))

		s.Clock.Advance(31 * day)
		g.Expect(s.Client.SetImagesInUse(ctx, nil)).To(Equal(1))
		_, err = s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))

		// The same image comes back while the database is too old: it
		// waits for its scan, it has not failed.
		s.Upload(imageA, linuxArm64)
		_, err = s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
	})

	t.Run("the engine returns a finding that is not valid", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithoutDatabase())
		g.Expect(s.Engine.PublishDatabase("db-1", s.Clock.Now(),
			fake.Advisory{Package: "libfake", ID: "CVE-2026-0001", Severity: "negligible", State: "affected"},
		)).To(Succeed())
		s.Update()

		key := s.Upload(imageA, linuxArm64)
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanFailed))
		g.Expect(err).To(MatchError(ContainSubstring(`finding 0 of the engine is not valid: severity "negligible" is not known`)))
		g.Expect(findingsFile(s, hexA)).ToNot(BeAnExistingFile())
	})
}

// The SBOM of an image that no pod runs any more is removed after the
// retention period, with its findings.
func TestServer_Retention(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		// The database of this test never gets too old.
		o.DatabaseMaxAge = 1000 * day
	}))
	keyA := s.Upload(imageA, linuxArm64)
	keyB := s.Upload(imageB, linuxArm64)
	keyC := s.Upload(imageC, linuxArm64)
	never := scanner.ImageKey{Digest: "sha256:" + strings.Repeat("0", 64), Platform: linuxArm64}

	// Nothing is removed before the first list after a start, however
	// long the scanner was down or the controller silent.
	s.Clock.Advance(90 * day)
	s.Restart()
	for _, key := range []scanner.ImageKey{keyA, keyB, keyC} {
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
	}

	// The first list keeps what it names. An image it names that has no
	// SBOM is not an error. What it does not name was last in use more
	// than the period ago.
	removed, err := s.Client.SetImagesInUse(ctx, []scanner.ImageKey{keyA, keyB, keyB, never})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(removed).To(Equal(1))
	_, err = s.Client.Findings(ctx, keyC)
	g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
	g.Expect(sbomFile(s, hexC, "1")).ToNot(BeAnExistingFile())
	g.Expect(findingsFile(s, hexC)).ToNot(BeAnExistingFile())

	// B leaves the cluster. It is kept for the period.
	s.Clock.Advance(29 * day)
	g.Expect(s.Client.SetImagesInUse(ctx, []scanner.ImageKey{keyA})).To(BeZero())
	_, err = s.Client.Findings(ctx, keyB)
	g.Expect(err).ToNot(HaveOccurred())

	// The time is on the file, so a restart does not start the period again.
	s.Restart()
	s.Clock.Advance(2 * day)
	g.Expect(s.Client.SetImagesInUse(ctx, []scanner.ImageKey{keyA})).To(Equal(1))
	_, err = s.Client.Findings(ctx, keyB)
	g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
	_, err = s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())

	// An image that comes back within the period is kept.
	s.Clock.Advance(20 * day)
	g.Expect(s.Client.SetImagesInUse(ctx, nil)).To(BeZero())
	s.Clock.Advance(20 * day)
	g.Expect(s.Client.SetImagesInUse(ctx, []scanner.ImageKey{keyA})).To(BeZero())
	s.Clock.Advance(20 * day)
	g.Expect(s.Client.SetImagesInUse(ctx, nil)).To(BeZero())
	_, err = s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
}

func TestServer_ImagesInUse_Invalid(t *testing.T) {
	s := fake.Start(t)
	s.Upload(imageA, linuxArm64)
	// A list that is taken removes the SBOM, which no list has named
	// for the retention period.
	s.Clock.Advance(31 * day)

	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantText   string
	}{
		{name: "not JSON", body: "images", wantStatus: http.StatusBadRequest, wantText: "the body cannot be read"},
		{name: "another shape", body: `{"images":"all"}`, wantStatus: http.StatusBadRequest, wantText: "the body cannot be read"},
		{name: "an unknown field", body: `{"images":[],"retention":"1s"}`, wantStatus: http.StatusBadRequest, wantText: "unknown field"},
		// A body without the list is not the list of a cluster that
		// runs nothing.
		{name: "no list", body: `{}`, wantStatus: http.StatusBadRequest, wantText: "the body has no list of images"},
		{name: "a list that is null", body: `{"images":null}`, wantStatus: http.StatusBadRequest, wantText: "the body has no list of images"},
		{name: "a body that is null", body: `null`, wantStatus: http.StatusBadRequest, wantText: "the body has no list of images"},
		{
			name:       "a digest that is not valid",
			body:       `{"images":[{"digest":"sha256:` + hexA + `","os":"linux","arch":"arm64"},{"digest":"../../db","os":"linux","arch":"arm64"}]}`,
			wantStatus: http.StatusBadRequest,
			wantText:   "image 1: digest is not a sha256 or sha512 digest",
		},
		{
			name:       "a platform that is not valid",
			body:       `{"images":[{"digest":"sha256:` + hexA + `","os":"linux","arch":"../arm64"}]}`,
			wantStatus: http.StatusBadRequest,
			wantText:   "image 0: architecture",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			req, err := http.NewRequest(http.MethodPut, s.URL+"/v1/images", strings.NewReader(tt.body))
			g.Expect(err).ToNot(HaveOccurred())
			resp, err := http.DefaultClient.Do(req)
			g.Expect(err).ToNot(HaveOccurred())
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			g.Expect(err).ToNot(HaveOccurred())

			g.Expect(resp.StatusCode).To(Equal(tt.wantStatus))
			g.Expect(resp.Header.Get("Content-Type")).To(Equal("application/json"))
			g.Expect(string(body)).To(ContainSubstring(tt.wantText))
			g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
		})
	}

	t.Run("an empty list is a list", func(t *testing.T) {
		g := NewWithT(t)
		status, answer := request(t, http.MethodPut, s.URL+"/v1/images", `{"images":[]}`)
		g.Expect(status).To(Equal(http.StatusOK), answer)
		g.Expect(answer).To(MatchJSON(`{"removed":1}`))
		g.Expect(sbomFile(s, hexA, "1")).ToNot(BeAnExistingFile())
	})
}

func TestServer_JavaLookups(t *testing.T) {
	t.Run("an engine without an index does not offer them", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)

		_, err := s.Client.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(imageA)}})
		g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonNotSupported))
		g.Expect(filepath.Join(s.Dir, "fake", "java-db")).ToNot(BeADirectory(), "the engine carries nothing for it")
	})

	t.Run("an index that is not downloaded cannot answer", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithJavaIndex(), fake.WithoutDatabase())

		_, err := s.Client.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(imageA)}})
		g.Expect(err).To(apiError(http.StatusServiceUnavailable, scanner.ReasonDatabaseNotReady))
	})

	t.Run("a batch gets one answer per query, in order", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithJavaIndex())
		zipkin := scanner.JavaAnswer{GroupID: "io.zipkin", ArtifactID: "zipkin-server", Version: "3.4.1"}
		g.Expect(s.Engine.PublishJavaIndex("java-2", s.Clock.Now(), map[string]scanner.JavaAnswer{
			fake.JarSHA1(imageA): zipkin,
		})).To(Succeed())
		s.Update()

		answers, err := s.Client.LookupJava(ctx, []scanner.JavaQuery{
			{SHA1: fake.JarSHA1(imageB)},
			{SHA1: fake.JarSHA1(imageA)},
			{ArtifactID: "zipkin-server", Version: "3.4.1"},
			{GroupID: "io.zipkin", ArtifactID: "zipkin-server"},
			{GroupID: "io.zipkin", ArtifactID: "zipkin-lens"},
		})
		g.Expect(err).ToNot(HaveOccurred())
		found := zipkin
		found.Found = true
		g.Expect(answers).To(Equal([]scanner.JavaAnswer{
			{},
			found,
			found,
			{Found: true, GroupID: "io.zipkin", ArtifactID: "zipkin-server"},
			{},
		}))

		g.Expect(s.Client.LookupJava(ctx, nil)).To(BeEmpty())

		// The index is switched as the vulnerability database is.
		index := filepath.Join(s.Dir, "fake", "java-db")
		g.Expect(os.Readlink(filepath.Join(index, "current"))).To(Equal("java-2"))
		g.Expect(filepath.Join(index, "java-1")).ToNot(BeADirectory())
		g.Expect(s.Engine.FakeJavaIndex().Closed()).To(ContainElement(filepath.Join(index, "java-1")))
	})

	t.Run("a body that is not a batch is refused", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithJavaIndex())

		resp, err := http.Post(s.URL+"/v1/java/lookups", "application/json", strings.NewReader(`{"queries":{}}`))
		g.Expect(err).ToNot(HaveOccurred())
		defer resp.Body.Close()
		g.Expect(resp.StatusCode).To(Equal(http.StatusBadRequest))
	})

	t.Run("an index that cannot be read is an error of the scanner", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithJavaIndex())
		file := filepath.Join(s.Dir, "fake", "java-db", "java-1", "database.json")
		g.Expect(os.WriteFile(file, []byte("{"), 0o644)).To(Succeed())

		_, err := s.Client.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(imageA)}})
		g.Expect(err).To(apiError(http.StatusInternalServerError, scanner.ReasonInternal))
	})
}

// The number of scans that run at once is bounded.
func TestServer_ScanConcurrency(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) { o.ScanConcurrency = 2 }))

	var mu sync.Mutex
	running, highest := 0, 0
	entered := make(chan struct{}, 16)
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	s.Engine.OnScan(func(context.Context, string, string) error {
		mu.Lock()
		running++
		highest = max(highest, running)
		mu.Unlock()
		entered <- struct{}{}
		<-gate
		mu.Lock()
		running--
		mu.Unlock()
		return nil
	})

	keys := make([]scanner.ImageKey, 0, 8)
	for i := range 8 {
		image := "docker.io/valkey/valkey@sha256:" + strings.Repeat(string(rune('a'+i%6)), 62) + "0" + string(rune('0'+i))
		sbom, err := fake.CompressedSBOM(image, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(put(s, fake.Key(image, linuxArm64), sbom)).To(Succeed(), "an upload does not wait for its scan")
		keys = append(keys, fake.Key(image, linuxArm64))
	}

	// Two scans hold the two slots. The six others wait for one.
	<-entered
	<-entered
	for _, key := range keys {
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(HaveOccurred())
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
	}
	release()
	s.Wait()

	g.Expect(highest).To(Equal(2))
	for _, key := range keys {
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(3))
	}
}

// Scans that run during a switch finish on the old build, which is
// deleted once no scan reads it. Their findings never replace the ones
// of the new build.
func TestServer_SwitchDuringScan(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	oldDir := filepath.Join(s.Dir, "fake", "db", "db-1")

	entered := make(chan string, 16)
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	s.Engine.OnScan(func(_ context.Context, _, databaseDir string) error {
		entered <- filepath.Base(databaseDir)
		if filepath.Base(databaseDir) == "db-1" {
			<-gate
		}
		return nil
	})
	sbom, err := fake.CompressedSBOM(imageB, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	keyB := fake.Key(imageB, linuxArm64)
	g.Expect(put(s, keyB, sbom)).To(Succeed())
	g.Expect(<-entered).To(Equal("db-1"))

	// The update switches while the scan of B reads the old build.
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	updated := make(chan error, 1)
	go func() { updated <- s.Server().UpdateDatabases(ctx) }()
	g.Eventually(func() (string, error) {
		status, err := s.Client.Status(ctx)
		if err != nil {
			return "", err
		}
		return status.Database.Build, nil
	}).Should(Equal("db-2"))

	// The old build is on disk for as long as the scan reads it, and
	// the update is not done before that scan has ended and its image
	// was scanned again.
	g.Expect(filepath.Join(oldDir, "database.json")).To(BeARegularFile())
	g.Expect(updated).ToNot(Receive())
	release()
	g.Expect(<-updated).ToNot(HaveOccurred())
	s.Wait()
	g.Expect(entered).To(HaveLen(2), "each image is scanned once with the new build")
	g.Expect(<-entered).To(Equal("db-2"))
	g.Expect(<-entered).To(Equal("db-2"))

	g.Expect(oldDir).ToNot(BeADirectory())
	g.Expect(s.Engine.FakeDatabase().Closed()).To(ContainElement(oldDir))
	for _, key := range []scanner.ImageKey{keyA, keyB} {
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Database).To(Equal("db-2"))
		g.Expect(result.Findings).To(HaveLen(3))
	}
}

// Run checks for a newer build at once and then at every interval.
func TestServer_Run(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(engine.PublishDatabase("db-1", time.Now())).To(Succeed())
	st, err := store.Open(filepath.Join(dir, "volume"), "fake")
	g.Expect(err).ToNot(HaveOccurred())
	defer st.Close()

	srv, err := server.New(server.Options{Engine: engine, Store: st, DatabaseCheckInterval: time.Hour})
	g.Expect(err).ToNot(HaveOccurred())
	ticks := make(chan time.Time)
	var interval time.Duration
	stopped := false
	srv.SetTicks(func(d time.Duration) (<-chan time.Time, func()) {
		interval = d
		return ticks, func() { stopped = true }
	})

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Run(runCtx) }()

	// Run takes a tick only between two checks, so each send returns
	// once the check before it is done.
	ticks <- time.Now()
	g.Expect(engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1"}), "the first check is made at once")
	g.Expect(os.Readlink(filepath.Join(st.Dir(), "db", "current"))).To(Equal("db-1"))

	g.Expect(engine.PublishDatabase("db-2", time.Now())).To(Succeed())
	ticks <- time.Now()
	ticks <- time.Now()
	g.Expect(engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1", "db-2"}))

	// A check that fails does not end the loop.
	engine.FakeDatabase().FailLatest(errors.New("connection refused"))
	ticks <- time.Now()
	engine.FakeDatabase().FailLatest(nil)
	g.Expect(engine.PublishDatabase("db-3", time.Now())).To(Succeed())
	ticks <- time.Now()
	ticks <- time.Now()
	g.Expect(engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1", "db-2", "db-3"}))

	cancel()
	g.Expect(<-done).ToNot(HaveOccurred())
	g.Expect(interval).To(Equal(time.Hour))
	g.Expect(stopped).To(BeTrue())
}

func TestServer_ListenAndServe(t *testing.T) {
	newServer := func(t *testing.T) *server.Server {
		t.Helper()
		dir := t.TempDir()
		engine := fake.NewEngine(filepath.Join(dir, "source"))
		if err := engine.PublishDatabase("db-1", time.Now(), fake.DefaultAdvisories()...); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(filepath.Join(dir, "volume"), "fake")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		srv, err := server.New(server.Options{Engine: engine, Store: st})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}

	// The API has no authentication.
	for _, addr := range []string{":9090", "0.0.0.0:9090", "10.0.0.1:9090", "[::]:9090", "localhost:9090", "flux-scanner:9090"} {
		t.Run("refuses to listen on "+addr, func(t *testing.T) {
			g := NewWithT(t)
			srv := newServer(t)
			g.Expect(srv.ListenAndServe(ctx, addr)).To(MatchError(ContainSubstring("is not a loopback address")))
		})
	}

	t.Run("refuses an address that is not one", func(t *testing.T) {
		g := NewWithT(t)
		srv := newServer(t)
		g.Expect(srv.ListenAndServe(ctx, "127.0.0.1")).To(MatchError(ContainSubstring("is not valid")))
	})

	t.Run("reports a port that is taken", func(t *testing.T) {
		g := NewWithT(t)
		srv := newServer(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		g.Expect(err).ToNot(HaveOccurred())
		defer listener.Close()
		g.Expect(srv.ListenAndServe(ctx, listener.Addr().String())).ToNot(Succeed())
	})

	t.Run("listens on a loopback address until it is stopped", func(t *testing.T) {
		g := NewWithT(t)
		srv := newServer(t)
		runCtx, cancel := context.WithCancel(ctx)
		cancel()
		g.Expect(srv.ListenAndServe(runCtx, "127.0.0.1:0")).To(Succeed())
	})

	t.Run("serves the API and keeps the database up to date", func(t *testing.T) {
		g := NewWithT(t)
		srv := newServer(t)
		listener, err := net.Listen("tcp", "[::1]:0")
		if err != nil {
			listener, err = net.Listen("tcp", "127.0.0.1:0")
		}
		g.Expect(err).ToNot(HaveOccurred())
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- srv.Serve(runCtx, listener) }()

		c, err := client.New("http://"+listener.Addr().String(), nil)
		g.Expect(err).ToNot(HaveOccurred())
		g.Eventually(func() (bool, error) {
			status, err := c.Status(ctx)
			if err != nil {
				return false, err
			}
			return status.Ready, nil
		}).Should(BeTrue())

		sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())
		key := fake.Key(imageA, linuxArm64)
		g.Expect(c.PutSBOM(ctx, client.Upload{Image: key, Engine: "fake", Revision: 1}, bytes.NewReader(sbom))).To(Succeed())
		g.Expect(srv.Wait(ctx)).To(Succeed())
		result, err := c.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(3))

		cancel()
		g.Expect(<-done).ToNot(HaveOccurred())
		_, err = c.Status(ctx)
		g.Expect(err).To(HaveOccurred(), "the API is closed")
	})
}

// The default limits of an upload are the ones that the comment of the
// package states.
func TestDefaultLimits(t *testing.T) {
	g := NewWithT(t)

	g.Expect(server.DefaultMaxUploadSize).To(Equal(64 << 20))
	g.Expect(server.DefaultMaxSBOMSize).To(Equal(128 << 20))
}

func TestNew(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir, "fake")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	engine := fake.NewEngine(filepath.Join(dir, "source"))

	tests := []struct {
		name    string
		options func(o *server.Options)
		info    scanner.EngineInfo
		wantErr string
	}{
		{name: "the defaults", options: func(*server.Options) {}},
		{name: "no engine", options: func(o *server.Options) { o.Engine = nil }, wantErr: "an engine is required"},
		{name: "no store", options: func(o *server.Options) { o.Store = nil }, wantErr: "a store is required"},
		{name: "a negative limit", options: func(o *server.Options) { o.MaxUploadSize = -1 }, wantErr: "is negative"},
		{name: "a negative concurrency", options: func(o *server.Options) { o.ScanConcurrency = -1 }, wantErr: "is negative"},
		{
			name:    "an engine without a version",
			options: func(*server.Options) {},
			info:    scanner.EngineInfo{Name: "fake", SBOMRevision: 1},
			wantErr: `engine "fake" has no name or no version`,
		},
		{
			name:    "an engine without an SBOM revision",
			options: func(*server.Options) {},
			info:    scanner.EngineInfo{Name: "fake", Version: "1.0.0"},
			wantErr: "engine fake: SBOM revision 0 is not between 1 and 999999999",
		},
		{
			// The store reads back names with at most nine digits.
			name:    "an engine with an SBOM revision that no file can be named after",
			options: func(*server.Options) {},
			info:    scanner.EngineInfo{Name: "fake", Version: "1.0.0", SBOMRevision: 1_000_000_000},
			wantErr: "engine fake: SBOM revision 1000000000 is not between 1 and 999999999",
		},
		{
			name:    "the highest SBOM revision",
			options: func(*server.Options) {},
			info:    scanner.EngineInfo{Name: "fake", Version: "1.0.0", SBOMRevision: store.MaxSBOMRevision},
		},
		{name: "a negative scan timeout", options: func(o *server.Options) { o.ScanTimeout = -1 }, wantErr: "is negative"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			engine.SetInfo(scanner.EngineInfo{Name: "fake", Version: "1.0.0", SBOMRevision: 1})
			if tt.info != (scanner.EngineInfo{}) {
				engine.SetInfo(tt.info)
			}
			options := server.Options{Engine: engine, Store: st}
			tt.options(&options)

			srv, err := server.New(options)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			srv.Close()
		})
	}
}

// Wait ends when its context does, also while a scan runs.
func TestServer_Wait(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	entered := make(chan struct{})
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	s.Engine.OnScan(func(context.Context, string, string) error {
		close(entered)
		<-gate
		return nil
	})
	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(put(s, fake.Key(imageA, linuxArm64), sbom)).To(Succeed())
	<-entered

	waitCtx, cancel := context.WithCancel(ctx)
	cancel()
	g.Expect(s.Server().Wait(waitCtx)).To(MatchError(context.Canceled))
	release()
	g.Expect(s.Server().Wait(ctx)).To(Succeed())
}

// The routes take the methods of the documentation only.
func TestServer_Routes(t *testing.T) {
	s := fake.Start(t)
	tests := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/v1/status", http.StatusOK},
		{http.MethodPost, "/v1/status", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/sboms/sha256:" + hexA + "/linux/arm64", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/v1/findings/sha256:" + hexA + "/linux/arm64", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/images", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/java/lookups", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/findings/sha256:" + hexA, http.StatusNotFound},
		{http.MethodGet, "/v1/findings/sha256:" + hexA + "/linux/arm64/v8", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/healthz", http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			g := NewWithT(t)
			req, err := http.NewRequest(tt.method, s.URL+tt.path, nil)
			g.Expect(err).ToNot(HaveOccurred())
			resp, err := http.DefaultClient.Do(req)
			g.Expect(err).ToNot(HaveOccurred())
			defer resp.Body.Close()
			g.Expect(resp.StatusCode).To(Equal(tt.want))
		})
	}
}
