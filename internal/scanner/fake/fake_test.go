// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package fake_test

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

const (
	valkey = "docker.io/valkey/valkey@sha256:1789cb9924bd0f2b8f1a4c8f4c1e3c1f6e0d6a3a4c1a2b3c4d5e6f708192a3b4"
	nubis  = "ghcr.io/nubis-weather/nubis@sha256:88a0bd7f3e80aa11bb22cc33dd44ee55ff66778899aabbccddeeff0011223344"
)

var (
	linuxArm64 = scanner.Platform{OS: "linux", Arch: "arm64"}
	ctx        = context.Background()
)

// The SBOM and the findings of an image depend on its reference only.
func TestPackages(t *testing.T) {
	tests := []struct {
		name        string
		image       string
		wantName    string
		wantVersion string
	}{
		{name: "by digest", image: valkey, wantName: "valkey", wantVersion: "1.0.17"},
		{name: "another image", image: nubis, wantName: "nubis", wantVersion: "1.0.88"},
		{
			name:        "with a tag and a digest",
			image:       "ghcr.io/home-assistant/home-assistant:2026.12@sha256:3f1572c6bb2b00112233445566778899aabbccddeeff00112233445566778899",
			wantName:    "home-assistant",
			wantVersion: "1.0.3f",
		},
		{name: "by tag only", image: "localhost:5000/team/app:v1", wantName: "app", wantVersion: "1.0.0"},
		{name: "no repository", image: "", wantName: "image", wantVersion: "1.0.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			packages := fake.Packages(tt.image, linuxArm64)
			g.Expect(packages).To(HaveLen(3))
			g.Expect(packages[0].PURL).To(Equal("pkg:deb/debian/libfake@2.0.0?arch=arm64"))
			g.Expect(packages[1].Location).To(Equal("usr/local/bin/" + tt.wantName))
			g.Expect(packages[2].Name).To(Equal(tt.wantName))
			g.Expect(packages[2].Version).To(Equal(tt.wantVersion))
			g.Expect(fake.Packages(tt.image, linuxArm64)).To(Equal(packages))

			findings := fake.Findings(tt.image, linuxArm64, fake.DefaultAdvisories())
			g.Expect(findings).To(HaveLen(3))
			for _, finding := range findings {
				g.Expect(finding.Validate()).To(Succeed())
			}
			g.Expect(findings[0].ID).To(Equal("CVE-2026-0001"))
			g.Expect(findings[0].KEV).To(BeTrue())
			g.Expect(findings[1].Aliases).To(Equal([]string{"CVE-2026-0002"}))
			g.Expect(fake.Findings(tt.image, linuxArm64, nil)).To(BeEmpty())
		})
	}
}

func TestKey(t *testing.T) {
	g := NewWithT(t)
	key := fake.Key(valkey, linuxArm64)
	g.Expect(key.Validate()).To(Succeed())
	g.Expect(key.Digest).To(Equal("sha256:1789cb9924bd0f2b8f1a4c8f4c1e3c1f6e0d6a3a4c1a2b3c4d5e6f708192a3b4"))
	g.Expect(fake.Key("docker.io/valkey/valkey:9", linuxArm64).Validate()).ToNot(Succeed())
}

// The engine as the sbom command and the server use it.
func TestEngine(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.NewEngine(filepath.Join(dir, "source"))
	g.Expect(engine.Info()).To(Equal(scanner.EngineInfo{
		Name: "fake", Version: "1.0.0", SBOMRevision: 1, ScanRevision: 1, KnownExploited: true,
	}))
	var _ scanner.Engine = engine
	_, hasIndex := any(engine).(scanner.JavaIndexer)
	g.Expect(hasIndex).To(BeFalse(), "the engine carries nothing for Java unless it is asked to")

	// The database.
	database := engine.Database()
	_, err := database.Latest(ctx)
	g.Expect(err).To(MatchError("no database build is published"))
	built := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	g.Expect(engine.PublishDatabase("../db", built)).ToNot(Succeed())
	g.Expect(engine.PublishDatabase("db-1", built, fake.DefaultAdvisories()...)).To(Succeed())
	g.Expect(database.Latest(ctx)).To(Equal("db-1"))
	dbDir := filepath.Join(dir, "db")
	g.Expect(os.Mkdir(dbDir, 0o755)).To(Succeed())
	_, err = database.Check(ctx, dbDir)
	g.Expect(err).To(HaveOccurred(), "an empty directory is not a database")
	g.Expect(database.Download(ctx, "db-0", dbDir, math.MaxInt64)).ToNot(Succeed())
	// A build that is larger than the room for it is not written.
	g.Expect(database.Download(ctx, "db-1", dbDir, 16)).To(MatchError(MatchRegexp(
		`^the build has \d+ bytes and the volume has room for 16$`)))
	g.Expect(os.ReadDir(dbDir)).To(BeEmpty())
	g.Expect(database.Download(ctx, "db-1", dbDir, math.MaxInt64)).To(Succeed())
	g.Expect(database.Check(ctx, dbDir)).To(BeTemporally("==", built))
	g.Expect(database.Close(dbDir)).To(Succeed())
	g.Expect(engine.FakeDatabase().Downloads()).To(Equal([]string{"db-0", "db-1", "db-1"}))
	g.Expect(engine.FakeDatabase().Rooms()).To(Equal([]int64{math.MaxInt64, 16, math.MaxInt64}))
	g.Expect(engine.FakeDatabase().Closed()).To(Equal([]string{dbDir}))

	// The SBOM and the scan.
	sbomPath := filepath.Join(dir, "sbom.json")
	req := scanner.SBOMRequest{Image: valkey, Platform: linuxArm64, TempDir: dir, Output: sbomPath}
	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
	scanned, err := engine.Scan(ctx, sbomPath, dbDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(scanned).To(Equal(scanner.EngineScan{Findings: fake.Findings(valkey, linuxArm64, fake.DefaultAdvisories())}))

	// A distribution that the engine has no advisories for.
	engine.SetUnsupportedOS("gentoo 2.17")
	scanned, err = engine.Scan(ctx, sbomPath, dbDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(scanned.UnsupportedOS).To(Equal("gentoo 2.17"))
	g.Expect(scanned.Findings).To(HaveLen(3))
	engine.SetUnsupportedOS("")

	// What a test can make fail.
	failed := errors.New("failed")
	engine.OnCreateSBOM(func(_ context.Context, got scanner.SBOMRequest) error {
		g.Expect(got.Image).To(Equal(valkey))
		return failed
	})
	g.Expect(engine.CreateSBOM(ctx, req)).To(MatchError(failed))
	engine.OnCreateSBOM(nil)
	req.Output = filepath.Join(dir, "missing", "sbom.json")
	g.Expect(engine.CreateSBOM(ctx, req)).ToNot(Succeed())

	engine.OnScan(func(context.Context, string, string) error { return failed })
	_, err = engine.Scan(ctx, sbomPath, dbDir)
	g.Expect(err).To(MatchError(failed))
	engine.OnScan(nil)
	_, err = engine.Scan(ctx, filepath.Join(dir, "missing.json"), dbDir)
	g.Expect(err).To(MatchError(os.ErrNotExist))
	_, err = engine.Scan(ctx, sbomPath, filepath.Join(dir, "missing"))
	g.Expect(err).To(MatchError(os.ErrNotExist))
	g.Expect(os.WriteFile(sbomPath, []byte(`{"bomFormat":"CycloneDX"}`), 0o644)).To(Succeed())
	_, err = engine.Scan(ctx, sbomPath, dbDir)
	g.Expect(err).To(MatchError(scanner.ErrInvalidSBOM))

	engine.FakeDatabase().FailLatest(failed)
	_, err = database.Latest(ctx)
	g.Expect(err).To(MatchError(failed))
	engine.FakeDatabase().FailCheck(failed)
	_, err = database.Check(ctx, dbDir)
	g.Expect(err).To(MatchError(failed))
	engine.FakeDatabase().FailCheck(nil)
	engine.FakeDatabase().FailDownload(failed)
	g.Expect(database.Download(ctx, "db-1", dbDir, math.MaxInt64)).To(MatchError(failed))
	_, err = database.Check(ctx, dbDir)
	g.Expect(err).To(MatchError(ContainSubstring("is damaged")), "a download that breaks off leaves half a build")
	g.Expect(os.WriteFile(filepath.Join(dbDir, "database.json"), []byte(`{}`), 0o644)).To(Succeed())
	_, err = database.Check(ctx, dbDir)
	g.Expect(err).To(MatchError(ContainSubstring("has no build time")))

	info := engine.Info()
	info.Version = "1.1.0"
	engine.SetInfo(info)
	g.Expect(engine.Info().Version).To(Equal("1.1.0"))
}

// The engine with an index of Java archives, and the lookup of a Job.
func TestJavaEngine(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := fake.JavaEngine{Engine: fake.NewEngine(filepath.Join(dir, "source"))}
	var _ scanner.Engine = engine
	var indexer scanner.JavaIndexer = engine

	jackson := scanner.JavaAnswer{GroupID: "com.fasterxml.jackson.core", ArtifactID: "jackson-databind", Version: "2.21.0"}
	g.Expect(engine.PublishJavaIndex("java-1", time.Now(), map[string]scanner.JavaAnswer{fake.JarSHA1(valkey): jackson})).To(Succeed())
	index := indexer.JavaIndex()
	g.Expect(index.Latest(ctx)).To(Equal("java-1"))
	indexDir := filepath.Join(dir, "java-db")
	g.Expect(os.Mkdir(indexDir, 0o755)).To(Succeed())
	_, err := indexer.LookupJava(ctx, indexDir, nil)
	g.Expect(err).To(MatchError(os.ErrNotExist))
	g.Expect(index.Download(ctx, "java-1", indexDir, math.MaxInt64)).To(Succeed())
	g.Expect(engine.FakeJavaIndex().Downloads()).To(Equal([]string{"java-1"}))

	found := jackson
	found.Found = true
	tests := []struct {
		name  string
		query scanner.JavaQuery
		want  scanner.JavaAnswer
	}{
		{name: "by the digest of the file", query: scanner.JavaQuery{SHA1: fake.JarSHA1(valkey)}, want: found},
		{name: "by a digest that is not known", query: scanner.JavaQuery{SHA1: fake.JarSHA1(nubis)}},
		{name: "by artifact and version", query: scanner.JavaQuery{ArtifactID: "jackson-databind", Version: "2.21.0"}, want: found},
		{name: "by artifact and another version", query: scanner.JavaQuery{ArtifactID: "jackson-databind", Version: "2.9.0"}},
		{
			name:  "whether a group has an artifact",
			query: scanner.JavaQuery{GroupID: "com.fasterxml.jackson.core", ArtifactID: "jackson-databind"},
			want:  scanner.JavaAnswer{Found: true, GroupID: "com.fasterxml.jackson.core", ArtifactID: "jackson-databind"},
		},
		{name: "whether another group has it", query: scanner.JavaQuery{GroupID: "org.example", ArtifactID: "jackson-databind"}},
		{name: "an empty query", query: scanner.JavaQuery{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			answers, err := indexer.LookupJava(ctx, indexDir, []scanner.JavaQuery{tt.query})
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(answers).To(Equal([]scanner.JavaAnswer{tt.want}))
		})
	}

	// A Job asks about the archive of its image, and the SBOM has the
	// package when the index knows it.
	lookups := 0
	req := scanner.SBOMRequest{
		Image:    valkey,
		Platform: linuxArm64,
		Output:   filepath.Join(dir, "sbom.json"),
		JavaLookup: func(ctx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
			lookups++
			return indexer.LookupJava(ctx, indexDir, queries)
		},
	}
	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(lookups).To(Equal(1), "one batch")
	g.Expect(os.ReadFile(req.Output)).To(ContainSubstring("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.21.0"))

	req.Image = nubis
	g.Expect(engine.CreateSBOM(ctx, req)).To(Succeed())
	g.Expect(os.ReadFile(req.Output)).ToNot(ContainSubstring("pkg:maven"))

	// A lookup that fails must fail the SBOM, not make it without the
	// Java packages.
	req.JavaLookup = func(context.Context, []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
		return nil, errors.New("connection refused")
	}
	g.Expect(engine.CreateSBOM(ctx, req)).To(MatchError("java lookup failed: connection refused"))
}

func TestClock(t *testing.T) {
	g := NewWithT(t)
	clock := fake.NewClock()
	start := clock.Now()
	g.Expect(clock.Now()).To(Equal(start), "the clock stands still")
	clock.Advance(36 * time.Hour)
	g.Expect(clock.Now().Sub(start)).To(Equal(36 * time.Hour))
}

// What a test of the controller does with the scanner.
func TestStart(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)

	g.Expect(s.URL).To(HavePrefix("http://127.0.0.1:"))
	g.Expect(s.Store().Dir()).To(Equal(filepath.Join(s.Dir, "fake")))
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(fake.DefaultDatabaseBuild))
	g.Expect(status.JavaIndex).To(BeNil())

	// An SBOM Job that ran.
	key := s.Upload(valkey, linuxArm64)
	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(Equal(fake.Findings(valkey, linuxArm64, fake.DefaultAdvisories())))

	// A database update.
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
	s.Update()
	result, err = s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-2"))
	g.Expect(result.Findings).To(BeEmpty())

	// A restart of the pod: the address stays and the volume too.
	before := s.Server()
	s.Restart()
	g.Expect(s.Server()).ToNot(BeIdenticalTo(before))
	result, err = s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-2"))
}

func TestStart_Options(t *testing.T) {
	t.Run("without a database", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithoutDatabase())
		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Ready).To(BeFalse())
		g.Expect(status.Database.Downloaded).To(BeFalse())
	})

	t.Run("with a Java index", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithJavaIndex())
		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Ready).To(BeTrue())
		g.Expect(status.JavaIndex.Build).To(Equal(fake.DefaultJavaIndexBuild))
		g.Expect(s.Client.LookupJava(ctx, []scanner.JavaQuery{{SHA1: fake.JarSHA1(valkey)}})).
			To(Equal([]scanner.JavaAnswer{{}}))
	})

	t.Run("with server options", func(t *testing.T) {
		g := NewWithT(t)
		// The volume fills once the scanner has its database: there is
		// no download without room for it.
		var available atomic.Int64
		available.Store(1 << 30)
		s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
			o.VolumeUsage = func() (store.Usage, error) {
				return store.Usage{Capacity: 1 << 30, Available: available.Load()}, nil
			}
		}))
		available.Store(1)
		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Volume.Full).To(BeTrue())
	})
}
