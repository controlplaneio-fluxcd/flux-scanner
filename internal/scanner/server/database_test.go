// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// databaseBuild returns the build of the vulnerability database that the
// status of a scanner names.
func databaseBuild(g Gomega, s *fake.Scanner) string {
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	return status.Database.Build
}

// A pod that is stopped while it starts cuts the check of its database
// short. That says nothing about the build, which can be gigabytes: it
// is not removed, and it is opened later with no download.
func TestServer_StartInterrupted(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	s.Upload(imageA, linuxArm64)
	db := filepath.Join(s.Dir, "fake", "db")

	// A second server on the store of the scanner stands for the next
	// start: the volume has one store at a time.
	srv, err := server.New(server.Options{Engine: s.Engine, Store: s.Store(), Now: s.Clock.Now})
	g.Expect(err).ToNot(HaveOccurred())
	defer srv.Close()
	fake.ConfigureServer(t, srv, fake.DefaultConfig())
	build := func() string {
		recorder := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
		var status scanner.Status
		g.Expect(json.Unmarshal(recorder.Body.Bytes(), &status)).To(Succeed())
		return status.Database.Build
	}

	stopped, stop := context.WithCancel(ctx)
	stop()
	s.Engine.FakeDatabase().FailCheck(context.Canceled)
	_ = srv.Start(stopped)

	g.Expect(build()).To(BeEmpty())
	g.Expect(os.Readlink(filepath.Join(db, "current"))).To(Equal("db-1"))
	g.Expect(filepath.Join(db, "db-1", "database.json")).To(BeARegularFile(), "the build is not removed")

	// An update whose check is cut short as well does not download the
	// build over itself.
	err = srv.UpdateDatabases(stopped)
	g.Expect(err).To(MatchError(ContainSubstring("build db-1 is on the volume and its check did not finish")))
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1"}))
	g.Expect(os.Readlink(filepath.Join(db, "current"))).To(Equal("db-1"))

	// A scanner that was not stopped after all opens the build at its
	// next update.
	s.Engine.FakeDatabase().FailCheck(nil)
	g.Expect(srv.UpdateDatabases(ctx)).To(Succeed())
	g.Expect(build()).To(Equal("db-1"))
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1"}), "nothing is downloaded")
	g.Expect(filepath.Join(db, "db-1", "database.json")).To(BeARegularFile())
}

// A volume that does not say which build is in use, as with an I/O error,
// is not a volume without a build: nothing is downloaded over the build
// and nothing is removed, and the status says what is wrong.
func TestServer_BuildInUseCannotBeRead(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	db := filepath.Join(s.Dir, "fake", "db")
	if os.Getuid() == 0 {
		t.Skip("the root user reads a directory without permissions")
	}

	// A second server on the store of the scanner stands for the next
	// start: the volume has one store at a time.
	srv, err := server.New(server.Options{Engine: s.Engine, Store: s.Store(), Now: s.Clock.Now})
	g.Expect(err).ToNot(HaveOccurred())
	defer srv.Close()
	fake.ConfigureServer(t, srv, fake.DefaultConfig())
	status := func() scanner.Status {
		recorder := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
		var status scanner.Status
		g.Expect(json.Unmarshal(recorder.Body.Bytes(), &status)).To(Succeed())
		return status
	}
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())

	g.Expect(os.Chmod(db, 0o000)).To(Succeed())
	t.Cleanup(func() { _ = os.Chmod(db, 0o755) })
	g.Expect(srv.Start(ctx)).To(MatchError(ContainSubstring("failed to read the link of db")))
	err = srv.UpdateDatabases(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the link of db")))
	g.Expect(err).To(MatchError(ContainSubstring("permission denied")))
	g.Expect(status().Database.Build).To(BeEmpty())
	g.Expect(status().Database.Error).To(ContainSubstring("failed to read the link of db"))
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1"}), "nothing is downloaded")

	g.Expect(os.Chmod(db, 0o755)).To(Succeed())
	g.Expect(os.Readlink(filepath.Join(db, "current"))).To(Equal("db-1"))
	g.Expect(filepath.Join(db, "db-1", "database.json")).To(BeARegularFile())

	// The volume can be read again: the build is opened, and only then
	// is the newer one downloaded.
	g.Expect(srv.UpdateDatabases(ctx)).To(Succeed())
	g.Expect(status().Database.Build).To(Equal("db-2"))
	g.Expect(status().Database.Error).To(BeEmpty())
	recorder := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/findings/"+keyA.Digest+"/linux/arm64", nil))
	g.Expect(recorder.Code).To(Equal(http.StatusOK))
	var result scanner.ScanResult
	g.Expect(json.Unmarshal(recorder.Body.Bytes(), &result)).To(Succeed())
	g.Expect(result.Database).To(Equal("db-2"))
}

// A switch can fail after the link was moved, when the last sync of the
// directory fails. The scanner then has the old build in memory and the
// new one on the volume, and every later update would be refused because
// the build it downloads is in use already.
func TestServer_SwitchFailsAfterTheLinkMoved(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keyA := s.Upload(imageA, linuxArm64)
	db := filepath.Join(s.Dir, "fake", "db")
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())

	// The volume is left as that switch leaves it: the link points at
	// the new build, and the scanner has not been told.
	builds, err := s.Store().Builds(store.DatabaseDir)
	g.Expect(err).ToNot(HaveOccurred())
	next, err := builds.Next()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(s.Engine.Database().Download(ctx, "db-2", next, math.MaxInt64)).To(Succeed())
	g.Expect(builds.PrepareSwitch("db-2")).To(Succeed())
	g.Expect(builds.Switch("db-2")).To(Succeed())
	g.Expect(databaseBuild(g, s)).To(Equal("db-1"))

	err = s.Server().UpdateDatabases(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("build db-2 of db is in use already")))

	// What is in memory follows the volume, and so does everything that
	// follows a switch: the rescan and the removal of the old build.
	g.Expect(databaseBuild(g, s)).To(Equal("db-2"))
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-2"))
	g.Expect(filepath.Join(db, "db-1")).ToNot(BeADirectory())
	g.Expect(filepath.Join(db, "next")).ToNot(BeADirectory())

	// The next update has nothing to do, and nothing to report.
	downloads := len(s.Engine.FakeDatabase().Downloads())
	s.Update()
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(HaveLen(downloads))
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.Error).To(BeEmpty())
}

// What follows a switch is done by the next update when the one that
// switched was interrupted: the rescan with the new build, and the
// removal of the old one.
func TestServer_UpdateInterruptedAfterSwitch(t *testing.T) {
	t.Run("the update is cancelled while a scan reads the old build", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithConfig(func(c *scanner.Config) { c.ScanConcurrency = 1 }))
		keyA := s.Upload(imageA, linuxArm64)
		keyB := fake.Key(imageB, linuxArm64)
		oldDir := filepath.Join(s.Dir, "fake", "db", "db-1")

		// The scan of B waits in the engine, on the old build.
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		t.Cleanup(release)
		entered := make(chan struct{}, 16)
		s.Engine.OnScan(func(_ context.Context, _, databaseDir string) error {
			if filepath.Base(databaseDir) == "db-1" {
				entered <- struct{}{}
				<-gate
			}
			return nil
		})
		sbom, err := fake.CompressedSBOM(imageB, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(put(s, keyB, sbom)).To(Succeed())
		<-entered

		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
		updateCtx, cancel := context.WithCancel(ctx)
		updated := make(chan error, 1)
		go func() { updated <- s.Server().UpdateDatabases(updateCtx) }()
		g.Eventually(func() string { return databaseBuild(g, s) }).Should(Equal("db-2"))
		cancel()
		g.Expect(<-updated).To(MatchError(context.Canceled))

		// The scan of B ends on the old build, after the update gave up.
		release()
		s.Wait()
		result, err := s.Client.Findings(ctx, keyB)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Database).To(Equal("db-1"))
		g.Expect(oldDir).To(BeADirectory())

		// The publisher has nothing newer. The update still has work.
		s.Update()
		for _, key := range []scanner.ImageKey{keyA, keyB} {
			result, err := s.Client.Findings(ctx, key)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(result.Database).To(Equal("db-2"))
		}
		g.Expect(oldDir).ToNot(BeADirectory())
		g.Expect(s.Engine.FakeDatabase().Closed()).To(ContainElement(oldDir))
		g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1", "db-2"}))
	})

	t.Run("the stored SBOMs cannot be listed", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		keyA := s.Upload(imageA, linuxArm64)
		sboms := filepath.Join(s.Dir, "fake", "sboms", "sha256")
		if os.Getuid() == 0 {
			t.Skip("the root user reads a directory without permissions")
		}

		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
		g.Expect(os.Chmod(sboms, 0o000)).To(Succeed())
		t.Cleanup(func() { _ = os.Chmod(sboms, 0o755) })
		g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("the scan of the stored SBOMs did not finish")))
		status, err := s.Client.Status(ctx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(status.Database.Error).To(BeEmpty())
		g.Expect(databaseBuild(g, s)).To(Equal("db-2"))

		// Also when the publisher cannot be reached, the rescan is done.
		g.Expect(os.Chmod(sboms, 0o755)).To(Succeed())
		s.Engine.FakeDatabase().FailLatest(context.DeadlineExceeded)
		err = s.Server().UpdateDatabases(ctx)
		g.Expect(err).To(MatchError(ContainSubstring("failed to find the newest build")))
		result, err := s.Client.Findings(ctx, keyA)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Database).To(Equal("db-2"))
	})
}

// A publisher that names an older build as its newest has gone back. The
// build in use has the newer advisories and stays.
func TestServer_DatabaseOlderThanTheOneInUse(t *testing.T) {
	g := NewWithT(t)
	var logs bytes.Buffer
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	}))
	keyA := s.Upload(imageA, linuxArm64)
	db := filepath.Join(s.Dir, "fake", "db")
	built := s.Clock.Now().Add(-2 * time.Hour)
	g.Expect(s.Engine.PublishDatabase("db-0", built)).To(Succeed())

	g.Expect(s.Server().UpdateDatabases(ctx)).To(Succeed())
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal("db-1"))
	g.Expect(status.Database.Error).To(BeEmpty())
	g.Expect(os.Readlink(filepath.Join(db, "current"))).To(Equal("db-1"))
	g.Expect(filepath.Join(db, "db-0")).ToNot(BeADirectory())
	g.Expect(filepath.Join(db, "next")).ToNot(BeADirectory())
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-1"))

	g.Expect(s.Server().UpdateDatabases(ctx)).To(Succeed())
	g.Expect(s.Engine.FakeDatabase().Downloads()).To(Equal([]string{"db-1", "db-0"}))
	g.Expect(strings.Count(logs.String(), "keeping the newer database build")).To(Equal(1))

	// A different source can offer a different build under the refused name.
	config := fake.DefaultConfig()
	config.DatabaseProxy = &scanner.ProxyConfig{Address: "http://new-proxy"}
	g.Expect(s.Client.PutConfig(ctx, config)).To(Succeed())
	g.Expect(s.Engine.PublishDatabase("db-0", s.Clock.Now().Add(-time.Hour))).To(Succeed())
	s.Update()
	g.Expect(databaseBuild(g, s)).To(Equal("db-0"))

	// A build of the same time as the one in use is not older.
	g.Expect(s.Engine.PublishDatabase("db-1b", s.Clock.Now().Add(-time.Hour))).To(Succeed())
	s.Update()
	g.Expect(databaseBuild(g, s)).To(Equal("db-1b"))
}

func TestServer_DatabaseCleanupError(t *testing.T) {
	g := NewWithT(t)
	var logs bytes.Buffer
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	}))
	old := filepath.Join(s.Dir, "fake", "db", "old")
	g.Expect(os.Mkdir(old, 0o755)).To(Succeed())
	s.Engine.FakeDatabase().FailClose(errors.New("cannot close old build"))
	g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("cannot close old build")))
	status, err := s.Client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.Database.Error).To(BeEmpty())
	g.Expect(old).To(BeADirectory())
	waits, tick := make(chan time.Duration, 1), make(chan time.Time, 1)
	s.Server().SetTicks(func(wait time.Duration) (<-chan time.Time, func()) {
		waits <- wait
		return tick, func() {}
	})
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Server().Run(run) }()
	defer func() { cancel(); g.Eventually(done).Should(Receive(BeNil())) }()
	g.Eventually(waits).Should(Receive(Equal(time.Minute)))
	g.Expect(logs.String()).To(ContainSubstring("cannot close old build"))
	s.Engine.FakeDatabase().FailClose(nil)
	tick <- s.Clock.Now()
	g.Eventually(waits).Should(Receive(Equal(server.DefaultDatabaseCheckInterval)))
	g.Expect(old).NotTo(BeADirectory())
}

// Two failed checks of a downloaded build hold that name for one check
// interval. A further failed check renews the hold; a new name has its own.
func TestServer_DatabaseCheckHold(t *testing.T) {
	g := NewWithT(t)
	const interval = 45 * time.Minute
	s := fake.Start(t, fake.WithoutDatabase(), fake.WithConfig(func(c *scanner.Config) {
		c.DatabaseIntervalSeconds = int64(interval / time.Second)
	}))
	db := s.Engine.FakeDatabase()
	db.FailCheck(errors.New("missing table"))
	var downloads []string
	for _, step := range []struct {
		build    string
		advance  time.Duration
		download bool
	}{
		{"db-1", 0, true},
		{"db-1", time.Minute, true},
		{"db-1", interval - time.Second, false},
		{"db-1", time.Second, true},
		{"db-2", 0, true},
		{"db-1", time.Minute, false},
		{"db-2", 0, true},
		{"db-2", time.Minute, false},
	} {
		s.Clock.Advance(step.advance)
		g.Expect(s.Engine.PublishDatabase(step.build, s.Clock.Now())).To(Succeed())
		err := s.Server().UpdateDatabases(ctx)
		status, statusErr := s.Client.Status(ctx)
		g.Expect(statusErr).ToNot(HaveOccurred())
		why := "build " + step.build + " failed its check"
		if step.download {
			downloads = append(downloads, step.build)
			why += ": missing table"
		} else {
			why += " repeatedly: missing table; download deferred until "
		}
		g.Expect(status.Database.Error).To(ContainSubstring(why))
		g.Expect(err).To(MatchError("vulnerability database: " + status.Database.Error))
		g.Expect(db.Downloads()).To(Equal(downloads))
	}

	// A new, healthy build is put in use while both others are held.
	g.Expect(s.Engine.PublishDatabase("db-3", s.Clock.Now())).To(Succeed())
	db.FailCheck(nil)
	s.Update()
	g.Expect(databaseBuild(g, s)).To(Equal("db-3"))
}

// Failing to close a checked build neither blames its check nor holds
// the next download, even after repeated close failures.
func TestServer_DatabaseCloseAfterCheck(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	db := s.Engine.FakeDatabase()
	db.FailClose(errors.New("I/O error"))
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
	for range 2 {
		g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError("vulnerability database: failed to close build db-2: I/O error"))
		g.Expect(databaseBuild(g, s)).To(Equal("db-1"))
	}
	db.FailClose(nil)
	s.Update()
	g.Expect(databaseBuild(g, s)).To(Equal("db-2"))
}

// Neither a failed check at open nor a download whose check ended at
// shutdown counts towards the two failed checks of a download.
func TestServer_DatabaseCheckHold_Interrupted(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	db := s.Engine.FakeDatabase()
	db.FailCheck(errors.New("missing table"))
	s.Restart()
	g.Expect(databaseBuild(g, s)).To(BeEmpty())

	stopped, cancel := context.WithCancel(ctx)
	cancel()
	db.FailCheck(context.Canceled)
	g.Expect(s.Server().UpdateDatabases(stopped)).To(MatchError(context.Canceled))
	db.FailCheck(errors.New("missing table"))
	g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("failed its check: missing table")))
	db.FailCheck(nil)
	s.Update()
	g.Expect(databaseBuild(g, s)).To(Equal("db-1"))
}

// A build that says it was built in the future has a time that cannot be
// true. Put in use, it would never be too old, and every later build
// would be refused as older than it: it fails its check.
func TestServer_DatabaseBuiltInTheFuture(t *testing.T) {
	t.Run("at an update", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		db := filepath.Join(s.Dir, "fake", "db")
		built := s.Clock.Now().Add(24*time.Hour + time.Second)
		g.Expect(s.Engine.PublishDatabase("db-2", built, fake.DefaultAdvisories()...)).To(Succeed())

		err := s.Server().UpdateDatabases(ctx)

		g.Expect(err).To(MatchError(ContainSubstring("build db-2 failed its check: it says it was built at " +
			built.UTC().Format(time.RFC3339) + ", which is more than 24h0m0s after now, " +
			s.Clock.Now().UTC().Format(time.RFC3339))))
		g.Expect(databaseBuild(g, s)).To(Equal("db-1"))
		g.Expect(os.Readlink(filepath.Join(db, "current"))).To(Equal("db-1"))
		g.Expect(filepath.Join(db, "db-2")).ToNot(BeADirectory())
		g.Expect(filepath.Join(db, "next")).ToNot(BeADirectory())

		// The clocks of a publisher and of a node differ: a day is let through.
		g.Expect(s.Engine.PublishDatabase("db-3", s.Clock.Now().Add(24*time.Hour))).To(Succeed())
		s.Update()
		g.Expect(databaseBuild(g, s)).To(Equal("db-3"))

		// A build is as far ahead as the clock says: the same build passes
		// once its time is no more than a day away.
		g.Expect(s.Engine.PublishDatabase("db-4", s.Clock.Now().Add(48*time.Hour))).To(Succeed())
		g.Expect(s.Server().UpdateDatabases(ctx)).To(MatchError(ContainSubstring("build db-4 failed its check")))
		s.Clock.Advance(24 * time.Hour)
		s.Update()
		g.Expect(databaseBuild(g, s)).To(Equal("db-4"))
	})

	t.Run("on the volume at start", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		file := filepath.Join(s.Dir, "fake", "db", "db-1", "database.json")
		built := s.Clock.Now().Add(25 * time.Hour)
		data, err := json.Marshal(map[string]any{"built": built})
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(os.WriteFile(file, data, 0o644)).To(Succeed())

		s.Restart()

		status, err := s.Client.Status(ctx)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(status.Ready).To(BeFalse())
		g.Expect(status.Database.Downloaded).To(BeFalse())
		g.Expect(status.Database.Error).To(BeEmpty())
		g.Expect(filepath.Join(s.Dir, "fake", "db", "db-1")).ToNot(BeADirectory())
	})
}

// A publisher can name a build again that the scanner has left, and that
// is still on the volume because a scan reads it. The switch to that
// name replaces the directory, so it waits for the scan: a build with a
// reader is never removed.
func TestServer_SwitchToABuildThatIsStillRead(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	s.Upload(imageA, linuxArm64)
	keyB := fake.Key(imageB, linuxArm64)
	oldDir := filepath.Join(s.Dir, "fake", "db", "db-1")
	read, err := os.Stat(filepath.Join(oldDir, "database.json"))
	g.Expect(err).ToNot(HaveOccurred())
	status, err := s.Client.Status(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	built := *status.Database.Built

	// The scan of B waits in the engine, on db-1.
	var wait atomic.Bool
	wait.Store(true)
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	entered := make(chan struct{}, 1)
	s.Engine.OnScan(func(context.Context, string, string) error {
		if wait.CompareAndSwap(true, false) {
			entered <- struct{}{}
			<-gate
		}
		return nil
	})
	sbom, err := fake.CompressedSBOM(imageB, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(put(s, keyB, sbom)).To(Succeed())
	<-entered

	// The switch to db-2, which was built at the same time. Its update
	// is cut short while the scan reads db-1, which stays on the volume.
	updated := make(chan error, 1)
	g.Expect(s.Engine.PublishDatabase("db-2", built, fake.DefaultAdvisories()...)).To(Succeed())
	updateCtx, cancel := context.WithCancel(ctx)
	go func() { updated <- s.Server().UpdateDatabases(updateCtx) }()
	g.Eventually(func() string { return databaseBuild(g, s) }).Should(Equal("db-2"))
	cancel()
	g.Expect(<-updated).To(MatchError(context.Canceled))
	g.Expect(oldDir).To(BeADirectory())

	// The publisher names db-1 again. The build is downloaded and
	// checked, and the switch waits for the scan.
	g.Expect(s.Engine.PublishDatabase("db-1", built, fake.DefaultAdvisories()...)).To(Succeed())
	updateCtx, cancel = context.WithCancel(ctx)
	defer cancel()
	go func() { updated <- s.Server().UpdateDatabases(updateCtx) }()
	g.Eventually(s.Engine.FakeDatabase().Downloads).Should(Equal([]string{"db-1", "db-2", "db-1"}))
	cancel()
	g.Expect(<-updated).To(MatchError(ContainSubstring("build db-1 cannot be replaced: build db-1 is still read")))
	g.Expect(databaseBuild(g, s)).To(Equal("db-2"))
	still, err := os.Stat(filepath.Join(oldDir, "database.json"))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(os.SameFile(read, still)).To(BeTrue(), "the build that the scan reads is not replaced")
	g.Expect(s.Engine.FakeDatabase().Closed()).ToNot(ContainElement(oldDir))

	// The scan ends, and the next update makes the switch.
	release()
	s.Wait()
	s.Update()
	g.Expect(databaseBuild(g, s)).To(Equal("db-1"))
	replaced, err := os.Stat(filepath.Join(oldDir, "database.json"))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(os.SameFile(read, replaced)).To(BeFalse())
	g.Expect(s.Engine.FakeDatabase().Closed()).To(ContainElement(oldDir), "the engine closed the build before it was replaced")
	g.Expect(filepath.Join(s.Dir, "fake", "db", "db-2")).ToNot(BeADirectory())
}

// deadlines is an engine that records the time its database is given to
// name its newest build and to check one.
type deadlines struct {
	scanner.Engine
	database *timedDatabase
}

// Database returns the database that records.
func (d deadlines) Database() scanner.Database { return d.database }

// timedDatabase is the database of deadlines.
type timedDatabase struct {
	scanner.Database

	mu     sync.Mutex
	latest []time.Duration
	check  []time.Duration
}

// left returns the time that a context has left, zero when it has no
// deadline.
func left(ctx context.Context) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	return time.Until(deadline)
}

// Latest records the time it has.
func (d *timedDatabase) Latest(ctx context.Context) (string, error) {
	d.mu.Lock()
	d.latest = append(d.latest, left(ctx))
	d.mu.Unlock()
	return d.Database.Latest(ctx)
}

// Check records the time it has.
func (d *timedDatabase) Check(ctx context.Context, dir string) (time.Time, error) {
	d.mu.Lock()
	d.check = append(d.check, left(ctx))
	d.mu.Unlock()
	return d.Database.Check(ctx, dir)
}

// The engine is given a deadline to name the newest build and one to
// check a build, so that an engine that watches its context does not
// keep the updates of the scanner waiting for ever. The check of a build
// reads all of it, and gets the time that the download of one gets.
func TestServer_DatabaseDeadlines(t *testing.T) {
	g := NewWithT(t)
	var database *timedDatabase
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		// A restart sets the options again.
		if database == nil {
			database = &timedDatabase{Database: o.Engine.Database()}
		}
		o.Engine = deadlines{Engine: o.Engine, database: database}
		o.DatabaseDownloadTimeout = 40 * time.Minute
	}))
	// The check of the build on the volume at a start.
	s.Restart()

	database.mu.Lock()
	defer database.mu.Unlock()
	g.Expect(database.latest).ToNot(BeEmpty())
	for _, d := range database.latest {
		g.Expect(d).To(And(BeNumerically(">", 0), BeNumerically("<=", server.LatestTimeout)))
	}
	g.Expect(len(database.check)).To(BeNumerically(">=", 2), "the check of a download and the check at a start")
	for _, d := range database.check {
		g.Expect(d).To(And(BeNumerically(">", 30*time.Minute), BeNumerically("<=", 40*time.Minute)))
	}
}
