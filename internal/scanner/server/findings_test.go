// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
)

// The findings that the scanner serves are the findings of the SBOM that
// it stores, byte for byte. An SBOM of the same revision that replaces
// one changes the bytes and nothing else that a scan could tell by.
func TestServer_FindingsFollowTheSBOM(t *testing.T) {
	// The second SBOM of image A has one of the three packages of the
	// first, and so one of its three findings.
	second := func(t *testing.T) []byte {
		return sbomOf(t, imageA, fake.Packages(imageA, linuxArm64)[1])
	}

	t.Run("a kill between the upload and its scan", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := s.Upload(imageA, linuxArm64)

		// The scan of the second SBOM never ends: the scanner is
		// stopped while it runs, as a kill stops it.
		var kill atomic.Bool
		kill.Store(true)
		started := make(chan struct{}, 1)
		s.Engine.OnScan(func(ctx context.Context, _, _ string) error {
			if kill.CompareAndSwap(true, false) {
				started <- struct{}{}
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		})
		g.Expect(put(s, key, second(t))).To(Succeed())
		<-started

		// The upload was acknowledged, and the findings of the SBOM
		// that it replaced are gone with that SBOM.
		g.Expect(findingsFile(s, hexA)).ToNot(BeAnExistingFile())
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))

		s.Restart()

		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(1), "the start scans the SBOM that is stored")
		g.Expect(result.Findings[0].ID).To(Equal("GO-2026-0002"))
	})

	t.Run("an upload during the scan of the SBOM it replaces", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := fake.Key(imageA, linuxArm64)
		first, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())

		// The first scan waits in the engine with its copy of the first
		// SBOM, and the second scan waits there too.
		entered := make(chan struct{}, 16)
		gates := make(chan struct{})
		t.Cleanup(func() { close(gates) })
		s.Engine.OnScan(func(context.Context, string, string) error {
			entered <- struct{}{}
			<-gates
			return nil
		})
		g.Expect(put(s, key, first)).To(Succeed())
		<-entered
		g.Expect(put(s, key, second(t))).To(Succeed())

		// The first scan ends after the upload. Its findings are not
		// those of the stored SBOM, so they are not written, and the
		// image is scanned again.
		gates <- struct{}{}
		<-entered
		g.Expect(findingsFile(s, hexA)).ToNot(BeAnExistingFile())
		_, err = s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))

		gates <- struct{}{}
		s.Wait()
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(1))
		g.Expect(entered).To(BeEmpty(), "two scans: the one thrown away and the one of the stored SBOM")
		g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())
	})

	// A scan that fails does not learn that its SBOM was replaced. The
	// upload is still scanned, and the error of the scan before it, of
	// an SBOM that is gone, is not what the image is answered with.
	t.Run("an upload during a scan that fails", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := fake.Key(imageA, linuxArm64)
		first, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())

		var fail atomic.Bool
		fail.Store(true)
		entered := make(chan struct{}, 1)
		gate := make(chan struct{})
		t.Cleanup(sync.OnceFunc(func() { close(gate) }))
		s.Engine.OnScan(func(context.Context, string, string) error {
			if fail.CompareAndSwap(true, false) {
				entered <- struct{}{}
				<-gate
				return errors.New("the engine ran out of memory")
			}
			return nil
		})
		g.Expect(put(s, key, first)).To(Succeed())
		<-entered
		g.Expect(put(s, key, second(t))).To(Succeed())
		gate <- struct{}{}
		s.Wait()

		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(1))
		g.Expect(result.Findings[0].ID).To(Equal("GO-2026-0002"))
	})

	// The scan of the first SBOM fails after the second was uploaded,
	// and the second is not scanned yet. Its image is not answered
	// with the error of an SBOM that is gone.
	t.Run("the error of a scan is not left on the SBOM that replaced the one it read", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := fake.Key(imageA, linuxArm64)
		first, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())

		entered := make(chan struct{}, 1)
		gate := make(chan struct{})
		t.Cleanup(sync.OnceFunc(func() { close(gate) }))
		s.Engine.OnScan(func(context.Context, string, string) error {
			entered <- struct{}{}
			<-gate
			return errors.New("the engine ran out of memory")
		})
		g.Expect(put(s, key, first)).To(Succeed())
		<-entered
		g.Expect(put(s, key, second(t))).To(Succeed())
		// The scan of the second SBOM is put off: the database is too
		// old by the time the first scan ends.
		s.Clock.Advance(6 * day)
		gate <- struct{}{}
		s.Wait()

		_, err = s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
		g.Expect(err).To(MatchError(ContainSubstring("the SBOM is stored and is not scanned")))
		g.Expect(entered).To(BeEmpty(), "the second SBOM was not scanned")
	})

	// A Job that is retried uploads again and again.
	t.Run("ten uploads of one image do not start ten scans", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := fake.Key(imageA, linuxArm64)
		first, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())

		entered, release := blockScans(t, s)
		g.Expect(put(s, key, first)).To(Succeed())
		<-entered
		for range 8 {
			g.Expect(put(s, key, first)).To(Succeed())
		}
		g.Expect(put(s, key, second(t))).To(Succeed())
		release()
		s.Wait()

		g.Expect(entered).To(HaveLen(1), "one scan ran, and one more for all the uploads that came during it")
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(1), "the findings are those of the last upload")
	})

	t.Run("findings without an SBOM are not served, and are removed at start", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := s.Upload(imageA, linuxArm64)
		s.Upload(imageB, linuxArm64)

		// What a kill between the removal of an SBOM and the removal of
		// its findings left, before the findings were removed first.
		g.Expect(os.Remove(sbomFile(s, hexA, "1"))).To(Succeed())

		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
		g.Expect(findingsFile(s, hexA)).To(BeARegularFile())

		s.Restart()
		g.Expect(findingsFile(s, hexA)).ToNot(BeAnExistingFile())
		g.Expect(findingsFile(s, hexB)).To(BeARegularFile())
	})

	t.Run("findings are not served next to the SBOM of another revision", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := s.Upload(imageA, linuxArm64)

		// A hand on the volume: the image has an SBOM, of a revision
		// that its findings were not made from.
		g.Expect(os.Rename(sbomFile(s, hexA, "1"), sbomFile(s, hexA, "2"))).To(Succeed())

		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
		g.Expect(err).To(MatchError(ContainSubstring("no SBOM of the image that its engine can scan")))

		s.Restart()
		g.Expect(findingsFile(s, hexA)).ToNot(BeAnExistingFile())
		g.Expect(sbomFile(s, hexA, "2")).To(BeARegularFile())
	})
}

// An SBOM that the engine cannot read is removed, so that the image gets
// a new SBOM Job. Nothing else is: not the SBOM of an older revision,
// which is in use with its findings, and not an SBOM that took its place.
func TestServer_InvalidSBOM(t *testing.T) {
	invalid := func(t *testing.T) []byte { return compress(t, []byte("not an SBOM")) }

	t.Run("only the scan that removes the SBOM logs an error", func(t *testing.T) {
		g := NewWithT(t)
		var log bytes.Buffer
		s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
			o.Logger = slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}))
		log.Reset()
		key := fake.Key(imageA, linuxArm64)
		entered, release := blockScans(t, s)
		g.Expect(put(s, key, invalid(t))).To(Succeed())
		<-entered
		// The queued findings request scans again after the invalid SBOM is gone.
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
		release()
		s.Wait()

		var entries []map[string]any
		decoder := json.NewDecoder(&log)
		for decoder.More() {
			var entry map[string]any
			g.Expect(decoder.Decode(&entry)).To(Succeed())
			g.Expect(entry).To(HaveKeyWithValue("key", key.String()))
			g.Expect(entry).NotTo(HaveKey("image"))
			entries = append(entries, entry)
		}
		g.Expect(entries).To(HaveExactElements(
			SatisfyAll(HaveKeyWithValue("msg", "SBOM stored"), HaveKeyWithValue("level", "DEBUG"),
				HaveKeyWithValue("sbomRevision", float64(1)), Not(HaveKey("revision"))),
			SatisfyAll(HaveKeyWithValue("msg", "SBOM removed, the engine cannot read it"), HaveKeyWithValue("level", "ERROR"),
				HaveKeyWithValue("error", ContainSubstring("not an SBOM of the fake engine"))),
			SatisfyAll(HaveKeyWithValue("msg", "no SBOM to scan"), HaveKeyWithValue("level", "INFO")),
		))
	})

	t.Run("the older revision and its findings stay in use", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := s.Upload(imageA, linuxArm64)
		info := s.Engine.Info()
		info.Version, info.SBOMRevision = "2.0.0", 2
		s.Engine.SetInfo(info)
		s.Restart()

		g.Expect(put(s, key, invalid(t))).To(Succeed())
		s.Wait()

		g.Expect(sbomFile(s, hexA, "2")).ToNot(BeAnExistingFile())
		g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.SBOMRevision).To(Equal(1))
		g.Expect(result.Findings).To(HaveLen(3))
	})

	t.Run("an SBOM that replaced it during its scan stays", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := fake.Key(imageA, linuxArm64)
		valid, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).ToNot(HaveOccurred())

		entered, release := blockScans(t, s)
		g.Expect(put(s, key, invalid(t))).To(Succeed())
		<-entered
		g.Expect(put(s, key, valid)).To(Succeed())
		release()
		s.Wait()

		g.Expect(os.ReadFile(sbomFile(s, hexA, "1"))).To(HaveSuffix(string(valid)))
		result, err := s.Client.Findings(ctx, key)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(3))
	})

	// An SBOM that stays is scanned again for the same answer at every
	// request for its findings, unless the failure is kept.
	t.Run("an SBOM that cannot be removed is a failed scan", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := fake.Key(imageA, linuxArm64)

		entered, release := blockScans(t, s)
		g.Expect(put(s, key, invalid(t))).To(Succeed())
		<-entered
		readOnly(t, filepath.Dir(sbomFile(s, hexA, "1")))
		release()
		s.Wait()

		g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanFailed))
		g.Expect(err).To(MatchError(ContainSubstring("it is not an SBOM of the fake engine, and it cannot be removed")))
		s.Wait()
		g.Expect(entered).To(HaveLen(0), "the request for the findings starts no scan")
	})
}

// The engine scans the SBOM of its own revision, or else of the highest
// revision below. An SBOM of a revision above its own was made by a newer
// engine, before the scanner image was rolled back.
func TestServer_SBOMRevisionLowered(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	info := s.Engine.Info()
	info.SBOMRevision = 2
	s.Engine.SetInfo(info)
	s.Restart()
	key := s.Upload(imageA, linuxArm64)
	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.SBOMRevision).To(Equal(2))

	// The rollback. What the newer engine left is served, with the
	// revision that tells the controller to make a new SBOM.
	info.SBOMRevision = 1
	s.Engine.SetInfo(info)
	var scans atomic.Int32
	s.Engine.OnScan(func(context.Context, string, string) error {
		scans.Add(1)
		return nil
	})
	s.Restart()
	g.Expect(scans.Load()).To(BeZero(), "the SBOM of the higher revision is not scanned")
	result, err = s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.SBOMRevision).To(Equal(2))

	// The SBOM of the engine's own revision is the one that is scanned,
	// and the other goes once its findings are stored.
	s.Upload(imageA, linuxArm64)
	g.Expect(scans.Load()).To(Equal(int32(1)))
	result, err = s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.SBOMRevision).To(Equal(1))
	g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
	g.Expect(sbomFile(s, hexA, "2")).ToNot(BeAnExistingFile())

	t.Run("an image with nothing but an SBOM of a higher revision needs a new one", func(t *testing.T) {
		g := NewWithT(t)
		data, err := os.ReadFile(sbomFile(s, hexA, "1"))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(os.MkdirAll(filepath.Dir(sbomFile(s, hexB, "2")), 0o755)).To(Succeed())
		g.Expect(os.WriteFile(sbomFile(s, hexB, "2"), data, 0o644)).To(Succeed())

		_, err = s.Client.Findings(ctx, fake.Key(imageB, linuxArm64))
		g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))
		g.Expect(err).To(MatchError(ContainSubstring("no SBOM of the image that its engine can scan")))
		s.Wait()
		g.Expect(scans.Load()).To(Equal(int32(1)))
	})
}

// A kill after the findings of the new revision were written, and before
// the SBOM of the old revision was removed, leaves that SBOM. It is
// removed when the image is next looked at, also when nothing is scanned.
func TestServer_OldRevisionLeftByKill(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	info := s.Engine.Info()
	info.SBOMRevision = 2
	s.Engine.SetInfo(info)
	s.Restart()
	key := s.Upload(imageA, linuxArm64)
	data, err := os.ReadFile(sbomFile(s, hexA, "2"))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(os.WriteFile(sbomFile(s, hexA, "1"), data, 0o644)).To(Succeed())

	var scans atomic.Int32
	s.Engine.OnScan(func(context.Context, string, string) error {
		scans.Add(1)
		return nil
	})
	s.Restart()

	g.Expect(scans.Load()).To(BeZero(), "the findings are up to date")
	g.Expect(sbomFile(s, hexA, "1")).ToNot(BeAnExistingFile())
	g.Expect(sbomFile(s, hexA, "2")).To(BeARegularFile())
	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.SBOMRevision).To(Equal(2))
}

// A scan has a time limit. At the limit its context is cancelled. An
// engine that then returns an error, as its contract has it do, has the
// scan reported as one that took too long, and the scan gives back its
// slot and the database build it read. The scanner does not end a scan
// of an engine that does not watch its context.
func TestServer_ScanTimeout(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t,
		fake.WithConfig(func(c *scanner.Config) { c.ScanConcurrency = 1 }),
		fake.WithServerOptions(func(o *server.Options) { o.ScanTimeout = 20 * time.Millisecond }))
	// An engine that works until its context ends.
	var hang atomic.Bool
	hang.Store(true)
	s.Engine.OnScan(func(ctx context.Context, _, _ string) error {
		if hang.Load() {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})

	keyA := s.Upload(imageA, linuxArm64)

	_, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanFailed))
	g.Expect(err).To(MatchError(ContainSubstring("the scan was stopped, it took longer than the 20ms a scan can take")))
	g.Expect(os.ReadDir(s.Store().TempDir())).To(BeEmpty())

	// The one slot is free again, and so is the build: the update that
	// removes it does not wait.
	hang.Store(false)
	keyB := s.Upload(imageB, linuxArm64)
	_, err = s.Client.Findings(ctx, keyB)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	s.Update()
	g.Expect(filepath.Join(s.Dir, "fake", "db", "db-1")).ToNot(BeADirectory())
	result, err := s.Client.Findings(ctx, keyA)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Database).To(Equal("db-2"))
}

// scannerWithTimers starts a scanner whose scan retries the test fires.
func scannerWithTimers(t *testing.T) (*fake.Scanner, fake.Timers) {
	t.Helper()
	timers := make(fake.Timers, 16)
	return fake.Start(t, fake.WithServerOptions(timers.Configure)), timers
}

func TestServer_ScanFailedSBOMRoot(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	s.Engine.OnScan(func(context.Context, string, string) error { return errors.New("I/O error") })
	key := fake.Key(imageA, linuxArm64)
	body, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).NotTo(HaveOccurred())
	for _, root := range []bool{false, true} {
		g.Expect(s.Client.PutSBOM(ctx, client.Upload{Image: key, Engine: "fake", Revision: 1, Root: root},
			bytes.NewReader(body))).To(Succeed())
		s.Wait()
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(Equal(&client.Error{
			StatusCode: http.StatusConflict, Reason: scanner.ReasonScanFailed, Message: "I/O error",
			RetryAfter: time.Minute, SBOMRoot: &root,
		}))
	}
}

// Failed scans retry independently of one another and of database checks.
func TestServer_FailedScanIsTriedAgain(t *testing.T) {
	t.Run("a pending findings read does not bypass the first wait", func(t *testing.T) {
		g := NewWithT(t)
		s, timers := scannerWithTimers(t)
		entered, gate := make(chan struct{}, 2), make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		s.Engine.OnScan(func(context.Context, string, string) error {
			entered <- struct{}{}
			<-gate
			return errors.New("I/O error")
		})
		key := fake.Key(imageA, linuxArm64)
		sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(put(s, key, sbom)).To(Succeed())
		<-entered
		_, err = s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanPending))
		release()
		s.Wait()
		g.Expect(entered).To(BeEmpty())
		g.Expect(timers).To(HaveLen(1))
		g.Expect((<-timers).Wait).To(Equal(time.Minute))
	})

	t.Run("backoff per image from the end of the scan", func(t *testing.T) {
		g := NewWithT(t)
		s, timers := scannerWithTimers(t)
		var scans atomic.Int32
		s.Engine.OnScan(func(context.Context, string, string) error {
			scans.Add(1)
			s.Clock.Advance(10 * time.Minute)
			return errors.New("too many open files")
		})
		keyA := s.Upload(imageA, linuxArm64)
		first := <-timers
		keyB := s.Upload(imageB, linuxArm64)
		second := <-timers
		delay := func(key scanner.ImageKey) time.Duration {
			_, err := s.Client.Findings(ctx, key)
			g.Expect(err).To(apiError(http.StatusConflict, scanner.ReasonScanFailed))
			apiErr, _ := errors.AsType[*client.Error](err)
			return apiErr.RetryAfter
		}
		g.Expect(first.Wait).To(Equal(time.Minute))
		g.Expect(second.Wait).To(Equal(time.Minute))
		g.Expect(delay(keyA)).To(Equal(time.Second), "overdue")
		s.Clock.Advance(1500 * time.Millisecond)
		g.Expect(delay(keyB)).To(Equal(59*time.Second), "rounded up")
		s.Update()
		g.Expect(scans.Load()).To(BeEquivalentTo(2), "an unchanged database does not retry scans")
		for _, minutes := range []time.Duration{2, 4, 8, 16, 30, 30} {
			g.Expect(first.Fire()).To(BeTrue())
			first = <-timers
			g.Expect(first.Wait).To(Equal(minutes * time.Minute))
			g.Expect(delay(keyA)).To(Equal(first.Wait))
			s.Clock.Advance(first.Wait)
		}

		// A succeeds. B hasn't retried yet; its second failure waits two minutes.
		s.Engine.OnScan(nil)
		g.Expect(first.Fire()).To(BeTrue())
		result, err := s.Client.Findings(ctx, keyA)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(result.Findings).To(HaveLen(3))
		s.Engine.OnScan(func(context.Context, string, string) error { return errors.New("I/O error") })
		g.Expect(second.Fire()).To(BeTrue())
		second = <-timers
		g.Expect(second.Wait).To(Equal(2 * time.Minute))
		// A switch tries both, even before B's timer. A's count starts over.
		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
		s.Update()
		g.Expect([]time.Duration{(<-timers).Wait, (<-timers).Wait}).To(ConsistOf(time.Minute, 4*time.Minute))
		g.Expect(delay(keyB)).To(Equal(4 * time.Minute))
		g.Expect(second.Fire()).To(BeFalse())
		// Replacing the SBOM also starts a new backoff.
		s.Upload(imageB, linuxArm64)
		g.Expect((<-timers).Wait).To(Equal(time.Minute))
		g.Expect(delay(keyB)).To(Equal(time.Minute))
	})

	t.Run("a scan of the rescan after a switch", func(t *testing.T) {
		g := NewWithT(t)
		s, timers := scannerWithTimers(t)
		keys := []scanner.ImageKey{s.Upload(imageA, linuxArm64), s.Upload(imageB, linuxArm64)}
		builds := func() []string {
			builds := make([]string, 0, len(keys))
			for _, key := range keys {
				result, err := s.Client.Findings(ctx, key)
				g.Expect(err).ToNot(HaveOccurred())
				builds = append(builds, result.Database)
			}
			return builds
		}

		// The first scan with the new build fails.
		var fail atomic.Bool
		fail.Store(true)
		var scans atomic.Int32
		s.Engine.OnScan(func(context.Context, string, string) error {
			scans.Add(1)
			if fail.CompareAndSwap(true, false) {
				return errors.New("input/output error")
			}
			return nil
		})
		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
		s.Update()
		// The image keeps the findings of the build before.
		g.Expect(builds()).To(ConsistOf("db-1", "db-2"))
		g.Expect(scans.Load()).To(BeEquivalentTo(2))

		s.Clock.Advance(time.Minute)
		g.Expect((<-timers).Fire()).To(BeTrue())
		g.Expect(builds()).To(Equal([]string{"db-2", "db-2"}))
		g.Expect(scans.Load()).To(BeEquivalentTo(3))
	})

	t.Run("a retry put off for an old database waits for a switch", func(t *testing.T) {
		g := NewWithT(t)
		s, timers := scannerWithTimers(t)
		s.Engine.OnScan(func(context.Context, string, string) error { return errors.New("I/O error") })
		s.Upload(imageA, linuxArm64)
		s.Clock.Advance(server.DefaultDatabaseMaxAge)
		g.Expect((<-timers).Fire()).To(BeTrue())
		g.Expect(timers).ToNot(Receive())
		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
		s.Update()
		g.Expect((<-timers).Wait).To(Equal(2*time.Minute), "only the two failed scans count")
	})

	t.Run("retention removes a stored SBOM while its retry runs", func(t *testing.T) {
		g := NewWithT(t)
		s, timers := scannerWithTimers(t)
		s.Upload(imageA, linuxArm64)
		info := s.Engine.Info()
		info.ScanRevision++
		s.Engine.SetInfo(info)
		s.Engine.OnScan(func(context.Context, string, string) error { return errors.New("I/O error") })
		s.Restart()
		retry := <-timers

		entered, gate := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		s.Engine.OnScan(func(context.Context, string, string) error {
			close(entered)
			<-gate
			return errors.New("I/O error")
		})
		go retry.Fire()
		<-entered
		s.Clock.Advance(server.DefaultRetention + time.Hour)
		g.Expect(s.Client.SetImagesInUse(ctx, nil)).To(Equal(1))
		release()
		s.Wait()
		g.Expect(timers).To(BeEmpty(), "the failed retry must not schedule another")
	})

	// An SBOM that the engine cannot read is removed: it is not a scan
	// to try again.
	t.Run("not an SBOM that is not valid", func(t *testing.T) {
		g := NewWithT(t)
		s := fake.Start(t)
		key := fake.Key(imageA, linuxArm64)
		var scans atomic.Int32
		s.Engine.OnScan(func(context.Context, string, string) error {
			scans.Add(1)
			return nil
		})
		g.Expect(put(s, key, compress(t, []byte("not an SBOM")))).To(Succeed())
		s.Wait()
		_, err := s.Client.Findings(ctx, key)
		g.Expect(err).To(apiError(http.StatusNotFound, scanner.ReasonSBOMNotFound))

		s.Update()
		g.Expect(scans.Load()).To(BeEquivalentTo(1))
	})
}

// The time limit cancels the context of a scan and does nothing else.
// Findings that the engine returns just after it are valid: they are
// kept, and the scan is not reported as one that took too long.
func TestServer_ScanTimeout_FindingsAfterTheLimit(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		o.ScanTimeout = 20 * time.Millisecond
	}))
	s.Engine.OnScan(func(ctx context.Context, _, _ string) error {
		<-ctx.Done()
		return nil
	})

	key := s.Upload(imageA, linuxArm64)

	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.Findings).To(HaveLen(3))
}

// An engine gets the path of an SBOM in the temp directory, which does not
// name the image. The context of the scan does, for what the engine logs.
func TestServer_ScanNamesTheImage(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	keys := make(chan scanner.ImageKey, 4)
	s.Engine.OnScan(func(ctx context.Context, _, _ string) error {
		key, _ := scanner.ImageKeyFrom(ctx)
		keys <- key
		return nil
	})

	keyA := s.Upload(imageA, linuxArm64)
	g.Expect(<-keys).To(Equal(keyA))

	// The scan after a new build of the database names it too.
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	s.Update()
	g.Expect(<-keys).To(Equal(keyA))
}

// Distribution, its end-of-life date and unsupportedOS are stored and served independently of findings.
func TestServer_DistributionAndUnsupportedOS(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	s.Engine.SetDistribution("", "")
	key := s.Upload(imageA, linuxArm64)
	result, err := s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(result.UnsupportedOS).To(BeEmpty())
	g.Expect(result.Distribution).To(BeEmpty())
	g.Expect(result.DistributionEOL).To(BeEmpty())
	file := readFindingsFile(t, s, hexA)
	g.Expect(file).ToNot(ContainSubstring(`"unsupportedOS"`))
	g.Expect(file).ToNot(ContainSubstring(`"distribution"`))
	g.Expect(file).ToNot(ContainSubstring(`"distributionEOL"`))
	want := *result
	want.Distribution = "rocky 9.4"
	want.DistributionEOL = "2032-05-31"
	want.UnsupportedOS = "rockylinux 9.4"

	s.Engine.SetDistribution(want.Distribution, want.DistributionEOL)
	s.Engine.SetUnsupportedOS(want.UnsupportedOS)
	sbom, err := fake.CompressedSBOM(imageA, linuxArm64)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(put(s, key, sbom)).To(Succeed())
	s.Wait()

	result, err = s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(*result).To(Equal(want))
	file = readFindingsFile(t, s, hexA)
	g.Expect(file).To(ContainSubstring(`"distribution":"rocky 9.4"`))
	g.Expect(file).To(ContainSubstring(`"distributionEOL":"2032-05-31"`))
	g.Expect(file).To(ContainSubstring(`"unsupportedOS":"rockylinux 9.4"`))

	// The file is what a scanner serves after a restart, with no scan.
	s.Engine.SetUnsupportedOS("")
	s.Engine.SetDistribution("", "")
	s.Restart()
	result, err = s.Client.Findings(ctx, key)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(*result).To(Equal(want))
}

// readFindingsFile returns the findings file of an image as it is on the
// volume, decompressed.
func readFindingsFile(t *testing.T, s *fake.Scanner, hex string) string {
	t.Helper()
	data, err := os.ReadFile(findingsFile(s, hex))
	if err != nil {
		t.Fatal(err)
	}
	decoder, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	content, err := decoder.DecodeAll(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}
