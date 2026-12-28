// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// enqueue has the SBOM of an image scanned in the background. However
// often it is called, one goroutine scans the image, and at most one more
// scan waits: a call made while the image is scanned has it looked at
// once more after that scan, which does nothing when the findings are
// those of the stored SBOM.
func (s *Server) enqueue(key scanner.ImageKey) {
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	if _, queued := s.queued[key]; queued {
		s.queued[key] = true
		s.mu.Unlock()
		return
	}
	s.queued[key] = false
	s.pending++
	s.mu.Unlock()

	go func() {
		defer s.end()
		for {
			s.scan(s.ctx, key, scanRequest{})
			if !s.again(key) {
				return
			}
		}
	}()
}

// again says whether the image was asked for while it was scanned, and
// takes it off the queue when it was not.
func (s *Server) again(key scanner.ImageKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.queued[key] && s.ctx.Err() == nil {
		s.queued[key] = false
		return true
	}
	delete(s.queued, key)
	return false
}

// begin counts a scan that waits or runs.
func (s *Server) begin() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending++
}

// end takes a scan off the count.
func (s *Server) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending--
	if s.pending == 0 {
		close(s.idle)
		s.idle = make(chan struct{})
	}
}

// scanRequest distinguishes a scan for an upload or a findings read (the
// zero value), the retry of a specific failure, and a full rescan on
// startup or a database switch.
type scanRequest struct {
	retry  *scanFailure
	rescan bool
}

// scan scans the SBOM of an image once it has a slot, and records what
// came of it. Scans of one image run one after the other. A scan whose
// SBOM was replaced while it ran is thrown away and done again. The
// error of a scan is recorded for the SBOM that it read, and not when
// another was uploaded since: that one has a scan of its own to come.
// After taking the lock, only a full rescan may bypass a failure's backoff.
func (s *Server) scan(ctx context.Context, key scanner.ImageKey, request scanRequest) {
	// The lock comes first: a scan that waits for another scan of its
	// image must not hold a slot while it does.
	unlock, err := s.lockImage(ctx, key)
	if err != nil {
		return
	}
	defer unlock()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return
	}

	var upload uint64
	for {
		if ctx.Err() != nil {
			return
		}
		upload = s.uploadForScan(key, request)
		if upload == 0 {
			return
		}
		err = s.scanStored(ctx, key)
		if !errors.Is(err, store.ErrReplaced) {
			break
		}
		s.log.Info("scan thrown away, the SBOM changed while it was scanned", "image", key.String())
	}
	switch {
	case err == nil:
		s.forgetFailure(key)
	case errors.Is(err, store.ErrNotFound):
		// The SBOM is gone, or it was of no use and is gone now.
		s.forgetFailure(key)
		s.log.Info("no SBOM to scan", "image", key.String(), "reason", err.Error())
	case errors.Is(err, errNoDatabase), errors.Is(err, errDatabaseTooOld):
		// The SBOM is scanned after the next switch of the database.
		s.log.Info("scan put off", "image", key.String(), "reason", err.Error())
	case ctx.Err() != nil:
		// The server is closing. The SBOM is scanned at the next start.
	default:
		recorded := s.setFailureOf(key, upload, err.Error())
		s.log.Error("scan failed", "image", key.String(), "error", err, "uploadedSince", !recorded)
	}
}

// scanRevision picks the SBOM of an image that an engine at the SBOM
// revision own scans: the one of its own revision, or else the one of the
// highest revision below. It never picks one above, which a newer engine
// made before the scanner was rolled back. It returns false when the
// image has no SBOM that the engine can scan.
func scanRevision(revisions []int, own int) (int, bool) {
	best := 0
	for _, revision := range revisions {
		if revision <= own && revision > best {
			best = revision
		}
	}
	return best, best > 0
}

// scanStored scans the SBOM of an image against the build of the
// vulnerability database in use and stores the findings. It does not scan
// when the engine, its version, the SBOM and scan revisions and the
// database build match the stored findings. The error is store.ErrReplaced
// when the SBOM changed while it was scanned.
func (s *Server) scanStored(ctx context.Context, key scanner.ImageKey) error {
	revisions, err := s.store.SBOMRevisions(key)
	if err != nil {
		return err
	}
	revision, ok := scanRevision(revisions, s.info.SBOMRevision)
	if !ok {
		return fmt.Errorf("SBOM of %s that the engine can scan: %w", key, store.ErrNotFound)
	}
	db, err := s.vulnDB.acquire()
	if err != nil {
		return err
	}
	defer db.release()
	if s.opts.Now().Sub(db.built) > s.opts.DatabaseMaxAge {
		return errDatabaseTooOld
	}

	want := scanner.ScanResult{
		Engine:        s.info.Name,
		EngineVersion: s.info.Version,
		SBOMRevision:  revision,
		ScanRevision:  s.info.ScanRevision,
		Database:      db.build,
	}
	if have, err := s.store.ReadFindings(key); err == nil && madeBy(*have, want) {
		// A kill after the findings were written leaves the SBOMs of
		// the other revisions, so they are removed here too.
		return s.removeOtherRevisions(key, revision)
	}

	sbom, upload, err := s.store.ExtractSBOM(key, revision)
	if err != nil {
		return err
	}
	defer sbom.Discard()
	// The engine reads the file by its path, maybe from another process.
	if err := sbom.Close(); err != nil {
		return err
	}

	// The limit cancels the context and nothing else: findings that the
	// engine returns after it are valid and are kept, and an error that
	// it returns after it is reported as a scan that took too long.
	scanCtx, cancel := context.WithTimeout(scanner.WithImageKey(ctx, key), s.opts.ScanTimeout)
	defer cancel()
	scanned, err := s.engine.Scan(scanCtx, sbom.Path(), db.dir)
	want.Findings, want.UnsupportedOS = scanned.Findings, scanned.UnsupportedOS
	switch {
	case errors.Is(err, scanner.ErrInvalidSBOM):
		// Only the SBOM that was read goes, and only if it is still the
		// stored one. An SBOM that cannot be removed would be scanned
		// again for the same answer, so that is a failed scan.
		if removeErr := s.store.RemoveSBOM(key, revision, upload); removeErr != nil {
			if errors.Is(removeErr, store.ErrReplaced) {
				return removeErr
			}
			return fmt.Errorf("%v, and it cannot be removed: %w", err, removeErr)
		}
		return fmt.Errorf("%w, it was removed: %w", err, store.ErrNotFound)
	case err != nil && errors.Is(scanCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		return fmt.Errorf("the scan was stopped, it took longer than the %s a scan can take: %w",
			s.opts.ScanTimeout, err)
	case err != nil:
		return err
	}
	for i, finding := range want.Findings {
		if err := finding.Validate(); err != nil {
			return fmt.Errorf("finding %d of the engine is not valid: %w", i, err)
		}
	}
	if err := s.store.WriteFindings(key, want, upload); err != nil {
		return err
	}
	return s.removeOtherRevisions(key, revision)
}

// removeOtherRevisions removes the SBOMs of an image that the findings of
// the engine's own revision have made useless: the older one, which was
// in use until those findings were stored, and any of a higher revision.
// It does nothing after a scan of an older revision, which stays in use.
func (s *Server) removeOtherRevisions(key scanner.ImageKey, scanned int) error {
	if scanned != s.info.SBOMRevision {
		return nil
	}
	return s.store.RemoveOtherSBOMs(key, scanned)
}

// madeBy says whether the engine, its version, both revisions and the
// database build match those of the stored findings.
func madeBy(have, want scanner.ScanResult) bool {
	return have.Engine == want.Engine && have.EngineVersion == want.EngineVersion &&
		have.SBOMRevision == want.SBOMRevision && have.ScanRevision == want.ScanRevision &&
		have.Database == want.Database
}

// rescanStale scans every stored SBOM whose findings are missing or stale
// according to madeBy, and returns when the scans are done. After a switch
// of the database that is every SBOM. It does nothing while no database
// can be scanned with. An unfinished rescan is due at the next database update.
// A scan that fails schedules its own retry.
func (s *Server) rescanStale(ctx context.Context) error {
	build, built := s.vulnDB.current()
	if build == "" || s.opts.Now().Sub(built) > s.opts.DatabaseMaxAge {
		s.vulnDB.setRescanned(build)
		return nil
	}
	sboms, err := s.store.SBOMs()
	if err != nil {
		return err
	}
	keys := make(map[scanner.ImageKey]struct{}, len(sboms))
	for _, sbom := range sboms {
		keys[sbom.Key] = struct{}{}
	}
	if err := s.scanEach(ctx, slices.Collect(maps.Keys(keys))); err != nil {
		return err
	}
	s.vulnDB.setRescanned(build)
	return nil
}

// scanEach scans the SBOMs of the given images, as many at once as the
// server has slots, and returns when the scans are done. The error is
// the one of ctx when it ended before that.
func (s *Server) scanEach(ctx context.Context, keys []scanner.ImageKey) error {
	queue := make(chan scanner.ImageKey)
	var workers sync.WaitGroup
	for range min(cap(s.slots), len(keys)) {
		workers.Go(func() {
			for key := range queue {
				s.begin()
				s.scan(ctx, key, scanRequest{rescan: true})
				s.end()
			}
		})
	}
	for _, key := range keys {
		queue <- key
	}
	close(queue)
	workers.Wait()
	return ctx.Err()
}

// uploaded counts an upload of an image: what the scan of the SBOM
// before it failed with is void, and what a scan of that SBOM fails
// with from here on is not recorded.
func (s *Server) uploaded(key scanner.ImageKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploadSequence++
	s.uploads[key] = s.uploadSequence
	s.forgetFailureLocked(key)
}

// uploadForScan returns zero if another attempt superseded this request.
// An SBOM found on the volume also gets a number: if retention removes it
// while the scan runs, that scan must not schedule a retry for it.
func (s *Server) uploadForScan(key scanner.ImageKey, request scanRequest) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !request.rescan && s.failures[key] != request.retry {
		return 0
	}
	if s.uploads[key] == 0 {
		s.uploadSequence++
		s.uploads[key] = s.uploadSequence
	}
	return s.uploads[key]
}

// scanFailure records a failed attempt and the timer for its next try.
type scanFailure struct {
	message string
	delay   time.Duration
	retryAt time.Time
	stop    func() bool
}

// setFailureOf records a scan error and schedules its retry, unless the image
// was removed or replaced since the scan took its upload number, or the
// server is closing. It says whether it recorded the failure.
func (s *Server) setFailureOf(key scanner.ImageKey, upload uint64, text string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || s.uploads[key] != upload {
		return false
	}
	var previous time.Duration
	if old := s.failures[key]; old != nil {
		previous = old.delay
		s.forgetFailureLocked(key)
	}
	delay := nextRetry(previous)
	f := &scanFailure{message: text, delay: delay, retryAt: s.opts.Now().Add(delay)}
	s.failures[key] = f
	s.retries.Add(1)
	f.stop = s.opts.AfterFunc(delay, func() {
		defer s.retries.Done()
		s.begin()
		defer s.end()
		s.scan(s.ctx, key, scanRequest{retry: f})
	})
	return true
}

// forgetFailure cancels the retry and clears the backoff for the image.
func (s *Server) forgetFailure(key scanner.ImageKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgetFailureLocked(key)
}

// forgetFailureLocked stops a timer under mu. A callback already running
// checks the identity of the failure under the image lock and counts its own end.
func (s *Server) forgetFailureLocked(key scanner.ImageKey) {
	if f := s.failures[key]; f != nil && f.stop() {
		s.retries.Done()
	}
	delete(s.failures, key)
}

// failure returns the last failed attempt, or nil when there is none.
func (s *Server) failure(key scanner.ImageKey) *scanFailure {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures[key]
}

// forgetRemoved drops the scan errors and the upload numbers of the
// images that have no SBOM any more. It is called after the retention
// removed SBOMs.
func (s *Server) forgetRemoved() {
	s.mu.Lock()
	uploads := maps.Clone(s.uploads)
	s.mu.Unlock()

	for key, upload := range uploads {
		if revisions, err := s.store.SBOMRevisions(key); err != nil || len(revisions) > 0 {
			continue
		}
		s.mu.Lock()
		// An upload stores its SBOM before it is counted here: one
		// that came since the look at the volume has another number.
		if s.uploads[key] == upload {
			delete(s.uploads, key)
			s.forgetFailureLocked(key)
		}
		s.mu.Unlock()
	}
}
