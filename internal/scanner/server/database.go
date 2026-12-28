// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

var (
	// errNoDatabase is the error of a scan or a lookup
	// that finds no build of the database it needs.
	errNoDatabase = errors.New("the database is not downloaded")

	// errDatabaseTooOld is the error of a scan that finds a vulnerability
	// database past the maximum age.
	errDatabaseTooOld = errors.New("the vulnerability database is too old to scan with")
)

// maxBuildAhead is how far after now the time of a build can be. The
// clocks of a publisher and of a node differ by minutes, not by a day. A
// build that says it was made later than that has a time that cannot be
// true: its age would be negative, so it would never be too old to scan
// with, and every later build would be refused as older than it.
const maxBuildAhead = 24 * time.Hour

// database is one database of the engine with its builds on the volume
// and the results of checking them.
type database struct {
	// title names the database in logs and errors.
	title string

	// source is the engine's side of the database.
	source scanner.Database

	// builds is its directory on the volume.
	builds *store.Builds

	// failedChecks remembers downloaded builds that failed their check.
	// Only the update holding Server.updateMu reads or writes it.
	failedChecks map[string]failedCheck

	// mu guards the fields below.
	mu sync.Mutex

	// build is the name of the build in use, empty when there is none,
	// dir its directory, built the time the publisher built it and size
	// its size on disk in bytes.
	build string
	dir   string
	built time.Time
	size  int64

	// lastError says why the last update failed or was skipped.
	lastError string

	// rescanned is the name of the build that every stored SBOM was
	// last scanned with. While it is not the build in use, a rescan is
	// due: one that was interrupted is done again.
	rescanned string

	// refused is the name of a build that was downloaded and not put in
	// use because it is older than the one in use, and refusedWhy the
	// error that says so. It is not downloaded a second time.
	refused    string
	refusedWhy string

	// readers counts the scans and lookups that read each build,
	// and released is closed when a build loses its last reader.
	readers  map[string]int
	released chan struct{}
}

// failedCheck records why a downloaded build failed its last check. retryAt
// is zero after the first failure, so the next update can download it again.
type failedCheck struct {
	why     string
	retryAt time.Time
}

// newDatabase opens the directory of a database on the volume, which
// removes what a kill during an update left there.
func newDatabase(title, dir string, source scanner.Database, st *store.Store) (*database, error) {
	if source == nil {
		return nil, fmt.Errorf("the engine has no %s", title)
	}
	builds, err := st.Builds(dir)
	if err != nil {
		return nil, err
	}
	return &database{
		title:        title,
		source:       source,
		builds:       builds,
		failedChecks: make(map[string]failedCheck),
		readers:      make(map[string]int),
		released:     make(chan struct{}),
	}, nil
}

// use is one build of a database while a scan or a lookup reads it.
type use struct {
	build string
	dir   string
	built time.Time

	// release ends the use. The directory can be removed after it.
	release func()
}

// acquire returns the build in use and counts the caller as its reader,
// until the caller releases it. A build with a reader is never removed.
func (d *database) acquire() (use, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.build == "" {
		return use{}, fmt.Errorf("%s: %w", d.title, errNoDatabase)
	}
	build := d.build
	d.readers[build]++
	return use{
		build: build,
		dir:   d.dir,
		built: d.built,
		release: sync.OnceFunc(func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.readers[build]--
			if d.readers[build] == 0 {
				delete(d.readers, build)
				close(d.released)
				d.released = make(chan struct{})
			}
		}),
	}, nil
}

// waitUnused returns when nothing reads a build any more. It is called
// for a build that is no longer in use, which gets no new reader.
func (d *database) waitUnused(ctx context.Context, build string) error {
	for {
		d.mu.Lock()
		readers, released := d.readers[build], d.released
		d.mu.Unlock()
		if readers == 0 {
			return nil
		}
		select {
		case <-released:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// closeUnused waits until nothing reads a build that is not in use, and
// has the engine close it if it is on the volume. It comes before the
// directory of a build is removed or replaced, whoever asks for that. It
// gives up when ctx is done.
func (d *database) closeUnused(ctx context.Context, build string) error {
	if err := d.waitUnused(ctx, build); err != nil {
		return fmt.Errorf("build %s is still read: %w", build, err)
	}
	onVolume, err := d.builds.List()
	if err != nil {
		return err
	}
	if !slices.Contains(onVolume, build) {
		return nil
	}
	return d.source.Close(d.builds.Dir(build))
}

// current returns the name of the build in use and the time it was built.
// The name is empty when there is none.
func (d *database) current() (string, time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.build, d.built
}

// currentBuild returns the name of the build in use, empty when there
// is none.
func (d *database) currentBuild() string {
	build, _ := d.current()
	return build
}

// set puts a build in use.
func (d *database) set(build, dir string, built time.Time) {
	// The size is what the next update needs room for. A build that
	// cannot be sized counts as empty, and the update is tried.
	size, _ := d.builds.Size(build)

	d.mu.Lock()
	defer d.mu.Unlock()
	d.build, d.dir, d.built, d.size = build, dir, built, size
}

// setRescanned records that every stored SBOM was scanned with a build.
func (d *database) setRescanned(build string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rescanned = build
}

// rescanDue says whether the stored SBOMs have not all been scanned
// with the build in use.
func (d *database) rescanDue() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rescanned != d.build
}

// setError records why the last update failed. An empty text clears it.
func (d *database) setError(text string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastError = text
}

// status returns the state of the database at the given time. maxAge is
// the age past which the build is too old, zero for a database that has
// no such age.
func (d *database) status(now time.Time, maxAge time.Duration) scanner.DatabaseStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	status := scanner.DatabaseStatus{Error: d.lastError}
	if d.build == "" {
		return status
	}
	built := d.built
	age := now.Sub(built)
	status.Downloaded = true
	status.Build = d.build
	status.Built = &built
	status.AgeSeconds = int64(age / time.Second)
	status.TooOld = maxAge > 0 && age > maxAge
	return status
}

// check has the engine check the build in dir and returns the time the
// publisher built it. A build that passes the check of the engine and
// says it was built more than maxBuildAhead after now fails the check.
func (s *Server) check(ctx context.Context, d *database, dir string) (time.Time, error) {
	built, err := d.source.Check(ctx, dir)
	if err != nil {
		return time.Time{}, err
	}
	if now := s.opts.Now(); built.Sub(now) > maxBuildAhead {
		return time.Time{}, fmt.Errorf("it says it was built at %s, which is more than %s after now, %s",
			built.UTC().Format(time.RFC3339), maxBuildAhead, now.UTC().Format(time.RFC3339))
	}
	return built, nil
}

// open puts the build that the link on the volume points at in use, once
// it passes the engine's check. A build that fails the check is removed:
// the database is then missing and the next update downloads it. A check
// that was cut short says nothing about the build, which is left alone.
// The error is the one of a volume that does not say which build is in
// use: nothing is known about the database then, and nothing is to be
// downloaded over it or removed.
func (s *Server) open(ctx context.Context, d *database) error {
	build, dir, err := d.builds.Current()
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		s.log.Error("failed to read the build in use", "database", d.title, "error", err)
		d.setError(err.Error())
		return err
	}
	checkCtx, cancel := context.WithTimeout(ctx, s.opts.DatabaseDownloadTimeout)
	defer cancel()
	built, err := s.check(checkCtx, d, dir)
	if err != nil && checkCtx.Err() != nil {
		s.log.Error("the check of the build on the volume was cut short",
			"database", d.title, "build", build, "error", err)
		d.setError(fmt.Sprintf("the check of build %s was cut short: %v", build, err))
		_ = d.source.Close(dir)
		return nil
	}
	if err != nil {
		s.log.Error("the build on the volume failed its check and is removed",
			"database", d.title, "build", build, "error", err)
		d.setError(fmt.Sprintf("build %s failed its check and was removed: %v", build, err))
		if err := errors.Join(d.source.Close(dir), d.builds.RemoveCurrent()); err != nil {
			s.log.Error("failed to remove the build", "database", d.title, "build", build, "error", err)
		}
		return nil
	}
	d.set(build, dir, built)
	s.log.Info("database opened", "database", d.title, "build", build, "built", built)
	return nil
}

// UpdateDatabases checks each database of the engine for a newer build
// and switches to it: the build is downloaded into an empty directory,
// checked, and only then put in use. After a switch of the vulnerability
// database every stored SBOM is scanned again, and a build that is not in
// use is removed once nothing reads it. A build that fails its check does
// not replace the one in use. The update reports an error if any database
// fails, including one whose download is held. What an earlier call left
// undone after a switch, because it was interrupted, is done by the next
// one. It returns when all of that is done.
func (s *Server) UpdateDatabases(ctx context.Context) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	var errs []error
	for _, d := range s.databases() {
		// The work that follows a switch does not depend on this
		// pass having made one, nor on it having found the publisher.
		err := errors.Join(s.switchToLatest(ctx, d), s.finishSwitch(ctx, d))
		if err != nil {
			d.setError(err.Error())
			errs = append(errs, fmt.Errorf("%s: %w", d.title, err))
			continue
		}
		d.setError("")
	}
	return errors.Join(errs...)
}

// switchToLatest downloads the newest build of a database, when it is not
// the one in use, and puts it in use. After two failed checks of a download
// of the same build, it waits a check interval before downloading it again.
func (s *Server) switchToLatest(ctx context.Context, d *database) error {
	if d.currentBuild() == "" {
		// The build on the volume may not have been opened at start,
		// when its check was cut short.
		if err := s.open(ctx, d); err != nil {
			return err
		}
	}
	latestCtx, cancel := context.WithTimeout(ctx, latestTimeout)
	latest, err := d.source.Latest(latestCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("failed to find the newest build: %w", err)
	}
	if err := store.ValidateBuild(latest); err != nil {
		return err
	}
	old, oldBuilt := d.current()
	if latest == old {
		return nil
	}
	if old == "" {
		// The build on the volume was not opened, since its check was
		// cut short. When it is the newest, the next pass checks it
		// again: a download would not replace a build that is linked.
		if linked, _, err := d.builds.Current(); err == nil && linked == latest {
			return fmt.Errorf("build %s is on the volume and its check did not finish", latest)
		}
	}
	d.mu.Lock()
	refused, refusedWhy := d.refused, d.refusedWhy
	d.mu.Unlock()
	if latest == refused {
		return errors.New(refusedWhy)
	}
	if failure := d.failedChecks[latest]; !failure.retryAt.IsZero() && s.opts.Now().Before(failure.retryAt) {
		return fmt.Errorf("build %s failed its check repeatedly: %s; download deferred until %s",
			latest, failure.why, failure.retryAt.UTC().Format(time.RFC3339))
	}
	room, err := s.roomFor(d)
	if err != nil {
		return err
	}

	next, err := d.builds.Next()
	if err != nil {
		return err
	}
	s.log.Info("downloading a database build", "database", d.title, "build", latest)
	downloadCtx, cancel := context.WithTimeout(ctx, s.opts.DatabaseDownloadTimeout)
	defer cancel()
	if err := d.source.Download(downloadCtx, latest, next, room); err != nil {
		return errors.Join(fmt.Errorf("failed to download build %s: %w", latest, err), d.builds.DiscardNext())
	}
	// The check reads the whole build, which on a slow volume takes as
	// long as its download: it gets the same time.
	checkCtx, cancel := context.WithTimeout(ctx, s.opts.DatabaseDownloadTimeout)
	defer cancel()
	built, err := s.check(checkCtx, d, next)
	if err == nil {
		delete(d.failedChecks, latest)
	} else if ctx.Err() == nil {
		failure := failedCheck{why: err.Error()}
		if _, failed := d.failedChecks[latest]; failed {
			failure.retryAt = s.opts.Now().Add(s.opts.DatabaseCheckInterval)
		}
		d.failedChecks[latest] = failure
	}
	// The engine may have opened the build to check it, under a path
	// that the switch renames.
	if err != nil {
		err = fmt.Errorf("build %s failed its check: %w", latest, err)
	}
	if closeErr := d.source.Close(next); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("failed to close build %s: %w", latest, closeErr))
	}
	if err != nil {
		return errors.Join(err, d.builds.DiscardNext())
	}
	if old != "" && built.Before(oldBuilt) {
		// A publisher that names an older build as its newest has gone
		// back. The newer advisories of the build in use are kept.
		why := fmt.Sprintf("build %s was built at %s, before build %s in use, which was built at %s: it is not used",
			latest, built.UTC().Format(time.RFC3339), old, oldBuilt.UTC().Format(time.RFC3339))
		d.mu.Lock()
		d.refused, d.refusedWhy = latest, why
		d.mu.Unlock()
		return errors.Join(errors.New(why), d.builds.DiscardNext())
	}
	// The publisher can name a build again that the scanner has left and
	// that is still on the volume, because a scan reads it. The switch
	// replaces that directory, so it waits as a removal does: a build
	// with a reader is never removed. It gets no new reader meanwhile.
	if err := d.closeUnused(ctx, latest); err != nil {
		return errors.Join(fmt.Errorf("build %s cannot be replaced: %w", latest, err), d.builds.DiscardNext())
	}
	if err := d.builds.Switch(latest); err != nil {
		// A switch can fail after the link was moved. What is in memory
		// follows the volume, or every later update would be refused.
		if current, dir, currentErr := d.builds.Current(); currentErr == nil && current == latest {
			d.set(latest, dir, built)
			s.log.Info("database switched", "database", d.title, "build", latest, "built", built, "previous", old)
		}
		return errors.Join(err, d.builds.DiscardNext())
	}
	d.set(latest, d.builds.Dir(latest), built)
	s.log.Info("database switched", "database", d.title, "build", latest, "built", built, "previous", old)
	return nil
}

// finishSwitch does what follows a switch, and what an earlier call that
// was interrupted left of it: it scans every stored SBOM with the build
// of the vulnerability database in use, and removes the builds that are
// neither in use nor read. Once the SBOMs are scanned with the build, it
// scans again the ones whose last scan failed.
func (s *Server) finishSwitch(ctx context.Context, d *database) error {
	switch {
	case d != s.vulnDB:
	case d.rescanDue():
		// A scan that started before the switch holds the lock of its
		// image until its findings are written, and the rescan of that
		// image waits for the lock: the findings of the old build are
		// never written after those of the new one.
		if err := s.rescanStale(ctx); err != nil {
			return fmt.Errorf("the scan of the stored SBOMs did not finish: %w", err)
		}
	default:
		// What failed for a reason that may have passed is tried again.
		if err := s.rescanFailed(ctx); err != nil {
			return fmt.Errorf("the scan of the SBOMs that had failed did not finish: %w", err)
		}
	}

	builds, err := d.builds.List()
	if err != nil {
		return err
	}
	// The build that the link points at is kept also when it is not
	// open, as after a check that was cut short.
	linked, _, err := d.builds.Current()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var errs []error
	for _, build := range builds {
		if build == d.currentBuild() || build == linked {
			continue
		}
		// A build that is not in use gets no new reader.
		if err := d.closeUnused(ctx, build); err != nil {
			if ctx.Err() != nil {
				return errors.Join(append(errs, err)...)
			}
			errs = append(errs, err)
			continue
		}
		if err := d.builds.Remove(build); err != nil {
			errs = append(errs, err)
			continue
		}
		s.log.Info("database build removed", "database", d.title, "build", build)
	}
	return errors.Join(errs...)
}

// roomFor returns the number of bytes that the download of a build of a
// database can write to the volume: what the volume has left, less the
// size of the largest upload, which is the room that an SBOM needs to be
// taken (volumeFull). The engine stops a download there. Its own limit
// for a build is of many gigabytes, and without the room a publisher or
// a mirror that serves such a build would fill the volume, and the SBOMs
// would be refused until the download is discarded.
//
// The update is skipped, with an error, when the volume has no such room,
// and when it has less than a second build is taken to need next to the
// one in use: the size of the build in use and a quarter more, for its
// growth and for the archive it is unpacked from. The size of a first
// build is not known, so it is tried with the room there is.
func (s *Server) roomFor(d *database) (int64, error) {
	d.mu.Lock()
	need := d.size + d.size/4
	d.mu.Unlock()
	usage, err := s.opts.VolumeUsage()
	if err != nil {
		return 0, err
	}
	room := usage.Available - s.opts.MaxUploadSize
	switch {
	case room <= 0:
		return 0, fmt.Errorf("update skipped: the volume has %d bytes left, and %d are kept for the uploads",
			usage.Available, s.opts.MaxUploadSize)
	case room < need:
		return 0, fmt.Errorf("update skipped: the volume has %d bytes left, %d are kept for the uploads and a second build needs %d",
			usage.Available, s.opts.MaxUploadSize, need)
	}
	return room, nil
}
