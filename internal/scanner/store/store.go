// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package store keeps the files of a scanner on its volume: the builds of
// its databases, one SBOM per image and platform, and the findings of each.
//
// Everything is under one directory named after the engine, so that two
// engines never read each other's files:
//
//	<engine>/
//	  db/
//	    current                  link to the build in use
//	    <build>/                 a database build, unpacked
//	    next/                    a build being downloaded
//	  sboms/
//	    sha256/<digest>/
//	      <os>-<arch>.r<revision>.json.zst
//	  findings/
//	    sha256/<digest>/
//	      <os>-<arch>.json.zst
//	  tmp/                       files being written
//
// A second database of the engine, such as an index of Java archives, has
// a directory of its own next to db/, with the same content.
//
// One scanner at a time has the directory of an engine. Open takes a lock
// on the file <engine>.lock, next to the directory, and holds it until
// Close: a second scanner on the same volume, as when a pod is replaced
// while it still runs or two pods of one node mount the volume, waits for
// the first one to end and does not empty tmp/ under it. Once locked, Open
// removes the directory and lock file of each other known engine (grype or
// trivy) if it can take that lock without waiting. A busy lock or a cleanup
// error is logged and does not prevent startup.
//
// A file is written to tmp/, synced, renamed into place, and its directory
// is synced: it exists whole or not at all, whether the process is killed
// or the node loses power. What a kill leaves behind is removed when the
// store is opened. The files are compressed with zstd, which carries a
// checksum of the content: a file that does not decompress or parse is
// reported as missing, so that it is made again.
//
// The findings of an image are always the findings of an SBOM that is
// stored, byte for byte. An SBOM that replaces one of the same revision
// takes the findings of that revision away before it is moved into place,
// findings are written only when the SBOM they were made from is still the
// one stored, and an image is removed findings first. A kill at any point
// leaves an SBOM without findings, which is scanned again, and never
// findings without their SBOM.
//
// Digests, platforms and build names come from outside. Each is checked
// before it becomes a path, and every file is reached through an os.Root,
// which refuses a path that leaves the engine's directory.
package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// DatabaseDir is the name of the directory of the vulnerability database.
	DatabaseDir = "db"

	// JavaIndexDir is the name of the directory of the index of Java archives.
	JavaIndexDir = "java-db"

	sbomsDir    = "sboms"
	findingsDir = "findings"
	tmpDir      = "tmp"

	// lockSuffix is what follows the name of an engine
	// in the name of the lock file of its directory.
	lockSuffix = ".lock"
)

var (
	// lockWait is the time Open waits for a scanner
	// that has the directory of the engine to release it.
	lockWait = 2 * time.Minute

	// lockRetry is the time between two tries to take the lock.
	lockRetry = 250 * time.Millisecond
)

// ErrLocked is the error of Open when another scanner has the directory
// of the engine and does not release it in time.
var ErrLocked = errors.New("another scanner has the directory of the engine")

// ErrNotFound is the error for a file that the store does not have.
// A damaged file is reported with this error too.
var ErrNotFound = errors.New("not found")

// ErrReplaced is the error of findings that are not written because the
// SBOM they were made from is not the stored one any more: it was
// replaced or removed while it was scanned.
var ErrReplaced = errors.New("the SBOM was replaced or removed since it was read")

// engineRegexp matches the name of an engine, which is a directory name.
var engineRegexp = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// Store is the directory of one engine on the volume.
// Its methods can be called from several goroutines.
type Store struct {
	// dir is the absolute path of the engine's directory.
	dir string

	// root is that directory. Every file is opened through it.
	root *os.Root

	// lock is the lock file of the directory, which is locked
	// for as long as the store is open.
	lock *os.File

	// mu is held while a file is moved into place or removed. It is
	// held for one file or one image at a time, never for a scan. It
	// makes one step of what has to be one: the move of an SBOM with
	// the removal of the findings it outdates, the check that an SBOM
	// is still the stored one with the move of its findings, and the
	// second look at an SBOM with its removal.
	mu sync.Mutex

	// uploads holds, for each image that got an SBOM since the store was
	// opened, the number of the last one, from sequence. A scan reads it
	// with the SBOM and writes its findings only if it has not changed.
	uploads  map[scanner.ImageKey]uint64
	sequence uint64
}

// Open opens the directory of the engine under dir and creates what is
// missing of it. It removes the files that a kill left in tmp/ and the
// directories and locks of other known engines that are no longer running.
//
// The directory is locked until Close, with an advisory lock on a file
// next to it. When another scanner has the lock, Open says so in the log,
// waits two minutes for it and then fails with ErrLocked: nothing of the
// directory is touched before the lock is taken.
func Open(dir, engine string) (*Store, error) {
	if !engineRegexp.MatchString(engine) {
		return nil, fmt.Errorf("engine name %q cannot be a directory name", engine)
	}
	abs, err := filepath.Abs(filepath.Join(dir, engine))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, fmt.Errorf("failed to create the engine directory: %w", err)
	}
	volume, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	defer volume.Close()
	lock, err := lockDir(volume, engine, lockWait)
	if err != nil {
		return nil, err
	}
	for _, other := range []string{"grype", "trivy"} {
		if other == engine {
			continue
		}
		if err := removeEngine(volume, other); errors.Is(err, ErrLocked) {
			slog.Info("skipping cleanup of a running scanner", "engine", other)
		} else if err != nil {
			slog.Warn("failed to remove files of another scanner", "engine", other, "error", err)
		}
	}
	if err := volume.MkdirAll(engine, 0o755); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to create the engine directory: %w", err), lock.Close())
	}
	root, err := volume.OpenRoot(engine)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to open the engine directory: %w", err), lock.Close())
	}

	s := &Store{dir: abs, root: root, lock: lock, uploads: make(map[scanner.ImageKey]uint64)}
	if err := s.root.RemoveAll(tmpDir); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to empty %s: %w", tmpDir, err), s.Close())
	}
	for _, name := range []string{sbomsDir, findingsDir, tmpDir} {
		if err := s.root.MkdirAll(name, 0o755); err != nil {
			return nil, errors.Join(fmt.Errorf("failed to create %s: %w", name, err), s.Close())
		}
	}
	if err := s.syncDir("."); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

// removeEngine removes the engine directory, then unlinks its lock while
// still holding it. A running scanner keeps both.
func removeEngine(volume *os.Root, engine string) error {
	// Only a directory belongs to the other engine. Leave an unexpected
	// file or link at its name alone.
	info, err := volume.Lstat(engine)
	if err == nil && !info.IsDir() {
		return fmt.Errorf("%s is not an engine directory", engine)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	lockInfo, err := volume.Lstat(engine + lockSuffix)
	if err == nil && !lockInfo.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular lock file", engine+lockSuffix)
	}
	if errors.Is(err, fs.ErrNotExist) && info == nil {
		return nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	lock, err := lockDir(volume, engine, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := volume.RemoveAll(engine); err != nil {
		return err
	}
	return volume.Remove(engine + lockSuffix)
}

// lockDir tries to lock the engine until wait expires. It reopens the named
// file on each try because another engine can replace it between open and flock.
func lockDir(volume *os.Root, engine string, wait time.Duration) (*os.File, error) {
	name := engine + lockSuffix
	deadline := time.Now().Add(wait)
	for waiting := false; ; {
		file, err := volume.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			return nil, fmt.Errorf("failed to open the lock file of the engine directory: %w", err)
		}
		locked, err := tryLockFile(volume, name, file)
		if err != nil {
			return nil, errors.Join(err, file.Close())
		}
		if locked {
			return file, nil
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("%w: %s was not released within %s", ErrLocked, filepath.Join(volume.Name(), name), wait)
		}
		if !waiting {
			waiting = true
			slog.Warn("waiting for another scanner to release the directory of the engine",
				"lock", name, "timeout", wait.String())
		}
		time.Sleep(lockRetry)
	}
}

// tryLockFile tries once to lock file and checks that name still refers to it.
// The caller closes file on failure, releasing any lock on an unlinked file.
func tryLockFile(volume *os.Root, name string, file *os.File) (bool, error) {
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
			return false, nil
		}
		return false, fmt.Errorf("failed to lock %s: %w", name, err)
	}
	locked, err := file.Stat()
	if err != nil {
		return false, err
	}
	named, err := volume.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil && os.SameFile(locked, named), err
}

// Close releases the directory and its lock.
func (s *Store) Close() error {
	return errors.Join(s.root.Close(), s.lock.Close())
}

// Dir returns the absolute path of the engine's directory.
func (s *Store) Dir() string {
	return s.dir
}

// TempDir returns the absolute path of tmp/, the temp directory of the
// scanner. A scanner program sets TMPDIR to it, so that the working files
// of its engine are on the volume and are removed at the next start.
func (s *Store) TempDir() string {
	return filepath.Join(s.dir, tmpDir)
}

// Usage is the usage of the filesystem the store is on.
type Usage struct {
	// Capacity is the size of the filesystem, in bytes.
	Capacity int64

	// Available is what can still be written, in bytes.
	Available int64
}

// Usage asks the filesystem how full it is.
func (s *Store) Usage() (Usage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(s.dir, &st); err != nil {
		return Usage{}, fmt.Errorf("failed to read the volume usage: %w", err)
	}
	// The types of the fields differ between Linux and macOS.
	size := int64(st.Bsize) //nolint:unconvert
	return Usage{
		Capacity:  int64(st.Blocks) * size, //nolint:unconvert
		Available: int64(st.Bavail) * size, //nolint:unconvert
	}, nil
}

// Temp is a file being written in tmp/. It becomes a file of the store
// with SaveSBOM, or it is discarded.
type Temp struct {
	*os.File

	store *Store

	// name is the path of the file from the root of the store.
	name string
}

// CreateTemp creates an empty file in tmp/.
func (s *Store) CreateTemp() (*Temp, error) {
	name := path.Join(tmpDir, rand.Text())
	f, err := s.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, fmt.Errorf("failed to create a temp file: %w", err)
	}
	return &Temp{File: f, store: s, name: name}, nil
}

// Path returns the absolute path of the file, for an engine to read.
func (t *Temp) Path() string {
	return filepath.Join(t.store.dir, filepath.FromSlash(t.name))
}

// Discard closes the file and removes it. It does nothing to a file
// that was moved into place.
func (t *Temp) Discard() error {
	closeErr := t.Close()
	if errors.Is(closeErr, os.ErrClosed) {
		closeErr = nil
	}
	err := t.store.root.Remove(t.name)
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return errors.Join(closeErr, err)
}

// prepare makes the content of a temp file durable and closes it,
// before it is moved to name.
func prepare(t *Temp, name string) error {
	if err := t.Sync(); err != nil {
		return fmt.Errorf("failed to sync %s: %w", name, err)
	}
	if err := t.Close(); err != nil {
		return fmt.Errorf("failed to close %s: %w", name, err)
	}
	return nil
}

// moveLocked moves a prepared temp file to name, a path from the root of
// the store with forward slashes, and makes the move durable. The file is
// whole at name or name is left as it was. The caller holds mu.
func (s *Store) moveLocked(t *Temp, name string) error {
	dir := path.Dir(name)
	if err := s.root.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create %s: %w", dir, err)
	}
	if err := s.root.Rename(t.name, name); err != nil {
		return fmt.Errorf("failed to move %s into place: %w", name, err)
	}
	// The directories above the file may be new, and a new directory
	// is durable only once the one above it is synced.
	for ; dir != "."; dir = path.Dir(dir) {
		if err := s.syncDir(dir); err != nil {
			return err
		}
	}
	return nil
}

// removeLocked removes a file and the directories above it that it leaves
// empty, up to and without the top directory of its kind, and makes the
// removal durable: what is removed after it is then never gone without
// it. A file that does not exist is not an error. The caller holds mu.
func (s *Store) removeLocked(name string) error {
	if err := s.root.Remove(name); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("failed to remove %s: %w", name, err)
	}
	dir := path.Dir(name)
	for ; path.Dir(dir) != "."; dir = path.Dir(dir) {
		// Remove fails on a directory that still has files, which ends the walk.
		if err := s.root.Remove(dir); err != nil {
			break
		}
	}
	return s.syncDir(dir)
}

// exists says whether a file of the store exists.
func (s *Store) exists(name string) (bool, error) {
	_, err := s.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// syncDir makes the entries of a directory durable.
func (s *Store) syncDir(name string) error {
	d, err := s.root.Open(name)
	if err != nil {
		return fmt.Errorf("failed to open %s: %w", name, err)
	}
	if err := d.Sync(); err != nil {
		return errors.Join(fmt.Errorf("failed to sync %s: %w", name, err), d.Close())
	}
	return d.Close()
}

// readDir lists a directory. A directory that does not exist is empty.
func (s *Store) readDir(name string) ([]fs.DirEntry, error) {
	d, err := s.root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := d.ReadDir(-1)
	return entries, errors.Join(err, d.Close())
}
