// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package store

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// sbomFileRegexp matches the name of an SBOM file,
// <os>-<arch>.r<revision>.json.zst.
var sbomFileRegexp = regexp.MustCompile(`^([a-z0-9_]{1,32})-([a-z0-9_]{1,32})\.r([1-9][0-9]{0,8})\.json\.zst$`)

// A zstd skippable frame (magic 0x184D2A50, little-endian payload length)
// keeps the mark in the atomic SBOM file without changing what it decompresses to.
const (
	rootFramePrefix = "\x50\x2a\x4d\x18\x13\x00\x00\x00flux-scanner:root="
	rootFrame       = rootFramePrefix + "1"
	nonRootFrame    = rootFramePrefix + "0"
)

// CreateSBOMTemp opens a temp file marked with whether a root Job made the SBOM.
func (s *Store) CreateSBOMTemp(root bool) (*Temp, error) {
	t, err := s.CreateTemp()
	if err != nil {
		return nil, err
	}
	frame := nonRootFrame
	if root {
		frame = rootFrame
	}
	if _, err := t.WriteString(frame); err != nil {
		return nil, errors.Join(err, t.Discard())
	}
	return t, nil
}

// SBOM is one SBOM file of the store.
type SBOM struct {
	// Key is the image and the platform the SBOM is of.
	Key scanner.ImageKey

	// Revision is the SBOM revision of the engine that made it.
	Revision int

	// ModTime is the last time the image was listed as in use,
	// or the time the SBOM was stored.
	ModTime time.Time

	// Size is the size of the compressed file, in bytes.
	Size int64
}

// imageDir returns the directory of an image under top, which is sboms or
// findings: <top>/<algorithm>/<hex>. The key is checked first.
func imageDir(top string, key scanner.ImageKey) (string, error) {
	if err := key.Validate(); err != nil {
		return "", fmt.Errorf("image key is not valid: %w", err)
	}
	algorithm, hex, _ := strings.Cut(key.Digest, ":")
	return path.Join(top, algorithm, hex), nil
}

// MaxSBOMRevision is the highest SBOM revision that a file of the store
// can be named after.
const MaxSBOMRevision = 999_999_999

// ValidateSBOMRevision checks that the SBOM revision of an engine can be
// part of the name of a file.
func ValidateSBOMRevision(revision int) error {
	if revision < 1 || revision > MaxSBOMRevision {
		return fmt.Errorf("SBOM revision %d is not between 1 and %d", revision, MaxSBOMRevision)
	}
	return nil
}

// sbomFile returns the path of the SBOM of a key at a revision.
func sbomFile(key scanner.ImageKey, revision int) (string, error) {
	dir, err := imageDir(sbomsDir, key)
	if err != nil {
		return "", err
	}
	if err := ValidateSBOMRevision(revision); err != nil {
		return "", err
	}
	return path.Join(dir, fmt.Sprintf("%s-%s.r%d.json.zst", key.OS, key.Arch, revision)), nil
}

// SaveSBOM moves a temp file into place as the SBOM of an image at a
// revision. The file holds the SBOM compressed with zstd. When SaveSBOM
// returns nil the SBOM is durable. An SBOM of the same revision that was
// there is replaced, and its findings are removed first: a kill between
// the two leaves the old SBOM without findings, which is scanned again,
// and never the new SBOM with the findings of the old one. The SBOM of
// another revision and its findings are left as they are. The temp file
// is gone either way.
func (s *Store) SaveSBOM(t *Temp, key scanner.ImageKey, revision int) error {
	name, err := sbomFile(key, revision)
	if err != nil {
		return errors.Join(err, t.Discard())
	}
	if err := prepare(t, name); err != nil {
		return errors.Join(err, t.Discard())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.removeFindingsOfLocked(key, revision); err != nil {
		return errors.Join(err, t.Discard())
	}
	// The upload is counted before the move: a move that fails half-way
	// may have replaced the SBOM, and a scan of the old one that is
	// turned away for nothing only scans again.
	s.sequence++
	s.uploads[key] = s.sequence
	if err := s.moveLocked(t, name); err != nil {
		return errors.Join(err, t.Discard())
	}
	return nil
}

// SBOMRevisions lists the revisions of the SBOMs of an image, lowest
// first. There is more than one while a new revision replaces an old one.
// An image without an SBOM has none.
func (s *Store) SBOMRevisions(key scanner.ImageKey) ([]int, error) {
	sboms, err := s.sbomsOf(key)
	if err != nil {
		return nil, err
	}
	revisions := make([]int, 0, len(sboms))
	for _, sbom := range sboms {
		revisions = append(revisions, sbom.Revision)
	}
	slices.Sort(revisions)
	return revisions, nil
}

// SBOMRoot reads the root mark of a stored SBOM without decompressing it.
func (s *Store) SBOMRoot(key scanner.ImageKey, revision int) (bool, error) {
	name, err := sbomFile(key, revision)
	if err != nil {
		return false, err
	}
	f, err := s.root.Open(name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	return readSBOMRoot(bufio.NewReaderSize(f, len(rootFrame)))
}

// readSBOMRoot checks the leading frame without consuming it. Unmarked SBOMs predate root Jobs.
func readSBOMRoot(reader *bufio.Reader) (bool, error) {
	header, err := reader.Peek(len(rootFrame))
	if err != nil && err != io.EOF {
		return false, err
	}
	return string(header) == rootFrame, nil
}

// sbomsOf lists the SBOMs of an image, one per revision.
func (s *Store) sbomsOf(key scanner.ImageKey) ([]SBOM, error) {
	dir, err := imageDir(sbomsDir, key)
	if err != nil {
		return nil, err
	}
	entries, err := s.readDir(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to list the SBOMs of %s: %w", key, err)
	}
	var sboms []SBOM
	for _, entry := range entries {
		platform, revision, ok := parseSBOMFile(entry.Name())
		if !ok || platform != key.Platform {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("failed to read the SBOMs of %s: %w", key, err)
		}
		sboms = append(sboms, SBOM{Key: key, Revision: revision, ModTime: info.ModTime(), Size: info.Size()})
	}
	return sboms, nil
}

// parseSBOMFile reads the platform and the revision from the name of an
// SBOM file. Any other file gets false.
func parseSBOMFile(name string) (scanner.Platform, int, bool) {
	m := sbomFileRegexp.FindStringSubmatch(name)
	if m == nil {
		return scanner.Platform{}, 0, false
	}
	revision, err := strconv.Atoi(m[3])
	if err != nil {
		return scanner.Platform{}, 0, false
	}
	return scanner.Platform{OS: m[1], Arch: m[2]}, revision, true
}

// ExtractedSBOM holds the engine's input file and whether a root Job made it.
type ExtractedSBOM struct {
	*Temp
	Root bool
}

// ExtractSBOM decompresses an SBOM to a temp file and returns its upload number.
// The caller discards the file. A damaged SBOM is removed and reported as ErrNotFound.
func (s *Store) ExtractSBOM(key scanner.ImageKey, revision int) (*ExtractedSBOM, uint64, error) {
	name, err := sbomFile(key, revision)
	if err != nil {
		return nil, 0, err
	}
	// The file is opened with the number of its upload: an SBOM that
	// takes its place from here on has another number.
	s.mu.Lock()
	f, err := s.root.Open(name)
	upload := s.uploads[key]
	s.mu.Unlock()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, fmt.Errorf("SBOM of %s: %w", key, ErrNotFound)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("failed to open the SBOM of %s: %w", key, err)
	}
	defer f.Close()

	t, err := s.CreateTemp()
	if err != nil {
		return nil, 0, err
	}
	// The three ends are kept apart: a file that cannot be read and a
	// volume that cannot be written to are not the SBOM's fault, and
	// what is left is content that zstd or its checksum refuses.
	file := &recordingReader{reader: f}
	reader := bufio.NewReader(file)
	root, err := readSBOMRoot(reader)
	if err != nil {
		return nil, 0, errors.Join(fmt.Errorf("failed to read the SBOM of %s: %w", key, err), t.Discard())
	}
	dec, err := Decompress(reader)
	if err != nil {
		return nil, 0, errors.Join(err, t.Discard())
	}
	defer dec.Close()
	content := &recordingReader{reader: dec}
	_, err = io.Copy(t, content)

	switch {
	case err == nil:
		return &ExtractedSBOM{Temp: t, Root: root}, upload, nil
	case file.err != nil:
		return nil, 0, errors.Join(fmt.Errorf("failed to read the SBOM of %s: %w", key, file.err), t.Discard())
	case content.err == nil:
		return nil, 0, errors.Join(fmt.Errorf("failed to decompress the SBOM of %s: %w", key, err), t.Discard())
	}
	if err := s.RemoveSBOM(key, revision, upload); err != nil {
		if errors.Is(err, ErrReplaced) {
			return nil, 0, errors.Join(err, t.Discard())
		}
		return nil, 0, errors.Join(
			fmt.Errorf("SBOM of %s is damaged (%v) and cannot be removed: %w", key, content.err, err), t.Discard())
	}
	return nil, 0, errors.Join(
		fmt.Errorf("SBOM of %s is damaged and was removed: %w: %w", key, content.err, ErrNotFound), t.Discard())
}

// recordingReader is a reader that keeps the error it failed with,
// other than the end of what it reads.
type recordingReader struct {
	reader io.Reader
	err    error
}

// Read reads from the reader and keeps its error.
func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// RemoveSBOM removes the SBOM of an image at one revision, which a scan
// found to be of no use, with the findings made from it. upload is the
// number that ExtractSBOM gave with the SBOM: when another SBOM has been
// uploaded for the image since, nothing is removed and the error is
// ErrReplaced. The SBOM of another revision and its findings stay.
func (s *Store) RemoveSBOM(key scanner.ImageKey, revision int, upload uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uploads[key] != upload {
		return fmt.Errorf("SBOM of %s: %w", key, ErrReplaced)
	}
	return s.removeSBOMLocked(key, revision)
}

// removeSBOMLocked removes the findings made from the SBOM of an image
// at a revision and then the SBOM. The caller holds mu.
func (s *Store) removeSBOMLocked(key scanner.ImageKey, revision int) error {
	name, err := sbomFile(key, revision)
	if err != nil {
		return err
	}
	if err := s.removeFindingsOfLocked(key, revision); err != nil {
		return err
	}
	return s.removeLocked(name)
}

// RemoveOtherSBOMs removes the SBOMs of an image at every revision but
// the given one, lower and higher. It is called once the findings of
// that one are stored: the others were in use until then.
func (s *Store) RemoveOtherSBOMs(key scanner.ImageKey, revision int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sboms, err := s.sbomsOf(key)
	if err != nil {
		return err
	}
	var errs []error
	for _, sbom := range sboms {
		if sbom.Revision != revision {
			errs = append(errs, s.removeSBOMLocked(key, sbom.Revision))
		}
	}
	return errors.Join(errs...)
}

// SBOMs lists every SBOM of the store, in no order. A file with a name
// that the store did not give is not listed.
func (s *Store) SBOMs() ([]SBOM, error) {
	var sboms []SBOM
	err := s.walkImages(sbomsDir, func(digest string, entry fs.DirEntry) error {
		platform, revision, ok := parseSBOMFile(entry.Name())
		if !ok {
			return nil
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		sboms = append(sboms, SBOM{
			Key:      scanner.ImageKey{Digest: digest, Platform: platform},
			Revision: revision,
			ModTime:  info.ModTime(),
			Size:     info.Size(),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list the SBOMs: %w", err)
	}
	return sboms, nil
}

// walkImages calls fn for every file under top, which is sboms or findings,
// with the digest of the image the file belongs to. Directories that are
// not a digest are skipped.
func (s *Store) walkImages(top string, fn func(digest string, entry fs.DirEntry) error) error {
	algorithms, err := s.readDir(top)
	if err != nil {
		return err
	}
	for _, algorithm := range algorithms {
		digests, err := s.readDir(path.Join(top, algorithm.Name()))
		if err != nil {
			return err
		}
		for _, hex := range digests {
			digest := algorithm.Name() + ":" + hex.Name()
			if scanner.ValidateDigest(digest) != nil {
				continue
			}
			files, err := s.readDir(path.Join(top, algorithm.Name(), hex.Name()))
			if err != nil {
				return err
			}
			for _, file := range files {
				if err := fn(digest, file); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Touch sets the modification time of the SBOMs of the given images to
// now: they are in use. An image without an SBOM is skipped.
func (s *Store) Touch(keys []scanner.ImageKey, now time.Time) error {
	for _, key := range keys {
		if err := s.touch(key, now); err != nil {
			return err
		}
	}
	return nil
}

// touch sets the modification time of the SBOMs of one image. It holds
// mu, so that RemoveUnused either sees the new time or has removed the
// image before.
func (s *Store) touch(key scanner.ImageKey, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sboms, err := s.sbomsOf(key)
	if err != nil {
		return err
	}
	for _, sbom := range sboms {
		name, err := sbomFile(key, sbom.Revision)
		if err != nil {
			return err
		}
		if err := s.root.Chtimes(name, now, now); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("failed to set the time of the SBOM of %s: %w", key, err)
		}
	}
	return nil
}

// RemoveUnused removes the images whose SBOMs were all last in use
// before the given time, findings first and SBOMs after, and the findings
// that have no SBOM. It returns the number of SBOMs it removed.
//
// The images are chosen from a list and each is looked at again before
// it is removed, in one step with the removal: an SBOM that was uploaded
// or marked as in use since the list was made is kept.
func (s *Store) RemoveUnused(before time.Time) (int, error) {
	sboms, err := s.SBOMs()
	if err != nil {
		return 0, err
	}
	// An old revision goes with the image, not on its own: it is in use
	// until the findings of the new one are stored.
	unused := make(map[scanner.ImageKey]bool, len(sboms))
	for _, sbom := range sboms {
		if _, seen := unused[sbom.Key]; !seen {
			unused[sbom.Key] = true
		}
		if !sbom.ModTime.Before(before) {
			unused[sbom.Key] = false
		}
	}

	removed := 0
	var errs []error
	for key, old := range unused {
		if !old {
			continue
		}
		n, err := s.removeUnusedImage(key, before)
		removed += n
		errs = append(errs, err)
	}
	_, err = s.RemoveFindingsWithoutSBOM()
	return removed, errors.Join(append(errs, err)...)
}

// removeUnusedImage removes the findings and then the SBOMs of an image,
// unless one of its SBOMs was in use at or after the given time. It
// returns the number of SBOMs it removed.
func (s *Store) removeUnusedImage(key scanner.ImageKey, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sboms, err := s.sbomsOf(key)
	if err != nil {
		return 0, err
	}
	for _, sbom := range sboms {
		if !sbom.ModTime.Before(before) {
			return 0, nil
		}
	}
	findings, err := findingsFile(key)
	if err != nil {
		return 0, err
	}
	if err := s.removeLocked(findings); err != nil {
		return 0, err
	}
	removed := 0
	for _, sbom := range sboms {
		name, err := sbomFile(key, sbom.Revision)
		if err != nil {
			return removed, err
		}
		if err := s.removeLocked(name); err != nil {
			return removed, err
		}
		removed++
	}
	delete(s.uploads, key)
	return removed, nil
}
