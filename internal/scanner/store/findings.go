// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// findingsFileRegexp matches the name of a findings file, <os>-<arch>.json.zst.
var findingsFileRegexp = regexp.MustCompile(`^([a-z0-9_]{1,32})-([a-z0-9_]{1,32})\.json\.zst$`)

// findingsFile returns the path of the findings of an image.
func findingsFile(key scanner.ImageKey) (string, error) {
	dir, err := imageDir(findingsDir, key)
	if err != nil {
		return "", err
	}
	return path.Join(dir, key.OS+"-"+key.Arch+".json.zst"), nil
}

// WriteFindings stores the result of a scan as the findings of an image,
// in place of the findings it had. The file records the database build,
// the engine version and the SBOM and scan revisions that the result names.
//
// upload is the number that ExtractSBOM gave with the SBOM that was
// scanned. The findings are written only if that SBOM is still the stored
// one: when another was uploaded for the image since, or the SBOM was
// removed, nothing is written and the error is ErrReplaced.
func (s *Store) WriteFindings(key scanner.ImageKey, result scanner.ScanResult, upload uint64) error {
	name, err := findingsFile(key)
	if err != nil {
		return err
	}
	sbom, err := sbomFile(key, result.SBOMRevision)
	if err != nil {
		return err
	}
	if result.Findings == nil {
		// A scan that found nothing is written as an empty list, not as null.
		result.Findings = []scanner.Finding{}
	}

	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("failed to encode the findings of %s: %w", key, err)
	}

	t, err := s.CreateTemp()
	if err != nil {
		return err
	}
	if err := Compress(t, bytes.NewReader(data)); err != nil {
		return errors.Join(fmt.Errorf("failed to write the findings of %s: %w", key, err), t.Discard())
	}
	if err := prepare(t, name); err != nil {
		return errors.Join(err, t.Discard())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.exists(sbom)
	if err != nil {
		return errors.Join(fmt.Errorf("failed to read the SBOM of %s: %w", key, err), t.Discard())
	}
	if !stored || s.uploads[key] != upload {
		return errors.Join(fmt.Errorf("findings of %s: %w", key, ErrReplaced), t.Discard())
	}
	if err := s.moveLocked(t, name); err != nil {
		return errors.Join(err, t.Discard())
	}
	return nil
}

// ReadFindings returns the findings of an image. A file that does not
// decompress or parse is reported with ErrNotFound and is left where it
// is: the next scan of the SBOM writes it again.
func (s *Store) ReadFindings(key scanner.ImageKey) (*scanner.ScanResult, error) {
	name, err := findingsFile(key)
	if err != nil {
		return nil, err
	}
	f, err := s.root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("findings of %s: %w", key, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to open the findings of %s: %w", key, err)
	}
	defer f.Close()

	file := &recordingReader{reader: f}
	dec, err := Decompress(file)
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	// The checksum of the content is at the end of the file, so the
	// content is read to its end before any of it is used.
	data, err := io.ReadAll(dec)
	if file.err != nil {
		return nil, fmt.Errorf("failed to read the findings of %s: %w", key, file.err)
	}
	if err == nil {
		var result scanner.ScanResult
		if err = json.Unmarshal(data, &result); err == nil {
			return &result, nil
		}
	}
	return nil, fmt.Errorf("findings of %s are damaged: %w: %w", key, err, ErrNotFound)
}

// removeFindingsOfLocked removes the findings of an image when they were
// made from its SBOM at the given revision, or are damaged. Findings made
// from the SBOM of another revision stay. When the volume does not give
// the file, which is not damage, nothing is removed and the error is
// returned: the caller does not go on. The caller holds mu.
func (s *Store) removeFindingsOfLocked(key scanner.ImageKey, revision int) error {
	name, err := findingsFile(key)
	if err != nil {
		return err
	}
	have, err := s.ReadFindings(key)
	switch {
	case err == nil && have.SBOMRevision != revision:
		return nil
	case err != nil && !errors.Is(err, ErrNotFound):
		// The volume did not give the file: it may hold good findings
		// of another revision, and it is not removed on a guess.
		return err
	}
	return s.removeLocked(name)
}

// RemoveFindingsWithoutSBOM removes the findings that have no SBOM: the
// ones made from an SBOM revision that is not stored for their image,
// which only a kill or a hand on the volume leaves. It returns the number
// of findings files it removed.
func (s *Store) RemoveFindingsWithoutSBOM() (int, error) {
	keys, err := s.findingsKeys()
	if err != nil {
		return 0, err
	}
	removed := 0
	var errs []error
	for _, key := range keys {
		gone, err := s.removeFindingsWithoutSBOM(key)
		if gone {
			removed++
		}
		errs = append(errs, err)
	}
	return removed, errors.Join(errs...)
}

// removeFindingsWithoutSBOM removes the findings of one image if the SBOM
// revision they were made from is not stored. It looks and removes in one
// step, so that an SBOM that is uploaded meanwhile keeps the findings
// that are written for it.
func (s *Store) removeFindingsWithoutSBOM(key scanner.ImageKey) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sboms, err := s.sbomsOf(key)
	if err != nil {
		return false, err
	}
	if len(sboms) > 0 {
		// Findings that cannot be read are written again by the scan
		// of the SBOM that is there.
		have, err := s.ReadFindings(key)
		if err != nil {
			return false, nil
		}
		for _, sbom := range sboms {
			if sbom.Revision == have.SBOMRevision {
				return false, nil
			}
		}
	}
	name, err := findingsFile(key)
	if err != nil {
		return false, err
	}
	return true, s.removeLocked(name)
}

// findingsKeys lists the images that have findings.
func (s *Store) findingsKeys() ([]scanner.ImageKey, error) {
	var keys []scanner.ImageKey
	err := s.walkImages(findingsDir, func(digest string, entry fs.DirEntry) error {
		m := findingsFileRegexp.FindStringSubmatch(entry.Name())
		if m != nil {
			keys = append(keys, scanner.ImageKey{Digest: digest, Platform: scanner.Platform{OS: m[1], Arch: m[2]}})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list the findings: %w", err)
	}
	return keys, nil
}
