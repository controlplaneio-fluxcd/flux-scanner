// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"syscall"
)

const (
	// currentLink is the name of the link to the build in use.
	currentLink = "current"

	// nextDir is the name of the directory a build is downloaded into.
	nextDir = "next"

	// currentTemp is the name the link has before it is renamed to
	// currentLink. It has a tilde, which no build name has.
	currentTemp = "current~"
)

var (
	// buildRegexp matches the name of a database build, which is the name
	// of its directory.
	buildRegexp = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

	// databaseRegexp matches the name of the directory of a database.
	databaseRegexp = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// ValidateBuild checks that the name of a database build, which comes from
// the publisher of the database, can be the name of its directory.
func ValidateBuild(build string) error {
	if !buildRegexp.MatchString(build) || build == currentLink || build == nextDir {
		return fmt.Errorf("database build %q cannot be a directory name", build)
	}
	return nil
}

// Builds is the directory of one database of the engine. It holds each
// build in a directory of its own, which is never changed once it is in
// use, and a link to the one in use.
type Builds struct {
	store *Store

	// name is the name of the directory, such as db.
	name string

	// lstat reads what a path of the store is. Tests replace it.
	lstat func(name string) (fs.FileInfo, error)
}

// Builds opens the directory of a database, DatabaseDir or JavaIndexDir,
// and creates it when it is missing. It removes what a kill left there:
// a build that was being downloaded, and every build that the link does
// not point at.
func (s *Store) Builds(name string) (*Builds, error) {
	if !databaseRegexp.MatchString(name) || name == sbomsDir || name == findingsDir || name == tmpDir {
		return nil, fmt.Errorf("database directory %q is not valid", name)
	}
	if err := s.root.MkdirAll(name, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create %s: %w", name, err)
	}
	b := &Builds{store: s, name: name, lstat: s.root.Lstat}
	if err := b.removeLeftovers(); err != nil {
		return nil, err
	}
	return b, nil
}

// removeLeftovers removes everything in the directory but the build in
// use and the link to it. When the build in use cannot be told, because
// of an error other than its absence, nothing is removed.
func (b *Builds) removeLeftovers() error {
	current, _, err := b.Current()
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	entries, err := b.store.readDir(b.name)
	if err != nil {
		return fmt.Errorf("failed to list %s: %w", b.name, err)
	}
	for _, entry := range entries {
		if current != "" && (entry.Name() == currentLink || entry.Name() == current) {
			continue
		}
		if err := b.store.root.RemoveAll(path.Join(b.name, entry.Name())); err != nil {
			return fmt.Errorf("failed to remove %s/%s: %w", b.name, entry.Name(), err)
		}
	}
	return b.store.syncDir(b.name)
}

// Current returns the name of the build in use and the absolute path of
// its directory. The error is ErrNotFound when there is none: no link, or
// a link that does not point at a directory that exists. Any other
// failure to read the link or the build is not ErrNotFound: the build may
// well be there.
func (b *Builds) Current() (build, dir string, err error) {
	link := path.Join(b.name, currentLink)
	info, err := b.lstat(link)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && info.Mode()&fs.ModeSymlink == 0) {
		return "", "", fmt.Errorf("build of %s: %w", b.name, ErrNotFound)
	}
	if err != nil {
		return "", "", fmt.Errorf("failed to read the link of %s: %w", b.name, err)
	}
	build, err = b.store.root.Readlink(link)
	if err != nil {
		return "", "", fmt.Errorf("failed to read the link of %s: %w", b.name, err)
	}
	if ValidateBuild(build) != nil {
		return "", "", fmt.Errorf("build of %s: %w", b.name, ErrNotFound)
	}
	info, err = b.lstat(path.Join(b.name, build))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || (err == nil && !info.IsDir()) {
		return "", "", fmt.Errorf("build of %s: %w", b.name, ErrNotFound)
	}
	if err != nil {
		return "", "", fmt.Errorf("failed to read build %s of %s: %w", build, b.name, err)
	}
	return build, b.Dir(build), nil
}

// List returns the names of the builds on the volume, the one in use and
// the ones that are not removed yet, in no order. A build that is being
// downloaded is not one of them.
func (b *Builds) List() ([]string, error) {
	entries, err := b.store.readDir(b.name)
	if err != nil {
		return nil, fmt.Errorf("failed to list %s: %w", b.name, err)
	}
	var builds []string
	for _, entry := range entries {
		if entry.IsDir() && ValidateBuild(entry.Name()) == nil {
			builds = append(builds, entry.Name())
		}
	}
	return builds, nil
}

// Dir returns the absolute path of the directory of a build.
func (b *Builds) Dir(build string) string {
	return filepath.Join(b.store.dir, b.name, build)
}

// Next removes what an earlier download left and returns the absolute
// path of the empty directory that the next build is downloaded into.
func (b *Builds) Next() (string, error) {
	next := path.Join(b.name, nextDir)
	if err := b.store.root.RemoveAll(next); err != nil {
		return "", fmt.Errorf("failed to remove %s: %w", next, err)
	}
	if err := b.store.root.Mkdir(next, 0o755); err != nil {
		return "", fmt.Errorf("failed to create %s: %w", next, err)
	}
	return b.Dir(nextDir), nil
}

// DiscardNext removes the directory of a download that failed.
func (b *Builds) DiscardNext() error {
	return b.store.root.RemoveAll(path.Join(b.name, nextDir))
}

// PrepareSwitch syncs the download and clears its destination. The caller
// must ensure the destination has no readers and serialize database updates.
func (b *Builds) PrepareSwitch(build string) error {
	if err := ValidateBuild(build); err != nil {
		return err
	}
	current, _, err := b.Current()
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if current == build {
		return fmt.Errorf("build %s of %s is in use already", build, b.name)
	}
	// The engine's own download does not sync what it writes.
	if err := b.syncTree(path.Join(b.name, nextDir)); err != nil {
		return err
	}
	target := path.Join(b.name, build)
	if err := b.store.root.RemoveAll(target); err != nil {
		return fmt.Errorf("failed to remove %s: %w", target, err)
	}
	return nil
}

// Switch renames the download and atomically replaces the current link.
// The caller must first call PrepareSwitch for the same build.
func (b *Builds) Switch(build string) error {
	if err := ValidateBuild(build); err != nil {
		return err
	}
	root := b.store.root
	next, target := path.Join(b.name, nextDir), path.Join(b.name, build)
	if err := root.Rename(next, target); err != nil {
		return fmt.Errorf("failed to rename %s to %s: %w", next, target, err)
	}
	if err := b.store.syncDir(b.name); err != nil {
		return err
	}

	// A link cannot be changed in place, so a new one takes its name.
	temp := path.Join(b.name, currentTemp)
	if err := root.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to remove %s: %w", temp, err)
	}
	if err := root.Symlink(build, temp); err != nil {
		return fmt.Errorf("failed to create the link to %s: %w", target, err)
	}
	if err := root.Rename(temp, path.Join(b.name, currentLink)); err != nil {
		return fmt.Errorf("failed to move the link to %s: %w", target, err)
	}
	return b.store.syncDir(b.name)
}

// syncTree makes every file and directory under name durable.
func (b *Builds) syncTree(name string) error {
	return fs.WalkDir(b.store.root.FS(), name, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		return b.store.syncDir(p)
	})
}

// Remove removes a build that is not in use, such as the one that was in
// use before a switch. The caller knows that nothing reads it any more.
func (b *Builds) Remove(build string) error {
	if err := ValidateBuild(build); err != nil {
		return err
	}
	if current, _, err := b.Current(); err == nil && current == build {
		return fmt.Errorf("build %s of %s is in use", build, b.name)
	}
	if err := b.store.root.RemoveAll(path.Join(b.name, build)); err != nil {
		return fmt.Errorf("failed to remove build %s of %s: %w", build, b.name, err)
	}
	return b.store.syncDir(b.name)
}

// RemoveCurrent removes the build in use and the link to it. It is for a
// build that fails its check: the database is then missing, and it is
// downloaded again.
func (b *Builds) RemoveCurrent() error {
	current, _, err := b.Current()
	if err != nil {
		return err
	}
	root := b.store.root
	if err := root.Remove(path.Join(b.name, currentLink)); err != nil {
		return fmt.Errorf("failed to remove the link of %s: %w", b.name, err)
	}
	if err := root.RemoveAll(path.Join(b.name, current)); err != nil {
		return fmt.Errorf("failed to remove build %s of %s: %w", current, b.name, err)
	}
	return b.store.syncDir(b.name)
}

// Size returns the size of the files of a build, in bytes.
func (b *Builds) Size(build string) (int64, error) {
	if err := ValidateBuild(build); err != nil {
		return 0, err
	}
	var size int64
	err := fs.WalkDir(b.store.root.FS(), path.Join(b.name, build), func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			size += info.Size()
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("failed to size build %s of %s: %w", build, b.name, err)
	}
	return size, nil
}
