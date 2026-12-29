// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// checkMount checks that the image and its package databases are accessible
// and returns a note about directories whose contents may be missing from the SBOM.
func checkMount(ctx context.Context, root string) (string, error) {
	info, err := os.Stat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ELOOP):
		return "", failf(scanner.ExitImageNotMounted, "no image directory at %q", root)
	case errors.Is(err, fs.ErrPermission):
		return "", failf(scanner.ExitImageNotReadable, "cannot access image directory: %w", err)
	case err != nil:
		return "", err
	case !info.IsDir():
		return "", failf(scanner.ExitImageNotMounted, "no image directory at %q", root)
	}
	if err := checkDatabases(ctx, root); err != nil {
		return "", err
	}
	return closedDirsNote(ctx, root)
}

const dpkgStatusDir = "var/lib/dpkg/status.d"

// checkDatabases opens the package databases that the OS catalogers read.
func checkDatabases(ctx context.Context, root string) error {
	names := []string{"var/lib/dpkg/status", "lib/apk/db/installed", "usr/lib/apk/db/installed"}
	for _, dir := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm", "usr/share/rpm"} {
		for _, file := range []string{"Packages", "Packages.db", "rpmdb.sqlite"} {
			names = append(names, dir+"/"+file)
		}
	}

	dir, err := ImagePath(root, dpkgStatusDir+"/.")
	if err == nil {
		err = readDir(ctx, dir, func(entry fs.DirEntry) {
			if !entry.IsDir() {
				names = append(names, dpkgStatusDir+"/"+entry.Name())
			}
		})
	}
	if err := databaseError(dpkgStatusDir, err); err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := databaseError(name, openDatabase(root, name)); err != nil {
			return err
		}
	}
	return nil
}

// databaseError ignores paths that cannot name a database and gives permission failures exit 26.
func databaseError(name string, err error) error {
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ELOOP),
		errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ENAMETOOLONG):
		return nil
	case errors.Is(err, fs.ErrPermission):
		return failf(scanner.ExitImageNotReadable, "cannot read package database /%s: %w", name, err)
	default:
		return fmt.Errorf("checking package database /%s: %w", name, err)
	}
}

// openDatabase checks read access to regular files at package database paths.
func openDatabase(root, name string) error {
	file, err := ImagePath(root, name)
	if err != nil {
		return err
	}
	info, err := os.Stat(file)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	return f.Close()
}

// ImagePath looks up a path in a read-only image, resolving links as if root were /.
func ImagePath(root, name string) (string, error) {
	dir := "/"
	for links := 0; name != ""; {
		part, rest, more := strings.Cut(name, "/")
		name = rest
		if part == "" {
			continue
		}
		if part == ".." && dir == "/" {
			part = "."
		}
		// Looking up ".." before cleaning it preserves search permissions
		// and errors from missing directories in link targets.
		next := root + dir + "/" + part
		info, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			if more && !info.IsDir() {
				return "", &os.PathError{Op: "lookup", Path: next, Err: syscall.ENOTDIR}
			}
			dir = path.Join(dir, part)
			continue
		}
		// Linux allows 40 links in a single path lookup.
		links++
		if links > 40 {
			return "", syscall.ELOOP
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			dir = "/"
		}
		name = target
		if more {
			name += "/" + rest
		}
	}
	return root + dir, nil
}

// closedDirsNote returns the total and the first twenty directories the Job
// cannot list or search, in name order. Only cancellation interrupts the scan.
func closedDirsNote(ctx context.Context, root string) (string, error) {
	const limit = 20
	dirs := []string{"/"}
	var closed []string
	total := 0
	for len(dirs) > 0 {
		dir := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		// Looking up "." requires search permission on the directory itself.
		err := readDir(ctx, root+dir+"/.", func(entry fs.DirEntry) {
			if entry.IsDir() {
				dirs = append(dirs, path.Join(dir, entry.Name()))
			}
		})
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			total++
			if i, _ := slices.BinarySearch(closed, dir); i < limit {
				closed = slices.Insert(closed, i, dir)
				closed = closed[:min(limit, len(closed))]
			}
		}
	}
	if total > 0 {
		return fmt.Sprintf("could not open %d image directories: %q", total, closed), ctx.Err()
	}
	return "", ctx.Err()
}

// readDir visits unsorted directory entries in batches so large directories
// need no sort or allocation for the entire listing and can be interrupted.
func readDir(ctx context.Context, dir string, visit func(fs.DirEntry)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	for ctx.Err() == nil {
		entries, err := f.ReadDir(128)
		for _, entry := range entries {
			visit(entry)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}
