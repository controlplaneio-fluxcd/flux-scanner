// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/metadata"
	"github.com/aquasecurity/trivy/pkg/db"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	bolt "go.etcd.io/bbolt"
)

const (
	// databaseMediaType is the media type of the layer of the OCI
	// artifact that holds the vulnerability database.
	databaseMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"

	// javaIndexMediaType is the media type of the layer of the OCI
	// artifact that holds the index of Java archives.
	javaIndexMediaType = "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip"

	// metadataFile is the name of the file of a build that holds the time
	// it was built, in both databases.
	metadataFile = "metadata.json"

	// maxLayerSize is the size limit of the layer of a build, the
	// compressed archive, in bytes: 8 GiB. The layer of Trivy's
	// vulnerability database has about 160 MB and the one of its index of
	// Java archives about 1 GB. A layer that its manifest says is larger
	// is not read. The limits here are what scanners/grype/database.go
	// has for its own database: several times the real sizes.
	maxLayerSize = 8 << 30

	// maxUnpackedSize is the size limit of the files of a build once they
	// are unpacked, in bytes: 16 GiB. The vulnerability database of Trivy
	// unpacks to about 2 GB and its index of Java archives to about
	// 1.6 GB. The digest of a layer says nothing about what it unpacks
	// to.
	maxUnpackedSize = 16 << 30

	// maxArchiveEntries is the number of files that the archive of a
	// build can hold. The archives of Trivy hold two: the database and
	// metadata.json.
	maxArchiveEntries = 16

	// maxMetadataSize is the size limit of the metadata.json of a build,
	// in bytes: 1 MiB. Trivy's have under 200 bytes. The file is read
	// into memory by the check of a build and by every scan.
	maxMetadataSize = 1 << 20
)

// Database is one of the two databases of Trivy, the vulnerability
// database or the index of Java archives. Both are published the same
// way: an OCI artifact with one layer, a compressed archive of the
// database file and a metadata.json that holds the time of the build. It
// implements scanner.Database.
//
// A build is named after the digest of that layer, such as
// sha256-1789cb99..., and not after the digest of the manifest: the
// registries that publish one build give its manifest different digests.
type Database struct {
	// title names the database in an error.
	title string

	// repositories are the OCI repositories that publish the database,
	// each with its tag, tried in their order.
	repositories []name.Reference

	// mediaType is the media type that the layer has to have.
	mediaType string

	// maxLayerSize is the size limit of the layer, in bytes, and
	// maxUnpackedSize the one of its files when they are unpacked.
	maxLayerSize    int64
	maxUnpackedSize int64

	// check opens the build in a directory, reads from it, and returns
	// the time the publisher built it.
	check func(ctx context.Context, dir string) (time.Time, error)
}

// published is the build that a repository holds.
type published struct {
	// build is the name of the build.
	build string

	// image is the OCI artifact, opened with the context it was asked
	// for with.
	image v1.Image
}

// find asks a repository for the build it holds. It reads the manifest
// and no layer, and refuses a layer that the manifest says is over the
// size limit. The registry is asked without credentials.
func (d *Database) find(ctx context.Context, repository name.Reference) (*published, error) {
	image, err := remote.Image(repository, remote.WithContext(ctx), remote.WithUserAgent(userAgent()))
	if err != nil {
		return nil, err
	}
	manifest, err := image.Manifest()
	if err != nil {
		return nil, err
	}
	if len(manifest.Layers) != 1 {
		return nil, fmt.Errorf("the artifact has %d layers and not one", len(manifest.Layers))
	}
	layer := manifest.Layers[0]
	if string(layer.MediaType) != d.mediaType {
		return nil, fmt.Errorf("the layer of the artifact has the media type %q and not %q", layer.MediaType, d.mediaType)
	}
	if layer.Size < 0 || layer.Size > d.maxLayerSize {
		return nil, fmt.Errorf("the layer of the artifact has %d bytes, which is over the limit of %d bytes",
			layer.Size, d.maxLayerSize)
	}
	return &published{build: layer.Digest.Algorithm + "-" + layer.Digest.Hex, image: image}, nil
}

// Latest asks the repositories in their order for the build they hold
// and returns the name of the first that answers.
func (d *Database) Latest(ctx context.Context) (string, error) {
	var errs []error
	for _, repository := range d.repositories {
		found, err := d.find(ctx, repository)
		if err == nil {
			return found.build, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", repository, err))
	}
	return "", fmt.Errorf("no repository of the %s answered: %w", d.title, errors.Join(errs...))
}

// Download downloads a build from the first repository that holds it,
// unpacks it into dir, and syncs it to disk. A repository that has moved
// on to another build is not downloaded from.
//
// Trivy's own download is not used: it keeps the compressed layer in the
// temp directory, unpacks it with no limit on what comes out, writes
// whatever the archive names, links included, and does not stop when the
// context ends. The layer is unpacked here as it arrives, so it is
// written once: the files that come out of it are all that a download
// writes. They can have maxBytes bytes together, the room that the
// volume has for them, or the limit of the database when that is lower.
// What is left in dir of a download that failed is removed, before the
// next repository is tried and after the last.
func (d *Database) Download(ctx context.Context, build, dir string, maxBytes int64) error {
	limit := min(d.maxUnpackedSize, maxBytes)
	var errs []error
	for _, repository := range d.repositories {
		found, err := d.find(ctx, repository)
		if err == nil && found.build != build {
			err = fmt.Errorf("the repository holds build %s", found.build)
		}
		if err == nil {
			err = d.unpackLayer(ctx, found.image, dir, limit)
		}
		if err == nil {
			return syncTree(dir)
		}
		if ctx.Err() != nil {
			return errors.Join(context.Cause(ctx), emptyDir(dir))
		}
		if errors.Is(err, errArchiveTooLarge) && limit < d.maxUnpackedSize {
			err = fmt.Errorf("%w, which is the room that the volume has for the build", err)
		}
		errs = append(errs, fmt.Errorf("%s: %w", repository, err))
	}
	errs = append(errs, emptyDir(dir))
	return fmt.Errorf("no repository of the %s gave build %s: %w", d.title, build, errors.Join(errs...))
}

// emptyDir removes what a directory holds.
func emptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

// unpackLayer reads the one layer of the artifact from its registry and
// unpacks it into dir, which it empties first. The files can have limit
// bytes together. go-containerregistry reads no more of the layer than
// the size its manifest gives, and fails at the end of it when its digest
// is not the one of the manifest.
func (d *Database) unpackLayer(ctx context.Context, image v1.Image, dir string, limit int64) (err error) {
	if err := emptyDir(dir); err != nil {
		return err
	}
	layers, err := image.Layers()
	if err != nil {
		return err
	}
	if len(layers) != 1 {
		return fmt.Errorf("the artifact has %d layers and not one", len(layers))
	}
	compressed, err := layers[0].Compressed()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, compressed.Close()) }()
	return unpackArchive(ctx, compressed, dir, limit)
}

// contextReader is a reader that fails once its context is done, so that
// a loop that reads from it ends with the context.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

// Read reads from the reader unless the context is done.
func (r contextReader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, context.Cause(r.ctx)
	}
	return r.reader.Read(p)
}

// errArchiveTooLarge is the error of an archive whose files are over the
// limit of unpackArchive.
var errArchiveTooLarge = errors.New("the archive unpacks to more than the limit")

// unpackArchive unpacks the compressed archive of a build into dir. It
// writes regular files with plain names and nothing else: an archive with
// a link, a directory, a device, a name with a path in it, the same name
// twice or more than maxArchiveEntries files is refused. It stops when
// the files are over the limit, with errArchiveTooLarge and before it
// writes the file that passes it, when metadata.json is over
// maxMetadataSize, and when ctx is done. The archive is read to its end,
// which is where a reader that checks its digest learns whether it holds.
func unpackArchive(ctx context.Context, compressed io.Reader, dir string, limit int64) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	source := contextReader{ctx: ctx, reader: compressed}
	unzipped, err := gzip.NewReader(source)
	if err != nil {
		return fmt.Errorf("the archive is not compressed with gzip: %w", err)
	}
	tooLarge := fmt.Errorf("%w of %d bytes", errArchiveTooLarge, limit)
	archive := tar.NewReader(unzipped)
	remaining := limit
	for count := 1; ; count++ {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read the archive: %w", err)
		}
		if count > maxArchiveEntries {
			return fmt.Errorf("the archive holds more than %d files", maxArchiveEntries)
		}
		if header.Typeflag != tar.TypeReg {
			return fmt.Errorf("the archive holds %q, which is not a regular file", header.Name)
		}
		if header.Name == "" || header.Name == "." || header.Name == ".." || strings.ContainsAny(header.Name, `/\`) {
			return fmt.Errorf("the archive holds %q, which is not the plain name of a file", header.Name)
		}
		if header.Name == metadataFile && header.Size > maxMetadataSize {
			return fmt.Errorf("the %s of the archive is over the limit of %d bytes", metadataFile, maxMetadataSize)
		}
		if header.Size > remaining {
			return tooLarge
		}
		file, err := root.OpenFile(header.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("the archive holds %q twice", header.Name)
		}
		if err != nil {
			return err
		}
		// The reader of the archive gives the size of the header and no more.
		written, err := io.Copy(file, archive)
		if err := errors.Join(err, file.Close()); err != nil {
			return fmt.Errorf("failed to unpack %q: %w", header.Name, err)
		}
		remaining -= written
	}
	// What follows the archive counts as well: it is unpacked to be read.
	rest, err := io.Copy(io.Discard, io.LimitReader(unzipped, remaining+1))
	if err != nil {
		return fmt.Errorf("failed to read the archive: %w", err)
	}
	if rest > remaining {
		return tooLarge
	}
	if _, err := io.Copy(io.Discard, source); err != nil {
		return fmt.Errorf("failed to read the archive: %w", err)
	}
	return nil
}

// Check opens the build in dir, reads from it,
// and returns the time the publisher built it.
func (d *Database) Check(ctx context.Context, dir string) (time.Time, error) {
	return d.check(ctx, dir)
}

// Close does nothing: the engine holds no build open. A scan opens the
// vulnerability database in its own process, and a lookup opens the index
// of Java archives for the time it takes.
func (d *Database) Close(string) error {
	return nil
}

// syncTree makes every file and directory under dir durable.
func syncTree(dir string) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		return errors.Join(file.Sync(), file.Close())
	})
}

// checkResult is what the check-database command writes to its standard
// output.
type checkResult struct {
	// Built is the time the publisher built the database.
	Built time.Time `json:"built"`
}

// checkDatabase checks the build of the vulnerability database in dir in
// a process of its own, since trivy-db can hold one database open in a
// process, and returns the time the publisher built it.
func (e *Engine) checkDatabase(ctx context.Context, dir string) (time.Time, error) {
	output, warnings, err := e.runChild(ctx, commandCheckDatabase, "--"+flagDatabaseDir, dir)
	warnings.log(ctx, e.log, "trivy warned during the check of the vulnerability database", "dir", dir)
	if err != nil {
		return time.Time{}, fmt.Errorf("the check of the vulnerability database failed: %w", err)
	}
	var result checkResult
	if err := json.Unmarshal(output, &result); err != nil || result.Built.IsZero() {
		return time.Time{}, fmt.Errorf("the check of the vulnerability database gave no build time: %s",
			strings.TrimSpace(string(output)))
	}
	return result.Built, nil
}

// readDatabaseMetadata reads the metadata.json of the build of the
// vulnerability database in dir and refuses a build that this version of
// trivy-db cannot read. Trivy itself scans without the file: it is
// written last when a build is unpacked, so a directory without it is a
// download that broke off.
func readDatabaseMetadata(dir string) (metadata.Metadata, error) {
	meta, err := metadata.NewClient(dir).Get()
	if err != nil {
		return metadata.Metadata{}, fmt.Errorf("the vulnerability database in %s has no metadata: %w", dir, err)
	}
	if meta.Version != trivydb.SchemaVersion {
		return metadata.Metadata{}, fmt.Errorf("the vulnerability database in %s has schema version %d and this program reads %d",
			dir, meta.Version, trivydb.SchemaVersion)
	}
	return meta, nil
}

// openDatabase opens the vulnerability database in dir for reading, in
// the one handle that trivy-db has for the process. It is called in a
// scan or check process only, which ends with the handle.
func openDatabase(dir string) (metadata.Metadata, error) {
	meta, err := readDatabaseMetadata(dir)
	if err != nil {
		return metadata.Metadata{}, err
	}
	// trivy-db creates the directory when it is missing.
	if _, err := os.Stat(trivydb.Path(dir)); err != nil {
		return metadata.Metadata{}, fmt.Errorf("the vulnerability database is missing: %w", err)
	}
	if err := db.Init(dir); err != nil {
		return metadata.Metadata{}, fmt.Errorf("failed to open the vulnerability database: %w", err)
	}
	return meta, nil
}

const (
	// vulnerabilityBucket is the bucket of trivy-db that holds what is
	// known of each vulnerability, such as its severity, by its ID.
	vulnerabilityBucket = "vulnerability"

	// dataSourceBucket is the bucket of trivy-db that names the buckets
	// of the advisories, one per release of a distribution and one per
	// kind of language package, each with the source of its advisories.
	dataSourceBucket = "data-source"
)

// checkDatabaseDir is the check-database command: it opens the build of
// the vulnerability database in dir, compares the size the database says
// it has with the size of its file, looks for what a scan reads, and
// returns the time the publisher built it. A database whose file is cut
// short opens, and Trivy then dies on a memory fault when it reads past
// the end. Before a build can be used by scan processes the check makes
// sure its index of products with Red Hat advisories is available.
//
// A scan reads the advisories of a package and then what is known of each
// vulnerability. A build without them opens and finds nothing in any
// image, so the check asks for one vulnerability, and for one advisory in
// one of the buckets that the database itself names as the buckets of its
// advisories. The names of trivy-db's buckets are not exported: they are
// checked at an upgrade, and the tests fail when they change.
func checkDatabaseDir(dir string) (time.Time, error) {
	meta, err := openDatabase(dir)
	if err != nil {
		return time.Time{}, err
	}
	defer db.Close()
	if meta.UpdatedAt.IsZero() {
		return time.Time{}, fmt.Errorf("the metadata of the vulnerability database in %s has no build time", dir)
	}
	info, err := os.Stat(trivydb.Path(dir))
	if err != nil {
		return time.Time{}, err
	}

	err = trivydb.Config{}.Connection().View(func(tx *bolt.Tx) error {
		if size := tx.Size(); size > info.Size() {
			return fmt.Errorf("the file is cut short: it has %d bytes of %d", info.Size(), size)
		}
		if bucket := tx.Bucket([]byte(vulnerabilityBucket)); bucket == nil || !hasKey(bucket) {
			return errors.New("it has no vulnerabilities")
		}
		sources := tx.Bucket([]byte(dataSourceBucket))
		if sources == nil {
			return errors.New("it names no source of advisories")
		}
		cursor := sources.Cursor()
		for bucket, _ := cursor.First(); bucket != nil; bucket, _ = cursor.Next() {
			if hasAdvisory(tx.Bucket(bucket)) {
				return nil
			}
		}
		return errors.New("it has no advisories")
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("the vulnerability database cannot be scanned with: %w", err)
	}
	if err := ensureRedHatIndex(dir); err != nil {
		return time.Time{}, fmt.Errorf("failed to index the Red Hat advisories: %w", err)
	}
	return meta.UpdatedAt, nil
}

// hasKey says whether a bucket holds anything.
func hasKey(bucket *bolt.Bucket) bool {
	key, _ := bucket.Cursor().First()
	return key != nil
}

// hasAdvisory says whether a bucket of advisories, which can be missing,
// holds one: a bucket of a package with an entry in it.
func hasAdvisory(advisories *bolt.Bucket) bool {
	if advisories == nil {
		return false
	}
	cursor := advisories.Cursor()
	for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
		if value != nil {
			continue
		}
		if packages := advisories.Bucket(key); packages != nil && hasKey(packages) {
			return true
		}
	}
	return false
}
