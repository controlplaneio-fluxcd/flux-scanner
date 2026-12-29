// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	syftfile "github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/sbomcmd"
)

const (
	// toolName is what an SBOM names as the program that made it.
	toolName = "flux-scanner-grype"

	// tempDirEnv is the environment variable that says where Syft writes temp files.
	tempDirEnv = scanner.TempDirEnv
)

// CreateSBOM catalogs the mounted image with Syft's image catalogers and
// writes the packages, their relationships and distro markers as Syft JSON.
func (e *Engine) CreateSBOM(ctx context.Context, req scanner.SBOMRequest) error {
	result, err := e.catalogImage(ctx, req)
	if err != nil {
		return err
	}
	dropFileLists(result)
	return writeSBOM(req.Output, result)
}

// catalogImage catalogs the mounted filesystem and keeps the relationships
// and distribution markers that Grype uses to match packages.
func (e *Engine) catalogImage(ctx context.Context, req scanner.SBOMRequest) (*sbom.SBOM, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := req.Platform.Validate(); err != nil {
		return nil, err
	}
	restore, err := setTempDir(req.TempDir)
	if err != nil {
		return nil, err
	}
	defer restore()

	src, err := newImageSource(req)
	if err != nil {
		return nil, fmt.Errorf("failed to open the mounted image: %w", err)
	}
	defer src.Close()

	result, err := syft.CreateSBOM(ctx, src, sbomConfig(e.version, max(req.Parallelism, 1)))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to catalog the image: %w", err), ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := keepDistroMarkers(src, result); err != nil {
		return nil, fmt.Errorf("failed to read the files that mark a distribution: %w", err)
	}
	keepPackageRelationships(result)
	return result, nil
}

// imageSource exposes files under the mount to Syft's image catalogers.
type imageSource struct {
	source.Source
	root     string
	metadata source.ImageMetadata
}

// newImageSource uses the mount as Syft's base for image-absolute paths.
func newImageSource(req scanner.SBOMRequest) (*imageSource, error) {
	ref, err := scanner.ParseImageName(req.Image)
	if err != nil {
		return nil, err
	}
	if err := scanner.ValidateDigest(ref.Digest); err != nil {
		return nil, err
	}
	if req.Root == "" {
		return nil, errors.New("missing image directory")
	}
	root, err := filepath.EvalSymlinks(req.Root)
	if err != nil {
		return nil, err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	dir, err := directorysource.New(directorysource.Config{
		Path:  root,
		Base:  root,
		Alias: source.Alias{Name: ref.Name(), Version: ref.Digest},
	})
	if err != nil {
		return nil, err
	}
	return &imageSource{
		Source: dir,
		root:   root,
		metadata: source.ImageMetadata{
			UserInput:      req.Image,
			RepoDigests:    []string{req.Image},
			ID:             ref.Digest,
			ManifestDigest: ref.Digest,
			OS:             req.Platform.OS,
			Architecture:   req.Platform.Arch,
		},
	}, nil
}

// FileResolver restricts cataloging to the image even if Syft indexed other trees.
func (s *imageSource) FileResolver(scope source.Scope) (syftfile.Resolver, error) {
	files, err := s.Source.FileResolver(scope)
	if err != nil {
		return nil, err
	}
	return imageResolver{root: s.root, files: files}, nil
}

// imageResolver filters the host file references before they reach a cataloger.
type imageResolver struct {
	root  string
	files syftfile.Resolver
}

// imagePath checks Syft's host reference and resolves any remaining links inside
// the read-only mount. Location.RealPath is only the path printed in the SBOM.
func (r imageResolver) imagePath(loc syftfile.Location) (string, error) {
	rel, err := filepath.Rel(r.root, string(loc.Reference().RealPath))
	if err != nil || !filepath.IsLocal(rel) {
		return "", os.ErrNotExist
	}
	return sbomcmd.ImagePath(r.root, rel)
}

func (r imageResolver) filter(locs []syftfile.Location, err error) ([]syftfile.Location, error) {
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(locs, func(loc syftfile.Location) bool {
		_, err := r.imagePath(loc)
		return err != nil
	}), nil
}

func (r imageResolver) HasPath(path string) bool {
	if !r.files.HasPath(path) {
		return false
	}
	// FilesByPath omits directories. RPM asks whether those exist too.
	_, err := sbomcmd.ImagePath(r.root, path)
	return err == nil
}

func (r imageResolver) FilesByPath(paths ...string) ([]syftfile.Location, error) {
	return r.filter(r.files.FilesByPath(paths...))
}

func (r imageResolver) FilesByGlob(patterns ...string) ([]syftfile.Location, error) {
	return r.filter(r.files.FilesByGlob(patterns...))
}

func (r imageResolver) FilesByMIMEType(types ...string) ([]syftfile.Location, error) {
	return r.filter(r.files.FilesByMIMEType(types...))
}

func (r imageResolver) RelativeFileByPath(from syftfile.Location, path string) *syftfile.Location {
	loc := r.files.RelativeFileByPath(from, path)
	if loc == nil {
		return nil
	}
	if _, err := r.imagePath(*loc); err != nil {
		return nil
	}
	return loc
}

func (r imageResolver) AllLocations(ctx context.Context) <-chan syftfile.Location {
	out := make(chan syftfile.Location)
	go func() {
		defer close(out)
		for loc := range r.files.AllLocations(ctx) {
			if _, err := r.imagePath(loc); err == nil {
				select {
				case out <- loc:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out
}

func (r imageResolver) FileContentsByLocation(loc syftfile.Location) (io.ReadCloser, error) {
	path, err := r.imagePath(loc)
	if err != nil {
		return nil, err
	}
	ref := loc.Reference()
	if string(ref.RealPath) != path {
		// AllLocations includes symlinks. Syft's lazy reader must open their image target.
		ref.RealPath = file.Path(path)
		loc = syftfile.NewLocationFromDirectory(loc.RealPath, loc.FileSystemID, ref)
	}
	return r.files.FileContentsByLocation(loc)
}

func (r imageResolver) FileMetadataByLocation(loc syftfile.Location) (syftfile.Metadata, error) {
	if _, err := r.imagePath(loc); err != nil {
		return syftfile.Metadata{}, err
	}
	return r.files.FileMetadataByLocation(loc)
}

// ID identifies the source by the digest in the request, in Syft's hex format.
func (s *imageSource) ID() artifact.ID {
	_, hex, _ := strings.Cut(s.metadata.ManifestDigest, ":")
	return artifact.ID(hex)
}

// Describe identifies the mounted directory as the image of the request.
func (s *imageSource) Describe() source.Description {
	d := s.Source.Describe()
	d.ID = string(s.ID())
	d.Metadata = s.metadata
	return d
}

// setTempDir points the temp directory of the process at dir and returns
// the function that puts it back. An empty dir changes nothing.
func setTempDir(dir string) (restore func(), err error) {
	if dir == "" {
		return func() {}, nil
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("temp directory %q is not a directory", dir)
	}
	previous, wasSet := os.LookupEnv(tempDirEnv)
	if err := os.Setenv(tempDirEnv, dir); err != nil {
		return nil, err
	}
	return func() {
		if wasSet {
			_ = os.Setenv(tempDirEnv, previous)
			return
		}
		_ = os.Unsetenv(tempDirEnv)
	}, nil
}

// sbomConfig returns the settings Syft makes an SBOM with. They are the
// ones the grype program uses for an image, which are in an unexported
// function of its command package (getProviderConfig, Grype 0.124.0),
// with these changes: no file is cataloged, the number of workers is the
// number of CPUs of the container and not four per CPU of the node, the
// SBOM names this program as its tool, and nothing comes from the
// environment of the process.
//
// An SBOM names the settings it was made with, and the defaults of Syft
// take four of them from the process: the Go proxies from GOPROXY, which
// can be a URL with a password, the modules that skip the proxy from
// GOPRIVATE and GONOPROXY, the module cache from GOPATH or the home
// directory, and the local repository of Maven from the home directory.
// They are set here to what Syft uses when the environment says nothing.
// None of them is read when an image is cataloged: they are for the
// license searches and the Maven lookups, which stay off.
//
// Syft 1.58.0 can walk outside the base while indexing chained links.
// The image resolver filters that index for the catalogers listed in
// TestCreateSBOM_Catalogers. The following also have their own file or
// network lookups:
//
//   - The cataloger of Go binaries can look for licenses in the module
//     cache and in the vendor directory of the process, and at the Go
//     proxies. The three searches are off.
//   - The cataloger of Java archives can read parent POMs from the local
//     repository of Maven and from Maven Central. Both are off. It also
//     unpacks the archives of the image to the temp directory.
//   - The cataloger of RPM databases copies the database to the temp
//     directory to open it.
//
// The catalogers of declared packages, which read lock files and
// manifests, are not run on an image. Some of them reach further: the one
// of vcpkg manifests reads VCPKG_ROOT and the directories that a
// configuration file in the scanned tree names, the ones of npm and
// Python lock files can ask their registries for licenses. A version of
// Syft that runs another cataloger on images fails the test, and the
// cataloger is read before the list of the test is changed.
func sbomConfig(version string, parallelism int) *syft.CreateSBOMConfig {
	cfg := syft.DefaultCreateSBOMConfig().
		WithTool(toolName, version).
		WithParallelism(parallelism).
		// A scan reads no file listing.
		WithoutFiles()

	archives := cataloging.DefaultArchiveSearchConfig()
	cfg.Packages.JavaArchive.IncludeIndexedArchives = archives.IncludeIndexedArchives
	cfg.Packages.JavaArchive.IncludeUnindexedArchives = archives.IncludeUnindexedArchives
	cfg.Search = cfg.Search.WithScope(source.SquashedScope)

	// All function symbols of a Go binary. Grype drops a finding of the
	// Go vulnerability database when the binary lacks the functions that
	// the finding names.
	cfg.Packages.Golang = cfg.Packages.Golang.WithCaptureSymbols(cataloging.SymbolScopeAll)

	// A package without a version cannot be matched.
	cfg.Compliance.MissingVersion = cataloging.ComplianceActionDrop

	// The Job must not supply packages or licenses from its caches or the network.
	cfg.Packages.Golang.Proxies = []string{"https://proxy.golang.org", "direct"}
	cfg.Packages.Golang.NoProxy = nil
	cfg.Packages.Golang.LocalModCacheDir = ""
	cfg.Packages.Golang.LocalVendorDir = ""
	cfg.Packages.Golang.SearchLocalModCacheLicenses = false
	cfg.Packages.Golang.SearchLocalVendorLicenses = false
	cfg.Packages.Golang.SearchRemoteLicenses = false
	cfg.Packages.JavaArchive.UseNetwork = false
	cfg.Packages.JavaArchive.UseMavenLocalRepository = false
	cfg.Packages.JavaArchive.MavenLocalRepositoryDir = ""
	// The three below are for catalogers that Syft does not run on an
	// image, and are the defaults of Syft. They are set all the same,
	// for the day one of those catalogers is run on images.
	cfg.Packages.JavaScript.SearchRemoteLicenses = false
	cfg.Packages.Python.SearchRemoteLicenses = false
	cfg.Packages.Cpp.VcpkgAllowGitClone = false
	return cfg
}

// keepDistroMarkers lists package-owned marker files so Grype can identify vendor
// rebuilds. The mount has no image labels: a RapidFort image identified only by
// its maintainer label is matched against the plain distribution.
func keepDistroMarkers(src source.Source, s *sbom.SBOM) error {
	var markers []string
	for _, identifier := range distro.DefaultIdentifiers() {
		markers = append(markers, identifier.MarkerPaths...)
	}

	// The marker files that a package says it owns.
	var owned []string
	for _, relationship := range s.Relationships {
		_, fromPackage := relationship.From.(pkg.Package)
		coordinates, toFile := relationship.To.(syftfile.Coordinates)
		if relationship.Type == artifact.ContainsRelationship && fromPackage && toFile &&
			slices.Contains(markers, coordinates.RealPath) && !slices.Contains(owned, coordinates.RealPath) {
			owned = append(owned, coordinates.RealPath)
		}
	}
	if len(owned) == 0 {
		return nil
	}

	// The ones that the image has, listed as Syft lists a file.
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		return err
	}
	for _, path := range owned {
		locations, err := resolver.FilesByPath(path)
		if err != nil {
			return err
		}
		for _, location := range locations {
			metadata, err := resolver.FileMetadataByLocation(location)
			if err != nil {
				return err
			}
			if s.Artifacts.FileMetadata == nil {
				s.Artifacts.FileMetadata = make(map[syftfile.Coordinates]syftfile.Metadata)
			}
			s.Artifacts.FileMetadata[location.Coordinates] = metadata
		}
	}
	return nil
}

// keepPackageRelationships removes from an SBOM every relationship that
// has a file or the image at one of its ends. Those between a package and
// its files are most of an SBOM and each brings its file into the file
// listing. Grype reads the relationships between packages only. The
// relationships are filtered in place: an image can have a million of
// them, in a Job with a memory limit.
func keepPackageRelationships(s *sbom.SBOM) {
	kept := s.Relationships[:0]
	for _, relationship := range s.Relationships {
		_, fromPackage := relationship.From.(pkg.Package)
		_, toPackage := relationship.To.(pkg.Package)
		if fromPackage && toPackage {
			kept = append(kept, relationship)
		}
	}
	// What is dropped is not held by the rest of the slice.
	clear(s.Relationships[len(kept):])
	s.Relationships = kept
}

// dropFileLists removes from the packages of an SBOM the lists of files
// that their package databases have: the files that a package owns, half
// to three quarters of the SBOM of an image of a distribution (measured
// on Debian, Ubuntu and Rocky images), and the files of a package archive
// or of a gem.
//
// Grype 0.124.0 reads the files that a package owns in two places, both
// in grype/pkg/package.go, and neither is a matcher:
//
//   - apkMetadataFromPkg copies the list of an apk package into the
//     package that Grype matches, where nothing reads it but the output
//     of the grype program. This list is kept.
//   - recreateOwnershipByFileOverlap reads the list of every kind of
//     package to work out which package owns the file that another one
//     was found in, and only for an SBOM that has no relationship of the
//     type ownership-by-file-overlap. Grype drops a package that a package
//     of the distribution owns, so the lists are not without effect there.
//
// What the second one works out is in the SBOM already. Syft relates the
// packages by the same lists while it catalogs, when the lists are there,
// and finds every pair that Grype would: it looks up the same paths, and
// the files they link to as well (Syft 1.58.0,
// internal/relationship/by_file_ownership.go). The relationships between
// packages stay in the SBOM. So Grype either reads them, or finds none
// and has none to make.
//
// The lists that are removed, by the type of the metadata of Syft:
// AlpmDBEntry, BitnamiSBOMEntry, CondaMetaPackage, CpanDistribution,
// DpkgDBEntry, DpkgArchiveEntry, JavaVMInstallation, NixStoreEntry,
// PortageEntry, PythonPackage, RpmDBEntry, RpmArchive and RubyGemspec.
// The packages keep their IDs, which the relationships refer to.
func dropFileLists(s *sbom.SBOM) {
	if s.Artifacts.Packages == nil {
		return
	}
	packages := s.Artifacts.Packages.Sorted()
	for i := range packages {
		packages[i].Metadata = withoutFileList(packages[i].Metadata)
	}
	// A collection gives out copies of its packages, and adding a
	// package that it has changes nothing: a new one takes them all.
	s.Artifacts.Packages = pkg.NewCollection(packages...)
}

// withoutFileList returns the metadata of a package without its list of
// files. Metadata that has no list, and the one of an apk package, is
// returned as it is.
func withoutFileList(metadata any) any {
	switch m := metadata.(type) {
	case pkg.AlpmDBEntry:
		m.Files = nil
		return m
	case pkg.BitnamiSBOMEntry:
		m.Files = nil
		return m
	case pkg.CondaMetaPackage:
		m.Files = nil
		return m
	case pkg.CpanDistribution:
		m.Files = nil
		return m
	case pkg.DpkgDBEntry:
		m.Files = nil
		return m
	case pkg.DpkgArchiveEntry:
		m.Files = nil
		return m
	case pkg.JavaVMInstallation:
		m.Files = nil
		return m
	case pkg.NixStoreEntry:
		m.Files = nil
		return m
	case pkg.PortageEntry:
		m.Files = nil
		return m
	case pkg.PythonPackage:
		m.Files = nil
		return m
	case pkg.RpmDBEntry:
		m.Files = nil
		return m
	case pkg.RpmArchive:
		m.Files = nil
		return m
	case pkg.RubyGemspec:
		m.Files = nil
		return m
	}
	return metadata
}

// writeSBOM writes an SBOM as Syft JSON to a file, all of it or no file.
func writeSBOM(path string, s *sbom.SBOM) error {
	output, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("failed to create the SBOM file: %w", err)
	}
	if err := errors.Join(syftjson.NewFormatEncoder().Encode(output, *s), output.Close()); err != nil {
		// A part of an SBOM is not left behind.
		return errors.Join(fmt.Errorf("failed to write the SBOM: %w", err), os.Remove(path))
	}
	return nil
}
