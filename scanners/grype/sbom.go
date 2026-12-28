// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	gosync "github.com/anchore/go-sync"
	"github.com/anchore/grype/grype/distro"
	stereofile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/stereoscope/pkg/image/oci"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	syftfile "github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/stereoscopesource"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/sbomcmd"
)

const (
	// toolName is what an SBOM names as the program that made it.
	toolName = "flux-scanner-grype"

	// tempDirEnv is the environment variable that says where Syft and
	// stereoscope, as every Go program, write their temp files.
	tempDirEnv = "TMPDIR"
)

// CreateSBOM pulls the image of the request for its platform from the
// registry, resolving nested indexes as the size check does, and writes
// its SBOM as Syft JSON to the file of the request.
//
// The SBOM holds every package with the function symbols of the Go
// binaries, which Grype needs to tell whether a binary has the code of a
// vulnerability. Of what Syft can say about the files of an image it
// holds this, and no more:
//
//   - With each package, the files it was found in, and what the package
//     database says of the package, without the list of the files that
//     the package owns. The list of an apk package is the one that stays:
//     see dropFileLists.
//   - The relationships between two packages. Those that have a file or
//     the image at one end are dropped: see keepPackageRelationships.
//   - No listing of the files of the image: no file metadata, digests,
//     contents, licenses or executables. Two kinds of files are listed
//     all the same: a file that a cataloger of Syft could not read, and
//     a file that tells Grype which distribution the image is: see
//     keepDistroMarkers.
//
// The settings of Syft are the same in every environment: see sbomConfig.
//
// The image is unpacked to the temp directory of the request, which the
// TMPDIR of the process is set to for the time of the call, as is the name
// of the program that stereoscope gives the registry (setProgramName). So
// one process makes one SBOM at a time, as the sbom command does. The pull
// ends when ctx does. The cataloging that follows does not watch ctx: the
// call returns with the error of ctx once the step that runs is done.
func (e *Engine) CreateSBOM(ctx context.Context, req scanner.SBOMRequest) error {
	result, err := e.catalogImage(ctx, req)
	if err != nil {
		return err
	}
	dropFileLists(result)
	return writeSBOM(req.Output, result)
}

// catalogImage pulls the first manifest of the platform from the index
// (or the image itself for an image digest) and names the requested
// reference as the source. It returns the SBOM as
// Syft makes it with the settings of sbomConfig, with the files that mark
// a distribution and without the relationships of the files. The image
// is removed from the temp directory of the request before it returns.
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
	// What the registry is sent is in no line that the libraries log.
	libraryLog.hide(req.Auth.Password, req.Auth.IdentityToken, req.Auth.RegistryToken)

	parallelism := max(req.Parallelism, 1)
	// stereoscope reads the layers it has fetched with one worker per CPU
	// of the node, unless it is told how many to use.
	pullCtx := gosync.SetContextExecutor(ctx, image.LayerIndexExecutor, gosync.NewExecutor(parallelism))

	ref, err := name.NewDigest(req.Image)
	if err != nil {
		return nil, fmt.Errorf("failed to pull the image: %w", err)
	}
	auth := authenticator(req.Auth)
	userAgent := scanner.UserAgentFor(e.version)
	images, err := sbomcmd.PlatformImages(ref, req.Platform,
		remote.WithContext(ctx),
		remote.WithUserAgent(userAgent),
		remote.WithAuth(auth),
	)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to pull the image: %w", err), ctx.Err())
	}
	leaf := ref.Context().Digest(images[0].Digest.String())
	temp := stereofile.NewTempDirGenerator("stereoscope")
	defer temp.Cleanup() // A failed pull has no source to close.
	defer setProgramName(userAgent)()
	provider := oci.NewRegistryProvider(temp, image.RegistryOptions{
		Credentials: []image.RegistryCredentials{{Authenticator: auth}},
	}, leaf.Name(), &image.Platform{OS: req.Platform.OS, Architecture: req.Platform.Arch})
	img, err := provider.Provide(image.WithLazyLayerSquashes(pullCtx))
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to pull the image: %w", err), ctx.Err())
	}
	// The registry provider reports its effective repository (which can be
	// redirected) and the digest it was asked for. Keep that repository
	// but name the requested digest, as when pulling the index directly.
	for i, digest := range img.Metadata.RepoDigests {
		repo, _, _ := strings.Cut(digest, "@")
		img.Metadata.RepoDigests[i] = repo + "@" + ref.DigestStr()
	}
	src := stereoscopesource.New(img, stereoscopesource.ImageConfig{Reference: req.Image})
	defer src.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	result, err := syft.CreateSBOM(ctx, src, sbomConfig(e.version, parallelism))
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

// setProgramName sets the name of the program in the arguments of the
// process and returns the function that puts it back. stereoscope sends
// that name to a registry as its User-Agent and has no option for another.
func setProgramName(program string) (restore func()) {
	previous := os.Args[0]
	os.Args[0] = program
	return func() { os.Args[0] = previous }
}

// authenticator supplies only the credentials of the request for both
// the index lookup and stereoscope's pull, also when there are none.
func authenticator(auth scanner.RegistryAuth) authn.Authenticator {
	if auth == (scanner.RegistryAuth{}) {
		return authn.Anonymous
	}
	return authn.FromConfig(authn.AuthConfig{
		Username:      auth.Username,
		Password:      auth.Password,
		IdentityToken: auth.IdentityToken,
		RegistryToken: auth.RegistryToken,
	})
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
// An image must not make the Job read a file of its own file system or
// reach the network. Syft runs on an image the catalogers that it tags
// for images, which the SBOM names and TestCreateSBOM_Catalogers lists,
// and they read the image, through the resolver of Syft, with these
// exceptions (Syft 1.58.0):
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

	// Nothing from the environment, nothing from the network and nothing
	// from the disk of the Job but the image.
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

// keepDistroMarkers lists in an SBOM the files of the image that tell
// Grype which distribution it is, when a package owns them. Grype takes
// an image for one of a vendor that rebuilds a distribution, RapidFort for
// one, when the file listing of the SBOM has a file of the vendor or when
// the image has a label of the vendor (Grype 0.124.0,
// distro.DefaultIdentifiers), and then matches with the data of the
// vendor. The label is in every SBOM. The file is in the SBOM of the grype
// program when a package owns it, which is when Syft lists a file by
// default, and so it is here.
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
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("failed to create the SBOM file: %w", err)
	}
	if err := errors.Join(syftjson.NewFormatEncoder().Encode(file, *s), file.Close()); err != nil {
		// A part of an SBOM is not left behind.
		return errors.Join(fmt.Errorf("failed to write the SBOM: %w", err), os.Remove(path))
	}
	return nil
}
