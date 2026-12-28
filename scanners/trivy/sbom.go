// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	trivydb "github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy/pkg/cache"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/applier"
	"github.com/aquasecurity/trivy/pkg/fanal/artifact"
	artifactimage "github.com/aquasecurity/trivy/pkg/fanal/artifact/image"
	"github.com/aquasecurity/trivy/pkg/fanal/image"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/cyclonedx"
	"github.com/aquasecurity/trivy/pkg/scan"
	"github.com/aquasecurity/trivy/pkg/scan/langpkg"
	"github.com/aquasecurity/trivy/pkg/scan/local"
	"github.com/aquasecurity/trivy/pkg/scan/ospkg"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vulnerability"
	xos "github.com/aquasecurity/trivy/pkg/x/os"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/sbomcmd"
)

const (
	// analysisParallelism is the number of layers that Trivy reads at
	// once, and the number of files of a layer that an analyzer parses at
	// once. It is Trivy's own default. The work is mostly waiting for the
	// registry, so it does not follow the number of CPUs: with one at a
	// time an SBOM took up to 2.5 times as long for at most 19% less
	// memory.
	analysisParallelism = 5

	// licenseConfidence is how sure the classifier of license texts has
	// to be of a license to name it, which the parser of Java archives
	// asks it for the license file of an archive. It is the default of
	// the --license-confidence-level flag of the trivy program.
	licenseConfidence = 0.9

	// cachePattern names the directory of Trivy's layer cache in the temp
	// directory of a request.
	cachePattern = "trivy-cache-"

	// alpineReleaseProperty is the name of the property of the operating
	// system component of an SBOM that holds the release of the package
	// repositories of an Alpine image, such as 3.21 or edge: the newest
	// release that etc/apk/repositories names. It is a property of this
	// program and not of Trivy, whose SBOM has no place for it.
	//
	// Trivy matches the packages of an Alpine image against the
	// advisories of that release when it differs from the release of the
	// operating system, as it does in an image that was upgraded in
	// place. A scan of an SBOM without it gives other fixed versions than
	// Trivy gives for the image.
	alpineReleaseProperty = "flux-scanner:alpine:repository-release"
)

// disabledAnalyzers lists the analyzers that the trivy program switches
// off when it makes the SBOM of an image: the lock files, which describe
// what could be installed and not what is, and what is not about
// packages. Trivy does not export the list, it is the result of
// disabledAnalyzers in pkg/commands/artifact/run.go for an image and the
// sbom scanner, and it is checked at every upgrade of Trivy. The last two
// are not on that list.
//
// The trivy program leaves the analyzer of secrets in the config of the
// image on, and drops what it finds when the secret scanner is off. Here
// it is off: its findings are in no SBOM. With it, none of Trivy's three
// analyzers of the config of an image is left on (the other two are the
// one of the apk commands in the history and the one that reads the
// history as a Dockerfile). Trivy itself still reads the config, for the
// architecture, the creation time, the labels, the layers and their
// history, which the SBOM and the choice of the base layers need.
//
// The last one is Trivy's analyzer of Java archives, which the one of
// this program replaces.
//
// What stays on is what the trivy program has on. One of them, the
// analyzer of NuGet, looks for license files in the packages directory
// under the home directory of the user that runs the program, on the
// machine and not in the image. A Job has no such directory.
func disabledAnalyzers() []analyzer.Type {
	disabled := slices.Clone(analyzer.TypeLockfiles)
	disabled = append(disabled,
		analyzer.TypeApkCommand,
		analyzer.TypeSecret,
		analyzer.TypeCrypto,
	)
	disabled = append(disabled, analyzer.TypeConfigFiles...)
	return append(disabled,
		analyzer.TypeLicenseFile,
		analyzer.TypeHistoryDockerfile,
		analyzer.TypeExecutable,
		analyzer.TypeRpmArchive,
		analyzer.TypeImageConfigSecret,
		analyzer.TypeJar,
	)
}

// sbomOption returns the settings that Trivy reads an image with. They
// are the ones the trivy program has for "trivy image --format cyclonedx"
// (pkg/commands/artifact/run.go), but for the analyzers above. The
// settings of the program that are not set here are for what this program
// does not do: it opens the image itself, so the options of the registry
// and of the image sources are not used, it asks no Rekor and no Maven
// repository, and it scans for no secrets.
func sbomOption() artifact.Option {
	return artifact.Option{
		DisabledAnalyzers: disabledAnalyzers(),
		Parallel:          analysisParallelism,
		NoProgress:        true,
		// The file digests are part of the SBOM that Trivy writes.
		FileChecksum:         true,
		DetectionPriority:    ftypes.PriorityPrecise,
		LicenseScannerOption: analyzer.LicenseScannerOption{ClassifierConfidenceLevel: licenseConfidence},
	}
}

// CreateSBOM pulls the image of the request for its platform and writes
// its SBOM, CycloneDX in JSON as Trivy writes it, to the file of the
// request.
//
// The image is opened with the credentials of the request and no others,
// and handed to Trivy, which reads its layers as they arrive. Trivy's
// cache of the layers it has read is a directory in the temp directory of
// the request, removed when the call returns, and TMPDIR is set to that
// temp directory, since Trivy asks the process for its temp directory.
// Trivy does so once, and keeps a directory of its own in it for as long
// as the process runs: a process makes all its SBOMs with one temp
// directory, and a request with another one fails.
//
// A Java archive is read with the answers of the JavaLookup function of
// the request, asked once per layer. The call fails when a lookup fails,
// when an archive needs a lookup and the request has no function, and
// when Trivy logged that it could not read a package database. A file
// that Trivy could not parse and that is no package database, such as a
// Java archive, is skipped: the SBOM is made without it, and the engine
// logs a warning with its path (logCapture).
func (e *Engine) CreateSBOM(ctx context.Context, req scanner.SBOMRequest) (err error) {
	sbomMu.Lock()
	defer sbomMu.Unlock()

	if err := os.Setenv(tempDirEnv, req.TempDir); err != nil {
		return fmt.Errorf("failed to set the temp directory: %w", err)
	}
	cacheDir, err := os.MkdirTemp(req.TempDir, cachePattern)
	if err != nil {
		return fmt.Errorf("failed to create the cache directory: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(cacheDir)) }()
	if err := checkTempDir(req.TempDir); err != nil {
		return err
	}
	layerCache, err := cache.NewFSCache(cacheDir)
	if err != nil {
		return fmt.Errorf("failed to open the layer cache: %w", err)
	}
	defer layerCache.Close()

	img, err := openImage(ctx, req)
	if err != nil {
		return err
	}
	imageArtifact, err := artifactimage.NewArtifact(img, layerCache, sbomOption())
	if err != nil {
		return fmt.Errorf("failed to prepare the image: %w", err)
	}
	// The vulnerability client is never asked: only the sbom scanner is on.
	layers := &repositoryRecorder{Applier: applier.NewApplier(layerCache)}
	backend := local.NewService(layers, ospkg.NewScanner(), langpkg.NewScanner(),
		vulnerability.NewClient(trivydb.Config{}))

	analyzerErrors.start()
	report, err := scan.NewService(backend, imageArtifact).ScanArtifact(withJavaLookup(ctx, req.JavaLookup),
		types.ScanOptions{
			PkgTypes:         types.PkgTypes,
			PkgRelationships: ftypes.Relationships,
			Scanners:         types.Scanners{types.SBOMScanner},
		})
	skipped, moreSkipped, unreadable := analyzerErrors.stop()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err != nil {
		return fmt.Errorf("failed to read the image: %w", err)
	}
	if unreadable != nil {
		return unreadable
	}
	for _, file := range skipped {
		e.log.WarnContext(ctx, "skipped a file of the image that cannot be parsed, the SBOM lacks its packages",
			"image", req.Image, "file", file.path, "error", file.reason)
	}
	if moreSkipped > 0 {
		e.log.WarnContext(ctx, "skipped more files of the image that cannot be parsed",
			"image", req.Image, "count", moreSkipped)
	}
	return writeSBOM(ctx, req.Output, report, layers.repository)
}

// checkTempDir fails when Trivy does not write its temp files to the
// given directory. Trivy makes a directory of its own in the temp
// directory of the process the first time it needs one, and keeps it for
// as long as the process runs, whatever TMPDIR is set to later. The call
// has Trivy make that directory, which tempDir has to exist for.
func checkTempDir(tempDir string) error {
	// Trivy falls back to the temp directory itself when it cannot make
	// its own in it.
	want, got := filepath.Clean(tempDir), filepath.Clean(xos.TempDir())
	if got != want && filepath.Dir(got) != want {
		return fmt.Errorf("the temp directory of the request is %s, and trivy keeps the one of the first SBOM "+
			"that this process made, %s: a process makes its SBOMs with one temp directory", want, filepath.Dir(got))
	}
	return nil
}

// repositoryRecorder is the applier of the layers of an image, which
// puts together what the analyzers found in each layer. It keeps the
// package repositories that Trivy found, which Trivy's report does not
// hold.
type repositoryRecorder struct {
	applier.Applier

	// repository is the family and the release of the package
	// repositories of the image, and nil when Trivy found none.
	repository *ftypes.Repository
}

// ApplyLayers puts the layers together and keeps the repositories.
func (r *repositoryRecorder) ApplyLayers(ctx context.Context, artifactID string, blobIDs []string) (ftypes.ArtifactDetail, error) {
	detail, err := r.Applier.ApplyLayers(ctx, artifactID, blobIDs)
	r.repository = detail.Repository
	return detail, err
}

// writeSBOM writes the report of Trivy as CycloneDX to a file, as the
// trivy program writes it (pkg/report/cyclonedx), with the release of the
// package repositories of an Alpine image as one more property. A file
// that could not be written whole is removed, and so is one that was
// written when ctx had ended: the caller gave up on it.
func writeSBOM(ctx context.Context, path string, report types.Report, repository *ftypes.Repository) (err error) {
	marshaler := cyclonedx.NewMarshaler(trivyVersion())
	bom, err := marshaler.MarshalReport(ctx, report)
	if err != nil {
		return fmt.Errorf("failed to make the SBOM: %w", err)
	}
	setAlpineRelease(bom, repository)

	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("failed to create the SBOM: %w", err)
	}
	defer func() {
		if err = errors.Join(err, file.Close()); err != nil {
			err = errors.Join(err, os.Remove(path))
		}
	}()
	encoder := cdx.NewBOMEncoder(file, cdx.BOMFileFormatJSON)
	encoder.SetPretty(true)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(bom); err != nil {
		return fmt.Errorf("failed to write the SBOM: %w", err)
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return nil
}

// setAlpineRelease writes the release of the package repositories of an
// Alpine image into the operating system component of its SBOM, as the
// property alpineReleaseProperty. The properties of a component stay in
// the order of their names, as Trivy writes them.
func setAlpineRelease(bom *cdx.BOM, repository *ftypes.Repository) {
	if repository == nil || repository.Family != ftypes.Alpine || repository.Release == "" || bom.Components == nil {
		return
	}
	for i := range *bom.Components {
		component := &(*bom.Components)[i]
		if component.Type != cdx.ComponentTypeOS {
			continue
		}
		var properties []cdx.Property
		if component.Properties != nil {
			properties = *component.Properties
		}
		properties = append(properties, cdx.Property{Name: alpineReleaseProperty, Value: repository.Release})
		slices.SortStableFunc(properties, func(a, b cdx.Property) int { return strings.Compare(a.Name, b.Name) })
		component.Properties = &properties
	}
}

// userAgent returns what the program calls itself to a registry, with its
// version.
func userAgent() string {
	return scanner.UserAgentFor(VERSION)
}

// openImage opens the image of the request on its registry, for the
// platform of the request when the digest is of an index. Trivy's own way
// in would also try the credentials of the machine, and it does not pass
// the context on to the registry.
//
// The image of the platform is found as the sbom command finds it when it
// checks the size of the image (sbomcmd.PlatformImages), also in an index
// that the index holds. go-containerregistry's own choice takes an index
// in an index that names no platform as linux/amd64, and finds no image
// for another platform in it. Of the variants of a platform the first is
// taken, as go-containerregistry takes it.
func openImage(ctx context.Context, req scanner.SBOMRequest) (ftypes.Image, error) {
	ref, err := name.NewDigest(req.Image)
	if err != nil {
		return nil, fmt.Errorf("image %q is not a repository with a digest: %w", req.Image, err)
	}
	images, err := sbomcmd.PlatformImages(ref, req.Platform,
		remote.WithContext(ctx),
		remote.WithUserAgent(userAgent()),
		remote.WithAuth(authenticator(req.Auth)),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to read the manifest of %s for %s: %w", req.Image, req.Platform, err)
	}
	descriptor := images[0]
	// As Trivy does: an artifact type that is not the one of an image
	// config is a Helm chart, a WASM module or another artifact.
	if descriptor.ArtifactType != "" && !v1types.MediaType(descriptor.ArtifactType).IsConfig() {
		return nil, fmt.Errorf("%s is not a container image, its artifact type is %q", req.Image, descriptor.ArtifactType)
	}
	img, err := descriptor.Image()
	if err != nil {
		return nil, fmt.Errorf("failed to open %s for %s: %w", req.Image, req.Platform, err)
	}
	return remoteImage{Image: img, name: req.Image, repoDigest: repositoryName(ref) + "@" + ref.DigestStr()}, nil
}

// authenticator returns the credentials of a request as the registry
// client takes them.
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

// repositoryName returns the repository of an image as Trivy writes it in
// an SBOM: without the registry and the library/ of Docker Hub.
func repositoryName(ref name.Reference) string {
	repository := ref.Context()
	if repository.RegistryStr() != name.DefaultRegistry {
		return repository.RegistryStr() + "/" + repository.RepositoryStr()
	}
	return strings.TrimPrefix(repository.RepositoryStr(), "library/")
}

// remoteImage is an image that the engine opened, with what Trivy asks
// of an image beside its content.
type remoteImage struct {
	v1.Image

	// name is the reference the image was asked for with.
	name string

	// repoDigest is the repository with the digest of what was asked
	// for, the index when the image has one.
	repoDigest string
}

// Name returns the reference of the image.
func (i remoteImage) Name() string { return i.name }

// ID returns the digest of the config of the image.
func (i remoteImage) ID() (string, error) { return image.ID(i.Image) }

// RepoTags returns no tag: the image is asked for by its digest.
func (i remoteImage) RepoTags() []string { return []string{} }

// RepoDigests returns the repository with the digest of the image.
func (i remoteImage) RepoDigests() []string { return []string{i.repoDigest} }
