// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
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
	artifactlocal "github.com/aquasecurity/trivy/pkg/fanal/artifact/local"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
	"github.com/aquasecurity/trivy/pkg/sbom/cyclonedx"
	"github.com/aquasecurity/trivy/pkg/scan"
	"github.com/aquasecurity/trivy/pkg/scan/langpkg"
	"github.com/aquasecurity/trivy/pkg/scan/local"
	"github.com/aquasecurity/trivy/pkg/scan/ospkg"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vulnerability"
	xos "github.com/aquasecurity/trivy/pkg/x/os"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/package-url/packageurl-go"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// analysisParallelism is Trivy's default number of files analyzed at once.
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

	// extendedProperty records extended OS maintenance, which Trivy's SBOM decoder omits.
	extendedProperty = "flux-scanner:os:extended"
)

// disabledAnalyzers follows Trivy's image SBOM settings in pkg/commands/artifact/run.go.
// The config secret analyzer has no input, and our Java analyzer replaces Trivy's.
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

// sbomOption returns the settings for an offline analysis of installed image packages.
func sbomOption() artifact.Option {
	return artifact.Option{
		DisabledAnalyzers: disabledAnalyzers(),
		Parallel:          analysisParallelism,
		NoProgress:        true,
		Offline:           true,
		// The file digests are part of the SBOM that Trivy writes.
		FileChecksum:         true,
		DetectionPriority:    ftypes.PriorityPrecise,
		LicenseScannerOption: analyzer.LicenseScannerOption{ClassifierConfidenceLevel: licenseConfidence},
	}
}

// CreateSBOM analyzes the mounted image and writes its CycloneDX JSON SBOM.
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

	image, err := newImageArtifact(ctx, req, layerCache, filepath.Join(cacheDir, "root"))
	if err != nil {
		return fmt.Errorf("failed to prepare the image: %w", err)
	}
	// The vulnerability client is never asked: only the sbom scanner is on.
	layers := &repositoryRecorder{Applier: applier.NewApplier(layerCache)}
	backend := local.NewService(layers, ospkg.NewScanner(), langpkg.NewScanner(),
		vulnerability.NewClient(trivydb.Config{}))

	analyzerErrors.start()
	report, err := scan.NewService(backend, image).ScanArtifact(withJavaLookup(ctx, req.JavaLookup),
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
	info := image.buildInfo()
	for _, result := range report.Results {
		for i := range result.Packages {
			p := &result.Packages[i]
			u := p.Identifier.PURL
			if p.AnalyzedBy == analyzer.TypeRpm || p.AnalyzedBy == analyzer.TypeRpmqa || (u != nil && u.Type == packageurl.TypeRPM) {
				p.BuildInfo = info
			}
		}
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

// repositoryRecorder keeps the package repository that Trivy omits from its report.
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

// writeSBOM writes Trivy's CycloneDX report with the OS properties needed
// to scan it. An incomplete or cancelled write leaves no file.
func writeSBOM(ctx context.Context, path string, report types.Report, repository *ftypes.Repository) (err error) {
	marshaler := cyclonedx.NewMarshaler(trivyVersion())
	bom, err := marshaler.MarshalReport(ctx, report)
	if err != nil {
		return fmt.Errorf("failed to make the SBOM: %w", err)
	}
	setOSProperties(bom, report.Metadata.OS, repository)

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

// setOSProperties preserves the Alpine repository release and extended
// maintenance on the OS component, in Trivy's property order.
func setOSProperties(bom *cdx.BOM, system *ftypes.OS, repository *ftypes.Repository) {
	var extra []cdx.Property
	if repository != nil && repository.Family == ftypes.Alpine && repository.Release != "" {
		extra = append(extra, cdx.Property{Name: alpineReleaseProperty, Value: repository.Release})
	}
	if system != nil && system.Extended {
		extra = append(extra, cdx.Property{Name: extendedProperty, Value: "true"})
	}
	if len(extra) == 0 || bom.Components == nil {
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
		properties = append(properties, extra...)
		slices.SortStableFunc(properties, func(a, b cdx.Property) int { return strings.Compare(a.Name, b.Name) })
		component.Properties = &properties
	}
}

// imageArtifact gives a local artifact the identity of the mounted image.
type imageArtifact struct {
	artifact.Artifact
	name     string
	platform scanner.Platform

	ctx            context.Context
	root           string
	group          analyzer.AnalyzerGroup
	otherAnalyzers []analyzer.Type
	contentSets    map[string]struct{}
	nvr, arch      string
	seenBuild      bool
}

// newImageArtifact points Trivy's walker at the mount and its metadata probes at a private directory.
func newImageArtifact(ctx context.Context, req scanner.SBOMRequest, c cache.ArtifactCache, view string) (*imageArtifact, error) {
	if req.Root == "" {
		return nil, errors.New("missing image directory")
	}
	root, err := filepath.Abs(req.Root)
	if err != nil {
		return nil, err
	}
	option := sbomOption()
	group, err := analyzer.NewAnalyzerGroup(option.AnalyzerOptions())
	if err != nil {
		return nil, err
	}
	image := &imageArtifact{
		name:        req.Image,
		platform:    req.Platform,
		ctx:         ctx,
		root:        root,
		group:       group,
		contentSets: make(map[string]struct{}),
	}
	// Upstream merges concurrent build file results as if there were only one
	// of each per layer. Run those two analyzers separately, once per file.
	option.DisabledAnalyzers = append(option.DisabledAnalyzers, analyzer.TypeRedHatContentManifestType, analyzer.TypeRedHatDockerfileType)
	for name := range group.AnalyzerVersions().Analyzers {
		t := analyzer.Type(name)
		if t != analyzer.TypeRedHatContentManifestType && t != analyzer.TypeRedHatDockerfileType {
			image.otherAnalyzers = append(image.otherAnalyzers, t)
		}
	}
	// Git discovery and the hostname read bypass the walker in the local artifact.
	if err := os.Mkdir(view, 0o700); err != nil {
		return nil, err
	}
	image.Artifact, err = artifactlocal.NewArtifact(view, c, image, option)
	return image, err
}

// Inspect identifies the filesystem analysis as the image supplied by the kubelet.
func (a *imageArtifact) Inspect(ctx context.Context) (artifact.Reference, error) {
	ref, err := a.Artifact.Inspect(ctx)
	if err != nil {
		return ref, err
	}
	ref.Type = ftypes.TypeContainerImage
	ref.Name = a.name
	ref.ImageMetadata = artifact.ImageMetadata{
		RepoDigests: []string{a.name},
		ConfigFile:  v1.ConfigFile{OS: a.platform.OS, Architecture: a.platform.Arch},
	}
	return ref, nil
}

// Walk supplies image files to the analyzers and readable paths to the post-analyzers.
func (a *imageArtifact) Walk(view string, opt walker.Option, visit walker.WalkFunc) error {
	onFile := func(path string, info os.FileInfo, open analyzer.Opener) error {
		if err := a.readBuildFile(path, info, open); err != nil {
			return err
		}
		if len(a.group.RequiredPostAnalyzers(path, info)) > 0 {
			// Post-analyzers reopen selected files by name. Only expose readable,
			// regular files reached without traversing a link on the read-only mount.
			f, err := open()
			if errors.Is(err, fs.ErrPermission) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			link := filepath.Join(view, path)
			if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
				return err
			}
			if err := os.Symlink(filepath.Join(a.root, path), link); err != nil {
				return err
			}
		}
		return visit(path, info, open)
	}
	// Use the image's skip paths. The local filesystem command additionally
	// skips proc, sys, dev and .git, even when they are ordinary image contents.
	walk := walker.NewFS().WalkDirFunc(a.root, onFile, opt)
	return filepath.WalkDir(a.root, func(path string, entry fs.DirEntry, err error) error {
		if err := a.ctx.Err(); err != nil {
			return err
		}
		err = walk(path, entry, err)
		// Trivy wraps the lstat error below a listable but unsearchable directory.
		// Ignore permission errors on the image entry, never on our scratch files.
		var pathErr *fs.PathError
		if errors.Is(err, fs.ErrPermission) && errors.As(err, &pathErr) && pathErr.Path == path {
			return nil
		}
		return err
	})
}

// readBuildFile runs Trivy's build info analyzers with a result private to this file.
func (a *imageArtifact) readBuildFile(path string, info os.FileInfo, open analyzer.Opener) error {
	dir, name := filepath.Split(path)
	dockerfile := dir == "root/buildinfo/" && strings.HasPrefix(name, "Dockerfile")
	manifest := (dir == "root/buildinfo/content_manifests/" || dir == "usr/share/buildinfo/") && filepath.Ext(name) == ".json"
	if !dockerfile && !manifest {
		return nil
	}
	result := analyzer.NewAnalysisResult()
	var jobs errgroup.Group
	if err := a.group.AnalyzeFile(a.ctx, &jobs, semaphore.NewWeighted(1), result, "", path, info, open,
		a.otherAnalyzers, analyzer.AnalysisOptions{Offline: true}); err != nil {
		return err
	}
	if err := jobs.Wait(); err != nil {
		return err
	}
	build := result.BuildInfo
	if build == nil {
		build = &ftypes.BuildInfo{}
	}
	if dockerfile {
		if !a.seenBuild {
			a.nvr, a.arch = build.Nvr, build.Arch
			a.seenBuild = true
		} else if a.nvr != build.Nvr || a.arch != build.Arch {
			a.nvr, a.arch = "", ""
		}
	}
	for _, set := range build.ContentSets {
		if set != "" {
			a.contentSets[set] = struct{}{}
		}
	}
	return nil
}

// buildInfo combines the surviving manifests and keeps a build identity only on agreement.
func (a *imageArtifact) buildInfo() *ftypes.BuildInfo {
	if len(a.contentSets) == 0 && a.nvr == "" {
		// An empty BuildInfo would suppress Trivy's default content sets.
		return nil
	}
	return &ftypes.BuildInfo{ContentSets: slices.Sorted(maps.Keys(a.contentSets)), Nvr: a.nvr, Arch: a.arch}
}
