// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	archivetar "archive/tar"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/http/fetch"
	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/fluxcd/pkg/tar"
	sourcev1 "github.com/fluxcd/source-controller/api/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

const maxVEXRevisionChars = 256

// prepareVEX restores or removes the stored set before settings can enable scans.
// It starts a fresh backoff for each new source reference.
func (r *ScannerConfigReconciler) prepareVEX(ctx context.Context, obj *fluxcdv1.ScannerConfig) *fluxcdv1.VEXSourceReference {
	s := r.VEX
	if obj.Spec.VEX == nil || obj.Spec.VEX.SourceRef == nil {
		s.remove(ctx)
		s.loaded = true
		s.attemptedRef = fluxcdv1.VEXSourceReference{}
		s.attemptedRevision = ""
		s.readDigest = ""
		obj.Status.VEXSource = nil
		conditions.Delete(obj, fluxcdv1.VEXSourceReadyCondition)
		return nil
	}
	ref := obj.Spec.VEX.SourceRef
	key := cleanVEXRef(*ref)
	if s.attemptedRef != key {
		r.sourceLimiter = scannerConfigRateLimiter(2 * time.Minute)
		s.attemptedRef = key
		s.attemptedRevision = ""
		s.readDigest = ""
		s.failureLogged = false
	}
	if !s.loaded {
		s.loaded = true
		if err := s.load(ctx, key); err != nil && !errors.Is(err, os.ErrNotExist) {
			ctrl.LoggerFrom(ctx).Error(err, "Could not load stored VEX documents")
		}
	}
	return ref
}

// reconcileVEX reports the current source independently of the scanner settings.
func (r *ScannerConfigReconciler) reconcileVEX(ctx context.Context, obj *fluxcdv1.ScannerConfig, ref fluxcdv1.VEXSourceReference) error {
	s := r.VEX
	source := fmt.Sprintf("%s/%s/%s", ref.Kind, r.Namespace, ref.Name)
	log := ctrl.LoggerFrom(ctx).WithValues("source", source)
	ctx = ctrl.LoggerInto(ctx, log)
	key := cleanVEXRef(ref)
	artifact, err := r.vexArtifact(ctx, key)
	var sentence string
	switch {
	case apierrors.IsNotFound(err):
		sentence = "the source was not found"
	case apimeta.IsNoMatchError(err):
		sentence = "the kind of the source is not installed"
	case err != nil:
		sentence = "the source could not be read"
	case artifact == nil:
		sentence = "the source has no artifact"
		err = errors.New(sentence)
	default:
		log = log.WithValues("revision", artifact.Revision, "digest", artifact.Digest)
		sentence, err = r.applyVEX(ctrl.LoggerInto(ctx, log), obj, source, key, ref.Path, artifact)
	}
	if err != nil && s.applied != nil && !s.applied.matches(key) {
		s.remove(ctx)
	}
	warned := r.setVEXStatus(obj, source, sentence)
	if err != nil {
		if errors.Is(err, fetch.ErrFileNotFound) {
			log = log.WithValues("httpStatus", http.StatusNotFound)
		}
		if warned || !s.failureLogged {
			log.Error(err, "Failed to apply VEX source")
			s.failureLogged = true
		} else {
			log.V(1).Info("Failed to apply VEX source", "error", err)
		}
	}
	return err
}

// applyVEX stores and publishes a verified revision, returning a stable sentence on failure.
func (r *ScannerConfigReconciler) applyVEX(ctx context.Context, obj *fluxcdv1.ScannerConfig, source string,
	key fluxcdv1.VEXSourceReference, specPath string, artifact *meta.Artifact) (string, error) {
	log := ctrl.LoggerFrom(ctx)
	s := r.VEX
	s.attemptedRevision = artifact.Revision
	if s.applied.matches(key) && s.applied.Digest == artifact.Digest {
		if s.applied.Revision != artifact.Revision {
			record := *s.applied
			record.Revision = artifact.Revision
			if err := s.write(ctx, &record); err != nil {
				log.Error(err, "Could not update stored VEX revision")
			}
			s.applied = &record
		}
		return "", nil
	}

	fetchCtx := ctx
	if s.readDigest != "" && s.readDigest == artifact.Digest {
		fetchCtx = ctrl.LoggerInto(ctx, log.V(1))
	}
	reading, err := r.fetchVEX(fetchCtx, artifact, key.Path, specPath)
	if reading != nil {
		s.readDigest = artifact.Digest
	}
	switch {
	case errors.Is(err, fetch.ErrFileNotFound):
		return "the artifact was not found on the server", err
	case errors.Is(err, fetch.ErrDigestMismatch):
		return "the digest of the artifact does not match", err
	case err != nil:
		if rejection, ok := errors.AsType[vexRejection](err); ok {
			return rejection.Error(), err
		}
		return "the artifact could not be fetched or unpacked", err
	}
	record := &storedVEX{Version: 1, Kind: key.Kind, Name: key.Name, Path: key.Path,
		Revision: artifact.Revision, Digest: artifact.Digest, Documents: reading.files}
	if err := s.write(ctx, record); err != nil {
		return "the documents could not be stored", err
	}
	s.publish(record, reading)
	r.appliedVEXEvent(obj, source)
	return "", nil
}

// appliedVEXEvent reports a fetched revision and at most its first five skips.
func (r *ScannerConfigReconciler) appliedVEXEvent(obj *fluxcdv1.ScannerConfig, source string) {
	s := r.VEX
	msg := fmt.Sprintf("VEX source %s: applied revision %.*s: %s", source, maxVEXRevisionChars, s.applied.Revision, s.counts.summary())
	if len(s.counts.first) == 0 {
		r.Event(obj, corev1.EventTypeNormal, meta.ReconciliationSucceededReason, msg)
		return
	}
	var details []string
	for _, skip := range s.counts.first[:min(5, len(s.counts.first))] {
		field := skip.Field
		if skip.Statement >= 0 {
			field = strings.TrimSuffix(fmt.Sprintf("statements[%d].%s", skip.Statement, field), ".")
		}
		details = append(details, fmt.Sprintf("%.64q: %s: %s", skip.Path, field, skip.Reason))
	}
	r.Event(obj, corev1.EventTypeWarning, fluxcdv1.VEXSkippedReason, msg+": "+strings.Join(details, "; "))
}

// vexArtifact reads the source directly so that none of its kinds needs an informer.
func (r *ScannerConfigReconciler) vexArtifact(ctx context.Context, ref fluxcdv1.VEXSourceReference) (*meta.Artifact, error) {
	var source interface {
		client.Object
		sourcev1.Source
	}
	switch ref.Kind {
	case sourcev1.GitRepositoryKind:
		source = &sourcev1.GitRepository{}
	case sourcev1.OCIRepositoryKind:
		source = &sourcev1.OCIRepository{}
	case sourcev1.BucketKind:
		source = &sourcev1.Bucket{}
	case sourcev1.ExternalArtifactKind:
		source = &sourcev1.ExternalArtifact{}
	default:
		return nil, fmt.Errorf("unknown source kind %q", ref.Kind)
	}
	if err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: ref.Name}, source); err != nil {
		return nil, err
	}
	return source.GetArtifact(), nil
}

// fetchVEX verifies the artifact and reads the selected files in bytewise path order.
// It returns the reading even when the contents are rejected.
func (r *ScannerConfigReconciler) fetchVEX(ctx context.Context, artifact *meta.Artifact, prefix, specPath string) (*vexReading, error) {
	dir, err := os.MkdirTemp("", "vex-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	filter := func(name string, info fs.FileInfo) bool {
		name = path.Clean(name)
		if !info.Mode().IsRegular() || !strings.HasSuffix(name, ".json") ||
			(prefix != "" && name != prefix && !strings.HasPrefix(name, prefix+"/")) {
			return true
		}
		// Hard links and unrecognized tar types can have regular file mode.
		if h, ok := info.Sys().(*archivetar.Header); ok {
			switch h.Typeflag {
			case archivetar.TypeReg, archivetar.TypeCont, archivetar.TypeGNUSparse:
			default:
				return true
			}
		}
		if info.Size() > maxVEXBytes {
			ctrl.LoggerFrom(ctx).Info("VEX candidate exceeds the file size limit", "path", fmt.Sprintf("%.64q", name), "size", info.Size())
			return true
		}
		return false
	}
	fetcher := fetch.New(fetch.WithRetries(2), fetch.WithMaxDownloadSize(-1),
		fetch.WithUntar(tar.WithMaxUntarSize(tar.UnlimitedUntarSize), tar.WithFilter(filter)),
		fetch.WithHostnameOverwrite(os.Getenv("SOURCE_CONTROLLER_LOCALHOST")))
	download, cancel := context.WithTimeout(ctx, cmp.Or(r.downloadTimeout, 60*time.Second))
	err = fetcher.FetchWithContext(download, artifact.URL, artifact.Digest, dir)
	cancel()
	if err != nil {
		return nil, err
	}

	var paths []string
	tree := os.DirFS(dir)
	if err := fs.WalkDir(tree, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			paths = append(paths, name)
		}
		return ctx.Err()
	}); err != nil {
		return nil, err
	}
	slices.Sort(paths)
	reading := newVEXReading(specPath)
	defer reading.counts.log(ctx)
	for _, name := range paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, err := fs.ReadFile(tree, name)
		if err != nil {
			return nil, err
		}
		if err := reading.add(vexFile{Path: name, Data: data}); err != nil {
			return reading, err
		}
	}
	return reading, reading.checkUsable()
}
