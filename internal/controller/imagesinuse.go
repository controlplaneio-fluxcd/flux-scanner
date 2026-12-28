// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// DefaultImagesInUseInterval is the default time between two lists
	// of the images in use that are sent to the scanner.
	DefaultImagesInUseInterval = time.Hour

	// imagesInUseTimeout is the time the scanner has to take the list of
	// the images in use, which is longer than the one of a read: the
	// scanner removes the SBOMs that are due before it answers.
	imagesInUseTimeout = 2 * time.Minute
)

// imagesInUse returns the images that the pods of the cluster run, for
// the retention of the scanner: the images of the pods that every
// VulnerabilityScan selects, a suspended one included, each as the key of
// its SBOM. The list is sorted and holds an image once.
//
// The scanner removes the SBOMs that no list has named for a while, so
// a list that lacks an image that runs is worse than no list. An error is
// returned, and nothing must be sent, when any part of the list cannot be
// computed:
//
//   - the VulnerabilityScans, the pods of a namespace or a node cannot be
//     read;
//   - an image has a digest and no platform, because the node of its pod
//     is not known or does not report its platform yet. The SBOM of the
//     image is kept under a platform that cannot be told.
//
// A VulnerabilityScan with a selector that cannot be read counts with all
// the pods of its namespace, which is more than it would select. An image
// without a registry digest is left out: it has no SBOM. The owners of the
// pods are not read. The pods of the SBOM Jobs are left out, as listImages
// leaves them out.
func (r *VulnerabilityScanReconciler) imagesInUse(ctx context.Context) ([]scanner.ImageKey, error) {
	var list fluxcdv1.VulnerabilityScanList
	if err := r.List(ctx, &list,
		// The objects are only read, so the copy of each one is saved.
		client.UnsafeDisableDeepCopy,
	); err != nil {
		return nil, fmt.Errorf("failed to list the VulnerabilityScans: %w", err)
	}

	keys := make(map[scanner.ImageKey]struct{})
	platforms := make(map[string]*platform)
	for i := range list.Items {
		obj := &list.Items[i]
		selector, err := podSelector(obj)
		if err != nil {
			selector = labels.Everything()
		}

		var pods corev1.PodList
		if err := r.List(ctx, &pods,
			client.InNamespace(obj.GetNamespace()),
			client.MatchingLabelsSelector{Selector: selector},
			// The pods are only read, so the copy of each one is saved.
			client.UnsafeDisableDeepCopy,
		); err != nil {
			return nil, fmt.Errorf("failed to list the pods of namespace %s: %w", obj.GetNamespace(), err)
		}

		for j := range pods.Items {
			pod := &pods.Items[j]
			if r.sbomJobPod(pod) {
				continue
			}
			for _, c := range podContainers(pod) {
				reference, reason := containerImage(c)
				if reason != nil {
					continue
				}
				p, err := r.podPlatform(ctx, pod, platforms)
				if err != nil {
					return nil, err
				}
				if p == nil {
					return nil, fmt.Errorf("the platform of %s is not known: the node of pod %s/%s is not known",
						reference, pod.Namespace, pod.Name)
				}
				// An image whose digest or platform cannot be a key
				// has no SBOM.
				key, err := imageKey(Image{Reference: reference, OS: p.os, Arch: p.arch})
				if err != nil {
					continue
				}
				keys[key] = struct{}{}
			}
		}
	}

	images := make([]scanner.ImageKey, 0, len(keys))
	for key := range keys {
		images = append(images, key)
	}
	slices.SortFunc(images, func(a, b scanner.ImageKey) int {
		return strings.Compare(a.String(), b.String())
	})
	return images, nil
}

// sendImagesInUse sends the scanner the full list of the images in use,
// and nothing when the list cannot be computed.
func (r *VulnerabilityScanReconciler) sendImagesInUse(ctx context.Context) error {
	log := ctrl.LoggerFrom(ctx)

	images, err := r.imagesInUse(ctx)
	if err != nil {
		return fmt.Errorf("the list of the images in use is not sent: %w", err)
	}
	sendCtx, cancel := context.WithTimeout(ctx, imagesInUseTimeout)
	defer cancel()
	removed, err := r.Scanner.SetImagesInUse(sendCtx, images)
	if err != nil {
		return fmt.Errorf("failed to send the list of the images in use: %w", err)
	}
	log.Info("Sent the list of the images in use to the scanner", "images", len(images), "removedSBOMs", removed)
	return nil
}

// imagesInUseSender sends the scanner the list of the images in use once
// the caches are filled and the scanner has answered, and then at every
// interval. It is a runnable of the manager that needs leader election.
// A list that fails is logged and tried again at the next interval: the
// scanner keeps an SBOM for weeks after the last list that named it.
type imagesInUseSender struct {
	// reconciler computes and sends the list.
	reconciler *VulnerabilityScanReconciler

	// interval is the time between two lists.
	// Zero means DefaultImagesInUseInterval.
	interval time.Duration

	// synced waits for the caches to be filled and says whether they are.
	synced func(ctx context.Context) bool

	// ticks replaces the ticker of the interval when it is set.
	// It is for tests.
	ticks <-chan time.Time
}

// NeedLeaderElection says that the list is sent by the leader only.
func (s *imagesInUseSender) NeedLeaderElection() bool {
	return true
}

// Start waits for the caches and the first scanner status, then sends the
// list immediately and at every interval until the context is done.
func (s *imagesInUseSender) Start(ctx context.Context) error {
	log := ctrl.LoggerFrom(ctx).WithName("images-in-use")
	ctx = ctrl.LoggerInto(ctx, log)

	// A list made from a cache that is not filled lacks images.
	if !s.synced(ctx) {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("the caches are not filled, the list of the images in use cannot be computed")
	}
	select {
	case <-ctx.Done():
		return nil
	case <-s.reconciler.ScannerMonitor.firstAnswer:
	}

	ticks := s.ticks
	if ticks == nil {
		interval := s.interval
		if interval <= 0 {
			interval = DefaultImagesInUseInterval
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		ticks = ticker.C
	}

	for {
		if err := s.reconciler.sendImagesInUse(ctx); err != nil && ctx.Err() == nil {
			log.Error(err, "The scanner did not get the list of the images in use")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticks:
		}
	}
}
