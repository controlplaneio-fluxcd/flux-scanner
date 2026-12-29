// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"time"

	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

const scannerConfigInterval = 10 * time.Minute

// scannerConfigRateLimiter doubles the retry delay from 750 ms up to the given limit.
func scannerConfigRateLimiter(limit time.Duration) workqueue.TypedRateLimiter[reconcile.Request] {
	return workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](750*time.Millisecond, limit)
}

// SetupWithManager watches the singleton and changes reported by the scanner.
func (r *ScannerConfigReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&fluxcdv1.ScannerConfig{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{},
		))).
		WatchesRawSource(source.Channel(r.ScannerMonitor.ConfigChanges(),
			handler.TypedEnqueueRequestsFromMapFunc(func(context.Context, struct{}) []reconcile.Request {
				return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: r.Namespace, Name: fluxcdv1.ScannerConfigName}}}
			}))).
		WithOptions(controller.Options{RateLimiter: scannerConfigRateLimiter(scannerConfigInterval), MaxConcurrentReconciles: 1}).
		Complete(r)
}
