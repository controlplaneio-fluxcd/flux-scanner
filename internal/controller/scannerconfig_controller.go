// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"errors"
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
)

// ScannerConfigReconciler applies scanner and VEX settings and checks cluster support for image volumes.
type ScannerConfigReconciler struct {
	client.Client
	record.EventRecorder
	APIReader       client.Reader
	Discovery       discovery.ServerVersionInterfaceWithContext
	Namespace       string
	ScannerMonitor  *ScannerMonitor
	Jobs            *SBOMJobs
	VEX             *VEXStore
	downloadTimeout time.Duration
	sourceLimiter   workqueue.TypedRateLimiter[reconcile.Request]

	// Only the singleton's reconciliation accesses the last accepted settings.
	last *scanner.Config
}

// +kubebuilder:rbac:groups=fluxcd.controlplane.io,namespace=flux-system,resources=scannerconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=fluxcd.controlplane.io,namespace=flux-system,resources=scannerconfigs/status,verbs=get;patch
// +kubebuilder:rbac:groups="",namespace=flux-system,resources=secrets,verbs=get
// +kubebuilder:rbac:groups=source.toolkit.fluxcd.io,namespace=flux-system,resources=gitrepositories;ocirepositories;buckets;externalartifacts,verbs=get

// Reconcile applies or restores settings, checks image volume support and updates the VEX source.
func (r *ScannerConfigReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if req.Namespace != r.Namespace || req.Name != fluxcdv1.ScannerConfigName {
		return ctrl.Result{}, nil
	}
	obj := &fluxcdv1.ScannerConfig{}
	err := r.Get(ctx, req.NamespacedName, obj)
	if err != nil && !apierrors.IsNotFound(err) {
		return ctrl.Result{}, err
	}
	status, digest, polled := r.ScannerMonitor.configStatus()
	if !polled {
		// The first poll enqueues the object even if the scanner does not answer.
		return ctrl.Result{}, nil
	}
	result := ctrl.Result{RequeueAfter: scannerConfigInterval}
	if apierrors.IsNotFound(err) || !obj.DeletionTimestamp.IsZero() {
		if r.last == nil {
			ctrl.LoggerFrom(ctx).Info("Waiting for ScannerConfig; scanning cannot start without settings")
		} else {
			ctrl.LoggerFrom(ctx).Info("ScannerConfig is absent; keeping the last applied settings")
		}
		restoreErr := r.restore(ctx, digest)
		checkErr := r.Jobs.checkCluster(ctx, r.Discovery)
		if restoreErr != nil {
			return ctrl.Result{}, restoreErr
		}
		if checkErr != nil {
			return ctrl.Result{}, checkErr
		}
		return result, nil
	}

	before := obj.DeepCopy()
	ref := r.prepareVEX(ctx, obj)
	err = r.apply(ctx, obj, status, digest)
	checkErr := r.Jobs.checkCluster(ctx, r.Discovery)
	cluster := r.Jobs.clusterSupport()
	if err == nil {
		if dispatchErr := r.Jobs.dispatch(ctx); dispatchErr != nil {
			ctrl.LoggerFrom(ctx).Error(dispatchErr, "Failed to dispatch waiting SBOM Jobs")
		}
	}
	setScannerStatus(obj, status)
	switch {
	case err == nil && cluster == nil:
		const msg = "Could not check support for image volumes"
		conditions.MarkFalse(obj, meta.ReadyCondition, meta.ReconciliationFailedReason, msg)
		conditions.MarkReconciling(obj, meta.ProgressingWithRetryReason, msg)
	case err == nil && !cluster.supported():
		conditions.MarkFalse(obj, meta.ReadyCondition, fluxcdv1.ClusterNotSupportedReason, "%s", cluster.problem)
		conditions.MarkStalled(obj, fluxcdv1.ClusterNotSupportedReason, "%s", cluster.problem)
	case err == nil:
		conditions.Delete(obj, meta.ReconcilingCondition)
		conditions.Delete(obj, meta.StalledCondition)
		conditions.MarkTrue(obj, meta.ReadyCondition, meta.ReconciliationSucceededReason, "Configuration applied")
	case errors.Is(err, reconcile.TerminalError(nil)):
		msg := errors.Unwrap(err).Error()
		conditions.MarkFalse(obj, meta.ReadyCondition, fluxcdv1.InvalidSpecReason, "%s", msg)
		conditions.MarkStalled(obj, fluxcdv1.InvalidSpecReason, "%s", msg)
		if !equality.Semantic.DeepEqual(conditions.Get(before, meta.StalledCondition), conditions.Get(obj, meta.StalledCondition)) {
			r.Event(obj, corev1.EventTypeWarning, fluxcdv1.InvalidSpecReason, msg)
		}
	default:
		conditions.MarkFalse(obj, meta.ReadyCondition, meta.ReconciliationFailedReason, "%s", err)
		conditions.MarkReconciling(obj, meta.ProgressingWithRetryReason, "%s", err)
	}
	var restoreErr error
	if err != nil && status != nil {
		// A restart can coincide with a bad edit or a missing Secret.
		restoreErr = r.restore(ctx, digest)
	}
	if ref != nil {
		if err := r.reconcileVEX(ctx, obj, *ref); err != nil {
			result.RequeueAfter = r.sourceLimiter.When(req)
		} else {
			r.sourceLimiter.Forget(req)
		}
	}
	if !equality.Semantic.DeepEqual(before.Status, obj.Status) {
		patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
		if err := r.Status().Patch(ctx, obj, patch, client.FieldOwner(fluxcdv1.ScannerConfigName)); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	switch {
	case restoreErr != nil:
		return ctrl.Result{}, restoreErr
	case err != nil && !errors.Is(err, reconcile.TerminalError(nil)):
		return ctrl.Result{}, err
	case checkErr != nil:
		return ctrl.Result{}, checkErr
	}
	return result, nil
}

// apply resolves the spec and publishes the Job settings only after the scanner accepts its own.
func (r *ScannerConfigReconciler) apply(ctx context.Context, obj *fluxcdv1.ScannerConfig, status *scanner.Status, digest string) error {
	if status == nil {
		return errors.New("the scanner does not answer")
	}
	config, err := r.scannerConfig(ctx, obj, status.Engine)
	if err != nil {
		return err
	}
	opts := r.Jobs.currentOptions()
	opts.sbomJobSettings = jobSettings(obj.Spec)
	if err := opts.Validate(); err != nil {
		return reconcile.TerminalError(err)
	}
	requestedAt, requested := meta.ReconcileAnnotationValue(obj.Annotations)
	config.RequestedAt = obj.Status.LastHandledReconcileAt
	if r.last != nil {
		config.RequestedAt = r.last.RequestedAt
	}
	if requested {
		config.RequestedAt = requestedAt
	}
	if digest != config.Digest || (requested && requestedAt != obj.Status.LastHandledReconcileAt) {
		if err := r.ScannerMonitor.putConfig(ctx, config); err != nil {
			if scannerclient.Reason(err) == scanner.ReasonInvalidConfig {
				return reconcile.TerminalError(errors.New("the scanner refused the configuration"))
			}
			return err
		}
	}
	r.last = &config
	if requested {
		obj.SetLastHandledReconcileAt(requestedAt)
	}
	r.Jobs.setJobSettings(opts.sbomJobSettings)
	return nil
}

// restore reapplies the last accepted settings after a scanner restart or digest change.
func (r *ScannerConfigReconciler) restore(ctx context.Context, digest string) error {
	if r.last != nil && r.last.Digest != digest {
		return r.ScannerMonitor.putConfig(ctx, *r.last)
	}
	return nil
}
