// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/fluxcd/pkg/runtime/jitter"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

const (
	msgInProgress    = "Reconciliation in progress"
	msgInitSuspended = "Initialized with reconciliation suspended"
	msgNoScan        = "Reconciliation finished, image scanning is not implemented"
)

// initializeObjectStatus adds the finalizer to the object and sets its first
// conditions, which depend on whether the reconciliation is disabled.
func initializeObjectStatus(obj *fluxcdv1.VulnerabilityScan) {
	controllerutil.AddFinalizer(obj, fluxcdv1.Finalizer)
	if obj.IsDisabled() {
		conditions.MarkTrue(obj,
			meta.ReadyCondition,
			fluxcdv1.ReconciliationDisabledReason,
			"%s", msgInitSuspended)
	} else {
		conditions.MarkUnknown(obj,
			meta.ReadyCondition,
			meta.ProgressingReason,
			"%s", msgInProgress)
		conditions.MarkReconciling(obj,
			meta.ProgressingReason,
			"%s", msgInProgress)
	}
}

// finalizeObjectStatus updates the status of the object after a reconciliation:
// it acknowledges the reconciliation request and removes the conditions that
// no longer apply, as the kstatus specification requires.
func finalizeObjectStatus(obj *fluxcdv1.VulnerabilityScan) {
	// Set the value of the reconciliation request in status.
	if v, ok := meta.ReconcileAnnotationValue(obj.GetAnnotations()); ok {
		obj.SetLastHandledReconcileAt(v)
	}

	// Set the Reconciling reason to ProgressingWithRetry if the
	// reconciliation has failed.
	if conditions.IsFalse(obj, meta.ReadyCondition) &&
		conditions.Has(obj, meta.ReconcilingCondition) {
		rc := conditions.Get(obj, meta.ReconcilingCondition)
		rc.Reason = meta.ProgressingWithRetryReason
		conditions.Set(obj, rc)
	}

	// Remove the Reconciling condition.
	if conditions.IsTrue(obj, meta.ReadyCondition) || conditions.IsTrue(obj, meta.StalledCondition) {
		conditions.Delete(obj, meta.ReconcilingCondition)
	}
}

// requeueAfter returns a ctrl.Result that requeues the object after the
// interval set in its annotations, with jitter applied. The result is
// empty when the reconciliation of the object is disabled.
func requeueAfter(obj *fluxcdv1.VulnerabilityScan) ctrl.Result {
	result := ctrl.Result{}
	if obj.GetInterval() > 0 {
		result.RequeueAfter = obj.GetInterval()
		return jitter.JitteredRequeueInterval(result)
	}

	return result
}
