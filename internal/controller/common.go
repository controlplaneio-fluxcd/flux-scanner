// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/fluxcd/pkg/runtime/jitter"
	"k8s.io/apimachinery/pkg/labels"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/vex"
)

const (
	msgInProgress    = "Reconciliation in progress"
	msgInitSuspended = "Initialized with reconciliation suspended"
	msgTerminalError = "Reconciliation failed terminally due to configuration error"
)

// maxSpecErrors is the number of errors of a spec that are written to the
// conditions and to the event. A spec can hold thousands of package URLs,
// and a condition message has a size limit.
const maxSpecErrors = 3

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
//
// A stalled object is not reconciling. A ready object can be: its Ready
// condition is the one of the last scan round that ended, and it stays
// while a later round waits for its SBOMs and its scans. The scan round
// removes the Reconciling condition itself when it ends.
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
	if conditions.IsTrue(obj, meta.StalledCondition) {
		conditions.Delete(obj, meta.ReconcilingCondition)
	}
}

// checkSpec checks what the CRD cannot check of the spec of an object: that
// the pod selector converts to a selector, and that every package URL of the
// VEX statements can be matched. It returns the selector and the matcher.
//
// The error names the field of each failure, such as spec.podSelector and
// spec.vex[2].products[0].@id. It holds the first maxSpecErrors of them
// and the number of the others, so that it fits a condition message.
func checkSpec(obj *fluxcdv1.VulnerabilityScan) (labels.Selector, *vex.Matcher, error) {
	var errs []error

	selector, err := podSelector(obj)
	if err != nil {
		errs = append(errs, fmt.Errorf("spec.podSelector: %w", err))
	}

	matcher, err := vex.NewMatcher(obj.Spec.VEX)
	if err != nil {
		// The matcher joins one error per package URL.
		statementErrs := []error{err}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			statementErrs = joined.Unwrap()
		}
		for _, statementErr := range statementErrs {
			errs = append(errs, fmt.Errorf("spec.%w", statementErr))
		}
	}

	if len(errs) == 0 {
		return selector, matcher, nil
	}

	texts := make([]string, 0, maxSpecErrors)
	for _, err := range errs[:min(len(errs), maxSpecErrors)] {
		texts = append(texts, err.Error())
	}
	text := strings.Join(texts, "; ")
	if more := len(errs) - maxSpecErrors; more > 0 {
		text = fmt.Sprintf("%s; and %d more", text, more)
	}
	return nil, nil, errors.New(text)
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
