// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"testing"
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

func TestInitializeObjectStatus(t *testing.T) {
	tests := []struct {
		name            string
		annotations     map[string]string
		wantReady       metav1.ConditionStatus
		wantReason      string
		wantReconciling bool
	}{
		{
			name:            "enabled",
			wantReady:       metav1.ConditionUnknown,
			wantReason:      meta.ProgressingReason,
			wantReconciling: true,
		},
		{
			name:        "disabled",
			annotations: map[string]string{fluxcdv1.ReconcileAnnotation: fluxcdv1.DisabledValue},
			wantReady:   metav1.ConditionTrue,
			wantReason:  fluxcdv1.ReconciliationDisabledReason,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			obj := &fluxcdv1.VulnerabilityScan{
				Generation: 3, Annotations: tt.annotations,
			}
			initializeObjectStatus(obj)

			g.Expect(controllerutil.ContainsFinalizer(obj, fluxcdv1.Finalizer)).To(BeTrue())
			ready := conditions.Get(obj, meta.ReadyCondition)
			g.Expect(ready).ToNot(BeNil())
			g.Expect(ready.Status).To(Equal(tt.wantReady))
			g.Expect(ready.Reason).To(Equal(tt.wantReason))
			g.Expect(ready.ObservedGeneration).To(BeEquivalentTo(3))
			g.Expect(conditions.IsTrue(obj, meta.ReconcilingCondition)).To(Equal(tt.wantReconciling))
		})
	}
}

func TestFinalizeObjectStatus(t *testing.T) {
	tests := []struct {
		name string
		// setup sets the conditions the reconciliation ended with.
		setup func(obj *fluxcdv1.VulnerabilityScan)
		// wantReconciling is the reason of the Reconciling condition,
		// empty when the condition must be removed.
		wantReconciling string
	}{
		{
			name: "ready removes the reconciling condition",
			setup: func(obj *fluxcdv1.VulnerabilityScan) {
				conditions.MarkReconciling(obj, meta.ProgressingReason, "%s", msgInProgress)
				conditions.MarkTrue(obj, meta.ReadyCondition, meta.ReconciliationSucceededReason, "%s", msgNoScan)
			},
		},
		{
			name: "in progress keeps the reconciling condition",
			setup: func(obj *fluxcdv1.VulnerabilityScan) {
				conditions.MarkReconciling(obj, meta.ProgressingReason, "%s", msgInProgress)
				conditions.MarkUnknown(obj, meta.ReadyCondition, meta.ProgressingReason, "%s", msgInProgress)
			},
			wantReconciling: meta.ProgressingReason,
		},
		{
			name: "failed is retried",
			setup: func(obj *fluxcdv1.VulnerabilityScan) {
				conditions.MarkReconciling(obj, meta.ProgressingReason, "%s", msgInProgress)
				conditions.MarkFalse(obj, meta.ReadyCondition, meta.ReconciliationFailedReason, "%s", "scan failed")
			},
			wantReconciling: meta.ProgressingWithRetryReason,
		},
		{
			name: "stalled removes the reconciling condition",
			setup: func(obj *fluxcdv1.VulnerabilityScan) {
				conditions.MarkFalse(obj, meta.ReadyCondition, meta.ReconciliationFailedReason, "%s", "invalid spec")
				conditions.MarkStalled(obj, meta.ReconciliationFailedReason, "%s", "invalid spec")
				// MarkStalled removes the Reconciling condition, so it is set
				// after, and directly, to leave the removal to the helper.
				conditions.Set(obj, conditions.TrueCondition(meta.ReconcilingCondition, meta.ProgressingReason, "%s", msgInProgress))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			obj := &fluxcdv1.VulnerabilityScan{
				Annotations: map[string]string{meta.ReconcileRequestAnnotation: "1798409114"},
			}
			tt.setup(obj)
			finalizeObjectStatus(obj)

			g.Expect(obj.Status.LastHandledReconcileAt).To(Equal("1798409114"))
			if tt.wantReconciling == "" {
				g.Expect(conditions.Has(obj, meta.ReconcilingCondition)).To(BeFalse())
			} else {
				g.Expect(conditions.GetReason(obj, meta.ReconcilingCondition)).To(Equal(tt.wantReconciling))
			}
		})
	}
}

func TestRequeueAfter(t *testing.T) {
	tests := []struct {
		name        string
		annotations map[string]string
		want        time.Duration
	}{
		{
			name: "default interval",
			want: fluxcdv1.DefaultReconcileInterval,
		},
		{
			name:        "interval from the annotation",
			annotations: map[string]string{fluxcdv1.ReconcileEveryAnnotation: "15m"},
			want:        15 * time.Minute,
		},
		{
			name:        "disabled is not requeued",
			annotations: map[string]string{fluxcdv1.ReconcileAnnotation: fluxcdv1.DisabledValue},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			obj := &fluxcdv1.VulnerabilityScan{
				Annotations: tt.annotations,
			}
			g.Expect(requeueAfter(obj).RequeueAfter).To(Equal(tt.want))
		})
	}
}
