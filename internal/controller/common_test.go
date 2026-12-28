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
			name: "ready from the last scan round keeps the reconciling condition of the next one",
			setup: func(obj *fluxcdv1.VulnerabilityScan) {
				conditions.MarkTrue(obj, meta.ReadyCondition, meta.ReconciliationSucceededReason, "%s", "Scanned 2 of 2 images")
				conditions.MarkReconciling(obj, meta.ProgressingReason, "%s", "Scanning 3 images: 2 scanned, 1 waiting for an SBOM")
			},
			wantReconciling: meta.ProgressingReason,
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

func TestCheckSpec(t *testing.T) {
	// badProduct is a product whose package URL the CRD accepts
	// and the matcher refuses.
	badProduct := func(name string) fluxcdv1.VEXProduct {
		return fluxcdv1.VEXProduct{ID: "pkg:oci/" + name + "?repository_url="}
	}
	statement := func(products ...fluxcdv1.VEXProduct) fluxcdv1.VEXStatement {
		return fluxcdv1.VEXStatement{
			Vulnerability: fluxcdv1.VEXVulnerability{Name: "CVE-2026-119586"},
			Products:      products,
			Status:        fluxcdv1.VEXStatusFixed,
		}
	}

	tests := []struct {
		name string
		spec fluxcdv1.VulnerabilityScanSpec
		// wantSelector is the selector of the pods, as a string.
		wantSelector string
		// wantErr is the whole text of the error.
		wantErr string
	}{
		{
			name:         "an empty spec selects every pod",
			wantSelector: "",
		},
		{
			name:         "an empty selector selects every pod",
			spec:         fluxcdv1.VulnerabilityScanSpec{PodSelector: &metav1.LabelSelector{}},
			wantSelector: "",
		},
		{
			name: "labels, expressions and statements",
			spec: fluxcdv1.VulnerabilityScanSpec{
				PodSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": "cache"},
					MatchExpressions: []metav1.LabelSelectorRequirement{
						{Key: "tier", Operator: metav1.LabelSelectorOpExists},
					},
				},
				VEX: []fluxcdv1.VEXStatement{
					statement(fluxcdv1.VEXProduct{ID: "pkg:oci/valkey?repository_url=docker.io/valkey/valkey"}),
				},
			},
			wantSelector: "app=cache,tier",
		},
		{
			name: "an operator that is not known",
			spec: fluxcdv1.VulnerabilityScanSpec{
				PodSelector: &metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Matches", Values: []string{"cache"}}},
				},
			},
			wantErr: `spec.podSelector: "Matches" is not a valid label selector operator`,
		},
		{
			name: "an operator without its values",
			spec: fluxcdv1.VulnerabilityScanSpec{
				PodSelector: &metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: metav1.LabelSelectorOpIn}},
				},
			},
			wantErr: "spec.podSelector: values: Invalid value: null: for 'in', 'notin' operators, values set can't be empty",
		},
		{
			name: "a package URL that cannot be matched",
			spec: fluxcdv1.VulnerabilityScanSpec{
				VEX: []fluxcdv1.VEXStatement{
					statement(fluxcdv1.VEXProduct{ID: "pkg:deb/debian/libsqlite3-0"}),
					statement(fluxcdv1.VEXProduct{ID: "pkg:deb/debian/perl-base"}, badProduct("valkey")),
				},
			},
			wantErr: `spec.vex[1].products[1].@id: "pkg:oci/valkey?repository_url=" has a qualifier without a value`,
		},
		{
			name: "the selector and the statements",
			spec: fluxcdv1.VulnerabilityScanSpec{
				PodSelector: &metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Matches"}},
				},
				VEX: []fluxcdv1.VEXStatement{statement(badProduct("valkey"))},
			},
			wantErr: `spec.podSelector: "Matches" is not a valid label selector operator; ` +
				`spec.vex[0].products[0].@id: "pkg:oci/valkey?repository_url=" has a qualifier without a value`,
		},
		{
			name: "more errors than a message holds",
			spec: fluxcdv1.VulnerabilityScanSpec{
				VEX: []fluxcdv1.VEXStatement{
					statement(badProduct("a"), badProduct("b")),
					statement(badProduct("c"), badProduct("d"), badProduct("e")),
				},
			},
			wantErr: `spec.vex[0].products[0].@id: "pkg:oci/a?repository_url=" has a qualifier without a value; ` +
				`spec.vex[0].products[1].@id: "pkg:oci/b?repository_url=" has a qualifier without a value; ` +
				`spec.vex[1].products[0].@id: "pkg:oci/c?repository_url=" has a qualifier without a value; ` +
				`and 2 more`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			selector, matcher, err := checkSpec(&fluxcdv1.VulnerabilityScan{Spec: tt.spec})
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(tt.wantErr))
				g.Expect(selector).To(BeNil())
				g.Expect(matcher).To(BeNil())
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(selector.String()).To(Equal(tt.wantSelector))
			g.Expect(matcher).NotTo(BeNil())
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
