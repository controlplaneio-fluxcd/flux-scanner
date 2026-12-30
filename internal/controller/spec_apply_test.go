// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"testing"

	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

func TestApplyEmptySpec(t *testing.T) {
	for _, tt := range []struct {
		kind, name string
		spec       map[string]any
	}{
		{
			kind: fluxcdv1.VulnerabilityScanKind,
			name: fluxcdv1.VulnerabilityScanName,
			spec: map[string]any{"severities": []any{"critical"}},
		},
		{
			kind: fluxcdv1.ScannerConfigKind,
			name: fluxcdv1.ScannerConfigName,
			spec: map[string]any{"scan": map[string]any{"concurrency": int64(2)}},
		},
	} {
		t.Run(tt.kind, func(t *testing.T) {
			g := NewWithT(t)
			ctx := t.Context()
			ns, err := testEnv.CreateNamespace(ctx, "test")
			g.Expect(err).NotTo(HaveOccurred())
			gvk := fluxcdv1.GroupVersion.WithKind(tt.kind)

			for i, spec := range []map[string]any{{}, tt.spec, {}} {
				obj := &unstructured.Unstructured{}
				obj.SetGroupVersionKind(gvk)
				obj.SetNamespace(ns.Name)
				obj.SetName(tt.name)
				obj.Object["spec"] = spec
				g.Expect(testClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj),
					client.FieldOwner("test"))).To(Succeed(), "apply %d: spec %v", i+1, spec)

				stored := &unstructured.Unstructured{}
				stored.SetGroupVersionKind(gvk)
				g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(obj), stored)).To(Succeed())
				g.Expect(stored.Object["spec"]).To(Equal(spec))
			}
		})
	}
}
