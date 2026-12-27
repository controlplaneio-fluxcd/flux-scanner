// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

// The manifests under config are accepted by the API server with strict
// field validation: the sample and the test data follow the CRD of the
// VulnerabilityScan and the downloaded CRD of the ExternalArtifact.
func TestManifests_Validation(t *testing.T) {
	tests := []struct {
		name string
		path []string
		kind string
	}{
		{
			name: "sample VulnerabilityScan",
			path: []string{"samples", "fluxcd_v1_vulnerabilityscan.yaml"},
			kind: fluxcdv1.VulnerabilityScanKind,
		},
		{
			name: "VulnerabilityScan with every field",
			path: []string{"testdata", "vulnerabilityscan.yaml"},
			kind: fluxcdv1.VulnerabilityScanKind,
		},
		{
			name: "result ExternalArtifact",
			path: []string{"testdata", "externalartifact.yaml"},
			kind: "ExternalArtifact",
		},
	}

	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			ns, err := testEnv.CreateNamespace(ctx, "test")
			g.Expect(err).ToNot(HaveOccurred())

			path := filepath.Join(append([]string{"..", "..", "config"}, tt.path...)...)
			data, err := os.ReadFile(path)
			g.Expect(err).ToNot(HaveOccurred())

			obj := &unstructured.Unstructured{}
			g.Expect(yaml.Unmarshal(data, &obj.Object)).To(Succeed())
			g.Expect(obj.GetKind()).To(Equal(tt.kind))
			obj.SetNamespace(ns.Name)

			g.Expect(strictClient.Create(ctx, obj)).To(Succeed())
		})
	}
}
