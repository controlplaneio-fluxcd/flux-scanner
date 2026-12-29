// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"testing"
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

func TestScannerConfigRetryDelay(t *testing.T) {
	g := NewWithT(t)
	limiter := scannerConfigRateLimiter(scannerConfigInterval)
	var req ctrl.Request
	for failures := range 20 {
		want := min(750*time.Millisecond<<failures, 10*time.Minute)
		g.Expect(limiter.When(req)).To(Equal(want))
	}
}

func TestScannerConfigReconciler_Watches(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	tc := newTestController(t, fake.WithoutConfig())
	s := newConfigTest(tc)
	ns, err := testEnv.CreateNamespace(ctx, "tenant")
	g.Expect(err).NotTo(HaveOccurred())
	tenant := &fluxcdv1.ScannerConfig{Name: s.obj.Name, Namespace: ns.Name}
	g.Expect(testClient.Create(ctx, tenant)).To(Succeed())

	mgr, err := ctrl.NewManager(controllerConfig(ctx, t, g, s.Namespace), ctrl.Options{
		Scheme:     tc.Scheme,
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{SkipNameValidation: new(true)},
		Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{
			&fluxcdv1.ScannerConfig{}: {Namespaces: map[string]cache.Config{s.Namespace: {}}},
		}},
	})
	g.Expect(err).NotTo(HaveOccurred())
	s.Client, s.APIReader = mgr.GetClient(), mgr.GetAPIReader()
	s.ScannerMonitor.Interval = 30 * time.Millisecond
	g.Expect(mgr.Add(s.ScannerMonitor)).To(Succeed())
	g.Expect(s.SetupWithManager(mgr)).To(Succeed())
	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()
	defer func() {
		cancel()
		g.Expect(<-stopped).To(Succeed())
	}()
	g.Expect(mgr.GetCache().WaitForCacheSync(ctx)).To(BeTrue())
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("Configured", false))

	g.Expect(testClient.Create(ctx, &corev1.Secret{
		Namespace: s.Namespace, Name: "proxy", StringData: map[string]string{"address": "http://proxy.example"},
	})).To(Succeed())
	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{ProxySecretRef: &meta.LocalObjectReference{Name: "proxy"}}
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Eventually(func() bool {
		s.refresh(ctx, g)
		return conditions.IsReady(s.obj) && conditions.IsTrue(s.obj, fluxcdv1.DatabaseReadyCondition)
	}, timeout).Should(BeTrue())
	status, err := tc.scanner.Client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	digest := status.ConfigDigest
	g.Expect(digest).NotTo(BeEmpty())
	g.Expect(tc.scanner.Engine.Config().Proxy.Address).To(Equal("http://proxy.example"))
	info := s.Jobs.currentOptions()
	g.Expect(info.MaxJobs).To(Equal(fluxcdv1.DefaultSBOMConcurrency))
	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{Trivy: &fluxcdv1.TrivyDatabaseConfig{}}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Eventually(func() bool {
		s.refresh(ctx, g)
		return conditions.IsStalled(s.obj)
	}, timeout).Should(BeTrue())
	tc.scanner.Restart()
	g.Eventually(func() string {
		status, err := tc.scanner.Client.Status(ctx)
		g.Expect(err).NotTo(HaveOccurred())
		return status.ConfigDigest
	}, timeout).Should(Equal(digest))
	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(tenant), tenant)).To(Succeed())
	g.Expect(tenant.Status.Conditions).To(BeEmpty())
}
