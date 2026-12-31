// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/fluxcd/pkg/testserver"
	sourcev1 "github.com/fluxcd/source-controller/api/v1"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	scannerserver "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// configTest shares the scanner and Jobs with the VulnerabilityScan controller.
type configTest struct {
	*ScannerConfigReconciler
	obj    *fluxcdv1.ScannerConfig
	events *record.FakeRecorder
}

func newConfigTest(tc *testController) *configTest {
	tc.Jobs.setJobSettings(sbomJobSettings{})
	events := record.NewFakeRecorder(20)
	return &configTest{
		ScannerConfigReconciler: &ScannerConfigReconciler{
			Client: testClient, APIReader: testClient, EventRecorder: events, Namespace: tc.namespace,
			ScannerMonitor: tc.ScannerMonitor, Jobs: tc.Jobs, VEX: tc.VEX, Discovery: testDiscovery,
			AcceptedRisks: tc.AcceptedRisks,
		},
		obj:    &fluxcdv1.ScannerConfig{Name: fluxcdv1.ScannerConfigName, Namespace: tc.namespace},
		events: events,
	}
}

func (s *configTest) reconcile(ctx context.Context) (ctrl.Result, error) {
	return s.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s.obj)})
}

func (s *configTest) refresh(ctx context.Context, g *WithT) {
	key := client.ObjectKeyFromObject(s.obj)
	s.obj = &fluxcdv1.ScannerConfig{}
	g.Expect(testClient.Get(ctx, key, s.obj)).To(Succeed())
}

func TestScannerConfigReconciler_ClusterRequirements(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t, fake.WithoutConfig())
	s := newConfigTest(tc)
	server := &serverVersion{version: "v1.35.8"}
	s.Discovery = server
	tc.node.Status.NodeInfo.ContainerRuntimeVersion = "containerd://1.7"
	g.Expect(testClient.Status().Update(ctx, tc.node)).To(Succeed())
	node := createNode(ctx, t, g, "linux", "amd64")
	node.Status.NodeInfo.ContainerRuntimeVersion = "cri-o://1.30"
	g.Expect(testClient.Status().Update(ctx, node)).To(Succeed())
	s.obj.Spec.SBOM = &fluxcdv1.SBOMConfig{Concurrency: new(int32(2))}
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: scannerConfigInterval}))
	g.Expect(server.calls).To(Equal(1))
	s.refresh(ctx, g)
	g.Expect(s.last).NotTo(BeNil())
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", s.last.Digest))
	g.Expect(s.Jobs.currentOptions().MaxJobs).To(Equal(2))
	g.Expect(conditions.IsFalse(s.obj, meta.ReadyCondition)).To(BeTrue())
	g.Expect(conditions.IsStalled(s.obj)).To(BeTrue())
	g.Expect(conditions.Has(s.obj, meta.ReconcilingCondition)).To(BeFalse())
	for _, condition := range []string{meta.ReadyCondition, meta.StalledCondition} {
		g.Expect(conditions.GetReason(s.obj, condition)).To(Equal(fluxcdv1.ClusterNotSupportedReason))
		g.Expect(conditions.GetMessage(s.obj, condition)).To(And(ContainSubstring("no Linux node"), ContainSubstring("1.35"),
			ContainSubstring("containerd 2.1"), ContainSubstring("CRI-O 1.31")))
	}

	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{Grype: &fluxcdv1.GrypeDatabaseConfig{}}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	s.refresh(ctx, g)
	g.Expect(conditions.GetReason(s.obj, meta.StalledCondition)).To(Equal(fluxcdv1.InvalidSpecReason))
	s.obj.Spec.Database = nil
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	s.refresh(ctx, g)
	g.Expect(conditions.GetReason(s.obj, meta.StalledCondition)).To(Equal(fluxcdv1.ClusterNotSupportedReason))

	node.Status.NodeInfo.ContainerRuntimeVersion = "cri-o://1.31"
	g.Expect(testClient.Status().Update(ctx, node)).To(Succeed())
	server.err = errors.New("discovery failed")
	_, err := s.reconcile(ctx)
	g.Expect(err).To(MatchError(ContainSubstring(server.err.Error())))
	s.refresh(ctx, g)
	g.Expect(conditions.GetReason(s.obj, meta.StalledCondition)).To(Equal(fluxcdv1.ClusterNotSupportedReason))
	server.err = nil
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	s.refresh(ctx, g)
	g.Expect(conditions.IsReady(s.obj)).To(BeTrue())
	g.Expect(conditions.Has(s.obj, meta.StalledCondition)).To(BeFalse())

	g.Expect(testClient.Delete(ctx, s.obj)).To(Succeed())
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	server.version = "v1.34.11"
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.Jobs.clusterSupport().problem).To(ContainSubstring(server.version))
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", s.last.Digest))
	server.err = errors.New("discovery failed")
	_, err = s.reconcile(ctx)
	g.Expect(err).To(MatchError(ContainSubstring(server.err.Error())))
	g.Expect(s.Jobs.clusterSupport().problem).To(ContainSubstring(server.version))
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	s.ScannerMonitor.Scanner = unreachableScanner(g)
	calls := server.calls
	_, err = s.reconcile(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("/v1/config")))
	g.Expect(errors.Is(err, server.err)).To(BeFalse())
	g.Expect(server.calls).To(Equal(calls + 1))
	s.ScannerMonitor.Scanner = tc.scanner.Client
	server.err, server.version = nil, "v1.35"
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.Jobs.clusterSupport().supported()).To(BeTrue())
}

func TestScannerConfigReconciler_DispatchGate(t *testing.T) {
	for _, state := range []string{"unknown", "unsupported"} {
		t.Run(state, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			tc := newTestController(t)
			s := newConfigTest(tc)
			s.Jobs = NewSBOMJobs(testClient, testClient, tc.Scanner, tc.ScannerMonitor, testJobOptions(tc.namespace))
			g.Expect(s.Jobs.clusterSupport()).To(BeNil())
			server := &serverVersion{version: "v1.34"}
			s.Discovery = server
			if state == "unknown" {
				server.err = errors.New("discovery failed")
			} else {
				g.Expect(s.Jobs.checkCluster(ctx, server)).To(Succeed())
			}
			image := newTestImages(1)[0]
			request(ctx, g, s.Jobs, image)
			g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
			g.Expect(s.Jobs.Sync(ctx)).To(Succeed())
			g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
			s.obj.Spec.SBOM = &fluxcdv1.SBOMConfig{Concurrency: new(int32(6))}
			g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
			_, err := s.reconcile(ctx)
			if state == "unknown" {
				g.Expect(err).To(MatchError(ContainSubstring(server.err.Error())))
				g.Expect(s.Jobs.clusterSupport()).To(BeNil())
				g.Expect(s.events.Events).To(Receive(Equal("Warning ReconciliationFailed Could not check support for image volumes")))
				server.err = errors.New("discovery timed out")
				_, err = s.reconcile(ctx)
				g.Expect(err).To(MatchError(ContainSubstring(server.err.Error())))
			} else {
				g.Expect(err).NotTo(HaveOccurred())
			}
			g.Expect(s.events.Events).NotTo(Receive())
			g.Expect(s.Jobs.currentOptions().MaxJobs).To(Equal(6))
			g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
			s.Discovery = testDiscovery
			g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
			g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(image.reference))
			if state == "unknown" {
				g.Expect(s.events.Events).To(Receive(Equal("Normal ReconciliationSucceeded Configuration applied")))
			}
			g.Expect(s.events.Events).NotTo(Receive())
		})
	}
}

func TestScannerConfigReconciler_StartupAndRequests(t *testing.T) {
	g := NewWithT(t)
	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
	scan := newScanTest(ctx, t, g, fake.WithoutConfig())
	s := newConfigTest(scan.testController)
	puts := make(chan scanner.Config, 8)
	observed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/v1/config" {
			var config scanner.Config
			var body bytes.Buffer
			if err := json.NewDecoder(io.TeeReader(r.Body, &body)).Decode(&config); err != nil {
				http.Error(w, "invalid configuration", http.StatusBadRequest)
				return
			}
			puts <- config
			r.Body = io.NopCloser(&body)
		}
		scan.scanner.Server().Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(observed.Close)
	sc, err := scannerclient.New(observed.URL, nil)
	g.Expect(err).NotTo(HaveOccurred())
	s.ScannerMonitor.Scanner = sc
	_, err = s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(log.String()).To(ContainSubstring("Waiting for ScannerConfig"))
	image := newTestImages(1)[0]
	scan.run(ctx, g, scan.obj, "app", image)
	scan.reconcile(ctx, g, scan.obj)
	g.Expect(conditions.IsUnknown(scan.obj, meta.ReadyCondition)).To(BeTrue())
	g.Expect(conditions.GetMessage(scan.obj, meta.ReconcilingCondition)).To(Equal("Scanning cannot run: the scanner is not configured"))
	g.Expect(scan.sent()).To(BeEmpty())
	g.Expect(jobImages(ctx, g, scan.namespace)).To(BeEmpty())
	g.Expect(puts).NotTo(Receive())
	g.Expect(sc.Status(ctx)).To(HaveField("Configured", false))
	g.Expect(log.String()).NotTo(ContainSubstring("ScannerConfig applied"))

	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	s.refresh(ctx, g)
	g.Expect(s.obj.Finalizers).To(BeEmpty())
	g.Expect(s.obj.Spec).To(Equal(fluxcdv1.ScannerConfigSpec{}))
	g.Expect(conditions.GetMessage(s.obj, meta.ReadyCondition)).To(Equal("Configuration applied"))
	g.Expect(conditions.IsUnknown(s.obj, fluxcdv1.DatabaseReadyCondition)).To(BeTrue())
	var sent scanner.Config
	g.Expect(puts).To(Receive(&sent))
	want := fake.DefaultConfig()
	want.Digest = sent.Digest
	g.Expect(sent.Digest).To(MatchRegexp(`^sha256:[a-f0-9]{64}$`))
	g.Expect(sent).To(Equal(want))
	g.Expect(s.Jobs.options).To(Equal(testJobOptions(s.Namespace)))
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(puts).NotTo(Receive(), "the previous PUT was accepted after the last poll")
	g.Expect(strings.Count(log.String(), "ScannerConfig applied")).To(Equal(1))
	g.Expect(s.events.Events).NotTo(Receive())

	// A restart before the monitor sees the first PUT still needs an event.
	g.Expect(s.ScannerMonitor.ConfigChanges()).To(Receive())
	scan.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.ScannerMonitor.ConfigChanges()).To(Receive())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(puts).To(Receive(Equal(want)))
	g.Eventually(func() bool {
		s.ScannerMonitor.Poll(ctx)
		return s.ScannerMonitor.Ready()
	}, timeout).Should(BeTrue())
	scan.reconcile(ctx, g, scan.obj)
	g.Expect(jobImages(ctx, g, scan.namespace)).To(ConsistOf(image.reference))
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseReadyCondition)).To(Equal("Databases are ready"))
	g.Expect(s.obj.Status.Database.Build).To(Equal(fake.DefaultDatabaseBuild))
	g.Expect(s.obj.Status.Engine.Name).To(Equal("fake"))

	// Even a failed status writer must be irrelevant when the poll changes only age.
	version := s.obj.ResourceVersion
	scan.scanner.Clock.Advance(time.Hour)
	s.ScannerMonitor.Poll(ctx)
	s.Client = &failingWriter{Client: testClient, err: errors.New("unexpected status patch")}
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(s.obj.ResourceVersion).To(Equal(version))
	s.Client = testClient
	g.Expect(puts).NotTo(Receive())

	s.obj.Annotations = map[string]string{meta.ReconcileRequestAnnotation: "check-now"}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal("check-now"))
	want.RequestedAt = "check-now"
	g.Expect(puts).To(Receive(Equal(want)))
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(puts).NotTo(Receive())
	g.Expect(strings.Count(log.String(), "ScannerConfig applied")).To(Equal(1))
	g.Expect(strings.Count(log.String(), "Scanner settings sent")).To(Equal(2), "restart and explicit reconcile")

	s.obj.Spec.SBOM = &fluxcdv1.SBOMConfig{Concurrency: new(int32(2))}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	log.Reset()
	patchErr := errors.New("status writer unavailable")
	s.Client = &failingWriter{Client: testClient, err: patchErr}
	_, err = s.reconcile(ctx)
	g.Expect(err).To(MatchError(patchErr))
	g.Expect(s.Jobs.currentOptions().MaxJobs).To(Equal(2))
	g.Expect(log.String()).To(ContainSubstring(`"msg":"ScannerConfig applied","generation":2`))
	s.Client = testClient
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(puts).NotTo(Receive())
	g.Expect(strings.Count(log.String(), "ScannerConfig applied")).To(Equal(1))
	g.Expect(log.String()).NotTo(ContainSubstring("Scanner settings sent"))
}

func TestScannerConfigReconciler_ControllerRestart(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	scan := newScanTest(ctx, t, g)
	s := newConfigTest(scan.testController)
	g.Expect(scan.reconcile(ctx, g, scan.obj).RequeueAfter).To(Equal(scannerStartupPeriod))
	g.Expect(conditions.IsUnknown(scan.obj, meta.ReadyCondition)).To(BeTrue())
	g.Expect(conditions.GetMessage(scan.obj, meta.ReconcilingCondition)).To(Equal("Scanning cannot run: the scanner is not configured"))
	g.Expect(scan.sent()).To(BeEmpty())
	scan.clock.Advance(scannerStartupPeriod)
	scan.reconcile(ctx, g, scan.obj)
	g.Expect(conditions.GetMessage(scan.obj, meta.ReadyCondition)).To(Equal("Scanning cannot run: the scanner is not configured"))
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(s.Jobs.jobChanges).To(Receive())
	g.Expect(s.Jobs.requestsForJobChanges(ctx, struct{}{})).To(ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(scan.obj)}))
	scan.reconcile(ctx, g, scan.obj)
	g.Expect(conditions.IsReady(scan.obj)).To(BeTrue())

	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(s.obj.Status.Engine).NotTo(BeNil())
	g.Expect(s.obj.Status.Database).NotTo(BeNil())
	version := s.obj.ResourceVersion
	s = s.restart()
	var log bytes.Buffer
	ctx = ctrl.LoggerInto(ctx, zap.New(zap.WriteTo(&log)))
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{}))
	s.refresh(ctx, g)
	g.Expect(s.obj.ResourceVersion).To(Equal(version))
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.ScannerMonitor.ConfigChanges()).To(Receive())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(log.String()).NotTo(ContainSubstring("ScannerConfig applied"))
}

func TestScannerConfigReconciler_InvalidAndRestart(t *testing.T) {
	g := NewWithT(t)
	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
	tc := newTestController(t, fake.WithoutConfig())
	s := newConfigTest(tc)
	s.obj.Spec.Scan = &fluxcdv1.ScanConfig{Concurrency: new(int32(2))}
	s.obj.Annotations = map[string]string{meta.ReconcileRequestAnnotation: "accepted"}
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	accepted := s.last.Digest
	s.ScannerMonitor.Poll(ctx)
	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{Grype: &fluxcdv1.GrypeDatabaseConfig{}}
	s.obj.Spec.SBOM = &fluxcdv1.SBOMConfig{Job: &fluxcdv1.SBOMJobConfig{TempLimit: new(resource.MustParse("3Gi"))}}
	s.obj.Annotations[meta.ReconcileRequestAnnotation] = "pending"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	expectInvalid := func() {
		t.Helper()
		g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
		s.refresh(ctx, g)
		g.Expect(conditions.IsStalled(s.obj)).To(BeTrue())
		g.Expect(conditions.IsFalse(s.obj, meta.ReadyCondition)).To(BeTrue())
		g.Expect(conditions.GetReason(s.obj, meta.ReadyCondition)).To(Equal(fluxcdv1.InvalidSpecReason))
		g.Expect(conditions.Has(s.obj, meta.ReconcilingCondition)).To(BeFalse())
		g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal("accepted"))
		g.Expect(tc.Jobs.options.TempLimit.String()).To(Equal("1Gi"))
		g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", accepted))
	}
	server := &serverVersion{version: "v1.34"}
	s.Discovery = server
	expectInvalid()
	g.Expect(s.Jobs.clusterSupport().supported()).To(BeFalse())
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning InvalidSpec ")))
	g.Expect(log.String()).To(ContainSubstring(conditions.GetMessage(s.obj, meta.StalledCondition)))
	server.version = "v1.35"
	expectInvalid()
	g.Expect(s.Jobs.clusterSupport().supported()).To(BeTrue())
	s.ScannerMonitor.Scanner = unreachableScanner(g)
	s.ScannerMonitor.Poll(ctx)
	_, err := s.reconcile(ctx)
	g.Expect(err).To(MatchError("the scanner does not answer"))
	g.Expect(s.events.Events).NotTo(Receive())
	tc.scanner.Restart()
	s.ScannerMonitor.Scanner = tc.scanner.Client
	s.ScannerMonitor.Poll(ctx)
	expectInvalid()
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(strings.Count(log.String(), "ScannerConfig refused")).To(Equal(1))
	g.Expect(log.String()).To(ContainSubstring(`"msg":"ScannerConfig refused","generation":2`))
	g.Expect(log.String()).To(ContainSubstring(`"msg":"Scanner settings sent","restored":true,"generation":1`))
	g.Expect(strings.Count(log.String(), "ScannerConfig applied")).To(Equal(1))

	s.obj.Spec.Database = nil
	s.obj.Spec.Scan.Concurrency = new(int32(3))
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	tc.scanner.Engine.FailConfigure(errors.New("private refusal detail"))
	s.ScannerMonitor.Poll(ctx)
	expectInvalid()
	g.Expect(conditions.GetMessage(s.obj, meta.ReadyCondition)).To(Equal("the scanner refused the configuration"))
	g.Expect(s.events.Events).To(Receive(Equal("Warning InvalidSpec the scanner refused the configuration")))
	g.Expect(strings.Count(log.String(), "ScannerConfig refused")).To(Equal(2))
	tc.scanner.Engine.FailConfigure(nil)

	// The last poll succeeded, but the scanner can disappear before the PUT.
	s.ScannerMonitor.Scanner = unreachableScanner(g)
	result, err := s.reconcile(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("/v1/config")))
	g.Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeFalse())
	g.Expect(result.IsZero()).To(BeTrue())
	s.refresh(ctx, g)
	g.Expect(conditions.GetReason(s.obj, meta.ReadyCondition)).To(Equal(meta.ReconciliationFailedReason))
	g.Expect(conditions.GetReason(s.obj, meta.ReconcilingCondition)).To(Equal(meta.ProgressingWithRetryReason))
	g.Expect(conditions.Has(s.obj, meta.StalledCondition)).To(BeFalse())
	g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal("accepted"))
	g.Expect(s.Jobs.currentOptions()).To(Equal(testJobOptions(s.Namespace)))
	g.Expect(s.last.Digest).To(Equal(accepted))
	g.Expect(s.events.Events).To(Receive(Equal("Warning ReconciliationFailed could not send settings to the scanner (/v1/config)")))
	_, err = s.reconcile(ctx)
	g.Expect(err).To(MatchError("could not send settings to the scanner (/v1/config)"))
	g.Expect(s.events.Events).NotTo(Receive())
	s.ScannerMonitor.Scanner = tc.scanner.Client

	g.Expect(testClient.Delete(ctx, s.obj)).To(Succeed())
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", accepted))
	g.Expect(log.String()).To(ContainSubstring("keeping the last applied settings"))
	g.Expect(log.String()).NotTo(ContainSubstring("private refusal detail"))

	other := fake.DefaultConfig()
	g.Expect(tc.scanner.Client.PutConfig(ctx, other)).To(Succeed())
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", accepted))
}

func TestScannerConfigReconciler_DatabaseSecrets(t *testing.T) {
	g := NewWithT(t)
	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
	tc := newTestController(t, fake.WithoutConfig())
	s := newConfigTest(tc)
	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{
		CertSecretRef:  &meta.LocalObjectReference{Name: "mirror"},
		ProxySecretRef: &meta.LocalObjectReference{Name: "proxy"},
	}
	s.obj.Annotations = map[string]string{meta.ReconcileRequestAnnotation: "check-mirror"}
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	const sensitive = "private-data-do-not-expose"
	expectRetry := func() error {
		t.Helper()
		handled := s.obj.Status.LastHandledReconcileAt
		result, err := s.reconcile(ctx)
		g.Expect(err).To(HaveOccurred())
		g.Expect(err.Error()).NotTo(ContainSubstring(sensitive))
		g.Expect(err).NotTo(MatchError(reconcile.TerminalError(nil)))
		g.Expect(result.IsZero()).To(BeTrue())
		s.refresh(ctx, g)
		g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal(handled))
		g.Expect(conditions.IsFalse(s.obj, meta.ReadyCondition)).To(BeTrue())
		g.Expect(conditions.GetReason(s.obj, meta.ReadyCondition)).To(Equal(meta.ReconciliationFailedReason))
		g.Expect(conditions.GetReason(s.obj, meta.ReconcilingCondition)).To(Equal(meta.ProgressingWithRetryReason))
		g.Expect(conditions.Has(s.obj, meta.StalledCondition)).To(BeFalse())
		data, marshalErr := json.Marshal(s.obj.Status)
		g.Expect(marshalErr).NotTo(HaveOccurred())
		g.Expect(string(data)).NotTo(ContainSubstring(sensitive))
		return err
	}
	g.Expect(apierrors.IsNotFound(expectRetry())).To(BeTrue())
	g.Expect(conditions.GetMessage(s.obj, meta.ReadyCondition)).To(ContainSubstring(`secrets "mirror" not found`))
	g.Expect(s.events.Events).To(Receive(Equal(`Warning ReconciliationFailed cannot read database Secret "mirror": not found`)))
	cert := &corev1.Secret{Name: "mirror", Namespace: s.Namespace, Data: map[string][]byte{"ca.crt": []byte(sensitive)}}
	g.Expect(testClient.Create(ctx, cert)).To(Succeed())
	_ = expectRetry()
	g.Expect(s.events.Events).To(Receive(Equal(`Warning ReconciliationFailed database certificate Secret "mirror" has invalid certificate data`)))
	issuer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(issuer.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw})
	der, err := x509.MarshalPKCS8PrivateKey(issuer.TLS.Certificates[0].PrivateKey)
	g.Expect(err).NotTo(HaveOccurred())
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, data := range []map[string][]byte{
		{"certFile": ca, "keyFile": key}, {"certFile": ca}, {"keyFile": key}, {"caFile": ca},
	} {
		data["ca.crt"] = ca
		cert.Data = data
		g.Expect(testClient.Update(ctx, cert)).To(Succeed())
		g.Expect(expectRetry()).To(MatchError(ContainSubstring("use ca.crt, tls.crt and tls.key")))
	}
	g.Expect(s.events.Events).To(Receive(Equal(`Warning ReconciliationFailed database certificate Secret "mirror" contains legacy keys; use ca.crt, tls.crt and tls.key`)))
	g.Expect(s.events.Events).NotTo(Receive())
	cert.Data = map[string][]byte{"ca.crt": ca, "tls.crt": ca, "tls.key": key}
	g.Expect(testClient.Update(ctx, cert)).To(Succeed())
	proxy := &corev1.Secret{Name: "proxy", Namespace: s.Namespace, Data: map[string][]byte{
		"address": []byte("%" + sensitive), "username": []byte("user"), "password": []byte(sensitive),
	}}
	g.Expect(testClient.Create(ctx, proxy)).To(Succeed())
	_ = expectRetry()
	g.Expect(s.events.Events).To(Receive(Equal(`Warning ReconciliationFailed database proxy Secret "proxy" has no usable proxy address`)))
	proxy.Data["address"] = []byte("http://proxy.example:3128")
	proxy.Data["noProxy"] = []byte("https://" + sensitive)
	g.Expect(testClient.Update(ctx, proxy)).To(Succeed())
	_ = expectRetry()
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("Configured", false))
	g.Expect(s.events.Events).To(Receive(Equal(`Warning ReconciliationFailed database proxy Secret "proxy" has an invalid address or noProxy list`)))
	g.Expect(s.events.Events).NotTo(Receive())

	proxy.Data["noProxy"] = []byte(".svc")
	g.Expect(testClient.Update(ctx, proxy)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(conditions.IsReady(s.obj)).To(BeTrue())
	g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal("check-mirror"))
	g.Expect(s.events.Events).To(Receive(Equal("Normal ReconciliationSucceeded Configuration applied")))
	material := tc.scanner.Engine.Config()
	g.Expect(material.TLS).To(Equal(&scanner.TLSConfig{CA: string(ca), Cert: string(ca), Key: string(key)}))
	g.Expect(material.Proxy).To(Equal(&scanner.ProxyConfig{
		Address: "http://proxy.example:3128", Username: "user", Password: sensitive, NoProxy: ".svc",
	}))
	digest := s.last.Digest
	s.ScannerMonitor.Poll(ctx)
	proxy.Data["password"] = []byte(sensitive + "-rotated")
	g.Expect(testClient.Update(ctx, proxy)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(s.last.Digest).NotTo(Equal(digest))
	g.Expect(tc.scanner.Engine.Config().Proxy.Password).To(Equal(sensitive + "-rotated"))
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", s.last.Digest))
	g.Expect(s.events.Events).NotTo(Receive())

	tc.scanner.Engine.FakeDatabase().FailLatest(errors.New("proxy.example: 407 refused " + tc.scanner.Engine.Config().Proxy.Password))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	tc.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(ContainSubstring("proxy.example: 407 refused"))
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).NotTo(ContainSubstring(sensitive))
	g.Expect(s.events.Events).To(Receive(Equal("Warning DownloadFailed " + conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition))))
	tc.scanner.Engine.FakeDatabase().FailLatest(nil)

	s.obj.Annotations[meta.ReconcileRequestAnnotation] = "retry-mirror"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(testClient.Delete(ctx, proxy)).To(Succeed())
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	_ = expectRetry()
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", s.last.Digest))
	g.Expect(s.events.Events).To(Receive(Equal(`Warning ReconciliationFailed cannot read database Secret "proxy": not found`)))
	g.Expect(s.events.Events).NotTo(Receive(), "an unconfigured scanner cannot confirm download recovery")
	tc.scanner.Update()
	s.ScannerMonitor.Poll(ctx)
	_ = expectRetry()
	g.Expect(s.events.Events).To(Receive(Equal("Normal Succeeded The scanner no longer reports a database download error")))
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(log.String()).NotTo(ContainSubstring(sensitive))
}

func TestScannerConfigReconciler_MissingSecretAfterOutage(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t, fake.WithoutConfig())
	s := newConfigTest(tc)
	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{ProxySecretRef: &meta.LocalObjectReference{Name: "NOT-DNS"}}
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	outage := func() {
		t.Helper()
		s.ScannerMonitor.Scanner = unreachableScanner(g)
		s.ScannerMonitor.Poll(ctx)
		_, err := s.reconcile(ctx)
		g.Expect(err).To(MatchError("the scanner does not answer"))
		g.Expect(s.events.Events).NotTo(Receive())
		s.ScannerMonitor.Scanner = tc.scanner.Client
		s.ScannerMonitor.Poll(ctx)
	}
	expectMissing := func(name string) {
		t.Helper()
		_, err := s.reconcile(ctx)
		g.Expect(apierrors.IsNotFound(err)).To(BeTrue())
		g.Expect(s.events.Events).To(Receive(Equal(fmt.Sprintf("Warning ReconciliationFailed cannot read database Secret %q: not found", name))))
		s.refresh(ctx, g)
	}
	outage()
	expectMissing("NOT-DNS")
	s.obj.Spec.Database.ProxySecretRef.Name = "two"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	expectMissing("two")

	s = s.restart()
	outage()
	expectMissing("two")
	_, err := s.reconcile(ctx)
	g.Expect(apierrors.IsNotFound(err)).To(BeTrue())
	g.Expect(s.events.Events).NotTo(Receive())

	s = s.restart()
	proxy := &corev1.Secret{Name: "two", Namespace: s.Namespace, Data: map[string][]byte{"address": []byte("http://proxy.example:3128")}}
	g.Expect(testClient.Create(ctx, proxy)).To(Succeed())
	outage()
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.events.Events).To(Receive(Equal("Normal ReconciliationSucceeded Configuration applied")))
	outage()
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.events.Events).NotTo(Receive())
}

func TestScannerConfigReconciler_PreviouslyRefusedGeneration(t *testing.T) {
	g := NewWithT(t)
	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
	tc := newTestController(t)
	s := newConfigTest(tc)
	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{Grype: &fluxcdv1.GrypeDatabaseConfig{}}
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	const msg = "spec.database.grype requires the Grype engine"
	conditions.MarkFalse(s.obj, meta.ReadyCondition, fluxcdv1.InvalidSpecReason, msg)
	conditions.MarkStalled(s.obj, fluxcdv1.InvalidSpecReason, msg)
	g.Expect(testClient.Status().Update(ctx, s.obj)).To(Succeed())

	s = s.restart()
	s.ScannerMonitor.Scanner = unreachableScanner(g)
	s.ScannerMonitor.Poll(ctx)
	_, err := s.reconcile(ctx)
	g.Expect(err).To(MatchError("the scanner does not answer"))
	g.Expect(s.events.Events).NotTo(Receive())
	s.ScannerMonitor.Scanner = tc.scanner.Client
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	s.refresh(ctx, g)
	g.Expect(conditions.GetReason(s.obj, meta.ReadyCondition)).To(Equal(fluxcdv1.InvalidSpecReason))
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(log.String()).NotTo(ContainSubstring("ScannerConfig refused"))

	s.obj.Spec.Database = nil
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.events.Events).To(Receive(Equal("Normal ReconciliationSucceeded Configuration applied")))
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.events.Events).NotTo(Receive())
}

func TestScannerConfigReconciler_PreviouslyReportedDatabaseFailure(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	s := newConfigTest(tc)
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	tc.scanner.Engine.FakeDatabase().FailLatest(errors.New("mirror unavailable"))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	s.refresh(ctx, g)
	g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeTrue())
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning DownloadFailed ")))

	s = s.restart()
	s.ScannerMonitor.Scanner = unreachableScanner(g)
	s.ScannerMonitor.Poll(ctx)
	_, err := s.reconcile(ctx)
	g.Expect(err).To(MatchError("the scanner does not answer"))
	g.Expect(s.events.Events).NotTo(Receive())
	s.ScannerMonitor.Scanner = tc.scanner.Client
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	s.refresh(ctx, g)
	g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeTrue())
	g.Expect(s.events.Events).NotTo(Receive())

	tc.scanner.Engine.FakeDatabase().FailLatest(nil)
	tc.scanner.Update()
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.events.Events).To(Receive(Equal("Normal Succeeded The scanner no longer reports a database download error")))
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.events.Events).NotTo(Receive())
}

func TestScannerConfigReconciler_LiveJobs(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	s := newConfigTest(tc)
	images := newTestImages(4)
	scan := client.ObjectKey{Name: fluxcdv1.VulnerabilityScanName, Namespace: "apps"}
	tc.Jobs.SetImages(scan, requestsOf(images...))
	request(ctx, g, s.Jobs, images[0])
	g.Expect(jobImages(ctx, g, s.Namespace)).To(BeEmpty())
	s.obj.Spec.SBOM = &fluxcdv1.SBOMConfig{Concurrency: new(int32(1))}
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.ScannerMonitor.Poll(ctx)
	s.refresh(ctx, g)
	for _, image := range images[1:] {
		request(ctx, g, tc.Jobs, image)
	}
	playJob(ctx, g, getSBOMJob(ctx, g, s.Namespace, images[0].key), "oom")
	g.Expect(s.Jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, s.Jobs, images[0]).RetryAfter).To(Equal(time.Hour))
	g.Expect(jobImages(ctx, g, s.Namespace)).To(ConsistOf(images[1].reference))
	running := getSBOMJob(ctx, g, s.Namespace, images[1].key)

	s.obj.Spec.SBOM.Concurrency = new(int32(3))
	tolerations := []corev1.Toleration{
		{Key: "pool", Operator: corev1.TolerationOpEqual, Value: "gpu", Effect: corev1.TaintEffectNoSchedule},
		{Key: "maintenance", Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute, TolerationSeconds: new(int64(15))},
	}
	s.obj.Spec.SBOM.Job = &fluxcdv1.SBOMJobConfig{
		MemoryLimit: new(resource.MustParse("4Gi")), TempLimit: new(resource.MustParse("24Gi")),
		Timeout:     &metav1.Duration{Duration: 20 * time.Minute},
		Tolerations: tolerations,
	}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(jobImages(ctx, g, s.Namespace)).To(ConsistOf(references(images[1:]...)))
	g.Expect(getSBOMJob(ctx, g, s.Namespace, images[1].key).Spec).To(Equal(running.Spec))
	g.Expect(request(ctx, g, s.Jobs, images[0]).RetryAfter).To(Equal(minRetryDelay))
	g.Expect(s.Jobs.jobChanges).To(Receive())
	g.Expect(s.Jobs.requestsForJobChanges(ctx, struct{}{})).To(ConsistOf(reconcile.Request{NamespacedName: scan}))
	for _, image := range images[2:] {
		job := getSBOMJob(ctx, g, s.Namespace, image.key)
		g.Expect(adoptedJobSettings(job)).To(Equal(sbomJobSettings{
			MemoryLimit: resource.MustParse("4Gi"), TempLimit: resource.MustParse("24Gi"),
			Deadline:    20 * time.Minute,
			Tolerations: tolerations,
		}))
		pod := job.Spec.Template.Spec
		g.Expect(pod.Tolerations).To(Equal(tolerations))
		g.Expect(pod.Volumes[0].EmptyDir.SizeLimit.String()).To(Equal("24Gi"))
		g.Expect(pod.ActiveDeadlineSeconds).To(HaveValue(Equal(int64(1200))))
		g.Expect(pod.Containers[0].Resources.Limits.Memory().String()).To(Equal("4Gi"))
	}
	playJob(ctx, g, running, "oom")
	g.Expect(s.Jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, s.Jobs, images[1]).RetryAfter).To(Equal(minRetryDelay))

	s.refresh(ctx, g)
	s.obj.Spec.SBOM.Concurrency = new(int32(1))
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	playJob(ctx, g, getSBOMJob(ctx, g, s.Namespace, images[2].key), "oom")
	g.Expect(s.Jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, s.Jobs, images[2]).RetryAfter).To(Equal(time.Hour))

	s.refresh(ctx, g)
	s.obj.Spec.SBOM.Job.Tolerations[0].Operator = corev1.TolerationOpExists
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	s.refresh(ctx, g)
	g.Expect(conditions.IsFalse(s.obj, meta.ReadyCondition)).To(BeTrue())
	g.Expect(conditions.GetReason(s.obj, meta.ReadyCondition)).To(Equal(fluxcdv1.InvalidSpecReason))
	g.Expect(request(ctx, g, s.Jobs, images[2]).RetryAfter).To(Equal(time.Hour))
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning InvalidSpec ")))

	s.obj.Spec.SBOM.Job.Tolerations[0].Value = ""
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(request(ctx, g, s.Jobs, images[2]).RetryAfter).To(Equal(minRetryDelay))
	g.Expect(s.events.Events).To(Receive(Equal("Normal ReconciliationSucceeded Configuration applied")))
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", scannerConfigInterval))
	g.Expect(s.events.Events).NotTo(Receive())
}

func TestScannerConfigReconciler_ScannerConditions(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	var available atomic.Int64
	available.Store(20 << 30)
	tc := newTestController(t, fake.WithJavaIndex(), fake.WithoutDatabase(), fake.WithServerOptions(func(o *scannerserver.Options) {
		o.VolumeUsage = func() (store.Usage, error) { return store.Usage{Capacity: 32 << 30, Available: available.Load()}, nil }
	}))
	s := newConfigTest(tc)
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	check := func(reason string, ready bool) {
		t.Helper()
		s.ScannerMonitor.Poll(ctx)
		_, err := s.reconcile(ctx)
		g.Expect(err != nil).To(Equal(!ready))
		s.refresh(ctx, g)
		g.Expect(conditions.IsReady(s.obj)).To(Equal(ready))
		g.Expect(conditions.GetReason(s.obj, fluxcdv1.DatabaseReadyCondition)).To(Equal(reason))
	}
	check("DatabaseMissing", true)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseReadyCondition)).To(ContainSubstring("vulnerability database"))
	g.Expect(s.events.Events).NotTo(Receive())
	built := tc.scanner.Clock.Now()
	g.Expect(tc.scanner.Engine.PublishDatabase("db-1", built)).To(Succeed())
	tc.scanner.Engine.FakeJavaIndex().FailLatest(errors.New(strings.Repeat("分", 300)))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	check("DatabaseMissing", true)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseReadyCondition)).To(ContainSubstring("Java index"))
	msg := conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)
	g.Expect(msg).To(HavePrefix("Java index: "))
	g.Expect(len(msg)).To(BeNumerically("<=", 256))
	g.Expect(utf8.ValidString(msg)).To(BeTrue())
	g.Expect(conditions.GetReason(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(Equal("DownloadFailed"))
	g.Expect(s.events.Events).To(Receive(Equal("Warning DownloadFailed " + msg)))
	tc.scanner.Engine.FakeJavaIndex().FailLatest(errors.New("connection closed with 100 bytes left"))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	check("DatabaseMissing", true)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(ContainSubstring("100 bytes left"))
	g.Expect(s.events.Events).NotTo(Receive())
	tc.scanner.Engine.FakeJavaIndex().FailLatest(nil)
	g.Expect(tc.scanner.Engine.PublishJavaIndex("java-1", built, nil)).To(Succeed())
	tc.scanner.Update()
	check("Succeeded", true)
	g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeFalse())
	g.Expect(s.events.Events).To(Receive(Equal("Normal Succeeded The scanner no longer reports a database download error")))

	tc.scanner.Engine.FakeDatabase().FailLatest(errors.New("mirror unavailable"))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	available.Store(0)
	s.ScannerMonitor.Poll(ctx)
	patchErr := errors.New("status writer unavailable")
	s.Client = &failingWriter{Client: testClient, err: patchErr}
	_, err := s.reconcile(ctx)
	g.Expect(err).To(MatchError(patchErr))
	g.Expect(s.events.Events).NotTo(Receive())
	s.Client = testClient
	check("Succeeded", true)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(HavePrefix("vulnerability database: "))
	g.Expect(conditions.GetReason(s.obj, fluxcdv1.DiskPressureCondition)).To(Equal("VolumeFull"))
	g.Expect(s.events.Events).To(Receive(Equal("Warning DownloadFailed " + conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition))))
	g.Expect(s.events.Events).To(Receive(Equal("Warning VolumeFull The scanner volume is full")))
	tc.scanner.Clock.Advance(fluxcdv1.DefaultDatabaseMaxAge + time.Minute)
	check("DatabaseTooOld", true)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseReadyCondition)).To(ContainSubstring(built.UTC().Format(time.RFC3339)))
	g.Expect(s.events.Events).NotTo(Receive())
	outage := func() {
		t.Helper()
		s.ScannerMonitor.Scanner = unreachableScanner(g)
		check(fluxcdv1.ScannerNotReadyReason, false)
		g.Expect(conditions.IsUnknown(s.obj, fluxcdv1.DatabaseReadyCondition)).To(BeTrue())
		g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeFalse())
		g.Expect(conditions.Has(s.obj, fluxcdv1.DiskPressureCondition)).To(BeFalse())
		g.Expect(conditions.GetReason(s.obj, meta.ReconcilingCondition)).To(Equal(meta.ProgressingWithRetryReason))
		g.Expect(s.events.Events).NotTo(Receive())
		s.ScannerMonitor.Scanner = tc.scanner.Client
	}
	outage()
	s = s.restart()
	check("DatabaseTooOld", true)
	g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeTrue())
	g.Expect(conditions.Has(s.obj, fluxcdv1.DiskPressureCondition)).To(BeTrue())
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning DownloadFailed ")))
	g.Expect(s.events.Events).To(Receive(Equal("Warning VolumeFull The scanner volume is full")))
	g.Expect(s.events.Events).NotTo(Receive())
	s = s.restart()
	outage()
	tc.scanner.Engine.FakeDatabase().FailLatest(nil)
	tc.scanner.Update()
	available.Store(20 << 30)
	check("DatabaseTooOld", true)
	g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeFalse())
	g.Expect(conditions.Has(s.obj, fluxcdv1.DiskPressureCondition)).To(BeFalse())
	g.Expect(s.events.Events).To(Receive(Equal("Normal Succeeded The scanner no longer reports a database download error")))
	g.Expect(s.events.Events).To(Receive(Equal("Normal Succeeded The scanner volume is no longer full")))
	check("DatabaseTooOld", true)
	g.Expect(s.events.Events).NotTo(Receive())
}

const (
	vexTestContext = `{"@context":"https://openvex.dev/ns/v0.2.0"`
	vexTestEmpty   = vexTestContext + `}`
	vexTestFixed   = `{"vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":"pkg:oci/app-1"}],"status":"fixed"}`
	vexTestDoc     = vexTestContext + `,"timestamp":"2026-12-29T00:00:00Z","statements":[` + vexTestFixed + `]}`
)

var goodVEXFile = testserver.File{Name: "vex/app.json", Body: vexTestDoc}

func (s *configTest) createVEX(t *testing.T, kind string) {
	t.Helper()
	s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{Kind: kind, Name: "policies", Path: "vex"}}
	NewWithT(t).Expect(testClient.Create(t.Context(), s.obj)).To(Succeed())
}

func (s *configTest) publishVEX(t *testing.T, revision string, files ...testserver.File) *meta.Artifact {
	t.Helper()
	ref := s.obj.Spec.VEX.SourceRef
	return applySource(t, ref.Kind, client.ObjectKey{Namespace: s.Namespace, Name: ref.Name}, revision, files...)
}

func (s *configTest) expectApplied(t *testing.T, ctx context.Context, artifact *meta.Artifact, summary string) {
	t.Helper()
	g := NewWithT(t)
	result, err := s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	s.refresh(ctx, g)
	cond := conditions.Get(s.obj, fluxcdv1.VEXSourceReadyCondition)
	g.Expect(cond).NotTo(BeNil())
	g.Expect(cond.Status).To(Equal(metav1.ConditionTrue))
	g.Expect(cond.ObservedGeneration).To(Equal(s.obj.Generation))
	g.Expect(cond.Reason).To(Equal(meta.SucceededReason))
	g.Expect(cond.Message).To(Equal("Applied " + summary))
	g.Expect(s.obj.Status.VEXSource).To(Equal(&fluxcdv1.VEXSourceStatus{
		LastAppliedRevision: artifact.Revision, LastAppliedDigest: artifact.Digest, LastAttemptedRevision: artifact.Revision,
	}))
}

func (s *configTest) expectFailure(t *testing.T, ctx context.Context, sentence, retained string) time.Duration {
	t.Helper()
	g := NewWithT(t)
	result, err := s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result.RequeueAfter).To(And(BeNumerically(">", 0), BeNumerically("<=", 2*time.Minute)))
	s.refresh(ctx, g)
	cond := conditions.Get(s.obj, fluxcdv1.VEXSourceReadyCondition)
	g.Expect(cond).NotTo(BeNil())
	g.Expect(cond.Status).To(Equal(metav1.ConditionFalse))
	g.Expect(cond.ObservedGeneration).To(Equal(s.obj.Generation))
	g.Expect(cond.Reason).To(Equal(meta.ArtifactFailedReason))
	ref := s.obj.Spec.VEX.SourceRef
	msg := fmt.Sprintf("VEX source %s/%s/%s: %s; ", ref.Kind, s.Namespace, ref.Name, sentence)
	if retained == "" {
		msg += "no statements of the source are in force"
	} else {
		msg += "the statements of revision " + retained + " stay in force"
	}
	g.Expect(cond.Message).To(Equal(msg))
	return result.RequeueAfter
}

func (s *configTest) restart() *configTest {
	monitor := NewScannerMonitor(s.ScannerMonitor.Scanner, 0)
	opts := testJobOptions(s.Namespace)
	opts.sbomJobSettings = sbomJobSettings{}
	events := record.NewFakeRecorder(20)
	return &configTest{ScannerConfigReconciler: &ScannerConfigReconciler{
		Client: testClient, APIReader: testClient, Namespace: s.Namespace, EventRecorder: events,
		ScannerMonitor: monitor, Jobs: NewSBOMJobs(testClient, testClient, monitor.Scanner, monitor, opts),
		VEX: NewVEXStore(filepath.Dir(s.VEX.dir)), Discovery: s.Discovery,
		AcceptedRisks: NewAcceptedRisksStore(filepath.Dir(s.AcceptedRisks.dir)),
	}, obj: s.obj.DeepCopy(), events: events}
}

// sourceServer routes only this test's downloads to its own handler.
func sourceServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	t.Setenv("SOURCE_CONTROLLER_LOCALHOST", strings.TrimPrefix(srv.URL, "http://"))
	return srv
}

func countDownloads(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	files := http.FileServer(http.Dir(artifactServer.Root()))
	srv := sourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		files.ServeHTTP(w, r)
	}))
	return srv, &count
}

func TestScannerConfigReconciler_VEXSourceKinds(t *testing.T) {
	for _, kind := range []string{sourcev1.GitRepositoryKind, sourcev1.OCIRepositoryKind, sourcev1.BucketKind, sourcev1.ExternalArtifactKind} {
		t.Run(kind, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, kind)
			a := s.publishVEX(t, "r1", goodVEXFile)
			cfg := controllerConfig(ctx, t, g, s.Namespace)
			reader, err := client.NewWithWatch(cfg, client.Options{Scheme: NewTestScheme()})
			g.Expect(err).NotTo(HaveOccurred())
			key := client.ObjectKey{Namespace: s.Namespace, Name: "policies"}
			source, err := reader.Scheme().New(sourcev1.GroupVersion.WithKind(kind))
			g.Expect(err).NotTo(HaveOccurred())
			g.Eventually(func() error { return reader.Get(ctx, key, source.(client.Object)) }, timeout).Should(Succeed())
			s.APIReader = reader
			s.expectApplied(t, ctx, a, "1 document, 1 statement")
			g.Expect(s.events.Events).To(Receive(Equal(fmt.Sprintf("Normal ReconciliationSucceeded VEX source %s/%s/policies: applied revision r1: 1 document, 1 statement", kind, s.Namespace))))
			g.Expect(s.events.Events).NotTo(Receive())
			list, err := reader.Scheme().New(sourcev1.GroupVersion.WithKind(kind + "List"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(apierrors.IsForbidden(reader.List(ctx, list.(client.ObjectList), client.InNamespace(s.Namespace)))).To(BeTrue())
			_, err = reader.Watch(ctx, list.(client.ObjectList), client.InNamespace(s.Namespace))
			g.Expect(apierrors.IsForbidden(err)).To(BeTrue())
			key.Namespace = "default"
			g.Expect(apierrors.IsForbidden(reader.Get(ctx, key, source.(client.Object)))).To(BeTrue())
		})
	}
}

func TestScannerConfigReconciler_VEXRevisions(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	srv, requests := countDownloads(t)
	a := s.publishVEX(t, "first", goodVEXFile)
	src := &sourcev1.ExternalArtifact{}
	g.Expect(testClient.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: "policies"}, src)).To(Succeed())
	conditions.MarkFalse(src, meta.ReadyCondition, "Failed", "not ready")
	g.Expect(testClient.Status().Update(ctx, src)).To(Succeed())
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
	g.Expect(s.events.Events).To(Receive(HavePrefix("Normal ReconciliationSucceeded ")))
	doc := testserver.File{Name: "vex/a.json", Body: vexTestEmpty}
	a = s.publishVEX(t, "second", goodVEXFile, doc)
	s.expectApplied(t, ctx, a, "2 documents, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
	g.Expect(s.events.Events).To(Receive(ContainSubstring("applied revision second: 2 documents, 1 statement")))
	a = s.publishVEX(t, "third", goodVEXFile, doc, testserver.File{Name: "README", Body: "changed"})
	s.expectApplied(t, ctx, a, "2 documents, 1 statement")
	g.Expect(s.VEX.changes).NotTo(Receive())
	g.Expect(s.events.Events).To(Receive(ContainSubstring("applied revision third: 2 documents, 1 statement")))
	g.Expect(requests.Load()).To(Equal(int32(3)))
	s.expectApplied(t, ctx, a, "2 documents, 1 statement")
	g.Expect(requests.Load()).To(Equal(int32(3)))
	g.Expect(s.events.Events).NotTo(Receive())
	srv.Close()
	s = s.restart()
	s.ScannerMonitor.Poll(ctx)
	s.expectApplied(t, ctx, a, "2 documents, 1 statement")
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(s.VEX.changes).NotTo(Receive())
	statement, document := s.VEX.source.Load().Match("example.org/app-1@"+valkeyDigest, scanner.Finding{ID: "CVE-2026-0001"})
	g.Expect(statement).NotTo(BeNil())
	g.Expect(document).To(Equal(goodVEXFile.Name))
}

func TestScannerConfigReconciler_VEXEmptyRevisions(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.GitRepositoryKind)
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
	g.Expect(s.events.Events).To(Receive())

	a = s.publishVEX(t, "removed", testserver.File{Name: "README", Body: "policies"})
	s.expectApplied(t, ctx, a, "0 documents, 0 statements")
	g.Expect(s.VEX.changes).To(Receive())
	g.Expect(s.events.Events).To(Receive(Equal("Normal ReconciliationSucceeded VEX source GitRepository/" + s.Namespace +
		"/policies: applied revision removed: 0 documents, 0 statements")))

	a = s.publishVEX(t, "ignored", testserver.File{Name: "vex/not-json.json", Body: "not JSON"})
	s.expectApplied(t, ctx, a, "0 documents, 0 statements")
	g.Expect(s.VEX.changes).NotTo(Receive())

	_, requests := countDownloads(t)
	s = s.restart()
	s.ScannerMonitor.Poll(ctx)
	s.expectApplied(t, ctx, a, "0 documents, 0 statements")
	g.Expect(requests.Load()).To(BeZero())
	g.Expect(s.VEX.changes).NotTo(Receive())
	data, err := os.ReadFile(filepath.Join(s.VEX.dir, "documents.json"))
	g.Expect(err).NotTo(HaveOccurred())
	var stored storedDocuments
	g.Expect(json.Unmarshal(data, &stored)).To(Succeed())
	g.Expect(stored.Digest).To(Equal(a.Digest))
	g.Expect(stored.Documents).To(BeEmpty())

	a = s.publishVEX(t, "restored", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
}

func TestScannerConfigReconciler_VEXSkips(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	withSkips := strings.Replace(vexTestDoc, `"products":[`, `"products":[{},`, 1)
	withSkips = strings.Replace(withSkips, `"statements":[`, `"statements":[{},`, 1)
	a := s.publishVEX(t, "mixed", testserver.File{Name: "vex/old.json", Body: `{"@context":"https://openvex.dev/ns"}`},
		testserver.File{Name: "vex/app.json", Body: withSkips})
	const summary = "1 document, 1 statement; skipped 1 document, 1 statement, 1 product"
	s.expectApplied(t, ctx, a, summary)
	g.Expect(conditions.GetMessage(s.obj, meta.ReadyCondition)).To(Equal("Configuration applied"))
	var msg string
	g.Expect(s.events.Events).To(Receive(&msg))
	g.Expect(msg).To(HavePrefix("Warning VEXSkipped "))
	for _, detail := range []string{summary, `"vex/app.json": statements[0].vulnerability.name`, `statements[1].products[0].@id`, `"vex/old.json": @context`} {
		g.Expect(msg).To(ContainSubstring(detail))
	}
	statement, _ := s.VEX.source.Load().Match("example.org/app-1@"+valkeyDigest, scanner.Finding{ID: "CVE-2026-0001"})
	g.Expect(statement).NotTo(BeNil())
	s = s.restart()
	s.ScannerMonitor.Poll(ctx)
	s.expectApplied(t, ctx, a, summary)
	g.Expect(s.events.Events).NotTo(Receive())
}

func TestScannerConfigReconciler_VEXIgnoredFiles(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		t.Run(fmt.Sprintf("oversized=%t", oversized), func(t *testing.T) {
			g := NewWithT(t)
			var log bytes.Buffer
			ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			files := []testserver.File{goodVEXFile}
			if oversized {
				files = append(files, testserver.File{Name: "vex/large.json", Body: strings.Repeat(" ", maxDocumentBytes+1)})
			} else {
				for i := range maxDocuments + 1 {
					files = append(files, testserver.File{Name: fmt.Sprintf("vex/%d.json", i), Body: "{}"})
				}
			}
			a := s.publishVEX(t, "r1", files...)
			s.expectApplied(t, ctx, a, "1 document, 1 statement")
			g.Expect(s.events.Events).To(Receive(HavePrefix("Normal ReconciliationSucceeded ")))
			if oversized {
				g.Expect(log.String()).To(ContainSubstring("vex/large.json"))
				g.Expect(log.String()).To(ContainSubstring("8388609"))
			}
		})
	}
}

func TestScannerConfigReconciler_VEXOnlyOversizedFile(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
	g.Expect(s.events.Events).To(Receive())
	image := "example.org/app-1@" + valkeyDigest
	finding := scanner.Finding{ID: "CVE-2026-0001"}
	statement, _ := s.VEX.source.Load().Match(image, finding)
	g.Expect(statement).NotTo(BeNil())

	body := vexTestDoc + strings.Repeat(" ", maxDocumentBytes+1-len(vexTestDoc))
	a = s.publishVEX(t, "oversized", testserver.File{Name: "vex/large.json", Body: body})
	s.expectApplied(t, ctx, a, "0 documents, 0 statements")
	g.Expect(s.events.Events).To(Receive(HaveSuffix("applied revision oversized: 0 documents, 0 statements")))
	statement, _ = s.VEX.source.Load().Match(image, finding)
	g.Expect(statement).To(BeNil())
	g.Expect(s.VEX.changes).To(Receive())
}

func TestScannerConfigReconciler_VEXRejectedRevision(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	prefix := strings.Repeat("分", 256)
	a := s.publishVEX(t, prefix+"-end", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.events.Events).To(Receive(HaveSuffix("applied revision " + prefix + ": 1 document, 1 statement")))
	source := s.VEX.source.Load()
	g.Expect(s.VEX.changes).To(Receive())
	s.publishVEX(t, "second", testserver.File{Name: "vex/old.json", Body: `{"@context":"https://openvex.dev/ns"}`})
	const rejection = `no usable OpenVEX document under "vex" (1 skipped)`
	s.expectFailure(t, ctx, rejection, prefix)
	g.Expect(s.VEX.source.Load()).To(BeIdenticalTo(source))
	g.Expect(s.VEX.changes).NotTo(Receive())
	g.Expect(conditions.IsReady(s.obj)).To(BeTrue())
	g.Expect(conditions.Has(s.obj, meta.ReconcilingCondition)).To(BeFalse())
	g.Expect(s.obj.Status.VEXSource).To(Equal(&fluxcdv1.VEXSourceStatus{
		LastAppliedRevision: a.Revision, LastAppliedDigest: a.Digest, LastAttemptedRevision: "second",
	}))
	a = s.publishVEX(t, "third", goodVEXFile, testserver.File{Name: "vex/other.json", Body: vexTestEmpty})
	s.expectApplied(t, ctx, a, "2 documents, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
}

func TestScannerConfigReconciler_VEXReferenceChanges(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	scan := newScanTest(ctx, t, g)
	s := newConfigTest(scan.testController)
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.VEX.changes).To(Receive())
	image := newTestImages(1)[0]
	scan.scanner.Upload(image.reference, testPlatform)
	scan.run(ctx, g, scan.obj, "app", image)
	g.Expect(scan.reconcile(ctx, g, scan.obj).RequeueAfter).To(Equal(fluxcdv1.DefaultReconcileInterval))
	g.Expect(scan.obj.Status.Findings.Suppressed).To(Equal(1))

	s.obj.Spec.VEX.SourceRef.Name = "other"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	s.expectFailure(t, ctx, "the source was not found", "")
	g.Expect(s.VEX.source.Load()).To(BeNil())
	g.Expect(s.obj.Status.VEXSource).To(BeNil())
	g.Expect(s.VEX.changes).To(Receive())
	_, err := os.Stat(filepath.Join(s.VEX.dir, "documents.json"))
	g.Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
	g.Expect(scan.reconcile(ctx, g, scan.obj).RequeueAfter).To(Equal(fluxcdv1.DefaultReconcileInterval))
	g.Expect(scan.obj.Status.Findings.Suppressed).To(BeZero())
	g.Expect(scan.obj.Status.Findings.Critical).To(HaveField("Count", Equal(1)))

	a = s.publishVEX(t, "second", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
	s.obj.Spec.VEX.SourceRef.Name = "third"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	a = s.publishVEX(t, "third", testserver.File{Name: "vex/empty.json", Body: vexTestEmpty})
	old := s.VEX.source.Load()
	var sawOld atomic.Bool
	files := http.FileServer(http.Dir(artifactServer.Root()))
	sourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawOld.Store(s.VEX.source.Load() == old)
		files.ServeHTTP(w, r)
	}))
	s.expectApplied(t, ctx, a, "1 document, 0 statements")
	g.Expect(sawOld.Load()).To(BeTrue())
	g.Expect(s.VEX.source.Load()).NotTo(BeIdenticalTo(old))
	g.Expect(s.VEX.changes).To(Receive())
	s.obj.Spec.VEX.SourceRef.Name = "fourth"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	a = s.publishVEX(t, "fourth", testserver.File{Name: "vex/empty.json", Body: vexTestEmpty})
	s.expectApplied(t, ctx, a, "1 document, 0 statements")
	g.Expect(s.VEX.changes).NotTo(Receive())
	s.obj.Spec.VEX = nil
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	s.refresh(ctx, g)
	g.Expect(s.obj.Status.VEXSource).To(BeNil())
	g.Expect(conditions.Has(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeFalse())
	g.Expect(s.VEX.changes).To(Receive())
	_, err = os.Stat(filepath.Join(s.VEX.dir, "documents.json"))
	g.Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())

	s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{Kind: sourcev1.BucketKind, Name: "absent"}}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	s.expectFailure(t, ctx, "the source was not found", "")
	s.obj.Spec.VEX.SourceRef = nil
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	s.refresh(ctx, g)
	g.Expect(conditions.Has(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeFalse())
	g.Expect(s.VEX.changes).NotTo(Receive())
}

func TestScannerConfigReconciler_VEXEarlyReturns(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	_, requests := countDownloads(t)
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	source := s.VEX.source.Load()
	g.Expect(s.VEX.changes).To(Receive())
	cold := s.restart()
	cold.APIReader = nil // Any source read before the first poll would fail.
	g.Expect(cold.reconcile(ctx)).To(Equal(ctrl.Result{}))
	cold.refresh(ctx, g)
	g.Expect(cold.obj.ResourceVersion).To(Equal(s.obj.ResourceVersion))
	g.Expect(cold.VEX.loaded).To(BeFalse())
	g.Expect(cold.VEX.source.Load()).To(BeNil())

	s.obj.Finalizers = []string{"example.org/test"}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(testClient.Delete(ctx, s.obj)).To(Succeed())
	s.refresh(ctx, g)
	version := s.obj.ResourceVersion
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	s.refresh(ctx, g)
	g.Expect(s.obj.ResourceVersion).To(Equal(version))
	s.obj.Finalizers = nil
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	g.Expect(s.VEX.source.Load()).To(BeIdenticalTo(source))
	g.Expect(s.VEX.changes).NotTo(Receive())
	g.Expect(filepath.Join(s.VEX.dir, "documents.json")).To(BeAnExistingFile())
	cold.ScannerMonitor.Poll(ctx)
	g.Expect(cold.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	g.Expect(cold.VEX.loaded).To(BeFalse())

	s.obj = &fluxcdv1.ScannerConfig{Name: fluxcdv1.ScannerConfigName, Namespace: s.Namespace}
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(requests.Load()).To(Equal(int32(1)))
	g.Expect(testClient.Delete(ctx, s.obj)).To(Succeed())
	s.obj = &fluxcdv1.ScannerConfig{Name: fluxcdv1.ScannerConfigName, Namespace: s.Namespace}
	s.createVEX(t, sourcev1.GitRepositoryKind)
	a = s.publishVEX(t, "different", testserver.File{Name: "vex/new.json", Body: vexTestEmpty})
	s.expectApplied(t, ctx, a, "1 document, 0 statements")
	g.Expect(requests.Load()).To(Equal(int32(2)))
	g.Expect(s.VEX.changes).To(Receive())
}

func TestScannerConfigReconciler_VEXSettingsOutcomes(t *testing.T) {
	for _, tt := range []struct{ settings, source, returned string }{
		{"refused", "applied", "interval"},
		{"applied", "missing", "source delay"},
		{"refused", "missing", "source delay"},
		{"refused", "none", "interval"},
		{"retry", "applied", "settings"},
		{"retry", "missing", "settings"},
		{"restore", "applied", "restore"},
		{"restore", "missing", "restore"},
	} {
		t.Run(tt.settings+"/"+tt.source, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			tc := newTestController(t, fake.WithoutConfig())
			s := newConfigTest(tc)
			g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
			g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
			s.ScannerMonitor.Poll(ctx)
			s.refresh(ctx, g)
			s.obj.Annotations = map[string]string{meta.ReconcileRequestAnnotation: "check-now"}
			s.obj.Spec.Scan = &fluxcdv1.ScanConfig{Concurrency: new(int32(3))}
			switch tt.settings {
			case "refused":
				tc.scanner.Engine.FailConfigure(errors.New("test refusal"))
			case "retry", "restore":
				s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{CertSecretRef: &meta.LocalObjectReference{Name: "missing-ca"}}
			}
			if tt.settings == "restore" {
				tc.scanner.Restart()
				s.ScannerMonitor.Poll(ctx)
				s.ScannerMonitor.Scanner = unreachableScanner(g)
			}
			if tt.source != "none" {
				s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{Kind: sourcev1.ExternalArtifactKind, Name: "policies", Path: "vex"}}
			}
			g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
			if tt.source == "applied" {
				s.publishVEX(t, "new-revision", goodVEXFile)
			}
			result, err := s.reconcile(ctx)
			switch tt.returned {
			case "interval":
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(result.RequeueAfter).To(Equal(10 * time.Minute))
			case "source delay":
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(result.RequeueAfter).To(Equal(750 * time.Millisecond))
			case "settings":
				g.Expect(apierrors.IsNotFound(err)).To(BeTrue())
				g.Expect(err.Error()).To(ContainSubstring("missing-ca"))
			case "restore":
				g.Expect(err).To(MatchError(ContainSubstring("/v1/config")))
				g.Expect(apierrors.IsNotFound(err)).To(BeFalse())
			}
			if err != nil {
				g.Expect(result.IsZero()).To(BeTrue())
				g.Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeFalse())
			}
			s.refresh(ctx, g)
			g.Expect(conditions.IsReady(s.obj)).To(Equal(tt.settings == "applied"))
			g.Expect(conditions.IsStalled(s.obj)).To(Equal(tt.settings == "refused"))
			g.Expect(conditions.IsReconciling(s.obj)).To(Equal(tt.settings == "retry" || tt.settings == "restore"))
			if tt.settings == "applied" {
				g.Expect(s.last.ScanConcurrency).To(Equal(3))
				g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", s.last.Digest))
				g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal("check-now"))
			}
			switch tt.source {
			case "none":
				g.Expect(conditions.Has(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeFalse())
			case "applied":
				g.Expect(conditions.IsTrue(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeTrue())
				g.Expect(s.obj.Status.VEXSource.LastAppliedRevision).To(Equal("new-revision"))
			case "missing":
				g.Expect(conditions.IsFalse(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeTrue())
				g.Expect(conditions.GetReason(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(Equal(meta.ArtifactFailedReason))
			}
		})
	}
}

func TestScannerConfigReconciler_VEXBackoff(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	for failures := range 12 {
		want := min(750*time.Millisecond<<failures, 2*time.Minute)
		g.Expect(s.expectFailure(t, ctx, "the source was not found", "")).To(Equal(want))
	}
}

func TestScannerConfigReconciler_VEXClusterCheckFailure(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	s.Discovery = &serverVersion{err: errors.New("discovery failed")}
	result, err := s.reconcile(ctx)
	g.Expect(err).To(MatchError("failed to discover the API server version: discovery failed"))
	g.Expect(result.IsZero()).To(BeTrue())
	s.refresh(ctx, g)
	g.Expect(conditions.IsFalse(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeTrue())

	s.obj.Spec.Database = &fluxcdv1.DatabaseConfig{CertSecretRef: &meta.LocalObjectReference{Name: "missing-ca"}}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	result, err = s.reconcile(ctx)
	g.Expect(err).To(MatchError(`cannot read database Secret "missing-ca": not found`))
	g.Expect(result.IsZero()).To(BeTrue())

	s.Discovery = testDiscovery
	s.refresh(ctx, g)
	s.obj.Spec.Database = nil
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.expectFailure(t, ctx, "the source was not found", "")).To(Equal(3 * time.Second))
}

func TestScannerConfigReconciler_VEXBackoffReset(t *testing.T) {
	for _, reset := range []string{"success", "changed reference", "removed reference", "restart"} {
		t.Run(reset, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			for i := range 2 {
				g.Expect(s.expectFailure(t, ctx, "the source was not found", "")).To(Equal(750 * time.Millisecond << i))
			}

			sentence, retained := "the source was not found", ""
			switch reset {
			case "success":
				a := s.publishVEX(t, "first", goodVEXFile)
				s.expectApplied(t, ctx, a, "1 document, 1 statement")
				s.replaceSourceArtifact(t, nil)
				sentence, retained = "the source has no artifact", a.Revision
			case "changed reference":
				s.obj.Spec.VEX.SourceRef.Name = "other"
				g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
			case "removed reference":
				ref := s.obj.Spec.VEX
				s.obj.Spec.VEX = nil
				g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
				g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: scannerConfigInterval}))
				s.refresh(ctx, g)
				s.obj.Spec.VEX = ref
				g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
			case "restart":
				s = s.restart()
				s.ScannerMonitor.Poll(ctx)
			}
			g.Expect(s.expectFailure(t, ctx, sentence, retained)).To(Equal(750 * time.Millisecond))
		})
	}
}

func TestScannerConfigReconciler_VEXSettingsOrder(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t, fake.WithoutConfig())
	s := newConfigTest(tc)
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 10 * time.Minute}))
	s.refresh(ctx, g)
	digest := s.last.Digest
	var requests atomic.Int32
	observed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		tc.scanner.Server().Handler().ServeHTTP(w, req)
	}))
	t.Cleanup(observed.Close)
	sc, err := scannerclient.New(observed.URL, nil)
	g.Expect(err).NotTo(HaveOccurred())
	s.ScannerMonitor.Scanner = sc
	s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{Kind: sourcev1.ExternalArtifactKind, Name: "policies"}}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.last.Digest).To(Equal(digest))
	g.Expect(requests.Load()).To(BeZero())
	s.ScannerMonitor.Scanner = tc.scanner.Client
	s = s.restart()
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	var loadedBeforeSettings atomic.Bool
	scannerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPut && req.URL.Path == "/v1/config" {
			loadedBeforeSettings.Store(s.VEX.source.Load() != nil && s.Jobs.currentOptions().MaxJobs == 0)
		}
		tc.scanner.Server().Handler().ServeHTTP(w, req)
	}))
	t.Cleanup(scannerServer.Close)
	sc, err = scannerclient.New(scannerServer.URL, nil)
	g.Expect(err).NotTo(HaveOccurred())
	s.ScannerMonitor.Scanner = sc
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(loadedBeforeSettings.Load()).To(BeTrue())
	g.Expect(s.Jobs.currentOptions().MaxJobs).To(Equal(4))
	g.Expect(s.events.Events).NotTo(Receive())
}

func TestScannerConfigReconciler_VEXDownloadFailures(t *testing.T) {
	for _, tt := range []struct{ name, sentence string }{
		{"wrong digest", "the digest of the artifact does not match"},
		{"missing file", "the artifact was not found on the server"},
		{"server error", "the artifact could not be fetched or unpacked"},
		{"server stopped", "the artifact could not be fetched or unpacked"},
		{"deadline", "the artifact could not be fetched or unpacked"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			good := s.publishVEX(t, "first", goodVEXFile)
			s.expectApplied(t, ctx, good, "1 document, 1 statement")
			g.Expect(s.events.Events).To(Receive(HavePrefix("Normal ReconciliationSucceeded ")))
			source := s.VEX.source.Load()
			a := s.publishVEX(t, "revision", testserver.File{Name: "vex/second.json", Body: vexTestEmpty})
			if tt.name == "wrong digest" {
				a.Digest = "sha256:" + strings.Repeat("f", 64)
				s.replaceSourceArtifact(t, a)
			}
			files := http.FileServer(http.Dir(artifactServer.Root()))
			srv := sourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch tt.name {
				case "wrong digest":
					files.ServeHTTP(w, req)
				case "missing file":
					http.Error(w, "private server detail", http.StatusNotFound)
				case "server error":
					w.Header().Set("Retry-After", "0")
					http.Error(w, "private server detail", http.StatusServiceUnavailable)
				case "deadline":
					<-req.Context().Done()
				}
			}))
			switch tt.name {
			case "server stopped":
				srv.Close()
			case "deadline":
				s.downloadTimeout = 250 * time.Millisecond
			}
			s.expectFailure(t, ctx, tt.sentence, good.Revision)
			g.Expect(s.VEX.source.Load()).To(BeIdenticalTo(source))
			g.Expect(s.obj.Status.VEXSource).To(Equal(&fluxcdv1.VEXSourceStatus{LastAttemptedRevision: "revision",
				LastAppliedRevision: good.Revision, LastAppliedDigest: good.Digest}))
			g.Expect(s.events.Events).To(Receive(Equal("Warning ArtifactFailed " + conditions.GetMessage(s.obj, fluxcdv1.VEXSourceReadyCondition))))
		})
	}
}

func TestScannerConfigReconciler_VEXLimits(t *testing.T) {
	for _, tt := range []struct {
		name, failure string
		files         func(int) []testserver.File
		max           int
		atLimit       string
	}{
		{
			"documents", `more than 1,000 OpenVEX documents under "vex"`,
			func(n int) []testserver.File {
				files := make([]testserver.File, n)
				for i := range files {
					files[i] = testserver.File{Name: fmt.Sprintf("vex/%d.json", i), Body: vexTestEmpty}
				}
				files[n-1].Body = `{"@context":"https://openvex.dev/ns"}`
				return files
			}, maxDocuments, "999 documents, 0 statements; skipped 1 document, 0 statements, 0 products",
		},
		{
			"bytes", `the OpenVEX documents under "vex" are larger than 8 MiB`,
			func(n int) []testserver.File {
				return []testserver.File{goodVEXFile, {Name: "vex/big.json", Body: vexTestEmpty + strings.Repeat(" ", n-len(vexTestDoc)-len(vexTestEmpty))}}
			}, maxDocumentBytes, "2 documents, 1 statement",
		},
		{
			"statements", `more than 10,000 statements in the OpenVEX documents under "vex"`,
			func(n int) []testserver.File {
				return []testserver.File{{Name: "vex/all.json", Body: vexTestContext + `,"statements":[` + strings.Repeat("{},", n-1) + `{}]}`}}
			}, maxSourceStatements, "1 document, 0 statements; skipped 0 documents, 10000 statements, 0 products",
		},
		{
			"products and aliases", `more than 100,000 products, subcomponents and aliases in the OpenVEX documents under "vex"`,
			func(n int) []testserver.File {
				body := strings.Replace(vexTestDoc, `"name":`, `"aliases":[`+strings.Repeat(`"",`, n-2)+`""],"name":`, 1)
				return []testserver.File{{Name: "vex/all.json", Body: body}}
			}, maxSourceEntries, "1 document, 1 statement",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			s.publishVEX(t, "over", tt.files(tt.max+1)...)
			s.expectFailure(t, ctx, tt.failure, "")
			g.Expect(s.obj.Status.VEXSource.LastAppliedDigest).To(BeEmpty())
			a := s.publishVEX(t, "exactly", tt.files(tt.max)...)
			s.expectApplied(t, ctx, a, tt.atLimit)
		})
	}
}

func TestScannerConfigReconciler_VEXExhaustedBudgets(t *testing.T) {
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(io.Discard)))
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	// Leave one statement and no entries for the next file. In both failures
	// the parser returns the same error with both remaining counts at zero.
	first := strings.Replace(vexTestDoc, `"name":`, `"aliases":[`+strings.Repeat(`"",`, maxSourceEntries-2)+`""],"name":`, 1)
	first = strings.Replace(first, `"statements":[`, `"statements":[`+strings.Repeat("{},", maxSourceStatements-2), 1)
	for _, tt := range []struct{ last, sentence string }{
		{vexTestDoc, `more than 100,000 products, subcomponents and aliases in the OpenVEX documents under "vex"`},
		{vexTestContext + `,"statements":[{},{}]}`, `more than 10,000 statements in the OpenVEX documents under "vex"`},
	} {
		s.publishVEX(t, "both budgets", testserver.File{Name: "vex/a.json", Body: first}, testserver.File{Name: "vex/b.json", Body: tt.last})
		s.expectFailure(t, ctx, tt.sentence, "")
	}
}

func TestScannerConfigReconciler_VEXLongPaths(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	long := "vex/" + strings.Repeat("a/", 122)
	g.Expect(len(long + "test.json")).To(Equal(257))
	a := s.publishVEX(t, "r1", testserver.File{Name: long + "test.json", Body: vexTestDoc},
		testserver.File{Name: long + "none.json", Body: `{}`}, goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement; skipped 1 document, 0 statements, 0 products")
	g.Expect(s.events.Events).To(Receive(ContainSubstring("document path exceeds 256 characters")))
}

// replaceSourceArtifact updates the artifact of the ExternalArtifact fixture independently of the HTTP server.
func (s *configTest) replaceSourceArtifact(t *testing.T, artifact *meta.Artifact) {
	t.Helper()
	ctx, g := t.Context(), NewWithT(t)
	src := &sourcev1.ExternalArtifact{}
	g.Expect(testClient.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.obj.Spec.VEX.SourceRef.Name}, src)).To(Succeed())
	src.Status.Artifact = artifact
	g.Expect(testClient.Status().Update(ctx, src)).To(Succeed())
}

func TestScannerConfigReconciler_VEXArchiveEntries(t *testing.T) {
	for _, tt := range []struct {
		name     string
		entry    tar.Header
		rejected bool
	}{
		{"symbolic link", tar.Header{Typeflag: tar.TypeSymlink, Name: "vex/sym.json", Linkname: "app.json"}, false},
		{"parent path", tar.Header{Typeflag: tar.TypeReg, Name: "../x"}, true},
		{"hard link", tar.Header{Typeflag: tar.TypeLink, Name: "vex/hard.json", Linkname: goodVEXFile.Name}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			a := s.publishVEX(t, tt.name, goodVEXFile)
			var archive bytes.Buffer
			gz := gzip.NewWriter(&archive)
			tw := tar.NewWriter(gz)
			g.Expect(tw.WriteHeader(&tar.Header{Name: goodVEXFile.Name, Size: int64(len(vexTestDoc)), Mode: 0o600})).To(Succeed())
			_, err := io.WriteString(tw, vexTestDoc)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(tw.WriteHeader(&tt.entry)).To(Succeed())
			g.Expect(tw.Close()).To(Succeed())
			g.Expect(gz.Close()).To(Succeed())
			a.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(archive.Bytes()))
			a.Path = strings.TrimPrefix(a.Digest, "sha256:") + ".tar.gz"
			a.URL, err = artifactServer.URLForFile(a.Path)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(os.WriteFile(filepath.Join(artifactServer.Root(), a.Path), archive.Bytes(), 0o600)).To(Succeed())
			s.replaceSourceArtifact(t, a)
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			if tt.rejected {
				s.expectFailure(t, ctx, "the artifact could not be fetched or unpacked", "")
			} else {
				s.expectApplied(t, ctx, a, "1 document, 1 statement")
				g.Expect(s.VEX.applied.Documents).To(HaveLen(1))
			}
			g.Expect(os.ReadDir(tmp)).To(BeEmpty())
		})
	}
}

type unreadableSource struct {
	client.Reader
	err error
}

func (r unreadableSource) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return r.err
}

func TestScannerConfigReconciler_VEXSourceReadErrors(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	revision := strings.Repeat("t", 128) + "@sha256:" + strings.Repeat("a", 64)
	a := s.publishVEX(t, revision, goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.events.Events).To(Receive(HaveSuffix("applied revision " + revision + ": 1 document, 1 statement")))
	source := s.VEX.source.Load()
	s.replaceSourceArtifact(t, nil)
	s.expectFailure(t, ctx, "the source has no artifact", a.Revision)
	for _, tt := range []struct {
		err      error
		sentence string
	}{
		{apierrors.NewNotFound(sourcev1.GroupVersion.WithResource("externalartifacts").GroupResource(), "policies"), "the source was not found"},
		{&apimeta.NoKindMatchError{GroupKind: schema.GroupKind{Group: sourcev1.GroupVersion.Group, Kind: sourcev1.ExternalArtifactKind}}, "the kind of the source is not installed"},
		{errors.New("private API server detail"), "the source could not be read"},
	} {
		s.APIReader = unreadableSource{Reader: testClient, err: tt.err}
		var log bytes.Buffer
		s.expectFailure(t, ctrl.LoggerInto(ctx, zap.New(zap.WriteTo(&log))), tt.sentence, a.Revision)
		var failures []string
		g.Expect(strings.Split(log.String(), "\n")).To(ContainElement(ContainSubstring(`"msg":"Failed to apply VEX source"`), &failures))
		g.Expect(failures).To(HaveLen(1))
		g.Expect(failures[0]).To(ContainSubstring(`"source":"ExternalArtifact/%s/policies"`, s.Namespace))
		g.Expect(failures[0]).To(ContainSubstring(`"error":%q`, tt.err.Error()))
		g.Expect(s.VEX.source.Load()).To(BeIdenticalTo(source))
		g.Expect(s.obj.Status.VEXSource.LastAppliedDigest).To(Equal(a.Digest))
	}
}

func TestScannerConfigReconciler_VEXRetry(t *testing.T) {
	for _, brokenArchive := range []bool{false, true} {
		t.Run(fmt.Sprintf("broken archive=%t", brokenArchive), func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			a := s.publishVEX(t, "rejected", testserver.File{Name: "vex/unusable.json", Body: `{"@context":"https://openvex.dev/ns"}`})
			sentence := `no usable OpenVEX document under "vex" (1 skipped)`
			if brokenArchive {
				body := []byte("invalid archive")
				a.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(body))
				a.Path = "invalid.tar.gz"
				var err error
				a.URL, err = artifactServer.URLForFile(a.Path)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(os.WriteFile(filepath.Join(artifactServer.Root(), a.Path), body, 0o600)).To(Succeed())
				s.replaceSourceArtifact(t, a)
				sentence = "the artifact could not be fetched or unpacked"
			}
			_, requests := countDownloads(t)
			s.expectFailure(t, ctx, sentence, "")
			g.Expect(s.events.Events).To(Receive(HavePrefix("Warning ArtifactFailed ")))
			before := s.obj.ResourceVersion
			s.expectFailure(t, ctx, sentence, "")
			g.Expect(requests.Load()).To(Equal(int32(2)))
			g.Expect(s.obj.ResourceVersion).To(Equal(before))
			g.Expect(s.events.Events).NotTo(Receive())
		})
	}
}

func TestScannerConfigReconciler_VEXDigestAndRevision(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	s.obj.Spec.VEX.SourceRef.Path = "wrong"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	srv, requests := countDownloads(t)
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "0 documents, 0 statements")
	g.Expect(s.events.Events).To(Receive(HaveSuffix("applied revision first: 0 documents, 0 statements")))
	s.obj.Spec.VEX.SourceRef.Path = "vex/"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(requests.Load()).To(Equal(int32(2)))
	g.Expect(s.events.Events).To(Receive(HavePrefix("Normal ReconciliationSucceeded ")))
	g.Expect(s.VEX.changes).To(Receive())
	a.Revision = "different-label"
	s.replaceSourceArtifact(t, a)
	s.obj.Spec.VEX.SourceRef.Path = "./vex"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	dir := s.VEX.dir
	s.VEX.dir = filepath.Join(dir, "documents.json")
	source := s.VEX.source.Load()
	var log bytes.Buffer
	writeCtx := ctrl.LoggerInto(ctx, zap.New(zap.WriteTo(&log)))
	s.expectApplied(t, writeCtx, a, "1 document, 1 statement")
	g.Expect(log.String()).To(ContainSubstring("Could not update stored VEX revision"))
	log.Reset()
	s.expectApplied(t, writeCtx, a, "1 document, 1 statement")
	g.Expect(log.String()).NotTo(ContainSubstring("Could not update stored VEX revision"))
	s.VEX.dir = dir
	g.Expect(s.VEX.source.Load()).To(BeIdenticalTo(source))
	g.Expect(requests.Load()).To(Equal(int32(2)))
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(s.VEX.changes).NotTo(Receive())
	a = s.publishVEX(t, a.Revision, testserver.File{Name: "vex/other.json", Body: vexTestEmpty})
	s.expectApplied(t, ctx, a, "1 document, 0 statements")
	g.Expect(requests.Load()).To(Equal(int32(3)))
	g.Expect(s.events.Events).To(Receive(HavePrefix("Normal ReconciliationSucceeded ")))
	g.Expect(s.VEX.changes).To(Receive())
	s.publishVEX(t, "broken", testserver.File{Name: "vex/bad.json", Body: vexTestContext + `,"statements":false}`})
	const rejection = `no usable OpenVEX document under "./vex" (1 skipped)`
	s.expectFailure(t, ctx, rejection, a.Revision)
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning ArtifactFailed ")))
	s.replaceSourceArtifact(t, a)
	s.expectApplied(t, ctx, a, "1 document, 0 statements")
	g.Expect(requests.Load()).To(Equal(int32(4)))
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(s.VEX.changes).NotTo(Receive())

	source = s.VEX.source.Load()
	a.Revision = "latest-label"
	s.replaceSourceArtifact(t, a)
	s.expectApplied(t, ctx, a, "1 document, 0 statements")
	g.Expect(s.VEX.source.Load()).To(BeIdenticalTo(source))
	g.Expect(requests.Load()).To(Equal(int32(4)))
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(s.VEX.changes).NotTo(Receive())

	srv.Close()
	g.Expect(testClient.Delete(ctx, &sourcev1.ExternalArtifact{
		Namespace: s.Namespace, Name: s.obj.Spec.VEX.SourceRef.Name})).To(Succeed())
	s = s.restart()
	s.ScannerMonitor.Poll(ctx)
	s.expectFailure(t, ctx, "the source was not found", a.Revision)
	g.Expect(s.obj.Status.VEXSource).To(Equal(&fluxcdv1.VEXSourceStatus{
		LastAppliedRevision: a.Revision, LastAppliedDigest: a.Digest, LastAttemptedRevision: a.Revision,
	}))
	g.Expect(s.VEX.applied.Documents).To(Equal([]documentFile{{Path: "vex/other.json", Data: []byte(vexTestEmpty)}}))
}

func TestScannerConfigReconciler_VEXPathChangedToMissing(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())

	s.obj.Spec.VEX.SourceRef.Path = "wrong"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	s.expectApplied(t, ctx, a, "0 documents, 0 statements")
	g.Expect(s.VEX.changes).To(Receive())
}

func TestScannerConfigReconciler_VEXFailureEvents(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	for i := range 3 {
		s.expectFailure(t, ctx, "the source was not found", "")
		if i == 0 {
			g.Expect(s.events.Events).To(Receive(HavePrefix("Warning ArtifactFailed ")))
		}
		g.Expect(s.events.Events).NotTo(Receive())
	}
	s.obj.Spec.Scan = &fluxcdv1.ScanConfig{Concurrency: new(int32(3))}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	s.expectFailure(t, ctx, "the source was not found", "")
	g.Expect(s.events.Events).NotTo(Receive())
	s.publishVEX(t, "first", goodVEXFile)
	s.replaceSourceArtifact(t, nil)
	s.expectFailure(t, ctx, "the source has no artifact", "")
	g.Expect(s.events.Events).To(Receive(Equal("Warning ArtifactFailed " + conditions.GetMessage(s.obj, fluxcdv1.VEXSourceReadyCondition))))
}

func TestScannerConfigReconciler_VEXStatusPatchRetry(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	a := s.publishVEX(t, "first", goodVEXFile)
	_, requests := countDownloads(t)
	patchErr := errors.New("status writer unavailable")
	s.Client = &failingWriter{Client: testClient, err: patchErr}
	result, err := s.reconcile(ctx)
	g.Expect(result.IsZero()).To(BeTrue())
	g.Expect(err).To(MatchError(patchErr))
	s.refresh(ctx, g)
	g.Expect(s.obj.Status.VEXSource).To(BeNil())
	g.Expect(s.events.Events).To(Receive(HavePrefix("Normal ReconciliationSucceeded ")))
	g.Expect(s.VEX.changes).To(Receive())
	s.Client = testClient
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(requests.Load()).To(Equal(int32(1)))
	g.Expect(s.events.Events).NotTo(Receive())
	g.Expect(s.VEX.changes).NotTo(Receive())
}

func TestVEXStore_WriteStateDirectory(t *testing.T) {
	for _, tt := range []struct {
		name string
		mode os.FileMode
	}{
		{"empty state", 0o700},
		{"parent sync fails", 0o300},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.mode == 0o300 && os.Geteuid() == 0 {
				t.Skip("root can open the state directory without read permission")
			}
			g := NewWithT(t)
			state := t.TempDir()
			store := NewVEXStore(state)
			g.Expect(os.Chmod(state, tt.mode)).To(Succeed())
			t.Cleanup(func() { g.Expect(os.Chmod(state, 0o700)).To(Succeed()) })
			var log bytes.Buffer
			ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
			for _, revision := range []string{"first", "second"} {
				record := &storedDocuments{Version: 1, Revision: revision}
				g.Expect(store.write(ctx, record)).To(Succeed())
				data, err := os.ReadFile(filepath.Join(state, "vex", "documents.json"))
				g.Expect(err).NotTo(HaveOccurred())
				var stored storedDocuments
				g.Expect(json.Unmarshal(data, &stored)).To(Succeed())
				g.Expect(stored).To(Equal(*record))
				if tt.mode == 0o300 && revision == "first" {
					g.Expect(log.String()).To(ContainSubstring("Could not sync VEX directory after storing documents"))
					log.Reset()
				} else {
					g.Expect(log.String()).To(BeEmpty())
				}
			}
		})
	}
}

func TestScannerConfigReconciler_VEXStoreFailure(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	a := s.publishVEX(t, "first", goodVEXFile)
	_, count := countDownloads(t)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	g.Expect(s.VEX.changes).To(Receive())
	saved := s.VEX.dir
	file := filepath.Join(saved, "documents.json")
	data, err := os.ReadFile(file)
	g.Expect(err).NotTo(HaveOccurred())
	source := s.VEX.source.Load()
	s.VEX.dir = file
	next := s.publishVEX(t, "second", testserver.File{Name: "vex/empty.json", Body: vexTestEmpty})
	s.expectFailure(t, ctx, "the documents could not be stored", a.Revision)
	g.Expect(s.VEX.source.Load()).To(BeIdenticalTo(source))
	g.Expect(s.VEX.changes).NotTo(Receive())
	g.Expect(s.obj.Status.VEXSource.LastAppliedDigest).To(Equal(a.Digest))
	g.Expect(os.ReadFile(file)).To(Equal(data))
	s.VEX.dir = saved
	s.expectApplied(t, ctx, next, "1 document, 0 statements")
	g.Expect(s.VEX.changes).To(Receive())
	g.Expect(count.Load()).To(Equal(int32(3)))
}

func TestScannerConfigReconciler_VEXStoredFile(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	s.obj.Spec.VEX.SourceRef.Path = "./vex/"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	files := []testserver.File{
		{Name: "vex/a/a.json", Body: "  " + vexTestEmpty + "\n"},
		{Name: "vex/a-.json", Body: " \n" + `{"@context":"https://openvex.dev/ns"}`},
		{Name: "vex/ignored.json", Body: "{}"},
	}
	a := s.publishVEX(t, "first", files...)
	s.expectApplied(t, ctx, a, "1 document, 0 statements; skipped 1 document, 0 statements, 0 products")
	name := filepath.Join(s.VEX.dir, "documents.json")
	st, err := os.Stat(s.VEX.dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(st.Mode().Perm()).To(Equal(os.FileMode(0o700)))
	st, err = os.Stat(name)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(st.Mode().Perm()).To(Equal(os.FileMode(0o600)))
	data, err := os.ReadFile(name)
	g.Expect(err).NotTo(HaveOccurred())
	want, err := json.Marshal(map[string]any{"version": 1, "kind": sourcev1.ExternalArtifactKind, "name": "policies", "path": "vex",
		"revision": a.Revision, "digest": a.Digest, "documents": []map[string]any{
			{"path": files[1].Name, "data": []byte(files[1].Body)}, {"path": files[0].Name, "data": []byte(files[0].Body)},
		}})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(data).To(MatchJSON(want))

	_, requests := countDownloads(t)
	g.Expect(os.Rename(name, name+".tmp")).To(Succeed())
	s = s.restart()
	s.ScannerMonitor.Poll(ctx)
	s.expectApplied(t, ctx, a, "1 document, 0 statements; skipped 1 document, 0 statements, 0 products")
	g.Expect(requests.Load()).To(Equal(int32(1)))
	g.Expect(name + ".tmp").NotTo(BeAnExistingFile())
	g.Expect(os.ReadFile(name)).To(MatchJSON(want))
	g.Expect(os.WriteFile(name, []byte("{"), 0o600)).To(Succeed())
	s = s.restart()
	s.ScannerMonitor.Poll(ctx)
	s.expectApplied(t, ctx, a, "1 document, 0 statements; skipped 1 document, 0 statements, 0 products")
	g.Expect(requests.Load()).To(Equal(int32(2)))
}

func TestScannerConfigReconciler_VEXUnusableStoredFile(t *testing.T) {
	for _, tt := range []struct {
		name    string
		edit    func(*storedDocuments)
		removed bool
	}{
		{"other reference", func(s *storedDocuments) { s.Name = "other" }, true},
		{"other version", func(s *storedDocuments) { s.Version++ }, false},
		{"missing reference", func(s *storedDocuments) { s.Kind = "" }, false},
		{"all documents skipped", func(s *storedDocuments) {
			s.Documents = []documentFile{{Path: "vex/old.json", Data: []byte(`{"@context":"https://openvex.dev/ns"}`)}}
		}, false},
		{"over budget", func(s *storedDocuments) {
			s.Documents = []documentFile{{Path: "vex/doc.json", Data: []byte(vexTestContext + `,"statements":[` + strings.Repeat("{},", maxSourceStatements) + `{}]}`)}}
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			a := s.publishVEX(t, "once applied", goodVEXFile)
			s.expectApplied(t, ctx, a, "1 document, 1 statement")
			invalid := *s.VEX.applied
			tt.edit(&invalid)
			g.Expect(s.VEX.write(ctx, &invalid)).To(Succeed())
			s = s.restart()
			s.ScannerMonitor.Poll(ctx)
			s.replaceSourceArtifact(t, nil)
			s.expectFailure(t, ctx, "the source has no artifact", "")
			g.Expect(s.obj.Status.VEXSource).To(BeNil())
			g.Expect(s.VEX.source.Load()).To(BeNil())
			if tt.removed {
				_, err := os.Stat(filepath.Join(s.VEX.dir, "documents.json"))
				g.Expect(errors.Is(err, os.ErrNotExist)).To(BeTrue())
			}
			g.Expect(s.VEX.changes).NotTo(Receive())

			_, requests := countDownloads(t)
			s.replaceSourceArtifact(t, a)
			s.expectApplied(t, ctx, a, "1 document, 1 statement")
			g.Expect(requests.Load()).To(Equal(int32(1)))
		})
	}
}

func TestScannerConfigReconciler_VEXFetchAfterScannerRestart(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t, fake.WithoutConfig())
	s := newConfigTest(tc)
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	a := s.publishVEX(t, "first", goodVEXFile)
	s.expectApplied(t, ctx, a, "1 document, 1 statement")
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	s.publishVEX(t, "second", testserver.File{Name: "vex/empty.json", Body: vexTestEmpty})
	appliedDigest := s.last.Digest
	var configured atomic.Bool
	sourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, err := tc.scanner.Client.Status(r.Context())
		configured.Store(err == nil && status.Configured && status.ConfigDigest == appliedDigest)
		http.NotFound(w, r)
	}))
	s.expectFailure(t, ctx, "the artifact was not found on the server", a.Revision)
	g.Expect(configured.Load()).To(BeTrue())
}

func TestScannerConfigReconciler_VEXSkipLogLimit(t *testing.T) {
	g := NewWithT(t)
	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	files := []testserver.File{
		{Name: "vex/b.json", Body: vexTestContext + `,"statements":[` + strings.Repeat("{},", 69) + `{}]}`},
		{Name: "vex/a.json", Body: vexTestContext + `,"statements":[` + strings.Repeat("{},", 59) + `{}]}`},
	}
	a := s.publishVEX(t, "mixed", files...)
	s.expectApplied(t, ctx, a, "2 documents, 0 statements; skipped 0 documents, 130 statements, 0 products")
	g.Expect(strings.Count(log.String(), "Skipped VEX content")).To(Equal(100))
	g.Expect(strings.Count(log.String(), "Further VEX skips omitted")).To(Equal(1))
	g.Expect(log.String()).To(MatchRegexp(`"count"\s*:\s*30`))
	var msg string
	g.Expect(s.events.Events).To(Receive(&msg))
	g.Expect(msg).To(HavePrefix("Warning VEXSkipped "))
	g.Expect(strings.Count(msg, `"vex/a.json"`)).To(Equal(5))
	g.Expect(msg).NotTo(ContainSubstring("vex/b.json"))
	g.Expect(s.VEX.counts.first).To(HaveLen(100))
}

func TestScannerConfigReconciler_VEXRetryLogs(t *testing.T) {
	g := NewWithT(t)
	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), debugLogger(&log))
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	const skippedFiles = maxLoggedSkips + 1
	files := make([]testserver.File, 1, 1+skippedFiles)
	files[0] = testserver.File{Name: "vex/large.json", Body: strings.Repeat(" ", maxDocumentBytes+1)}
	for i := range skippedFiles {
		files = append(files, testserver.File{Name: fmt.Sprintf("vex/%03d.json", i), Body: `{"@context":"https://openvex.dev/ns"}`})
	}
	a := s.publishVEX(t, "first", files...)
	var available atomic.Bool
	artifacts := http.FileServer(http.Dir(artifactServer.Root()))
	sourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !available.Load() {
			http.NotFound(w, req)
			return
		}
		artifacts.ServeHTTP(w, req)
	}))
	s.expectFailure(t, t.Context(), "the artifact was not found on the server", "")
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning ArtifactFailed ")))
	available.Store(true)

	check := func(skipLevel, failureLevel string) {
		t.Helper()
		s.expectFailure(t, ctx, `no usable OpenVEX document under "vex" (101 skipped)`, "")
		entries := readLog(t, &log)
		for _, msg := range []string{"Skipped VEX content", "Further VEX skips omitted", "VEX candidate exceeds the file size limit"} {
			var skips []map[string]any
			g.Expect(entries).To(ContainElement(HaveKeyWithValue("msg", msg), &skips))
			for _, entry := range skips {
				g.Expect(entry).To(HaveKeyWithValue("level", skipLevel))
				g.Expect(entry).To(HaveKeyWithValue("digest", a.Digest))
			}
		}
		g.Expect(entries).To(ContainElement(SatisfyAll(HaveKeyWithValue("msg", "Failed to apply VEX source"),
			HaveKeyWithValue("level", failureLevel), HaveKey("error"))))
	}
	check("info", "error")
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning ArtifactFailed ")))

	a.Revision = "second"
	s.replaceSourceArtifact(t, a)
	check("debug", "debug")
	g.Expect(s.events.Events).NotTo(Receive())

	// New contents can give the same failure message.
	files[1].Body += "\n"
	a = s.publishVEX(t, a.Revision, files...)
	check("info", "debug")
	g.Expect(s.events.Events).NotTo(Receive())
}

func TestScannerConfigReconciler_VEXFailureLogAfterRestart(t *testing.T) {
	g := NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createVEX(t, sourcev1.ExternalArtifactKind)
	const failure = "the source was not found"
	s.expectFailure(t, t.Context(), failure, "")
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning ArtifactFailed ")))

	s = s.restart()
	s.ScannerMonitor.Poll(t.Context())
	for _, level := range []string{"error", "debug"} {
		var log bytes.Buffer
		s.expectFailure(t, ctrl.LoggerInto(t.Context(), debugLogger(&log)), failure, "")
		var failures []map[string]any
		g.Expect(readLog(t, &log)).To(ContainElement(HaveKeyWithValue("msg", "Failed to apply VEX source"), &failures))
		g.Expect(failures).To(ConsistOf(HaveKeyWithValue("level", level)))
		g.Expect(s.events.Events).NotTo(Receive())
	}
}

func TestScannerConfigReconciler_VEXPathFilter(t *testing.T) {
	for _, tt := range []struct {
		path string
		want []string
	}{
		{"vex", []string{"vex/a.json", "vex/sub/b.json"}},
		{"./vex", []string{"vex/a.json", "vex/sub/b.json"}},
		{"vex/", []string{"vex/a.json", "vex/sub/b.json"}},
		{".", []string{"a.json", "vex/a.json", "vex/sub/b.json", "vex2/a.json"}},
		{"./", []string{"a.json", "vex/a.json", "vex/sub/b.json", "vex2/a.json"}},
		{"", []string{"a.json", "vex/a.json", "vex/sub/b.json", "vex2/a.json"}},
		{"vex/a.json", []string{"vex/a.json"}},
	} {
		t.Run(fmt.Sprintf("%q", tt.path), func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.createVEX(t, sourcev1.ExternalArtifactKind)
			s.obj.Spec.VEX.SourceRef.Path = tt.path
			g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
			names := []string{"vex2/a.json", "./vex/sub/b.json", "vex/c.txt", "./vex/a.json", "a.json"}
			files := make([]testserver.File, len(names))
			for i, name := range names {
				files[i] = testserver.File{Name: name, Body: vexTestEmpty}
			}
			a := s.publishVEX(t, "first", files...)
			s.expectApplied(t, ctx, a, itemCount(len(tt.want), "document")+", 0 statements")
			paths := make([]string, len(s.VEX.applied.Documents))
			for i, f := range s.VEX.applied.Documents {
				paths[i] = f.Path
			}
			g.Expect(paths).To(Equal(tt.want))
		})
	}
}
