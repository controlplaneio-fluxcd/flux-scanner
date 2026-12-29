// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// configTest shares the scanner and Jobs with the VulnerabilityScan controller.
type configTest struct {
	*ScannerConfigReconciler
	obj    *fluxcdv1.ScannerConfig
	events *record.FakeRecorder
}

func newConfigTest(tc *testController) *configTest {
	tc.Jobs.options.sbomJobSettings = sbomJobSettings{}
	events := record.NewFakeRecorder(20)
	return &configTest{
		ScannerConfigReconciler: &ScannerConfigReconciler{
			Client: testClient, APIReader: testClient, EventRecorder: events, Namespace: tc.namespace,
			ScannerMonitor: tc.ScannerMonitor, Jobs: tc.Jobs,
		},
		obj:    &fluxcdv1.ScannerConfig{Name: fluxcdv1.ScannerConfigName, Namespace: tc.namespace},
		events: events,
	}
}

func (s *configTest) reconcile(ctx context.Context) (ctrl.Result, error) {
	return s.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s.obj)})
}

func (s *configTest) refresh(ctx context.Context, g *WithT) {
	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(s.obj), s.obj)).To(Succeed())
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
	g.Expect(conditions.IsFalse(scan.obj, meta.ReadyCondition)).To(BeTrue())
	g.Expect(conditions.GetReason(scan.obj, meta.ReadyCondition)).To(Equal(fluxcdv1.ScannerNotReadyReason))
	g.Expect(conditions.GetMessage(scan.obj, meta.ReadyCondition)).To(Equal("Scanning cannot run: the scanner is not configured"))
	g.Expect(jobImages(ctx, g, scan.namespace)).To(BeEmpty())
	g.Expect(puts).NotTo(Receive())
	g.Expect(sc.Status(ctx)).To(HaveField("Configured", false))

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
}

func TestScannerConfigReconciler_ControllerRestart(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	scan := newScanTest(ctx, t, g)
	s := newConfigTest(scan.testController)
	scan.reconcile(ctx, g, scan.obj)
	g.Expect(conditions.GetMessage(scan.obj, meta.ReadyCondition)).To(Equal("Scanning cannot run: the scanner is not configured"))
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(s.Jobs.jobChanges).To(Receive())
	g.Expect(s.Jobs.requestsForJobSettings(ctx, struct{}{})).To(ConsistOf(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(scan.obj)}))
	scan.reconcile(ctx, g, scan.obj)
	g.Expect(conditions.IsReady(scan.obj)).To(BeTrue())

	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(s.obj.Status.Engine).NotTo(BeNil())
	g.Expect(s.obj.Status.Database).NotTo(BeNil())
	version := s.obj.ResourceVersion
	s.ScannerMonitor = NewScannerMonitor(scan.scanner.Client, 0)
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{}))
	s.refresh(ctx, g)
	g.Expect(s.obj.ResourceVersion).To(Equal(version))
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.ScannerMonitor.ConfigChanges()).To(Receive())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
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
	s.obj.Spec.Registry = &fluxcdv1.RegistryConfig{Provider: "aws"}
	s.obj.Annotations[meta.ReconcileRequestAnnotation] = "pending"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	expectInvalid := func() {
		t.Helper()
		result, err := s.reconcile(ctx)
		g.Expect(err).To(MatchError(reconcile.TerminalError(nil)))
		g.Expect(result.IsZero()).To(BeTrue())
		s.refresh(ctx, g)
		g.Expect(conditions.IsStalled(s.obj)).To(BeTrue())
		g.Expect(conditions.IsFalse(s.obj, meta.ReadyCondition)).To(BeTrue())
		g.Expect(conditions.GetReason(s.obj, meta.ReadyCondition)).To(Equal(fluxcdv1.InvalidSpecReason))
		g.Expect(conditions.Has(s.obj, meta.ReconcilingCondition)).To(BeFalse())
		g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal("accepted"))
		g.Expect(tc.Jobs.options.Provider).To(Equal("generic"))
		g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", accepted))
	}
	expectInvalid()
	g.Expect(s.events.Events).To(Receive(HavePrefix("Warning InvalidSpec ")))
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	expectInvalid()

	s.obj.Spec.Database = nil
	s.obj.Spec.Scan.Concurrency = new(int32(3))
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	tc.scanner.Engine.FailConfigure(errors.New("private refusal detail"))
	s.ScannerMonitor.Poll(ctx)
	expectInvalid()
	g.Expect(conditions.GetMessage(s.obj, meta.ReadyCondition)).To(Equal("the scanner refused the configuration"))
	g.Expect(s.events.Events).To(Receive(Equal("Warning InvalidSpec the scanner refused the configuration")))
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
	cert := &corev1.Secret{Name: "mirror", Namespace: s.Namespace, Data: map[string][]byte{"ca.crt": []byte(sensitive)}}
	g.Expect(testClient.Create(ctx, cert)).To(Succeed())
	_ = expectRetry()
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
	cert.Data = map[string][]byte{"ca.crt": ca, "tls.crt": ca, "tls.key": key}
	g.Expect(testClient.Update(ctx, cert)).To(Succeed())
	proxy := &corev1.Secret{Name: "proxy", Namespace: s.Namespace, Data: map[string][]byte{
		"address": []byte("%" + sensitive), "username": []byte("user"), "password": []byte(sensitive),
	}}
	g.Expect(testClient.Create(ctx, proxy)).To(Succeed())
	_ = expectRetry()
	proxy.Data["address"] = []byte("http://proxy.example:3128")
	proxy.Data["noProxy"] = []byte("https://" + sensitive)
	g.Expect(testClient.Update(ctx, proxy)).To(Succeed())
	_ = expectRetry()
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("Configured", false))

	proxy.Data["noProxy"] = []byte(".svc")
	g.Expect(testClient.Update(ctx, proxy)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(conditions.IsReady(s.obj)).To(BeTrue())
	g.Expect(s.obj.Status.LastHandledReconcileAt).To(Equal("check-mirror"))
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

	tc.scanner.Engine.FakeDatabase().FailLatest(errors.New("proxy.example: 407 refused " + tc.scanner.Engine.Config().Proxy.Password))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	tc.ScannerMonitor.Poll(ctx)
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	s.refresh(ctx, g)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(ContainSubstring("proxy.example: 407 refused"))
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).NotTo(ContainSubstring(sensitive))
	tc.scanner.Engine.FakeDatabase().FailLatest(nil)

	s.obj.Annotations[meta.ReconcileRequestAnnotation] = "retry-mirror"
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(testClient.Delete(ctx, proxy)).To(Succeed())
	tc.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	_ = expectRetry()
	g.Expect(tc.scanner.Client.Status(ctx)).To(HaveField("ConfigDigest", s.last.Digest))
	g.Expect(log.String()).NotTo(ContainSubstring(sensitive))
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
	s.obj.Spec.SBOM.Job = &fluxcdv1.SBOMJobConfig{
		MemoryLimit: new(resource.MustParse("4Gi")), TempLimit: new(resource.MustParse("24Gi")),
		Timeout: &metav1.Duration{Duration: 20 * time.Minute},
	}
	s.obj.Spec.Registry = &fluxcdv1.RegistryConfig{
		Provider: "azure", CertSecretRef: &meta.LocalObjectReference{Name: "private-ca"},
		ProxySecretRef: &meta.LocalObjectReference{Name: "egress"},
	}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	g.Expect(s.reconcile(ctx)).To(HaveField("RequeueAfter", 10*time.Minute))
	g.Expect(jobImages(ctx, g, s.Namespace)).To(ConsistOf(references(images[1:]...)))
	g.Expect(getSBOMJob(ctx, g, s.Namespace, images[1].key).Spec).To(Equal(running.Spec))
	g.Expect(request(ctx, g, s.Jobs, images[0]).RetryAfter).To(Equal(minRetryDelay))
	g.Expect(s.Jobs.jobChanges).To(Receive())
	g.Expect(s.Jobs.requestsForJobSettings(ctx, struct{}{})).To(ConsistOf(reconcile.Request{NamespacedName: scan}))
	for _, image := range images[2:] {
		job := getSBOMJob(ctx, g, s.Namespace, image.key)
		g.Expect(adoptedJobSettings(job).sameJob(s.Jobs.currentOptions().sbomJobSettings)).To(BeTrue())
		pod := job.Spec.Template.Spec
		g.Expect(pod.Volumes).To(HaveLen(3))
		g.Expect(pod.Volumes[0].EmptyDir.SizeLimit.String()).To(Equal("24Gi"))
		g.Expect(pod.ActiveDeadlineSeconds).To(HaveValue(Equal(int64(1200))))
		c := pod.Containers[0]
		g.Expect(c.Args).To(ContainElements("--provider=azure", "--registry-cert-dir=/registry-cert", "--registry-proxy-dir=/registry-proxy"))
		g.Expect(c.Resources.Limits.Memory().String()).To(Equal("4Gi"))
		for i, name := range []string{"private-ca", "egress"} {
			volume := pod.Volumes[i+1]
			g.Expect(volume.Secret.SecretName).To(Equal(name))
			g.Expect(volume.Secret.Optional).To(HaveValue(BeTrue()))
			g.Expect(c.VolumeMounts).To(ContainElement(corev1.VolumeMount{Name: volume.Name, ReadOnly: true, MountPath: "/" + volume.Name}))
		}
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
}

func TestScannerConfigReconciler_ScannerConditions(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	var available atomic.Int64
	available.Store(20 << 30)
	tc := newTestController(t, fake.WithJavaIndex(), fake.WithoutDatabase(), fake.WithServerOptions(func(o *server.Options) {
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
	tc.scanner.Engine.FakeJavaIndex().FailLatest(nil)
	g.Expect(tc.scanner.Engine.PublishJavaIndex("java-1", built, nil)).To(Succeed())
	tc.scanner.Update()
	check("Succeeded", true)
	g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeFalse())

	tc.scanner.Engine.FakeDatabase().FailLatest(errors.New("mirror unavailable"))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	available.Store(0)
	check("Succeeded", true)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(HavePrefix("vulnerability database: "))
	g.Expect(conditions.GetReason(s.obj, fluxcdv1.DiskPressureCondition)).To(Equal("VolumeFull"))
	tc.scanner.Clock.Advance(fluxcdv1.DefaultDatabaseMaxAge + time.Minute)
	check("DatabaseTooOld", true)
	g.Expect(conditions.GetMessage(s.obj, fluxcdv1.DatabaseReadyCondition)).To(ContainSubstring(built.UTC().Format(time.RFC3339)))
	available.Store(20 << 30)
	check("DatabaseTooOld", true)
	g.Expect(conditions.Has(s.obj, fluxcdv1.DiskPressureCondition)).To(BeFalse())
	s.ScannerMonitor.Scanner = unreachableScanner(g)
	check(fluxcdv1.ScannerNotReadyReason, false)
	g.Expect(conditions.IsUnknown(s.obj, fluxcdv1.DatabaseReadyCondition)).To(BeTrue())
	g.Expect(conditions.Has(s.obj, fluxcdv1.DatabaseFetchFailedCondition)).To(BeFalse())
	g.Expect(conditions.GetReason(s.obj, meta.ReconcilingCondition)).To(Equal(meta.ProgressingWithRetryReason))
}
