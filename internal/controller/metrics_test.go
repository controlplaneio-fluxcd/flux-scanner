// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/fluxcd/pkg/testserver"
	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
)

type gaugeSample struct {
	name   string
	labels prometheus.Labels
	value  float64
}

func testMetrics(jobs *SBOMJobs) *prometheus.Registry {
	reg := prometheus.NewPedanticRegistry()
	MustRegisterMetrics(reg, jobs)
	return reg
}

// gatherGauges selects only this test's namespace, or just the controller-wide gauges for an empty namespace.
func gatherGauges(t *testing.T, reg prometheus.Gatherer, namespace string) []gaugeSample {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var samples []gaugeSample
	for _, f := range families {
		for _, m := range f.Metric {
			labels := prometheus.Labels{}
			for _, l := range m.Label {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["exported_namespace"] == namespace {
				if m.Gauge == nil {
					t.Fatalf("%s is not a gauge", f.GetName())
				}
				samples = append(samples, gaugeSample{f.GetName(), labels, m.Gauge.GetValue()})
			}
		}
	}
	return samples
}

func TestMetricsVulnerabilityScan(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newScanTest(ctx, t, g)
	obj := s.obj
	reg := testMetrics(s.Jobs)
	samples := func() []gaugeSample { return gatherGauges(t, reg, obj.Namespace) }
	base := prometheus.Labels{"kind": "VulnerabilityScan", "name": obj.Name, "exported_namespace": obj.Namespace}
	info := func(ready, reason, suspended string) gaugeSample {
		labels := maps.Clone(base)
		labels["uid"], labels["ready"], labels["reason"], labels["suspended"] = string(obj.UID), ready, reason, suspended
		return gaugeSample{"flux_vulnerabilityscan_info", labels, 1}
	}
	byState := func(state string, value float64) gaugeSample {
		labels := maps.Clone(base)
		labels["state"] = state
		return gaugeSample{"flux_vulnerabilityscan_images", labels, value}
	}
	bySeverity := func(severity string, value float64) gaugeSample {
		labels := maps.Clone(base)
		labels["severity"] = severity
		return gaugeSample{"flux_vulnerabilityscan_findings", labels, value}
	}
	g.Expect(samples()).To(ConsistOf(info("Unknown", meta.ProgressingReason, "False")))

	image := newTestImages(1)[0]
	s.run(ctx, g, obj, "app", image)
	s.scanner.Upload(image.reference, testPlatform)
	s.reconcile(ctx, g, obj)
	coverage := []gaugeSample{byState("scanned", 1), byState("failed", 0), byState("unsupported", 0)}
	stored := append(coverage,
		info("True", meta.ReconciliationSucceededReason, "False"),
		bySeverity("critical", 1), bySeverity("high", 1), bySeverity("medium", 0), bySeverity("low", 1), bySeverity("unknown", 0),
		gaugeSample{"flux_vulnerabilityscan_findings_fixable", base, 1},
		gaugeSample{"flux_vulnerabilityscan_findings_known_exploited", base, 1},
		gaugeSample{"flux_vulnerabilityscan_findings_suppressed", base, 0},
		gaugeSample{"flux_vulnerabilityscan_findings_accepted", base, 0})
	g.Expect(samples()).To(ConsistOf(stored))

	engine := s.scanner.Engine.Info()
	engine.KnownExploited = false
	s.scanner.Engine.SetInfo(engine)
	s.scanner.Restart()
	s.ScannerMonitor.Poll(ctx)
	obj.Spec.Severities = []fluxcdv1.Severity{fluxcdv1.SeverityHigh}
	g.Expect(testClient.Update(ctx, obj)).To(Succeed())
	key := client.ObjectKeyFromObject(obj)
	deleteScanMetrics(key)
	g.Expect(samples()).To(BeEmpty())
	patchErr := errors.New("status patch failed")
	s.Client = &failingWriter{Client: testClient, err: patchErr}
	_, err := s.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	g.Expect(err).To(MatchError(patchErr))
	g.Expect(samples()).To(ConsistOf(stored))
	s.Client = testClient
	s.reconcile(ctx, g, obj)
	counts := append(coverage, bySeverity("high", 1),
		gaugeSample{"flux_vulnerabilityscan_findings_fixable", base, 0},
		gaugeSample{"flux_vulnerabilityscan_findings_suppressed", base, 0},
		gaugeSample{"flux_vulnerabilityscan_findings_accepted", base, 0})
	g.Expect(samples()).To(ConsistOf(append(counts, info("True", meta.ReconciliationSucceededReason, "False"))))

	// Suspending keeps the high-only status while the spec selects critical.
	obj.Spec.Severities = []fluxcdv1.Severity{fluxcdv1.SeverityCritical}
	obj.Annotations = map[string]string{fluxcdv1.ReconcileAnnotation: fluxcdv1.DisabledValue}
	g.Expect(testClient.Update(ctx, obj)).To(Succeed())
	s.reconcile(ctx, g, obj)
	g.Expect(samples()).To(ConsistOf(append(counts, info("True", meta.ReconciliationSucceededReason, "True"))))

	obj.Status.Coverage = &fluxcdv1.Coverage{Scanned: 1, Failed: 2, Unsupported: 3}
	obj.Status.Findings = &fluxcdv1.Findings{
		Critical: &fluxcdv1.SeverityFindings{Count: 4, LatestPublished: new(metav1.Now())},
		High:     &fluxcdv1.SeverityFindings{Count: 5},
		Medium:   &fluxcdv1.SeverityFindings{Count: 6},
		Low:      &fluxcdv1.SeverityFindings{Count: 7},
		Unknown:  &fluxcdv1.SeverityFindings{Count: 8},
		Fixable:  9, KnownExploited: new(10), Suppressed: 11, Accepted: 12,
	}
	g.Expect(testClient.Status().Update(ctx, obj)).To(Succeed())
	s.reconcile(ctx, g, obj)
	g.Expect(samples()).To(ConsistOf(
		info("True", meta.ReconciliationSucceededReason, "True"),
		byState("scanned", 1), byState("failed", 2), byState("unsupported", 3),
		bySeverity("critical", 4), bySeverity("high", 5), bySeverity("medium", 6), bySeverity("low", 7), bySeverity("unknown", 8),
		gaugeSample{"flux_vulnerabilityscan_findings_fixable", base, 9},
		gaugeSample{"flux_vulnerabilityscan_findings_known_exploited", base, 10},
		gaugeSample{"flux_vulnerabilityscan_findings_suppressed", base, 11},
		gaugeSample{"flux_vulnerabilityscan_findings_accepted", base, 12},
	))

	sibling := s.addScan(ctx, g)
	s.reconcile(ctx, g, sibling)
	other := gatherGauges(t, reg, sibling.Namespace)
	g.Expect(other).NotTo(BeEmpty())
	g.Expect(testClient.Delete(ctx, obj)).To(Succeed())
	_, err = s.Reconcile(ctx, reconcile.Request{NamespacedName: key})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(samples()).To(BeEmpty())
	g.Expect(gatherGauges(t, reg, sibling.Namespace)).To(ConsistOf(other))

	// A forced deletion bypasses the scan finalizer.
	sibling.Finalizers = nil
	g.Expect(testClient.Update(ctx, sibling)).To(Succeed())
	g.Expect(testClient.Delete(ctx, sibling)).To(Succeed())
	_, err = s.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sibling)})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(gatherGauges(t, reg, sibling.Namespace)).To(BeEmpty())
}

func TestMetricsScannerConfig(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	s := newConfigTest(tc).restart()
	reg := testMetrics(s.Jobs)
	samples := func() []gaugeSample { return gatherGauges(t, reg, s.Namespace) }
	g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
	_, err := s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	info := gaugeSample{"flux_scannerconfig_info", prometheus.Labels{
		"kind": "ScannerConfig", "name": s.obj.Name, "exported_namespace": s.Namespace, "uid": string(s.obj.UID),
		"suspended": "False", "ready": "Unknown", "reason": "", "engine": "",
		"database_ready": "Unknown", "database_fetch_failed": "False", "disk_pressure": "False",
		"vex_source_ready": "Unknown", "accepted_risks_source_ready": "Unknown",
	}, 1}
	g.Expect(samples()).To(ConsistOf(info))

	conditions.MarkTrue(s.obj, fluxcdv1.DiskPressureCondition, scanner.ReasonVolumeFull, "Volume full")
	g.Expect(testClient.Status().Update(ctx, s.obj)).To(Succeed())
	_, err = s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	info.labels["disk_pressure"] = "True"
	g.Expect(samples()).To(ConsistOf(info))

	tc.scanner.Engine.FakeDatabase().FailLatest(errors.New("mirror unavailable"))
	g.Expect(tc.scanner.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	s.ScannerMonitor.Poll(ctx)
	_, err = s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	info.labels["engine"], info.labels["database_ready"] = "fake", "True"
	info.labels["ready"], info.labels["reason"] = "True", meta.ReconciliationSucceededReason
	info.labels["disk_pressure"], info.labels["database_fetch_failed"] = "False", "True"
	g.Expect(samples()).To(ConsistOf(info))

	s.refresh(ctx, g)
	s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{Kind: "GitRepository", Name: "missing"}}
	s.obj.Spec.AcceptedRisks = &fluxcdv1.AcceptedRisksConfig{SourceRef: &fluxcdv1.DocumentSourceReference{Kind: "GitRepository", Name: "risks"}}
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	configInfo.series.Delete(client.ObjectKeyFromObject(s.obj))
	g.Expect(samples()).To(BeEmpty())
	patchErr := errors.New("status patch failed")
	s.Client = &failingWriter{Client: testClient, err: patchErr}
	_, err = s.reconcile(ctx)
	g.Expect(err).To(MatchError(patchErr))
	g.Expect(samples()).To(ConsistOf(info))
	s.Client = testClient
	_, err = s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	info.labels["vex_source_ready"], info.labels["accepted_risks_source_ready"] = "False", "False"
	g.Expect(samples()).To(ConsistOf(info))

	s.publishRisks(t, "r1", testserver.File{Name: "risks.json", Body: riskDoc})
	_, err = s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	info.labels["accepted_risks_source_ready"] = "True"
	g.Expect(samples()).To(ConsistOf(info))

	g.Expect(testClient.Delete(ctx, s.obj)).To(Succeed())
	_, err = s.reconcile(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(samples()).To(BeEmpty())
}

func TestMetricsScannerPoll(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	responses := make(chan scanner.Status, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case status := <-responses:
			_ = json.NewEncoder(w).Encode(status)
		default:
			t.Error("unexpected scanner request between polls")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	sc, err := scannerclient.New(srv.URL, nil)
	g.Expect(err).NotTo(HaveOccurred())
	monitor := NewScannerMonitor(unreachableScanner(g), 0)
	reg := testMetrics(NewSBOMJobs(nil, nil, nil, monitor, SBOMJobOptions{}))
	values := func() map[string]float64 {
		result := map[string]float64{}
		for _, sample := range gatherGauges(t, reg, "") {
			g.Expect(sample.labels).To(BeEmpty())
			result[sample.name] = sample.value
		}
		return result
	}
	jobs := map[string]float64{"flux_scanner_sbom_jobs_queued": 0, "flux_scanner_sbom_jobs_running": 0}
	g.Expect(values()).To(Equal(jobs))
	monitor.Poll(ctx)
	g.Expect(values()).To(Equal(jobs))

	monitor.Scanner = sc
	poll := func(status scanner.Status) {
		responses <- status
		monitor.Poll(ctx)
	}
	poll(scanner.Status{})
	g.Expect(values()).To(Equal(jobs))
	status := scanner.Status{Configured: true, Volume: scanner.VolumeStatus{CapacityBytes: 1000, AvailableBytes: 20}}
	poll(status)
	want := maps.Clone(jobs)
	want["flux_scanner_volume_capacity_bytes"] = 1000
	want["flux_scanner_volume_available_bytes"] = 20
	g.Expect(values()).To(Equal(want))
	status.Database = scanner.DatabaseStatus{Downloaded: true, Built: new(time.Unix(123456789, 0))}
	poll(status)
	want["flux_scanner_database_built_timestamp_seconds"] = 123456789
	g.Expect(values()).To(Equal(want))
	status.Volume.AvailableBytes = 0
	poll(status)
	want["flux_scanner_volume_available_bytes"] = 0
	g.Expect(values()).To(Equal(want))
	monitor.Scanner = unreachableScanner(g)
	monitor.Poll(ctx)
	g.Expect(values()).To(Equal(want))
	monitor.Scanner = sc
	poll(scanner.Status{})
	g.Expect(values()).To(Equal(jobs))
}

func TestMetricsSBOMJobs(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	reg := testMetrics(tc.Jobs)
	imgs := newTestImages(3)
	settings := tc.Jobs.currentOptions().sbomJobSettings
	settings.MaxJobs = 2
	tc.Jobs.setJobSettings(settings)
	key := client.ObjectKey{Namespace: tc.namespace, Name: "flux-scanner"}
	tc.Jobs.SetImages(key, requestsOf(imgs...))
	for _, img := range imgs {
		request(ctx, g, tc.Jobs, img)
	}
	noLabels := prometheus.Labels{}
	expectJobs := func(queued, running, limit float64) {
		t.Helper()
		g.Expect(gatherGauges(t, reg, "")).To(ContainElements(
			gaugeSample{"flux_scanner_sbom_jobs_queued", noLabels, queued},
			gaugeSample{"flux_scanner_sbom_jobs_running", noLabels, running},
			gaugeSample{"flux_scanner_sbom_jobs_limit", noLabels, limit}))
	}
	expectJobs(1, 2, 2)
	tc.Jobs.SetImages(key, nil)
	settings.MaxJobs = 1
	tc.Jobs.setJobSettings(settings)
	expectJobs(0, 2, 1)
}
