// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"slices"
	"sync"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

var (
	infoLabels = []string{"uid", "kind", "name", "exported_namespace", "ready", "reason", "suspended"}
	scanInfo   = infoGauge{desc: prometheus.NewDesc("flux_vulnerabilityscan_info",
		"Current status of the VulnerabilityScan.", infoLabels, nil)}
	configInfo = infoGauge{desc: prometheus.NewDesc("flux_scannerconfig_info",
		"Current status of the ScannerConfig.",
		append(infoLabels, "engine", "database_ready", "database_fetch_failed", "disk_pressure", "vex_source_ready", "accepted_risks_source_ready"), nil)}

	scanImages         = scanGauge("images", "Images by scan state.", "state")
	scanFindings       = scanGauge("findings", "Reported findings by severity.", "severity")
	scanFixable        = scanGauge("findings_fixable", "Reported findings with a fixed version.")
	scanKnownExploited = scanGauge("findings_known_exploited", "Reported findings on the known-exploited list.")
	scanSuppressed     = scanGauge("findings_suppressed", "Findings suppressed by VEX statements.")
	scanAccepted       = scanGauge("findings_accepted", "Findings covered by accepted risks.")
)

// scanGauge defines a count for a scan with optional state or severity labels.
func scanGauge(name, help string, extraLabels ...string) *prometheus.GaugeVec {
	return prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "flux_vulnerabilityscan_" + name, Help: help,
	}, append([]string{"kind", "name", "exported_namespace"}, extraLabels...))
}

// MustRegisterMetrics registers the object, scanner and Job gauges at controller startup.
func MustRegisterMetrics(reg prometheus.Registerer, jobs *SBOMJobs) {
	reg.MustRegister(&scanInfo, &configInfo, scanImages, scanFindings, scanFixable, scanKnownExploited, scanSuppressed, scanAccepted, scannerCollector{jobs})
}

// infoGauge keeps one immutable series per object so a scrape sees either the old labels or the new ones.
type infoGauge struct {
	desc   *prometheus.Desc
	series sync.Map // client.ObjectKey to infoSeries
}

// infoSeries pairs the gauge with the label values needed to detect a change.
type infoSeries struct {
	labels []string
	metric prometheus.Metric
}

// Describe identifies the info family even before its first reconciliation.
func (g *infoGauge) Describe(ch chan<- *prometheus.Desc) {
	ch <- g.desc
}

// Collect reports one series per object of this kind.
func (g *infoGauge) Collect(ch chan<- prometheus.Metric) {
	g.series.Range(func(_, value any) bool {
		ch <- value.(infoSeries).metric
		return true
	})
}

// set replaces the series only when an info label changes.
func (g *infoGauge) set(key client.ObjectKey, labels []string) {
	if old, ok := g.series.Load(key); ok && slices.Equal(old.(infoSeries).labels, labels) {
		return
	}
	g.series.Store(key, infoSeries{labels, prometheus.MustNewConstMetric(g.desc, prometheus.GaugeValue, 1, labels...)})
}

func conditionLabel(obj conditions.Getter, condition string, absent metav1.ConditionStatus) string {
	if c := conditions.Get(obj, condition); c != nil {
		return string(c.Status)
	}
	return string(absent)
}

func objectInfoLabels(obj conditions.Getter, kind string, suspended bool) []string {
	suspension := metav1.ConditionFalse
	if suspended {
		suspension = metav1.ConditionTrue
	}
	ready, reason := metav1.ConditionUnknown, ""
	if c := conditions.Get(obj, meta.ReadyCondition); c != nil {
		ready, reason = c.Status, c.Reason
	}
	return []string{string(obj.GetUID()), kind, obj.GetName(), obj.GetNamespace(), string(ready), reason, string(suspension)}
}

func recordConfigMetrics(obj *fluxcdv1.ScannerConfig) {
	engine := ""
	if obj.Status.Engine != nil {
		engine = obj.Status.Engine.Name
	}
	labels := objectInfoLabels(obj, fluxcdv1.ScannerConfigKind, false)
	labels = append(labels, engine,
		conditionLabel(obj, fluxcdv1.DatabaseReadyCondition, metav1.ConditionUnknown),
		conditionLabel(obj, fluxcdv1.DatabaseFetchFailedCondition, metav1.ConditionFalse),
		conditionLabel(obj, fluxcdv1.DiskPressureCondition, metav1.ConditionFalse),
		conditionLabel(obj, fluxcdv1.VEXSourceReadyCondition, metav1.ConditionUnknown),
		conditionLabel(obj, fluxcdv1.AcceptedRisksSourceReadyCondition, metav1.ConditionUnknown))
	configInfo.set(client.ObjectKeyFromObject(obj), labels)
}

func recordScanMetrics(obj *fluxcdv1.VulnerabilityScan) {
	key := client.ObjectKeyFromObject(obj)
	scanInfo.set(key, objectInfoLabels(obj, fluxcdv1.VulnerabilityScanKind, obj.IsDisabled()))
	recordScanCounts(key, obj.Status.Coverage, obj.Status.Findings)
}

func deleteScanMetrics(key client.ObjectKey) {
	scanInfo.series.Delete(key)
	recordScanCounts(key, nil, nil)
}

// recordScanCounts updates applicable gauges in place and removes counts that no longer apply.
func recordScanCounts(key client.ObjectKey, coverage *fluxcdv1.Coverage, findings *fluxcdv1.Findings) {
	labels := []string{fluxcdv1.VulnerabilityScanKind, key.Name, key.Namespace}
	if coverage != nil {
		scanImages.WithLabelValues(append(labels, "scanned")...).Set(float64(coverage.Scanned))
		scanImages.WithLabelValues(append(labels, "failed")...).Set(float64(coverage.Failed))
		scanImages.WithLabelValues(append(labels, "unsupported")...).Set(float64(coverage.Unsupported))
	} else {
		for _, state := range []string{"scanned", "failed", "unsupported"} {
			scanImages.DeleteLabelValues(append(labels, state)...)
		}
	}

	if findings != nil {
		scanFixable.WithLabelValues(labels...).Set(float64(findings.Fixable))
		scanSuppressed.WithLabelValues(labels...).Set(float64(findings.Suppressed))
		scanAccepted.WithLabelValues(labels...).Set(float64(findings.Accepted))
	} else {
		scanFixable.DeleteLabelValues(labels...)
		scanSuppressed.DeleteLabelValues(labels...)
		scanAccepted.DeleteLabelValues(labels...)
		findings = &fluxcdv1.Findings{}
	}
	if findings.KnownExploited != nil {
		scanKnownExploited.WithLabelValues(labels...).Set(float64(*findings.KnownExploited))
	} else {
		scanKnownExploited.DeleteLabelValues(labels...)
	}
	for severity, entry := range map[fluxcdv1.Severity]*fluxcdv1.SeverityFindings{
		fluxcdv1.SeverityCritical: findings.Critical,
		fluxcdv1.SeverityHigh:     findings.High,
		fluxcdv1.SeverityMedium:   findings.Medium,
		fluxcdv1.SeverityLow:      findings.Low,
		fluxcdv1.SeverityUnknown:  findings.Unknown,
	} {
		values := append(labels, string(severity))
		if entry == nil {
			scanFindings.DeleteLabelValues(values...)
		} else {
			scanFindings.WithLabelValues(values...).Set(float64(entry.Count))
		}
	}
}
