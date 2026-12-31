// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// setScannerStatus reports the last poll independently of whether the spec was applied.
func setScannerStatus(obj *fluxcdv1.ScannerConfig, status *scanner.Status) {
	obj.Status.Database = nil
	obj.Status.Engine = nil
	if status != nil {
		obj.Status.Engine = &fluxcdv1.EngineStatus{Name: status.Engine, Version: status.EngineVersion}
		if db := status.Database; db.Build != "" {
			obj.Status.Database = &fluxcdv1.DatabaseStatus{Build: db.Build}
			if db.Built != nil {
				// metav1.Time persists whole seconds.
				obj.Status.Database.BuiltAt = new(metav1.NewTime(db.Built.UTC().Truncate(time.Second)))
			}
		}
	}
	const ready = fluxcdv1.DatabaseReadyCondition
	switch {
	case status == nil:
		conditions.MarkUnknown(obj, ready, fluxcdv1.ScannerNotReadyReason, "The scanner does not answer")
	case !status.Configured:
		conditions.MarkUnknown(obj, ready, fluxcdv1.ScannerNotReadyReason, "The scanner is not configured")
	case status.Database.TooOld:
		msg := "The vulnerability database is too old"
		if built := status.Database.Built; built != nil {
			msg += ": built at " + built.UTC().Format(time.RFC3339)
		}
		conditions.MarkFalse(obj, ready, "DatabaseTooOld", "%s", msg)
	case !status.Database.Downloaded:
		conditions.MarkFalse(obj, ready, "DatabaseMissing", "The vulnerability database has not been downloaded")
	case status.JavaIndex != nil && !status.JavaIndex.Downloaded:
		conditions.MarkFalse(obj, ready, "DatabaseMissing", "The Java index has not been downloaded")
	default:
		conditions.MarkTrue(obj, ready, meta.SucceededReason, "Databases are ready")
	}
	if msg := fetchFailure(status); msg != "" {
		conditions.MarkTrue(obj, fluxcdv1.DatabaseFetchFailedCondition, "DownloadFailed", "%s", msg)
	} else {
		conditions.Delete(obj, fluxcdv1.DatabaseFetchFailedCondition)
	}
	if status != nil && status.Volume.Full {
		conditions.MarkTrue(obj, fluxcdv1.DiskPressureCondition, scanner.ReasonVolumeFull, "The scanner volume is full")
	} else {
		conditions.Delete(obj, fluxcdv1.DiskPressureCondition)
	}
}

// configReport remembers which generations and problems were reported for this object.
type configReport struct {
	uid                 types.UID
	appliedGeneration   int64
	refusedGeneration   int64
	settingsFailure     string
	databaseFetchFailed bool
	diskPressure        bool
}

// reportFromStatus recovers the report before the first poll can replace the stored conditions.
func reportFromStatus(obj *fluxcdv1.ScannerConfig) configReport {
	report := configReport{
		uid:                 obj.UID,
		databaseFetchFailed: conditions.Has(obj, fluxcdv1.DatabaseFetchFailedCondition),
		diskPressure:        conditions.Has(obj, fluxcdv1.DiskPressureCondition),
	}
	if ready := conditions.Get(obj, meta.ReadyCondition); ready != nil {
		switch {
		case ready.Status == metav1.ConditionTrue && ready.Reason == meta.ReconciliationSucceededReason:
			report.appliedGeneration = ready.ObservedGeneration
		case ready.Status == metav1.ConditionFalse && ready.Reason == fluxcdv1.InvalidSpecReason:
			report.refusedGeneration = ready.ObservedGeneration
			report.settingsFailure = fluxcdv1.InvalidSpecReason
		case ready.Status == metav1.ConditionFalse && ready.Reason == meta.ReconciliationFailedReason && ready.Message != scannerDoesNotAnswer:
			// The previous process reported a settings failure, but its cause is unknown.
			report.settingsFailure = ready.Reason
		}
	}
	return report
}

// configEvents reports settings and health transitions after their status patch succeeds.
func (r *ScannerConfigReconciler) configEvents(ctx context.Context, obj *fluxcdv1.ScannerConfig, status *scanner.Status, settingsErr error) {
	if status == nil {
		return
	}
	report := &r.report
	ready := conditions.Get(obj, meta.ReadyCondition)
	switch ready.Reason {
	case fluxcdv1.InvalidSpecReason:
		if report.refusedGeneration != obj.Generation {
			r.Event(obj, corev1.EventTypeWarning, ready.Reason, ready.Message)
			ctrl.LoggerFrom(ctx).Info("ScannerConfig refused", "generation", obj.Generation, "error", ready.Message)
			report.refusedGeneration = obj.Generation
			report.settingsFailure = ready.Reason
		} else if report.settingsFailure != "" {
			report.settingsFailure = ready.Reason
		}
	case meta.ReconciliationFailedReason:
		message := ready.Message
		if settingsErr != nil {
			message = settingsErr.Error()
		}
		if message != report.settingsFailure {
			r.Event(obj, corev1.EventTypeWarning, ready.Reason, message)
			report.settingsFailure = message
		}
	case fluxcdv1.ClusterNotSupportedReason:
		if report.settingsFailure != "" {
			report.settingsFailure = ready.Reason
		}
	case meta.ReconciliationSucceededReason:
		if report.settingsFailure != "" {
			r.Event(obj, corev1.EventTypeNormal, ready.Reason, ready.Message)
			report.settingsFailure = ""
		}
	}

	// Only a configured scanner can confirm that a reported problem has cleared.
	if !status.Configured {
		return
	}
	healthEvent := func(condition string, reported *bool, recovery string) {
		failure := conditions.Get(obj, condition)
		switch {
		case failure != nil && !*reported:
			r.Event(obj, corev1.EventTypeWarning, failure.Reason, failure.Message)
		case failure == nil && *reported:
			r.Event(obj, corev1.EventTypeNormal, meta.SucceededReason, recovery)
		}
		*reported = failure != nil
	}
	healthEvent(fluxcdv1.DatabaseFetchFailedCondition, &report.databaseFetchFailed,
		"The scanner no longer reports a database download error")
	healthEvent(fluxcdv1.DiskPressureCondition, &report.diskPressure,
		"The scanner volume is no longer full")
}

// status identifies the source artifact in force and the last attempted revision.
func (s *documentStore[D, M]) status() *fluxcdv1.DocumentSourceStatus {
	if s.applied == nil && s.attemptedRevision == "" {
		return nil
	}
	status := &fluxcdv1.DocumentSourceStatus{LastAttemptedRevision: s.attemptedRevision}
	if s.applied != nil {
		status.LastAppliedRevision = s.applied.Revision
		status.LastAppliedDigest = s.applied.Digest
	}
	return status
}

// reportCondition describes the set in force and sends a warning when the failure changes.
func (s *documentStore[D, M]) reportCondition(r *ScannerConfigReconciler, obj *fluxcdv1.ScannerConfig, source, failure string) bool {
	if failure == "" {
		conditions.MarkTrue(obj, s.condition, meta.SucceededReason, "Applied %s", s.counts.summary(s.item))
		return false
	}
	msg := s.title + " source " + source + ": " + failure
	if s.applied == nil {
		msg += "; no " + plural(s.item) + " of the source are in force"
	} else {
		msg += fmt.Sprintf("; the %s of revision %.*s stay in force", plural(s.item), maxRevisionChars, s.applied.Revision)
	}
	prev := conditions.Get(obj, s.condition)
	changed := prev == nil || prev.Status != metav1.ConditionFalse || prev.Reason != meta.ArtifactFailedReason || prev.Message != msg
	conditions.MarkFalse(obj, s.condition, meta.ArtifactFailedReason, "%s", msg)
	if changed {
		r.Event(obj, corev1.EventTypeWarning, meta.ArtifactFailedReason, msg)
	}
	return changed
}

// fetchFailure fits the scanner's redacted download errors and database names in 256 bytes.
func fetchFailure(status *scanner.Status) string {
	if status == nil {
		return ""
	}
	var messages []string
	if status.Database.Error != "" {
		messages = append(messages, "vulnerability database: "+status.Database.Error)
	}
	if index := status.JavaIndex; index != nil && index.Error != "" {
		messages = append(messages, "Java index: "+index.Error)
	}
	for i, msg := range messages {
		limit := (256 - (len(messages)-1)*2) / len(messages)
		if len(msg) > limit {
			end := limit - 3
			for !utf8.RuneStart(msg[end]) {
				end--
			}
			messages[i] = msg[:end] + "..."
		}
	}
	return strings.Join(messages, "; ")
}
