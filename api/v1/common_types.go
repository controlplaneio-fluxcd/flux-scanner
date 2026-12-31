// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package v1

import (
	"fmt"
)

const (
	// EnabledValue is the value of the reconcile annotation
	// that enables the reconciliation. It is the default.
	EnabledValue = "enabled"

	// DisabledValue is the value of the reconcile annotation
	// that suspends the reconciliation.
	DisabledValue = "disabled"

	// ReconciliationDisabledReason is the reason of the condition and
	// of the event that report a suspended reconciliation.
	ReconciliationDisabledReason = "ReconciliationDisabled"

	// ReconciliationDisabledMessage is the message of the event
	// that reports a suspended reconciliation.
	ReconciliationDisabledMessage = "Reconciliation is disabled"

	// InvalidSpecReason is the reason of the conditions and of the event
	// that report a spec the API server accepted and the controller cannot
	// work with. The object is stalled until its spec is fixed.
	InvalidSpecReason = "InvalidSpec"

	// ScannerNotReadyReason is the reason of the conditions and of the
	// event that report that nothing can be scanned: the scanner does not
	// answer, or it has no vulnerability database that can be used.
	ScannerNotReadyReason = "ScannerNotReady"

	// ClusterNotSupportedReason means the API server or nodes cannot provide image volumes.
	ClusterNotSupportedReason = "ClusterNotSupported"

	// ScanFailedReason is the reason of the conditions and of the event
	// that report a scan round in which every image failed.
	ScanFailedReason = "ScanFailed"

	// VEXSkippedReason is the reason of the Warning event emitted when a revision
	// of the VEX source was applied and a document, statement or product was skipped.
	VEXSkippedReason = "VEXSkipped"

	// AcceptedRisksSkippedReason reports an applied revision with skipped documents, entries or products.
	AcceptedRisksSkippedReason = "AcceptedRisksSkipped"
)

var (
	// Finalizer is set on an object so that the controller
	// can clean up after it on deletion.
	Finalizer = fmt.Sprintf("%s/finalizer", GroupVersion.Group)

	// ReconcileAnnotation suspends the reconciliation
	// of an object when set to DisabledValue.
	ReconcileAnnotation = fmt.Sprintf("%s/reconcile", GroupVersion.Group)

	// ReconcileEveryAnnotation sets the interval
	// of the periodic reconciliation of an object.
	ReconcileEveryAnnotation = fmt.Sprintf("%s/reconcileEvery", GroupVersion.Group)
)
