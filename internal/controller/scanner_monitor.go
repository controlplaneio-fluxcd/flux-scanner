// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/healthz"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
)

const (
	// DefaultScannerPollInterval is the default time
	// between two reads of the status of the scanner.
	DefaultScannerPollInterval = 30 * time.Second

	// scannerTimeout is the time one read of the status of the scanner or
	// of the findings of an image can take. The scanner is on the loopback
	// address of the pod and answers from memory or from one file, so a
	// scanner that takes longer is stuck: no call to it waits without an
	// end.
	scannerTimeout = 30 * time.Second
)

// ScannerMonitor reads the status of the scanner at an interval and
// remembers it: the engine, its SBOM revision, whether it can scan and the
// builds of its databases. The reconciler reads the status from it, and
// every VulnerabilityScan is reconciled when what it remembers changes in
// what a scan round depends on: see scannerState.
//
// It is a runnable of the manager that needs leader election: only the
// replica that reconciles asks the scanner. Its methods can be called from
// several goroutines.
type ScannerMonitor struct {
	// Scanner is the client of the API of the scanner.
	Scanner *scannerclient.Client

	// Interval is the time between two reads of the status.
	// Zero means DefaultScannerPollInterval.
	Interval time.Duration

	// Ticks replaces the ticker of the interval when it is set: Start
	// reads the status once and then once per value. It is for tests.
	Ticks <-chan time.Time

	mu     sync.RWMutex
	status *scanner.Status
	err    error
	state  scannerState

	// changes gets an event when the state changes. It holds one event:
	// an event that is not read yet stands for every change since.
	changes chan event.TypedGenericEvent[struct{}]
}

// scannerState is what a scan round depends on of the status of the
// scanner. A change of any of it reconciles every VulnerabilityScan:
// whether the scanner answers and can scan, the engine and its SBOM
// revision, which decide the SBOMs that are due, and the builds of the
// databases, which decide the findings.
type scannerState struct {
	known     bool
	ready     bool
	engine    string
	version   string
	revision  int
	database  string
	javaIndex string
}

// NewScannerMonitor returns a monitor of the scanner behind the client.
// It knows nothing of the scanner until its first Poll.
func NewScannerMonitor(scannerClient *scannerclient.Client, interval time.Duration) *ScannerMonitor {
	return &ScannerMonitor{
		Scanner:  scannerClient,
		Interval: interval,
		changes:  make(chan event.TypedGenericEvent[struct{}], 1),
	}
}

// Start reads the status of the scanner now and then at every interval,
// until the context is done.
func (m *ScannerMonitor) Start(ctx context.Context) error {
	ticks := m.Ticks
	if ticks == nil {
		interval := m.Interval
		if interval <= 0 {
			interval = DefaultScannerPollInterval
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		ticks = ticker.C
	}

	for {
		m.Poll(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-ticks:
		}
	}
}

// NeedLeaderElection says that the monitor runs on the leader only.
func (m *ScannerMonitor) NeedLeaderElection() bool {
	return true
}

// Poll reads the status of the scanner once and remembers it. A scanner
// that does not answer is remembered as such, with the error. When the
// state of the scanner changed since the last read, an event is put on
// the channel of Changes.
func (m *ScannerMonitor) Poll(ctx context.Context) {
	log := ctrl.LoggerFrom(ctx).WithName("scanner-monitor")

	statusCtx, cancel := context.WithTimeout(ctx, scannerTimeout)
	status, err := m.Scanner.Status(statusCtx)
	cancel()
	if ctx.Err() != nil {
		// The program stops: the scanner did not change.
		return
	}

	state := scannerState{known: true}
	if err == nil {
		state.ready = status.Ready
		state.engine = status.Engine
		state.version = status.EngineVersion
		state.revision = status.SBOMRevision
		state.database = status.Database.Build
		if status.JavaIndex != nil {
			state.javaIndex = status.JavaIndex.Build
		}
	}

	m.mu.Lock()
	changed := state != m.state
	m.status, m.err, m.state = status, err, state
	m.mu.Unlock()

	if !changed {
		return
	}
	if err != nil {
		log.Error(err, "The scanner does not answer")
	} else {
		log.Info("The state of the scanner changed",
			"engine", state.engine,
			"engineVersion", state.version,
			"sbomRevision", state.revision,
			"ready", state.ready,
			"database", state.database,
			"javaIndex", state.javaIndex)
	}
	select {
	case m.changes <- event.TypedGenericEvent[struct{}]{}:
	default:
	}
}

// Status returns the status of the scanner as it was last read. The
// status is nil with the error of the read when the scanner did not
// answer, and nil with no error before the first read.
func (m *ScannerMonitor) Status() (*scanner.Status, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status, m.err
}

// Ready says whether the scanner could scan when its status was last
// read: SBOM Jobs are started only then.
func (m *ScannerMonitor) Ready() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.ready
}

// Changes returns the channel that gets an event when the state of the
// scanner changes. The event names no object: it is for all of them.
func (m *ScannerMonitor) Changes() <-chan event.TypedGenericEvent[struct{}] {
	return m.changes
}

// ScannerCheck returns a readiness check that fails while the API of the
// scanner does not answer. The scanner listens on the loopback address of
// the pod, where the kubelet cannot send a request: the kubelet probes the
// scanner container with the health command of its program, and the
// controller answers for the scanner as well, as it reaches it: a pod
// whose scanner is down gets no upload of an SBOM Job.
//
// The check asks whether the scanner answers, not whether it can scan: a
// scanner that waits for its first database is reachable.
func ScannerCheck(scannerClient *scannerclient.Client) healthz.Checker {
	return func(req *http.Request) error {
		ctx, cancel := context.WithTimeout(req.Context(), scannerTimeout)
		defer cancel()
		if _, err := scannerClient.Status(ctx); err != nil {
			return fmt.Errorf("the scanner does not answer: %w", err)
		}
		return nil
	}
}
