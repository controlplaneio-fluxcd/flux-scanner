// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/healthz"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
)

const (
	// DefaultScannerPollInterval is the default time
	// between two reads of the status of a ready scanner.
	DefaultScannerPollInterval = 30 * time.Second

	// scannerRetryInterval is the delay before asking a scanner that
	// cannot scan or did not answer for its status again.
	scannerRetryInterval = time.Second

	// scannerStartupPeriod matches the scanner's startup probe: 30 tries
	// five seconds apart, allowing it to wait for the data directory lock.
	scannerStartupPeriod = 150 * time.Second

	// scannerTimeout is the time one read of the status of the scanner or
	// of the findings of an image can take. The scanner is on the loopback
	// address of the pod and answers from memory or from one file, so a
	// scanner that takes longer is stuck: no call to it waits without an
	// end.
	scannerTimeout = 30 * time.Second
)

// ScannerMonitor polls the scanner on the leader and notifies the two
// controllers independently when the state they use changes.
type ScannerMonitor struct {
	// Scanner is the client of the API of the scanner.
	Scanner *scannerclient.Client

	// Interval is the time between two reads while the scanner is ready.
	// Zero means DefaultScannerPollInterval.
	Interval time.Duration

	now   func() time.Time
	after func(time.Duration) <-chan time.Time

	mu     sync.RWMutex
	status *scanner.Status
	err    error
	state  scannerState

	// lastResponse preserves the measurements for Prometheus across failed polls.
	lastResponse atomic.Pointer[scanner.Status]

	// A successful PUT can be newer than the last poll. Compare its digest
	// on the next poll even if the scanner restarted between the two reads.
	configDigest string

	// The retention endpoint takes its first list only after configuration.
	firstConfigured chan struct{}
	configuredOnce  sync.Once

	// graceDeadline is zero once the scanner is ready and the controller's startup checks are done.
	graceDeadline   time.Time
	controllerReady bool
	waiting         bool

	// changes gets an event when the state changes. It holds one event:
	// an event that is not read yet stands for every change since.
	changes       chan event.TypedGenericEvent[struct{}]
	configChanges chan event.TypedGenericEvent[struct{}]
}

// scannerState holds the fields of a poll whose changes reconcile every VulnerabilityScan.
type scannerState struct {
	known      bool
	configured bool
	ready      bool
	engine     string
	version    string
	revision   int
	database   string
	javaIndex  string
}

// NewScannerMonitor returns a monitor of the scanner behind the client.
// The startup period begins here. It knows nothing of the scanner until its first Poll.
func NewScannerMonitor(scannerClient *scannerclient.Client, interval time.Duration) *ScannerMonitor {
	return newScannerMonitor(scannerClient, interval, time.Now)
}

func newScannerMonitor(scannerClient *scannerclient.Client, interval time.Duration, now func() time.Time) *ScannerMonitor {
	return &ScannerMonitor{
		Scanner:         scannerClient,
		Interval:        interval,
		now:             now,
		after:           time.After,
		firstConfigured: make(chan struct{}),
		graceDeadline:   now().Add(scannerStartupPeriod),
		changes:         make(chan event.TypedGenericEvent[struct{}], 1),
		configChanges:   make(chan event.TypedGenericEvent[struct{}], 1),
	}
}

// Start reads the status now, then at the normal interval while ready and
// at the retry interval otherwise, until the context is done.
func (m *ScannerMonitor) Start(ctx context.Context) error {
	interval := m.Interval
	if interval <= 0 {
		interval = DefaultScannerPollInterval
	}

	for {
		m.Poll(ctx)
		delay := interval
		if !m.Ready() {
			delay = min(delay, scannerRetryInterval)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-m.after(delay):
		}
	}
}

// NeedLeaderElection says that the monitor runs on the leader only.
func (m *ScannerMonitor) NeedLeaderElection() bool {
	return true
}

// Poll remembers the latest status or read error and signals changes to each controller.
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
	digest := ""
	if err == nil {
		m.lastResponse.Store(status)
		state.configured = status.Configured
		if status.Configured {
			digest = status.ConfigDigest
		}
		state.ready = status.Configured && status.Ready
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
	configChanged := !m.state.known || digest != m.configDigest || scannerConfigChanged(m.status, status)
	m.configDigest = digest
	if state.configured {
		m.configuredOnce.Do(func() { close(m.firstConfigured) })
	}
	m.updateGraceDeadline(state.ready)
	// Only a missing first answer is expected in the monitor's startup log.
	waiting := err != nil && (!m.state.known || m.waiting) && m.now().Before(m.graceDeadline)
	report := changed || waiting != m.waiting
	m.waiting = waiting
	m.status, m.err, m.state = status, err, state
	m.mu.Unlock()

	if configChanged {
		select {
		case m.configChanges <- event.TypedGenericEvent[struct{}]{}:
		default:
		}
	}
	if !report {
		return
	}
	switch {
	case waiting:
		log.Info("Waiting for the scanner to answer", "error", err)
	case err != nil:
		log.Error(err, "The scanner does not answer")
	default:
		log = log.WithValues(
			"engine", state.engine,
			"engineVersion", state.version,
			"configured", state.configured,
			"ready", state.ready,
			"databaseBuild", state.database,
			"javaIndexBuild", state.javaIndex)
		if state.ready {
			log.Info("Scanner is ready")
		} else {
			log.Info("Scanner is not ready", "reason", scannerNotReady(status, nil))
		}
	}
	if !changed {
		return
	}
	select {
	case m.changes <- event.TypedGenericEvent[struct{}]{}:
	default:
	}
}

// setControllerReady reports whether the controller has Job settings and knows the cluster's support.
func (m *ScannerMonitor) setControllerReady(ready bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.controllerReady = ready
	m.updateGraceDeadline(m.state.ready)
}

// updateGraceDeadline times one uninterrupted wait, even if its cause changes. The caller holds the lock.
func (m *ScannerMonitor) updateGraceDeadline(scannerReady bool) {
	if scannerReady && m.controllerReady {
		m.graceDeadline = time.Time{}
	} else if m.graceDeadline.IsZero() {
		m.graceDeadline = m.now().Add(scannerStartupPeriod)
	}
}

// scannerConfigChanged compares the fields that can change ScannerConfig's status or settings.
func scannerConfigChanged(old, next *scanner.Status) bool {
	if old == nil || next == nil {
		return old != next
	}
	databaseChanged := func(a, b *scanner.DatabaseStatus) bool {
		if a == nil || b == nil {
			return a != b
		}
		return a.Downloaded != b.Downloaded || a.Build != b.Build || a.Error != b.Error || a.TooOld != b.TooOld ||
			!ptr.Deref(a.Built, time.Time{}).Equal(ptr.Deref(b.Built, time.Time{}))
	}
	return old.Configured != next.Configured || old.ConfigDigest != next.ConfigDigest ||
		old.Engine != next.Engine || old.EngineVersion != next.EngineVersion || old.Ready != next.Ready ||
		old.Volume.Full != next.Volume.Full || databaseChanged(&old.Database, &next.Database) ||
		databaseChanged(old.JavaIndex, next.JavaIndex)
}

// ConfigChanges signals changes that concern the singleton ScannerConfig.
func (m *ScannerMonitor) ConfigChanges() <-chan event.TypedGenericEvent[struct{}] {
	return m.configChanges
}

// configStatus returns the last status, the digest from the latest poll or PUT, and whether a poll has finished.
func (m *ScannerMonitor) configStatus() (*scanner.Status, string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status, m.configDigest, m.state.known
}

// putConfig sends settings and remembers the acknowledgement until the next poll.
func (m *ScannerMonitor) putConfig(ctx context.Context, config scanner.Config) error {
	ctx, cancel := context.WithTimeout(ctx, scannerTimeout)
	defer cancel()
	if err := m.Scanner.PutConfig(ctx, config); err != nil {
		return err
	}
	m.mu.Lock()
	m.configDigest = config.Digest
	m.mu.Unlock()
	return nil
}

// Status returns the status of the scanner as it was last read. The
// status is nil with the error of the read when the scanner did not
// answer, and nil with no error before the first read.
func (m *ScannerMonitor) Status() (*scanner.Status, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status, m.err
}

// scanStatus returns one poll's status, why it cannot scan, and the time left for startup or recovery.
func (m *ScannerMonitor) scanStatus() (*scanner.Status, string, time.Duration) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status, scannerNotReady(m.status, m.err), max(0, m.graceDeadline.Sub(m.now()))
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
