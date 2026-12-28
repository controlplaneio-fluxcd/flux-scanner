// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

// unreachableScanner returns a client of a scanner that does not answer.
func unreachableScanner(g *WithT) *scannerclient.Client {
	c, err := scannerclient.New("http://127.0.0.1:1", nil)
	g.Expect(err).ToNot(HaveOccurred())
	return c
}

// changed says whether the monitor has an event that is not read,
// and reads it.
func changed(m *ScannerMonitor) bool {
	select {
	case <-m.Changes():
		return true
	default:
		return false
	}
}

// The monitor remembers the status of the scanner, and says when what a
// scan round depends on has changed: whether the scanner answers and can
// scan, its engine and the builds of its databases.
func TestScannerMonitor_Poll(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	sc := fake.Start(t, fake.WithoutDatabase())
	monitor := NewScannerMonitor(sc.Client, 0)
	g.Expect(monitor.NeedLeaderElection()).To(BeTrue())

	// Nothing is known before the first read.
	status, err := monitor.Status()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status).To(BeNil())
	g.Expect(monitor.Ready()).To(BeFalse())
	g.Expect(changed(monitor)).To(BeFalse())

	// The first read is a change: the scanner answers, and cannot scan.
	monitor.Poll(ctx)
	status, err = monitor.Status()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Engine).To(Equal("fake"))
	g.Expect(status.SBOMRevision).To(Equal(1))
	g.Expect(status.Ready).To(BeFalse())
	g.Expect(monitor.Ready()).To(BeFalse())
	g.Expect(changed(monitor)).To(BeTrue())

	// A read that finds the same is no change.
	monitor.Poll(ctx)
	g.Expect(changed(monitor)).To(BeFalse())

	// The scanner downloads its database.
	g.Expect(sc.Engine.PublishDatabase(fake.DefaultDatabaseBuild, sc.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	sc.Update()
	monitor.Poll(ctx)
	status, err = monitor.Status()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(status.Database.Build).To(Equal(fake.DefaultDatabaseBuild))
	g.Expect(monitor.Ready()).To(BeTrue())
	g.Expect(changed(monitor)).To(BeTrue())

	// The age of the database is not a change, a newer build is one.
	sc.Clock.Advance(time.Hour)
	monitor.Poll(ctx)
	g.Expect(changed(monitor)).To(BeFalse())
	g.Expect(sc.Engine.PublishDatabase("db-2", sc.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	sc.Update()
	monitor.Poll(ctx)
	g.Expect(changed(monitor)).To(BeTrue())

	// Two changes that nobody read are one event.
	g.Expect(sc.Engine.PublishDatabase("db-3", sc.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	sc.Update()
	monitor.Poll(ctx)
	g.Expect(sc.Engine.PublishDatabase("db-4", sc.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	sc.Update()
	monitor.Poll(ctx)
	g.Expect(monitor.Changes()).To(HaveLen(1))
	g.Expect(changed(monitor)).To(BeTrue())

	// An upgrade of the engine is a change.
	info := sc.Engine.Info()
	info.SBOMRevision = 2
	sc.Engine.SetInfo(info)
	sc.Restart()
	monitor.Poll(ctx)
	status, err = monitor.Status()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.SBOMRevision).To(Equal(2))
	g.Expect(changed(monitor)).To(BeTrue())

	// A scanner that stops answering is a change, once, and so is one
	// that answers again.
	working := monitor.Scanner
	monitor.Scanner = unreachableScanner(g)
	monitor.Poll(ctx)
	status, err = monitor.Status()
	g.Expect(err).To(HaveOccurred())
	g.Expect(status).To(BeNil())
	g.Expect(monitor.Ready()).To(BeFalse())
	g.Expect(changed(monitor)).To(BeTrue())
	monitor.Poll(ctx)
	g.Expect(changed(monitor)).To(BeFalse())

	monitor.Scanner = working
	monitor.Poll(ctx)
	g.Expect(monitor.Ready()).To(BeTrue())
	g.Expect(changed(monitor)).To(BeTrue())

	// A read that is cut off because the program stops says nothing of
	// the scanner.
	done, stop := context.WithCancel(ctx)
	stop()
	monitor.Scanner = unreachableScanner(g)
	monitor.Poll(done)
	g.Expect(monitor.Ready()).To(BeTrue())
	g.Expect(changed(monitor)).To(BeFalse())
}

// A missing first answer is logged once at info, then once at error if the
// startup period ends. Losing a scanner that answered is always an error.
func TestScannerMonitor_StartupLogs(t *testing.T) {
	sc := fake.Start(t, fake.WithoutDatabase())
	for _, answered := range []bool{false, true} {
		name := "startup period expires"
		if answered {
			name = "scanner answers then stops during startup"
		}
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			var log bytes.Buffer
			ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
			unreachable := unreachableScanner(g)
			monitor := NewScannerMonitor(unreachable, 0)
			clock := fake.NewClock()
			monitor.now = clock.Now
			monitor.startupDeadline = clock.Now().Add(scannerStartupPeriod)
			expectFailureLog := func(level string) {
				t.Helper()
				_, err := monitor.Status()
				g.Expect(err).To(HaveOccurred())
				var entry map[string]any
				g.Expect(json.Unmarshal(log.Bytes(), &entry)).To(Succeed())
				g.Expect(entry).To(HaveKeyWithValue("level", level))
				g.Expect(entry).To(HaveKeyWithValue("error", err.Error()))
				log.Reset()
			}

			monitor.Poll(ctx)
			expectFailureLog("info")
			g.Expect(changed(monitor)).To(BeTrue())
			clock.Advance(149 * time.Second)
			monitor.Poll(ctx)
			g.Expect(log.Len()).To(BeZero())
			if answered {
				monitor.Scanner = sc.Client
				monitor.Poll(ctx)
				g.Expect(changed(monitor)).To(BeTrue())
				log.Reset()
				monitor.Scanner = unreachable
			} else {
				clock.Advance(time.Second)
			}
			monitor.Poll(ctx)
			expectFailureLog("error")
			g.Expect(changed(monitor)).To(Equal(answered), "the deadline alone does not reconcile scans")
			monitor.Poll(ctx)
			g.Expect(log.Len()).To(BeZero())
		})
	}
}

// The monitor reads the status at start and chooses the next interval
// from each answer, including the first read after the scanner stops.
func TestScannerMonitor_Start(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	sc := fake.Start(t, fake.WithoutDatabase())
	ticks := make(chan time.Time)
	delays := make(chan time.Duration, 1)
	unreachable := unreachableScanner(g)
	monitor := NewScannerMonitor(unreachable, 0)
	monitor.after = func(delay time.Duration) <-chan time.Time {
		delays <- delay
		return ticks
	}

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	stopped := make(chan error, 1)
	go func() { stopped <- monitor.Start(runCtx) }()

	// Retry soon both before the scanner listens and while it opens a database.
	g.Expect(<-delays).To(Equal(time.Second))
	g.Expect(changed(monitor)).To(BeTrue())
	monitor.Scanner = sc.Client
	ticks <- time.Now()
	g.Expect(<-delays).To(Equal(time.Second))
	g.Expect(changed(monitor)).To(BeTrue())
	g.Expect(monitor.Ready()).To(BeFalse())

	// The read of a retry tick finds the new build and resumes normal polling.
	g.Expect(sc.Engine.PublishDatabase("db-2", sc.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	sc.Update()
	ticks <- time.Now()
	g.Expect(<-delays).To(Equal(DefaultScannerPollInterval))
	g.Expect(changed(monitor)).To(BeTrue())
	status, err := monitor.Status()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(status.Database.Build).To(Equal("db-2"))

	monitor.Scanner = unreachable
	ticks <- time.Now()
	g.Expect(<-delays).To(Equal(time.Second))
	g.Expect(changed(monitor)).To(BeTrue())

	stop()
	g.Expect(<-stopped).ToNot(HaveOccurred())
}

// The readiness check of the controller fails while the scanner does not
// answer, and passes for a scanner that answers and cannot scan yet.
func TestScannerCheck(t *testing.T) {
	g := NewWithT(t)

	sc := fake.Start(t, fake.WithoutDatabase())
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)

	g.Expect(ScannerCheck(sc.Client)(req)).To(Succeed())
	g.Expect(ScannerCheck(unreachableScanner(g))(req)).To(MatchError(HavePrefix("the scanner does not answer: ")))
}

// A change of the state of the scanner reconciles every
// VulnerabilityScan that is not suspended and not stalled.
func TestVulnerabilityScanReconciler_requestsForScanner(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	reconciled := func(obj *fluxcdv1.VulnerabilityScan) {
		for range 2 {
			_, _ = tc.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})
		}
	}

	ready := createScan(ctx, g, nil)
	reconciled(ready)
	suspended := createScan(ctx, g, map[string]string{fluxcdv1.ReconcileAnnotation: fluxcdv1.DisabledValue})
	reconciled(suspended)
	stalled := createScanWithSelector(ctx, g, &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Matches", Values: []string{"cache"}}},
	})
	reconciled(stalled)
	created := createScan(ctx, g, nil)

	// The API server holds the objects of the other tests too.
	reqs := tc.requestsForScanner(ctx, struct{}{})
	g.Expect(reqs).To(ContainElements(
		reconcile.Request{NamespacedName: client.ObjectKeyFromObject(ready)},
		reconcile.Request{NamespacedName: client.ObjectKeyFromObject(created)},
	))
	g.Expect(reqs).ToNot(ContainElement(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(suspended)}))
	g.Expect(reqs).ToNot(ContainElement(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(stalled)}))
}
