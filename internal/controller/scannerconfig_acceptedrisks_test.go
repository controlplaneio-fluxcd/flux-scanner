// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/fluxcd/pkg/testserver"
	sourcev1 "github.com/fluxcd/source-controller/api/v1"
	. "github.com/onsi/gomega"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	riskHeader = `{"@context":"https://fluxcd.controlplane.io/accepted-risks/v1","author":"platform","timestamp":"2026-12-31T00:00:00Z","accepted_risks":[`
	riskEntry  = `{"vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:oci/app-1"}],"reason":"pending upgrade","expires":"2027-01-31T00:00:00Z"}`
	riskDoc    = riskHeader + riskEntry + `]}`
	riskReady  = fluxcdv1.AcceptedRisksSourceReadyCondition
)

func (s *configTest) createRisks(t *testing.T) {
	t.Helper()
	s.obj.Spec.AcceptedRisks = &fluxcdv1.AcceptedRisksConfig{SourceRef: &fluxcdv1.DocumentSourceReference{
		Kind: sourcev1.ExternalArtifactKind, Name: "policies", Path: "risks",
	}}
	NewWithT(t).Expect(testClient.Create(t.Context(), s.obj)).To(Succeed())
}

func (s *configTest) publishRisks(t *testing.T, revision string, files ...testserver.File) *meta.Artifact {
	t.Helper()
	ref := s.obj.Spec.AcceptedRisks.SourceRef
	return applySource(t, ref.Kind, client.ObjectKey{Namespace: s.Namespace, Name: ref.Name}, revision, files...)
}

func (s *configTest) expectRisksApplied(t *testing.T, artifact *meta.Artifact, summary string) {
	t.Helper()
	ctx, g := t.Context(), NewWithT(t)
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: scannerConfigInterval}))
	s.refresh(ctx, g)
	g.Expect(conditions.IsTrue(s.obj, riskReady)).To(BeTrue())
	g.Expect(conditions.GetReason(s.obj, riskReady)).To(Equal(meta.SucceededReason))
	g.Expect(conditions.Get(s.obj, riskReady).ObservedGeneration).To(Equal(s.obj.Generation))
	g.Expect(conditions.GetMessage(s.obj, riskReady)).To(Equal("Applied " + summary))
	g.Expect(s.obj.Status.AcceptedRisksSource).To(Equal(&fluxcdv1.DocumentSourceStatus{
		LastAppliedRevision: artifact.Revision, LastAppliedDigest: artifact.Digest, LastAttemptedRevision: artifact.Revision,
	}))
}

func TestScannerConfigReconciler_AcceptedRisksRevisions(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.createRisks(t)
	mixed := strings.Replace(riskEntry, `"products":[`, `"products":[{},`, 1)
	app := testserver.File{Name: "risks/team/app.json", Body: riskHeader + `false,{},` + mixed + `]}`}
	first := s.publishRisks(t, "mixed", app,
		testserver.File{Name: "risks/a.json", Body: vexTestEmpty},
		testserver.File{Name: "risks/b.json", Body: `{"`},
		testserver.File{Name: "risks/notes.yaml", Body: riskDoc},
		testserver.File{Name: "risks-old/other.json", Body: riskDoc})
	const summary = "1 document, 1 entry; skipped 2 documents, 2 entries, 1 product"
	s.expectRisksApplied(t, first, summary)
	g.Expect(s.AcceptedRisks.changes).To(Receive())
	var msg string
	g.Expect(s.events.Events).To(Receive(&msg))
	g.Expect(msg).To(HavePrefix("Warning AcceptedRisksSkipped Accepted-risk source ExternalArtifact/" + s.Namespace + "/policies: applied revision mixed: " + summary))
	for _, detail := range []string{`"risks/a.json": @context: expected an accepted risks document`,
		`"risks/b.json": document: invalid JSON document`, `"risks/team/app.json": accepted_risks[0]: expected a JSON object`,
		`"risks/team/app.json": accepted_risks[1].reason: expected a JSON string`,
		`"risks/team/app.json": accepted_risks[2].products[0].@id: expected a JSON string`} {
		g.Expect(msg).To(ContainSubstring(detail))
	}

	stored := filepath.Join(filepath.Dir(s.VEX.dir), "accepted-risks", "documents.json")
	saved, err := os.ReadFile(stored)
	g.Expect(err).NotTo(HaveOccurred())
	s = s.restart()
	s.ScannerMonitor.Poll(ctx)
	_, requests := countDownloads(t)
	s.expectRisksApplied(t, first, summary)
	g.Expect(requests.Load()).To(BeZero())
	g.Expect(s.AcceptedRisks.changes).NotTo(Receive())
	g.Expect(s.events.Events).NotTo(Receive())
	matcher := s.AcceptedRisks.source.Load()
	expires := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
	image, finding := "example.org/app-1@"+valkeyDigest, scanner.Finding{ID: "CVE-1"}
	g.Expect(matcher.Match(image, finding, expires.Add(-time.Second))).To(HaveField("Path", app.Name))

	s.publishRisks(t, "broken", testserver.File{Name: app.Name, Body: `{}`})
	var log bytes.Buffer
	g.Expect(s.reconcile(ctrl.LoggerInto(ctx, debugLogger(&log)))).To(Equal(ctrl.Result{RequeueAfter: 750 * time.Millisecond}))
	entries := readLog(t, &log)
	g.Expect(entries).To(ContainElement(And(HaveKeyWithValue("msg", "Skipped accepted-risk content"),
		HaveKeyWithValue("field", "@context"), HaveKeyWithValue("reason", "expected an accepted risks document"))))
	g.Expect(entries).To(ContainElement(HaveKeyWithValue("msg", "Failed to apply accepted-risk source")))
	s.refresh(ctx, g)
	g.Expect(conditions.IsReady(s.obj)).To(BeTrue())
	g.Expect(conditions.IsFalse(s.obj, riskReady)).To(BeTrue())
	g.Expect(conditions.GetReason(s.obj, riskReady)).To(Equal(meta.ArtifactFailedReason))
	g.Expect(conditions.GetMessage(s.obj, riskReady)).To(HaveSuffix(`no usable accepted-risk document under "risks" (1 skipped); the entries of revision mixed stay in force`))
	g.Expect(s.events.Events).To(Receive(Equal("Warning ArtifactFailed " + conditions.GetMessage(s.obj, riskReady))))
	g.Expect(s.obj.Status.AcceptedRisksSource).To(Equal(&fluxcdv1.DocumentSourceStatus{
		LastAppliedRevision: first.Revision, LastAppliedDigest: first.Digest, LastAttemptedRevision: "broken",
	}))
	g.Expect(s.AcceptedRisks.source.Load()).To(BeIdenticalTo(matcher))
	g.Expect(matcher.Match(image, finding, expires)).To(BeNil())
	g.Expect(s.AcceptedRisks.changes).NotTo(Receive())
	g.Expect(os.ReadFile(stored)).To(Equal(saved))

	s.obj.Spec.AcceptedRisks.SourceRef.Name = "other"
	s.obj.Spec.AcceptedRisks.SourceRef.Path = app.Name
	g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
	app.Body = strings.ReplaceAll(riskDoc, "CVE-1", "CVE-2")
	next := s.publishRisks(t, "other", app, testserver.File{Name: "risks/other.json", Body: riskDoc})
	s.expectRisksApplied(t, next, "1 document, 1 entry")
	g.Expect(s.AcceptedRisks.changes).To(Receive())
	g.Expect(s.AcceptedRisks.source.Load().Match(image, finding, expires.Add(-time.Second))).To(BeNil())
	finding.ID = "CVE-2"
	g.Expect(s.AcceptedRisks.source.Load().Match(image, finding, expires.Add(-time.Second))).To(HaveField("Reason", "pending upgrade"))
	g.Expect(s.events.Events).To(Receive(ContainSubstring("Normal ReconciliationSucceeded Accepted-risk source ")))

	empty := s.publishRisks(t, "removed", testserver.File{Name: "risks/README", Body: riskDoc})
	s.expectRisksApplied(t, empty, "0 documents, 0 entries")
	g.Expect(s.AcceptedRisks.source.Load().Match(image, finding, expires.Add(-time.Second))).To(BeNil())
	g.Expect(s.AcceptedRisks.changes).To(Receive())
}

func TestScannerConfigReconciler_AcceptedRisksRemoval(t *testing.T) {
	setup := func(t *testing.T) *configTest {
		t.Helper()
		s := newConfigTest(newTestController(t))
		s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{
			Kind: sourcev1.ExternalArtifactKind, Name: "policies", Path: "vex",
		}}
		s.createRisks(t)
		revision := s.publishRisks(t, "r1", goodVEXFile, testserver.File{Name: "risks/app.json", Body: riskDoc})
		s.expectRisksApplied(t, revision, "1 document, 1 entry")
		NewWithT(t).Expect(s.AcceptedRisks.changes).To(Receive())
		return s
	}

	t.Run("deletion", func(t *testing.T) {
		ctx, g := t.Context(), NewWithT(t)
		s := setup(t)
		stored := filepath.Join(s.AcceptedRisks.dir, "documents.json")
		matcher := s.AcceptedRisks.source.Load()
		g.Expect(testClient.Delete(ctx, s.obj)).To(Succeed())
		g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: scannerConfigInterval}))
		g.Expect(s.AcceptedRisks.source.Load()).To(BeIdenticalTo(matcher))
		g.Expect(stored).To(BeAnExistingFile())
		g.Expect(s.AcceptedRisks.changes).NotTo(Receive())
		expires := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
		image, finding := "example.org/app-1@"+valkeyDigest, scanner.Finding{ID: "CVE-1"}
		g.Expect(matcher.Match(image, finding, expires.Add(-time.Nanosecond))).To(HaveField("Reason", "pending upgrade"))
		g.Expect(matcher.Match(image, finding, expires)).To(BeNil())

		s = s.restart()
		s.obj = &fluxcdv1.ScannerConfig{Name: fluxcdv1.ScannerConfigName, Namespace: s.Namespace, Spec: s.obj.Spec}
		g.Expect(testClient.Create(ctx, s.obj)).To(Succeed())
		s.replaceSourceArtifact(t, nil)
		s.ScannerMonitor.Poll(ctx)
		g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 750 * time.Millisecond}))
		s.refresh(ctx, g)
		g.Expect(s.obj.Status.AcceptedRisksSource.LastAppliedRevision).To(Equal("r1"))
		g.Expect(s.AcceptedRisks.source.Load().Match(image, finding, expires.Add(-time.Nanosecond))).To(HaveField("Reason", "pending upgrade"))
		g.Expect(s.AcceptedRisks.changes).NotTo(Receive())
	})

	for _, name := range []string{"field", "field before first poll"} {
		t.Run(name, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := setup(t)
			s.obj.Spec.AcceptedRisks = nil
			g.Expect(testClient.Update(ctx, s.obj)).To(Succeed())
			stored := filepath.Join(s.AcceptedRisks.dir, "documents.json")
			if name == "field before first poll" {
				s = s.restart()
				g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{}))
				g.Expect(stored).NotTo(BeAnExistingFile())
				g.Expect(s.AcceptedRisks.changes).NotTo(Receive())
				s.ScannerMonitor.Poll(ctx)
			} else {
				g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: scannerConfigInterval}))
				g.Expect(s.AcceptedRisks.changes).To(Receive())
			}
			g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: scannerConfigInterval}))
			g.Expect(s.AcceptedRisks.source.Load()).To(BeNil())
			g.Expect(stored).NotTo(BeAnExistingFile())
			g.Expect(s.AcceptedRisks.changes).NotTo(Receive())
			g.Expect(s.VEX.source.Load()).NotTo(BeNil())
			s.refresh(ctx, g)
			g.Expect(s.obj.Status.AcceptedRisksSource).To(BeNil())
			g.Expect(conditions.Has(s.obj, riskReady)).To(BeFalse())
			g.Expect(conditions.IsTrue(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeTrue())
		})
	}
}

func TestScannerConfigReconciler_AcceptedRisksLimits(t *testing.T) {
	emptyDoc := riskHeader + `]}`
	for _, tt := range []struct {
		name, failure, atLimit string
		files                  func(extra int) []testserver.File
	}{
		{"documents", `more than 1,000 accepted-risk documents`, "1 document, 1 entry; skipped 999 documents, 0 entries, 0 products",
			func(extra int) []testserver.File {
				files := []testserver.File{{Name: "risks/app.json", Body: riskDoc}}
				for i := range maxDocuments - 1 + extra {
					files = append(files, testserver.File{Name: fmt.Sprintf("risks/%d.json", i), Body: `{}`})
				}
				return files
			}},
		{"bytes", `are larger than 8 MiB`, "2 documents, 0 entries",
			func(extra int) []testserver.File {
				return []testserver.File{{Name: "risks/a.json", Body: emptyDoc},
					{Name: "risks/b.json", Body: emptyDoc + strings.Repeat(" ", maxDocumentBytes-2*len(emptyDoc)+extra)}}
			}},
		{"single file", `are larger than 8 MiB`, "1 document, 0 entries",
			func(extra int) []testserver.File {
				return []testserver.File{{Name: "risks/a.json", Body: emptyDoc + strings.Repeat(" ", maxDocumentBytes-len(emptyDoc)+extra)}}
			}},
		{"entries", `more than 10,000 entries in the accepted-risk documents`, "2 documents, 0 entries; skipped 0 documents, 10000 entries, 0 products",
			func(extra int) []testserver.File {
				return []testserver.File{{Name: "risks/a.json", Body: riskHeader + strings.Repeat("{},", maxSourceStatements-2) + `{}]}`},
					{Name: "risks/b.json", Body: riskHeader + strings.Repeat("{},", extra) + `{}]}`}}
			}},
		{"products and aliases", `more than 100,000 products, subcomponents and aliases in the accepted-risk documents`,
			"2 documents, 1 entry; skipped 0 documents, 1 entry, 0 products",
			func(extra int) []testserver.File {
				bulk := strings.Replace(riskDoc, `"name":`, `"aliases":[`+strings.Repeat(`"",`, maxSourceEntries-3+extra)+`""],"name":`, 1)
				return []testserver.File{{Name: "risks/a.json", Body: bulk}, {Name: "risks/b.json", Body: riskDoc}}
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			s := newConfigTest(newTestController(t))
			s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{
				Kind: sourcev1.ExternalArtifactKind, Name: "policies", Path: "vex",
			}}
			s.createRisks(t)
			exact := s.publishRisks(t, "exact", append(tt.files(0), goodVEXFile)...)
			s.expectRisksApplied(t, exact, tt.atLimit)
			over := s.publishRisks(t, "over", append(tt.files(1), goodVEXFile)...)
			g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 750 * time.Millisecond}))
			s.refresh(ctx, g)
			g.Expect(conditions.GetReason(s.obj, riskReady)).To(Equal(meta.ArtifactFailedReason))
			g.Expect(conditions.GetMessage(s.obj, riskReady)).To(ContainSubstring(tt.failure))
			g.Expect(s.obj.Status.AcceptedRisksSource.LastAppliedDigest).To(Equal(exact.Digest))
			g.Expect(s.obj.Status.VEXSource.LastAppliedDigest).To(Equal(over.Digest))
		})
	}
}

func TestScannerConfigReconciler_DocumentSourceRetries(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newConfigTest(newTestController(t))
	s.obj.Spec.VEX = &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{
		Kind: sourcev1.BucketKind, Name: "missing",
	}}
	s.createRisks(t)
	for i := range 2 {
		g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 750 * time.Millisecond << i}))
	}
	good := s.publishRisks(t, "available", testserver.File{Name: "risks/app.json", Body: riskDoc})
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 3 * time.Second}))
	s.refresh(ctx, g)
	g.Expect(conditions.IsTrue(s.obj, riskReady)).To(BeTrue())
	g.Expect(s.obj.Status.AcceptedRisksSource.LastAppliedDigest).To(Equal(good.Digest))
	g.Expect(conditions.IsFalse(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeTrue())

	s.publishRisks(t, "broken", testserver.File{Name: "risks/app.json", Body: `null`})
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 750 * time.Millisecond}))
	s.publishVEX(t, "available", goodVEXFile)
	g.Expect(s.reconcile(ctx)).To(Equal(ctrl.Result{RequeueAfter: 1500 * time.Millisecond}))
	s.refresh(ctx, g)
	g.Expect(conditions.IsReady(s.obj)).To(BeTrue())
	g.Expect(conditions.IsFalse(s.obj, riskReady)).To(BeTrue())
	g.Expect(s.obj.Status.AcceptedRisksSource.LastAppliedDigest).To(Equal(good.Digest))
	g.Expect(conditions.IsTrue(s.obj, fluxcdv1.VEXSourceReadyCondition)).To(BeTrue())
}
