// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sync/atomic"

	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/vex"
)

const (
	maxDocuments        = 1_000
	maxDocumentBytes    = 8 << 20
	maxSourceStatements = 10_000
	maxSourceEntries    = 100_000
	maxLoggedSkips      = 100
)

// VEXStore publishes the OpenVEX statements in force to scans.
type VEXStore = documentStore[*vex.Document, vex.Source]

// AcceptedRisksStore publishes the accepted-risk matcher in force to scans.
type AcceptedRisksStore = documentStore[[]vex.AcceptedRisk, vex.AcceptedRiskMatcher]

type parsedDocument interface {
	*vex.Document | []vex.AcceptedRisk
}

type documentReader[D parsedDocument] struct {
	label, title, document   string
	item, listField          string
	countAllJSON             bool
	condition, skippedReason string
	parse                    func(string, []byte, *vex.Budget) (D, []vex.Skip, error)
	length                   func(D) int
}

// documentStore publishes an immutable matcher. Only the ScannerConfig worker accesses
// the stored documents and the source reconciliation state.
type documentStore[D parsedDocument, M any] struct {
	documentReader[D]
	build   func([]D) *M
	source  atomic.Pointer[M]
	changes chan event.TypedGenericEvent[struct{}]

	dir               string
	loaded            bool
	applied           *storedDocuments
	counts            sourceCounts
	limiter           workqueue.TypedRateLimiter[ctrl.Request]
	attemptedRef      fluxcdv1.DocumentSourceReference
	attemptedRevision string
	readDigest        string
	failureLogged     bool
}

// NewVEXStore stores documents under the state path and loads them once the ScannerConfig is known.
func NewVEXStore(statePath string) *VEXStore {
	return &VEXStore{
		label: "VEX", title: "VEX", document: "OpenVEX",
		item: "statement", listField: "statements", countAllJSON: false,
		condition: fluxcdv1.VEXSourceReadyCondition, skippedReason: fluxcdv1.VEXSkippedReason,
		parse: vex.ParseDocument, length: (*vex.Document).Len,
		build: vex.NewSource, dir: filepath.Join(statePath, "vex"), changes: make(chan event.TypedGenericEvent[struct{}], 1),
	}
}

// NewAcceptedRisksStore stores accepted-risk documents separately from OpenVEX documents.
func NewAcceptedRisksStore(statePath string) *AcceptedRisksStore {
	return &AcceptedRisksStore{
		label: "accepted-risk", title: "Accepted-risk", document: "accepted-risk",
		item: "entry", listField: "accepted_risks", countAllJSON: true,
		condition: fluxcdv1.AcceptedRisksSourceReadyCondition, skippedReason: fluxcdv1.AcceptedRisksSkippedReason,
		parse: vex.ParseAcceptedRisks, length: func(entries []vex.AcceptedRisk) int { return len(entries) },
		build: func(docs [][]vex.AcceptedRisk) *vex.AcceptedRiskMatcher {
			return vex.NewAcceptedRiskMatcher(slices.Concat(docs...))
		},
		dir: filepath.Join(statePath, "accepted-risks"), changes: make(chan event.TypedGenericEvent[struct{}], 1),
	}
}

// storedDocuments is the on-disk record of a verified source artifact.
type storedDocuments struct {
	Version   int            `json:"version"`
	Kind      string         `json:"kind"`
	Name      string         `json:"name"`
	Path      string         `json:"path"`
	Revision  string         `json:"revision"`
	Digest    string         `json:"digest"`
	Documents []documentFile `json:"documents"`
}

// documentFile preserves the original document bytes, including any skipped content.
type documentFile struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

func cleanSourcePath(name string) string {
	name = path.Clean(name)
	if name == "." {
		return ""
	}
	return name
}

func cleanSourceRef(ref fluxcdv1.DocumentSourceReference) fluxcdv1.DocumentSourceReference {
	ref.Path = cleanSourcePath(ref.Path)
	return ref
}

func (s *storedDocuments) matches(ref fluxcdv1.DocumentSourceReference) bool {
	return s != nil && s.Kind == ref.Kind && s.Name == ref.Name && s.Path == ref.Path
}

// wake coalesces document changes while a scan notification is pending.
func (s *documentStore[D, M]) wake() {
	select {
	case s.changes <- event.TypedGenericEvent[struct{}]{}:
	default:
	}
}

func (s *documentStore[D, M]) remove(ctx context.Context) {
	if err := os.Remove(filepath.Join(s.dir, "documents.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		ctrl.LoggerFrom(ctx).Error(err, "Could not remove stored "+s.label+" documents")
	}
	if s.applied != nil {
		s.source.Store(nil)
		s.applied = nil
		s.counts = sourceCounts{}
		s.wake()
	}
}

// load reconstructs the set and its counts without notifying the scans.
func (s *documentStore[D, M]) load(ctx context.Context, ref fluxcdv1.DocumentSourceReference) error {
	data, err := os.ReadFile(filepath.Join(s.dir, "documents.json"))
	if err != nil {
		return err
	}
	var record storedDocuments
	if err := json.Unmarshal(data, &record); err != nil {
		return err
	}
	if record.Version != 1 || record.Kind == "" || record.Name == "" || record.Digest == "" {
		return fmt.Errorf("invalid stored %s record", s.label)
	}
	record.Path = cleanSourcePath(record.Path)
	if !record.matches(ref) {
		s.remove(ctx)
		return nil
	}
	reading := s.newReading(ref.Path)
	defer reading.counts.log(ctx, s.label, s.item)
	for _, file := range record.Documents {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := reading.add(file); err != nil {
			return err
		}
	}
	if err := reading.checkUsable(); err != nil {
		return err
	}
	record.Documents = reading.files
	s.applied, s.counts = &record, reading.counts
	s.source.Store(s.build(reading.docs))
	s.attemptedRevision = record.Revision
	return nil
}

// write replaces the stored set at rename. A failed directory sync cannot undo it.
func (s *documentStore[D, M]) write(ctx context.Context, record *storedDocuments) error {
	return replaceFile(filepath.Join(s.dir, "documents.json"), func(f *os.File) error {
		return json.NewEncoder(f).Encode(record)
	}, func(dir string) {
		if err := syncDirectory(dir); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "Could not sync "+s.label+" directory after storing documents", "path", dir)
		}
	})
}

// replaceFile atomically replaces a single writer's file and syncs the directories it changes.
func replaceFile(name string, write func(*os.File) error, syncDir func(string)) error {
	dir := filepath.Dir(name)
	if err := os.Mkdir(dir, 0o700); err == nil {
		// Even if the write fails, a retry will find the directory already present.
		defer syncDir(filepath.Dir(dir))
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	tmp := name + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err = write(f); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(tmp, name); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

func syncDirectory(dirPath string) error {
	dir, err := os.Open(dirPath)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// publish swaps a stored set into force and notifies the scans if the files changed.
func (s *documentStore[D, M]) publish(record *storedDocuments, reading *documentReading[D]) {
	changed := s.applied == nil || !slices.EqualFunc(s.applied.Documents, record.Documents, func(a, b documentFile) bool {
		return a.Path == b.Path && bytes.Equal(a.Data, b.Data)
	})
	s.applied, s.counts = record, reading.counts
	s.source.Store(s.build(reading.docs))
	if changed {
		s.wake()
	}
}

// documentReading collects the documents and charges one budget for the whole source revision.
type documentReading[D parsedDocument] struct {
	documentReader[D]
	path   string
	files  []documentFile
	bytes  int
	docs   []D
	budget vex.Budget
	counts sourceCounts
}

// sourceCounts bounds the retained skip details without truncating any count.
type sourceCounts struct {
	documents        int
	entries          int
	skippedDocuments int
	skippedEntries   int
	skippedProducts  int
	first            []vex.Skip
}

// sourceRejection contains a reportable reason for rejecting a revision's contents.
type sourceRejection string

func (e sourceRejection) Error() string { return string(e) }

func (r documentReader[D]) newReading(specPath string) *documentReading[D] {
	return &documentReading[D]{documentReader: r, path: specPath, budget: vex.Budget{Statements: maxSourceStatements, Entries: maxSourceEntries}}
}

func (r *documentReading[D]) add(file documentFile) error {
	before := r.budget
	doc, skips, err := r.parse(file.Path, file.Data, &r.budget)
	if errors.Is(err, vex.ErrOverLimit) {
		statementsExceeded := r.budget.Statements == 0
		if statementsExceeded && r.budget.Entries == 0 {
			// The parser has one error for both limits. One extra statement
			// distinguishes an exhausted entry budget from a statement overrun.
			probe := before
			probe.Statements++
			_, _, _ = r.parse(file.Path, file.Data, &probe)
			statementsExceeded = probe.Statements == 0
		}
		if statementsExceeded {
			return sourceRejection(fmt.Sprintf("more than 10,000 %s in the %s documents under %q", plural(r.item), r.document, r.path))
		}
		return sourceRejection(fmt.Sprintf("more than 100,000 products, subcomponents and aliases in the %s documents under %q", r.document, r.path))
	}
	if err != nil || (doc == nil && len(skips) == 0) {
		return err
	}
	for _, skip := range skips {
		switch skip.Kind {
		case vex.SkipDocument:
			r.counts.skippedDocuments++
		case vex.SkipStatement, vex.SkipEntry:
			r.counts.skippedEntries++
		case vex.SkipProduct:
			r.counts.skippedProducts++
		}
		if len(r.counts.first) < maxLoggedSkips {
			r.counts.first = append(r.counts.first, skip)
		}
	}
	if len(r.files) == maxDocuments {
		return sourceRejection(fmt.Sprintf("more than 1,000 %s documents under %q", r.document, r.path))
	}
	r.bytes += len(file.Data)
	if r.bytes > maxDocumentBytes {
		return r.tooLarge()
	}
	r.files = append(r.files, file)
	if doc != nil {
		r.docs = append(r.docs, doc)
		r.counts.documents++
		r.counts.entries += r.length(doc)
	}
	return nil
}

// checkUsable rejects an all-skipped revision but allows removal of the last document.
func (r *documentReading[D]) checkUsable() error {
	if len(r.docs) == 0 && r.counts.skippedDocuments > 0 {
		return sourceRejection(fmt.Sprintf("no usable %s document under %q (%d skipped)", r.document, r.path, r.counts.skippedDocuments))
	}
	return nil
}

func (r *documentReading[D]) tooLarge() error {
	return sourceRejection(fmt.Sprintf("the %s documents under %q are larger than 8 MiB", r.document, r.path))
}

func (c *sourceCounts) log(ctx context.Context, label, item string) {
	log := ctrl.LoggerFrom(ctx)
	for _, skip := range c.first {
		log.Info("Skipped "+label+" content", "document", fmt.Sprintf("%.64q", skip.Path),
			item, skip.Statement, "field", skip.Field, "reason", skip.Reason)
	}
	if n := c.skippedDocuments + c.skippedEntries + c.skippedProducts - len(c.first); n > 0 {
		log.Info("Further "+label+" skips omitted", "count", n)
	}
}

func plural(noun string) string {
	if noun == "entry" {
		return "entries"
	}
	return noun + "s"
}

func itemCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %s", n, plural(noun))
}

func (c *sourceCounts) summary(item string) string {
	msg := itemCount(c.documents, "document") + ", " + itemCount(c.entries, item)
	if len(c.first) != 0 {
		msg += fmt.Sprintf("; skipped %s, %s, %s", itemCount(c.skippedDocuments, "document"),
			itemCount(c.skippedEntries, item), itemCount(c.skippedProducts, "product"))
	}
	return msg
}
