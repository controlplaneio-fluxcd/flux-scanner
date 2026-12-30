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

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/vex"
)

const (
	maxVEXDocuments  = 1_000
	maxVEXBytes      = 8 << 20
	maxVEXStatements = 10_000
	maxVEXEntries    = 100_000
	maxLoggedSkips   = 100
)

// VEXStore publishes immutable statements to the scans. Only the ScannerConfig
// worker accesses the stored documents and the source reconciliation state.
type VEXStore struct {
	source  atomic.Pointer[vex.Source]
	changes chan event.TypedGenericEvent[struct{}]

	dir               string
	loaded            bool
	applied           *storedVEX
	counts            vexCounts
	attemptedRef      fluxcdv1.VEXSourceReference
	attemptedRevision string
	readDigest        string
	failureLogged     bool
}

// NewVEXStore stores documents under the state path and loads them once the ScannerConfig is known.
func NewVEXStore(statePath string) *VEXStore {
	return &VEXStore{dir: filepath.Join(statePath, "vex"), changes: make(chan event.TypedGenericEvent[struct{}], 1)}
}

// storedVEX is the on-disk record of a verified source artifact.
type storedVEX struct {
	Version   int       `json:"version"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Revision  string    `json:"revision"`
	Digest    string    `json:"digest"`
	Documents []vexFile `json:"documents"`
}

// vexFile preserves the original document bytes, including any skipped content.
type vexFile struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

func cleanVEXPath(name string) string {
	name = path.Clean(name)
	if name == "." {
		return ""
	}
	return name
}

func cleanVEXRef(ref fluxcdv1.VEXSourceReference) fluxcdv1.VEXSourceReference {
	ref.Path = cleanVEXPath(ref.Path)
	return ref
}

func (s *storedVEX) matches(ref fluxcdv1.VEXSourceReference) bool {
	return s != nil && s.Kind == ref.Kind && s.Name == ref.Name && s.Path == ref.Path
}

// wake coalesces document changes while a scan notification is pending.
func (s *VEXStore) wake() {
	select {
	case s.changes <- event.TypedGenericEvent[struct{}]{}:
	default:
	}
}

func (s *VEXStore) remove(ctx context.Context) {
	if err := os.Remove(filepath.Join(s.dir, "documents.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		ctrl.LoggerFrom(ctx).Error(err, "Could not remove stored VEX documents")
	}
	if s.applied != nil {
		s.source.Store(nil)
		s.applied = nil
		s.counts = vexCounts{}
		s.wake()
	}
}

// load reconstructs the set and its counts without notifying the scans.
func (s *VEXStore) load(ctx context.Context, ref fluxcdv1.VEXSourceReference) error {
	data, err := os.ReadFile(filepath.Join(s.dir, "documents.json"))
	if err != nil {
		return err
	}
	var record storedVEX
	if err := json.Unmarshal(data, &record); err != nil {
		return err
	}
	if record.Version != 1 || record.Kind == "" || record.Name == "" || record.Digest == "" {
		return errors.New("invalid stored VEX record")
	}
	record.Path = cleanVEXPath(record.Path)
	if !record.matches(ref) {
		s.remove(ctx)
		return nil
	}
	reading := newVEXReading(ref.Path)
	defer reading.counts.log(ctx)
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
	s.source.Store(vex.NewSource(reading.docs))
	s.attemptedRevision = record.Revision
	return nil
}

// write replaces the stored set at rename. A failed directory sync cannot undo it.
func (s *VEXStore) write(ctx context.Context, record *storedVEX) error {
	return replaceFile(filepath.Join(s.dir, "documents.json"), func(f *os.File) error {
		return json.NewEncoder(f).Encode(record)
	}, func(dir string) {
		if err := syncDirectory(dir); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "Could not sync VEX directory after storing documents", "path", dir)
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
func (s *VEXStore) publish(record *storedVEX, reading *vexReading) {
	changed := s.applied == nil || !slices.EqualFunc(s.applied.Documents, record.Documents, func(a, b vexFile) bool {
		return a.Path == b.Path && bytes.Equal(a.Data, b.Data)
	})
	s.applied, s.counts = record, reading.counts
	s.source.Store(vex.NewSource(reading.docs))
	if changed {
		s.wake()
	}
}

// vexReading retains only OpenVEX files and charges one budget for the whole revision.
type vexReading struct {
	path   string
	files  []vexFile
	bytes  int
	docs   []*vex.Document
	budget vex.Budget
	counts vexCounts
}

// vexCounts bounds the retained skip details without truncating any count.
type vexCounts struct {
	documents         int
	statements        int
	skippedDocuments  int
	skippedStatements int
	skippedProducts   int
	first             []vex.Skip
}

// vexRejection contains a fixed, reportable reason for rejecting a revision's contents.
type vexRejection string

func (e vexRejection) Error() string { return string(e) }

func newVEXReading(specPath string) *vexReading {
	return &vexReading{path: specPath, budget: vex.Budget{Statements: maxVEXStatements, Entries: maxVEXEntries}}
}

func (r *vexReading) add(file vexFile) error {
	before := r.budget
	doc, skips, err := vex.ParseDocument(file.Path, file.Data, &r.budget)
	if errors.Is(err, vex.ErrOverLimit) {
		statementsExceeded := r.budget.Statements == 0
		if statementsExceeded && r.budget.Entries == 0 {
			// The parser has one error for both limits. One extra statement
			// distinguishes an exhausted entry budget from a statement overrun.
			probe := before
			probe.Statements++
			_, _, _ = vex.ParseDocument(file.Path, file.Data, &probe)
			statementsExceeded = probe.Statements == 0
		}
		if statementsExceeded {
			return vexRejection(fmt.Sprintf("more than 10,000 statements in the OpenVEX documents under %q", r.path))
		}
		return vexRejection(fmt.Sprintf("more than 100,000 products, subcomponents and aliases in the OpenVEX documents under %q", r.path))
	}
	if err != nil || (doc == nil && len(skips) == 0) {
		return err
	}
	for _, skip := range skips {
		switch skip.Kind {
		case vex.SkipDocument:
			r.counts.skippedDocuments++
		case vex.SkipStatement:
			r.counts.skippedStatements++
		case vex.SkipProduct:
			r.counts.skippedProducts++
		}
		if len(r.counts.first) < maxLoggedSkips {
			r.counts.first = append(r.counts.first, skip)
		}
	}
	if len(r.files) == maxVEXDocuments {
		return vexRejection(fmt.Sprintf("more than 1,000 OpenVEX documents under %q", r.path))
	}
	r.bytes += len(file.Data)
	if r.bytes > maxVEXBytes {
		return vexRejection(fmt.Sprintf("the OpenVEX documents under %q are larger than 8 MiB", r.path))
	}
	r.files = append(r.files, file)
	if doc != nil {
		r.docs = append(r.docs, doc)
		r.counts.documents++
		r.counts.statements += doc.Len()
	}
	return nil
}

// checkUsable rejects an all-skipped revision but allows removal of the last document.
func (r *vexReading) checkUsable() error {
	if len(r.docs) == 0 && r.counts.skippedDocuments > 0 {
		return vexRejection(fmt.Sprintf("no usable OpenVEX document under %q (%d skipped)", r.path, r.counts.skippedDocuments))
	}
	return nil
}

func (c *vexCounts) log(ctx context.Context) {
	log := ctrl.LoggerFrom(ctx)
	for _, skip := range c.first {
		log.Info("Skipped VEX content", "document", fmt.Sprintf("%.64q", skip.Path),
			"statement", skip.Statement, "field", skip.Field, "reason", skip.Reason)
	}
	if n := c.skippedDocuments + c.skippedStatements + c.skippedProducts - len(c.first); n > 0 {
		log.Info("Further VEX skips omitted", "count", n)
	}
}

func vexCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func (c *vexCounts) summary() string {
	msg := vexCount(c.documents, "document") + ", " + vexCount(c.statements, "statement")
	if len(c.first) != 0 {
		msg += fmt.Sprintf("; skipped %s, %s, %s", vexCount(c.skippedDocuments, "document"),
			vexCount(c.skippedStatements, "statement"), vexCount(c.skippedProducts, "product"))
	}
	return msg
}
