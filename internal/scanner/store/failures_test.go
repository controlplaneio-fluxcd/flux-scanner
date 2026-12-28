// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// A store whose volume is gone reports it from every call, and takes
// nothing for stored that is not.
func TestStore_Closed(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)
	saveSBOM(t, st, key(digestA), 1, "sbom A")
	writeFindings(t, st, key(digestA), 1, "b1")
	upload := st.uploads[key(digestA)]
	builds, err := st.Builds(DatabaseDir)
	g.Expect(err).ToNot(HaveOccurred())
	install(t, builds, "v1", "one")
	download(t, builds, "two")
	open, err := st.CreateTemp()
	g.Expect(err).ToNot(HaveOccurred())

	g.Expect(st.Close()).To(Succeed())

	tests := []struct {
		name string
		call func() error
	}{
		{name: "CreateTemp", call: func() error { _, err := st.CreateTemp(); return err }},
		{name: "SaveSBOM", call: func() error { return st.SaveSBOM(open, key(digestB), 1) }},
		{name: "SBOMRevisions", call: func() error { _, err := st.SBOMRevisions(key(digestA)); return err }},
		{name: "ExtractSBOM", call: func() error { _, _, err := st.ExtractSBOM(key(digestA), 1); return err }},
		{name: "RemoveOtherSBOMs", call: func() error { return st.RemoveOtherSBOMs(key(digestA), 2) }},
		{name: "RemoveSBOM", call: func() error { return st.RemoveSBOM(key(digestA), 1, upload) }},
		{name: "SBOMs", call: func() error { _, err := st.SBOMs(); return err }},
		{name: "Touch", call: func() error { return st.Touch([]scanner.ImageKey{key(digestA)}, time.Now()) }},
		{name: "RemoveUnused", call: func() error { _, err := st.RemoveUnused(time.Now()); return err }},
		{name: "WriteFindings", call: func() error {
			return st.WriteFindings(key(digestA), scanner.ScanResult{SBOMRevision: 1}, upload)
		}},
		{name: "ReadFindings", call: func() error { _, err := st.ReadFindings(key(digestA)); return err }},
		{name: "RemoveFindingsWithoutSBOM", call: func() error { _, err := st.RemoveFindingsWithoutSBOM(); return err }},
		{name: "Builds", call: func() error { _, err := st.Builds(JavaIndexDir); return err }},
		{name: "Builds.Current", call: func() error { _, _, err := builds.Current(); return err }},
		{name: "Builds.List", call: func() error { _, err := builds.List(); return err }},
		{name: "Builds.Next", call: func() error { _, err := builds.Next(); return err }},
		{name: "Builds.DiscardNext", call: builds.DiscardNext},
		{name: "Builds.Switch", call: func() error { return builds.Switch("v2") }},
		{name: "Builds.Remove", call: func() error { return builds.Remove("v0") }},
		{name: "Builds.RemoveCurrent", call: builds.RemoveCurrent},
		{name: "Builds.Size", call: func() error { _, err := builds.Size("v1"); return err }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			err := tt.call()
			g.Expect(err).To(HaveOccurred())
			g.Expect(err).ToNot(MatchError(ErrNotFound), "a volume that is gone is not an SBOM that is missing")
		})
	}
}

// readOnly takes the write permission from a directory until the test
// ends. The root user writes anyway, so its tests are skipped.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("the root user writes to a read-only directory")
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
}

// A write that fails leaves what was stored as it was.
func TestStore_ReadOnly(t *testing.T) {
	t.Run("an SBOM is not saved", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		readOnly(t, filepath.Join(st.Dir(), "sboms"))

		tmp, err := st.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(Compress(tmp, strings.NewReader("sbom A"))).To(Succeed())
		g.Expect(st.SaveSBOM(tmp, key(digestA), 1)).To(MatchError(ContainSubstring("failed to create sboms/sha256/")))
		g.Expect(st.SBOMRevisions(key(digestA))).To(BeEmpty())
		g.Expect(os.ReadDir(st.TempDir())).To(BeEmpty(), "the temp file is removed")
	})

	t.Run("an SBOM is not replaced", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "sbom A")
		name, err := sbomFile(key(digestA), 1)
		g.Expect(err).ToNot(HaveOccurred())
		readOnly(t, filepath.Dir(filepath.Join(st.Dir(), filepath.FromSlash(name))))

		tmp, err := st.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(Compress(tmp, strings.NewReader("sbom A, made again"))).To(Succeed())
		g.Expect(st.SaveSBOM(tmp, key(digestA), 1)).To(MatchError(ContainSubstring("into place")))
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("sbom A"))

		// Nor removed.
		g.Expect(st.RemoveSBOM(key(digestA), 1, st.uploads[key(digestA)])).To(MatchError(ContainSubstring("failed to remove")))
		g.Expect(st.RemoveOtherSBOMs(key(digestA), 2)).To(MatchError(ContainSubstring("failed to remove")))
		_, err = st.RemoveUnused(time.Now().Add(time.Hour))
		g.Expect(err).To(MatchError(ContainSubstring("failed to remove")))
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("sbom A"))
	})

	t.Run("findings are not written", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "sbom A")
		readOnly(t, filepath.Join(st.Dir(), "findings"))

		result := scanner.ScanResult{Engine: "grype", SBOMRevision: 1}
		g.Expect(st.WriteFindings(key(digestA), result, st.uploads[key(digestA)])).
			To(MatchError(ContainSubstring("failed to create findings/sha256/")))
		_, err := st.ReadFindings(key(digestA))
		g.Expect(err).To(MatchError(ErrNotFound))
		g.Expect(os.ReadDir(st.TempDir())).To(BeEmpty())
	})

	t.Run("a temp file is not created", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		readOnly(t, st.TempDir())

		_, err := st.CreateTemp()
		g.Expect(err).To(HaveOccurred())
		_, _, err = st.ExtractSBOM(key(digestA), 1)
		g.Expect(err).To(MatchError(ErrNotFound))
		saveErr := st.WriteFindings(key(digestA), scanner.ScanResult{SBOMRevision: 1}, 0)
		g.Expect(saveErr).To(MatchError(ContainSubstring("failed to create a temp file")))
	})

	t.Run("a database build is not switched", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		builds, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())
		install(t, builds, "v1", "one")
		download(t, builds, "two")
		readOnly(t, filepath.Join(st.Dir(), DatabaseDir))

		g.Expect(builds.Switch("v2")).To(MatchError(ContainSubstring("failed to rename db/next to db/v2")))
		g.Expect(builds.RemoveCurrent()).To(MatchError(ContainSubstring("failed to remove the link of db")))
		_, err = builds.Next()
		g.Expect(err).To(HaveOccurred())
		g.Expect(builds.Remove("next")).ToNot(Succeed())

		current, dir, err := builds.Current()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(current).To(Equal("v1"))
		g.Expect(os.ReadFile(filepath.Join(dir, "6", "vulnerability.db"))).To(Equal([]byte("one")))

		// The leftovers cannot be removed at the next start, which says so.
		_, err = st.Builds(DatabaseDir)
		g.Expect(err).To(MatchError(ContainSubstring("failed to remove db/next")))
	})

	t.Run("a database directory is not created", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		readOnly(t, st.Dir())

		_, err := st.Builds(DatabaseDir)
		g.Expect(err).To(MatchError(ContainSubstring("failed to create db")))
	})
}

// Open reports a directory that it cannot use.
func TestOpen_Fails(t *testing.T) {
	t.Run("the directory is a file", func(t *testing.T) {
		g := NewWithT(t)
		file := filepath.Join(t.TempDir(), "scanner")
		g.Expect(os.WriteFile(file, nil, 0o644)).To(Succeed())
		_, err := Open(file, "grype")
		g.Expect(err).To(HaveOccurred())
	})

	t.Run("the directory cannot be written to", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()
		readOnly(t, dir)
		_, err := Open(dir, "grype")
		g.Expect(err).To(HaveOccurred())
	})

	t.Run("the directory of the engine cannot be written to", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()
		g.Expect(os.Mkdir(filepath.Join(dir, "grype"), 0o755)).To(Succeed())
		readOnly(t, filepath.Join(dir, "grype"))
		_, err := Open(dir, "grype")
		g.Expect(err).To(HaveOccurred())
	})

	t.Run("tmp cannot be emptied", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()
		st, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		tmp, err := st.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(tmp.Close()).To(Succeed())
		g.Expect(st.Close()).To(Succeed())
		readOnly(t, filepath.Join(dir, "grype", "tmp"))

		_, err = Open(dir, "grype")
		g.Expect(err).To(HaveOccurred())
	})
}

// What the store did not write is not taken for an SBOM or for findings.
func TestStore_ForeignFiles(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)
	saveSBOM(t, st, key(digestA), 1, "sbom A")
	writeFindings(t, st, key(digestA), 1, "b1")
	name, err := sbomFile(key(digestA), 1)
	g.Expect(err).ToNot(HaveOccurred())
	sboms := filepath.Join(st.Dir(), "sboms")
	dir := filepath.Dir(filepath.Join(st.Dir(), filepath.FromSlash(name)))

	for _, foreign := range []string{"README", "linux-arm64.json.zst", "linux-arm64.r0x1.json.zst", "linux.r1.json.zst", "Linux-arm64.r1.json.zst"} {
		g.Expect(os.WriteFile(filepath.Join(dir, foreign), []byte("x"), 0o644)).To(Succeed())
	}
	g.Expect(os.Mkdir(filepath.Join(sboms, "sha256", "not-a-digest"), 0o755)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(sboms, "sha256", "not-a-digest", "linux-arm64.r1.json.zst"), []byte("x"), 0o644)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(st.Dir(), "findings", "sha256", strings.TrimPrefix(digestA, "sha256:"), "notes.txt"), []byte("x"), 0o644)).To(Succeed())

	list, err := st.SBOMs()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(list).To(HaveLen(1))
	g.Expect(list[0].Key).To(Equal(key(digestA)))
	g.Expect(st.SBOMRevisions(key(digestA))).To(Equal([]int{1}))
	g.Expect(st.RemoveUnused(time.Now().Add(-time.Hour))).To(BeZero())
	_, err = st.ReadFindings(key(digestA))
	g.Expect(err).ToNot(HaveOccurred())

	// A file where a directory of digests belongs cannot be listed.
	g.Expect(os.WriteFile(filepath.Join(sboms, "sha512"), nil, 0o644)).To(Succeed())
	_, err = st.SBOMs()
	g.Expect(err).To(MatchError(ContainSubstring("failed to list the SBOMs")))
	_, err = st.RemoveUnused(time.Now())
	g.Expect(err).To(MatchError(ContainSubstring("failed to list the SBOMs")))
	g.Expect(os.Remove(filepath.Join(sboms, "sha512"))).To(Succeed())

	g.Expect(os.WriteFile(filepath.Join(st.Dir(), "findings", "sha512"), nil, 0o644)).To(Succeed())
	_, err = st.RemoveUnused(time.Now().Add(-time.Hour))
	g.Expect(err).To(MatchError(ContainSubstring("failed to list the findings")))
}

// An SBOM cannot be handed to the engine without room for it in tmp/.
func TestStore_ExtractSBOM_NoTemp(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)
	saveSBOM(t, st, key(digestA), 1, "sbom A")
	readOnly(t, st.TempDir())

	_, _, err := st.ExtractSBOM(key(digestA), 1)
	g.Expect(err).To(HaveOccurred())
	g.Expect(err).ToNot(MatchError(ErrNotFound))
	g.Expect(st.SBOMRevisions(key(digestA))).To(Equal([]int{1}), "the SBOM is not taken for damaged")
}

// A build can hold links, which are not synced and not counted.
func TestBuilds_Links(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)
	builds, err := st.Builds(DatabaseDir)
	g.Expect(err).ToNot(HaveOccurred())
	download(t, builds, "one")
	g.Expect(os.Symlink("6/vulnerability.db", filepath.Join(builds.Dir("next"), "latest.db"))).To(Succeed())

	g.Expect(builds.Switch("v1")).To(Succeed())
	g.Expect(os.ReadFile(filepath.Join(builds.Dir("v1"), "latest.db"))).To(Equal([]byte("one")))
	g.Expect(builds.Size("v1")).To(Equal(int64(len("one") + len("{}"))))
}

// A temp file that cannot be made durable is not moved into place.
func TestStore_TempNotDurable(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)
	saveSBOM(t, st, key(digestA), 1, "sbom A")
	writeFindings(t, st, key(digestA), 1, "b1")

	tmp, err := st.CreateTemp()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(Compress(tmp, strings.NewReader("sbom A, made again"))).To(Succeed())
	g.Expect(tmp.Close()).To(Succeed())

	g.Expect(st.SaveSBOM(tmp, key(digestA), 1)).To(MatchError(ContainSubstring("failed to sync")))
	g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("sbom A"))
	_, err = st.ReadFindings(key(digestA))
	g.Expect(err).ToNot(HaveOccurred(), "the findings of the SBOM that stays are kept")
	g.Expect(os.ReadDir(st.TempDir())).To(BeEmpty())
}
