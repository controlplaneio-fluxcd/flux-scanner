// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package store

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	digestA = "sha256:1789cb9924bd0f2b8f1a4c8f4c1e3c1f6e0d6a3a4c1a2b3c4d5e6f708192a3b4"
	digestB = "sha256:88a0bd7f3e80aa11bb22cc33dd44ee55ff66778899aabbccddeeff0011223344"
)

var (
	linuxArm64 = scanner.Platform{OS: "linux", Arch: "arm64"}
	linuxAmd64 = scanner.Platform{OS: "linux", Arch: "amd64"}
)

// key returns the key of an image on linux/arm64.
func key(digest string) scanner.ImageKey {
	return scanner.ImageKey{Digest: digest, Platform: linuxArm64}
}

// openStore opens a store of the engine grype in a new directory.
func openStore(t *testing.T) *Store {
	t.Helper()
	g := NewWithT(t)
	st, err := Open(t.TempDir(), "grype")
	g.Expect(err).ToNot(HaveOccurred())
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// saveSBOM stores content as the SBOM of a key at a revision.
func saveSBOM(t *testing.T, st *Store, k scanner.ImageKey, revision int, content string) {
	t.Helper()
	g := NewWithT(t)
	tmp, err := st.CreateTemp()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(Compress(tmp, strings.NewReader(content))).To(Succeed())
	g.Expect(st.SaveSBOM(tmp, k, revision)).To(Succeed())
}

// writeFindings stores findings made from the SBOM of a key at a
// revision with a database build, as a scan of the stored SBOM does.
func writeFindings(t *testing.T, st *Store, k scanner.ImageKey, revision int, database string) {
	t.Helper()
	g := NewWithT(t)
	tmp, upload, err := st.ExtractSBOM(k, revision)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(tmp.Discard()).To(Succeed())
	g.Expect(st.WriteFindings(k, scanner.ScanResult{SBOMRevision: revision, Database: database}, upload)).To(Succeed())
}

// sbomPath and findingsPath return the paths of the files of an image
// from the directory of the store, with forward slashes.
func sbomPath(k scanner.ImageKey, revision int) string {
	name, err := sbomFile(k, revision)
	if err != nil {
		panic(err)
	}
	return name
}

func findingsPath(k scanner.ImageKey) string {
	name, err := findingsFile(k)
	if err != nil {
		panic(err)
	}
	return name
}

// extractSBOM returns the content of the SBOM of a key at a revision.
func extractSBOM(t *testing.T, st *Store, k scanner.ImageKey, revision int) string {
	t.Helper()
	g := NewWithT(t)
	tmp, _, err := st.ExtractSBOM(k, revision)
	g.Expect(err).ToNot(HaveOccurred())
	defer func() { g.Expect(tmp.Discard()).To(Succeed()) }()
	data, err := os.ReadFile(tmp.Path())
	g.Expect(err).ToNot(HaveOccurred())
	return string(data)
}

// files lists the files and links under the directory of the store,
// with forward slashes, in walk order.
func files(t *testing.T, st *Store) []string {
	t.Helper()
	g := NewWithT(t)
	var list []string
	err := filepath.WalkDir(st.Dir(), func(p string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			rel, err := filepath.Rel(st.Dir(), p)
			if err != nil {
				return err
			}
			list = append(list, filepath.ToSlash(rel))
		}
		return nil
	})
	g.Expect(err).ToNot(HaveOccurred())
	return list
}

// logWriter gives every line that is logged to a channel.
type logWriter chan string

// Write gives a line to the channel.
func (w logWriter) Write(p []byte) (int, error) {
	w <- string(p)
	return len(p), nil
}

// One scanner at a time has the directory of an engine: a second one
// waits for the first to close, touches nothing meanwhile, and gives up
// after a time.
func TestOpen_Lock(t *testing.T) {
	// setLock sets the wait for the lock and the time between two tries
	// for the time of a test.
	setLock := func(t *testing.T, wait, retry time.Duration) {
		t.Helper()
		oldWait, oldRetry := lockWait, lockRetry
		lockWait, lockRetry = wait, retry
		t.Cleanup(func() { lockWait, lockRetry = oldWait, oldRetry })
	}

	t.Run("a second open fails while the first one holds the directory", func(t *testing.T) {
		g := NewWithT(t)
		setLock(t, 50*time.Millisecond, 5*time.Millisecond)
		dir := t.TempDir()

		first, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		defer first.Close()
		tmp, err := first.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		_, err = tmp.WriteString("half an upload")
		g.Expect(err).ToNot(HaveOccurred())

		_, err = Open(dir, "grype")
		g.Expect(err).To(MatchError(ErrLocked))
		g.Expect(err).To(MatchError(ContainSubstring(filepath.Join(dir, "grype.lock"))))

		// The file that the first scanner writes is still there, and the
		// first scanner still works.
		g.Expect(tmp.Path()).To(BeARegularFile())
		_, err = tmp.WriteString(", and the rest")
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(tmp.Discard()).To(Succeed())
		saveSBOM(t, first, key(digestA), 1, "sbom")

		// Another engine has another directory, and another lock.
		trivy, err := Open(dir, "trivy")
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(trivy.Close()).To(Succeed())
	})

	t.Run("a second open waits for the first one to close", func(t *testing.T) {
		g := NewWithT(t)
		setLock(t, time.Minute, 5*time.Millisecond)
		lines := make(logWriter, 16)
		old := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(lines, nil)))
		t.Cleanup(func() { slog.SetDefault(old) })
		dir := t.TempDir()

		first, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		tmp, err := first.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(tmp.Close()).To(Succeed())

		type opened struct {
			st  *Store
			err error
		}
		second := make(chan opened, 1)
		go func() {
			st, err := Open(dir, "grype")
			second <- opened{st, err}
		}()

		// The second open says that it waits, once, and waits.
		g.Expect(<-lines).To(And(
			ContainSubstring("waiting for another scanner to release the directory of the engine"),
			ContainSubstring("grype.lock"),
		))
		g.Expect(second).ToNot(Receive())
		g.Expect(tmp.Path()).To(BeARegularFile(), "nothing is removed under the first scanner")

		// The first scanner ends: the second one has the directory,
		// and removes what the first one left in tmp/.
		g.Expect(first.Close()).To(Succeed())
		got := <-second
		g.Expect(got.err).ToNot(HaveOccurred())
		defer got.st.Close()
		g.Expect(tmp.Path()).ToNot(BeAnExistingFile())
		g.Expect(lines).To(BeEmpty())
	})

	t.Run("a store that fails to open releases the directory", func(t *testing.T) {
		g := NewWithT(t)
		setLock(t, 50*time.Millisecond, 5*time.Millisecond)
		dir := t.TempDir()
		g.Expect(os.Mkdir(filepath.Join(dir, "grype"), 0o755)).To(Succeed())
		if os.Getuid() == 0 {
			t.Skip("the root user writes to a directory without permissions")
		}
		g.Expect(os.Chmod(filepath.Join(dir, "grype"), 0o555)).To(Succeed())

		_, err := Open(dir, "grype")
		g.Expect(err).To(HaveOccurred())
		g.Expect(err).ToNot(MatchError(ErrLocked))

		g.Expect(os.Chmod(filepath.Join(dir, "grype"), 0o755)).To(Succeed())
		st, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(st.Close()).To(Succeed())
	})
}

func TestTryLockFile_Replaced(t *testing.T) {
	g := NewWithT(t)
	volume, err := os.OpenRoot(t.TempDir())
	g.Expect(err).NotTo(HaveOccurred())
	defer volume.Close()

	const name = "grype.lock"
	stale, err := volume.Create(name)
	g.Expect(err).NotTo(HaveOccurred())
	defer stale.Close()

	// Cleanup unlinks the file after the first scanner opens it. Another
	// scanner creates and locks its replacement before the first takes flock.
	g.Expect(volume.Remove(name)).To(Succeed())
	current, err := lockDir(volume, "grype", 0)
	g.Expect(err).NotTo(HaveOccurred())
	defer current.Close()

	locked, err := tryLockFile(volume, name, stale)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(locked).To(BeFalse())
}

func TestOpen_CleanupOtherEngine(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	g.Expect(os.Mkdir(filepath.Join(dir, "other"), 0o755)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(dir, "other.lock"), []byte("keep"), 0o644)).To(Succeed())
	previous, err := Open(dir, "grype")
	g.Expect(err).NotTo(HaveOccurred())
	saveSBOM(t, previous, key(digestA), 1, "in use")

	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	next, err := Open(dir, "trivy")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(logs.String()).To(ContainSubstring("skipping cleanup of a running scanner"))
	g.Expect(filepath.Join(dir, "grype.lock")).To(BeARegularFile())
	g.Expect(extractSBOM(t, previous, key(digestA), 1)).To(Equal("in use"))
	g.Expect(next.Close()).To(Succeed())
	g.Expect(previous.Close()).To(Succeed())

	next, err = Open(dir, "trivy")
	g.Expect(err).NotTo(HaveOccurred())
	defer next.Close()
	for _, name := range []string{"grype", "grype.lock"} {
		_, err := os.Lstat(filepath.Join(dir, name))
		g.Expect(err).To(MatchError(os.ErrNotExist))
	}
	g.Expect(filepath.Join(dir, "other")).To(BeADirectory())
	g.Expect(os.ReadFile(filepath.Join(dir, "other.lock"))).To(Equal([]byte("keep")))
}

func TestOpen_CleanupError(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	g.Expect(os.WriteFile(filepath.Join(dir, "trivy"), []byte("not a directory"), 0o644)).To(Succeed())
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	st, err := Open(dir, "grype")
	g.Expect(err).NotTo(HaveOccurred())
	defer st.Close()
	g.Expect(logs.String()).To(ContainSubstring("trivy is not an engine directory"))
	g.Expect(os.ReadFile(filepath.Join(dir, "trivy"))).To(Equal([]byte("not a directory")))
}

func TestOpen(t *testing.T) {
	t.Run("creates the layout of the engine", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()

		st, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		defer st.Close()

		g.Expect(st.Dir()).To(Equal(filepath.Join(dir, "grype")))
		g.Expect(st.TempDir()).To(Equal(filepath.Join(dir, "grype", "tmp")))
		for _, name := range []string{"sboms", "findings", "tmp"} {
			g.Expect(filepath.Join(dir, "grype", name)).To(BeADirectory())
		}
	})

	// A kill between the write to tmp/ and the rename leaves the file in tmp/.
	t.Run("removes what a kill left in tmp", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()

		st, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		saveSBOM(t, st, key(digestA), 1, "kept")
		tmp, err := st.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		_, err = tmp.WriteString("half an upload")
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(tmp.Close()).To(Succeed())
		g.Expect(os.MkdirAll(filepath.Join(st.TempDir(), "getter123", "sub"), 0o755)).To(Succeed())
		g.Expect(os.WriteFile(filepath.Join(st.TempDir(), "getter123", "sub", "db.tar.zst"), []byte("x"), 0o644)).To(Succeed())
		g.Expect(st.Close()).To(Succeed())

		st, err = Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		defer st.Close()
		g.Expect(st.TempDir()).To(BeADirectory())
		g.Expect(files(t, st)).To(Equal([]string{
			"sboms/sha256/" + strings.TrimPrefix(digestA, "sha256:") + "/linux-arm64.r1.json.zst",
		}))
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("kept"))
	})

	t.Run("two engines do not share files", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()

		grype, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		defer grype.Close()
		trivy, err := Open(dir, "trivy")
		g.Expect(err).ToNot(HaveOccurred())
		defer trivy.Close()

		saveSBOM(t, grype, key(digestA), 1, "syft")
		g.Expect(trivy.SBOMRevisions(key(digestA))).To(BeEmpty())
	})

	t.Run("refuses a directory it cannot create", func(t *testing.T) {
		g := NewWithT(t)
		file := filepath.Join(t.TempDir(), "file")
		g.Expect(os.WriteFile(file, nil, 0o644)).To(Succeed())

		_, err := Open(file, "grype")
		g.Expect(err).To(MatchError(ContainSubstring("failed to create the engine directory")))
	})

	for _, engine := range []string{"", "Grype", "../grype", "gr/ype", "gr ype", ".", "..", "-grype", strings.Repeat("a", 33)} {
		t.Run("refuses the engine name "+engine, func(t *testing.T) {
			g := NewWithT(t)
			_, err := Open(t.TempDir(), engine)
			g.Expect(err).To(MatchError(ContainSubstring("cannot be a directory name")))
		})
	}
}

func TestStore_SBOM(t *testing.T) {
	t.Run("is stored under its digest, platform and revision", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)

		saveSBOM(t, st, key(digestA), 3, `{"packages":[]}`)

		g.Expect(files(t, st)).To(Equal([]string{
			"sboms/sha256/" + strings.TrimPrefix(digestA, "sha256:") + "/linux-arm64.r3.json.zst",
		}))
		g.Expect(st.SBOMRevisions(key(digestA))).To(Equal([]int{3}))
		g.Expect(extractSBOM(t, st, key(digestA), 3)).To(Equal(`{"packages":[]}`))
		g.Expect(files(t, st)).To(HaveLen(1), "the extracted copy is discarded")
	})

	t.Run("is replaced by an upload of the same revision", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)

		saveSBOM(t, st, key(digestA), 1, "first")
		saveSBOM(t, st, key(digestA), 1, "second")

		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("second"))
		g.Expect(files(t, st)).To(HaveLen(1))
	})

	t.Run("has one file per platform and per revision", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		amd64 := scanner.ImageKey{Digest: digestA, Platform: linuxAmd64}

		saveSBOM(t, st, key(digestA), 1, "arm64 r1")
		saveSBOM(t, st, key(digestA), 2, "arm64 r2")
		saveSBOM(t, st, amd64, 1, "amd64 r1")

		g.Expect(st.SBOMRevisions(key(digestA))).To(Equal([]int{1, 2}))
		g.Expect(st.SBOMRevisions(amd64)).To(Equal([]int{1}))
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("arm64 r1"))
		g.Expect(extractSBOM(t, st, key(digestA), 2)).To(Equal("arm64 r2"))
		g.Expect(extractSBOM(t, st, amd64, 1)).To(Equal("amd64 r1"))

		sboms, err := st.SBOMs()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(sboms).To(HaveLen(3))
		for _, sbom := range sboms {
			g.Expect(sbom.Size).To(BeNumerically(">", 0))
			g.Expect(sbom.ModTime).To(BeTemporally("~", time.Now(), time.Minute))
		}
	})

	// Once the findings of the engine's revision are stored, the SBOM of
	// an older revision is of no use, and neither is one of a higher
	// revision, which a newer engine made before a rollback.
	t.Run("the other revisions are removed on request, lower and higher", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		amd64 := scanner.ImageKey{Digest: digestA, Platform: linuxAmd64}

		saveSBOM(t, st, key(digestA), 1, "r1")
		saveSBOM(t, st, key(digestA), 2, "r2")
		saveSBOM(t, st, key(digestA), 3, "r3")
		saveSBOM(t, st, amd64, 1, "amd64 r1")
		writeFindings(t, st, key(digestA), 2, "b1")
		g.Expect(st.RemoveOtherSBOMs(key(digestA), 2)).To(Succeed())

		g.Expect(files(t, st)).To(Equal([]string{
			findingsPath(key(digestA)),
			sbomPath(amd64, 1),
			sbomPath(key(digestA), 2),
		}), "the SBOM of the revision, its findings and the other platform stay")
	})

	// Findings never outlive the SBOM they were made from.
	t.Run("a revision that is removed takes its findings with it", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)

		saveSBOM(t, st, key(digestA), 1, "r1")
		saveSBOM(t, st, key(digestA), 2, "r2")
		writeFindings(t, st, key(digestA), 1, "b1")
		g.Expect(st.RemoveOtherSBOMs(key(digestA), 2)).To(Succeed())

		g.Expect(files(t, st)).To(Equal([]string{sbomPath(key(digestA), 2)}))
	})

	t.Run("a sha512 digest has a directory of its own", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		k := scanner.ImageKey{Digest: "sha512:" + strings.Repeat("ab", 64), Platform: linuxArm64}

		saveSBOM(t, st, k, 1, "sbom")

		g.Expect(files(t, st)).To(Equal([]string{"sboms/sha512/" + strings.Repeat("ab", 64) + "/linux-arm64.r1.json.zst"}))
		sboms, err := st.SBOMs()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(sboms).To(HaveLen(1))
		g.Expect(sboms[0].Key).To(Equal(k))
	})

	t.Run("is missing when it was never stored", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)

		g.Expect(st.SBOMRevisions(key(digestA))).To(BeEmpty())
		_, _, err := st.ExtractSBOM(key(digestA), 1)
		g.Expect(err).To(MatchError(ErrNotFound))
		g.Expect(st.RemoveSBOM(key(digestA), 1, 0)).To(Succeed())
		g.Expect(st.RemoveOtherSBOMs(key(digestA), 2)).To(Succeed())
	})

	t.Run("files that the store did not name are not listed", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "sbom")

		dir := filepath.Join(st.Dir(), "sboms", "sha256", strings.TrimPrefix(digestA, "sha256:"))
		for _, name := range []string{"linux-arm64.json.zst", "linux-arm64.r0.json.zst", "linux-arm64.r1.json", "notes.txt"} {
			g.Expect(os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644)).To(Succeed())
		}
		g.Expect(os.MkdirAll(filepath.Join(st.Dir(), "sboms", "sha256", "not-a-digest"), 0o755)).To(Succeed())
		g.Expect(os.WriteFile(filepath.Join(st.Dir(), "sboms", "sha256", "not-a-digest", "linux-arm64.r1.json.zst"), nil, 0o644)).To(Succeed())

		sboms, err := st.SBOMs()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(sboms).To(HaveLen(1))
		g.Expect(sboms[0].Key).To(Equal(key(digestA)))
		g.Expect(sboms[0].Revision).To(Equal(1))
	})
}

// A digest, a platform and a revision come from a request. None of them
// may become a path outside of the directory of its image.
func TestStore_KeyValidation(t *testing.T) {
	hex := strings.TrimPrefix(digestA, "sha256:")
	tests := []struct {
		name     string
		key      scanner.ImageKey
		revision int
		wantErr  string
	}{
		{name: "no digest", key: scanner.ImageKey{Platform: linuxArm64}, revision: 1, wantErr: "digest is not"},
		{name: "digest without algorithm", key: scanner.ImageKey{Digest: hex, Platform: linuxArm64}, revision: 1, wantErr: "digest is not"},
		{name: "digest of another algorithm", key: scanner.ImageKey{Digest: "md5:" + hex[:32], Platform: linuxArm64}, revision: 1, wantErr: "digest is not"},
		{name: "digest in upper case", key: scanner.ImageKey{Digest: "sha256:" + strings.ToUpper(hex), Platform: linuxArm64}, revision: 1, wantErr: "digest is not"},
		{name: "short digest", key: scanner.ImageKey{Digest: "sha256:" + hex[:63], Platform: linuxArm64}, revision: 1, wantErr: "digest is not"},
		{name: "digest that leaves the directory", key: scanner.ImageKey{Digest: "sha256:../../../" + hex[:55], Platform: linuxArm64}, revision: 1, wantErr: "digest is not"},
		{name: "digest with a line break", key: scanner.ImageKey{Digest: digestA + "\n", Platform: linuxArm64}, revision: 1, wantErr: "digest is not"},
		{name: "no os", key: scanner.ImageKey{Digest: digestA, Platform: scanner.Platform{Arch: "arm64"}}, revision: 1, wantErr: `operating system "" is not valid`},
		{name: "os that leaves the directory", key: scanner.ImageKey{Digest: digestA, Platform: scanner.Platform{OS: "../linux", Arch: "arm64"}}, revision: 1, wantErr: "operating system"},
		{name: "os with a dash", key: scanner.ImageKey{Digest: digestA, Platform: scanner.Platform{OS: "linux-gnu", Arch: "arm64"}}, revision: 1, wantErr: "operating system"},
		{name: "no arch", key: scanner.ImageKey{Digest: digestA, Platform: scanner.Platform{OS: "linux"}}, revision: 1, wantErr: `architecture "" is not valid`},
		{name: "arch with a variant", key: scanner.ImageKey{Digest: digestA, Platform: scanner.Platform{OS: "linux", Arch: "arm/v7"}}, revision: 1, wantErr: "architecture"},
		{name: "arch with a dot", key: scanner.ImageKey{Digest: digestA, Platform: scanner.Platform{OS: "linux", Arch: "arm64.r9"}}, revision: 1, wantErr: "architecture"},
		{name: "arch in upper case", key: scanner.ImageKey{Digest: digestA, Platform: scanner.Platform{OS: "linux", Arch: "ARM64"}}, revision: 1, wantErr: "architecture"},
		{name: "revision zero", key: key(digestA), revision: 0, wantErr: "SBOM revision 0 is not between"},
		{name: "negative revision", key: key(digestA), revision: -1, wantErr: "SBOM revision -1 is not between"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			st := openStore(t)

			tmp, err := st.CreateTemp()
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(st.SaveSBOM(tmp, tt.key, tt.revision)).To(MatchError(ContainSubstring(tt.wantErr)))
			_, _, err = st.ExtractSBOM(tt.key, tt.revision)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(st.RemoveSBOM(tt.key, tt.revision, 0)).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(st.WriteFindings(tt.key, scanner.ScanResult{SBOMRevision: tt.revision}, 0)).
				To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(files(t, st)).To(BeEmpty(), "the temp file is discarded and nothing is written")

			if tt.revision < 1 {
				return
			}
			_, err = st.SBOMRevisions(tt.key)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(st.RemoveOtherSBOMs(tt.key, 2)).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(st.Touch([]scanner.ImageKey{tt.key}, time.Now())).To(MatchError(ContainSubstring(tt.wantErr)))
			_, err = st.ReadFindings(tt.key)
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
		})
	}
}

// An SBOM that does not decompress is treated as missing: it is removed
// with the findings made from it, so that the image gets a new SBOM Job.
func TestStore_DamagedSBOM(t *testing.T) {
	var whole bytes.Buffer
	if err := Compress(&whole, strings.NewReader(strings.Repeat(`{"name":"libsqlite3-0"}`, 4000))); err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(whole.Bytes())
	flipped[len(flipped)/2] ^= 0xff
	wrongSum := bytes.Clone(whole.Bytes())
	wrongSum[len(wrongSum)-1] ^= 0xff

	tests := []struct {
		name    string
		content []byte
	}{
		{name: "cut short", content: whole.Bytes()[:whole.Len()/2]},
		{name: "a changed byte", content: flipped},
		{name: "a changed checksum", content: wrongSum},
		{name: "not zstd", content: []byte(`{"packages":[]}`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			st := openStore(t)
			saveSBOM(t, st, key(digestA), 1, "sbom")
			saveSBOM(t, st, key(digestB), 1, "other image")
			writeFindings(t, st, key(digestA), 1, "b1")

			file := filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1)))
			g.Expect(os.WriteFile(file, tt.content, 0o644)).To(Succeed())

			_, _, err := st.ExtractSBOM(key(digestA), 1)
			g.Expect(err).To(MatchError(ErrNotFound))
			g.Expect(err).To(MatchError(ContainSubstring("is damaged and was removed")))

			g.Expect(files(t, st)).To(Equal([]string{sbomPath(key(digestB), 1)}),
				"the findings made from the damaged SBOM go with it")
			g.Expect(st.SBOMRevisions(key(digestA))).To(BeEmpty())
		})
	}

	// While a new revision replaces an old one, the old SBOM and its
	// findings are in use. Damage to the new one does not touch them.
	t.Run("only the damaged revision is removed", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "old revision")
		writeFindings(t, st, key(digestA), 1, "b1")
		saveSBOM(t, st, key(digestA), 2, "new revision")

		file := filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 2)))
		g.Expect(os.WriteFile(file, flipped, 0o644)).To(Succeed())

		_, _, err := st.ExtractSBOM(key(digestA), 2)
		g.Expect(err).To(MatchError(ErrNotFound))
		g.Expect(files(t, st)).To(Equal([]string{findingsPath(key(digestA)), sbomPath(key(digestA), 1)}))
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("old revision"))
	})

	// A file that cannot be read says nothing about its content. Only
	// zstd and its checksum say that an SBOM is damaged.
	t.Run("a file that cannot be read is not damage, and nothing is removed", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "sbom")
		writeFindings(t, st, key(digestA), 1, "b1")

		// A directory can be opened and fails every read.
		file := filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1)))
		g.Expect(os.Remove(file)).To(Succeed())
		g.Expect(os.Mkdir(file, 0o755)).To(Succeed())

		_, _, err := st.ExtractSBOM(key(digestA), 1)
		g.Expect(err).To(MatchError(ContainSubstring("failed to read the SBOM")))
		g.Expect(err).ToNot(MatchError(ErrNotFound))
		g.Expect(file).To(BeADirectory())
		g.Expect(filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(key(digestA))))).To(BeAnExistingFile())
		g.Expect(os.ReadDir(st.TempDir())).To(BeEmpty())
	})

	// A damaged SBOM that stays is read again for the same answer, so
	// the failure to remove it must not pass for a missing SBOM.
	t.Run("a damaged SBOM that cannot be removed is not reported as missing", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "sbom")
		file := filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1)))
		g.Expect(os.WriteFile(file, flipped, 0o644)).To(Succeed())
		readOnly(t, filepath.Dir(file))

		_, _, err := st.ExtractSBOM(key(digestA), 1)
		g.Expect(err).To(MatchError(ContainSubstring("is damaged")))
		g.Expect(err).To(MatchError(ContainSubstring("cannot be removed")))
		g.Expect(err).ToNot(MatchError(ErrNotFound))
		g.Expect(file).To(BeAnExistingFile())
	})
}

// The findings of an image are the findings of the SBOM that is stored,
// byte for byte, whatever is uploaded, scanned or killed in between.
func TestStore_FindingsFollowTheSBOM(t *testing.T) {
	read := func(t *testing.T, st *Store, k scanner.ImageKey, revision int) uint64 {
		t.Helper()
		tmp, upload, err := st.ExtractSBOM(k, revision)
		NewWithT(t).Expect(err).ToNot(HaveOccurred())
		NewWithT(t).Expect(tmp.Discard()).To(Succeed())
		return upload
	}
	result := func(revision int) scanner.ScanResult {
		return scanner.ScanResult{SBOMRevision: revision, Database: "b1"}
	}

	t.Run("an SBOM that replaces one of its revision removes the findings", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "first")
		writeFindings(t, st, key(digestA), 1, "b1")

		saveSBOM(t, st, key(digestA), 1, "second")

		g.Expect(files(t, st)).To(Equal([]string{sbomPath(key(digestA), 1)}))
		_, err := st.ReadFindings(key(digestA))
		g.Expect(err).To(MatchError(ErrNotFound))
	})

	t.Run("an SBOM of a new revision keeps the findings of the old one", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "old revision")
		writeFindings(t, st, key(digestA), 1, "b1")

		saveSBOM(t, st, key(digestA), 2, "new revision")
		saveSBOM(t, st, key(digestA), 2, "new revision, sent again")

		got, err := st.ReadFindings(key(digestA))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(got.SBOMRevision).To(Equal(1))
		g.Expect(files(t, st)).To(HaveLen(3))
	})

	// An error of the volume that may pass, such as too many open files,
	// says nothing about the findings: they may be good ones, of this
	// revision or of another. Nothing is removed and the upload fails.
	t.Run("findings that the volume does not give fail the upload and stay", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("the root user opens a file without permissions")
		}
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "first")
		saveSBOM(t, st, key(digestA), 2, "of the next revision")
		writeFindings(t, st, key(digestA), 1, "b1")
		file := filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(key(digestA))))
		g.Expect(os.Chmod(file, 0o000)).To(Succeed())

		tmp, err := st.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(Compress(tmp, strings.NewReader("second"))).To(Succeed())
		err = st.SaveSBOM(tmp, key(digestA), 1)
		g.Expect(err).To(MatchError(ContainSubstring("failed to open the findings")))
		g.Expect(err).ToNot(MatchError(ErrNotFound))
		g.Expect(os.ReadDir(st.TempDir())).To(BeEmpty())

		// Nor does the removal of an SBOM go on without them.
		_, upload, err := st.ExtractSBOM(key(digestA), 1)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(st.RemoveSBOM(key(digestA), 1, upload)).To(MatchError(ContainSubstring("failed to open the findings")))
		g.Expect(st.RemoveOtherSBOMs(key(digestA), 2)).To(MatchError(ContainSubstring("failed to open the findings")))

		g.Expect(os.Chmod(file, 0o644)).To(Succeed())
		got, err := st.ReadFindings(key(digestA))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(got.Database).To(Equal("b1"))
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("first"))
	})

	// A directory can be opened and fails every read, also for root.
	t.Run("findings that cannot be read to their end fail the upload and stay", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "first")
		file := filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(key(digestA))))
		g.Expect(os.MkdirAll(file, 0o755)).To(Succeed())

		tmp, err := st.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(Compress(tmp, strings.NewReader("second"))).To(Succeed())
		g.Expect(st.SaveSBOM(tmp, key(digestA), 1)).To(MatchError(ContainSubstring("failed to read the findings")))
		g.Expect(file).To(BeADirectory())
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("first"))
	})

	t.Run("damaged findings go with the SBOM that is replaced", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "first")
		writeFindings(t, st, key(digestA), 1, "b1")
		file := filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(key(digestA))))
		g.Expect(os.WriteFile(file, []byte("not zstd"), 0o644)).To(Succeed())

		saveSBOM(t, st, key(digestA), 1, "second")

		g.Expect(file).ToNot(BeAnExistingFile())
	})

	// The scan that was running on the old copy ends after the upload.
	t.Run("a scan of an SBOM that was replaced writes nothing", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "first")
		upload := read(t, st, key(digestA), 1)

		saveSBOM(t, st, key(digestA), 1, "second")
		err := st.WriteFindings(key(digestA), result(1), upload)

		g.Expect(err).To(MatchError(ErrReplaced))
		g.Expect(files(t, st)).To(Equal([]string{sbomPath(key(digestA), 1)}), "no findings and no temp file")

		// A scan of the stored SBOM writes its findings.
		g.Expect(st.WriteFindings(key(digestA), result(1), read(t, st, key(digestA), 1))).To(Succeed())
		g.Expect(files(t, st)).To(HaveLen(2))
	})

	t.Run("a scan of an old revision writes nothing once a new one is uploaded", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "old revision")
		upload := read(t, st, key(digestA), 1)

		saveSBOM(t, st, key(digestA), 2, "new revision")

		g.Expect(st.WriteFindings(key(digestA), result(1), upload)).To(MatchError(ErrReplaced))
	})

	t.Run("a scan of an SBOM that was removed writes nothing", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "sbom")
		upload := read(t, st, key(digestA), 1)

		removed, err := st.RemoveUnused(time.Now().Add(time.Hour))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(Equal(1))

		g.Expect(st.WriteFindings(key(digestA), result(1), upload)).To(MatchError(ErrReplaced))
		g.Expect(files(t, st)).To(BeEmpty())

		// The image is uploaded again: the scan of before is still void.
		saveSBOM(t, st, key(digestA), 1, "sbom, again")
		g.Expect(st.WriteFindings(key(digestA), result(1), upload)).To(MatchError(ErrReplaced))
	})

	t.Run("a scan of an SBOM stored before the store was opened writes its findings", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()
		st, err := Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		saveSBOM(t, st, key(digestA), 1, "sbom")
		g.Expect(st.Close()).To(Succeed())

		st, err = Open(dir, "grype")
		g.Expect(err).ToNot(HaveOccurred())
		defer st.Close()
		upload := read(t, st, key(digestA), 1)
		g.Expect(st.WriteFindings(key(digestA), result(1), upload)).To(Succeed())

		saveSBOM(t, st, key(digestA), 1, "replaced")
		g.Expect(st.WriteFindings(key(digestA), result(1), upload)).To(MatchError(ErrReplaced))
	})

	// The findings go before the SBOM is replaced. A kill between the
	// two, which a move that fails stands for, leaves the old SBOM
	// without findings, to be scanned again, and never the new SBOM
	// with the findings of the old one.
	t.Run("a kill during the replacement leaves no findings of another SBOM", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "first")
		writeFindings(t, st, key(digestA), 1, "b1")
		upload := read(t, st, key(digestA), 1)

		tmp, err := st.CreateTemp()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(Compress(tmp, strings.NewReader("second"))).To(Succeed())
		readOnly(t, filepath.Dir(filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1)))))
		g.Expect(st.SaveSBOM(tmp, key(digestA), 1)).ToNot(Succeed())

		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("first"))
		_, err = st.ReadFindings(key(digestA))
		g.Expect(err).To(MatchError(ErrNotFound))
		// The move may have replaced the SBOM before it failed, so the
		// scan that ran on the old copy is turned away and scans again.
		g.Expect(st.WriteFindings(key(digestA), result(1), upload)).To(MatchError(ErrReplaced))
	})

	t.Run("an SBOM of no use is removed with its findings, unless it was replaced", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "old revision")
		writeFindings(t, st, key(digestA), 1, "b1")
		saveSBOM(t, st, key(digestA), 2, "not an SBOM")
		upload := read(t, st, key(digestA), 2)

		saveSBOM(t, st, key(digestA), 2, "an SBOM")
		g.Expect(st.RemoveSBOM(key(digestA), 2, upload)).To(MatchError(ErrReplaced))
		g.Expect(files(t, st)).To(HaveLen(3), "the SBOM that took its place stays")

		g.Expect(st.RemoveSBOM(key(digestA), 2, read(t, st, key(digestA), 2))).To(Succeed())
		g.Expect(files(t, st)).To(Equal([]string{findingsPath(key(digestA)), sbomPath(key(digestA), 1)}),
			"the older revision and its findings stay")

		g.Expect(st.RemoveSBOM(key(digestA), 1, read(t, st, key(digestA), 1))).To(Succeed())
		g.Expect(files(t, st)).To(BeEmpty(), "findings do not outlive their SBOM")
	})
}

func TestStore_Findings(t *testing.T) {
	result := scanner.ScanResult{
		Engine:        "grype",
		EngineVersion: "0.124.0",
		SBOMRevision:  3,
		Database:      "20261227T061530Z",
		Findings: []scanner.Finding{
			{
				ID:       "CVE-2026-119586",
				Aliases:  []string{"GHSA-xxxx-yyyy-zzzz"},
				Severity: fluxcdv1.SeverityHigh,
				State:    scanner.FixStateFixed,
				Package:  "libsqlite3-0",
				Version:  "3.46.1-7+deb13u2",
				Fix:      []string{"3.46.1-8"},
				PURL:     "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2?arch=arm64",
				Type:     "deb",
				EPSS:     new(1.6),
				KEV:      true,
				Risk:     new(0.0),
			},
		},
	}

	t.Run("record what made them", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 3, "sbom")

		g.Expect(st.WriteFindings(key(digestA), result, st.uploads[key(digestA)])).To(Succeed())

		g.Expect(files(t, st)).To(Equal([]string{
			"findings/sha256/" + strings.TrimPrefix(digestA, "sha256:") + "/linux-arm64.json.zst",
			"sboms/sha256/" + strings.TrimPrefix(digestA, "sha256:") + "/linux-arm64.r3.json.zst",
		}))
		got, err := st.ReadFindings(key(digestA))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(*got).To(Equal(result))
	})

	t.Run("are replaced by the next scan", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 3, "sbom")
		upload := st.uploads[key(digestA)]

		g.Expect(st.WriteFindings(key(digestA), result, upload)).To(Succeed())
		next := result
		next.Database = "20261228T061530Z"
		next.Findings = nil
		g.Expect(st.WriteFindings(key(digestA), next, upload)).To(Succeed())

		got, err := st.ReadFindings(key(digestA))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(got.Database).To(Equal("20261228T061530Z"))
		g.Expect(got.Findings).To(BeEmpty())
		g.Expect(got.Findings).ToNot(BeNil(), "a scan that found nothing has an empty list")
		g.Expect(files(t, st)).To(HaveLen(2))
	})

	t.Run("are missing before the first scan", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)

		_, err := st.ReadFindings(key(digestA))
		g.Expect(err).To(MatchError(ErrNotFound))
	})

	t.Run("are not written without the SBOM they were made from", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)

		g.Expect(st.WriteFindings(key(digestA), result, 0)).To(MatchError(ErrReplaced))
		saveSBOM(t, st, key(digestA), 2, "another revision")
		g.Expect(st.WriteFindings(key(digestA), result, st.uploads[key(digestA)])).To(MatchError(ErrReplaced))
		g.Expect(files(t, st)).To(HaveLen(1))
	})

	// What a kill or a hand on the volume leaves.
	t.Run("without an SBOM are removed, with their directories", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "a")
		saveSBOM(t, st, key(digestB), 1, "b")
		writeFindings(t, st, key(digestA), 1, "b1")
		writeFindings(t, st, key(digestB), 1, "b1")
		g.Expect(os.Remove(filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1))))).To(Succeed())

		removed, err := st.RemoveFindingsWithoutSBOM()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(Equal(1))

		g.Expect(files(t, st)).To(Equal([]string{findingsPath(key(digestB)), sbomPath(key(digestB), 1)}))
		g.Expect(filepath.Dir(filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(key(digestA)))))).ToNot(BeADirectory())
		g.Expect(filepath.Join(st.Dir(), "findings")).To(BeADirectory())
	})

	t.Run("of a revision that is not stored are removed", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		// A has the SBOM of another revision than its findings, B has
		// the two revisions, and the findings of the last cannot be read.
		saveSBOM(t, st, key(digestA), 1, "a")
		writeFindings(t, st, key(digestA), 1, "b1")
		sbomA := filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1)))
		g.Expect(os.Rename(sbomA, strings.Replace(sbomA, ".r1.", ".r2.", 1))).To(Succeed())
		saveSBOM(t, st, key(digestB), 1, "b")
		saveSBOM(t, st, key(digestB), 2, "b, again")
		writeFindings(t, st, key(digestB), 1, "b1")
		other := scanner.ImageKey{Digest: digestA, OS: "linux", Arch: "amd64"}
		saveSBOM(t, st, other, 1, "a for amd64")
		writeFindings(t, st, other, 1, "b1")
		g.Expect(os.WriteFile(filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(other))), []byte("not zstd"), 0o644)).To(Succeed())

		removed, err := st.RemoveFindingsWithoutSBOM()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(Equal(1))

		g.Expect(files(t, st)).To(ConsistOf(
			sbomPath(key(digestA), 2),
			sbomPath(other, 1), findingsPath(other),
			sbomPath(key(digestB), 1), sbomPath(key(digestB), 2), findingsPath(key(digestB)),
		))
	})
}

// A findings file that does not decompress or parse is treated as
// missing, so that the SBOM is scanned again. It is not removed where it
// is read: a scan may have just put a good file in its place.
func TestStore_DamagedFindings(t *testing.T) {
	compressed := func(content string) []byte {
		var buf bytes.Buffer
		if err := Compress(&buf, strings.NewReader(content)); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	whole := compressed(`{"engine":"grype","findings":[` + strings.Repeat(`{"id":"CVE-1"},`, 2000) + `{"id":"CVE-2"}]}`)
	wrongSum := bytes.Clone(whole)
	wrongSum[len(wrongSum)-1] ^= 0xff

	tests := []struct {
		name    string
		content []byte
	}{
		{name: "empty file", content: nil},
		{name: "cut short", content: whole[:len(whole)/2]},
		{name: "a changed checksum", content: wrongSum},
		{name: "not zstd", content: []byte(`{"engine":"grype"}`)},
		{name: "not JSON", content: compressed("id,severity\n")},
		{name: "JSON of another shape", content: compressed(`{"findings":"none"}`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			st := openStore(t)
			saveSBOM(t, st, key(digestA), 1, "sbom")
			writeFindings(t, st, key(digestA), 1, "b1")

			file := filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(key(digestA))))
			g.Expect(os.WriteFile(file, tt.content, 0o644)).To(Succeed())

			_, err := st.ReadFindings(key(digestA))
			g.Expect(err).To(MatchError(ErrNotFound))
			g.Expect(err).To(MatchError(ContainSubstring("are damaged")))

			g.Expect(file).To(BeAnExistingFile(), "reading removes nothing")
			g.Expect(st.SBOMRevisions(key(digestA))).To(Equal([]int{1}), "the SBOM stays, to be scanned again")

			// The scan that follows writes the file again.
			writeFindings(t, st, key(digestA), 1, "b2")
			got, err := st.ReadFindings(key(digestA))
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got.Database).To(Equal("b2"))
		})
	}

	t.Run("a file that cannot be read is not reported as missing", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		file := filepath.Join(st.Dir(), filepath.FromSlash(findingsPath(key(digestA))))
		g.Expect(os.MkdirAll(file, 0o755)).To(Succeed())

		_, err := st.ReadFindings(key(digestA))
		g.Expect(err).To(MatchError(ContainSubstring("failed to read the findings")))
		g.Expect(err).ToNot(MatchError(ErrNotFound))
	})
}

func TestStore_Retention(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	hexA, hexB := strings.TrimPrefix(digestA, "sha256:"), strings.TrimPrefix(digestB, "sha256:")

	tests := []struct {
		name string
		// lastUsed holds the days since each image was last listed.
		lastUsedA, lastUsedB int
		// listed holds the images of the list that is sent now.
		listed      []scanner.ImageKey
		wantRemoved int
		wantFiles   []string
	}{
		{
			name:      "an image that is listed is kept, however old",
			lastUsedA: 400, lastUsedB: 1,
			listed:      []scanner.ImageKey{key(digestA), key(digestB)},
			wantRemoved: 0,
			wantFiles: []string{
				"findings/sha256/" + hexA + "/linux-arm64.json.zst",
				"findings/sha256/" + hexB + "/linux-arm64.json.zst",
				"sboms/sha256/" + hexA + "/linux-arm64.r1.json.zst",
				"sboms/sha256/" + hexB + "/linux-arm64.r1.json.zst",
			},
		},
		{
			name:      "an image not listed for less than the period is kept",
			lastUsedA: 29, lastUsedB: 0,
			listed:      []scanner.ImageKey{key(digestB)},
			wantRemoved: 0,
			wantFiles: []string{
				"findings/sha256/" + hexA + "/linux-arm64.json.zst",
				"findings/sha256/" + hexB + "/linux-arm64.json.zst",
				"sboms/sha256/" + hexA + "/linux-arm64.r1.json.zst",
				"sboms/sha256/" + hexB + "/linux-arm64.r1.json.zst",
			},
		},
		{
			name:      "an image not listed for the period is removed with its findings",
			lastUsedA: 31, lastUsedB: 0,
			listed:      []scanner.ImageKey{key(digestB)},
			wantRemoved: 1,
			wantFiles: []string{
				"findings/sha256/" + hexB + "/linux-arm64.json.zst",
				"sboms/sha256/" + hexB + "/linux-arm64.r1.json.zst",
			},
		},
		{
			name:      "an empty list removes what is past the period only",
			lastUsedA: 31, lastUsedB: 3,
			wantRemoved: 1,
			wantFiles: []string{
				"findings/sha256/" + hexB + "/linux-arm64.json.zst",
				"sboms/sha256/" + hexB + "/linux-arm64.r1.json.zst",
			},
		},
		{
			name:      "an image without an SBOM can be listed",
			lastUsedA: 31, lastUsedB: 31,
			listed:      []scanner.ImageKey{{Digest: digestA, Platform: linuxAmd64}},
			wantRemoved: 2,
			wantFiles:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			st := openStore(t)
			saveSBOM(t, st, key(digestA), 1, "a")
			saveSBOM(t, st, key(digestB), 1, "b")
			writeFindings(t, st, key(digestA), 1, "b1")
			writeFindings(t, st, key(digestB), 1, "b1")
			setTime(t, st, key(digestA), now.Add(-time.Duration(tt.lastUsedA)*day))
			setTime(t, st, key(digestB), now.Add(-time.Duration(tt.lastUsedB)*day))

			g.Expect(st.Touch(tt.listed, now)).To(Succeed())
			removed, err := st.RemoveUnused(now.Add(-30 * day))
			g.Expect(err).ToNot(HaveOccurred())

			g.Expect(removed).To(Equal(tt.wantRemoved))
			g.Expect(files(t, st)).To(Equal(tt.wantFiles))
		})
	}

	t.Run("the time of a listed image is the time of the list", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "a")
		setTime(t, st, key(digestA), now.Add(-90*day))

		g.Expect(st.Touch([]scanner.ImageKey{key(digestA)}, now)).To(Succeed())

		sboms, err := st.SBOMs()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(sboms).To(HaveLen(1))
		g.Expect(sboms[0].ModTime).To(BeTemporally("==", now))
	})

	// While a new revision replaces an old one, the old SBOM is in use
	// until the findings of the new one are stored: it goes with the
	// image, never on its own.
	t.Run("an old revision is kept with its image", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "r1")
		saveSBOM(t, st, key(digestA), 2, "r2")
		setTime(t, st, key(digestA), now.Add(-90*day))

		removed, err := st.RemoveUnused(now.Add(-30 * day))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(BeZero())
		g.Expect(files(t, st)).To(HaveLen(2))
	})

	t.Run("findings without an SBOM are removed", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "a")
		writeFindings(t, st, key(digestA), 1, "b1")
		g.Expect(os.Remove(filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1))))).To(Succeed())
		g.Expect(os.WriteFile(filepath.Join(st.Dir(), "findings", "sha256", hexA, "notes.txt"), nil, 0o644)).To(Succeed())

		removed, err := st.RemoveUnused(now.Add(-30 * day))
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(BeZero())
		g.Expect(files(t, st)).To(Equal([]string{"findings/sha256/" + hexA + "/notes.txt"}))
	})

	// The findings go first. A kill between the two removals, which a
	// removal that fails stands for, leaves an SBOM without findings,
	// which is scanned again, and never findings without their SBOM.
	t.Run("the findings are removed before the SBOM", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "a")
		writeFindings(t, st, key(digestA), 1, "b1")
		setTime(t, st, key(digestA), now.Add(-90*day))
		readOnly(t, filepath.Dir(filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 1)))))

		removed, err := st.RemoveUnused(now.Add(-30 * day))
		g.Expect(err).To(HaveOccurred())
		g.Expect(removed).To(BeZero())
		g.Expect(files(t, st)).To(Equal([]string{sbomPath(key(digestA), 1)}))
	})

	// Retention chooses the images from a list. What happens to an image
	// between the list and its removal must not be lost: the image is
	// looked at again, in one step with its removal.
	t.Run("an image that is listed as in use after it was chosen is kept", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "a")
		writeFindings(t, st, key(digestA), 1, "b1")
		setTime(t, st, key(digestA), now.Add(-90*day))

		g.Expect(st.Touch([]scanner.ImageKey{key(digestA)}, now)).To(Succeed())
		removed, err := st.removeUnusedImage(key(digestA), now.Add(-30*day))

		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(BeZero())
		g.Expect(files(t, st)).To(HaveLen(2))
	})

	t.Run("an image that is uploaded after it was chosen is kept", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "a")
		setTime(t, st, key(digestA), now.Add(-90*day))

		// The time of the new file is the time of its upload.
		saveSBOM(t, st, key(digestA), 1, "a, uploaded again")
		removed, err := st.removeUnusedImage(key(digestA), time.Now().Add(-30*day))

		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(BeZero())
		g.Expect(extractSBOM(t, st, key(digestA), 1)).To(Equal("a, uploaded again"))
	})

	t.Run("an image that is still unused when it is looked at again is removed", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		saveSBOM(t, st, key(digestA), 1, "r1")
		saveSBOM(t, st, key(digestA), 2, "r2")
		writeFindings(t, st, key(digestA), 1, "b1")
		setTime(t, st, key(digestA), now.Add(-90*day))
		name := filepath.Join(st.Dir(), filepath.FromSlash(sbomPath(key(digestA), 2)))
		g.Expect(os.Chtimes(name, now.Add(-60*day), now.Add(-60*day))).To(Succeed())

		removed, err := st.removeUnusedImage(key(digestA), now.Add(-30*day))

		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(removed).To(Equal(2))
		g.Expect(files(t, st)).To(BeEmpty())
	})
}

// An engine's SBOM revision is part of the name of a file, and the names
// that the store reads back have at most nine digits.
func TestStore_SBOMRevisionLimit(t *testing.T) {
	tests := []struct {
		revision int
		valid    bool
	}{
		{revision: 1, valid: true},
		{revision: MaxSBOMRevision, valid: true},
		{revision: MaxSBOMRevision + 1},
		{revision: 0},
		{revision: -1},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.revision), func(t *testing.T) {
			g := NewWithT(t)
			st := openStore(t)
			tmp, err := st.CreateTemp()
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(Compress(tmp, strings.NewReader("sbom"))).To(Succeed())

			err = st.SaveSBOM(tmp, key(digestA), tt.revision)

			if !tt.valid {
				g.Expect(ValidateSBOMRevision(tt.revision)).ToNot(Succeed())
				g.Expect(err).To(MatchError(ContainSubstring("is not between 1 and 999999999")))
				g.Expect(files(t, st)).To(BeEmpty())
				return
			}
			g.Expect(ValidateSBOMRevision(tt.revision)).To(Succeed())
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(st.SBOMRevisions(key(digestA))).To(Equal([]int{tt.revision}), "what is stored is found again")
		})
	}
}

// setTime sets the modification time of the SBOM file of revision 1 of
// an image, which is the time the image was last in use.
func setTime(t *testing.T, st *Store, k scanner.ImageKey, mtime time.Time) {
	t.Helper()
	name, err := sbomFile(k, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(st.Dir(), filepath.FromSlash(name)), mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestStore_Usage(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)

	usage, err := st.Usage()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(usage.Capacity).To(BeNumerically(">", 0))
	g.Expect(usage.Available).To(BeNumerically(">", 0))
	g.Expect(usage.Available).To(BeNumerically("<=", usage.Capacity))

	g.Expect(os.RemoveAll(st.Dir())).To(Succeed())
	_, err = st.Usage()
	g.Expect(err).To(MatchError(ContainSubstring("failed to read the volume usage")))
}

func TestTemp(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)

	tmp, err := st.CreateTemp()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(filepath.Dir(tmp.Path())).To(Equal(st.TempDir()))
	_, err = tmp.WriteString("content")
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(tmp.Path()).To(BeARegularFile())

	g.Expect(tmp.Discard()).To(Succeed())
	g.Expect(tmp.Path()).ToNot(BeAnExistingFile())
	g.Expect(tmp.Discard()).To(Succeed(), "a second discard does nothing")
}

func TestCompress(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "nothing", content: ""},
		{name: "a short text", content: `{"packages":[]}`},
		{name: "more than one block", content: strings.Repeat("libsqlite3-0 3.46.1-7+deb13u2\n", 100_000)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			var buf bytes.Buffer
			g.Expect(Compress(&buf, strings.NewReader(tt.content))).To(Succeed())
			dec, err := Decompress(&buf)
			g.Expect(err).ToNot(HaveOccurred())
			defer dec.Close()
			got, err := io.ReadAll(dec)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(string(got)).To(Equal(tt.content))
		})
	}

	t.Run("reports a reader that fails", func(t *testing.T) {
		g := NewWithT(t)
		g.Expect(Compress(io.Discard, failingReader{})).To(MatchError(io.ErrClosedPipe))
	})

	t.Run("reports a writer that fails", func(t *testing.T) {
		g := NewWithT(t)
		f, err := os.Open(t.TempDir())
		g.Expect(err).ToNot(HaveOccurred())
		defer f.Close()
		g.Expect(Compress(f, strings.NewReader("content"))).ToNot(Succeed())
	})
}

// failingReader is a reader that fails.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }
