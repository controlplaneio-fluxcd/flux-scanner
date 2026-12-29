// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	. "github.com/onsi/gomega"
)

// download plays the engine: it fills the directory of the next build.
func download(t *testing.T, b *Builds, content string) {
	t.Helper()
	g := NewWithT(t)
	dir, err := b.Next()
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(os.MkdirAll(filepath.Join(dir, "6"), 0o755)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(dir, "6", "vulnerability.db"), []byte(content), 0o644)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(dir, "import.json"), []byte("{}"), 0o644)).To(Succeed())
}

// install downloads a build and puts it in use.
func install(t *testing.T, b *Builds, build, content string) {
	t.Helper()
	download(t, b, content)
	NewWithT(t).Expect(b.PrepareSwitch(build)).To(Succeed())
	NewWithT(t).Expect(b.Switch(build)).To(Succeed())
}

func TestBuilds(t *testing.T) {
	t.Run("has no build at first", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)

		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())

		_, _, err = b.Current()
		g.Expect(err).To(MatchError(ErrNotFound))
		g.Expect(filepath.Join(st.Dir(), "db")).To(BeADirectory())
		g.Expect(b.RemoveCurrent()).To(MatchError(ErrNotFound))
		g.Expect(b.DiscardNext()).To(Succeed())
	})

	t.Run("switches to a downloaded build", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())

		dir, err := b.Next()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(dir).To(Equal(filepath.Join(st.Dir(), "db", "next")))
		g.Expect(dir).To(BeADirectory())
		install(t, b, "20261227T061530Z", "first")

		build, dir, err := b.Current()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(build).To(Equal("20261227T061530Z"))
		g.Expect(dir).To(Equal(filepath.Join(st.Dir(), "db", "20261227T061530Z")))
		g.Expect(dir).To(Equal(b.Dir(build)))
		g.Expect(os.ReadFile(filepath.Join(dir, "6", "vulnerability.db"))).To(Equal([]byte("first")))
		g.Expect(os.Readlink(filepath.Join(st.Dir(), "db", "current"))).To(Equal("20261227T061530Z"))
		g.Expect(filepath.Join(st.Dir(), "db", "next")).ToNot(BeADirectory())
		g.Expect(b.Size(build)).To(Equal(int64(len("first") + len("{}"))))
	})

	t.Run("keeps the old build until it is removed", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())
		install(t, b, "b1", "first")
		install(t, b, "b2", "second")

		build, dir, err := b.Current()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(build).To(Equal("b2"))
		g.Expect(os.ReadFile(filepath.Join(dir, "6", "vulnerability.db"))).To(Equal([]byte("second")))
		// A scan that started before the switch still reads the old build.
		g.Expect(os.ReadFile(filepath.Join(b.Dir("b1"), "6", "vulnerability.db"))).To(Equal([]byte("first")))

		g.Expect(b.Remove("b2")).To(MatchError(ContainSubstring("is in use")))
		g.Expect(b.Remove("b1")).To(Succeed())
		g.Expect(b.Dir("b1")).ToNot(BeADirectory())
		g.Expect(b.Remove("b1")).To(Succeed(), "a build that is gone is removed")
		g.Expect(files(t, st)).To(Equal([]string{"db/b2/6/vulnerability.db", "db/b2/import.json", "db/current"}))
	})

	t.Run("a download that failed is discarded", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())
		install(t, b, "b1", "first")

		download(t, b, "half of the sec")
		g.Expect(b.DiscardNext()).To(Succeed())
		g.Expect(filepath.Join(st.Dir(), "db", "next")).ToNot(BeADirectory())

		// The next download starts from an empty directory.
		download(t, b, "half of the sec")
		dir, err := b.Next()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(os.ReadDir(dir)).To(BeEmpty())

		build, _, err := b.Current()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(build).To(Equal("b1"))
	})

	// Trivy's download removes the directory it is given and creates it again.
	t.Run("the engine can replace the directory of the download", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())

		dir, err := b.Next()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(os.RemoveAll(dir)).To(Succeed())
		g.Expect(os.Mkdir(dir, 0o700)).To(Succeed())
		g.Expect(os.WriteFile(filepath.Join(dir, "trivy.db"), []byte("bolt"), 0o600)).To(Succeed())
		g.Expect(b.PrepareSwitch("sha256-0b1c")).To(Succeed())
		g.Expect(b.Switch("sha256-0b1c")).To(Succeed())

		_, dir, err = b.Current()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(os.ReadFile(filepath.Join(dir, "trivy.db"))).To(Equal([]byte("bolt")))
	})

	t.Run("a switch needs a download", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())

		g.Expect(b.PrepareSwitch("b1")).ToNot(Succeed())
		_, _, err = b.Current()
		g.Expect(err).To(MatchError(ErrNotFound))
	})

	t.Run("only preparation needs to read the downloaded tree", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("the root user reads a file without permissions")
		}
		g := NewWithT(t)
		b, err := openStore(t).Builds(DatabaseDir)
		g.Expect(err).NotTo(HaveOccurred())
		download(t, b, "one")
		file := filepath.Join(b.Dir("next"), "6", "vulnerability.db")
		g.Expect(os.Chmod(file, 0)).To(Succeed())
		g.Expect(b.PrepareSwitch("b1")).To(MatchError(fs.ErrPermission))
		g.Expect(os.Chmod(file, 0o600)).To(Succeed())
		g.Expect(b.PrepareSwitch("b1")).To(Succeed())
		g.Expect(os.Chmod(file, 0)).To(Succeed())
		g.Expect(b.Switch("b1")).To(Succeed())
	})

	t.Run("a switch to the build in use is refused", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())
		install(t, b, "b1", "first")

		download(t, b, "again")
		g.Expect(b.PrepareSwitch("b1")).To(MatchError(ContainSubstring("is in use already")))
		_, dir, err := b.Current()
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(os.ReadFile(filepath.Join(dir, "6", "vulnerability.db"))).To(Equal([]byte("first")))
	})

	t.Run("a build that fails its check is removed with its link", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		b, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())
		install(t, b, "b1", "first")

		g.Expect(b.RemoveCurrent()).To(Succeed())

		_, _, err = b.Current()
		g.Expect(err).To(MatchError(ErrNotFound))
		g.Expect(files(t, st)).To(BeEmpty())
	})

	t.Run("each database has its own builds", func(t *testing.T) {
		g := NewWithT(t)
		st := openStore(t)
		db, err := st.Builds(DatabaseDir)
		g.Expect(err).ToNot(HaveOccurred())
		java, err := st.Builds(JavaIndexDir)
		g.Expect(err).ToNot(HaveOccurred())

		install(t, db, "b1", "vulnerabilities")
		_, _, err = java.Current()
		g.Expect(err).To(MatchError(ErrNotFound))
		install(t, java, "j1", "archives")

		g.Expect(files(t, st)).To(Equal([]string{
			"db/b1/6/vulnerability.db", "db/b1/import.json", "db/current",
			"java-db/current", "java-db/j1/6/vulnerability.db", "java-db/j1/import.json",
		}))
	})
}

// What a kill leaves in the directory of a database is removed at the
// next start, and the build in use is never touched.
func TestBuilds_CleanUpAtStart(t *testing.T) {
	tests := []struct {
		name string
		// kill leaves the directory as a kill at some step would.
		kill      func(g Gomega, b *Builds, db string)
		wantBuild string
		wantFiles []string
	}{
		{
			name: "during the download",
			kill: func(g Gomega, b *Builds, db string) {
				dir, err := b.Next()
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(os.WriteFile(filepath.Join(dir, "vulnerability.db"), []byte("half"), 0o644)).To(Succeed())
			},
			wantBuild: "b1",
			wantFiles: []string{"db/b1/6/vulnerability.db", "db/b1/import.json", "db/current"},
		},
		{
			name: "between the two renames of the switch",
			kill: func(g Gomega, _ *Builds, db string) {
				g.Expect(os.MkdirAll(filepath.Join(db, "b2"), 0o755)).To(Succeed())
				g.Expect(os.WriteFile(filepath.Join(db, "b2", "vulnerability.db"), []byte("new"), 0o644)).To(Succeed())
				g.Expect(os.Symlink("b2", filepath.Join(db, "current~"))).To(Succeed())
			},
			wantBuild: "b1",
			wantFiles: []string{"db/b1/6/vulnerability.db", "db/b1/import.json", "db/current"},
		},
		{
			name: "after the switch, before the old build is removed",
			kill: func(g Gomega, b *Builds, _ string) {
				dir, err := b.Next()
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(os.WriteFile(filepath.Join(dir, "vulnerability.db"), []byte("new"), 0o644)).To(Succeed())
				g.Expect(b.PrepareSwitch("b2")).To(Succeed())
				g.Expect(b.Switch("b2")).To(Succeed())
			},
			wantBuild: "b2",
			wantFiles: []string{"db/b2/vulnerability.db", "db/current"},
		},
		{
			name: "a link to a build that is gone",
			kill: func(g Gomega, _ *Builds, db string) {
				g.Expect(os.RemoveAll(filepath.Join(db, "b1"))).To(Succeed())
				g.Expect(os.MkdirAll(filepath.Join(db, "b0"), 0o755)).To(Succeed())
			},
			wantBuild: "",
			wantFiles: nil,
		},
		{
			name: "a link that leaves the directory",
			kill: func(g Gomega, _ *Builds, db string) {
				g.Expect(os.Remove(filepath.Join(db, "current"))).To(Succeed())
				g.Expect(os.Symlink("../sboms", filepath.Join(db, "current"))).To(Succeed())
			},
			wantBuild: "",
			wantFiles: nil,
		},
		{
			name: "a file in place of the link",
			kill: func(g Gomega, _ *Builds, db string) {
				g.Expect(os.Remove(filepath.Join(db, "current"))).To(Succeed())
				g.Expect(os.WriteFile(filepath.Join(db, "current"), []byte("b1"), 0o644)).To(Succeed())
			},
			wantBuild: "",
			wantFiles: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			dir := t.TempDir()
			st, err := Open(dir, "grype")
			g.Expect(err).ToNot(HaveOccurred())
			b, err := st.Builds(DatabaseDir)
			g.Expect(err).ToNot(HaveOccurred())
			install(t, b, "b1", "first")
			tt.kill(g, b, filepath.Join(st.Dir(), "db"))
			g.Expect(st.Close()).To(Succeed())

			st, err = Open(dir, "grype")
			g.Expect(err).ToNot(HaveOccurred())
			defer st.Close()
			b, err = st.Builds(DatabaseDir)
			g.Expect(err).ToNot(HaveOccurred())

			build, _, err := b.Current()
			if tt.wantBuild == "" {
				g.Expect(err).To(MatchError(ErrNotFound))
			} else {
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(build).To(Equal(tt.wantBuild))
			}
			g.Expect(files(t, st)).To(Equal(tt.wantFiles))
		})
	}
}

// The name of a build comes from the publisher of the database.
func TestValidateBuild(t *testing.T) {
	tests := []struct {
		build string
		valid bool
	}{
		{build: "20261227T061530Z", valid: true},
		{build: "sha256-0b1c2d3e", valid: true},
		{build: "v6.1.4_2026-12-27", valid: true},
		{build: "2", valid: true},
		{build: strings.Repeat("a", 128), valid: true},
		{build: ""},
		{build: "current"},
		{build: "next"},
		{build: "current~"},
		{build: "."},
		{build: ".."},
		{build: ".hidden"},
		{build: "-rf"},
		{build: "../b1"},
		{build: "b1/../../sboms"},
		{build: "b1/6"},
		{build: `b1\6`},
		{build: "b 1"},
		{build: "b1\n"},
		{build: "sha256:0b1c"},
		{build: strings.Repeat("a", 129)},
	}

	for _, tt := range tests {
		t.Run(tt.build, func(t *testing.T) {
			g := NewWithT(t)
			if tt.valid {
				g.Expect(ValidateBuild(tt.build)).To(Succeed())
				return
			}
			g.Expect(ValidateBuild(tt.build)).To(MatchError(ContainSubstring("cannot be a directory name")))
		})
	}

	g := NewWithT(t)
	st := openStore(t)
	b, err := st.Builds(DatabaseDir)
	g.Expect(err).ToNot(HaveOccurred())
	download(t, b, "content")
	const bad = "../b1"
	g.Expect(b.Switch(bad)).To(MatchError(ContainSubstring("cannot be a directory name")))
	g.Expect(b.Remove(bad)).To(MatchError(ContainSubstring("cannot be a directory name")))
	_, err = b.Size(bad)
	g.Expect(err).To(MatchError(ContainSubstring("cannot be a directory name")))
	g.Expect(files(t, st)).To(HaveLen(2), "the download is left as it was")
}

func TestStore_Builds_Name(t *testing.T) {
	for _, name := range []string{"", "sboms", "findings", "tmp", "../db", "db/next", "DB", "."} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			st := openStore(t)
			_, err := st.Builds(name)
			g.Expect(err).To(MatchError(ContainSubstring("is not valid")))
		})
	}
}

func TestBuilds_Size(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)
	b, err := st.Builds(DatabaseDir)
	g.Expect(err).ToNot(HaveOccurred())

	_, err = b.Size("b1")
	g.Expect(err).To(MatchError(ContainSubstring("failed to size build b1")))
}

// Only a link or a directory that is not there says that there is no
// build in use. Any other failure to read them is an error, and the
// clean-up at start removes nothing on it: the build may well be there.
func TestBuilds_Current_ReadFails(t *testing.T) {
	tests := []struct {
		name string
		// fail returns the error of the lstat of a path, nil to read it.
		fail         func(name string) error
		wantNotFound bool
		wantErr      string
	}{
		{
			name: "the build cannot be read",
			fail: func(name string) error {
				if name == "db/v1" {
					return syscall.EIO
				}
				return nil
			},
			wantErr: "failed to read build v1 of db: lstat db/v1: input/output error",
		},
		{
			name: "the link cannot be read",
			fail: func(name string) error {
				if name == "db/current" {
					return syscall.EACCES
				}
				return nil
			},
			wantErr: "failed to read the link of db: lstat db/current: permission denied",
		},
		{
			name: "the build is not there",
			fail: func(name string) error {
				if name == "db/v1" {
					return fs.ErrNotExist
				}
				return nil
			},
			wantNotFound: true,
		},
		{
			name: "a file is where the directory of the builds was",
			fail: func(name string) error {
				if name == "db/v1" {
					return syscall.ENOTDIR
				}
				return nil
			},
			wantNotFound: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			st := openStore(t)
			builds, err := st.Builds(DatabaseDir)
			g.Expect(err).ToNot(HaveOccurred())
			install(t, builds, "v1", "one")
			download(t, builds, "two")
			builds.lstat = func(name string) (fs.FileInfo, error) {
				if err := tt.fail(name); err != nil {
					return nil, &fs.PathError{Op: "lstat", Path: name, Err: err}
				}
				return st.root.Lstat(name)
			}

			_, _, err = builds.Current()
			cleanErr := builds.removeLeftovers()

			if tt.wantNotFound {
				g.Expect(err).To(MatchError(ErrNotFound))
				g.Expect(cleanErr).ToNot(HaveOccurred())
				g.Expect(files(t, st)).To(BeEmpty(), "what no link points at is removed")
				return
			}
			g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(err).ToNot(MatchError(ErrNotFound))
			g.Expect(cleanErr).To(MatchError(ContainSubstring(tt.wantErr)))
			g.Expect(files(t, st)).To(ContainElements("db/current", "db/v1/6/vulnerability.db", "db/next/6/vulnerability.db"),
				"nothing is removed")
		})
	}
}

// The builds that a switch leaves behind are listed, so that they can be
// removed once nothing reads them.
func TestBuilds_List(t *testing.T) {
	g := NewWithT(t)
	st := openStore(t)
	builds, err := st.Builds(DatabaseDir)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(builds.List()).To(BeEmpty())

	install(t, builds, "v1", "one")
	install(t, builds, "v2", "two")
	download(t, builds, "three")
	g.Expect(os.WriteFile(filepath.Join(st.Dir(), DatabaseDir, "notes.txt"), nil, 0o644)).To(Succeed())

	g.Expect(builds.List()).To(ConsistOf("v1", "v2"), "not the link, the download or a file")
}
