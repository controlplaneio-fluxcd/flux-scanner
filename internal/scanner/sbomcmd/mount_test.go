// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

func TestRun_ImageMount(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	code, message := j.runArgs("--image", testImage, "--platform", "linux/arm64",
		"--upload-url", j.uploadURL, "--termination-message-path", j.messagePath)
	g.Expect(code).To(Equal(scanner.ExitUsage))
	g.Expect(message.Message).To(Equal("--image-dir is required"))

	file := filepath.Join(j.imageDir, "file")
	g.Expect(os.WriteFile(file, nil, 0o600)).To(Succeed())
	loop := filepath.Join(j.imageDir, "loop")
	g.Expect(os.Symlink("loop", loop)).To(Succeed())
	for _, mount := range []string{file, filepath.Join(file, "child"), filepath.Join(j.imageDir, "absent"), loop} {
		code, message = j.run("--image-dir", mount, "--memory-limit", "1Gi")
		g.Expect(code).To(Equal(scanner.ExitImageNotMounted), message.Message)
		g.Expect(message.Message).To(ContainSubstring(mount))
		g.Expect(j.requests).To(BeEmpty())
		g.Expect(j.memoryLimit).To(Equal(int64(1<<30) / 5 * 4))
	}
}

func TestPackageDatabases(t *testing.T) {
	for _, name := range []string{
		"var/lib/dpkg/status", "var/lib/dpkg/status.d/package",
		"lib/apk/db/installed", "usr/lib/apk/db/installed",
		"var/lib/rpm/Packages", "var/lib/rpm/Packages.db", "var/lib/rpm/rpmdb.sqlite",
		"usr/lib/sysimage/rpm/Packages", "usr/lib/sysimage/rpm/Packages.db", "usr/lib/sysimage/rpm/rpmdb.sqlite",
		"usr/share/rpm/Packages", "usr/share/rpm/Packages.db", "usr/share/rpm/rpmdb.sqlite",
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			root := t.TempDir()
			file := filepath.Join(root, name)
			dir := filepath.Dir(file)
			g.Expect(os.MkdirAll(dir, 0o755)).To(Succeed())
			g.Expect(checkDatabases(t.Context(), root)).To(Succeed(), "absent database")
			if name == "var/lib/dpkg/status.d/package" {
				g.Expect(os.WriteFile(filepath.Join(dir, "another-package"), nil, 0o644)).To(Succeed())
			}
			g.Expect(os.WriteFile(file, []byte("packages"), 0o644)).To(Succeed())
			g.Expect(checkDatabases(t.Context(), root)).To(Succeed(), "readable database")

			t.Run("closed file", func(t *testing.T) {
				g := NewWithT(t)
				closePath(t, file)
				err := checkDatabases(t.Context(), root)
				g.Expect(exitCode(err)).To(Equal(scanner.ExitImageNotReadable))
				g.Expect(err).To(MatchError(ContainSubstring("/" + name)))
			})
			t.Run("closed parent", func(t *testing.T) {
				closePath(t, dir)
				err := checkDatabases(t.Context(), root)
				NewWithT(t).Expect(exitCode(err)).To(Equal(scanner.ExitImageNotReadable))
			})
		})
	}
}

// closePath denies access to a file or directory until test cleanup.
func closePath(t *testing.T, name string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can read files without read permission")
	}
	info, err := os.Stat(name)
	g := NewWithT(t)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.Chmod(name, 0)).To(Succeed())
	t.Cleanup(func() { g.Expect(os.Chmod(name, info.Mode().Perm())).To(Succeed()) })
}

func TestRun_DatabaseLinks(t *testing.T) {
	for _, target := range []string{"../../packages", "/packages", "../../../../../packages"} {
		t.Run(target, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			dir := filepath.Join(j.imageDir, "packages")
			g.Expect(os.Mkdir(dir, 0o755)).To(Succeed())
			file := filepath.Join(dir, "rpmdb.sqlite")
			g.Expect(os.WriteFile(file, nil, 0o600)).To(Succeed())
			closePath(t, file)
			lib := filepath.Join(j.imageDir, "var/lib")
			g.Expect(os.MkdirAll(lib, 0o755)).To(Succeed())
			g.Expect(os.Symlink(target, filepath.Join(lib, "rpm"))).To(Succeed())
			code, message := j.run()
			g.Expect(code).To(Equal(scanner.ExitImageNotReadable), message.Message)
			g.Expect(message.Message).To(ContainSubstring("/var/lib/rpm/rpmdb.sqlite"))
			g.Expect(j.requests).To(BeEmpty())
		})
	}

	t.Run("dangling and looping links", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		dpkg := filepath.Join(j.imageDir, "var/lib/dpkg")
		g.Expect(os.MkdirAll(dpkg, 0o755)).To(Succeed())
		g.Expect(os.Symlink("/missing", filepath.Join(dpkg, "status"))).To(Succeed())
		g.Expect(os.Symlink("status.d", filepath.Join(dpkg, "status.d"))).To(Succeed())
		code, message := j.run()
		g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	})

	t.Run("absolute link to a directory only on the host", func(t *testing.T) {
		g := NewWithT(t)
		j := newJob(t)
		outside := t.TempDir()
		g.Expect(os.Mkdir(filepath.Join(outside, "Packages"), 0o755)).To(Succeed())
		lib := filepath.Join(j.imageDir, "var/lib")
		g.Expect(os.MkdirAll(lib, 0o755)).To(Succeed())
		g.Expect(os.Symlink(outside, filepath.Join(lib, "rpm"))).To(Succeed())
		code, message := j.run()
		g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	})
}

func TestRun_AbsentDatabase(t *testing.T) {
	regular := func(name string) error { return os.WriteFile(name, nil, 0o644) }
	for _, tt := range []struct {
		path   string
		create func(string) error
	}{
		{"lib", regular},
		{"usr/share/rpm", regular},
		{dpkgStatusDir, regular},
		{"var/lib/rpm/Packages", func(name string) error { return os.Mkdir(name, 0o755) }},
		{"usr/lib/apk/db/installed", func(name string) error { return syscall.Mkfifo(name, 0o644) }},
		{"var/lib/dpkg/status", func(name string) error { return os.Symlink(strings.Repeat("x", 256), name) }},
	} {
		t.Run(tt.path, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			name := filepath.Join(j.imageDir, tt.path)
			g.Expect(os.MkdirAll(filepath.Dir(name), 0o755)).To(Succeed())
			g.Expect(tt.create(name)).To(Succeed())
			code, message := j.run()
			g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
			g.Expect(j.requests).To(HaveLen(1))
		})
	}
	g := NewWithT(t)
	err := databaseError("var/lib/rpm/Packages", syscall.EIO)
	g.Expect(err).To(MatchError(syscall.EIO))
	g.Expect(exitCode(err)).To(Equal(scanner.ExitInternal))
}

func TestRun_ClosedDirectories(t *testing.T) {
	for _, count := range []int{0, 3, 24} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			app := filepath.Join(j.imageDir, "app")
			g.Expect(os.Mkdir(app, 0o755)).To(Succeed())
			g.Expect(os.Symlink("app", filepath.Join(j.imageDir, "alias"))).To(Succeed())
			names := make([]string, count)
			for i := count - 1; i >= 0; i-- {
				names[i] = fmt.Sprintf("/app/package-%02d", i)
				dir := filepath.Join(j.imageDir, names[i])
				g.Expect(os.Mkdir(dir, 0o755)).To(Succeed())
				closePath(t, dir)
			}
			j.cmd.euid = 65532
			code, message := j.run()
			g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
			g.Expect(strings.Count(j.stderr.String(), "\n")).To(Equal(1), "only the JSON is logged")
			g.Expect(message.HasClosedDirs).To(Equal(count > 0))
			key := fake.Key(testImage, linuxArm64)
			j.scanner.Wait()
			g.Expect(j.scanner.Client.Findings(ctx, key)).To(HaveField("SBOMRoot", false))
			if count == 0 {
				g.Expect(message.Message).NotTo(ContainSubstring("could not open"))
				g.Expect(j.stderr.String()).NotTo(ContainSubstring("hasClosedDirs"))
			} else {
				note := fmt.Sprintf("could not open %d image directories: %q", count, names[:min(20, count)])
				g.Expect(message.Message).To(HavePrefix(note + "; the SBOM of " + testImage))
			}
			j.cmd.euid = 0
			code, rootMessage := j.run()
			g.Expect(code).To(Equal(scanner.ExitOK))
			g.Expect(rootMessage).To(Equal(message))
			j.scanner.Wait()
			g.Expect(j.scanner.Client.Findings(ctx, key)).To(HaveField("SBOMRoot", true))
		})
	}
}

func TestRun_LongClosedDirectoryNames(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	for i := range 24 {
		name := fmt.Sprintf("%02d-%s", i, strings.Repeat(`"<`, 100))
		dir := filepath.Join(j.imageDir, name)
		g.Expect(os.Mkdir(dir, 0o755)).To(Succeed())
		closePath(t, dir)
	}
	code, message := j.run()
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(message.HasClosedDirs).To(BeTrue())
	g.Expect(message.Message).To(HavePrefix(`could not open 24 image directories: ["/00-\"<`))
	g.Expect(message.Message).To(ContainSubstring(" ... "))
	g.Expect(message.Message).To(HaveSuffix(" bytes compressed"))
}

func TestRun_UnsearchableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can search directories without execute permission")
	}
	g := NewWithT(t)
	j := newJob(t)
	dir := filepath.Join(j.imageDir, "app")
	g.Expect(os.Mkdir(dir, 0o755)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(dir, "package"), nil, 0o644)).To(Succeed())
	g.Expect(os.Chmod(dir, 0o644)).To(Succeed())
	t.Cleanup(func() { g.Expect(os.Chmod(dir, 0o755)).To(Succeed()) })
	code, message := j.run()
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(message.Message).To(HavePrefix(`could not open 1 image directories: ["/app"]; `))

	j.cmd.engine = noSBOMEngine{Engine: j.engine}
	code, message = j.run()
	g.Expect(code).To(Equal(scanner.ExitSBOMFailed))
	g.Expect(message.Message).To(Equal("the engine wrote no SBOM"))
	g.Expect(message.HasClosedDirs).To(BeFalse())
	g.Expect(j.stderr.String()).NotTo(ContainSubstring("could not open"))
}

func TestClosedDirsNote_MissingDirectory(t *testing.T) {
	g := NewWithT(t)
	dir := filepath.Join(t.TempDir(), "gone")
	g.Expect(closedDirsNote(t.Context(), dir)).To(Equal(`could not open 1 image directories: ["/"]`))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := closedDirsNote(ctx, dir)
	g.Expect(err).To(MatchError(context.Canceled))
}

func TestDirectoryReadStops(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	for i := range 300 {
		g.Expect(os.WriteFile(filepath.Join(dir, fmt.Sprint(i)), nil, 0o644)).To(Succeed())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	count := 0
	err := readDir(ctx, dir, func(fs.DirEntry) {
		count++
		cancel()
	})
	g.Expect(err).To(MatchError(context.Canceled))
	g.Expect(count).To(BeNumerically("<", 300))
}
