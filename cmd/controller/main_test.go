// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	"k8s.io/client-go/util/cert"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/controller"
)

func TestMain(m *testing.M) {
	// The controller's flag parser exits the process on --help.
	if len(os.Args) == 2 && os.Args[1] == "--help" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestControllerFlags(t *testing.T) {
	g := NewWithT(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "--help")
	cmd.Env = append(cmd.Environ(), "STORAGE_ADDRESS=")
	help, err := cmd.CombinedOutput()
	g.Expect(err).NotTo(HaveOccurred(), "%s", help)

	var flags []string
	for line := range strings.SplitSeq(string(help), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
			name, _, _ := strings.Cut(fields[0], "[")
			flags = append(flags, name)
			switch name {
			case "--storage-addr":
				g.Expect(line).To(HaveSuffix(`(default ":9091")`))
			case "--vex-path":
				g.Expect(line).To(HaveSuffix(`(default "/vex")`))
			case "--history-path":
				g.Expect(line).To(HaveSuffix(`(default "/history")`))
			case "--enable-leader-election":
				g.Expect(line).To(HaveSuffix("(default true)"))
			}
		}
	}
	g.Expect(flags).To(ConsistOf(
		"--concurrent", "--enable-leader-election", "--health-addr", "--history-path", "--log-level",
		"--metrics-addr", "--scanner-image", "--scanner-url", "--storage-addr",
		"--storage-adv-addr", "--storage-path", "--upload-addr", "--upload-adv-addr", "--upload-tls-dir", "--vex-path",
	))
}

func TestConfigureUpload(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	const host = "flux-scanner.flux-system.svc"
	var opts controller.SBOMJobOptions
	addr := host + ":9292"
	watcher, err := configureUpload(&opts, addr, "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(watcher).To(BeNil())
	g.Expect(opts.UploadURL).To(Equal("http://" + addr))
	g.Expect(opts.UploadCAPath).To(BeEmpty())
	pair, key, err := cert.GenerateSelfSignedCertKey(host, nil, nil)
	g.Expect(err).NotTo(HaveOccurred())
	check := func(want string) {
		_, err := configureUpload(&opts, addr, dir)
		g.Expect(err).To(MatchError(ContainSubstring(want)))
	}
	check("ca.crt")
	g.Expect(os.WriteFile(opts.UploadCAPath, []byte("not a certificate"), 0o600)).To(Succeed())
	check("ca.crt contains no PEM certificate")
	g.Expect(os.WriteFile(opts.UploadCAPath, pair, 0o600)).To(Succeed())
	g.Expect(os.WriteFile(filepath.Join(dir, "tls.crt"), pair, 0o600)).To(Succeed())
	check("tls.key")
	g.Expect(os.WriteFile(filepath.Join(dir, "tls.key"), key, 0o600)).To(Succeed())
	addr = "other.example:9292"
	check("tls.crt is not valid for other.example")
	addr = host + ":9292"
	watcher, err = configureUpload(&opts, addr, dir)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(watcher).NotTo(BeNil())
	g.Expect(opts.UploadURL).To(Equal("https://" + addr))
	g.Expect(opts.UploadCAPath).To(Equal(filepath.Join(dir, "ca.crt")))

	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	g.Expect(err).NotTo(HaveOccurred())
	root, err := cert.NewSelfSignedCACert(cert.Config{CommonName: "upload root"}, rootKey)
	g.Expect(err).NotTo(HaveOccurred())
	rootPEM, err := cert.EncodeCertificates(root)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.WriteFile(opts.UploadCAPath, rootPEM, 0o600)).To(Succeed())
	check("tls.crt is not valid for " + host)

	// Signing the leaf's existing issuer with the new root keeps the same leaf and key.
	chain, err := cert.ParseCertsPEM(pair)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(chain).To(HaveLen(2))
	issuer := chain[1]
	der, err := x509.CreateCertificate(rand.Reader, issuer, root, issuer.PublicKey, rootKey)
	g.Expect(err).NotTo(HaveOccurred())
	intermediate, err := x509.ParseCertificate(der)
	g.Expect(err).NotTo(HaveOccurred())
	chainPEM, err := cert.EncodeCertificates(chain[0], intermediate)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.WriteFile(filepath.Join(dir, "tls.crt"), chainPEM, 0o600)).To(Succeed())
	_, err = configureUpload(&opts, addr, dir)
	g.Expect(err).NotTo(HaveOccurred())
}
