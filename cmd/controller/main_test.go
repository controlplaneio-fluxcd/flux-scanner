// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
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
			case "--enable-leader-election":
				g.Expect(line).To(HaveSuffix("(default true)"))
			}
		}
	}
	g.Expect(flags).To(ConsistOf(
		"--concurrent", "--enable-leader-election", "--health-addr", "--log-level",
		"--metrics-addr", "--scanner-image", "--scanner-url", "--storage-addr",
		"--storage-adv-addr", "--storage-path", "--upload-addr", "--upload-adv-addr", "--vex-path",
	))
}
