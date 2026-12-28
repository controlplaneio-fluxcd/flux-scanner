// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package client_test

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

func TestHealth(t *testing.T) {
	address := func(url string) string { return strings.TrimPrefix(url, "http://") }
	ready := fake.Start(t)
	// A scanner that has no database yet answers, and is alive.
	starting := fake.Start(t, fake.WithoutDatabase())
	// A scanner that was stopped: its address refuses a connection.
	var stopped string
	t.Run("a scanner that is stopped", func(t *testing.T) {
		stopped = fake.Start(t).URL
	})
	// A server that takes a connection and does not answer.
	release := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	// A server that answers, and not as a scanner does.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "the scanner\nis away", http.StatusServiceUnavailable)
	}))
	t.Cleanup(func() {
		close(release)
		silent.Close()
		failing.Close()
	})

	tests := []struct {
		name string
		args []string
		code int
		// stderr is what the one line of the standard error holds.
		stderr string
	}{
		{
			name: "a scanner that is ready",
			args: []string{"--addr", address(ready.URL)},
		},
		{
			name: "a scanner that is not ready",
			args: []string{"--addr", address(starting.URL), "--timeout", "30s"},
		},
		{
			name:   "a scanner that is stopped",
			args:   []string{"--addr", address(stopped), "--timeout", "30s"},
			code:   1,
			stderr: "health: the scanner at " + address(stopped) + " gave no status within 30s:",
		},
		{
			name:   "a server that does not answer",
			args:   []string{"--addr", address(silent.URL), "--timeout", "50ms"},
			code:   1,
			stderr: "gave no status within 50ms: ",
		},
		{
			name:   "an answer that is not 200",
			args:   []string{"--addr", address(failing.URL)},
			code:   1,
			stderr: "gave no status within 3s: scanner answered 503: the scanner is away",
		},
		{
			name:   "an address that is none",
			args:   []string{"--addr", "not an address"},
			code:   1,
			stderr: `scanner URL "http://not an address" is not valid`,
		},
		{
			name:   "a flag that the command does not have",
			args:   []string{"--data-dir", "/data"},
			code:   1,
			stderr: "health: unknown flag: --data-dir",
		},
		{
			name:   "an argument that is no flag",
			args:   []string{"now"},
			code:   1,
			stderr: `health: the command takes flags only, and got ["now"]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			var stderr bytes.Buffer
			started := time.Now()

			code := client.Health(ctx, tt.args, &stderr)

			g.Expect(code).To(Equal(tt.code), stderr.String())
			// A probe that fails does so within its timeout, and long
			// before the one of these cases that have 30 seconds.
			g.Expect(time.Since(started)).To(BeNumerically("<", 10*time.Second))
			if tt.code == 0 {
				g.Expect(stderr.String()).To(BeEmpty())
				return
			}
			g.Expect(stderr.String()).To(ContainSubstring(tt.stderr))
			g.Expect(strings.Count(stderr.String(), "\n")).To(Equal(1))
			g.Expect(stderr.String()).To(HaveSuffix("\n"))
		})
	}
}

// The default address of the health command is the one a scanner listens
// on, a loopback address.
func TestHealth_Defaults(t *testing.T) {
	g := NewWithT(t)

	host, port, err := net.SplitHostPort(client.DefaultAddr)

	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(net.ParseIP(host).IsLoopback()).To(BeTrue())
	g.Expect(port).To(Equal("9090"))
	g.Expect(client.DefaultHealthTimeout).To(Equal(3 * time.Second))

	// The flags of the command.
	var stderr bytes.Buffer
	g.Expect(client.Health(ctx, []string{"--help"}, &stderr)).To(Equal(0))
	g.Expect(stderr.String()).To(ContainSubstring(`--addr string`))
	g.Expect(stderr.String()).To(ContainSubstring(`(default "127.0.0.1:9090")`))
	g.Expect(stderr.String()).To(ContainSubstring(`(default 3s)`))
}
