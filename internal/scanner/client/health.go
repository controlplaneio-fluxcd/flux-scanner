// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	flag "github.com/spf13/pflag"
)

const (
	// DefaultAddr is the address that a scanner listens on, and that the
	// health command asks, unless a flag names another.
	DefaultAddr = "127.0.0.1:9090"

	// DefaultHealthTimeout is the time the health command gives the
	// scanner to answer, unless a flag names another.
	DefaultHealthTimeout = 3 * time.Second

	// healthCommand is the name of the health command.
	healthCommand = "health"

	// healthy and unhealthy are the exit codes of the health command.
	healthy   = 0
	unhealthy = 1
)

// Health is the health command of a scanner program, which the probes of
// the scanner container run: the scanner listens on a loopback address,
// where the kubelet cannot reach it. It asks the scanner at the address
// of the --addr flag for its status, within the time of the --timeout
// flag, and returns the exit code of the program: 0 when the scanner
// answers 200, and 1 otherwise, with one line on stderr that says why.
//
// What the status says does not count: a scanner that still downloads its
// database answers, and is alive. The command opens no engine, reads no
// file and writes none.
func Health(ctx context.Context, args []string, stderr io.Writer) int {
	var (
		addr    string
		timeout time.Duration
	)
	flags := flag.NewFlagSet(healthCommand, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&addr, "addr", DefaultAddr, "The address of the scanner.")
	flags.DurationVar(&timeout, "timeout", DefaultHealthTimeout, "The time the scanner has to answer.")
	if err := flags.Parse(args); err != nil {
		// The flag set has printed the flags for --help. It prints
		// nothing for a flag that is not valid.
		if errors.Is(err, flag.ErrHelp) {
			return healthy
		}
		return failHealth(stderr, err)
	}
	if flags.NArg() > 0 {
		return failHealth(stderr, fmt.Errorf("the command takes flags only, and got %q", flags.Args()))
	}

	// The probe has a connection of its own that ends with it, and is not
	// sent through a proxy of the environment.
	api, err := New("http://"+addr, &http.Client{Transport: &http.Transport{DisableKeepAlives: true}})
	if err != nil {
		return failHealth(stderr, err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api.base.JoinPath("/v1/status").String(), nil)
	if err != nil {
		return failHealth(stderr, err)
	}
	if err := api.do(req, http.StatusOK, nil); err != nil {
		return failHealth(stderr, fmt.Errorf("the scanner at %s gave no status within %s: %w", addr, timeout, err))
	}
	return healthy
}

// failHealth writes the error of the health command to stderr as one
// line, and returns the exit code of a scanner that is not healthy.
func failHealth(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "%s: %s\n", healthCommand, strings.Join(strings.Fields(err.Error()), " "))
	return unhealthy
}
