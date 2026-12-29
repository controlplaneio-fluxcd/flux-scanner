// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server

import (
	"context"
	"crypto/fips140"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/pflag"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// ServeFlags holds the flags of serve that both scanner programs take.
type ServeFlags struct {
	// LogLevel is parsed by the program before it sets up the engine.
	LogLevel string

	listenAddr string
	dataDir    string
}

// Bind adds the listen address, data directory and log level flags.
func (f *ServeFlags) Bind(flags *pflag.FlagSet, dataDirHelp string) {
	flags.StringVar(&f.listenAddr, "listen-addr", client.DefaultAddr,
		"The address the API binds to. It has to be a loopback address: the API has no authentication.")
	flags.StringVar(&f.dataDir, "data-dir", "/data", dataDirHelp)
	flags.StringVar(&f.LogLevel, "log-level", "info", "The log level: debug, info, warn or error.")
}

// Run opens the engine's store, puts temp files on the volume and serves
// until ctx ends or the process receives SIGTERM or SIGINT. The program
// supplies the version fields of the startup log record.
func (f *ServeFlags) Run(ctx context.Context, engine scanner.Engine, log *slog.Logger, versions ...any) error {
	st, err := store.Open(f.dataDir, engine.Info().Name)
	if err != nil {
		return err
	}
	defer st.Close()
	// The root filesystem of the container is read-only. The engine and SQLite
	// write temporary files on the volume, where the store removes them at the
	// next start. Child processes inherit the variable.
	if err := os.Setenv(scanner.TempDirEnv, st.TempDir()); err != nil {
		return err
	}
	srv, err := New(Options{Engine: engine, Logger: log, Store: st})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	log.Info("starting scanner", append(versions, "fips140", fips140.Enabled(), "dataDir", st.Dir())...)
	return srv.ListenAndServe(ctx, f.listenAddr)
}
