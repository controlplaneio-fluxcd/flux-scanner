// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Command flux-scanner-grype is the scanner program of the Grype engine,
// with Grype and Syft linked in as libraries. It is the one program of
// the flux-scanner-grype image, where its path is /scanner, and has three
// commands:
//
//	flux-scanner-grype serve    the scanner, the second container of the controller's pod
//	flux-scanner-grype sbom     the command of an SBOM Job
//	flux-scanner-grype health   the command of the probes of the scanner container
//
// The first two are the shared code of internal/scanner with the Grype
// engine: the server package documents the API that serve offers, and the
// sbomcmd package the flags of sbom. health is the Health function of the
// client package, which needs no engine: it asks the scanner for its
// status and exits with 0 when the scanner answers.
package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	// The pure Go SQLite driver, registered under the name sqlite. Grype
	// reads its database with it, and Syft the package database of an
	// RPM image, which has no packages in its SBOM without the driver.
	// Grype's database package imports it too: it is named here so that
	// the program keeps it whatever Grype does.
	_ "github.com/glebarez/go-sqlite"
	flag "github.com/spf13/pflag"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/sbomcmd"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// VERSION is the version of the program, set when it is built.
var VERSION = "0.0.0-dev.0"

const usage = `Usage:
  flux-scanner-grype serve [flags]    Run the scanner: store SBOMs, scan them, keep the database up to date.
  flux-scanner-grype sbom [flags]     Make the SBOM of one image for one platform and upload it.
  flux-scanner-grype health [flags]   Exit with 0 when the scanner answers on its address.

Run serve --help or health --help to list the flags of the command. The flags
of sbom are the ones of an SBOM Job, which the controller sets: the sbomcmd
package documents them.
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stderr))
}

// run runs the command that the arguments name and returns the exit code
// of the program. A command that is missing or not known ends with
// scanner.ExitUsage, as a flag of the sbom command that is not valid does.
func run(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return int(scanner.ExitUsage)
	}
	switch args[0] {
	case "serve":
		return serve(ctx, args[1:], stderr)
	case "sbom":
		engine, err := NewEngine(Options{Version: VERSION})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return int(scanner.ExitInternal)
		}
		// The warnings of Syft and of stereoscope, next to the result
		// that the command writes there.
		libraryLog.use(slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
		return sbomcmd.Run(ctx, engine, VERSION, args[1:])
	case "health":
		// No engine: the command starts at once and writes nothing.
		return client.Health(ctx, args[1:], stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return int(scanner.ExitUsage)
	}
}

// serve runs the scanner until it gets SIGTERM or SIGINT, or until ctx
// is done. It returns the exit code of the program.
func serve(ctx context.Context, args []string, stderr io.Writer) int {
	var (
		listenAddr            string
		dataDir               string
		databaseURL           string
		databaseCAFile        string
		databaseCheckInterval time.Duration
		databaseMaxAge        time.Duration
		scanConcurrency       int
		logLevel              string
	)

	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&listenAddr, "listen-addr", client.DefaultAddr,
		"The address the API binds to. It has to be a loopback address: the API has no authentication.")
	flags.StringVar(&dataDir, "data-dir", "/data",
		"The directory of the scanner on the volume. The engine keeps its files in the grype directory under it.")
	flags.StringVar(&databaseURL, "database-url", DefaultDatabaseURL,
		"The URL of the listing of the vulnerability database: a latest.json file, or the URL that holds v6/latest.json.")
	flags.StringVar(&databaseCAFile, "database-ca-file", "",
		"The file with the CA certificates, in PEM, that the server of the vulnerability database is verified with.")
	flags.DurationVar(&databaseCheckInterval, "database-check-interval", server.DefaultDatabaseCheckInterval,
		"The time between two checks for a newer build of the vulnerability database.")
	flags.DurationVar(&databaseMaxAge, "database-max-age", server.DefaultDatabaseMaxAge,
		"The age of the vulnerability database, counted from when it was built, past which nothing is scanned with it.")
	flags.IntVar(&scanConcurrency, "scan-concurrency", 0,
		"The number of scans that run at once. Zero means the number of CPUs of the container.")
	flags.StringVar(&logLevel, "log-level", "info",
		"The log level: debug, info, warn or error.")
	if err := flags.Parse(args); err != nil {
		// The flag set has printed the flags for --help. It prints
		// nothing for a flag that is not valid.
		if errors.Is(err, flag.ErrHelp) {
			return int(scanner.ExitOK)
		}
		_, _ = fmt.Fprintln(stderr, err)
		return int(scanner.ExitUsage)
	}
	if flags.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "serve takes flags only, and got %q\n", flags.Args())
		return int(scanner.ExitUsage)
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(logLevel)); err != nil {
		_, _ = fmt.Fprintf(stderr, "--log-level %q is not a log level\n", logLevel)
		return int(scanner.ExitUsage)
	}
	engine, err := NewEngine(Options{
		Version:        VERSION,
		DatabaseURL:    databaseURL,
		DatabaseCAFile: databaseCAFile,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "--database-url: %v\n", err)
		return int(scanner.ExitUsage)
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))
	libraryLog.use(log)

	if err := runServer(ctx, log, server.Options{
		Logger:                log,
		Engine:                engine,
		DatabaseCheckInterval: databaseCheckInterval,
		DatabaseMaxAge:        databaseMaxAge,
		ScanConcurrency:       scanConcurrency,
	}, dataDir, listenAddr); err != nil {
		log.Error("scanner failed", "error", err)
		return 1
	}
	return int(scanner.ExitOK)
}

// runServer opens the store of the engine under dataDir, puts the temp
// directory of the process on the volume, and serves the API of the
// scanner on listenAddr until ctx is done or the process is told to end.
func runServer(ctx context.Context, log *slog.Logger, serverOpts server.Options, dataDir, listenAddr string) error {
	st, err := store.Open(dataDir, engineName)
	if err != nil {
		return err
	}
	defer st.Close()

	// The root filesystem of the container is read-only. What Grype and
	// SQLite write while a database is imported goes to the volume, where
	// the store removes it at the next start.
	if err := os.Setenv(tempDirEnv, st.TempDir()); err != nil {
		return err
	}

	serverOpts.Store = st
	srv, err := server.New(serverOpts)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	log.Info("starting scanner", "version", VERSION, "fips140", fips140.Enabled(), "dataDir", st.Dir())
	return srv.ListenAndServe(ctx, listenAddr)
}
