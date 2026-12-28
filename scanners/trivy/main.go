// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Command flux-scanner-trivy is the scanner program of the Trivy engine,
// with Trivy linked in as a library. It is the one program of the
// flux-scanner-trivy image, where its path is /scanner, and has three
// commands:
//
//	flux-scanner-trivy serve    the scanner, the second container of the controller's pod
//	flux-scanner-trivy sbom     the command of an SBOM Job
//	flux-scanner-trivy health   the command of the probes of the scanner container
//
// The first two are the shared code of internal/scanner with the Trivy
// engine: the server package documents the API that serve offers, and the
// sbomcmd package the flags of sbom. health is the Health function of the
// client package, which needs no engine: it asks the scanner for its
// status and exits with 0 when the scanner answers.
//
// The program starts itself with two more commands, which the usage does
// not list, by the path of the program that runs. trivy-db holds the one
// database it has open in a package variable, so what opens a build of the
// vulnerability database runs in a process of its own, which exits with
// the handle:
//
//	flux-scanner-trivy scan --database-dir DIR --sbom FILE
//	flux-scanner-trivy check-database --database-dir DIR
//
// scan writes the findings and check-database the build time, as JSON, to
// the standard output. Both write an error to the standard error and exit
// with 1, and scan exits with 3 when the SBOM is at fault. A warning of
// Trivy is a line of the standard error that starts with "trivy-warning: ",
// which the scanner logs and does not take for the error.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	flag "github.com/spf13/pflag"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/sbomcmd"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
)

// VERSION is the version of the program, set when it is built.
var VERSION = "0.0.0-dev.0"

const (
	// commandServe is the command that runs the scanner.
	commandServe = "serve"

	// commandSBOM is the command of an SBOM Job.
	commandSBOM = "sbom"

	// commandHealth is the command of the probes of the scanner container.
	commandHealth = "health"

	// commandScan is the command of the process of one scan.
	commandScan = "scan"

	// commandCheckDatabase is the command of the process that checks a
	// build of the vulnerability database.
	commandCheckDatabase = "check-database"

	// flagDatabaseDir is the flag of scan and check-database that names
	// the directory of a build of the vulnerability database.
	flagDatabaseDir = "database-dir"

	// flagSBOM is the flag of scan that names the file of the SBOM.
	flagSBOM = "sbom"

	// flagNow is the flag of scan that sets the time that the scan takes
	// as now, in RFC 3339. The scanner sets it when it has a clock of
	// its own, as a test has.
	flagNow = "now"

	// exitFailure is the exit code of serve, scan and check-database
	// when they fail.
	exitFailure = 1

	// tempDirEnv is the variable that names the temp directory of the
	// process.
	tempDirEnv = scanner.TempDirEnv
)

const usage = `Usage:
  flux-scanner-trivy serve [flags]    Run the scanner: store SBOMs, scan them, keep the databases up to date.
  flux-scanner-trivy sbom [flags]     Make the SBOM of one image for one platform and upload it.
  flux-scanner-trivy health [flags]   Exit with 0 when the scanner answers on its address.

Run serve --help or health --help to list the flags of the command. The flags
of sbom are the ones of an SBOM Job, which the controller sets: the sbomcmd
package documents them.
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run runs the command that the arguments name and returns the exit code
// of the program. A command that is missing or not known ends with
// scanner.ExitUsage, as a flag of the sbom command that is not valid does.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return int(scanner.ExitUsage)
	}
	switch args[0] {
	case commandServe:
		return serve(ctx, args[1:], stderr)
	case commandSBOM:
		// Trivy's warnings and errors go to the log of the Job's pod.
		log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
		engine, err := NewEngine(Options{Logger: log})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return int(scanner.ExitInternal)
		}
		return sbomcmd.Run(ctx, engine, VERSION, args[1:])
	case commandHealth:
		// No engine: the command starts at once and writes nothing.
		return client.Health(ctx, args[1:], stderr)
	case commandScan:
		return runScan(ctx, args[1:], stdout, stderr)
	case commandCheckDatabase:
		return runCheckDatabase(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return int(scanner.ExitUsage)
	}
}

// serve configures Trivy and runs the scanner with the parsed flags.
func serve(ctx context.Context, args []string, stderr io.Writer) int {
	var common server.ServeFlags
	var databaseRepositories, javaIndexRepositories []string

	flags := flag.NewFlagSet(commandServe, flag.ContinueOnError)
	flags.SetOutput(stderr)
	common.Bind(flags,
		"The directory of the scanner on the volume. The engine keeps its files in the trivy directory under it.",
		"The wait after a successful check for newer databases. Failed updates are retried sooner.",
		"The number of scans that run at once, each in a process of its own. Zero means the number of CPUs of the container.")
	flags.StringSliceVar(&databaseRepositories, "database-repository", nil,
		"An OCI repository of the vulnerability database, with its tag. Repeat the flag to name several, which are "+
			"tried in their order. The default is Trivy's: mirror.gcr.io/aquasec/trivy-db:2, then ghcr.io/aquasecurity/trivy-db:2.")
	flags.StringSliceVar(&javaIndexRepositories, "java-database-repository", nil,
		"An OCI repository of the index of Java archives, with its tag. Repeat the flag to name several, which are "+
			"tried in their order. The default is Trivy's: mirror.gcr.io/aquasec/trivy-java-db:1, then ghcr.io/aquasecurity/trivy-java-db:1.")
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
	if err := level.UnmarshalText([]byte(common.LogLevel)); err != nil {
		_, _ = fmt.Fprintf(stderr, "--log-level %q is not a log level\n", common.LogLevel)
		return int(scanner.ExitUsage)
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))
	engine, err := NewEngine(Options{
		DatabaseRepositories:  databaseRepositories,
		JavaIndexRepositories: javaIndexRepositories,
		Logger:                log,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, flagError(err))
		return int(scanner.ExitUsage)
	}

	if err := common.Run(ctx, engine, log, "version", VERSION, "trivy", engine.Info().Version); err != nil {
		log.Error("scanner failed", "error", err)
		return exitFailure
	}
	return int(scanner.ExitOK)
}

// flagError returns the error of an engine that was given the flags of
// serve, in the words of the flags. A repository that is not one is named
// by its flag and its place among the values of that flag, and not by its
// value, which can hold a password or a token.
func flagError(err error) error {
	var repository *repositoryError
	if !errors.As(err, &repository) {
		return err
	}
	name := "--database-repository"
	if repository.javaIndex {
		name = "--java-database-repository"
	}
	return fmt.Errorf("%s: value %d is not a repository reference, such as registry.example.com/trivy-db:2", name, repository.position)
}

// childFlags returns the flags of the scan and check-database commands.
// The flags of the SBOM and of the time are the ones of scan alone.
func childFlags(command string, databaseDir, sbomPath, now *string) *flag.FlagSet {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(databaseDir, flagDatabaseDir, "", "the directory of the build of the vulnerability database")
	if sbomPath != nil {
		flags.StringVar(sbomPath, flagSBOM, "", "the file of the SBOM")
		flags.StringVar(now, flagNow, "", "the time that the scan takes as now, in RFC 3339")
	}
	return flags
}

// quietTrivy sends the warnings and the errors that Trivy logs to stderr,
// one line each, and drops the rest. A scan or check process writes the
// text of its error there: a warning is a line that starts with
// warningPrefix, which the scanner logs and keeps out of that text.
func quietTrivy(stderr io.Writer) {
	slog.SetDefault(slog.New(childLogHandler{mu: &sync.Mutex{}, stderr: stderr}))
}

// runScan is the scan command: it scans one SBOM with one build of the
// vulnerability database and writes the findings to stdout. It returns
// the exit code of the program.
func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var databaseDir, sbomPath, now string
	err := childFlags(commandScan, &databaseDir, &sbomPath, &now).Parse(args)
	if err == nil {
		ctx, err = withNow(ctx, now)
	}
	if err != nil || databaseDir == "" || sbomPath == "" {
		_, _ = fmt.Fprintf(stderr, "usage: %s --%s DIR --%s FILE [--%s TIME]\n", commandScan, flagDatabaseDir, flagSBOM, flagNow)
		return int(scanner.ExitUsage)
	}
	quietTrivy(stderr)

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	scanned, err := scanSBOM(ctx, sbomPath, databaseDir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, errUnreadableSBOM) {
			return exitInvalidSBOM
		}
		return exitFailure
	}
	if err := json.NewEncoder(stdout).Encode(scanned); err != nil {
		_, _ = fmt.Fprintf(stderr, "failed to write the findings: %v\n", err)
		return exitFailure
	}
	return int(scanner.ExitOK)
}

// runCheckDatabase is the check-database command: it opens one build of
// the vulnerability database, reads from it, and writes the time it was
// built to stdout. It returns the exit code of the program.
func runCheckDatabase(args []string, stdout, stderr io.Writer) int {
	var databaseDir string
	if err := childFlags(commandCheckDatabase, &databaseDir, nil, nil).Parse(args); err != nil || databaseDir == "" {
		_, _ = fmt.Fprintf(stderr, "usage: %s --%s DIR\n", commandCheckDatabase, flagDatabaseDir)
		return int(scanner.ExitUsage)
	}
	quietTrivy(stderr)

	built, err := checkDatabaseDir(databaseDir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitFailure
	}
	if err := json.NewEncoder(stdout).Encode(checkResult{Built: built}); err != nil {
		_, _ = fmt.Fprintf(stderr, "failed to write the build time: %v\n", err)
		return exitFailure
	}
	return int(scanner.ExitOK)
}
