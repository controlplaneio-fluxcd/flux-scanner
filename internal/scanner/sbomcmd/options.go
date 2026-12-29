// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/spf13/pflag"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
)

const (
	// defaultDeadline is the time the command has when none is set, a
	// little less than the deadline of a Job.
	defaultDeadline = 14 * time.Minute

	// defaultMessagePath is where the kubelet reads the termination
	// message of a container from.
	defaultMessagePath = "/dev/termination-log"
)

// providers are the clouds that give a Job registry credentials.
var providers = []string{scanner.ProviderAWS, scanner.ProviderAzure, scanner.ProviderGCP}

// options holds the settings of the command.
type options struct {
	// image is the image as it was given, and ref the same when parsed.
	image string
	ref   name.Digest

	// digest is the digest of the reference, which is the key of the SBOM.
	digest string

	platform scanner.Platform

	// api is the client of the upload URL.
	api *client.Client

	uploadURL        string
	tempDir          string
	tempLimit        int64
	memoryLimit      int64
	deadline         time.Duration
	provider         string
	pullSecretsDir   string
	registryCertDir  string
	registryProxyDir string
	messagePath      string
}

// parse reads the settings from the flags and their environment variables.
// It returns the termination message path even when a setting is invalid.
func (c *command) parse(args []string, controller *http.Client) (options, error) {
	opts := options{messagePath: defaultMessagePath}
	var platform, tempLimit, memoryLimit string

	flags := pflag.NewFlagSet("sbom", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.image, scanner.FlagImage, "", "the image, as repository@digest")
	flags.StringVar(&platform, scanner.FlagPlatform, "", "the platform, as os/arch")
	flags.StringVar(&opts.uploadURL, scanner.FlagUploadURL, "", "the URL of the controller's upload port")
	flags.StringVar(&opts.tempDir, scanner.FlagTempDir, os.TempDir(), "the directory to work in")
	flags.StringVar(&tempLimit, scanner.FlagTempLimit, "0", "the size limit of the temp directory")
	flags.StringVar(&memoryLimit, scanner.FlagMemoryLimit, "0", "the memory limit of the container")
	flags.DurationVar(&opts.deadline, scanner.FlagDeadline, defaultDeadline, "the time the command has")
	flags.StringVar(&opts.provider, scanner.FlagProvider, scanner.ProviderGeneric, "the cloud to get registry credentials from")
	flags.StringVar(&opts.pullSecretsDir, scanner.FlagPullSecretsDir, "", "the directory the pull secrets are mounted in")
	flags.StringVar(&opts.registryCertDir, scanner.FlagRegistryCertDir, "", "the directory the registry certificate Secret is mounted in")
	flags.StringVar(&opts.registryProxyDir, scanner.FlagRegistryProxyDir, "", "the directory the registry proxy Secret is mounted in")
	flags.StringVar(&opts.messagePath, scanner.FlagTerminationMessagePath, defaultMessagePath, "the file the result is written to")

	err := flags.Parse(args)
	flags.VisitAll(func(flag *pflag.Flag) {
		if flag.Changed || err != nil {
			return
		}
		env := flagEnv(flag.Name)
		if value := c.getenv(env); value != "" {
			if setErr := flag.Value.Set(value); setErr != nil {
				err = fmt.Errorf("%s: %w", env, setErr)
			}
		}
	})
	if opts.messagePath == "" {
		opts.messagePath = defaultMessagePath
	}
	if err != nil {
		return opts, err
	}
	if flags.NArg() > 0 {
		return opts, fmt.Errorf("the command takes flags only, got %q", flags.Arg(0))
	}

	if opts.image == "" {
		return opts, errors.New("--image is required")
	}
	if opts.ref, err = name.NewDigest(opts.image); err != nil {
		return opts, fmt.Errorf("--image %q is not an image with its digest: %w", opts.image, err)
	}
	opts.digest = opts.ref.DigestStr()
	if err := scanner.ValidateDigest(opts.digest); err != nil {
		return opts, fmt.Errorf("--image %q: %w", opts.image, err)
	}
	if opts.platform, err = scanner.ParsePlatform(platform); err != nil {
		return opts, fmt.Errorf("--platform: %w", err)
	}
	if opts.api, err = client.New(opts.uploadURL, controller); err != nil {
		return opts, fmt.Errorf("--upload-url: %w", err)
	}
	if info, err := os.Stat(opts.tempDir); err != nil || !info.IsDir() {
		return opts, fmt.Errorf("--temp-dir %q is not a directory", opts.tempDir)
	}
	if opts.tempLimit, err = parseSize(tempLimit); err != nil {
		return opts, fmt.Errorf("--temp-limit: %w", err)
	}
	if opts.memoryLimit, err = parseSize(memoryLimit); err != nil {
		return opts, fmt.Errorf("--memory-limit: %w", err)
	}
	if opts.deadline <= 0 {
		return opts, fmt.Errorf("--deadline %s is not a time to work in", opts.deadline)
	}
	if opts.provider != scanner.ProviderGeneric && !slices.Contains(providers, opts.provider) {
		return opts, fmt.Errorf("--provider %q is not one of %s or %s",
			opts.provider, strings.Join(providers, ", "), scanner.ProviderGeneric)
	}
	return opts, nil
}

// flagEnv returns the environment variable of an sbom flag. The memory
// limit variable is also named explicitly in the Job's container spec.
func flagEnv(flagName string) string {
	if flagName == scanner.FlagMemoryLimit {
		return scanner.SBOMMemoryLimitEnv
	}
	return scanner.SBOMEnvPrefix + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

// parseSize reads a size in bytes written as a Kubernetes quantity, such
// as 12Gi or 2147483648. Zero means that there is no limit.
func parseSize(s string) (int64, error) {
	quantity, err := resource.ParseQuantity(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a quantity: %w", s, err)
	}
	if quantity.Sign() < 0 {
		return 0, fmt.Errorf("%q is negative", s)
	}
	return quantity.Value(), nil
}
