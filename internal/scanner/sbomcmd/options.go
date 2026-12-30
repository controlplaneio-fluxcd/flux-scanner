// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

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

// options holds the settings of the command.
type options struct {
	image    string
	imageDir string

	// digest is the digest of the reference, which is the key of the SBOM.
	digest string

	platform scanner.Platform

	// api is the client of the upload URL.
	api *client.Client

	tempDir     string
	memoryLimit int64
	deadline    time.Duration
	messagePath string
}

// parse reads the settings from the flags and their environment variables.
// It returns the termination message path even when a setting is invalid.
func (c *command) parse(args []string, direct *http.Transport) (options, error) {
	opts := options{messagePath: defaultMessagePath}
	var platform, uploadURL, uploadCA, tokenFile, memoryLimit string

	flags := pflag.NewFlagSet("sbom", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.image, scanner.FlagImage, "", "the image, as repository@digest")
	flags.StringVar(&opts.imageDir, scanner.FlagImageDir, "", "the directory where the image is mounted read-only")
	flags.StringVar(&platform, scanner.FlagPlatform, "", "the platform, as os/arch")
	flags.StringVar(&uploadURL, scanner.FlagUploadURL, "", "the URL of the controller's upload port")
	flags.StringVar(&uploadCA, scanner.FlagUploadCA, "", "the PEM certificates trusted for the upload URL")
	flags.StringVar(&tokenFile, scanner.FlagUploadTokenFile, "", "the file containing the pod's upload token")
	flags.StringVar(&opts.tempDir, scanner.FlagTempDir, os.TempDir(), "the directory to work in")
	flags.StringVar(&memoryLimit, scanner.FlagMemoryLimit, "0", "the memory limit of the container")
	flags.DurationVar(&opts.deadline, scanner.FlagDeadline, defaultDeadline, "the time the command has")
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
	ref, err := scanner.ParseImageName(opts.image)
	if err != nil || ref.Digest == "" {
		return opts, fmt.Errorf("--image %q is not an image with its digest", opts.image)
	}
	opts.digest = ref.Digest
	if err := scanner.ValidateDigest(opts.digest); err != nil {
		return opts, fmt.Errorf("--image %q: %w", opts.image, err)
	}
	if opts.imageDir == "" {
		return opts, errors.New("--image-dir is required")
	}
	if opts.platform, err = scanner.ParsePlatform(platform); err != nil {
		return opts, fmt.Errorf("--platform: %w", err)
	}
	if uploadCA != "" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(uploadCA)) {
			return opts, errors.New("--upload-ca contains no PEM certificate")
		}
		direct.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	controller := &http.Client{Transport: direct}
	if tokenFile != "" {
		controller.Transport = &uploadTokenTransport{transport: direct, path: tokenFile}
	}
	if opts.api, err = client.New(uploadURL, controller); err != nil {
		return opts, fmt.Errorf("--upload-url: %w", err)
	}
	if info, err := os.Stat(opts.tempDir); err != nil || !info.IsDir() {
		return opts, fmt.Errorf("--temp-dir %q is not a directory", opts.tempDir)
	}
	if opts.memoryLimit, err = parseSize(memoryLimit); err != nil {
		return opts, fmt.Errorf("--memory-limit: %w", err)
	}
	if opts.deadline <= 0 {
		return opts, fmt.Errorf("--deadline %s is not a time to work in", opts.deadline)
	}
	return opts, nil
}

// uploadTokenTransport reads the kubelet's current token for each request.
type uploadTokenTransport struct {
	transport *http.Transport
	path      string
}

func (t *uploadTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := os.ReadFile(t.path)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	return t.transport.RoundTrip(req)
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
