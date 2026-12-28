// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/fluxcd/pkg/auth"
	authutils "github.com/fluxcd/pkg/auth/utils"
	"github.com/google/go-containerregistry/pkg/authn"
	kauth "github.com/google/go-containerregistry/pkg/authn/kubernetes"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	corev1 "k8s.io/api/core/v1"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// candidate is one credential that may open the registry of the image.
type candidate struct {
	// source says where the credential comes from, for an error.
	source string

	authenticator authn.Authenticator
}

// cloudCredentials returns the credentials that a cloud provider gives
// the identity of the pod for a repository, through the Flux libraries.
// It returns nil when the repository is not in a registry of the
// provider, such as a public image in a cluster on that cloud. The cloud
// is asked when the credentials are first used.
func cloudCredentials(ctx context.Context, provider, repository string) (authn.Authenticator, error) {
	registry, err := authutils.ProviderByName[auth.ArtifactRegistryCredentialsProvider](provider)
	if err != nil {
		return nil, err
	}
	if _, err := registry.ParseArtifactRepository(repository); err != nil {
		return nil, nil
	}
	return authutils.GetArtifactRegistryCredentials(ctx, provider, repository)
}

// credentials returns the credentials to try on the registry of the
// image, in their order: the one of the cloud, then the mounted pull
// secrets that match the image in the order of their names, then none.
func (c *command) credentials(ctx context.Context, opts options) ([]candidate, error) {
	repository := opts.ref.Context()
	var candidates []candidate

	if opts.provider != scanner.ProviderGeneric {
		authenticator, err := c.cloudCredentials(ctx, opts.provider, repository.Name())
		if err != nil {
			return nil, failf(scanner.ExitCredentials, "failed to get the registry credentials of %s: %w", opts.provider, err)
		}
		if authenticator != nil {
			candidates = append(candidates, candidate{source: "the identity of " + opts.provider, authenticator: authenticator})
		}
	}

	if opts.pullSecretsDir != "" {
		secrets, err := readPullSecrets(opts.pullSecretsDir)
		if err != nil {
			return nil, failf(scanner.ExitCredentials, "%w", err)
		}
		for _, secret := range secrets {
			// One keychain per secret: a keychain of several gives the
			// first credential that matches and no other.
			keychain, err := kauth.NewFromPullSecrets(ctx, []corev1.Secret{secret})
			if err != nil {
				return nil, failf(scanner.ExitCredentials, "pull secret %s cannot be read: %w", secret.Name, err)
			}
			authenticator, err := keychain.Resolve(repository)
			if err != nil {
				return nil, failf(scanner.ExitCredentials, "pull secret %s cannot be read: %w", secret.Name, err)
			}
			if authenticator != authn.Anonymous {
				candidates = append(candidates, candidate{source: "pull secret " + secret.Name, authenticator: authenticator})
			}
		}
	}

	return append(candidates, candidate{source: "no credentials", authenticator: authn.Anonymous}), nil
}

// readPullSecrets reads the pull secrets that are mounted under dir, one
// directory per secret, in the order of their names.
func readPullSecrets(dir string) ([]corev1.Secret, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to read the pull secrets: %w", err)
	}
	var secrets []corev1.Secret
	for _, entry := range entries {
		// The kubelet keeps the versions of a mounted volume in
		// directories that start with two dots.
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		info, err := os.Stat(filepath.Join(dir, entry.Name()))
		if err != nil || !info.IsDir() {
			continue
		}
		secret, err := readPullSecret(dir, entry.Name())
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, secret)
	}
	return secrets, nil
}

// readPullSecret reads one mounted pull secret, of either type.
func readPullSecret(dir, secretName string) (corev1.Secret, error) {
	for key, secretType := range map[string]corev1.SecretType{
		corev1.DockerConfigJsonKey: corev1.SecretTypeDockerConfigJson,
		corev1.DockerConfigKey:     corev1.SecretTypeDockercfg,
	} {
		data, err := os.ReadFile(filepath.Join(dir, secretName, key))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return corev1.Secret{}, fmt.Errorf("pull secret %s cannot be read: %w", secretName, err)
		}
		secret := corev1.Secret{Type: secretType, Data: map[string][]byte{key: data}}
		secret.Name = secretName
		return secret, nil
	}
	return corev1.Secret{}, fmt.Errorf("pull secret %s has no %s and no %s file",
		secretName, corev1.DockerConfigJsonKey, corev1.DockerConfigKey)
}

// manifest is what the command learns from the manifest of the image
// before it pulls anything.
type manifest struct {
	// auth is the credential that the registry accepted.
	auth scanner.RegistryAuth

	// size is the size in the registry of the config and the layers of
	// the image for the platform, in bytes.
	size int64
}

// readManifest reads the manifest of the image with each credential in
// turn, until the registry accepts one.
func (c *command) readManifest(ctx context.Context, opts options, candidates []candidate) (*manifest, error) {
	var refused []string
	for _, candidate := range candidates {
		config, err := authn.Authorization(ctx, candidate.authenticator)
		if err != nil {
			return nil, failf(scanner.ExitCredentials, "failed to get the registry credentials from %s: %w", candidate.source, err)
		}
		c.keepSecret(*config)
		options := append([]remote.Option{
			remote.WithContext(ctx),
			remote.WithUserAgent(c.userAgent),
			remote.WithAuth(authn.FromConfig(*config)),
		}, c.remoteOptions...)

		size, err := imageSize(opts.ref, opts.platform, options)
		if status := statusCode(err); status == http.StatusUnauthorized || status == http.StatusForbidden {
			refused = append(refused, fmt.Sprintf("with %s: %v", candidate.source, err))
			continue
		}
		if err != nil {
			return nil, registryFailure(opts, err)
		}
		return &manifest{auth: registryAuth(*config), size: size}, nil
	}
	return nil, failf(scanner.ExitRegistryUnauthorized, "the registry refused access to %s: %s",
		opts.image, strings.Join(refused, "; "))
}

var (
	// errNoPlatform says that an index has no manifest for a platform.
	errNoPlatform = errors.New("no manifest for the platform")

	// errImpossibleSizes says that the sizes of a manifest are negative
	// or add up to more than a number can hold.
	errImpossibleSizes = errors.New("the manifest of the image has sizes that cannot be true")

	// errIndexTooDeep says that an index holds indexes that hold
	// indexes, further down than any image is published.
	errIndexTooDeep = errors.New("the index of the image holds indexes more than three levels deep")
)

// maxIndexDepth is the number of indexes that can be inside each other.
const maxIndexDepth = 3

// PlatformImages returns the manifests of the images that a digest names
// for a platform, in the order their index lists them. The digest of an
// image names that image, whatever the platform. The digest of an index
// names the images of the platform in it and in the indexes it holds:
// several, when they differ in their variant.
//
// The size check of the command and the engine that pulls the image both
// find the image with it, so that the image that is pulled is the one
// whose size was checked.
func PlatformImages(ref name.Digest, platform scanner.Platform, options ...remote.Option) ([]*remote.Descriptor, error) {
	descriptor, err := remote.Get(ref, options...)
	if err != nil {
		return nil, err
	}
	if !descriptor.MediaType.IsIndex() {
		return []*remote.Descriptor{descriptor}, nil
	}
	images, err := indexImages(ref, descriptor.Manifest, platform, options, 1)
	if err != nil {
		return nil, err
	}
	if len(images) == 0 {
		return nil, errNoPlatform
	}
	return images, nil
}

// imageSize returns the size in the registry of the config and the layers
// of an image for a platform. When an index has several manifests for the
// platform, which differ in their variant, it returns the size of the
// largest: a node does not say which it runs.
func imageSize(ref name.Digest, platform scanner.Platform, options []remote.Option) (int64, error) {
	images, err := PlatformImages(ref, platform, options...)
	if err != nil {
		return 0, err
	}
	var largest int64
	for _, image := range images {
		size, err := manifestSize(image.Manifest)
		if err != nil {
			return 0, err
		}
		largest = max(largest, size)
	}
	return largest, nil
}

// indexImages returns the manifests of the images for a platform that an
// index lists, in its order. An entry is read as what its media type says
// it is, in the index and then in the answer of the registry: an index in
// the index is searched too, down to maxIndexDepth, and an entry that is
// neither an index nor an image, such as an attestation, is not an image
// to pull.
func indexImages(ref name.Digest, raw []byte, platform scanner.Platform, options []remote.Option, depth int) ([]*remote.Descriptor, error) {
	if depth > maxIndexDepth {
		return nil, errIndexTooDeep
	}
	index, err := v1.ParseIndexManifest(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("the index of the image cannot be read: %w", err)
	}
	var images []*remote.Descriptor
	for _, entry := range index.Manifests {
		switch {
		case entry.MediaType.IsIndex() && entry.Platform == nil:
			// An index is searched unless it says it is of another platform.
		case entry.Platform == nil || entry.Platform.OS != platform.OS || entry.Platform.Architecture != platform.Arch:
			continue
		case !entry.MediaType.IsIndex() && !entry.MediaType.IsImage():
			continue
		}
		child, err := remote.Get(ref.Context().Digest(entry.Digest.String()), options...)
		if err != nil {
			return nil, err
		}
		// What the registry serves decides, as it does for a pull: an
		// entry that is listed as an image and served as an index would
		// be read as an image without layers.
		switch {
		case child.MediaType.IsIndex():
			inner, err := indexImages(ref, child.Manifest, platform, options, depth+1)
			if err != nil {
				return nil, err
			}
			images = append(images, inner...)
		case child.MediaType.IsImage():
			images = append(images, child)
		}
	}
	return images, nil
}

// manifestSize returns the sum of the sizes of the config and of the
// layers that a manifest lists. The config counts: it is read into memory
// and written to the temp directory as a layer is, and a manifest can say
// that it has any size. It refuses sizes that are negative, and sizes
// whose sum or whose product with tempFactor is more than a number can
// hold: they would pass for a small image.
func manifestSize(raw []byte) (int64, error) {
	parsed, err := v1.ParseManifest(bytes.NewReader(raw))
	if err != nil {
		return 0, fmt.Errorf("the manifest of the image cannot be read: %w", err)
	}
	var size int64
	for _, blob := range append([]v1.Descriptor{parsed.Config}, parsed.Layers...) {
		if blob.Size < 0 || blob.Size > math.MaxInt64/tempFactor-size {
			return 0, errImpossibleSizes
		}
		size += blob.Size
	}
	return size, nil
}

// statusCode returns the HTTP status of an error of the registry, and
// zero for any other error.
func statusCode(err error) int {
	var registryErr *transport.Error
	if errors.As(err, &registryErr) {
		return registryErr.StatusCode
	}
	return 0
}

// registryExitCode gives a registry failure its exit code at the manifest
// read. Zero is a registry connection error.
func registryExitCode(status int) scanner.ExitCode {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return scanner.ExitRegistryUnauthorized
	case http.StatusNotFound:
		return scanner.ExitImageNotFound
	case http.StatusTooManyRequests:
		return scanner.ExitRegistryRateLimited
	default:
		return scanner.ExitRegistryError
	}
}

// RegistryTransport uses go-containerregistry's default transport and marks
// errors reading response bodies so the command can tell them from errors
// unpacking the bytes of an image.
type RegistryTransport struct{}

// RoundTrip wraps the body of a registry response for the life of the request.
func (RegistryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := remote.DefaultTransport.RoundTrip(req)
	if err == nil {
		resp.Body = registryBody{ReadCloser: resp.Body, ctx: req.Context()}
	}
	return resp, err
}

// registryBody marks a failed read unless the request itself was cancelled.
type registryBody struct {
	io.ReadCloser
	ctx context.Context
}

// Read preserves the bytes returned with an error and leaves normal EOF alone.
func (b registryBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && b.ctx.Err() == nil {
		err = &registryReadError{err}
	}
	return n, err
}

// registryReadError identifies an error that came from the response body.
type registryReadError struct{ error }

// Unwrap lets registry clients inspect the original transport error.
func (e *registryReadError) Unwrap() error { return e.error }

// layerFailure classifies only errors attributable to a registry request;
// a missing blob after a successful manifest read is retryable.
// In particular a syscall.Errno implements net.Error even for a full disk.
// Grype's stereoscope uses its own transport, so it cannot mark body read errors.
func layerFailure(err error) error {
	status := statusCode(err)
	var dns *net.DNSError
	var op *net.OpError
	var request *url.Error
	var body *registryReadError
	// A URL parse error can also come from a file inside the image. Only
	// an HTTP request, such as a GET that got EOF, identifies the registry.
	httpRequest := errors.As(err, &request) && (request.Op == "Get" || request.Op == "Head" || request.Op == "Post") &&
		(strings.HasPrefix(request.URL, "https://") || strings.HasPrefix(request.URL, "http://"))
	if status != 0 || errors.As(err, &dns) || errors.As(err, &op) || httpRequest || errors.As(err, &body) {
		code := registryExitCode(status)
		if status == http.StatusNotFound {
			code = scanner.ExitRegistryError
		}
		return failf(code, "failed to pull the image: %w", err)
	}
	return failf(scanner.ExitSBOMFailed, "the engine failed to make the SBOM: %w", err)
}

// registryFailure gives an error of the manifest read its exit code.
func registryFailure(opts options, err error) error {
	code := registryExitCode(statusCode(err))
	switch {
	case errors.Is(err, errNoPlatform):
		return failf(scanner.ExitNoSuchPlatform, "%s has no manifest for %s", opts.image, opts.platform)
	case errors.Is(err, errImpossibleSizes), errors.Is(err, errIndexTooDeep):
		return failf(scanner.ExitRegistryError, "%w", err)
	case code == scanner.ExitImageNotFound:
		return failf(code, "the registry does not have %s: %w", opts.image, err)
	case code == scanner.ExitRegistryRateLimited:
		return failf(code, "the registry limits the rate of requests: %w", err)
	default:
		return failf(code, "failed to read the manifest of %s: %w", opts.image, err)
	}
}

// keepSecret records the values of a credential that is about to be sent
// to the registry, in every form it is sent in, so that no message of the
// command repeats them.
func (c *command) keepSecret(config authn.AuthConfig) {
	values := registryAuth(config)
	c.secrets = append(c.secrets, values.Password, values.IdentityToken, values.RegistryToken, config.Auth)
	if values.Password != "" {
		c.secrets = append(c.secrets, base64.StdEncoding.EncodeToString([]byte(values.Username+":"+values.Password)))
	}
}

// Authenticator supplies only the credentials of the SBOM request to the
// registry client. A request without credentials pulls anonymously.
func Authenticator(credentials scanner.RegistryAuth) authn.Authenticator {
	if credentials == (scanner.RegistryAuth{}) {
		return authn.Anonymous
	}
	return authn.FromConfig(authn.AuthConfig{
		Username:      credentials.Username,
		Password:      credentials.Password,
		IdentityToken: credentials.IdentityToken,
		RegistryToken: credentials.RegistryToken,
	})
}

// registryAuth turns a credential into the values that an engine takes.
func registryAuth(config authn.AuthConfig) scanner.RegistryAuth {
	registryAuth := scanner.RegistryAuth{
		Username:      config.Username,
		Password:      config.Password,
		IdentityToken: config.IdentityToken,
		RegistryToken: config.RegistryToken,
	}
	// A Docker config file can hold the two as one value.
	if registryAuth.Username == "" && config.Auth != "" {
		if decoded, err := base64.StdEncoding.DecodeString(config.Auth); err == nil {
			registryAuth.Username, registryAuth.Password, _ = strings.Cut(string(decoded), ":")
		}
	}
	return registryAuth
}
