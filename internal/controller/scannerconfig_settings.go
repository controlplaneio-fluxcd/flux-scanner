// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fluxcd/pkg/runtime/secrets"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	clusterCheckFailure  = "Could not check support for image volumes"
	sendSettingsFailure  = "could not send settings to the scanner (/v1/config)"
	scannerDoesNotAnswer = "the scanner does not answer"
)

// settingsError keeps the original condition detail separate from the stable, public error.
type settingsError struct {
	detail  error
	message string
}

func (e *settingsError) Error() string { return e.message }

func (e *settingsError) Unwrap() error { return e.detail }

// jobSettings returns the SBOM Job settings with defaults for omitted fields.
func jobSettings(spec fluxcdv1.ScannerConfigSpec) sbomJobSettings {
	sbom := ptr.Deref(spec.SBOM, fluxcdv1.SBOMConfig{})
	job := ptr.Deref(sbom.Job, fluxcdv1.SBOMJobConfig{})
	return sbomJobSettings{
		MaxJobs:     int(ptr.Deref(sbom.Concurrency, fluxcdv1.DefaultSBOMConcurrency)),
		Deadline:    ptr.Deref(job.Timeout, metav1.Duration{Duration: fluxcdv1.DefaultSBOMJobTimeout}).Duration,
		MemoryLimit: ptr.Deref(job.MemoryLimit, resource.MustParse("2Gi")),
		TempLimit:   ptr.Deref(job.TempLimit, resource.MustParse("1Gi")),
		Tolerations: job.Tolerations,
		RunAsRoot:   job.RunAsRoot,
	}
}

// scannerConfig resolves and hashes the settings that go to the scanner.
func (r *ScannerConfigReconciler) scannerConfig(ctx context.Context, obj *fluxcdv1.ScannerConfig, engine string) (scanner.Config, error) {
	sbom := ptr.Deref(obj.Spec.SBOM, fluxcdv1.SBOMConfig{})
	scan := ptr.Deref(obj.Spec.Scan, fluxcdv1.ScanConfig{})
	db := ptr.Deref(obj.Spec.Database, fluxcdv1.DatabaseConfig{})
	seconds := func(d *metav1.Duration, fallback time.Duration) int64 {
		return int64(ptr.Deref(d, metav1.Duration{Duration: fallback}).Duration / time.Second)
	}
	c := scanner.Config{
		ScanConcurrency:         int(ptr.Deref(scan.Concurrency, 0)),
		RetentionSeconds:        seconds(sbom.Retention, fluxcdv1.DefaultSBOMRetention),
		DatabaseIntervalSeconds: seconds(db.Interval, fluxcdv1.DefaultDatabaseInterval),
		DatabaseMaxAgeSeconds:   seconds(db.MaxAge, fluxcdv1.DefaultDatabaseMaxAge),
	}
	if err := databaseMirrors(&c, db, engine); err != nil {
		return c, reconcile.TerminalError(err)
	}
	if err := r.databaseSecrets(ctx, &c, db); err != nil {
		return c, err
	}
	// Shadow the two envelope fields so the hash covers only the wire settings.
	payload, err := json.Marshal(struct {
		scanner.Config
		Digest      string `json:"digest,omitempty"`
		RequestedAt string `json:"requestedAt,omitempty"`
	}{Config: c})
	if err != nil {
		return c, errors.New("cannot encode the scanner settings")
	}
	c.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(payload))
	return c, nil
}

// databaseMirrors validates the engine-specific part of the spec.
func databaseMirrors(c *scanner.Config, db fluxcdv1.DatabaseConfig, engine string) error {
	if db.Grype != nil {
		if engine != "grype" {
			return errors.New("spec.database.grype requires the Grype engine")
		}
		if setting := db.Grype.URL; setting != "" {
			if !validDatabaseURL(setting) {
				return errors.New("spec.database.grype.url must be an HTTP(S) URL without credentials, a query or a fragment")
			}
			c.Grype = &scanner.GrypeConfig{URL: setting}
		}
	}
	if db.Trivy != nil {
		if engine != "trivy" {
			return errors.New("spec.database.trivy requires the Trivy engine")
		}
		for _, field := range []struct {
			name string
			refs []string
		}{
			{"repositories", db.Trivy.Repositories}, {"javaRepositories", db.Trivy.JavaRepositories},
		} {
			for i, ref := range field.refs {
				image, err := scanner.ParseImageName(ref)
				if err != nil || image.Tag == "" || image.Digest != "" {
					return fmt.Errorf("spec.database.trivy.%s[%d] must be a tagged OCI reference", field.name, i)
				}
			}
		}
		if len(db.Trivy.Repositories)+len(db.Trivy.JavaRepositories) > 0 {
			c.Trivy = &scanner.TrivyConfig{Repositories: db.Trivy.Repositories, JavaRepositories: db.Trivy.JavaRepositories}
		}
	}
	return nil
}

// validDatabaseURL accepts an HTTP(S) listing or base URL without credentials.
func validDatabaseURL(setting string) bool {
	u, err := url.Parse(setting)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" ||
		u.User != nil || strings.ContainsAny(setting, "?#") || strings.IndexFunc(setting, unicode.IsSpace) >= 0 {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(u.Hostname())
		return err == nil && ip.Is6()
	}
	return !strings.ContainsAny(u.Hostname(), ":[]")
}

// databaseSecrets checks the referenced Secrets without exposing their contents in errors.
func (r *ScannerConfigReconciler) databaseSecrets(ctx context.Context, c *scanner.Config, db fluxcdv1.DatabaseConfig) error {
	read := func(name string) (*corev1.Secret, error) {
		secret := &corev1.Secret{}
		if err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: name}, secret); err != nil {
			detail := fmt.Errorf("cannot read database Secret %q: %w", name, err)
			msg := fmt.Sprintf("cannot read database Secret %q", name)
			switch {
			case apierrors.IsNotFound(err):
				msg += ": not found"
			case apierrors.IsForbidden(err):
				msg += ": access forbidden"
			}
			return nil, &settingsError{detail: detail, message: msg}
		}
		return secret, nil
	}
	if ref := db.CertSecretRef; ref != nil {
		secret, err := read(ref.Name)
		if err != nil {
			return err
		}
		for _, key := range []string{secrets.LegacyKeyCACert, secrets.LegacyKeyTLSCert, secrets.LegacyKeyTLSPrivateKey} {
			if _, ok := secret.Data[key]; ok {
				return &settingsError{
					detail:  fmt.Errorf("database certificate Secret %q contains legacy key %q; use ca.crt, tls.crt and tls.key", ref.Name, key),
					message: fmt.Sprintf("database certificate Secret %q contains legacy keys; use ca.crt, tls.crt and tls.key", ref.Name),
				}
			}
		}
		c.DatabaseTLS = &scanner.TLSConfig{
			CA:   string(secret.Data[secrets.KeyCACert]),
			Cert: string(secret.Data[corev1.TLSCertKey]),
			Key:  string(secret.Data[corev1.TLSPrivateKeyKey]),
		}
		if _, err := scanner.NewTransport(c.DatabaseTLS, nil); err != nil {
			return fmt.Errorf("database certificate Secret %q has invalid certificate data", ref.Name)
		}
	}
	if ref := db.ProxySecretRef; ref != nil {
		secret, err := read(ref.Name)
		if err != nil {
			return err
		}
		if _, err := secrets.ProxyURLFromSecret(ctx, secret); err != nil {
			return fmt.Errorf("database proxy Secret %q has no usable proxy address", ref.Name)
		}
		proxy := &scanner.ProxyConfig{
			Address:  string(secret.Data[secrets.KeyAddress]),
			Username: string(secret.Data[secrets.KeyUsername]),
			Password: string(secret.Data[secrets.KeyPassword]),
			NoProxy:  string(secret.Data["noProxy"]),
		}
		// JSON would silently replace non-UTF-8 bytes in credentials.
		for _, text := range []string{proxy.Address, proxy.Username, proxy.Password, proxy.NoProxy} {
			if !utf8.ValidString(text) {
				return fmt.Errorf("database proxy Secret %q must contain UTF-8 text", ref.Name)
			}
		}
		if _, err := scanner.NewTransport(nil, proxy); err != nil {
			return fmt.Errorf("database proxy Secret %q has an invalid address or noProxy list", ref.Name)
		}
		c.DatabaseProxy = proxy
	}
	return nil
}
