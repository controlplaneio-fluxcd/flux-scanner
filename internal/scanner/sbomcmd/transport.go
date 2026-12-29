// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// configureRegistry sets the request's transport and certificate paths from
// the mounted Secrets and records the proxy credentials to redact from errors.
func (c *command) configureRegistry(opts options, req *scanner.SBOMRequest) error {
	if opts.registryCertDir == "" && opts.registryProxyDir == "" {
		return nil
	}
	var material *scanner.TLSConfig
	if opts.registryCertDir != "" {
		data, err := readSecretKeys(opts.registryCertDir, "ca.crt", corev1.TLSCertKey, corev1.TLSPrivateKeyKey)
		if err != nil {
			return fmt.Errorf("cannot read the registry certificate Secret: %w", err)
		}
		material = &scanner.TLSConfig{
			CA:   data["ca.crt"],
			Cert: data[corev1.TLSCertKey],
			Key:  data[corev1.TLSPrivateKeyKey],
		}
		if material.CA != "" {
			req.CAFile = filepath.Join(opts.registryCertDir, "ca.crt")
		}
		if material.Cert != "" {
			req.ClientCertFile = filepath.Join(opts.registryCertDir, corev1.TLSCertKey)
			req.ClientKeyFile = filepath.Join(opts.registryCertDir, corev1.TLSPrivateKeyKey)
		}
	}
	var proxy *scanner.ProxyConfig
	if opts.registryProxyDir != "" {
		data, err := readSecretKeys(opts.registryProxyDir, "address", "username", "password", "noProxy")
		if err != nil {
			return fmt.Errorf("cannot read the registry proxy Secret: %w", err)
		}
		proxy = &scanner.ProxyConfig{
			Address: data["address"], Username: data["username"], Password: data["password"], NoProxy: data["noProxy"],
		}
	}
	base, err := scanner.NewTransport(material, proxy)
	if err != nil {
		return fmt.Errorf("cannot configure the registry transport: %w", err)
	}
	c.secrets = append(c.secrets, proxy.Secrets()...)
	// Workload identity sends credentials to local metadata services.
	if proxyFor := base.Proxy; proxyFor != nil {
		base.Proxy = func(r *http.Request) (*url.URL, error) {
			host := strings.TrimSuffix(r.URL.Hostname(), ".")
			ip, _ := netip.ParseAddr(host)
			ip = ip.WithZone("")
			if ip.IsLinkLocalUnicast() || ip == eksPodIdentity || ip == ec2Metadata || strings.EqualFold(host, "metadata.google.internal") {
				return nil, nil
			}
			return proxyFor(r)
		}
	}
	req.Transport = base
	return nil
}

var (
	eksPodIdentity = netip.MustParseAddr("fd00:ec2::23")
	ec2Metadata    = netip.MustParseAddr("fd00:ec2::254")
)

// readSecretKeys reads the named keys from one version of a mounted Secret.
func readSecretKeys(dir string, keys ...string) (map[string]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cannot open the mount directory")
	}
	defer root.Close()
	files := root
	link, err := root.Lstat("..data")
	switch {
	case err == nil:
		files, err = root.OpenRoot("..data")
		if err != nil {
			return nil, errors.New("cannot open the mounted Secret version")
		}
		defer files.Close()
	case !errors.Is(err, os.ErrNotExist):
		return nil, errors.New("cannot resolve the mounted Secret")
	}
	data := make(map[string]string)
	for _, key := range keys {
		value, err := files.ReadFile(key)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read %s", key)
		}
		data[key] = string(value)
	}
	if link != nil && len(data) < len(keys) {
		// The kubelet can unlink the old version's files after switching ..data.
		// Do not mistake a removed credential for an optional key.
		if current, err := root.Lstat("..data"); err != nil || !os.SameFile(link, current) {
			return nil, errors.New("the mounted Secret changed while reading its keys")
		}
	}
	return data, nil
}
