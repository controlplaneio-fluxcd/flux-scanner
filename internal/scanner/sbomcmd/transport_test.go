// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/fluxcd/pkg/auth"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	. "github.com/onsi/gomega"
	"golang.org/x/net/http/httpproxy"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

func TestRun_RegistryTLS(t *testing.T) {
	for _, tt := range []struct {
		name string
		auth tls.ClientAuthType
	}{
		{"private CA", tls.NoClientCert},
		{"client certificate required", tls.RequireAnyClientCert},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := javaJob(t)
			image, _ := j.pushImage("apps/demo")
			registry := httptest.NewUnstartedServer(j.registry)
			registry.TLS = &tls.Config{ClientAuth: tt.auth, MinVersion: tls.VersionTLS12}
			registry.StartTLS()
			t.Cleanup(registry.Close)
			image = strings.Replace(image, j.registryHost, registry.Listener.Addr().String(), 1)
			ref, err := name.NewDigest(image)
			g.Expect(err).NotTo(HaveOccurred())
			var engineReq scanner.SBOMRequest
			j.engine.OnCreateSBOM(func(ctx context.Context, req scanner.SBOMRequest) error {
				engineReq = req
				img, err := remote.Image(ref, remote.WithContext(ctx), remote.WithTransport(req.Transport))
				if err != nil {
					return err
				}
				layers, err := img.Layers()
				if err != nil {
					return err
				}
				for _, layer := range layers {
					body, err := layer.Compressed()
					if err != nil {
						return err
					}
					_, err = io.Copy(io.Discard, body)
					_ = body.Close()
					if err != nil {
						return err
					}
				}
				return nil
			})

			proxyDir := t.TempDir()
			writeSecret(t, proxyDir, "", "address", "http://proxy.example.com")
			code, message := j.run(image, "--registry-proxy-dir", proxyDir)
			g.Expect(code).To(Equal(scanner.ExitRegistryError))
			g.Expect(message.Message).To(ContainSubstring("failed to verify certificate"))
			g.Expect(message.Message).To(ContainSubstring(registry.Listener.Addr().String()))
			dir := t.TempDir()
			cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: registry.Certificate().Raw}))
			writeSecret(t, dir, "..version", "ca.crt", cert)
			g.Expect(os.Symlink("..version", filepath.Join(dir, "..data"))).To(Succeed())
			g.Expect(os.Symlink("..data/ca.crt", filepath.Join(dir, "ca.crt"))).To(Succeed())
			if tt.auth == tls.RequireAnyClientCert {
				code, message = j.run(image, "--registry-cert-dir", dir)
				g.Expect(code).To(Equal(scanner.ExitRegistryError))
				g.Expect(message.Message).To(ContainSubstring("certificate required"))
				g.Expect(message.Message).To(ContainSubstring(registry.Listener.Addr().String()))
				key, err := x509.MarshalPKCS8PrivateKey(registry.TLS.Certificates[0].PrivateKey)
				g.Expect(err).NotTo(HaveOccurred())
				writeSecret(t, dir, "..version", "tls.crt", cert)
				g.Expect(os.Symlink("..data/tls.crt", filepath.Join(dir, "tls.crt"))).To(Succeed())
				code, _ = j.run(image, "--registry-cert-dir", dir)
				g.Expect(code).To(Equal(scanner.ExitCredentials))
				writeSecret(t, dir, "..version", "tls.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
				g.Expect(os.Symlink("..data/tls.key", filepath.Join(dir, "tls.key"))).To(Succeed())
			}
			code, message = j.run(image, "--registry-cert-dir", dir)
			g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
			g.Expect(j.stored(image)).To(BeTrue())
			g.Expect(engineReq.CAFile).To(Equal(filepath.Join(dir, "ca.crt")))
			if tt.auth == tls.RequireAnyClientCert {
				g.Expect(engineReq.ClientCertFile).To(Equal(filepath.Join(dir, "tls.crt")))
				g.Expect(engineReq.ClientKeyFile).To(Equal(filepath.Join(dir, "tls.key")))
			} else {
				g.Expect(engineReq.ClientCertFile).To(BeEmpty())
				g.Expect(engineReq.ClientKeyFile).To(BeEmpty())
			}

			// httptest servers share a certificate: trusting the registry CA
			// on either controller route would make this HTTPS request succeed.
			controller := httptest.NewTLSServer(j.scanner.Server().Handler())
			t.Cleanup(controller.Close)
			j.uploadURL = controller.URL
			j.onWait = func(context.Context, int) { j.expire() }
			want := scanner.ExitDeadlineExceeded
			if tt.auth == tls.NoClientCert {
				j.cmd.engine = j.engine
				want = scanner.ExitUploadFailed
			}
			code, _ = j.run(image, "--registry-cert-dir", dir)
			g.Expect(code).To(Equal(want))
		})
	}
}

func TestRun_RegistryProxy(t *testing.T) {
	g := NewWithT(t)
	j := javaJob(t)
	image, _ := j.pushImage("apps/demo")
	const registryHost = "registry.localhost:5000"
	const controllerHost = "controller.example.com:9292"
	image = strings.Replace(image, j.registryHost, registryHost, 1)
	var lookups, uploads atomic.Int32
	controller := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			lookups.Add(1)
		case http.MethodPut:
			uploads.Add(1)
		}
		j.scanner.Server().Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(controller.Close)
	j.uploadURL = "https://" + controllerHost

	// httpproxy always bypasses localhost and loopback IPs. Use hostnames
	// for both routes so an accidental bypass or proxy is observable.
	original := http.DefaultTransport
	local := original.(*http.Transport).Clone()
	local.TLSClientConfig = controller.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	dial := local.DialContext
	var direct atomic.Int32
	local.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		switch address {
		case registryHost:
			direct.Add(1)
			address = j.registryHost
		case controllerHost:
			address = controller.Listener.Addr().String()
		}
		return dial(ctx, network, address)
	}
	const user, password = "proxy@user", "p@ss:word"
	const wrong = "bad@pw"
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	var proxied, misrouted atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host != registryHost:
			misrouted.Add(1)
			http.Error(w, "unexpected host", http.StatusForbidden)
		case r.Header.Get("Proxy-Authorization") != basic:
			w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
			http.Error(w, "credentials refused: "+r.Header.Get("Proxy-Authorization")+" "+user+" "+wrong+" proxy%40user bad%40pw", http.StatusProxyAuthRequired)
		case r.Method == http.MethodConnect:
			http.Error(w, "registry serves HTTP", http.StatusMethodNotAllowed)
		default:
			proxied.Add(1)
			j.registry.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "unused.example.com")
	// net/http caches the proxy environment on its first request.
	proxyFor := httpproxy.FromEnvironment().ProxyFunc()
	local.Proxy = func(r *http.Request) (*url.URL, error) { return proxyFor(r.URL) }
	http.DefaultTransport = local
	t.Cleanup(func() {
		http.DefaultTransport = original
		local.CloseIdleConnections()
	})
	dir := t.TempDir()
	j.env["SBOM_REGISTRY_PROXY_DIR"] = dir
	writeSecret(t, dir, "", "address", proxy.URL)
	writeSecret(t, dir, "", "username", user)
	writeSecret(t, dir, "", "password", wrong)
	code, message := j.run(image)
	g.Expect(code).To(Equal(scanner.ExitRegistryError), message.Message)
	g.Expect(message.Message).To(ContainSubstring("407 Proxy Authentication Required"))
	g.Expect(message.Message).To(ContainSubstring(registryHost))
	g.Expect(message.Message).To(ContainSubstring("credentials refused: Basic *** *** *** *** ***"))
	for _, value := range []string{user, wrong, "proxy%40user", "bad%40pw", base64.StdEncoding.EncodeToString([]byte(user + ":" + wrong))} {
		g.Expect(j.stderr.String()).NotTo(ContainSubstring(value))
	}

	writeSecret(t, dir, "", "password", password)
	code, message = j.run(image)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(proxied.Load()).To(BeNumerically(">", 0))
	g.Expect(direct.Load()).To(BeZero())
	g.Expect(lookups.Load()).To(Equal(int32(1)))
	g.Expect(uploads.Load()).To(Equal(int32(1)))
	g.Expect(misrouted.Load()).To(BeZero())

	before := proxied.Load()
	writeSecret(t, dir, "", "noProxy", registryHost)
	code, message = j.run(image)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
	g.Expect(proxied.Load()).To(Equal(before))
	g.Expect(direct.Load()).To(BeNumerically(">", 0))

	proxy.Close()
	writeSecret(t, dir, "", "noProxy", "")
	code, message = j.run(image)
	g.Expect(code).To(Equal(scanner.ExitRegistryError))
	g.Expect(message.Message).To(ContainSubstring(proxy.Listener.Addr().String()))
	g.Expect(message.Message).To(ContainSubstring("connection refused"))
	g.Expect(j.stderr.String()).NotTo(ContainSubstring(password))
	g.Expect(j.stderr.String()).NotTo(ContainSubstring(user))
}

func TestRun_CloudRegistryTransport(t *testing.T) {
	g := NewWithT(t)
	j := newJob(t)
	image, _ := j.pushImage("apps/demo")
	server := httptest.NewTLSServer(j.registry)
	t.Cleanup(server.Close)
	const user, password = "proxy-user", "token:p@ssword"
	proxy := fake.ConnectProxy(t, server, user, password)
	certDir, proxyDir := t.TempDir(), t.TempDir()
	writeSecret(t, certDir, "", "ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	writeSecret(t, proxyDir, "", "address", proxy)
	writeSecret(t, proxyDir, "", "username", user)
	writeSecret(t, proxyDir, "", "password", "wrong-password")
	writeSecret(t, proxyDir, "", "noProxy", "private.example.com")
	j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) {
		client := (&auth.Options{}).GetHTTPClient()
		defer client.CloseIdleConnections()
		for _, bypass := range []string{
			"https://private.example.com/token", "http://169.254.169.254", "http://169.254.170.2", "http://169.254.170.23",
			"http://169.254.12.34:8080", "http://[febf::1]", "http://[fe80::1234%25eth0]:80",
			"http://[fd00:0ec2:0:0:0:0:0:23]", "http://[fd00:ec2::254]", "http://metadata.google.internal",
			"http://Metadata.Google.Internal.:80",
		} {
			u, err := client.Transport.(*http.Transport).Proxy(httptest.NewRequest(http.MethodGet, bypass, nil))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(u).To(BeNil(), bypass)
		}
		resp, err := client.Get("https://mirror.example.com/v2/")
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		g.Expect(resp.StatusCode).To(Equal(http.StatusOK))
		return nil, nil
	}
	args := []string{"--provider", "aws", "--registry-cert-dir", certDir, "--registry-proxy-dir", proxyDir}
	code, message := j.run(image, args...)
	g.Expect(code).To(Equal(scanner.ExitCredentials))
	g.Expect(message.Message).To(ContainSubstring("mirror.example.com"))
	g.Expect(message.Message).To(ContainSubstring("Proxy Authentication Required"))
	g.Expect(j.stderr.String()).NotTo(ContainSubstring("wrong-password"))
	writeSecret(t, proxyDir, "", "password", password)
	code, message = j.run(image, args...)
	g.Expect(code).To(Equal(scanner.ExitOK), message.Message)
}

func TestRegistryHTTPSProxy(t *testing.T) {
	for _, tt := range []struct {
		name string
		auth tls.ClientAuthType
	}{
		{"private CA only", tls.NoClientCert},
		{"destination mTLS", tls.RequireAnyClientCert},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			mirror := httptest.NewUnstartedServer(http.NotFoundHandler())
			mirror.TLS = &tls.Config{ClientAuth: tt.auth, MinVersion: tls.VersionTLS12}
			mirror.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.auth == tls.RequireAnyClientCert && !r.TLS.PeerCertificates[0].Equal(mirror.Certificate()) {
					t.Error("unexpected client certificate at the mirror")
				}
				w.WriteHeader(http.StatusNoContent)
			})
			mirror.StartTLS()
			t.Cleanup(mirror.Close)

			const user, password = "proxy-user", "proxy-password"
			connect := fake.ConnectHandler(t, mirror, user, password)
			var connects atomic.Int32
			proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				connects.Add(1)
				if len(r.TLS.PeerCertificates) != 0 {
					t.Error("the HTTPS proxy received a client certificate")
				}
				connect.ServeHTTP(w, r)
			}))
			proxy.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
			proxy.StartTLS()
			t.Cleanup(proxy.Close)

			opts := options{registryCertDir: t.TempDir(), registryProxyDir: t.TempDir()}
			cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw}))
			writeSecret(t, opts.registryCertDir, "", "ca.crt", cert)
			if tt.auth == tls.RequireAnyClientCert {
				key, err := x509.MarshalPKCS8PrivateKey(mirror.TLS.Certificates[0].PrivateKey)
				g.Expect(err).NotTo(HaveOccurred())
				writeSecret(t, opts.registryCertDir, "", "tls.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
				writeSecret(t, opts.registryCertDir, "", "tls.crt", cert)
			}
			writeSecret(t, opts.registryProxyDir, "", "address", proxy.URL)
			writeSecret(t, opts.registryProxyDir, "", "username", user)
			writeSecret(t, opts.registryProxyDir, "", "noProxy", "private.example.com")

			get := func(host, pw string) error {
				t.Helper()
				writeSecret(t, opts.registryProxyDir, "", "password", pw)
				var req scanner.SBOMRequest
				g.Expect((&command{}).configureRegistry(opts, &req)).To(Succeed())
				tr := req.Transport.Clone()
				dial := tr.DialContext
				tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					if address == "private.example.com:443" {
						address = mirror.Listener.Addr().String()
					}
					return dial(ctx, network, address)
				}
				client := &http.Client{Transport: tr}
				defer client.CloseIdleConnections()
				resp, err := client.Get("https://" + host)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				g.Expect(resp.StatusCode).To(Equal(http.StatusNoContent))
				return nil
			}
			g.Expect(get("mirror.example.com", "wrong-password")).To(MatchError(ContainSubstring("Proxy Authentication Required")))
			g.Expect(get("mirror.example.com", password)).To(Succeed())
			g.Expect(connects.Load()).To(Equal(int32(2)))
			g.Expect(get("private.example.com", "wrong-password")).To(Succeed())
			g.Expect(connects.Load()).To(Equal(int32(2)))
		})
	}
}

func TestRun_InvalidRegistrySecrets(t *testing.T) {
	const cert, proxy = "--registry-cert-dir", "--registry-proxy-dir"
	const secret = "secret-that-must-not-be-reported"
	for _, tt := range []struct {
		name, flag string
		missing    bool
		data       map[string]string
	}{
		{"missing certificate mount", cert, true, nil},
		{"empty certificate mount", cert, false, nil},
		{"no certificate keys", cert, false, map[string]string{"other": secret}},
		{"empty CA", cert, false, map[string]string{"ca.crt": ""}},
		{"bad CA", cert, false, map[string]string{"ca.crt": secret}},
		{"missing client key", cert, false, map[string]string{"tls.crt": secret}},
		{"missing client certificate", cert, false, map[string]string{"tls.key": secret}},
		{"bad pair", cert, false, map[string]string{"tls.crt": secret, "tls.key": secret}},
		{"missing proxy mount", proxy, true, nil},
		{"empty proxy mount", proxy, false, nil},
		{"missing address", proxy, false, map[string]string{"password": secret}},
		{"empty address", proxy, false, map[string]string{"address": ""}},
		{"bad address", proxy, false, map[string]string{"address": "%" + secret}},
		{"missing proxy host", proxy, false, map[string]string{"address": "https://"}},
		{"unsupported proxy scheme", proxy, false, map[string]string{"address": "ftp://" + secret}},
		{"bad proxy port", proxy, false, map[string]string{"address": "http://" + secret + ":65536"}},
		{"bad noProxy", proxy, false, map[string]string{"address": "http://proxy", "noProxy": "http://" + secret}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			j := newJob(t)
			var requests atomic.Int32
			j.intercept = func(http.ResponseWriter, *http.Request) bool {
				requests.Add(1)
				return false
			}
			j.cmd.cloudCredentials = func(context.Context, string, string) (authn.Authenticator, error) {
				t.Error("cloud login attempted with an unusable registry Secret")
				return nil, nil
			}
			dir := t.TempDir()
			if tt.missing {
				dir = filepath.Join(dir, "missing")
			}
			for key, value := range tt.data {
				g.Expect(os.WriteFile(filepath.Join(dir, key), []byte(value), 0o600)).To(Succeed())
			}
			image := fmt.Sprintf("%s/apps/demo@sha256:%s", j.registryHost, strings.Repeat("0", 64))
			code, message := j.run(image, tt.flag, dir, "--provider", "aws")
			g.Expect(code).To(Equal(scanner.ExitCredentials))
			g.Expect(message.Reason).To(Equal("Credentials"))
			g.Expect(j.stderr.String()).NotTo(ContainSubstring(secret))
			g.Expect(requests.Load()).To(BeZero())
			g.Expect(j.requests).To(BeEmpty())
		})
	}
}

func TestReadSecretKeysDuringRotation(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	first := map[string]string{"address": "http://first.example", "username": "first-user", "password": "first-pass"}
	second := map[string]string{"address": "https://second.example", "username": "second-user", "password": "second-pass"}
	for key := range first {
		if key != "address" {
			writeSecret(t, dir, "..first", key, first[key])
		}
		writeSecret(t, dir, "..second", key, second[key])
		g.Expect(os.Symlink("..data/"+key, filepath.Join(dir, key))).To(Succeed())
	}
	current, next := filepath.Join(dir, "..data"), filepath.Join(dir, "..next")
	g.Expect(os.Symlink("..first", current)).To(Succeed())
	g.Expect(os.Symlink("..second", next)).To(Succeed())

	// A FIFO holds the first key open so the mount rotates exactly once
	// between opening that key and reading the next one.
	fifo := filepath.Join(dir, "..first", "address")
	g.Expect(syscall.Mkfifo(fifo, 0o600)).To(Succeed())
	done := make(chan error, 1)
	go func() {
		writer, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err == nil {
			defer writer.Close()
			err = os.Rename(next, current)
			if err == nil {
				_, err = writer.WriteString(first["address"])
			}
		}
		done <- err
	}()
	data, err := readSecretKeys(dir, "address", "username", "password")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(<-done).To(Succeed())
	g.Expect(data).To(Equal(first))
	g.Expect(readSecretKeys(dir, "address", "username", "password")).To(Equal(second))
}
