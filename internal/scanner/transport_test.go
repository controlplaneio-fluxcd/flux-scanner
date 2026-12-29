// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	. "github.com/onsi/gomega"
)

func TestRedact(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		secrets []string
		want    string
	}{
		{name: "no secrets", text: "unauthorized", want: "unauthorized"},
		{name: "one secret, twice", text: "user:s3cret, s3cret", secrets: []string{"s3cret"}, want: "user:***, ***"},
		{name: "an empty value", text: "unauthorized", secrets: []string{""}, want: "unauthorized"},
		{name: "a short value", text: "the old password", secrets: []string{"old"}, want: "the old password"},
		{
			name:    "a value that starts with another",
			text:    "sent token-2026-long and token-2026",
			secrets: []string{"token-2026", "token-2026-long"},
			want:    "sent *** and ***",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			secrets := slices.Clone(tt.secrets)
			g.Expect(Redact(tt.text, tt.secrets)).To(Equal(tt.want))
			g.Expect(tt.secrets).To(Equal(secrets), "the list of the caller is not sorted")
		})
	}
}

func TestNewTransport_TLS(t *testing.T) {
	g := NewWithT(t)
	issuer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(issuer.Close)
	pair := issuer.TLS.Certificates[0]
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	g.Expect(err).NotTo(HaveOccurred())
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	transport, err := NewTransport(&TLSConfig{CA: "# Test CA\n" + cert + key}, nil)
	g.Expect(err).NotTo(HaveOccurred())
	roots, err := x509.SystemCertPool()
	g.Expect(err).NotTo(HaveOccurred())
	roots.AddCert(issuer.Certificate())
	g.Expect(roots.Equal(transport.TLSClientConfig.RootCAs)).To(BeTrue())
	g.Expect(transport.TLSClientConfig.Certificates).To(BeEmpty())

	mirror := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.TLS.PeerCertificates[0].Equal(issuer.Certificate()) {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	mirror.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	mirror.StartTLS()
	t.Cleanup(mirror.Close)
	transport, err = NewTransport(&TLSConfig{CA: cert, Cert: cert, Key: key}, nil)
	g.Expect(err).NotTo(HaveOccurred())
	c := &http.Client{Transport: transport}
	t.Cleanup(c.CloseIdleConnections)
	resp, err := c.Get(mirror.URL)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(resp.Body.Close()).To(Succeed())
	g.Expect(resp.StatusCode).To(Equal(http.StatusOK))

	for name, material := range map[string]TLSConfig{
		"empty": {}, "certificate only": {Cert: cert}, "key only": {Key: key},
		"bad CA": {CA: "secret text"}, "bad key": {Cert: cert, Key: "secret text"},
		"bad certificate": {Cert: "secret text", Key: key},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			_, err := NewTransport(&material, nil)
			g.Expect(err).To(HaveOccurred())
			g.Expect(err.Error()).NotTo(ContainSubstring("secret text"))
			g.Expect(err.Error()).NotTo(ContainSubstring(key))
		})
	}
}

func TestNewTransport_Proxy(t *testing.T) {
	for _, scheme := range []string{"http", "https", "socks5"} {
		for _, auth := range []bool{false, true} {
			g := NewWithT(t)
			p := &ProxyConfig{
				Address: scheme + "://proxy.internal:3128",
				NoProxy: ".svc,10.0.0.0/8,host.internal:443,my_host.internal,r3---sn.example.com,bücher.test,[2001:db8::1]:443,[2001:db8::2]",
			}
			if auth {
				p.Username, p.Password = "user", "p@ss:word"
			}
			tr, err := NewTransport(nil, p)
			g.Expect(err).NotTo(HaveOccurred())
			for _, target := range []string{"http://example.org", "https://example.org", "http://host.internal"} {
				proxy, err := tr.Proxy(httptest.NewRequest(http.MethodGet, target, nil))
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(proxy.Host).To(Equal("proxy.internal:3128"))
				g.Expect(proxy.Scheme).To(Equal(scheme))
				if auth {
					g.Expect(proxy.User).To(Equal(url.UserPassword(p.Username, p.Password)))
				} else {
					g.Expect(proxy.User).To(BeNil())
				}
			}
			for _, target := range []string{
				"http://registry.svc", "https://host.internal", "https://10.2.3.4",
				"http://my_host.internal", "http://r3---sn.example.com", "http://xn--bcher-kva.test",
				"https://[2001:db8::1]", "https://[2001:db8::2]:8080",
			} {
				g.Expect(tr.Proxy(httptest.NewRequest(http.MethodGet, target, nil))).To(BeNil())
			}
		}
	}
	for _, address := range []string{"", "http://", "ftp://proxy", "%cannot-parse", "https://:3128"} {
		g := NewWithT(t)
		_, err := NewTransport(nil, &ProxyConfig{Address: address, Password: "secret text"})
		g.Expect(err).To(MatchError("invalid proxy address"))
	}
	for _, rule := range []string{"http://example.org", ":443", "example.org:word", "10.0.0.1/33", "*.", ".", "a b", "bad[host", "[host]:80"} {
		_, err := NewTransport(nil, &ProxyConfig{Address: "http://proxy", NoProxy: rule})
		NewWithT(t).Expect(err).To(MatchError("invalid noProxy entry"))
	}
}
