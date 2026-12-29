// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/idna"
)

// NewTransport builds a transport for database downloads, including from OCI mirrors.
// Without TLS or proxy settings it uses the defaults of net/http.
func NewTransport(material *TLSConfig, proxy *ProxyConfig) (*http.Transport, error) {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if material != nil {
		cfg, err := clientTLS(material)
		if err != nil {
			return nil, err
		}
		t.TLSClientConfig = cfg
	}
	if proxy != nil {
		u, err := proxy.proxyURL()
		if err != nil {
			return nil, err
		}
		if u.Scheme == "https" && material != nil && material.Cert != "" {
			if err := configureHTTPSProxy(t, u); err != nil {
				return nil, err
			}
		}
		entries := strings.Split(proxy.NoProxy, ",")
		for i, entry := range entries {
			entry = strings.TrimSpace(entry)
			// httpproxy expects an IPv6 address without brackets unless it has a port.
			if strings.HasPrefix(entry, "[") && strings.HasSuffix(entry, "]") {
				ip, err := netip.ParseAddr(entry[1 : len(entry)-1])
				if err != nil || !ip.Is6() {
					return nil, errors.New("invalid noProxy entry")
				}
				entry = ip.String()
			}
			if !validNoProxy(entry) {
				return nil, errors.New("invalid noProxy entry")
			}
			entries[i] = entry
		}
		p := httpproxy.Config{HTTPProxy: u.String(), HTTPSProxy: u.String(), NoProxy: strings.Join(entries, ",")}
		forURL := p.ProxyFunc()
		t.Proxy = func(r *http.Request) (*url.URL, error) { return forURL(r.URL) }
	}
	return t, nil
}

// configureHTTPSProxy leaves destination mTLS to net/http and authenticates
// the proxy separately, without offering it the destination's certificate.
func configureHTTPSProxy(t *http.Transport, u *url.URL) error {
	host := u.Hostname()
	if strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
		var err error
		host, err = idna.Lookup.ToASCII(host)
		if err != nil {
			return errors.New("invalid proxy hostname")
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)
	cfg := &tls.Config{RootCAs: t.TLSClientConfig.RootCAs, ServerName: host, MinVersion: tls.VersionTLS12}
	dial, timeout := t.DialContext, t.TLSHandshakeTimeout
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil || address != addr {
			return conn, err
		}
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		proxy := tls.Client(conn, cfg)
		if err := proxy.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return proxy, nil
	}
	// The dialer already provides TLS. net/http can send the authenticated
	// CONNECT over it, then use TLSClientConfig inside the tunnel.
	u.Scheme, u.Host = "http", addr
	return nil
}

func (p *ProxyConfig) proxyURL() (*url.URL, error) {
	u, err := url.Parse(p.Address)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("invalid proxy address")
	}
	if port := u.Port(); port != "" && !validPort(port) {
		return nil, errors.New("invalid proxy port")
	}
	switch {
	case p.Password != "":
		u.User = url.UserPassword(p.Username, p.Password)
	case p.Username != "":
		u.User = url.User(p.Username)
	}
	return u, nil
}

// Secrets returns the credentials a proxy can repeat in a response.
func (p *ProxyConfig) Secrets() []string {
	if p == nil {
		return nil
	}
	u, err := p.proxyURL()
	if err != nil || u.User == nil {
		return nil
	}
	user := u.User.Username()
	password, _ := u.User.Password()
	values := []string{base64.StdEncoding.EncodeToString([]byte(user + ":" + password))}
	for _, s := range []string{user, password} {
		values = append(values, s, url.User(s).String(), url.QueryEscape(s), url.PathEscape(s))
	}
	return values
}

// Redact replaces credential values in text. Values shorter than four bytes
// are left alone because they also occur in too many ordinary words.
func Redact(text string, secrets []string) string {
	// One credential can be a prefix of another.
	secrets = slices.Clone(secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		if len(secret) >= 4 {
			text = strings.ReplaceAll(text, secret, "***")
		}
	}
	return text
}

func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

// validNoProxy checks a single exception because httpproxy ignores malformed entries.
func validNoProxy(entry string) bool {
	if entry == "" || entry == "*" {
		return true
	}
	if _, err := netip.ParsePrefix(entry); err == nil {
		return true
	}
	if host, port, err := net.SplitHostPort(entry); err == nil {
		if !validPort(port) {
			return false
		}
		if strings.HasPrefix(entry, "[") {
			ip, err := netip.ParseAddr(host)
			return err == nil && ip.Is6()
		}
		entry = host
	}
	if _, err := netip.ParseAddr(entry); err == nil {
		return true
	}
	host := strings.TrimPrefix(strings.TrimPrefix(entry, "*."), ".")
	if host == "" || strings.ContainsAny(host, "/:[]") || strings.ContainsFunc(host, unicode.IsSpace) {
		return false
	}
	if !strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
		return true
	}
	_, err := idna.Lookup.ToASCII(host)
	return err == nil
}

// clientTLS adds private CAs to system trust and loads the optional client pair.
func clientTLS(material *TLSConfig) (*tls.Config, error) {
	if *material == (TLSConfig{}) {
		return nil, errors.New("no CA or client certificate supplied")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if material.CA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, errors.New("cannot read the system certificates")
		}
		if !pool.AppendCertsFromPEM([]byte(material.CA)) {
			return nil, errors.New("invalid CA certificate")
		}
		cfg.RootCAs = pool
	}
	if material.Cert != "" || material.Key != "" {
		pair, err := tls.X509KeyPair([]byte(material.Cert), []byte(material.Key))
		if err != nil {
			return nil, errors.New("invalid client certificate or private key")
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}
