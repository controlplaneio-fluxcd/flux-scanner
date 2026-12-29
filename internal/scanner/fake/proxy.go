// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package fake

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ConnectProxy serves authenticated CONNECT requests for mirror.example.com:443
// by tunneling them to the test's TLS mirror. It returns the proxy URL.
func ConnectProxy(t testing.TB, mirror *httptest.Server, user, password string) string {
	t.Helper()
	proxy := httptest.NewServer(ConnectHandler(t, mirror, user, password))
	t.Cleanup(proxy.Close)
	return proxy.URL
}

// ConnectHandler tunnels authenticated requests for mirror.example.com:443
// to the test's TLS mirror.
func ConnectHandler(t testing.TB, mirror *httptest.Server, user, password string) http.Handler {
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "mirror.example.com:443" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Proxy-Authorization") != auth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="mirror"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		target, err := net.Dial("tcp", mirror.Listener.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer target.Close()
		client, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack CONNECT: %v", err)
			return
		}
		defer client.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(target, rw.Reader)
			_ = target.Close()
		}()
		_, _ = io.Copy(client, target)
	})
}
