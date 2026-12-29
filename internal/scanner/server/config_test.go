// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
)

type observedEngine struct {
	*fake.Engine
	opens atomic.Int32
}

func (e *observedEngine) Database() scanner.Database {
	e.opens.Add(1)
	return e.Engine.Database()
}

func TestServer_WaitsForSettings(t *testing.T) {
	g := NewWithT(t)
	var engine *observedEngine
	s := fake.Start(t, fake.WithoutConfig(), fake.WithServerOptions(func(o *server.Options) {
		if engine == nil {
			engine = &observedEngine{Engine: o.Engine.(*fake.Engine)}
		}
		o.Engine = engine
	}))
	config := fake.DefaultConfig()
	config.Digest = "opaque"
	key := fake.Key(imageA, linuxArm64)
	waiting := func() {
		t.Helper()
		status, err := s.Client.Status(ctx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(status.Configured).To(BeFalse())
		g.Expect(status.ConfigDigest).To(BeEmpty())
		g.Expect(status.Ready).To(BeFalse())
		for _, route := range []struct{ method, path string }{
			{"PUT", "/v1/sboms/" + key.String()}, {"GET", "/v1/findings/" + key.String()},
			{"POST", "/v1/java/lookups"}, {"PUT", "/v1/images"},
		} {
			code, reply := request(t, route.method, s.URL+route.path, `{"images":[]}`)
			g.Expect(code).To(Equal(http.StatusServiceUnavailable))
			g.Expect(reply).To(ContainSubstring(scanner.ReasonDatabaseNotReady))
		}
		g.Expect(s.Server().UpdateDatabases(ctx)).NotTo(Succeed())
	}
	waiting()
	g.Expect(s.Client.PutConfig(ctx, scanner.Config{})).To(apiError(http.StatusBadRequest, scanner.ReasonInvalidConfig))
	waiting()
	g.Expect(engine.opens.Load()).To(BeZero())
	g.Expect(filepath.Join(s.Dir, "fake", "db")).NotTo(BeADirectory())
	g.Expect(s.Client.PutConfig(ctx, config)).To(Succeed())
	g.Eventually(func() string { return databaseBuild(g, s) }).Should(Equal("db-1"))
	s.Upload(imageA, linuxArm64)

	// A restart must wait again, even with a checked build and SBOMs on disk.
	leftover := filepath.Join(s.Dir, "fake", "db", "next")
	g.Expect(os.Mkdir(leftover, 0o755)).To(Succeed())
	s.Clock.Advance(31 * day)
	s.Restart()
	waiting()
	g.Expect(engine.opens.Load()).To(Equal(int32(1)))
	g.Expect(leftover).To(BeADirectory())
	g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
	g.Expect(s.Client.PutConfig(ctx, config)).To(Succeed())
	g.Eventually(func() string { return databaseBuild(g, s) }).Should(Equal("db-1"))
	g.Expect(leftover).NotTo(BeADirectory())
}

func TestServer_StopBeforeConfig(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := &observedEngine{Engine: publishedEngine(t, dir)}
	srv, _ := newServer(t, dir, server.Options{Engine: engine})
	run, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.Run(run) }()
	g.Consistently(done).ShouldNot(Receive())
	stop()
	g.Eventually(done).Should(Receive(BeNil()))
	g.Expect(engine.opens.Load()).To(BeZero())
}

func TestServer_ConfigRefused(t *testing.T) {
	g := NewWithT(t)
	var logs bytes.Buffer
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	}))
	s.Upload(imageA, linuxArm64)
	s.Clock.Advance(2 * day)
	original := fake.DefaultConfig()
	original.DatabaseProxy = &scanner.ProxyConfig{Address: "http://original", Password: "original-password"}
	g.Expect(s.Client.PutConfig(ctx, original)).To(Succeed())
	const secret = "PRIVATE-TEXT-FROM-CONFIG"
	next := original
	next.Digest, next.RequestedAt = "replacement", "new"
	next.DatabaseTLS = &scanner.TLSConfig{Key: secret}
	next.DatabaseProxy = &scanner.ProxyConfig{Address: "http://next", Password: secret}
	next.DatabaseMaxAgeSeconds, next.RetentionSeconds = 3600, 3600
	s.Engine.FailConfigure(errors.New("invalid database repository"))
	data, err := json.Marshal(next)
	g.Expect(err).NotTo(HaveOccurred())
	for _, body := range []string{string(data), `{"` + secret + `":true}`, string(data) + "x"} {
		code, reply := request(t, http.MethodPut, s.URL+"/v1/config", body)
		g.Expect(code).To(Equal(http.StatusBadRequest))
		g.Expect(reply).NotTo(ContainSubstring(secret))
	}
	err = s.Client.PutConfig(ctx, next)
	g.Expect(err).To(apiError(http.StatusBadRequest, scanner.ReasonInvalidConfig))
	g.Expect(err.Error()).To(ContainSubstring("invalid client certificate or private key"))
	g.Expect(err.Error()).NotTo(ContainSubstring(secret))
	next.DatabaseTLS = nil
	next.DatabaseProxy.NoProxy = ":bad"
	g.Expect(s.Client.PutConfig(ctx, next)).To(MatchError(ContainSubstring("invalid noProxy entry")))
	next.DatabaseProxy.NoProxy = ""
	g.Expect(s.Client.PutConfig(ctx, next)).To(MatchError(ContainSubstring("invalid database repository")))
	s.Engine.FailConfigure(nil)
	g.Expect(logs.String()).NotTo(ContainSubstring(secret))
	g.Expect(logs.String()).NotTo(ContainSubstring(original.DatabaseProxy.Password))
	status, err := s.Client.Status(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(status.ConfigDigest).To(Equal(original.Digest))
	g.Expect(status.Ready).To(BeTrue())
	g.Expect(s.Engine.Config()).To(Equal(scanner.EngineConfig{Proxy: original.DatabaseProxy}))
	g.Expect(s.Client.SetImagesInUse(ctx, nil)).To(BeZero())

	for _, change := range []func(*scanner.Config){
		func(c *scanner.Config) { c.Digest = "" },
		func(c *scanner.Config) { c.ScanConcurrency = -1 },
		func(c *scanner.Config) { c.ScanConcurrency = 65 },
		func(c *scanner.Config) { c.RetentionSeconds = 3599 },
		func(c *scanner.Config) { c.DatabaseMaxAgeSeconds = math.MaxInt64 },
		func(c *scanner.Config) { c.DatabaseIntervalSeconds = 59 },
		func(c *scanner.Config) { c.Grype = &scanner.GrypeConfig{} },
		func(c *scanner.Config) { c.Trivy = &scanner.TrivyConfig{} },
	} {
		c := original
		change(&c)
		g.Expect(s.Client.PutConfig(ctx, c)).To(apiError(http.StatusBadRequest, scanner.ReasonInvalidConfig))
	}
	code, reply := request(t, http.MethodPut, s.URL+"/v1/config", `{"tls":"`+strings.Repeat("x", 4<<20)+`"}`)
	g.Expect(code).To(Equal(http.StatusRequestEntityTooLarge))
	g.Expect(reply).To(ContainSubstring(scanner.ReasonTooLarge))
}

func TestServer_SourceErrors(t *testing.T) {
	const user, password = "flux:@/ ?", "private:@/ ?"
	login := url.UserPassword(user, password)
	for _, proxy := range []*scanner.ProxyConfig{
		{Address: "http://proxy.example", Username: user, Password: password},
		{Address: "http://" + login.String() + "@proxy.example"},
		{Address: "http://proxy.example", Username: "e", Password: password},
	} {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithConfig(func(c *scanner.Config) { c.DatabaseProxy = proxy }))
		db := s.Engine.FakeDatabase()
		g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
		username := user
		if proxy.Username != "" {
			username = proxy.Username
		}
		values := make([]string, 0, 9)
		values = append(values, base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
		for _, s := range []string{username, password} {
			values = append(values, s, url.User(s).String(), url.QueryEscape(s), url.PathEscape(s))
		}
		const prefix = "proxy.example: 407 refused"
		refusal := errors.New(prefix + " " + strings.Join(values, " "))
		want := prefix + " *** *** *** *** *** *** *** *** ***"
		if username == "e" {
			want = prefix + " *** e e e e *** *** *** ***"
		}
		for _, fail := range []func(error){db.FailLatest, db.FailDownload} {
			fail(refusal)
			err := s.Server().UpdateDatabases(ctx)
			g.Expect(err).To(MatchError(HaveSuffix(want)))
			status, err := s.Client.Status(ctx)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(status.Database.Error).To(HaveSuffix(want))
			fail(nil)
		}
	}
}

func TestServer_ConfigEngineSection(t *testing.T) {
	type fixedEngine struct{ scanner.Engine }
	for _, configurable := range []bool{false, true} {
		g := NewWithT(t)
		s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
			engine := o.Engine.(*fake.Engine)
			info := engine.Info()
			info.Name = "trivy"
			engine.SetInfo(info)
			if !configurable {
				o.Engine = fixedEngine{engine}
			}
		}))
		c := fake.DefaultConfig()
		c.Trivy = &scanner.TrivyConfig{Repositories: []string{"mirror.example/db:2"}, JavaRepositories: []string{"mirror.example/java:1"}}
		err := s.Client.PutConfig(ctx, c)
		if configurable {
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(s.Engine.Config().Trivy).To(Equal(c.Trivy))
		} else {
			g.Expect(err).To(apiError(http.StatusBadRequest, scanner.ReasonInvalidConfig))
		}
		c.Grype = &scanner.GrypeConfig{}
		g.Expect(s.Client.PutConfig(ctx, c)).To(apiError(http.StatusBadRequest, scanner.ReasonInvalidConfig))
	}
}

func TestServer_ConfigMaxAgeAndRetention(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	c := fake.DefaultConfig()
	c.DatabaseMaxAgeSeconds = 3600
	s.Clock.Advance(time.Minute)
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	s.Upload(imageA, linuxArm64)
	g.Expect(findingsFile(s, hexA)).NotTo(BeAnExistingFile())
	c.DatabaseMaxAgeSeconds *= 2
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	s.Wait()
	g.Expect(findingsFile(s, hexA)).To(BeARegularFile())
	s.Clock.Advance(2 * day)
	g.Expect(s.Client.SetImagesInUse(ctx, nil)).To(BeZero())
	c.RetentionSeconds = 3600
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	g.Expect(sbomFile(s, hexA, "1")).To(BeARegularFile())
	g.Expect(s.Client.SetImagesInUse(ctx, nil)).To(Equal(1))
}

func TestServer_ConfigScanLimit(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t)
	c := fake.DefaultConfig()
	c.ScanConcurrency = 1
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	entered, leave := make(chan struct{}, 3), make(chan struct{})
	defer close(leave)
	s.Engine.OnScan(func(context.Context, string, string) error {
		entered <- struct{}{}
		<-leave
		return nil
	})
	for _, image := range []string{imageA, imageB, imageC} {
		body, err := fake.CompressedSBOM(image, linuxArm64)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(put(s, fake.Key(image, linuxArm64), body)).To(Succeed())
	}
	g.Eventually(entered).Should(Receive())
	g.Consistently(entered).ShouldNot(Receive())
	c.ScanConcurrency = 2
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	g.Eventually(entered).Should(Receive())
	c.ScanConcurrency = 1
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	leave <- struct{}{}
	g.Consistently(entered).ShouldNot(Receive())
	leave <- struct{}{}
	g.Eventually(entered).Should(Receive())
}

func TestServer_StopWithScanWaitingForSlot(t *testing.T) {
	g := NewWithT(t)
	s := fake.Start(t, fake.WithConfig(func(c *scanner.Config) { c.ScanConcurrency = 1 }))
	entered, leave := make(chan struct{}, 2), make(chan struct{})
	defer close(leave)
	s.Engine.OnScan(func(context.Context, string, string) error {
		entered <- struct{}{}
		<-leave
		return nil
	})
	srv := s.Server()
	for _, image := range []string{imageA, imageB} {
		body, err := fake.CompressedSBOM(image, linuxArm64)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(put(s, fake.Key(image, linuxArm64), body)).To(Succeed())
	}
	g.Eventually(entered).Should(Receive())
	g.Eventually(srv.LockedImages).Should(Equal(2))
	done := make(chan struct{})
	go func() { srv.Close(); close(done) }()
	g.Eventually(srv.LockedImages).Should(Equal(1))
	leave <- struct{}{}
	g.Eventually(done).Should(BeClosed())
	g.Expect(entered).NotTo(Receive())
}

func TestServer_ConfigDuringRescan(t *testing.T) {
	g := NewWithT(t)
	c := fake.DefaultConfig()
	c.ScanConcurrency = 1
	s := fake.Start(t, fake.WithConfig(func(config *scanner.Config) { *config = c }))
	a := s.Upload(imageA, linuxArm64)
	b := s.Upload(imageB, linuxArm64)
	entered, leave := make(chan context.Context, 2), make(chan struct{})
	release := sync.OnceFunc(func() { close(leave) })
	defer release()
	s.Engine.OnScan(func(ctx context.Context, _, _ string) error {
		entered <- ctx
		select {
		case <-leave:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	g.Expect(s.Engine.PublishDatabase("db-2", s.Clock.Now())).To(Succeed())
	update, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Server().UpdateDatabases(update) }()
	var scanCtx context.Context
	g.Eventually(entered).Should(Receive(&scanCtx))
	g.Consistently(entered).ShouldNot(Receive())
	c.DatabaseProxy = &scanner.ProxyConfig{Address: "https://proxy.example"}
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	g.Consistently(scanCtx.Done()).ShouldNot(BeClosed())
	c.ScanConcurrency = 2
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	g.Eventually(entered).Should(Receive())
	release()
	g.Eventually(done).Should(Receive(BeNil()))
	for _, key := range []scanner.ImageKey{a, b} {
		g.Expect(s.Client.Findings(ctx, key)).To(HaveField("Database", "db-2"))
	}
	g.Expect(filepath.Join(s.Dir, "fake", "db", "db-1")).NotTo(BeADirectory())
}

func TestServer_ConfigWakesChecks(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	engine := publishedEngine(t, dir)
	clock := fake.NewClock()
	srv, _ := newServer(t, dir, server.Options{Engine: engine, Now: clock.Now})
	c := fake.DefaultConfig()
	fake.ConfigureServer(t, srv, c)
	ticks, waits := make(chan time.Time, 1), make(chan time.Duration, 4)
	srv.SetTicks(func(wait time.Duration) (<-chan time.Time, func()) {
		waits <- wait
		return ticks, func() {}
	})
	run, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Run(run) }()
	defer func() { stop(); g.Eventually(done).Should(Receive(BeNil())) }()
	g.Eventually(waits).Should(Receive(Equal(2 * time.Hour)))
	clock.Advance(time.Minute)
	c.DatabaseIntervalSeconds = 600
	fake.ConfigureServer(t, srv, c)
	g.Eventually(waits).Should(Receive(Equal(9 * time.Minute)))

	db := engine.FakeDatabase()
	g.Expect(engine.PublishDatabase("db-2", clock.Now())).To(Succeed())
	db.FailCheck(errors.New("unreadable build"))
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		ticks <- clock.Now()
		g.Eventually(waits).Should(Receive(Equal(wait)))
	}
	g.Expect(db.Downloads()).To(Equal([]string{"db-1", "db-2", "db-2"}))
	db.FailCheck(nil)
	c.RequestedAt = "retry"
	fake.ConfigureServer(t, srv, c)
	g.Eventually(waits).Should(Receive(Equal(10 * time.Minute)))
	g.Expect(db.Downloads()).To(HaveLen(4))
	fake.ConfigureServer(t, srv, c)
	g.Consistently(waits).ShouldNot(Receive())

	g.Expect(engine.PublishDatabase("db-3", clock.Now())).To(Succeed())
	db.FailCheck(errors.New("unreadable build"))
	for _, wait := range []time.Duration{time.Minute, 2 * time.Minute} {
		ticks <- clock.Now()
		g.Eventually(waits).Should(Receive(Equal(wait)))
	}
	g.Expect(db.Downloads()).To(HaveLen(6))
	db.FailCheck(nil)
	c.DatabaseProxy = &scanner.ProxyConfig{Address: "https://proxy.example"}
	fake.ConfigureServer(t, srv, c)
	g.Eventually(waits).Should(Receive(Equal(10 * time.Minute)))
	g.Expect(db.Downloads()).To(HaveLen(7))
}

type recordingSource struct {
	*fake.Engine
	db scanner.Database
}

func (e recordingSource) Database() scanner.Database { return e.db }

// cancelledDownload returns a build even when its download was cancelled.
type cancelledDownload struct {
	scanner.Database
	started chan struct{}
	stopped chan struct{}
}

func (d cancelledDownload) Download(ctx context.Context, build, dir string, room int64) error {
	if build == "old-source" {
		close(d.started)
		<-ctx.Done()
		close(d.stopped)
	}
	return d.Database.Download(ctx, build, dir, room)
}

// cancelledCheck accepts a checked build after a source change cancels the check.
type cancelledCheck struct {
	scanner.Database
	started chan struct{}
}

func (d cancelledCheck) Check(ctx context.Context, dir string) (time.Time, error) {
	built, err := d.Database.Check(ctx, dir)
	close(d.started)
	<-ctx.Done()
	return built, err
}

func TestServer_ConfigCancelsCheckedDownload(t *testing.T) {
	g := NewWithT(t)
	started := make(chan struct{})
	s := fake.Start(t, fake.WithoutDatabase(), fake.WithServerOptions(func(o *server.Options) {
		engine := o.Engine.(*fake.Engine)
		o.Engine = recordingSource{Engine: engine, db: cancelledCheck{engine.Database(), started}}
	}))
	g.Expect(s.Engine.PublishDatabase("old-source", s.Clock.Now())).To(Succeed())
	update, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Server().UpdateDatabases(update) }()
	g.Eventually(started).Should(BeClosed())
	c := fake.DefaultConfig()
	c.DatabaseProxy = &scanner.ProxyConfig{Address: "https://proxy.example"}
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	g.Eventually(done).Should(Receive(MatchError(context.Canceled)))
	g.Expect(databaseBuild(g, s)).To(BeEmpty())
	g.Expect(os.ReadDir(filepath.Join(s.Dir, "fake", "db"))).To(BeEmpty())
}

func TestServer_ConfigCancelsDownload(t *testing.T) {
	g := NewWithT(t)
	d := cancelledDownload{started: make(chan struct{}), stopped: make(chan struct{})}
	s := fake.Start(t, fake.WithServerOptions(func(o *server.Options) {
		engine := o.Engine.(*fake.Engine)
		d.Database = engine.Database()
		o.Engine = recordingSource{Engine: engine, db: d}
	}))
	g.Expect(s.Engine.PublishDatabase("old-source", s.Clock.Now())).To(Succeed())
	done := make(chan error, 1)
	update, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { done <- s.Server().UpdateDatabases(update) }()
	g.Eventually(d.started).Should(BeClosed())
	c := fake.DefaultConfig()
	c.DatabaseProxy = &scanner.ProxyConfig{Address: "https://proxy.example"}
	s.Engine.FailConfigure(errors.New("invalid"))
	g.Expect(client.Reason(s.Client.PutConfig(ctx, c))).To(Equal(scanner.ReasonInvalidConfig))
	g.Expect(d.stopped).NotTo(BeClosed())
	s.Engine.FailConfigure(nil)
	g.Expect(s.Client.PutConfig(ctx, c)).To(Succeed())
	g.Eventually(d.stopped).Should(BeClosed())
	g.Eventually(done).Should(Receive(MatchError(context.Canceled)))
	g.Expect(databaseBuild(g, s)).To(Equal("db-1"))
}
