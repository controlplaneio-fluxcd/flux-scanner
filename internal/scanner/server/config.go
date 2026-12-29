// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server

import (
	"errors"
	"math"
	"net/http"
	"runtime"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const maxScanConcurrency = 64

// settings holds the applied settings that the server uses itself.
type settings struct {
	digest, requestedAt         string
	concurrency                 int
	retention, interval, maxAge time.Duration
}

func (s *Server) currentSettings() settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// putConfig accepts a complete configuration without waiting for a database.
func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	var config scanner.Config
	if !s.readJSON(w, r, 4<<20, &config) {
		return
	}
	if err := s.configure(config); err != nil {
		s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidConfig, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

// configure validates the settings and applies them as one change.
func (s *Server) configure(c scanner.Config) error {
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	switch {
	case c.Digest == "":
		return errors.New("a configuration digest is required")
	case c.ScanConcurrency < 0 || c.ScanConcurrency > maxScanConcurrency:
		return errors.New("scan concurrency must be between 0 and 64")
	case c.RetentionSeconds < 3600 || c.RetentionSeconds > maxSeconds:
		return errors.New("invalid retention period")
	case c.DatabaseIntervalSeconds < 60 || c.DatabaseIntervalSeconds > maxSeconds:
		return errors.New("invalid database interval")
	case c.DatabaseMaxAgeSeconds < 3600 || c.DatabaseMaxAgeSeconds > maxSeconds:
		return errors.New("invalid database maximum age")
	case c.Grype != nil && s.info.Name != "grype", c.Trivy != nil && s.info.Name != "trivy":
		return errors.New("the database settings name another engine")
	}
	next := settings{
		digest: c.Digest, requestedAt: c.RequestedAt, concurrency: c.ScanConcurrency,
		retention: time.Duration(c.RetentionSeconds) * time.Second,
		interval:  time.Duration(c.DatabaseIntervalSeconds) * time.Second,
		maxAge:    time.Duration(c.DatabaseMaxAgeSeconds) * time.Second,
	}
	if next.concurrency == 0 {
		next.concurrency = runtime.GOMAXPROCS(0)
	}
	if _, err := scanner.NewTransport(c.DatabaseTLS, c.DatabaseProxy); err != nil {
		return err
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	engineConfig := scanner.EngineConfig{TLS: c.DatabaseTLS, Proxy: c.DatabaseProxy, Grype: c.Grype, Trivy: c.Trivy}
	var changed bool
	if engine, ok := s.engine.(scanner.Configurable); ok {
		var err error
		if changed, err = engine.Configure(engineConfig); err != nil {
			return err
		}
	} else if engineConfig != (scanner.EngineConfig{}) {
		return errors.New("the engine does not support database settings")
	}
	if changed && s.cancelUpdate != nil {
		s.cancelUpdate()
	}
	s.proxySecrets = c.DatabaseProxy.Secrets()

	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.settings
	s.settings = next
	if old.digest == "" {
		close(s.configured)
		return nil
	}
	if old.concurrency != next.concurrency {
		s.notifySlotLocked()
	}
	if old.interval != next.interval {
		close(s.intervalChanged)
		s.intervalChanged = make(chan struct{})
	}
	if changed || next.requestedAt != old.requestedAt {
		s.clearRefused = s.clearRefused || changed
		s.clearChecks = true
		select {
		case s.checkNow <- struct{}{}:
		default:
		}
	}
	build, built := s.vulnDB.current()
	age := s.opts.Now().Sub(built)
	if build != "" && age > old.maxAge && age <= next.maxAge && s.ctx.Err() == nil {
		s.pending++
		go func() {
			defer s.end()
			if err := s.rescanStale(s.ctx); err != nil && s.ctx.Err() == nil {
				s.log.Error("failed to rescan after the database maximum age changed", "error", err)
			}
		}()
	}
	return nil
}
