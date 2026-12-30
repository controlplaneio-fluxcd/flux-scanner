// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import "github.com/prometheus/client_golang/prometheus"

var (
	jobsQueued      = prometheus.NewDesc("flux_scanner_sbom_jobs_queued", "Images waiting for an SBOM Job.", nil, nil)
	jobsRunning     = prometheus.NewDesc("flux_scanner_sbom_jobs_running", "SBOM Jobs holding a concurrency slot.", nil, nil)
	jobsLimit       = prometheus.NewDesc("flux_scanner_sbom_jobs_limit", "Maximum number of concurrent SBOM Jobs.", nil, nil)
	volumeCapacity  = prometheus.NewDesc("flux_scanner_volume_capacity_bytes", "Capacity of the scanner volume in bytes.", nil, nil)
	volumeAvailable = prometheus.NewDesc("flux_scanner_volume_available_bytes", "Available space on the scanner volume in bytes.", nil, nil)
	databaseBuilt   = prometheus.NewDesc("flux_scanner_database_built_timestamp_seconds", "Unix build time of the vulnerability database in use.", nil, nil)
)

// scannerCollector reports Job slots and the last measurements from the scanner.
type scannerCollector struct {
	jobs *SBOMJobs
}

// Describe identifies the six controller-wide gauge families.
func (c scannerCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{jobsQueued, jobsRunning, jobsLimit, volumeCapacity, volumeAvailable, databaseBuilt} {
		ch <- desc
	}
}

// Collect reports the Job manager's current counts and the scanner's last successful poll.
func (c scannerCollector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(desc *prometheus.Desc, value float64) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value)
	}
	queued, running, limit := c.jobs.counts()
	gauge(jobsQueued, float64(queued))
	gauge(jobsRunning, float64(running))
	if limit > 0 {
		gauge(jobsLimit, float64(limit))
	}
	status := c.jobs.Monitor.lastResponse.Load()
	if status == nil {
		return
	}
	if status.Configured {
		gauge(volumeCapacity, float64(status.Volume.CapacityBytes))
		gauge(volumeAvailable, float64(status.Volume.AvailableBytes))
	}
	if db := status.Database; db.Downloaded && db.Built != nil {
		gauge(databaseBuilt, float64(db.Built.Unix()))
	}
}
