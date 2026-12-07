// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"sync"
	"time"
)

// ResourceUse reports bounded cost for operator dashboards and claim execution.
type ResourceUse struct {
	// MaxRecordsPerClaim bounds one claim's fact emission.
	MaxRecordsPerClaim int `json:"max_records_per_claim"`
	// MaxPayloadBytes bounds one emitted payload.
	MaxPayloadBytes int `json:"max_payload_bytes"`
	// ClaimTimeoutSeconds bounds one claim's wall time.
	ClaimTimeoutSeconds int `json:"claim_timeout_seconds"`
	// MaxPageBytes bounds each emitted stdout page document on v1alpha3.
	MaxPageBytes int `json:"max_page_bytes"`
}

// DefaultResourceUse returns the default bounded cost configuration sized so
// worst-case emission (5,000 facts x 32 KiB payload) fits well inside the
// extension host's 64-page reassembly cap (DefaultMaxResultPages).
func DefaultResourceUse() ResourceUse {
	return ResourceUse{
		MaxRecordsPerClaim:  5000,
		MaxPayloadBytes:     32768,
		ClaimTimeoutSeconds: 300,
		MaxPageBytes:        int(DefaultMaxPageBytes),
	}
}

// Health is the operator-visible collector status emitted on stderr.
type Health struct {
	// Alive is true once the process has started and its config validated.
	Alive bool `json:"alive"`
	// LastSuccessAt is the last complete-claim timestamp, zero when none.
	LastSuccessAt time.Time `json:"last_success_at,omitempty"`
	// LastDigest is the last emitted evidence digest for freshness comparison.
	LastDigest string `json:"last_digest,omitempty"`
	// ConsecutiveFailures counts failures since the last success.
	ConsecutiveFailures int `json:"consecutive_failures"`
	// LastError is the last failure reason without credentials or payloads.
	LastError string `json:"last_error,omitempty"`
	// RetryQueueDepth is the bounded pending-retry count.
	RetryQueueDepth int `json:"retry_queue_depth"`
	// MaxRetryQueueDepth is the configured bound; retries past it go terminal.
	MaxRetryQueueDepth int `json:"max_retry_queue_depth"`
}

// Monitor is a goroutine-safe health tracker for one collector process.
type Monitor struct {
	mu       sync.Mutex
	health   Health
	resource ResourceUse
}

// NewMonitor returns a monitor with the default resource bounds.
func NewMonitor() *Monitor {
	return &Monitor{health: Health{Alive: true}, resource: DefaultResourceUse()}
}

// SetResource records the effective bounds for the mode in use.
func (m *Monitor) SetResource(resource ResourceUse) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resource = resource
}

// ObserveSuccess records a completed or partial claim with an evidence digest.
func (m *Monitor) ObserveSuccess(digest string, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.health.LastSuccessAt = at.UTC()
	m.health.LastDigest = digest
	m.health.ConsecutiveFailures = 0
	m.health.LastError = ""
	if m.health.RetryQueueDepth > 0 {
		m.health.RetryQueueDepth--
	}
}

// ObserveFailure records a retryable or terminal failure without secrets.
func (m *Monitor) ObserveFailure(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.health.ConsecutiveFailures++
	m.health.LastError = reason
}

// ObserveRetry increments pending retry depth within MaxRetryQueueDepth.
func (m *Monitor) ObserveRetry(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.health.ConsecutiveFailures++
	m.health.LastError = reason
	m.health.RetryQueueDepth++
	if m.health.MaxRetryQueueDepth > 0 && m.health.RetryQueueDepth > m.health.MaxRetryQueueDepth {
		m.health.RetryQueueDepth = m.health.MaxRetryQueueDepth
	}
}

// Snapshot returns a copy of current health plus configured bounds.
func (m *Monitor) Snapshot() (Health, ResourceUse) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health, m.resource
}
