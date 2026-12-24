// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector/health"
)

// TestOperatorHealth proves operators can inspect liveness, freshness,
// failures, retries, and bounded resource use through the shared SDK health monitor.
func TestOperatorHealth(t *testing.T) {
	t.Parallel()

	monitor := health.NewMonitor(DefaultResourceUse())
	snap, resource := monitor.Snapshot()
	if !snap.Alive {
		t.Fatal("Alive = false, want true")
	}
	if resource.MaxRecordsPerClaim <= 0 || resource.MaxPayloadBytes <= 0 || resource.ClaimTimeoutSeconds <= 0 || resource.MaxPageBytes <= 0 {
		t.Fatalf("resource bounds unset: %+v", resource)
	}

	// Zero LastSuccessAt must be omitted from JSON (omitzero contract).
	rawInitial, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal initial health: %v", err)
	}
	if strings.Contains(string(rawInitial), "last_success_at") {
		t.Fatalf("initial health JSON unexpectedly included last_success_at: %s", rawInitial)
	}

	at := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	monitor.ObserveRetry("cloudflare rate limited")
	snap, _ = monitor.Snapshot()
	if snap.RetryQueueDepth != 1 || snap.ConsecutiveFailures != 1 {
		t.Fatalf("after ObserveRetry = %+v, want retry=1 failure=1", snap)
	}
	monitor.ObserveSuccess("cloudflare:digest-1", at)
	snap, _ = monitor.Snapshot()
	rawSnap, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal post-success health: %v", err)
	}
	if !strings.Contains(string(rawSnap), `"last_success_at":"2026-12-07T12:00:00Z"`) {
		t.Fatalf("post-success health JSON missing last_success_at: %s", rawSnap)
	}

	monitor.ObserveFailure("transient source timeout")
	snap, _ = monitor.Snapshot()
	if !snap.LastSuccessAt.Equal(at) {
		t.Fatalf("LastSuccessAt = %v, want %v", snap.LastSuccessAt, at)
	}
	if snap.LastDigest != "cloudflare:digest-1" {
		t.Fatalf("LastDigest = %q, want cloudflare:digest-1", snap.LastDigest)
	}
	if snap.ConsecutiveFailures != 1 || snap.RetryQueueDepth != 0 {
		t.Fatalf("after failure = %+v, want failure=1 retry=0", snap)
	}
	if snap.LastError == "" {
		t.Fatal("LastError empty after failure")
	}
	monitor.ObserveSuccess("cloudflare:digest-2", at)
	snap, _ = monitor.Snapshot()
	if snap.ConsecutiveFailures != 0 || snap.LastError != "" {
		t.Fatalf("success did not clear failures: %+v", snap)
	}
	custom := DefaultResourceUse()
	custom.MaxRecordsPerClaim = 7
	monitor.SetResource(custom)
	if _, resource = monitor.Snapshot(); resource.MaxRecordsPerClaim != 7 {
		t.Fatalf("resource = %+v, want MaxRecordsPerClaim=7", resource)
	}

	// Default retry bound for ObserveRetryAttempt is 8.
	bounded := health.NewMonitor(DefaultResourceUse())
	for i := range health.DefaultMaxRetryQueueDepth {
		if err := bounded.ObserveRetryAttempt(); err != nil {
			t.Fatalf("ObserveRetryAttempt %d failed: %v", i+1, err)
		}
	}
	if err := bounded.ObserveRetryAttempt(); err == nil {
		t.Fatal("ObserveRetryAttempt past default bound 8 succeeded, want error")
	}
	boundedSnap, _ := bounded.Snapshot()
	if boundedSnap.MaxRetryQueueDepth != 8 || boundedSnap.RetryQueueDepth != 8 {
		t.Fatalf("bounded snapshot = %+v, want depth=8 max=8", boundedSnap)
	}

	// Explicit cap via SetMaxRetryQueueDepth saturates ObserveRetry.
	monitor.SetMaxRetryQueueDepth(2)
	monitor.ObserveRetry("retry-1")
	monitor.ObserveRetry("retry-2")
	monitor.ObserveRetry("retry-3")
	snap, _ = monitor.Snapshot()
	if snap.RetryQueueDepth != 2 {
		t.Fatalf("RetryQueueDepth = %d, want capped at 2", snap.RetryQueueDepth)
	}
}
