// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"
	"time"
)

// TestOperatorHealth proves operators can inspect liveness, freshness,
// failures, retries, and bounded resource use.
func TestOperatorHealth(t *testing.T) {
	t.Parallel()

	monitor := NewMonitor()
	health, resource := monitor.Snapshot()
	if !health.Alive {
		t.Fatal("Alive = false, want true")
	}
	if resource.MaxRecordsPerClaim <= 0 || resource.MaxPayloadBytes <= 0 || resource.ClaimTimeoutSeconds <= 0 || resource.MaxPageBytes <= 0 {
		t.Fatalf("resource bounds unset: %+v", resource)
	}
	at := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	monitor.ObserveRetry("cloudflare rate limited")
	health, _ = monitor.Snapshot()
	if health.RetryQueueDepth != 1 || health.ConsecutiveFailures != 1 {
		t.Fatalf("after ObserveRetry = %+v, want retry=1 failure=1", health)
	}
	monitor.ObserveSuccess("cloudflare:digest-1", at)
	monitor.ObserveFailure("transient source timeout")
	health, _ = monitor.Snapshot()
	if !health.LastSuccessAt.Equal(at) {
		t.Fatalf("LastSuccessAt = %v, want %v", health.LastSuccessAt, at)
	}
	if health.LastDigest != "cloudflare:digest-1" {
		t.Fatalf("LastDigest = %q, want cloudflare:digest-1", health.LastDigest)
	}
	if health.ConsecutiveFailures != 1 || health.RetryQueueDepth != 0 {
		t.Fatalf("after failure = %+v, want failure=1 retry=0", health)
	}
	if health.LastError == "" {
		t.Fatal("LastError empty after failure")
	}
	monitor.ObserveSuccess("cloudflare:digest-2", at)
	health, _ = monitor.Snapshot()
	if health.ConsecutiveFailures != 0 || health.LastError != "" {
		t.Fatalf("success did not clear failures: %+v", health)
	}
	custom := DefaultResourceUse()
	custom.MaxRecordsPerClaim = 7
	monitor.SetResource(custom)
	if _, resource = monitor.Snapshot(); resource.MaxRecordsPerClaim != 7 {
		t.Fatalf("resource = %+v, want MaxRecordsPerClaim=7", resource)
	}

	monitor.mu.Lock()
	monitor.health.MaxRetryQueueDepth = 2
	monitor.mu.Unlock()
	monitor.ObserveRetry("retry-1")
	monitor.ObserveRetry("retry-2")
	monitor.ObserveRetry("retry-3")
	health, _ = monitor.Snapshot()
	if health.RetryQueueDepth != 2 {
		t.Fatalf("RetryQueueDepth = %d, want capped at 2", health.RetryQueueDepth)
	}
}
