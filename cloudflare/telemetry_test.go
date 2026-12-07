// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestOTELMetricsRecordsBoundedSignals(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder, err := NewOTELMetrics(provider)
	if err != nil {
		t.Fatalf("NewOTELMetrics() error = %v", err)
	}
	ctx := context.Background()
	recorder.RecordClaim(ctx, "complete", "", 150*time.Millisecond)
	recorder.RecordFactsEmitted(ctx, "cloudflare_zone", 2)
	recorder.RecordWarning(ctx, "permission_denied", "permission_hidden")
	recorder.RecordRedaction(ctx, 3)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("reader.Collect() error = %v", err)
	}
	seen := make(map[string]bool)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
		}
	}
	for _, want := range []string{
		"eshu_dp_cloudflare_claims_total",
		"eshu_dp_cloudflare_facts_emitted_total",
		"eshu_dp_cloudflare_warnings_total",
		"eshu_dp_cloudflare_redactions_total",
		"eshu_dp_cloudflare_claim_duration_seconds",
	} {
		if !seen[want] {
			t.Errorf("missing recorded metric %q", want)
		}
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logClaimOutcome(logger, ctx, "complete", "", 2, 0, 50*time.Millisecond)
	if !bytes.Contains(logBuf.Bytes(), []byte(`"outcome":"complete"`)) || !bytes.Contains(logBuf.Bytes(), []byte(`"failure_class":""`)) {
		t.Fatalf("unexpected log output: %s", logBuf.String())
	}
	DiscardMetrics().RecordClaim(ctx, "ok", "", 0)
}
