// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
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
	LogClaimOutcome(logger, ctx, "complete", "", 2, 0, 50*time.Millisecond)
	if !bytes.Contains(logBuf.Bytes(), []byte(`"outcome":"complete"`)) || !bytes.Contains(logBuf.Bytes(), []byte(`"failure_class":""`)) {
		t.Fatalf("unexpected log output: %s", logBuf.String())
	}
	DiscardMetrics().RecordClaim(ctx, "ok", "", 0)
}

func TestClientEmitsBoundedAPISpans(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case "/accounts/acct-span/access/apps":
			w.WriteHeader(http.StatusForbidden)
		case "/accounts/acct-span/logpush/jobs":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		}
	}))
	defer srv.Close()

	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	client, err := NewClient(ClientConfig{
		BaseURL:        srv.URL,
		Token:          "secret-span-token",
		TracerProvider: tp,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	key, err := redact.NewKey([]byte("span-test-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-span",
		RedactionKey: key,
	}); err == nil {
		t.Fatal("CollectAccount(500) = nil, want error")
	}

	var okCount, degradedCount, errCount int
	for _, sp := range recorder.Ended() {
		if sp.Name() != SpanAPI {
			t.Errorf("unexpected span name %q", sp.Name())
		}
		attrs := make(map[string]string, len(sp.Attributes()))
		for _, kv := range sp.Attributes() {
			attrs[string(kv.Key)] = kv.Value.String()
		}
		switch attrs["cloudflare.outcome"] {
		case "ok":
			okCount++
		case "degraded":
			degradedCount++
			if attrs["http.response.status_code"] != "403" {
				t.Errorf("degraded status_code = %q, want 403", attrs["http.response.status_code"])
			}
		case "error":
			errCount++
			if sp.Status().Code != codes.Error || attrs["http.response.status_code"] != "500" {
				t.Errorf("error span status=%v code=%q, want Error/500", sp.Status().Code, attrs["http.response.status_code"])
			}
		}
	}
	if okCount == 0 || degradedCount != 1 || errCount != 1 {
		t.Fatalf("api span counts ok=%d degraded=%d error=%d, want >0/1/1", okCount, degradedCount, errCount)
	}
}
