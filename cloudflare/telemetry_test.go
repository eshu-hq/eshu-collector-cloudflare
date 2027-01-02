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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-collector-cloudflare/redact"
	"github.com/eshu-hq/eshu-sdk/factschema"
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
	recorder.RecordFactsEmitted(ctx, factschema.FactKindCloudResource, 2)
	recorder.RecordFactsEmitted(ctx, factschema.FactKindCloudDNSRecord, 1)
	recorder.RecordFactsEmitted(ctx, factschema.FactKindCloudWarning, 1)
	recorder.RecordWarning(ctx, "permission_denied", "permission_hidden")
	recorder.RecordRedaction(ctx, 3)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("reader.Collect() error = %v", err)
	}
	wantBounds := []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300}
	seen := make(map[string]bool)
	seenFactKindLabels := make(map[string]bool)
	var gotBounds []float64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
			if m.Name == "eshu_dp_cloudflare_facts_emitted_total" {
				sum := m.Data.(metricdata.Sum[int64])
				for _, dp := range sum.DataPoints {
					if v, ok := dp.Attributes.Value("fact_kind"); ok {
						seenFactKindLabels[v.AsString()] = true
					}
				}
			}
			if m.Name == "eshu_dp_cloudflare_claim_duration_seconds" {
				hist, ok := m.Data.(metricdata.Histogram[float64])
				if !ok || len(hist.DataPoints) == 0 {
					t.Fatalf("claim_duration_seconds data = %T, want Histogram[float64] with datapoint", m.Data)
				}
				gotBounds = hist.DataPoints[0].Bounds
			}
		}
	}
	for _, wantKind := range []string{
		factschema.FactKindCloudflareZone,
		factschema.FactKindCloudResource,
		factschema.FactKindCloudDNSRecord,
		factschema.FactKindCloudWarning,
	} {
		if !seenFactKindLabels[wantKind] {
			t.Errorf("facts_emitted_total missing allowlisted fact_kind label %q (got: %v)", wantKind, seenFactKindLabels)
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
	if !slices.Equal(gotBounds, wantBounds) {
		t.Errorf("claim_duration_seconds bounds = %v, want %v", gotBounds, wantBounds)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	LogClaimOutcome(logger, ctx, "complete", "", 2, 0, 50*time.Millisecond)
	if !bytes.Contains(logBuf.Bytes(), []byte(`"outcome":"complete"`)) || !bytes.Contains(logBuf.Bytes(), []byte(`"failure_class":""`)) {
		t.Fatalf("unexpected log output: %s", logBuf.String())
	}
	DiscardMetrics().RecordClaim(ctx, "ok", "", 0)
}

func TestOTELMetricsNormalizesHostileLabelsToOther(t *testing.T) {
	t.Parallel()

	const hostileHost = "internal-host.corp.example"
	const hostileAccount = "acct-12345-secret-ish"

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder, err := NewOTELMetrics(provider)
	if err != nil {
		t.Fatalf("NewOTELMetrics() error = %v", err)
	}
	ctx := context.Background()
	recorder.RecordClaim(ctx, hostileHost, hostileAccount, 250*time.Millisecond)
	recorder.RecordFactsEmitted(ctx, hostileHost, 1)
	recorder.RecordWarning(ctx, hostileHost, hostileAccount)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("reader.Collect() error = %v", err)
	}

	checkAttrs := func(metricName string, attrs []metricdata.DataPoint[int64], want map[string]string) {
		t.Helper()
		if len(attrs) != 1 {
			t.Fatalf("%s datapoints = %d, want 1", metricName, len(attrs))
		}
		got := make(map[string]string)
		iter := attrs[0].Attributes.Iter()
		for iter.Next() {
			kv := iter.Attribute()
			val := kv.Value.String()
			if val == hostileHost || val == hostileAccount {
				t.Errorf("%s leaked hostile label %q=%q", metricName, kv.Key, val)
			}
			got[string(kv.Key)] = val
		}
		for k, wantVal := range want {
			if got[k] != wantVal {
				t.Errorf("%s label %q = %q, want %q", metricName, k, got[k], wantVal)
			}
		}
	}

	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "eshu_dp_cloudflare_claims_total":
				sum := m.Data.(metricdata.Sum[int64])
				checkAttrs(m.Name, sum.DataPoints, map[string]string{"outcome": "other", "failure_class": "other"})
			case "eshu_dp_cloudflare_facts_emitted_total":
				sum := m.Data.(metricdata.Sum[int64])
				checkAttrs(m.Name, sum.DataPoints, map[string]string{"fact_kind": "other"})
			case "eshu_dp_cloudflare_warnings_total":
				sum := m.Data.(metricdata.Sum[int64])
				checkAttrs(m.Name, sum.DataPoints, map[string]string{"warning_kind": "other", "outcome": "other"})
			case "eshu_dp_cloudflare_claim_duration_seconds":
				hist := m.Data.(metricdata.Histogram[float64])
				if len(hist.DataPoints) != 1 {
					t.Fatalf("claim_duration_seconds datapoints = %d, want 1", len(hist.DataPoints))
				}
				v, ok := hist.DataPoints[0].Attributes.Value("outcome")
				if !ok || v.AsString() != "other" {
					t.Errorf("claim_duration_seconds outcome = (%v, %v), want other", v, ok)
				}
			}
		}
	}
}

func TestLoadFixtureProviderRejectsUnsupportedWarningLabels(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
		leak string
	}{
		{
			name: "invalid warning_kind",
			raw:  `{"account_id":"acct-1","warnings":[{"warning_kind":"internal-host.corp.example","outcome":"truncated"}]}`,
			leak: "internal-host.corp.example",
		},
		{
			name: "invalid warning outcome",
			raw:  `{"account_id":"acct-1","warnings":[{"warning_kind":"truncated","outcome":"acct-12345-secret-ish"}]}`,
			leak: "acct-12345-secret-ish",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadFixtureProvider(strings.NewReader(tc.raw))
			if err == nil {
				t.Fatalf("LoadFixtureProvider(%s) = nil, want error", tc.name)
			}
			if strings.Contains(err.Error(), tc.leak) {
				t.Fatalf("LoadFixtureProvider(%s) error echoed raw label %q: %v", tc.name, tc.leak, err)
			}
		})
	}
}

func TestClientObjectDecodeErrorMarksAPISpanError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "z-1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acct-dec"}}},
			})
		case "/zones/z-1/settings":
			// Invalid result shape for []apiZoneSetting object decode.
			_, _ = w.Write([]byte(`{"success":true,"result":"not-an-array"}`))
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
		Token:          "secret-decode-token",
		TracerProvider: tp,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	key, err := redact.NewKey([]byte("decode-span-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CollectAccount(context.Background(), CollectAccountRequest{
		AccountID:    "acct-dec",
		RedactionKey: key,
	}); err == nil {
		t.Fatal("CollectAccount(bad settings JSON) = nil, want decode error")
	}

	foundSettingsErr := false
	for _, sp := range recorder.Ended() {
		attrs := make(map[string]string, len(sp.Attributes()))
		for _, kv := range sp.Attributes() {
			attrs[string(kv.Key)] = kv.Value.String()
		}
		if attrs["cloudflare.operation"] == "list_zone_settings" {
			if sp.Status().Code != codes.Error || attrs["cloudflare.outcome"] != "error" {
				t.Fatalf("list_zone_settings span status=%v outcome=%q, want Error/error", sp.Status().Code, attrs["cloudflare.outcome"])
			}
			foundSettingsErr = true
		}
	}
	if !foundSettingsErr {
		t.Fatal("missing list_zone_settings error span")
	}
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
